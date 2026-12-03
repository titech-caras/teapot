"""Rebind RV64 PC-relative bases that the lift attached to a section the printer drops.

GCC's section anchors (-fsection-anchors, on at -O2 for RV64) address a
translation unit's static data from `.LANCHOR1 = block + 4096`. When that TU
is last in .rodata, the anchor lies past the end of .rodata, inside
.eh_frame_hdr, and the code reads `lw -1360(anchor + index)`. The lift binds
the AUIPC to a data block of .eh_frame_hdr, which gtirb-pprinter never prints,
so it would emit `auipc rd,0` (a silent zero base; lld then rejects the
orphaned %pcrel_lo). The base belongs to the data the code accesses through
it: name it as a symbol of that data plus a delta, as GCC does.

The skipped sections are a property of the print command, so the component
driver, which owns that command, applies this before the rewrite
(experiments/reusable_libraries/rewrite_components.py) and refuses a component
that still has such a reference after it.
"""
import gtirb
from capstone import CS_OP_IMM, CS_OP_MEM, CS_OP_REG
from gtirb_rewriting.abi import _ABIS

from teapot.arch import get_arch
from teapot.arch.riscv64.instructions import riscv64_is_call
from teapot.utils.decoder import CachedGtirbInstructionDecoder

# gtirb-pprinter fee2403 (the image's printer, 2.2.6), src/gtirb_pprinter/ElfPrettyPrinter.cpp: the "complete"
# policy's completeSkipSections (lines 780-783) and PLTSections (line 88). The component driver also passes
# --skip-section .init .fini for selected libraries.
PRINTER_SKIPPED_SECTIONS = frozenset({
    ".eh_frame_hdr", ".eh_frame", ".got", ".got.plt", ".interp", ".rela.dyn", ".rela.plt",
    ".plt", ".plt.sec", ".plt.got"})
_ARGUMENTS = frozenset(f"a{i}" for i in range(8))
_CALLER_SAVED = frozenset({"ra", *(f"t{i}" for i in range(7)), *_ARGUMENTS})
_BRANCHES = frozenset({"beq", "bne", "blt", "bge", "bltu", "bgeu", "bgt", "ble", "bgtu", "bleu",
                       "beqz", "bnez", "blez", "bgez", "bltz", "bgtz"})
_TRANSFERS = frozenset({"jal", "jalr", "jr", "ret", "ecall"})
_FOLLOW = (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough)
_VISIT_LIMIT = 20000


def printed_as_zero(module, symbol, skipped=PRINTER_SKIPPED_SECTIONS):
    """Whether gtirb-pprinter prints a reference to `symbol` as 0 (PrettyPrinterBase::printSymbolReference):
    not forwarded, not the reprinted __EH_FRAME_BEGIN__ (ElfPrettyPrinter.cpp:334), defined in a skipped section."""
    forwarding = module.aux_data.get("symbolForwarding")
    if forwarding is not None and symbol in forwarding.data:
        return False
    referent = symbol.referent
    if not isinstance(referent, (gtirb.CodeBlock, gtirb.DataBlock)) or referent.section is None:
        return False
    section = referent.section.name
    return section in skipped and not (symbol.name == "__EH_FRAME_BEGIN__" and section == ".eh_frame")


def _fail(address, detail):
    raise ValueError(f"RV64_SKIPPED_ANCHOR: {address:#x}: {detail}")


def _instruction_at(decoder, interval, offset):
    for block in interval.blocks:
        if isinstance(block, gtirb.CodeBlock) and block.offset <= offset < block.offset + block.size:
            for index, inst in enumerate(decoder.get_instructions(block)):
                if block.offset + inst.address - block.address == offset:
                    return block, index, inst
    return None


def _step(arch, inst, regs, uses, facts):
    """Apply one instruction to `regs` (register -> displacement from the base); record memory uses, and in
    `facts` conditional-branch comparisons and every other role the value has (an escape)."""
    ops = inst.operands
    memory = next((op for op in ops if op.type == CS_OP_MEM), None)
    if memory is not None and memory.mem.base and inst.reg_name(memory.mem.base) in regs:
        uses.add(regs[inst.reg_name(memory.mem.base)] + memory.mem.disp)
    names = [inst.reg_name(op.reg) if op.type == CS_OP_REG else None for op in ops]
    tracked = [name for name in names if name in regs]
    mnemonic, escape = inst.mnemonic, None
    if mnemonic in _BRANCHES:
        facts["compares"] += bool(tracked)
    elif memory is not None:
        escape = tracked and not arch.is_load_mnemonic(mnemonic)  # stored, or an atomic operand
    elif mnemonic in _TRANSFERS:
        escape = tracked or (riscv64_is_call(inst) or mnemonic == "ecall") and _ARGUMENTS & set(regs)
    elif mnemonic == "add":
        escape = len(names) == 3 and names[1] in regs and names[2] in regs
    elif mnemonic not in ("addi", "mv"):
        escape = any(name in regs for name in names[1:])
    if escape:
        facts["escapes"].append(f"{inst.address:#x} {mnemonic} {inst.op_str}")
    new = None
    if inst.mnemonic in ("addi", "mv") and len(ops) >= 2 and names[0] and names[1] in regs:
        new = regs[names[1]] + (ops[2].imm if len(ops) == 3 and ops[2].type == CS_OP_IMM else 0)
    elif inst.mnemonic == "add" and len(ops) == 3 and all(names) and (names[1] in regs) != (names[2] in regs):
        # base + index: the displacement of a later access is still from this base.
        new = regs[names[1]] if names[1] in regs else regs[names[2]]
    for reg in arch.access_registers(arch.abi, inst, 1):
        regs.pop(reg.name, None)
    if new is not None and names[0] != "zero":
        regs[names[0]] = new


def anchor_uses(decoder, arch, block, index, register, facts):
    """Displacements from the base of every memory access reached from instruction `index` of `block`, where
    `register` holds the base: forward over branch and fallthrough edges, through register copies and base+index
    adds, until the value is overwritten (a call clobbers the caller-saved registers). `facts` also collects the
    blocks visited, comparisons and escapes, including a value still live at a return (a0/a1 or callee-saved) or
    where the walk has no successor to follow."""
    uses, seen = set(), set()
    work = [(block, index, frozenset({(register, 0)}))]
    while work:
        key = work.pop()
        if key in seen:
            continue
        seen.add(key)
        if len(seen) > _VISIT_LIMIT:
            return None
        block, index, state = key
        facts["blocks"].add(block)
        regs = dict(state)
        instructions = list(decoder.get_instructions(block))
        for inst in instructions[index:]:
            _step(arch, inst, regs, uses, facts)
            if not regs:
                break
        else:
            edges = [edge for edge in block.outgoing_edges if edge.label is not None]
            call = instructions and (riscv64_is_call(instructions[-1]) or
                                     any(edge.label.type == gtirb.Edge.Type.Call for edge in edges))
            if call:
                regs = {reg: value for reg, value in regs.items() if reg not in _CALLER_SAVED}
            follow = [edge for edge in edges if edge.label.type in _FOLLOW and isinstance(edge.target, gtirb.CodeBlock)]
            returns = instructions and arch.is_return_instruction(instructions[-1])
            # A call without a fallthrough does not return; its arguments were checked at the call.
            if regs and not follow and not call and (not returns or set(regs) - (_CALLER_SAVED - {"a0", "a1"})):
                facts["escapes"].append(f"{block.address:#x}: live {sorted(regs)} at the end of the walk")
            for edge in follow:
                if regs:
                    work.append((edge.target, 0, frozenset(regs.items())))
    return uses


def skipped_anchor_sites(module, decoder, arch):
    """[(interval, offset, HI expression, AUIPC block, base, uses, facts)] for every PC-relative HI that the printer
    would print as 0. `uses` are displacements from the base, None when the walk did not finish; `facts` are
    anchor_uses' facts over all its %pcrel_lo partners."""
    attrs = gtirb.SymbolicExpression.Attribute
    code = [interval for interval in module.byte_intervals
            if gtirb.Section.Flag.Executable in interval.section.flags
            and interval.section.name not in PRINTER_SKIPPED_SECTIONS]  # .plt stubs are not printed either
    highs = {(interval, offset): expression for interval in code
             for offset, expression in interval.symbolic_expressions.items()
             if isinstance(expression, gtirb.SymAddrConst) and {attrs.PCREL, attrs.HI} <= expression.attributes
             and printed_as_zero(module, expression.symbol)}
    if not highs:
        return []
    lows = {}
    for interval in code:
        for offset, low in interval.symbolic_expressions.items():
            anchor = low.symbol.referent if isinstance(low, gtirb.SymAddrConst) else None
            if not ({attrs.PCREL, attrs.LO} <= low.attributes and isinstance(anchor, gtirb.CodeBlock)):
                continue
            key = anchor.byte_interval, anchor.offset + (anchor.size if low.symbol.at_end else 0)
            if key in highs:
                lows.setdefault(key, []).append((interval, offset))
    sites, functions = [], module.aux_data.get("functionBlocks")
    for (interval, offset), high in sorted(highs.items(), key=lambda item: item[0][0].address + item[0][1]):
        address = interval.address + offset
        base = high.symbol.referent.address + high.offset
        block = next((b for b in interval.blocks if isinstance(b, gtirb.CodeBlock) and b.size and
                      b.offset == offset), None)
        if block is None:
            _fail(address, "the AUIPC does not start a code block")
        uses, facts = set(), dict(blocks=set(), compares=0, escapes=[], function={
            other for blocks in (functions.data.values() if functions else ()) if block in blocks for other in blocks})
        for low_interval, low_offset in lows.get((interval, offset), ()):
            found = _instruction_at(decoder, low_interval, low_offset)
            if found is None:
                _fail(address, f"no instruction at its %pcrel_lo use {low_interval.address + low_offset:#x}")
            low_block, low_index, inst = found
            if inst.mnemonic != "addi" or inst.operands[0].type != CS_OP_REG:
                uses.add(0)  # the LO accesses or jumps to the base itself
                continue
            found = anchor_uses(decoder, arch, low_block, low_index + 1, inst.reg_name(inst.operands[0].reg), facts)
            if found is None:
                uses = None
                break
            uses |= found
        sites.append((interval, offset, high, block, base, uses, facts))
    return sites


def owning_block(module, address, base, uses, facts, compared_end_pointers=False):
    """The data block of the lowest access through a base whose accesses are all in one printed data section.

    Opt-in single-layout rule (compared_end_pointers; rewrite_components --riscv64-compared-end-pointers, default
    off): a base with no access that is only ever compared, as a loop end (GCC libarchive: one past
    `acl_posix_perm_map`, the last .rodata object), is owned by the one printed data block ending exactly at it that
    a PC-relative HI names in the base's function or in the code walked while the base is live."""
    if uses is None:
        _fail(address, f"base {base:#x}: the use walk exceeded {_VISIT_LIMIT} block visits")
    if not uses:
        compared_only = facts["compares"] and not facts["escapes"]
        if compared_only and compared_end_pointers:
            owners = _end_owners(module, base, facts["blocks"] | facts["function"])
            if len(owners) == 1:
                return owners.pop()
            _fail(address, f"base {base:#x}: compared only, but {len(owners)} referenced data blocks end at it")
        _fail(address, f"base {base:#x}: no memory access through it, so no data section owns it"
                       + (f" (it escapes: {facts['escapes'][:3]})" if facts["escapes"] else "")
                       + (" (compared only: the opt-in compared-end-pointer rule is off)" if compared_only else ""))
    targets = sorted(base + use for use in uses)
    intervals = {interval for target in targets for interval in module.byte_intervals_on(target)}
    printed = [interval for interval in intervals
               if gtirb.Section.Flag.Executable not in interval.section.flags
               and interval.section.name not in PRINTER_SKIPPED_SECTIONS]
    if len(intervals) != 1 or len(printed) != 1 or not all(
            printed[0].address <= target < printed[0].address + printed[0].size for target in targets):
        where = sorted({interval.section.name for interval in intervals})
        _fail(address, f"base {base:#x}: accesses at {[hex(t) for t in targets]} are not all in one printed "
                       f"data section (found {where})")
    interval = printed[0]
    blocks = sorted((block for block in interval.blocks if isinstance(block, gtirb.DataBlock) and block.size
                     and block.address <= targets[0]), key=lambda block: (block.offset, -block.size, str(block.uuid)))
    if not blocks:
        _fail(address, f"base {base:#x}: no data block at or before its first access {targets[0]:#x}")
    return blocks[-1]


def _end_owners(module, base, blocks):
    attrs = gtirb.SymbolicExpression.Attribute
    return {expression.symbol.referent for block in blocks
            for offset, expression in block.byte_interval.symbolic_expressions.items()
            if block.offset <= offset < block.offset + block.size and isinstance(expression, gtirb.SymAddrConst)
            and {attrs.PCREL, attrs.HI} <= expression.attributes and not printed_as_zero(module, expression.symbol)
            and isinstance(expression.symbol.referent, gtirb.DataBlock)
            and gtirb.Section.Flag.Executable not in expression.symbol.referent.section.flags
            and expression.symbol.referent.address + expression.symbol.referent.size == base}


def rebind_skipped_anchors(module, prefix, compared_end_pointers=False):
    """Name each base that the printer would print as 0 as owner + delta, where owner is a new local symbol
    `<prefix><address>` on the data block of its lowest access, and label its AUIPC `<prefix>site_<address>` so
    validate_linked can find each printed copy. A base whose accesses are not all in one printed data section is
    refused (ValueError RV64_SKIPPED_ANCHOR), as is a compared-only end pointer unless `compared_end_pointers`
    (owning_block). Returns one record per rebound site."""
    arch = get_arch(module)
    arch.register_abi(_ABIS)
    decoder = CachedGtirbInstructionDecoder(module.isa)
    records, anchors = [], {}
    for interval, offset, high, block, base, uses, facts in skipped_anchor_sites(module, decoder, arch):
        address = interval.address + offset
        owner = owning_block(module, address, base, uses, facts, compared_end_pointers)
        if owner not in anchors:
            anchors[owner] = gtirb.Symbol(name=f"{prefix}{owner.address:x}", payload=owner, module=module)
        delta = base - owner.address
        interval.symbolic_expressions[offset] = gtirb.SymAddrConst(delta, anchors[owner], high.attributes)
        site = gtirb.Symbol(name=f"{prefix}site_{address:x}", payload=block, module=module)
        records.append(dict(site=hex(address), base=hex(base), lifted_symbol=high.symbol.name,
                            lifted_section=high.symbol.referent.section.name, symbol=anchors[owner].name,
                            section=owner.section.name, delta=delta, uses=sorted(uses), label=site.name))
    return records


def remaining_skipped_highs(module, skipped):
    """(section, symbol) of every PC-relative HI in printed code that the printer, skipping `skipped`, prints as 0."""
    attrs = gtirb.SymbolicExpression.Attribute
    return [(interval.section.name, expression.symbol.name)
            for interval in module.byte_intervals
            if gtirb.Section.Flag.Executable in interval.section.flags and interval.section.name not in skipped
            for expression in interval.symbolic_expressions.values()
            if isinstance(expression, gtirb.SymAddrConst) and {attrs.PCREL, attrs.HI} <= expression.attributes
            and printed_as_zero(module, expression.symbol, skipped)]

"""Rewrite-time fault-continue tables (option --fault-continue).

One table per module lists the transient load/store sites and, for each site,
the generated memory instructions in its pre-access instrumentation.  Every PC
is stored field-relative and resolved by the linker; the runtime binary-
searches it on a synchronous fault.  Off by default: nothing is emitted, and
the contract record is unchanged, when the option is off.

A fault at a site's access completes the access (a load reads 0 with its
label, a store is dropped with its log entries).  A fault in a generated
instruction completes only that instruction, as its record says (a load into
one register reads 0, a write is dropped); the instrumentation then runs on,
restoring what it saved, to the access.

Input instructions travel to the end of the rewrite in the edit-aware comments
table, numbered in copy order.  Only after the last instrumentation round are
the copy's blocks split at each table PC (as teapot.debug_lines does), so every
entry names a label printed right at its instruction: the assembler and linker
resolve the exact address whatever the earlier passes inserted or split.
"""
from dataclasses import dataclass
import struct
import uuid

import gtirb
from gtirb_functions import Function
from gtirb_rewriting import _auxdata_offsetmap
from gtirb_rewriting._modify import make_modify_cache, split_block

from teapot.preprocess.copy_section import SHF_ALLOC, SHT_PROGBITS, set_elf_section_properties

MAGIC = 0x43465054  # "TPFC"
VERSION = 3
HEADER_SIZE = 32
SITE_ENTRY_SIZE = 32
GEN_ENTRY_SIZE = 16
# struct teapot_fc_site after its two PCs: displacement, kind, flags, base,
# index, scale, addr0, addr1, dest0, dest1, size (offsets 8..21), writeback (22);
# then the replay's slot (24), and what of the destination the load writes: part, extra (28, 29).
SITE_FIELDS = struct.Struct("<i10Bh")
SECTION = "teapot_fault_continue"
TABLE_SYMBOL = ".L__teapot_fault_continue"

KIND_LOAD, KIND_STORE, KIND_RMW = 1, 2, 3
CHECKED = 0x01
WRITEBACK = 0x02
DEST0_VECTOR, DEST1_VECTOR = 0x04, 0x08
ADDR0, ADDR1 = 0x10, 0x20
INDEX_SXTW, INDEX_UXTW = 0x40, 0x80  # AArch64 32-bit index extension
DEST_NONE = 0xff
VECTOR = 0x80
TABLE_FLAG_SECRET_INDIRECT = 0x1
# Generated-instruction actions (gen record flags: action, destination, width).
GEN_ZERO, GEN_SKIP, GEN_TAG = 1, 2, 3  # GEN_TAG: AArch64 ldg completes as a tag match
_X64_LOADS = frozenset({"mov", "movzx", "movsx", "movsxd"})
_X64_ZERO_IDENTITY = frozenset({"or", "xor", "add", "sub"})  # register op= 0 keeps it

FC_INPUT_TAG = "TEAPOT_FAULT_CONTINUE_INPUT"


@dataclass
class Site:
    block: gtirb.CodeBlock
    access_offset: int
    after_offset: int
    kind: int
    size: int
    base: int = 0xff
    index: int = 0xff
    scale: int = 0
    displacement: int = 0
    checked: bool = False
    writeback: int = 0
    extend: int = 0
    dest0: int = DEST_NONE
    dest1: int = DEST_NONE
    dest0_vector: bool = False
    dest1_vector: bool = False
    addr0: int = 0xff
    addr1: int = 0xff
    # A symbolic displacement (x64 absolute addressing) is emitted as a
    # relocation: the relinked layout may move its symbol.
    displacement_expression: object = None
    number: int = 0        # input instruction number (copy order)
    slot: int = 0          # scratchpad byte offset of its replay's captured address (0: none)
    part: int = 0          # struct teapot_fc_site: x64 partial registers, AArch64 vector lists and lanes,
    extra: int = 0         # x64 conditional moves


def _ordered_blocks(section):
    """The copy's non-empty code blocks in layout order."""
    return sorted((b for b in section.code_blocks if b.size),
                  key=lambda b: (b.address if b.address is not None else b.offset, b.offset, b.uuid.int))


def mark_inputs(section, decoder) -> None:
    """Number every instruction of the just-made copy before any pass edits it.

    The edit-aware comments table follows the instructions through inserts and
    splits and drops the tag with deleted or replaced bytes, so later passes
    cannot be mistaken for input.  The number is the copy order: a gap between
    two surviving inputs means an input instruction was replaced in between.
    This is a private tag: x64's coalescing pass removes its own
    TEAPOT_TRANSIENT_INPUT tag and must not remove ours.
    """
    comments = _auxdata_offsetmap.comments.get_or_insert(section.module)
    index = 0
    for block in _ordered_blocks(section):
        offset = 0
        for inst in decoder.get_instructions(block):
            key = gtirb.Offset(block, offset)
            existing = comments.get(key, "")
            comments[key] = existing + ("\n" if existing else "") + f"{FC_INPUT_TAG}:{index}"
            index += 1
            offset += inst.size


def _input_index(value):
    for line in value.split("\n"):
        if line.startswith(FC_INPUT_TAG + ":"):
            return int(line[len(FC_INPUT_TAG) + 1:])
    return None


def input_offsets(module, section):
    """{block: {displacement: input number}} for the surviving input instructions."""
    comments = _auxdata_offsetmap.comments.get(module)
    tags = {}
    if not comments:
        return tags
    for key, value in comments.items():
        block = key.element_id
        if isinstance(block, gtirb.CodeBlock) and block.section is section:
            index = _input_index(value)
            if index is not None:
                tags.setdefault(block, {})[key.displacement] = index
    return tags


def input_number(block, displacement):
    """The input number of the instruction at (block, displacement), or None for generated code."""
    comments = _auxdata_offsetmap.comments.get(block.module)
    value = comments.get(gtirb.Offset(block, displacement)) if comments else None
    return _input_index(value) if value else None


def unmark_inputs(module) -> None:
    comments = _auxdata_offsetmap.comments.get(module)
    if comments is None:
        return
    for key, value in tuple(comments.items()):
        lines = value.split("\n")
        rest = [line for line in lines if not line.startswith(FC_INPUT_TAG + ":")]
        if len(rest) == len(lines):
            continue
        if rest:
            comments[key] = "\n".join(rest)
        else:
            del comments[key]
    # OffsetMapping retains empty per-block maps after deleting offsets.
    # split_block tests the whole table's truth value at every anchor; an
    # empty table with many retained blocks makes those tests quadratic.
    for block in tuple(comments.node_keys()):
        if not comments[block]:
            del comments[block]


def _reg_name(inst, reg_id):
    if reg_id is None or reg_id == 0:
        return None
    try:
        return inst.reg_name(reg_id)
    except Exception:
        return None


def _dift_id(arch, abi, name):
    if not name:
        return None
    try:
        reg = arch.register_from_name(abi, name)
    except Exception:
        return None
    if reg is None:
        return None
    try:
        return arch.dift_register_id(reg)
    except Exception:
        return None


def _vector_number(arch, name):
    name = (name or "").lower()
    for prefix, kind in (("xmm", "x"), ("v", "v"), ("q", "q"), ("d", "d"), ("s", "s"), ("h", "h")):
        if name.startswith(prefix) and name[len(prefix):].isdigit():
            number = int(name[len(prefix):])
            if prefix == "xmm" or (prefix == "v" and number < 32):
                return number
    return None


def _is_atomic(arch, inst):
    mnemonic = inst.mnemonic.lower().split()[-1]
    if arch.name == "x64":
        return (any(prefix == 0xf0 for prefix in inst.prefix) or
                mnemonic in {"xchg", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "xadd", "xsub"})
    if arch.name == "aarch64":
        from teapot.arch.aarch64.operands import aarch64_is_atomic_rmw_mnemonic
        return (aarch64_is_atomic_rmw_mnemonic(mnemonic) or
                mnemonic.startswith(("ldxr", "ldaxr", "stxr", "stlxr", "ldxp", "ldaxp", "stxp", "stlxp")))
    if arch.name == "riscv64":
        from teapot.arch.riscv64.operands import riscv64_atomic_memory_access
        return riscv64_atomic_memory_access(mnemonic) is not None
    return True


def _address(arch, abi, inst, mem):
    """(base, index, scale, displacement) as DIFT ids, or None if unsupported."""
    if arch.name == "x64":
        from capstone.x86 import X86_REG_INVALID, X86_REG_RIP
        m = mem.mem
        if m.segment:
            return None
        if m.base in (X86_REG_INVALID, X86_REG_RIP) and m.index == X86_REG_INVALID:
            return None
        base = _dift_id(arch, abi, _reg_name(inst, m.base)) if m.base != X86_REG_INVALID else 0xff
        index = _dift_id(arch, abi, _reg_name(inst, m.index)) if m.index != X86_REG_INVALID else 0xff
        if m.base == X86_REG_RIP or base is None or index is None:
            return None
        return base, index, (m.scale if m.index != X86_REG_INVALID else 0), int(m.disp)
    if arch.name == "aarch64":
        m = mem.mem
        base_name = _reg_name(inst, m.base)
        base = _dift_id(arch, abi, base_name)
        index = _dift_id(arch, abi, _reg_name(inst, m.index)) if m.index else 0xff
        if base is None or index is None:
            return None
        op_str = inst.op_str
        writeback = 0
        displacement = int(m.disp)
        if op_str.rstrip().endswith("]!"):
            writeback = displacement
        elif "], " in op_str:
            writeback = displacement
            displacement = 0
        scale, extend = 0, 0
        if m.index:
            from capstone import arm64_const
            shift = getattr(mem, "shift", None)
            scale = 1 << (shift.value if shift is not None and shift.type else 0)
            extend = {arm64_const.ARM64_EXT_SXTW: INDEX_SXTW,
                      arm64_const.ARM64_EXT_UXTW: INDEX_UXTW}.get(getattr(mem, "ext", 0), 0)
        return base, index, scale, displacement, writeback, extend
    if arch.name == "riscv64":
        m = mem.mem
        base = _dift_id(arch, abi, _reg_name(inst, m.base)) if m.base else None
        if base is None:
            return None
        return base, 0xff, 0, int(m.disp)
    return None


def _destinations(arch, abi, inst, address_registers):
    names = []
    for reg in sorted(arch.access_registers(abi, inst, 1), key=lambda r: r.name):
        name = reg.name
        if name in address_registers or name in getattr(arch, "zero_register_names", lambda: set())():
            continue
        if arch.name == "x64" and name.lower() in {"rsp", "esp"}:
            continue
        names.append(name)
    result = []
    for name in names:
        vector = _vector_number(arch, name)
        if vector is not None:
            result.append((vector | VECTOR, True))
            continue
        ident = _dift_id(arch, abi, name)
        if ident is None:
            return None  # an untracked destination (RV/AArch64 FP) stays a rollback
        result.append((ident, False))
    if len(result) > 2:
        return None
    while len(result) < 2:
        result.append((DEST_NONE, False))
    return result


def _vector_destinations(inst, size):
    """An AArch64 load into vector registers: (destinations, part, extra) of its record, or None."""
    from capstone import CS_OP_REG
    from teapot.arch.aarch64.operands import aarch64_is_simd_structure_mnemonic
    operands = [op for op in inst.operands if op.type == CS_OP_REG and inst.reg_name(op.reg)[0] in "bhsdqv"]
    numbers = [int(inst.reg_name(op.reg)[1:]) for op in operands]
    if not numbers:
        return None
    if not aarch64_is_simd_structure_mnemonic(inst.mnemonic):  # one register, or a pair
        return ([(number | VECTOR, True) for number in numbers] + [(DEST_NONE, False)])[:2], 0, 0
    lane = operands[0].vector_index
    width = (size // len(numbers)).bit_length() - 1
    return ([(numbers[0] | VECTOR, True), (DEST_NONE, False)], len(numbers) - 1,
            0x80 | width << 4 | lane if lane >= 0 else 0)


def _dynamic_address(arch, abi, inst, mem, block, inst_offset):
    """Whether the address comes from registers: Teapot's own load-check exemptions."""
    if arch.name == "riscv64":
        return bool(arch.mem_operand_address_tag_registers(
            abi, inst, mem, block=block, inst_offset=inst_offset))
    if arch.name == "aarch64":
        return bool(arch.mem_operand_uses_dynamic_address(inst, mem))
    return bool(arch.mem_operand_uses_dynamic_address(mem))


def classify(arch, abi, inst, block, inst_offset):
    if arch.is_control_transfer_instruction(inst) or arch.instruction_must_rollback(inst):
        return None
    if getattr(arch, "rep_string_kind", lambda i: None)(inst) is not None:
        return None
    if inst.mnemonic.lower() in {"lea", "nop", "push", "pop", "ret"}:
        return None
    if arch.name == "x64" and inst.mnemonic.lower().startswith(("lods", "movs", "stos", "scas", "cmps")):
        return None  # implicit string forms: their address registers advance, they are not destinations
    if _is_atomic(arch, inst):
        return None
    mem = arch.memory_operand(inst)
    if mem is None:
        return None
    is_read = arch.mem_operand_is_read(inst, mem)
    is_write = arch.mem_operand_is_write(inst, mem)
    if not (is_read or is_write):
        return None
    checked = _dynamic_address(arch, abi, inst, mem, block, inst_offset)
    if not checked:
        return None
    address = _address(arch, abi, inst, mem)
    if address is None:
        return None
    base, index, scale, displacement = address[:4]
    writeback = address[4] if len(address) > 4 else 0
    extend = address[5] if len(address) > 5 else 0
    size = arch.mem_operand_size(inst, mem)
    if not size:
        return None
    kind = KIND_LOAD if is_read else KIND_STORE
    if is_read and is_write:
        kind = KIND_RMW
    # A destination that is also an address register (mov rdi, [rdi];
    # ldrb w0, [x1, x0]; ld a0, 0(a0)) still reads 0.  Only an AArch64
    # writeback base is not a destination: the record's writeback updates it.
    writeback_base = set()
    if arch.name == "aarch64" and base != 0xff:
        from teapot.arch.aarch64.operands import aarch64_base_register_writeback
        if aarch64_base_register_writeback(inst):
            writeback_base = {name for name, ident in _dift_name_map(arch, abi).items() if ident == base}
    dests = [(DEST_NONE, False), (DEST_NONE, False)] if kind == KIND_STORE else \
        _destinations(arch, abi, inst, writeback_base)
    if dests is None:
        return None
    tags = [ident for ident in (base, index) if ident != 0xff]
    part = extra = 0
    if arch.name == "x64" and kind == KIND_LOAD and inst.operands[0].type != mem.type:
        operand = inst.operands[0]
        part = 3 if inst.reg_name(operand.reg) in {"ah", "bh", "ch", "dh"} else {1: 1, 2: 2}.get(operand.size, 0)
        if arch.conditional_move_suffix(inst) is not None:
            extra = 0x10 | inst.opcode[1] & 15
    elif arch.name == "aarch64":
        if kind == KIND_LOAD:
            dests, part, extra = _vector_destinations(inst, size) or (dests, 0, 0)
        if writeback_base and inst.operands[-1].type != mem.type and inst.reg_name(inst.operands[-1].reg):
            # `ld1 {v0.16b}, [x1], x2`: the record's index with scale 0 is added to the base, not to the address.
            index, scale = _dift_id(arch, abi, _reg_name(inst, inst.operands[-1].reg)), 0
    (dest0, dest0_vector), (dest1, dest1_vector) = dests
    return Site(block=block, access_offset=inst.address - block.address,
                after_offset=inst.address - block.address + inst.size, kind=kind, size=size,
                base=base, index=index, scale=scale, displacement=displacement,
                checked=checked, writeback=writeback, extend=extend, dest0=dest0, dest1=dest1,
                dest0_vector=dest0_vector, dest1_vector=dest1_vector, part=part, extra=extra,
                addr0=tags[0] if tags else 0xff, addr1=tags[1] if len(tags) > 1 else 0xff)


_NAME_MAPS = {}


def _dift_name_map(arch, abi):
    key = (arch.name, id(abi))
    if key in _NAME_MAPS:
        return _NAME_MAPS[key]
    names = {}
    for name in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp",
                 "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                 "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9",
                 "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "x18", "x19",
                 "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30",
                 "sp", "gp", "tp"):
        try:
            reg = arch.register_from_name(abi, name)
            if reg is not None:
                names[name] = arch.dift_register_id(reg)
        except Exception:
            pass
    _NAME_MAPS[key] = names
    return names


def _faultable(arch, abi, inst, block, inst_offset):
    """A generated instruction that can take a data fault for its site.

    Only a register-computed address can fault for an application pointer
    (memlog old-value reads, ASan/MTE checks, shadow reads, DIFT replay loads);
    absolute and PC-relative runtime accesses cannot, and need no record.
    """
    if inst.mnemonic.lower() in {"lea", "nop"} or arch.is_control_transfer_instruction(inst):
        return False
    mem = arch.memory_operand(inst)
    return mem is not None and _dynamic_address(arch, abi, inst, mem, block, inst_offset)


def gen_action(arch, abi, inst):
    """How a fault in this generated instruction completes: (action, dest, width, source), or None.

    A load into one general register reads 0 (on x64 only the bytes a byte or
    word load writes); a write, or an x64 register op= memory that 0 leaves
    unchanged, is dropped.  An AArch64 ``ldg`` (Teapot's MTE check; it faults
    only on an unmapped address) completes as a tag match: its destination
    takes the address register's tag bits 59:56, so the check passes and the
    access itself faults.  Anything else (compares, vector, pair or writeback
    forms) keeps the rollback.
    """
    mem = arch.memory_operand(inst)
    mnemonic = inst.mnemonic.lower()
    if mem is None or _is_atomic(arch, inst) or mnemonic == "ldgm":
        return None
    if mnemonic == "ldg":
        if inst.op_str.rstrip().endswith("!") or "], " in inst.op_str:
            return None
        dest = _dift_id(arch, abi, _reg_name(inst, inst.operands[0].reg))
        source = _dift_id(arch, abi, _reg_name(inst, mem.mem.base))
        return None if dest is None or source is None else (GEN_TAG, dest, 8, source)
    if arch.name == "aarch64":
        from teapot.arch.aarch64.operands import aarch64_base_register_writeback
        if aarch64_base_register_writeback(inst):
            return None
    read, write = arch.mem_operand_is_read(inst, mem), arch.mem_operand_is_write(inst, mem)
    if write and (arch.name == "x64" or not read):
        return GEN_SKIP, DEST_NONE, 0, 0
    if write or not read:
        return None
    width = 8
    if arch.name == "x64":
        if mnemonic in _X64_ZERO_IDENTITY:
            return GEN_SKIP, DEST_NONE, 0, 0
        dest = inst.operands[0] if inst.operands else None
        if (mnemonic not in _X64_LOADS or dest is None or dest.type == mem.type or
                _reg_name(inst, getattr(dest, "reg", 0)) in {"ah", "bh", "ch", "dh"}):
            return None
        width = dest.size
    dests = _destinations(arch, abi, inst, set())
    if dests is None or dests[0][0] == DEST_NONE or dests[0][1] or dests[1][0] != DEST_NONE:
        return None
    return GEN_ZERO, dests[0][0], width, 0


def _lo12_page(block, displacement, attribute):
    """(symbol, offset) of an AArch64 ``adrp`` (PAGE) or ``:lo12:`` (LO12) operand at this instruction."""
    expression = block.byte_interval.symbolic_expressions.get(block.offset + displacement)
    if isinstance(expression, gtirb.SymAddrConst) and set(expression.attributes) == {attribute}:
        return expression.symbol, expression.offset
    return None


def collect_sites(module, section, decoder, arch, abi):
    """The sites and the generated faultable instructions before each access.

    Walks the final copy in layout order.  A site's pre-access region is every
    generated instruction since the previous input instruction, across block
    splits.  It is attributed only when that previous input is the access's
    direct predecessor in the copy: otherwise an input instruction was
    replaced in between, and its replacement code is not this site's.
    Returns (sites, gens) with gens as (block, displacement, size, action, site),
    action being gen_action()'s (action, dest, width, source).
    """
    inputs = input_offsets(module, section)
    sites, gens, pending = [], [], []
    previous = None
    attribute = gtirb.SymbolicExpression.Attribute
    decode = getattr(decoder, "decode", decoder.get_instructions)  # the finished copy is large, do not keep it
    for block in _ordered_blocks(section):
        numbers = inputs.get(block, {})
        # AArch64: registers an adrp in this block set to page(sym), not written since.
        # [xN, #:lo12:sym] through one of them is sym itself, static data: it cannot fault.
        pages = {}
        for inst in decode(block):
            displacement = inst.address - block.address
            number = numbers.get(displacement)
            static = False
            if arch.name == "aarch64":
                mem = arch.memory_operand(inst)
                if mem is not None and not mem.mem.index:
                    base = _dift_id(arch, abi, _reg_name(inst, mem.mem.base))
                    lo12 = _lo12_page(block, displacement, attribute.LO12)
                    static = lo12 is not None and pages.get(base) == lo12
                page = (_lo12_page(block, displacement, attribute.PAGE)
                        if inst.mnemonic.lower() == "adrp" else None)
                for reg in arch.access_registers(abi, inst, 1):
                    pages.pop(_dift_id(arch, abi, reg.name), None)
                if page is not None:
                    pages[_dift_id(arch, abi, _reg_name(inst, inst.operands[0].reg))] = page
            if number is None:
                if not static and _faultable(arch, abi, inst, block, displacement):
                    action = gen_action(arch, abi, inst)
                    if action is not None:
                        pending.append((block, displacement, inst.size, action))
                continue
            site = classify(arch, abi, inst, block, displacement)
            if site is not None:
                site.number = number
                expression = arch.operand_symbolic_expression(
                    block, inst, arch.memory_operand(inst), displacement)
                if isinstance(expression, gtirb.SymAddrConst) and not expression.attributes:
                    site.displacement_expression = expression
                if previous == number - 1:
                    gens.extend((*gen, len(sites)) for gen in pending)
                sites.append(site)
            pending = []
            previous = number
    return sites, gens


def _anchor_points(module, points):
    """Split blocks so that each (block, displacement) starts or ends one.

    Descending splits keep the remaining displacements relative to the
    original block (teapot.debug_lines does the same); split_block also keeps
    the CFG, functions and offset-keyed aux data.  Returns {point: symbol}.
    """
    info = module.aux_data.setdefault("elfSymbolInfo", gtirb.AuxData(
        {}, "mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>"))
    symbols = {}
    with make_modify_cache(module, Function.build_functions(module)) as cache:
        for block in sorted(points, key=lambda b: (b.offset, b.uuid.int)):
            for displacement in sorted(points[block], reverse=True):
                if displacement in (0, block.size):
                    target, at_end = block, displacement == block.size
                else:
                    _, target, _ = split_block(cache, block, displacement)
                    at_end = False
                name = f".L__teapot_fc_{len(symbols)}"
                symbol = gtirb.Symbol(name=name, payload=target, at_end=at_end, module=module,
                                      uuid=uuid.uuid5(module.uuid, name))
                info.data[symbol] = (0, "NOTYPE", "LOCAL", "DEFAULT", 0)
                symbols[(block, displacement)] = symbol
    return symbols


def add_fault_continue_table(module, section, decoder, arch, abi, *, secret_indirect=False, slots=None):
    """Build the section and return (table symbol, sites, gens), or None if no sites.

    slots ({input number: scratchpad offset}, from the transient DIFT replay) gives each site the
    slot of its captured address: a dropped store's label is dropped too, and a continued load's
    replay reads memory label 0. A load without a slot has no replay (Teapot follows no labels in this
    function); the runtime gives it its label at once."""
    sites, gens = collect_sites(module, section, decoder, arch, abi)
    for site in sites:
        site.slot = (slots or {}).get(site.number, 0)
    unmark_inputs(module)
    if not sites:
        return None

    points = {}
    for site in sites:
        points.setdefault(site.block, set()).update((site.access_offset, site.after_offset))
    for block, displacement, size, _, _ in gens:
        points.setdefault(block, set()).update((displacement, displacement + size))
    anchors = _anchor_points(module, points)

    contents = bytearray(struct.pack("<IHHIIII", MAGIC, VERSION, HEADER_SIZE, SITE_ENTRY_SIZE,
                                     len(sites), GEN_ENTRY_SIZE, len(gens)))
    contents += bytes(HEADER_SIZE - len(contents))
    contents += bytes(SITE_ENTRY_SIZE * len(sites) + GEN_ENTRY_SIZE * len(gens))
    struct.pack_into("<I", contents, 24, TABLE_FLAG_SECRET_INDIRECT if secret_indirect else 0)

    gtirb_section = gtirb.Section(name=SECTION, module=module,
        flags={gtirb.Section.Flag.Readable, gtirb.Section.Flag.Loaded,
               gtirb.Section.Flag.Initialized})
    set_elf_section_properties(gtirb_section, SHT_PROGBITS, SHF_ALLOC)
    ends = [interval.address + interval.size for interval in module.byte_intervals
            if interval.address is not None]
    interval = gtirb.ByteInterval(section=gtirb_section, address=(max(ends, default=0) + 15) & ~15,
                                  contents=bytes(contents), size=len(contents))
    block = gtirb.DataBlock(offset=0, size=len(contents), byte_interval=interval)
    table = gtirb.Symbol(name=TABLE_SYMBOL, payload=block, module=module,
                         uuid=uuid.uuid5(module.uuid, TABLE_SYMBOL))
    module.aux_data["elfSymbolInfo"].data[table] = (0, "NOTYPE", "LOCAL", "DEFAULT", 0)
    sizes = module.aux_data.setdefault(
        "symbolicExpressionSizes", gtirb.AuxData({}, "mapping<Offset,uint64_t>"))
    align = module.aux_data.setdefault("alignment", gtirb.AuxData({}, "mapping<UUID,uint64_t>"))
    align.data[block] = 16

    def field(offset, target):
        # value = target - (table + offset); the table block is the anchor.
        interval.symbolic_expressions[offset] = gtirb.SymAddrAddr(1, -offset, target, table)
        sizes.data[gtirb.Offset(interval, offset)] = 4

    for index, site in enumerate(sites):
        begin = HEADER_SIZE + index * SITE_ENTRY_SIZE
        field(begin, anchors[(site.block, site.access_offset)])
        field(begin + 4, anchors[(site.block, site.after_offset)])
        flags = 0
        if site.checked:
            flags |= CHECKED
        if site.writeback or (site.index != 0xff and not site.scale):
            flags |= WRITEBACK
        if site.dest0_vector:
            flags |= DEST0_VECTOR
        if site.dest1_vector:
            flags |= DEST1_VECTOR
        if site.addr0 != 0xff:
            flags |= ADDR0
        if site.addr1 != 0xff:
            flags |= ADDR1
        flags |= site.extend
        SITE_FIELDS.pack_into(contents, begin + 8, site.displacement, site.kind, flags,
                              site.base, site.index, site.scale, site.addr0, site.addr1,
                              site.dest0, site.dest1, site.size, site.writeback)
        struct.pack_into("<IBB", contents, begin + 24, site.slot, site.part, site.extra)
        if site.displacement_expression is not None:
            expression = site.displacement_expression
            interval.symbolic_expressions[begin + 8] = gtirb.SymAddrConst(expression.offset, expression.symbol)
            sizes.data[gtirb.Offset(interval, begin + 8)] = 4
    gen_start = HEADER_SIZE + len(sites) * SITE_ENTRY_SIZE
    for index, (gen_block, displacement, size, (action, dest, width, source), owner) in enumerate(gens):
        begin = gen_start + index * GEN_ENTRY_SIZE
        field(begin, anchors[(gen_block, displacement)])
        field(begin + 4, anchors[(gen_block, displacement + size)])
        struct.pack_into("<IBBBB", contents, begin + 8, owner, action, dest, width, source)
    interval.contents = bytes(contents)
    return table, len(sites), len(gens)

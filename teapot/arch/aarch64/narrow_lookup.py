"""Recover the operands and extent of an original AArch64 narrow switch."""
from dataclasses import dataclass
from functools import lru_cache

from capstone import CS_GRP_CALL, CS_GRP_INT, CS_GRP_IRET, CS_GRP_JUMP, CS_GRP_RET
import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder

from teapot.arch.aarch64.control_flow import AARCH64_CALL_MNEMONICS
from teapot.arch.aarch64.operands import aarch64_register_number
from teapot.utils.misc import symbol_address


_TRANSFERS = {CS_GRP_CALL, CS_GRP_INT, CS_GRP_IRET, CS_GRP_JUMP, CS_GRP_RET}


@dataclass
class Lookup:
    dispatch: gtirb.CodeBlock
    load: int
    base: gtirb.Symbol
    width: int
    signed: bool
    count: int | None
    table: int | None
    load_offset: int
    adr_offset: int
    add_offset: int
    base_reg: int
    target_reg: int
    other_base_reads: bool


def _word(inst):
    return int.from_bytes(inst.bytes, 'little')


def _definition(instructions, end, register):
    for i in range(end - 1, -1, -1):
        inst = instructions[i]
        if inst.mnemonic in ('bl', 'blr'):
            return None
        if any(aarch64_register_number(inst.reg_name(r)) == register
               for r in inst.regs_access()[1]):
            return i
    return None


def _conditional_parent(block, members, decoded):
    """Match the two lifted conditional edges against both addresses in the word."""
    incoming = tuple(block.incoming_edges)
    if len(incoming) != 1 or incoming[0].source not in members:
        return None
    parent = incoming[0].source
    body = decoded(parent)
    if (not body or len(body) * 4 != parent.size or
            any(_TRANSFERS.intersection(i.groups) for i in body[:-1])):
        return None
    branch = body[-1]
    if not (branch.mnemonic.startswith('b.') or branch.mnemonic in ('cbz', 'cbnz', 'tbz', 'tbnz')):
        return None
    taken, fall = branch.operands[-1].imm, branch.address + 4
    if taken == fall:
        return None
    edges = tuple(parent.outgoing_edges)
    if len(edges) != 2 or any(not e.label or not e.label.conditional or not e.label.direct
                              or not isinstance(e.target, gtirb.CodeBlock) for e in edges):
        return None
    if {(e.label.type, e.target.address) for e in edges} != {
            (gtirb.Edge.Type.Branch, taken), (gtirb.Edge.Type.Fallthrough, fall)}:
        return None
    return parent


def _guarded_index(widening, module, block, index, load_word, decoded):
    """Compare the guarded value and effective index, including their high bits."""
    context = widening._function(module, block)
    extension = (load_word >> 13) & 7
    if not context or block in context[1] or extension not in (2, 3, 6, 7):
        return None
    guard = _conditional_parent(block, context[0], decoded)
    if guard is None:
        return None
    body = decoded(guard)
    branch = body[-1]
    fallthrough = block.address == branch.address + 4
    if branch.mnemonic != ('b.hi' if fallthrough else 'b.ls'):
        return None
    # A flag-preserving conditional can split the CMP or W definition from
    # this guard. Only a unique, byte-verified predecessor can supply it.
    prefix = None if guard in context[1] else _conditional_parent(guard, context[0], decoded)
    setup = decoded(block)[:index]
    if any(_TRANSFERS.intersection(i.groups) for i in setup):
        return None
    prefix_body = decoded(prefix) if prefix else ()
    history = prefix_body + body + setup
    values = {}
    epoch = flags = bound = None

    def low_bits(register, bits):
        origin, source, width = values.get(register, (epoch, register, 64))
        return origin, source, min(bits, width)

    for inst in history:
        word = _word(inst)
        if inst.address == branch.address:
            bound = flags
            continue
        if word & 0xffc0001f == 0x7100001f and (word >> 5) & 31 != 31:
            flags = low_bits((word >> 5) & 31, 32), ((word >> 10) & 4095) + 1
            continue
        if (inst.mnemonic not in ('adr', 'adrp', 'add', 'sub', 'mov', 'and', 'ldr', 'ldrb',
                                  'ldrh', 'ldur', 'str', 'stp', 'csel', 'nop') and
                not (prefix_body and inst.address == prefix_body[-1].address)):
            # In particular, never carry a comparison or a GPR across a call
            # or across an instruction with unknown flag/register effects.
            epoch, flags = inst.address, None
            values.clear()
            continue
        if inst.update_flags or any(inst.reg_name(r) == 'nzcv' for r in inst.regs_access()[1]):
            flags = None
        copy = None
        bits = 64 if word >> 31 else 32
        if word & 0x7fe0ffe0 == 0x2a0003e0:
            copy = low_bits((word >> 16) & 31, bits)
        elif word & 0x7f800000 == 0x12000000 and inst.mnemonic == 'and':
            mask = inst.operands[-1].imm & ((1 << bits) - 1)
            if mask and not mask & (mask + 1):
                copy = low_bits((word >> 5) & 31, mask.bit_length())
        written = {inst.reg_name(r) for r in inst.regs_access()[1]}
        for name in written:
            number = aarch64_register_number(name)
            if number is not None:
                if name.startswith('w') and any(aarch64_register_number(other) == number and other != name
                                                for other in written):
                    return None
                values[number] = (copy if copy is not None and number == word & 31 else
                                  (inst.address, number, 32 if name.startswith('w') else 64))
    effective = low_bits((load_word >> 16) & 31, 32 if extension in (2, 6) else 64)
    return bound[1] if bound and bound[0] == effective else None


def _byte_predecessors(members, entries, dispatch, decoded, targets):
    """Overapproximate original arrivals, including a return from every direct BL.

    Require a contiguous decoded function with exactly this computed jump.
    Its candidate fields supply every computed destination. All other local
    successors come from instruction bytes, independent of no-return pruning.
    """
    if not entries or any(b.address is None for b in members if b.size):
        return None
    ordered = sorted((b for b in members if b.size), key=lambda b: b.address)
    starts = {b.address: b for b in ordered}
    if (not ordered or not targets or not targets <= members or
            any(a.address + a.size != b.address for a, b in zip(ordered, ordered[1:]))):
        return None
    limit = ordered[-1].address + ordered[-1].size
    parents = {b: set() for b in ordered}
    for block in ordered:
        body = decoded(block)
        if not body or len(body) * 4 != block.size or any(_TRANSFERS.intersection(i.groups) for i in body[:-1]):
            return None
        last = body[-1]
        pc = last.address + 4
        if block is dispatch:
            for target in targets:
                parents[target].add(dispatch)
            continue
        if _word(last) == 0xd65f03c0:  # RET X30
            continue
        if last.mnemonic == 'bl':
            dest = last.operands[-1].imm
            if (ordered[0].address <= dest < limit and starts.get(dest) not in entries) or not any(
                    e.label and e.label.type == gtirb.Edge.Type.Call and e.label.direct and
                    getattr(e.target, 'address', None) == dest for e in block.outgoing_edges):
                return None
            successors = (pc,)
        elif last.mnemonic == 'b':
            successors = (last.operands[-1].imm,)
        elif last.mnemonic.startswith('b.') or last.mnemonic in ('cbz', 'cbnz', 'tbz', 'tbnz'):
            successors = (pc, last.operands[-1].imm)
        elif _TRANSFERS.intersection(last.groups):
            return None
        else:
            successors = (pc,)
        for dest in successors:
            if ordered[0].address <= dest < limit:
                if dest not in starts:
                    return None
                parents[starts[dest]].add(block)
    # A newly discovered edge into the dispatch or its guard could bypass
    # the separate comparison proof. Preserve the inputs that proof checked.
    for block in {dispatch, *(e.source for e in dispatch.incoming_edges)}:
        if block not in parents or parents[block].difference(e.source for e in block.incoming_edges):
            return None
    return parents


def _original_address(widening, module, dispatch, index, reg, decoded, extra_targets, *, from_bytes=False):
    """Trace original register copies and page/low pairs through in-function loops.

    A candidate switch extent may close missing backedges. Treat its complete
    decoded successor set as possible, then require the table address on *all*
    incoming paths under that hypothesis, including the first entry. A closed
    cycle without an initializing definition supplies no address.
    """
    context = widening._function(module, dispatch)
    if context is None:
        return None
    members, entries = context
    physical = _byte_predecessors(members, entries, dispatch, decoded, extra_targets) if from_bytes else None
    if from_bytes and physical is None:
        return None
    if from_bytes:
        entries = entries.union(b for group in module.aux_data['functionEntries'].data.values()
                                for b in group if b in members)
        info = module.aux_data.get('elfSymbolInfo')
        if info:
            starts = {b.address: b for b in members if b.size}
            for member in members:
                for symbol in member.references:
                    binding = info.data.get(symbol)
                    if binding and binding[2] in ('GLOBAL', 'WEAK') and symbol_address(symbol) in starts:
                        entries.add(starts[symbol_address(symbol)])
    pending = [(dispatch, index, reg, None)]
    seen, results = set(), set()
    while pending:
        state = pending.pop()
        if state in seen:
            continue
        seen.add(state)
        block, stop, register, low_address = state
        instructions = decoded(block)
        if sum(i.size for i in instructions) != block.size:
            return None
        for pos in range(stop - 1, -1, -1):
            inst = instructions[pos]
            if inst.mnemonic in AARCH64_CALL_MNEMONICS:
                if register not in range(19, 29):
                    return None
                continue
            if not any(aarch64_register_number(inst.reg_name(r)) == register
                       for r in inst.regs_access()[1]):
                continue
            word = _word(inst)
            value = widening._address(widening._expression(inst, block))
            if word & 0xffe0ffe0 == 0xaa0003e0 and word & 31 == register:
                pending.append((block, pos, (word >> 16) & 31, low_address))
            elif (low_address is None and value is not None and
                  word & 0xffc00000 == 0x91000000 and word & 31 == register):
                if from_bytes and ((word >> 10) & 4095) != value & 4095:
                    return None
                pending.append((block, pos, (word >> 5) & 31, value))
            elif inst.mnemonic == 'adrp' and value is not None and low_address is not None:
                if (value >> 12 != low_address >> 12 or
                        (from_bytes and inst.operands[-1].imm >> 12 != value >> 12)):
                    return None
                results.add(low_address)
            elif low_address is None and inst.mnemonic == 'adr' and value is not None:
                if from_bytes and inst.operands[-1].imm != value:
                    return None
                results.add(value)
            else:
                return None
            break
        else:
            if block in entries:
                return None
            parents = {dispatch} if block in extra_targets else set()
            if physical is not None:
                if not tuple(block.incoming_edges) and any(block.references):
                    return None
                parents.update(physical.get(block, ()))
            returns = False
            call_continuation = False
            for edge in block.incoming_edges:
                if edge.label and edge.label.type == gtirb.Edge.Type.Return:
                    returns = True
                    continue
                if (edge.label is None or edge.label.type not in
                        (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough)
                        or edge.source not in members):
                    return None
                parents.add(edge.source)
                if (edge.label.type == gtirb.Edge.Type.Fallthrough and
                        edge.source.address + edge.source.size == block.address and
                        decoded(edge.source) and decoded(edge.source)[-1].mnemonic in AARCH64_CALL_MNEMONICS):
                    call_continuation = True
            if returns and not call_continuation:
                return None
            if not parents:
                return None
            pending.extend((parent, len(decoded(parent)), register, low_address) for parent in parents)
    return next(iter(results)) if len(results) == 1 else None


def original_lookups(module, widening):
    decoder = GtirbInstructionDecoder(module.isa)

    @lru_cache(maxsize=4096)
    def decoded(block):
        return tuple(decoder.get_instructions(block)) if block.size else ()

    symbolic_tables = widening._tables(module)
    for block in module.code_blocks:
        if block.size < 16 or int.from_bytes(block.contents[-4:], 'little') & 0xfffffc1f != 0xd61f0000:
            continue
        instructions = decoded(block)
        if not instructions or sum(i.size for i in instructions) != block.size:
            continue
        register = (_word(instructions[-1]) >> 5) & 31
        add = _definition(instructions, len(instructions) - 1, register)
        if add is None or instructions[add].mnemonic != 'add':
            continue
        aw = _word(instructions[add])
        base_reg, value_reg = (aw >> 5) & 31, (aw >> 16) & 31
        base = _definition(instructions, add, base_reg)
        load = _definition(instructions, add, value_reg)
        if base is None or load is None or instructions[base].mnemonic != 'adr':
            continue
        lw = _word(instructions[load])
        form = lw & 0xffe00c00
        if form not in (0x38600800, 0x78600800) or lw & 31 != value_reg:
            continue
        width = 1 if form == 0x38600800 else 2
        if width == 2 and not lw & (1 << 12):
            continue
        extension = (aw >> 13) & 7
        if aw & 0xffe0fc00 == 0x8b000800:
            signed = False
        elif (aw & 0xffe01c00 == 0x8b200800 and
              extension in ((0, 4) if width == 1 else (1, 5))):
            signed = bool(extension & 4)
        else:
            continue
        expr = widening._expression(instructions[base], block)
        if (not isinstance(expr, gtirb.SymAddrConst) or expr.offset or expr.attributes or
                not isinstance(expr.symbol.referent, gtirb.CodeBlock) or expr.symbol.at_end):
            continue
        count = widening._index_bound(block, load, lw, decoded, allow_stack_reload=True, island_guards=True)
        if count is None:
            count = _guarded_index(widening, module, block, load, lw, decoded)
        reaching = widening._reaching_address(
            module, block, load, (lw >> 5) & 31, decoded, spills=set(), allow_frame_record=True)
        address = reaching[0] if reaching is not None else None
        if address is None:
            register = (lw >> 5) & 31
            address = _original_address(widening, module, block, load, register, decoded, set())
            if address is None and count:
                for start, table in symbolic_tables.items():
                    if table['width'] != width or table['base'].referent is not expr.symbol.referent:
                        continue
                    interval, offset = table['interval'], table['start']
                    if offset + count * width > len(interval.contents):
                        continue
                    targets = set()
                    complete = True
                    for p in range(offset, offset + count * width, width):
                        delta = int.from_bytes(interval.contents[p:p+width], 'little', signed=signed)
                        blocks = tuple(module.code_blocks_at(symbol_address(expr.symbol) + 4 * delta))
                        targets.update(blocks)
                        complete &= len(blocks) == 1 and bool(blocks[0].size)
                    if (_original_address(widening, module, block, load, register, decoded, targets) == start or
                            (complete and _original_address(widening, module, block, load, register,
                                                            decoded, targets, from_bytes=True) == start)):
                        address = start
                        break
        yield Lookup(block, instructions[load].address, expr.symbol, width, signed, count,
                     address, instructions[load].address - block.address,
                     instructions[base].address - block.address, instructions[add].address - block.address,
                     base_reg, aw & 31, any(
                         aarch64_register_number(inst.reg_name(r)) == base_reg
                         for inst in instructions[base + 1:add] for r in inst.regs_access()[0]))

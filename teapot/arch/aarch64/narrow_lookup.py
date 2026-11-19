"""Recover the operands and extent of an original AArch64 narrow switch."""
from dataclasses import dataclass
from functools import lru_cache

import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder

from teapot.arch.aarch64.control_flow import AARCH64_CALL_MNEMONICS
from teapot.arch.aarch64.operands import aarch64_register_number
from teapot.utils.misc import symbol_address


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


def _original_address(widening, module, dispatch, index, reg, decoded, extra_targets):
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
                pending.append((block, pos, (word >> 5) & 31, value))
            elif inst.mnemonic == 'adrp' and value is not None and low_address is not None:
                if value >> 12 != low_address >> 12:
                    return None
                results.add(low_address)
            elif low_address is None and inst.mnemonic == 'adr' and value is not None:
                results.add(value)
            else:
                return None
            break
        else:
            if block in entries:
                return None
            parents = {dispatch} if block in extra_targets else set()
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
        count = widening._index_bound(block, load, lw, decoded, allow_stack_reload=True)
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
                    for p in range(offset, offset + count * width, width):
                        delta = int.from_bytes(interval.contents[p:p+width], 'little', signed=signed)
                        targets.update(module.code_blocks_at(symbol_address(expr.symbol) + 4 * delta))
                    if _original_address(widening, module, block, load, register, decoded, targets) == start:
                        address = start
                        break
        yield Lookup(block, instructions[load].address, expr.symbol, width, signed, count,
                     address, instructions[load].address - block.address,
                     instructions[base].address - block.address, instructions[add].address - block.address,
                     base_reg, aw & 31, any(
                         aarch64_register_number(inst.reg_name(r)) == base_reg
                         for inst in instructions[base + 1:add] for r in inst.regs_access()[0]))

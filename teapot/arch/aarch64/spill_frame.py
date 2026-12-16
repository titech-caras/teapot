"""Stack coordinates for original-width jump-table reloads."""
from collections import deque

import gtirb
from capstone import CS_OP_IMM, CS_OP_MEM

from teapot.arch.aarch64.operands import aarch64_register_number


def word(inst):
    return int.from_bytes(inst.bytes, 'little')


def frame_reload(encoded):
    """Return SP (31) or FP (29) for a fixed 64-bit LDR/LDUR."""
    base = (encoded >> 5) & 31
    if base in (29, 31) and (encoded & 0xffc00000 == 0xf9400000
                             or encoded & 0xffe00c00 == 0xf8400000):
        return base
    return None


def frame_record(entry, decoded):
    body = decoded(entry)
    if not body or word(body[0]) & 0xffc07fff != 0xa9807bfd or body[0].operands[-1].mem.disp >= 0:
        return None
    for inst in body[1:]:
        if word(inst) == 0x910003fd:  # MOV x29,sp
            return body[0], inst
        if inst.mnemonic not in ('adr', 'adrp', 'ldr', 'mov', 'movz', 'movn', 'movk', 'nop'):
            break
        regs = [inst.reg_name(r) for group in inst.regs_access() for r in group]
        if any(r in ('sp', 'wsp') or aarch64_register_number(r) == 29 for r in regs):
            break
    return None


def _immediate(word):
    return ((word >> 10) & 4095) << (12 if word & (1 << 22) else 0)


def _writes_sp(inst):
    return any(inst.reg_name(r) in ('sp', 'wsp') for r in inst.regs_access()[1])


def local_frame_accesses(members, decoded, sp_offset):
    """Recognize fixed memory operands through a register holding SP plus a constant."""
    accesses = {}
    for block in members:
        aliases = {}
        for inst in decoded(block):
            operands = inst.operands
            if operands and operands[-1].type == CS_OP_MEM:
                base = aarch64_register_number(inst.reg_name(operands[-1].mem.base))
                if base in aliases:
                    accesses[inst.address] = aliases[base]
            encoded = word(inst)
            value = None
            form = encoded & 0xff800000
            if form in (0x91000000, 0xd1000000):  # ADD/SUB Xd,Xn|SP,#imm
                source = (encoded >> 5) & 31
                origin = sp_offset(inst) if source == 31 else aliases.get(source)
                if origin is not None:
                    delta = _immediate(encoded)
                    value = origin + (delta if form == 0x91000000 else -delta)
            elif encoded & 0xffe0ffe0 == 0xaa0003e0:  # MOV Xd,Xn
                value = aliases.get((encoded >> 16) & 31)
            for r in inst.regs_access()[1]:
                aliases.pop(aarch64_register_number(inst.reg_name(r)), None)
            if _writes_sp(inst) or inst.mnemonic in ('bl', 'blr'):
                aliases.clear()
            if value is not None and encoded & 31 != 31:
                aliases[encoded & 31] = value
    return accesses


def fixed_sp_offsets(members, entry, record, decoded):
    """Normalize the prologue and return loads to the fixed body SP.

    One entry allocates the locals before any transfer. Every other SP
    change must be in a matching, straight-line return sequence.
    """
    push, setup = record
    body = decoded(entry)
    allocations = [i for i in body if word(i) & 0xff8003ff == 0xd10003ff]
    if len(allocations) != 1 or allocations[0].address <= setup.address:
        return {}
    alloc, = allocations
    extent = _immediate(word(alloc))
    pop = 0xa8c07bfd | ((-push.operands[-1].mem.disp // 8) << 15)
    offsets = {i.address: extent for i in body if push.address < i.address < alloc.address}
    pops = set()
    for block in members:
        instructions = decoded(block)
        for index, inst in enumerate(instructions):
            if inst.address in (push.address, alloc.address) or not _writes_sp(inst):
                continue
            if inst.address in pops:
                continue
            tail = instructions[index+1:]
            if (word(inst) != (word(alloc) ^ 0x40000000) or len(tail) < 2
                    or word(tail[-2]) != pop or word(tail[-1]) != 0xd65f03c0
                    or any(i.mnemonic not in ('mov','ldr','ldp','nop') or _writes_sp(i) for i in tail[:-2])):
                return {}
            offsets.update((i.address, extent) for i in tail)
            pops.add(tail[-2].address)
    return offsets


def _after_sp(inst, before):
    if not _writes_sp(inst):
        return before
    encoded = word(inst)
    if encoded == 0x910003bf:  # MOV sp,x29
        return 0
    form = encoded & 0xff8003ff
    if before is not None and form in (0x910003ff, 0xd10003ff):
        delta = _immediate(encoded)
        return before + (delta if form == 0x910003ff else -delta)
    if before is not None and inst.writeback:
        ops = inst.operands
        for index, op in enumerate(ops):
            if op.type == CS_OP_MEM and inst.reg_name(op.mem.base) == 'sp' and not op.mem.index:
                if index+1 == len(ops):
                    return before + op.mem.disp
                if ops[index+1].type == CS_OP_IMM:
                    return before + ops[index+1].imm
    return None


def sp_from_fp(members, entry, record, decoded):
    """SP minus the established FP at each instruction; disagreement is unknown."""
    incoming = {entry: -record[0].operands[-1].mem.disp}
    for block in members - {entry}:
        incoming_external = [e for e in block.incoming_edges if e.source not in members]
        if any(not e.label or e.label.type != gtirb.Edge.Type.Return for e in incoming_external):
            incoming[block] = None
        elif incoming_external and not any(
                e.source in members and e.label and e.label.type == gtirb.Edge.Type.Fallthrough and
                e.source.address + e.source.size == block.address and decoded(e.source) and
                decoded(e.source)[-1].mnemonic in ('bl', 'blr') for e in block.incoming_edges):
            incoming[block] = None
    pending = deque(incoming)
    while pending:
        block = pending.popleft()
        depth = incoming[block]
        for inst in decoded(block):
            depth = _after_sp(inst, depth)
        for edge in block.outgoing_edges:
            target = edge.target
            if (target not in members or not edge.label or edge.label.type not in
                    (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough)):
                continue
            if target not in incoming:
                incoming[target] = depth
            elif incoming[target] is None or incoming[target] == depth:
                continue
            else:
                incoming[target] = None
            pending.append(target)
    positions = {}
    for block, depth in incoming.items():
        for inst in decoded(block):
            positions[inst.address] = depth
            depth = _after_sp(inst, depth)
    return positions

"""Verify the direct writer before using an explicitly authorized SPEC spill assumption."""
from dataclasses import dataclass
from functools import lru_cache
import json
from pathlib import Path

import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder

from teapot.arch.aarch64.control_flow import AARCH64_CALL_MNEMONICS
from teapot.arch.aarch64.operands import (
    AArch64OperandMixin, aarch64_access_displacement, aarch64_data_memory_operands,
    aarch64_register_alias, aarch64_register_number,
)
from teapot.arch.aarch64.spill_frame import frame_record, frame_reload, sp_from_fp, word


OPTION = '--spec-assume-untouched-table-spill'
RECEIPT = 'spec-table-spill-assumptions.json'


@dataclass(frozen=True)
class SpillSite:
    lookup: int
    store: int
    table: int


def warn_used_table(row):
    uses = ', '.join(f'lookup {u["lookup"]}, reaching store {u["store"]}' for u in row['uses'])
    print(f'[teapot] WARNING: {OPTION} assumed table {row["table"]} ({uses}): '
          'escaped frame pointers leave the spilled address untouched', flush=True)


@dataclass(frozen=True)
class SpecTableSpills:
    input_sha256: str
    lift_sha256: str
    sites: tuple[SpillSite, ...]
    receipt: Path

    def publish(self, used):
        groups = {}
        for site, reload_pc, slot in sorted(used, key=lambda use: use[0].lookup):
            groups.setdefault(site.table, []).append(dict(lookup=hex(site.lookup), store=hex(site.store),
                                                          reload=hex(reload_pc), fp_offset=slot))
        tables = [dict(table=hex(address), uses=uses) for address, uses in sorted(groups.items())]
        record = dict(schema=1, option=OPTION, input_sha256=self.input_sha256,
                      lift_sha256=self.lift_sha256, listed_lookups=[hex(s.lookup) for s in self.sites],
                      assumption='Escaped frame pointers do not overwrite the spilled table address.',
                      tables=tables)
        # The component driver owns this private build directory until publication.
        pending = self.receipt.with_suffix('.tmp')
        pending.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n')
        pending.replace(self.receipt)
        for row in tables:
            warn_used_table(row)


def _parents(block, members, entries, decoded):
    if block in entries:
        raise ValueError('a path reaches function entry without initializing the spill')
    parents = set()
    returned = continuation = False
    for edge in block.incoming_edges:
        if edge.label and edge.label.type == gtirb.Edge.Type.Return:
            returned = True
            continue
        if (edge.source not in members or not edge.label or
                edge.label.type not in (gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough)):
            raise ValueError('unproved predecessor of the spilled table reload')
        parents.add(edge.source)
        if (edge.label.type == gtirb.Edge.Type.Fallthrough and
                edge.source.address + edge.source.size == block.address and decoded(edge.source) and
                decoded(edge.source)[-1].mnemonic in AARCH64_CALL_MNEMONICS):
            continuation = True
    if returned and not continuation:
        raise ValueError('return edge without a proved call continuation')
    return parents


def _writes_slot(inst, slot, depths):
    for op in aarch64_data_memory_operands(inst):
        base = inst.reg_name(op.mem.base)
        if base != 'sp' and aarch64_register_number(base) != 29:
            continue  # Disjointness of writes through escaped pointers is the explicit assumption.
        if not AArch64OperandMixin.mem_operand_is_write(inst, op):
            continue
        if (op.mem.index or inst.mnemonic not in ('str', 'strb', 'strh', 'stur', 'sturb', 'sturh', 'stp', 'stnp')
                or inst.writeback):
            raise ValueError('unresolved direct frame store on a path to the reload')
        offset = aarch64_access_displacement(inst, op)
        first = aarch64_register_alias(inst.reg_name(inst.operands[0].reg))
        size = {'x': 8, 'w': 4, 'q': 16, 'd': 8, 's': 4, 'h': 2, 'b': 1}.get(first[:1])
        if size is None:
            raise ValueError('unknown width of direct frame store')
        if inst.mnemonic.endswith('b'):
            size = 1
        elif inst.mnemonic.endswith('h'):
            size = 2
        elif inst.mnemonic in ('stp', 'stnp'):
            size *= 2
        if base == 'sp':
            depth = depths.get(inst.address)
            if depth is None:
                # AAPCS64 aligns SP at every SP-based memory access. FP captured
                # an aligned SP. Different byte lanes modulo 16 cannot overlap,
                # even across a variable allocation.
                lanes = {(offset + i) % 16 for i in range(size)}
                if lanes.isdisjoint((slot + i) % 16 for i in range(8)):
                    continue
                raise ValueError('direct SP store may overlap the FP spill at an unknown stack depth')
            offset += depth
        if offset < slot + 8 and slot < offset + size:
            return True
    return False


def verify_spill(module, widening, lookup, table, site):
    """Trace all paths, including dispatch edges to the middle of an original block."""
    context = widening._function(module, lookup.dispatch)
    if context is None or len(context[1]) != 1:
        raise ValueError('spilled table lookup has no unique function entry')
    members, entries = context
    entry, = entries
    decoder = GtirbInstructionDecoder(module.isa)

    @lru_cache(maxsize=None)
    def decoded(block):
        return tuple(decoder.get_instructions(block)) if block.size else ()

    record = frame_record(entry, decoded)
    if record is None or record[0].operands[-1].mem.disp % 16:
        raise ValueError('spilled table has no aligned FP frame record')
    push, setup = record
    pop = 0xa8c07bfd | ((-push.operands[-1].mem.disp // 8) << 15)
    for member in members:
        body = decoded(member)
        if (member.section is not lookup.dispatch.section or sum(i.size for i in body) != member.size or
                any(i.mnemonic in ('br', 'braa', 'brab', 'braaz', 'brabz') and
                    i.address != lookup.dispatch.address + lookup.dispatch.size - 4 for i in body)):
            raise ValueError('incomplete function or another unresolved register branch')
        if member not in entries:
            _parents(member, members, entries, decoded)
        for ix, inst in enumerate(body):
            if inst.address == setup.address:
                continue
            if any(aarch64_register_number(inst.reg_name(r)) == 29 for r in inst.regs_access()[1]):
                if ix != len(body) - 2 or word(inst) != pop or word(body[-1]) != 0xd65f03c0:
                    raise ValueError('unmodeled change to the established frame pointer')
    body = decoded(lookup.dispatch)
    load_index = lookup.load_offset // 4
    base = (word(body[load_index]) >> 5) & 31
    # Only a fixed FP reload that actually defines this indexed load's base qualifies.
    for pos in range(load_index - 1, -1, -1):
        reload = body[pos]
        if reload.mnemonic in AARCH64_CALL_MNEMONICS:
            raise ValueError('call between the spilled table reload and the indexed load')
        if any(aarch64_register_number(reload.reg_name(r)) == base for r in reload.regs_access()[1]):
            break
    else:
        raise ValueError('missing local FP reload of the indexed table base')
    if frame_reload(word(reload)) != 29 or word(reload) & 31 != base:
        raise ValueError('indexed table base was not reloaded from a fixed FP slot')
    slot = reload.operands[-1].mem.disp
    if slot + 8 > 0:
        raise ValueError('assumed table spill is not a local below the frame record')

    targets = set()
    guards = {edge.source for edge in lookup.dispatch.incoming_edges}
    for target in table.targets:
        block = target if isinstance(target, gtirb.CodeBlock) else target.owner
        if block not in members or widening._function(module, block) != context:
            raise ValueError('a case target lacks unique intrafunction ownership')
        if block is lookup.dispatch or (block in guards and target.address != block.address):
            raise ValueError('a recovered case can bypass the lookup guard')
        targets.add((block, (target.address - block.address) // 4))
    depths = sp_from_fp(members, entry, record, decoded)
    pending = [(lookup.dispatch, pos)]
    seen, stores = set(), set()
    while pending:
        block, end = state = pending.pop()
        if state in seen:
            continue
        seen.add(state)
        if state in targets:
            pending.append((lookup.dispatch, len(body)))
        if end == 0:
            parents = _parents(block, members, entries, decoded)
            if not parents and state not in targets:
                raise ValueError('open path without a reaching spill store')
            pending.extend((parent, len(decoded(parent))) for parent in parents)
            continue
        inst = decoded(block)[end - 1]
        if any(aarch64_register_number(inst.reg_name(r)) == 29 for r in inst.regs_access()[1]):
            raise ValueError('frame pointer changes before the reaching spill store')
        if _writes_slot(inst, slot, depths):
            stores.add((block, end - 1))
        else:
            pending.append((block, end - 1))
    if len(stores) != 1:
        raise ValueError('the table reload does not have one direct reaching store')
    owner, index = stores.pop()
    store = decoded(owner)[index]
    encoded = word(store)
    if (store.address != site.store or (encoded >> 5) & 31 != 29 or encoded & 31 == 31 or
            not (encoded & 0xffc00000 == 0xf9000000 or encoded & 0xffe00c00 == 0xf8000000) or
            store.operands[-1].mem.disp != slot):
        raise ValueError('the direct reaching store is not the listed full-width initializer')
    source = widening._reaching_address(module, owner, index, encoded & 31, decoded)
    if source is None or source[0] != site.table:
        raise ValueError('the reaching store does not materialize the listed table address')
    # The ordinary address proof uses the original CFG. Require its complete
    # initializer in this block and disallow new incoming case edges mid-sequence.
    offsets = [off - owner.offset for interval, off in source[1] if interval is owner.byte_interval
               and owner.offset <= off < owner.offset + 4 * index]
    if (not offsets or len(offsets) != len(source[1]) or
            any(block is owner and min(offsets) < 4 * at <= 4 * index for block, at in targets)):
        raise ValueError('the table address is not initialized on every recovered case path')
    return site, reload.address, slot

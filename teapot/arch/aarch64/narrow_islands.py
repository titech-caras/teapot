"""Keep the original load width and dispatch through compact, marked branch islands."""
from collections import defaultdict
from dataclasses import dataclass, replace

import gtirb
from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_functions import Function
from gtirb_rewriting import Pass, Patch, patch_constraints
from gtirb_rewriting._modify import make_modify_cache, split_block
from gtirb_rewriting._modify.edit import edit_byte_interval

from teapot.arch.aarch64.narrow_lookup import original_lookups
from teapot.arch.aarch64.narrow_table_audit import add_narrow_table_audit
from teapot.arch.aarch64.spec_table_spills import verify_spill
from teapot.utils.misc import symbol_address


@dataclass
class Table:
    start: int
    owner: gtirb.DataBlock
    displacement: int
    width: int
    base: gtirb.Symbol
    targets: tuple
    original_bytes: bytes
    spill_use: tuple | None = None


@dataclass(frozen=True)
class _Interior:
    owner: gtirb.CodeBlock
    address: int


class NarrowTableIslands(Pass):
    def __init__(self, markers, *, spec_spills=None):
        self.markers = tuple(markers)
        self.spec_spills = spec_spills
        self.insertions = []
        self.groups = []
        self.raw_count = 0

    def snapshot(self, module, widening):
        snapshots = []
        requested = {s.lookup: s for s in self.spec_spills.sites} if self.spec_spills else {}
        for lookup in original_lookups(module, widening):
            site = requested.pop(lookup.load, None)
            try:
                if site and lookup.table is None:
                    # The listed value supplies possible successors. Accept it only if
                    # a single checked store supplies that same address on their paths.
                    candidate = replace(lookup, table=site.table)
                    table = self._original_table(module, candidate, widening)
                    table.spill_use = verify_spill(module, widening, candidate, table, site)
                    lookup = candidate
                else:
                    if site and site.table != lookup.table:
                        raise ValueError('proved table address differs from the listed SPEC table')
                    table = self._original_table(module, lookup, widening)
            except ValueError as error:
                table = str(error)
            snapshots.append((lookup, table))
        if requested:
            raise ValueError(f'listed SPEC table lookup {min(requested):#x} was not found in the lift')
        return snapshots

    @staticmethod
    def _interior(module, dispatch, destination, widening):
        owners = [b for b in module.byte_blocks_on(destination) if b.size]
        if len(owners) != 1 or not isinstance(owners[0], gtirb.CodeBlock):
            return None
        owner, = owners
        if (owner is dispatch or owner.section is not dispatch.section or
                gtirb.Section.Flag.Executable not in owner.section.flags or
                destination % 4 or owner.address % 4 or not owner.address < destination < owner.address + owner.size):
            return None
        context = widening._function(module, dispatch)
        if context is None or owner not in context[0] or widening._function(module, owner) != context:
            return None
        body = tuple(GtirbInstructionDecoder(module.isa).get_instructions(owner))
        if (len(body) * 4 != owner.size or
                any(i.size != 4 or i.address != owner.address + 4 * n for n, i in enumerate(body)) or
                any(i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP) or i.group(CS_GRP_RET) for i in body[:-1])):
            return None
        # A plain register-copy / ordinary store prefix has a self-contained
        # fallthrough. Do not cut a relocation-bearing or coupled sequence.
        cut_offset = destination - owner.address
        prefix = body[:cut_offset // 4]
        if any(i.mnemonic not in ('mov', 'str', 'strb', 'strh', 'stur', 'sturb', 'sturh', 'nop') for i in prefix):
            return None
        relocations = owner.byte_interval.symbolic_expressions
        if any(pos in relocations for pos in range(owner.offset, owner.offset + cut_offset + 4)):
            return None
        return _Interior(owner, destination)

    @staticmethod
    def _original_table(module, lookup, widening):
        if lookup.table is None or lookup.count is None:
            raise ValueError('unproved original table address or index bound')
        start, width = lookup.table, lookup.width
        size = width * lookup.count
        owners = list(module.data_blocks_on(start))
        if len(owners) != 1:
            raise ValueError('ambiguous table data')
        owner, = owners
        interval = owner.byte_interval
        offset = start - interval.address
        if offset + size > len(interval.contents):
            raise ValueError('table crosses initialized data')
        widths = module.aux_data['symbolicExpressionSizes'].data
        targets = []
        for i in range(lookup.count):
            pos = offset + i * width
            value = int.from_bytes(interval.contents[pos:pos+width], 'little', signed=lookup.signed)
            destination = symbol_address(lookup.base) + 4 * value
            blocks = [b for b in module.code_blocks_at(destination) if b.size]
            target = blocks[0] if len(blocks) == 1 else None
            if not blocks:
                target = NarrowTableIslands._interior(module, lookup.dispatch, destination, widening)
            if target is None:
                raise ValueError(f'entry {i} does not resolve to an original block start ({destination:#x})')
            expr = interval.symbolic_expressions.get(pos)
            if expr is not None:
                if (not isinstance(expr, gtirb.SymAddrAddr) or expr.attributes or expr.offset or
                        expr.scale != 4 or symbol_address(expr.symbol2) != symbol_address(lookup.base) or
                        widths.get(gtirb.Offset(interval,pos)) != width):
                    raise ValueError(f'entry {i} conflicts with the original relocation')
                if symbol_address(expr.symbol1) != destination:
                    # Use the existing signed lift repair only with proved provenance.
                    repaired = widening._signed_halfword_target(module, dict(
                        width=width, signed={lookup.signed}, interval=interval, dispatches={lookup.dispatch}),
                        pos, expr, {})
                    if repaired is None or symbol_address(repaired.symbol1) != destination:
                        raise ValueError(f'entry {i} conflicts with its original extension')
            targets.append(target)
        for pos, expr in interval.symbolic_expressions.items():
            if pos >= offset + size:
                continue
            n = widths.get(gtirb.Offset(interval,pos))
            if n and pos + n > offset and (pos < offset or (pos-offset) % width):
                raise ValueError('another relocation overlaps a bounded field')
        return Table(start, owner, start-owner.address, width, lookup.base, tuple(targets),
                     bytes(interval.contents[offset:offset+size]))

    @staticmethod
    def _label(module, role, key, block):
        name = f'.L__teapot_island_{role}_{key}'
        if next(module.symbols_named(name), None) is not None:
            raise ValueError('reserved narrow table island symbol already exists: ' + name)
        return gtirb.Symbol(name, payload=block, module=module)

    def _split_targets(self, module, cuts, dispatches, widening):
        if not cuts:
            return {}
        for cut, dispatch in cuts.items():
            if (cut.owner in dispatches or
                    self._interior(module, dispatch, cut.address, widening) != cut):
                raise ValueError(f'AArch64 narrow table refused: unstable interior target {cut.address:#x}')
        resolved = {}
        with make_modify_cache(module, Function.build_functions(module)) as cache:
            # Later cuts leave the original prefix in place for earlier ones.
            for cut in sorted(cuts, key=lambda c: c.address, reverse=True):
                _, tail, _ = split_block(cache, cut.owner, cut.address - cut.owner.address)
                resolved[cut] = tail
        return resolved

    def prepare(self, module, snapshots, widening):
        retained = defaultdict(list)
        dispatches = set()
        for lookup, table in snapshots:
            dispatches.add(lookup.dispatch)
            pos = lookup.dispatch.offset + lookup.load_offset
            word = int.from_bytes(lookup.dispatch.byte_interval.contents[pos:pos+4], 'little')
            if word & 0xffe00c00 == 0xb8600800:
                continue  # Widening has already replaced this indexed load.
            if isinstance(table, str):
                raise ValueError(f'AArch64 narrow table refused at lookup {lookup.load:#x}: {table}')
            retained[table.start].append((lookup, table))

        plans = []
        extents = {}
        claimed = set()
        cuts = {}
        for start, items in sorted(retained.items()):
            lookup, table = items[0]
            if any(other.targets != table.targets or other.width != table.width or
                   other.base.referent is not table.base.referent for _, other in items):
                raise ValueError(f'AArch64 narrow table refused at {start:#x}: conflicting consumers')
            signs = {item.signed for item, _ in items}
            bits = 8 * table.width
            # A physical table can have both signed and unsigned dispatches
            # only if the original bit patterns designate the same targets.
            # The check above compares every entry for every dispatch. In this
            # case zero extension realizes both original mappings and retains
            # the whole unsigned range for the new offsets.
            signed_layout = signs == {True}
            lo = -(1 << (bits - 1)) if signed_layout else 0
            hi = (1 << (bits - int(signed_layout))) - 1
            distinct = list(dict.fromkeys(table.targets))
            capacity = (hi - lo) // 3 + 1
            if len(distinct) > capacity:
                raise ValueError(f'AArch64 narrow table refused at {start:#x}: {len(distinct)} distinct '
                                 f'targets exceed marked-stub capacity {capacity}')
            # The independent arithmetic origin can fall inside a stub. No
            # control-flow symbol or fallthrough ever names this virtual origin.
            origin = max(0, 3 * (len(distinct)-1) - hi)
            interval = table.owner.byte_interval
            begin = table.owner.offset + table.displacement
            if bytes(interval.contents[begin:begin+len(table.original_bytes)]) != table.original_bytes:
                raise ValueError(f'AArch64 narrow table refused at {start:#x}: entry bytes moved ambiguously')
            end = begin + len(table.original_bytes)
            if any(begin < upper and lower < end for lower, upper in extents.get(interval, ())):
                raise ValueError(f'AArch64 narrow table refused at {start:#x}: overlapping tables')
            extents.setdefault(interval, []).append((begin, end))
            for i, target in enumerate(table.targets):
                key = interval, begin + i * table.width
                claimed.add(key)
                if isinstance(target, _Interior):
                    cuts[target] = lookup.dispatch
            plans.append((start, items, table, begin, signed_layout, origin))

        # Preflight every residual run before changing the CFG or a field.
        for run in widening._tables(module).values():
            for pos, _ in run['entries']:
                if (run['interval'],pos) not in claimed:
                    raise ValueError(f'AArch64 narrow table refused at {run["interval"].address+pos:#x}: '
                                     'no proved bounded lookup covers this field')
        resolved = self._split_targets(module, cuts, dispatches, widening)
        records, redirects, added_edges = [], [], []
        destinations = {}
        for start, items, table, begin, signed_layout, origin in plans:
            interval = table.owner.byte_interval
            private = self._label(module, 'origin', f'{start:x}', table.owner)
            redirects.extend((item, private, signed_layout) for item, _ in items)
            targets = tuple(resolved.get(t, t) for t in table.targets)
            distinct = list(dict.fromkeys(targets))
            fields = []
            for i, target in enumerate(targets):
                pos = begin+i*table.width
                key = interval,pos
                if target not in destinations:
                    destinations[target] = self._label(module, 'body', target.uuid.hex, target)
                symbol = destinations[target]
                self.raw_count += pos not in interval.symbolic_expressions
                interval.symbolic_expressions[pos] = gtirb.SymAddrAddr(4, 0, symbol, table.base)
                module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(interval,pos)] = table.width
                fields.append((key, symbol))
                records.append((interval, pos, table.width, symbol, private, signed_layout))
            self.groups.append((private, origin, [destinations[t] for t in distinct], fields))
            for item, _ in items:
                old = {e.target for e in item.dispatch.outgoing_edges if e.label and
                       e.label.type == gtirb.Edge.Type.Branch and not e.label.direct}
                added_edges.extend((item.dispatch,t) for t in distinct if t not in old)

        if not records:
            if self.spec_spills:
                self.spec_spills.publish(())
            return

        self.anchors = add_narrow_table_audit(module, records, island_markers=self.markers)
        self._add_missing_edges(module, added_edges)
        for item, private, signed_layout in redirects:
            block = item.dispatch
            if item.signed and not signed_layout:
                pos = block.offset + item.add_offset
                contents = block.byte_interval.contents
                word = int.from_bytes(contents[pos:pos+4], 'little')
                # SXTB -> UXTB or SXTH -> UXTH, keeping registers and shift.
                contents[pos:pos+4] = (word & ~(1 << 15)).to_bytes(4, 'little')
            if item.other_base_reads:
                self.insertions.append((block, item.add_offset, item.base_reg, private))
            else:
                block.byte_interval.symbolic_expressions[block.offset+item.adr_offset] = gtirb.SymAddrConst(0,private)
            if item.target_reg != item.base_reg:
                # GCC may keep the original base register live in a case. Its
                # value is independent of the private origin used by ADD.
                self.insertions.append((block, item.add_offset+4, item.base_reg, item.base))
        if self.spec_spills:
            self.spec_spills.publish([t.spill_use for items in retained.values()
                                      for _, t in items if t.spill_use is not None])
        print(f'[teapot] planned {len(self.groups)} AArch64 narrow tables, {len(claimed)} fields '
              f'({self.raw_count} recovered from original bytes)', flush=True)

    @staticmethod
    def _add_missing_edges(module, edges):
        # A newly discovered successor must not introduce a live-in that the
        # producer considered dead at BR. Missing masks already mean all-live.
        for name in ('liveRegisterSets', 'liveRegisterSetsHigh'):
            aux = module.aux_data.get(name)
            if aux is None:
                continue
            for dispatch, target in edges:
                at_branch = aux.data.get(gtirb.Offset(dispatch,dispatch.size-4),-1)
                at_target = aux.data.get(gtirb.Offset(target,0),-1)
                if at_target & ~at_branch:
                    aux.data = {}
                    print(f'[teapot] using all-live {name} after recovering switch edges',flush=True)
                    break
        for dispatch, target in edges:
            module.ir.cfg.add(gtirb.Edge(dispatch,target,gtirb.Edge.Label(gtirb.Edge.Type.Branch,direct=False)))

    def begin_module(self, module, functions, rewriting_ctx):
        for block, offset, reg, symbol in self.insertions:
            def make_patch(register, name):
                @patch_constraints()
                def patch(ctx):
                    return f'adr x{register}, {name}'
                return Patch.from_function(patch)
            rewriting_ctx.insert_at(block, offset, make_patch(reg, symbol.name))

    def emit(self, module, *, require_marked_targets=True):
        """Place a packed array before a case after all instrumentation, before branch relaxation."""
        marker = b''.join(w.to_bytes(4,'little') for w in self.markers)
        packet = marker + (0x14000000).to_bytes(4,'little')
        for private, origin, targets, fields in self.groups:
            if require_marked_targets:
                for target in targets:
                    b = target.referent
                    if b is None or bytes(b.byte_interval.contents[b.offset:b.offset+8]) != marker:
                        raise ValueError(f'AArch64 narrow table refused: original target {target.name} lacks its landing')
            body = targets[0].referent
            bi, start = body.byte_interval, body.offset
            # A real fallthrough (including a return to the instruction after
            # BL) passes through this marked skip to the original case. All old
            # labels remain on their original bodies and retain their aliases.
            edit_byte_interval(bi, start, 0, packet * (1+len(targets)))
            stubs = {}
            for i,target in enumerate([targets[0],*targets]):
                offset = start + 12*i
                block = gtirb.CodeBlock(byte_interval=bi,offset=offset,size=12)
                branch = block
                if i:
                    stubs[target] = self._label(module,'stub',f'{private.uuid.hex}_{i}',block)
                    delta = 4*origin - 12*(i-1)
                    if delta == 0:
                        private.referent = block
                    elif 0 < delta < 12:
                        # Give the arithmetic label a real instruction boundary.
                        block.size = delta
                        branch = gtirb.CodeBlock(byte_interval=bi,offset=offset+delta,size=12-delta)
                        private.referent = branch
                        module.ir.cfg.add(gtirb.Edge(block,branch,gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
                bi.symbolic_expressions[offset+8] = gtirb.SymAddrConst(0,target)
                module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(bi,offset+8)] = 4
                if isinstance(target.referent,gtirb.CodeBlock):
                    module.ir.cfg.add(gtirb.Edge(branch,target.referent,gtirb.Edge.Label(gtirb.Edge.Type.Branch)))
            for key,target in fields:
                block = self.anchors[key].referent
                block.byte_interval.symbolic_expressions[block.offset] = gtirb.SymAddrAddr(4,0,stubs[target],private)

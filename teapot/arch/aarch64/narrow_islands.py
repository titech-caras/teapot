"""Keep the original load width and dispatch through compact, marked branch islands."""
from collections import defaultdict
from dataclasses import dataclass, replace
import json
from pathlib import Path

import gtirb
from gtirb_functions import Function
from gtirb_rewriting import Pass, Patch, patch_constraints
from gtirb_rewriting._modify import make_modify_cache, split_block
from gtirb_rewriting._modify.edit import edit_byte_interval

from teapot.arch.aarch64.narrow_lookup import original_lookups
from teapot.arch.aarch64.narrow_table_audit import add_narrow_table_audit
from teapot.utils.misc import symbol_address


WAIVER_SCHEMA = 'teapot-aarch64-narrow-table-waivers'
WAIVER_VERSION = 2


def add_assumed_islands_option(parser):
    parser.add_argument('--aarch64-narrow-table-islands-assume-unproved', metavar='WAIVERS.json', type=load_waivers,
                        action='append', help='Single-layout opt-in (default off; repeatable, one manifest per ELF is '
                             'usual): assume the listed unproved narrow-table extents of the input ELFs a manifest '
                             'names by sha256. Every address is an original ELF address. '
                             'Requires islands.')


def merge_waivers(manifests):
    """One manifest from the repeated option (None without any); an ELF listed twice must have one entry."""
    if not manifests:
        return None
    components = {}
    for manifest in manifests:
        for digest, entry in manifest['components'].items():
            if components.setdefault(digest, entry) != entry:
                raise ValueError(f'two waiver entries for input {digest}')
    return dict(schema=WAIVER_SCHEMA, version=WAIVER_VERSION, components=components)


def load_waivers(path):
    """A version-2 waiver manifest: {"schema", "version", "components": {input ELF sha256: entry}}.

    An entry has "lookups" ({load: {"table", "count", "width"[, "split"]}}). The retired
    "leave_unclaimed_fields" key is rejected. Every address is an original ELF address, so a
    fresh lift of the same ELF can use it. Version-1 manifests bound to one lift are refused: convert them with
    tools/sharedlib/aarch64_waivers.py."""
    manifest = json.loads(Path(path).read_text())
    if manifest.get('schema') != WAIVER_SCHEMA or manifest.get('version') != WAIVER_VERSION:
        raise ValueError(f'{path}: not a version-{WAIVER_VERSION} {WAIVER_SCHEMA} manifest'
                         + (' (a lift-bound version-1 manifest: convert it with tools/sharedlib/aarch64_waivers.py)'
                            if 'lift_sha256' in manifest or 'components' in manifest else ''))
    components = manifest.get('components')
    if not isinstance(components, dict) or not components:
        raise ValueError(f'{path}: no components')
    for sha, entry in components.items():
        if len(sha) != 64 or set(sha) - set('0123456789abcdef'):
            raise ValueError(f'{path}: component key {sha!r} is not an input sha256')
        if set(entry) - {'lookups', 'leave_unclaimed_fields', 'provenance'} or not isinstance(entry.get('lookups'), dict):
            raise ValueError(f'{path}: entry {sha} has unknown keys or no lookups')
        for load, row in entry['lookups'].items():
            int(load, 16), int(row['table'], 16), int(row.get('split', '0'), 16)
            if set(row) - {'table', 'count', 'width', 'split'} or row['width'] not in (1, 2) or \
                    type(row['count']) is not int or row['count'] <= 0:
                raise ValueError(f'{path}: entry {sha} lookup {load} is malformed')
        unclaimed_fields_for(entry)
    return manifest


def waiver_entry(manifest, input_sha256):
    """The manifest's entry for one input ELF, or None (no manifest, or the ELF is not listed)."""
    return None if manifest is None else manifest['components'].get(input_sha256)


def unclaimed_fields_for(entry):
    """Reject the retired per-address bypass, including an empty list."""
    if entry is not None and 'leave_unclaimed_fields' in entry:
        raise ValueError('leave_unclaimed_fields is no longer supported; use --aarch64-narrow-table-guess')
    return frozenset()


class WaiverAnchors:
    """Original ELF addresses, bound to the untouched lift before any preprocessing moves code or data.

    Passes that run before the islands snapshot can delete or insert bytes (the drill's GCC libarchive lift moved
    its narrow loads by -0x1d0), so the islands pass cannot use original addresses directly. Built on the fresh
    lift, this records every code and data block's and every scaled narrow field's original address (objects keep
    their identity while their bytes move) and binds a waiver entry's addresses to blocks plus offsets. At snapshot
    time each is translated to the module's current address after checking that its bytes are unchanged."""

    def __init__(self, module, entry=None):
        from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
        self.module = module
        self.blocks = {id(b): (b, b.address) for b in module.byte_blocks if b.address is not None}
        self.fields = {id(expr): (expr, run['interval'].address + pos)
                       for run in WidenAArch64ByteJumpTablesPass._tables(module).values()
                       for pos, expr in run['entries']}
        self.lookups = {}
        self.leave_unclaimed = unclaimed_fields_for(entry)
        known = {address for _, address in self.fields.values()}
        stale = sorted(self.leave_unclaimed - known)
        if stale:
            raise ValueError('AArch64 narrow-table waiver: leave_unclaimed_fields are not scaled narrow fields of the '
                             'lift: ' + ', '.join(map(hex, stale)))
        for load, row in ((entry or {}).get('lookups') or {}).items():
            anchors = dict(load=self._bind(int(load, 16), 4, gtirb.CodeBlock),
                           table=self._bind(int(row['table'], 16), row['count'] * row['width'], gtirb.DataBlock))
            if 'split' in row:
                anchors['split'] = self._bind(int(row['split'], 16), 4, gtirb.CodeBlock)
            self.lookups[int(load, 16)] = (row, anchors)

    def _bind(self, address, size, kind):
        # The block holding the first byte; a table may span several data blocks of the lift, so its bytes are
        # read from the block's interval.
        owners = [b for b in self.module.byte_blocks_on(address)
                  if isinstance(b, kind) and b.address <= address < b.address + max(b.size, 1)]
        if len(owners) != 1:
            raise ValueError(f'AArch64 narrow-table waiver: {address:#x} is not in exactly one '
                             f'{kind.__name__} of the lift ({len(owners)})')
        block, = owners
        delta = address - block.address
        interval, start = block.byte_interval, block.offset + delta
        if start + size > len(interval.contents):
            raise ValueError(f'AArch64 narrow-table waiver: {address:#x}+{size} leaves its initialized interval')
        return block, delta, bytes(interval.contents[start:start + size])

    def _now(self, anchor, what):
        block, delta, original = anchor
        start = block.offset + delta
        if block.module is not self.module or bytes(block.byte_interval.contents[start:start + len(original)]) != original:
            raise ValueError(f'AArch64 narrow-table waiver: the {what} bytes changed before the islands snapshot')
        return block.address + delta

    def original(self, block, address):
        """The original address of `address` inside `block`, or None if the block was made after the lift."""
        known = self.blocks.get(id(block))
        return None if known is None or known[0] is not block else known[1] + address - block.address

    def candidates(self):
        """({current load: row with current addresses}, {current load: original row})."""
        now, originals = {}, {}
        for load, (row, anchors) in self.lookups.items():
            current = dict(row, table=hex(self._now(anchors['table'], f'table {row["table"]}')))
            if 'split' in anchors:
                current['split'] = hex(self._now(anchors['split'], f'split {row["split"]}'))
            at = self._now(anchors['load'], f'lookup {load:#x}')
            now[hex(at)] = current
            originals[at] = dict(original_load=hex(load), original_table=row['table'],
                                 **({'original_split': row['split']} if 'split' in row else {}))
        return now, originals


@dataclass
class Table:
    start: int
    owner: gtirb.DataBlock
    displacement: int
    width: int
    base: gtirb.Symbol
    targets: tuple
    original_bytes: bytes


class NarrowTableIslands(Pass):
    def __init__(self, markers, candidates=None, leave_unclaimed=(), *, guess=False):
        # candidates: {current load: row} (tests), or WaiverAnchors bound to the untouched lift, which also supply
        # the original addresses used in records and refusals and the leave_unclaimed_fields.
        if leave_unclaimed:
            raise ValueError('leave_unclaimed_fields is no longer supported')
        self.guess = guess
        self.guessed_fields = []
        self.guessed_lookups = []
        self._pending_guesses = {}
        self.guessed_expressions = set()
        self.markers = tuple(markers)
        self.anchors = candidates if isinstance(candidates, WaiverAnchors) else None
        self.candidates = {} if self.anchors else candidates or {}
        self.original_rows = {}
        self.leave_unclaimed = self.anchors.leave_unclaimed if self.anchors else frozenset(leave_unclaimed)
        self.left_unclaimed = []
        self.original_fields = {}
        self.waivers = {}
        self.insertions = []
        self.groups = []
        self.raw_count = 0

    def snapshot(self, module, widening):
        # Widening grows the tables it replaces, which moves the fields after them in their interval. Remember every
        # scaled field's original address (the expression objects move with their bytes) for prepare().
        if self.anchors is not None:
            self.original_fields = self.anchors.fields
            self.candidates, self.original_rows = self.anchors.candidates()
        else:
            self.original_fields = {id(expr): (expr, run['interval'].address + pos)
                                    for run in widening._tables(module).values() for pos, expr in run['entries']}
        snapshots = []
        self._pending_guesses = {}
        references = None
        if self.guess:
            from teapot.arch.aarch64.narrow_guess import referenced_addresses
            references = referenced_addresses(module)
        lookups = original_lookups(module, widening)
        # A reviewed interior target may split a block in the module iterator.
        for lookup in (list(lookups) if self.candidates or self.guess else lookups):
            try:
                table = self._original_table(module, lookup, widening)
            except ValueError as error:
                table = str(error)
                candidate = self.candidates.get(hex(lookup.load))
                if candidate is not None:
                    lookup, table = self._assume_extent(module, lookup, widening, candidate)
            if self.guess and isinstance(table, str):
                from teapot.arch.aarch64.narrow_guess import guessed_lookup
                guessed = guessed_lookup(module, lookup, widening, references)
                if guessed is not None:
                    lookup, table = guessed
                    record = dict(load=hex(lookup.load), table=hex(table.start),
                                  end=hex(table.start + len(table.targets) * table.width),
                                  count=len(table.targets), width=table.width,
                                  interpretation='ambiguous extent inferred from binary boundary')
                    self._pending_guesses[lookup.load] = record
            snapshots.append((lookup, table))
        if self.guess:
            from teapot.arch.aarch64.narrow_guess import trailing_fields
            self.guessed_expressions = trailing_fields(module, snapshots, widening, references)
        return snapshots

    def _assume_extent(self, module, lookup, widening, candidate):
        start, count = int(candidate['table'], 16), candidate['count']
        if (candidate['width'] != lookup.width or type(count) is not int or count <= 0 or
                lookup.table not in (None, start) or lookup.count not in (None, count)):
            raise ValueError(f'AArch64 candidate conflicts with lookup {lookup.load:#x}')
        waived = [name for name, value in (('table_address', lookup.table), ('index_bound', lookup.count))
                  if value is None]
        lookup = replace(lookup, table=start, count=count)
        try:
            table = self._original_table(module, lookup, widening)
        except ValueError as error:
            if 'split' not in candidate:
                raise
            dest = int(candidate['split'], 16)
            owners = [b for b in module.code_blocks_on(dest) if b.address < dest < b.address + b.size]
            if (not str(error).endswith(f'does not resolve to an original block start ({dest:#x})') or
                    len(owners) != 1 or dest % 4):
                raise
            owner, = owners
            with make_modify_cache(module, Function.build_functions(module)) as cache:
                split_block(cache, owner, dest - owner.address)
            waived.append('original_block_start')
            table = self._original_table(module, lookup, widening)
        if not waived:
            raise ValueError(f'No applicable narrow-table waiver at {lookup.load:#x}')
        record = dict(load=hex(lookup.load), table=hex(start), end=hex(start + count * lookup.width),
                      count=count, width=lookup.width, waived=waived)
        if 'original_block_start' in waived:
            record['split'] = hex(dest)
        record.update(self.original_rows.get(lookup.load, {}))
        self.waivers[lookup.load] = record
        print('[teapot] WARNING assumed AArch64 narrow table ' + json.dumps(record, sort_keys=True), flush=True)
        return lookup, table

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
            if len(blocks) != 1:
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
            targets.append(blocks[0])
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

    def prepare(self, module, snapshots, widening):
        retained = defaultdict(list)
        for lookup, table in snapshots:
            pos = lookup.dispatch.offset + lookup.load_offset
            word = int.from_bytes(lookup.dispatch.byte_interval.contents[pos:pos+4], 'little')
            if word & 0xffe00c00 == 0xb8600800:
                continue  # Widening has already replaced this indexed load.
            if isinstance(table, str):
                original = self.anchors.original(lookup.dispatch, lookup.load) if self.anchors else None
                raise ValueError(f'AArch64 narrow table refused at lookup {lookup.load:#x}'
                                 + (f' (original {original:#x})' if original not in (None, lookup.load) else '')
                                 + f': {table}')
            retained[table.start].append((lookup, table))

        records, redirects = [], []
        destinations = {}
        claimed = set()
        added_edges = []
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
            private = self._label(module, 'origin', f'{start:x}', table.owner)
            for item, _ in items:
                redirects.append((item, private, signed_layout))
            interval = table.owner.byte_interval
            begin = table.owner.offset + table.displacement
            if bytes(interval.contents[begin:begin+len(table.original_bytes)]) != table.original_bytes:
                raise ValueError(f'AArch64 narrow table refused at {start:#x}: entry bytes moved ambiguously')
            fields = []
            for i, target in enumerate(table.targets):
                pos = begin + i * table.width
                key = interval, pos
                if key in claimed:
                    raise ValueError(f'AArch64 narrow table refused at {start:#x}: overlapping tables')
                claimed.add(key)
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

        # Account for every residual scaled field, including those that had no
        # recognized consumer. A symbolic run alone does not prove an extent.
        # Fields are reported and listed by their original address; `now` is after widening.
        residual = []
        for run in widening._tables(module).values():
            for pos, expr in run['entries']:
                if (run['interval'], pos) in claimed:
                    continue
                now = run['interval'].address + pos
                kept, original = self.original_fields.get(id(expr), (None, None))
                if kept is not expr:
                    raise ValueError(f'AArch64 narrow table refused at {now:#x} (after widening): '
                                     'no original address for this residual field')
                residual.append((original, now, run['width'], expr))
        residual.sort(key=lambda row: row[0])
        self.residual_fields = [(original, now, width, hex(symbol_address(expr.symbol1)), hex(symbol_address(expr.symbol2)))
                                for original, now, width, expr in residual]
        unlisted = [address for address, _, _, expr in residual if id(expr) not in self.guessed_expressions]
        if unlisted:
            more = (f' ({len(unlisted)} unclaimed fields: ' + ', '.join(map(hex, unlisted[:32])) +
                    (', ...' if len(unlisted) > 32 else '') + ')') if len(unlisted) > 1 else ''
            raise ValueError(f'AArch64 narrow table refused at {unlisted[0]:#x}: '
                             'no proved bounded lookup covers this field' + more)
        for original, address, width, expr in residual:
            record = dict(field=hex(address), original_field=hex(original), width=width,
                          target=hex(symbol_address(expr.symbol1)), base=hex(symbol_address(expr.symbol2)),
                          interpretation='ambiguous trailing scaled field retained as lifted')
            self.guessed_fields.append(record)
            print('[teapot] WARNING guessed AArch64 narrow table ' +
                  json.dumps(record, sort_keys=True), flush=True)
        if not records:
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
        for items in retained.values():
            for item, _ in items:
                record = self._pending_guesses.get(item.load)
                if record is not None:
                    self.guessed_lookups.append(record)
                    print('[teapot] WARNING guessed AArch64 narrow table ' +
                          json.dumps(record, sort_keys=True), flush=True)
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

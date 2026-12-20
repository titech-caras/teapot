"""Opt-in recovery of LLVM AArch64 dest32 tables with unproved extents.

The default delegates directly to dest32_proven, the unchanged 7548a1c implementation.
The subclass adds only explicitly opted-in ownership checks and logged extent guesses;
its index-bound proof is inherited unchanged from production. No clamp proof is used.
"""
import json

import gtirb
from gtirb_rewriting._modify import split_block

from teapot.utils.misc import symbol_address
from . import dest32_proven as _proven
from .dest32_proven import (UnrecoverableJumpTable, _anchor_shape, _single_fallthrough_parent,
                            _word, _writes)


class _Recovery(_proven._Recovery):
    def __init__(self, module, decoder, guess_extent=False):
        super().__init__(module, decoder)
        self.guess_extent = guess_extent
        self.guessed, self._guessed_targets = {}, {}
    def case_block(self, dispatch, members, address):
        """The block of the dispatching function holding an instruction at ``address``, or None. A case the lift
        did not know as a target can sit inside a block: ``recover`` splits it there."""
        owners = [b for b in self.module.code_blocks_on(address) if b.size and b in members]
        if (len(owners) != 1 or (address - owners[0].address) % 4 or owners[0] is dispatch or
                owners[0].byte_interval is not dispatch.byte_interval):
            return None
        return owners[0]

    def recover(self, dispatch):
        if not self.guess_extent:
            return super().recover(dispatch)
        shape = self.dispatch(dispatch)
        if shape is None:
            return False
        _, _, table_reg, index_reg = shape
        anchor_inst = self.decoded(dispatch)[0]
        anchor_expression = self._expression(dispatch, anchor_inst)
        if (not isinstance(anchor_expression, gtirb.SymAddrConst) or anchor_expression.offset or
                anchor_expression.attributes or anchor_expression.symbol.referent is not dispatch or
                anchor_expression.symbol.at_end):
            self.refuse(dispatch, "the anchor ADR is not symbolized as its own block")
        anchor = anchor_expression.symbol
        table = self.table_symbol(dispatch, table_reg)
        data = table.referent
        interval = data.byte_interval
        if interval.address is None or gtirb.Section.Flag.Executable in interval.section.flags:
            self.refuse(dispatch, "the table is not in a loaded data section")
        expressions = [p for p in interval.symbolic_expressions
                       if data.offset <= p < data.offset + data.size]
        edges = list(dispatch.outgoing_edges)
        if expressions:
            # Already symbolized (a frontend that recovers this idiom): nothing to do.
            if all(isinstance(e.target, gtirb.CodeBlock) for e in edges):
                return False
            self.refuse(dispatch, "the table is partly symbolized")
        if (len(edges) != 1 or not isinstance(edges[0].target, gtirb.ProxyBlock) or
                edges[0].label.type != gtirb.Edge.Type.Branch or edges[0].label.direct):
            self.refuse(dispatch, "the BR already has resolved successors")
        try:
            count = self.index_bound(dispatch, index_reg)
        except UnrecoverableJumpTable as error:
            if not self.guess_extent:
                raise
            count = self.guessed_count(dispatch, data, symbol_address(anchor), error)
        size = 4 * count
        # Validate continuous ownership across byte intervals before changing any bytes.
        table_end = data.address + size
        pieces = sorted((b for b in data.section.byte_blocks
                         if b.size and b.address is not None and b.address < table_end
                         and b.address + b.size > data.address), key=lambda b: b.address)
        cursor, groups = data.address, []
        for block in pieces:
            if block.address < cursor:
                self.refuse(dispatch, "another object overlaps the table")
            if (block.address != cursor or not isinstance(block, gtirb.DataBlock)
                    or (block is not data and any(not s.at_end or symbol_address(s) != table_end
                                                 for s in block.references))):
                self.refuse(dispatch, "another object starts inside the table")
            if block is not data and block.address + block.size > table_end:
                self.refuse(dispatch, "another object starts inside the table")
            if any(s.at_end and symbol_address(s) < table_end for s in block.references):
                self.refuse(dispatch, "an end marker lies inside the table")
            if groups and groups[-1][0].byte_interval is block.byte_interval:
                groups[-1].append(block)
            else:
                groups.append([block])
            cursor = block.address + block.size
        if cursor < table_end:
            self.refuse(dispatch, f"the table blocks hold {cursor - data.address} bytes, fewer than {count} entries")
        segments, raw = [], bytearray()
        for group in groups:
            first, last = group[0], group[-1]
            owner = first.byte_interval
            length = min(last.address + last.size, table_end) - first.address
            if any(first.offset <= p < first.offset + length for p in owner.symbolic_expressions):
                self.refuse(dispatch, "the table is partly symbolized")
            if first.offset + length > len(owner.contents):
                self.refuse(dispatch, "the table contains uninitialized bytes")
            if (first.address - data.address) % 4 or length % 4:
                self.refuse(dispatch, "an entry crosses a byte interval boundary")
            segments.append((owner, first.offset, length))
            raw.extend(owner.contents[first.offset:first.offset + length])
        function = self.function_of.get(dispatch)
        members = self.module.aux_data["functionBlocks"].data[function] if function is not None else set()
        base = symbol_address(anchor)
        contents = bytes(raw)
        addresses, validated = [], {}
        for position in range(0, size, 4):
            address = base + int.from_bytes(contents[position:position + 4], "little", signed=True)
            owner = (self._guessed_targets[dispatch].get(address) if dispatch in self.guessed
                     else self.case_block(dispatch, members, address))
            if owner is None:
                self.refuse(dispatch, f"entry {position // 4} ({address:#x}) is not an instruction "
                                      "of the dispatching function")
            addresses.append(address)
            validated[address] = owner
        # Mutate only after every proof has passed.
        for group in groups:
            first, last = group[0], group[-1]
            first.size = last.address + last.size - first.address
            for block in group[1:]:
                for symbol in list(block.references):
                    symbol.referent = first  # only at_end symbols survived the checks above
                block.byte_interval.blocks.discard(block)
                for aux in self.module.aux_data.values():
                    if isinstance(aux.data, dict):
                        aux.data.pop(block, None)
        by_address = {}
        for address in sorted(set(addresses), reverse=True):
            owner = validated[address]
            target = owner
            if owner.address != address:
                _, target, _ = split_block(self.modify_cache(owner.section), owner, address - owner.address)
                # The decoder caches by UUID, which the shortened first half keeps.
                getattr(self.decoder, "cache", {}).pop(owner.uuid, None)
                self._decoded.clear()
                self.split += 1
            by_address[address] = target
        if self.split:
            self._index_functions()
        targets = [by_address[address] for address in addresses]
        names = {}
        for target in set(targets):
            existing = [s for s in target.references if not s.at_end and not s.name.startswith("$")]
            if existing:
                names[target] = sorted(existing, key=lambda s: s.name)[0]
            else:
                name, suffix = f".L_{target.address:x}", 0
                while any(True for _ in self.module.symbols_named(name)):
                    suffix += 1
                    name = f".L_{target.address:x}_{suffix}"
                names[target] = gtirb.Symbol(name=name, payload=target, module=self.module)
        # A split may have replaced the table object of this aux data: read it afterwards.
        widths = self.module.aux_data["symbolicExpressionSizes"].data
        for position, target in zip(range(0, size, 4), targets):
            address = data.address + position
            owner, start, length = next(seg for seg in segments
                                       if seg[0].address + seg[1] <= address < seg[0].address + seg[1] + seg[2])
            offset = address - owner.address
            if offset + 4 > start + length:
                self.refuse(dispatch, "an entry crosses a byte interval boundary")
            owner.symbolic_expressions[offset] = gtirb.SymAddrAddr(
                scale=1, offset=0, symbol1=names[target], symbol2=anchor)
            widths[gtirb.Offset(owner, offset)] = 4
        encodings = self.module.aux_data.get("encodings")
        if encodings is not None:
            encodings.data.pop(data, None)
        cfg = self.module.ir.cfg
        proxy = edges[0].target
        cfg.discard(edges[0])
        for target in sorted(set(targets), key=lambda b: b.address):
            cfg.add(gtirb.Edge(dispatch, target, gtirb.Edge.Label(
                type=gtirb.Edge.Type.Branch, conditional=False, direct=False)))
        if (not any(True for _ in proxy.incoming_edges) and not any(True for _ in proxy.outgoing_edges)
                and not any(True for _ in proxy.references)):
            self.module.proxies.discard(proxy)
        self._analyses.clear()
        self._taken = None
        self.recovered.append((dispatch, table, count))
        return True

    def guessed_count(self, dispatch, data, base, error):
        """Opt-in: the entry count of a table no bound check covers, from the binary alone.

        Contiguous intervals of a section form one address space. Every owned word must
        name a decoded instruction boundary in the dispatching function's code interval.
        Only a recovered table, nonzero-size ELF OBJECT/FUNC start, or section end
        excludes further entries.
        Gaps, local labels and non-case words are not positive boundaries. Known padding
        is never consumed. These are opt-in guesses, not proofs of an object's extent."""
        if not self.guess_extent:
            raise error
        unproved = str(error).split(": ", 1)[1].split(". The lift left")[0]
        section = data.byte_interval.section
        intervals = sorted((i for i in section.byte_intervals if i.address is not None), key=lambda i: i.address)
        blocks = sorted((b for i in intervals for b in i.blocks if b.size), key=lambda b: b.address)
        expressions = {i.address + p for i in intervals for p in i.symbolic_expressions}
        boundaries = {symbol_address(t): "another recovered table" for _, t, _ in self.recovered}
        info = self.module.aux_data.get("elfSymbolInfo")
        sized = [(symbol, symbol_address(symbol), symbol_address(symbol) + properties[0])
                 for symbol, properties in (() if info is None else info.data.items())
                 if isinstance(symbol.referent, (gtirb.DataBlock, gtirb.CodeBlock))
                 and symbol.referent.address is not None and not symbol.at_end
                 and properties[0] > 0 and properties[1] in ("OBJECT", "FUNC")]
        for symbol, start, _ in sized:
            if symbol.referent.section is section and not any(other is not symbol and begin <= data.address < end and start < end
                       for other, begin, end in sized):
                boundaries.setdefault(start, "an ELF sized object/function")
        section_end = max(i.address + i.size for i in intervals)
        padding = self.module.aux_data.get("padding")
        padding_ranges = []
        if padding is not None:
            for offset, length in padding.data.items():
                owner = offset.element_id
                if getattr(owner, "section", None) is section and owner.address is not None:
                    begin = owner.address + offset.displacement
                    padding_ranges.append((begin, begin + length))
        while any(end == section_end for begin, end in padding_ranges):
            section_end = min(begin for begin, end in padding_ranges if end == section_end)
        boundaries.setdefault(section_end, "section end")
        end = data.address + data.size
        for block in blocks:
            if block is data or block.address + block.size <= data.address:
                continue
            if block.address < end:
                self.refuse(dispatch, f"{unproved}; another object overlaps the table at {data.address:#x}")
            if end in boundaries:
                break
            if (block.address != end or not isinstance(block, gtirb.DataBlock)
                    or any(not s.at_end for s in block.references)
                    or any(block.address <= p < block.address + block.size for p in expressions)):
                break
            end += block.size
        if any(begin < end and finish > data.address for begin, finish in padding_ranges):
            self.refuse(dispatch, f"{unproved}; padding overlaps the proposed table")
        if any(data.address < boundary < end for boundary in boundaries):
            self.refuse(dispatch, f"{unproved}; a positive boundary lies inside the lift's object")
        size = end - data.address
        if size % 4 or any(data.address <= p < end for p in expressions):
            self.refuse(dispatch, f"{unproved}; the lift's object at {data.address:#x} is not a run of 32-bit entries")
        members = self.members(self.function_of.get(dispatch))

        validated = {}

        def names_case(address):
            pieces = [i for i in intervals if i.address <= address < i.address + i.size]
            if len(pieces) != 1:
                return False
            interval = pieces[0]
            position = address - interval.address
            if position + 4 > len(interval.contents):
                return False
            entry = int.from_bytes(bytes(interval.contents[position:position + 4]), "little", signed=True)
            target = self.case_block(dispatch, members, base + entry)
            if target is None or not any(
                    inst.address == base + entry and inst.size == 4 and inst.id != 0
                    for inst in self.decoded(target)):
                return False
            validated[base + entry] = target
            return True

        count = size // 4
        bad = next((n for n in range(count) if not names_case(data.address + 4 * n)), None)
        if bad is not None:
            self.refuse(dispatch, f"{unproved}; entry {bad} of the lift's {count}-entry object at {data.address:#x} "
                                  "is not an instruction of the function")
        after = boundaries.get(end)
        if after is None:
            self.refuse(dispatch, f"{unproved}; no positive boundary at {end:#x}, so the extent is uncertain")
        record = dict(dispatch=hex(dispatch.address), load=hex(self.decoded(dispatch)[1].address),
                      table=hex(data.address), count=count, end=hex(end), after=after, boundary=after,
                      unproved=unproved)
        self._guessed_targets[dispatch] = validated
        self.guessed[dispatch] = record
        print("[teapot] WARNING guessed AArch64 32-bit jump table extent " + json.dumps(record, sort_keys=True),
              flush=True)
        return count

    def verify(self):
        """Prove every recovered dispatch again on the CFG with all recovered tables' edges. A path into a
        dispatch through another table's jump is then a CFG path, so the proofs cover every execution
        (by induction over the jumps it takes)."""
        if not self.guess_extent:
            return super().verify()
        for dispatch, table, count in self.recovered:
            # Any other jump the lift could not resolve may enter the function anywhere, except an indirect
            # tail call: its block frees the frame (`add sp, sp, #N` or `ldp x29, x30, [sp], #N`) first.
            for block in self.members(self.function_of.get(dispatch)):
                if (any(e.label.type == gtirb.Edge.Type.Branch and not e.label.direct and
                        isinstance(e.target, gtirb.ProxyBlock) for e in block.outgoing_edges) and
                        not any(_word(i) & 0xff8003ff == 0x910003ff or _word(i) & 0xffc003e0 == 0xa8c003e0
                                for i in self.decoded(block)[:-1])):
                    self.refuse(dispatch, f"the function has an unresolved indirect jump at {block.address:#x}")
            shape = self.dispatch(dispatch)
            if shape is None or self.table_symbol(dispatch, shape[2], strict=True) is not table:
                self.refuse(dispatch, "the table address changed once the function's tables were recovered")
            if dispatch not in self.guessed and self.index_bound(dispatch, shape[3], strict=True) != count:
                self.refuse(dispatch, "the bound changed once the function's tables were recovered")



def recover_dest32_tables(module: gtirb.Module, decoder, guess_extent: bool = False) -> int:
    """Symbolize every LLVM 32-bit AArch64 jump table the lift left raw; refuse unprovable ones. With
    ``guess_extent`` (opt-in), a table no bound check covers takes its count from the binary (``guessed_count``)."""
    if not guess_extent:
        return _proven.recover_dest32_tables(module, decoder)
    if module.isa != gtirb.Module.ISA.ARM64:
        return 0
    recovery = _Recovery(module, decoder, guess_extent)
    recovered = 0
    try:
        # Every block holding the anchor shape: one that does not end in its BR is refused too.
        # Splitting at case targets creates blocks; repeat until a pass finds nothing new (a
        # recovered table is skipped as already symbolized).
        # A dispatch whose proof fails is tried again after another table is recovered (its jumps can
        # be the only arrivals at a block); once nothing changes, any failure refuses.
        while True:
            candidates = sorted((block for block in module.code_blocks
                                 if block.size >= 8 and block.address is not None),
                                key=lambda b: (b.address, b.size))
            found, refusals = 0, []
            for block in candidates:
                try:
                    found += recovery.recover(block)
                except UnrecoverableJumpTable as refusal:
                    refusals.append(refusal)
            recovered += found
            if not found:
                if refusals:
                    raise refusals[0]
                recovery.verify()
                bound = recovery.bind_page_offsets()
                if bound:
                    print(f"[teapot] AArch64 :lo12: operands bound across recovered tables: {bound}", flush=True)
                return recovered
    finally:
        recovery.close()

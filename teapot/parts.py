"""One program in several parts: each process instruments the functions of its part and keeps nothing else.

A rewrite needs about 90 KB of memory for every instruction, and nearly all of it in the two large rounds, which
change one function at a time. So the steps that need the whole program run once (TeapotPipeline.prepare). Then a
process is forked for each part. It runs the rounds for its own functions, with the whole program still in view, cuts
its part out of the module and finishes it. The results are linked like the components of a program.

A part owns a run of functions that are neighbours in the input, their copies for wrong paths, their trampolines,
their branch counters and their C++ exception tables. The first part also owns everything that is not made of such functions: data, .init and so on.
What one part uses from another gets a name that is hidden outside the program.
"""
import bisect
from collections.abc import Mapping
from dataclasses import replace
import gc
import hashlib
import json
import os
import shutil
import signal
import sys
import traceback
from typing import NamedTuple

import gtirb
from gtirb_functions import Function

from teapot.components import layout
from teapot.utils.misc import generate_distinct_label_name

SHARED_PREFIX = "__teapot_part_"
LANDING = "_landing"  # in the name of a place that other parts jump to in the far form
RESTORE = "_restore"  # the same on AArch64 for the code in front of that place, which gives back the register of the jump
GROWTH = 85  # rewritten AArch64 code has at most so many bytes for each byte of the program (58 to 82 in SPEC CPU2026)


class PartError(ValueError):
    """This program cannot be rewritten in several parts."""


class Slice(NamedTuple):
    start: int
    end: int


def _text_blocks(interval):
    return sorted((block for block in interval.blocks if isinstance(block, gtirb.CodeBlock) and block.size),
                  key=lambda block: (block.offset, block.size, block.uuid.int))


def _single_interval(section):
    intervals = [interval for interval in section.byte_intervals if interval.size]
    if len(intervals) > 1:
        raise PartError(f"section {section.name} has {len(intervals)} byte intervals, one is needed")
    return intervals[0] if intervals else next(iter(section.byte_intervals), None)


class Plan:
    """Who owns what. Made once, between TeapotPipeline.prepare and the rounds."""

    def __init__(self, pipeline, count):
        if count < 2:
            raise PartError("a program is cut into at least two parts")
        if pipeline.linked_component is None:
            raise PartError("parts are linked like components and need a component identity")
        self.module = pipeline.module
        self._identity = pipeline.linked_component.component_id
        self.text, self.copy = (_single_interval(section) for section in
                                (pipeline.text_section, pipeline.transient_section))
        self.trampolines, self.counters = (_single_interval(section) for section in
                                           (pipeline.trampoline_section, pipeline.branch_counter_section))
        self.copies = pipeline.text_transient_mapping.code_blocks_map
        self.far = self._are_far(pipeline)
        self.functions = [function for function in Function.build_functions(self.module)]
        self.exceptions = next((_single_interval(section) for section in self.module.sections
                                if section.name == ".gcc_except_table"), None)
        self._exception_tables = self._find_exception_tables()
        # The first block of each part except the first one. Offsets change during the rounds, blocks stay.
        self.first = self._cuts(count)
        self.count = len(self.first) + 1
        self._text_offsets = [block.offset for block in self.first]
        self._copy_offsets = [self.copies[block.uuid].offset for block in self.first]
        if self._copy_offsets != sorted(self._copy_offsets):
            raise PartError("the copy has another order than the code")
        checkpoints = pipeline.checkpoint_block_uuids
        # On AArch64 and RISC-V, a trampoline begins with the code that restores two registers.
        self.trampoline_slices = self._slices(self.trampolines, (".__trampoline_", ".__trampoline_landing_"),
                                              checkpoints)
        self.counter_slices = self._slices(self.counters, (".__branch_counter_",), checkpoints)
        self.exception_slices = [(piece, self.part_at(self.text, places[0]))
                                 for piece, places in self._exception_tables]
        self.jump_targets = set()  # blocks that code of another part jumps to
        self.shared = self._shared_symbols(pipeline.value_translation, pipeline.arch)
        self._owner = {block.uuid: self.part_of(block) for interval in (self.text, self.copy)
                       for block in interval.blocks}
        self._function = {}
        for function in self.functions:
            for block in function.get_all_blocks():
                self._function.setdefault(block.uuid, function)

    def _are_far(self, pipeline):
        """Whether jumps between parts take the far form, which arrives at a landing. The same for the whole program.

        On AArch64 only if the code can become too large for direct branches. This has to be known before the cut, and
        how large the code will be is not: the estimate is on the safe side.
        """
        if pipeline.arch.name != "aarch64":
            return pipeline.arch.name == "riscv64"
        if self.text.size * GROWTH <= layout.BRANCH_RANGE:
            return False
        if not pipeline.relaxes_conditional_branches() or pipeline.options.target_identification == "aarch64-bti-pac":
            raise PartError("so large a program needs aarch64-relax and software target identification for its parts")
        return True

    def identity(self, pipeline):
        """A hash of all that a part begins with. Parts of two attempts with the same identity fit together.

        Two attempts on the same lift get here with the same module, see teapot/utils/reproducible.py.
        """
        digest = hashlib.sha256()

        def add(kind, rows):  # in any order, and without a list of all of them: there are many millions
            count = total = 0
            for row in rows:
                count += 1
                total += int.from_bytes(hashlib.sha256(repr(row).encode()).digest(), "big")
            digest.update(f"{kind} {count} {total}\n".encode())

        def node(referent):
            return referent.uuid.hex if isinstance(referent, gtirb.Node) else str(referent)

        add("plan", [(self.count, self.far, self._identity, self._text_offsets, self._copy_offsets)])
        add("shared", ((name, node(block), at_end) for (block, at_end), name in self.shared.items()))
        add("jumps", map(node, self.jump_targets))
        add("checkpoints", (uuid.hex for uuid in pipeline.checkpoint_block_uuids))
        for interval in sorted(self.module.byte_intervals, key=node):
            digest.update(f"{node(interval)} {interval.section.name} {interval.size}\n".encode() + interval.contents)
            add("blocks", ((block.offset, block.size, type(block).__name__, node(block)) for block in interval.blocks))
            add("expressions", ((offset, type(expression).__name__, getattr(expression, "offset", 0),
                                 [symbol.name for symbol in expression.symbols], sorted(map(str, expression.attributes)))
                                for offset, expression in interval.symbolic_expressions.items()))
        add("symbols", ((node(symbol), symbol.name, node(symbol.referent or symbol.value), symbol.at_end)
                        for symbol in self.module.symbols))
        add("edges", ((node(edge.source), node(edge.target), str(edge.label)) for edge in self.module.ir.cfg))
        return digest.hexdigest()

    def component_id(self, number):
        return hashlib.sha256(f"{self._identity} part {number} of {self.count}".encode()).hexdigest()

    def _find_exception_tables(self):
        """[(slice, offsets in the code)] for the table of each function: the function and what its table names.

        A table has differences of code addresses, which the assembler can only write for code in the same file.
        """
        cfi = self.module.aux_data.get("cfiDirectives")
        if self.exceptions is None or not self.exceptions.size or cfi is None:
            return []
        first = {}
        for place, directives in cfi.data.items():
            for directive, _, reference in directives:
                table = self.module.ir.get_by_uuid(getattr(reference, "uuid", reference))
                if (directive == ".cfi_lsda" and isinstance(table, gtirb.Symbol) and
                        isinstance(table.referent, gtirb.ByteBlock) and
                        table.referent.byte_interval is self.exceptions and
                        place.element_id.byte_interval is self.text):
                    first.setdefault(table.referent.offset, []).append(place.element_id.offset)
        starts = sorted(first)
        if not starts or starts[0] != 0:
            raise PartError("the exception tables do not begin with the table of a known function")
        tables = [(Slice(start, end), first[start]) for start, end in zip(starts, [*starts[1:], self.exceptions.size])]
        last = {}
        for block in self.exceptions.blocks:
            if block.size:
                last[block.offset + block.size] = block
        ends = {}

        def own_end(symbol, end):
            """A table names its own end by the label at the start of the next one. Give the end a label of its own."""
            if symbol.at_end or getattr(symbol.referent, "byte_interval", None) is not self.exceptions or (
                    symbol.referent.offset != end or end not in last):
                return symbol
            if end not in ends:
                ends[end] = gtirb.Symbol(name=f".L__teapot_table_end_{end:x}__teapot__", payload=last[end], at_end=True,
                                         module=self.module)
            return ends[end]

        for offset, expression in list(self.exceptions.symbolic_expressions.items()):
            piece, places = tables[bisect.bisect_right(starts, offset) - 1]
            if isinstance(expression, gtirb.SymAddrAddr):
                self.exceptions.symbolic_expressions[offset] = expression = gtirb.SymAddrAddr(
                    expression.scale, expression.offset, own_end(expression.symbol1, piece.end),
                    own_end(expression.symbol2, piece.end), expression.attributes)
            places += [symbol.referent.offset for symbol in expression.symbols
                       if isinstance(symbol.referent, gtirb.ByteBlock) and symbol.referent.byte_interval is self.text]
        return tables

    def _cuts(self, count):
        """Places where a part may begin, one near each multiple of the average size.

        No function lies on both sides, nor does the code that one exception table names. Control does not run from one side into the other, not even after a call
        that the lift takes for one that never returns: the pad for its return is inserted at the end of the caller.
        """
        blocks = _text_blocks(self.text)
        functions = {(min(b.offset for b in own), max(b.offset + b.size for b in own)) for own in (
            [b for b in function.get_all_blocks() if b.byte_interval is self.text and b.size]
            for function in self.functions) if own}
        spans = sorted(functions | {(min(places), max(places) + 1) for _, places in self._exception_tables})
        by_offset = {}
        for block in blocks:
            by_offset.setdefault(block.offset, block)
        places, reached = [], 0
        ends = [(block.offset + block.size, block) for block in blocks]
        ends.sort(key=lambda end: end[0])
        for start, end in spans:
            if start >= reached and start and start in by_offset and (start, end) in functions:
                index = bisect.bisect_right(ends, start, key=lambda item: item[0]) - 1
                before = ends[index][1] if index >= 0 else None
                calls = before is not None and any(
                    edge.label.type in (gtirb.Edge.Type.Call, gtirb.Edge.Type.Fallthrough)
                    for edge in before.outgoing_edges)
                if not calls and by_offset[start].uuid in self.copies:
                    places.append(by_offset[start])
            reached = max(reached, end)
        cuts, offsets = [], [block.offset for block in places]
        for number in range(1, count):
            wanted = self.text.size * number // count
            index = bisect.bisect_left(offsets, wanted)
            near = min((i for i in (index - 1, index) if 0 <= i < len(places)),
                       key=lambda i: abs(offsets[i] - wanted), default=None)
            if near is not None and (not cuts or offsets[near] > cuts[-1].offset):
                cuts.append(places[near])
        if not cuts:
            raise PartError("there is no place between two functions where a part could begin")
        return cuts

    def _slices(self, interval, prefixes, block_uuids):
        """[(slice, part)] of an interval that has one entry for each checkpoint of the code.

        An entry begins at the first of the labels that carry the checkpoint's UUID.
        """
        if interval is None or not interval.size:
            return []
        owner = {generate_distinct_label_name(prefix, uuid): uuid for uuid in block_uuids for prefix in prefixes}
        blocks = {block.uuid: block for block in self.text.blocks}
        first = {}
        for symbol in self.module.symbols:
            uuid = owner.get(symbol.name)
            if uuid is not None and isinstance(symbol.referent, gtirb.ByteBlock):
                first[uuid] = min(first.get(uuid, interval.size), symbol.referent.offset)
        starts = {offset: self.part_at(self.text, blocks[uuid].offset) for uuid, offset in first.items()}
        offsets = sorted(starts)
        if not offsets or offsets[0] != 0:
            raise PartError(f"section {interval.section.name} does not begin with an entry of a known checkpoint")
        return [(Slice(start, end), starts[start]) for start, end in zip(offsets, [*offsets[1:], interval.size])]

    def part_at(self, interval, offset):
        """The part that owns the byte, as long as nothing was inserted."""
        if interval is self.text:
            return bisect.bisect_right(self._text_offsets, offset)
        if interval is self.copy:
            return bisect.bisect_right(self._copy_offsets, offset)
        for whole, slices in ((self.trampolines, getattr(self, "trampoline_slices", ())),
                              (self.counters, getattr(self, "counter_slices", ())),
                              (self.exceptions, getattr(self, "exception_slices", ()))):
            if interval is whole and slices:
                index = bisect.bisect_right(slices, offset, key=lambda item: item[0].start) - 1
                return slices[index][1]
        return 0

    def part_of(self, node):
        """The part that owns a block; None for something outside the program."""
        if not isinstance(node, gtirb.ByteBlock) or node.byte_interval is None:
            return None
        return self.part_at(node.byte_interval, node.offset)

    def function_of(self, block):
        return self._function.get(block.uuid)

    def part_of_original(self, block):
        """The part of a block that existed when the plan was made, also while code is being inserted."""
        return self._owner.get(block.uuid)

    def _shared_symbols(self, value_translation, arch):
        """{(block, at its end): its name between the parts} for every place that another part than its own uses."""
        users = {}
        for dispatch in value_translation.dispatches if value_translation is not None else ():
            # Its lookup is inserted later. The lists belong to the first part.
            users.setdefault(dispatch.label, set()).add(self.part_of(dispatch.block))
        forwarding = _forwarding(self.module)
        jumping = {self.text, self.copy}  # a trampoline on RISC-V jumps in a way of its own
        if self.far and arch.name == "aarch64":
            jumping = {interval for interval in self.module.byte_intervals
                       if gtirb.Section.Flag.Executable in interval.section.flags}
        for interval in self.module.byte_intervals:
            for offset, expression in interval.symbolic_expressions.items():
                part = self.part_at(interval, offset)
                for symbol in expression.symbols:
                    users.setdefault(symbol, set()).add(part)
                    if (self.far and interval in jumping and self.part_of(symbol.referent) not in (None, part) and
                            arch.is_jump_at(interval.contents, offset)):
                        self.jump_targets.add(symbol.referent)
                    if symbol in forwarding:  # an entry of the GOT: the printer writes the symbol behind it
                        users.setdefault(forwarding[symbol], set()).add(part)
        cfi = self.module.aux_data.get("cfiDirectives")
        for offset, directives in (cfi.data.items() if cfi is not None else ()):
            part = self.part_of(offset.element_id)
            for _, _, reference in directives:
                symbol = self.module.ir.get_by_uuid(getattr(reference, "uuid", reference))
                if isinstance(symbol, gtirb.Symbol):
                    users.setdefault(symbol, set()).add(part)
        crossing = [symbol for symbol, parts in users.items()
                    if self.part_of(symbol.referent) is not None and parts - {self.part_of(symbol.referent)}]
        crossing.sort(key=lambda symbol: (symbol.name, symbol.uuid.bytes))
        names = {}
        for symbol in crossing:  # one name for each place
            names.setdefault((symbol.referent, symbol.at_end),
                             f"{SHARED_PREFIX}{len(names)}{self._landing(symbol.referent)}__teapot__")
        return names

    def _landing(self, block):
        return LANDING if block in self.jump_targets else ""

    def entry_name(self, block):
        return SHARED_PREFIX + "entry_" + block.uuid.hex + self._landing(block) + "__teapot__"


class Part:
    """One part, in the process that makes it."""

    def __init__(self, plan, number):
        self.plan, self.number = plan, number
        self.entries = {}  # label after a pad -> its name between the parts, for callers in other parts
        self.landings = set()  # own blocks where jumps from other parts arrive

    def owns(self, block):
        """Before the cut."""
        return self.plan.part_of_original(block) == self.number

    def entry_symbol(self, block):
        """The label after the pad of a block in another part."""
        return external_symbol(self.plan.module, self.plan.entry_name(block))

    def share_entry(self, label, block):
        """The label after the pad of an own block: other parts may use it."""
        if any(self.plan.part_of_original(edge.source) not in (None, self.number) for edge in block.incoming_edges):
            self.entries[label] = self.plan.entry_name(block)
            if block in self.plan.jump_targets:
                self.landings.add(label.referent)

    def restrict_functions(self):
        """The passes visit the functions of these tables."""
        aux = self.plan.module.aux_data
        own = {function.uuid for function in self.plan.functions
               if any(self.owns(block) for block in function.get_all_blocks())}
        for name in ("functionEntries", "functionBlocks", "functionNames"):
            table = aux.get(name)
            if table is not None:
                table.data = {key: value for key, value in table.data.items() if getattr(key, "uuid", key) in own}


def rewrite_part(pipeline, plan, number):
    """The rest of a rewrite for one part, after TeapotPipeline.prepare. Not to be undone: fork before."""
    pipeline.part = part = Part(plan, number)
    pipeline.linked_component = replace(pipeline.linked_component, component_id=plan.component_id(number))
    pipeline.component_guard_base.name = pipeline.linked_component.guard_base_name
    part.restrict_functions()
    pipeline.rewrite()
    _cut(pipeline, part)
    if pipeline.arch.name == "riscv64":  # on AArch64 the pass that writes the far jumps makes the landings, too
        pipeline.add_restore_entries(part.landings)
    pipeline.finish()


def external_symbol(module, name):
    """An undefined symbol for something in another part."""
    existing = next(module.symbols_named(name), None)
    if existing is not None:
        return existing
    symbol = gtirb.Symbol(name=name, payload=gtirb.ProxyBlock(module=module), module=module)
    module.aux_data["elfSymbolInfo"].data[symbol] = (0, "NOTYPE", "GLOBAL", "HIDDEN", 0)
    return symbol


class _Moves:
    """Where the bytes of the kept slices of an interval go."""

    def __init__(self, slices):
        self.slices, self.shifts, self.size = list(slices), [], 0
        for start, end in self.slices:
            self.shifts.append(self.size - start)
            self.size += end - start
        self.starts = [start for start, _ in self.slices]

    def __call__(self, offset):
        index = bisect.bisect_right(self.starts, offset) - 1
        if index < 0 or offset >= self.slices[index].end:
            return None
        return offset + self.shifts[index]


def _reduce(interval, moves):
    """Leave only the kept slices. Blocks outside are detached, those inside keep their identity."""
    expressions = {}
    for offset, expression in interval.symbolic_expressions.items():
        place = moves(offset)
        if place is not None:
            expressions[place] = expression
    contents = b"".join(bytes(interval.contents[start:end]) for start, end in moves.slices)
    for block in list(interval.blocks):
        place = moves(block.offset)
        if place is None:
            block.byte_interval = None
        else:
            block.offset = place
    interval.contents = contents
    interval.size = interval.initialized_size = len(contents)
    interval.symbolic_expressions = expressions


def _forwarding(module):
    """{symbol: the one that the printer writes for it}"""
    table = module.aux_data.get("symbolForwarding")
    return table.data if table is not None else {}


def _is_gone(node):
    return isinstance(node, gtirb.Node) and not isinstance(node, (gtirb.Module, gtirb.IR)) and node.module is None


def _cut(pipeline, part):
    """Reduce the module to one part and give what the parts share its common name."""
    plan, number, module = part.plan, part.number, pipeline.module
    last = number == plan.count - 1

    def own_slice(interval, first):
        return [Slice(first[number - 1].offset if number else 0, interval.size if last else first[number].offset)]
    slices = {
        plan.text: own_slice(plan.text, plan.first),
        plan.copy: own_slice(plan.copy, [plan.copies[block.uuid] for block in plan.first]),
        plan.trampolines: [piece for piece, owner in plan.trampoline_slices if owner == number],
        plan.counters: [piece for piece, owner in plan.counter_slices if owner == number],
        plan.exceptions: [piece for piece, owner in plan.exception_slices if owner == number],
    }
    # The labels of the section bounds are blocks without a size; they go to the new ends.
    bounds = [symbol.referent for symbol in pipeline.local_section_bounds]
    for block in bounds:
        block.byte_interval = None
    moves = {interval: _Moves(pieces) for interval, pieces in slices.items() if interval is not None}
    for interval, move in moves.items():
        _reduce(interval, move)
    for block, interval, at_end in zip(bounds, (plan.text, plan.text, plan.copy, plan.copy), (0, 1, 0, 1)):
        block.offset = interval.size if at_end else 0
        block.byte_interval = interval
    if number:
        kept = {interval.section for interval in moves} | {pipeline.guard_section}
        if plan.exceptions is not None and not plan.exceptions.size:
            kept.discard(plan.exceptions.section)
        for section in [section for section in module.sections if section not in kept]:
            module.sections.discard(section)
    if module.entry_point is not None and _is_gone(module.entry_point):
        module.entry_point = None
    _reduce_tables(module, moves)
    _share_symbols(pipeline, part)
    _reduce_cfg(module)
    pads = pipeline.state.pads.require("the cut into parts")
    alive = {block.uuid for block in module.code_blocks}
    pipeline.state.pads.replace(type(pads)(*(frozenset(blocks & alive) for blocks in (
        pads.padded_blocks, pads.copy_blocks, pads.resumptions))))
    pipeline.checkpoint_block_uuids &= alive
    pipeline.landing_pad_targets &= alive
    pipeline._refresh_register_analysis()


def _reduce_tables(module, moves):
    """Drop the entries of what is gone, and move those that name a place in a reduced interval."""
    for name, table in list(module.aux_data.items()):
        data = table.data
        if not isinstance(data, Mapping) or not data:  # gtirb-rewriting has a mapping of its own for some tables
            continue
        kept = {}
        for key, value in data.items():
            if isinstance(key, gtirb.Offset):
                if key.element_id in moves:
                    place = moves[key.element_id](key.displacement)
                    if place is None:
                        continue
                    key = gtirb.Offset(key.element_id, place)
                elif _is_gone(key.element_id):
                    continue
            elif _is_gone(key) and not isinstance(key, gtirb.Symbol):
                continue
            if isinstance(value, set) and any(isinstance(item, gtirb.Node) for item in value):
                value = {item for item in value if not _is_gone(item)}
            kept[key] = value
        if len(kept) != len(data) or name in ("symbolicExpressionSizes", "functionBlocks", "functionEntries"):
            table.data = kept


def _share_symbols(pipeline, part):
    plan, module = part.plan, pipeline.module
    info = module.aux_data["elfSymbolInfo"].data
    forwarding = _forwarding(module)
    got = set(forwarding)
    replaced = {}

    def replacement(symbol):
        """The symbol to use for one that this part does not define."""
        if not _is_gone(symbol.referent):
            return symbol
        if symbol not in replaced:
            if symbol in forwarding:  # the printer writes the name behind it
                symbol.referent = gtirb.ProxyBlock(module=module)
                replaced[symbol] = symbol
            elif (symbol.referent, symbol.at_end) in plan.shared:
                # Inserted code can have a second symbol for the place that an instruction of the input names.
                replaced[symbol] = external_symbol(module, plan.shared[symbol.referent, symbol.at_end])
            else:
                raise PartError(f"part {part.number} uses {symbol.name}, which its owner does not share")
        return replaced[symbol]

    for symbol in {symbol for interval in module.byte_intervals
                   for expression in interval.symbolic_expressions.values() for symbol in expression.symbols}:
        # An entry of the GOT, here or in the first part, for a place in another part.
        if symbol in forwarding and _is_gone(forwarding[symbol].referent):
            forwarding[symbol] = replacement(forwarding[symbol])
    for interval in module.byte_intervals:
        for offset, expression in list(interval.symbolic_expressions.items()):
            if not any(_is_gone(symbol.referent) for symbol in expression.symbols):
                continue
            if isinstance(expression, gtirb.SymAddrConst):
                new = gtirb.SymAddrConst(expression.offset, replacement(expression.symbol), expression.attributes)
            else:
                # The assembler can write A - B for an A elsewhere only if B is a label of the same section.
                base = expression.symbol2.referent
                if (_is_gone(base) or getattr(base, "byte_interval", None) is not interval or expression.scale != 1):
                    raise PartError(f"the difference {expression.symbol1.name} - {expression.symbol2.name} spans "
                                    "two parts")
                new = gtirb.SymAddrAddr(expression.scale, expression.offset, replacement(expression.symbol1),
                                        expression.symbol2, expression.attributes)
            interval.symbolic_expressions[offset] = new
    cfi = module.aux_data.get("cfiDirectives")
    for offset, directives in (cfi.data.items() if cfi is not None else ()):
        for index, (directive, operands, reference) in enumerate(directives):
            symbol = module.ir.get_by_uuid(getattr(reference, "uuid", reference))
            if isinstance(symbol, gtirb.Symbol) and _is_gone(symbol.referent):
                directives[index] = (directive, operands, replacement(symbol))
    for symbol in [symbol for symbol in module.symbols if _is_gone(symbol.referent)]:
        module.symbols.discard(symbol)
        info.pop(symbol, None)
        forwarding.pop(symbol, None)
    for symbol in [symbol for symbol, target in forwarding.items() if target.module is None]:
        del forwarding[symbol]
    for interval in module.byte_intervals:
        for symbol in {symbol for expression in interval.symbolic_expressions.values() for symbol in expression.symbols}:
            # The printer writes 0 for a symbol that leads nowhere.
            if symbol.module is None or symbol in got and symbol not in forwarding:
                raise PartError(f"part {part.number} uses {symbol.name}, which leads to something in another part")
    places = [(*place, name) for place, name in plan.shared.items() if not _is_gone(place[0])]
    part.landings |= {block for block, _, _ in places if block in plan.jump_targets}
    places += [(label.referent, label.at_end, name) for label, name in part.entries.items()]
    for block, at_end, name in places:
        alias = gtirb.Symbol(name=name, payload=block, at_end=at_end, module=module)
        info[alias] = (0, "NOTYPE", "GLOBAL", "HIDDEN", 0)


def _reduce_cfg(module):
    cfg = module.ir.cfg
    elsewhere = None
    for edge in list(cfg):
        if _is_gone(edge.source):
            cfg.discard(edge)
        elif _is_gone(edge.target):
            if elsewhere is None:
                elsewhere = gtirb.ProxyBlock(module=module)
            cfg.discard(edge)
            cfg.add(gtirb.Edge(edge.source, elsewhere, edge.label))


def take_over(source, target, digests):
    """Whether these files are in source with these hashes: then they are in target, too."""
    for name, digest in digests.items():
        if not (source / name).is_file() or _digest(source / name) != digest:
            return False
    for name in digests:
        (target / name).parent.mkdir(parents=True, exist_ok=True)
        try:
            os.link(source / name, target / name)
        except OSError:  # another file system
            shutil.copyfile(source / name, target / name)
    return True


def digests(folder, names):
    return {name: _digest(folder / name) for name in names}


def _digest(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def _finished(folder, identity):
    """The record of a part that an earlier attempt has finished with the same plan, or None."""
    try:
        record = json.loads((folder / "result.json").read_text())
        return record if record["plan"] == identity else None
    except (OSError, ValueError, KeyError, TypeError):  # killed before or while it was written
        return None


def run_parts(pipeline, plan, jobs, directory, complete, attempts=()):
    """Rewrite every part in a process of its own, at most jobs at the same time.

    Each process gets the folder part-NUMBER, with its messages in log. complete(number, folder) runs in it after the
    rewrite; its results are returned in the order of the parts.

    attempts are the directories of earlier calls that failed. A part that one of them has finished is taken from there
    if the whole plan has the same identity and all its files are unchanged.
    """
    folders = [directory / f"part-{number}" for number in range(plan.count)]
    waiting, running, failed = list(range(plan.count)), {}, []
    identity = plan.identity(pipeline)
    for number in list(waiting):
        for attempt in attempts:
            record = _finished(attempt / folders[number].name, identity)
            if record is not None and take_over(attempt / folders[number].name, folders[number], record["files"]):
                (folders[number] / "result.json").write_text(json.dumps(record))
                waiting.remove(number)
                break
    if len(waiting) < plan.count:
        print(f"[teapot] {plan.count - len(waiting)} of {plan.count} parts are taken from an earlier attempt", flush=True)
    gc.collect()
    gc.freeze()  # a collection in a child would write to every object that it shares
    while waiting or running:
        while waiting and len(running) < jobs and not failed:
            number = waiting.pop(0)
            folders[number].mkdir()
            sys.stdout.flush()
            sys.stderr.flush()
            process = os.fork()
            if not process:
                _child(pipeline, plan, number, folders[number], complete, identity)
            running[process] = number
        if not running:
            break
        process, status = os.wait()
        if process in running:
            number = running.pop(process)
            if status:
                failed.append((number, os.waitstatus_to_exitcode(status)))
                print(f"[teapot] part {number} failed, {len(running)} others are still running", flush=True)
    gc.unfreeze()
    if failed:
        number, code = min(failed)
        error = folders[number] / "error"
        if error.exists():
            why = error.read_text()
        elif code == -signal.SIGKILL:
            why = "the process was killed, probably for lack of memory: try a smaller --part-jobs"
        else:
            why = f"the process ended with status {code}"
        raise PartError(f"part {number}: {why}; its messages are in {folders[number] / 'log'}")
    return [json.loads((folder / "result.json").read_text())["result"] for folder in folders]


def _child(pipeline, plan, number, folder, complete, identity):
    code = 1
    try:
        with (folder / "log").open("w") as log:
            os.dup2(log.fileno(), 1)
            os.dup2(log.fileno(), 2)
            try:
                rewrite_part(pipeline, plan, number)
                result = complete(number, folder)
                names = [path.relative_to(folder).as_posix() for path in sorted(folder.rglob("*")) if path.is_file()]
                record = {"plan": identity, "files": digests(folder, [name for name in names if name != "log"]),
                          "result": result}
                (folder / "result.json").write_text(json.dumps(record))
                code = 0
            except BaseException as error:  # the parent reports it
                traceback.print_exc()
                (folder / "error").write_text(str(error) or type(error).__name__)
            sys.stdout.flush()
            sys.stderr.flush()
    finally:
        os._exit(code)

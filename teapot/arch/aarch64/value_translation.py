"""Opt-in: leave narrow jump tables alone and translate the loaded value.

A byte or halfword switch computes ``base + 4 * value`` with ``base`` from an
ADR. A64 instructions are four bytes, so every value names one original
instruction. This keeps the table bytes and the load as they are and replaces
only the ADD: it looks the raw value up in a private list, one per dispatch,
that holds the new place of ``base + 4 * value``. A value without a known
target goes to a stop that names the dispatch; it carries no landing marker,
so a simulated branch to it rolls back. The table's length is not needed: a
target set that is too large only costs pads, one that is too small stops.

Translating original code locations follows ARMore (USENIX Security 2023) and
keeping the original data in place follows SAFER (USENIX Security 2023).

Known limits: arithmetic on return addresses, a code address whose arithmetic
is hidden behind memory or a call, and arithmetic on the address of a function
or a named label that ends in anything but a BR are not seen, unless the lift
holds the table's entries (as for every rewriter that moves code).
"""
from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass, field

import gtirb
from capstone import CS_GRP_CALL
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_functions import Function
from gtirb_rewriting import Pass, Patch, patch_constraints
from gtirb_rewriting._modify import make_modify_cache, split_block

from teapot.arch.aarch64.operands import aarch64_register_number
from teapot.arch.aarch64.spill import AArch64ShadowStackMixin
from teapot.configs.slots import AARCH64_SHADOW_STACK_ABI_OFFSET
from teapot.preprocess.copy_section import (SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS,
                                            set_elf_section_properties)
from teapot.utils.misc import symbol_address

_Type = gtirb.Edge.Type


@dataclass
class Dispatch:
    block: gtirb.CodeBlock
    address: int  # of the BR
    add: int  # address of the ADD, the only instruction that changes
    base: int
    width: int
    signed: bool
    value: int  # register numbers: the loaded value, the branch target
    result: int
    table: tuple  # instruction whose register holds the table address: (block, index, register)
    word: int  # the ADD's encoding
    targets: dict = field(default_factory=dict)  # raw value -> original address
    tail: int = 0  # bytes from the ADD to the end of its block
    label: gtirb.Symbol = None  # of the list, which holds the values low, low+1, ... (mod 65536)
    low: int = 0
    count: int = 256


def _word(inst):
    return int.from_bytes(inst.bytes, 'little')


def _writes(inst):
    return {aarch64_register_number(inst.reg_name(r)) for r in inst.regs_access()[1]}


def _frame_slots(inst):
    """{(base, offset): register} of an LDR, LDUR, LDP, STR, STUR or STP of X registers relative to SP or X29."""
    word = _word(inst)
    base, first = (word >> 5) & 31, word & 31
    if base not in (29, 31):
        return {}
    if word & 0xff800000 == 0xf9000000:
        return {(base, ((word >> 10) & 4095) * 8): first}
    if word & 0xffa00c00 == 0xf8000000:
        return {(base, (((word >> 12) & 511) ^ 256) - 256): first}
    if word & 0xff800000 == 0xa9000000:
        offset = ((((word >> 15) & 127) ^ 64) - 64) * 8
        return {(base, offset): first, (base, offset + 8): (word >> 10) & 31}
    return {}


class ValueTranslation:
    """Finds the dispatches of the untouched lift, where a value still names an original address."""

    def __init__(self):
        self.dispatches = []

    # -- recognition -----------------------------------------------------

    def _body(self, block):
        if block not in self._bodies:
            self._bodies[block] = tuple(self._decoder.get_instructions(block)) if block.size else ()
        return self._bodies[block]

    @staticmethod
    def _address_at(interval, pos):
        """The address that the symbolic expression at this position names, if any."""
        expr = interval.symbolic_expressions.get(pos)
        at = symbol_address(expr.symbol) if isinstance(expr, gtirb.SymAddrConst) else None
        return None if at is None else at + expr.offset

    def _expression_address(self, block, inst):
        return self._address_at(block.byte_interval, block.offset + inst.address - block.address)

    def _definition(self, block, stop, reg):
        """The last write of reg before index stop in this block. Of the registers that a call may change, only
        x0, x1 and x30 have a meaning after it: code that reads another one knows that the callee keeps it (GCC)."""
        body = self._body(block)
        for n in range(stop - 1, -1, -1):
            if reg in _writes(body[n]) or body[n].group(CS_GRP_CALL) and reg in (0, 1, 30):
                return n

    def _spills(self, block):
        """Slot -> every (block, index, register) of this block's function that stores there."""
        group = self._members.get(block, ())
        if id(group) not in self._stores:
            stores = self._stores[id(group)] = defaultdict(list)
            for b in group:
                for n, inst in enumerate(self._body(b)):
                    if not _word(inst) >> 22 & 1:
                        for slot, reg in _frame_slots(inst).items():
                            stores[slot].append((b, n, reg))
        return self._stores[id(group)]

    def _sources(self, block, stop, reg, spilled=False):
        """Every instruction that defines reg here, through moves and over all local paths; with spilled also
        through the stack, where any store of the function to the same slot counts.

        None stands for a value the function received, or one that arrives over
        an edge the lift does not have.
        """
        pending, seen, found = [(block, stop, reg)], set(), set()
        while pending:
            state = pending.pop()
            if state in seen:
                continue
            seen.add(state)
            block, stop, reg = state
            n = self._definition(block, stop, reg)
            if n is None:
                parents = [e.source for e in block.incoming_edges
                           if e.label is not None and e.label.type in (_Type.Branch, _Type.Fallthrough)
                           and e.source in self._members.get(block, ())]
                if not parents and block not in self._entries:
                    # Dead code after a call that never returns: only that call could still lead here.
                    parents = [p for p in block.byte_interval.byte_blocks_on(block.address - 1)
                               if p in self._members.get(block, ()) and p.address + p.size == block.address
                               and self._body(p) and self._body(p)[-1].group(CS_GRP_CALL)]
                if block in self._entries or not parents:
                    found.add(None)
                pending.extend((p, len(self._body(p)), reg) for p in parents)
                continue
            inst, word = self._body(block)[n], _word(self._body(block)[n])
            if word & 0xffe0ffe0 == 0xaa0003e0 and (word >> 16) & 31 != 31:  # MOV Xd, Xm
                pending.append((block, n, (word >> 16) & 31))
            elif word & 0xffe00c00 == 0x9a800000:  # CSEL Xd, Xn, Xm
                pending.extend((block, n, r) for r in ((word >> 5) & 31, (word >> 16) & 31) if r != 31)
            else:
                slot = next((s for s, r in _frame_slots(inst).items() if r == reg), None) if spilled else None
                pending.extend(self._spills(block)[slot] if slot else ())
                found.add((block, inst))
        return found

    def _recognize(self, block, k):
        """The dispatch that ends in the BR at index k: 'wide' for a 32-bit table, None if it is none."""
        body = self._body(block)
        a = self._definition(block, k, (_word(body[k]) >> 5) & 31)
        if a is None or body[a].mnemonic != 'add':
            return None
        word = _word(body[a])
        value, base = (word >> 16) & 31, (word >> 5) & 31
        l, b = self._definition(block, a, value), self._definition(block, a, base)
        at = None if b is None or body[b].mnemonic != 'adr' else self._expression_address(block, body[b])
        if l is None or at is None or 31 in (word & 31, value) or value == base:
            return None
        load, extend = body[l], (word >> 13) & 7
        if load.mnemonic == 'ldrsw' and word & 0xffe0fc00 == 0x8b000000:
            return b, 'wide'  # LLVM's 32-bit entries stay with dest32_tables.py
        if (_word(load) >> 30 == 2 and load.mnemonic == 'ldr' and word & 0xffe0fc00 in (0x8b20c800, 0x8b204800)
                and any(isinstance(e.target, gtirb.CodeBlock) and not e.label.direct for e in block.outgoing_edges)):
            return b, 'wide'  # GCC's 32-bit entries (LDR Wm; ADD Xd, Xn, Wm, SXTW #2) follow the code if the lift has them
        width = {'ldrb': 1, 'ldrh': 2}.get(load.mnemonic)
        shifted = word & 0xffe0fc00 == 0x8b000800  # ADD Xd, Xn, Xm, LSL #2
        extended = word & 0xffe01c00 == 0x8b200800 and extend in ((0, 4) if width == 1 else (1, 5))
        if width is None or load.writeback or not (shifted or extended):
            return None
        return b, Dispatch(block, body[k].address, body[a].address, at, width,
                           extended and extend >= 4, value, word & 31, (block, l, (_word(load) >> 5) & 31), word)

    def _find(self, module):
        """All dispatches; refuse a BR or a code base this translation does not understand."""
        used = set()
        for block in sorted(module.code_blocks, key=lambda b: b.address or 0):
            words = memoryview(bytes(block.contents[:block.size & ~3])).cast('I')
            for k, word in enumerate(words):
                if word & 0xfffffc1f != 0xd61f0000:
                    continue
                branch = self._body(block)[k]
                found = self._recognize(block, k)
                if found is not None:
                    used.add(self._body(block)[found[0]].address)
                    if found[1] != 'wide':
                        self.dispatches.append(found[1])
                    continue
                for source in self._sources(block, k, (word >> 5) & 31):
                    if source is None or source[1].group(CS_GRP_CALL) or source[1].mnemonic in ('ldr', 'ldur', 'ldp'):
                        continue  # a received or loaded pointer
                    if self._expression_address(*source) not in self._pointers:
                        self._refuse(branch.address, f'BR target computed at {source[1].address:#x} is no known dispatch')
        for interval in module.byte_intervals:
            if gtirb.Section.Flag.Executable not in interval.section.flags:
                continue
            for pos, expr in interval.symbolic_expressions.items():
                word = int.from_bytes(interval.contents[pos:pos + 4], 'little')
                at = interval.address + pos
                if (isinstance(expr, gtirb.SymAddrConst) and isinstance(expr.symbol.referent, gtirb.CodeBlock) and
                        (word & 0x1f000000 == 0x10000000 or word & 0xff800000 == 0x91000000) and at not in used and
                        symbol_address(expr.symbol) + expr.offset not in self._pointers):
                    self._refuse(at, 'code address inside a function is used outside a known dispatch')

    @staticmethod
    def _refuse(address, reason):
        raise ValueError(f'AArch64 value translation refused at {address:#x}: {reason}')

    # -- targets ---------------------------------------------------------

    def _table_starts(self, dispatch):
        """The table address where the code shows it, else nothing."""
        block, index, reg = dispatch.table
        return {self._expression_address(*s) if s is not None and s[1].mnemonic in ('add', 'adr') else None
                for s in self._sources(block, index, reg, spilled=True)} - {None}

    def _choose_targets(self, module):
        """Raw value -> original target, from the lifted fields and the original bytes.

        The bytes are read from the table's start to the next labelled datum.
        That can be too far, which only adds pads.
        """
        sizes = module.aux_data['symbolicExpressionSizes'].data
        fields = defaultdict(set)
        for interval in module.byte_intervals:
            for pos, expr in list(interval.symbolic_expressions.items()):
                width = sizes.get(gtirb.Offset(interval, pos))
                if isinstance(expr, gtirb.SymAddrAddr) and expr.scale == 4 and width != 4:
                    fields[symbol_address(expr.symbol2), width].add(interval.address + pos)
                    # Only the lift's reading of the bytes goes; the bytes are original.
                    del interval.symbolic_expressions[pos]
                    sizes.pop(gtirb.Offset(interval, pos), None)
        unread = {(at, *kind) for kind, places in fields.items() for at in places}
        starts = self.debug_starts = {d.add: self._table_starts(d) for d in self.dispatches}
        labels = sorted(set().union(*starts.values()) | {
            symbol_address(s) for s in module.symbols if isinstance(s.referent, gtirb.DataBlock) and not s.at_end})
        for d in self.dispatches:
            if not starts[d.add]:
                self._refuse(d.address, 'the start of its table is not known')
            positions = set(fields[d.base, d.width])
            for start in starts[d.add]:
                n = bisect_right(labels, start)
                interval = next(iter(module.byte_intervals_on(start)))
                end = interval.address + len(interval.contents)
                table = range(start, min([end, *labels[n:n + 1]]) - d.width + 1, d.width)
                positions.update(table)
                unread.difference_update((at, d.base, d.width) for at in table)
            values = set()
            for at in positions:
                interval = next(iter(module.byte_intervals_on(at)))
                values.add(int.from_bytes(interval.contents[at - interval.address:][:d.width], 'little'))
            half = 1 << 8 * d.width - 1
            places = {v: d.base + 4 * (v - 2 * half if d.signed and v >= half else v) for v in values}
            d.targets = {v: at for v, at in places.items()
                         if any(b in self._members.get(d.block, ()) or b not in self._members
                                for b in module.code_blocks_on(at))}
            if not d.targets:
                self._refuse(d.address, 'no target known for this dispatch')
            if d.width == 2:  # only the range of the known targets, not 65536 entries
                near = [(at - d.base) // 4 for at in d.targets.values()]
                d.low, d.count = min(near), max(near) - min(near) + 1
        # Its bytes would keep the original distance, and whatever code reads them would jump to an old address.
        if unread:
            self._refuse(min(unread)[0], 'no known dispatch reads this jump-table entry')

    # -- the rewrite -----------------------------------------------------

    def plan(self, module):
        """On the fresh lift, before anything moves code or data; blocks keep their identity afterwards."""
        module.aux_data.setdefault('alignment', gtirb.AuxData({}, 'mapping<UUID,uint64_t>'))
        module.aux_data.setdefault('symbolicExpressionSizes', gtirb.AuxData({}, 'mapping<Offset,uint64_t>'))
        self._decoder, self._bodies, self._stores = GtirbInstructionDecoder(module.isa), {}, {}
        members = module.aux_data['functionBlocks'].data.values()
        self._members = {b: group for group in members for b in group}
        self._entries = set().union(*module.aux_data['functionEntries'].data.values())
        # A label of the input (crt1's __wrap_main) is as good as a function entry.
        self._pointers = {b.address for b in self._entries} | {
            symbol_address(s) for s in module.symbols
            if isinstance(s.referent, gtirb.CodeBlock) and not s.name.startswith('.L')}
        self._find(module)
        self._choose_targets(module)
        wanted = {at for d in self.dispatches for at in d.targets.values()}
        with make_modify_cache(module, Function.build_functions(module)) as cache:
            for at in sorted(wanted, reverse=True):
                owner = next(b for b in module.code_blocks_on(at) if b.size)
                if owner.address != at:
                    split_block(cache, owner, at - owner.address)
        self.blocks = {at: next(b for b in module.code_blocks_at(at) if b.size) for at in wanted}
        for d in self.dispatches:
            d.block = next(b for b in module.code_blocks_on(d.add) if b.size)
            d.tail = d.block.address + d.block.size - d.add
            self._connect(module, d, {self.blocks[at] for at in d.targets.values()})
        del self._bodies, self._stores, self._members, self._entries, self._pointers

    def _connect(self, module, d, targets):
        """Add the edges the lift missed, so that all targets get pads. Live registers known only from the
        lift's edges must not hide a register that a new target reads: then the function's masks go."""
        source = next(b for b in module.code_blocks_on(d.address) if b.size)
        known = {e.target for e in source.outgoing_edges if e.label.type == _Type.Branch and not e.label.direct}
        for target in targets - known:
            module.ir.cfg.add(gtirb.Edge(source, target, gtirb.Edge.Label(_Type.Branch, direct=False)))
        masks = module.aux_data['liveRegisterSets'].data if 'liveRegisterSets' in module.aux_data else {}
        at_branch = masks.get(gtirb.Offset(source, d.address - source.address), -1)
        if any(masks.get(gtirb.Offset(t, 0), -1) & ~at_branch for t in targets - known):
            dropped = next(g for g in module.aux_data['functionBlocks'].data.values() if source in g)
            for offset in [o for o in masks if o.element_id in dropped]:
                del masks[offset]
            print(f'[teapot] value translation: new targets of {d.address:#x} read other registers; '
                  'every register is live in its function', flush=True)

    def emit(self, module):
        """One read-only list and one stop per dispatch. Their labels follow the targets from here on."""
        flag = gtirb.Section.Flag
        def section(name, *flags):
            made = gtirb.Section(name=name, module=module, flags={flag.Loaded, flag.Initialized, flag.Readable, *flags})
            set_elf_section_properties(made, SHT_PROGBITS, SHF_ALLOC | (SHF_EXECINSTR if flags else 0))
            return made
        def label(name, block):
            return gtirb.Symbol(f'.L__teapot_value_{name}', payload=block, module=module)
        sizes = module.aux_data['symbolicExpressionSizes'].data
        names = {at: label(f'target_{at:x}', block) for at, block in self.blocks.items()}
        if self.dispatches:
            lists, stops = section('.teapot_value_lists'), section('.teapot_value_stops', flag.Executable)
        # Later passes expect an address on every block: behind the program.
        free = max(b.address + b.size for b in module.byte_intervals if b.address is not None) + 4095 & -4096
        for d in self.dispatches:
            text = f'Teapot: jump-table value without a known target at the dispatch {d.address:#x}\n'.encode()
            # BTI J; MOV X0,#2; ADR X1,text; MOV X2,#len; MOV X8,#write; SVC; UDF
            words = (0xd503249f, 0xd2800040, 0x10000001, 0xd2800002 | len(text) << 5, 0xd2800808, 0xd4000001, 0)
            code = gtirb.ByteInterval(section=stops, address=free, contents=b''.join(w.to_bytes(4, 'little') for w in words) +
                                      text.ljust(len(text) + 3 & ~3, b'\0'))
            stop = label(f'stop_{d.address:x}', gtirb.CodeBlock(byte_interval=code, size=28))
            message = label(f'text_{d.address:x}', gtirb.DataBlock(byte_interval=code, offset=28, size=code.size - 28))
            code.symbolic_expressions[8] = gtirb.SymAddrConst(0, message)
            entries = [d.targets.get(d.low + i & 0xffff) for i in range(d.count)]
            if d.width == 2:
                entries.append(None)  # where the lookup sends every value outside the range
            data = gtirb.ByteInterval(section=lists, address=free + code.size, contents=bytes(4 * len(entries)))
            owner = gtirb.DataBlock(byte_interval=data, size=data.size)
            free = data.address + data.size
            module.aux_data['alignment'].data[owner] = 4
            d.label = label(f'list_{d.address:x}', owner)
            for i, at in enumerate(entries):
                data.symbolic_expressions[4 * i] = gtirb.SymAddrAddr(1, 0, names.get(at, stop), d.label)
                sizes[gtirb.Offset(data, 4 * i)] = 4
        print(f'[teapot] value translation: {len(self.dispatches)} dispatches, {len(self.blocks)} targets', flush=True)


class ValueLookupPass(Pass):
    """Replace each ADD of one text copy. Runs last in its round, so that every
    other pass sees the program's own ADD: taint follows the loaded value."""

    def __init__(self, translation, block_of, reg_manager=None):
        self.translation, self.block_of, self.reg_manager = translation, block_of, reg_manager

    def begin_module(self, module, functions, rewriting_ctx):
        owners = {b: f for f in functions for b in f.get_all_blocks()} if self.reg_manager else {}
        for d in self.translation.dispatches:
            block = self.block_of(d.block)
            offset = block.size - d.tail
            if int.from_bytes(block.contents[offset:offset + 4], 'little') != d.word:
                raise ValueError(f'the dispatch at {d.address:#x} changed before its value translation')
            if self.reg_manager is not None:
                self.reg_manager.analyze(owners[block])
            if d.result in (16, 17):
                known = self._free(owners[block], block, offset // 4) if self.reg_manager is not None else ()
                patch = self._own_spills_patch(d, *known)
            else:
                patch = self._patch(d)
                if self.reg_manager is not None:
                    patch = self.reg_manager.allocate_registers(owners[block], block, offset // 4)(patch)
            rewriting_ctx.replace_at(block, offset, 4, Patch.from_function(patch))

    def _free(self, function, block, index):
        live = {r.name for r in self.reg_manager.live_registers(function, block, index)}
        return [f'x{n}' for n in range(18) if f'x{n}' not in live], 'nzcv' in live

    @staticmethod
    def _lookup(d, pointer):
        value, result, limit = f'w{d.value}', f'w{d.result}', ''
        if d.width == 2:
            short = 'w' + pointer[1:]
            limit = f'''
                    mov {short}, #{d.low & 0xffff}
                    sub {result}, {value}, {short}
                    and {result}, {result}, #0xffff
                    mov {short}, #{d.count}
                    cmp {result}, {short}
                    csel {result}, {result}, {short}, lo
                '''
            value = result
        return f'''
                {limit}
                adrp {pointer}, {d.label.name}
                add {pointer}, {pointer}, :lo12:{d.label.name}
                ldrsw x{d.result}, [{pointer}, {value}, uxtw #2]
                add x{d.result}, {pointer}, x{d.result}
            '''

    @classmethod
    def _patch(cls, d):
        @patch_constraints(scratch_registers=1, clobbers_flags=d.width == 2,
                           reads_registers={f'x{d.value}', f'x{d.result}'})
        def patch(ctx):
            return cls._lookup(d, ctx.scratch_registers[0].name)
        return patch

    @classmethod
    def _own_spills_patch(cls, d, free=(), flags_live=True):
        """For a target in X16 or X17. The rewriter's wrapper works with these two and always ends by giving
        them back, so it would put the old value over the target. Here the patch asks the wrapper for nothing
        and keeps on the shadow stack what it borrows."""
        used = {f'x{d.value}', f'x{d.result}'}
        pointer = next((r for r in free if r not in used), None)
        saved = [] if pointer else [next(r for r in (f'x{n}' for n in range(16)) if r not in used)]
        pointer = pointer or saved[0]
        spill = dict(save_flags=d.width == 2 and flags_live, frame_offset=AARCH64_SHADOW_STACK_ABI_OFFSET,
                     preserve_sp=True, flag_reg=pointer)
        before = AArch64ShadowStackMixin.save_regs_to_shadow_stack(saved, **spill)
        after = AArch64ShadowStackMixin.restore_regs_from_shadow_stack(saved, **spill)

        @patch_constraints()
        def patch(_ctx):
            return before + cls._lookup(d, pointer) + after
        return patch

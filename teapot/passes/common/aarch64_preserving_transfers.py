"""Private, register-preserving landings for long internal AArch64 transfers."""
from bisect import bisect_left, bisect_right

import gtirb
from gtirb_rewriting import _auxdata_offsetmap

from teapot.configs.slots import (
    AARCH64_SHADOW_STACK_INDIRECT_TARGET_OFFSET, AARCH64_SHADOW_STACK_SIZE,
    SCRATCHPAD_FIRST_SPILL_OFFSET,
)
from teapot.parts import LANDING, RESTORE, SHARED_PREFIX, external_symbol
from teapot.utils.misc import new_label_name


# The indirect-target frame uses three eight-byte words (x16, x17, NZCV).
# Its fourth word is unused, including while a target wrapper is active.
SPILL_OFFSET = AARCH64_SHADOW_STACK_INDIRECT_TARGET_OFFSET + 24
# AArch64's wrapper spills occupy the start of FIRST_SPILL. The RV-only
# landing area is unused on AArch64, and already in forwarded_scratch_slots.
TRANSFER_SLOT = SCRATCHPAD_FIRST_SPILL_OFFSET + 4096
SUB_SP = 0xd14003ff | ((AARCH64_SHADOW_STACK_SIZE // 4096) << 10)
ADD_SP = SUB_SP & ~(1 << 30)
SAVE_TEMP = 0xf90003f1 | ((SPILL_OFFSET // 8) << 10)
LOAD_TEMP = SAVE_TEMP | (1 << 22)
RET_IP = 0xd65f0200


def words(*values):
    return b''.join(value.to_bytes(4, 'little') for value in values)


class PreservingTransfers:
    def __init__(self, module):
        self.module = module
        self.landings = {}
        self.returns = []
        self.scratchpad = next(module.symbols_named('scratchpad'), None)

    def landing(self, target):
        block = target.symbol.referent
        if isinstance(block, gtirb.ProxyBlock) and not target.addend and self._is_shared(target.symbol):
            return external_symbol(self.module, target.symbol.name.replace(LANDING, RESTORE))
        if target.addend or target.symbol.at_end or not isinstance(block, gtirb.CodeBlock):
            raise ValueError(f'long internal AArch64 transfer must name a code-block entry: {target.symbol.name}')
        return self._own_landing(block)

    def _own_landing(self, block):
        if block not in self.landings:
            landing = gtirb.CodeBlock(size=8)
            symbol = gtirb.Symbol(
                name=new_label_name(self.module, '.__teapot_ip_restore', block),
                payload=landing, module=self.module)
            self.landings[block] = symbol
        return self.landings[block]

    @staticmethod
    def _is_shared(symbol):
        return symbol.name.startswith(SHARED_PREFIX) and LANDING in symbol.name

    def shared_landings(self):
        """{name: own block} for the landings that other parts of the program need and that do not exist yet."""
        found = {}
        for symbol in sorted(filter(self._is_shared, self.module.symbols), key=lambda symbol: symbol.name):
            name = symbol.name.replace(LANDING, RESTORE)
            if (isinstance(symbol.referent, gtirb.CodeBlock) and
                    next(self.module.symbols_named(name), None) is None):
                if symbol.at_end:
                    raise ValueError(f'{symbol.name}: another part jumps to the end of a block')
                found[name] = symbol.referent
                self._own_landing(symbol.referent)
        return found

    def share(self, landings):
        for name, block in landings.items():
            symbol = gtirb.Symbol(name=name, payload=self.landings[block].referent, module=self.module)
            self.module.aux_data['elfSymbolInfo'].data[symbol] = (0, 'NOTYPE', 'GLOBAL', 'HIDDEN', 0)

    def apply(self, replacements_by_interval):
        # Source replacements have already moved all existing blocks. Anchor
        # explicit call continuations before inserting destination landings.
        return_offsets = {}
        for interval in {interval for interval, _, _ in self.returns}:
            delta = 0
            for replacement in replacements_by_interval[interval]:
                return_offsets[id(replacement)] = replacement.offset + delta + len(replacement.bytes)
                delta += replacement.delta
        for interval, replacement, symbol in self.returns:
            symbol.referent.offset = return_offsets[id(replacement)]
            symbol.referent.byte_interval = interval

        by_interval = {}
        for block, symbol in self.landings.items():
            by_interval.setdefault(block.byte_interval, {}).setdefault(block.offset, []).append((block, symbol))
        for interval, entries in by_interval.items():
            positions = sorted(entries)
            # A hardware call immediately before a padded target returns to
            # this prefix. Keep a marker there as well as at the named target.
            from teapot.arch.aarch64.architecture import AArch64Architecture
            markers = (words(*AArch64Architecture.MAGIC_WORDS),
                       words(0xd50324df, AArch64Architecture.MAGIC_WORDS[1]))
            pads = {pos: next((marker for marker in markers
                              if bytes(interval.contents[pos:pos + len(marker)]) == marker), b'')
                    for pos in positions}
            prefix_sums = [0]
            for pos in positions:
                prefix_sums.append(prefix_sums[-1] + 12 + len(pads[pos]))
            def moved(offset, *, end=False):
                count = (bisect_left if end else bisect_right)(positions, offset)
                return offset + prefix_sums[count]

            data = bytes(interval.contents)
            output = bytearray()
            previous = 0
            for position in positions:
                output += data[previous:position]
                # Ordinary fallthrough skips the private restore; all existing
                # symbols still name the original instruction/marker after it.
                output += pads[position] + words(0x14000003, 0x90000010, 0xf9400210)
                previous = position
            output += data[previous:]

            for table_def in (_auxdata_offsetmap.cfi_directives,
                              _auxdata_offsetmap.live_register_sets):
                table = table_def.get(self.module)
                if table is not None:
                    for block in interval.blocks:
                        if block in table:
                            table[block] = {
                                moved(block.offset + displacement,
                                      end=bool(block.size) and displacement == block.size)
                                - moved(block.offset): value
                                for displacement, value in table[block].items()}
            sizes = self.module.aux_data.get('symbolicExpressionSizes')
            if sizes is not None:
                sizes.data = {
                    gtirb.Offset(interval, moved(key.displacement))
                    if key.element_id is interval else key: size
                    for key, size in sizes.data.items()}
            interval.symbolic_expressions = {
                moved(offset): expression
                for offset, expression in interval.symbolic_expressions.items()}
            for block in tuple(interval.blocks):
                start = moved(block.offset)
                if block.size:
                    block.size = moved(block.offset + block.size, end=True) - start
                block.offset = start
            interval.contents = bytes(output)
            interval.size += prefix_sums[-1]

            for index, position in enumerate(positions):
                offset = position + prefix_sums[index]
                if pads[position]:
                    gtirb.CodeBlock(size=len(pads[position]), offset=offset, byte_interval=interval)
                    offset += len(pads[position])
                skip = gtirb.CodeBlock(size=4, offset=offset, byte_interval=interval)
                target, first = entries[position][0]
                landing = first.referent
                landing.offset = offset + 4
                landing.byte_interval = interval
                for _, alias in entries[position][1:]:
                    alias.referent = landing
                if self.module.ir is not None:
                    self.module.ir.cfg.add(gtirb.Edge(skip, target, gtirb.Edge.Label(gtirb.Edge.Type.Branch)))
                    self.module.ir.cfg.add(gtirb.Edge(landing, target, gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
                # An explicit symbol keeps the printer's skip independent of
                # changes in interval addresses during final layout.
                symbol = gtirb.Symbol(
                    name=new_label_name(self.module, '.L__teapot_ip_continue', target),
                    payload=target, module=self.module)
                interval.symbolic_expressions[offset] = gtirb.SymAddrConst(0, symbol)
                for at, attribute in ((offset + 4, gtirb.SymbolicExpression.Attribute.PAGE),
                                      (offset + 8, gtirb.SymbolicExpression.Attribute.LO12)):
                    interval.symbolic_expressions[at] = gtirb.SymAddrConst(
                        TRANSFER_SLOT, self.scratchpad, {attribute})



def return_pad_predecessor(site, ends):
    """Recognize only our register-restore prefix, including its return marker."""
    from teapot.arch.aarch64.architecture import AArch64Architecture
    interval = site.byte_interval
    markers = (words(*AArch64Architecture.MAGIC_WORDS),
               words(0xd50324df, AArch64Architecture.MAGIC_WORDS[1]))
    position = site.offset
    pads = {position}
    while position >= 20:
        start = position - 20
        raw = bytes(interval.contents[start:position])
        if raw[:8] not in markers or raw[8:] != words(0x14000003, 0x90000010, 0xf9400210):
            break
        skip = interval.symbolic_expressions.get(start + 8)
        hi = interval.symbolic_expressions.get(start + 12)
        lo = interval.symbolic_expressions.get(start + 16)
        if not all(isinstance(e, gtirb.SymAddrConst) for e in (skip, hi, lo)):
            break
        target = skip.symbol.referent
        if (skip.offset or skip.attributes or skip.symbol.at_end or
                not isinstance(target, gtirb.CodeBlock) or target.byte_interval is not interval or
                # Another relaxation iteration can insert a landing before
                # the same target. Older skips still name the original pad,
                # bypassing the newer prefix. All accepted destinations must
                # be one of the marker starts already proved downstream.
                target.offset not in pads or hi.symbol is not lo.symbol or
                hi.symbol.name != 'scratchpad' or hi.offset != TRANSFER_SLOT or lo.offset != TRANSFER_SLOT or
                hi.attributes != {gtirb.SymbolicExpression.Attribute.PAGE} or
                lo.attributes != {gtirb.SymbolicExpression.Attribute.LO12}):
            break
        position = start
        pads.add(position)
    return ends.get(position), pads


def _in_another_part(symbol):
    """A landing of another part of the program. That it is one is checked in the linked program (transfer_audit.py)."""
    return (isinstance(symbol.referent, gtirb.ProxyBlock) and symbol.name.startswith(SHARED_PREFIX) and
            RESTORE in symbol.name)


def is_relaxed_call_to_pad(block, pad_interval, pad_offsets):
    """Check the exact explicit-LR internal-call recipe, never a generic RET."""
    if block is None or block.size < 24:
        return False
    interval = block.byte_interval
    start = block.offset + block.size - 24
    if bytes(interval.contents[start:start + 24]) != words(
            0x9000001e, 0xf90003d0, 0x90000010, 0x91000210, 0x1000001e, RET_IP):
        return False
    expressions = [interval.symbolic_expressions.get(start + n) for n in (0, 4, 8, 12, 16)]
    if not all(isinstance(e, gtirb.SymAddrConst) for e in expressions):
        return False
    hi, lo, target_hi, target_lo, ret = expressions
    destination = ret.symbol.referent
    return (hi.symbol is lo.symbol and hi.symbol.name == 'scratchpad' and
            hi.offset == lo.offset == TRANSFER_SLOT and
            hi.attributes == {gtirb.SymbolicExpression.Attribute.PAGE} and
            lo.attributes == {gtirb.SymbolicExpression.Attribute.LO12} and
            target_hi.symbol is target_lo.symbol and target_hi.offset == target_lo.offset == 0 and
            target_hi.attributes == {gtirb.SymbolicExpression.Attribute.PAGE} and
            target_lo.attributes == {gtirb.SymbolicExpression.Attribute.LO12} and
            (isinstance(target_hi.symbol.referent, gtirb.CodeBlock) or _in_another_part(target_hi.symbol)) and
            not ret.offset and not ret.attributes and not ret.symbol.at_end and
            isinstance(destination, gtirb.CodeBlock) and destination.byte_interval is pad_interval and
            destination.offset in pad_offsets)

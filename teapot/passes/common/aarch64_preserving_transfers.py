"""Private, register-preserving landings for long internal AArch64 transfers."""
from bisect import bisect_left, bisect_right

import gtirb
from gtirb_rewriting import _auxdata_offsetmap

from teapot.configs.slots import (
    AARCH64_SHADOW_STACK_INDIRECT_TARGET_OFFSET, AARCH64_SHADOW_STACK_SIZE,
    SCRATCHPAD_FIRST_SPILL_OFFSET,
)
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
        if target.addend or target.symbol.at_end or not isinstance(block, gtirb.CodeBlock):
            raise ValueError('long internal AArch64 transfer must name a code-block entry')
        if block not in self.landings:
            landing = gtirb.CodeBlock(size=8)
            symbol = gtirb.Symbol(
                name=new_label_name(self.module, '.__teapot_ip_restore', block),
                payload=landing, module=self.module)
            self.landings[block] = symbol
        return self.landings[block]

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
            prefix_size = 12
            def moved(offset, *, end=False):
                count = (bisect_left if end else bisect_right)(positions, offset)
                return offset + prefix_size * count

            data = bytes(interval.contents)
            output = bytearray()
            previous = 0
            for position in positions:
                output += data[previous:position]
                # Ordinary fallthrough skips the private restore; all existing
                # symbols still name the original instruction/marker after it.
                output += words(0x14000003, 0x90000010, 0xf9400210)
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
            interval.size += prefix_size * len(positions)

            for index, position in enumerate(positions):
                offset = position + prefix_size * index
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


import unittest

import gtirb

from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
import test_aarch64_narrow_islands as fixtures


class HalfwordBoundaryTests(unittest.TestCase):
    @staticmethod
    def snapshot(module):
        return (
            {b: (b.offset, b.size) for bi in module.byte_intervals for b in bi.blocks},
            {bi: (bytes(bi.contents), dict(bi.symbolic_expressions)) for bi in module.byte_intervals},
            dict(module.aux_data['symbolicExpressionSizes'].data),
            dict(module.aux_data['encodings'].data),
            {s: (s.referent, s.at_end) for s in module.symbols},
            set(module.ir.cfg),
        )

    @staticmethod
    def raw_fragments():
        _, module, data, cases = fixtures.NarrowIslandTests().fixture(width=2)
        left, = (b for b in data.blocks if b.offset == 2)
        left.size = 1
        right = gtirb.DataBlock(byte_interval=data, offset=3, size=1)
        encodings = module.aux_data['encodings'].data
        encodings.update({left: 'ascii', right: 'string'})
        del data.symbolic_expressions[2]
        del module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(data, 2)]
        return module, data, cases, left, right

    def test_guarded_anonymous_string_fragments_widen(self):
        for opt_in in (False, True):
            with self.subTest(islands=opt_in):
                module, data, cases, left, right = self.raw_fragments()
                islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS) if opt_in else None
                WidenAArch64ByteJumpTablesPass(islands=islands).end_module(module, [])
                self.assertEqual(bytes(data.contents[:8]), bytes.fromhex('00000000 01000000'))
                sizes = module.aux_data['symbolicExpressionSizes'].data
                for pos, target in zip((0, 4), cases):
                    self.assertEqual(sizes[gtirb.Offset(data, pos)], 4)
                    self.assertIs(data.symbolic_expressions[pos].symbol1.referent, target)
                self.assertIsNone(right.byte_interval)
                self.assertEqual((left.offset, left.size), (4, 4))
                self.assertNotIn(left, module.aux_data['encodings'].data)
                self.assertNotIn(right, module.aux_data['encodings'].data)

    def test_semantic_boundaries_in_string_fragments_are_refused(self):
        for change in ('end-label', 'alignment', 'type', 'outside-extent', 'relocation'):
            with self.subTest(change=change):
                module, data, _, left, right = self.raw_fragments()
                if change == 'end-label':
                    gtirb.Symbol('at_split', payload=left, at_end=True, module=module)
                elif change == 'alignment':
                    module.aux_data['alignment'] = gtirb.AuxData({right: 2}, 'mapping<UUID,uint64_t>')
                elif change == 'type':
                    module.aux_data['types'] = gtirb.AuxData({right: 'char'}, 'mapping<UUID,string>')
                elif change == 'outside-extent':
                    right.size += 1
                else:
                    base, = module.symbols_named('loop_case0')
                    target, = module.symbols_named('loop_case1')
                    data.symbolic_expressions[2] = gtirb.SymAddrAddr(4, 0, target, base)
                    module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(data, 2)] = 2
                before = self.snapshot(module)
                with self.assertRaisesRegex(ValueError, r'A64_JUMP_TABLE_FIELD_BOUNDARY.*0x2002.*0x2003'):
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual(self.snapshot(module), before)

    def test_interior_boundary_refuses_before_any_table_edit(self):
        for kind in ('split', 'overlap', 'empty-label'):
            for opt_in in (False, True):
                with self.subTest(boundary=kind, islands=opt_in):
                    _, module, data, _ = fixtures.NarrowIslandTests().fixture(width=2)
                    if kind == 'split':
                        owner, = (b for b in data.blocks if b.offset == 0)
                        owner.size = 1
                    inner = gtirb.DataBlock(byte_interval=data, offset=1, size=int(kind != 'empty-label'))
                    gtirb.Symbol('interior_byte', payload=inner, module=module)
                    before = self.snapshot(module)
                    islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS) if opt_in else None
                    with self.assertRaisesRegex(ValueError, r'A64_JUMP_TABLE_FIELD_BOUNDARY.*0x2000.*0x2001'):
                        WidenAArch64ByteJumpTablesPass(islands=islands).end_module(module, [])
                    self.assertEqual(self.snapshot(module), before)

    def test_field_endpoint_survives_widening(self):
        _, module, data, _ = fixtures.NarrowIslandTests().fixture(width=2)
        marker = gtirb.DataBlock(byte_interval=data, offset=2, size=0)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertIs(marker.byte_interval, data)
        self.assertEqual(marker.offset, 4)
        sizes = module.aux_data['symbolicExpressionSizes'].data
        self.assertEqual([sizes[gtirb.Offset(data, n)] for n in (0, 4)], [4, 4])

    def test_unproved_retained_lookup_preserves_other_table(self):
        module, _, _, _, _ = self.raw_fragments()
        other_ir, other, _, _ = fixtures.NarrowIslandTests().fixture(width=2)
        setup, = next(iter(other.aux_data['functionEntries'].data.values()))
        del setup.byte_interval.symbolic_expressions[4]
        for bi in other.byte_intervals:
            bi.address += 0x10000
        for section in list(other.sections):
            section.module = module
        for symbol in list(other.symbols):
            symbol.module = module
        module.ir.cfg.update(other_ir.cfg)
        for name, aux in other.aux_data.items():
            if isinstance(aux.data, dict) and name in module.aux_data:
                module.aux_data[name].data.update(aux.data)

        before = self.snapshot(module)
        islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS)
        with self.assertRaisesRegex(ValueError, 'unproved original table address or index bound'):
            WidenAArch64ByteJumpTablesPass(islands=islands).end_module(module, [])
        self.assertEqual(self.snapshot(module), before)

"""Clang's narrow displacements can describe more than 256 switch cases."""
import unittest
import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder

from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass as Pass
import test_widen_aarch64_byte_jump_tables as fixtures


class ClangSwitchBoundTests(unittest.TestCase):
    def test_fragmented_300_entry_byte_table_is_widened_completely(self):
        _, module, _, guard, _, data, blocks, cases, suffix = fixtures.WidenByteJumpTablesTests().loop_fixture()
        for block in blocks:
            block.byte_interval = None
        owner = gtirb.DataBlock(offset=0, size=300, byte_interval=data)
        next(module.symbols_named('loop_table')).referent = owner
        suffix.offset = 300
        data.contents = bytes([0, 1]) * 150 + b'end'
        data.size = len(data.contents)
        symbols = [gtirb.Symbol('large_case' + str(i), payload=case, module=module)
                   for i, case in enumerate(cases)]
        base = symbols[0]
        data.symbolic_expressions = {0: gtirb.SymAddrAddr(4, 0, base, base),
                                    299: gtirb.SymAddrAddr(4, 0, symbols[1], base)}
        module.aux_data['symbolicExpressionSizes'].data = {
            gtirb.Offset(data, pos): 1 for pos in (0, 299)}
        compare = 0x7100001f | (8 << 5) | (299 << 10)
        guard.byte_interval.contents[guard.offset:guard.offset + 4] = compare.to_bytes(4, 'little')
        Pass().end_module(module, [])
        self.assertEqual(owner.size, 1200)
        self.assertGreaterEqual(suffix.offset, 1200)
        self.assertEqual(suffix.offset % 16, 300 % 16)
        self.assertEqual(bytes(suffix.contents), b'end')
        self.assertEqual(len(data.symbolic_expressions), 300)
        self.assertTrue(all(module.aux_data['symbolicExpressionSizes'].data[
            gtirb.Offset(data, pos)] == 4 for pos in range(0, 1200, 4)))

    def test_scheduled_guard_keeps_index_and_flags_proven(self):
        # The three positive sequences occur in the original 403 Clang lift.
        cases = [
            ('807 cases', 8, [0x11000408, 0x710c991f, 0x54000788], 807),
            ('ADD after compare', 11,
             [0x5100a54b, 0x92403d2a, 0x7100f17f, 0x0b0a0116, 0x54000608], 61),
            ('MOV before compare', 10,
             [0x1100052a, 0x52800028, 0x7107915f, 0x54000168], 485),
            ('X definition has unknown high half', 8,
             [0x91000408, 0x710c991f, 0x54000788], None),
            ('index changed after compare', 8,
             [0x11000408, 0x710c991f, 0x11000508, 0x54000788], None),
            ('flags changed after compare', 8,
             [0x11000408, 0x710c991f, 0x2b0a0116, 0x54000788], None),
        ]
        for name, register, words, expected in cases:
            with self.subTest(name=name):
                _, module, _, guard, dispatch, _, _, _, _ = fixtures.WidenByteJumpTablesTests().loop_fixture()
                interval = gtirb.ByteInterval(address=0x4000, section=guard.section,
                    contents=b''.join(word.to_bytes(4, 'little') for word in words))
                guard.byte_interval, guard.offset, guard.size = interval, 0, len(interval.contents)
                load = int.from_bytes(dispatch.contents[:4], 'little')
                load = ((load & ~(31 << 16)) | (register << 16) | (1 << 13))
                decoder = GtirbInstructionDecoder(module.isa)
                self.assertEqual(Pass._index_bound(dispatch, 0, load,
                    lambda block: tuple(decoder.get_instructions(block))), expected)


if __name__ == '__main__':
    unittest.main()

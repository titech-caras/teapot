"""Value maps preserve raw data and refuse unsupported local branch arithmetic."""
import unittest
from unittest.mock import patch

import gtirb
from teapot.arch import AArch64Architecture
from teapot.arch.aarch64.value_translation import AArch64ValueTranslationPass
from teapot.pipeline import InstrumentationOptions
from test_live_register_preservation import make_module
import test_widen_aarch64_byte_jump_tables as fixtures
from gtirb_rewriting.abi import _ABIS, _ARM64_ELF


class ValueTranslationTests(unittest.TestCase):
    def apply(self, module):
        # Table-pass-only tests link without Teapot's scratchpad runtime.
        with patch.dict(_ABIS, {(module.isa, module.file_format): _ARM64_ELF()}):
            value = AArch64ValueTranslationPass()
            value.end_module(module, [])
            return value

    def fixture(self, signed=True):
        ir, module, _, _, dispatch, data, _, cases, _ = fixtures.WidenByteJumpTablesTests().loop_fixture(partial=True)
        if not signed:
            dispatch.byte_interval.contents[28:32] = (0x8b090969).to_bytes(4, 'little')
        return module, dispatch, data

    def test_raw_table_and_original_load_survive_partial_lift(self):
        for signed in (False, True):
            with self.subTest(signed=signed):
                module, dispatch, data = self.fixture(signed)
                original_data = bytes(data.contents)
                original_load = bytes(dispatch.contents[:4])
                value = self.apply(module)
                self.assertEqual(bytes(data.contents), original_data)
                self.assertEqual(bytes(dispatch.contents[:4]), original_load)
                self.assertFalse(data.symbolic_expressions)
                self.assertEqual(len(value.records), 1)
                self.assertEqual(value.records[0]['signed'], signed)
                self.assertEqual(value.records[0]['entries'], 256)
                self.assertEqual(value.records[0]['list_bytes'], 1024)
                self.assertGreater(value.records[0]['stop_values'], 0)

    def test_bad_local_branch_arithmetic_is_refused(self):
        # A received pointer plus a constant is not an ordinary pointer BR.
        words = [0x91001009, 0xd61f0120]  # ADD x9,x0,#4; BR x9
        _, module, _, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64,
                                          b''.join(w.to_bytes(4, 'little') for w in words))
        with self.assertRaisesRegex(ValueError, '0x1004: unrecognized arithmetic'):
            self.apply(module)

    def test_unchanged_received_and_loaded_pointer_branches(self):
        for words in ([0xd61f0000], [0xf9400009, 0xd61f0120]):
            with self.subTest(words=words):
                _, module, block, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64,
                    b''.join(w.to_bytes(4, 'little') for w in words))
                original = bytes(block.contents)
                value = self.apply(module)
                self.assertEqual(bytes(block.contents), original)
                self.assertEqual(value.records, [])

    def test_spilled_pointer_is_a_documented_local_boundary(self):
        # No interprocedural/memory provenance analysis is part of this mode.
        words = [0x91001009, 0xf9000be9, 0xf9400be9, 0xd61f0120]
        _, module, _, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64,
                                          b''.join(w.to_bytes(4, 'little') for w in words))
        self.apply(module)

    def test_unknown_values_have_a_per_dispatch_stop(self):
        module, _, _ = self.fixture()
        value = self.apply(module)
        table = next(s for s in module.sections if s.name.startswith('.teapot.values.'))
        interval, = table.byte_intervals
        self.assertEqual(len(interval.contents), 1024)
        self.assertEqual(len(interval.symbolic_expressions), 256)
        unknown = interval.symbolic_expressions[4 * 100].symbol1
        self.assertTrue(unknown.name.startswith('.L__teapot_value_stop_'))
        message = bytes(unknown.referent.byte_interval.contents[36:])
        self.assertIn(value.records[0]['dispatch'].encode(), message)

    def test_halfword_is_explicitly_pending_in_step_a(self):
        module, dispatch, _ = self.fixture()
        dispatch.byte_interval.contents[20:24] = (0x78685949).to_bytes(4, 'little')
        dispatch.byte_interval.contents[28:32] = (0x8b29a969).to_bytes(4, 'little')
        with self.assertRaisesRegex(ValueError, 'halfword.*pending'):
            self.apply(module)

    def test_option_off_retains_the_existing_pass(self):
        from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
        self.assertFalse(InstrumentationOptions().aarch64_value_translation)
        arch = AArch64Architecture()
        self.assertIsInstance(arch.normalize_passes(None, None)[-1], WidenAArch64ByteJumpTablesPass)
        object.__setattr__(arch, 'value_translation', True)
        self.assertIsInstance(arch.normalize_passes(None, None)[-1], AArch64ValueTranslationPass)


if __name__ == '__main__':
    unittest.main()

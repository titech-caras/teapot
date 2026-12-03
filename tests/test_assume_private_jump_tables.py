"""The explicit assumption bypasses only table-base lifetime uncertainty."""
import contextlib
import io
import unittest

import gtirb

from teapot.pipeline import InstrumentationOptions
from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
import test_widen_aarch64_byte_jump_tables as fixtures


class PrivateTableOptionTests(unittest.TestCase):
    def fixture(self, reason):
        factory = fixtures.WidenByteJumpTablesTests()
        if reason == 'call':
            module, _, entries = factory.call_exit_fixture(external='unknown_external', register=1)
        else:
            ir, module, setup, _, _, _, entries, cases, _ = factory.loop_fixture(register=1)
            if reason == 'unknown base':
                setup.byte_interval.symbolic_expressions.pop(4)
            else:
                case = cases[0]
                for edge in list(case.outgoing_edges):
                    ir.cfg.discard(edge)
                if reason == 'return':
                    case.byte_interval.contents[case.offset:case.offset + 4] = (0xd65f03c0).to_bytes(4, 'little')
                else:
                    ir.cfg.add(gtirb.Edge(case, gtirb.ProxyBlock(module=module),
                                         gtirb.Edge.Label(gtirb.Edge.Type.Branch)))
        return module, entries

    def test_opt_in_is_limited_to_lifetime_and_warns_once(self):
        self.assertFalse(InstrumentationOptions().assume_private_jump_tables)
        for reason in ('call', 'return', 'exit', 'unknown base'):
            for enabled in (False, True):
                with self.subTest(reason=reason, enabled=enabled):
                    module, entries = self.fixture(reason)
                    widening = WidenAArch64ByteJumpTablesPass(assume_private_jump_tables=enabled)
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        widening.end_module(module, [])
                    expected = enabled and reason in ('call', 'return', 'exit')
                    self.assertEqual([entry.size for entry in entries], [4, 4] if expected else [1, 1], output.getvalue())
                    warnings = [line for line in output.getvalue().splitlines()
                                if 'WARNING: --assume-private-jump-tables' in line]
                    self.assertEqual(len(warnings), int(expected))
                    if reason == 'unknown base':
                        self.assertIn('unproved table base', output.getvalue())


if __name__ == '__main__':
    unittest.main()

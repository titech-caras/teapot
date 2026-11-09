"""AArch64 DIFT capture of an Initial-Exec GOT load keeps a linkable address."""
import unittest

import gtirb

from teapot.arch.aarch64.operands import AArch64OperandMixin

A = gtirb.SymbolicExpression.Attribute


class AArch64TlsCaptureTests(unittest.TestCase):
    def setUp(self):
        self.symbol = gtirb.Symbol("tls_var", payload=gtirb.ProxyBlock())

    def displacement(self, attributes):
        return AArch64OperandMixin.aarch64_symbolic_disp(gtirb.SymAddrConst(0, self.symbol, attributes))

    def test_initial_exec_got_slot_keeps_the_encoded_offset(self):
        # :gottprel_lo12: has no ADD form; ":lo12:tls_var" would be an absolute
        # relocation against a thread-local symbol, which no linker accepts.
        self.assertIsNone(self.displacement({A.GOT, A.TPREL, A.LO12}))

    def test_other_lo12_operands_are_unchanged(self):
        self.assertEqual(self.displacement({A.LO12}), ":lo12:tls_var")
        self.assertEqual(self.displacement({A.GOT, A.LO12}), ":lo12:tls_var")


if __name__ == "__main__":
    unittest.main()

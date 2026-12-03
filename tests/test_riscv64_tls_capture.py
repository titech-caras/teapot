"""RISC-V DIFT capture of thread-local accesses: Initial-Exec GOT slots and Local-Exec TP offsets."""
import unittest

import gtirb
from teapot.utils.decoder import CachedGtirbInstructionDecoder

from teapot.arch import RISCV64Architecture
from test_live_register_preservation import make_module

A = gtirb.SymbolicExpression.Attribute


class Riscv64TlsCaptureTests(unittest.TestCase):
    def capture(self, code, expressions, index):
        arch = RISCV64Architecture()
        _, module, block, abi, _ = make_module(arch, gtirb.Module.ISA.ValidButUnsupported, bytes.fromhex(code))
        tls_var = gtirb.Symbol('tls_var', payload=gtirb.ProxyBlock(module=module), module=module)
        anchor = gtirb.Symbol('.L_high', payload=gtirb.CodeBlock(size=0, byte_interval=block.byte_interval),
                              module=module)
        for offset, attributes in expressions:
            symbol = anchor if A.PCREL in attributes else tls_var
            block.byte_interval.symbolic_expressions[offset] = gtirb.SymAddrConst(0, symbol, attributes)
        inst = list(CachedGtirbInstructionDecoder(module.isa).get_instructions(block))[index]
        operand = arch.memory_operand(inst)
        expression = arch.mem_operand_address_expression(block, inst, operand, inst.address - block.address)
        return arch.mem_operand_address_snippet(abi, inst, 't0', 't1', operand, mem_symexpr=expression)

    def test_initial_exec_got_slot(self):
        # auipc a4, 0; ld a4, 0(a4); ret
        asm = self.capture('170700000337070067800000', [(0, {A.GOT, A.TPREL}), (4, {A.PCREL, A.LO})], 1)
        self.assertIn('%tls_ie_pcrel_hi(tls_var)', asm)

    def test_local_exec_tp_offset(self):
        # lw a1, 0(tp); ret
        asm = self.capture('8325020067800000', [(0, {A.TPREL, A.LO})], 0)
        self.assertIn('addi t0, tp, %tprel_lo(tls_var)', asm)
        self.assertNotIn('%hi(tls_var)', asm)


if __name__ == '__main__':
    unittest.main()

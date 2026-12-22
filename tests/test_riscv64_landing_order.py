"""A landing restores t0/t1 before the block's own first instruction, also when that is an AUIPC."""
from contextlib import redirect_stdout
import io
import unittest

import gtirb
from gtirb_rewriting import Assembler, PassManager

from teapot.arch import RISCV64Architecture
from teapot.passes.preprocessing.riscv64_landing_pads_pass import RISCV64LandingPadsPass
from teapot.preprocess.copy_section import copy_section
from teapot.utils.decoder import CachedGtirbInstructionDecoder
from test_live_register_preservation import make_module

A = gtirb.SymbolicExpression.Attribute


class RISCV64LandingOrderTests(unittest.TestCase):
    def test_restore_precedes_leading_auipc(self):
        for register in ("t0", "t1", "a5"):
            for use in ("addi {0},{0},0", "lw {0},0({0})"):
                with self.subTest(register=register, use=use), redirect_stdout(io.StringIO()):
                    self.check(register, use.format(register))

    def check(self, register, use):
        arch = RISCV64Architecture()
        ir, module, block, _, _ = make_module(
            arch, gtirb.Module.ISA.ValidButUnsupported, bytes.fromhex("67800000"))
        assembler = Assembler(module)
        assembler.assemble(f".option norvc\nauipc {register},0\n{use}\nret")
        code = assembler.finalize().text_section.data
        interval = block.byte_interval
        interval.contents, interval.size, block.size = code, len(code), len(code)
        anchor = gtirb.Symbol(".L_high", payload=gtirb.CodeBlock(size=0, byte_interval=interval), module=module)
        target = gtirb.Symbol("table", payload=gtirb.ProxyBlock(module=module), module=module)
        gtirb.Symbol("scratchpad", payload=gtirb.ProxyBlock(module=module), module=module)
        interval.symbolic_expressions.update({
            0: gtirb.SymAddrConst(0, target, {A.PCREL, A.HI}),
            4: gtirb.SymAddrConst(0, anchor, {A.PCREL, A.LO})})
        transient, _, _, mapping = copy_section(block.section, ".teapot_transient")
        decoder = CachedGtirbInstructionDecoder(module.isa)
        passes = PassManager()
        passes.add(RISCV64LandingPadsPass(
            block.section, transient, mapping, arch, {block.uuid}, decoder=decoder))
        passes.run(ir)

        landing = next(module.symbols_named(arch.landing_pad_entry_label(block.uuid))).referent
        order = [(inst.mnemonic, inst.op_str.split(",")[0])
                 for piece in sorted((b for b in landing.byte_interval.blocks if b.size), key=lambda b: b.offset)
                 for inst in decoder.get_instructions(piece)]
        self.assertEqual(landing.offset, 0)
        self.assertEqual(order[0][1], "tp")
        restores = [i for i, inst in enumerate(order) if inst == ("ld", "t1")]
        self.assertEqual(len(restores), 2)
        self.assertGreater(order.index(("auipc", register)), restores[-1])


if __name__ == "__main__":
    unittest.main()

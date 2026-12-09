"""Compiler canary forms the slot analysis missed in the 12-09 build pilot (Lin 2026-12-10): a copy of the
guard's address, a slot beyond the displacement range reached through sp/fp + constant, and Clang RV64's
spilled guard address. Each is recognised exactly; anything else keeps the existing refusal."""
import unittest

import gtirb

from teapot.arch import AArch64Architecture, RISCV64Architecture
from teapot.passes.common.canary_slot_analysis import UnsupportedCanarySlot
import test_canary_slots as canary_tests
from test_canary_slots import FALL, BRANCH, CALL, RETURN, X64_GCC_EDGES

RV_EDGES = [(0, 1, FALL), (1, 2, FALL), (1, 3, BRANCH), (2, None, RETURN), (3, None, CALL)]


class CanaryCompilerFormTests(unittest.TestCase):
    def setUp(self):
        helper = canary_tests.CanarySlotTests()
        self.sites, self.guard_got, self.rv_guard_lo = helper.sites, helper.guard_got, helper.rv_guard_lo

    def test_aarch64_gcc_copies_the_guard_address(self):
        # GCC (aarch64 tg_s01_body, tg_s02_load): `mov x0, x2` before the epilogue's guard load.
        arch = AArch64Architecture()
        chunks = ["sub sp, sp, #0x30\nadrp x1, 0\nldr x1, [x1]\nldr x2, [x1]\nstr x2, [sp, #0x18]\nmov x2, #0\n"
                  "adrp x2, 0\nldr x2, [x2]\nmov x0, x2\nldr x2, [sp, #0x18]\nldr x1, [x0]\nsubs x2, x2, x1\n"
                  "b.ne 1f\n1:", "add sp, sp, #0x30\nret", "blr x0"]
        expressions = [(0, 2, self.guard_got), (0, 7, self.guard_got)]
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES, expressions),
                         [(0, 5, "sp", 0x18, True), (0, 9, "sp", 0x18, False), (0, 10, "sp", 0x18, True),
                          (1, 0, "sp", 0x18, False)])
        # A copy from a register that does not hold the address is not the guard.
        chunks[0] = chunks[0].replace("mov x0, x2", "mov x0, x3")
        with self.assertRaisesRegex(UnsupportedCanarySlot, "function exit"):
            self.sites(arch, chunks, X64_GCC_EDGES, expressions)

    def test_aarch64_large_frame_slot_through_sp_plus_constant(self):
        # GCC run-dumper print_output: a 64 KiB frame puts the canary at sp + 0x10008.
        arch = AArch64Architecture()
        chunks = ["sub sp, sp, #0x10, lsl #12\nsub sp, sp, #0x10\nadrp x4, 0\nldr x4, [x4]\n"
                  "add x5, sp, #0x10, lsl #12\nldr x6, [x4]\nstr x6, [x5, #8]\nmov x6, #0\n"
                  "adrp x0, 0\nldr x0, [x0]\nadd x2, sp, #0x10, lsl #12\nldr x3, [x2, #8]\nldr x1, [x0]\n"
                  "subs x3, x3, x1\nb.ne 1f\n1:",
                  "add sp, sp, #0x10\nadd sp, sp, #0x10, lsl #12\nret", "blr x0"]
        expressions = [(0, 3, self.guard_got), (0, 9, self.guard_got)]
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES, expressions),
                         [(0, 7, "sp", 0x10008, True), (0, 11, "sp", 0x10008, False),
                          (0, 12, "sp", 0x10008, True), (1, 0, "sp", 0x10008, False)])
        # sp moves between the derivation and the store: the register no longer names sp + c.
        moved = chunks[0].replace("ldr x6, [x4]\nstr x6", "ldr x6, [x4]\nsub sp, sp, #0x10\nstr x6")
        self.assertEqual(self.sites(arch, [moved] + chunks[1:], X64_GCC_EDGES,
                                    [(0, 3, self.guard_got), (0, 10, self.guard_got)]), [])

    def test_riscv_large_frame_slots_through_lui_and_add(self):
        # Clang bzip2-shared testf: `lui a2, 2; add a2, a2, sp; sd a1, 0x7b0(a2)`.
        arch = RISCV64Architecture()
        chunks = ["auipc s3, 0\nld s3, 0(s3)",
                  "lui a1, 2\naddiw a1, a1, 0x620\nsub sp, sp, a1\nld a1, 0(s3)\nlui a2, 2\nadd a2, a2, sp\n"
                  "sd a1, 0x7b0(a2)\nli a1, 0\nlui a2, 2\nadd a2, a2, sp\nld a3, 0x7b0(a2)\nld a1, 0(s3)\n"
                  "xor a1, a1, a3\nbnez a1, 1f\n1:",
                  "lui a1, 2\naddiw a1, a1, 0x620\nadd sp, sp, a1\nret", "jalr ra, a0, 0"]
        self.assertEqual(self.sites(arch, chunks, RV_EDGES, [(0, 1, self.rv_guard_lo)]),
                         [(1, 7, "sp", 0x27b0, True), (1, 10, "sp", 0x27b0, False), (1, 11, "sp", 0x27b0, True),
                          (2, 2, "sp", 0x27b0, False)])
        # GCC mainSort: the store goes through s0 = lui + addi + (sp + 256); the check through a5.
        chunks = ["auipc a7, 0\nld a7, 0(a7)",
                  "lui t0, 0xfffff\nadd sp, sp, t0\nlui a5, 1\naddi s0, a5, 440\naddi a5, sp, 256\nadd s0, s0, a5\n"
                  "ld a5, 0(a7)\nsd a5, 0(s0)\nli a5, 0\nlui a5, 1\naddi a4, sp, 256\naddi a5, a5, 440\n"
                  "add a5, a5, a4\nld a4, 0(a5)\nld a5, 0(a7)\nxor a5, a5, a4\nbnez a5, 1f\n1:",
                  "lui t0, 1\nadd sp, sp, t0\nret", "jalr ra, a0, 0"]
        self.assertEqual(self.sites(arch, chunks, RV_EDGES, [(0, 1, self.rv_guard_lo)]),
                         [(1, 8, "s0", 0, True), (1, 13, "sp", 0x12b8, False), (1, 14, "sp", 0x12b8, True),
                          (2, 1, "sp", 0x12b8, False)])

    def test_riscv_gcc_s0_without_a_frame_pointer_is_an_ordinary_register(self):
        # GCC bzip2-shared compressStream: no frame pointer, `lui s0, 1; addi a4, s0, 1016; add a4, a4, sp`.
        # s0 is never set from sp alone here, so its constant is tracked; a function that does set it
        # from sp (a frame pointer) keeps s0 as an address base of its own, and the same arithmetic
        # then names no slot (no store is recognised).
        arch = RISCV64Architecture()
        body = ("lui t0, 0xfffff\nlui s0, 1\naddi a4, s0, 1016\nadd sp, sp, t0\nld a5, 0(s10)\nadd a4, a4, sp\n"
                "sd a5, 0(a4)\nli a5, 0\nlui a5, 1\naddi a5, a5, 1016\nadd a5, a5, sp\nld a4, 0(a5)\n"
                "ld a5, 0(s10)\nxor a5, a5, a4\nbnez a5, 1f\n1:")
        chunks = ["auipc s10, 0\nld s10, 0(s10)", body, "lui t0, 1\nadd sp, sp, t0\nret", "jalr ra, a0, 0"]
        self.assertEqual(self.sites(arch, chunks, RV_EDGES, [(0, 1, self.rv_guard_lo)]),
                         [(1, 7, "sp", 0x13f8, True), (1, 11, "sp", 0x13f8, False), (1, 12, "sp", 0x13f8, True),
                          (2, 1, "sp", 0x13f8, False)])
        chunks[1] = "addi s0, sp, 0\n" + body
        self.assertEqual(self.sites(arch, chunks, RV_EDGES, [(0, 1, self.rv_guard_lo)]), [])

    def rv_spill_chunks(self, between=""):
        # Clang RV64 BZ2_decompress: the guard's address is spilled to 136(sp) and reloaded after calls.
        return ["auipc a1, 0\nld a1, 0(a1)",
                f"addi sp, sp, -240\nsd a1, 136(sp)\nld a1, 0(a1)\nsd a1, 224(sp)\nli a1, 0\n{between}"
                "jalr ra, a0, 0",
                "ld a1, 136(sp)\nld a1, 0(a1)\nld a2, 224(sp)\nbne a1, a2, 1f\n1:",
                "addi sp, sp, 240\nret", "jalr ra, a0, 0"]

    RV_SPILL_EDGES = [(0, 1, FALL), (1, None, CALL), (1, 2, FALL), (2, 3, FALL), (2, 4, BRANCH),
                      (3, None, RETURN), (4, None, CALL)]

    def test_riscv_clang_reloads_the_spilled_guard_address(self):
        arch = RISCV64Architecture()
        self.assertEqual(self.sites(arch, self.rv_spill_chunks(), self.RV_SPILL_EDGES, [(0, 1, self.rv_guard_lo)]),
                         [(1, 4, "sp", 224, True), (2, 2, "sp", 224, False), (2, 3, "sp", 224, True),
                          (3, 0, "sp", 224, False)])

    def test_riscv_overwritten_spill_is_not_the_guard_address(self):
        arch = RISCV64Architecture()
        for between in ("sd a0, 136(sp)\n", "sw a0, 140(sp)\n", "addi sp, sp, -16\naddi sp, sp, 16\n"):
            with self.subTest(between=between):
                with self.assertRaisesRegex(UnsupportedCanarySlot, "function exit"):
                    self.sites(arch, self.rv_spill_chunks(between), self.RV_SPILL_EDGES, [(0, 1, self.rv_guard_lo)])


if __name__ == "__main__":
    unittest.main()

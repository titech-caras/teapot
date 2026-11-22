"""Stack-protector canary slots are poisoned from their store to each epilogue check (Lin 2026-11-22)."""
from contextlib import redirect_stdout
import io
import unittest

import gtirb
from gtirb_functions import Function
from gtirb_rewriting import Assembler, PassManager, X86Syntax
from teapot.liveness import LiveRegisterManager
from teapot.utils.decoder import CachedGtirbInstructionDecoder
from teapot.arch.decoders import x64_decoder

from teapot.arch import AArch64Architecture, RISCV64Architecture, X64Architecture
from teapot.passes.common.asan_stack_pass import AsanStackPass
from teapot.passes.common.canary_slot_analysis import CanarySlotAnalysis, UnsupportedCanarySlot
from teapot.passes.preprocessing.import_symbols_pass import ImportSymbolsPass
from test_live_register_preservation import make_module
from runtime_contract_support import fixture_layout

ATTRS = gtirb.SymbolicExpression.Attribute
FALL, BRANCH, CALL, RETURN = (gtirb.Edge.Type.Fallthrough, gtirb.Edge.Type.Branch, gtirb.Edge.Type.Call,
                              gtirb.Edge.Type.Return)
ISAS = {"x64": gtirb.Module.ISA.X64, "aarch64": gtirb.Module.ISA.ARM64,
        "riscv64": gtirb.Module.ISA.ValidButUnsupported}

# GCC -fstack-protector-strong shapes: prologue store, epilogue check, __stack_chk_fail.
X64_GCC = ["push rbx\nsub rsp, 0x20\nmov rax, qword ptr fs:[0x28]\nmov qword ptr [rsp+0x18], rax\nxor eax, eax\n"
           "mov rdx, qword ptr [rsp+0x18]\nsub rdx, qword ptr fs:[0x28]\njne 1f\n1:",
           "add rsp, 0x20\npop rbx\nret", "call rax"]
X64_GCC_EDGES = [(0, 1, FALL), (0, 2, BRANCH), (1, None, RETURN), (2, None, CALL)]


class CanarySlotTests(unittest.TestCase):
    def make_function(self, arch, chunks, edges, expressions=()):
        """Blocks from assembly chunks; expressions: (block, instruction index, factory(module, blocks))."""
        ir, module, first, abi, _ = make_module(arch, ISAS[arch.name], b"\0" * 4)
        interval = first.byte_interval
        contents, blocks = bytearray(), []
        for index, chunk in enumerate(chunks):
            assembler = Assembler(module)
            assembler.assemble(chunk, X86Syntax.INTEL)
            data = assembler.finalize().text_section.data
            block = first if index == 0 else gtirb.CodeBlock(byte_interval=interval)
            block.offset, block.size = len(contents), len(data)
            contents.extend(data)
            blocks.append(block)
        interval.contents = contents
        interval.size = len(contents)
        function_id = next(iter(module.aux_data["functionBlocks"].data))
        module.aux_data["functionBlocks"].data[function_id] = set(blocks)
        for source, target, kind in edges:
            destination = gtirb.ProxyBlock(module=module) if target is None else blocks[target]
            ir.cfg.add(gtirb.Edge(blocks[source], destination, gtirb.Edge.Label(kind)))
        decoder = CachedGtirbInstructionDecoder(module.isa)
        for block_index, instruction_index, factory in expressions:
            block = blocks[block_index]
            inst = list(decoder.get_instructions(block))[instruction_index]
            interval.symbolic_expressions[block.offset + inst.address - block.address] = factory(module, blocks)
        return ir, module, blocks, next(iter(Function.build_functions(module))), decoder, abi

    def sites(self, arch, chunks, edges, expressions=()):
        _, _, blocks, function, decoder, _ = self.make_function(arch, chunks, edges, expressions)
        return sorted((blocks.index(site.block), site.instruction_index, site.base.name, site.displacement,
                       site.poison) for site in CanarySlotAnalysis(arch, decoder).analyze(function))

    @staticmethod
    def guard_got(module, blocks):
        """AArch64 :got_lo12: through a .got data label holding the guard, as DDisasm lifts it."""
        guard = gtirb.Symbol(name="__stack_chk_guard", payload=gtirb.ProxyBlock(module=module), module=module)
        slot = gtirb.DataBlock(size=8, byte_interval=gtirb.ByteInterval(
            address=0x9000, contents=bytes(8), section=gtirb.Section(name=".got", module=module)))
        slot.byte_interval.symbolic_expressions[0] = gtirb.SymAddrConst(0, guard)
        return gtirb.SymAddrConst(0, gtirb.Symbol(name=".L_got", payload=slot, module=module),
                                  {ATTRS.GOT, ATTRS.LO12})

    def test_x64_gcc_and_clang_checks(self):
        arch = X64Architecture()
        self.assertEqual(self.sites(arch, X64_GCC, X64_GCC_EDGES),
                         [(0, 4, "rsp", 0x18, True), (0, 5, "rsp", 0x18, False)])
        clang = ["push rbp\nmov rbp, rsp\nsub rsp, 0x20\nmov rax, qword ptr fs:[0x28]\nmov qword ptr [rbp-8], rax\n"
                 "mov rax, qword ptr fs:[0x28]\ncmp rax, qword ptr [rbp-8]\njne 1f\n1:",
                 "add rsp, 0x20\npop rbp\nret", "call rax"]
        self.assertEqual(self.sites(arch, clang, X64_GCC_EDGES),
                         [(0, 5, "rbp", -8, True), (0, 6, "rbp", -8, False)])

    def test_aarch64_got_guard(self):
        arch = AArch64Architecture()
        chunks = ["sub sp, sp, #0x30\nadrp x2, 0\nldr x2, [x2]\nldr x3, [x2]\nstr x3, [sp, #0x28]\nmov x3, #0\n"
                  "adrp x1, 0\nldr x1, [x1]\nldr x3, [sp, #0x28]\nldr x2, [x1]\nsubs x3, x3, x2\nb.ne 1f\n1:",
                  "add sp, sp, #0x30\nret", "blr x0"]
        expressions = [(0, 2, self.guard_got), (0, 7, self.guard_got)]
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES, expressions),
                         [(0, 5, "sp", 0x28, True), (0, 8, "sp", 0x28, False)])
        # Without the GOT relocation the same load is not the guard.
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES), [])

    def test_aarch64_merged_epilogue_tail_clears_before_both_reloads(self):
        # GCC cross-jumping: two paths reload slot and guard, then share the SUBS.
        arch = AArch64Architecture()
        reload = "adrp x1, 0\nldr x1, [x1]\nldr x3, [sp, #0x28]\nldr x2, [x1]"
        chunks = ["sub sp, sp, #0x30\nadrp x2, 0\nldr x2, [x2]\nldr x3, [x2]\nstr x3, [sp, #0x28]\nmov x3, #0\n"
                  "cbz x0, 1f\n1:", reload + "\nb 1f\n1:", reload, "subs x3, x3, x2\nb.ne 1f\n1:",
                  "add sp, sp, #0x30\nret", "blr x0"]
        edges = [(0, 1, FALL), (0, 2, BRANCH), (1, 3, BRANCH), (2, 3, FALL), (3, 4, FALL), (3, 5, BRANCH),
                 (4, None, RETURN), (5, None, CALL)]
        expressions = [(0, 2, self.guard_got), (1, 1, self.guard_got), (2, 1, self.guard_got)]
        self.assertEqual(self.sites(arch, chunks, edges, expressions),
                         [(0, 5, "sp", 0x28, True), (1, 2, "sp", 0x28, False), (2, 2, "sp", 0x28, False)])

    def test_riscv_guard_address_survives_calls_only_in_callee_saved_registers(self):
        # GCC keeps the guard's address in s2 across calls (SPEC 462.libquantum).
        arch = RISCV64Architecture()

        def got(module, blocks):
            guard = gtirb.Symbol(name="__stack_chk_guard", payload=gtirb.ProxyBlock(module=module), module=module)
            blocks[0].byte_interval.symbolic_expressions[blocks[0].offset] = gtirb.SymAddrConst(0, guard, {ATTRS.GOT})
            return gtirb.SymAddrConst(0, gtirb.Symbol(name=".L_anchor", payload=blocks[0], module=module),
                                      {ATTRS.PCREL, ATTRS.LO})
        for holder, expected in (("s2", [(1, 3, "sp", 8, True), (2, 0, "sp", 8, False)]), ("a3", None)):
            with self.subTest(holder=holder):
                chunks = [f"auipc {holder}, 0\nld {holder}, 0({holder})",
                          f"addi sp, sp, -64\nld a5, 0({holder})\nsd a5, 8(sp)\nli a5, 0\njalr ra, a0, 0",
                          f"ld a4, 8(sp)\nld a5, 0({holder})\nxor a5, a5, a4\nbnez a5, 1f\n1:",
                          f"ld {holder}, 16(sp)\naddi sp, sp, 64\nret", "jalr ra, a0, 0"]
                # The call is recursive: the lift also gives the function's own return a Return
                # edge to the return site, which must not carry the epilogue's facts there.
                edges = [(0, 1, FALL), (1, 0, CALL), (1, 2, FALL), (2, 3, FALL), (2, 4, BRANCH),
                         (3, 2, RETURN), (3, None, RETURN), (4, None, CALL)]
                if expected is None:
                    with self.assertRaisesRegex(UnsupportedCanarySlot, "function exit"):
                        self.sites(arch, chunks, edges, [(0, 1, got)])
                else:
                    self.assertEqual(self.sites(arch, chunks, edges, [(0, 1, got)]), expected)

    def test_riscv_guard_flows_over_split_auipc_blocks(self):
        arch = RISCV64Architecture()

        def anchor_lo(module, blocks):
            guard = gtirb.Symbol(name="__stack_chk_guard", payload=gtirb.ProxyBlock(module=module), module=module)
            blocks[0].byte_interval.symbolic_expressions[blocks[0].offset] = gtirb.SymAddrConst(0, guard, {ATTRS.GOT})
            return gtirb.SymAddrConst(0, gtirb.Symbol(name=".L_anchor", payload=blocks[0], module=module),
                                      {ATTRS.PCREL, ATTRS.LO})
        chunks = ["auipc a4, 0\nld a4, 0(a4)", "addi sp, sp, -32\nld a5, 0(a4)\nsd a5, 24(sp)\nli a5, 0\n"
                  "ld a3, 24(sp)\nld a5, 0(a4)\nxor a5, a5, a3\nbne a5, zero, 1f\n1:", "addi sp, sp, 32\nret",
                  "jalr ra, a0, 0"]
        edges = [(0, 1, FALL), (1, 2, FALL), (1, 3, BRANCH), (2, None, RETURN), (3, None, CALL)]
        self.assertEqual(self.sites(arch, chunks, edges, [(0, 1, anchor_lo)]),
                         [(1, 3, "sp", 24, True), (1, 4, "sp", 24, False)])

    def test_exit_without_a_recognised_check_omits_the_function(self):
        arch = X64Architecture()
        chunks = ["sub rsp, 0x28\nmov rax, qword ptr fs:[0x28]\nmov qword ptr [rsp+0x18], rax\nxor eax, eax\n"
                  "test edi, edi\nje 1f\n1:",
                  "mov rdx, qword ptr [rsp+0x18]\nsub rdx, qword ptr fs:[0x28]\nadd rsp, 0x28\nret",
                  "add rsp, 0x28\nret"]
        edges = [(0, 1, FALL), (0, 2, BRANCH), (1, None, RETURN), (2, None, RETURN)]
        with self.assertRaisesRegex(UnsupportedCanarySlot, "function exit"):
            self.sites(arch, chunks, edges)

    def test_other_guard_like_values_are_not_canaries(self):
        arch = X64Architecture()
        for chunk in ("mov rax, qword ptr fs:[0x30]\nmov qword ptr [rsp+0x18], rax\nret",  # pointer guard
                      "mov rax, qword ptr fs:[0x28]\nmov qword ptr [rdi+0x18], rax\nret",  # not a frame slot
                      "mov rax, qword ptr fs:[0x28]\nmov qword ptr [rsp+0x14], rax\nret"):  # unaligned
            with self.subTest(chunk=chunk):
                self.assertEqual(self.sites(arch, [chunk], [(0, None, RETURN)]), [])

    def test_pass_poisons_after_the_store_and_clears_before_the_reload(self):
        arch = X64Architecture()
        ir, module, blocks, _, decoder, abi = self.make_function(arch, X64_GCC, X64_GCC_EDGES)
        stack_pass = AsanStackPass(LiveRegisterManager(module, abi, decoder), blocks[0].section, decoder, arch,
                                   False, dift_layout=fixture_layout(arch.name))
        passes = PassManager()
        passes.add(ImportSymbolsPass(arch.checkpoint_lib_symbols()))
        passes.add(stack_pass)
        output = io.StringIO()
        with redirect_stdout(output):
            passes.run(ir)
        self.assertIn("canary-slot poisoning .text: instrumented=1, sites=2", output.getvalue())
        interval = blocks[0].byte_interval
        text = [f"{inst.mnemonic} {inst.op_str}" for inst in x64_decoder().disasm(bytes(interval.contents), 0)]
        store = text.index("mov qword ptr [rsp + 0x18], rax")
        reload = text.index("mov rdx, qword ptr [rsp + 0x18]")
        shadow_writes = [i for i in range(store, reload) if text[i].startswith("mov byte ptr")]
        self.assertEqual([text[i].split(", ")[-1] for i in shadow_writes], ["0xff", "0"])
        for write in shadow_writes:
            # The slot address accounts for what the patch pushed (and the skipped red zone).
            start = max(i for i in range(store, write) if text[i] in (
                "mov qword ptr [rsp + 0x18], rax", "xor eax, eax"))
            pushed = sum(8 for line in text[start:write] if line.startswith("push"))
            pushed += sum(0x80 for line in text[start:write] if line == "lea rsp, [rsp - 0x80]")
            lea = next(line for line in text[start:write] if line.startswith("lea") and "[rsp" in line
                       and not line.startswith("lea rsp"))
            self.assertTrue(lea.endswith(f"[rsp + {0x18 + pushed:#x}]"), (lea, pushed))


if __name__ == "__main__":
    unittest.main()

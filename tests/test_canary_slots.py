"""Stack-protector canary slots are poisoned from their store to each epilogue check, and
again from each check's reload until the frame is left."""
from contextlib import redirect_stdout
import io
import unittest

import capstone
import gtirb
from gtirb_functions import Function
from gtirb_rewriting import Assembler, Patch, PassManager, X86Syntax
from teapot.liveness import LiveRegisterManager
from teapot.utils.decoder import CachedGtirbInstructionDecoder
from teapot.arch.decoders import x64_decoder

from teapot.arch import AArch64Architecture, RISCV64Architecture, X64Architecture
from teapot.passes.common.asan_stack_pass import AsanStackPass
from teapot.passes.common.canary_slot_analysis import CanarySlotAnalysis, UnsupportedCanarySlot
from teapot.passes.mixins import RegInstAwarePassMixin, VisitorPassMixin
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


class ScratchProbePass(VisitorPassMixin, RegInstAwarePassMixin):
    """A later pass of the same round taking one scratch register before each given instruction,
    as the x64 text DIFT pass does before each pop to record its stack address."""

    def __init__(self, reg_manager, decoder, arch, points):
        RegInstAwarePassMixin.__init__(self, reg_manager, decoder)
        self.arch, self.points, self.taken = arch, points, {}

    def begin_module(self, module, functions, rewriting_ctx):
        VisitorPassMixin.begin_module(self, module, functions, rewriting_ctx)
        function = next(iter(functions))
        self.reg_manager.analyze(function)
        for block, index in self.points:
            free = self.reg_manager._free_registers_ordered(function, block, index)
            self.taken[block, index] = free[0].name if free else None

            @self.arch.constraints(scratch_registers=1)
            def patch(ctx):
                return f"lea {ctx.scratch_registers[0]}, [rsp]"
            patch = self.allocate_registers(function, block, index)(patch)
            offset = sum(inst.size for inst in list(self.decoder.get_instructions(block))[:index])
            self.insert_at(block, offset, Patch.from_function(patch))


class CanarySlotTests(unittest.TestCase):
    def make_function(self, arch, chunks, edges, expressions=()):
        """Blocks from assembly chunks; expressions: (block, instruction index, factory(module, blocks)).
        An edge's target is a block's number, None, or the name of an imported function."""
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
            destination = blocks[target] if isinstance(target, int) else gtirb.ProxyBlock(module=module)
            if isinstance(target, str):
                gtirb.Symbol(name=target, payload=destination, module=module)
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
                         [(0, 4, "rsp", 0x18, True), (0, 5, "rsp", 0x18, False), (0, 6, "rsp", 0x18, True),
                          (1, 0, "rsp", 0x18, False)])
        clang = ["push rbp\nmov rbp, rsp\nsub rsp, 0x20\nmov rax, qword ptr fs:[0x28]\nmov qword ptr [rbp-8], rax\n"
                 "mov rax, qword ptr fs:[0x28]\ncmp rax, qword ptr [rbp-8]\njne 1f\n1:",
                 "add rsp, 0x20\npop rbp\nret", "call rax"]
        self.assertEqual(self.sites(arch, clang, X64_GCC_EDGES),
                         [(0, 5, "rbp", -8, True), (0, 6, "rbp", -8, False), (0, 7, "rbp", -8, True),
                          (1, 1, "rbp", -8, False)])  # the final clear precedes pop rbp, not add rsp

    def test_aarch64_got_guard(self):
        arch = AArch64Architecture()
        chunks = ["sub sp, sp, #0x30\nadrp x2, 0\nldr x2, [x2]\nldr x3, [x2]\nstr x3, [sp, #0x28]\nmov x3, #0\n"
                  "adrp x1, 0\nldr x1, [x1]\nldr x3, [sp, #0x28]\nldr x2, [x1]\nsubs x3, x3, x2\nb.ne 1f\n1:",
                  "add sp, sp, #0x30\nret", "blr x0"]
        expressions = [(0, 2, self.guard_got), (0, 7, self.guard_got)]
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES, expressions),
                         [(0, 5, "sp", 0x28, True), (0, 8, "sp", 0x28, False), (0, 9, "sp", 0x28, True),
                          (1, 0, "sp", 0x28, False)])
        # Without the GOT relocation the same load is not the guard.
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES), [])
        # GCC without -fpie names the guard itself, which another library defines.
        external = lambda module, _: gtirb.SymAddrConst(0, gtirb.Symbol(
            name="__stack_chk_guard", payload=gtirb.ProxyBlock(module=module), module=module), {ATTRS.LO12})
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES, [(0, 2, external), (0, 7, external)]), [])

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
                         [(0, 5, "sp", 0x28, True), (1, 2, "sp", 0x28, False), (1, 3, "sp", 0x28, True),
                          (2, 2, "sp", 0x28, False), (2, 3, "sp", 0x28, True), (4, 0, "sp", 0x28, False)])

    def test_riscv_guard_address_survives_calls_only_in_callee_saved_registers(self):
        # GCC keeps the guard's address in s2 across calls (SPEC 462.libquantum).
        arch = RISCV64Architecture()

        def got(module, blocks):
            guard = gtirb.Symbol(name="__stack_chk_guard", payload=gtirb.ProxyBlock(module=module), module=module)
            blocks[0].byte_interval.symbolic_expressions[blocks[0].offset] = gtirb.SymAddrConst(0, guard, {ATTRS.GOT})
            return gtirb.SymAddrConst(0, gtirb.Symbol(name=".L_anchor", payload=blocks[0], module=module),
                                      {ATTRS.PCREL, ATTRS.LO})
        for holder, expected in (("s2", [(1, 3, "sp", 8, True), (2, 0, "sp", 8, False), (2, 1, "sp", 8, True),
                                         (3, 1, "sp", 8, False)]), ("a3", None)):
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
                         [(1, 3, "sp", 24, True), (1, 4, "sp", 24, False), (1, 5, "sp", 24, True),
                          (2, 0, "sp", 24, False)])

    @staticmethod
    def rv_guard_lo_of(anchor):
        """RISC-V %pcrel_lo of the AUIPC that starts block `anchor`, which carries the guard's %got_pcrel_hi."""
        def factory(module, blocks):
            guard = gtirb.Symbol(name="__stack_chk_guard", payload=gtirb.ProxyBlock(module=module), module=module)
            block = blocks[anchor]
            block.byte_interval.symbolic_expressions[block.offset] = gtirb.SymAddrConst(0, guard, {ATTRS.GOT})
            return gtirb.SymAddrConst(0, gtirb.Symbol(name=f".L_anchor{anchor}", payload=block, module=module),
                                      {ATTRS.PCREL, ATTRS.LO})
        return factory

    def rv_guard_lo(self, module, blocks):
        return self.rv_guard_lo_of(0)(module, blocks)

    def test_final_clear_precedes_the_first_base_write_call_or_exit(self):
        # AArch64: the frame-record pop writes sp back, so the clear precedes it, not the ret.
        arch = AArch64Architecture()
        chunks = ["stp x29, x30, [sp, #-48]!\nmov x29, sp\nadrp x2, 0\nldr x2, [x2]\nldr x3, [x2]\n"
                  "str x3, [sp, #0x28]\nmov x3, #0\nadrp x1, 0\nldr x1, [x1]\nldr x3, [sp, #0x28]\nldr x2, [x1]\n"
                  "subs x3, x3, x2\nb.ne 1f\n1:", "ldp x29, x30, [sp], #0x30\nret", "blr x0"]
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES, [(0, 3, self.guard_got), (0, 8, self.guard_got)]),
                         [(0, 6, "sp", 0x28, True), (0, 9, "sp", 0x28, False), (0, 10, "sp", 0x28, True),
                          (1, 0, "sp", 0x28, False)])
        # RISC-V fp-based slot: ld ra and the read after the check leave s0 alone; ld s0 restores it.
        arch = RISCV64Architecture()
        chunks = ["auipc a4, 0\nld a4, 0(a4)",
                  "addi sp, sp, -48\nsd ra, 40(sp)\nsd s0, 32(sp)\naddi s0, sp, 48\nld a5, 0(a4)\nsd a5, -24(s0)\n"
                  "li a5, 0\nld a3, -24(s0)\nld a5, 0(a4)\nxor a5, a5, a3\nlbu a0, -40(s0)\nbnez a5, 1f\n1:",
                  "ld ra, 40(sp)\nld s0, 32(sp)\naddi sp, sp, 48\nret", "jalr ra, a0, 0"]
        edges = [(0, 1, FALL), (1, 2, FALL), (1, 3, BRANCH), (2, None, RETURN), (3, None, CALL)]
        self.assertEqual(self.sites(arch, chunks, edges, [(0, 1, self.rv_guard_lo)]),
                         [(1, 6, "s0", -24, True), (1, 7, "s0", -24, False), (1, 8, "s0", -24, True),
                          (2, 1, "s0", -24, False)])
        # x64: a returning call after the check, and an rbp-based tail jump out, are each cleared first.
        arch = X64Architecture()
        prologue = ("push rbp\nmov rbp, rsp\nsub rsp, 0x20\nmov rax, qword ptr fs:[0x28]\nmov qword ptr [rbp-8], rax\n"
                    "mov rax, qword ptr fs:[0x28]\ncmp rax, qword ptr [rbp-8]\njne 1f\n1:")
        expected = [(0, 5, "rbp", -8, True), (0, 6, "rbp", -8, False), (0, 7, "rbp", -8, True),
                    (1, 0, "rbp", -8, False)]
        called = [prologue, "call rbx", "add rsp, 0x20\npop rbp\nret", "call rax"]
        self.assertEqual(self.sites(arch, called, [(0, 1, FALL), (0, 3, BRANCH), (1, None, CALL), (1, 2, FALL),
                                                   (2, None, RETURN), (3, None, CALL)]), expected)
        tail = [prologue, "jmp rbx", "call rax"]
        self.assertEqual(self.sites(arch, tail, [(0, 1, FALL), (0, 2, BRANCH), (1, None, BRANCH),
                                                 (2, None, CALL)]), expected)

    def test_clean_up_code_clears_before_it_resumes_an_exception(self):
        # The check in clean-up code is followed by _Unwind_Resume, which never returns to this frame.
        # Other calls that do not return, such as __stack_chk_fail, get no clear.
        a64_check = ("stp x29, x30, [sp, #-48]!\nadrp x2, 0\nldr x2, [x2]\nldr x3, [x2]\nstr x3, [sp, #0x28]\n"
                     "mov x3, #0\nadrp x1, 0\nldr x1, [x1]\nldr x3, [sp, #0x28]\nldr x2, [x1]\nsubs x3, x3, x2\n"
                     "b.ne 1f\n1:")
        rv_check = ("addi sp, sp, -32\nld a5, 0(a4)\nsd a5, 24(sp)\nli a5, 0\nld a3, 24(sp)\nld a5, 0(a4)\n"
                    "xor a5, a5, a3\nbnez a5, 1f\n1:")
        for arch, chunks, expressions, slot in (
                (X64Architecture(), [X64_GCC[0], "mov rdi, rbx\ncall rcx", "call rax"], [], ("rsp", 0x18)),
                (AArch64Architecture(), [a64_check, "mov x0, x19\nblr x1", "blr x0"],
                 [(0, 2, self.guard_got), (0, 7, self.guard_got)], ("sp", 0x28)),
                (RISCV64Architecture(), ["auipc a4, 0\nld a4, 0(a4)", rv_check, "mv a0, s1\njalr ra, a1, 0",
                                         "jalr ra, a0, 0"], [(0, 1, self.rv_guard_lo)], ("sp", 24))):
            check = len(chunks) - 3
            for callee, cleared in (("_Unwind_Resume", True), ("_exit", False)):
                with self.subTest(arch=arch.name, callee=callee):
                    edges = [(0, 1, FALL)][:check] + [(check, check + 1, FALL), (check, check + 2, BRANCH),
                                                      (check + 1, callee, CALL), (check + 2, "__stack_chk_fail", CALL)]
                    clears = [(block, index) for block, index, *named, poison in
                              self.sites(arch, chunks, edges, expressions)
                              if tuple(named) == slot and not poison and block != check]
                    self.assertEqual(clears, [(check + 1, 1)] if cleared else [])

    def test_clear_point_reached_without_the_reload_omits_the_function(self):
        # The path that skips the store and check joins before pop rbp, where the reload's
        # path needs its clear: the clear would also run where rbp-8 is not proven the slot.
        arch = X64Architecture()
        chunks = ["push rbp\nmov rbp, rsp\nsub rsp, 0x20\ntest edi, edi\nje 1f\n1:",
                  "mov rax, qword ptr fs:[0x28]\nmov qword ptr [rbp-8], rax\nmov rax, qword ptr fs:[0x28]\n"
                  "cmp rax, qword ptr [rbp-8]\njne 1f\n1:", "add rsp, 0x20\npop rbp\nret", "call rax"]
        edges = [(0, 1, FALL), (0, 2, BRANCH), (1, 2, FALL), (1, 3, BRANCH), (2, None, RETURN), (3, None, CALL)]
        with self.assertRaisesRegex(UnsupportedCanarySlot, "clear point"):
            self.sites(arch, chunks, edges)

    def test_reload_writing_its_own_base_omits_the_function(self):
        arch = RISCV64Architecture()
        chunks = ["auipc a4, 0\nld a4, 0(a4)",
                  "addi sp, sp, -48\nsd s0, 32(sp)\naddi s0, sp, 48\nld a5, 0(a4)\nsd a5, -24(s0)\nli a5, 0\n"
                  "ld s0, -24(s0)\nld a5, 0(a4)\nxor a5, a5, s0\nbnez a5, 1f\n1:", "addi sp, sp, 48\nret",
                  "jalr ra, a0, 0"]
        edges = [(0, 1, FALL), (1, 2, FALL), (1, 3, BRANCH), (2, None, RETURN), (3, None, CALL)]
        with self.assertRaisesRegex(UnsupportedCanarySlot, "own base register"):
            self.sites(arch, chunks, edges, [(0, 1, self.rv_guard_lo)])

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

    def run_pass(self, arch, chunks, edges, expressions=(), sites=4):
        """The function's code after AsanStackPass, as "mnemonic op_str" lines."""
        ir, module, blocks, _, decoder, abi = self.make_function(arch, chunks, edges, expressions)
        stack_pass = AsanStackPass(LiveRegisterManager(module, abi, decoder), blocks[0].section, decoder, arch,
                                   False, dift_layout=fixture_layout(arch.name))
        passes = PassManager()
        passes.add(ImportSymbolsPass(arch.checkpoint_lib_symbols()))
        passes.add(stack_pass)
        output = io.StringIO()
        with redirect_stdout(output):
            passes.run(ir)
        self.assertIn(f"canary-slot poisoning .text: instrumented=1, sites={sites}", output.getvalue())
        decode = x64_decoder() if arch.name == "x64" else capstone.Cs(
            capstone.CS_ARCH_RISCV, capstone.CS_MODE_RISCV64 | capstone.CS_MODE_RISCVC)
        return [f"{inst.mnemonic} {inst.op_str}"
                for inst in decode.disasm(bytes(blocks[0].byte_interval.contents), 0)]

    def test_pass_poisons_after_the_store_and_clears_before_the_reload(self):
        arch = X64Architecture()
        text = self.run_pass(arch, X64_GCC, X64_GCC_EDGES)
        store = text.index("mov qword ptr [rsp + 0x18], rax")
        reload = text.index("mov rdx, qword ptr [rsp + 0x18]")
        check = text.index("sub rdx, qword ptr fs:[0x28]")
        teardown = text.index("add rsp, 0x20")
        shadow_writes = [i for i in range(store, teardown) if text[i].startswith("mov byte ptr")]
        self.assertEqual([text[i].split(", ")[-1] for i in shadow_writes], ["0xff", "0", "0xff", "0"])
        self.assertTrue(shadow_writes[1] < reload < shadow_writes[2] < check < shadow_writes[3])
        originals = ("mov qword ptr [rsp + 0x18], rax", "xor eax, eax", "mov rdx, qword ptr [rsp + 0x18]")
        for write in shadow_writes:
            # The slot address accounts for what the patch pushed (and the skipped red zone).
            start = max(i for i in range(store, write) if text[i] in originals or text[i].startswith("jne"))
            pushed = sum(8 for line in text[start:write] if line.startswith("push"))
            pushed += sum(0x80 for line in text[start:write] if line == "lea rsp, [rsp - 0x80]")
            lea = next(line for line in text[start:write] if line.startswith("lea") and "[rsp" in line
                       and not line.startswith("lea rsp"))
            self.assertTrue(lea.endswith(f"[rsp + {0x18 + pushed:#x}]"), (lea, pushed))

    def test_pass_orders_a_repoison_and_a_clear_on_one_boundary(self):
        # Clang's check branches straight out of the function (a .cold part): the re-poison after
        # the CMP and the clear before the JNE share one boundary, so they run in that order and
        # the flags the CMP set reach the JNE.
        arch = X64Architecture()
        chunks = ["push rbp\nmov rbp, rsp\nsub rsp, 0x20\nmov rax, qword ptr fs:[0x28]\nmov qword ptr [rbp-8], rax\n"
                  "mov rax, qword ptr fs:[0x28]\ncmp rax, qword ptr [rbp-8]\njne 1f\n1:", "add rsp, 0x20\npop rbp\nret"]
        edges = [(0, 1, FALL), (0, None, BRANCH), (1, None, RETURN)]
        self.assertEqual(self.sites(arch, chunks, edges),
                         [(0, 5, "rbp", -8, True), (0, 6, "rbp", -8, False), (0, 7, "rbp", -8, False),
                          (0, 7, "rbp", -8, True)])
        text = self.run_pass(arch, chunks, edges)
        check = text.index("cmp rax, qword ptr [rbp - 8]")
        branch = next(i for i in range(check, len(text)) if text[i].startswith("jne"))
        between = text[check + 1:branch]
        writes = [i for i, line in enumerate(between) if line.startswith("mov byte ptr")]
        # The first write is x64's return-address clear before an exit (its address is rsp).
        # Each patch names its slot before shr: rsp (the return address) or rbp - 8 (the canary).
        slots = [between[next(j for j in range(i, -1, -1) if between[j].startswith("shr")) - 1] for i in writes]
        self.assertEqual([slot.split(", ", 1)[-1] for slot in slots], ["rsp", "[rbp - 8]", "[rbp - 8]"], between)
        self.assertEqual([between[i].split(", ")[-1] for i in writes], ["0", "0xff", "0"])
        # Each patch saves and restores the CMP's flags around its shift (LAHF/SETO ... ADD AL/SAHF).
        self.assertEqual([between.count(line) for line in ("lahf ", "seto al", "sahf ")], [3, 3, 3])
        self.assertTrue(between.index("lahf ") < writes[0] and max(writes) < len(between) - between[::-1].index("sahf "))

    def test_pass_repoisons_after_a_reload_that_ends_its_block(self):
        # The lift splits the guard's AUIPC off right after the reload, so the re-poison is
        # inserted at the end of the reload's block, before the check reads the reloaded value.
        arch = RISCV64Architecture()
        chunks = ["auipc a4, 0\nld a4, 0(a4)", "addi sp, sp, -32\nld a5, 0(a4)\nsd a5, 24(sp)\nli a5, 0\nld a3, 24(sp)",
                  "auipc a5, 0\nld a5, 0(a5)", "ld a5, 0(a5)\nxor a5, a5, a3\nbnez a5, 1f\n1:", "addi sp, sp, 32\nret",
                  "jalr ra, a0, 0"]
        edges = [(0, 1, FALL), (1, 2, FALL), (2, 3, FALL), (3, 4, FALL), (3, 5, BRANCH), (4, None, RETURN),
                 (5, None, CALL)]
        expressions = [(0, 1, self.rv_guard_lo), (2, 1, self.rv_guard_lo_of(2))]
        self.assertEqual(self.sites(arch, chunks, edges, expressions),
                         [(1, 3, "sp", 24, True), (1, 4, "sp", 24, False), (1, 5, "sp", 24, True),
                          (4, 0, "sp", 24, False)])
        text = self.run_pass(arch, chunks, edges, expressions)
        reload, check = text.index("ld a3, 0x18(sp)"), text.index("xor a5, a5, a3")
        teardown = text.index("addi sp, sp, 0x20")
        writes = [i for i, line in enumerate(text) if line.startswith("sb ")]
        self.assertEqual([text[i - 1].split(", ")[-1] for i in writes], ["0xff", "0", "0xff", "0"])
        self.assertTrue(writes[1] < reload < writes[2] < check < writes[3] < teardown)

    def test_final_clear_base_stays_allocated_to_the_slot(self):
        # x64 rbp is an allocatable scratch register. A frame-pointer epilogue reads rbp last in
        # `lea rsp`, so the lift calls it dead on the callee-saved pops before `pop rbp`, where the
        # final clear reads it. A later pass of the round must not take rbp in between: opus
        # alg_unquant (r7) had `lea rbp, [rsp]` before `pop r15` from text DIFT, and the clear then
        # unpoisoned the granule below the slot, leaving the slot's 0xff behind the frame.
        arch = X64Architecture()
        chunks = ["push rbp\nmov rbp, rsp\npush r15\npush r14\nsub rsp, 0x10\n"
                  "mov rax, qword ptr fs:[0x28]\nmov qword ptr [rbp-0x18], rax\n"
                  "mov rax, qword ptr fs:[0x28]\ncmp rax, qword ptr [rbp-0x18]\njne 1f\n1:",
                  "lea rsp, [rbp-0x10]\npop r14\npop r15\npop rbp\nret", "call rax"]
        self.assertEqual(self.sites(arch, chunks, X64_GCC_EDGES),
                         [(0, 7, "rbp", -0x18, True), (0, 8, "rbp", -0x18, False), (0, 9, "rbp", -0x18, True),
                          (1, 3, "rbp", -0x18, False)])
        ir, module, blocks, _, decoder, abi = self.make_function(arch, chunks, X64_GCC_EDGES)
        names = list(module.aux_data["liveRegisterNames"].data)
        everything = (1 << len(names)) - 1
        without_rbp = everything & ~(1 << names.index("rbp"))
        # The lift's masks: rbp is the only dead scratch register on the pops (r14 and r15 are kept
        # live, so a free register there can only be rbp).
        epilogue = list(decoder.get_instructions(blocks[1]))
        for inst, mask in zip(epilogue, (everything, without_rbp, without_rbp, without_rbp, everything)):
            module.aux_data["liveRegisterSets"].data[gtirb.Offset(blocks[1], inst.address - blocks[1].address)] = mask
        manager = LiveRegisterManager(module, abi, decoder)
        window = [(blocks[0], 9)] + [(blocks[1], index) for index in range(4)]  # re-poison .. final clear
        probe = ScratchProbePass(manager, decoder, arch, window)
        passes = PassManager()
        passes.add(ImportSymbolsPass(arch.checkpoint_lib_symbols()))
        passes.add(AsanStackPass(manager, blocks[0].section, decoder, arch, False,
                                 dift_layout=fixture_layout(arch.name)))
        passes.add(probe)
        output = io.StringIO()
        with redirect_stdout(output):
            passes.run(ir)
        self.assertIn("canary-slot poisoning .text: instrumented=1, sites=4", output.getvalue())
        taken = {(blocks.index(block), index): name for (block, index), name in probe.taken.items()}
        self.assertNotIn("rbp", taken.values(), taken)


if __name__ == "__main__":
    unittest.main()

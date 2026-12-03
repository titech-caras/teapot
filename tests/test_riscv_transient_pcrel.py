"""PC-relative pairs must survive entering a copy after their AUIPC."""
from contextlib import redirect_stdout
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest

import gtirb
from gtirb_rewriting import Assembler, PassManager

from teapot.arch import RISCV64Architecture
from teapot.preprocess.copy_section import copy_section
from teapot.utils.decoder import CachedGtirbInstructionDecoder
from test_live_register_preservation import make_module


A = gtirb.SymbolicExpression.Attribute
PPRINTER = os.environ.get('PPRINTER_PATH', 'gtirb-pprinter')


class RiscvTransientPcrelTests(unittest.TestCase):
    def fixture(self, instruction='sw a1,0(s6)', *, split=True, spill=False):
        from teapot.passes.preprocessing.riscv64_local_pcrel_pass import RISCV64LocalPcrelPass
        arch = RISCV64Architecture()
        ir, module, block, _, _ = make_module(
            arch, gtirb.Module.ISA.ValidButUnsupported, bytes.fromhex('67800000'))
        assembler = Assembler(module)
        assembler.assemble('.attribute arch,"rv64ifd"\n.option norvc\nauipc s6,0\n' +
                           ('sd s6,0(sp)\nld s5,0(sp)\n' if spill else '') + instruction + '\nret')
        code = assembler.finalize().text_section.data
        block.byte_interval.contents = code
        block.byte_interval.size = block.size = len(code)
        low_offset = 12 if spill else 4
        anchor = gtirb.Symbol('.L_original_high', payload=gtirb.CodeBlock(
            size=0, byte_interval=block.byte_interval), module=module)
        target = gtirb.Symbol('target', payload=gtirb.ProxyBlock(module=module), module=module)
        block.byte_interval.symbolic_expressions.update({
            0: gtirb.SymAddrConst(0, target, {A.PCREL, A.HI}),
            low_offset: gtirb.SymAddrConst(0, anchor, {A.PCREL, A.LO})})
        module.aux_data['riscvRelocationBackedPcrelAnchors'] = gtirb.AuxData({anchor}, 'set<UUID>')
        if split:
            block.size = 4
            tail = gtirb.CodeBlock(offset=4, size=len(code)-4, byte_interval=block.byte_interval)
            next(iter(module.aux_data['functionBlocks'].data.values())).add(tail)
            ir.cfg.add(gtirb.Edge(block, tail, gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
        copied, _, _, _ = copy_section(block.section, '.teapot_transient')
        decoder = CachedGtirbInstructionDecoder(module.isa)
        normalization = RISCV64LocalPcrelPass(copied, decoder, arch)
        return ir, module, block, normalization

    def test_only_guaranteed_local_pairs_are_retained(self):
        for split, spill in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(split=split, spill=spill):
                ir, module, original, normalization = self.fixture(
                    'sw a1,0(s5)' if spill else 'sw a1,0(s6)', split=split, spill=spill)
                before = bytes(original.byte_interval.contents)
                passes = PassManager()
                passes.add(normalization)
                with redirect_stdout(io.StringIO()):
                    passes.run(ir)
                self.assertEqual(normalization.rematerialized, int(split or spill))
                # Original application instructions and their base stay intact.
                original_code = b''.join(bytes(b.byte_interval.contents[b.offset:b.offset+b.size])
                                         for b in sorted(original.section.code_blocks, key=lambda b: b.address)
                                         if b.size)
                self.assertEqual(original_code, before)
                for interval in normalization.section.byte_intervals:
                    for expression in interval.symbolic_expressions.values():
                        if {A.PCREL, A.LO}.issubset(expression.attributes):
                            anchor = expression.symbol.referent
                            self.assertIs(anchor.section, normalization.section)

    def test_marked_block_start_rematerialization_keeps_marker_first(self):
        from teapot.pipeline import TeapotPipeline
        from teapot.rewrite_state import RewriteState

        for instruction in ('sw a1,0(s6)', 'lw a0,0(s6)', 'addi a0,s6,0',
                            'jalr zero,s6,0', 'jalr ra,s6,0'):
            with self.subTest(instruction=instruction):
                ir, module, _, local = self.fixture(instruction)
                first, target = sorted((b for b in local.section.code_blocks if b.size),
                                       key=lambda b: b.offset)
                # The LO is the whole marked block. A call must end there,
                # with its return site in the following block.
                tail = gtirb.CodeBlock(offset=target.offset + 4, size=target.size - 4,
                                       byte_interval=target.byte_interval)
                target.size = 4
                for blocks in module.aux_data['functionBlocks'].data.values():
                    if target in blocks:
                        blocks.add(tail)
                ir.cfg.add(gtirb.Edge(target, tail, gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
                ir.cfg.add(gtirb.Edge(first, target,
                                     gtirb.Edge.Label(gtirb.Edge.Type.Branch, direct=False)))
                pipeline = TeapotPipeline(ir)
                pipeline.module, pipeline.arch = module, RISCV64Architecture()
                pipeline.abi = pipeline.arch.abi
                pipeline.transient_section, pipeline.decoder = local.section, local.decoder
                pipeline.state, pipeline.reg_manager = RewriteState(), None
                pipeline.state.text_targets.disable('no normal-text instrumentation in this fixture')
                with redirect_stdout(io.StringIO()):
                    pipeline._run_pad_passes()
                    self.assertIn(target.uuid, pipeline.state.pads.require('test').padded_blocks)
                    self.assertEqual(bytes(target.contents)[:8], pipeline.arch.nop_bytes)
                    pipeline._run_anchor_passes()
                    pipeline._verify_target_markers()

    @unittest.skipUnless(all(shutil.which(x) for x in ('riscv64-linux-gnu-gcc', 'qemu-riscv64')),
                         'RV64 compiler and emulator required')
    def test_rematerialized_uses_preserve_carried_base_and_other_registers(self):
        cases = {
            'sw a1,0(s6)': 'la t6,target; lw t6,0(t6); bne t6,a1,fail',
            'sd t0,0(s6)': 'la t6,target; ld t6,0(t6); bne t6,t0,fail',
            'sd sp,0(s6)': 'la t6,target; ld t6,0(t6); bne t6,sp,fail',
            'sw s6,0(s6)': 'la t6,target; lw t6,0(t6); bne t6,s6,fail',
            'lw a0,0(s6)': 'li t6,37; bne a0,t6,fail',
            'lw s6,0(s6)': 'li t6,37; bne s6,t6,fail; li s6,0x123456',
            'ld t0,0(s6)': 'li t6,37; bne t0,t6,fail; li t0,111',
            'ld zero,0(s6)': '',
            'ld gp,0(s6)': 'li t6,37; bne gp,t6,fail',
            'ld tp,0(s6)': 'li t6,37; bne tp,t6,fail',
            'ld sp,0(s6)': 'la t6,new_stack_end; bne sp,t6,fail; mv sp,s0',
            'fld fa0,0(s6)': 'fmv.x.d t6,fa0; li a0,37; bne t6,a0,fail',
            'fsd fa0,0(s6)': 'la t6,target; ld t6,0(t6); li a0,37; bne t6,a0,fail',
            'addi a0,s6,0': 'la t6,target; bne a0,t6,fail',
            'addi s6,s6,0': 'la t6,target; bne s6,t6,fail; li s6,0x123456',
            'addiw a0,s6,0': 'la t6,target; sext.w t6,t6; bne a0,t6,fail',
            'addi zero,s6,0': '',
            'addi sp,s6,0': 'la t6,target; bne sp,t6,fail; mv sp,s0',
            'jalr zero,s6,0': '',
            'jalr ra,s6,0': 'la t6,target; bne ra,t6,fail',
            'jalr t2,s6,0': 'la t6,target; bne t2,t6,fail',
            'jalr s6,s6,0': 'la t6,target; bne s6,t6,fail; li s6,0x123456',
        }
        for instruction, check in cases.items():
            with self.subTest(instruction=instruction), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                _, _, _, normalization = self.fixture(instruction)
                inst = next(i for b in normalization.section.code_blocks
                            for i in normalization.decoder.get_instructions(b)
                            if i.mnemonic == instruction.split()[0])
                target = next(normalization.section.module.symbols_named('target'))
                snippet = normalization._replacement(inst, gtirb.SymAddrConst(0, target, {A.PCREL, A.HI}))
                snippet = re.sub(r'^\.attribute[^\n]*\n', '', snippet)
                code_target = instruction.startswith('jalr')
                body = snippet + ('target:\n' if code_target else '') + check
                (root/'check.S').write_text('''
.option norelax
.option norvc
.text
.globl _start
_start:
    mv s0,sp
    li s6,0x123456
    li t0,111
    li t1,222
    li a1,2
    li a0,37
    fmv.d.x fa0,a0
''' + body + '''
    li t6,0x123456
    bne s6,t6,fail
    bne sp,s0,fail
    li t6,111
    bne t0,t6,fail
    li t6,222
    bne t1,t6,fail
    li a0,0
    j done
fail:
    li a0,77
done:
    li a7,93
    ecall
''' + ('' if code_target else '.data\n.balign 8\ntarget: .dword ' +
       ('new_stack_end\n.skip 256\nnew_stack_end:\n' if instruction.startswith('ld sp,') else '37\n')))
                built = subprocess.run(['riscv64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie',
                                        '-march=rv64gc', '-mabi=lp64d', '-Wl,--no-relax',
                                        root/'check.S', '-o', root/'check'], capture_output=True, text=True)
                self.assertEqual(built.returncode, 0, built.stderr)
                ran = subprocess.run(['qemu-riscv64', root/'check'], capture_output=True, timeout=10)
                self.assertEqual(ran.returncode, 0, ran.stderr)

    def test_unsupported_use_and_jump_relocation_are_rejected(self):
        for instruction, attrs in (('andi a0,s6,0', {A.PCREL, A.HI}),
                                   ('jalr zero,s6,0', {A.GOT, A.PCREL, A.HI})):
            with self.subTest(instruction=instruction):
                _, module, _, normalization = self.fixture(instruction)
                inst = next(i for b in normalization.section.code_blocks
                            for i in normalization.decoder.get_instructions(b)
                            if i.mnemonic == instruction.split()[0])
                target = next(module.symbols_named('target'))
                with self.assertRaisesRegex(ValueError, 'Unsupported RV64 PC-relative'):
                    normalization._replacement(inst, gtirb.SymAddrConst(0, target, attrs))

    @unittest.skipUnless(all(shutil.which(x) for x in ('riscv64-linux-gnu-gcc', 'qemu-riscv64')),
                         'RV64 compiler and emulator required')
    def test_memlog_uses_live_base_even_when_it_differs_from_the_symbol(self):
        from teapot.passes.transient.memlog.riscv64 import RISCV64TransientMemlogPass
        arch = RISCV64Architecture()
        _, module, block, abi, _ = make_module(arch, gtirb.Module.ISA.ValidButUnsupported,
                                              bytes.fromhex('170b0000 2320bb00 67800000'))
        anchor = gtirb.Symbol('.Lhi', payload=gtirb.CodeBlock(size=0, byte_interval=block.byte_interval),
                              module=module)
        target = gtirb.Symbol('target', payload=gtirb.ProxyBlock(module=module), module=module)
        block.byte_interval.symbolic_expressions.update({
            0: gtirb.SymAddrConst(0, target, {A.HI, A.PCREL}),
            4: gtirb.SymAddrConst(0, anchor, {A.LO, A.PCREL})})
        inst = list(CachedGtirbInstructionDecoder(module.isa).get_instructions(block))[1]
        mem = arch.memory_operand(inst)
        logger = RISCV64TransientMemlogPass(SimpleNamespace(abi=abi), block.section, None, arch)
        address_expression = getattr(logger, '_address_expression', arch.mem_operand_address_expression)
        expression = address_expression(block, inst, mem, 4)
        snippet = logger._build_patch(inst, mem, 4, mem_symexpr=expression)(SimpleNamespace(
            scratch_registers=[abi.get_register(x) for x in ('t0', 't1', 't2')], stack_adjustment=0))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'check.S').write_text('''
.option norelax
.option nopic
.text
.globl _start
_start:
.Lhi:
    auipc s6,%pcrel_hi(target)
    addi s6,s6,32
''' + snippet + '''
    li a1,2
    sw a1,%pcrel_lo(.Lhi)(s6)
    la t0,history
    ld t1,0(t0)
    la t2,target+32
    bne t1,t2,fail
    ld t2,8(t0)
    sw t2,0(t1)
    la t0,target
    lw t1,0(t0)
    li t2,37
    bne t1,t2,fail
    lw t1,32(t0)
    li t2,19
    bne t1,t2,fail
    li a0,0
    j done
fail: li a0,77
done: li a7,93
    ecall
.data
.balign 8
target: .word 37
    .skip 28
    .word 19
.balign 8
memory_history_top: .dword history
history: .skip 24
''')
            built = subprocess.run(['riscv64-linux-gnu-gcc', '-nostdlib', '-static', '-no-pie',
                                    '-Wl,--no-relax', root/'check.S', '-o', root/'check'],
                                   capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr)
            ran = subprocess.run(['qemu-riscv64', root/'check'], capture_output=True, timeout=10)
            self.assertEqual(ran.returncode, 0, ran.stderr)

    @unittest.skipUnless(all(shutil.which(x) for x in ('riscv64-linux-gnu-gcc', 'qemu-riscv64',
                                                     'ddisasm', PPRINTER, 'cmake')),
                         'frontend, printer, runtime build and QEMU required')
    def test_checkpoint_between_auipc_and_store_does_not_corrupt_neighbours(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(argv, timeout=180):
                result = subprocess.run(list(map(str, argv)), capture_output=True, text=True,
                                        cwd=repo, timeout=timeout)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return result

            (root/'main.c').write_text('''
#include <string.h>
extern void exercise(unsigned);
extern void exercise_spill(unsigned);
unsigned char arena[16384], zeros[16384];
int main(void) {
    exercise(0); exercise(1); exercise_spill(0); exercise_spill(1);
    return memcmp(arena,zeros,sizeof arena) ? 77 : 0;
}
''')
            (root/'exercise.S').write_text('''
.option norelax
.option norvc
.text
.globl exercise
.type exercise,@function
exercise:
    addi sp,sp,-16
    sd s6,0(sp)
    bnez a0,.Ldone
.Lhi:
    auipc s6,%pcrel_hi(arena+8192)
    beqz a0,.Ldone
    li a1,2
    sw a1,%pcrel_lo(.Lhi)(s6)
.Ldone:
    ld s6,0(sp)
    addi sp,sp,16
    ret
.size exercise,.-exercise
.globl exercise_spill
.type exercise_spill,@function
exercise_spill:
    addi sp,sp,-32
    sd s6,0(sp)
    sd s5,8(sp)
    bnez a0,.Lspill_done
.Lspill_hi:
    auipc s6,%pcrel_hi(arena+8192)
    sd s6,16(sp)
    beqz a0,.Lspill_done
    ld s5,16(sp)
    li a1,2
    sw a1,%pcrel_lo(.Lspill_hi)(s5)
.Lspill_done:
    ld s5,8(sp)
    ld s6,0(sp)
    addi sp,sp,32
    ret
.size exercise_spill,.-exercise_spill
.section .note.GNU-stack,"",@progbits
''')
            cc = 'riscv64-linux-gnu-gcc'
            run([cc, '-O1', '-no-pie', '-Wl,--emit-relocs,--no-relax', root/'main.c',
                 root/'exercise.S', '-o', root/'original'])
            qemu = ['qemu-riscv64', '-L', '/usr/riscv64-linux-gnu']
            run([*qemu, root/'original'])
            runtime = root/'runtime'
            run(['cmake', '-S', repo/'libcheckpoint', '-B', runtime,
                 '-DCMAKE_C_COMPILER='+cc, '-DCMAKE_ASM_COMPILER='+cc,
                 '-DCHECKPOINT_ARCH=riscv64', '-DTEAPOT_DIFT_LAYOUT=riscv64-sv39',
                 '-DTEAPOT_ENABLE_COVERAGE=OFF', '-DTEAPOT_BUILD_NESTED_RUNTIME=OFF',
                 '-DTEAPOT_ENABLE_RISCV_FLOAT_STATE=ON', '-DTEAPOT_ENABLE_DIFT_RUNTIME=OFF',
                 '-DBUILD_TESTING=OFF'])
            run(['cmake', '--build', runtime, '--target', 'checkpoint', '--parallel', '2'])
            run(['ddisasm', root/'original', '--ir', root/'lift.gtirb', '-j', '1'])
            run([sys.executable, '-m', 'teapot.cmdline', root/'lift.gtirb', root/'instrumented.gtirb',
                 '--runtime-contract', runtime/'libcheckpoint.contract.json', '--disable-dift',
                 '--disable-asan', '--disable-gadgets'])
            run([PPRINTER, '--ir', root/'instrumented.gtirb', '--asm', root/'instrumented.S'])
            # ASan is deliberately absent in this rollback-only QEMU test.
            # Keep the runtime's explicit initialization/poison callbacks.
            (root/'asan_stubs.c').write_text('''
#include <stddef.h>
void __asan_init(void) {}
void __asan_poison_memory_region(void const volatile *p, size_t n) { (void)p; (void)n; }
extern void print_statistics(void);
__attribute__((destructor)) static void report(void) { print_statistics(); }
''')
            run([cc, '-no-pie', '-nostartfiles', '-Wl,--no-relax,-z,separate-code',
                 root/'instrumented.S', root/'asan_stubs.c', runtime/'libcheckpoint.a',
                 '-lm', '-o', root/'instrumented'])
            result = run([*qemu, root/'instrumented'], timeout=30)
            checkpoints = re.search(r'Total Checkpoints: (\d+)', result.stderr)
            self.assertIsNotNone(checkpoints, result.stderr)
            self.assertGreater(int(checkpoints[1]), 0)


if __name__ == '__main__':
    unittest.main()

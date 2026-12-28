"""Execute replay and reader ordering, rather than matching code templates."""
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import gtirb
from teapot.liveness import LiveRegisterManager
from gtirb_rewriting import Assembler, PassManager

from teapot.arch import X64Architecture, AArch64Architecture, RISCV64Architecture
from teapot.passes.transient.lazy_dift import transient_replay_pass
from teapot.passes.transient.gadget_policy.mem_operand.x64 import X64TransientMemOperandPoliciesPass
from test_live_register_preservation import make_module
from runtime_contract_support import fixture_layout
from llvm_support import optimized
from tag_elision_support import EMPTY_REGISTRY


class LazyDiftTests(unittest.TestCase):
    def test_flush_uses_a_dead_flag_boundary_and_keeps_the_later_prefix_pending(self):
        for body, expected in (
                ('mov rax,rdi\ncmp rsi,rdx\nje .Lend\n.Lend:', [1]),
                ('mov rax,rsi\ncmp r10,r11\nmov rbx,rdx\nmov rdi,[rax]\nret', [1, 4])):
            with self.subTest(body=body):
                arch = X64Architecture()
                ir, module, block, abi, registers = make_module(arch, gtirb.Module.ISA.X64, b'')
                assembler = Assembler(module)
                assembler.assemble('.intel_syntax noprefix\n' + body)
                code = assembler.finalize().text_section.data
                block.byte_interval.contents = code
                block.byte_interval.size = block.size = len(code)
                if body.endswith('.Lend:'):
                    ir.cfg.add(gtirb.Edge(block, gtirb.ProxyBlock(module=module),
                                        gtirb.Edge.Label(gtirb.EdgeType.Branch, conditional=True, direct=True)))
                for name in ('scratchpad', 'dift_reg_tags', 'dift_reg_queued_tags', 'dift_reg_queue_pending',
                             'old_rsp', 'memory_history_top', 'report_gadget_KASPER_CACHE',
                             'report_gadget_KASPER_MDS'):
                    gtirb.Symbol(name=name, payload=gtirb.ProxyBlock(module=module), module=module)
                manager = LiveRegisterManager(module, abi)
                flags = 1 << registers.index(abi.flag_register())
                for index, inst in enumerate(manager.decoder.get_instructions(block)):
                    # Boundary 1 has spare GPRs; later boundaries force spills.
                    # The flags bit as DDisasm gives it: live only before the je.
                    mask = 0 if index == 1 else ((1 << len(registers)) - 1) & ~flags
                    if inst.mnemonic == 'je':
                        mask |= flags
                    module.aux_data['liveRegisterSets'].data[gtirb.Offset(block, inst.address-block.address)] = mask
                memory = X64TransientMemOperandPoliciesPass(manager, block.section, manager.decoder, arch,
                                                    dift_layout=fixture_layout('x64'))
                replay = transient_replay_pass(arch, manager, block.section, manager.decoder,
                                              memory_policy=memory, dift_layout=fixture_layout('x64'))
                passes = PassManager()
                passes.add(replay)
                with patch.object(replay, '_emit_replay', wraps=replay._emit_replay) as emit:
                    passes.run(ir)
                self.assertEqual([c.args[2] for c in emit.call_args_list], expected)
                self.assertNotIn(abi.flag_register(), emit.call_args_list[0].args[-1].live_registers)

    def test_independent_policy_does_not_flush_but_queue_and_address_readers_do(self):
        arch = X64Architecture()
        ir, module, block, abi, _ = make_module(arch, gtirb.Module.ISA.X64, b'')
        assembler = Assembler(module)
        assembler.assemble('.intel_syntax noprefix\n'
                           'mov rax,[0x2000]\n'  # no dynamic-address policy
                           'mov rbx,[rsi]\n'     # independent reader, produces queue
                           'mov rcx,[rax]\n'     # reads pending rax; consumes old queue first
                           'mov rdx,[rdi]\n'     # independent address, but reuses the queue
                           'ret')
        code = assembler.finalize().text_section.data
        block.byte_interval.contents = code
        block.byte_interval.size = block.size = len(code)
        for name in ('scratchpad', 'dift_reg_tags', 'dift_reg_queued_tags', 'dift_reg_queue_pending',
                     'old_rsp', 'memory_history_top', 'report_gadget_KASPER_CACHE',
                     'report_gadget_KASPER_MDS'):
            gtirb.Symbol(name=name, payload=gtirb.ProxyBlock(module=module), module=module)
        manager = LiveRegisterManager(module, abi)
        memory = X64TransientMemOperandPoliciesPass(manager, block.section, manager.decoder, arch,
                                                    dift_layout=fixture_layout('x64'))
        replay = transient_replay_pass(arch, manager, block.section, manager.decoder,
                                      memory_policy=memory, dift_layout=fixture_layout('x64'))
        observed = []
        original = replay._flush_dift

        def record(block, function, index, offset, **kwargs):
            if replay.llvm_ir:
                observed.append((index, {r.name for r in replay.pending_registers},
                                 replay.pending_queue_apply))
            original(block, function, index, offset, **kwargs)

        passes = PassManager()
        passes.add(replay)
        with patch.object(replay, '_flush_dift', side_effect=record):
            passes.run(ir)
        self.assertEqual(observed, [(2, {'rax', 'rbx'}, True), (3, {'rcx'}, True), (4, {'rdx'}, True)])

    def test_capture_survives_an_independent_report_callback(self):
        for arch in (X64Architecture(), AArch64Architecture(), RISCV64Architecture()):
            with self.subTest(arch=arch.name):
                replay = self._pass(arch)
                replay._reset()
                slot = replay.scratchpad_offset
                address = replay._load('i64', replay._build_gep('i64', 'scratchpad', slot,
                                                             ptr_type=replay.SCRATCHPAD_ARR_TYPE))
                replay._store_shadow_mem_tags('64', address, 0, 1)
                self._execute(arch, replay, r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
struct entry { void *addr; uint64_t data; uint8_t size; uint8_t padding[7]; };
struct entry history[8], *memory_history_top = history;
extern uint64_t scratchpad[];
unsigned char dift_reg_queued_tags[48] __attribute__((aligned(16)));
unsigned char dift_reg_queue_pending[8];
extern void func(void);
int main(void) {
    unsigned char tag = 17;
    scratchpad[SLOT] = (uintptr_t)&tag;
    memset(scratchpad, 0, 64); /* report_gadget callback's spill area */
    func();
    assert(tag == 64 && history[0].addr == &tag && history[0].data == 17);
    return 0;
}
'''.replace('SLOT', str(slot)))

    def _pass(self, arch):
        return transient_replay_pass(arch, SimpleNamespace(abi=arch.abi), None, None,
                                     dift_layout=SimpleNamespace(xor_mask=0))

    def _execute(self, arch, replay, source):
        cc = 'gcc' if arch.name == 'x64' else arch.name + '-linux-gnu-gcc'
        launcher = [] if arch.name == 'x64' else ['qemu-' + arch.name, '-L', '/usr/' + arch.name + '-linux-gnu']
        if not shutil.which(cc) or (launcher and not shutil.which(launcher[0])):
            self.skipTest('target compiler and execution environment required')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ir = optimized(replay, replay._format_llvm_ir(
                '\n'.join(replay.llvm_ir), target_triple=replay.target_triple))
            # Validate the exact extractor too: no hidden runtime calls/pools.
            replay._extract_function_asm(replay.target_machine.emit_assembly(ir))
            (root/'replay.o').write_bytes(replay.target_machine.emit_object(ir))
            (root/'check.c').write_text(source + EMPTY_REGISTRY)
            flags = ['-march=rv64gc', '-mabi=lp64d', '-Wl,--no-relax'] if arch.name == 'riscv64' else []
            result = subprocess.run([cc, '-O2', '-no-pie', *flags, root/'check.c', root/'replay.o',
                                     '-o', root/'check'], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run([*launcher, root/'check'], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_replay_logs_exact_bytes_and_applies_queue_after_destination_update(self):
        for arch in (X64Architecture(), AArch64Architecture(), RISCV64Architecture()):
            for width in (1, 2, 3, 4, 7, 8, 10, 16, 24, 32, 64):
                with self.subTest(arch=arch.name, width=width):
                    replay = self._pass(arch)
                    replay._reset()
                    address = replay._load('i64', replay._build_gep('i64', 'scratchpad', 0,
                                                               ptr_type=replay.SCRATCHPAD_ARR_TYPE))
                    replay._store_shadow_mem_tags('64', address, 0, width)
                    replay._store('i8', '17', replay._build_gep('i8', 'dift_reg_tags', 0,
                                                            ptr_type=replay.DIFT_REG_TAGS_TYPE))
                    replay._after_instruction_effects(object())
                    self._execute(arch, replay, r'''
#include <assert.h>
#include <stdint.h>
#include <string.h>
struct entry { void *addr; uint64_t data; uint8_t size; uint8_t padding[7]; };
struct entry history[64], *memory_history_top = history;
extern unsigned char dift_reg_tags[48];
extern uint64_t scratchpad[];
unsigned char dift_reg_queued_tags[48] __attribute__((aligned(16)));
unsigned char dift_reg_queue_pending[8];
extern void func(void);
int main(void) {
    unsigned char tags[80], before[80];
    for (unsigned i=0; i<sizeof tags; ++i) tags[i] = i;
    memcpy(before, tags, sizeof tags);
    scratchpad[0] = (uintptr_t)(tags + 3); /* deliberately unaligned */
    dift_reg_tags[0] = 128;
    dift_reg_queued_tags[0] = 32;
    dift_reg_queued_tags[47] = 2;
    dift_reg_queue_pending[0] = 1;
    func();
    assert(dift_reg_tags[0] == 49 && dift_reg_tags[47] == 2);
    assert(!dift_reg_queue_pending[0]);
    for (unsigned i=0; i<48; ++i) assert(!dift_reg_queued_tags[i]);
    for (unsigned i=0; i<sizeof tags; ++i)
        assert(tags[i] == (i>=3 && i<3+WIDTH ? 64 : before[i]));
    unsigned extent = 0;
    for (struct entry *e=history; e<memory_history_top; ++e) {
        assert(e->addr == tags+3+extent);
        assert(e->size && e->size<=8 && extent+e->size<=WIDTH);
        assert(!memcmp(&e->data, before+3+extent, e->size));
        extent += e->size;
    }
    assert(extent == WIDTH);
    while (memory_history_top != history) {
        struct entry *e = --memory_history_top;
        memcpy(e->addr, &e->data, e->size);
    }
    assert(!memcmp(tags, before, sizeof tags));
    return 0;
}
'''.replace('WIDTH', str(width)))

    def test_faulting_tag_store_keeps_a_replayable_history_prefix(self):
        for arch in (X64Architecture(), AArch64Architecture(), RISCV64Architecture()):
            with self.subTest(arch=arch.name):
                replay = self._pass(arch)
                replay._reset()
                address = replay._load('i64', replay._build_gep('i64', 'scratchpad', 0,
                                                           ptr_type=replay.SCRATCHPAD_ARR_TYPE))
                replay._store_shadow_mem_tags('64', address, 0, 16)
                self._execute(arch, replay, r'''
#include <assert.h>
#include <stdint.h>
#include <setjmp.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
struct entry { void *addr; uint64_t data; uint8_t size; uint8_t padding[7]; };
struct entry history[64], *memory_history_top = history;
extern uint64_t scratchpad[];
unsigned char dift_reg_queued_tags[48] __attribute__((aligned(16)));
unsigned char dift_reg_queue_pending[8];
extern void func(void);
static sigjmp_buf fault;
static void handler(int sig) { (void)sig; siglongjmp(fault, 1); }
int main(void) {
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    unsigned char *map = mmap(0, 2*page, PROT_READ|PROT_WRITE,
                             MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    assert(map != MAP_FAILED);
    struct sigaction action = { .sa_handler = handler };
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGSEGV, &action, 0));
    for (int readable=0; readable<2; ++readable) {
        assert(!mprotect(map+page, page, PROT_READ|PROT_WRITE));
        memset(map, 17, 2*page);
        assert(!mprotect(map+page, page, readable ? PROT_READ : PROT_NONE));
        memory_history_top = history;
        scratchpad[0] = (uintptr_t)(map+page-8);
        if (!sigsetjmp(fault, 1)) { func(); assert(0 && "expected real memory fault"); }
        /* The successful first word is always logged; a store fault also
           publishes the second word, but a failed read does not. */
        assert(memory_history_top-history == 1+readable);
        assert(!mprotect(map+page, page, PROT_READ|PROT_WRITE));
        for (struct entry *e=history; e<memory_history_top; ++e) {
            assert(e->addr == map+page-8+8*(e-history) && e->size == 8);
            assert(e->data == UINT64_C(0x1111111111111111));
        }
        while (memory_history_top != history) {
            struct entry *e = --memory_history_top;
            memcpy(e->addr, &e->data, e->size);
        }
        for (size_t i=0; i<2*page; ++i) assert(map[i] == 17);
    }
    return munmap(map, 2*page) != 0;
}
''')

    def test_queued_update_stays_inside_false_load_condition(self):
        for arch in (X64Architecture(), AArch64Architecture(), RISCV64Architecture()):
            with self.subTest(arch=arch.name):
                replay = self._pass(arch)
                replay._reset()
                condition = replay._load('i64', replay._build_gep('i64', 'scratchpad', 0,
                                                               ptr_type=replay.SCRATCHPAD_ARR_TYPE))
                empty = replay._icmp('eq', 'i64', condition, 0)
                replay._br_cond(empty, '%done', '%load')
                replay._label('load')
                replay._store('i8', 17, replay._build_gep('i8', 'dift_reg_tags', 0,
                                                       ptr_type=replay.DIFT_REG_TAGS_TYPE))
                replay._after_instruction_effects(object())
                replay._br('%done')
                replay._label('done')
                self._execute(arch, replay, r'''
#include <assert.h>
#include <stdint.h>
extern unsigned char dift_reg_tags[48];
extern uint64_t scratchpad[];
unsigned char dift_reg_queued_tags[48] __attribute__((aligned(16)));
unsigned char dift_reg_queue_pending[8];
void *memory_history_top;
extern void func(void);
int main(void) {
    dift_reg_tags[0] = 128;
    dift_reg_queued_tags[0] = 32;
    dift_reg_queue_pending[0] = 1;
    scratchpad[0] = 0;
    func();
    assert(dift_reg_tags[0] == 128 && dift_reg_queued_tags[0] == 32);
    assert(dift_reg_queue_pending[0] == 1);
    scratchpad[0] = 1;
    func();
    assert(dift_reg_tags[0] == 49 && !dift_reg_queued_tags[0]);
    assert(!dift_reg_queue_pending[0]);
    return 0;
}
''')

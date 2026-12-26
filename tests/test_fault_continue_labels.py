"""The label of a continued load, end to end: instrumented fixtures, the real signal handler.

A faulting transient load completes with 0, and its DIFT label is written while the replay of
its batch is still pending.  That replay also holds instructions in front of the load, which
read the destination's OLD label.  The bad address itself has a label in shadow memory, which no
result may contain: the load read nothing.  Each
function below is called straight in its transient copy with a bad pointer (attacker label),
runs to an instruction that rolls back, and leaves its labels in dift_reg_tags.
"""
import dataclasses
import os
from pathlib import Path
import platform
import shutil
import subprocess
import tempfile
import unittest

import gtirb

from teapot.pipeline import InstrumentationOptions, TeapotPipeline
from teapot.utils.serialization import compact_for_pprinter
from runtime_contract_support import fixture_contract

RUNTIME = Path(os.environ.get("LIBCHECKPOINT", Path(__file__).resolve().parents[1] / "libcheckpoint"))

# Each fixture: arguments are a bad pointer (label attacker), a good pointer (none) and 0 (none).
#  pair: copy = p; p = *p; use = p; and the block ends later.  p comes from the caller: a label made
#        in the same block would be forwarded inside the replay and hide a wrong order.
#  ends: p = *bad ends its block; the next one copies p, overwrites it, loads through the good pointer.
#  same: p = *p ends its block. The label of the address must be the one from before the load.
#  both: a pair load (AArch64): both registers are loaded.
#  lane: a load of one vector lane (AArch64): the pointer is not loaded and stays 0x10. With any
#        other value the second load fails as well, and two loads are counted.
X64 = r'''
.intel_syntax noprefix
.text
.globl fixture_main
.type fixture_main,@function
fixture_main: call pair
    call ends
    call same
    ret
.size fixture_main,.-fixture_main
.globl pair
.type pair,@function
pair: mov rcx, rdi
    movzx edi, byte ptr [rdi]
    mov r8, rdi
    jmp 2f
2:  lfence
    ret
.size pair,.-pair
.globl ends
.type ends,@function
ends: mov r10d, 1
    movzx eax, byte ptr [rdi]
2:  mov rcx, rax
    mov rax, rdx
    movzx r8d, byte ptr [rsi]
    jmp 3f
3:  dec r10d
    jne 2b
    lfence
    ret
.size ends,.-ends
.globl same
.type same,@function
same: mov r10d, 1
    mov rdi, [rdi]
2:  mov rcx, rdi
    jmp 3f
3:  dec r10d
    jne 2b
    lfence
    ret
.size same,.-same
.section .note.GNU-stack,"",@progbits
'''
AARCH64 = r'''
.text
.globl fixture_main
.type fixture_main,@function
fixture_main: stp x29, x30, [sp, #-16]!
    bl pair
    bl ends
    bl same
    bl both
    bl lane
    ldp x29, x30, [sp], #16
    ret
.size fixture_main,.-fixture_main
.globl pair
.type pair,@function
pair: mov x10, x0
    ldrb w0, [x0]
    mov x11, x0
    b 2f
2:  dsb sy
    ret
.size pair,.-pair
.globl ends
.type ends,@function
ends: mov w12, #1
    ldrb w9, [x0]
2:  mov x10, x9
    mov x9, x2
    ldrb w11, [x1]
    b 3f
3:  subs w12, w12, #1
    b.ne 2b
    dsb sy
    ret
.size ends,.-ends
.globl same
.type same,@function
same: mov w12, #1
    ldr x0, [x0]
2:  mov x10, x0
    b 3f
3:  subs w12, w12, #1
    b.ne 2b
    dsb sy
    ret
.size same,.-same
.globl both
.type both,@function
both: mov x14, x0
    ldp x9, x0, [x0]
    mov x10, x0
    b 2f
2:  dsb sy
    ret
.size both,.-both
.globl lane
.type lane,@function
lane: ld1 {v0.h}[3], [x0]
    mov x11, x0
    sub x12, x0, #16
    lsl x12, x12, #40
    ldr x9, [x1, x12]
    b 2f
2:  dsb sy
    ret
.size lane,.-lane
.section .note.GNU-stack,"",@progbits
'''
RISCV64 = r'''
.option norvc
.text
.globl fixture_main
.type fixture_main,@function
fixture_main: addi sp, sp, -16
    sd ra, 8(sp)
    call pair
    call ends
    call same
    ld ra, 8(sp)
    addi sp, sp, 16
    ret
.size fixture_main,.-fixture_main
.globl pair
.type pair,@function
pair: mv t4, a0
    lbu a0, 0(a0)
    mv t5, a0
    j 2f
2:  fence
    ret
.size pair,.-pair
.globl ends
.type ends,@function
ends: li t6, 1
    lbu t3, 0(a0)
2:  mv t4, t3
    mv t3, a2
    lbu t5, 0(a1)
    j 3f
3:  addi t6, t6, -1
    bnez t6, 2b
    fence
    ret
.size ends,.-ends
.globl same
.type same,@function
same: li t6, 1
    ld a0, 0(a0)
2:  mv t4, a0
    j 3f
3:  addi t6, t6, -1
    bnez t6, 2b
    fence
    ret
.size same,.-same
.section .note.GNU-stack,"",@progbits
'''
A, S = 1, 2     # TAG_ATTACKER, TAG_SECRET
ONES = 2 ** 64 - 1


def functions(isa, bodies):
    """One function per body; each ends in a block of its own that rolls back."""
    tail = {"x64": "jmp 2f\n2: lfence\nret", "aarch64": "b 2f\n2: dsb sy\nret"}[isa]
    calls = {"x64": "sub rsp, 8\n{}add rsp, 8\nret\n",
             "aarch64": "stp x29, x30, [sp, #-16]!\n{}ldp x29, x30, [sp], #16\nret\n"}[isa].format(
        "".join(f"{'call' if isa == 'x64' else 'bl'} {name}\n" for name in bodies))
    texts = {"fixture_main": calls, **{name: f"{body}\n{tail}\n" for name, (body, _) in bodies.items()}}
    return (".intel_syntax noprefix\n" if isa == "x64" else "") + ".text\n" + "".join(
        f".globl {name}\n.type {name},@function\n{name}: {text}.size {name},.-{name}\n"
        for name, text in texts.items()) + '.section .note.GNU-stack,"",@progbits\n'


# What a failing load leaves in its registers: body, {word behind the good pointer: value}. The bad pointer is 0x10.
VALUES = {
    "x64": {
        "low_byte": ("mov r11, -1\nmov r11b, [rdi]\nmov [rsi+16], r11", {2: ONES - 0xff}),
        "high_byte": ("mov rax, -1\nmov ah, [rdi]\nmov [rsi+16], rax", {2: ONES - 0xff00}),
        "low_word": ("mov r11, -1\nmov r11w, [rdi]\nmov [rsi+16], r11", {2: ONES - 0xffff}),
        "zero_extended": ("mov r11, -1\nmovzx r11d, byte ptr [rdi]\nmov [rsi+16], r11", {2: 0}),
        "not_moved": ("mov r11, -1\nxor eax, eax\ncmovne r11, [rdi]\nmov [rsi+16], r11", {2: ONES}),
        "not_moved_32": ("mov r11, -1\nxor eax, eax\ncmovne r11d, [rdi]\nmov [rsi+16], r11", {2: ONES >> 32}),
        "not_moved_16": ("mov r11, -1\nxor eax, eax\ncmovne r11w, [rdi]\nmov [rsi+16], r11", {2: ONES}),
        "moved": ("mov r11, -1\nxor eax, eax\ncmove r11, [rdi]\nmov [rsi+16], r11", {2: 0}),
        "moved_16": ("mov r11, -1\nxor eax, eax\ncmove r11w, [rdi]\nmov [rsi+16], r11", {2: ONES - 0xffff})},
    "aarch64": {
        "lane": ("movi v0.16b, #255\nld1 {v0.h}[3], [x0]\nstr q0, [x1, #16]", {2: ONES >> 16, 3: ONES}),
        "lanes": ("movi v31.16b, #255\nmovi v0.16b, #255\nld2 {v31.s, v0.s}[1], [x0]\nstp q31, q0, [x1, #16]",
                  {2: ONES >> 32, 3: ONES, 4: ONES >> 32, 5: ONES}),
        "list": ("movi v0.16b, #255\nmovi v1.16b, #255\nld2 {v0.16b, v1.16b}, [x0]\nstp q0, q1, [x1, #16]",
                 {2: 0, 3: 0, 4: 0, 5: 0}),
        "replicated": ("movi v0.16b, #255\nld1r {v0.4s}, [x0]\nstr q0, [x1, #16]", {2: 0, 3: 0}),
        "scalar": ("movi v0.16b, #255\nldr s0, [x0]\nstr q0, [x1, #16]", {2: 0, 3: 0}),
        "pair": ("movi v0.16b, #255\nmovi v9.16b, #255\nldp d0, d9, [x0], #16\nstp q0, q9, [x1, #16]\n"
                 "str x0, [x1, #48]", {2: 0, 3: 0, 4: 0, 5: 0, 6: 0x20}),
        "added": ("mov x3, #24\nld1 {v0.16b}, [x0], x3\nstr x0, [x1, #16]", {2: 0x28}),
        "stored": ("mov x3, #24\nst1 {v0.16b}, [x0], x3\nstr x0, [x1, #16]", {2: 0x28}),
        "stored_before": ("str x3, [x0, #8]!\nstr x0, [x1, #16]", {2: 0x18})}}
# isa: compiler, emulator, source, bad/good/zero argument ids, {function: {register id: (name, label)}}
CASES = {
    "x64": ("gcc", None, X64, (5, 4, 3), {
        "pair": {2: ("copy of the old pointer", A), 5: ("loaded value", A | S), 8: ("its use", A | S)},
        "ends": {2: ("use in the next block", A | S), 0: ("overwritten", 0), 8: ("other load", 0)},
        "same": {5: ("loaded value", A | S), 2: ("its copy", A | S)}}),
    "aarch64": ("aarch64-linux-gnu-gcc", "qemu-aarch64", AARCH64, (0, 1, 2), {
        "pair": {10: ("copy of the old pointer", A), 0: ("loaded value", A | S), 11: ("its use", A | S)},
        "ends": {10: ("use in the next block", A | S), 9: ("overwritten", 0), 11: ("other load", 0)},
        "same": {0: ("loaded value", A | S), 10: ("its copy", A | S)},
        "both": {14: ("copy of the old pointer", A), 9: ("first register", A | S),
                 0: ("second register", A | S), 10: ("its use", A | S)},
        "lane": {0: ("the pointer", A), 11: ("its copy", A)}}),
    "riscv64": ("riscv64-linux-gnu-gcc", "qemu-riscv64", RISCV64, (10, 11, 12), {
        "pair": {29: ("copy of the old pointer", A), 10: ("loaded value", A | S), 30: ("its use", A | S)},
        "ends": {29: ("use in the next block", A | S), 28: ("overwritten", 0), 30: ("other load", 0)},
        "same": {10: ("loaded value", A | S), 29: ("its copy", A | S)}}),
}
HARNESS = r'''
#define _GNU_SOURCE
#include "fault_continue.h"
#include "checkpoint.h"
#include "shadow_mapping.h"
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
dift_tag_t dift_reg_tags[DIFT_REG_TAGS_SIZE] __attribute__((aligned(64)));
dift_tag_t dift_reg_queued_tags[DIFT_REG_TAGS_SIZE] __attribute__((aligned(64)));
uint8_t dift_reg_queue_pending[8] __attribute__((aligned(8)));
memory_history_t memory_history[MEM_HISTORY_LEN];
memory_history_t *memory_history_top = memory_history;
statistics_t simulation_statistics;
scratchpad_t scratchpad;
struct teapot_shadow_range teapot_shadow_registry[TEAPOT_SHADOW_REGISTRY_CAPACITY];
uint64_t teapot_shadow_registry_count, teapot_shadow_mapping_ready;
extern const char __start_teapot_fault_continue[];
extern uint64_t teapot_fc_continued_loads, teapot_fc_continued_stores;
static sigjmp_buf done;
static unsigned long loads;
/* The first instruction that must roll back ends the function under test. */
void finish(void) { siglongjmp(done, 1); }
static void handler(int sig, siginfo_t *info, void *uc) {
    if (teapot_fc_try(sig, info, uc))
        return;
    /* Shadow memory (ASan's and the labels') of addresses in this process: zero, mapped on demand. */
    const uintptr_t page = (uintptr_t)info->si_addr & ~(uintptr_t)4095;
    if (page < 0x7fff8000 || mmap((void *)page, 4096, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0) != (void *)page) {
        signal(sig, SIG_DFL);
        fprintf(stderr, "fault outside the table at %p\n", info->si_addr);
    }
}
#define FUNCTION(name) extern void name##__teapot__(long, long, long);
#include "functions.h"
#undef FUNCTION
static unsigned char stack[65536] __attribute__((aligned(16)));
static void body(void) {
    static long good[8] __attribute__((aligned(64)));
    char *shadow = (char *)((0x10 ^ (uintptr_t)DIFT_XOR_MASK) & ~(uintptr_t)4095);
    if (mmap(shadow, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) != shadow) exit(6);
    memset(shadow, 4, 4096);    /* the bad address 0x10 and its neighbours: TAG_ATTACKER_INDIRECT */
#define FUNCTION(name) \
    memset(dift_reg_tags, 0, sizeof(dift_reg_tags)); memset(dift_reg_queued_tags, 0, sizeof(dift_reg_queued_tags)); \
    memset(dift_reg_queue_pending, 0, sizeof(dift_reg_queue_pending)); dift_reg_tags[BAD_ID] = TAG_ATTACKER; \
    memory_history_top = memory_history; loads = teapot_fc_continued_loads + teapot_fc_continued_stores; good[0] = 7; \
    if (!sigsetjmp(done, 1)) name##__teapot__(0x10, (long)good, 0); \
    printf(#name " %lu", (unsigned long)(teapot_fc_continued_loads + teapot_fc_continued_stores - loads)); \
    for (unsigned i = 0; i < 33; i++) printf(" %u", dift_reg_tags[i]); \
    printf(" %u", dift_reg_queue_pending[0]); for (unsigned i = 0; i < 8; i++) printf(" %lu", good[i]); \
    printf("\n"); fflush(stdout);
#include "functions.h"
    exit(0);
}
int main(void) {
    struct { uint32_t magic; uint16_t version, kind; uint32_t header_size, count, flags, reserved; uint64_t table; } record = {
        TEAPOT_FC_MAGIC, TEAPOT_FC_VERSION, TEAPOT_FC_RECORD_KIND, 32, 0, 0, 0, (uint64_t)(uintptr_t)__start_teapot_fault_continue };
    if (!teapot_fc_registry_initialize(&record, (char *)&record + sizeof(record))) return 3;
    stack_t alternate = { .ss_sp = stack, .ss_size = sizeof(stack) };
    sigaltstack(&alternate, NULL);
    struct sigaction action = { .sa_sigaction = handler, .sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER };
    sigaction(SIGSEGV, &action, NULL); sigaction(SIGBUS, &action, NULL);
#ifdef __riscv
    extern unsigned long saved_tp;
    __asm__ volatile("mv %0, tp" : "=r"(saved_tp));
#endif
    /* The copy spills 8 MiB below the stack pointer. */
    static ucontext_t context;
    const size_t size = 64 << 20;
    getcontext(&context);
    context.uc_stack.ss_sp = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    context.uc_stack.ss_size = size;
    if (context.uc_stack.ss_sp == MAP_FAILED) return 4;
    makecontext(&context, body, 0);
    setcontext(&context);
    return 5;
}
'''

# The runtime symbols of the copy that the harness does not define; no header, as their types do not matter.
SYMBOLS = r'''
extern void finish(void);
/* The RISC-V copy uses the thread pointer as a scratch register on its way to a rollback. */
unsigned long saved_tp;
#ifdef __riscv
#define RESTORE_TP __asm__ volatile("mv tp, %0" :: "r"(saved_tp));
#else
#define RESTORE_TP
#endif
#define ROLLBACK(name) void name(void) { RESTORE_TP finish(); }
#define DATA(name) unsigned long name[4096] __attribute__((aligned(64)));
#define REPORT(name) void name(void) {}
'''


class LabelOrderTests(unittest.TestCase):
    def test_one_version_everywhere(self):
        """The runtime refuses a table or a contract record of another version (this harness makes its own record)."""
        import re
        from teapot.preprocess import contract_record, fault_continue
        header = RUNTIME / "include/fault_continue.h"
        if not header.exists():
            self.skipTest("the matching libcheckpoint checkout is required")
        runtime = int(re.search(r"#define TEAPOT_FC_VERSION (\d+)", header.read_text())[1])
        self.assertEqual((fault_continue.VERSION, contract_record.FAULT_CONTINUE_VERSION), (runtime, runtime))

    def _check(self, isa, values=None, **options):
        compiler, emulator, source, (bad, _, _), expected = CASES[isa]
        if values:
            source, expected = functions(isa, values), values
        emulator = emulator and next((e for e in (emulator + "-static", emulator) if shutil.which(e)), None)
        if CASES[isa][1] and not emulator:
            self.skipTest(f"{CASES[isa][1]} unavailable")
        if isa == "x64" and platform.machine() != "x86_64":
            self.skipTest("requires an x64 host")
        for tool in (compiler, "ddisasm", "gtirb-pprinter"):
            if not shutil.which(tool):
                self.skipTest(f"{tool} unavailable")
        if not (RUNTIME / "include/fault_continue.h").exists():
            self.skipTest("the matching libcheckpoint checkout is required")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fixture.S").write_text(source)

            def run(*command):
                result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=300)
                self.assertEqual(result.returncode, 0, f"{command}\n{result.stdout}\n{result.stderr[-3000:]}")
                return result.stdout
            run(compiler, "-no-pie", "-nostdlib", "-Wl,-e,fixture_main", "-Wl,--emit-relocs", "fixture.S", "-o", "input")
            run("ddisasm", "input", "--ir", "input.gtirb", "-j", "2")
            ir = gtirb.IR.load_protobuf(root / "input.gtirb")
            contract = fixture_contract(isa)
            contract = dataclasses.replace(contract, capabilities=contract.capabilities | {"fault_continue"})
            TeapotPipeline(ir, options=InstrumentationOptions(enable_fault_continue=True, **options),
                           runtime_contract=contract).run()
            compact_for_pprinter(ir)
            ir.save_protobuf(root / "instrumented.gtirb")
            run("gtirb-pprinter", "--ir", "instrumented.gtirb", "--asm", "out.S")
            run(compiler, "-c", "out.S", "-o", "out.o")
            nm = "nm" if isa == "x64" else compiler.replace("gcc", "nm")
            defined = {line.split()[-1] for line in run(nm, "--defined-only", "out.o").splitlines()}
            own = {"dift_reg_tags", "dift_reg_queued_tags", "dift_reg_queue_pending", "memory_history",
                   "memory_history_top", "simulation_statistics", "scratchpad", "teapot_shadow_registry",
                   "teapot_shadow_registry_count", "teapot_shadow_mapping_ready", "_GLOBAL_OFFSET_TABLE_",
                   "__start_teapot_fault_continue"}
            lines = []
            for name in sorted({line.split()[-1] for line in run(nm, "-u", "out.o").splitlines()} - defined - own):
                kind = ("ROLLBACK" if name.startswith(("restore_checkpoint", "make_checkpoint")) else
                        "REPORT" if name.startswith("report_") else "DATA")
                lines.append(f"{kind}({name})\n")
            (root / "symbols.c").write_text(SYMBOLS + "".join(lines))
            # The copy's function symbols are local.
            run(nm.replace("nm", "objcopy"), *(f"--globalize-symbol={name}__teapot__" for name in expected), "out.o")
            (root / "functions.h").write_text("".join(f"FUNCTION({name})\n" for name in expected))
            (root / "harness.c").write_text(HARNESS)
            mask = contract.dift_layout().xor_mask
            run(compiler, "-std=gnu11", "-O1", "-static", "-no-pie", "-fno-stack-protector", "-w", f"-DBAD_ID={bad}",
                f"-DDIFT_XOR_MASK={mask:#x}ULL", "-DTEAPOT_SHADOW_MAPPING_ENFORCEMENT=1",
                "-DTEAPOT_X64_VECTOR_MODE=0", "-DENABLE_FAULT_CONTINUE", f"-I{RUNTIME / 'include'}", "-I.",
                "harness.c", "symbols.c", str(RUNTIME / "src/fault_continue.c"), "out.o", "-o", "check")
            # QEMU returns from a signal with the SVE record's vectors, Linux with the FPSIMD record's,
            # which the handler writes: take a CPU without SVE.
            command = [emulator, *(["-cpu", "cortex-a57"] if isa == "aarch64" else [])] if emulator else []
            if keep := os.environ.get("TEAPOT_LABEL_PROGRAMS"):  # to run them on a board
                shutil.copy(root / "check", Path(keep) / f"{isa}{'-values' if values else ''}")
            rows = {line.split()[0]: [int(x) for x in line.split()[1:]]
                    for line in run(*command, "./check").splitlines()}
        wrong = []
        for function, registers in expected.items():
            count, *labels = rows[function]
            pending, *words = labels[33:]
            # The fixture must really have continued its bad access, or the rest says nothing.
            self.assertEqual(count, 1, (function, rows[function]))
            self.assertEqual(pending, 0, (function, "a label waits for a later load"))
            if values:
                for number, value in registers[1].items():
                    if words[number] != value:
                        wrong.append(f"{function}: word {number}: {words[number]:#x}, not {value:#x}")
                continue
            for number, (name, label) in registers.items():
                if labels[number] != label:
                    wrong.append(f"{function}: {name}: label {labels[number]}, not {label}")
        self.assertFalse(wrong, wrong)

    def test_x64(self):
        self._check("x64")

    def test_aarch64(self):
        self._check("aarch64")

    def test_riscv64(self):
        self._check("riscv64")

    def test_x64_values(self):
        self._check("x64", VALUES["x64"])

    def test_aarch64_values(self):
        self._check("aarch64", VALUES["aarch64"])

    def test_x64_eager(self):
        self._check("x64", eager_transient_dift=True)


if __name__ == "__main__":
    unittest.main()

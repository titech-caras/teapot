"""Fault-continue: classification, contract options, and the x64 handler."""
import json
import os
from pathlib import Path
import platform
import shutil
import struct
import subprocess
import tempfile
from types import SimpleNamespace
import unittest

import gtirb
from gtirb_rewriting.abi import _ABIS

from teapot.arch import X64Architecture, AArch64Architecture, RISCV64Architecture
from teapot.arch.decoders import x64_decoder, aarch64_decoder, riscv64_decoder
from teapot.pipeline import InstrumentationOptions
from teapot.preprocess import contract_record
from teapot.preprocess.fault_continue import (
    GEN_TAG, gen_action, KIND_RMW,
    KIND_LOAD, KIND_STORE, ADDR0, ADDR1, CHECKED, WRITEBACK, INDEX_SXTW, INDEX_UXTW, classify,
)
from test_live_register_preservation import make_module


def decode(arch, isa, decoder, hex_bytes):
    _, module, block, abi, _ = make_module(arch, isa, bytes.fromhex(hex_bytes))
    inst, = decoder.disasm(bytes.fromhex(hex_bytes), block.address)
    return module, block, abi, inst


class InputCommentTests(unittest.TestCase):
    def test_unmark_discards_empty_buckets_and_preserves_other_comments(self):
        from gtirb_rewriting import _auxdata_offsetmap
        from teapot.preprocess.fault_continue import FC_INPUT_TAG, unmark_inputs

        module = gtirb.Module(name="comments")
        comments = _auxdata_offsetmap.comments.get_or_insert(module)
        blocks = [gtirb.CodeBlock() for _ in range(100)]
        for index, block in enumerate(blocks):
            comments[gtirb.Offset(block, 0)] = f"{FC_INPUT_TAG}:{index}"
        mixed = gtirb.Offset(blocks[-1], 4)
        comments[mixed] = f"before\n{FC_INPUT_TAG}:100\nafter"
        other = gtirb.Offset(blocks[-1], 8)
        comments[other] = "unrelated"

        unmark_inputs(module)

        self.assertEqual(dict(comments), {mixed: "before\nafter", other: "unrelated"})
        # A truth test in every later split must not scan the removed tags'
        # empty per-block buckets before reaching a surviving comment.
        self.assertEqual(list(comments.node_keys()), [blocks[-1]])
        del comments[mixed]
        del comments[other]
        unmark_inputs(module)
        self.assertEqual(list(comments.node_keys()), [])
        self.assertFalse(comments)


class ClassificationTests(unittest.TestCase):
    def test_x64_load_and_store(self):
        module, block, abi, inst = decode(X64Architecture(), gtirb.Module.ISA.X64, x64_decoder(),
                                          "488b03")  # mov rax, [rbx]
        site = classify(X64Architecture(), abi, inst, block, 0)
        self.assertEqual((site.kind, site.base, site.dest0, site.dest1), (KIND_LOAD, 1, 0, 0xff))
        self.assertTrue(site.flags if False else site.checked)
        _, block, abi, inst = decode(X64Architecture(), gtirb.Module.ISA.X64, x64_decoder(),
                                      "488903")  # mov [rbx], rax
        site = classify(X64Architecture(), abi, inst, block, 0)
        self.assertEqual((site.kind, site.base, site.dest0), (KIND_STORE, 1, 0xff))

    def test_x64_exclusions(self):
        for code in ("488b0500000000",  # mov rax, [rip]
                     "f00fb103",        # lock bts
                     "48890500000000"):  # mov [rip], rax (static)
            _, block, abi, inst = decode(X64Architecture(), gtirb.Module.ISA.X64, x64_decoder(), code)
            with self.subTest(code=code):
                self.assertIsNone(classify(X64Architecture(), abi, inst, block, 0))

    def test_aarch64_writeback_and_pair(self):
        arch = AArch64Architecture()
        _, block, abi, inst = decode(arch, gtirb.Module.ISA.ARM64, aarch64_decoder(), "208440f8")  # ldr x0,[x1],#8
        site = classify(arch, abi, inst, block, 0)
        self.assertEqual((site.kind, site.base, site.writeback, site.dest0), (KIND_LOAD, 1, 8, 0))
        self.assertTrue(site.checked)
        _, block, abi, inst = decode(arch, gtirb.Module.ISA.ARM64, aarch64_decoder(), "400400a9")  # stp x0,x1,[x2]
        site = classify(arch, abi, inst, block, 0)
        self.assertEqual((site.kind, site.dest0, site.dest1), (KIND_STORE, 0xff, 0xff))

    def test_aarch64_extended_index(self):
        arch = AArch64Architecture()
        for code, scale, extend in (("20d862b8", 4, INDEX_SXTW),   # ldr w0,[x1,w2,sxtw #2]
                                    ("20486238", 1, INDEX_UXTW),   # ldrb w0,[x1,w2,uxtw]
                                    ("207862f8", 8, 0)):           # ldr x0,[x1,x2,lsl #3]
            _, block, abi, inst = decode(arch, gtirb.Module.ISA.ARM64, aarch64_decoder(), code)
            site = classify(arch, abi, inst, block, 0)
            with self.subTest(code=code):
                self.assertEqual((site.base, site.index, site.scale, site.extend), (1, 2, scale, extend))

    def test_riscv_load_and_atomic(self):
        arch = RISCV64Architecture()
        isa = gtirb.Module.ISA.ValidButUnsupported
        _, block, abi, inst = decode(arch, isa, riscv64_decoder(), "03b60500")  # ld x12,0(x11)
        site = classify(arch, abi, inst, block, 0)
        self.assertEqual((site.kind, site.base, site.dest0), (KIND_LOAD, 11, 12))
        self.assertTrue(site.checked)
        # amoadd.d x1,x2,(x3) is atomic and must keep the rollback.
        _, block, abi, inst = decode(arch, isa, riscv64_decoder(), "2fa31200")
        self.assertIsNone(classify(arch, abi, inst, block, 0))

    def test_destination_that_is_an_address_register(self):
        # The loaded register reads 0 even when it also formed the address;
        # only an AArch64 writeback base is not a destination.
        for arch, isa, decoder, code, dest in (
                (X64Architecture(), gtirb.Module.ISA.X64, x64_decoder(), "488b3f", 5),            # mov rdi, [rdi]
                (AArch64Architecture(), gtirb.Module.ISA.ARM64, aarch64_decoder(), "20686038", 0),  # ldrb w0, [x1, x0]
                (RISCV64Architecture(), gtirb.Module.ISA.ValidButUnsupported, riscv64_decoder(),
                 "03350500", 10)):                                                                 # ld a0, 0(a0)
            _, block, abi, inst = decode(arch, isa, decoder, code)
            site = classify(arch, abi, inst, block, 0)
            with self.subTest(arch=arch.name):
                self.assertEqual((site.kind, site.dest0, site.dest1), (KIND_LOAD, dest, 0xff))
        arch = AArch64Architecture()
        _, block, abi, inst = decode(arch, gtirb.Module.ISA.ARM64, aarch64_decoder(), "208440f8")  # ldr x0,[x1],#8
        site = classify(arch, abi, inst, block, 0)
        self.assertEqual((site.dest0, site.dest1, site.base, site.writeback), (0, 0xff, 1, 8))

    def test_aarch64_vector_lane_loads_keep_their_address_register(self):
        # Capstone lists the base of a one-lane load among the written registers. A failing
        # load would have set it to 0 and labelled it as loaded.
        arch = AArch64Architecture()
        v0, whole = 0x80, 0  # dest0, extra: whole registers, or 0x80 | log2(bytes) << 4 | lane
        for text, code, size, writeback, index, part, extra in (
                ("ld1 {v0.h}[3], [x11]", 0x0d405960, 2, 0, 0xff, 0, 0x93),
                ("ld2 {v0.s, v1.s}[1], [x11]", 0x0d609160, 8, 0, 0xff, 1, 0xa1),
                ("ld3 {v0.b-v2.b}[5], [x11]", 0x0d403560, 3, 0, 0xff, 2, 0x85),
                ("ld4 {v0.d-v3.d}[1], [x11]", 0x4d60a560, 32, 0, 0xff, 3, 0xb1),
                ("ld1r {v0.4s}, [x11]", 0x4d40c960, 4, 0, 0xff, 0, whole),
                ("ld2 {v0.4s, v1.4s}, [x11]", 0x4c408960, 32, 0, 0xff, 1, whole),
                ("ld1 {v0.h}[3], [x11], #2", 0x0ddf5960, 2, 2, 0xff, 0, 0x93),
                ("ld4 {v0.b-v3.b}[5], [x11], #4", 0x0dff3560, 4, 4, 0xff, 3, 0x85),
                ("ld1r {v0.4s}, [x11], #4", 0x4ddfc960, 4, 4, 0xff, 0, whole),
                ("ld1 {v0.s}[1], [x11], x2", 0x0dc29160, 4, 0, 2, 0, 0xa1)):
            _, block, abi, inst = decode(arch, gtirb.Module.ISA.ARM64, aarch64_decoder(),
                                         code.to_bytes(4, "little").hex())
            site = classify(arch, abi, inst, block, 0)
            with self.subTest(text):
                self.assertEqual(
                    (site.kind, site.base, site.size, site.writeback, site.dest0, site.dest1),
                    (KIND_LOAD, 11, size, writeback, v0, 0xff))
                # A register index with scale 0 is added to the base after the access; it is no address label.
                self.assertEqual((site.index, site.scale, site.part, site.extra, site.addr0, site.addr1),
                                 (index, 0, part, extra, 11, 0xff))
                self.assertIsNone(gen_action(arch, abi, inst))

    def test_ldg_completes_as_a_tag_match(self):
        arch = AArch64Architecture()
        _, block, abi, inst = decode(arch, gtirb.Module.ISA.ARM64, aarch64_decoder(), "300260d9")  # ldg x16,[x17]
        self.assertEqual(gen_action(arch, abi, inst), (GEN_TAG, 16, 8, 17))

    def test_adrp_lo12_static_access_gets_no_record(self):
        from gtirb_rewriting import _auxdata_offsetmap
        from gtirb_rewriting.decoder import GtirbInstructionDecoder
        from teapot.preprocess.fault_continue import FC_INPUT_TAG, collect_sites
        arch = AArch64Architecture()
        # adrp x16, data; ldr x17, [x16, #:lo12:data]; ldr x0, [x1] (the input access)
        code = bytes.fromhex("10000090" "110240f9" "200040f9")
        attribute = gtirb.SymbolicExpression.Attribute
        for page in (True, False):
            _, module, block, abi, _ = make_module(arch, gtirb.Module.ISA.ARM64, code)
            data = gtirb.Section(name=".data", module=module)
            symbol = gtirb.Symbol(name="data", module=module, payload=gtirb.DataBlock(
                size=8, byte_interval=gtirb.ByteInterval(section=data, address=0x9000, contents=bytes(8))))
            expressions = block.byte_interval.symbolic_expressions
            if page:
                expressions[0] = gtirb.SymAddrConst(0, symbol, {attribute.PAGE})
            expressions[4] = gtirb.SymAddrConst(0, symbol, {attribute.LO12})
            comments = _auxdata_offsetmap.comments.get_or_insert(module)
            comments[gtirb.Offset(block, 0)] = FC_INPUT_TAG + ":1"   # the adrp is input, the lo12 load generated
            comments[gtirb.Offset(block, 8)] = FC_INPUT_TAG + ":2"
            sites, gens = collect_sites(module, block.section, GtirbInstructionDecoder(module.isa), arch, abi)
            with self.subTest(page=page):
                self.assertEqual(len(sites), 1)
                # Through the adrp's register the load is the symbol itself, static data;
                # without it the register is unknown and the load keeps its record.
                self.assertEqual([g[1] for g in gens], [] if page else [4])

    def test_replaced_indirect_call_target_load_keeps_the_rollback(self):
        # call [rax] replaced in the copy by: mov rdx, [rax]; call rdx (its tag is
        # dropped).  The generated target load sits between inputs 1 and 3, so it
        # is not the next access's instrumentation and gets no record (Lin 11-30:
        # the card has no such instruction).  With the call kept as input 2, the
        # region before a non-site input gets no record either.
        from gtirb_rewriting import _auxdata_offsetmap
        from gtirb_rewriting.decoder import GtirbInstructionDecoder
        from teapot.preprocess.fault_continue import FC_INPUT_TAG, collect_sites
        arch = X64Architecture()
        code = bytes.fromhex("90" "488b10" "ffd2" "488b0b")   # nop; mov rdx,[rax]; call rdx; mov rcx,[rbx]
        for numbers in ({0: 1, 6: 3}, {0: 1, 4: 2, 6: 3}):
            _, module, block, abi, _ = make_module(arch, gtirb.Module.ISA.X64, code)
            comments = _auxdata_offsetmap.comments.get_or_insert(module)
            for offset, number in numbers.items():
                comments[gtirb.Offset(block, offset)] = f"{FC_INPUT_TAG}:{number}"
            sites, gens = collect_sites(module, block.section, GtirbInstructionDecoder(module.isa), arch, abi)
            with self.subTest(kept_call=len(numbers) == 3):
                self.assertEqual(([s.access_offset for s in sites], gens), ([6], []))

    def test_riscv_static_base_unchecked(self):
        arch = RISCV64Architecture()
        # ld x12, 0(gp)
        _, block, abi, inst = decode(arch, gtirb.Module.ISA.ValidButUnsupported,
                                     riscv64_decoder(), "03b60100")  # ld x12, 0(gp)
        self.assertIsNone(classify(arch, abi, inst, block, 0))


class ContractOptionTests(unittest.TestCase):
    class Contract:
        version = 2
        abi = {}
        fingerprint = "0123456789abcdef"
        anchor = "__libcheckpoint_contract_v2_0123456789abcdef"

        def emits_coverage(self, options):
            return False

    def test_options_off_keep_the_historical_record(self):
        off = contract_record.module_contract(self.Contract(), 0, InstrumentationOptions())
        self.assertNotIn("enable_fault_continue", off["policy"]["options"])
        self.assertNotIn("enable_transient_store_guard", off["policy"]["options"])
        on = contract_record.module_contract(
            self.Contract(), 0,
            InstrumentationOptions(enable_fault_continue=True,
                                   enable_transient_store_guard=True))
        self.assertTrue(on["policy"]["options"]["enable_fault_continue"])
        self.assertTrue(on["policy"]["options"]["enable_transient_store_guard"])


RUNTIME = Path(__file__).resolve().parents[1] / "libcheckpoint"


@unittest.skipUnless(platform.machine() == "x86_64" and shutil.which("cc"), "native x64 compiler required")
class HandlerTests(unittest.TestCase):
    """Run the real handler code against a fabricated ucontext and table."""

    def test_load_store_and_generated_faults(self):
        if not (RUNTIME / "include/fault_continue.h").exists():
            self.skipTest("the matching libcheckpoint checkout is required")
        include = [str(RUNTIME / "include")]
        defines = ["-DDIFT_XOR_MASK=0x300000000000ULL", "-DTEAPOT_SHADOW_MAPPING_ENFORCEMENT=1",
                   "-DTEAPOT_X64_VECTOR_MODE=0", "-DENABLE_FAULT_CONTINUE"]
        source = r'''
#define _GNU_SOURCE
#include "fault_continue.h"
#include "checkpoint.h"
#include "shadow_mapping.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>

dift_tag_t dift_reg_tags[DIFT_REG_TAGS_SIZE];
dift_tag_t dift_reg_queued_tags[DIFT_REG_TAGS_SIZE];
uint8_t dift_reg_queue_pending[8];
memory_history_t memory_history[MEM_HISTORY_LEN];
memory_history_t *memory_history_top = memory_history;
statistics_t simulation_statistics;
scratchpad_t scratchpad;
struct teapot_shadow_range teapot_shadow_registry[TEAPOT_SHADOW_REGISTRY_CAPACITY];
uint64_t teapot_shadow_registry_count, teapot_shadow_mapping_ready;

static unsigned char area[512];
static int initialized, no_replay;

static void relative(int32_t *field, uintptr_t value) {
    *field = (int32_t)(value - (uintptr_t)field);
}

static struct teapot_fc_site *setup(uintptr_t access, uintptr_t after, int kind,
                                    uintptr_t gen_begin, uintptr_t gen_end, uint32_t gen_flags) {
    memset(area, 0, sizeof(area));
    struct teapot_fc_table *t = (void *)area;
    t->magic = TEAPOT_FC_MAGIC; t->version = TEAPOT_FC_VERSION; t->header_size = 32;
    t->site_entry_size = 32; t->site_count = 1; t->gen_entry_size = 16; t->gen_count = 1;
    struct teapot_fc_site *s = (void *)(area + 32);
    relative(&s->access_pc, access); relative(&s->after_pc, after);
    s->kind = kind; s->flags = TEAPOT_FC_ADDR0|TEAPOT_FC_ADDR1|TEAPOT_FC_CHECKED;
    s->base = 1; s->index = 2; s->scale = 1; s->addr0 = 1; s->addr1 = 2;
    s->dest0 = 0; s->dest1 = TEAPOT_FC_DEST_NONE; s->size = 16; s->slot = 64;
    if (no_replay) s->slot = 0;
    struct teapot_fc_gen *g = (void *)(area + 64);
    relative(&g->begin_pc, gen_begin); relative(&g->end_pc, gen_end); g->site = 0;
    g->flags = gen_flags;
    if (!initialized) {
        struct { uint32_t magic; uint16_t version, kind; uint32_t header_size, count, flags, reserved;
                 uint64_t table; } record = {
            TEAPOT_FC_MAGIC, TEAPOT_FC_VERSION, TEAPOT_FC_RECORD_KIND, 32, 0, 0, 0, (uint64_t)(uintptr_t)t };
        assert(teapot_fc_registry_initialize(&record, (char *)&record + sizeof(record)));
        initialized = 1;
    }
    return s;
}

/* Registers: rax 0xdead, rbx 0x1000 (base), rcx 0x20 (index): the access
 * address is 0x1020.  The log holds an older entry, then the two 8-byte
 * entries of this 16-byte store. */
static int index_only;
static int fault_signal = SIGSEGV;
static uintptr_t rbx_value = 0x1000;
/* early_label: the store ends its block, so its DIFT replay already ran and
 * wrote its label at (address ^ mask), logged just below its own entries
 * (the 8-byte label entries of a 16-byte store; label_shadow[2] is unrelated).
 * label_shadow is the registered DIFT shadow; with early_label 3 the label
 * address is unmapped, so the replay's write faulted and was skipped. */
static int early_label;
static uint64_t label_shadow[3] __attribute__((aligned(16)));

static int fault(int kind, uint32_t gen_flags, uintptr_t pc, int code, ucontext_t *uc) {
    const uintptr_t access = (uintptr_t)area + 0x1000, after = access + 4, gen = access - 4;
    struct teapot_fc_site *s = setup(access, after, kind, gen, access, gen_flags);
    if (index_only) {  /* x64 [disp + index*1]: no base register */
        s->base = TEAPOT_FC_INDEX_NONE; s->displacement = 0x1000;
        s->flags = TEAPOT_FC_ADDR0 | TEAPOT_FC_CHECKED; s->addr0 = 2;
    }
    memset(uc, 0, sizeof(*uc));
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)pc;
    uc->uc_mcontext.gregs[REG_RAX] = 0xdead;
    uc->uc_mcontext.gregs[REG_RBX] = rbx_value;
    uc->uc_mcontext.gregs[REG_RCX] = 0x20;
    uc->uc_mcontext.gregs[REG_RDX] = 0x1234567812345678;
    memset(dift_reg_tags, 0, sizeof(dift_reg_tags));
    memset(dift_reg_queued_tags, 0, sizeof(dift_reg_queued_tags));
    dift_reg_queue_pending[0] = 0;
    dift_reg_tags[1] = TAG_ATTACKER;
    memset(memory_history, 0, 5 * sizeof(memory_history[0]));
    memory_history[0].addr = (void *)0x5000;
    memory_history[1].addr = (void *)0x1020;
    memory_history[2].addr = (void *)0x1028;
    memory_history_top = memory_history + 3;
    if (early_label) {
        const uintptr_t address = rbx_value + 0x20;
        uint64_t *shadow = (uint64_t *)(address ^ (uintptr_t)DIFT_XOR_MASK);
        label_shadow[0] = label_shadow[1] = label_shadow[2] = 0x0303030303030303;
        memory_history[1] = (memory_history_t){ .addr = early_label == 2 ? &label_shadow[2] : &shadow[0], .data = 0, .size = 8 };
        memory_history[2] = (memory_history_t){ .addr = &shadow[1], .data = 0x0101010101010101, .size = 8 };
        memory_history[3] = (memory_history_t){ .addr = (void *)address, .data = 0, .size = 8 };
        memory_history[4] = (memory_history_t){ .addr = (void *)(address + 8), .data = 0, .size = 8 };
        memory_history_top = memory_history + 5;
    }
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    info.si_code = code;
    info.si_addr = (void *)0x1020;
    return teapot_fc_try(fault_signal, &info, uc);
}

#define GEN(action, dest, width) ((action) | (dest) << 8 | (width) << 16)

int main(void) {
    ucontext_t uc;
    /* The real table sits within 2 GiB of the text: keep the fake PCs there
     * too, because every field is a signed 32-bit self-relative value. */
    const uintptr_t access = (uintptr_t)area + 0x1000, after = access + 4, gen = access - 4;
    /* Load at its access: 0 in rax, the pointer label plus Secret, resume after it. */
    *(uintptr_t *)(scratchpad + 64) = 0x1020;
    assert(fault(TEAPOT_FC_KIND_LOAD, 0, access, SEGV_MAPERR, &uc));
    assert(uc.uc_mcontext.gregs[REG_RAX] == 0);
    assert(uc.uc_mcontext.gregs[REG_RIP] == (greg_t)after);
    /* Its replay is still to come: the label waits in the queue, and the
     * destination keeps the label that instructions in front of the load read. */
    assert(dift_reg_tags[0] == 0 && dift_reg_queued_tags[0] == (TAG_ATTACKER | TAG_SECRET));
    assert(dift_reg_queue_pending[0] == 1);
    assert(memory_history_top == memory_history + 3);
    /* Its replay's captured address now names a zeroed dummy (XOR-ed with the
     * shadow mask): the replay reads memory label 0, never the shadow of the
     * faulting address (which may be unmapped or non-canonical). */
    assert(*(uintptr_t *)(scratchpad + 64) != 0x1020);
    const uintptr_t zero = *(uintptr_t *)(scratchpad + 64) ^ (uintptr_t)DIFT_XOR_MASK;
    assert(zero != 0 && zero % 128 == 0);
    for (int i = 0; i < 128; i++)
        assert(((const unsigned char *)zero)[i] == 0);
    /* A load without a replay (labels are not followed in its function): the
     * label is written at once and nothing is left in the queue. */
    no_replay = 1;
    assert(fault(TEAPOT_FC_KIND_LOAD, 0, access, SEGV_MAPERR, &uc));
    assert(dift_reg_tags[0] == (TAG_ATTACKER | TAG_SECRET) && dift_reg_queued_tags[0] == 0);
    assert(dift_reg_queue_pending[0] == 0);
    no_replay = 0;
    /* Store at its access: dropped with both of its log entries, the older kept. */
    assert(fault(TEAPOT_FC_KIND_STORE, 0, access, SEGV_ACCERR, &uc));
    assert(uc.uc_mcontext.gregs[REG_RIP] == (greg_t)after);
    assert(memory_history_top == memory_history + 1);
    /* Its replay's captured address now names a dummy (XOR-ed with the shadow
     * mask), so the replay writes the store's label there, not to its shadow. */
    const uintptr_t dummy = *(uintptr_t *)(scratchpad + 64) ^ (uintptr_t)DIFT_XOR_MASK;
    assert(dummy != 0 && dummy % 128 == 0 && dummy != 0x1020);
    /* A dropped store's labels go elsewhere: the load dummy stays zero. */
    assert(dummy != zero);
    /* An RMW is dropped the same way. */
    *(uintptr_t *)(scratchpad + 64) = 0x1020;
    assert(fault(TEAPOT_FC_KIND_RMW, 0, access, SEGV_MAPERR, &uc));
    assert(memory_history_top == memory_history + 1 && *(uintptr_t *)(scratchpad + 64) == (dummy ^ (uintptr_t)DIFT_XOR_MASK));
    /* A store ending its block: its replay already wrote its label.  Dropping
     * it writes the label's old bytes back and pops those entries as well. */
    teapot_shadow_registry[0] = (struct teapot_shadow_range){
        (uintptr_t)label_shadow, (uintptr_t)(label_shadow + 3), 1 };
    teapot_shadow_registry_count = 1;
    rbx_value = ((uintptr_t)label_shadow ^ (uintptr_t)DIFT_XOR_MASK) - 0x20;
    early_label = 1;
    assert(fault(TEAPOT_FC_KIND_STORE, 0, access, SEGV_MAPERR, &uc));
    assert(memory_history_top == memory_history + 1);
    assert(label_shadow[0] == 0 && label_shadow[1] == 0x0101010101010101);
    /* A label entry for another address is not the store's: it stays. */
    early_label = 2;
    assert(fault(TEAPOT_FC_KIND_STORE, 0, access, SEGV_MAPERR, &uc));
    assert(memory_history_top == memory_history + 2);
    assert(label_shadow[1] == 0x0101010101010101 && label_shadow[2] == 0x0303030303030303);
    /* A label address outside the registered DIFT shadow (here unmapped: the
     * replay's write faulted and was skipped) is not written: its entries stay
     * for the rollback, below which the store's own are still popped. */
    rbx_value = ((uintptr_t)0x1000 ^ (uintptr_t)DIFT_XOR_MASK) - 0x20;
    early_label = 3;
    assert(fault(TEAPOT_FC_KIND_STORE, 0, access, SEGV_MAPERR, &uc));
    assert(memory_history_top == memory_history + 3);
    early_label = 0;
    rbx_value = 0x1000;
    /* The same with no base register: the index still forms the address. */
    index_only = 1;
    assert(fault(TEAPOT_FC_KIND_STORE, 0, access, SEGV_ACCERR, &uc));
    assert(memory_history_top == memory_history + 1);
    index_only = 0;
    /* A faulting memlog old-value byte read into dl: only dl reads 0, and
     * execution goes on at the next generated instruction, not past the site. */
    assert(fault(TEAPOT_FC_KIND_STORE, GEN(TEAPOT_FC_GEN_ZERO, 3, 1), gen, SEGV_MAPERR, &uc));
    assert(uc.uc_mcontext.gregs[REG_RIP] == (greg_t)access);
    assert(uc.uc_mcontext.gregs[REG_RDX] == 0x1234567812345600);
    assert(uc.uc_mcontext.gregs[REG_RAX] == 0xdead);
    assert(memory_history_top == memory_history + 3);
    /* A 32-bit (zero-extending) shadow read clears the whole register. */
    assert(fault(TEAPOT_FC_KIND_LOAD, GEN(TEAPOT_FC_GEN_ZERO, 3, 4), gen, SEGV_MAPERR, &uc));
    assert(uc.uc_mcontext.gregs[REG_RDX] == 0 && uc.uc_mcontext.gregs[REG_RIP] == (greg_t)access);
    /* A faulting generated write is dropped. */
    assert(fault(TEAPOT_FC_KIND_LOAD, GEN(TEAPOT_FC_GEN_SKIP, TEAPOT_FC_DEST_NONE, 0), gen, SEGV_MAPERR, &uc));
    assert(uc.uc_mcontext.gregs[REG_RIP] == (greg_t)access);
    assert(uc.uc_mcontext.gregs[REG_RDX] == 0x1234567812345678);
    /* The MTE check's ldg (here dest rdx, source rbx): only the tag bits
     * 59:56 change, to the pointer's, so the software tag check passes. */
    rbx_value = 0x0500000000001000;
    assert(fault(TEAPOT_FC_KIND_LOAD, GEN(TEAPOT_FC_GEN_TAG, 3, 8) | 1u << 24, gen, SEGV_MAPERR, &uc));
    assert(uc.uc_mcontext.gregs[REG_RDX] == 0x1534567812345678 && uc.uc_mcontext.gregs[REG_RIP] == (greg_t)access);
    rbx_value = 0x1000;
    /* x64 #GP (non-canonical address: SIGSEGV with SI_KERNEL) continues like a page fault. */
    assert(fault(TEAPOT_FC_KIND_LOAD, 0, access, SI_KERNEL, &uc));
    assert(uc.uc_mcontext.gregs[REG_RAX] == 0 && uc.uc_mcontext.gregs[REG_RIP] == (greg_t)after);
    /* So does x64 #SS (the same address through rsp/rbp: SIGBUS with SI_KERNEL): a load
     * reads 0, a store is dropped with its log entries; another SIGBUS cause rolls back. */
    fault_signal = SIGBUS;
    assert(fault(TEAPOT_FC_KIND_LOAD, 0, access, SI_KERNEL, &uc));
    assert(uc.uc_mcontext.gregs[REG_RAX] == 0 && uc.uc_mcontext.gregs[REG_RIP] == (greg_t)after);
    assert(fault(TEAPOT_FC_KIND_STORE, 0, access, SI_KERNEL, &uc));
    assert(uc.uc_mcontext.gregs[REG_RIP] == (greg_t)after && memory_history_top == memory_history + 1);
    assert(!fault(TEAPOT_FC_KIND_LOAD, 0, access, BUS_MCEERR_AR, &uc));
    fault_signal = SIGSEGV;
    /* No action recorded, or not a memory fault: rollback. */
    assert(!fault(TEAPOT_FC_KIND_LOAD, 0, gen, SEGV_MAPERR, &uc));
    assert(!fault(TEAPOT_FC_KIND_LOAD, 0, access, SEGV_BNDERR, &uc));
    printf("ok\n");
    return 0;
}
'''
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "check.c").write_text(source)
            binary = root / "check"
            command = ["cc", "-std=gnu11", "-O1", "-fno-stack-protector", "-UNDEBUG",
                       *defines, *[f"-I{d}" for d in include],
                       str(RUNTIME / "src/fault_continue.c"), str(root / "check.c"), "-o", str(binary)]
            build = subprocess.run(command, text=True, capture_output=True)
            self.assertEqual(build.returncode, 0, build.stderr)
            run = subprocess.run([str(binary)], text=True, capture_output=True)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("ok", run.stdout)


class RealTableTests(unittest.TestCase):
    """Lift, instrument and link a fixture, then check every table PC in the ELF.

    Instrumentation splits the copy's blocks around each access, so the table
    must be built from the final copy, not by hand: each site must name exactly
    its input access and each generated record exactly one instruction.
    """
    SOURCE = r'''
struct node { struct node *next; long value; unsigned char bytes[16]; };
long walk(struct node *n, unsigned i) {
    long s = 0;
    while (n) { s += n->value + n->bytes[i & 15]; n = n->next; }
    return s;
}
void fill(unsigned char *p, unsigned n, unsigned char v) {
    for (unsigned i = 0; i < n; i++) p[i] = (unsigned char)(v ^ i);
}
/* Initialized: a first .bss object shares _edata's address, and DDisasm may
 * name it so; the relinked _edata need not keep its alignment. */
static struct node a = {0, 1, {1}}, b = {0, 2, {2}};
int main(int argc, char **argv) {
    a.next = &b; b.value = argc; fill(a.bytes, 16, (unsigned char)argc);
    if (argc > 1) b.bytes[argc & 15] = (unsigned char)argv[1][0];
    return (int)walk(&a, (unsigned)argc);
}
'''
    # struct teapot_fc_site: access_pc, after_pc, displacement, kind, flags,
    # base, index, scale, addr0, addr1, dest0, dest1, size, writeback.
    SITE = struct.Struct("<iii10Bh6x")
    GEN = struct.Struct("<iiII")

    def _check(self, compiler, isa_name, tag_storage="shadow"):
        import dataclasses
        from capstone import CS_OP_MEM
        from elftools.elf.elffile import ELFFile
        from gtirb_rewriting.decoder import GtirbInstructionDecoder
        from teapot.arch import get_arch
        from teapot.pipeline import TeapotPipeline
        from teapot.preprocess import fault_continue
        from teapot.utils.serialization import compact_for_pprinter
        from runtime_contract_support import fixture_contract
        for tool in (compiler, "ddisasm", "gtirb-pprinter"):
            if not shutil.which(tool):
                self.skipTest(f"{tool} unavailable")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fixture.c").write_text(self.SOURCE)

            def run(*command):
                result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=300)
                self.assertEqual(result.returncode, 0, f"{command}\n{result.stdout}\n{result.stderr}")
            run(compiler, "-O1", "-fno-pie", "-no-pie", "-nostdlib", "-fno-stack-protector",
                "-Wl,-e,main", "-Wl,--emit-relocs", "fixture.c", "-o", "input")
            run("ddisasm", "input", "--ir", "input.gtirb", "-j", "2")
            ir = gtirb.IR.load_protobuf(root / "input.gtirb")
            module = ir.modules[0]
            arch = get_arch(module)
            self.assertEqual(arch.name, isa_name)
            abi = arch.register_abi(_ABIS)
            decoder = GtirbInstructionDecoder(module.isa)
            # The input's checked accesses in copy order: the table's sites.
            expected = []
            for block in sorted((b for b in module.code_blocks if b.size and b.section.name == ".text"),
                                key=lambda b: b.address):
                for inst in decoder.get_instructions(block):
                    site = fault_continue.classify(arch, abi, inst, block, inst.address - block.address)
                    if site is not None:
                        expected.append((inst.mnemonic, site))
            self.assertGreater(len(expected), 4)
            contract = fixture_contract(arch.name, tag_storage=tag_storage)
            contract = dataclasses.replace(contract, capabilities=contract.capabilities | {"fault_continue"})
            options = InstrumentationOptions(enable_fault_continue=True, aarch64_tag_storage=tag_storage)
            TeapotPipeline(ir, options=options, runtime_contract=contract).run()
            compact_for_pprinter(ir)
            ir.save_protobuf(root / "instrumented.gtirb")
            run("gtirb-pprinter", "--ir", "instrumented.gtirb", "--asm", "out.S")
            # Each table PC is a label printed at its instruction, not an
            # offset from a block end that the assembler may re-encode.
            self.assertFalse(".set .L__teapot_fc_" in (root / "out.S").read_text())
            run(compiler, "-nostdlib", "-no-pie", "-Wl,-e,main",
                "-Wl,--unresolved-symbols=ignore-all", "out.S", "-o", "rewritten")
            with (root / "rewritten").open("rb") as stream:
                elf = ELFFile(stream)
                table = elf.get_section_by_name(fault_continue.SECTION)
                copy = elf.get_section_by_name(".teapot_transient")
                data, base = table.data(), table["sh_addr"]
                code, start = copy.data(), copy["sh_addr"]
            magic, version, header, _, sites, _, gens = struct.unpack_from("<IHHIIII", data)
            self.assertEqual((magic, version, header), (fault_continue.MAGIC, fault_continue.VERSION, 32))
            # Every checked input access is in the table, even after splits.
            self.assertEqual(sites, len(expected))
            cs = arch_decoder(isa_name)

            def at(pc):
                inst = next(cs.disasm(code[pc - start:pc - start + 16], pc), None)
                self.assertIsNotNone(inst, hex(pc))
                return inst
            previous = 0
            for index in range(sites):
                offset = header + 32 * index
                (access, after, displacement, kind, flags, base_id, index_id, scale, addr0, addr1,
                 dest0, dest1, size, writeback) = self.SITE.unpack_from(data, offset)
                access += base + offset
                after += base + offset + 4
                self.assertGreater(access, previous)
                previous = access
                inst = at(access)
                mnemonic, site = expected[index]
                self.assertEqual((inst.mnemonic, after - access), (mnemonic, inst.size), hex(access))
                self.assertEqual((kind, base_id, index_id, scale, dest0, dest1, size, writeback),
                                 (site.kind, site.base, site.index, site.scale,
                                  site.dest0, site.dest1, site.size, site.writeback))
                # A symbolic (x64 absolute) displacement is relocated with its symbol.
                linked = fault_continue.classify(
                    arch, abi, inst, SimpleNamespace(address=inst.address, byte_interval=None), 0)
                self.assertIn(displacement, (site.displacement, linked.displacement))
            # Every site carries its replay's address capture slot: a dropped store's label is
            # dropped with it, and a continued load's replay reads memory label 0 through it.
            kinds = [data[header + 32 * i + 12] for i in range(sites)]
            slots = [struct.unpack_from("<I", data, header + 32 * i + 24)[0] for i in range(sites)]
            for loads in (True, False):
                chosen = [slot for slot, kind in zip(slots, kinds) if (kind == fault_continue.KIND_LOAD) == loads]
                self.assertTrue(chosen and any(chosen), (loads, chosen))
            self.assertTrue(all(slot % 8 == 0 and 64 <= slot < 1 << 20 for slot in slots if slot), slots)
            # ... and the copy really captures an address into each slot and reads it back.
            with (root / "rewritten").open("rb") as stream:
                # Unresolved here (no runtime is linked), so it is 0 unless defined.
                scratchpad = next((s["st_value"] for s in ELFFile(stream).get_section_by_name(".symtab")
                                   .iter_symbols() if s.name == "scratchpad"), 0)
            written, read = scratchpad_accesses(isa_name, cs, code, start, scratchpad)
            used = {slot for slot in slots if slot}
            self.assertTrue(used <= written, sorted(used - written))
            self.assertTrue(used <= read, sorted(used - read))
            shadow_reads = 0
            previous = 0
            for index in range(gens):
                offset = header + 32 * sites + 16 * index
                begin, end, owner, flags = self.GEN.unpack_from(data, offset)
                action, width = flags & 0xff, (flags >> 16) & 0xff
                self.assertIn(action, (fault_continue.GEN_ZERO, fault_continue.GEN_SKIP, fault_continue.GEN_TAG))
                if action == fault_continue.GEN_ZERO:
                    self.assertIn(width, (1, 2, 4, 8))
                begin += base + offset
                end += base + offset + 4
                self.assertGreater(begin, previous)
                previous = begin
                self.assertLess(owner, sites)
                inst = at(begin)
                self.assertEqual(end - begin, inst.size)
                # Only the MTE check's ldg completes as a tag match.
                self.assertEqual(action == fault_continue.GEN_TAG, inst.mnemonic == "ldg", inst.mnemonic)
                if action == fault_continue.GEN_TAG:
                    tags = tag_storage == "mte"
                    self.assertTrue(tags)
                    self.assertEqual(fault_continue.gen_action(arch, abi, inst)[1:], ((flags >> 8) & 0xff, 8, flags >> 24))
                memory = [op for op in inst.operands if op.type == CS_OP_MEM]
                self.assertTrue(memory, f"{inst.mnemonic} {inst.op_str}")
                shadow_reads += any(op.mem.disp == 0x7fff8000 for op in memory)
            self.assertGreater(gens, 0)
            if isa_name == "x64":
                # ASan's shadow check sits in its own blocks before the access.
                self.assertGreater(shadow_reads, 0)

    def test_x64(self):
        self._check("gcc", "x64")

    def test_aarch64(self):
        self._check("aarch64-linux-gnu-gcc", "aarch64")

    def test_aarch64_mte(self):
        self._check("aarch64-linux-gnu-gcc", "aarch64", tag_storage="mte")

    def test_riscv64(self):
        self._check("riscv64-linux-gnu-gcc", "riscv64")


def scratchpad_accesses(isa_name, cs, code, start, scratchpad):
    """Scratchpad byte offsets the copy writes and reads at constant addresses.

    x64 uses absolute or RIP-relative operands; AArch64 forms the address with
    adrp (+ add) and RISC-V with auipc or lui (+ addi) into the base register."""
    from capstone import CS_AC_READ, CS_AC_WRITE, CS_OP_IMM, CS_OP_MEM, CS_OP_REG
    written, read = set(), set()
    if isa_name == "x64":
        from capstone.x86 import X86_REG_INVALID, X86_REG_RIP
        for inst in cs.disasm(code, start):
            for op in inst.operands:
                if (op.type == CS_OP_MEM and op.mem.index == X86_REG_INVALID
                        and op.mem.base in (X86_REG_INVALID, X86_REG_RIP)):
                    rip = inst.address + inst.size if op.mem.base == X86_REG_RIP else 0
                    offset = op.mem.disp + rip - scratchpad
                    if op.access & CS_AC_WRITE:
                        written.add(offset)
                    if op.access & CS_AC_READ:
                        read.add(offset)
        return written, read
    values = {}
    for inst in cs.disasm(code, start):
        ops, mnemonic = inst.operands, inst.mnemonic.removeprefix("c.")
        if mnemonic in ("adrp", "auipc", "lui") and len(ops) == 2 and ops[1].type == CS_OP_IMM:
            imm = ops[1].imm
            if mnemonic != "adrp":   # a 20-bit upper immediate
                imm = ((imm & 0xfffff) ^ 0x80000) - 0x80000
                imm = (imm << 12) + (inst.address if mnemonic == "auipc" else 0)
            values[ops[0].reg] = imm
            continue
        if (mnemonic in ("add", "addi") and len(ops) == 3 and ops[2].type == CS_OP_IMM
                and ops[1].type == CS_OP_REG and ops[1].reg in values):
            values[ops[0].reg] = values[ops[1].reg] + ops[2].imm
            continue
        memory = [op for op in ops if op.type == CS_OP_MEM]
        if memory and memory[0].mem.base in values and not getattr(memory[0].mem, "index", 0):
            offset = values[memory[0].mem.base] + memory[0].mem.disp - scratchpad
            if mnemonic in ("str", "sd"):
                written.add(offset)
            elif mnemonic in ("ldr", "ld"):
                read.add(offset)
        if mnemonic not in ("str", "sd") and ops and ops[0].type == CS_OP_REG:
            values.pop(ops[0].reg, None)
    return written, read


def arch_decoder(isa_name):
    return {"x64": x64_decoder, "aarch64": aarch64_decoder, "riscv64": riscv64_decoder}[isa_name]()


if __name__ == "__main__":
    unittest.main()


class GuardAssemblyTests(unittest.TestCase):
    def test_guard_snippets_assemble_on_every_isa(self):
        from gtirb_rewriting import Assembler
        from teapot.passes.transient.gadget_policy.store import _guard_snippet
        for arch, isa, encoded, names in (
                (X64Architecture(), gtirb.Module.ISA.X64, "488903", ("rax", "rcx", "rdx", "rsi")),
                (AArch64Architecture(), gtirb.Module.ISA.ARM64, "200000f9", ("x9", "x10", "x11", "x12")),
                (RISCV64Architecture(), gtirb.Module.ISA.ValidButUnsupported,
                 "23b00500", ("t0", "t1", "t2", "t3"))):
            with self.subTest(arch=arch.name):
                _, module, block, abi, _ = make_module(arch, isa, bytes.fromhex(encoded) + b"\x00" * 8)
                address, temp, extra, tag = (arch.abi.get_register(name) for name in names)
                for gated in (False, True):
                    asm = _guard_snippet(arch, address, temp, extra, tag, 8, gated=gated)
                    if arch.name == "x64":
                        asm = ".intel_syntax noprefix\n" + asm
                    assembler = Assembler(module, allow_undef_symbols=True)
                    assembler.assemble(asm)
                    emitted = assembler.finalize().text_section.data
                    self.assertTrue(emitted)

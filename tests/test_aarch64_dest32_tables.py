"""LLVM's uncompressed AArch64 jump tables (adr xB, . ; ldrsw ; add ; br) that the lift leaves raw are
recovered before any pass, or the rewrite is refused (Defect A of the 12-09 build pilot: the rewritten
BR landed at anchor + stale offset and entered the transient copy at depth 0)."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import gtirb
from gtirb_functions import Function

from teapot.arch import AArch64Architecture
from gtirb_rewriting import Assembler, X86Syntax

from teapot.arch.aarch64 import dest32_tables as dest32
from teapot.arch.aarch64.dest32_tables import UnrecoverableJumpTable, recover_dest32_tables
from teapot.passes.common.canary_slot_analysis import CanarySlotAnalysis, UnsupportedCanarySlot
from teapot.utils.decoder import CachedGtirbInstructionDecoder
import test_canary_slots as canary_tests
from test_live_register_preservation import make_module

FALL, BRANCH, CALL, RETURN = (gtirb.Edge.Type.Fallthrough, gtirb.Edge.Type.Branch, gtirb.Edge.Type.Call,
                              gtirb.Edge.Type.Return)
LO12 = gtirb.SymbolicExpression.Attribute.LO12

# 0x1000 guard: ldr w8, [x0]; cmp w8, #2; b.hi default
# 0x100c setup: adrp x10, table; add x10, x10, :lo12:table
# 0x1014 dispatch: adr x9, . ; ldrsw x11, [x10, x8, lsl #2]; add x9, x9, x11; br x9
# 0x1024 case0: mov w0, #1; ret
# 0x102c case1: mov w0, #2; nop; ret      (entry 2 names the nop, inside the block)
# 0x1038 default: mov w0, #0; ret
WORDS = [0xb9400008, 0x7100091f, 0x54000188,
         0x9000000a, 0x9100014a,
         0x10000009, 0xb8a8794b, 0x8b0b0129, 0xd61f0120,
         0x52800020, 0xd65f03c0,
         0x52800040, 0xd503201f, 0xd65f03c0,
         0x52800000, 0xd65f03c0]
SIZES = [12, 8, 16, 8, 12, 8]


def label(kind, conditional=False, direct=True):
    return gtirb.Edge.Label(kind, conditional, direct)


class Dest32TableTests(unittest.TestCase):
    def fixture(self, entries=(0x10, 0x18, 0x1c), table_size=None):
        ir, module, first, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64,
                                              b"".join(w.to_bytes(4, "little") for w in WORDS))
        interval = first.byte_interval
        blocks, offset = [first], 0
        first.size = SIZES[0]
        for size in SIZES[1:]:
            offset += blocks[-1].size
            blocks.append(gtirb.CodeBlock(offset=offset, size=size, byte_interval=interval))
        guard, setup, dispatch, case0, case1, default = blocks
        function = next(iter(module.aux_data["functionBlocks"].data))
        module.aux_data["functionBlocks"].data[function] = set(blocks)
        cfg = ir.cfg
        cfg.add(gtirb.Edge(guard, setup, label(FALL, True)))
        cfg.add(gtirb.Edge(guard, default, label(BRANCH, True)))
        cfg.add(gtirb.Edge(setup, dispatch, label(FALL)))
        cfg.add(gtirb.Edge(dispatch, gtirb.ProxyBlock(module=module), label(BRANCH, False, False)))
        for block in (case0, case1, default):
            cfg.add(gtirb.Edge(block, gtirb.ProxyBlock(module=module), label(RETURN, False, False)))
        rodata = gtirb.Section(name=".rodata", module=module,
                               flags={gtirb.Section.Flag.Readable, gtirb.Section.Flag.Loaded,
                                      gtirb.Section.Flag.Initialized})
        contents = b"".join(e.to_bytes(4, "little", signed=True) for e in entries)
        data = gtirb.ByteInterval(address=0x2000, contents=contents, section=rodata)
        table = gtirb.DataBlock(offset=0, size=table_size or len(contents), byte_interval=data)
        table_symbol = gtirb.Symbol(".L_2000", payload=table, module=module)
        anchor = gtirb.Symbol(".L_1014", payload=dispatch, module=module)
        interval.symbolic_expressions.update({
            12: gtirb.SymAddrConst(0, table_symbol), 16: gtirb.SymAddrConst(0, table_symbol, {LO12}),
            20: gtirb.SymAddrConst(0, anchor)})
        module.aux_data["symbolicExpressionSizes"] = gtirb.AuxData({}, "mapping<Offset,uint64_t>")
        return ir, module, blocks, data, anchor

    def recover(self, module):
        return recover_dest32_tables(module, CachedGtirbInstructionDecoder(module.isa))

    def test_recovers_entries_edges_and_splits_an_inner_case(self):
        ir, module, blocks, data, anchor = self.fixture()
        guard, setup, dispatch, case0, case1, default = blocks
        self.assertEqual(self.recover(module), 1)
        inner = next(b for b in module.code_blocks_at(0x1030) if b.size)
        self.assertEqual((case1.size, inner.size), (4, 8))
        self.assertTrue(any(e.target is inner and e.label.type == FALL for e in case1.outgoing_edges))
        expressions = [data.symbolic_expressions[p] for p in (0, 4, 8)]
        self.assertTrue(all(isinstance(e, gtirb.SymAddrAddr) and e.scale == 1 and e.offset == 0 and
                            e.symbol2 is anchor for e in expressions))
        self.assertEqual([e.symbol1.referent for e in expressions], [case0, case1, inner])
        widths = module.aux_data["symbolicExpressionSizes"].data
        self.assertEqual({widths[gtirb.Offset(data, p)] for p in (0, 4, 8)}, {4})
        successors = {(e.target, e.label.type, e.label.direct) for e in dispatch.outgoing_edges}
        self.assertEqual(successors, {(case0, BRANCH, False), (case1, BRANCH, False), (inner, BRANCH, False)})
        # A second run finds the table symbolized and changes nothing.
        self.assertEqual(self.recover(module), 0)

    def test_entry_outside_the_function_refuses(self):
        _, module, _, _, _ = self.fixture(entries=(0x10, 0x1000, 0x18))
        with self.assertRaisesRegex(UnrecoverableJumpTable, "entry 1"):
            self.recover(module)

    def test_unguarded_index_refuses(self):
        ir, module, blocks, _, _ = self.fixture()
        guard, setup = blocks[:2]
        for edge in list(setup.incoming_edges):
            ir.cfg.discard(edge)
        ir.cfg.add(gtirb.Edge(guard, setup, label(FALL)))
        with self.assertRaisesRegex(UnrecoverableJumpTable, "bound check does not cover an arrival at 0x1000"):
            self.recover(module)

    def test_short_table_block_refuses(self):
        _, module, _, _, _ = self.fixture(table_size=8)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "fewer than 3 entries"):
            self.recover(module)

    def test_dispatch_is_intraprocedural_for_the_canary_pass(self):
        """The pilot's class-1 canary misses on AArch64 Clang (BZ2_decompress, yaml_parser_parse): the
        unrecovered BR had a proxy edge, which the exit proof took for leaving the function poisoned."""
        arch = AArch64Architecture()
        helper = canary_tests.CanarySlotTests()
        chunks = ["sub sp, sp, #0x30\nadrp x2, 0\nldr x2, [x2]\nldr x3, [x2]\nstr x3, [sp, #0x28]\nmov x3, #0\n"
                  "ldr w8, [x0]\ncmp w8, #1\nb.hi 1f\n1:",
                  "adrp x10, 0\nadd x10, x10, #0",
                  "mov x9, x9\nldrsw x11, [x10, x8, lsl #2]\nadd x9, x9, x11\nbr x9",
                  "mov w0, #1\nb 1f\n1:", "mov w0, #2",
                  "adrp x1, 0\nldr x1, [x1]\nldr x3, [sp, #0x28]\nldr x2, [x1]\nsubs x3, x3, x2\nb.ne 1f\n1:",
                  "add sp, sp, #0x30\nret", "blr x0"]
        ir, module, blocks, _, decoder, _ = helper.make_function(
            arch, chunks, [], [(0, 2, helper.guard_got), (5, 1, helper.guard_got)])
        # The guard's B.HI goes to the shared epilogue, not to its fallthrough; the dispatch starts with
        # ADR x9 of its own address (the test assembler has no `.`, so its placeholder is patched).
        interval = blocks[0].byte_interval
        branch = blocks[0].offset + blocks[0].size - 4
        delta = (blocks[5].offset - branch) // 4
        interval.contents[branch:branch + 4] = (0x54000008 | delta << 5).to_bytes(4, "little")
        interval.contents[blocks[2].offset:blocks[2].offset + 4] = (0x10000009).to_bytes(4, "little")
        decoder.cache.clear()
        cfg = ir.cfg
        for source, target, kind, conditional, direct in (
                (0, 1, FALL, True, True), (0, 5, BRANCH, True, True), (1, 2, FALL, False, True),
                (2, None, BRANCH, False, False), (3, 5, BRANCH, False, True), (4, 5, FALL, False, True),
                (5, 6, FALL, True, True), (5, 7, BRANCH, True, True), (6, None, RETURN, False, False),
                (7, None, CALL, False, True)):
            destination = gtirb.ProxyBlock(module=module) if target is None else blocks[target]
            cfg.add(gtirb.Edge(blocks[source], destination, label(kind, conditional, direct)))
        rodata = gtirb.Section(name=".rodata", module=module, flags={gtirb.Section.Flag.Loaded})
        base = blocks[2].address
        data = gtirb.ByteInterval(address=0x8000, section=rodata, contents=b"".join(
            (blocks[i].address - base).to_bytes(4, "little", signed=True) for i in (3, 4)))
        table = gtirb.Symbol(".L_8000", payload=gtirb.DataBlock(offset=0, size=8, byte_interval=data),
                             module=module)
        anchor = gtirb.Symbol(".L_anchor", payload=blocks[2], module=module)
        interval.symbolic_expressions.update({
            blocks[1].offset: gtirb.SymAddrConst(0, table),
            blocks[1].offset + 4: gtirb.SymAddrConst(0, table, {LO12}),
            blocks[2].offset: gtirb.SymAddrConst(0, anchor)})
        module.aux_data["symbolicExpressionSizes"] = gtirb.AuxData({}, "mapping<Offset,uint64_t>")

        def analyze():
            function = next(iter(Function.build_functions(module)))
            return sorted((blocks.index(s.block), s.instruction_index, s.base.name, s.displacement, s.poison)
                          for s in CanarySlotAnalysis(arch, decoder).analyze(function))
        with self.assertRaisesRegex(UnsupportedCanarySlot, "function exit"):
            analyze()
        self.assertEqual(recover_dest32_tables(module, decoder), 1)
        self.assertEqual(analyze(), [(0, 5, "sp", 0x28, True), (5, 2, "sp", 0x28, False),
                                     (5, 3, "sp", 0x28, True), (6, 0, "sp", 0x28, False)])


HI, LS = 8, 9


class Dest32PathTests(unittest.TestCase):
    """The table address and the bound are proven over the function's CFG, not only in the parent block.

    Each fixture is a byte-code interpreter loop, the shape of the 12-19 Exp 2 refusals (inflate, compare_opcodes,
    session_mem_recv, http_parser_execute) and of tests/fixtures/dest32/interp.c: the dispatch follows its
    bound check, the cases branch back to the loop head, and the ADRP/ADD pair is set up before the loop."""

    def build(self, spec, edges, table=None, table_reg=24, index_reg=8, pieces=None):
        """``spec``: one list per block of asm text, ("adr", reg) for the anchor, ("bl",), ("b", block) or
        ("b.cond", cond, block). ``table``: the cases (block indices); the table is one data block, or
        ``pieces`` blocks of these sizes. Returns (module, blocks, table data blocks, anchor symbol)."""
        ir, module, first, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64, b"\0" * 4)
        interval = first.byte_interval

        def assemble(text):
            assembler = Assembler(module)
            assembler.assemble(text, X86Syntax.INTEL)
            return bytes(assembler.finalize().text_section.data)

        sizes = [sum(4 if isinstance(part, tuple) else len(assemble(part)) for part in parts) for parts in spec]
        starts = [0x1000 + sum(sizes[:i]) for i in range(len(spec))]
        contents, blocks, expressions = bytearray(), [], []
        for index, parts in enumerate(spec):
            block = first if index == 0 else gtirb.CodeBlock(byte_interval=interval)
            block.offset, block.size = len(contents), sizes[index]
            blocks.append(block)
            for part in parts:
                here = 0x1000 + len(contents)
                if isinstance(part, str):
                    code = assemble(part)
                    for position in range(0, len(code), 4):
                        word = int.from_bytes(code[position:position + 4], "little")
                        if word & 0x9f000000 == 0x90000000 or (word & 0xfffffc00 == 0x91000000 and
                                                               (word >> 5) & 31 == word & 31):
                            expressions.append((len(contents) + position, word))
                    contents += code
                elif part[0] == "adr":
                    contents += (0x10000000 | part[1]).to_bytes(4, "little")
                elif part[0] == "bl":
                    contents += (0x94000000).to_bytes(4, "little")
                elif part[0] == "b":
                    contents += (0x14000000 | ((starts[part[1]] - here) >> 2) & 0x3ffffff).to_bytes(4, "little")
                else:
                    word = 0x54000000 | (((starts[part[2]] - here) >> 2) & 0x7ffff) << 5 | part[1]
                    contents += word.to_bytes(4, "little")
        interval.contents = contents
        interval.size = len(contents)
        function = next(iter(module.aux_data["functionBlocks"].data))
        module.aux_data["functionBlocks"].data[function] = set(blocks)
        for source, target, kind, conditional, direct in edges:
            destination = gtirb.ProxyBlock(module=module) if target is None else blocks[target]
            ir.cfg.add(gtirb.Edge(blocks[source], destination, gtirb.Edge.Label(kind, conditional, direct)))
        rodata = gtirb.Section(name=".rodata", module=module,
                               flags={gtirb.Section.Flag.Readable, gtirb.Section.Flag.Loaded,
                                      gtirb.Section.Flag.Initialized})
        dispatch = next(b for b in blocks if b.size and int.from_bytes(
            contents[b.offset:b.offset + 4], "little") & 0xffffffe0 == 0x10000000)
        anchor = gtirb.Symbol(".L_anchor", payload=dispatch, module=module)
        interval.symbolic_expressions[dispatch.offset] = gtirb.SymAddrConst(0, anchor)
        data = gtirb.ByteInterval(address=0x8000, section=rodata, contents=b"".join(
            (blocks[i].address - dispatch.address).to_bytes(4, "little", signed=True) for i in table))
        pieces = pieces or [len(table) * 4]
        tables = [gtirb.DataBlock(offset=sum(pieces[:i]), size=size, byte_interval=data)
                  for i, size in enumerate(pieces)]
        symbol = gtirb.Symbol(".L_8000", payload=tables[0], module=module)
        # Every ADRP / ADD Xd, Xd, #0 in the fixture forms the table address.
        for offset, word in expressions:
            interval.symbolic_expressions[offset] = gtirb.SymAddrConst(
                0, symbol, set() if word & 0x9f000000 == 0x90000000 else {LO12})
        module.aux_data["symbolicExpressionSizes"] = gtirb.AuxData({}, "mapping<Offset,uint64_t>")
        return module, blocks, tables, anchor

    def recover(self, module):
        return recover_dest32_tables(module, CachedGtirbInstructionDecoder(module.isa))

    # 0 setup: adrp x24/add x24 (table), before the loop
    # 1 head: load the opcode, cmp w8, #2; b.hi 5
    # 2 dispatch: adr x9, . ; ldrsw x10, [x24, x8, lsl #2] ; add x9, x9, x10 ; br x9
    # 3 case 0: add w0, w0, #1 ; b 1
    # 4 case 1: bl ext (x24 is callee-saved) -> 5 ... ; 5: case 2 / default: ret
    def loop(self, **arguments):
        return self.build(*self.loop_spec(**arguments))

    def loop_spec(self, case0="add w0, w0, #1", reg=24, after_call=None):
        spec = [[f"adrp x{reg}, 0\nadd x{reg}, x{reg}, #0\nmov w0, wzr"],
                ["ldrb w8, [x19, x20]\nadd x20, x20, #1\ncmp w8, #2", ("b.cond", HI, 6)],
                [("adr", 9), f"ldrsw x10, [x{reg}, x8, lsl #2]\nadd x9, x9, x10\nbr x9"],
                [case0, ("b", 1)],
                [("bl",)],
                [after_call or "nop", ("b", 1)],
                ["ret"]]
        edges = [(0, 1, FALL, False, True), (1, 2, FALL, True, True), (1, 6, BRANCH, True, True),
                 (2, None, BRANCH, False, False), (3, 1, BRANCH, False, True), (4, None, CALL, False, True),
                 (4, 5, FALL, False, True), (5, 1, BRANCH, False, True), (6, None, RETURN, False, False)]
        return spec, edges, (3, 4, 6)

    def test_hoisted_table_address_reaches_through_the_loop(self):
        module, blocks, (table,), anchor = self.loop()
        self.assertEqual(self.recover(module), 1)
        entries = [table.byte_interval.symbolic_expressions[p] for p in (0, 4, 8)]
        self.assertEqual([e.symbol1.referent for e in entries], [blocks[3], blocks[4], blocks[6]])
        self.assertTrue(all(e.symbol2 is anchor for e in entries))
        self.assertEqual({e.target for e in blocks[2].outgoing_edges}, {blocks[3], blocks[4], blocks[6]})

    def test_a_case_that_clobbers_the_table_register_refuses(self):
        module, _, _, _ = self.loop(case0="mov x24, x0")
        with self.assertRaisesRegex(UnrecoverableJumpTable, "not the same ADRP/ADD :lo12: pair on every path"):
            self.recover(module)

    def test_a_call_clobbers_a_caller_saved_table_register(self):
        module, _, _, _ = self.loop(reg=16)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "not the same ADRP/ADD :lo12: pair on every path"):
            self.recover(module)

    def test_rematerialized_after_the_call_is_recovered(self):
        module, _, _, _ = self.loop(reg=16, after_call="adrp x16, 0\nadd x16, x16, #0")
        self.assertEqual(self.recover(module), 1)

    def test_an_address_taken_loop_head_refuses(self):
        module, blocks, _, _ = self.loop()
        pointers = gtirb.ByteInterval(address=0x9000, contents=bytes(8), section=next(
            s for s in module.sections if s.name == ".rodata"))
        pointers.symbolic_expressions[0] = gtirb.SymAddrConst(0, gtirb.Symbol(".L_head", payload=blocks[1],
                                                                              module=module))
        with self.assertRaisesRegex(UnrecoverableJumpTable, "not the same ADRP/ADD"):
            self.recover(module)

    def test_unresolved_indirect_jump_in_the_function_refuses(self):
        """Case 0 jumps through a register the lift did not resolve: it may enter the loop anywhere."""
        spec, edges, table = self.loop_spec()
        spec[3] = ["br x0"]
        edges = [e for e in edges if e[0] != 3] + [(3, None, BRANCH, False, False)]
        module, _, _, _ = self.build(spec, edges, table)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "unresolved indirect jump at 0x102c"):
            self.recover(module)

    def page_fixture(self, offset):
        """x25 holds the page of .L_9010 from before the loop; case 0 loads through it with a number the lift
        left raw (it could not tie the LDR to its ADRP across the raw dispatch)."""
        spec, edges, table = self.loop_spec()
        spec[0] = ["adrp x24, 0\nadd x24, x24, #0\nadrp x25, 0\nmov w0, wzr"]
        spec[3] = [f"ldr x8, [x25, #{offset}]", ("b", 1)]
        module, blocks, tables, _ = self.build(spec, edges, table)
        data = gtirb.ByteInterval(address=0x9000, contents=bytes(0x20), section=tables[0].byte_interval.section)
        target = gtirb.Symbol(".L_9010", payload=gtirb.DataBlock(offset=0x10, size=8, byte_interval=data),
                              module=module)
        blocks[0].byte_interval.symbolic_expressions[blocks[0].offset + 8] = gtirb.SymAddrConst(0, target)
        return module, blocks

    def test_raw_lo12_operand_reached_through_a_case_is_bound(self):
        module, blocks = self.page_fixture(0x10)
        self.assertEqual(self.recover(module), 1)
        expression = blocks[3].byte_interval.symbolic_expressions[blocks[3].offset]
        self.assertEqual((expression.symbol.name, expression.offset, expression.attributes), (".L_9010", 0, {LO12}))

    def test_raw_page_operand_that_is_not_the_pages_lo12_refuses(self):
        module, _ = self.page_fixture(0x18)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "is not bound to its ADRP and cannot be bound"):
            self.recover(module)

    def index(self, copy):
        # 0 guard: cmp w28, #2; b.hi 4   1 parent: <copy>; adrp/add x13   2 dispatch on x11   3 case   4 default
        spec = [["mov w0, wzr\ncmp w28, #2", ("b.cond", HI, 4)],
                [f"{copy}\nadrp x13, 0\nadd x13, x13, #0"],
                [("adr", 14), "ldrsw x15, [x13, x11, lsl #2]\nadd x14, x14, x15\nbr x14"],
                ["ret"], ["ret"]]
        edges = [(0, 1, FALL, True, True), (0, 4, BRANCH, True, True), (1, 2, FALL, False, True),
                 (2, None, BRANCH, False, False), (3, None, RETURN, False, False), (4, None, RETURN, False, False)]
        return self.build(spec, edges, table=(3, 3, 4))

    def test_bound_carried_through_a_register_move(self):
        module, _, _, _ = self.index("mov w11, w28")
        self.assertEqual(self.recover(module), 1)

    def test_bound_not_carried_through_arithmetic(self):
        module, _, _, _ = self.index("add w11, w28, #1")
        with self.assertRaisesRegex(UnrecoverableJumpTable, "index is redefined after its bound check"):
            self.recover(module)

    def test_a_64_bit_move_of_a_32_bit_check_does_not_cover_the_upper_half(self):
        module, _, _, _ = self.index("mov x11, x28")
        with self.assertRaisesRegex(UnrecoverableJumpTable, "32-bit bound check does not cover"):
            self.recover(module)

    def test_unnamed_lift_pieces_of_the_table_are_merged(self):
        module, blocks, (first, second), _ = self.build(*self.loop_spec(), pieces=[3, 9])
        self.assertEqual(self.recover(module), 1)
        self.assertEqual((first.size, list(first.byte_interval.blocks)), (12, [first]))

    def test_a_named_object_inside_the_table_refuses(self):
        module, blocks, (first, second), _ = self.build(*self.loop_spec(), pieces=[3, 9])
        gtirb.Symbol(".L_8003", payload=second, module=module)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "another object starts inside the table"):
            self.recover(module)


class Dest32GuessTests(unittest.TestCase):
    """Opt-in extent guess (llhttp__internal__run: ``default: __builtin_unreachable()`` drops the bound check).
    The table address is proven as above; the count comes from the lift's object at that address."""
    build, loop_spec = Dest32PathTests.build, Dest32PathTests.loop_spec

    def unbounded(self, after=None, name=None):
        """The loop with no bound check and three table entries. A named trailing block, if requested, holds
        the offset of block ``after`` from the anchor or a non-case word if ``after`` is None."""
        spec, edges, table = self.loop_spec()
        spec[1] = ["ldrb w8, [x19, x20]\nadd x20, x20, #1\nsub w8, w8, #1"]
        edges = [e for e in edges if e[0] != 1] + [(1, 2, FALL, False, True)]
        module, blocks, (data,), _ = self.build(spec, edges, table)
        if name is None:
            return module, blocks, data
        interval = data.byte_interval
        word = 0x7fff0000 if after is None else blocks[after].address - blocks[2].address
        interval.contents = bytes(interval.contents) + word.to_bytes(4, "little", signed=True)
        interval.size = 16
        gtirb.Symbol(name, payload=gtirb.DataBlock(offset=12, size=4, byte_interval=interval), module=module)
        return module, blocks, data

    def recover(self, module, guess=True):
        return recover_dest32_tables(module, CachedGtirbInstructionDecoder(module.isa), guess_extent=guess)

    def test_without_the_opt_in_an_unbounded_table_refuses(self):
        module, _, _ = self.unbounded(None, ".L_800c")
        with self.assertRaisesRegex(UnrecoverableJumpTable, "an arrival is not a conditional branch"):
            self.recover(module, guess=False)

    def test_object_end_followed_by_a_non_case_refuses(self):
        module, _, _ = self.unbounded(None, ".L_800c")
        with self.assertRaisesRegex(UnrecoverableJumpTable, "no positive boundary"):
            self.recover(module)

    def test_object_end_at_a_named_object_is_the_extent(self):
        module, _, data = self.unbounded(3, "lookup_table")
        self.elf_symbol(module, next(module.symbols_named("lookup_table")), 4, "OBJECT")
        self.assertEqual(self.recover(module), 1)
        self.assertNotIn(12, data.byte_interval.symbolic_expressions)

    def test_cases_running_past_a_mere_label_refuse(self):
        """The word after the lift's object still names a case and only a local label starts there: the table
        may run on, so no count is guessed."""
        module, _, _ = self.unbounded(3, ".L_800c")
        with self.assertRaisesRegex(UnrecoverableJumpTable, "extent is uncertain"):
            self.recover(module)

    def test_cases_running_into_another_recovered_table_stop_there(self):
        """llhttp: the next object is another dispatch's table, already proven and recovered."""
        module, blocks, data = self.unbounded(3, ".L_800c")
        recovery = dest32._Recovery(module, CachedGtirbInstructionDecoder(module.isa), guess_extent=True)
        following = next(b for b in data.byte_interval.blocks if b.offset == 12)
        recovery.recovered.append((None, next(iter(following.references)), 1))
        try:
            self.assertTrue(recovery.recover(blocks[2]))
        finally:
            recovery.close()
        self.assertEqual((recovery.guessed[blocks[2]]["count"], recovery.guessed[blocks[2]]["after"]),
                         (3, "another recovered table"))

    def test_a_non_case_inside_the_object_refuses(self):
        module, _, data = self.unbounded(None, ".L_800c")
        contents = bytearray(data.byte_interval.contents)
        contents[4:8] = (0x7fff0000).to_bytes(4, "little")
        data.byte_interval.contents = bytes(contents)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "entry 1 of the lift's 3-entry object"):
            self.recover(module)

    def test_clamps_have_no_default_bound_proof(self):
        for clamp in ("mov w9, #2\n.long 0x1ac96d08",  # umin w8, w8, w9 (CSSC)
                      ".long 0x11cc0908",  # umin w8, w8, #2
                      "cmp w8, #2\ncsel w8, w8, wzr, ls",
                      "cmp w8, #2\ncsel w8, wzr, w8, hi",
                      "cmp w8, #3\ncsel w8, w8, wzr, lo",
                      "mov w9, #2\ncmp w8, w9\ncsel w8, w8, w9, ls",
                      "mov x9, #2\ncmp x8, x9\ncsel x8, x9, x8, hi"):
            with self.subTest(clamp=clamp):
                spec, edges, cases = self.loop_spec()
                spec[1] = ["ldrb w8, [x19]\n" + clamp]
                edges = [e for e in edges if e[0] != 1] + [(1, 2, FALL, False, True)]
                module, _, _, _ = self.build(spec, edges, cases)
                with self.assertRaises(UnrecoverableJumpTable):
                    self.recover(module, guess=False)

    def test_invalid_select_clamps_are_not_proven(self):
        for clamp in ("cmp w8, #2\ncsel w8, w8, wzr, le",
                      "cmp w8, #2\nadds w10, w10, #1\ncsel w8, w8, wzr, ls",
                      "cmp w8, #2\nadd w8, w8, #1\ncsel w8, w8, wzr, ls",
                      "cmp w8, #2\ncsel x8, x8, xzr, ls",
                      "cmp w8, #2\ncsel w8, w8, w10, ls"):
            with self.subTest(clamp=clamp):
                spec, edges, cases = self.loop_spec()
                spec[1] = ["ldrb w8, [x19]\n" + clamp]
                edges = [e for e in edges if e[0] != 1] + [(1, 2, FALL, False, True)]
                module, _, _, _ = self.build(spec, edges, cases)
                with self.assertRaises(UnrecoverableJumpTable):
                    self.recover(module, guess=False)

    def test_padding_is_not_guessed_as_entries(self):
        module, _, data = self.unbounded()
        module.aux_data["padding"] = gtirb.AuxData(
            {gtirb.Offset(data.byte_interval, 8): 4}, "mapping<Offset,uint64_t>")
        with self.assertRaisesRegex(UnrecoverableJumpTable, "padding"):
            self.recover(module)

    @staticmethod
    def elf_symbol(module, symbol, size, kind):
        module.aux_data.setdefault("elfSymbolInfo", gtirb.AuxData(
            {}, "mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>")).data[symbol] = (
                size, kind, "LOCAL", "DEFAULT", 0)

    def modulo_three(self, boundary="end", middle=False, clamp=None):
        spec, edges, cases = self.loop_spec(case0="ldr w0, [x24, #12]")
        spec[1] = ["ldrb w8, [x19], #1\n" + (clamp or
                   "mov w12, #3\nudiv w13, w8, w12\nmsub w8, w13, w12, w8")]
        edges = [e for e in edges if e[0] != 1] + [(1, 2, FALL, False, True)]
        module, blocks, (data,), _ = self.build(spec, edges, cases)
        interval = data.byte_interval
        scalar = blocks[5].address - blocks[2].address + (4 if middle else 0)
        self.assertEqual(scalar, 32 if middle else 28)
        interval.contents += scalar.to_bytes(4, "little")
        gtirb.DataBlock(offset=12, size=4, byte_interval=interval)
        if boundary != "end":
            interval.contents += (0x7fff0000).to_bytes(4, "little")
            following = gtirb.DataBlock(offset=16, size=4, byte_interval=interval)
            sym = gtirb.Symbol("next_object" if boundary == "object" else ".L_after",
                               payload=following, module=module)
            if boundary == "object":
                self.elf_symbol(module, sym, 4, "OBJECT")
        interval.size = len(interval.contents)
        return module, blocks, data

    def test_flag_off_counterexamples_match_the_production_refusal(self):
        modulo = "mov w12, #3\nudiv w13, w8, w12\nmsub w8, w13, w12, w8"
        spill = "sub sp, sp, #16\nstrb w8, [sp]\nldrb w8, [sp]\nadd sp, sp, #16"
        for clamp in (
                "cmp w8, #2\ncsel w8, w8, wzr, ls",  # original three-entry table plus scalar
                "cmp w8, #2\ncsel w8, w8, wzr, ls\nmov w9, #3\ncmp w8, #2\ncsel w8, w8, w9, ls",
                modulo + "\n" + spill + "\ncmp w8, #3\ncsel w8, w8, wzr, ls",
                modulo + "\n" + spill + "\n.long 0x11cc0d08"):
            for options in ({}, {"guess_extent": False}):
                with self.subTest(clamp=clamp, options=options):
                    module, _, data = self.modulo_three("local", clamp=clamp)
                    decoder = CachedGtirbInstructionDecoder(module.isa)
                    with self.assertRaises(UnrecoverableJumpTable) as result:
                        recover_dest32_tables(module, decoder, **options)
                    self.assertIn("an arrival is not a conditional branch", str(result.exception))
                    self.assertFalse(data.byte_interval.symbolic_expressions)

    def test_flag_off_uses_production_without_constructing_opt_in_recovery(self):
        from unittest.mock import patch
        self.assertIs(dest32._Recovery.index_bound, dest32._proven._Recovery.index_bound)
        self.assertFalse(hasattr(dest32._Recovery, "_clamp_bound"))
        for options in ({}, {"guess_extent": False}):
            module, _, _ = self.unbounded()
            with patch.object(dest32, "_Recovery", side_effect=AssertionError("opt-in path used")):
                with self.assertRaises(UnrecoverableJumpTable):
                    recover_dest32_tables(module, CachedGtirbInstructionDecoder(module.isa), **options)

    def test_double_csel_does_not_prove_an_unreachable_fourth_entry(self):
        module, _, data = self.modulo_three(clamp=
            "cmp w8, #2\ncsel w8, w8, wzr, ls\nmov w9, #3\ncmp w8, #2\ncsel w8, w8, w9, ls")
        with self.assertRaises(UnrecoverableJumpTable):
            self.recover(module, guess=False)
        self.assertNotIn(12, data.byte_interval.symbolic_expressions)

    def test_clamp_needs_an_exact_zero_based_range(self):
        for clamp in ("mov w8, #1\ncmp w8, #2\ncsel w8, w8, wzr, ls",
                      "mov w8, #1\n.long 0x11cc0908",  # UMIN of a singleton is not 0..2
                      "and w8, w8, #1\ncmp w8, #2\ncsel w8, w8, wzr, ls",
                      "cmp w8, #2\nmov w10, #3\ncsel w8, w8, w10, ls"):
            with self.subTest(clamp=clamp):
                module, _, _ = self.modulo_three(clamp=clamp)
                with self.assertRaises(UnrecoverableJumpTable):
                    self.recover(module, guess=False)

    def test_modulo_three_scalar_at_positive_boundary_is_logged_residual_risk(self):
        for boundary in ("end", "object"):
            with self.subTest(boundary=boundary):
                module, blocks, data = self.modulo_three(boundary)
                self.assertEqual(self.recover(module), 1)
                self.assertEqual(sorted(data.byte_interval.symbolic_expressions), [0, 4, 8, 12])
                self.assertTrue(any(e.target is blocks[5] for e in blocks[2].outgoing_edges))

    def test_modulo_three_scalar_at_local_label_refuses(self):
        module, _, _ = self.modulo_three("local")
        with self.assertRaisesRegex(UnrecoverableJumpTable, "no positive boundary"):
            self.recover(module)

    def test_guesses_can_split_at_a_decoded_instruction_boundary(self):
        for boundary in ("end", "object"):
            with self.subTest(boundary=boundary):
                module, blocks, data = self.modulo_three(boundary, middle=True)
                target = blocks[5].address + 4
                self.assertFalse(list(module.code_blocks_at(target)))
                self.assertEqual(self.recover(module), 1)
                expression = data.byte_interval.symbolic_expressions[12]
                self.assertEqual(expression.symbol1.referent.address, target)
                self.assertEqual(sorted(data.byte_interval.symbolic_expressions), [0, 4, 8, 12])

    def test_split_target_keeps_its_validated_function_with_an_overlapping_block(self):
        from uuid import uuid4
        module, blocks, data = self.modulo_three(middle=True)
        source = blocks[5]
        target_address = source.address + 4
        own = next(iter(module.aux_data["functionBlocks"].data))
        foreign = gtirb.CodeBlock(size=source.size, offset=source.offset,
                                  byte_interval=source.byte_interval)
        other = uuid4()
        module.aux_data["functionBlocks"].data[other] = {foreign}
        module.aux_data["functionEntries"].data[other] = {foreign}
        module.aux_data["functionNames"].data[other] = gtirb.Symbol(
            "foreign_entry", payload=foreign, module=module)
        self.assertEqual(self.recover(module), 1)
        target = data.byte_interval.symbolic_expressions[12].symbol1.referent
        self.assertEqual(target.address, target_address)
        self.assertIn(target, module.aux_data["functionBlocks"].data[own])
        self.assertNotIn(target, module.aux_data["functionBlocks"].data[other])
        self.assertTrue(any(edge.target is target for edge in blocks[2].outgoing_edges))

    def test_guesses_refuse_mid_instruction_targets(self):
        module, _, data = self.modulo_three(middle=True)
        contents = bytearray(data.byte_interval.contents)
        contents[12:16] = (33).to_bytes(4, "little")
        data.byte_interval.contents = bytes(contents)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "entry 3"):
            self.recover(module)

    def test_guesses_require_decoded_instructions_not_just_alignment(self):
        module, blocks, _ = self.modulo_three(middle=True)
        interval = blocks[5].byte_interval
        contents = bytearray(interval.contents)
        offset = blocks[5].offset + 4
        contents[offset:offset + 4] = bytes.fromhex("ffffffff")
        interval.contents = bytes(contents)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "entry 3"):
            self.recover(module)

    def test_first_pair_end_never_establishes_a_two_entry_boundary(self):
        module, _, data = self.modulo_three()
        interval = data.byte_interval
        # Keep only the three table entries, splitting after the first two.
        for block in list(interval.blocks):
            if block is not data:
                interval.blocks.discard(block)
        interval.contents = interval.contents[:12]
        interval.size, data.size = 12, 8
        gtirb.DataBlock(offset=8, size=4, byte_interval=interval)
        symbol = gtirb.Symbol("first_pair_end", payload=data, at_end=True, module=module)
        self.elf_symbol(module, symbol, 0, "NOTYPE")
        self.assert_three_entries_or_refusal(module)

    def test_only_sized_elf_object_or_function_starts_are_boundaries(self):
        for size, kind, at_end, accepted in ((4, "OBJECT", False, True), (4, "FUNC", False, True),
                (0, "OBJECT", False, False), (4, "NOTYPE", False, False),
                (0, "NOTYPE", False, False), (4, "OBJECT", True, False)):
            with self.subTest(size=size, kind=kind, at_end=at_end):
                module, _, data = self.unbounded(None, "boundary")
                symbol = next(module.symbols_named("boundary"))
                if at_end:
                    symbol.referent, symbol.at_end = data, True
                self.elf_symbol(module, symbol, size, kind)
                if accepted:
                    self.assertEqual(self.recover(module), 1)
                else:
                    with self.assertRaises(UnrecoverableJumpTable):
                        self.recover(module)

    def assert_three_entries_or_refusal(self, module):
        try:
            self.recover(module)
        except UnrecoverableJumpTable:
            return
        rodata = next(s for s in module.sections if s.name == ".rodata")
        entries = sorted(i.address + offset for i in rodata.byte_intervals
                         for offset, expr in i.symbolic_expressions.items() if isinstance(expr, gtirb.SymAddrAddr))
        self.assertEqual(entries, [0x8000, 0x8004, 0x8008])

    def test_an_adjacent_unnamed_integer_stays_data(self):
        # Every input selects index 0, 1 or 2. Case 0 reads the next word as an integer through the table base.
        spec, edges, cases = self.loop_spec(case0="ldr w0, [x24, #12]")
        spec[1] = ["ldrb w8, [x19], #1\ncmp w8, #2\ncsel w8, w8, wzr, ls"]
        edges = [e for e in edges if e[0] != 1] + [(1, 2, FALL, False, True)]
        module, blocks, (data,), _ = self.build(spec, edges, cases)
        interval = data.byte_interval
        scalar = 28
        self.assertEqual(blocks[2].address + scalar, blocks[5].address)
        interval.contents += scalar.to_bytes(4, "little") + (0x7fff0000).to_bytes(4, "little")
        interval.size = len(interval.contents)
        gtirb.DataBlock(offset=12, size=4, byte_interval=interval)
        following = gtirb.DataBlock(offset=16, size=4, byte_interval=interval)
        gtirb.Symbol(".L_after", payload=following, module=module)
        self.assert_three_entries_or_refusal(module)

    def test_a_table_can_continue_in_the_next_byte_interval(self):
        module, _, data = self.unbounded()
        interval = data.byte_interval
        tail = gtirb.ByteInterval(address=interval.address + 8, contents=interval.contents[8:],
                                  section=interval.section)
        gtirb.DataBlock(size=4, byte_interval=tail)
        interval.contents = interval.contents[:8]
        interval.size = data.size = 8
        self.assertEqual(self.recover(module), 1)
        entries = sorted(i.address + p for i in interval.section.byte_intervals
                         for p in i.symbolic_expressions)
        self.assertEqual(entries, [0x8000, 0x8004, 0x8008])

    def test_a_symbol_at_the_end_of_the_last_entry_does_not_shorten_the_table(self):
        module, _, data = self.unbounded()
        data.size = 8
        last = gtirb.DataBlock(offset=8, size=4, byte_interval=data.byte_interval)
        gtirb.Symbol("table_end", payload=last, at_end=True, module=module)
        self.assertEqual(self.recover(module), 1)
        self.assertEqual(sorted(data.byte_interval.symbolic_expressions), [0, 4, 8])
        self.assertEqual(dest32.symbol_address(next(module.symbols_named("table_end"))), 0x800c)

    def test_overlapping_block_refuses_a_guess(self):
        module, _, data = self.unbounded()
        gtirb.DataBlock(offset=4, size=4, byte_interval=data.byte_interval)
        with self.assertRaisesRegex(UnrecoverableJumpTable, "overlaps the table"):
            self.recover(module)

    def test_a_block_starting_before_the_table_can_overlap_it(self):
        module, _, data = self.unbounded()
        interval = data.byte_interval
        interval.address -= 4
        interval.contents = bytes(4) + interval.contents
        interval.size = len(interval.contents)
        data.offset = 4
        gtirb.DataBlock(offset=0, size=8, byte_interval=interval)
        with self.assertRaises(UnrecoverableJumpTable):
            self.recover(module)

    def test_partial_word_refuses_a_guess(self):
        module, _, data = self.unbounded()
        data.size -= 1
        with self.assertRaisesRegex(UnrecoverableJumpTable, "not a run of 32-bit entries"):
            self.recover(module)


class Dest32ClangFixtureTests(unittest.TestCase):
    @unittest.skipUnless(all(shutil.which(tool) for tool in ("clang", "ddisasm")), "clang and ddisasm required")
    def test_clang_interpreter_loop(self):
        """fixtures/dest32_interp.c, compiled by Clang 18 for AArch64: a switch in a loop whose table address is
        set up before the loop (not in the dispatch's parent) and whose index is zero-extended after its bound
        check (`mov w8, w8`); ddb8655 refused it."""
        with tempfile.TemporaryDirectory() as root:
            library, lift = Path(root) / "libinterp.so", Path(root) / "libinterp.gtirb"
            for command in (["clang", "--target=aarch64-linux-gnu", "-O3", "-fPIC", "-shared", "-nostdlib",
                             str(Path(__file__).parent / "fixtures/dest32_interp.c"), "-o", str(library)],
                            ["ddisasm", str(library), "--ir", str(lift), "-j", "1"]):
                subprocess.run(command, check=True, capture_output=True)
            module = gtirb.IR.load_protobuf(str(lift)).modules[0]
            decoder = CachedGtirbInstructionDecoder(module.isa)
            dispatch = next(b for b in module.code_blocks if b.size and dest32._anchor_shape(
                tuple(decoder.get_instructions(b))))
            # The ddb8655 rule looked for the ADRP/ADD in the parent block only: here it is not there.
            table_reg = (dest32._word(list(decoder.get_instructions(dispatch))[1]) >> 5) & 31
            parent = dest32._single_fallthrough_parent(dispatch)
            self.assertFalse(parent and any(dest32._writes(i, table_reg) for i in decoder.get_instructions(parent)))
            raw = {data: bytes(data.contents) for data in module.data_blocks}
            self.assertEqual(recover_dest32_tables(module, decoder), 1)
            expressions = [(interval, offset, expression) for interval in module.byte_intervals
                           for offset, expression in interval.symbolic_expressions.items()
                           if isinstance(expression, gtirb.SymAddrAddr) and expression.symbol2.referent is dispatch]
            self.assertEqual(len(expressions), 17)
            for interval, offset, expression in expressions:
                data = next(d for d in raw if d.byte_interval is interval and d.offset <= offset < d.offset + d.size)
                position = offset - data.offset
                original = int.from_bytes(raw[data][position:position + 4], "little", signed=True)
                self.assertEqual(expression.symbol1.referent.address, dispatch.address + original)


if __name__ == "__main__":
    unittest.main()

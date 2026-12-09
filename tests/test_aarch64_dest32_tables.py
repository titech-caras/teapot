"""LLVM's uncompressed AArch64 jump tables (adr xB, . ; ldrsw ; add ; br) that the lift leaves raw are
recovered before any pass, or the rewrite is refused (Defect A of the 12-09 build pilot: the rewritten
BR landed at anchor + stale offset and entered the transient copy at depth 0)."""
import unittest

import gtirb
from gtirb_functions import Function

from teapot.arch import AArch64Architecture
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
        with self.assertRaisesRegex(UnrecoverableJumpTable, "index is redefined after its bound check"):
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


if __name__ == "__main__":
    unittest.main()

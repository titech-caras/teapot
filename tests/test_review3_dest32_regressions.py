"""Independent extent checks. Run with the candidate and its tests on PYTHONPATH."""

import unittest
from uuid import uuid4

import gtirb

import test_aarch64_dest32_tables as fixtures


MODULO_THREE = "mov w12, #3\nudiv w13, w8, w12\nmsub w8, w13, w12, w8"


class ExtentReviewTests(unittest.TestCase):
    def assert_three_or_refusal(self, module, blocks, data, **options):
        decoder = fixtures.CachedGtirbInstructionDecoder(module.isa)
        try:
            recovered = fixtures.recover_dest32_tables(module, decoder, **options)
        except fixtures.UnrecoverableJumpTable:
            self.assertFalse(data.byte_interval.symbolic_expressions)
            return
        self.assertEqual(recovered, 1)
        self.assertEqual(sorted(data.byte_interval.symbolic_expressions), [0, 4, 8])
        self.assertEqual({e.target for e in blocks[2].outgoing_edges},
                         {blocks[3], blocks[4], blocks[6]})

    def test_reload_preserves_a_modulo_three_value(self):
        fixture = fixtures.Dest32GuessTests()
        spill = "sub sp, sp, #16\nstrb w8, [sp]\nldrb w8, [sp]\nadd sp, sp, #16"
        for clamp in ("cmp w8, #3\ncsel w8, w8, wzr, ls",
                      ".long 0x11cc0d08"):  # umin w8, w8, #3
            with self.subTest(clamp=clamp):
                module, blocks, data = fixture.modulo_three(
                    "local", clamp="\n".join((MODULO_THREE, spill, clamp)))
                self.assert_three_or_refusal(module, blocks, data)

    def modulo_table(self, pieces):
        fixture = fixtures.Dest32GuessTests()
        spec, edges, cases = fixture.loop_spec()
        spec[1] = ["ldrb w8, [x19], #1\n" + MODULO_THREE]
        arrivals = [edge for edge in edges if edge[0] != 1] + [(1, 2, fixtures.FALL, False, True)]
        return fixture.build(spec, arrivals, cases, pieces=pieces)

    def test_sized_suffix_belongs_to_the_three_entry_table(self):
        module, blocks, (first, last), _ = self.modulo_table([8, 4])
        table = next(module.symbols_named(".L_8000"))
        table.name = "dispatch_offsets"
        suffix = gtirb.Symbol("last_offset", payload=last, module=module)
        fixtures.Dest32GuessTests.elf_symbol(module, table, 12, "OBJECT")
        fixtures.Dest32GuessTests.elf_symbol(module, suffix, 4, "OBJECT")
        self.assert_three_or_refusal(module, blocks, first, guess_extent=True)

    def test_relocation_and_edge_use_the_validated_block(self):
        module, blocks, (data,), _ = self.modulo_table([12])
        ret = blocks[6]
        alias = gtirb.CodeBlock(size=ret.size, offset=ret.offset, byte_interval=ret.byte_interval)
        for edge in list(ret.outgoing_edges):
            module.ir.cfg.add(gtirb.Edge(alias, edge.target, edge.label))
        # Give the two blocks distinct function owners. Either lookup order is
        # possible in a lift. Exercise the order with the other function first.
        foreign, own = module.code_blocks_at(ret.address)
        owners = module.aux_data["functionBlocks"].data
        dispatching = next(iter(owners))
        owners[dispatching].discard(ret)
        owners[dispatching].add(own)
        blocks[6] = own
        other = uuid4()
        owners[other] = {foreign}
        module.aux_data["functionEntries"].data[other] = {foreign}
        module.aux_data["functionNames"].data[other] = gtirb.Symbol("other_entry", payload=foreign, module=module)
        self.assert_three_or_refusal(module, blocks, data, guess_extent=True)
        expr = data.byte_interval.symbolic_expressions.get(8)
        if expr is not None:
            self.assertIs(expr.symbol1.referent, own)

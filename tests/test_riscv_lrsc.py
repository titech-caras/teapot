"""A checkpoint must never split a RISC-V atomic retry loop."""
from contextlib import redirect_stdout
import io
import unittest

import gtirb
from gtirb_rewriting import Assembler

from runtime_contract_support import fixture_contract
from teapot.arch import RISCV64Architecture
from teapot.arch.riscv64.lrsc import retry_loops
from teapot.passes.text.text_indirect_branch_transform_pass import TextIndirectBranchTransformPass
from teapot.pipeline import TeapotPipeline
from teapot.utils.decoder import CachedGtirbInstructionDecoder
from test_live_register_preservation import make_module, symbol_references


def fixture(*, compressed=False, status="a4", store="sc.w a4,a4,(a0)"):
    arch = RISCV64Architecture()
    ir, module, entry, _, _ = make_module(
        arch, gtirb.Module.ISA.ValidButUnsupported, bytes.fromhex("67800000"))
    assembler = Assembler(module)
    assembler.assemble(f"""
        .attribute arch,"rv64imafdc"
        .option {'rvc' if compressed else 'norvc'}
        beqz a2,.Ldone
        .Lretry_fixture:
        lr.w.aq a3,(a0)
        and a4,a3,a1
        bnez a4, .Lretry_fixture
        xor a4,a3,a1
        {store}
        bnez {status}, .Lretry_fixture
        .Ldone:
        ret
    """)
    code = assembler.finalize().text_section.data
    interval = entry.byte_interval
    interval.contents = code
    interval.size = entry.size = len(code)
    decoder = CachedGtirbInstructionDecoder(module.isa)
    instructions = tuple(decoder.get_instructions(entry))
    CachedGtirbInstructionDecoder.cache.clear()
    offsets = [inst.address - entry.address for inst in instructions]
    sizes = [offsets[1], offsets[4] - offsets[1], offsets[7] - offsets[4], len(code) - offsets[7]]
    entry.size = sizes[0]
    head, sc, tail = [gtirb.CodeBlock(offset=offset, size=size, byte_interval=interval)
                      for offset, size in zip((offsets[1], offsets[4], offsets[7]), sizes[1:])]
    next(iter(module.aux_data["functionBlocks"].data.values())).update((head, sc, tail))
    edge = gtirb.Edge
    label = edge.Label
    for source, target in ((entry, head), (head, sc), (sc, tail)):
        ir.cfg.add(edge(source, target, label(gtirb.Edge.Type.Fallthrough)))
    retry = gtirb.Symbol(".Lretry", payload=head, module=module)
    done = gtirb.Symbol(".Ldone", payload=tail, module=module)
    ir.cfg.add(edge(entry, tail, label(gtirb.Edge.Type.Branch, conditional=True, direct=True)))
    interval.symbolic_expressions[0] = gtirb.SymAddrConst(0, done, set())
    for source, branch in ((head, offsets[3]), (sc, offsets[6])):
        ir.cfg.add(edge(source, head, label(gtirb.Edge.Type.Branch, conditional=True, direct=True)))
        interval.symbolic_expressions[branch] = gtirb.SymAddrConst(0, retry, set())
    ir.cfg.add(edge(tail, gtirb.ProxyBlock(module=module), label(gtirb.Edge.Type.Return)))
    return ir, module, head, sc


class RISCVRetryLoopTests(unittest.TestCase):
    def test_indirect_entry_into_loop_member_from_pcrel_tail(self):
        ir, module, head, sc = fixture()
        decoder = CachedGtirbInstructionDecoder(module.isa)
        arch = RISCV64Architecture()
        (loop,) = retry_loops(head.section, decoder)
        object.__setattr__(arch, "lrsc_heads", {loop.blocks[0].uuid})
        object.__setattr__(arch, "lrsc_blocks", {block.uuid for block in loop.blocks})
        visitor = TextIndirectBranchTransformPass(head.section, None, decoder, arch,
                                                  required_target_symbols={"exported_sc"})

        # AUIPC one page back reaches sc. The JR adds 12 to reach .Ldone.
        code = bytes.fromhex("17f3ffff" "6700c300")
        interval = gtirb.ByteInterval(section=head.section, address=sc.address + 0x1000, contents=code)
        source = gtirb.CodeBlock(size=len(code), byte_interval=interval)
        label = gtirb.Edge.Label(gtirb.Edge.Type.Branch, direct=False)
        ir.cfg.add(gtirb.Edge(source, sc, label))
        anchor = gtirb.Symbol(".Lpcrel", payload=source, module=module)
        done = next(module.symbols_named(".Ldone"))
        self.assertEqual(done.referent.address, sc.address + 12)
        attrs = gtirb.SymbolicExpression.Attribute
        hi = gtirb.SymAddrConst(0, done, {attrs.PCREL, attrs.HI})
        lo = gtirb.SymAddrConst(0, anchor, {attrs.PCREL, attrs.LO})
        expressions = interval.symbolic_expressions
        expressions.update({0: hi, 4: lo})
        visitor.visit_code_block(sc)
        self.assertFalse(any(visitor.pad_counts.values()))

        error = "indirect entry inside an RV64 LR/SC retry loop"
        unresolved = gtirb.Edge(gtirb.ProxyBlock(module=module), sc, label)
        ir.cfg.add(unresolved)
        with self.assertRaisesRegex(ValueError, error):
            visitor.visit_code_block(sc)
        ir.cfg.discard(unresolved)

        member = gtirb.Symbol(".Lsc", payload=sc, module=module)
        inside = gtirb.CodeBlock(offset=sc.offset + 4, size=4, byte_interval=sc.byte_interval)
        alias = gtirb.Symbol(".Linside_sc", payload=inside, module=module)
        for case, pair in (
                ("unsymbolized jump", {}),
                ("call relocation without a PCREL LO", {0: gtirb.SymAddrConst(0, done, {attrs.PLT})}),
                ("target is the loop member", {0: gtirb.SymAddrConst(0, member, hi.attributes), 4: lo}),
                ("overlapping block", {0: gtirb.SymAddrConst(0, alias, hi.attributes), 4: lo}),
                ("LO names the wrong AUIPC", {0: hi, 4: gtirb.SymAddrConst(0, member, lo.attributes)})):
            with self.subTest(case=case), self.assertRaisesRegex(ValueError, error):
                expressions.clear()
                expressions.update(pair)
                visitor.visit_code_block(sc)

        expressions.update({0: hi, 4: lo})
        gtirb.Symbol("exported_sc", payload=sc, module=module)
        with self.assertRaisesRegex(ValueError, error):
            visitor.visit_code_block(sc)

    def test_normal_loop_keeps_exact_bytes_and_direct_retry(self):
        for compressed in (False, True):
            with self.subTest(compressed=compressed):
                ir, module, head, sc = fixture(compressed=compressed)
                original = head.contents + sc.contents
                input_blocks = {block.uuid: bytes(block.contents) for block in (head, sc)}
                pipeline = TeapotPipeline(ir, runtime_contract=fixture_contract("riscv64"))
                with redirect_stdout(io.StringIO()):
                    pipeline.run()
                (loop,) = retry_loops(pipeline.text_section, pipeline.decoder)
                self.assertEqual(b"".join(b.contents for b in loop.blocks), original)
                self.assertEqual(loop.blocks[0], head)
                self.assertTrue(pipeline.checkpoint_block_uuids)
                self.assertFalse(pipeline.checkpoint_block_uuids.intersection((head.uuid, sc.uuid)))
                restores = symbol_references(pipeline.transient_section)["restore_checkpoint_EXT_LIB"]
                for block in (head, sc):
                    copy = pipeline.text_transient_mapping.code_blocks_map[block.uuid]
                    # A trampoline landing may restore its scratch registers
                    # first, but the rollback jump must precede the input bytes.
                    position = copy.byte_interval.contents.index(input_blocks[block.uuid], copy.offset)
                    app_address = copy.byte_interval.address + position
                    self.assertIn(app_address - 12, restores)

    def test_wrong_status_or_reservation_address_is_not_a_retry_loop(self):
        for changes in ({"status": "a5"}, {"store": "sc.w a4,a4,(a1)"}):
            with self.subTest(changes=changes):
                _, module, head, _ = fixture(**changes)
                self.assertFalse(retry_loops(head.section, CachedGtirbInstructionDecoder(module.isa)))

    def test_direct_retry_bypasses_an_indirect_entry_pad(self):
        ir, module, head, sc = fixture(compressed=True)
        original = head.contents + sc.contents
        ir.cfg.add(gtirb.Edge(gtirb.ProxyBlock(module=module), head,
                              gtirb.Edge.Label(gtirb.Edge.Type.Branch, direct=False)))
        pipeline = TeapotPipeline(ir, runtime_contract=fixture_contract("riscv64"))
        with redirect_stdout(io.StringIO()):
            pipeline.run()
        entry = next(module.symbols_named(".Lretry"))
        self.assertTrue(entry.referent.contents.startswith(pipeline.arch.nop_bytes))
        (loop,) = retry_loops(pipeline.text_section, pipeline.decoder)
        self.assertEqual(b"".join(block.contents for block in loop.blocks), original)
        self.assertNotEqual(loop.blocks[0], entry.referent)

    def test_decodes_a_resolved_retry_without_branch_relocations(self):
        _, module, head, sc = fixture(compressed=True)
        interval = head.byte_interval
        # Resolved LR/SC sequence with both compressed branches to the LR.
        code = bytes.fromhex("af26051433f7b60065ff33c7c6006d8f358f2f27e5186df7")
        tail = next(block for block in interval.blocks if block.offset == sc.offset + sc.size)
        interval.contents = interval.contents[:head.offset] + code + interval.contents[sc.offset + sc.size:]
        interval.size = len(interval.contents)
        head.size = 10
        sc.offset = head.offset + head.size
        sc.size = len(code) - head.size
        tail.offset = sc.offset + sc.size
        interval.symbolic_expressions.clear()
        (loop,) = retry_loops(head.section, CachedGtirbInstructionDecoder(module.isa))
        self.assertEqual(loop.blocks, (head, sc))

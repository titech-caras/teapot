"""A conditional branch whose taken target is outside .text gets a checkpoint (Lin 2026-12-05).

Clang's conditional tail call through the PLT, ``test dil, 0x10; je callee@PLT;
ret`` (zlib's gzclose, libyaml's yaml_free), had no taken successor in the
copied .text: CreateTrampolinesPass omitted its checkpoint at every depth, and
the copy rolled back before the branch as before an unconditional external
transfer. The pipeline now splits it, before the copy, into GCC's shape.
"""
import unittest
from unittest import mock
import warnings
from uuid import uuid4

import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_rewriting import PassManager

from teapot.arch import AArch64Architecture, RISCV64Architecture, X64Architecture
from teapot.passes.preprocessing.create_trampolines_pass import CreateTrampolinesPass
from teapot.passes.transient.transient_insert_restore_points_pass import TransientInsertRestorePointsPass
from teapot.preprocess.copy_section import copy_section

PLT = gtirb.SymbolicExpression.Attribute.PLT
BRANCH, FALL = gtirb.Edge.Type.Branch, gtirb.Edge.Type.Fallthrough
EXECUTABLE = {gtirb.Section.Flag.Readable, gtirb.Section.Flag.Executable,
              gtirb.Section.Flag.Loaded, gtirb.Section.Flag.Initialized}


def conditional_tail_call():
    """f: test dil, 0x10; je callee@PLT (a forwarded .plt alias); ret. callee: ret."""
    ir = gtirb.IR()
    module = gtirb.Module(name="libprobe.so", isa=gtirb.Module.ISA.X64, file_format=gtirb.Module.FileFormat.ELF,
                          byte_order=gtirb.Module.ByteOrder.Little, ir=ir)
    text = gtirb.Section(name=".text", module=module, flags=EXECUTABLE)
    code = bytes.fromhex("40f6c710" "0f8400000000" "c3" "c3")
    interval = gtirb.ByteInterval(address=0x1000, contents=code, section=text)
    branch = gtirb.CodeBlock(size=10, offset=0, byte_interval=interval)
    ret = gtirb.CodeBlock(size=1, offset=10, byte_interval=interval)
    callee = gtirb.CodeBlock(size=1, offset=11, byte_interval=interval)
    plt = gtirb.Section(name=".plt", module=module, flags=EXECUTABLE)
    stub = gtirb.CodeBlock(size=6, byte_interval=gtirb.ByteInterval(
        address=0x2000, contents=bytes.fromhex("ff2500000000"), section=plt))
    alias = gtirb.Symbol(name=".L_2000", payload=stub, module=module)
    exported = gtirb.Symbol(name="callee", payload=callee, module=module)
    function = gtirb.Symbol(name="f", payload=branch, module=module)
    module.aux_data["symbolForwarding"] = gtirb.AuxData({alias: exported}, "mapping<UUID,UUID>")
    interval.symbolic_expressions[6] = gtirb.SymAddrConst(0, alias, {PLT})
    ir.cfg.add(gtirb.Edge(branch, stub, gtirb.Edge.Label(BRANCH, conditional=True, direct=True)))
    ir.cfg.add(gtirb.Edge(branch, ret, gtirb.Edge.Label(FALL)))
    f_id, callee_id = uuid4(), uuid4()
    module.aux_data["functionEntries"] = gtirb.AuxData(
        {f_id: {branch}, callee_id: {callee}}, "mapping<UUID,set<UUID>>")
    module.aux_data["functionBlocks"] = gtirb.AuxData(
        {f_id: {branch, ret}, callee_id: {callee}}, "mapping<UUID,set<UUID>>")
    module.aux_data["functionNames"] = gtirb.AuxData({f_id: function, callee_id: exported}, "mapping<UUID,UUID>")
    return ir, module, text, branch, stub, alias


class OutsideConditionalBranchTests(unittest.TestCase):
    def setUp(self):
        self.arch = X64Architecture()
        self.ir, self.module, self.text, self.branch, self.stub, self.alias = conditional_tail_call()
        self.decoder = GtirbInstructionDecoder(self.module.isa)

    def split(self):
        split = self.arch.outside_conditional_branch_pass(self.text, self.decoder)
        self.assertEqual(split.candidates(self.module), [self.branch])
        manager = PassManager()
        manager.add(split)
        manager.run(self.ir)
        self.assertEqual(split.split, 1)
        return split

    def trampolines(self):
        transient, _, _, mapping = copy_section(self.text, ".teapot_transient", self.decoder)
        sections = [gtirb.Section(name=name, module=self.module) for name in (".teapot_trampolines", "counters")]
        for section in sections:
            gtirb.ByteInterval(section=section)
        visitor = CreateTrampolinesPass(self.text, *sections, mapping, self.decoder, self.arch)
        visitor.module, visitor.rewriting_ctx = self.module, mock.Mock()
        return transient, mapping, visitor

    def test_conditional_tail_call_through_plt_gets_checkpoint(self):
        self.split()
        # The branch block is the same block, now ending in a branch to a .text block.
        edges = {edge.label.type: edge for edge in self.branch.outgoing_edges}
        taken = edges[BRANCH].target
        self.assertTrue(edges[BRANCH].label.conditional)
        self.assertIs(taken.section, self.text)
        self.assertIs(edges[FALL].target.section, self.text)
        # The new taken block jumps through the branch's own relocation.
        (jump,) = list(self.decoder.get_instructions(taken))
        self.assertEqual(jump.mnemonic, "jmp")
        expressions = [expression for position, expression in taken.byte_interval.symbolic_expressions.items()
                       if taken.offset <= position < taken.offset + taken.size]
        self.assertEqual([(e.symbol, e.attributes, e.offset) for e in expressions], [(self.alias, {PLT}, 0)])
        (out,) = taken.outgoing_edges
        self.assertIs(out.target, self.stub)
        self.assertEqual((out.label.type, out.label.conditional, out.label.direct), (BRANCH, False, True))

        transient, mapping, visitor = self.trampolines()
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            visitor.visit_code_block(self.branch)
        self.assertEqual(visitor.processed_blocks, {self.branch.uuid})

        # In the copy, only the taken path leaves: no rollback before the branch;
        # an external callee rolls back before the jump, a linked one continues.
        def rollback(block, linked):
            restore = TransientInsertRestorePointsPass(None, self.text, transient, self.decoder, self.arch,
                                                       linked_function_symbols=linked)
            instructions = list(self.decoder.get_instructions(block))
            return restore._TransientInsertRestorePointsPass__unconditional_rollback_at(block, instructions)
        copy = mapping.code_blocks_map
        self.assertIsNone(rollback(copy[self.branch.uuid], ()))
        self.assertEqual(rollback(copy[taken.uuid], ()), 0)
        self.assertIsNone(rollback(copy[taken.uuid], {"callee"}))

    def test_unsplit_branch_omits_checkpoint(self):
        _, _, visitor = self.trampolines()
        with self.assertWarnsRegex(RuntimeWarning, "Checkpoint omitted"):
            visitor.visit_code_block(self.branch)
        self.assertEqual(visitor.processed_blocks, set())

    def test_branches_inside_text_are_not_candidates(self):
        (edge,) = [edge for edge in self.branch.outgoing_edges if edge.label.type == BRANCH]
        callee = next(self.module.symbols_named("callee")).referent
        self.ir.cfg.discard(edge)
        self.ir.cfg.add(gtirb.Edge(self.branch, callee, gtirb.Edge.Label(BRANCH, conditional=True, direct=True)))
        split = self.arch.outside_conditional_branch_pass(self.text, self.decoder)
        self.assertEqual(split.candidates(self.module), [])

    def test_only_x64_splits(self):
        for arch in (AArch64Architecture(), RISCV64Architecture()):
            self.assertIsNone(arch.outside_conditional_branch_pass(self.text, self.decoder))


if __name__ == "__main__":
    unittest.main()

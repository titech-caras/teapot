"""Transient indirect transfers to a target the lift could not name are decided
by the runtime marker check, not by a static EXT_LIB rollback (Lin 2026-11-22).
Named external targets (direct calls, PLT, GOT slots naming an external symbol)
keep the static rollback."""
from contextlib import redirect_stdout
import io
import unittest

import gtirb
from gtirb_rewriting import PassManager
from teapot.liveness import LiveRegisterManager

from teapot.arch import AArch64Architecture, RISCV64Architecture, X64Architecture
from teapot.passes.preprocessing.import_symbols_pass import ImportSymbolsPass
from teapot.passes.transient.indirect_branch_check_pass import TransientIndirectBranchCheckDestPass
from teapot.passes.transient.transient_insert_restore_points_pass import TransientInsertRestorePointsPass
from test_live_register_preservation import make_module, symbol_references

EXT_LIB, MARKER = "restore_checkpoint_EXT_LIB", "restore_checkpoint_MALFORMED_INDIRECT_BR"
CALL, BRANCH = gtirb.Edge.Type.Call, gtirb.Edge.Type.Branch
ATTRS = gtirb.SymbolicExpression.Attribute


class UnresolvedIndirectTargetTests(unittest.TestCase):
    def rewrite(self, arch, isa, code, kind, *, direct=False, target="unnamed", expression=None,
                marker_check=True):
        """Run the restore-point and marker-check passes over one block ending in the transfer.

        target: "unnamed" or "named" ProxyBlock. expression: (offset, factory(module, block))
        for a symbolic operand. Returns the referenced runtime symbols and the transfer offset."""
        ir, module, block, abi, _ = make_module(arch, isa, code)
        destination = gtirb.ProxyBlock(module=module)
        if target == "named":
            gtirb.Symbol(name="callee", payload=destination, module=module)
        ir.cfg.add(gtirb.Edge(block, destination, gtirb.Edge.Label(kind, direct=direct)))
        if expression is not None:
            offset, factory = expression
            block.byte_interval.symbolic_expressions[offset] = factory(module, block)
        bounds = [gtirb.Symbol(name=f"bound_{n}", payload=gtirb.ProxyBlock(module=module), module=module)
                  for n in range(4)]
        manager = LiveRegisterManager(module, abi)
        passes = PassManager()
        passes.add(ImportSymbolsPass(arch.checkpoint_lib_symbols()))
        passes.add(TransientInsertRestorePointsPass(manager, block.section, block.section, manager.decoder, arch,
                                                    target_marker_check=marker_check))
        if marker_check:
            passes.add(TransientIndirectBranchCheckDestPass(manager, block.section, manager.decoder, *bounds, arch))
        with redirect_stdout(io.StringIO()):
            passes.run(ir)
        transfer = block.byte_interval.address + bytes(block.byte_interval.contents).rindex(code[-self.width:])
        return symbol_references(block.section), transfer

    def x64(self, code, kind, **kwargs):
        self.width = len(code) - 1  # one leading nop
        return self.rewrite(X64Architecture(), gtirb.Module.ISA.X64, b"\x90" + code, kind, **kwargs)

    def assert_marker_decides(self, references):
        self.assertNotIn(EXT_LIB, references)
        self.assertIn(MARKER, references)

    def assert_static_rollback(self, references, transfer):
        self.assertIn(EXT_LIB, references)
        self.assertLess(max(references[EXT_LIB]), transfer)

    def test_unresolved_indirect_call_reaches_the_marker_check(self):
        references, _ = self.x64(b"\xff\x53\x58", CALL)  # call qword ptr [rbx+0x58]
        self.assert_marker_decides(references)

    def test_unresolved_indirect_tail_call_through_a_table_reaches_the_marker_check(self):
        def table(module, block):
            data = gtirb.DataBlock(size=0x60, byte_interval=gtirb.ByteInterval(
                address=0x8000, contents=bytes(0x60), section=gtirb.Section(name=".bss", module=module)))
            return gtirb.SymAddrConst(0x58, gtirb.Symbol(name="tg_txp", payload=data, module=module))
        references, _ = self.x64(b"\xff\x25\0\0\0\0", BRANCH, expression=(3, table))  # jmp [rip+tg_txp+0x58]
        self.assert_marker_decides(references)

    def test_got_slot_naming_an_external_function_keeps_the_static_rollback(self):
        def got(module, block):
            return gtirb.SymAddrConst(0, gtirb.Symbol(name="__libc_start_main", payload=gtirb.ProxyBlock(
                module=module), module=module), {ATTRS.GOT, ATTRS.PCREL})
        references, transfer = self.x64(b"\xff\x15\0\0\0\0", CALL, expression=(3, got))
        self.assert_static_rollback(references, transfer)

    def test_got_slot_naming_local_code_reaches_the_marker_check(self):
        def got(module, block):
            return gtirb.SymAddrConst(0, gtirb.Symbol(name="local", payload=block, module=module),
                                      {ATTRS.GOT, ATTRS.PCREL})
        references, _ = self.x64(b"\xff\x15\0\0\0\0", CALL, expression=(3, got))
        self.assert_marker_decides(references)

    def test_named_and_direct_external_targets_keep_the_static_rollback(self):
        for kwargs in ({"target": "named"}, {"direct": True}):
            with self.subTest(**kwargs):
                references, transfer = self.x64(b"\xff\x53\x58" if "target" in kwargs else b"\xe8\0\0\0\0",
                                                CALL, **kwargs)
                self.assert_static_rollback(references, transfer)

    def test_without_the_marker_check_unresolved_targets_keep_the_static_rollback(self):
        references, transfer = self.x64(b"\xff\x53\x58", CALL, marker_check=False)
        self.assert_static_rollback(references, transfer)

    def test_aarch64_unresolved_blr_reaches_the_marker_check(self):
        self.width = 4
        code = (0xd503201f).to_bytes(4, "little") + (0xd63f0200).to_bytes(4, "little")  # nop; blr x16
        references, _ = self.rewrite(AArch64Architecture(), gtirb.Module.ISA.ARM64, code, CALL)
        self.assert_marker_decides(references)

    def test_riscv_relocated_call_pair_keeps_the_static_rollback(self):
        # auipc ra, 0; jalr ra, 0(ra) whose AUIPC relocation names the callee: a direct
        # transfer that gets no marker check, even when the lift's edge is indirect.
        self.width = 4
        code = (0x00000013).to_bytes(4, "little") + (0x00000097).to_bytes(4, "little") + \
            (0x000080e7).to_bytes(4, "little")

        def plt(module, block):
            return gtirb.SymAddrConst(0, gtirb.Symbol(name="puts", payload=gtirb.ProxyBlock(module=module),
                                                      module=module), {ATTRS.PLT})
        references, transfer = self.rewrite(RISCV64Architecture(), gtirb.Module.ISA.ValidButUnsupported, code,
                                            CALL, expression=(4, plt))
        self.assert_static_rollback(references, transfer)
        self.assertNotIn(MARKER, references)


if __name__ == "__main__":
    unittest.main()

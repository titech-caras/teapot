import io
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_rewriting._modify.edit import edit_byte_interval

from teapot.arch import AArch64Architecture
from teapot.arch.aarch64.narrow_table_audit import RECORD, SECTION
from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
from test_live_register_preservation import make_module


class WidenByteJumpTablesTests(unittest.TestCase):
    @contextmanager
    def assert_left_narrow(self, module):
        intervals = list(module.byte_intervals)
        def snapshot():
            # A retained signed table now gains link-only audit anchors. Its
            # original bytes, symbolic expressions and CFG must stay intact.
            return ([(bi, bi.size, bytes(bi.contents), dict(bi.symbolic_expressions))
                     for bi in intervals], set(module.ir.cfg))
        before = snapshot()
        yield
        self.assertEqual(snapshot(), before)

    def loop_fixture(self, partial=False, register=10):
        # Hoist ADRP x12 / ADD x10 before a guarded loop. The consumer uses
        # x10, not ADRP's destination; its backedge does not redefine x10.
        # register selects the hoisted base (x10 by default): ADD Rd and LDRB Rn.
        words = [0xb000000c, 0x91000180 | register, 0xd503201f,
                 0x7100051f, 0x540000c8,
                 0x38684809 | register << 5, 0x1000006b, 0x8b298969, 0xd61f0120,
                 0x17fffffa, 0x17fffff9]
        ir, module, setup, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64,
                                              b''.join(w.to_bytes(4, 'little') for w in words))
        setup.size = 12
        interval = setup.byte_interval
        guard = gtirb.CodeBlock(offset=12, size=8, byte_interval=interval)
        dispatch = gtirb.CodeBlock(offset=20, size=16, byte_interval=interval)
        cases = [gtirb.CodeBlock(offset=36 + i * 4, size=4, byte_interval=interval) for i in range(2)]
        targets = [gtirb.Symbol('loop_case%d' % i, payload=b, module=module) for i, b in enumerate(cases)]
        members = {setup, guard, dispatch, *cases}
        function = next(iter(module.aux_data['functionBlocks'].data))
        module.aux_data['functionBlocks'].data[function] = members
        def edge(a, b, kind, conditional=False, direct=True):
            ir.cfg.add(gtirb.Edge(a, b, gtirb.Edge.Label(kind, conditional, direct)))
        edge(setup, guard, gtirb.Edge.Type.Fallthrough)
        edge(guard, dispatch, gtirb.Edge.Type.Fallthrough, True)
        edge(guard, cases[1], gtirb.Edge.Type.Branch, True)
        for case in cases:
            edge(dispatch, case, gtirb.Edge.Type.Branch, direct=False)
            edge(case, guard, gtirb.Edge.Type.Branch)
        section = gtirb.Section(name='.rodata', module=module)
        data = gtirb.ByteInterval(address=0x2000, contents=b'\0\1end', section=section)
        entries = [gtirb.DataBlock(offset=i, size=1, byte_interval=data) for i in range(2)]
        suffix = gtirb.DataBlock(offset=2, size=3, byte_interval=data)
        table = gtirb.Symbol('loop_table', payload=entries[0], module=module)
        interval.symbolic_expressions.update({0: gtirb.SymAddrConst(0, table),
            4: gtirb.SymAddrConst(0, table, {gtirb.SymbolicExpression.Attribute.LO12}),
            24: gtirb.SymAddrConst(0, targets[0])})
        data.symbolic_expressions.update({i: gtirb.SymAddrAddr(4, 0, target, targets[0])
                                         for i, target in enumerate(targets) if not partial or i})
        module.aux_data['symbolicExpressionSizes'] = gtirb.AuxData(
            {gtirb.Offset(data, i): 1 for i in range(2) if not partial or i}, 'mapping<Offset,uint64_t>')
        if partial:
            module.aux_data['encodings'] = gtirb.AuxData({entries[0]: 'ascii'}, 'mapping<UUID,string>')
        return ir, module, setup, guard, dispatch, data, entries, cases, suffix

    def test_bounded_target_with_missing_edge_in_same_function(self):
        ir, module, _, _, dispatch, _, entries, cases, _ = self.loop_fixture(partial=True)
        for edge in list(dispatch.outgoing_edges):
            if edge.target is cases[1]:
                ir.cfg.discard(edge)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])
        self.assertTrue(any(e.target is cases[1] for e in dispatch.outgoing_edges))

    def test_stack_check_failure_does_not_consume_x5(self):
        module, _, entries = self.call_exit_fixture(external='__stack_chk_fail', register=5,
                                                   reads_after=True)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_exception_allocation_has_no_x8_result_argument(self):
        module, _, entries = self.call_exit_fixture(external='__cxa_allocate_exception', register=8)
        bi = next(bi for bi in module.byte_intervals if bi.address == 0x1000)
        bi.contents[12:16] = (0x710004ff).to_bytes(4, 'little')
        word = int.from_bytes(bi.contents[20:24], 'little')
        bi.contents[20:24] = ((word & ~(31 << 16)) | (7 << 16)).to_bytes(4, 'little')
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_public_tail_entry_has_no_scratch_argument(self):
        import uuid
        module, _, entries = self.call_exit_fixture([0x39400140, 0xd65f03c0])
        edge = next(e for e in module.ir.cfg if e.label.type == gtirb.Edge.Type.Call)
        caller, callee = edge.source, edge.target
        caller.byte_interval.contents[caller.offset:caller.offset+4] = (0x14000000).to_bytes(4, 'little')
        for old in list(caller.outgoing_edges):
            module.ir.cfg.discard(old)
        module.ir.cfg.add(gtirb.Edge(caller, callee, gtirb.Edge.Label(gtirb.Edge.Type.Branch)))
        key = uuid.uuid4()
        module.aux_data['functionEntries'].data[key] = {callee}
        module.aux_data['functionBlocks'].data[key] = {callee}
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_widening_does_not_queue_every_block_move(self):
        # Each edit moves all later blocks. Without a lookup in between, the
        # lazy index kept two events per move (800 GiB on SPEC 502.gcc_r).
        _, module, _, _, _, data, entries, _, suffix = self.loop_fixture()
        data.contents += bytes(4 * 200)
        data.size = len(data.contents)
        later = [gtirb.DataBlock(offset=5 + 4 * i, size=4, byte_interval=data) for i in range(200)]
        next(iter(data.byte_blocks_on(data.address)))
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])
        self.assertLess(len(data._interval_tree._interval_events), len(later))
        for block in (*entries, suffix, *later):
            self.assertIn(block, set(data.byte_blocks_at(data.address + block.offset)))

    def test_unproved_table_does_not_disable_independent_widening(self):
        ir, module, _, _, _, _, proven, _, _ = self.loop_fixture()
        other_ir, other, setup, _, _, data, narrow, _, _ = self.loop_fixture()
        setup.byte_interval.symbolic_expressions.pop(4)
        for interval in other.byte_intervals:
            interval.address += 0x10000
        for section in list(other.sections):
            section.module = module
        for symbol in list(other.symbols):
            symbol.module = module
        ir.cfg.update(other_ir.cfg)
        for name, aux in other.aux_data.items():
            if isinstance(aux.data, dict) and name in module.aux_data:
                module.aux_data[name].data.update(aux.data)
        before = bytes(data.contents), bytes(setup.byte_interval.contents)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in proven], [4, 4])
        self.assertEqual([b.size for b in narrow], [1, 1])
        self.assertEqual(before, (bytes(data.contents), bytes(setup.byte_interval.contents)))

    def test_page_and_low_half_cross_a_preserving_call(self):
        for register in (22, 10):
            with self.subTest(register=register):
                ir, module, setup, guard, _, _, entries, _, _ = self.loop_fixture(register=register)
                interval = setup.byte_interval
                interval.contents[:12] = b''.join(w.to_bytes(4, 'little') for w in
                    (0xb0000000 | register, 0x94000000, 0x91000000 | register << 5 | register))
                interval.symbolic_expressions[8] = interval.symbolic_expressions.pop(4)
                setup.size = 8
                low = gtirb.CodeBlock(offset=8, size=4, byte_interval=interval)
                members = next(iter(module.aux_data['functionBlocks'].data.values()))
                members.add(low)
                for edge in list(setup.outgoing_edges):
                    ir.cfg.discard(edge)
                ir.cfg.add(gtirb.Edge(setup, low, gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
                ir.cfg.add(gtirb.Edge(low, guard, gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
                if register == 22:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])
                else:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])

    def test_partial_bound_survives_scheduled_independent_stores(self):
        # A symbolic prefix is not the switch extent. The real CMP bound must
        # recover the missing field even when Clang puts stores before B.HI.
        for word in (0xad0380a1, 0xf9000020, 0x39000020, 0xf8000420):
            with self.subTest(word=hex(word)):
                _, module, _, guard, _, _, entries, _, _ = self.loop_fixture(partial=True)
                edit_byte_interval(guard.byte_interval, guard.offset + 4, 0,
                                   word.to_bytes(4, 'little'))
                WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual([b.size for b in entries], [4, 4])

    def test_scheduled_store_writeback_cannot_change_index(self):
        _, module, _, guard, dispatch, _, _, _, _ = self.loop_fixture(partial=True)
        # STR X0,[X8],#8 changes the index after CMP W8; no usable bound.
        edit_byte_interval(guard.byte_interval, guard.offset + 4, 0,
                           (0xf8008500).to_bytes(4, 'little'))
        decoder = GtirbInstructionDecoder(module.isa)
        decoded = lambda b: tuple(decoder.get_instructions(b))
        load = decoded(dispatch)[0]
        self.assertIsNone(WidenAArch64ByteJumpTablesPass._index_bound(
            dispatch, 0, int.from_bytes(load.bytes, 'little'), decoded))

    def test_partial_table_bound_survives_address_setup(self):
        for clobber in (False, True):
            with self.subTest(clobber=clobber):
                _, module, setup, _, dispatch, data, entries, cases, _ = self.loop_fixture(partial=True)
                interval = setup.byte_interval
                prefix = bytes(interval.contents[:8])
                if clobber:
                    prefix += (0x52800048).to_bytes(4, 'little')  # mov w8,#2
                width = len(prefix)
                interval.contents = interval.contents[:20] + prefix + interval.contents[20:]
                interval.size += width
                interval.contents[:12] = bytes.fromhex('1f2003d5') * 3
                for case in cases:
                    case.offset += width
                dispatch.size += width
                interval.symbolic_expressions[24 + width] = interval.symbolic_expressions.pop(24)
                interval.symbolic_expressions[20] = interval.symbolic_expressions.pop(0)
                interval.symbolic_expressions[24] = interval.symbolic_expressions.pop(4)
                if clobber:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])

    def test_trap_ends_base_lifetime_before_padding(self):
        for trap in (True, False):
            with self.subTest(trap=trap):
                ir, module, _, _, _, _, entries, cases, _ = self.loop_fixture(register=21)
                block = cases[0]
                word = 0xd4207d00 if trap else 0xd503201f  # BRK #1000 / NOP
                block.byte_interval.contents[block.offset:block.offset + 4] = word.to_bytes(4, 'little')
                for edge in list(block.outgoing_edges):
                    ir.cfg.discard(edge)
                outside = gtirb.CodeBlock(offset=44, size=0, byte_interval=block.byte_interval)
                ir.cfg.add(gtirb.Edge(block, outside, gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
                if trap:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])
                else:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])

    def test_hoisted_base_across_guard_and_loop_backedge(self):
        _, module, _, _, dispatch, data, entries, _, suffix = self.loop_fixture()
        # Rewriting preparation can leave zero-size symbol markers in .plt.
        # They must survive without being decoded or hiding a real table.
        plt = gtirb.Section(name='.plt', module=module)
        interval = gtirb.ByteInterval(address=0x3000,
                                      contents=bytes.fromhex('1f2003d5'), section=plt)
        marker = gtirb.CodeBlock(offset=4, size=0, byte_interval=interval)
        symbol = gtirb.Symbol('plt_end', payload=marker, module=module)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])
        instructions = list(GtirbInstructionDecoder(module.isa).get_instructions(dispatch))
        self.assertEqual(instructions[0].mnemonic, 'ldr')
        self.assertIn('uxtw #2', instructions[0].op_str)
        self.assertIn('sxtw #2', instructions[2].op_str)
        self.assertEqual(suffix.offset, 18)
        self.assertIs(symbol.referent, marker)
        self.assertEqual((marker.address, marker.size), (0x3004, 0))

    def test_bound_and_cfg_recover_missing_symbolic_entry(self):
        _, module, _, _, _, data, entries, _, _ = self.loop_fixture(partial=True)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])
        self.assertEqual(sorted(data.symbolic_expressions), [0, 4])
        self.assertNotIn(entries[0], module.aux_data['encodings'].data)

    def test_hoisted_base_redefinition_is_not_ignored(self):
        _, module, setup, _, _, data, _, _, _ = self.loop_fixture()
        setup.byte_interval.contents[8:12] = (0x910003ea).to_bytes(4, 'little')  # mov x10,sp
        before = bytes(data.contents), bytes(setup.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(setup.contents)), before)

    def test_partial_table_requires_same_function_targets(self):
        ir, module, setup, _, dispatch, data, _, cases, _ = self.loop_fixture(partial=True)
        for edge in list(dispatch.outgoing_edges):
            if edge.target is cases[0]:
                ir.cfg.discard(edge)
        for members in module.aux_data['functionBlocks'].data.values():
            members.discard(cases[0])
        # Do not leave an unreachable predecessor of the guard: that would
        # independently (and correctly) fail the reaching-base proof first.
        for edge in list(cases[0].outgoing_edges):
            ir.cfg.discard(edge)
        before = bytes(data.contents), bytes(setup.byte_interval.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(setup.byte_interval.contents)), before)

    def test_partial_table_requires_unsigned_index_guard(self):
        _, module, _, guard, _, data, _, _, _ = self.loop_fixture(partial=True)
        # B.GT does not exclude negative indexes.
        guard.byte_interval.contents[16:20] = (0x540000cc).to_bytes(4, 'little')
        before = bytes(data.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual(bytes(data.contents), before)

    def test_x_index_bound_requires_zero_high_half(self):
        for zero_high in (True, False):
            with self.subTest(zero_high=zero_high):
                _, module, setup, guard, dispatch, data, entries, _, _ = self.loop_fixture(partial=True)
                interval = setup.byte_interval
                setup.size = 8
                guard.offset, guard.size = 8, 12
                # MOV W8,W0 proves X8's high half zero; MOV X8,X0 does not.
                interval.contents[8:12] = (0x2a0003e8 if zero_high else 0xaa0003e8).to_bytes(4, 'little')
                word = int.from_bytes(dispatch.contents[:4], 'little')
                interval.contents[20:24] = (word | (1 << 13)).to_bytes(4, 'little')
                if zero_high:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])
                else:
                    before = bytes(data.contents)
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual(bytes(data.contents), before)

    def test_hoisted_base_cannot_cross_a_call(self):
        _, module, setup, _, _, data, _, _, _ = self.loop_fixture()
        setup.byte_interval.contents[8:12] = (0x94000000).to_bytes(4, 'little')
        before = bytes(data.contents), bytes(setup.byte_interval.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(setup.byte_interval.contents)), before)

    def test_all_reaching_definitions_must_agree(self):
        ir, module, setup, guard, _, data, _, _, _ = self.loop_fixture()
        interval = gtirb.ByteInterval(address=0x4000, section=setup.section,
                                     contents=bytes.fromhex('0a00001000000014'))  # ADR x10; B
        alternate = gtirb.CodeBlock(size=8, byte_interval=interval)
        table = setup.byte_interval.symbolic_expressions[0].symbol
        interval.symbolic_expressions[0] = gtirb.SymAddrConst(1, table)
        function = next(iter(module.aux_data['functionBlocks'].data))
        for name in ('functionBlocks', 'functionEntries'):
            module.aux_data[name].data[function].add(alternate)
        ir.cfg.add(gtirb.Edge(alternate, guard, gtirb.Edge.Label(gtirb.Edge.Type.Branch)))
        before = bytes(data.contents), bytes(setup.byte_interval.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(setup.byte_interval.contents)), before)

    def test_hoisted_base_rejects_another_byte_stride_use(self):
        _, module, setup, _, _, data, _, _, _ = self.loop_fixture()
        setup.byte_interval.contents[8:12] = (0x39400140).to_bytes(4, 'little')  # LDRB w0,[x10]
        before = bytes(data.contents), bytes(setup.byte_interval.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(setup.byte_interval.contents)), before)

    def call_exit_fixture(self, callee_words=None, *, reads_after=False, external=None, register=10):
        ir, module, setup, _, _, data, entries, cases, _ = self.loop_fixture(register=register)
        caller = cases[0]
        for edge in list(caller.outgoing_edges):
            ir.cfg.discard(edge)
        caller.byte_interval.contents[caller.offset:caller.offset + 4] = (0x94000000).to_bytes(4, 'little')
        if external:
            callee = gtirb.ProxyBlock(module=module)
            gtirb.Symbol(external, payload=callee, module=module)
        else:
            contents = b''.join(word.to_bytes(4, 'little') for word in callee_words)
            interval = gtirb.ByteInterval(address=0x4000, contents=contents, section=setup.section)
            callee = gtirb.CodeBlock(size=len(contents), byte_interval=interval)
        # Optionally read the base (LDRB w0,[xN]), then kill it (MOV xN,#0) and return.
        words = ([0x39400000 | register << 5] if reads_after else []) + [0xd2800000 | register, 0xd65f03c0]
        contents = b''.join(word.to_bytes(4, 'little') for word in words)
        interval = gtirb.ByteInterval(address=0x5000, contents=contents, section=setup.section)
        after = gtirb.CodeBlock(size=len(contents), byte_interval=interval)
        function = next(iter(module.aux_data['functionBlocks'].data))
        module.aux_data['functionBlocks'].data[function].add(after)
        ir.cfg.add(gtirb.Edge(caller, callee, gtirb.Edge.Label(gtirb.Edge.Type.Call)))
        ir.cfg.add(gtirb.Edge(caller, after, gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
        return module, data, entries

    def test_unused_base_killed_by_callee_is_safe(self):
        module, _, entries = self.call_exit_fixture([0xd280000a, 0xd65f03c0])  # MOV x10,#0; RET
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([block.size for block in entries], [4, 4])

    def test_call_cannot_hide_a_table_read(self):
        module, data, _ = self.call_exit_fixture([0x39400140, 0xd65f03c0])  # LDRB w0,[x10]; RET
        before = bytes(data.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual(bytes(data.contents), before)

    def test_preserved_call_base_is_tracked_until_overwritten(self):
        for reads_after in (False, True):
            with self.subTest(reads_after=reads_after):
                module, data, entries = self.call_exit_fixture([0xd65f03c0], reads_after=reads_after)
                if reads_after:
                    before = bytes(data.contents)
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual(bytes(data.contents), before)
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([block.size for block in entries], [4, 4])

    def test_noargument_errno_summary_keeps_other_registers_tracked(self):
        for reads_after in (False, True):
            with self.subTest(reads_after=reads_after):
                module, _, entries = self.call_exit_fixture(external='__errno_location', reads_after=reads_after)
                if reads_after:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([block.size for block in entries], [4, 4])

    def interleaved_fixture(self, middle_word):
        # ADRP x12; <middle>; ADD x10,x12,#lo12 -- the scheduler split the pair.
        fixture = self.loop_fixture()
        interval = fixture[2].byte_interval
        add = bytes(interval.contents[4:8])
        interval.contents[4:8] = middle_word.to_bytes(4, 'little')
        interval.contents[8:12] = add
        interval.symbolic_expressions[8] = interval.symbolic_expressions.pop(4)
        return fixture

    def test_hoisted_base_with_interleaved_adrp_add(self):
        _, module, _, _, _, _, entries, _, _ = self.interleaved_fixture(0xaa0203e1)  # MOV x1, x2
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_interleaved_write_of_adrp_register_is_rejected(self):
        _, module, setup, _, _, data, _, _, _ = self.interleaved_fixture(0xaa0203ec)  # MOV x12, x2
        before = bytes(data.contents), bytes(setup.byte_interval.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(setup.byte_interval.contents)), before)

    def test_callee_saved_base_path_ends_at_noreturn_call(self):
        # x21 base; case 0 ends in BL abort with only a call edge (no fallthrough).
        ir, module, setup, _, _, _, entries, cases, _ = self.loop_fixture(register=21)
        caller = cases[0]
        for edge in list(caller.outgoing_edges):
            ir.cfg.discard(edge)
        caller.byte_interval.contents[caller.offset:caller.offset + 4] = (0x94000000).to_bytes(4, 'little')
        callee = gtirb.ProxyBlock(module=module)
        gtirb.Symbol('abort', payload=callee, module=module)
        ir.cfg.add(gtirb.Edge(caller, callee, gtirb.Edge.Label(gtirb.Edge.Type.Call)))
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_callee_saved_hoisted_base_crosses_a_call(self):
        # Same hoisted loop as test_hoisted_base_cannot_cross_a_call, but the base
        # is in callee-saved x21, which AAPCS64 preserves across the BL.
        _, module, setup, _, _, _, entries, _, _ = self.loop_fixture(register=21)
        setup.byte_interval.contents[8:12] = (0x94000000).to_bytes(4, 'little')
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_callee_saved_base_survives_unknown_external_call(self):
        for reads_after in (False, True):
            with self.subTest(reads_after=reads_after):
                module, data, entries = self.call_exit_fixture(external='unknown_consumer',
                                                               reads_after=reads_after, register=21)
                if reads_after:
                    # Still tracked after the call: another byte-stride read is rejected.
                    before = bytes(data.contents)
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual(bytes(data.contents), before)
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([block.size for block in entries], [4, 4])

    def test_public_call_scratch_base_stays_tracked(self):
        for register in (0, 8, 10, 15, 18):
            for reads_after in (False, True):
                with self.subTest(register=register, reads_after=reads_after):
                    module, _, entries = self.call_exit_fixture(external='unknown_consumer',
                        register=register, reads_after=reads_after)
                    if register not in (10, 15) or reads_after:
                        with self.assert_left_narrow(module):
                            WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    else:
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                        self.assertEqual([b.size for b in entries], [4, 4])

    def test_nonreturning_public_call_cannot_expose_scratch_afterward(self):
        for register in (0, 10):
            with self.subTest(register=register):
                module, _, entries = self.call_exit_fixture(external='siglongjmp',
                    register=register, reads_after=True)
                if register == 0:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])

    def test_scalar_strlen_has_no_indirect_result_slot(self):
        module, _, entries = self.call_exit_fixture(external='strlen', register=8)
        bi = next(bi for bi in module.byte_intervals if bi.address == 0x1000)
        # Keep the table base x8 distinct from the switch index w7.
        bi.contents[12:16] = (0x710004ff).to_bytes(4, 'little')
        word = int.from_bytes(bi.contents[20:24], 'little')
        bi.contents[20:24] = ((word & ~(31 << 16)) | (7 << 16)).to_bytes(4, 'little')
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_indirect_call_does_not_take_scratch_arguments(self):
        module, _, entries = self.call_exit_fixture(external='callback', register=10)
        edge = next(e for e in module.ir.cfg if e.label.type == gtirb.Edge.Type.Call)
        block = edge.source
        block.byte_interval.contents[block.offset:block.offset+4] = (0xd63f0200).to_bytes(4, 'little')
        module.ir.cfg.discard(edge)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_tail_call_checks_callee_reads(self):
        import uuid
        for reads in (False, True):
            with self.subTest(reads=reads):
                module, _, entries = self.call_exit_fixture(([0x39400040] if reads else [0xd2800002]) + [0xd65f03c0], register=2)
                edge = next(e for e in module.ir.cfg if e.label.type == gtirb.Edge.Type.Call)
                caller, callee = edge.source, edge.target
                caller.byte_interval.contents[caller.offset:caller.offset+4] = (0x14000000).to_bytes(4, 'little')
                for old in list(caller.outgoing_edges):
                    module.ir.cfg.discard(old)
                module.ir.cfg.add(gtirb.Edge(caller, callee, gtirb.Edge.Label(gtirb.Edge.Type.Branch)))
                key = uuid.uuid4()
                module.aux_data['functionEntries'].data[key] = {callee}
                module.aux_data['functionBlocks'].data[key] = {callee}
                if reads:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])

    def test_read_free_callee_cycle_and_reading_exit(self):
        for reads in (False, True):
            with self.subTest(reads=reads):
                module, _, entries = self.call_exit_fixture(
                    [0x54000000] + ([0x39400140] if reads else []) + [0xd65f03c0])
                edge = next(e for e in module.ir.cfg if e.label.type == gtirb.Edge.Type.Call)
                callee = edge.target
                after = gtirb.CodeBlock(offset=4, size=callee.size-4, byte_interval=callee.byte_interval)
                callee.size = 4
                module.ir.cfg.add(gtirb.Edge(callee, callee, gtirb.Edge.Label(gtirb.Edge.Type.Branch, True)))
                module.ir.cfg.add(gtirb.Edge(callee, after, gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough, True)))
                if reads:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])

    def test_return_edge_recovers_pruned_call_continuation(self):
        import uuid
        for register in (10, 22):
            with self.subTest(register=register):
                ir, module, setup, guard, _, _, entries, _, _ = self.loop_fixture(register=register)
                setup.byte_interval.contents[8:12] = (0x94000000).to_bytes(4, 'little')
                for edge in list(setup.outgoing_edges):
                    ir.cfg.discard(edge)
                bi = gtirb.ByteInterval(address=0x4000, contents=(0xd65f03c0).to_bytes(4, 'little'), section=setup.section)
                callee = gtirb.CodeBlock(size=4, byte_interval=bi)
                key = uuid.uuid4()
                module.aux_data['functionBlocks'].data[key] = {callee}
                module.aux_data['functionEntries'].data[key] = {callee}
                ir.cfg.add(gtirb.Edge(setup, callee, gtirb.Edge.Label(gtirb.Edge.Type.Call)))
                ir.cfg.add(gtirb.Edge(callee, guard, gtirb.Edge.Label(gtirb.Edge.Type.Return)))
                if register == 10:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])

    def test_bounded_switch_can_enter_shared_terminal_return(self):
        for terminal in (0xd65f03c0, 0xd503201f):
            with self.subTest(terminal=hex(terminal)):
                ir, module, _, _, dispatch, data, entries, cases, _ = self.loop_fixture()
                owner = cases[1]
                bi = owner.byte_interval
                bi.contents = bytearray(bytes(bi.contents[:owner.offset]) + (0xd503201f).to_bytes(4, 'little') + terminal.to_bytes(4, 'little'))
                bi.size = len(bi.contents)
                owner.size = 8
                data.contents[1] = 2
                del data.symbolic_expressions[1]
                del module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(data, 1)]
                if terminal != 0xd65f03c0:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    target = data.symbolic_expressions[4].symbol1.referent
                    self.assertEqual(bytes(target.contents), bytes.fromhex('c0035fd6'))
                    self.assertEqual(owner.size, 4)
                    self.assertTrue(any(e.source is dispatch and e.target is target for e in ir.cfg))
                    self.assertTrue(any(target in members for members in module.aux_data['functionBlocks'].data.values()))
                    self.assertEqual([b.size for b in entries], [4, 4])

    def test_unsigned_bound_on_taken_ls_edge(self):
        for condition in (9, 8):  # B.LS proves the taken edge; B.HI does not.
            with self.subTest(condition=condition):
                ir, module, _, guard, dispatch, _, entries, _, _ = self.loop_fixture(partial=True)
                bi = guard.byte_interval
                bi.contents[guard.offset+4:guard.offset+8] = (0x54000020 | condition).to_bytes(4, 'little')
                for edge in list(guard.outgoing_edges):
                    ir.cfg.discard(edge)
                    kind = gtirb.Edge.Type.Branch if edge.target is dispatch else gtirb.Edge.Type.Fallthrough
                    ir.cfg.add(gtirb.Edge(guard, edge.target, gtirb.Edge.Label(kind, True, True)))
                WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual([b.size for b in entries], [4, 4] if condition == 9 else [1, 1])

    def test_unsigned_guard_copied_to_x_index(self):
        _, module, _, guard, dispatch, _, entries, _, _ = self.loop_fixture(partial=True)
        # CMP W0,#1; B.HI, then MOV W8,W0 before the X8 indexed lookup.
        bi = dispatch.byte_interval
        bi.contents[guard.offset:guard.offset+4] = (0x7100041f).to_bytes(4, 'little')
        start = dispatch.offset
        edit_byte_interval(bi, start, 0, (0x2a0003e8).to_bytes(4, 'little'))
        dispatch.offset = start
        dispatch.size += 4
        word = int.from_bytes(bi.contents[start+4:start+8], 'little')
        bi.contents[start+4:start+8] = ((word & ~(7 << 13)) | (3 << 13)).to_bytes(4, 'little')
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])

    def test_unproved_returned_table_pointer_is_rejected(self):
        for register in (0, 1):
            with self.subTest(register=register):
                ir, module, setup, _, dispatch, data, _, cases, _ = self.loop_fixture()
                interval = setup.byte_interval
                low = int.from_bytes(interval.contents[4:8], 'little')
                interval.contents[4:8] = ((low & ~31) | register).to_bytes(4, 'little')
                load = int.from_bytes(dispatch.contents[:4], 'little')
                interval.contents[dispatch.offset:dispatch.offset + 4] = (
                    (load & ~(31 << 5)) | (register << 5)).to_bytes(4, 'little')
                case = cases[0]
                interval.contents[case.offset:case.offset + 4] = (0xd65f03c0).to_bytes(4, 'little')
                for edge in list(case.outgoing_edges):
                    ir.cfg.discard(edge)
                before = bytes(data.contents), bytes(interval.contents)
                with self.assert_left_narrow(module):
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual((bytes(data.contents), bytes(interval.contents)), before)

    def pointer_return_fixture(self, register=1):
        from teapot.utils.return_abi import POINTER_RETURNS, SCHEMA, function_fingerprint
        ir, module, setup, _, dispatch, data, entries, cases, _ = self.loop_fixture()
        interval = setup.byte_interval
        low = int.from_bytes(interval.contents[4:8], 'little')
        interval.contents[4:8] = ((low & ~31) | register).to_bytes(4, 'little')
        load = int.from_bytes(dispatch.contents[:4], 'little')
        interval.contents[dispatch.offset:dispatch.offset + 4] = (
            (load & ~(31 << 5)) | (register << 5)).to_bytes(4, 'little')
        case = cases[0]
        interval.contents[case.offset:case.offset + 4] = (0xd65f03c0).to_bytes(4, 'little')
        for edge in list(case.outgoing_edges):
            ir.cfg.discard(edge)
        function = next(iter(module.aux_data['functionBlocks'].data))
        module.aux_data[POINTER_RETURNS] = gtirb.AuxData(
            {function: (function_fingerprint(module, function), 'a' * 64)}, SCHEMA)
        return module, setup, data, entries

    def test_bound_pointer_return_allows_only_unused_x1(self):
        from teapot.utils.return_abi import POINTER_RETURNS
        module, _, _, entries = self.pointer_return_fixture()
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])
        self.assertNotIn(POINTER_RETURNS, module.aux_data)

    def test_pointer_signature_does_not_hide_an_x0_escape(self):
        module, setup, data, _ = self.pointer_return_fixture(register=0)
        before = bytes(data.contents), bytes(setup.byte_interval.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(setup.byte_interval.contents)), before)

    def test_pointer_signature_is_invalidated_by_body_changes(self):
        module, setup, data, _ = self.pointer_return_fixture()
        setup.byte_interval.contents[8:12] = (0x2a0803e8).to_bytes(4, 'little')  # MOV w8,w8
        before = bytes(data.contents), bytes(setup.byte_interval.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(setup.byte_interval.contents)), before)

    def test_pointer_signature_survives_uniform_function_relocation(self):
        from teapot.utils.return_abi import has_pointer_return_contract
        module, setup, _, _ = self.pointer_return_fixture()
        function = next(iter(module.aux_data['functionBlocks'].data))
        setup.byte_interval.address += 0x100000
        self.assertTrue(has_pointer_return_contract(module, function))

    def test_pointer_signature_rejects_independent_block_relocation(self):
        from teapot.utils.return_abi import has_pointer_return_contract
        module, setup, _, _ = self.pointer_return_fixture()
        function = next(iter(module.aux_data['functionBlocks'].data))
        block = next(b for b in module.aux_data['functionBlocks'].data[function] if b is not setup)
        relocated = gtirb.ByteInterval(address=block.address + 0x100000,
                                      contents=bytes(block.contents), section=block.section)
        block.byte_interval = relocated
        block.offset = 0
        with self.assertRaisesRegex(ValueError, 'stale pointer-return ABI'):
            has_pointer_return_contract(module, function)

    def test_recovered_target_gets_serializable_local_symbol(self):
        ir, module, _, _, _, data, _, cases, _ = self.loop_fixture()
        del data.symbolic_expressions[1]
        del module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(data, 1)]
        for symbol in list(cases[1].references):
            module.symbols.remove(symbol)
        module.aux_data['elfSymbolInfo'] = gtirb.AuxData(
            {}, 'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        symbol = data.symbolic_expressions[4].symbol1
        self.assertIs(symbol.module, module)
        self.assertIs(symbol.referent, cases[1])
        self.assertEqual(module.aux_data['elfSymbolInfo'].data[symbol], (0, 'NOTYPE', 'LOCAL', 'DEFAULT', 1))
        stream = io.BytesIO()
        ir.save_protobuf_file(stream)
        stream.seek(0)
        restored = gtirb.IR.load_protobuf_file(stream).modules[0]
        self.assertIsNotNone(next(restored.symbols_named(symbol.name)).referent)

    def fixture(self, signed=True, negative=False):
        add = 0x8b298909 if signed else 0x8b290909
        words = [0xb0000009, 0x91000129, 0x38684929, 0x10000068, add, 0xd61f0120,
                 0xd65f03c0, 0xd65f03c0]
        ir, module, source, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64,
                                              b''.join(w.to_bytes(4, 'little') for w in words))
        source.size = 24
        interval = source.byte_interval
        cases = [gtirb.CodeBlock(offset=24 + i * 4, size=4, byte_interval=interval) for i in range(2)]
        targets = [gtirb.Symbol('case%d' % i, payload=case, module=module) for i, case in enumerate(cases)]
        base = targets[1 if negative else 0]
        section = gtirb.Section(name='.rodata', module=module)
        data = gtirb.ByteInterval(address=0x2000, contents=(b'\xff\0' if negative else b'\0\1') + b'end', section=section)
        entries = [gtirb.DataBlock(offset=i, size=1, byte_interval=data) for i in range(2)]
        suffix = gtirb.DataBlock(offset=2, size=3, byte_interval=data)
        table = gtirb.Symbol('table', payload=entries[0], module=module)
        after = gtirb.Symbol('after', payload=suffix, module=module)
        interval.symbolic_expressions.update({0: gtirb.SymAddrConst(0, table),
            4: gtirb.SymAddrConst(0, table, {gtirb.SymbolicExpression.Attribute.LO12}),
            12: gtirb.SymAddrConst(0, base)})
        data.symbolic_expressions.update({i: gtirb.SymAddrAddr(4, 0, target, base)
                                          for i, target in enumerate(targets)})
        module.aux_data['symbolicExpressionSizes'] = gtirb.AuxData(
            {gtirb.Offset(data, i): 1 for i in range(2)}, 'mapping<Offset,uint64_t>')
        return ir, module, source, data, entries, after

    def test_signed_unsigned_and_negative_tables(self):
        for signed, negative in ((True, False), (False, False), (True, True)):
            with self.subTest(signed=signed, negative=negative):
                ir, module, source, data, entries, after = self.fixture(signed, negative)
                WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual([b.size for b in entries], [4, 4])
                self.assertEqual([b.offset for b in entries], [0, 4])
                self.assertEqual(after.referent.offset, 18)
                self.assertEqual(bytes(data.contents[8:18]), bytes(10))
                self.assertEqual(bytes(after.referent.contents), b'end')
                self.assertEqual(bytes(data.contents[:8]), b'\xff' * 4 + bytes(4) if negative else
                                 bytes(4) + b'\1\0\0\0')
                self.assertEqual({p: e.scale for p, e in data.symbolic_expressions.items()}, {0: 4, 4: 4})
                self.assertEqual({o.displacement: v for o, v in module.aux_data['symbolicExpressionSizes'].data.items()},
                                 {0: 4, 4: 4})
                instructions = list(GtirbInstructionDecoder(module.isa).get_instructions(source))
                self.assertEqual(instructions[2].mnemonic, 'ldr')
                self.assertIn('uxtw #2', instructions[2].op_str)
                self.assertIn(('sxtw' if signed else 'uxtw') + ' #2', instructions[4].op_str)
                stream = io.BytesIO()
                ir.save_protobuf_file(stream)
                stream.seek(0)
                self.assertEqual(len(list(gtirb.IR.load_protobuf_file(stream).modules[0].data_blocks)), 4)

    def test_clang_base_before_load_and_shifted_add(self):
        _, module, source, _, entries, _ = self.fixture(signed=False)
        interval = source.byte_interval
        # Clang: ADR x8,case0; LDRB w9,[x9,w10,uxtw]; ADD x9,x8,x9,lsl #2; BR x9.
        load = (0x386a4929).to_bytes(4, 'little')
        base = bytes(interval.contents[12:16])
        interval.contents[8:16] = base + load
        interval.contents[16:20] = (0x8b090909).to_bytes(4, 'little')
        interval.symbolic_expressions[8] = interval.symbolic_expressions.pop(12)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([block.size for block in entries], [4, 4])
        instructions = list(GtirbInstructionDecoder(module.isa).get_instructions(source))
        self.assertEqual(instructions[3].mnemonic, 'ldr')
        self.assertIn('uxtw #2', instructions[3].op_str)
        self.assertIn('uxtw #2', instructions[4].op_str)

    def test_signed_unsigned_and_negative_halfword_tables(self):
        for signed, negative in ((True, False), (False, False), (True, True)):
            with self.subTest(signed=signed, negative=negative):
                _, module, source, data, entries, after = self.fixture(signed, negative)
                data.contents = (b'\xff\xff\0\0' if negative else b'\0\0\1\0') + b'end'
                data.size = len(data.contents)
                entries[0].size = entries[1].size = 2
                entries[1].offset = 2
                after.referent.offset = 4
                data.symbolic_expressions[2] = data.symbolic_expressions.pop(1)
                module.aux_data['symbolicExpressionSizes'].data = {
                    gtirb.Offset(data, i): 2 for i in (0, 2)}
                interval = source.byte_interval
                interval.contents[8:12] = (0x78685929).to_bytes(4, 'little')
                interval.contents[16:20] = (0x8b29a909 if signed else 0x8b292909).to_bytes(4, 'little')
                WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual([b.size for b in entries], [4, 4])
                self.assertEqual([b.offset for b in entries], [0, 4])
                self.assertEqual(bytes(after.referent.contents), b'end')
                self.assertEqual(after.referent.address % 16, 4)
                instructions = list(GtirbInstructionDecoder(module.isa).get_instructions(source))
                self.assertEqual(instructions[2].mnemonic, 'ldr')
                self.assertIn(('sxtw' if signed else 'uxtw') + ' #2', instructions[4].op_str)

    def test_signed_halfword_lifted_as_unsigned_with_padding(self):
        for padding in (bytes.fromhex('1f2003d5') * 2, bytes.fromhex('000020d4') * 2):
            with self.subTest(padding=padding.hex()):
                ir, module, source, data, entries, after = self.fixture(True, True)
                correct = data.symbolic_expressions[0].symbol1
                base = data.symbolic_expressions[0].symbol2
                data.contents = b'\xff\xff\0\0end'
                data.size = len(data.contents)
                entries[0].size = entries[1].size = 2
                entries[1].offset = 2
                after.referent.offset = 4
                data.symbolic_expressions[2] = data.symbolic_expressions.pop(1)
                module.aux_data['symbolicExpressionSizes'].data = {gtirb.Offset(data, i): 2 for i in (0, 2)}
                source.byte_interval.contents[8:12] = (0x78685929).to_bytes(4, 'little')
                source.byte_interval.contents[16:20] = (0x8b29a909).to_bytes(4, 'little')
                wrong_interval = gtirb.ByteInterval(address=correct.referent.address + 0x40000,
                    contents=padding + bytes.fromhex('c0035fd6'), section=source.byte_interval.section)
                wrong_block = gtirb.CodeBlock(offset=8, size=4, byte_interval=wrong_interval)
                wrong = gtirb.Symbol('unsigned_wrong_case', payload=wrong_block, module=module)
                data.symbolic_expressions[0] = gtirb.SymAddrAddr(4, 0, wrong, base)
                key = next(iter(module.aux_data['functionBlocks'].data))
                module.aux_data['functionBlocks'].data[key].update({correct.referent, base.referent})
                if padding[:4] != bytes.fromhex('1f2003d5'):
                    with self.assertRaisesRegex(ValueError, 'disagrees with its original lookup'):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    continue
                WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertIs(data.symbolic_expressions[0].symbol1, correct)
                self.assertEqual(bytes(data.contents[:4]), b'\xff' * 4)
                self.assertEqual(entries[0].size, 4)
                self.assertTrue(any(e.target is correct.referent for e in source.outgoing_edges))

    def test_signed_byte_lifted_as_unsigned_with_padding(self):
        for padding in (bytes.fromhex('1f2003d5') * 2, bytes.fromhex('000020d4') * 2):
            with self.subTest(padding=padding.hex()):
                ir, module, source, data, entries, after = self.fixture(True, True)
                correct = data.symbolic_expressions[0].symbol1
                base = data.symbolic_expressions[0].symbol2
                data.contents = b'\xff\0end'
                data.size = len(data.contents)
                entries[0].size = entries[1].size = 1
                entries[1].offset = 1
                after.referent.offset = 2
                module.aux_data['symbolicExpressionSizes'].data = {gtirb.Offset(data, i): 1 for i in (0, 1)}
                source.byte_interval.contents[16:20] = (0x8b298909).to_bytes(4, 'little')
                wrong_interval = gtirb.ByteInterval(address=correct.referent.address + 0x400,
                    contents=padding + bytes.fromhex('c0035fd6'), section=source.byte_interval.section)
                wrong_block = gtirb.CodeBlock(offset=8, size=4, byte_interval=wrong_interval)
                wrong = gtirb.Symbol('unsigned_wrong_case', payload=wrong_block, module=module)
                data.symbolic_expressions[0] = gtirb.SymAddrAddr(4, 0, wrong, base)
                key = next(iter(module.aux_data['functionBlocks'].data))
                module.aux_data['functionBlocks'].data[key].update({correct.referent, base.referent})
                if padding[:4] != bytes.fromhex('1f2003d5'):
                    with self.assertRaisesRegex(ValueError, 'disagrees with its original lookup'):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    continue
                WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertIs(data.symbolic_expressions[0].symbol1, correct)
                self.assertEqual(bytes(data.contents[:4]), b'\xff' * 4)
                self.assertEqual(entries[0].size, 4)
                self.assertTrue(any(e.target is correct.referent for e in source.outgoing_edges))

    def test_wrong_signed_halfword_is_repaired_in_stay_narrow_fallback(self):
        from unittest.mock import patch
        for wrong in (False, True):
            with self.subTest(wrong=wrong):
                _, module, source, data, entries, after = self.fixture(True, True)
                correct = data.symbolic_expressions[0].symbol1
                base = data.symbolic_expressions[0].symbol2
                data.contents = b'\xff\xff\0\0end'
                data.size = len(data.contents)
                entries[0].size = entries[1].size = 2
                entries[1].offset = 2
                after.referent.offset = 4
                data.symbolic_expressions[2] = data.symbolic_expressions.pop(1)
                module.aux_data['symbolicExpressionSizes'].data = {gtirb.Offset(data, i): 2 for i in (0, 2)}
                source.byte_interval.contents[8:12] = (0x78685929).to_bytes(4, 'little')
                source.byte_interval.contents[16:20] = (0x8b29a909).to_bytes(4, 'little')
                if wrong:
                    bi = gtirb.ByteInterval(address=correct.referent.address + 0x40000,
                        contents=bytes.fromhex('c0035fd6'), section=source.byte_interval.section)
                    target = gtirb.CodeBlock(size=4, byte_interval=bi)
                    symbol = gtirb.Symbol('wrong_unsigned', payload=target, module=module)
                    data.symbolic_expressions[0] = gtirb.SymAddrAddr(4, 0, symbol, base)
                key = next(iter(module.aux_data['functionBlocks'].data))
                module.aux_data['functionBlocks'].data[key].update({correct.referent, base.referent})
                with patch.object(WidenAArch64ByteJumpTablesPass, '_validate_base_uses',
                                  side_effect=ValueError('unproved byte jump-table base exit')):
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual([b.size for b in entries], [2, 2])
                self.assertIs(data.symbolic_expressions[0].symbol1, correct)
                self.assertTrue(any(s.name == '.teapot_narrow_table_audit' for s in module.sections))

    def test_clang_moves_between_target_add_and_branch(self):
        for inserted in ('e0031faae103c0f2', '200000d000fc1791'):
            with self.subTest(inserted=inserted):
                _, module, source, _, entries, _ = self.fixture(signed=False)
                edit_byte_interval(source.byte_interval, 20, 0, bytes.fromhex(inserted))
                WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual([block.size for block in entries], [4, 4])

    def test_quickjs_and_and_lsl_between_target_add_and_branch(self):
        for mnemonic, word in [('and', 0x92407c41), ('lsl', 0x9ad92129)]:
            with self.subTest(mnemonic=mnemonic):
                _, module, source, _, entries, _ = self.fixture(signed=False)
                interval = source.byte_interval
                # ADD X11,X8,X9,LSL #2; AND X1,X2,#0xffffffff or LSL X9,X9,X25; BR X11.
                interval.contents[16:24] = bytes.fromhex('0b09098b60011fd6')
                edit_byte_interval(interval, 20, 0, word.to_bytes(4, 'little'))
                WidenAArch64ByteJumpTablesPass().end_module(module, [])
                self.assertEqual([block.size for block in entries], [4, 4])
                body = list(GtirbInstructionDecoder(module.isa).get_instructions(source))
                self.assertEqual(body[2].mnemonic, 'ldr')
                self.assertIn('uxtw #2', body[4].op_str)
                self.assertEqual((body[5].mnemonic, body[5].bytes), (mnemonic, word.to_bytes(4, 'little')))
                self.assertEqual((body[6].mnemonic, body[6].op_str), ('br', 'x11'))

    def test_intervening_transfer_or_target_write_refuses_unaudited_table(self):
        for word in (0x54000040, 0xb4000041, 0x94000000, 0xd63f0080, 0xd65f03c0,
                     0xf8008520, 0xc8a97c61):  # B.EQ, CBZ, BL, BLR, RET, STR X0,[X9],#8, CAS X9,X1,[X3].
            with self.subTest(word=hex(word)):
                _, module, source, _, _, _ = self.fixture()
                edit_byte_interval(source.byte_interval, 20, 0, word.to_bytes(4, 'little'))
                with self.assert_left_narrow(module), self.assertRaisesRegex(ValueError, 'refused at 0x2000'):
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])

    def test_uncovered_field_refused_before_widening_its_neighbor(self):
        for assume_private in (False, True):
            with self.subTest(assume_private=assume_private):
                _, module, _, data, _, _ = self.fixture()
                other_base = data.symbolic_expressions[1].symbol1
                data.contents[2] = 0
                data.symbolic_expressions[2] = gtirb.SymAddrAddr(4, 0, other_base, other_base)
                module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(data, 2)] = 1
                with self.assert_left_narrow(module), self.assertRaisesRegex(
                        ValueError, '0x2002: field is neither widened nor covered by a final-link audit'):
                    WidenAArch64ByteJumpTablesPass(assume_private_jump_tables=assume_private).end_module(module, [])

    def test_retained_fields_sharing_an_expression_have_distinct_audit_anchors(self):
        _, module, source, data, entries, _ = self.fixture()
        data.contents[1] = 0
        data.symbolic_expressions[1] = data.symbolic_expressions[0]
        # A separate reference to the table prevents widening.
        data.symbolic_expressions[2] = source.byte_interval.symbolic_expressions[0]
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        audit, = (s for s in module.sections if s.name == SECTION)
        interval, = audit.byte_intervals
        anchors = [interval.symbolic_expressions[pos].symbol.referent
                   for pos in range(0, interval.size, RECORD.size)]
        self.assertEqual(anchors, entries)

    def test_printer_inferred_narrow_width_is_checked(self):
        for width in (1, 2, 4, 8):
            for missing_map in (False, True):
                with self.subTest(width=width, missing_map=missing_map):
                    _, module, block, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64,
                                                         bytes.fromhex('c0035fd6'))
                    label = gtirb.Symbol('case', payload=block, module=module)
                    data = gtirb.ByteInterval(section=gtirb.Section(name='.rodata', module=module),
                                              address=0x2000, contents=bytes(width))
                    gtirb.DataBlock(size=width, byte_interval=data)
                    data.symbolic_expressions[0] = gtirb.SymAddrAddr(4, 0, label, label)
                    if missing_map:
                        module.aux_data.pop('symbolicExpressionSizes', None)
                    else:
                        module.aux_data['symbolicExpressionSizes'] = gtirb.AuxData({}, 'mapping<Offset,uint64_t>')
                    if width in (1, 2):
                        with self.assertRaisesRegex(ValueError, 'refused at 0x2000'):
                            WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    else:
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])

    def test_clang_halfword_dispatch_after_neg_and_three_moves(self):
        # Cpython: unsigned halfword load, then NEG + three MOVs before BR.
        # Overwriting the branch target leaves the fields without a proved lookup.
        for destination in (28, 9):
            with self.subTest(destination=destination):
                _, module, source, data, entries, after = self.fixture(signed=False)
                data.contents = b'\0\0\1\0end'
                data.size = len(data.contents)
                entries[0].size = entries[1].size = 2
                entries[1].offset = 2
                after.referent.offset = 4
                data.symbolic_expressions[2] = data.symbolic_expressions.pop(1)
                module.aux_data['symbolicExpressionSizes'].data = {
                    gtirb.Offset(data, i): 2 for i in (0, 2)}
                interval = source.byte_interval
                interval.contents[8:12] = (0x78685929).to_bytes(4, 'little')
                interval.contents[16:20] = (0x8b090909).to_bytes(4, 'little')
                # NEG Wd,W25; MOV W20,#1; MOV W26,#1; MOV X23,X24.
                words = [0x4b1903e0 | destination, 0x52800034,
                         0x5280003a, 0xaa1803f7]
                edit_byte_interval(interval, 20, 0,
                                   b''.join(w.to_bytes(4, 'little') for w in words))
                before = bytes(source.contents)
                if destination == 28:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [4, 4])
                    decoded = list(GtirbInstructionDecoder(module.isa).get_instructions(source))
                    self.assertEqual(decoded[2].mnemonic, 'ldr')
                    self.assertIn('uxtw #2', decoded[4].op_str)
                    self.assertEqual(bytes(source.contents[20:36]), before[20:36])
                else:
                    with self.assertRaisesRegex(ValueError, 'refused at 0x2000'):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([b.size for b in entries], [2, 2])
                    self.assertEqual(bytes(source.contents), before)

    def test_clang_sxtw_between_target_add_and_branch(self):
        # Gobmk schedules SXTW X8,W2 after computing the target in X9.
        # The same scheduling slot must still reject a target-register write.
        for destination in (8, 9):
            with self.subTest(destination=destination):
                _, module, source, _, entries, _ = self.fixture(signed=False)
                word = 0x93407c40 | destination  # SXTW Xd,W2.
                edit_byte_interval(source.byte_interval, 20, 0, word.to_bytes(4, 'little'))
                before = bytes(source.contents)
                if destination == 9:
                    with self.assertRaisesRegex(ValueError, 'refused at 0x2000'):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([block.size for block in entries], [1, 1])
                    self.assertEqual(bytes(source.contents), before)
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([block.size for block in entries], [4, 4])

    def test_constant_move_between_load_and_code_base(self):
        _, module, source, _, entries, _ = self.fixture(signed=False)
        edit_byte_interval(source.byte_interval, 12, 0, bytes.fromhex('e0031faa'))
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([block.size for block in entries], [4, 4])

    def test_private_stack_spill_of_table_base(self):
        for escaped in (False, True):
            with self.subTest(escaped=escaped):
                _, module, setup, _, _, _, entries, _, _ = self.loop_fixture()
                words = [0xf9000bea, 0xf9400bea]  # STR/LDR X10,[SP,#16].
                if escaped:
                    words.insert(1, 0x910043e0)  # ADD X0,SP,#16 exposes the slot.
                edit_byte_interval(setup.byte_interval, 12, 0,
                                   b''.join(w.to_bytes(4, 'little') for w in words))
                setup.size += 4 * len(words)
                if escaped:
                    with self.assert_left_narrow(module):
                        WidenAArch64ByteJumpTablesPass().end_module(module, [])
                else:
                    WidenAArch64ByteJumpTablesPass().end_module(module, [])
                    self.assertEqual([block.size for block in entries], [4, 4])

    def test_linker_relaxed_nop_adr_materialization(self):
        _, module, source, data, entries, after = self.fixture()
        interval = source.byte_interval
        table = interval.symbolic_expressions[0].symbol
        interval.contents[:8] = bytes.fromhex('1f2003d509000010')  # NOP; ADR x9, ...
        del interval.symbolic_expressions[0]
        interval.symbolic_expressions[4] = gtirb.SymAddrConst(0, table)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual([b.size for b in entries], [4, 4])
        self.assertEqual(after.referent.offset, 18)
        instructions = list(GtirbInstructionDecoder(module.isa).get_instructions(source))
        self.assertEqual([i.mnemonic for i in instructions[:4]], ['nop', 'adr', 'ldr', 'adr'])
        self.assertIn('uxtw #2', instructions[2].op_str)
        self.assertIn('sxtw #2', instructions[4].op_str)

    def test_following_unannotated_scaled_load_alignment_is_preserved(self):
        _, module, _, data, _, after = self.fixture()
        data.contents = bytes(data.contents[:2]) + bytes(14) + bytes(range(16))
        data.size = len(data.contents)
        after.referent.offset, after.referent.size = 16, 16
        gtirb.DataBlock(offset=2, size=14, byte_interval=data)
        self.assertNotIn(after.referent, module.aux_data.get('alignment', gtirb.AuxData({}, 'mapping<UUID,uint64_t>')).data)
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual(after.referent.address % 16, 0)
        self.assertEqual(bytes(after.referent.contents), bytes(range(16)))

    def test_larger_explicit_suffix_alignment_is_preserved(self):
        _, module, _, data, _, after = self.fixture()
        data.contents = bytes(data.contents[:2]) + bytes(62) + b'end'
        data.size = len(data.contents)
        after.referent.offset = 64
        gtirb.DataBlock(offset=2, size=62, byte_interval=data)
        module.aux_data['alignment'] = gtirb.AuxData({after.referent: 64}, 'mapping<UUID,uint64_t>')
        WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual(after.referent.offset, 128)
        self.assertEqual(module.aux_data['alignment'].data[after.referent], 64)

    def test_other_table_reference_is_rejected_before_mutation(self):
        _, module, source, data, _, _ = self.fixture()
        data.symbolic_expressions[2] = gtirb.SymAddrConst(0, source.byte_interval.symbolic_expressions[0].symbol)
        before = bytes(data.contents), bytes(source.contents)
        with self.assert_left_narrow(module):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        self.assertEqual((bytes(data.contents), bytes(source.contents)), before)

    def test_incorrect_original_expression_is_rejected(self):
        _, module, source, data, _, _ = self.fixture()
        data.contents[1] = 2
        with self.assertRaisesRegex(ValueError, 'disagrees with its original lookup'):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])

    @unittest.skipUnless(all(shutil.which(x) for x in ('ddisasm', 'aarch64-linux-gnu-gcc', 'qemu-aarch64')),
                         'AArch64 frontend/toolchain required')
    def test_real_dispatch_survives_large_case_growth(self):
        self._run_real_dispatch()

    @unittest.skipUnless(all(shutil.which(x) for x in ('ddisasm', 'aarch64-linux-gnu-gcc', 'qemu-aarch64')),
                         'AArch64 frontend/toolchain required')
    def test_real_hoisted_partial_table_survives_large_case_growth(self):
        self._run_real_dispatch(hoisted=True)

    def _run_real_dispatch(self, hoisted=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            assembly = root / 'input.S'
            text = '''
.text
.global _start
.type _start,%function
_start:
 adrp x10,constant
 ldr q0,[x10,:lo12:constant]
 ldr w8,[sp]
 cmp w8,#1
 b.hi case0
 adrp x9,table
 add x9,x9,:lo12:table
 ldrb w9,[x9,w8,uxtw]
 adr x8,case0
 add x9,x8,w9,sxtb #2
 br x9
case0:
 mov x0,#17
 mov x8,#93
 svc #0
case1:
 mov x0,#23
 mov x8,#93
 svc #0
.size _start,.-_start
.section .rodata
.type table,%object
table: .byte (case0-case0)/4,(case1-case0)/4
.size table,.-table
.balign 16
.type constant,%object
constant: .quad 1,2
.size constant,.-constant
.section .note.GNU-stack,"",%progbits
'''
            if hoisted:
                begin = text.index('_start:\n')
                end = text.index('.size _start,.-_start')
                text = text[:begin] + '''_start:
 adrp x15,constant
 ldr q0,[x15,:lo12:constant]
 adrp x12,table
 add x10,x12,:lo12:table
 ldr w8,[sp]
 mov w7,#2
 nop
guard:
 cmp w8,#1
 b.hi case0
dispatch:
 ldrb w9,[x10,w8,uxtw]
 adr x11,case0
 add x9,x11,w9,sxtb #2
 br x9
case0:
 mov x0,#17
 b next
case1:
 mov x0,#23
next:
 subs w7,w7,#1
 b.ne guard
 mov x10,#0
 mov x8,#93
 svc #0
''' + text[end:]
            assembly.write_text(text)
            flags = ['-nostdlib', '-static', '-no-pie', '-Wl,--build-id=none', '-Wa,--fatal-warnings']
            subprocess.run(['aarch64-linux-gnu-gcc', *flags, str(assembly), '-o', str(root / 'original')],
                           check=True, capture_output=True)
            subprocess.run(['ddisasm', str(root / 'original'), '--ir', str(root / 'input.gtirb'), '-j', '1'],
                           check=True, capture_output=True)
            ir = gtirb.IR.load_protobuf(root / 'input.gtirb')
            module = ir.modules[0]
            if hoisted:
                table = next(module.symbols_named('table')).referent
                self.assertIn(table.offset, table.byte_interval.symbolic_expressions)
                del table.byte_interval.symbolic_expressions[table.offset]
                del module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(table.byte_interval, table.offset)]
                module.aux_data.setdefault('encodings', gtirb.AuxData({}, 'mapping<UUID,string>')).data[table] = 'ascii'
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
            # Model instrumentation growing a case beyond signed-byte range.
            block = next(module.symbols_named('case0')).referent
            edit_byte_interval(block.byte_interval, block.offset + 4, 0, bytes.fromhex('1f2003d5') * 512)
            ir.save_protobuf(root / 'grown.gtirb')
            subprocess.run([os.environ.get('PPRINTER_PATH', 'gtirb-pprinter'), '--ir', str(root / 'grown.gtirb'),
                            '--asm', str(root / 'grown.S')], check=True, capture_output=True)
            subprocess.run(['aarch64-linux-gnu-gcc', *flags, str(root / 'grown.S'), '-o', str(root / 'grown')],
                           check=True, capture_output=True)
            for argv, expected in (([], 23), (['extra'], 17)):
                result = subprocess.run(['qemu-aarch64', str(root / 'grown'), *argv], capture_output=True, timeout=10)
                self.assertEqual(result.returncode, expected, result.stderr)


if __name__ == '__main__':
    unittest.main()

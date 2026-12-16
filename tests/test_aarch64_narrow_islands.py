"""Decode marked islands in a linked ELF after introducing instrumented-code growth."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import gtirb
from elftools.elf.elffile import ELFFile
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_rewriting._modify.edit import edit_byte_interval
from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
from teapot.arch.aarch64.narrow_table_audit import RECORD, SECTION, audit_narrow_tables
from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
import test_widen_aarch64_byte_jump_tables as fixtures


class NarrowIslandTests(unittest.TestCase):
    def fixture(self, width=1, signed=True):
        ir, module, _, _, dispatch, data, entries, cases, suffix = (
            fixtures.WidenByteJumpTablesTests().loop_fixture(partial=True))
        text = dispatch.byte_interval
        # Use destructive ADD so the original code base is dead after dispatch.
        for offset, word in [(20, 0x38684949 if width == 1 else 0x78685949),
                             (28, 0x8b29896b + (0x2000 if width == 2 else 0)
                              if signed else 0x8b09096b), (32, 0xd61f0160)]:
            text.contents[offset:offset+4] = word.to_bytes(4, 'little')
        if width == 2:
            data.contents = bytes.fromhex('00000100') + b'end'
            data.size = len(data.contents)
            entries[0].size = entries[1].size = 2
            entries[1].offset = 2
            suffix.offset = 4
            data.symbolic_expressions[2] = data.symbolic_expressions.pop(1)
            sizes = module.aux_data['symbolicExpressionSizes'].data
            del sizes[gtirb.Offset(data, 1)]
            sizes[gtirb.Offset(data, 2)] = 2
        module.aux_data['elfSymbolInfo'] = gtirb.AuxData(
            {}, 'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
        data.section.flags.update({data.section.Flag.Loaded, data.section.Flag.Initialized, data.section.Flag.Readable})
        return ir, module, data, cases

    @staticmethod
    def prepare(module, markers=AArch64Architecture.MAGIC_WORDS):
        islands = NarrowTableIslands(markers)
        with patch.object(WidenAArch64ByteJumpTablesPass, '_validate_base_uses',
                          side_effect=ValueError('unproved byte jump-table base exit')):
            WidenAArch64ByteJumpTablesPass(islands=islands).end_module(module, [])
        return islands

    def test_frame_record_with_guarded_pointer_reload(self):
        from gtirb_rewriting._modify.edit import edit_byte_interval

        for change in (None, 'overwrite', 'escape', 'index'):
            with self.subTest(change=change):
                _, module, setup, _, dispatch, _, entries, _, _ = (
                    fixtures.WidenByteJumpTablesTests().loop_fixture(partial=True))
                interval = setup.byte_interval

                def insert(offset, *words):
                    edit_byte_interval(interval, offset, 0,
                                       b''.join(word.to_bytes(4, 'little') for word in words))

                # STP x29,x30,[sp,#-32]!; MOV x29,SP.
                insert(0, 0xa9be7bfd, 0x910003fd)
                setup.offset = 0
                setup.size = 20
                # STR x10,[SP,#16] saves the relocated address.
                setup_tail = [0xf9000bea]
                if change == 'overwrite':
                    setup_tail.append(0xb90017ff)  # STR WZR,[SP,#20] overlaps.
                if change == 'escape':
                    setup_tail.append(0xaa1d03e0)  # MOV x0,x29 copies the frame pointer.
                insert(setup.size, *setup_tail)
                setup.size += 4 * len(setup_tail)
                reload = 0xf9400be8 if change == 'index' else 0xf9400bea
                start = dispatch.offset
                insert(start, reload)
                dispatch.offset = start
                dispatch.size = 20

                if change:
                    with self.assertRaisesRegex(ValueError, 'unproved original table address or index bound'):
                        self.prepare(module)
                else:
                    islands = self.prepare(module)
                    self.assertEqual((len(islands.groups), islands.raw_count), (1, 1))
                    self.assertEqual([entry.size for entry in entries], [1, 1])

    def test_paired_spill_uses_the_frozen_frame_prefix(self):
        # First-lane store and reload encodings from the GCC input. Also
        # exercise the second lane and clobbers on the loop backedge.
        cases = [
            ('first lane', 0xa90807e0, 0, [], True),
            ('second lane', 0xa90783e1, 0, [], True),
            ('other register', 0xa90807e0, 1, [], False),
            ('write to adjacent lane', 0xa90807e0, 0, [0xf90047ff], True),
            ('different reaching store', 0xa90807e0, 0, [0xf90043e1], False),
            ('partial overwrite', 0xa90807e0, 0, [0xb90087ff], False),
            ('frame escape', 0xa90807e0, 0, [0x910203e3], False),
            ('address beyond the spill', 0xa90807e0, 0, [0x910223e3], True),
            # ADD X3,SP,#136 followed by STUR XZR,[X3,#-8] overwrites [SP,#128].
            ('derived overwrite', 0xa90807e0, 0, [0x910223e3, 0xf81f807f], False),
        ]
        for name, store, source, clobber, accepted in cases:
            with self.subTest(name=name):
                _, module, _, targets = self.fixture(width=2)
                interval = targets[0].byte_interval
                members, = module.aux_data['functionBlocks'].data.values()
                setup, guard, dispatch = sorted(members, key=lambda b: b.offset)[:3]

                self.insert_words(setup, 0, 0xa9b77bfd, 0x910003fd)
                # ADD Xsource,X12,:lo12:table
                interval.contents[12:16] = (0x91000180 | source).to_bytes(4, 'little')
                self.insert_words(setup, setup.size, store)
                if clobber:
                    self.insert_words(targets[1], 0, *clobber)
                # Preserve the small fixture's two-entry unsigned guard.
                interval.contents[guard.offset:guard.offset+4] = (0x7100045f).to_bytes(4, 'little')
                self.insert_words(dispatch, 0, 0xf94043e0)  # LDR X0,[SP,#128]
                pos = dispatch.offset + 4
                words = (0x78625800, 0x10000061, 0x8b20a820, 0xd61f0000)
                interval.contents[pos:pos+16] = b''.join(word.to_bytes(4, 'little') for word in words)
                islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS)
                widening = WidenAArch64ByteJumpTablesPass(islands=islands)
                if accepted:
                    widening.end_module(module, [])
                    self.assertEqual(len(islands.groups), 1)
                    self.assertEqual([s.referent for s in islands.groups[0][2]], targets)
                else:
                    with self.assertRaisesRegex(ValueError, 'unproved original table address or index bound'):
                        widening.end_module(module, [])

    def test_frame_pointer_reload_preserves_independent_index_guard(self):
        # LDUR X1,[X29,#-24]; LDRH W1,[X1,W0,UXTW #1]. A reload
        # into X0 overwrites the checked index, even with the same slot.
        for reload, count in ((0xf85e83a1, 2), (0xf85e83a0, None)):
            with self.subTest(reload=hex(reload)):
                _, module, _, guard, dispatch, *_ = fixtures.WidenByteJumpTablesTests().loop_fixture()
                interval = dispatch.byte_interval
                interval.contents[guard.offset:guard.offset+4] = (0x7100041f).to_bytes(4, 'little')
                start = dispatch.offset
                edit_byte_interval(interval, start, 0, reload.to_bytes(4, 'little'))
                dispatch.offset = start
                dispatch.size += 4
                decoder = GtirbInstructionDecoder(module.isa)
                self.assertEqual(WidenAArch64ByteJumpTablesPass._index_bound(
                    dispatch, 1, 0x78605821, lambda b: tuple(decoder.get_instructions(b)),
                    allow_stack_reload=True), count)

    @staticmethod
    def insert_words(block, offset, *words):
        pos = block.offset + offset
        data = b''.join(word.to_bytes(4, 'little') for word in words)
        edit_byte_interval(block.byte_interval, pos, 0, data)
        if offset == 0:
            block.offset = pos
        block.size += len(data)

    def test_fp_relative_slot_uses_the_frozen_prefix(self):
        # With SP = FP-32, [FP-24,FP-16) is [SP+8,SP+16).
        for name, disp, extra, accepted in [
                ('fixed FP-relative spill', -24, [], True),
                ('pointer at the end', -24, [0x910043e3], True),   # ADD x3,sp,#16
                ('pointer into the spill', -24, [0x910023e3], False),
                ('partial overwrite through SP', -24, [0xb9000fff], False),  # STR wzr,[sp,#12]
                ('saved frame record', 0, [], False),
                ('below SP', -40, [], False)]:
            with self.subTest(name=name):
                _, module, _, cases = self.fixture(width=2)
                members, = module.aux_data['functionBlocks'].data.values()
                setup, _, dispatch = sorted(members, key=lambda b: b.address)[:3]
                self.insert_words(setup, 0, 0xa9be7bfd, 0xd503201f, 0x910003fd, 0xd10083ff)
                operand = ((disp & 511) << 12) | (29 << 5) | 10
                self.insert_words(setup, setup.size, 0xf8000000 | operand, *extra)
                self.insert_words(dispatch, 0, 0xf8400000 | operand)
                if accepted:
                    result = self.prepare(module)
                    self.assertEqual([s.referent for s in result.groups[0][2]], cases)
                else:
                    with self.assertRaisesRegex(ValueError, 'unproved original table address or index bound'):
                        self.prepare(module)

    def test_matching_restore_moves_epilogue_reads_out_of_the_spill(self):
        for restore, accepted in ((0x910103ff, True), (0x910083ff, False)):
            with self.subTest(restore=hex(restore)):
                _, module, _, cases = self.fixture(width=2)
                members, = module.aux_data['functionBlocks'].data.values()
                setup, guard, dispatch = sorted(members, key=lambda b: b.address)[:3]
                # The NOP separates the frame push and capture. Locals take another 64 bytes.
                self.insert_words(setup, 0, 0xa9bc7bfd, 0xd503201f, 0x910003fd, 0xd10103ff)
                self.insert_words(setup, setup.size, 0xf9000bea)  # STR x10,[sp,#16]
                self.insert_words(dispatch, 0, 0xf9400bea)
                # ADD sp,sp,#restore / LDP x19,x20,[sp,#16] / frame pop / RET
                words = (restore, 0xa94153f3, 0xa8c47bfd, 0xd65f03c0)
                interval = gtirb.ByteInterval(section=setup.section, address=0x1800,
                                              contents=b''.join(w.to_bytes(4,'little') for w in words))
                epilogue = gtirb.CodeBlock(byte_interval=interval, size=len(interval.contents))
                members.add(epilogue)
                edge, = [e for e in guard.outgoing_edges if e.target is cases[1]]
                module.ir.cfg.discard(edge)
                module.ir.cfg.add(gtirb.Edge(guard, epilogue, edge.label))
                if accepted:
                    self.assertEqual(len(self.prepare(module).groups), 1)
                else:
                    with self.assertRaisesRegex(ValueError, 'unproved original table address or index bound'):
                        self.prepare(module)

    def test_interior_targets_split_after_all_fields_are_proved(self):
        for change in ('two cuts', 'unproved field', 'relocation in prefix', 'shared code'):
            with self.subTest(change=change):
                _, module, data, cases = self.fixture()
                members, = module.aux_data['functionBlocks'].data.values()
                dispatch, = [b for b in members if b.size == 16]
                words = (0xaa0003f3, 0xaa0103f4, 0xeb1c035f, 0xd65f03c0)
                original = b''.join(w.to_bytes(4, 'little') for w in words)
                interval = gtirb.ByteInterval(section=dispatch.section, address=cases[0].address + 0x80,
                                              contents=original)
                owner = gtirb.CodeBlock(size=len(original), byte_interval=interval)
                members.add(owner)
                data.contents[:2] = bytes([33, 34])
                data.symbolic_expressions.clear()
                module.aux_data['symbolicExpressionSizes'].data.pop(gtirb.Offset(data, 1))
                masks = module.aux_data['liveRegisterSets'].data
                masks[gtirb.Offset(owner, 4)] = 0x10
                masks[gtirb.Offset(owner, 8)] = 0x20
                if change == 'unproved field':
                    data.contents[1] = 72
                elif change == 'relocation in prefix':
                    symbol = next(module.symbols_named('loop_case0'))
                    interval.symbolic_expressions[0] = gtirb.SymAddrConst(0, symbol)
                elif change == 'shared code':
                    from uuid import uuid4
                    module.aux_data['functionBlocks'].data[uuid4()] = {owner}
                if change != 'two cuts':
                    with self.assertRaisesRegex(ValueError, 'does not resolve'):
                        self.prepare(module)
                    self.assertEqual((set(interval.blocks), bytes(owner.contents)), ({owner}, original))
                    continue
                islands = self.prepare(module)
                head, middle, tail = sorted(interval.blocks, key=lambda b: b.offset)
                self.assertIs(head, owner)
                self.assertEqual([head.size, middle.size, tail.size], [4, 4, 8])
                self.assertEqual(bytes(interval.contents), original)
                self.assertEqual([s.referent for s in islands.groups[0][2]], [middle, tail])
                masks = module.aux_data['liveRegisterSets'].data
                self.assertEqual([masks[gtirb.Offset(b, 0)] for b in (middle, tail)], [0x10, 0x20])
                self.assertTrue({middle, tail} <= members)
                fallthrough = gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)
                indirect = gtirb.Edge.Label(gtirb.Edge.Type.Branch, direct=False)
                for source, target, label in [(head, middle, fallthrough), (middle, tail, fallthrough),
                                               (dispatch, middle, indirect), (dispatch, tail, indirect)]:
                    self.assertIn(gtirb.Edge(source, target, label), module.ir.cfg)

    def test_invalid_raw_case_is_refused(self):
        _, module, data, _ = self.fixture()
        data.contents[0] = 73
        with self.assertRaisesRegex(ValueError, 'entry 0 does not resolve'):
            self.prepare(module)

    def dense(self, count, signed):
        ir, module, data, cases = self.fixture(signed=signed)
        text = cases[0].byte_interval
        members = next(iter(module.aux_data['functionBlocks'].data.values()))
        dispatch = next(b for b in members if b.offset == 20)
        word = 0x7100011f | (count - 1) << 10
        text.contents[12:16] = word.to_bytes(4, 'little')
        text.contents += (0xd65f03c0).to_bytes(4, 'little') * (count - 2)
        text.size = len(text.contents)
        for i in range(2, count):
            block = gtirb.CodeBlock(byte_interval=text, offset=36+4*i, size=4)
            members.add(block)
            cases.append(block)
            ir.cfg.add(gtirb.Edge(dispatch, block, gtirb.Edge.Label(gtirb.Edge.Type.Branch, direct=False)))
        suffix = next(b for b in data.blocks if b.offset == 2)
        suffix.offset = count
        data.contents = bytes(range(count)) + b'end'
        data.size = len(data.contents)
        gtirb.DataBlock(byte_interval=data, offset=2, size=count-2)
        return ir, module, data, cases

    def test_capacity_uses_both_ends(self):
        for signed in (True, False):
            with self.subTest(signed=signed):
                _, module, data, cases = self.dense(86, signed)
                islands = self.prepare(module)
                islands.emit(module, require_marked_targets=False)
                offsets = [(e.symbol1.referent.address-e.symbol2.referent.address)//4
                           for _, e in sorted(data.symbolic_expressions.items())]
                self.assertEqual(offsets, list(range(-128, 128, 3)) if signed else list(range(0, 256, 3)))
                _, module, _, _ = self.dense(87, signed)
                with self.assertRaisesRegex(ValueError, '87 distinct targets exceed marked-stub capacity 86'):
                    self.prepare(module)

    def test_same_table_with_both_extensions_uses_all_86_slots(self):
        from dataclasses import replace
        _, module, _, _ = self.dense(86, signed=True)
        islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS)
        widening = WidenAArch64ByteJumpTablesPass()
        (lookup, table), = islands.snapshot(module, widening)
        dispatch = lookup.dispatch
        other = gtirb.ByteInterval(section=dispatch.section, address=0x4000,
                                   contents=bytes(dispatch.contents))
        unsigned = replace(lookup, signed=False,
                           dispatch=gtirb.CodeBlock(byte_interval=other, size=dispatch.size))
        pos = unsigned.add_offset
        word = int.from_bytes(other.contents[pos:pos+4], 'little') & ~(1 << 15)
        other.contents[pos:pos+4] = word.to_bytes(4, 'little')
        other_table = islands._original_table(module, unsigned, widening)
        islands.prepare(module, [(lookup,table),(unsigned,other_table)], widening)
        islands.emit(module, require_marked_targets=False)
        self.assertEqual(int.from_bytes(dispatch.contents[pos:pos+4], 'little'), word)
        self.assertEqual(len(islands.groups), 1)

    def test_shared_base_and_fallthrough(self):
        from dataclasses import replace
        ir, module, data, cases = self.fixture()
        islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS)
        widening = WidenAArch64ByteJumpTablesPass()
        (lookup, table), = islands.snapshot(module, widening)
        # Another dispatch reads another array against the very same code base.
        second_data = gtirb.ByteInterval(section=data.section, address=0x3000, contents=bytes([1,0]))
        gtirb.DataBlock(byte_interval=second_data, size=2)
        second_code = gtirb.ByteInterval(section=cases[0].section, address=0x4000,
                                          contents=bytes(lookup.dispatch.contents))
        second_lookup = replace(lookup, dispatch=gtirb.CodeBlock(byte_interval=second_code, size=16),
                                table=second_data.address)
        second_table = islands._original_table(module, second_lookup, widening)
        islands.prepare(module, [(lookup,table),(second_lookup,second_table)], widening)
        text = cases[0].byte_interval
        before = cases[0].offset
        islands.emit(module, require_marked_targets=False)
        # A physical arrival at the old first case executes two harmless
        # markers and a skip directly to the original body. Public labels follow it.
        self.assertEqual(bytes(text.contents[before:before+8]),
                         b''.join(w.to_bytes(4,'little') for w in AArch64Architecture.MAGIC_WORDS))
        self.assertIs(text.symbolic_expressions[before+8].symbol.referent, cases[0])
        self.assertIs(next(module.symbols_named('loop_case0')).referent, cases[0])
        self.assertIsNot(data.symbolic_expressions[0].symbol2, second_data.symbolic_expressions[0].symbol2)
        self.assertEqual(len(islands.groups), 2)

    @unittest.skipUnless(shutil.which('gtirb-pprinter'), 'requires GTIRB printer')
    def test_linked_field_to_stub_to_case(self):
        from teapot.arch.aarch64.bti import AArch64BTIArchitecture
        for width, signed, arch in [(1, True, AArch64Architecture), (1, False, AArch64Architecture),
                                    (2, True, AArch64Architecture), (2, False, AArch64BTIArchitecture)]:
            with self.subTest(width=width, signed=signed, arch=arch), tempfile.TemporaryDirectory() as temp:
                ir, module, data, cases = self.fixture(width, signed)
                islands = self.prepare(module, arch.MAGIC_WORDS)
                self.assertEqual((len(islands.groups), islands.raw_count), (1, 1))
                self.assertFalse(islands.insertions)
                # Place the original second case beyond either narrow extension.
                interval = cases[0].byte_interval
                pos = cases[1].offset
                gap = 4 * (256**width)
                interval.contents = interval.contents[:pos] + bytes(gap) + interval.contents[pos:]
                interval.size = len(interval.contents)
                cases[1].offset += gap
                gtirb.DataBlock(offset=pos, size=gap, byte_interval=interval)
                islands.emit(module, require_marked_targets=False)
                root = Path(temp)
                ir.save_protobuf(root / 't.gtirb')
                for args in [
                    ['gtirb-pprinter', '--ir', 't.gtirb', '--asm', 't.S', '--policy', 'complete', '--shared', 'no'],
                    ['aarch64-linux-gnu-as', '--fatal-warnings', 't.S', '-o', 't.o'],
                    ['aarch64-linux-gnu-ld', '-e', 'test_function', 't.o', '-o', 't']]:
                    result = subprocess.run(args, cwd=root, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                with (root / 't').open('rb') as stream:
                    elf = ELFFile(stream)
                    self.assertEqual(audit_narrow_tables(elf), 2)
                    _, _, origin, _ = RECORD.unpack_from(elf.get_section_by_name(SECTION).data())
                    text = elf.get_section_by_name('.text')
                    stub = origin - text['sh_addr'] + text['sh_offset']
                # Both fields in this small fixture dispatch forwards. The
                # first stub sits exactly at the arithmetic origin.
                for delta, broken, diagnostic in [(0, 0xd503201f, 'invalid marked stub'),
                                                  (8, 0x14000000, 'narrow table mismatch')]:
                    from io import BytesIO
                    blob = bytearray((root / 't').read_bytes())
                    blob[stub+delta:stub+delta+4] = broken.to_bytes(4, 'little')
                    with self.assertRaisesRegex(ValueError, diagnostic):
                        audit_narrow_tables(ELFFile(BytesIO(blob)))

"""Decode marked islands in a linked ELF after introducing instrumented-code growth."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import gtirb
from elftools.elf.elffile import ELFFile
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

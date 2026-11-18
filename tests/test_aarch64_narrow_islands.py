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
from teapot.arch.aarch64.narrow_table_audit import audit_narrow_tables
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

    def test_invalid_raw_case_is_refused(self):
        _, module, data, _ = self.fixture()
        data.contents[0] = 73
        with self.assertRaisesRegex(ValueError, 'entry 0 does not resolve'):
            self.prepare(module)

    @unittest.skipUnless(shutil.which('gtirb-pprinter'), 'requires GTIRB printer')
    def test_linked_field_to_stub_to_case(self):
        for width, signed in [(1, True), (1, False), (2, True), (2, False)]:
            with self.subTest(width=width, signed=signed), tempfile.TemporaryDirectory() as temp:
                ir, module, data, cases = self.fixture(width, signed)
                islands = self.prepare(module)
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
                    self.assertEqual(audit_narrow_tables(ELFFile(stream)), 2)

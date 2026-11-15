"""Signed range errors can assemble without warnings; the final decode must fail."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
import gtirb
from teapot.arch.aarch64.narrow_table_audit import audit_narrow_tables


@unittest.skipUnless(shutil.which('aarch64-linux-gnu-as'), 'requires AArch64 binutils')
class NarrowTableAuditTests(unittest.TestCase):
    def test_gtirb_audit_survives_print_assemble_link(self):
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from unittest.mock import patch
        from test_widen_aarch64_byte_jump_tables import WidenByteJumpTablesTests
        from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
        ir, module, _, data, _, _ = WidenByteJumpTablesTests().fixture(True, True)
        module.aux_data['elfSymbolInfo'] = gtirb.AuxData({}, 'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
        data.section.flags.update({data.section.Flag.Loaded, data.section.Flag.Initialized, data.section.Flag.Readable})
        with patch.object(WidenAArch64ByteJumpTablesPass, '_validate_base_uses',
                          side_effect=ValueError('unproved byte jump-table base exit')):
            WidenAArch64ByteJumpTablesPass().end_module(module, [])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ir.save_protobuf(root / 'field.gtirb')
            subprocess.run(['gtirb-pprinter', '--ir', str(root / 'field.gtirb'), '--asm', str(root / 'field.S'),
                            '--policy', 'complete', '--shared', 'no'], check=True)
            subprocess.run(['aarch64-linux-gnu-as', '--fatal-warnings', str(root / 'field.S'),
                            '-o', str(root / 'field.o')], check=True, capture_output=True)
            subprocess.run(['aarch64-linux-gnu-ld', '-e', 'test_function', str(root / 'field.o'),
                            '-o', str(root / 'field')], check=True, capture_output=True)
            with (root / 'field').open('rb') as stream:
                elf = ELFFile(stream)
                self.assertEqual(audit_narrow_tables(elf), 2)
                self.assertFalse(elf.get_section_by_name('.teapot_narrow_table_audit')['sh_flags'] & 2)

    def test_signed_boundaries_and_silent_wrap(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for width, limit in [(1, 128), (2, 32768)]:
                for value in [-limit - 1, -limit, limit - 1, limit]:
                    with self.subTest(width=width, value=value):
                        source = root / 'field.S'
                        source.write_text(f'''
.text
.globl _start
_start: ret
.set code_base, 0x800000
.set intended_target, code_base + ({value}) * 4
.data
field: .{'byte' if width == 1 else 'short'} (intended_target-code_base)/4
.section .teapot_narrow_table_audit,"",@progbits
.quad field, intended_target, code_base, {width}
''')
                        subprocess.run(['aarch64-linux-gnu-as', '--fatal-warnings', str(source),
                                        '-o', str(root / 'field.o')], check=True, capture_output=True)
                        subprocess.run(['aarch64-linux-gnu-ld', str(root / 'field.o'),
                                        '-o', str(root / 'field')], check=True, capture_output=True)
                        with (root / 'field').open('rb') as stream:
                            elf = ELFFile(stream)
                            if -limit <= value < limit:
                                self.assertEqual(audit_narrow_tables(elf), 1)
                            else:
                                with self.assertRaisesRegex(ValueError, 'signed narrow table mismatch'):
                                    audit_narrow_tables(elf)


if __name__ == '__main__':
    unittest.main()

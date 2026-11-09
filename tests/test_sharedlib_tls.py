"""Executable TLS admission: Local-Exec and Initial-Exec only, with an unchanged linked TLS layout."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from tools.sharedlib import convert

PROVIDER = r'''
__thread int external_tls __attribute__((tls_model("initial-exec"))) = 19;
'''
EXECUTABLE = r'''
#include <stdio.h>
extern __thread int external_tls __attribute__((tls_model("initial-exec")));
__thread int local_init = 7;
__thread int local_zero;
__thread int own_ie __attribute__((tls_model("initial-exec"))) = 13;
EXTRA
int main(void) { printf("%d\n", local_init + local_zero + own_ie + external_tls); return 0; }
'''


@unittest.skipUnless(shutil.which('gcc'), 'requires an x64 ELF compiler')
class ExecutableTlsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / 'provider.c').write_text(PROVIDER)
        subprocess.run(['gcc', '-O2', '-shared', '-fPIC', str(self.root / 'provider.c'), '-Wl,-soname,libprovider.so',
                        '-o', str(self.root / 'libprovider.so')], check=True, capture_output=True)

    def executable(self, name, extra=''):
        source = self.root / (name + '.c')
        source.write_text(EXECUTABLE.replace('EXTRA', extra))
        output = self.root / name
        subprocess.run(['gcc', '-O2', '-no-pie', '-Wl,--emit-relocs', str(source), '-L' + str(self.root),
                        '-lprovider', '-o', str(output)], check=True, capture_output=True)
        return output

    def test_executable_le_and_ie_are_admitted_with_their_layout(self):
        record = convert.inspect(self.executable('main'), 'executable')
        layout = record['tls_layout']
        self.assertEqual((layout['filesz'], layout['memsz']), (8, 12))
        self.assertEqual({name for name, _ in layout['symbols']}, {'local_init', 'local_zero', 'own_ie'})
        self.assertEqual(record['relocation_types'].get(18), 1)  # R_X86_64_TPOFF64 for external_tls

    def test_selected_library_tls_stays_refused(self):
        with self.assertRaisesRegex(convert.Unsupported, '^TLS_SECTION'):
            convert.inspect(self.root / 'libprovider.so', 'selected')

    def test_dynamic_tls_models_are_refused(self):
        # Turn the executable's IE GOT relocation into a General-Dynamic DTPMOD64.
        original = self.executable('main')
        patched = self.root / 'dtpmod'
        data = bytearray(original.read_bytes())
        with original.open('rb') as stream:
            elf = ELFFile(stream)
            dyn = elf.get_section_by_name('.rela.dyn')
            index = next(i for i, r in enumerate(dyn.iter_relocations()) if r['r_info_type'] == 18)
            offset = dyn['sh_offset'] + index * dyn['sh_entsize'] + 8
        info = struct.unpack_from('<Q', data, offset)[0]
        struct.pack_into('<Q', data, offset, (info & ~0xffffffff) | 16)
        patched.write_bytes(bytes(data))
        with self.assertRaisesRegex(convert.Unsupported, '^UNSUPPORTED_TLS_MODEL'):
            convert.inspect(patched, 'executable')

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'requires an AArch64 compiler')
    def test_section_anchors_are_not_variables(self):
        # GCC's AArch64 .LANCHOR section anchors stay in .symtab with --emit-relocs.
        source = self.root / 'anchors.c'
        source.write_text(EXECUTABLE.replace('EXTRA', '').replace('external_tls', '0').replace(
            'extern __thread int 0 __attribute__((tls_model("initial-exec")));', ''))
        output = self.root / 'anchors'
        subprocess.run(['aarch64-linux-gnu-gcc', '-O2', '-no-pie', '-Wl,--emit-relocs', str(source), '-o', str(output)],
                       check=True, capture_output=True)
        with output.open('rb') as stream:
            elf = ELFFile(stream)
            names = {s.name for s in elf.get_section_by_name('.symtab').iter_symbols() if s['st_info']['type'] == 'STT_TLS'}
            layout = convert.tls_layout(elf)
        self.assertTrue(any(name.startswith('.LANCHOR') for name in names))
        kept = {name for name, _ in layout['symbols']}
        self.assertLessEqual({'local_init', 'local_zero', 'own_ie'}, kept)
        self.assertFalse(any(name.startswith('.L') for name in kept))

    def test_linked_layout_must_match(self):
        original = self.executable('main')
        record = convert.inspect(original, 'executable')
        with original.open('rb') as stream:
            convert.validate_linked_tls(ELFFile(stream), record)
        # One more variable before the others moves every TP offset.
        moved = self.executable('moved', '__thread long first = 1;')
        with moved.open('rb') as stream, self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            convert.validate_linked_tls(ELFFile(stream), record)


if __name__ == '__main__':
    unittest.main()

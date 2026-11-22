"""Executable TLS admission: Local-Exec and Initial-Exec only, with an unchanged linked TLS layout."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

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
        self.assertEqual({name for name, _, _ in layout['symbols']}, {'local_init', 'local_zero', 'own_ie'})
        self.assertEqual(record['relocation_types'].get(18), 1)  # R_X86_64_TPOFF64 for external_tls

    def test_selected_library_tls_stays_refused(self):
        with self.assertRaisesRegex(convert.Unsupported, '^TLS_SECTION'):
            convert.inspect(self.root / 'libprovider.so', 'selected')

    def patched_ie_relocation(self, name, entry):
        """The executable with its IE GOT relocation replaced by entry(offset, info, addend)."""
        original = self.executable('main')
        data = bytearray(original.read_bytes())
        with original.open('rb') as stream:
            elf = ELFFile(stream)
            dyn = elf.get_section_by_name('.rela.dyn')
            index = next(i for i, r in enumerate(dyn.iter_relocations()) if r['r_info_type'] == 18)
            position = dyn['sh_offset'] + index * dyn['sh_entsize']
        struct.pack_into('<QQq', data, position, *entry(*struct.unpack_from('<QQq', data, position)))
        (self.root / name).write_bytes(bytes(data))
        return self.root / name

    def test_dynamic_tls_models_are_refused(self):
        # A General-Dynamic DTPMOD64 in place of the IE GOT relocation.
        patched = self.patched_ie_relocation('dtpmod', lambda o, i, a: (o, (i & ~0xffffffff) | 16, a))
        with self.assertRaisesRegex(convert.Unsupported, '^UNSUPPORTED_TLS_MODEL'):
            convert.inspect(patched, 'executable')

    def test_only_an_all_zero_none_relocation_is_admitted(self):
        # GNU ld leaves an all-zero R_*_NONE for an IE GOT slot it resolved statically.
        convert.inspect(self.patched_ie_relocation('none', lambda o, i, a: (0, 0, 0)), 'executable')
        with self.assertRaisesRegex(convert.Unsupported, '^UNSUPPORTED_RELOCATION'):
            convert.inspect(self.patched_ie_relocation('none-at', lambda o, i, a: (o, 0, 0)), 'executable')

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
        kept = {name for name, _, _ in layout['symbols']}
        self.assertLessEqual({'local_init', 'local_zero', 'own_ie'}, kept)
        self.assertFalse(any(name.startswith('.L') for name in kept))

    def test_disambiguated_duplicate_names_keep_the_layout(self):
        # Two files each define a static __thread "dup"; the frontend renames
        # the second one dup_disambig_<address>_<n> in the reconstruction.
        def build(name, second):
            (self.root / 'one.c').write_text('static __thread int dup = 1; int one(void) { return ++dup; }\n')
            (self.root / 'two.c').write_text(f'static __thread int {second} = 2; int two(void) {{ return ++{second}; }}\n'
                                             'int one(void); int main(void) { return one() + two(); }\n')
            output = self.root / name
            subprocess.run(['gcc', '-O2', '-no-pie', str(self.root / 'one.c'), str(self.root / 'two.c'), '-o', str(output)],
                           check=True, capture_output=True)
            return output
        record = convert.inspect(build('dup', 'dup'), 'executable')
        self.assertEqual([name for name, _, _ in record['tls_layout']['symbols']], ['dup', 'dup'])
        with build('renamed', 'dup_disambig_0x405004_0').open('rb') as stream:
            convert.validate_linked_tls(ELFFile(stream), record)

    def test_linked_layout_must_match(self):
        original = self.executable('main')
        record = convert.inspect(original, 'executable')
        with original.open('rb') as stream:
            convert.validate_linked_tls(ELFFile(stream), record)
        # One more variable before the others moves every TP offset.
        moved = self.executable('moved', '__thread long first = 1;')
        with moved.open('rb') as stream, self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            convert.validate_linked_tls(ELFFile(stream), record)

    def test_pinned_fuzzer_tls_is_admitted_only_in_a_tls_free_executable(self):
        (self.root / 'fuzz.c').write_text('static __thread unsigned long state[2];\n'
                                          'unsigned long fuzz_next(void) { return ++state[0]; }\n')
        subprocess.run(['gcc', '-O2', '-c', str(self.root / 'fuzz.c'), '-o', str(self.root / 'fuzz.o')], check=True)
        archive = self.root / 'libfuzz.a'
        subprocess.run(['ar', 'rcs', str(archive), str(self.root / 'fuzz.o')], check=True)
        (self.root / 'plain.c').write_text('int main(void) { return 0; }\n')
        plain = self.root / 'plain'
        subprocess.run(['gcc', '-O2', '-no-pie', str(self.root / 'plain.c'), '-o', str(plain)], check=True)
        record = convert.inspect(plain, 'executable')
        self.assertIsNone(record.get('tls_layout'))

        def link(name, sources):
            output = self.root / name
            subprocess.run(['gcc', '-O2', '-no-pie', *map(str, sources), '-Wl,-u,fuzz_next', str(archive),
                            '-o', str(output)], check=True, capture_output=True)
            return output
        fuzzed = link('fuzzed', [self.root / 'plain.c'])
        with fuzzed.open('rb') as stream, self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            convert.validate_linked_tls(ELFFile(stream), record)
        with self.assertRaisesRegex(ValueError, 'not a pinned fuzzer archive'):
            convert.fuzzer_archive_tls([archive])
        with mock.patch.dict(convert.FUZZER_ARCHIVE_TLS, {convert.sha(archive): (('state', 16),)}):
            allowed = convert.fuzzer_archive_tls([archive])
        with fuzzed.open('rb') as stream:
            convert.validate_linked_tls(ELFFile(stream), record, allowed)
        # Any other TLS still fails, and so does the executable's own TLS block.
        (self.root / 'other.c').write_text('__thread long other;\nint main(void) { return other; }\n')
        with link('other', [self.root / 'other.c']).open('rb') as stream, \
                self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            convert.validate_linked_tls(ELFFile(stream), record, allowed)
        main = self.executable('main')
        with link('main-fuzzed', [self.root / 'main.c', '-L' + str(self.root), '-lprovider']).open('rb') as stream, \
                self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            convert.validate_linked_tls(ELFFile(stream), convert.inspect(main, 'executable'), allowed)


if __name__ == '__main__':
    unittest.main()

"""Executable TLS admission: Local-Exec and Initial-Exec only, with an unchanged linked TLS layout."""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from elftools.elf.elffile import ELFFile

from teapot.components import common, inspection, linked_tls, tls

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
        record = inspection.inspect(self.executable('main'), 'executable')
        layout = record['tls_layout']
        self.assertEqual((layout['filesz'], layout['memsz']), (8, 12))
        self.assertEqual({name for name, _, _ in layout['symbols']}, {'local_init', 'local_zero', 'own_ie'})
        self.assertEqual(record['relocation_types'].get(18), 1)  # R_X86_64_TPOFF64 for external_tls

    def test_selected_library_exported_tls_stays_refused(self):
        # Its own private TLS is merged (test_sharedlib_library_tls); an exported variable is not.
        with self.assertRaisesRegex(common.Unsupported, '^TLS_SYMBOL'):
            inspection.inspect(self.root / 'libprovider.so', 'selected')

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
        with self.assertRaisesRegex(common.Unsupported, '^UNSUPPORTED_TLS_MODEL'):
            inspection.inspect(patched, 'executable')

    def test_only_an_all_zero_none_relocation_is_admitted(self):
        # GNU ld leaves an all-zero R_*_NONE for an IE GOT slot it resolved statically.
        inspection.inspect(self.patched_ie_relocation('none', lambda o, i, a: (0, 0, 0)), 'executable')
        with self.assertRaisesRegex(common.Unsupported, '^UNSUPPORTED_RELOCATION'):
            inspection.inspect(self.patched_ie_relocation('none-at', lambda o, i, a: (o, 0, 0)), 'executable')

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
            layout = tls.tls_layout(elf)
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
        record = inspection.inspect(build('dup', 'dup'), 'executable')
        self.assertEqual([name for name, _, _ in record['tls_layout']['symbols']], ['dup', 'dup'])
        with build('renamed', 'dup_disambig_0x405004_0').open('rb') as stream:
            linked_tls.validate_linked_tls(ELFFile(stream), record)

    def test_linked_layout_must_match(self):
        original = self.executable('main')
        record = inspection.inspect(original, 'executable')
        with original.open('rb') as stream:
            linked_tls.validate_linked_tls(ELFFile(stream), record)
        # One more variable before the others moves every TP offset.
        moved = self.executable('moved', '__thread long first = 1;')
        with moved.open('rb') as stream, self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            linked_tls.validate_linked_tls(ELFFile(stream), record)

    def test_pinned_fuzzer_tls_requires_a_matching_layout(self):
        (self.root / 'fuzz.c').write_text('static __thread unsigned long state[2];\n'
                                          'unsigned long fuzz_next(void) { return ++state[0]; }\n')
        subprocess.run(['gcc', '-O2', '-c', str(self.root / 'fuzz.c'), '-o', str(self.root / 'fuzz.o')], check=True)
        archive = self.root / 'libfuzz.a'
        subprocess.run(['ar', 'rcs', str(archive), str(self.root / 'fuzz.o')], check=True)
        (self.root / 'plain.c').write_text('int main(void) { return 0; }\n')
        plain = self.root / 'plain'
        subprocess.run(['gcc', '-O2', '-no-pie', str(self.root / 'plain.c'), '-o', str(plain)], check=True)
        record = inspection.inspect(plain, 'executable')
        self.assertIsNone(record.get('tls_layout'))

        def link(name, sources):
            output = self.root / name
            subprocess.run(['gcc', '-O2', '-no-pie', *map(str, sources), '-Wl,-u,fuzz_next', str(archive),
                            '-o', str(output)], check=True, capture_output=True)
            return output
        fuzzed = link('fuzzed', [self.root / 'plain.c'])
        with fuzzed.open('rb') as stream, self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            linked_tls.validate_linked_tls(ELFFile(stream), record)
        with self.assertRaisesRegex(ValueError, 'not a pinned fuzzer archive'):
            linked_tls.fuzzer_archive_tls([archive])
        with mock.patch.dict(linked_tls.FUZZER_ARCHIVE_TLS, {common.sha(archive): (('state', 16),)}):
            allowed = linked_tls.fuzzer_archive_tls([archive])
        with fuzzed.open('rb') as stream:
            linked_tls.validate_linked_tls(ELFFile(stream), record, allowed)
        # Refuse unknown archive variables and the default link that moves main's block.
        (self.root / 'other.c').write_text('__thread long other;\nint main(void) { return other; }\n')
        with link('other', [self.root / 'other.c']).open('rb') as stream, \
                self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            linked_tls.validate_linked_tls(ELFFile(stream), record, allowed)
        main = self.executable('main')
        with link('main-fuzzed', [self.root / 'main.c', '-L' + str(self.root), '-lprovider']).open('rb') as stream, \
                self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
            linked_tls.validate_linked_tls(ELFFile(stream), inspection.inspect(main, 'executable'), allowed)


class MixedArchiveTlsTests(unittest.TestCase):
    def check_link(self, cc, isa, ld, initialized):
        from teapot.components.layout import component_layout

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(*argv):
                result = subprocess.run(argv, cwd=root, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, f'{argv}\n{result.stderr}')

            def layout(binary):
                with (root / binary).open('rb') as stream:
                    return tls.tls_layout(ELFFile(stream))

            def validate(binary, allowed=None):
                with (root / binary).open('rb') as stream:
                    linked_tls.validate_linked_tls(ELFFile(stream), record, allowed)

            # Use fixed TP displacements as reconstructed Local-Exec code can.
            offset = -8 if isa == 'X64' else 0
            initial = 7 if initialized else 0
            (root / 'main.c').write_text(f"""
                __thread int a = {initial};
                __thread int b;
                int main(void) {{
                    volatile int *p = (int *)((char *)__builtin_thread_pointer() + ({offset}));
                    b = 13;
                    return p[0] != {initial} || p[1] != 13;
                }}
            """)
            (root / 'support.c').write_text("""
                __thread char state[40] __attribute__((aligned(32)));
                int support(void) { return ++state[0]; }
            """)
            (root / 'guard.s').write_text('.section .teapot_component_guards.test,"aw"\n'
                                         '.globl __guard_start__teapot___test\n__guard_start__teapot___test:\n')
            run(cc, '-c', 'guard.s', '-o', 'guard.o')
            run(cc, '-c', 'main.c', '-o', 'component-000.o')
            run(cc, '-c', '-fdata-sections', 'support.c', '-o', 'support.o')
            run('ar', 'rcs', 'libsupport.a', 'support.o')
            linker = [cc, '-fuse-ld=' + ld]
            if ld == 'lld':
                linker.append('-B' + str(Path(shutil.which('ld.lld')).parent) + '/')
            linker += ['-no-pie', 'component-000.o', 'guard.o']
            run(*linker, '-o', 'original')
            record = {'machine': 'EM_X86_64' if isa == 'X64' else 'EM_RISCV',
                      'tls_layout': layout('original')}
            script = root / 'layout.ld'
            script.write_text(component_layout([dict(isa=isa, component_id='test', guard_count=0)],
                                                tls=record['tls_layout']))
            flags = ['-Wl,-T,' + str(script)]
            archive = ['-Wl,-u,support', 'libsupport.a']
            run(*linker, *flags, '-o', 'plain')
            validate('plain')
            run(*linker, *archive, *flags, '-o', 'combined')
            with mock.patch.dict(linked_tls.FUZZER_ARCHIVE_TLS, {common.sha(root / 'libsupport.a'): (('state', 40),)}):
                allowed = linked_tls.fuzzer_archive_tls([root / 'libsupport.a'])
            validate('combined', allowed)
            if isa == 'X64':
                run('./combined')
            with mock.patch.dict(record, machine='EM_AARCH64'), \
                    self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                validate('combined', allowed)
            # Keep the image, segment geometry, and allowed archive identical.
            # Moving just one recorded variable must invalidate the proof.
            moved = [[name, offset - (1 if name == 'b' else 0), size]
                     for name, offset, size in record['tls_layout']['symbols']]
            with mock.patch.dict(record['tls_layout'], symbols=moved), \
                    self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                validate('combined', allowed)
            with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                validate('combined')
            run(*linker, *archive, '-o', 'default')
            if isa == 'X64' or initialized:
                with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                    validate('default', allowed)
            if initialized:
                # Corrupt an initialized main byte, and (on x64) a materialized
                # archive byte. Both must be checked even with pinned support.
                linked = layout('combined')
                offsets = {name: offset for name, offset, _ in linked['symbols']}
                with (root / 'combined').open('rb') as stream:
                    segment = next(s for s in ELFFile(stream).iter_segments() if s['p_type'] == 'PT_TLS')
                for name in (('a', 'state') if isa == 'X64' else ('a',)):
                    bad = bytearray((root / 'combined').read_bytes())
                    bad[segment['p_offset'] + offsets[name]] ^= 1
                    (root / 'bad').write_bytes(bad)
                    with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                        validate('bad', allowed)

    def test_archive_keeps_local_exec_offsets(self):
        for cc, isa in [('gcc', 'X64'), ('riscv64-linux-gnu-gcc', 'RISCV64')]:
            for ld in ('bfd', 'lld'):
                if not shutil.which(cc) or not shutil.which('ld.' + ld):
                    continue
                for initialized in (False, True):
                    with self.subTest(isa=isa, ld=ld, initialized=initialized):
                        self.check_link(cc, isa, ld, initialized)


if __name__ == '__main__':
    unittest.main()

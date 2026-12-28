"""Executable-only EH acceptance on real GCC/Clang ELF files."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

from teapot.components import common, inspection, unwind


class ExecutableExceptionsTests(unittest.TestCase):
    def test_compiler_template_and_inline_weak_definitions(self):
        source = Path(__file__).parent / 'fixtures/component_weak_definitions.cpp'
        for triple in ('x86_64-linux-gnu', 'aarch64-linux-gnu', 'riscv64-linux-gnu'):
            for compiler in ('gcc', 'clang'):
                cc = 'g++' if triple.startswith('x86_64') else triple + '-g++'
                if not shutil.which(cc) or (compiler == 'clang' and not shutil.which('clang++')):
                    continue
                command = [cc] if compiler == 'gcc' else ['clang++', '--target=' + triple]
                with self.subTest(triple=triple, compiler=compiler), tempfile.TemporaryDirectory() as temporary:
                    binary = Path(temporary) / 'input'
                    subprocess.run([*command, '-O2', '-g', '-no-pie', '-Wl,--emit-relocs',
                                    str(source), '-o', str(binary)], check=True, capture_output=True)
                    item = inspection.inspect(binary, 'executable', preserve_weak_imports=True)
                    definitions = {s['name']: s for s in item['static_symbols']
                                   if s['section'] != 'SHN_UNDEF' and s['binding'] == 'STB_WEAK'}
                    self.assertTrue({'weak_value', 'hidden_value', 'weak_notype', '_Z5twicei',
                                     '_Z6hiddeni', '_Z7checkedIiET_S0_'} <= definitions.keys())
                    self.assertEqual(definitions['weak_notype']['type'], 'STT_NOTYPE')
                    self.assertEqual(definitions['_Z6hiddeni']['visibility'], 'STV_HIDDEN')

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'AArch64 assembler unavailable')
    def test_aarch64_prel64_personality_and_lsda(self):
        assembly = '''.text
.global entry
entry:
.cfi_startproc
.cfi_personality 0x9c, personality_ref
.cfi_lsda 0x1c, lsda
ret
.cfi_endproc
.data
.xword 0
personality_ref: .xword entry
.section .gcc_except_table,"a",@progbits
.word 0
lsda: .byte 255,255,1,0
'''
        with tempfile.TemporaryDirectory() as temporary:
            source, obj = Path(temporary) / 'cfi.S', Path(temporary) / 'cfi.o'
            source.write_text(assembly)
            subprocess.run(['aarch64-linux-gnu-gcc', '-c', str(source), '-o', str(obj)],
                           check=True, capture_output=True)
            original = obj.read_bytes()
            with obj.open('rb') as stream:
                elf = ELFFile(stream)
                relocs = list(elf.get_section_by_name('.rela.eh_frame').iter_relocations())
                self.assertEqual(sum(r['r_info_type'] == 260 for r in relocs), 2)
                entries = [e for e in unwind.eh_cfi_entries(elf, obj) if isinstance(e, FDE)]
                self.assertEqual(len(entries), 1)
                self.assertEqual(entries[0]['address_range'], 4)
                self.assertEqual(entries[0].lsda_pointer, 4)
                # pyelftools leaves the CIE personality's PC-relative operand
                # encoded, while it resolves the FDE's LSDA pointer.
                personality_place = next(r['r_offset'] for r in relocs if r['r_info_type'] == 260)
                self.assertEqual(entries[0].cie.augmentation_dict['personality']['function'],
                                 8 - personality_place)
            self.assertEqual(obj.read_bytes(), original)

    def test_compiler_exception_support_is_executable_only(self):
        source = Path(__file__).parent / 'fixtures/component_exceptions.cpp'
        for triple in ('x86_64-linux-gnu', 'aarch64-linux-gnu', 'riscv64-linux-gnu'):
            for compiler in ('gcc', 'clang'):
                with self.subTest(triple=triple, compiler=compiler):
                    cc = ('g++' if triple.startswith('x86_64') else triple + '-g++')
                    if not shutil.which(cc) or (compiler == 'clang' and not shutil.which('clang++')):
                        continue
                    command = [cc] if compiler == 'gcc' else ['clang++', '--target=' + triple]
                    with tempfile.TemporaryDirectory() as temporary:
                        binary = Path(temporary) / 'exceptions'
                        subprocess.run([*command, '-O2', '-g', '-no-pie', '-Wl,--emit-relocs',
                                        str(source), '-o', str(binary)], check=True, capture_output=True)
                        item = inspection.inspect(binary, 'executable')
                        self.assertGreater(len(item['application_fdes']), 0)
                        self.assertFalse(item['preserve_selected_lifecycle'])
                        names = {s['name'].split('@')[0] for s in item['symbols']}
                        self.assertTrue(inspection.EXECUTABLE_CXX_UNWIND <= names)
                        library = Path(temporary) / 'exceptions.so'
                        subprocess.run([*command, '-O2', '-g', '-shared', '-fPIC',
                                        str(source), '-o', str(library)], check=True, capture_output=True)
                        for lifecycle in (False, True):
                            with self.assertRaisesRegex(common.Unsupported, 'NONLOCAL_UNWIND'):
                                inspection.inspect(library, 'selected', preserve_selected_lifecycle=lifecycle,
                                                preserve_nonlocal_jumps=True)

    @unittest.skipUnless(shutil.which('gcc'), 'gcc unavailable')
    def test_selected_lsda_without_unwind_imports_is_still_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, library = Path(temporary) / 'input.c', Path(temporary) / 'input.so'
            source.write_text('__attribute__((section(".gcc_except_table"))) '
                              'const unsigned char table[] = {0};\nint f(void) { return 0; }\n')
            subprocess.run(['gcc', '-shared', '-fPIC', str(source), '-o', str(library)],
                           check=True, capture_output=True)
            for lifecycle in (False, True):
                with self.assertRaisesRegex(common.Unsupported, 'UNSUPPORTED_STARTUP_OR_UNWIND_SECTION'):
                    inspection.inspect(library, 'selected', preserve_selected_lifecycle=lifecycle)

    @unittest.skipUnless(shutil.which('gcc'), 'gcc unavailable')
    def test_hidden_weak_definition_binding_is_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, binary = Path(temporary) / 'input.c', Path(temporary) / 'input'
            source.write_text('__attribute__((weak, visibility("hidden"))) int other = 1;\n'
                              'int main(void) { return other; }\n')
            subprocess.run(['gcc', '-no-pie', str(source), '-o', str(binary)],
                           check=True, capture_output=True)
            item = inspection.inspect(binary, 'executable')
            other = next(s for s in item['static_symbols'] if s['name'] == 'other')
            self.assertEqual(other['binding'], 'STB_WEAK')
            self.assertEqual(other['visibility'], 'STV_HIDDEN')


if __name__ == '__main__':
    unittest.main()

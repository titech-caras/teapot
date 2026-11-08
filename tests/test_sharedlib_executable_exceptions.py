"""Executable-only EH acceptance on real GCC/Clang ELF files."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE

from tools.sharedlib import convert


class ExecutableExceptionsTests(unittest.TestCase):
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
                entries = [e for e in convert.eh_cfi_entries(elf, obj) if isinstance(e, FDE)]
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
                        item = convert.inspect(binary, 'executable')
                        self.assertGreater(len(item['application_fdes']), 0)
                        self.assertFalse(item['preserve_selected_lifecycle'])
                        names = {s['name'].split('@')[0] for s in item['symbols']}
                        self.assertTrue(convert.EXECUTABLE_CXX_UNWIND <= names)
                        library = Path(temporary) / 'exceptions.so'
                        subprocess.run([*command, '-O2', '-g', '-shared', '-fPIC',
                                        str(source), '-o', str(library)], check=True, capture_output=True)
                        for lifecycle in (False, True):
                            with self.assertRaisesRegex(convert.Unsupported, 'NONLOCAL_UNWIND'):
                                convert.inspect(library, 'selected', preserve_selected_lifecycle=lifecycle,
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
                with self.assertRaisesRegex(convert.Unsupported, 'UNSUPPORTED_STARTUP_OR_UNWIND_SECTION'):
                    convert.inspect(library, 'selected', preserve_selected_lifecycle=lifecycle)

    @unittest.skipUnless(shutil.which('gcc'), 'gcc unavailable')
    def test_other_hidden_weak_definitions_are_still_refused(self):
        with tempfile.TemporaryDirectory() as temporary:
            source, binary = Path(temporary) / 'input.c', Path(temporary) / 'input'
            source.write_text('__attribute__((weak, visibility("hidden"))) int other = 1;\n'
                              'int main(void) { return other; }\n')
            subprocess.run(['gcc', '-no-pie', str(source), '-o', str(binary)],
                           check=True, capture_output=True)
            with self.assertRaisesRegex(convert.Unsupported, 'WEAK_BINDING.*other'):
                convert.inspect(binary, 'executable')


if __name__ == '__main__':
    unittest.main()

"""Reject a link that lets ASan callbacks enter before ARM shadow setup."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from teapot.components.validate_linked import validate_runtime_preinit


@unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'AArch64 linker required')
class AArch64PreinitTests(unittest.TestCase):
    def test_runtime_entry_precedes_asan_even_when_runtime_object_is_last(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/'asan.S').write_text('''
.text
.global _start
_start: ret
asan_preinit: ret
.section .preinit_array,"aw",%preinit_array
.xword asan_preinit
.section teapot_contract,"a",%progbits
.xword 0
''')
            (root/'checkpoint.S').write_text('''
.text
.global instrumentation_preinit
instrumentation_preinit: ret
.section .preinit_array,"aw",%preinit_array
.global instrumentation_state_preinit
instrumentation_state_preinit: .xword instrumentation_preinit
''')
            for source, obj in [('asan.S', 'asan.o'), ('checkpoint.S', 'checkpoint.c.o')]:
                subprocess.run(['aarch64-linux-gnu-gcc', '-c', root/source, '-o', root/obj], check=True)
            subprocess.run(['aarch64-linux-gnu-ar', 'rcs', root/'checkpoint.a',
                            root/'checkpoint.c.o'], check=True)
            for fixed in (False, True):
                binary = root/('fixed' if fixed else 'before')
                command = ['aarch64-linux-gnu-gcc', '-nostdlib', '-no-pie', root/'asan.o',
                           '-Wl,--whole-archive', root/'checkpoint.a', '-Wl,--no-whole-archive', '-o', binary]
                if fixed:
                    command += ['-Wl,-T,'+str(repo/'scripts/X64EarlyRuntime.ld')]
                subprocess.run(command, check=True, capture_output=True)
                with binary.open('rb') as stream:
                    elf = ELFFile(stream)
                    if fixed:
                        validate_runtime_preinit(elf)
                    else:
                        with self.assertRaisesRegex(ValueError, 'before ASan'):
                            validate_runtime_preinit(elf)


if __name__ == '__main__':
    unittest.main()

"""Retain CRT GP initialization before runtime setup and ASan callbacks."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import gtirb
from elftools.elf.elffile import ELFFile
from tools.sharedlib.convert import align_executable_preinit_array
from tools.sharedlib.validate_linked import validate_runtime_preinit


class RiscvCrtPreinitTests(unittest.TestCase):
    def test_validated_crt_array_gets_a_distinct_aligned_input_section(self):
        module = gtirb.Module(name="fixture")
        section = gtirb.Section(name='.preinit_array', module=module)
        block = gtirb.DataBlock(size=8)
        gtirb.ByteInterval(contents=bytes(8), blocks=[block], section=section)
        module.aux_data['alignment'] = gtirb.AuxData({block: 1}, 'mapping<UUID,uint64_t>')
        item = {'role': 'executable', 'preinit_contract': 'validated CRT load_gp', 'path': 'fixture'}
        align_executable_preinit_array(module, item)
        self.assertEqual(section.name, ".preinit_array")
        for _ in range(2):
            self.assertEqual(align_executable_preinit_array(module, item, separate_crt=True), 1)
            self.assertEqual(section.name, '.teapot_crt_preinit')
            self.assertEqual(module.aux_data['alignment'].data[block], 8)

    @unittest.skipUnless(shutil.which('riscv64-linux-gnu-gcc'), 'RV linker required')
    def test_order_is_crt_runtime_asan_with_both_linkers(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            files = {
                'asan.S': '''.text
.global _start
_start: ret
asan_preinit: ret
.section .preinit_array,"aw",@preinit_array
.dword asan_preinit
.section teapot_contract,"a",@progbits
.dword 0
.section .init_array,"aw",@init_array
.dword _start
''',
                'checkpoint.S': '''.text
.global instrumentation_preinit
instrumentation_preinit: ret
.section .preinit_array,"aw",@preinit_array
.global instrumentation_state_preinit
instrumentation_state_preinit: .dword instrumentation_preinit
''',
                'crt.S': '''.text
.global load_gp
load_gp: ret
.section .preinit_array,"aw",@preinit_array
.dword load_gp
'''}
            for name, source in files.items():
                (root/name).write_text(source)
                obj = 'checkpoint.c.o' if name == 'checkpoint.S' else name+'.o'
                subprocess.run(['riscv64-linux-gnu-gcc', '-c', root/name, '-o', root/obj], check=True)
            subprocess.run(['riscv64-linux-gnu-ar', 'rcs', root/'checkpoint.a', root/'checkpoint.c.o'], check=True)
            subprocess.run(['riscv64-linux-gnu-objcopy', '--rename-section',
                            '.preinit_array=.teapot_crt_preinit', root/'crt.S.o', root/'component-crt.o'], check=True)
            for linker in ('bfd', 'lld'):
                for mode in ('before', 'wrong-gp', 'fixed'):
                    with self.subTest(linker=linker, mode=mode):
                        binary = root/(linker+'-'+mode)
                        command = ['riscv64-linux-gnu-gcc', '-B/usr/lib/llvm-18/bin/', '-fuse-ld='+linker,
                                   '-nostdlib', '-no-pie', '-Wl,--no-relax',
                                   root/('crt.S.o' if mode == 'before' else 'component-crt.o'), root/'asan.S.o',
                                   '-Wl,--whole-archive', root/'checkpoint.a', '-Wl,--no-whole-archive', '-o', binary]
                        if mode != 'before':
                            script = 'RISCV64EarlyRuntime.ld' if mode == 'fixed' else 'X64EarlyRuntime.ld'
                            command += ['-Wl,-T,'+str(repo/'scripts'/script)]
                        linked = subprocess.run(command, capture_output=True, text=True)
                        self.assertEqual(linked.returncode, 0, linked.stdout + linked.stderr)
                        with binary.open('rb') as stream:
                            elf = ELFFile(stream)
                            if mode == 'fixed':
                                validate_runtime_preinit(elf)
                            else:
                                with self.assertRaisesRegex(ValueError, 'preinit'):
                                    validate_runtime_preinit(elf)


if __name__ == '__main__':
    unittest.main()

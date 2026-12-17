"""A native archive callback reaches normal instrumented code directly after relinking."""
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

from elftools.elf.elffile import ELFFile

from experiments.reusable_libraries.rewrite_components import component_layout
from teapot.arch.aarch64.transfer_audit import audit_transfers


AS = shutil.which('aarch64-linux-gnu-as')
AR = shutil.which('aarch64-linux-gnu-ar')
LLD = os.environ.get('LLD_PATH') or shutil.which('ld.lld')
QEMU = shutil.which('qemu-aarch64')
SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/AArch64RuntimeAfterNormal.ld'


@unittest.skipUnless(AS and AR and LLD and QEMU, 'requires AArch64 binutils, LLD and QEMU')
class RuntimeLinkLayoutTests(unittest.TestCase):
    def test_far_native_callback_retains_ip_and_flags(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)

            def command(*args):
                subprocess.run(args, cwd=root, check=True, capture_output=True, timeout=60)

            def assemble(stem, contents):
                (root / (stem + '.S')).write_text(contents)
                command(AS, '--fatal-warnings', stem + '.S', '-o', stem + '.o')

            assemble('program', '''
                .text
                .global _start
                _start:
                    bl other_native
                    bl probe
                    mov x8,#93
                    svc #0
                .section .teapot_component_text,"ax",%progbits
                .global callback
                callback:
                    mrs x9,nzcv
                    mov x10,#0x60000000
                    cmp x9,x10
                    cset w0,ne
                    cmp x16,#117
                    cset w1,ne
                    orr w0,w0,w1
                    cmp x17,#93
                    cset w1,ne
                    orr w0,w0,w1
                    ret
                .section .teapot_transient,"ax",%progbits
                    nop
            ''')
            assemble('runtime', '''
                .section .text.probe,"ax",%progbits
                .global probe, call_site
                probe:
                    stp x29,x30,[sp,#-16]!
                    mov x29,sp
                    mov x16,#117
                    mov x17,#93
                    cmp xzr,xzr
                call_site:
                    bl callback
                    ldp x29,x30,[sp],#16
                    ret
            ''')
            assemble('other', '.text\n.global other_native\nother_native: ret\n')
            command(AR, 'rcs', 'libcheckpoint.a', 'runtime.o')
            command(AR, 'rcs', 'otherlibcheckpoint.a', 'other.o')
            (root / 'layout.ld').write_text(component_layout([]))
            # Set a distant VMA without filling an object with 128 MiB of padding.
            (root / 'distance.ld').write_text(
                'SECTIONS { .gap 0x9000000 : { BYTE(0) } } INSERT BEFORE .teapot_component_text;\n')

            for fixed, archive in [(False, root / 'libcheckpoint.a'), (True, root / 'libcheckpoint.a'),
                                   (True, 'libcheckpoint.a')]:
                with self.subTest(fixed=fixed, archive=str(archive)):
                    extra = ['-T', SCRIPT] if fixed else []
                    command(LLD, '--threads=1', '--emit-relocs', '-e', '_start', '-T', 'layout.ld',
                            '-T', 'distance.ld', *extra, 'program.o', root / 'otherlibcheckpoint.a',
                            archive, '-o', 'test')
                    with (root / 'test').open('rb') as stream:
                        elf = ELFFile(stream)
                        syms = elf.get_section_by_name('.symtab')
                        call, = syms.get_symbol_by_name('call_site')
                        target, = syms.get_symbol_by_name('callback')
                        control, = syms.get_symbol_by_name('other_native')
                        self.assertEqual(elf.get_section(control['st_shndx']).name, '.text')
                        section = elf.get_section(call['st_shndx'])
                        if fixed:
                            self.assertEqual(section.name, '.text.teapot_runtime')
                            offset = call['st_value'] - section['sh_addr']
                            word = int.from_bytes(section.data()[offset:offset+4], 'little')
                            distance = target['st_value'] - call['st_value']
                            self.assertTrue(-(1 << 27) <= distance < 1 << 27)
                            self.assertEqual(word, 0x94000000 | ((distance // 4) & 0x3ffffff))
                            self.assertEqual(audit_transfers(elf)['internal_branches'], 1)
                        else:
                            self.assertEqual(section.name, '.text')
                            self.assertGreaterEqual(target['st_value'] - call['st_value'], 1 << 27)
                            with self.assertRaisesRegex(ValueError, '1 AArch64 veneer paths'):
                                audit_transfers(elf)
                    status = subprocess.run([QEMU, str(root / 'test')], cwd=root, timeout=10)
                    self.assertEqual(status.returncode, 0 if fixed else 1)

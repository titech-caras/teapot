"""Native code reaches the far end of one large component without a veneer."""
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest

from elftools.elf.elffile import ELFFile

from teapot.components.layout import component_layout
from teapot.arch.aarch64.transfer_audit import audit_transfers


AS = shutil.which('aarch64-linux-gnu-as')
AR = shutil.which('aarch64-linux-gnu-ar')
LLD = os.environ.get('LLD_PATH') or shutil.which('ld.lld')
QEMU = shutil.which('qemu-aarch64')


@unittest.skipUnless(AS and AR and LLD and QEMU, 'requires AArch64 binutils, LLD and QEMU')
class RuntimeLinkLayoutTests(unittest.TestCase):
    def test_far_native_callback_retains_ip_and_flags(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)

            def command(*args):
                result = subprocess.run(args, cwd=root, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr)

            def assemble(stem, contents):
                (root / (stem + '.S')).write_text(contents)
                command(AS, '--fatal-warnings', stem + '.S', '-o', stem + '.o')

            assemble('program', '''
                .text
                .global _start
                _start:
                    bl probe
                    mov x8,#93
                    svc #0
                .section .teapot_component_text,"ax",%progbits
                    .space 0x8001000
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
                .section .teapot_component_guards.program,"aw",%progbits
                .global __guard_start__teapot___program
                __guard_start__teapot___program:
                    .word 0
                .section .init_array,"aw",%init_array
                    .quad _start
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
                    bl other_native
                call_site:
                    bl callback
                    ldp x29,x30,[sp],#16
                    ret
            ''')
            assemble('other', '.text\n.global other_native\nother_native: ret\n')
            command(AR, 'rcs', 'libcheckpoint.a', 'runtime.o')
            command(AR, 'rcs', 'libsupport.a', 'other.o')
            (root / 'component.o').write_bytes((root / 'program.o').read_bytes())
            component = dict(component_id='program', guard_count=1, cache_path=str(root))

            for fixed in (False, True):
                with self.subTest(fixed=fixed):
                    # For another architecture the layout is the usual one, with the native code in front.
                    layout = component_layout([dict(component, isa='ARM64' if fixed else 'X64')])
                    (root / 'layout.ld').write_text(layout)
                    command(LLD, '--threads=1', '--emit-relocs', '-e', '_start', '-T', 'layout.ld',
                            'program.o', 'libcheckpoint.a', 'libsupport.a', '-o', 'test')
                    with (root / 'test').open('rb') as stream:
                        elf = ELFFile(stream)
                        syms = elf.get_section_by_name('.symtab')
                        call, = syms.get_symbol_by_name('call_site')
                        target, = syms.get_symbol_by_name('callback')
                        control, = syms.get_symbol_by_name('other_native')
                        section = elf.get_section(call['st_shndx'])
                        self.assertEqual(section.name, '.text')
                        self.assertEqual(control['st_shndx'], call['st_shndx'])
                        if fixed:
                            normal_end, = syms.get_symbol_by_name('__teapot_linked_normal_end')
                            transient_start, = syms.get_symbol_by_name('__teapot_linked_transient_start')
                            self.assertLessEqual(normal_end['st_value'], section['sh_addr'])
                            self.assertLessEqual(section['sh_addr'] + section['sh_size'], transient_start['st_value'])
                            offset = call['st_value'] - section['sh_addr']
                            word = int.from_bytes(section.data()[offset:offset+4], 'little')
                            distance = target['st_value'] - call['st_value']
                            self.assertTrue(-(1 << 27) <= distance < 1 << 27)
                            self.assertEqual(word, 0x94000000 | ((distance // 4) & 0x3ffffff))
                            self.assertEqual(audit_transfers(elf)['internal_branches'], 1)
                        else:
                            self.assertGreaterEqual(target['st_value'] - call['st_value'], 1 << 27)
                            with self.assertRaisesRegex(ValueError, '1 AArch64 veneer paths'):
                                audit_transfers(elf)
                    status = subprocess.run([QEMU, str(root / 'test')], cwd=root, timeout=10)
                    self.assertEqual(status.returncode, 0 if fixed else 1)

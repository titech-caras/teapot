"""Execute live IP0/IP1 through a real >128 MiB LLD veneer and its repair."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from gtirb_rewriting import Assembler
from elftools.elf.elffile import ELFFile

from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.arch.aarch64.transfer_audit import audit_binary, audit_span, audit_transfers
from teapot.passes.common.aarch64_preserving_transfers import TRANSFER_SLOT
from teapot.preprocess.copy_section import set_elf_section_properties


def fixture(*, call=False, backward=False, distance=0x9000000):
    module = gtirb.Module(name='ip-live', isa=gtirb.Module.ISA.ARM64,
                         file_format=gtirb.Module.FileFormat.ELF,
                         byte_order=gtirb.Module.ByteOrder.Little)
    ir = gtirb.IR(modules=[module])
    sections = [gtirb.Section(name=name, module=module,
                flags={gtirb.Section.Flag.Loaded, gtirb.Section.Flag.Readable,
                       gtirb.Section.Flag.Executable, gtirb.Section.Flag.Initialized})
                for name in ('.teapot_trampolines' if backward else '.teapot_component_text',
                             '.teapot_transient')]
    for section in sections:
        set_elf_section_properties(section, 1, 6)
    addresses = [0x400000, distance]
    if backward:
        addresses.reverse()
    source = gtirb.ByteInterval(address=addresses[0], section=sections[0])
    target = gtirb.ByteInterval(address=addresses[1], section=sections[1])
    block = gtirb.CodeBlock(byte_interval=target)
    far = gtirb.Symbol('far', payload=block, module=module)
    assembler = Assembler(module)
    assembler.assemble('''
        mrs x9, nzcv
        mov x10, #0x60000000
        cmp x9, x10
        cset x0, ne
        mov x10, #0x1234
        cmp x16, x10
        cset x1, ne
        orr x0, x0, x1
        mov x10, #0x5678
        cmp x17, x10
        cset x1, ne
        orr x0, x0, x1
        mov x10, sp
        cmp x10, x19
        cset x1, ne
        orr x0, x0, x1
        ret
    ''')
    target.contents = assembler.finalize().text_section.data
    target.size = block.size = len(target.contents)
    source.contents = (0x94000000 if call else 0x14000000).to_bytes(4, 'little')
    if call:
        source.contents += bytes.fromhex('a80b80d2010000d4')  # mov x8,93; svc 0
    source.size = len(source.contents)
    entry = gtirb.CodeBlock(size=source.size, byte_interval=source)
    transfer = gtirb.Symbol('transfer', payload=entry, module=module)
    source.symbolic_expressions[0] = gtirb.SymAddrConst(0, far)
    scratch = gtirb.Symbol('scratchpad', payload=gtirb.ProxyBlock(module=module), module=module)
    module.aux_data['elfSymbolInfo'] = gtirb.AuxData(
        {symbol: (0, 'NOTYPE', 'GLOBAL', 'DEFAULT', 0) for symbol in (far, transfer, scratch)},
        'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
    for name, kind in (('functionEntries', 'mapping<UUID,set<UUID>>'),
                       ('functionBlocks', 'mapping<UUID,set<UUID>>'),
                       ('functionNames', 'mapping<UUID,UUID>')):
        module.aux_data[name] = gtirb.AuxData({}, kind)
    return ir, source, target


class PreservingTransfersTests(unittest.TestCase):
    def command(self, argv):
        result = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def test_small_layout_is_byte_and_relocation_identical(self):
        ir, source, target = fixture(distance=0x410000)
        before = [(bytes(b.contents), dict(b.symbolic_expressions), b.size)
                  for b in (source, target)]
        AArch64Architecture().relax_conditional_branches(ir.modules[0], direct_pads={})
        self.assertEqual(before, [(bytes(b.contents), dict(b.symbolic_expressions), b.size)
                                  for b in (source, target)])

    def test_real_veneer_clobbers_before_and_preserves_after(self):
        printer = os.environ.get('PPRINTER_PATH') or shutil.which('gtirb-pprinter')
        linker = os.environ.get('LLD_PATH') or shutil.which('ld.lld')
        assembler = shutil.which('aarch64-linux-gnu-as')
        qemu = shutil.which('qemu-aarch64')
        if not all((printer, linker, assembler, qemu)):
            self.skipTest('AArch64 assembler, LLD, printer and QEMU required')
        for call, backward in ((False, False), (False, True), (True, False)):
            with self.subTest(call=call, backward=backward), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                for fixed in (False, True):
                    ir, source, target = fixture(call=call, backward=backward)
                    if fixed:
                        AArch64Architecture().relax_conditional_branches(ir.modules[0], direct_pads={})
                    else:
                        # Even a layout judged small during rewriting must be
                        # rejected when the final linker moves it out of range.
                        address = target.address
                        target.address = source.address + 0x10000
                        AArch64Architecture().relax_conditional_branches(ir.modules[0], direct_pads={})
                        target.address = address
                    path = root / ('after' if fixed else 'before')
                    ir.save_protobuf(path.with_suffix('.gtirb'))
                    self.command([printer, '--ir', path.with_suffix('.gtirb'),
                                  '--asm', path.with_suffix('.S'), '--keep-all'])
                    with path.with_suffix('.S').open('a') as stream:
                        stream.write(f'''
                        .text
                        .global _start
                        _start:
                        adrp x19, stack_top
                        add x19, x19, :lo12:stack_top
                        mov sp, x19
                        adrp x16, checkpoint_value
                        ldr x16, [x16, :lo12:checkpoint_value]
                        mov x17, #0x5678
                        cmp x0, x0
                        bl transfer
                        mov x8, #93
                        svc #0
                        .data
                        .balign 8
                        checkpoint_value: .quad 0x1234
                        .bss
                        .balign 16
                        .zero {16384 if call else 8388608 + 4096}
                        stack_top:
                        .global scratchpad
                        scratchpad: .zero 1048576
                        ''')
                    script = root / 'layout.ld'
                    placements = [(source.address - 0x10000, '.text'),
                                  (source.address, source.section.name), (target.address, target.section.name)]
                    script.write_text('SECTIONS {\n' +
                        '\n'.join(f'{name} {address:#x} : {{ *({name}) }}'
                                  for address, name in sorted(placements)) +
                        '\n. = ALIGN(65536); .data : { *(.data) } .bss : { *(.bss) } }')
                    self.command([assembler, path.with_suffix('.S'), '-o', path.with_suffix('.o')])
                    self.command([linker, '--threads=1', '--emit-relocs', '-e', '_start',
                                  '-T', script, path.with_suffix('.o'), '-o', path])
                    with path.open('rb') as stream:
                        elf = ELFFile(stream)
                        thunks = [s.name for s in elf.get_section_by_name('.symtab').iter_symbols()
                                  if s.name.startswith('__AArch64') and 'Thunk' in s.name]
                        if fixed:
                            self.assertEqual(audit_transfers(elf)['internal_veneers'], 0)
                        else:
                            with self.assertRaisesRegex(ValueError, 'without an IP restore'):
                                audit_transfers(elf)
                    if not fixed:
                        self.assertTrue(thunks, 'must reproduce an actual linker veneer')
                    ran = subprocess.run([qemu, str(path)], capture_output=True, timeout=10)
                    self.assertEqual(ran.returncode, 0 if fixed else 1, ran.stderr)
                    original = path.read_bytes()
                    if fixed:
                        report = audit_binary(path, strip_relocs=True)
                        self.assertTrue(report['removed_static_relocation_sections'])
                        self.assertLess(path.stat().st_size, len(original))
                        ran = subprocess.run([qemu, str(path)], capture_output=True, timeout=10)
                        self.assertEqual(ran.returncode, 0, ran.stderr)
                        with path.open('rb') as stream:
                            with self.assertRaisesRegex(ValueError, 'requires final linking with --emit-relocs'):
                                audit_transfers(ELFFile(stream))
                    else:
                        with self.assertRaisesRegex(ValueError, 'without an IP restore'):
                            audit_binary(path, strip_relocs=True)
                        self.assertEqual(path.read_bytes(), original)

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc') and shutil.which('aarch64-linux-gnu-ld'), 'needs the image')
    def test_a_program_beyond_signed_distances_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            source, program = Path(directory) / 'far.S', Path(directory) / 'far'
            source.write_text('.globl _start\n_start: ret\n.section .list,"a"\n.word 1\n.section .bss\n.skip 64\n')
            self.command(['aarch64-linux-gnu-gcc', '-c', source, '-o', f'{program}.o'])
            for text, bss, refused in ((0x7ff00000, 0x90000000, False), (0x80200000, 0x90000000, True)):
                self.command(['aarch64-linux-gnu-ld', '--section-start=.list=0x100000', f'--section-start=.text={text:#x}',
                              f'--section-start=.bss={bss:#x}', f'{program}.o', '-o', program])
                with program.open('rb') as stream:
                    if refused:
                        with self.assertRaisesRegex(ValueError, 'can have 2048'):
                            audit_span(ELFFile(stream))
                    else:
                        audit_span(ELFFile(stream))


if __name__ == '__main__':
    unittest.main()

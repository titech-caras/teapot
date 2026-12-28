"""The RV64 CFI reader against GNU ld: applied to the object, it gives the CFI that the linked file has."""
import io
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest

from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from teapot.components import common, unwind

AS, LD = 'riscv64-linux-gnu-as', 'riscv64-linux-gnu-ld'

FIXTURE = r"""
    .text
    .globl _start
    .type _start, @function
_start:
    .cfi_startproc
    addi sp, sp, -16
    .cfi_def_cfa_offset 16
    sd ra, 8(sp)
    .cfi_offset ra, -8
    .space 96
    .cfi_def_cfa_offset 32
    .space 300
    .cfi_def_cfa_offset 48
    .space 70000
    .cfi_def_cfa_offset 16
    ld ra, 8(sp)
    .cfi_restore ra
    addi sp, sp, 16
    .cfi_def_cfa_offset 0
    ret
    .cfi_endproc
    .size _start, .-_start
    .globl second
    .type second, @function
second:
    .cfi_startproc
    addi sp, sp, -32
    .cfi_def_cfa_offset 32
    sd s0, 16(sp)
    .cfi_offset s0, -16
    ld s0, 16(sp)
    .cfi_restore s0
    addi sp, sp, 32
    .cfi_def_cfa_offset 0
    ret
    .cfi_endproc
    .size second, .-second
    # GNU as uses advance_loc1 rather than the 6-bit CFI encoding when it
    # creates relaxation relocations. Exercise SET6/SUB6 explicitly as well.
    .section .six_bit,"a",@progbits
.Lset6:
    .byte 0xc0
    .reloc .Lset6, R_RISCV_SET6, second + 2
    .reloc .Lset6, R_RISCV_SUB6, second
.Lsub6:
    .byte 0xcf
    .reloc .Lsub6, R_RISCV_SUB6, second
    .section .note.GNU-stack,"",@progbits
"""


def apply(kind, value, symbol, addend, place):
    return unwind.cfi_relocation_value(unwind.RISCV_CFI_RELOCATIONS[kind], value, symbol, addend, place)


def normalized(entries):
    result = []
    for entry in entries:
        if not isinstance(entry, FDE):
            continue
        start = entry['initial_location']
        rows = []
        for row in entry.get_decoded().table:
            rows.append({str(key): (value - start if key == 'pc' else repr(value))
                         for key, value in row.items()})
        result.append({'range': entry['address_range'], 'rows': rows,
                       'return_register': entry.cie['return_address_register']})
    return result


class RiscvCfiReaderTests(unittest.TestCase):
    def test_every_relocation_kind_with_signed_addends_and_wraparound(self):
        cases = []
        for kind, width in ((1, 32), (2, 64), (53, 6), (54, 8), (55, 16), (56, 32)):
            cases.append((kind, 0, (1 << width) + 5, -2, 0, 3))
        for kind, width in ((33, 8), (34, 16), (35, 32), (36, 64)):
            cases.append((kind, (1 << width) - 2, 4, -1, 0, 1))
        for kind, width in ((37, 8), (38, 16), (39, 32), (40, 64)):
            cases.append((kind, 1, 4, -1, 0, (1 << width) - 2))
        cases.extend(((52, 0xd0, 0x42, -1, 0, 0xcf),
                      (53, 0xff, 0x82, -1, 0, 0xc1),
                      (57, 0xdeadbeef, 0x200, -4, 0x300, 0xfffffefc)))
        self.assertEqual({case[0] for case in cases}, set(unwind.RISCV_CFI_RELOCATIONS))
        for *arguments, expected in cases:
            with self.subTest(kind=arguments[0]):
                self.assertEqual(apply(*arguments), expected)

    @unittest.skipUnless(shutil.which(AS) and shutil.which(LD), 'needs the RISC-V binutils')
    def test_object_gives_the_cfi_of_the_linked_file(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, obj = root / 'fixture.S', root / 'fixture.o'
            source.write_text(FIXTURE)
            subprocess.run([AS, '-march=rv64gc', '-mabi=lp64d', '-o', obj, source], check=True)
            before = obj.read_bytes()
            elf = ELFFile(io.BytesIO(before))
            actual = normalized(unwind.eh_cfi_entries(elf, obj))
            self.assertEqual(len(actual), 2)
            eh_index = elf.get_section_index('.eh_frame')
            kinds = {relocation['r_info_type'] for section in elf.iter_sections()
                     if isinstance(section, RelocationSection) and section['sh_info'] == eh_index
                     for relocation in section.iter_relocations()}
            # The fixture must use every advance width and the relocations of the FDE's start and range.
            self.assertLessEqual({35, 39, 54, 55, 56, 57, 37, 38}, kinds)
            for address in (0x410000, 0x630000):
                linked = root / hex(address)
                subprocess.run([LD, '--no-relax', '-Ttext=' + hex(address), '-o', linked, obj], check=True)
                final = ELFFile(io.BytesIO(linked.read_bytes()))
                self.assertEqual(actual, normalized(final.get_dwarf_info().EH_CFI_entries()))
                second = final.get_section_by_name('.symtab').get_symbol_by_name('second')[0]['st_value']
                set6 = apply(52, apply(53, 0xc0, second, 2, 0), second, 0, 0)
                self.assertEqual(final.get_section_by_name('.six_bit').data(), bytes((set6, apply(52, 0xcf, second, 0, 0))))
            self.assertEqual(obj.read_bytes(), before)
            self.check_refusals(before)

    def check_refusals(self, data):
        elf = ELFFile(io.BytesIO(data))
        eh_index = elf.get_section_index('.eh_frame')
        section = next(s for s in elf.iter_sections() if isinstance(s, RelocationSection) and s['sh_info'] == eh_index)
        relocation = next(section.iter_relocations())
        kind, symbol, count = relocation['r_info_type'], relocation['r_info_sym'], elf.get_section(section['sh_link']).num_symbols()
        for reason, edits in (
                ('UNSUPPORTED_CFI_RELOCATION', [(8, (symbol << 32) | 9999)]),
                ('INVALID_CFI_RELOCATION', [(0, elf.get_section(eh_index)['sh_size'])]),
                ('UNRESOLVED_CFI_RELOCATION', [(8, kind)]),
                ('INVALID_CFI_RELOCATION', [(8, (count << 32) | kind)]),
                ('UNSUPPORTED_CFI_RELOCATION', [(8, (symbol << 32) | 39), (16, 1)])):  # SUB with an addend
            mutated = bytearray(data)
            for field, value in edits:
                struct.pack_into('<Q', mutated, section['sh_offset'] + field, value)
            with self.subTest(edits=edits), self.assertRaisesRegex(common.Unsupported, '^' + reason):
                unwind.eh_cfi_entries(ELFFile(io.BytesIO(mutated)), 'mutated.o')


if __name__ == '__main__':
    unittest.main()

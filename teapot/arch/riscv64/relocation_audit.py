"""Check fixed same-section RV branch distances after printer/assembler layout."""
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection


def audit_branch_relocations(path):
    # Cross-section and external displacements remain the final linker's job.
    # Same-section offsets are fixed at this point (--no-relax final link).
    limits = {16: (-4096, 4094), 17: (-1048576, 1048574),
              44: (-256, 254), 45: (-2048, 2046)}
    checked = 0
    with open(path, 'rb') as stream:
        elf = ELFFile(stream)
        if elf['e_machine'] != 'EM_RISCV':
            raise ValueError('RV64 branch audit requires a RISC-V ELF')
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            symbols = elf.get_section(section['sh_link'])
            for relocation in section.iter_relocations():
                kind = relocation['r_info_type']
                if kind not in limits:
                    continue
                symbol = symbols.get_symbol(relocation['r_info_sym'])
                if symbol['st_shndx'] != section['sh_info']:
                    continue
                delta = symbol['st_value'] + relocation['r_addend'] - relocation['r_offset']
                lower, upper = limits[kind]
                if delta % 2 or not lower <= delta <= upper:
                    raise ValueError(f'RV64 final-layout branch range: {section.name}+{relocation["r_offset"]:#x}'
                                     f' type {kind} -> {symbol.name}, delta {delta}')
                checked += 1
    return dict(same_section_branches_checked=checked, cross_section_policy='final linker validates')

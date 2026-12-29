"""Unwind tables: reading them from object files, and the references of the lifted file to exception tables."""
import io
import re

from elftools.elf.relocation import RelocationSection
import gtirb

from teapot.components.common import reject
from teapot.parts import SHARED_PREFIX


# Fixed-width RISC-V relocations used in assembler-generated .eh_frame.
# psABI: https://riscv-non-isa.github.io/riscv-elf-psabi-doc/#_relocations
# tuple: storage bytes, affected bits, operation. SET6/SUB6 must preserve the
# DW_CFA opcode in the top two bits. Unknown/variable-length forms fail closed.
RISCV_CFI_RELOCATIONS = {
    1: (4, 32, 'set'), 2: (8, 64, 'set'),
    33: (1, 8, 'add'), 34: (2, 16, 'add'), 35: (4, 32, 'add'), 36: (8, 64, 'add'),
    37: (1, 8, 'sub'), 38: (2, 16, 'sub'), 39: (4, 32, 'sub'), 40: (8, 64, 'sub'),
    52: (1, 6, 'sub'), 53: (1, 6, 'set'),
    54: (1, 8, 'set'), 55: (2, 16, 'set'), 56: (4, 32, 'set'), 57: (4, 32, 'pcrel'),
}
# Clang's AArch64 personality/LSDA encoding can use PREL64, which pyelftools
# does not implement. The other entries are its existing AArch64 CFI recipes.
AARCH64_CFI_RELOCATIONS = {
    257: (8, 64, 'set'), 258: (4, 32, 'set'),
    260: (8, 64, 'pcrel'), 261: (4, 32, 'pcrel'),
}


def cfi_relocation_value(recipe, value, symbol, addend, place):
    """Apply one supported psABI relocation, preserving unaffected field bits."""
    _, bits, operation = recipe
    mask = (1 << bits) - 1
    operand = symbol + addend
    if operation == 'add':
        relocated = (value & mask) + operand
    elif operation == 'sub':
        relocated = (value & mask) - operand
    elif operation == 'pcrel':
        relocated = operand - place
    else:
        relocated = operand
    return (value & ~mask) | (relocated & mask)


def eh_cfi_entries(elf, path):
    """Read CFI with the target's ET_REL relocations applied for validation.

    pyelftools lacks RISC-V recipes and AArch64 PREL64. Apply the limited CFI
    recipes to a private in-memory section copy before invoking its decoder.
    Original ET_REL bytes/relocations are untouched and still go to the linker.
    ET_REL code addresses remain section-relative, as in other architectures;
    this is not a final executable load-address or unwind-execution proof.
    """
    if elf['e_machine'] not in ('EM_RISCV', 'EM_AARCH64') or elf['e_type'] != 'ET_REL':
        return elf.get_dwarf_info().EH_CFI_entries() if elf.get_section_by_name('.eh_frame') is not None else []
    recipes = RISCV_CFI_RELOCATIONS if elf['e_machine'] == 'EM_RISCV' else AARCH64_CFI_RELOCATIONS
    eh_index = elf.get_section_index('.eh_frame')
    if eh_index is None:
        return []
    eh = elf.get_section(eh_index)
    data = bytearray(eh.data())
    for relocations in elf.iter_sections():
        if not isinstance(relocations, RelocationSection) or relocations['sh_info'] != eh_index:
            continue
        symbols = elf.get_section(relocations['sh_link'])
        for relocation in relocations.iter_relocations():
            kind, offset = relocation['r_info_type'], relocation['r_offset']
            if not relocation.is_RELA() or kind not in recipes:
                reject('UNSUPPORTED_CFI_RELOCATION', path, str(kind))
            # GNU ld 2.42 subtracts S before adding A for SUB relocations,
            # unlike the psABI's V-S-A. Assembler-produced CFI uses A=0 here.
            # Do not validate a different unwind table from what that linker
            # will emit for a hand-crafted/nonstandard nonzero SUB addend.
            if recipes[kind][2] == 'sub' and relocation['r_addend'] != 0:
                reject('UNSUPPORTED_CFI_RELOCATION', path, 'nonzero SUB addend')
            width, _, _ = recipes[kind]
            if offset < 0 or offset + width > len(data):
                reject('INVALID_CFI_RELOCATION', path, 'field outside .eh_frame')
            if relocation['r_info_sym'] >= symbols.num_symbols():
                reject('INVALID_CFI_RELOCATION', path, 'symbol index outside table')
            symbol = symbols.get_symbol(relocation['r_info_sym'])
            section_index = symbol['st_shndx']
            if isinstance(section_index, int) and 0 < section_index < elf.num_sections():
                target = elf.get_section(section_index)
                if symbol['st_value'] > target['sh_size']:
                    reject('INVALID_CFI_RELOCATION', path, 'symbol outside its section')
                address = target['sh_addr'] + symbol['st_value']
            elif section_index == 'SHN_ABS':
                address = symbol['st_value']
            elif section_index == 'SHN_UNDEF' and symbol.name.startswith(SHARED_PREFIX):
                address = 0  # in another part of the program (teapot/parts.py): the linker resolves it
            else:
                reject('UNRESOLVED_CFI_RELOCATION', path, symbol.name)
            value = int.from_bytes(data[offset:offset + width], 'little')
            relocated = cfi_relocation_value(recipes[kind], value, address, relocation['r_addend'],
                                             eh['sh_addr'] + offset)
            data[offset:offset + width] = relocated.to_bytes(width, 'little')
    dwarf = elf.get_dwarf_info(relocate_dwarf_sections=False)
    dwarf.eh_frame_sec = dwarf.eh_frame_sec._replace(stream=io.BytesIO(data))
    return dwarf.EH_CFI_entries()


def resolve_arm64_lsda_references(module, item):
    """Bind reused ARM mapping-label CFI to the original FDE's LSDA address.

    Older lifts can select an undefined debug-section mapping label by name.
    Keep every valid UUID unchanged; repair only duplicate $d.N names with an
    exact loaded data referent at the independently decoded ELF address.
    """
    if module.isa != gtirb.Module.ISA.ARM64:
        return []
    cfi = module.aux_data.get('cfiDirectives')
    if cfi is None:
        return []
    targets = {fde['start']: fde for fde in item['application_fdes']}
    pending, records = [], []
    for offset, directives in cfi.data.items():
        block = offset.element_id
        if not isinstance(block, gtirb.CodeBlock) or block.address is None:
            continue
        for index, (directive, operands, uid) in enumerate(directives):
            if directive != '.cfi_lsda' or operands == [255]:
                continue
            symbol = module.ir.get_by_uuid(getattr(uid, 'uuid', uid))
            if not isinstance(symbol, gtirb.Symbol) or not re.fullmatch(r'\$d\.\d+', symbol.name):
                continue
            peers = list(module.symbols_named(symbol.name))
            if len(peers) < 2:
                continue
            fde = targets.get(block.address + offset.displacement)
            if fde is None or not fde.get('lsda') or operands != [fde['lsda_encoding']]:
                reject('CFI_LSDA_IDENTITY', item['path'], 'missing original FDE LSDA evidence')
            def matches(candidate):
                data = candidate.referent if isinstance(candidate, gtirb.Symbol) else None
                return (isinstance(data, gtirb.DataBlock) and data.address is not None and
                        data.section is not None and gtirb.Section.Flag.Loaded in data.section.flags and
                        data.address + (data.size if candidate.at_end else 0) == fde['lsda'])
            if matches(symbol):
                continue
            candidates = [candidate for candidate in peers if matches(candidate)]
            if len(candidates) != 1:
                reject('CFI_LSDA_IDENTITY', item['path'], 'no unique loaded mapping label at LSDA address')
            target = candidates[0]
            pending.append((directives, index, (directive, operands, target.uuid)))
            records.append(dict(function=fde['start'], lsda=fde['lsda'], name=symbol.name,
                                old_uuid=str(symbol.uuid), new_uuid=str(target.uuid)))
    for directives, index, replacement in pending:
        directives[index] = replacement
    return records

"""Create a linked zero-length FDE without GNU ld discarding it first."""
from pathlib import Path
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import FDE


def set_fixture_range(path, size=0):
    path = Path(path)
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        address = elf.get_section_by_name('.symtab').get_symbol_by_name('empty_unwind_range')[0]['st_value']
        entry, = (e for e in elf.get_dwarf_info(relocate_dwarf_sections=False).EH_CFI_entries()
                  if isinstance(e, FDE) and e['initial_location'] == address)
        assert entry.structs.dwarf_format == 32
        assert entry.cie.augmentation_dict['FDE_encoding'] == 0x1b
        assert entry.lsda_pointer is None
        offset = elf.get_section_by_name('.eh_frame')['sh_offset'] + entry.offset + 12
        stream.seek(offset)
        assert int.from_bytes(stream.read(4), 'little', signed=True) == entry['address_range']
    with path.open('r+b') as stream:
        stream.seek(offset)
        stream.write(size.to_bytes(4, 'little', signed=True))
    return address

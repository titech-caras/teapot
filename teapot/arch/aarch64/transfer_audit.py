"""Validate AArch64 narrow switch targets and branches into instrumented code at final link."""
import argparse
from bisect import bisect_right
import json
import shutil
import struct
import subprocess

from elftools.elf.elffile import ELFFile

from teapot.arch.aarch64.narrow_table_audit import audit_narrow_tables


def audit_transfers(elf):
    if elf['e_machine'] != 'EM_AARCH64':
        return {'internal_veneers': 0, 'internal_branches': 0}
    sections = list(elf.iter_sections())
    protected = [s for s in sections if s['sh_flags'] & 4 and s.name.startswith('.teapot')]
    if not protected:
        return {'internal_veneers': 0, 'internal_branches': 0}
    relocations = [s for s in sections if s['sh_type'] == 'SHT_RELA'
                   and s['sh_info'] and sections[s['sh_info']]['sh_flags'] & 4]
    if not relocations:
        raise ValueError('AArch64 transfer audit requires final linking with --emit-relocs')
    ranges = [(s['sh_addr'], s['sh_addr'] + s['sh_size']) for s in protected]
    symtab = elf.get_section_by_name('.symtab')
    if symtab is None:
        raise ValueError('AArch64 transfer audit requires the unstripped final ELF')
    bounds = {s.name: s['st_value'] for s in symtab.iter_symbols()
              if s.name in ('.__text_start__teapot__', '.__text_end__teapot__')}
    if len(bounds) == 2:
        ranges.append((bounds['.__text_start__teapot__'], bounds['.__text_end__teapot__']))
    executable = sorted((s for s in sections if s['sh_flags'] & 4 and s['sh_size']),
                        key=lambda s: s['sh_addr'])
    starts = [s['sh_addr'] for s in executable]
    def read(address, size):
        index = bisect_right(starts, address) - 1
        if index < 0 or address + size > starts[index] + executable[index]['sh_size']:
            raise ValueError(f'transfer address outside executable sections: {address:#x}')
        elf.stream.seek(executable[index]['sh_offset'] + address - starts[index])
        return elf.stream.read(size)

    def signed(value, bits):
        return value - (1 << bits) if value & (1 << (bits - 1)) else value

    def branch(word, address):
        if word & 0x7c000000 != 0x14000000:
            raise ValueError(f'branch relocation is not B/BL at {address:#x}')
        return address + signed(word & 0x3ffffff, 26) * 4

    checked, islands, unsafe = 0, 0, []
    symbol_values = {}
    for section in relocations:
        symbols = elf.get_section(section['sh_link'])
        # Fixed ELF64 little-endian AArch64 RELA entries; avoid retaining the
        # millions of Python relocation objects in large instrumented ELFs.
        for address, info, addend in struct.iter_unpack('<QQq', section.data()):
            if info & 0xffffffff not in (282, 283):  # JUMP26, CALL26
                continue
            key = (section['sh_link'], info >> 32)
            if key not in symbol_values:
                symbol_values[key] = symbols.get_symbol(info >> 32)['st_value']
            target = symbol_values[key] + addend
            if not any(start <= target < end for start, end in ranges):
                continue
            checked += 1
            word, = struct.unpack('<I', read(address, 4))
            pc = branch(word, address)
            seen = set()
            # A direct B island preserves every register and NZCV. Anything
            # else between this relocation and its intended internal target
            # is unacceptable, regardless of thunk names or stripped locals.
            while pc != target:
                if pc in seen:
                    raise ValueError(f'cyclic AArch64 branch islands at {address:#x}')
                seen.add(pc)
                word, = struct.unpack('<I', read(pc, 4))
                if word & 0xfc000000 != 0x14000000:
                    unsafe.append({'source': hex(address), 'veneer': hex(pc), 'target': hex(target)})
                    break
                pc = branch(word, pc)
            islands += bool(seen)
    if unsafe:
        raise ValueError(f'{len(unsafe)} AArch64 veneer paths enter instrumented code without an IP restore: '
                         + json.dumps(unsafe[:8]))
    return {'internal_veneers': 0, 'internal_branches': checked,
            'register_neutral_island_paths': islands, 'instrumented_ranges': ranges}


def audit_binary(path, *, strip_relocs=False):
    """Audit first, then optionally remove only non-loaded link-time relocations."""
    with open(path, 'rb') as stream:
        elf = ELFFile(stream)
        narrow_fields = audit_narrow_tables(elf)
        result = audit_transfers(elf)
        result['narrow_table_fields'] = narrow_fields
        sections = [section.name for section in elf.iter_sections()
                    if section['sh_type'] == 'SHT_RELA' and not section['sh_flags'] & 2]
    if strip_relocs and 'instrumented_ranges' in result and sections:
        objcopy = shutil.which('aarch64-linux-gnu-objcopy') or shutil.which('llvm-objcopy')
        if objcopy is None:
            raise RuntimeError('stripping audited relocations requires AArch64 or LLVM objcopy')
        subprocess.run([objcopy, *('--remove-section=' + name for name in sections),
                        str(path)], check=True)
        result['removed_static_relocation_sections'] = sections
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--strip-relocs', action='store_true',
                        help='Remove non-loaded link-time relocations after the audit passes')
    parser.add_argument('binary')
    args = parser.parse_args()
    print(json.dumps(audit_binary(args.binary, strip_relocs=args.strip_relocs), indent=2))


if __name__ == '__main__':
    main()

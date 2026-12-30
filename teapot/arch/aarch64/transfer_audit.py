"""Validate AArch64 branches into instrumented code at final link."""
import argparse
from bisect import bisect_right
import json
import shutil
import struct
import subprocess

from elftools.elf.elffile import ELFFile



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


def audit_landings(elf):
    """Every long jump has to arrive at a landing that gives x16 back, from the place where the jump has saved it.

    A long jump ends with ADRP x16; ADD x16, x16; for a call ADR x30; RET x16 (teapot/passes/common/
    aarch64_preserving_transfers.py). If it is not that long after all, the linker writes NOP; ADR x16 for the first
    two. A landing is ADRP x16; LDR x16, [x16]. The runtime uses RET x16, too, with an address that it does not make
    like this.
    """
    if elf['e_machine'] != 'EM_AARCH64':
        return {'long_jumps': 0}
    code = [(section['sh_addr'], section.data()) for section in elf.iter_sections()
            if section['sh_flags'] & 4 and section['sh_type'] == 'SHT_PROGBITS' and section['sh_size']]
    ret, jumps, slots, wrong = struct.pack('<I', 0xd65f0200), 0, set(), []

    def pair(address):
        for start, data in code:
            if start <= address and address + 8 <= start + len(data):
                return struct.unpack_from('<2I', data, address - start)
        return 0, 0

    def distance(word):
        value = (word >> 5 & 0x7ffff) << 2 | word >> 29 & 3
        return value - (1 << 21) if value >> 20 else value

    def page(word, address):
        return (address >> 12) + distance(word) << 12

    def save(address):
        """ADRP; STR x16 with the same register: x30 before a call, else x17, which is loaded again behind it."""
        first, second = pair(address)
        if first & 0x9f000000 == 0x90000000 and second & 0xffc0001f == 0xf9000010 and second >> 5 & 31 == first & 31:
            return page(first, address) + (second >> 10 & 0xfff) * 8

    for start, data in code:
        at = data.find(ret)
        while at >= 0:
            end = at - 4 if at >= 12 and struct.unpack_from('<I', data, at - 4)[0] & 0x9f00001f == 0x1000001e else at
            if at % 4 == 0 and end >= 8:
                high, low = struct.unpack_from('<2I', data, end - 8)
                target = None
                if high & 0x9f00001f == 0x90000010 and low & 0xffc003ff == 0x91000210:
                    target = page(high, start + end - 8) + (low >> 10 & 0xfff)
                elif high == 0xd503201f and low & 0x9f00001f == 0x10000010:
                    target = start + end - 4 + distance(low)
                if target is not None:
                    jumps += 1
                    first, second = pair(target)
                    saved = next((slot for back in (16, 24) if (slot := save(start + end - back)) is not None), None)
                    if saved is None or first & 0x9f00001f != 0x90000010 or second & 0xffc003ff != 0xf9400210:
                        wrong.append({'source': hex(start + at), 'target': hex(target)})
                    else:
                        slots |= {saved, page(first, target) + (second >> 10 & 0xfff) * 8}
            at = data.find(ret, at + 4 if at % 4 == 0 else at + 1)
    if wrong:
        raise ValueError(f'{len(wrong)} long AArch64 jumps do not save x16 or arrive where nothing gives it back: ' + json.dumps(wrong[:8]))
    if len(slots) > 1:
        raise ValueError(f'long AArch64 jumps and their landings use {len(slots)} places for x16')
    return {'long_jumps': jumps}


def audit_span(elf):
    """Code and tables name each other by signed distances of 32 bits, and the linker accepts up to 4 GiB for them."""
    if elf['e_machine'] != 'EM_AARCH64':
        return {}
    loaded = [(section['sh_addr'], section['sh_addr'] + section['sh_size']) for section in elf.iter_sections()
              if section['sh_flags'] & 2 and section['sh_type'] != 'SHT_NOBITS' and section['sh_size']]
    span = max(end for _, end in loaded) - min(start for start, _ in loaded) if loaded else 0
    if span >= 1 << 31:
        raise ValueError(f'the AArch64 program takes {span >> 20} MiB of addresses without its .bss, and can have 2048')
    return {}


def audit_binary(path, *, strip_relocs=False):
    """Audit first, then optionally remove only non-loaded link-time relocations."""
    with open(path, 'rb') as stream:
        elf = ELFFile(stream)
        result = {**audit_transfers(elf), **audit_landings(elf), **audit_span(elf)}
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

"""What the code of a linked program names: for each function and its copy, the places in order, with repetitions left out.

Read from the finished file: the relocations that the linker applied (link with --emit-relocs), and direct branches, which
have none if the assembler knew the distance. Names between the parts of a program are resolved to addresses first, so
nothing here depends on how it was cut. Used by test_parts.py.
"""
import array
import bisect
import struct

from elftools.elf.elffile import ELFFile

CODE = (".teapot_component_text", ".teapot_transient")
# Direct branches (decoded instead), and the halves of differences, which name no place of their own.
AARCH64_BRANCHES, RISCV_OTHERS = {279, 280, 282, 283}, {16, 17, 35, 36, 37, 38, 39, 40, 44, 45, 51, 60, 61}


def _signed(value, bits):
    return (value ^ 1 << bits - 1) - (1 << bits - 1)


def _aarch64_branches(data):
    for index, word in enumerate(array.array("I", data)):
        if word >> 26 & 31 == 5:  # B, BL
            yield 4 * index, 4 * _signed(word & 0x3ffffff, 26)
        elif word >> 24 == 0x54 or word >> 25 & 63 == 0x1a:  # B.cond, CBZ, CBNZ
            yield 4 * index, 4 * _signed(word >> 5 & 0x7ffff, 19)
        elif word >> 25 & 63 == 0x1b:  # TBZ, TBNZ
            yield 4 * index, 4 * _signed(word >> 5 & 0x3fff, 14)


def _riscv_branches(data):
    offset = 0
    while offset + 2 <= len(data):
        half = int.from_bytes(data[offset:offset + 2], "little")
        if half & 3 != 3:
            if half & 0xc003 == 0xc001:  # C.BEQZ, C.BNEZ
                bits = ((12, 1, 8), (10, 3, 3), (5, 3, 6), (3, 3, 1), (2, 1, 5))
                yield offset, _signed(sum((half >> at & mask) << to for at, mask, to in bits), 9)
            if half & 0xe003 == 0xa001:  # C.J
                bits = ((12, 1, 11), (11, 1, 4), (9, 3, 8), (8, 1, 10), (7, 1, 6), (6, 1, 7), (3, 7, 1), (2, 1, 5))
                yield offset, _signed(sum((half >> at & mask) << to for at, mask, to in bits), 12)
            offset += 2
            continue
        word = int.from_bytes(data[offset:offset + 4], "little")
        if word & 0x7f == 0x63:  # BEQ and the like
            yield offset, _signed(word >> 31 << 12 | (word >> 7 & 1) << 11 | (word >> 25 & 0x3f) << 5 |
                                  (word >> 8 & 15) << 1, 13)
        if word & 0x7f == 0x6f:  # JAL
            yield offset, _signed(word >> 31 << 20 | (word >> 12 & 0xff) << 12 | (word >> 20 & 1) << 11 |
                                  (word >> 21 & 0x3ff) << 1, 21)
        offset += 4


def places(path):
    """{(section, function): [place]}: a function; an object of a library by its name; a constant by its first bytes, as the
    linker can move and merge constants; other data by section and offset."""
    with open(path, "rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        table = elf.get_section_by_name(".symtab")
        symbols = [struct.unpack_from("<IBBHQQ", table.data(), at) for at in range(0, table["sh_size"], 24)]
        names = elf.get_section(table["sh_link"])
        functions = sorted({(value, names.get_string(name)) for name, info, _, section, value, _ in symbols
                            if info & 15 == 2 and section and "843419" not in names.get_string(name)})  # linkers' own
        starts = [address for address, _ in functions]
        known = sorted((s["sh_addr"], s["sh_addr"] + s["sh_size"], s.name, bool(s["sh_flags"] & 4)) for s in sections
                       if s["sh_flags"] & 2 and not s["sh_flags"] & 0x400 and s["sh_size"])
        constants = {s.name: s.data() for s in sections if s["sh_type"] == "SHT_PROGBITS" and s["sh_flags"] & 7 == 2}
        imported = {symbol["st_value"]: symbol.name for symbol in elf.get_section_by_name(".dynsym").iter_symbols()
                    if symbol["st_info"]["type"] == "STT_OBJECT" and symbol["st_value"]}

        def function(address):
            return functions[bisect.bisect_right(starts, address) - 1][1]

        def place(address, follow=True):
            index = bisect.bisect_right(known, (address, 1 << 64, "", True)) - 1
            start, end, name, is_code = known[index]
            if address in imported:
                return "imported", imported[address]
            if address > end or index < 0:
                return "outside", address
            if is_code:
                return ("trampoline",) if name == ".teapot_trampolines" else ("code", function(address))
            if name in constants:
                first = bisect.bisect_left(tables, address)
                if follow and first < len(tables) and tables[first] < address + 16:  # a table: where its first entry leads
                    return name, "table", place(targets[tables[first]], False)
                return name, constants[name][address - start:address - start + 16]
            return (name,) if name.startswith(".got") else (name, address - start)

        applied = [(sections[s["sh_info"]], [(at, symbols[info >> 32], info & 0xffffffff, addend) for at, info, addend in
                                             struct.iter_unpack("<QQq", s.data())])
                   for s in sections if s["sh_type"] == "SHT_RELA" and s["sh_info"] and not s["sh_flags"] & 2]
        targets = {at: symbol[4] + addend for section, found in applied if section.name in constants
                   for at, symbol, _, addend in reversed(found) if symbol[3]}  # of a difference: the first term
        tables = sorted(targets)

        result, machine = {}, elf["e_machine"]
        for section, relocations in applied:
            if section.name not in CODE:
                continue
            start, found = section["sh_addr"], []
            skipped, branches = ((AARCH64_BRANCHES, _aarch64_branches) if machine == "EM_AARCH64" else
                                 (RISCV_OTHERS, _riscv_branches))
            for address, (_, _, _, defined_in, value, _), kind, addend in relocations:
                if kind not in skipped and defined_in:
                    absolute = defined_in == 0xfff1
                    found.append((address, ("absolute", value + addend) if absolute else place(value + addend)))
            found += [(start + at, place(start + at + distance)) for at, distance in branches(section.data())]
            for address, what in sorted(found, key=lambda item: item[0]):
                name = function(address)
                own = result.setdefault((section.name, name), [])
                # Not the program's: the runtime, and jumps inside of a function.
                if what[0].startswith("teapot_") or what[0].startswith((".teapot_branch", ".teapot_component_guards")) or (
                        what in (("code", name), ("trampoline",)) or own and own[-1] == what):
                    continue
                own.append(what)
    return result

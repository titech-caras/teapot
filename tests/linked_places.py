"""What the code of a linked program names: for each function, and for the whole copy, which has no names of functions, the
places in order, with repetitions left out.

Read from the finished file: the relocations that the linker applied (link with --emit-relocs), and direct branches, which
have none if the assembler knew the distance. Names between the parts of a program are resolved to addresses first, so
nothing here depends on how it was cut. A landing of a long AArch64 jump stands for the place behind it.
Used by test_parts.py.
"""
import array
import bisect
import re
import struct

from elftools.elf.elffile import ELFFile

from teapot.passes.common.aarch64_preserving_transfers import TRANSFER_SLOT

TEXT, COPY = CODE = (".teapot_component_text", ".teapot_transient")
# Direct branches (decoded instead), and the halves of differences, which name no place of their own.
NOP = bytes.fromhex("1f2003d5")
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


def _split(section, objects):
    """[(start, end, name)]: in a large AArch64 program a section .teapot_component_NNN has the three of one object file."""
    start, size = section["sh_addr"], section["sh_size"]
    number = re.fullmatch(r"\.teapot_component_(\d+)", section.name)
    if number is None:
        return [(start, start + size, section.name)]
    found, at = [], start
    with open(objects[int(number[1])], "rb") as stream:
        elf = ELFFile(stream)
        for name in (".teapot_component_text", ".teapot_trampolines", ".teapot_transient"):
            piece = elf.get_section_by_name(name)
            if piece is not None:
                at += -at % piece["sh_addralign"]
                found.append((at, at + piece["sh_size"], name))
                at += piece["sh_size"]
    assert at <= start + size, (section.name, at, start + size)  # behind it the linker can put something of its own
    return found


def places(path, objects=()):
    """{(section, function): [place]}: a function; an object of a library by its name; a constant by its first bytes, as the
    linker can move and merge constants; other data by section and offset. objects: the files of the parts, for a large program."""
    with open(path, "rb") as stream:
        elf = ELFFile(stream)
        sections = list(elf.iter_sections())
        table = elf.get_section_by_name(".symtab")
        symbols = [struct.unpack_from("<IBBHQQ", table.data(), at) for at in range(0, table["sh_size"], 24)]
        names = elf.get_section(table["sh_link"])
        functions = sorted({(value, names.get_string(name)) for name, info, _, section, value, _ in symbols
                            if info & 15 == 2 and section and "843419" not in names.get_string(name)})  # linkers' own
        starts = [address for address, _ in functions]
        known = sorted((*piece, bool(s["sh_flags"] & 4)) for s in sections
                       if s["sh_flags"] & 2 and not s["sh_flags"] & 0x400 and s["sh_size"] for piece in _split(s, objects))
        constants = {s.name: s.data() for s in sections if s["sh_type"] == "SHT_PROGBITS" and s["sh_flags"] & 7 == 2}
        imported = {symbol["st_value"]: symbol.name for symbol in elf.get_section_by_name(".dynsym").iter_symbols()
                    if symbol["st_info"]["type"] == "STT_OBJECT" and symbol["st_value"]}

        code = [(s["sh_addr"], s.data()) for s in sections if s["sh_flags"] & 4 and s["sh_size"]]

        def behind_landing(address):
            """The place behind ADRP x16; LDR x16, [x16, #...], see teapot/passes/common/aarch64_preserving_transfers.py"""
            start, data = next(((start, data) for start, data in code if start <= address < start + len(data) - 7), (0, None))
            if elf["e_machine"] != "EM_AARCH64" or data is None:
                return address
            first, second = struct.unpack_from("<2I", data, address - start)
            if first & 0x9f00001f != 0x90000010 or second & 0xffc003ff != 0xf9400210:
                return address
            address += 8
            while data[address - start:address - start + 4] == NOP:
                address += 4
            return address

        # The code in the order of the parts. One can begin inside of a function, whose name is at the end of the part before.
        texts = [piece for s in sorted(sections, key=lambda s: s.name) if s["sh_size"] for piece in _split(s, objects)
                 if piece[2] == TEXT]

        def function(address):
            own = next((number for number, (start, end, _) in enumerate(texts) if start <= address < end), None)
            last = bisect.bisect_right(starts, address) - 1
            while own is not None and starts[last] < texts[own][0]:
                own = own - 1 if own else None
                last = bisect.bisect_left(starts, texts[own][1]) - 1 if own is not None else last
            return functions[last][1]

        def place(address, follow=True):
            index = bisect.bisect_right(known, (address, 1 << 64, "", True)) - 1
            start, end, name, is_code = known[index]
            if address in imported:
                return "imported", imported[address]
            if address > end or index < 0:
                return "outside", address
            if is_code:
                if name in (".teapot_trampolines", COPY):
                    return (name,)
                return "code", function(behind_landing(address))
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
        saved = {value + TRANSFER_SLOT for name, _, _, _, value, _ in symbols if names.get_string(name) == "scratchpad"}
        # In the order of the parts, which is not the one of their addresses.
        for (start, end, area), section, applied_here in [
                (piece, section, relocations) for section, relocations in sorted(applied, key=lambda item: item[0].name)
                for piece in _split(section, objects) if piece[2] in CODE]:
            relocations, found = [entry for entry in applied_here if start <= entry[0] < end], []
            data = section.data()[start - section["sh_addr"]:end - section["sh_addr"]]
            skipped, branches = ((AARCH64_BRANCHES, _aarch64_branches) if machine == "EM_AARCH64" else
                                 (RISCV_OTHERS, _riscv_branches))
            for address, (_, _, _, defined_in, value, _), kind, addend in relocations:
                if kind not in skipped and defined_in and value + addend not in saved:
                    absolute = defined_in == 0xfff1
                    found.append((address, ("absolute", value + addend) if absolute else place(value + addend)))
            found += [(start + at, place(start + at + distance)) for at, distance in branches(data)
                      if behind_landing(start + at + 4) == start + at + 4]  # else it is the jump over a landing
            for address, what in sorted(found, key=lambda item: item[0]):
                name = function(address) if area == TEXT else ""
                own = result.setdefault((area, name), [])
                # Not the program's: the runtime, and jumps inside of a function.
                if what[0].startswith("teapot_") or what[0].startswith((".teapot_branch", ".teapot_component_guards")) or (
                        what in (("code", name), (area,), (".teapot_trampolines",)) or own and own[-1] == what):
                    continue
                own.append(what)
    return {function: own for function, own in result.items() if own}

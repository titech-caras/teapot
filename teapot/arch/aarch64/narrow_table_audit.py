"""Decode retained switch fields with their original lookup extension against their intended final targets."""
from bisect import bisect_right
import struct

import gtirb
from gtirb_functions import Function
from gtirb_rewriting._modify import make_modify_cache, split_block

from teapot.preprocess.contract_record import _new_interval
from teapot.preprocess.copy_section import set_elf_section_properties

SECTION = '.teapot_narrow_table_audit'
RECORD = struct.Struct('<QQQQ')  # field, target, code base, width | unsigned flag (scale is four)


def add_narrow_table_audit(module, records):
    if any(s.name == SECTION for s in module.sections):
        raise ValueError('duplicate AArch64 narrow table audit')
    records = sorted(set(records), key=lambda r: (r[0].address + r[1], r[2], r[5]))
    fields, anchors = [], {}
    with make_modify_cache(module, Function.build_functions(module)) as cache:
        for interval, position, width, target, base, signed in records:
            owners = [b for b in interval.blocks if b.offset <= position < b.offset + b.size]
            if len(owners) != 1 or not isinstance(owners[0], gtirb.DataBlock):
                raise ValueError('narrow field lacks a unique data block')
            owner = owners[0]
            if position != owner.offset:
                _, owner, _ = split_block(cache, owner, position - owner.offset)
            if owner.size < width:
                raise ValueError('narrow field crosses a data block')
            if owner.size > width:
                split_block(cache, owner, width)
            key = (interval, position)
            if key not in anchors:
                anchors[key] = gtirb.Symbol('.L__teapot_narrow_field_' + owner.uuid.hex,
                                           payload=owner, module=module)
            fields.append((anchors[key], target, base, width if signed else width | 0x100))
    # Link-only metadata: it occupies no loaded address space and is checked
    # before any stripping. ABS64 relocations retain the final symbol values.
    section = gtirb.Section(name=SECTION, module=module,
                           flags={gtirb.Section.Flag.Readable, gtirb.Section.Flag.Initialized})
    set_elf_section_properties(section, 1, 0)  # SHT_PROGBITS, no SHF_ALLOC
    contents = bytearray(RECORD.size * len(fields))
    for i, (_, _, _, width) in enumerate(fields):
        struct.pack_into('<Q', contents, RECORD.size * i + 24, width)
    interval = _new_interval(module, section, bytes(contents))
    widths = module.aux_data['symbolicExpressionSizes'].data
    for i, (field, target, base, _) in enumerate(fields):
        for offset, symbol in zip((0, 8, 16), (field, target, base)):
            position = RECORD.size * i + offset
            gtirb.DataBlock(offset=position, size=8, byte_interval=interval)
            interval.symbolic_expressions[position] = gtirb.SymAddrConst(0, symbol)
            widths[gtirb.Offset(interval, position)] = 8
        gtirb.DataBlock(offset=RECORD.size * i + 24, size=8, byte_interval=interval)


def audit_narrow_tables(elf):
    if elf['e_machine'] != 'EM_AARCH64':
        return 0
    audit = elf.get_section_by_name(SECTION)
    if audit is None:
        return 0
    data = audit.data()
    if len(data) % RECORD.size:
        raise ValueError('malformed AArch64 narrow table audit')
    sections = sorted((s for s in elf.iter_sections() if s['sh_flags'] & 2 and
                       s['sh_type'] != 'SHT_NOBITS' and s['sh_size']), key=lambda s: s['sh_addr'])
    starts = [s['sh_addr'] for s in sections]
    for field, target, base, descriptor in RECORD.iter_unpack(data):
        width = descriptor & 0xff
        signed = not bool(descriptor & 0x100)
        if descriptor not in (1, 2, 0x101, 0x102):
            raise ValueError('malformed AArch64 narrow table extension')
        i = bisect_right(starts, field) - 1
        if width not in (1, 2) or i < 0 or field + width > starts[i] + sections[i]['sh_size']:
            raise ValueError('AArch64 narrow table audit field outside initialized data')
        elf.stream.seek(sections[i]['sh_offset'] + field - starts[i])
        value = int.from_bytes(elf.stream.read(width), 'little', signed=signed)
        decoded = base + value * 4
        if decoded != target:
            raise ValueError(f'AArch64 {"signed" if signed else "unsigned"} narrow table mismatch at {field:#x}: '
                             f'decodes to {decoded:#x}, intended {target:#x} '
                             f'(base {base:#x}, width {width})')
    return len(data) // RECORD.size

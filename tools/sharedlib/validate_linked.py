#!/usr/bin/env python3
"""Validate the final link and remove non-loaded AArch64 audit relocations."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from tools.sharedlib.convert import (fuzzer_archive_tls, library_tls_helper, library_tls_namespace, tls_layout,
                                     tls_tp_base, validate_linked_copies, validate_linked_executable_exports,
                                     validate_linked_tls)
from teapot.arch.aarch64.transfer_audit import audit_binary
from teapot.arch.aarch64.narrow_table_audit import audit_narrow_tables


def validate_runtime_preinit(elf):
    """The runtime must prepare depth-zero instrumentation before ASan callbacks."""
    if elf['e_machine'] not in ('EM_X86_64', 'EM_AARCH64') or elf.get_section_by_name('teapot_contract') is None:
        return
    table = elf.get_section_by_name('.symtab')
    array = elf.get_section_by_name('.preinit_array')
    entries = table.get_symbol_by_name('instrumentation_state_preinit') if table else None
    functions = table.get_symbol_by_name('instrumentation_preinit') if table else None
    if (not array or not entries or len(entries) != 1 or not functions or len(functions) != 1
            or entries[0]['st_value'] != array['sh_addr'] or array['sh_size'] < 8
            or int.from_bytes(array.data()[:8], 'little') != functions[0]['st_value']):
        raise ValueError('Teapot preinit must run before ASan; link with the generated '
                         'component layout or scripts/X64EarlyRuntime.ld')


def helper_tp_offset(elf, address):
    """The TP offset a library TLS helper (convert.build_library_tls_adapter) adds, or None."""
    text = [s for s in elf.iter_sections() if s['sh_flags'] & 4 and s['sh_addr'] <= address < s['sh_addr'] + s['sh_size']]
    if len(text) != 1:
        return None
    code = text[0].data()[address - text[0]['sh_addr']:][:17]
    if elf['e_machine'] == 'EM_X86_64':
        # movq %fs:0,%rax; leaq disp32(%rax),%rax; ret
        if code[:12] != bytes.fromhex('64488b042500000000488d80') or code[16:17] != b'\xc3':
            return None
        return int.from_bytes(code[12:16], 'little', signed=True)
    words = [int.from_bytes(code[i:i + 4], 'little') for i in range(0, 16, 4)]
    if elf['e_machine'] == 'EM_AARCH64':
        # movz x0,#hi,lsl #16; movk x0,#lo; ret
        if words[0] & 0xffe0001f != 0xd2a00000 or words[1] & 0xffe0001f != 0xf2800000 or words[2] != 0xd65f03c0:
            return None
        return ((words[0] >> 5) & 0xffff) << 16 | (words[1] >> 5) & 0xffff
    # lui a0,hi; add a0,a0,tp; addi a0,a0,lo; jalr x0,0(ra)
    if words[0] & 0xfff != 0x537 or words[1:] != [0x00450533, words[2], 0x00008067] or words[2] & 0xfffff != 0x50513:
        return None
    high, low = words[0] & 0xfffff000, words[2] >> 20
    return (high - (1 << 32) if high >> 31 else high) + (low - 4096 if low >> 11 else low)


def validate_linked_library_tls(elf, inputs, fuzzer_tls):
    """Each merged library keeps its TLS block (variables at their original
    offsets, initializer, alignment), and each of its helpers returns its
    block address plus the tls_index offset it replaces. Everything else in
    the segment is a pinned fuzzer-archive variable; the executable has none."""
    def fail(detail):
        raise ValueError('linked library TLS: ' + detail)
    libraries = [item for item in inputs.get('selected', ()) if item.get('tls_index_slots')]
    linked = tls_layout(elf)
    if inputs['executable'].get('tls_layout') or linked is None:
        fail('executable TLS or no TLS segment')
    image = next(s for s in elf.iter_segments() if s['p_type'] == 'PT_TLS').data()
    expected = bytearray(len(image))
    symbols = Counter(map(tuple, linked['symbols']))
    table = elf.get_section_by_name('.symtab')
    spans = []
    # Variant I AArch64 puts the block after the 16-byte TCB, aligned (lld getTlsTpOffset).
    tp_base = (-(-16 // linked['align']) * linked['align'] if elf['e_machine'] == 'EM_AARCH64'
               else tls_tp_base(elf['e_machine'], linked))
    for item in libraries:
        layout = item['tls_layout']
        block = table.get_symbol_by_name(library_tls_namespace(item) + '_block') or []
        if len(block) != 1 or block[0]['st_info']['type'] != 'STT_TLS':
            fail(item['soname'] + ' block symbol')
        base = block[0]['st_value']
        variables = Counter((name, base + offset, size) for name, offset, size in layout['symbols'])
        start, end = base, base + layout['filesz']
        if (base % max(1, layout['align']) or linked['align'] < layout['align'] or variables - symbols
                or end > len(image) or hashlib.sha256(image[start:end]).hexdigest() != layout['image_sha256']):
            fail(item['soname'] + ' block moved, misaligned or changed')
        symbols -= variables
        expected[start:end] = image[start:end]
        spans.append((base, base + layout['memsz']))
        for _, offset in item['tls_index_slots']:
            helper = table.get_symbol_by_name(library_tls_helper(item, offset)) or []
            if (len(helper) != 1 or helper_tp_offset(elf, helper[0]['st_value'])
                    != tp_base + base + offset):
                fail(f'{item["soname"]} helper for offset {offset}')
    if Counter((name, size) for name, _, size in symbols.elements()) - (fuzzer_tls or Counter()):
        fail('unpinned TLS variables ' + str(sorted(symbols)))
    spans = sorted(spans + [(offset, offset + size) for _, offset, size in symbols.elements()])
    if (any(a[1] > b[0] for a, b in zip(spans, spans[1:])) or spans[-1][1] > linked['memsz']
            or bytes(expected) != image):
        fail('overlapping blocks or initialized bytes outside library blocks')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inputs', type=Path, required=True, help='Component inputs.json')
    parser.add_argument('--keep-audit-relocs', action='store_true',
                        help='Retain AArch64 link-time relocations in proof binaries')
    parser.add_argument('--fuzzer-archive', type=Path, action='append', default=[],
                        help='A pinned fuzzer archive linked into the binary (libhfuzz.a, libhfcommon.a); '
                             'admits its TLS variables while preserving executable TP offsets')
    parser.add_argument('binary', type=Path)
    args = parser.parse_args()
    inputs = json.loads(args.inputs.read_text())
    executable = inputs['executable']
    with args.binary.open('rb') as stream:
        elf = ELFFile(stream)
        validate_linked_copies(elf, executable, inputs.get('selected', ()))
        validate_linked_executable_exports(elf, executable)
        if any(item.get('tls_index_slots') for item in inputs.get('selected', ())):
            validate_linked_library_tls(elf, inputs, fuzzer_archive_tls(args.fuzzer_archive))
        else:
            validate_linked_tls(elf, executable, fuzzer_archive_tls(args.fuzzer_archive))
        validate_runtime_preinit(elf)
        narrow_fields = audit_narrow_tables(elf)
        if narrow_fields:
            print(f'AArch64 signed narrow table fields verified: {narrow_fields}')
    report = audit_binary(args.binary, strip_relocs=not args.keep_audit_relocs)
    if 'instrumented_ranges' in report:
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()

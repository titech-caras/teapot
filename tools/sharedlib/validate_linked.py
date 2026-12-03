#!/usr/bin/env python3
"""Validate the final link and remove non-loaded AArch64 audit relocations."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile

from elftools.elf.relocation import RelocationSection

from tools.sharedlib.convert import (ARCHITECTURES, dynamic_symbol_records, fuzzer_archive_tls, library_tls_helper,
                                     library_tls_namespace, reject, sha, tls_layout, tls_tp_base,
                                     validate_linked_copies, validate_linked_executable_exports, validate_linked_tls)
from teapot.configs.runtime import GENERATED_NAME_SUFFIXES
from teapot.arch.aarch64.transfer_audit import audit_binary


def validate_x64_preinit(elf):
    """The runtime must prepare depth-zero instrumentation before ASan callbacks (x64 and AArch64)."""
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


def validate_runtime_preinit(elf):
    """Retain CRT GP setup, then runtime shadow setup, before ASan callbacks."""
    if elf['e_machine'] != 'EM_RISCV':
        return validate_x64_preinit(elf)
    if elf.get_section_by_name('teapot_contract') is None:
        return
    table = elf.get_section_by_name('.symtab')
    array = elf.get_section_by_name('.preinit_array')
    crt = table.get_symbol_by_name('load_gp') if table else None
    entries = table.get_symbol_by_name('instrumentation_state_preinit') if table else None
    functions = table.get_symbol_by_name('instrumentation_preinit') if table else None
    if (not array or not crt or len(crt) != 1 or array['sh_size'] < 16
            or int.from_bytes(array.data()[:8], 'little') != crt[0]['st_value']):
        raise ValueError('RISC-V CRT load_gp must be the first preinit callback')
    if (not entries or len(entries) != 1 or not functions or len(functions) != 1
            or entries[0]['st_value'] != array['sh_addr'] + 8
            or int.from_bytes(array.data()[8:16], 'little') != functions[0]['st_value']):
        raise ValueError('Teapot preinit must run before ASan; link with the generated '
                         'component layout or scripts/RISCV64EarlyRuntime.ld')


def object_initializer(elf, address, size):
    """An ELF object's initial bytes and the dynamic relocations inside it."""
    sections = [s for s in elf.iter_sections() if s['sh_flags'] & 2 and s['sh_addr'] <= address
                and address + size <= s['sh_addr'] + s['sh_size'] and s['sh_type'] != 'SHT_NULL']
    if len(sections) != 1:
        return None, None
    section = sections[0]
    data = (bytes(size) if section['sh_type'] == 'SHT_NOBITS'
            else section.data()[address - section['sh_addr']:address - section['sh_addr'] + size])
    relocations = {}
    for table in elf.iter_sections():
        if not isinstance(table, RelocationSection) or not table['sh_flags'] & 2:
            continue
        symbols = elf.get_section(table['sh_link'])
        for relocation in table.iter_relocations():
            if address <= relocation['r_offset'] < address + size:
                symbol = symbols.get_symbol(relocation['r_info_sym']) if relocation['r_info_sym'] else None
                relocations[relocation['r_offset'] - address] = (
                    relocation['r_info_type'], symbol.name if symbol else '', relocation.entry.get('r_addend', 0))
    return data, relocations


def validate_linked_merged_copy(elf, copy, provider, path):
    """The provider of this COPY was merged. The link must hold ONE object, the
    library's own definition with its initializer, instead of a loader copy.

    Every reference binds by name: the executable's through its COPY
    forwarding, the library's through its GOT. So the name must have exactly
    one definition and no import or COPY left. A pointer the loader relocated
    in the library must hold the merged address of the same named target.
    """
    symbol, name = copy['symbol'], copy['symbol']['name']

    def fail(detail):
        reject('COPY_RELOCATION', path, 'merged COPY {}: {}'.format(name, detail))
    if sha(provider['path']) != provider['sha256']:
        fail('provider changed since inspection')
    originals = [s for s in provider['symbols'] if s['name'] == name and s.get('version') == symbol.get('version')
                 and s['size'] == symbol['size'] and s['type'] == 'STT_OBJECT' and isinstance(s['section'], int)]
    if len(originals) != 1:
        fail('no unique provider object')
    size, arch = symbol['size'], ARCHITECTURES[elf['e_machine']]
    absolute = {'EM_X86_64': 1, 'EM_AARCH64': 257, 'EM_RISCV': 2}[elf['e_machine']]
    with Path(provider['path']).open('rb') as stream:
        library = ELFFile(stream)
        initial, slots = object_initializer(library, originals[0]['address'], size)
        table = library.get_section_by_name('.symtab')
        named = [(s.name, s['st_value'], s['st_size']) for s in (table.iter_symbols() if table else ())
                 if s.name and not s.name.startswith('$') and isinstance(s['st_shndx'], int)
                 and s['st_info']['type'] in ('STT_FUNC', 'STT_OBJECT', 'STT_NOTYPE')]
    if initial is None:
        fail('provider object is not in one allocated section')
    symtab = elf.get_section_by_name('.symtab')
    if symtab is None:
        fail('the merged link has no symbol table')
    final = [s for s in symtab.iter_symbols() if s.name and isinstance(s['st_shndx'], int)]
    definitions = [s for s in final if s.name == name and s['st_info']['bind'] != 'STB_LOCAL']
    if len(definitions) != 1 or definitions[0]['st_size'] != size or definitions[0]['st_info']['type'] != 'STT_OBJECT':
        fail('the merged link must define exactly one object of the original size')
    address = definitions[0]['st_value']
    image, relocations = object_initializer(elf, address, size)
    dynamic, _, _ = dynamic_symbol_records(elf)
    if image is None or any(s['name'] == name and s['section'] == 'SHN_UNDEF' for s in dynamic):
        fail('not one allocated definition')
    for table in elf.iter_sections():
        if isinstance(table, RelocationSection) and table['sh_flags'] & 2 and any(
                r['r_info_type'] == arch['copy'] and r['r_info_sym'] and
                elf.get_section(table['sh_link']).get_symbol(r['r_info_sym']).name == name
                for r in table.iter_relocations()):
            fail('the loader still copies it')
    expected = bytearray(initial)
    for offset, (kind, target, addend) in sorted(slots.items()):
        value = int.from_bytes(image[offset:offset + 8], 'little')
        if kind == arch['relative']:
            # The same named place: a symbol of the library at or around the target.
            places = {(n.split('_disambig_')[0], addend - start) for n, start, length in named
                      if start <= addend < start + max(length, 1)}
            matched = relocations.get(offset) is None and any(
                s.name.split('_disambig_')[0] == n and s['st_value'] + delta == value
                for s in final for n, delta in places)
        elif kind == absolute and target:
            # The loader's symbol, its canonical PLT entry, or the runtime wrapper that
            # Teapot binds a rewritten pointer to (malloc -> malloc__dift_wrapper__).
            names = {target} | {target + suffix for suffix in GENERATED_NAME_SUFFIXES}
            matched = relocations.get(offset) == (absolute, target, addend) or any(
                s.name in names and s['st_info']['bind'] != 'STB_LOCAL' and s['st_value']
                and s['st_value'] + addend == value for s in symtab.iter_symbols())
        else:
            matched = False
        if not matched or offset + 8 > size:
            fail('initializer pointer at +{} does not resolve to its original target'.format(offset))
        expected[offset:offset + 8] = image[offset:offset + 8]
    if bytes(expected) != image or set(relocations) - set(slots):
        fail('initializer differs from the library object')


def validate_linked_merged_copies(elf, executable, selected):
    merged = {item['soname']: item for item in selected}
    for copy in executable.get('copy_relocations', ()):
        if copy.get('provider') in merged:
            validate_linked_merged_copy(elf, copy, merged[copy['provider']], executable['path'])


def validate_linked_version_namesakes(elf, executable, selected):
    """A merged library's hidden version of a name that an external DSO also defines (convert.validate_closure:
    version_namesakes) keeps its body under its private linker name. Nothing merged defines the name, so every
    reference binds to the external version it names: the link imports exactly those versions."""
    symtab = elf.get_section_by_name('.symtab')
    final = [s for s in symtab.iter_symbols() if isinstance(s['st_shndx'], int)] if symtab else []
    dynamic, _, _ = dynamic_symbol_records(elf)
    for item in selected:
        for row in item.get('version_namesakes', ()):
            name, bound = row['name'], {tuple(b) for b in row['bound']}

            def fail(detail):
                reject('AMBIGUOUS_GLOBAL_BINDING', item['path'], 'linked {}@{}: {}'.format(name, row['version'], detail))
            if any(s.name.split('@')[0] == name and s['st_info']['bind'] != 'STB_LOCAL' for s in final) or any(
                    s['name'] == name and s['section'] != 'SHN_UNDEF' for s in dynamic):
                fail('the merged link defines the name')
            if not any(s.name == row['linker_name'] for s in final):
                fail('the hidden body is not defined under ' + row['linker_name'])
            imports = {(s.get('version_library'), s.get('version')) for s in dynamic
                       if s['name'] == name and s['section'] == 'SHN_UNDEF'}
            wanted = {(s.get('version_library'), s.get('version')) for i in [executable] + selected
                      for s in i['symbols'] if s['name'] == name and s['section'] == 'SHN_UNDEF'}
            if imports - bound or wanted - imports:
                fail('imports {} for references {}, external definitions {}'.format(
                    sorted(imports), sorted(wanted), sorted(bound)))


def validate_linked_riscv_anchors(elf, components):
    """A base rebound out of a section the printer skips (teapot/arch/riscv64/skipped_anchors.py) is owner + delta
    at every printed copy of its AUIPC (an adjacent auipc/addi pair), and its recorded accesses lie in the owner's
    output section."""
    if not any(component.get('riscv_anchor_rebinds') for component in components):
        return  # most links: do not read the whole symbol table (minutes on large links)
    symtab = elf.get_section_by_name('.symtab')
    values = {}
    for symbol in (symtab.iter_symbols() if symtab else ()):
        values.setdefault(symbol.name, []).append(symbol['st_value'])
    allocated = [s for s in elf.iter_sections() if s['sh_flags'] & 2]

    def section_at(address):
        found = [s for s in allocated if s['sh_addr'] <= address < s['sh_addr'] + s['sh_size']]
        return found[0] if len(found) == 1 else None
    for component in components:
        for row in component.get('riscv_anchor_rebinds', ()):
            def fail(detail):
                raise ValueError('linked RV64 anchor {} of {}: {}'.format(row['site'], component['component_id'], detail))
            owner = values.get(row['symbol'], [])
            if len(owner) != 1:
                fail('{} definitions of {}'.format(len(owner), row['symbol']))
            base, section = owner[0] + row['delta'], section_at(owner[0])
            # No recorded access: a compared-only end pointer, at most one past the owner's section.
            if section is None or section.name != row['section'] or not all(
                    section['sh_addr'] <= base + use < section['sh_addr'] + section['sh_size'] for use in row['uses']
            ) or not row['uses'] and not section['sh_addr'] < base <= section['sh_addr'] + section['sh_size']:
                fail('accesses {} from {:#x} are not all in {}'.format(row['uses'], base, row['section']))
            if not row['labels']:
                fail('no printed site')
            for label in row['labels']:
                at = values.get(label, [])
                text = section_at(at[0]) if len(at) == 1 else None
                if text is None or not text['sh_flags'] & 4 or text['sh_type'] != 'SHT_PROGBITS':
                    fail('{} is not one code address'.format(label))
                elf.stream.seek(text['sh_offset'] + at[0] - text['sh_addr'])
                high, low = (int.from_bytes(elf.stream.read(4), 'little') for _ in range(2))
                register = (high >> 7) & 31
                if high & 0x7f != 0x17 or low & 0x707f != 0x13 or (low >> 7) & 31 != register or (
                        low >> 15) & 31 != register:
                    fail('{} is not an auipc/addi pair: {:08x} {:08x}'.format(label, high, low))
                value = at[0] + ((high & 0xfffff000) ^ 0x80000000) - 0x80000000 + ((low >> 20) ^ 0x800) - 0x800
                if value != base:
                    fail('{} computes {:#x}, not {} + {} = {:#x}'.format(label, value, row['symbol'], row['delta'], base))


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
        validate_linked_copies(elf, executable, inputs.get('external', ()), inputs.get('selected', ()))
        validate_linked_merged_copies(elf, executable, inputs.get('selected', ()))
        validate_linked_version_namesakes(elf, executable, inputs.get('selected', ()))
        validate_linked_executable_exports(elf, executable)
        if any(item.get('tls_index_slots') for item in inputs.get('selected', ())):
            validate_linked_library_tls(elf, inputs, fuzzer_archive_tls(args.fuzzer_archive))
        else:
            validate_linked_tls(elf, executable, fuzzer_archive_tls(args.fuzzer_archive))
        validate_runtime_preinit(elf)
        components = args.inputs.parent / 'components.json'  # rewrite_components writes it beside inputs.json
        if components.exists():
            validate_linked_riscv_anchors(elf, json.loads(components.read_text())['components'])
    report = audit_binary(args.binary, strip_relocs=not args.keep_audit_relocs)
    if report['narrow_table_fields']:
        print(f'AArch64 signed narrow table fields verified: {report["narrow_table_fields"]}')
    if 'instrumented_ranges' in report:
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()

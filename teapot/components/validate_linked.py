"""Validate the final link and remove non-loaded AArch64 audit relocations."""
import argparse
import json
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from teapot.arch.aarch64.transfer_audit import audit_binary
from teapot.components.common import ARCHITECTURES, reject, sha
from teapot.components.elf_symbols import copy_relocation_symbol, dynamic_symbol_records, executable_export_link_flags
from teapot.components.linked_tls import fuzzer_archive_tls, validate_linked_library_tls, validate_linked_tls
from teapot.configs.runtime import GENERATED_NAME_SUFFIXES


def copy_provider_aliases(copy, providers):
    """Aliases must be the same versioned object in the recorded external DSO."""
    symbol = copy['symbol']
    matches = [p for p in providers if p.get('soname') == copy['provider']]
    if len(matches) != 1:
        return set()
    provider = matches[0]
    if not provider.get('sha256') or sha(provider['path']) != provider['sha256']:
        reject('COPY_RELOCATION', provider['path'],
               'COPY provider changed since inspection')
    originals = [s for s in provider['symbols'] if s['name'] == symbol['name']
                 and s.get('version') == symbol.get('version')
                 and s['size'] == symbol['size'] and s['type'] == 'STT_OBJECT'
                 and isinstance(s['section'], int)]
    if len(originals) != 1:
        return set()
    original = originals[0]
    return {s['name'] for s in provider['symbols']
            if all(s.get(k) == original.get(k) for k in
                   ('section', 'address', 'size', 'type', 'visibility', 'version'))
            and s['binding'] in ('STB_GLOBAL', 'STB_WEAK')}


def validate_linked_copies(elf, executable, providers=(), selected=()):
    """The final loader must still initialize every admitted COPY destination.
    A COPY whose provider was merged (one of the selected) has no loader copy;
    validate_linked.py proves it became the library's object."""
    merged = {item['soname'] for item in selected}
    copies = [copy for copy in executable.get('copy_relocations', ()) if copy.get('provider') not in merged]
    if not copies:
        return
    symbols, _, _ = dynamic_symbol_records(elf)
    actual = []
    for section in elf.iter_sections():
        if not isinstance(section, RelocationSection):
            continue
        if not section['sh_flags'] & 2 and elf.get_section(section['sh_link'])['sh_type'] == 'SHT_SYMTAB':
            continue
        for relocation in section.iter_relocations():
            if relocation['r_info_type'] == ARCHITECTURES[elf['e_machine']]['copy']:
                actual.append(copy_relocation_symbol(elf, section, relocation, symbols,
                                                     executable['path'], 'executable'))
    needed = {tag.needed for tag in elf.get_section_by_name('.dynamic').iter_tags()
              if tag.entry.d_tag == 'DT_NEEDED'}
    for copy in copies:
        symbol = copy['symbol']
        matches = [candidate for candidate in actual if all(candidate.get(key) == symbol.get(key)
                   for key in ('name', 'version', 'size'))]
        if not matches:
            aliases = copy_provider_aliases(copy, providers)
            matches = [candidate for candidate in actual
                       if candidate['name'] in aliases
                       and all(candidate.get(k) == symbol.get(k) for k in
                               ('version', 'version_library', 'size'))
                       and any(original['name'] == symbol['name']
                               and isinstance(original['section'], int)
                               and all(original.get(k) == candidate.get(k) for k in
                                       ('address', 'section', 'size', 'type', 'visibility', 'version', 'version_library'))
                               and original['binding'] == symbol['binding']
                               for original in symbols)]
        if len(matches) != 1 or copy['provider'] not in needed:
            reject('COPY_RELOCATION', executable['path'], 'final loader COPY lost: ' + symbol['name'])


def validate_linked_executable_exports(elf, executable):
    """Check that relinking retained the original external lookup identities."""
    names = {flag.split('=', 1)[1] for flag in executable_export_link_flags(executable)}
    if not names:
        return
    actual, _, _ = dynamic_symbol_records(elf)
    for symbol in executable['symbols']:
        if symbol['name'] not in names or symbol['section'] == 'SHN_UNDEF':
            continue
        keys = ('name', 'binding', 'type', 'visibility', 'version', 'version_default')
        if symbol['type'] == 'STT_OBJECT':
            keys += ('size',)
        matches = [candidate for candidate in actual
                   if isinstance(candidate['section'], int)
                   and all(candidate.get(key) == symbol.get(key) for key in keys)]
        if len(matches) != 1:
            reject('MISSING_EXECUTABLE_EXPORT', executable['path'], symbol['name'])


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
    """A merged library's hidden version of a name that an external DSO also defines (closure.py:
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
        components = args.inputs.parent / 'components.json'  # the driver writes it beside inputs.json
        if components.exists():
            validate_linked_riscv_anchors(elf, json.loads(components.read_text())['components'])
    report = audit_binary(args.binary, strip_relocs=not args.keep_audit_relocs)
    if 'instrumented_ranges' in report:
        print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()

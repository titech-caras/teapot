"""Dynamic symbols, their versions, and the names that they get in the link of all components."""
from teapot.components.common import content_key, reject


def executable_export_link_flags(item):
    """Retain original exports needed by external DSOs and GNU_UNIQUE lookup."""
    if item['role'] != 'executable':
        return []
    return ['--export-dynamic-symbol=' + name for name in sorted({
        symbol['name'] for symbol in item['symbols']
        if symbol['binding'] in ('STB_GNU_UNIQUE', 'STB_LOOS')
        and symbol['type'] == 'STT_OBJECT' and symbol['section'] != 'SHN_UNDEF'}
        | set(item.get('external_interposition_exports', ())))]


def sym_record(symbol):
    return {'name': symbol.name, 'type': symbol['st_info']['type'],
            'binding': symbol['st_info']['bind'],
            'visibility': symbol['st_other']['visibility'],
            'section': symbol['st_shndx'], 'address': symbol['st_value'],
            'size': symbol['st_size']}


def dynamic_symbol_records(elf):
    """Retain version-qualified identities instead of flattening ELF names."""
    definitions, requirements, by_index = [], [], {}
    section = elf.get_section_by_name('.gnu.version_d')
    if section is not None:
        for version, auxiliaries in section.iter_versions():
            names = [aux.name for aux in auxiliaries]
            if not names:
                raise ValueError('empty ELF version definition')
            row = {'name': names[0], 'parents': names[1:],
                   'flags': version['vd_flags'], 'index': version['vd_ndx']}
            definitions.append(row)
            by_index[row['index']] = {'version': row['name'], 'version_library': None}
    section = elf.get_section_by_name('.gnu.version_r')
    if section is not None:
        for version, auxiliaries in section.iter_versions():
            names = []
            for aux in auxiliaries:
                names.append(aux.name)
                by_index[aux['vna_other'] & 0x7fff] = {
                    'version': aux.name, 'version_library': version.name}
            requirements.append({'library': version.name, 'versions': names})
    table = elf.get_section_by_name('.dynsym')
    versions = elf.get_section_by_name('.gnu.version')
    symbols = []
    for index, symbol in enumerate(table.iter_symbols()):
        if not symbol.name:
            continue
        row = sym_record(symbol)
        if versions is not None:
            ndx = versions.get_symbol(index)['ndx']
            if isinstance(ndx, int) and ndx & 0x7fff > 1:
                version = by_index.get(ndx & 0x7fff)
                if version is None:
                    raise ValueError('unresolved ELF version index {}'.format(ndx))
                row.update(version)
                row['version_default'] = (symbol['st_shndx'] != 'SHN_UNDEF' and not ndx & 0x8000)
        symbols.append(row)
    return symbols, definitions, requirements


def version_node_symbol(item, symbol):
    return (symbol['section'] == 'SHN_ABS' and any(
        symbol['name'] == version['name'] for version in item.get('version_definitions', ())))


def copy_relocation_symbol(elf, section, relocation, symbols, path, role):
    """A loader COPY is an executable data import, not a selected definition."""
    table = elf.get_section(section['sh_link'])
    if role != 'executable' or table['sh_type'] != 'SHT_DYNSYM' or relocation.entry.get('r_addend', 0):
        reject('COPY_RELOCATION', path, 'unsupported COPY source/table/addend')
    raw = sym_record(table.get_symbol(relocation['r_info_sym']))
    matches = [symbol for symbol in symbols if all(symbol[key] == value for key, value in raw.items())]
    # LLD may retain both the versioned and unversioned spelling in dynsym.
    # Only identical complete identities describe one COPY destination.
    if len(matches) > 1 and all(symbol == matches[0] for symbol in matches):
        matches = matches[:1]
    if (len(matches) != 1 or raw['type'] != 'STT_OBJECT' or raw['binding'] not in ('STB_GLOBAL', 'STB_WEAK')
            or raw['visibility'] != 'STV_DEFAULT' or not isinstance(raw['section'], int)
            or raw['address'] != relocation['r_offset'] or raw['size'] <= 0):
        reject('COPY_RELOCATION', path, 'COPY must name its defined, sized data destination')
    target = elf.get_section(raw['section'])
    if (target['sh_flags'] & 3 != 3 or raw['address'] < target['sh_addr']
            or raw['address'] + raw['size'] > target['sh_addr'] + target['sh_size']):
        reject('COPY_RELOCATION', path, 'COPY destination is not writable allocated data')
    return matches[0]


def selected_version_name(soname, name, version):
    """Stable static-link identity; independent of the referring executable."""
    return '__teapot_selected_version_' + content_key([soname, name, version])


def reconstructed_symbol_name(symbol, item=None):
    if (item and item.get('resolve_selected_versions') and item['role'] == 'selected'
            and symbol.get('version') and symbol.get('version_library') is None):
        return selected_version_name(item['soname'], symbol['name'], symbol['version'])
    if not symbol.get('version'):
        return symbol['name']
    return symbol['name'] + ('@@' if symbol.get('version_default') else '@') + symbol['version']

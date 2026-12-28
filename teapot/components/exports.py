"""Which functions of a part the others may call by name."""
from pathlib import Path

from elftools.elf.elffile import ELFFile

from teapot.components.closure import require_callback_closure
from teapot.components.elf_symbols import reconstructed_symbol_name, selected_version_name, version_node_symbol
from teapot.configs.blacklist import is_blacklisted_function_name


def executable_entry_exports(item):
    """The preserved executable entry is not an instrumented call provider."""
    if item['role'] != 'executable':
        return frozenset()
    candidates = []
    for symbol in item['symbols']:
        if (not isinstance(symbol['section'], int) or symbol['type'] != 'STT_FUNC'
                or symbol['binding'] != 'STB_GLOBAL' or symbol['visibility'] != 'STV_DEFAULT'
                or symbol['address'] != item['entry']):
            continue
        names = {reconstructed_symbol_name(symbol, item)}
        if symbol.get('version_default'):
            names.add(symbol['name'])
        names = {name for name in names if is_blacklisted_function_name(name)}
        if names:
            candidates.append((symbol['section'], names))
    if not candidates:
        return frozenset()
    with Path(item['path']).open('rb') as stream:
        elf = ELFFile(stream)
        return frozenset(name for section, names in candidates
                         if elf.get_section(section).name == '.text' for name in names)


def exports(item, functions_only=True):
    # EXECUTABLE-WEAK-CALLBACKS-OPT-IN-R1: export only closure-validated callbacks.
    require_callback_closure(item)
    names = set()
    for symbol in item["symbols"]:
        if (symbol["section"] == "SHN_UNDEF" or (functions_only and symbol["type"] != "STT_FUNC")
                or version_node_symbol(item, symbol)
                or symbol['name'] in item.get('executable_interpositions', ())
                or (symbol["binding"] != "STB_GLOBAL" and not (
                    item['role'] == 'executable' and
                    (symbol['name'] in item.get('executable_weak_callbacks', ()) or
                     (symbol['binding'] in ('STB_GNU_UNIQUE', 'STB_LOOS')
                      and symbol['type'] == 'STT_OBJECT'))))
                or symbol["visibility"] != "STV_DEFAULT"):
            continue
        names.add(reconstructed_symbol_name(symbol, item))
        if symbol.get("version_default"):
            names.add(symbol["name"])
    # Preserve its actual linked symbol, but never require a transient marker
    # or allow selected calls to this deliberately uninstrumented CRT entry.
    trusted_entry = executable_entry_exports(item) if functions_only else frozenset()
    return frozenset(names - trusted_entry)


def export_bindings(executable, selected, external):
    trusted_entry = executable_entry_exports(executable)
    for item in selected + external:
        for symbol in item['symbols']:
            if symbol['section'] == 'SHN_UNDEF' and (
                    symbol['name'] in trusted_entry or
                    reconstructed_symbol_name(symbol, item) in trusted_entry):
                raise RuntimeError('selected/external input imports trusted executable entry: ' + symbol['name'])
    return [(name, item['soname'] or 'executable')
            for item in [executable] + selected for name in exports(item)]


def component_bindings(item, context):
    """Keep only providers which this ELF can name, plus its own entries.

    In particular, unrelated executable exports do not change a library's
    call policy. Versioned imports use the same identities as the 
    """
    names = set(exports(item)) | set(item.get('executable_interpositions', ()))
    selected_sonames = {name for name, _ in context['selected_libraries']}
    for symbol in item['symbols']:
        if symbol['section'] != 'SHN_UNDEF':
            continue
        library = symbol.get('version_library')
        if (item.get('resolve_selected_versions') and symbol.get('version')
                and library in selected_sonames):
            names.add(selected_version_name(library, symbol['name'], symbol['version']))
        else:
            names.add(reconstructed_symbol_name(symbol, item))
    return sorted((name, owner) for name, owner in context['bindings'] if name in names)

"""Whether program and libraries together define every name exactly once."""
from teapot.components.common import reject
from teapot.components.elf_symbols import reconstructed_symbol_name, selected_version_name, version_node_symbol
from teapot.components.startup import CRT_WEAK


# EXECUTABLE-WEAK-CALLBACKS-OPT-IN-R1: producer ELF binding policy, default refusal.
def weak_callback_definition(symbol):
    return (symbol['binding'] == 'STB_WEAK' and symbol['type'] == 'STT_FUNC'
            and symbol['visibility'] == 'STV_DEFAULT' and isinstance(symbol['section'], int)
            and not symbol.get('version'))


def require_callback_closure(item):
    if item.get('executable_weak_callbacks') and not item.get('weak_callback_closure_validated'):
        reject('WEAK_BINDING', item['path'], 'executable callbacks require complete binding-closure validation')


def validate_closure(executable, selected, external):
    for item in [executable] + selected:
        if item.get('executable_weak_callbacks'):
            item['weak_callback_closure_validated'] = False
            if item.get('allow_executable_weak_callbacks') is not True:
                reject('WEAK_BINDING', item['path'], 'callback opt-in absent in closure item')
    for item in selected + external:
        if item['machine'] != executable['machine']:
            reject('MIXED_ARCHITECTURES', item['path'], executable['machine'] + ' required')
        if executable['machine'] == 'EM_RISCV' and (
                item.get('riscv_profile', 'lp64d') != executable.get('riscv_profile', 'lp64d') or
                item['elf_flags'] & 6 != executable['elf_flags'] & 6):
            reject('MIXED_RISCV_ABI_PROFILE', item['path'], 'all providers must use the same calling ABI/profile')
    providers = {}
    for item in selected + external:
        if not item['soname']:
            reject('MISSING_SONAME', item['path'], 'explicit dependency SONAME required')
        if item['soname'] in providers:
            reject('DUPLICATE_SONAME', item['path'], item['soname'])
        providers[item['soname']] = item
    for item in [executable] + selected + external:
        for needed in item['needed']:
            if needed not in providers:
                reject('INCOMPLETE_DEPENDENCY_CLOSURE', item['path'], needed)
    for name in executable.get('executable_weak_callbacks', ()):
        definitions = [(item, s) for item in [executable] + selected + external
                       for s in item['symbols'] if s['name'] == name and s['section'] != 'SHN_UNDEF']
        imports = [s for item in selected for s in item['symbols']
                   if s['name'] == name and s['section'] == 'SHN_UNDEF']
        other_definitions = [s for item in selected + external
                             for s in item.get('static_symbols', ())
                             if s['name'].split('@')[0] == name and s['section'] != 'SHN_UNDEF']
        if (len(definitions) != 1 or definitions[0][0] is not executable or other_definitions
                or not weak_callback_definition(definitions[0][1]) or not imports
                or any(s['binding'] != 'STB_WEAK' or s['visibility'] != 'STV_DEFAULT'
                       or s['type'] not in ('STT_FUNC', 'STT_NOTYPE') or s.get('version') for s in imports)):
            reject('WEAK_BINDING', executable['path'], name)
    for item in selected:
        if set(item.get('executable_weak_callbacks', ())) - set(executable.get('executable_weak_callbacks', ())):
            reject('WEAK_BINDING', item['path'], 'weak import has no executable callback definition')
    # A COPY source must be a uniquely resolved object, never guessed from an
    # unrelated DSO. A retained external keeps its loader COPY. A selected
    # provider is merged: its definition becomes the one object that both the
    # executable and the library bind by name (validate_linked_merged_copy).
    # Under DT_SYMBOLIC the library bound its own references to a second
    # object, so merging would change which object it uses. A weak COPY keeps
    # its libstdc++-only, external-only rule.
    copies = executable.get('copy_relocations', ())
    reachable = set()
    pending = list(executable['needed']) if copies else []
    for name in pending:
        if name not in reachable:
            reachable.add(name)
            pending.extend(providers[name]['needed'])
    for copy in copies:
        symbol = copy['symbol']
        matches = [(item, candidate) for name, item in providers.items() if name in reachable
                   for candidate in item['symbols']
                   if candidate['name'] == symbol['name'] and candidate['section'] != 'SHN_UNDEF'
                   and candidate['visibility'] == 'STV_DEFAULT'
                   and candidate['binding'] in ('STB_GLOBAL', 'STB_WEAK', 'STB_GNU_UNIQUE', 'STB_LOOS')
                   and (candidate.get('version') == symbol.get('version') if symbol.get('version')
                        else not candidate.get('version') or candidate.get('version_default'))]
        if (len(matches) != 1
                or (matches[0][0]['role'] == 'selected' and matches[0][0].get('symbolic_lookup'))
                or matches[0][1]['type'] != 'STT_OBJECT' or matches[0][1]['size'] != symbol['size']
                or not isinstance(matches[0][1]['section'], int)
                or (symbol['binding'] == 'STB_WEAK' and (matches[0][0]['soname'] != 'libstdc++.so.6'
                                                         or matches[0][0]['role'] != 'external'))
                or symbol.get('version_library') not in (None, matches[0][0]['soname'])):
            reject('COPY_RELOCATION', executable['path'], 'COPY provider is not an exact object: ' + symbol['name'])
        copy['provider'] = matches[0][0]['soname']
    # The executable is first in the loader scope. Preserve its original
    # exports when only external DSOs also define them. Selected duplicates
    # keep the ordinary strong-definition contract below.
    definitions, hidden = {}, {}
    executable.pop('external_interposition_exports', None)
    for item in selected:
        item['executable_interpositions'] = []
        item.pop('version_namesakes', None)
    for item in [executable] + selected + external:
        for symbol in item['symbols']:
            if item is executable and any(symbol == copy['symbol'] for copy in copies):
                continue  # loader-owned external import, not an ordinary input definition
            if version_node_symbol(item, symbol):
                continue
            if symbol['section'] == 'SHN_UNDEF' or symbol['binding'] == 'STB_LOCAL':
                continue
            if symbol['visibility'] == 'STV_HIDDEN':
                continue
            if item['role'] == 'selected' and symbol.get('version') and not symbol.get('version_default'):
                hidden.setdefault(symbol['name'], []).append((item, symbol))
                continue
            definitions.setdefault(symbol['name'], []).append((item, symbol))
    # ld.so binds a versioned reference to the definition of that version
    # (glibc dl-lookup.c check_match), so a selected library's hidden
    # (non-default, "@") version does not take references to an external
    # DSO's version of the same name. resolve_selected_symbol_versions gives
    # it a private linker name and leaves the name to the external definition.
    # Admitted only when every reference names another version (lookup
    # matches version names, not files) that exactly one external DSO
    # defines. ld.so may bind an unversioned reference to a hidden definition
    # (version index 2) and a versioned reference to an unversioned
    # definition, so those stay refused as ambiguous.
    for name, entries in hidden.items():
        (item, symbol), others = entries[0], definitions.get(name, [])
        bound = sorted({(other['soname'], s['version']) for other, s in others if s.get('version')})
        references = [s for i in [executable] + selected + external for s in i['symbols']
                      if s['name'] == name and s['section'] == 'SHN_UNDEF']
        if (len(entries) == 1 and others and len(bound) == len(others)
                and all(other['role'] == 'external' for other, _ in others)
                and symbol['version'] not in {version for _, version in bound}
                and all((s.get('version_library'), s.get('version')) in bound for s in references)):
            item['version_namesakes'] = item.get('version_namesakes', []) + [{
                'name': name, 'version': symbol['version'], 'bound': bound,
                'linker_name': selected_version_name(item['soname'], name, symbol['version'])}]
        else:
            definitions.setdefault(name, []).extend(entries)
    for name, entries in definitions.items():
        items = [item for item, _ in entries]
        paths = {item['path'] for item in items}
        selected_definitions = [i for i in items if i['role'] != 'external']
        if len(paths) > 1 and selected_definitions:
            main = [(item, symbol) for item, symbol in entries if item is executable]
            dso = [(item, symbol) for item, symbol in entries if item['role'] == 'selected']
            ordinary = lambda s: (s['binding'] == 'STB_GLOBAL' and
                s['visibility'] == 'STV_DEFAULT' and isinstance(s['section'], int) and
                s['type'] in ('STT_FUNC', 'STT_OBJECT') and not s.get('version'))
            if main and not dso:
                executable.setdefault('external_interposition_exports', []).append(name)
            elif (len(entries) == 2 and len(main) == len(dso) == 1 and
                    ordinary(main[0][1]) and ordinary(dso[0][1]) and
                    main[0][1]['type'] == dso[0][1]['type'] and
                    not dso[0][0].get('symbolic_lookup')):
                dso[0][0]['executable_interpositions'].append(name)
            else:
                reject('AMBIGUOUS_GLOBAL_BINDING', selected_definitions[0]['path'],
                       '{} also defined in {}'.format(name, ', '.join(sorted(paths))))
        if name in CRT_WEAK - {'__cxa_finalize'}:
            reject('CALLABLE_CRT_HOOK', items[0]['path'], name)
    # Merged library TLS joins the executable's block in ordinary link order;
    # only the generated layout keeps the executable's own TP offsets, and
    # it does not place library blocks.
    if executable.get('tls_layout') and any(item.get('tls_index_slots') for item in selected):
        reject('UNSUPPORTED_TLS_MODEL', executable['path'], 'executable TLS together with selected-library TLS')
    selected_sonames = {item['soname'] for item in selected}
    for item in [executable] + selected:
        for version in item['versions']:
            if version['library'] in selected_sonames:
                if not item.get('resolve_selected_versions'):
                    reject('SELECTED_SYMBOL_VERSION_REFERENCE', item['path'], version['library'])
                provider = providers[version['library']]
                available = {definition['name'] for definition in provider['version_definitions']}
                missing = set(version['versions']) - available
                if missing:
                    reject('MISSING_SELECTED_SYMBOL_VERSION', item['path'],
                           '{}: {}'.format(version['library'], ', '.join(sorted(missing))))
        for symbol in item['symbols']:
            if symbol['section'] != 'SHN_UNDEF' or symbol.get('version_library') not in selected_sonames:
                continue
            provider = providers[symbol['version_library']]
            if not any(candidate['section'] != 'SHN_UNDEF' and
                       candidate['name'] == symbol['name'] and
                       candidate.get('version') == symbol.get('version')
                       for candidate in provider['symbols']):
                reject('MISSING_SELECTED_SYMBOL_VERSION', item['path'],
                       reconstructed_symbol_name(symbol))
    for item in external:
        if selected_sonames.intersection(item['needed']):
            reject('EXTERNAL_DEPENDS_ON_SELECTED', item['path'], str(item['needed']))
    # Dependency-compatible deterministic array order for the narrowly validated
    # CRT callback subset. Its registration hooks are absent and no selected
    # module registers C++ destructors, so sibling callbacks are order-independent.
    # This is NOT a general emulation of the loader's sibling initialization order.
    ordering, visiting, visited = [], set(), set()
    def visit(item):
        name = item['soname']
        if name in visiting:
            reject('SELECTED_DEPENDENCY_CYCLE', item['path'], name)
        if name in visited:
            return
        visiting.add(name)
        for dependency in item['needed']:
            if dependency in selected_sonames:
                visit(providers[dependency])
        visiting.remove(name)
        visited.add(name)
        ordering.append(name)
    dependencies = executable['needed']
    if executable.get('preserve_selected_lifecycle'):
        dependencies = list(reversed(dependencies))
    for dependency in dependencies:
        if dependency in selected_sonames:
            visit(providers[dependency])
    if len(visited) != len(selected):
        reject('UNREACHABLE_SELECTED_LIBRARY', executable['path'], str(selected_sonames - visited))
    for item in [executable] + selected:
        if item.get('executable_weak_callbacks'):
            item['weak_callback_closure_validated'] = True
    return ordering

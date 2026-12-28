"""The changes that make a lifted file a part of one program. They come before the instrumentation."""
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
import gtirb

from teapot.components.common import content_key, dump, reject
from teapot.components.elf_symbols import reconstructed_symbol_name, selected_version_name
from teapot.components.tls import rewrite_library_tls
from teapot.components.unwind import resolve_arm64_lsda_references
from teapot.passes.preprocessing.normalize_aarch64_got_anchors_pass import GOT_RELOCATIONS
from teapot.preprocess.runtime_names import rename_local_runtime_symbols


def validate_copy_forwarding(module, item):
    """Keep DDisasm's external references; a plain copied BSS label is not an import."""
    forwarding = module.aux_data.get('symbolForwarding')
    info = module.aux_data.get('elfSymbolInfo')
    for copy in item.get('copy_relocations', ()):
        symbol = copy['symbol']
        matches = [source for source, target in (forwarding.data.items() if forwarding else ())
                   if isinstance(source.referent, gtirb.DataBlock)
                   and source.referent.address == copy['address'] and not source.at_end
                   and isinstance(target.referent, gtirb.ProxyBlock)
                   and target.name.split('@')[0] == symbol['name']
                   and info and info.data.get(source, ())[:4] ==
                   (symbol['size'], 'OBJECT', symbol['binding'].removeprefix('STB_'), 'DEFAULT')]
        if len(matches) != 1:
            reject('COPY_RELOCATION', item['path'], 'missing external COPY forwarding: ' + symbol['name'])


def resolve_selected_symbol_versions(module, item, selected_sonames):
    """Resolve selected versions to explicit ET_REL identities, not DSOs.

    Keep external (e.g. libc) version requirements unchanged. Each selected
    name/version pair gets a stable linker name at both definitions and uses.
    A default definition also retains its public, unversioned alias. This
    avoids relying on a DSO version script or on the printer's arbitrary choice
    of which same-name version keeps the undecorated assembly label.
    """
    aux = module.aux_data.get('elfSymbolVersions')
    if aux is None:
        if item.get('version_definitions') or item.get('versions'):
            reject('MISSING_VERSION_METADATA', item['path'], 'frontend omitted ELF symbol versions')
        return []
    definitions, needed, entries = aux.data
    selected_needs = {index: (library, name)
                      for library, versions in needed.items() if library in selected_sonames
                      for index, name in versions.items()}
    info = module.aux_data['elfSymbolInfo'].data
    tab_indexes = module.aux_data.get('elfSymbolTabIdxInfo')
    nodes = {name for names, _ in definitions.values() for name in names}
    if any(s.name.startswith('__teapot_selected_version_') for s in module.symbols):
        reject('RESERVED_VERSION_SYMBOL', item['path'], 'input uses the reconstruction namespace')
    changes = []
    defaults = []
    renamed_imports = {}
    for symbol, (index, hidden) in list(entries.items()):
        if symbol.name in nodes and info.get(symbol, (0, '', '', '', 0))[-1] == 0xfff1:
            continue  # Absolute version-node metadata, not a callable export.
        is_definition = item['role'] == 'selected' and index in definitions
        if is_definition:
            library, version = item['soname'], definitions[index][0][0]
        elif index in selected_needs:
            library, version = selected_needs[index]
        else:
            continue
        original = symbol.name
        alias = selected_version_name(library, original, version)
        changes.append({'name': original, 'version': version, 'library': library,
                        'linker_name': alias, 'definition': is_definition})
        if is_definition and not hidden:
            defaults.append((original, symbol))
        if not is_definition:
            renamed_imports[symbol] = (original, alias)
        symbol.name = alias
        del entries[symbol]
    # Loader facts name the original import. Carry its exact symbol identity
    # through the selected-version rename, retaining mismatched facts so the
    # GOT normalizer still refuses an inconsistent loader/forwarding relation.
    got = module.aux_data.get(GOT_RELOCATIONS)
    if got is not None:
        for offset, (kind, name, addend, imported, defined_address) in list(got.data.items()):
            stored = offset.element_id.symbolic_expressions.get(offset.displacement)
            if isinstance(stored, gtirb.SymAddrConst) and stored.symbol in renamed_imports:
                original, alias = renamed_imports[stored.symbol]
                if imported and name == original:
                    got.data[offset] = (kind, alias, addend, imported, defined_address)
    for name, symbol in defaults:
        existing = list(module.symbols_named(name))
        if existing:
            if any(s.referent != symbol.referent or s.value != symbol.value for s in existing):
                reject('AMBIGUOUS_DEFAULT_VERSION', item['path'], name)
            continue
        payload = symbol.referent if symbol.referent is not None else symbol.value
        public = gtirb.Symbol(name=name, payload=payload, at_end=symbol.at_end, module=module)
        info[public] = info[symbol]
        if tab_indexes is not None:
            tab_indexes.data[public] = []
    return changes


def preserve_selected_lifecycle(module, item, priority):
    """Keep callback code/data, exposing fini arrays to one static dispatcher.

    Library constructors originally register atexit handlers before libc
    registers the loader finalizer. Folding constructors into the executable
    reverses that timing. The dispatcher is therefore registered after the
    selected constructors and before executable constructors; it invokes the
    original executable/library fini arrays, including per-DSO cxa_finalize.
    """
    selected = item['role'] == 'selected'
    namespace = '__teapot_lifecycle_' + content_key([item['role'], item['soname']])
    if any(s.name.startswith('__teapot_lifecycle_') for s in module.symbols):
        reject('RESERVED_LIFECYCLE_SYMBOL', item['path'], 'input uses reconstruction namespace')
    properties = module.aux_data.get('sectionProperties', module.aux_data.get('elfSectionProperties'))
    if properties is None:
        reject('MISSING_SECTION_PROPERTIES', item['path'], 'cannot preserve callback section types')
    info = module.aux_data['elfSymbolInfo'].data
    result = {'role': item['role'], 'soname': item['soname'], 'fini_array': None, 'fini': None}
    for section in list(module.sections):
        if section.name == '.fini_array':
            intervals = list(section.byte_intervals)
            if len(intervals) != 1:
                reject('SPLIT_FINI_ARRAY', item['path'], 'one contiguous callback array required')
            interval = intervals[0]
            blocks = sorted((b for b in interval.blocks if isinstance(b, gtirb.DataBlock)),
                            key=lambda b: b.offset)
            end = 0
            for block in blocks:
                if block.offset != end:
                    reject('UNRECOVERED_FINI_ARRAY', item['path'], 'callback bytes have a gap/overlap')
                end += block.size
            if not blocks or end != interval.size or end % 8:
                reject('UNRECOVERED_FINI_ARRAY', item['path'], 'incomplete callback array')
            section.name = '.data.' + namespace + '_fini_array'
            properties.data[section] = (1, 3)  # ordinary pointer data, not automatic ELF callbacks
            bounds = []
            for suffix, block, at_end in (('begin', blocks[0], False), ('end', blocks[-1], True)):
                symbol = gtirb.Symbol(name=namespace + '_fini_' + suffix,
                                      payload=block, at_end=at_end, module=module)
                info[symbol] = (0, 'NOTYPE', 'GLOBAL', 'HIDDEN', 0)
                bounds.append(symbol.name)
            result['fini_array'] = bounds
        elif selected and section.name == '.init_array':
            section.name += '.{:05d}'.format(priority * 2 + 1)
        elif selected and section.name in ('.init', '.fini'):
            section.name = '.text.' + namespace + section.name
    if not selected:
        # Executable DT_FINI is still the byte-validated inert CRT stub. It
        # stays under libc/rtld ownership; only its nontrivial array is moved.
        return result
    for tag, aux_name, array, section_type in (
            ('DT_INIT', 'elfDynamicInit', '.init_array', 14),
            ('DT_FINI', 'elfDynamicFini', '.fini_array', 15)):
        address = item['lifecycle'].get(tag)
        # The pinned Linux/glibc RISC-V ABI uses only callback arrays;
        # ELF_INITFINI=0 means DT_INIT/DT_FINI are not invoked by its loader.
        if address is None or item.get('machine') == 'EM_RISCV':
            continue
        aux = module.aux_data.get(aux_name)
        block = aux.data if aux is not None else None
        if not isinstance(block, gtirb.CodeBlock) or block.address != address:
            reject('UNRECOVERED_' + tag, item['path'], hex(address))
        symbol = gtirb.Symbol(name=namespace + '_' + tag,
                              payload=block, module=module)
        info[symbol] = (0, 'FUNC', 'GLOBAL', 'HIDDEN', 0)
        if tag == 'DT_FINI':
            result['fini'] = symbol.name
            continue
        flags = {gtirb.Section.Flag.Loaded, gtirb.Section.Flag.Readable,
                 gtirb.Section.Flag.Writable, gtirb.Section.Flag.Initialized}
        section = gtirb.Section(name=array + '.{:05d}'.format(priority * 2), flags=flags, module=module)
        properties.data[section] = (section_type, 3)
        interval = gtirb.ByteInterval(contents=bytes(8), section=section)
        pointer = gtirb.DataBlock(size=8, byte_interval=interval)
        interval.symbolic_expressions[0] = gtirb.SymAddrConst(0, symbol)
        module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(interval, 0)] = 8
        module.aux_data['alignment'].data[pointer] = 8
    module.aux_data.pop('elfDynamicInit', None)
    module.aux_data.pop('elfDynamicFini', None)
    return result


def localize_private_library_definitions(module, item):
    """Only actual DSO exports may bind references from other archive members.

    Frontend-inferred ABI anchors (e.g. a forwarded relocation-range label)
    are private to the recovered input, even if inference marked them GLOBAL.
    Do not export these new labels or let them collide with another module.
    Undefined references keep their original binding, including WEAK.
    """
    exports = {symbol['name'] for symbol in item['symbols']
               if symbol['section'] != 'SHN_UNDEF' and symbol['binding'] != 'STB_LOCAL'
               and symbol['visibility'] == 'STV_DEFAULT'}
    info = module.aux_data['elfSymbolInfo'].data
    for symbol, row in list(info.items()):
        if (symbol.name not in exports and row[2] in ('GLOBAL', 'WEAK') and
                (isinstance(symbol.referent, (gtirb.CodeBlock, gtirb.DataBlock)) or symbol.value is not None)):
            info[symbol] = row[:2] + ('LOCAL',) + row[3:]


def rename_private_export_namesakes(module, item, names):
    """Free an export's name from LOCAL definitions of the same spelling.

    A linked DSO may keep a private function named like one of its exports at
    another address (zstd 1.5.7: two ZSTD_decompressContinue). The export is the
    one non-LOCAL code symbol at its dynamic symbol's address. Everything after
    the lift finds exports by name, so give the LOCAL namesakes neutral names,
    as runtime names are freed. The frontend resolves PLT/GOT forwarding by name
    too and can pick a namesake (zstd: the PLT stub of ZSTD_decompressContinue
    forwarded to the private legacy body). A dynamic relocation never binds to
    a LOCAL symbol, so forwarding to a namesake is rebound to the export.
    Any other shape is left for the caller to refuse.
    """
    addresses = {}
    for symbol in item['symbols']:
        if symbol['section'] != 'SHN_UNDEF':
            for name in {reconstructed_symbol_name(symbol, item)} | (
                    {symbol['name']} if symbol.get('version_default') else set()):
                addresses.setdefault(name, set()).add(symbol['address'])
    info = module.aux_data['elfSymbolInfo'].data
    rows = []
    for name in sorted(names):
        code = [s for s in module.symbols_named(name) if isinstance(s.referent, gtirb.CodeBlock)]
        exported = [s for s in code if info.get(s, (0, '', 'GLOBAL'))[2] != 'LOCAL']
        if len(code) > 1 and len(exported) == 1 and exported[0].referent.address in addresses.get(name, ()):
            rows.append((name, exported[0], [s for s in module.symbols_named(name) if s is not exported[0]]))
    rename_local_runtime_symbols(module, [name for name, _, _ in rows])
    forwarding = module.aux_data.get('symbolForwarding')
    forwarding = forwarding.data if forwarding is not None else {}
    records = []
    for name, export, others in rows:
        private = [s for s in others if s.name != name]
        rebound = sorted(source.name for source, target in forwarding.items() if target in private)
        for source in [source for source, target in forwarding.items() if target in private]:
            forwarding[source] = export
        records.append({'export': name, 'address': export.referent.address, 'forwarding_rebound': rebound,
                        'renamed': sorted([s.name, getattr(s.referent, 'address', None)] for s in private)})
    return records


def bind_executable_interpositions(module, item):
    """Keep the DSO body local, but bind its loader-owned GOT/PLT uses to main."""
    names = item.get('executable_interpositions', ())
    if not names:
        return
    info = module.aux_data['elfSymbolInfo'].data
    forwarding = module.aux_data.get('symbolForwarding')
    forwarding = forwarding.data if forwarding else {}
    bindings = {}
    for name in names:
        named = list(module.symbols_named(name))
        symbols = [s for s in named
                   if isinstance(s.referent, (gtirb.CodeBlock, gtirb.DataBlock))]
        imports = [s for s in named if isinstance(s.referent, gtirb.ProxyBlock)]
        if len(symbols) != 1 or len(imports) > 1:
            reject('UNRECOVERED_INTERPOSITION', item['path'], name)
        local = symbols[0]
        row = info[local]
        local_name = '.L__component_interposed_' + name
        if list(module.symbols_named(local_name)):
            reject('UNRECOVERED_INTERPOSITION', item['path'], local_name)
        local.name = local_name
        info[local] = row[:2] + ('LOCAL',) + row[3:]
        target = imports[0] if imports else gtirb.Symbol(
            name, payload=gtirb.ProxyBlock(module=module), module=module)
        info[target] = (0, row[1], 'GLOBAL', 'DEFAULT', 0)
        bindings[name] = (local, target)
    for source, target in list(forwarding.items()):
        for local, main in bindings.values():
            if target is local:
                forwarding[source] = main
    # Forwarding handles code references to the GOT/PLT. Rewrite the matching
    # dynamic-relocation slots too; direct local references remain untouched.
    with Path(item['path']).open('rb') as stream:
        elf = ELFFile(stream)
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            table = elf.get_section(section['sh_link'])
            if table['sh_type'] != 'SHT_DYNSYM':
                continue
            for relocation in section.iter_relocations():
                name = table.get_symbol(relocation['r_info_sym']).name
                if name not in bindings:
                    continue
                address = relocation['r_offset']
                intervals = list(module.byte_intervals_on(address))
                if len(intervals) != 1:
                    reject('UNRECOVERED_INTERPOSITION', item['path'], hex(address))
                interval = intervals[0]
                offset = address - interval.address
                expression = interval.symbolic_expressions.get(offset)
                local, target = bindings[name]
                if (not isinstance(expression, gtirb.SymAddrConst) or
                        expression.symbol not in (local, target)):
                    reject('UNRECOVERED_INTERPOSITION', item['path'], hex(address))
                interval.symbolic_expressions[offset] = gtirb.SymAddrConst(
                    expression.offset, target, expression.attributes)


def align_executable_preinit_array(module, item):
    """Print the retained RV CRT preinit pointer naturally aligned.

    rv_preinit accepts a crt1.o whose .preinit_array declares alignment 1, and
    the lift then records alignment 1, so a later link could place the 8-byte
    entry the loader reads unaligned. Record its real alignment instead.
    """
    if item['role'] != 'executable' or not item.get('preinit_contract'):
        return 0
    if 'alignment' not in module.aux_data:
        reject('MISSING_ALIGNMENT', item['path'], 'fresh frontend alignment table required')
    table = module.aux_data['alignment'].data
    blocks = [block for section in module.sections if section.name in ('.preinit_array', '.teapot_crt_preinit')
              for block in section.data_blocks if block.size]
    if len(blocks) != 1 or blocks[0].size != 8:
        reject('UNSUPPORTED_CRT_CALLBACK_BODY', item['path'], 'retained preinit array is not one 8-byte block')
    table[blocks[0]] = max(table.get(blocks[0], 1), 8)
    # Its input ELF was already checked as the single CRT load_gp pointer.
    # Give it a distinct input section so final linking can keep GP first,
    # followed by runtime shadow setup and then ASan, regardless of link order.
    blocks[0].section.name = '.teapot_crt_preinit'
    return 1


def convert_module(args, module, item, priority, directory):
    """Make the lifted file a part of one program, before any rewriting. The changes are recorded in directory."""
    library_tls = None
    if item["role"] == "selected":
        localize_private_library_definitions(module, item)
        bind_executable_interpositions(module, item)
        library_tls = rewrite_library_tls(module, item)
    dump(directory / 'cfi-lsda-bindings.json', resolve_arm64_lsda_references(module, item))
    validate_copy_forwarding(module, item)
    align_executable_preinit_array(module, item)
    version_bindings = (resolve_selected_symbol_versions(module, item, args.selected_sonames)
                        if args.resolve_selected_versions else [])
    dump(directory / "selected-version-bindings.json", version_bindings)
    if args.preserve_selected_lifecycle:
        dump(directory / "lifecycle.json", preserve_selected_lifecycle(module, item, priority))
    return library_tls


def order_startup_arrays(args, module, item, priority):
    """Constructors of selected libraries run in the order of their dependencies; the inert .init and .fini stubs,
    which printer_options leaves out, have no entry any more."""
    if item["role"] == "selected" and not args.preserve_selected_lifecycle:
        for section in module.sections:
            if section.name in (".init_array", ".fini_array"):
                section.name += ".{:05d}".format(priority)
        module.aux_data.pop("elfDynamicInit", None)
        module.aux_data.pop("elfDynamicFini", None)

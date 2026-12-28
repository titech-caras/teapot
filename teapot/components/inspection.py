"""What an input file contains, and whether it can be accepted. Nothing is disassembled for this."""
from collections import Counter
from pathlib import Path
import re

from elftools.dwarf.callframe import FDE
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from teapot.riscv_profile import INTERPRETERS, PURE_ABI, validate_elf_header
from teapot.components.closure import weak_callback_definition
from teapot.components.common import ARCHITECTURES, Unsupported, reject, sha
from teapot.components.elf_symbols import copy_relocation_symbol, dynamic_symbol_records, sym_record
from teapot.components.startup import CRT_WEAK, StartupImage, validate_crt_callbacks, validate_x64_init_fini
from teapot.components.tls import LIBRARY_TLS, library_tls_slots, tls_layout


LOOKUP = {'dlopen', 'dlmopen', 'dlsym', 'dlvsym', 'dlclose', 'dlinfo',
          'dl_iterate_phdr', '__libc_dlopen_mode'}
# Public entry points and glibc's internal/fortified aliases all bypass an
# ordinary return. Keep one family for both rejection and the explicit opt-in.
NONLOCAL_JUMPS = {'longjmp', '_longjmp', 'siglongjmp', '__longjmp', '__siglongjmp',
                 '__longjmp_chk', '__libc_longjmp', '__libc_siglongjmp',
                 'setcontext', '__setcontext', 'swapcontext', '__swapcontext'}
UNWIND_UNSUPPORTED = {'__cxa_throw', '__cxa_rethrow', '__cxa_atexit',
                      '_Unwind_Resume'} | NONLOCAL_JUMPS
EXECUTABLE_CXX_UNWIND = {'__cxa_throw', '__cxa_rethrow', '__cxa_atexit', '_Unwind_Resume'}


def arm64_input_data_regions(elf, symbols):
    """Independent input evidence for data in otherwise executable sections.

    Mapping symbols delimit regions within their own ELF section, not across
    the address space. Conflicting mappings at the same address are not proof.
    """
    if elf['e_machine'] != 'EM_AARCH64':
        return []
    sections = list(elf.iter_sections())
    mappings = {}
    regions = []
    for symbol in symbols:
        index = symbol['section']
        if not isinstance(index, int) or not 0 < index < len(sections):
            continue
        section = sections[index]
        begin, end = section['sh_addr'], section['sh_addr'] + section['sh_size']
        address = symbol['address']
        if not section['sh_flags'] & 2 or not begin <= address < end:
            continue
        if symbol['type'] == 'STT_OBJECT' and 0 < symbol['size'] <= end - address:
            regions.append({'start': address, 'end': address + symbol['size'],
                            'source': 'STT_OBJECT', 'name': symbol['name'], 'section': index})
        match = re.fullmatch(r'\$([dx])(?:\..+)?', symbol['name'])
        if match and symbol['type'] == 'STT_NOTYPE' and symbol['binding'] == 'STB_LOCAL':
            mappings.setdefault(index, {}).setdefault(address, set()).add(match[1])
    for index, points in sorted(mappings.items()):
        addresses = sorted(points)
        section_end = sections[index]['sh_addr'] + sections[index]['sh_size']
        for offset, address in enumerate(addresses):
            if points[address] == {'d'}:
                end = addresses[offset + 1] if offset + 1 < len(addresses) else section_end
                regions.append({'start': address, 'end': end, 'source': '$d', 'section': index})
    return sorted(regions, key=lambda r: (r['start'], r['end'], r['source']))


def inspect(path, role, resolve_selected_versions=False, preserve_selected_lifecycle=False,
            preserve_nonlocal_jumps=False, preserve_weak_imports=False, *, riscv_profile='lp64d',
            allow_executable_weak_callbacks=False, executable_weak_callbacks=(), allow_runtime_symbol_lookup=False):
    if executable_weak_callbacks and (role != 'selected' or not allow_executable_weak_callbacks):
        reject('WEAK_BINDING', path, 'selected callback context requires the explicit callback opt-in')
    path = Path(path)
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        machine = elf['e_machine']
        if elf.elfclass != 64 or not elf.little_endian or machine not in ARCHITECTURES:
            reject('UNSUPPORTED_ARCH', path, 'only little-endian x64/AArch64/RV64 ELF64 is implemented')
        architecture = ARCHITECTURES[machine]
        if riscv_profile not in ('lp64d', 'lp64-pure'):
            reject('UNKNOWN_RISCV_PROFILE', path, str(riscv_profile))
        if riscv_profile == 'lp64-pure':
            try:
                validate_elf_header(elf, role=role)
            except ValueError as error:
                reject('UNSUPPORTED_PURE_PROFILE', path, str(error))
            architecture = dict(architecture, interpreter=INTERPRETERS[riscv_profile])
        rv_executable = machine == 'EM_RISCV' and role == 'executable'
        flags = elf['e_flags']
        if (machine == 'EM_RISCV' and (flags & ~5 or flags & 6 != (0 if riscv_profile == 'lp64-pure' else 4))) or \
                (machine != 'EM_RISCV' and flags != 0):
            reject('UNSUPPORTED_ABI_FLAGS', path, 'requires normal ELF64 ABI, RV64 LP64D with optional RVC')
        expected = 'ET_EXEC' if role == 'executable' else 'ET_DYN'
        if elf['e_type'] != expected:
            reject('UNSUPPORTED_ELF_TYPE', path, '{} requires {}'.format(role, expected))
        dynsym = elf.get_section_by_name('.dynsym')
        dynamic = elf.get_section_by_name('.dynamic')
        if dynsym is None or dynamic is None:
            reject('MISSING_DYNAMIC_METADATA', path, 'dynamic symbol/loader tables required')
        symbols, version_definitions, version_requirements = dynamic_symbol_records(elf)
        weak_exports = {s['name']: s for s in symbols
                        if role == 'executable' and allow_executable_weak_callbacks
                        and weak_callback_definition(s)}
        symtab = elf.get_section_by_name('.symtab')
        static = [sym_record(s) for s in symtab.iter_symbols() if s.name] if symtab else []
        tags = list(dynamic.iter_tags())
        needed = [t.needed for t in tags if t.entry.d_tag == 'DT_NEEDED']
        sonames = [t.soname for t in tags if t.entry.d_tag == 'DT_SONAME']
        result = {'path': str(path), 'sha256': sha(path), 'role': role,
                  'machine': machine, 'architecture': architecture['name'], 'elf_flags': flags,
                  'needed': needed, 'soname': sonames[0] if sonames else None,
                  'symbols': symbols, 'entry': elf['e_entry'], 'fde_count': 0,
                  'application_fdes': [], 'relocation_types': {},
                  'versions': version_requirements, 'version_definitions': version_definitions,
                  'resolve_selected_versions': resolve_selected_versions,
                  'preserve_selected_lifecycle': preserve_selected_lifecycle,
                  'preserve_nonlocal_jumps': preserve_nonlocal_jumps,
                  'preserve_weak_imports': preserve_weak_imports,
                  'allow_executable_weak_callbacks': allow_executable_weak_callbacks,
                  'executable_weak_callbacks': sorted(weak_exports),
                  'static_symbols': static,
                  'allow_runtime_symbol_lookup': allow_runtime_symbol_lookup,
                  'symbolic_lookup': any(t.entry.d_tag == 'DT_SYMBOLIC' or
                      (t.entry.d_tag == 'DT_FLAGS' and t.entry.d_val & 2) for t in tags)}
        if riscv_profile == 'lp64-pure':
            result.update(riscv_profile=riscv_profile, riscv_abi=dict(PURE_ABI))
        if role == 'external':
            return result
        if role == 'executable':
            interpreters = [s.data().rstrip(b'\0').decode('ascii') for s in elf.iter_segments()
                            if s['p_type'] == 'PT_INTERP']
            if interpreters != [architecture['interpreter']]:
                reject('UNSUPPORTED_INTERPRETER', path, str(interpreters))
        if not symtab:
            reject('STRIPPED_STARTUP_CONTRACT', path,
                   'the symbol table is needed to find the start code and the owners of unwind entries')
        if role == 'executable' and not any(s['name'] == '_start' and s['address'] == elf['e_entry']
                                            and isinstance(s['section'], int) for s in static):
            reject('NONSTANDARD_ENTRY_POINT', path, 'e_entry must match the preserved _start')
        for segment in elf.iter_segments():
            if segment['p_type'] == 'PT_GNU_STACK' and segment['p_flags'] & 1:
                reject('EXECUTABLE_STACK', path, 'stack-execution contract not supported')
        all_names = {s['name'].split('@')[0] for s in symbols + static}
        lookup = [s for s in symbols + static if s['name'].split('@')[0] in LOOKUP]
        if lookup and (not allow_runtime_symbol_lookup or
                       any(s['section'] != 'SHN_UNDEF' for s in lookup)):
            reject('RUNTIME_SYMBOL_LOOKUP', path, ', '.join(sorted(all_names & LOOKUP)))
        unsupported_unwind = set(UNWIND_UNSUPPORTED)
        if role == 'executable':
            # Executables retain their CRT, __dso_handle and init/fini arrays.
            # DDisasm's symbolic LSDA and CFI follow the normal code through
            # the same rewrite/print path used by whole-program Teapot.
            unsupported_unwind -= EXECUTABLE_CXX_UNWIND
        if preserve_selected_lifecycle:
            unsupported_unwind.discard('__cxa_atexit')
        if preserve_nonlocal_jumps:
            unsupported_unwind -= NONLOCAL_JUMPS
        if all_names & unsupported_unwind:
            reject('NONLOCAL_UNWIND', path, ', '.join(sorted(all_names & unsupported_unwind)))
        for sec in elf.iter_sections():
            if machine != 'EM_X86_64' and sec.name == '.note.gnu.property' and sec['sh_size']:
                reject('UNSUPPORTED_PROPERTY_CONTRACT', path,
                       'selected Arm/RV GNU properties require an explicit preserved enforcement contract')
            if sec['sh_flags'] & 0x400 and role != 'executable' and machine not in LIBRARY_TLS:
                reject('UNSUPPORTED_TLS_MODEL', path, sec.name)
            unsupported_startup = sec.name in {'.ctors', '.dtors'} or \
                (sec.name == '.gcc_except_table' and role != 'executable') or \
                (sec.name == '.preinit_array' and not rv_executable)
            if unsupported_startup and sec['sh_size']:
                reject('UNSUPPORTED_STARTUP_OR_UNWIND_SECTION', path, sec.name)
            if sec.name == '.gnu.version_d' and sec['sh_size'] and not resolve_selected_versions:
                reject('SELECTED_SYMBOL_VERSION_DEFINITION', path, sec.name)
        for symbol in symbols + static:
            if symbol['type'] in ('STT_GNU_IFUNC', 'STT_LOOS'):
                reject('IFUNC_SYMBOL', path, symbol['name'])
            # Only a library's private TLS is merged; an exported or imported
            # TLS symbol would bind another module's accesses to this block.
            if symbol['type'] == 'STT_TLS' and role != 'executable' and (
                    machine not in LIBRARY_TLS or any(symbol is s for s in symbols)):
                reject('TLS_SYMBOL', path, symbol['name'])
            if symbol['binding'] in ('STB_GNU_UNIQUE', 'STB_LOOS') and not (
                    role == 'executable' and symbol['type'] == 'STT_OBJECT'
                    and symbol['section'] != 'SHN_UNDEF'):
                reject('GNU_UNIQUE_BINDING', path, symbol['name'])
            if symbol['binding'] == 'STB_WEAK':
                crt_data_alias = (role == 'executable' and symbol['name'] == 'data_start'
                    and any(s['name'] == '__data_start' and s['address'] == symbol['address']
                            and s['section'] == symbol['section'] for s in static))
                callback = (symbol == weak_exports.get(symbol['name']) or
                    (role == 'selected' and allow_executable_weak_callbacks
                     and symbol['name'] in executable_weak_callbacks
                     and symbol['section'] == 'SHN_UNDEF' and symbol['visibility'] == 'STV_DEFAULT'
                     and symbol['type'] in ('STT_FUNC', 'STT_NOTYPE') and not symbol.get('version')))
                if callback and role == 'selected':
                    result['executable_weak_callbacks'].append(symbol['name'])
                # The executable is first in glibc's normal lookup scope;
                # its weak definitions bind like global definitions. Keep
                # their original binding, including C++ COMDAT definitions.
                executable_definition = (role == 'executable'
                    and symbol['section'] != 'SHN_UNDEF'
                    and symbol['type'] in ('STT_FUNC', 'STT_OBJECT', 'STT_NOTYPE')
                    and symbol['visibility'] in ('STV_DEFAULT', 'STV_HIDDEN'))
                if not crt_data_alias and not callback and not executable_definition and (symbol['section'] != 'SHN_UNDEF' or
                        (not preserve_weak_imports and symbol['name'].split('@')[0] not in CRT_WEAK)):
                    reject('WEAK_BINDING', path, symbol['name'])
            if symbol['visibility'] not in ('STV_DEFAULT', 'STV_HIDDEN'):
                reject('UNSUPPORTED_VISIBILITY', path, symbol['name'])
        result['executable_weak_callbacks'] = sorted(set(result['executable_weak_callbacks']))
        if result['executable_weak_callbacks']:
            result['weak_callback_closure_validated'] = False
        # DT_SYMBOLIC only changes local-vs-global lookup on duplicate
        # definitions. validate_closure rejects that ambiguity, and hidden
        # library definitions are localized before reconstruction.
        unsupported_tags = {'DT_FILTER', 'DT_AUXILIARY', 'DT_AUDIT',
                            'DT_DEPAUDIT', 'DT_TEXTREL', 'DT_RELR', 'DT_RELRSZ',
                            'DT_PREINIT_ARRAY', 'DT_PREINIT_ARRAYSZ'}
        if rv_executable:
            unsupported_tags -= {'DT_PREINIT_ARRAY', 'DT_PREINIT_ARRAYSZ'}
        for tag in tags:
            if tag.entry.d_tag in unsupported_tags:
                reject('UNSUPPORTED_DYNAMIC_TAG', path, tag.entry.d_tag)
            if tag.entry.d_tag == 'DT_FLAGS' and tag.entry.d_val & ~(8 | 2):
                reject('UNSUPPORTED_DYNAMIC_FLAGS', path, hex(tag.entry.d_val))
            # A selected NODELETE DSO is folded into process-lifetime storage;
            # runtime dlopen/dlclose and provider replacement are still refused.
            allowed_flags1 = 1 | (8 if role == 'selected' else 0)
            if tag.entry.d_tag == 'DT_FLAGS_1' and tag.entry.d_val & ~allowed_flags1:
                reject('UNSUPPORTED_DYNAMIC_FLAGS_1', path, hex(tag.entry.d_val))
        relocations = {}
        if machine == 'EM_AARCH64':
            result['aarch64_got_relocations'] = []
        counts = Counter()
        static_counts = Counter()
        tls_slots = []
        for sec in elf.iter_sections():
            if not isinstance(sec, RelocationSection):
                continue
            # --emit-relocs retains link-time metadata for a later lift. Those
            # entries refer to .symtab, not the loader's .dynsym, and do not
            # describe runtime relocations (including CRT/preinit fixups).
            if (not (sec['sh_flags'] & 2)
                    and elf.get_section(sec['sh_link'])['sh_type'] == 'SHT_SYMTAB'):
                static_counts.update(rel['r_info_type'] for rel in sec.iter_relocations())
                continue
            for relocation in sec.iter_relocations():
                rtype = relocation['r_info_type']
                counts[rtype] += 1
                if rtype == architecture['copy']:
                    symbol = copy_relocation_symbol(elf, sec, relocation, symbols, path, role)
                    result.setdefault('copy_relocations', []).append({
                        'address': relocation['r_offset'], 'symbol': symbol})
                elif (role == 'selected' and rtype == LIBRARY_TLS.get(machine, (None,))[0]
                        and not relocation['r_info_sym'] and (machine == 'EM_AARCH64' or
                                                              not relocation.entry.get('r_addend', 0))):
                    tls_slots.append((relocation['r_offset'], relocation.entry.get('r_addend', 0)))
                elif rtype in architecture['tls_dynamic']:
                    reject('UNSUPPORTED_TLS_MODEL', path, 'dynamic TLS relocation {} (General/Local-Dynamic or '
                           'TLSDESC); only Local-Exec and Initial-Exec are supported, and module-local '
                           'General/Local-Dynamic in an x64 or RV64 selected library'.format(rtype))
                elif rtype not in architecture['relocations'] and not (
                        role == 'executable' and rtype == architecture['tls_ie']) and not (
                        # GNU ld leaves an all-zero R_*_NONE for an Initial-Exec
                        # GOT slot it resolved statically; the loader ignores it.
                        role == 'executable' and rtype == 0 and not relocation['r_offset']
                        and not relocation['r_info'] and not relocation.entry.get('r_addend', 0)):
                    reject('UNSUPPORTED_RELOCATION', path, str(rtype))
                relocations[relocation['r_offset']] = dict(relocation.entry)
                if machine == 'EM_AARCH64' and any(
                        got is not None and got['sh_addr'] <= relocation['r_offset']
                        and relocation['r_offset'] + 8 <= got['sh_addr'] + got['sh_size']
                        for got in (elf.get_section_by_name('.got'), elf.get_section_by_name('.got.plt'))):
                    symbol_index = relocation['r_info_sym']
                    symbol = dynsym.get_symbol(symbol_index)
                    versions = elf.get_section_by_name('.gnu.version')
                    version = versions.get_symbol(symbol_index)['ndx'] if versions is not None else 'VER_NDX_GLOBAL'
                    defined_address = 0
                    if (rtype == 1025 and isinstance(symbol['st_shndx'], int)
                            and symbol['st_info']['type'] == 'STT_OBJECT'
                            and symbol['st_info']['bind'] in ('STB_GLOBAL', 'STB_WEAK')
                            and symbol['st_other']['visibility'] == 'STV_DEFAULT'
                            and version in ('VER_NDX_GLOBAL', 1)):
                        defined_address = symbol['st_value']
                    result['aarch64_got_relocations'].append((
                        relocation['r_offset'], rtype, symbol.name, relocation.entry.get('r_addend', 0),
                        symbol['st_shndx'] == 'SHN_UNDEF', defined_address))
        result['relocation_types'] = dict(counts)
        result['static_relocation_types'] = dict(static_counts)
        address_names = {}
        for symbol in static:
            if isinstance(symbol['section'], int):
                address_names.setdefault(symbol['address'], set()).add(symbol['name'])
        # Default ELF startup is accepted only with validated architecture-
        # specific CRT bodies/targets, not because a function has a CRT name.
        init = elf.get_section_by_name('.init')
        fini = elf.get_section_by_name('.fini')
        custom_lifecycle = role == 'selected' and preserve_selected_lifecycle
        result['lifecycle'] = {}
        for section, tag_name in ((init, 'DT_INIT'), (fini, 'DT_FINI')):
            addresses = [t.entry.d_val for t in tags if t.entry.d_tag == tag_name]
            if addresses:
                if custom_lifecycle:
                    if len(addresses) != 1 or not any(
                            s['sh_flags'] & 4 and s['sh_addr'] <= addresses[0] < s['sh_addr'] + s['sh_size']
                            for s in elf.iter_sections()):
                        reject('INVALID_' + tag_name, path, 'callback must name executable code')
                elif len(addresses) != 1 or section is None or addresses[0] != section['sh_addr']:
                    reject('REDIRECTED_' + tag_name, path, 'dynamic tag does not name its validated section')
                result['lifecycle'][tag_name] = addresses[0]
        array_tags = [('.init_array', 'DT_INIT_ARRAY', 'DT_INIT_ARRAYSZ'),
                      ('.fini_array', 'DT_FINI_ARRAY', 'DT_FINI_ARRAYSZ')]
        if rv_executable:
            array_tags.append(('.preinit_array', 'DT_PREINIT_ARRAY', 'DT_PREINIT_ARRAYSZ'))
        for name, address_tag, size_tag in array_tags:
            section = elf.get_section_by_name(name)
            addresses = [t.entry.d_val for t in tags if t.entry.d_tag == address_tag]
            sizes = [t.entry.d_val for t in tags if t.entry.d_tag == size_tag]
            if section is not None and section['sh_size']:
                if addresses != [section['sh_addr']] or sizes != [section['sh_size']]:
                    reject('MISMATCHED_' + address_tag, path, 'dynamic address/size must describe the retained array')
            elif addresses or (sizes and sizes != [0]):
                reject('MISMATCHED_' + address_tag, path, 'dynamic array has no retained section')
        if custom_lifecycle:
            for section_name in ('.init_array', '.fini_array'):
                section = elf.get_section_by_name(section_name)
                if section is None:
                    continue
                if section['sh_size'] % 8:
                    reject('INVALID_CALLBACK_ARRAY', path, section_name)
                for slot in range(section['sh_addr'], section['sh_addr'] + section['sh_size'], 8):
                    relocation = relocations.get(slot)
                    if not relocation:
                        reject('UNRELOCATED_CALLBACK', path, hex(slot))
                    if relocation['r_info_type'] == architecture['relative']:
                        target = relocation.get('r_addend')
                        if relocation['r_info_sym'] or target is None or not any(
                                s['sh_flags'] & 4 and s['sh_addr'] <= target < s['sh_addr'] + s['sh_size']
                                for s in elf.iter_sections()):
                            reject('INVALID_CALLBACK', path, hex(slot))
                    elif not relocation['r_info_sym']:
                        reject('INVALID_CALLBACK', path, hex(slot))
        elif machine == 'EM_AARCH64':
            StartupImage(elf, static, relocations, dynsym, path).arm_init_fini(init, fini)
        elif machine == 'EM_RISCV':
            if any(section is not None and section['sh_size'] for section in (init, fini)):
                reject('CUSTOM_DT_INIT_OR_FINI', path, 'RV64 startup contract has no init/fini code section')
            if rv_executable:
                StartupImage(elf, static, relocations, dynsym, path).rv_preinit(
                    elf.get_section_by_name('.preinit_array'), static)
                result['preinit_contract'] = 'retained single CRT load_gp; validated _start initialization'
        elif role in ('selected', 'executable'):
            validate_x64_init_fini(init, fini, relocations, dynsym, path)
        if role == 'selected' and not custom_lifecycle:
            callbacks_present = False
            for section_name, allowed in (('.init_array', 'frame_dummy'),
                                          ('.fini_array', '__do_global_dtors_aux')):
                section = elf.get_section_by_name(section_name)
                if not section or not section['sh_size']:
                    continue
                callbacks_present = True
                if section['sh_size'] != 8:
                    reject('CUSTOM_CONSTRUCTOR_OR_DESTRUCTOR', path, section_name)
                relocation = relocations.get(section['sh_addr'])
                target = relocation.get('r_addend') if relocation and \
                    relocation['r_info_type'] == architecture['relative'] and relocation['r_info_sym'] == 0 else None
                if target is None or allowed not in address_names.get(target, set()):
                    reject('CUSTOM_CONSTRUCTOR_OR_DESTRUCTOR', path, section_name)
            if callbacks_present:
                if machine == 'EM_X86_64':
                    validate_crt_callbacks(elf, static, relocations, dynsym, path)
                elif machine == 'EM_AARCH64':
                    StartupImage(elf, static, relocations, dynsym, path).arm_callbacks()
                else:
                    StartupImage(elf, static, relocations, dynsym, path).rv_callbacks()
        if role == 'selected':
            tm = elf.get_section_by_name('.tm_clone_table')
            if tm and tm['sh_size']:
                reject('TRANSACTION_CLONE_REGISTRATION', path, 'nonempty .tm_clone_table')
        eh = elf.get_section_by_name('.eh_frame')
        if eh and eh['sh_size']:
            try:
                # Inputs are linked ET_EXEC/ET_DYN images. Retained static
                # relocations have already been applied; applying them again
                # (using absolute ELF offsets as section offsets) corrupts CFI.
                for entry in elf.get_dwarf_info(relocate_dwarf_sections=False).EH_CFI_entries():
                    if not isinstance(entry, FDE):
                        continue
                    result['fde_count'] += 1
                    start, size = entry['initial_location'], entry['address_range']
                    if role == 'executable' and size == 0:
                        # No instruction can unwind through an empty range.
                        # The frontend omits its CFI directives; the linker
                        # regenerates .eh_frame_hdr from the retained FDEs.
                        result['zero_length_fde_count'] = result.get('zero_length_fde_count', 0) + 1
                        continue
                    sections = [s.name for s in elf.iter_sections()
                                if s['sh_addr'] <= start < s['sh_addr'] + s['sh_size'] and s['sh_flags'] & 2]
                    names = sorted(address_names.get(start, set()))
                    if role == 'selected' and ((not custom_lifecycle and set(names) & {'_init', '_fini'}) or any(n.startswith('.plt') for n in sections)):
                        continue
                    if role == 'executable' and any(n.startswith('.plt') for n in sections):
                        continue
                    # Assembly routines may carry several FDEs without a
                    # symbol at every start. Addresses, not optional names,
                    # identify their ownership and the recovered CFI check.
                    if size <= 0 or not any(s['sh_flags'] & 4 and
                            s['sh_addr'] <= start and start + size <= s['sh_addr'] + s['sh_size']
                            for s in elf.iter_sections()):
                        reject('INVALID_UNWIND_RANGE', path, hex(start))
                    fde = {'start': start, 'size': size, 'names': names}
                    if machine == 'EM_AARCH64':
                        fde.update(lsda=entry.lsda_pointer,
                                   lsda_encoding=entry.cie.augmentation_dict.get('LSDA_encoding'))
                    result['application_fdes'].append(fde)
            except Unsupported:
                raise
            except Exception as error:
                reject('UNWIND_DECODE', path, str(error))
        result['static_symbols'] = static
        result['input_data_regions'] = arm64_input_data_regions(elf, static)
        layout = tls_layout(elf)
        if layout:
            result['tls_layout'] = layout
        if role == 'selected' and (layout or tls_slots):
            result['tls_index_slots'] = library_tls_slots(elf, path, layout, tls_slots, relocations)
        return result

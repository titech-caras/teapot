"""How DDisasm is called, and which of its warnings are proven to be harmless or were allowed."""
from pathlib import Path
import re
import uuid

import gtirb
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from teapot.arch import module_isa_name
from teapot.components.common import reject


AMBIGUOUS_POINTER_WARNING = (
    'WARNING: Allowing ambiguous data pointers without relocation evidence. '
    'These words may be integer data; relayout can corrupt them.')
AMBIGUOUS_POINTER_FOOTER = (
    'Use a PIE input, or link with --emit-relocs and retain its static relocation '
    'tables. --allow-ambiguous-data-pointers explicitly keeps the legacy guesses '
    'at the risk of changing program data.')
# The RISC-V frontend's other --allow-ambiguous-data-pointers warnings (DDisasm's Disassembler.cpp): the legacy
# raw-upper escape override and the biased-base outside-section guess.
_SITES = r'((?: 0x[0-9a-f]+ \([^()]+\))+)'
RISCV_LEGACY_OVERRIDE_WARNING = re.compile(
    r'WARNING: Allowing unproved RISC-V legacy relocation at HI 0x([0-9a-f]+) -> LO 0x([0-9a-f]+) '
    r'with --allow-ambiguous-data-pointers; escape\(s\):' + _SITES +
    r'\. Relayout may change an escaping raw upper value\.')
RISCV_OUTSIDE_GUESS_WARNING = re.compile(
    r'WARNING: Guessing RISC-V outside-section data base at HI 0x([0-9a-f]+) -> LO 0x([0-9a-f]+): '
    r'original 0x([0-9a-f]+) = (\S+)\[0x([0-9a-f]+),0x([0-9a-f]+)\) start \+ 0x([0-9a-f]+) '
    r'\(0x[0-9a-f]+ past end\); emitting (\S+) \+ 0x[0-9a-f]+ with --allow-ambiguous-data-pointers\. '
    r'Assumptions: adjacent HI/LO execute together and all derived data accesses move with this byte interval\. '
    r'Waived proof sites:' + _SITES +
    r'\. Wrong section/provenance or changed internal offsets can silently corrupt data or crash\.')
# RISC-V: what DDisasm decides without a proof, also without that option. (category, needs the option, first line)
_PAIR = r'0x[0-9a-f]+ with low half at 0x[0-9a-f]+ \(value 0x[0-9a-f]+'
RISCV_DECISION_WARNINGS = [(category, guess, re.compile('WARNING: ' + text)) for category, guess, text in (
    ('riscv-lui-constant-kept-as-number', False,
     r'LUI constant kept as a number although it equals an address: ' + _PAIR + r'\)\.'),
    ('riscv-lui-constant-kept-as-address', True,
     r'LUI constant kept as an address only because a name is at its value: ' + _PAIR + r', .+\)\.'),
    ('riscv-lui-constant-kept-as-address', True,
     r'LUI constant kept as an address only because no compiled function reaches data with AUIPC: ' + _PAIR + r'\)\.'),
    ('riscv-section-boundary-guess', True,
     r'section boundary taken as the start of the next section without proof: ' + _PAIR +
     r', compared at 0x[0-9a-f]+\)\.'),
    ('riscv-jump-table-end-guess', True,
     r'jump table at 0x[0-9a-f]+ read by the switch at 0x[0-9a-f]+: end not proven, the bound holds on some paths '
     r'only\. Entries from 0x[0-9a-f]+ on are guessed\.'),
    ('riscv-lui-constant-kept-as-address', True,
     r'Allowing ambiguous LUI constants without address evidence\. These values may be numbers; relayout would '
     r'change them\.'),
    ('riscv-relative-data-table-guess', True,
     r'Guessing the end of relative data tables that point into another section\.'))]


def frontend_data_warning_proof(module, item, address):
    """Accept no undecodable code: input metadata and final IR must agree on data."""
    if item['machine'] != 'EM_AARCH64' or module.isa != gtirb.Module.ISA.ARM64 or address % 4:
        return None
    end = address + 4
    witness = next((r for r in item.get('input_data_regions', ())
                    if r['start'] <= address and end <= r['end']), None)
    if witness is None:
        return None
    blocks = list(module.byte_blocks_on(range(address, end)))
    if not blocks or any(not isinstance(b, gtirb.DataBlock) for b in blocks):
        return None
    covered = address
    for block in sorted(blocks, key=lambda b: b.address):
        if block.address > covered:
            return None
        covered = max(covered, block.address + block.size)
    if covered < end:
        return None
    return {'address': address, 'size': 4, 'input_witness': witness,
            'recovered_data_blocks': sorted((b.address, b.size) for b in blocks)}


def frontend_mapping_symbol_witness(module, item, symbols):
    """Match the original .eh_frame labels and exclude even lost ELF references."""
    indexes = module.aux_data['elfSymbolTabIdxInfo'].data
    selected, moved = {}, {}
    with Path(item['path']).open('rb') as stream:
        elf = ELFFile(stream)
        for symbol in symbols:
            if not indexes.get(symbol):
                return {}
            for table, index in indexes[symbol]:
                original = elf.get_section_by_name(table).get_symbol(index)
                if (table != '.symtab' or original.name != symbol.name or original['st_size']
                        or original['st_info']['type'] != 'STT_NOTYPE'
                        or original['st_info']['bind'] != 'STB_LOCAL'
                        or not isinstance(original['st_shndx'], int) or original['st_shndx'] == 0):
                    return {}
                section = elf.get_section(original['st_shndx'])
                if original['st_value'] < section['sh_addr']:
                    if section.name != '.eh_frame':
                        return {}
                    selected[table, index] = symbol.name
                    moved.setdefault(symbol.name, []).append(dict(
                        table=table, index=index, address=original['st_value'],
                        section='.eh_frame', section_start=section['sh_addr']))
        for section in elf.iter_sections():
            if isinstance(section, RelocationSection):
                table = elf.get_section(section['sh_link']).name
                for relocation in section.iter_relocations():
                    moved.pop(selected.get((table, relocation['r_info_sym'])), None)
    return moved


def frontend_unused_symbol_proofs(module, item, diagnostics):
    """Inert local labels only; a name alone is not a symbol identity or proof."""

    if module is None or module.file_format != gtirb.Module.FileFormat.ELF:
        return {}
    names = set(re.findall(
        r'WARNING: (?:Moving symbol to first block of section|Found integral symbol pointing into existing block):\s*(\S+)',
        diagnostics))
    info = module.aux_data.get('elfSymbolInfo')
    indexes = module.aux_data.get('elfSymbolTabIdxInfo')
    if not names or info is None or indexes is None:
        return {}
    groups = {name: list(module.symbols_named(name)) for name in names}
    symbols = {s for group in groups.values() for s in group}
    used = {s for bi in module.byte_intervals for expression in bi.symbolic_expressions.values()
            for s in expression.symbols if s in symbols}
    ids = {s.uuid: s for s in symbols}

    def references(value):
        if isinstance(value, gtirb.Node):
            if value.uuid in ids:
                used.add(ids[value.uuid])
        elif isinstance(value, gtirb.Offset):
            references(value.element_id)
        elif isinstance(value, dict):
            for key, child in value.items():
                references(key)
                references(child)
        elif isinstance(value, (tuple, list, set)):
            for child in value:
                references(child)
        elif isinstance(value, uuid.UUID) and value in ids:
            used.add(ids[value])

    # ELF bookkeeping describes a symbol; every other UUID use is conservatively
    # a reference, including CFI, forwarding, function names and unknown schemas.
    for key, aux in module.aux_data.items():
        if key not in ('elfSymbolInfo', 'elfSymbolTabIdxInfo') and any(
                kind in aux.type_name for kind in ('UUID', 'Offset')):
            references(aux.data)
    proofs, mappings = {}, []
    original_names = {s['name'] for s in item.get('static_symbols', ())}
    original_names.update(s['name'] for s in item.get('symbols', ()))
    for name, group in groups.items():
        if not group or any(info.data.get(s, ())[:4] not in (
                (0, 'NOTYPE', 'LOCAL', 'DEFAULT'), (0, 'NONE', 'LOCAL', 'DEFAULT')) for s in group):
            continue
        if re.fullmatch(r'\$d\.[0-9]+', name) and module_isa_name(module) in ('ARM64', 'RISCV64'):
            moved = [s for s in group if isinstance(s.referent, gtirb.DataBlock)
                     and s.referent.section.name == '.eh_frame'
                     and s.referent.address == s.referent.section.address]
            if moved and not any(s in used for s in moved):
                mappings.extend(group)
        elif re.fullmatch(r'\.L_[0-9a-f]+', name) and len(group) == 1 and group[0] not in used:
            symbol, = group
            if (symbol.value == int(name[3:], 16) and not symbol.at_end and indexes.data.get(symbol) == []
                    and name not in original_names and info.data[symbol][4] == 0
                    and any(b.address < symbol.value < b.address + b.size
                            for b in module.byte_blocks_on(symbol.value))):
                proofs[name] = dict(category='unreferenced-integral-symbol', symbol=name,
                                    address=symbol.value, evidence='unused inferred local label')
    if mappings:
        for name, witness in frontend_mapping_symbol_witness(module, item, mappings).items():
            proofs[name] = dict(category='unreferenced-mapping-symbol', symbol=name,
                                evidence='unused moved mapping labels; original ELF has no references to these identities',
                                moved_input_symbols=witness)
    return proofs


def preserved_plain_word(module, item, address, size, value):
    """Check the original file bytes and the expression-free data field in the emitted IR."""
    if size not in (4, 8) or address % size == 0 or address + size > 1 << 64 or value >= 1 << (8 * size):
        return False
    blocks = list(module.data_blocks_on(address))
    if len(blocks) != 1 or blocks[0].address != address or blocks[0].size != size:
        return False
    interval = blocks[0].byte_interval
    offset = blocks[0].offset
    sizes = module.aux_data.get('symbolicExpressionSizes')
    if sizes is None or gtirb.Offset(interval, offset) in sizes.data:
        return False
    for start in interval.symbolic_expressions:
        if start < offset + size:
            width = sizes.data.get(gtirb.Offset(interval, start))
            if width is None or start + width > offset:
                return False
    with open(item['path'], 'rb') as stream:
        elf = ELFFile(stream)
        offsets = set(elf.address_offsets(address, size))
        if len(offsets) != 1:
            return False
        if any(r['r_offset'] == address for section in elf.iter_sections()
               if isinstance(section, RelocationSection) for r in section.iter_relocations()):
            return False
        stream.seek(offsets.pop())
        original = stream.read(size)
        expected = value.to_bytes(size, 'little' if elf.little_endian else 'big')
    return original == expected == bytes(interval.contents[offset:offset + size])


def certain_page_target(module, high, target, lows):
    """Does a listed low half use the page on the straight line behind the AUIPC, before anything writes its register?

    Then its displacement, and so the target, is certain. Read from the lifted
    bytes only, never from the text of the warning.
    """
    from capstone import CS_ARCH_RISCV, CS_MODE_RISCV64, CS_MODE_RISCVC, CS_OP_IMM, CS_OP_MEM, CS_OP_REG, Cs
    blocks = list(module.code_blocks_on(high))
    if len(blocks) != 1:
        return False
    interval = blocks[0].byte_interval
    code = bytes(interval.contents[high - interval.address:][:4096])
    word = int.from_bytes(code[:4], 'little')
    if len(code) < 4 or word & 127 != 0x17:
        return False
    displacement = target - (high + (word & 0xfffff000) - ((word & 0x80000000) << 1))
    decoder = Cs(CS_ARCH_RISCV, CS_MODE_RISCV64 | CS_MODE_RISCVC)
    decoder.detail = True
    page = next(decoder.disasm(code[:4], high)).op_str.split(',')[0]
    for inst in decoder.disasm(code[4:], high + 4):
        operands = inst.operands
        registers = [inst.reg_name(op.reg) if op.type == CS_OP_REG else None for op in operands]
        if inst.address in lows:
            if any(op.mem.base and inst.reg_name(op.mem.base) == page and op.mem.disp == displacement
                   for op in operands if op.type == CS_OP_MEM):
                return True
            if (inst.mnemonic == 'addi' and len(operands) == 3 and registers[1] == page
                    and operands[2].type == CS_OP_IMM and operands[2].imm == displacement != 0):
                return True
        # Only a store reads its first operand; every other register write names it there.
        written = registers[:1] == [page] and not re.fullmatch(r'(c\.)?f?s[bhwd](sp)?', inst.mnemonic)
        if written or re.match(r'(c\.)?(j|b|ret|call|tail|e(call|break)|unimp|[msu]ret|wfi)', inst.mnemonic):
            return False
    return False


def validate_materialized_page_warning(module, item, message):
    """Compare the message about a page that DDisasm relocates as a whole with the lifted program."""
    match = re.fullmatch(r'WARNING: materialized RISC-V AUIPC page at 0x([0-9a-f]+): target 0x([0-9a-f]+) '
                         r'\(tier ([0-9])\), page 0x([0-9a-f]+) = \S+; lows((?: 0x[0-9a-f]+)+)(; ignored[^;]*)?; '
                         r'replaces:.*', message)
    pages = module.aux_data.get('riscvMaterializedPcrelPages')
    if not match or item['machine'] != 'EM_RISCV' or pages is None:
        reject('FRONTEND_DIAGNOSTIC', item['path'], 'malformed page materialization warning')
    high, target = int(match[1], 16), int(match[2], 16)
    lows = [int(low, 16) for low in match[5].split()]
    attrs = gtirb.SymbolicExpression.Attribute
    expressions = {interval.address + offset: expression for interval in module.byte_intervals
                   if interval.address is not None for offset, expression in interval.symbolic_expressions.items()}
    hi = expressions.get(high)
    anchored = [ea for ea, expression in expressions.items()
                if isinstance(expression, gtirb.SymAddrConst) and attrs.LO in expression.attributes
                and expression.symbol.referent is not None and expression.symbol.referent.address == high]
    got = isinstance(hi, gtirb.SymAddrConst) and hi.attributes == {attrs.GOT}
    if (pages.data.get(high) != target or not isinstance(hi, gtirb.SymAddrConst)
            or not (got or hi.attributes == {attrs.PCREL, attrs.HI})
            or (not got and hi.symbol.referent.address + hi.offset != int(match[4], 16)) or anchored
            or any(ea in expressions for ea in lows)):
        reject('FRONTEND_DIAGNOSTIC', item['path'], 'page materialization expression mismatch')
    # An ignored access adds another displacement. Within the target section the
    # relocated page serves it, too. Outside it, the access must belong to another
    # value: the target must be certain, because a linked AUIPC has one displacement,
    # and nothing may name the completed address. Enforced here as well as in the
    # frontend.
    if match[6]:
        ignored = re.fullmatch(r'; ignored((?: 0x[0-9a-f]+->0x[0-9a-f]+)+)', match[6])
        if ignored is None:
            reject('FRONTEND_DIAGNOSTIC', item['path'], 'malformed ignored page lows')
        def sections_on(address):
            return {section for section in module.sections for interval in section.byte_intervals
                    if interval.address is not None
                    and interval.address <= address < interval.address + interval.size}
        target_sections = sections_on(target)
        outside = {other for other in (int(x, 16) for x in re.findall(r'->0x([0-9a-f]+)', ignored[1]))
                   if not target_sections.intersection(sections_on(other))}
        if outside and not certain_page_target(module, high, target, lows):
            reject('FRONTEND_DIAGNOSTIC', item['path'],
                   'ignored low completes an address outside the target section')
        if any(symbol.referent is not None and getattr(symbol.referent, 'address', None) in outside
               and not symbol.at_end for symbol in module.symbols):
            reject('FRONTEND_DIAGNOSTIC', item['path'],
                   'ignored low completes a named address outside the target section')
    return dict(category='riscv-page-materialization', evidence='unproven heuristic', high=high, target=target, lows=lows, diagnostic=message)


def validate_frontend_diagnostics(module, item, diagnostics, allow_ambiguous_data_pointers=False):
    """Distinguish failed candidate decodes of proven data from lost instructions.

    Arm64Loader tries each word in executable sections before code inference.
    Its paired CIMM and addressed type-64 messages can share one proof. The
    grouped N52 diagnostic and the two RISC-V override warnings are retained
    as unproven heuristics under explicit permission. A warning about a word
    kept as plain data also requires permission and agreement between the
    original ELF and the expression-free IR field. Inert local symbol warnings
    need a separate reference/identity proof. On RISC-V DDisasm names each decision
    without a proof. A constant that it keeps as a number is only recorded; the
    others are guesses and need the permission. All other warnings fail, also the
    one about a switch whose table stays numeric.
    """
    lines = diagnostics.splitlines()
    accepted = []
    unused_symbols = None
    pattern = r'WARNING: unhandled operand at (\d+), op type:(\d+)'
    grouped = (r'\t([^\t\r\n]+): ([1-9][0-9]*) word\(s\); first at 0x([0-9a-f]+) '
               r'\(([1-9][0-9]*) bytes, value 0x([0-9a-f]+)\)')
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if 'ERROR' in line:
            reject('FRONTEND_DIAGNOSTIC', item['path'], line.strip())
        if line == AMBIGUOUS_POINTER_FOOTER:
            reject('FRONTEND_DIAGNOSTIC', item['path'], 'orphan ambiguity footer')
        if 'WARNING' not in line:
            continue
        message = line[line.index('WARNING'):].strip()
        if message.startswith('WARNING: materialized RISC-V AUIPC page '):
            accepted.append(validate_materialized_page_warning(module, item, message))
            continue
        plain = re.fullmatch(r'WARNING: Keeping ambiguous data pointer guess as plain data\. '
                             r'Unaligned word at 0x([0-9a-f]+) \(([48]) bytes, value 0x([0-9a-f]+), '
                             r'source ([^\t\r\n]+)\)\.', line)
        if plain:
            address, size, value, owner = plain.groups()
            address, size, value = int(address, 16), int(size), int(value, 16)
            if not allow_ambiguous_data_pointers or not preserved_plain_word(module, item, address, size, value):
                reject('FRONTEND_DIAGNOSTIC', item['path'], message)
            accepted.append(dict(category='unaligned-word-kept-as-data', address=address, size=size,
                                 value=value, object=owner, diagnostic=message))
            continue
        if line == AMBIGUOUS_POINTER_WARNING:
            if not allow_ambiguous_data_pointers:
                reject('FRONTEND_DIAGNOSTIC', item['path'], message)
            if any(row.get('category') == 'ambiguous-data-pointers' for row in accepted):
                reject('FRONTEND_DIAGNOSTIC', item['path'], 'duplicate ambiguity warning')
            begin = index - 1
            objects = []
            while index < len(lines) and lines[index] != AMBIGUOUS_POINTER_FOOTER:
                match = re.fullmatch(grouped, lines[index])
                if not match or 'WARNING' in lines[index] or 'ERROR' in lines[index]:
                    reject('FRONTEND_DIAGNOSTIC', item['path'],
                           'malformed ambiguity inventory: ' + lines[index])
                name, count, address, size, value = match.groups()
                address, size, value = int(address, 16), int(size), int(value, 16)
                if (size not in (4, 8) or address + size > 1 << 64 or value >= 1 << (size * 8)
                        or any(row['object'] == name for row in objects)):
                    reject('FRONTEND_DIAGNOSTIC', item['path'], 'invalid ambiguity object: ' + name)
                objects.append({'object': name, 'word_count': int(count),
                                'first_address': address, 'size': size, 'first_value': value})
                index += 1
            if not objects or index == len(lines):
                reject('FRONTEND_DIAGNOSTIC', item['path'], 'missing ambiguity inventory/footer')
            index += 1  # the exact footer, not arbitrary explanatory text
            accepted.append({'category': 'ambiguous-data-pointers', 'evidence': 'unproven heuristic',
                             'inventory_kind': 'grouped counts and first examples; not a full per-word inventory',
                             'objects': objects, 'raw_diagnostic': '\n'.join(lines[begin:index])})
            continue
        if (item['role'] == 'selected' and item['entry'] == 0 and
                message == 'WARNING: Failed to set module entry point.'):
            continue
        legacy = RISCV_LEGACY_OVERRIDE_WARNING.fullmatch(message)
        outside = RISCV_OUTSIDE_GUESS_WARNING.fullmatch(message)
        if (legacy or outside) and item['machine'] == 'EM_RISCV':
            if not allow_ambiguous_data_pointers:
                reject('FRONTEND_DIAGNOSTIC', item['path'], message)
            match = legacy or outside
            sites = [{'address': int(address, 16), 'reason': reason}
                     for address, reason in re.findall(r' 0x([0-9a-f]+) \(([^()]+)\)', match[match.lastindex])]
            row = {'evidence': 'unproven heuristic', 'high': int(match[1], 16), 'low': int(match[2], 16),
                   'diagnostic': message}
            if legacy:
                row.update(category='riscv-legacy-relocation-override', escapes=sites)
            else:
                row.update(category='riscv-outside-section-data-base-guess', original_target=int(match[3], 16),
                           section=match[4], interval=[int(match[5], 16), int(match[6], 16)],
                           addend=int(match[7], 16), emitted_base=match[8], waived_proof_sites=sites)
            accepted.append(row)
            continue
        decision = next(((category, guess) for category, guess, text in RISCV_DECISION_WARNINGS
                         if item['machine'] == 'EM_RISCV' and text.fullmatch(message)), None)
        if decision:
            category, guess = decision
            if guess and not allow_ambiguous_data_pointers:
                reject('FRONTEND_DIAGNOSTIC', item['path'], message)
            begin = index - 1
            while index < len(lines) and lines[index].startswith('\t'):  # the places
                index += 1
            accepted.append({'category': category, 'evidence': 'unproven heuristic',
                             'diagnostic': '\n'.join([message, *lines[begin + 1:index]])})
            continue
        # The RV frontend forwards a module-local tls_index GOT pair to a symbol
        # named after its relocation, which is unnamed. rewrite_library_tls
        # replaces every reference to the pair and refuses any it cannot.
        # An AArch64 TLS descriptor in .got is a slot with an unnamed relocation as well;
        # accept it only when every unnamed, non-RELATIVE .got relocation is a descriptor.
        if (item['role'] == 'selected' and item.get('tls_index_slots') and message ==
                'WARNING: Could not find GLOBAL/WEAK symbol for' and (item['machine'] == 'EM_RISCV' or (
                    item['machine'] == 'EM_AARCH64' and set() < {
                        address for address, kind, name, *_ in item.get('aarch64_got_relocations', ())
                        if not name and kind != 1027} <= {address for address, _ in item['tls_index_slots']}))):
            accepted.append({'category': 'unnamed-tls-index-forwarding', 'diagnostic': message,
                             'evidence': 'references rewritten by rewrite_library_tls'})
            continue
        integral = re.fullmatch(r'WARNING: Found integral symbol pointing into existing block:\s*(\S+)', message)
        moved = re.fullmatch(r'WARNING: Moving symbol to first block of section:\s*(\S+)', message)
        if integral or moved:
            if unused_symbols is None:
                unused_symbols = frontend_unused_symbol_proofs(module, item, diagnostics)
            proof = unused_symbols.get((integral or moved)[1])
            expected = 'unreferenced-integral-symbol' if integral else 'unreferenced-mapping-symbol'
            if proof is not None and proof['category'] == expected:
                accepted.append(dict(proof, diagnostic=message))
                continue
        match = re.fullmatch(pattern, message)
        if message == 'WARNING: unsupported CIMM operand' and index < len(lines):
            following = re.fullmatch(pattern, lines[index].strip())
            if following and following[2] == '64':
                match = following
        if match:
            proof = frontend_data_warning_proof(module, item, int(match[1]))
            if proof is not None:
                accepted.append(dict(proof, diagnostic=message, operand_type=int(match[2])))
                continue
        reject('FRONTEND_DIAGNOSTIC', item['path'], line.strip())
    return accepted


def frontend_argv(args, item, irpath):
    """Every converter/component lift uses the caller's explicit policy."""
    command = [args.ddisasm, item['path'], '--ir', irpath, '-j', str(args.jobs)]
    if args.allow_ambiguous_data_pointers:
        command.append('--allow-ambiguous-data-pointers')
    if args.relocation_complete_data:
        command.append('--relocation-complete-data')
    if args.riscv_materialize_pages and item['machine'] == 'EM_RISCV':
        command.append('--riscv-materialize-pages')
    return command

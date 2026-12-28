"""Thread-local variables: the layout of the program's block, and private variables of libraries that become a part of it."""
import hashlib

import gtirb
from elftools.elf.relocation import RelocationSection

from teapot.components.common import content_key, reject


# An executable's own thread-local storage uses the Local-Exec and Initial-Exec
# models only: 'tls_ie' is the TP-offset GOT relocation of an IE access.
# General/Local-Dynamic and TLSDESC ('tls_dynamic': DTPMOD, DTPREL/DTPOFF and
# TLSDESC relocations) are refused in it.
# A selected library's own (.symtab-local) TLS is merged into the executable's
# block. Its __tls_get_addr and TLSDESC calls are rewritten to static helpers
# (see rewrite_library_tls): LIBRARY_TLS gives the relocation of a module-local
# tls_index GOT pair or TLS descriptor and the bias of its stored offset
# (TLS_DTV_OFFSET); an AArch64 descriptor keeps its offset in the addend.
LIBRARY_TLS = {'EM_X86_64': (16, 0), 'EM_RISCV': (7, 0x800), 'EM_AARCH64': (1031, None)}


def library_tls_slots(elf, path, layout, slots, relocations):
    """[GOT address, block offset] of each module-local tls_index of a selected library."""
    segment = next((s for s in elf.iter_segments() if s['p_type'] == 'PT_TLS'), None)
    if (not layout or not slots or not layout['symbols'] or layout['misalignment']
            or any(segment['p_vaddr'] <= address < segment['p_vaddr'] + segment['p_filesz'] for address in relocations)):
        reject('TLS_SECTION', path, 'library TLS needs named variables, an aligned template without '
               'relocations, and module-local tls_index accesses')
    bias = LIBRARY_TLS[elf['e_machine']][1]
    result = []
    for address, addend in sorted(slots):
        word = [s for s in elf.iter_sections() if s['sh_type'] == 'SHT_PROGBITS'
                and s['sh_addr'] <= address and address + 16 <= s['sh_addr'] + s['sh_size']]
        if len(word) != 1 or address + 8 in relocations:
            reject('UNSUPPORTED_TLS_MODEL', path, 'tls_index at {} has no static offset'.format(hex(address)))
        start = address + 8 - word[0]['sh_addr']
        offset = (addend if bias is None else
                  int.from_bytes(word[0].data()[start:start + 8], 'little', signed=True) + bias)
        if not 0 <= offset <= layout['memsz']:
            reject('UNSUPPORTED_TLS_MODEL', path, 'tls_index at {} is outside the block'.format(hex(address)))
        result.append([address, offset])
    return result


def tls_image_pointers(elf, segment, symtab):
    """Retained absolute relocations to uniquely named, defined non-TLS symbols."""
    absolute = {'EM_X86_64': 1, 'EM_AARCH64': 257, 'EM_RISCV': 2}.get(elf['e_machine'])
    if elf.elfclass != 64 or absolute is None or symtab is None:
        return []
    data, pointers = segment.data(), []
    byteorder = 'little' if elf.little_endian else 'big'
    for section in elf.iter_sections():
        if not isinstance(section, RelocationSection) or not section.is_RELA() or section['sh_flags'] & 2:
            continue
        table = elf.get_section(section['sh_link'])
        target = elf.get_section(section['sh_info']) if section['sh_info'] else None
        if (table['sh_type'] != 'SHT_SYMTAB' or table['sh_offset'] != symtab['sh_offset']
                or target is None or not target['sh_flags'] & 0x400):
            continue
        for relocation in section.iter_relocations():
            offset = relocation['r_offset'] - segment['p_vaddr']
            if relocation['r_info_type'] != absolute or not 0 <= offset <= len(data) - 8:
                continue
            symbol = table.get_symbol(relocation['r_info_sym'])
            if (not symbol.name or not isinstance(symbol['st_shndx'], int) or symbol['st_shndx'] == 0
                    or symbol['st_info']['type'] == 'STT_TLS'
                    or len(symtab.get_symbol_by_name(symbol.name) or []) != 1):
                continue
            value = int.from_bytes(data[offset:offset + 8], byteorder)
            if value == symbol['st_value'] + relocation['r_addend']:
                pointers.append({'offset': offset, 'symbol': symbol.name,
                                 'addend': relocation['r_addend'], 'value': value})
    return pointers


def tls_layout(elf):
    """The thread-pointer offsets of an executable's TLS block: PT_TLS sizes,
    alignment and start misalignment, its initialization image, and every
    defined TLS symbol's template offset. Equal layouts give every variable the
    same TP offset, so numeric TP offsets in code stay valid."""
    segment = next((s for s in elf.iter_segments() if s['p_type'] == 'PT_TLS'), None)
    if segment is None:
        return None
    symtab = elf.get_section_by_name('.symtab')
    # Variables have a size; labels (GCC's .LANCHOR section anchors, mapping
    # symbols) do not. The frontend renames duplicate local names with a
    # _disambig_ suffix, so a variable is its base name, offset and size.
    symbols = sorted([s.name.split('_disambig_')[0], s['st_value'], s['st_size']]
                     for s in (symtab.iter_symbols() if symtab else ())
                     if s['st_info']['type'] == 'STT_TLS' and s['st_shndx'] != 'SHN_UNDEF' and s['st_size'])
    layout = {'filesz': segment['p_filesz'], 'memsz': segment['p_memsz'], 'align': segment['p_align'],
              'misalignment': segment['p_vaddr'] % max(segment['p_align'], 1),
              'image_sha256': hashlib.sha256(segment.data()).hexdigest(), 'symbols': symbols}
    pointers = tls_image_pointers(elf, segment, symtab)
    if pointers:
        layout['image_pointers'] = pointers
    return layout


def tls_tp_base(machine, layout):
    """TP-relative displacement of byte zero of the executable's PT_TLS."""
    residue = layout['misalignment']
    if machine == 'EM_RISCV':
        return residue
    if machine == 'EM_X86_64':
        size = layout['memsz']
        return -size - ((-residue - size) % max(1, layout['align']))
    raise ValueError(f'unsupported archive TLS layout for {machine}')


def library_tls_namespace(item):
    return '__teapot_tls_' + content_key(['tls', item['soname']])[:16]


def library_tls_helper(item, offset):
    return '{}_at_{}'.format(library_tls_namespace(item), offset)


def tlsdesc_preserved_registers_live(module, block, displacement):
    """Every register but x0 live after an AArch64 TLSDESC call is live at it in the masks."""
    names = [name.lower() for name in module.aux_data['liveRegisterNames'].data]
    masks = module.aux_data['liveRegisterSets'].data

    def live(owner, at):
        mask = masks.get(gtirb.Offset(owner, at))
        return None if mask is None else {name for index, name in enumerate(names) if mask >> index & 1}
    before = live(block, displacement)
    after = [live(e.target, 0) for e in block.outgoing_edges
             if e.label.type == gtirb.EdgeType.Fallthrough and isinstance(e.target, gtirb.CodeBlock)]
    return before is None or (len(after) == 1 and after[0] is not None and not after[0] - before - {'x0', 'w0'})


def rewrite_library_tls(module, item):
    """Replace a selected library's __tls_get_addr calls by static helpers.

    The library reaches its own TLS through tls_index GOT pairs: x64 Local-
    Dynamic (lea pair(%rip),%rdi; call __tls_get_addr) and RV General-Dynamic
    (auipc/addi a0 = pair; ...; call __tls_get_addr). The call returns the
    address of the module block plus the pair's offset; the code then adds
    the original numeric (DTPOFF) offsets. A merged library has no module of
    its own, the loader no longer fills the pair, and no linker relaxation may
    be left for instrumentation to split (x64 Teapot puts DIFT stores between
    the lea and the call). So each call goes to a helper of the same ABI that
    returns that address from the library's merged block,
    __teapot_tls_<ns>_block, and the argument setup becomes nops. DTPOFF
    operands are printed as their original numbers again: they stay offsets
    from the address the helper returns, whichever register carries it.
    validate_linked proves the block keeps its layout and the helpers' values.
    """
    slots = dict(item.get('tls_index_slots', ()))
    if not slots:
        return None
    if any(s.name.startswith('__teapot_tls_') for s in module.symbols):
        reject('RESERVED_TLS_SYMBOL', item['path'], 'input uses the reconstruction namespace')
    A = gtirb.SymbolicExpression.Attribute
    x64, arm = item['machine'] == 'EM_X86_64', item['machine'] == 'EM_AARCH64'
    info = module.aux_data['elfSymbolInfo'].data
    sizes = module.aux_data['symbolicExpressionSizes'].data
    forwarding = module.aux_data.get('symbolForwarding')
    forwarding = forwarding.data if forwarding is not None else {}
    properties = module.aux_data.get('sectionProperties', module.aux_data.get('elfSectionProperties')).data
    tls = sorted((b for section in module.sections if properties.get(section, (0, 0))[1] & 0x400
                  for b in section.data_blocks), key=lambda b: (b.address, b.size))
    if not tls:
        reject('TLS_SECTION', item['path'], 'frontend recovered no TLS block')
    block = gtirb.Symbol(library_tls_namespace(item) + '_block', payload=tls[0], module=module)
    info[block] = (0, 'TLS', 'GLOBAL', 'HIDDEN', 0)
    helpers, sites = {}, []

    def fail(address, detail):
        reject('UNSUPPORTED_TLS_MODEL', item['path'], '{}: {}'.format(hex(address), detail))

    def word(interval, offset):
        return int.from_bytes(interval.contents[offset:offset + 4], 'little')

    def call_target(interval, offset):
        expression = interval.symbolic_expressions.get(offset)
        symbol = getattr(expression, 'symbol', None)
        symbol = forwarding.get(symbol, symbol)
        return symbol is not None and symbol.name.split('@')[0] == '__tls_get_addr'

    def rewrite(interval, call, size, offset, setup, direct=None):
        # call/size: the call instruction; setup: (offset, nop bytes) of the argument instructions;
        # direct: the bytes of a direct call replacing an indirect one.
        owner = [b for b in interval.code_blocks_on_offset(call) if b.offset + b.size == call + size]
        if len(owner) != 1:
            fail(interval.address + call, 'call does not end its block')
        name = library_tls_helper(item, offset)
        if name not in helpers:
            proxy = gtirb.ProxyBlock(module=module)
            helpers[name] = gtirb.Symbol(name, payload=proxy, module=module)
            info[helpers[name]] = (0, 'FUNC', 'GLOBAL', 'DEFAULT', 0)
        # In place: later rewriting edits the same (bytearray) contents.
        if direct:
            interval.contents[call:call + size] = direct
        for start, nop in setup:
            interval.contents[start:start + len(nop)] = nop
            for key in range(start, start + len(nop)):
                if interval.symbolic_expressions.pop(key, None) is not None:
                    sizes.pop(gtirb.Offset(interval, key), None)
        key = call + (1 if x64 else 0)
        old = interval.symbolic_expressions.get(key)
        interval.symbolic_expressions[key] = gtirb.SymAddrConst(0, helpers[name], old.attributes if old else set())
        cfg = module.ir.cfg
        for edge in [e for e in owner[0].outgoing_edges if e.label.type == gtirb.EdgeType.Call]:
            cfg.discard(edge)
        cfg.add(gtirb.Edge(owner[0], helpers[name].referent, gtirb.Edge.Label(gtirb.EdgeType.Call)))
        sites.append([interval.address + call, offset])

    for interval in list(module.byte_intervals):
        if not any(isinstance(b, gtirb.CodeBlock) for b in interval.blocks):
            continue
        for at, expression in sorted(interval.symbolic_expressions.items()):
            if at not in interval.symbolic_expressions:
                continue
            address = interval.address + at
            if x64 and A.TLSLD in expression.attributes:
                # 48 8d 3d disp32: lea pair(%rip),%rdi; e8 rel32: call __tls_get_addr
                lea = at - 3
                pair = address + 4 + int.from_bytes(interval.contents[at:at + 4], 'little', signed=True)
                if (bytes(interval.contents[lea:at]) != b'\x48\x8d\x3d' or interval.contents[at + 4] != 0xe8
                        or pair not in slots or not call_target(interval, at + 5)):
                    fail(address, 'unrecognised Local-Dynamic sequence')
                rewrite(interval, at + 4, 5, slots[pair], [(lea, b'\x0f\x1f\x80\x00\x00\x00\x00')])
            elif (arm and expression.attributes <= {A.GOT} and isinstance(expression, gtirb.SymAddrConst)
                    and isinstance(expression.symbol.referent, gtirb.DataBlock)
                    and expression.symbol.referent.address in slots):
                # adrp xA,desc; ldr xR,[xA,:lo12:desc]; add x0,xA,:lo12:desc; blr xR (block end).
                # A descriptor the linker put in .got (-z now merges .got.plt into it; lld
                # always does) is lifted as a GOT slot: its page and load then carry
                # :got:/:got_lo12:. The code and the descriptor are the same either way.
                # The descriptor call preserves every register but x0 (and x30), which
                # the liveness masks model as an ordinary call: refuse if that model
                # kills a register the code keeps across it.
                desc = expression.symbol.referent.address
                adrp, ldr, add, blr = (word(interval, at + 4 * i) for i in range(4))
                a, r = adrp & 31, ldr & 31
                parts = [interval.symbolic_expressions.get(at + k) for k in (0, 4, 8)]
                same = (all(isinstance(e, gtirb.SymAddrConst) and e.offset == 0
                            and e.symbol.referent is expression.symbol.referent for e in parts)
                        and parts[1].attributes == {A.LO12} | expression.attributes
                        and parts[2].attributes == {A.LO12})
                if (adrp & 0x9f000000 != 0x90000000 or ldr & 0xffc00000 != 0xf9400000 or (ldr >> 5) & 31 != a
                        or add & 0xffc0001f != 0x91000000 or (add >> 5) & 31 != a or blr != 0xd63f0000 | r << 5
                        or not same):
                    fail(address, 'unrecognised TLSDESC sequence')
                owner = [b for b in interval.code_blocks_on_offset(at + 12) if b.offset <= at]
                if len(owner) != 1 or not tlsdesc_preserved_registers_live(module, owner[0], at + 12 - owner[0].offset):
                    fail(address, 'TLSDESC call keeps registers the liveness masks treat as clobbered')
                nop = (0xd503201f).to_bytes(4, 'little')
                rewrite(interval, at + 12, 4, slots[desc], [(at, nop), (at + 4, nop), (at + 8, nop)],
                        direct=(0x94000000).to_bytes(4, 'little'))
            elif (not x64 and not arm and {A.HI, A.PCREL} <= expression.attributes
                    and isinstance(expression.symbol.referent, gtirb.DataBlock)
                    and expression.symbol.referent.address in slots):
                # auipc a0,%pcrel_hi(pair); addi a0,a0,%pcrel_lo; ...; jal ra,__tls_get_addr (block end)
                pair = expression.symbol.referent.address
                lo = interval.symbolic_expressions.get(at + 4)
                owner = [b for b in interval.code_blocks_on_offset(at + 4) if b.offset <= at]
                end = owner[0].offset + owner[0].size if len(owner) == 1 else None
                if (word(interval, at) & 0xfff != 0x517 or word(interval, at + 4) & 0xfffff != 0x50513
                        or not lo or not {A.LO, A.PCREL} <= lo.attributes or end is None
                        or word(interval, end - 4) & 0xfff != 0x0ef or not call_target(interval, end - 4)):
                    fail(address, 'unrecognised General-Dynamic sequence')
                nop = (0x13).to_bytes(4, 'little')
                rewrite(interval, end - 4, 4, slots[pair], [(at, nop), (at + 4, nop)])
    dtpoff = 0
    for interval in module.byte_intervals:
        for at, expression in list(interval.symbolic_expressions.items()):
            if any(True for _ in interval.code_blocks_on_offset(at)):
                if A.DTPOFF in expression.attributes:
                    del interval.symbolic_expressions[at]
                    sizes.pop(gtirb.Offset(interval, at), None)
                    dtpoff += 1
                elif (expression.attributes & {A.TLSGD, A.TLSLD, A.TLSLDM, A.TLSDESC, A.TLSCALL, A.DTPMOD, A.DTPREL}
                      or any(isinstance(s.referent, gtirb.DataBlock) and s.referent.address in slots
                             for s in expression.symbols)):
                    fail(interval.address + at, 'TLS access left unrewritten')
    return {'block': block.name, 'helpers': {name: int(name.rsplit('_', 1)[1]) for name in sorted(helpers)},
            'sites': sorted(sites), 'dtpoff_operands': dtpoff}

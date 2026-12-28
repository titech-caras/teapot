"""Whether thread-local variables kept their places and initial values in the linked program."""
from collections import Counter
import hashlib

from teapot.components.common import sha
from teapot.components.tls import library_tls_helper, library_tls_namespace, tls_layout, tls_tp_base


def tls_initial_image_matches(elf, original, linked, start=0):
    pointers = original.get('image_pointers', ())
    if not pointers and start == 0 and original['filesz'] == linked['filesz']:
        return original['image_sha256'] == linked['image_sha256']
    segment = next(s for s in elf.iter_segments() if s['p_type'] == 'PT_TLS')
    image = segment.data()
    end = start + original['filesz']
    # The archive and any alignment padding must initialize to zero, including
    # a NOBITS prefix materialized in .tdata by the x64 linker script.
    if any(image[:start]) or any(image[end:]):
        return False
    data = bytearray(image[start:end])
    if len(data) != original['filesz']:
        return False
    symtab = elf.get_section_by_name('.symtab')
    if pointers and symtab is None:
        return False
    byteorder = 'little' if elf.little_endian else 'big'
    for pointer in pointers:
        symbols = symtab.get_symbol_by_name(pointer['symbol']) or []
        offset = pointer['offset']
        if (len(symbols) != 1 or not isinstance(symbols[0]['st_shndx'], int)
                or symbols[0]['st_shndx'] == 0 or symbols[0]['st_info']['type'] == 'STT_TLS'
                or not 0 <= offset <= len(data) - 8):
            return False
        if int.from_bytes(data[offset:offset + 8], byteorder) != symbols[0]['st_value'] + pointer['addend']:
            return False
        # Rebase only verified pointers for the original byte-image comparison.
        # Every other initialized byte is still covered by the original hash.
        data[offset:offset + 8] = pointer['value'].to_bytes(8, byteorder)
    return hashlib.sha256(data).hexdigest() == original['image_sha256']


# The coverage archives of honggfuzz ad03559 that fuzzing links use (libhfuzz.a and
# libhfcommon.a), by sha256: the zero-initialized TLS variables (name, size) each defines.
FUZZER_ARCHIVE_TLS = {
    # x64
    '625ef3b4b567994abc7ca2a656e291a06dd42bcf095fd2fddb2286cd0a039d6e': (('__sancov_lowest_stack', 8), ('localInitOnce', 4)),
    '0024e64d2b405e0182a6390182205a47bfe5c734d63c7c132f7a081994122abb':
        (('rndState', 16), ('rndThreadOnce', 4), ('signame.15', 32), ('str.11', 4096)),
    # aarch64
    'f39994a20ce1dfe2bb30cac8ba77495a3c50655052d0a53d97bfdd35157fb1e6': (('__sancov_lowest_stack', 8), ('localInitOnce', 4)),
    '62c12c269a2e4fe8588a30447e3cd405f2130fb1b2a31c798eacf3227bb007de':
        (('rndState', 16), ('rndThreadOnce', 4), ('signame.15', 32), ('str.11', 4096)),
    # riscv64
    '18e2890c04e984b7724936ce2b94ebef6599ee4cd8a92bd5b44b1f28269e9bc3': (('__sancov_lowest_stack', 8), ('localInitOnce', 4)),
    'f3c333490e1c6447a943c98c63a667b8830b4763f5477cb9b8e0941d0a9f3999':
        (('rndState', 16), ('rndThreadOnce', 4), ('signame.15', 32), ('str.11', 4096)),
}


def fuzzer_archive_tls(paths):
    """The TLS variables that the given pinned fuzzer archives may add to a final link."""
    allowed = Counter()
    for path in paths:
        digest = sha(path)
        if digest not in FUZZER_ARCHIVE_TLS:
            raise ValueError(f'{path}: not a pinned fuzzer archive (sha256 {digest})')
        allowed.update(FUZZER_ARCHIVE_TLS[digest])
    return allowed


def archive_tls_layout_matches(elf, original, linked, allowed):
    machine = elf['e_machine']
    if machine not in ('EM_X86_64', 'EM_RISCV') or not original['symbols']:
        return False
    # Locate the entire original block at its original address relative to TP.
    start = tls_tp_base(machine, original) - tls_tp_base(machine, linked)
    end = start + original['memsz']
    if (start < 0 or end > linked['memsz'] or linked['filesz'] > linked['memsz']
            or linked['align'] < original['align']):
        return False
    if any(offset < 0 or offset + size > original['memsz'] for _, offset, size in original['symbols']):
        return False
    expected = Counter((name, start + offset, size) for name, offset, size in original['symbols'])
    actual = Counter(map(tuple, linked['symbols']))
    if expected - actual:
        return False
    extra = list((actual - expected).elements())
    if not extra or Counter((name, size) for name, _, size in extra) - allowed:
        return False
    # Outside the executable block, account for each byte with a pinned
    # variable or alignment padding. Archives precede it on x64, follow on RV.
    low, high = (0, start) if machine == 'EM_X86_64' else (end, linked['memsz'])
    if (machine == 'EM_X86_64' and end != linked['memsz']) or (machine == 'EM_RISCV' and start != 0):
        return False
    align = max(1, linked['align'])
    for _, offset, size in sorted(extra, key=lambda symbol: symbol[1]):
        if not low <= offset < low + align or offset + size > high:
            return False
        low = offset + size
    return high - low < align and tls_initial_image_matches(elf, original, linked, start)


def validate_linked_tls(elf, executable, fuzzer_tls=None):
    """Keep the executable's TP displacements and initializer, including when
    a final link adds zero-initialized variables from pinned fuzzer archives."""
    original, linked = executable.get('tls_layout'), tls_layout(elf)
    if fuzzer_tls and original is None and linked is not None and linked['filesz'] == 0:
        names = Counter((name, size) for name, _, size in linked['symbols'])
        end = max((offset + size for _, offset, size in linked['symbols']), default=0)
        align = max(linked['align'], 1)
        if not names - fuzzer_tls and linked['memsz'] <= -(-end // align) * align:
            return
    same = (original is None) == (linked is None)
    if original and linked:
        missing = Counter(map(tuple, original['symbols'])) - Counter(map(tuple, linked['symbols']))
        same = not missing and all(original[k] == linked[k] for k in original
                                   if k not in ('symbols', 'image_sha256', 'image_pointers'))
        same = same and tls_initial_image_matches(elf, original, linked)
        if (not same and fuzzer_tls and executable.get('machine') == elf['e_machine']
                and elf.elfclass == 64 and elf['e_type'] == 'ET_EXEC'):
            same = archive_tls_layout_matches(elf, original, linked, fuzzer_tls)
    if not same:
        raise ValueError('linked TLS layout differs from the original executable: {} != {}'.format(linked, original))


def helper_tp_offset(elf, address):
    """The TP offset a library TLS helper (link_objects.py) adds, or None."""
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

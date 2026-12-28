"""The start code of GCC and glibc in an input file: only known instructions are accepted."""
import re
import struct

from teapot.components.common import ARCHITECTURES, reject


CRT_WEAK = {'__gmon_start__', '_ITM_registerTMCloneTable',
            '_ITM_deregisterTMCloneTable', '__cxa_finalize'}
# Known x64 glibc/GCC CRT bodies. Only RIP-relative operands and cross-function
# branch displacements vary; their actual targets are checked separately. This
# is deliberately a narrow startup contract, not a function-name heuristic.
CRT_PATTERNS = {
    # Its unconditional tail jump ends the callback. The following function's
    # alignment padding varies with compiler/linker flags and is unreachable
    # from this entry; the jump destination is still validated below.
    'frame_dummy': 'f3 0f 1e fa e9 ?? ?? ?? ??',
    'register_tm_clones': '48 8d 3d ?? ?? ?? ?? 48 8d 35 ?? ?? ?? ?? 48 29 fe 48 89 f0 48 c1 ee 3f 48 c1 f8 03 48 01 c6 48 d1 fe 74 14 48 8b 05 ?? ?? ?? ?? 48 85 c0 74 08 ff e0 66 0f 1f 44 00 00 c3 0f 1f 80 00 00 00 00',
    'deregister_tm_clones': '48 8d 3d ?? ?? ?? ?? 48 8d 05 ?? ?? ?? ?? 48 39 f8 74 15 48 8b 05 ?? ?? ?? ?? 48 85 c0 74 09 ff e0 0f 1f 80 00 00 00 00 c3 0f 1f 80 00 00 00 00',
    '__do_global_dtors_aux': 'f3 0f 1e fa 80 3d ?? ?? ?? ?? 00 75 2b 55 48 83 3d ?? ?? ?? ?? 00 48 89 e5 74 0c 48 8b 3d ?? ?? ?? ?? e8 ?? ?? ?? ?? e8 ?? ?? ?? ?? c6 05 ?? ?? ?? ?? 01 5d c3 0f 1f 00 c3 0f 1f 80 00 00 00 00',
}


def validate_crt_callbacks(elf, static, relocations, dynsym, path):
    symbols = {s['name']: s['address'] for s in static if isinstance(s['section'], int)}
    def read(address, size):
        for section in elf.iter_sections():
            if section['sh_flags'] & 2 and section['sh_addr'] <= address and address + size <= section['sh_addr'] + section['sh_size']:
                offset = address - section['sh_addr']
                return section.data()[offset:offset + size]
        reject('UNSUPPORTED_CRT_CALLBACK', path, 'unmapped startup target ' + hex(address))
    def target(address, offset, end):
        return address + end + struct.unpack('<i', read(address + offset, 4))[0]
    def named(address, name):
        if symbols.get(name) != address:
            reject('UNSUPPORTED_CRT_CALLBACK_TARGET', path, '{} must target {}'.format(hex(address), name))
    def got(address, name):
        relocation = relocations.get(address)
        if not relocation or relocation['r_info_type'] != 6 or dynsym.get_symbol(relocation['r_info_sym']).name != name:
            reject('UNSUPPORTED_CRT_CALLBACK_TARGET', path, 'GOT slot {} must target {}'.format(hex(address), name))
    for name, pattern in CRT_PATTERNS.items():
        if name not in symbols:
            reject('UNSUPPORTED_CRT_CALLBACK', path, 'missing helper ' + name)
        tokens = pattern.split()
        expression = b''.join(b'.' if token == '??' else re.escape(bytes.fromhex(token)) for token in tokens)
        if not re.fullmatch(expression, read(symbols[name], len(tokens)), re.DOTALL):
            reject('UNSUPPORTED_CRT_CALLBACK_BODY', path, name)
    address = symbols['frame_dummy']
    named(target(address, 5, 9), 'register_tm_clones')
    for name, offset, hook in (('register_tm_clones', 39, '_ITM_registerTMCloneTable'),
                               ('deregister_tm_clones', 22, '_ITM_deregisterTMCloneTable')):
        address = symbols[name]
        named(target(address, 3, 7), '__TMC_END__')
        named(target(address, 10, 14), '__TMC_END__')
        got(target(address, offset, offset + 4), hook)
    address = symbols['__do_global_dtors_aux']
    named(target(address, 6, 11), 'completed.0')
    named(target(address, 46, 51), 'completed.0')
    got(target(address, 17, 22), '__cxa_finalize')
    named(target(address, 30, 34), '__dso_handle')
    named(target(address, 40, 44), 'deregister_tm_clones')
    plt = target(address, 35, 39)
    if read(plt, 4) == bytes.fromhex('f30f1efa'):
        plt += 4  # One exact CET landing; the canonical jump/GOT proof stays below.
    if read(plt, 2) != b'\xff\x25':
        reject('UNSUPPORTED_CRT_CALLBACK_TARGET', path, 'unrecognized cxa_finalize PLT')
    got(target(plt, 2, 6), '__cxa_finalize')


def signed(value, width):
    return value - (1 << width) if value & (1 << (width - 1)) else value


class StartupImage:
    """Validate fixed GCC/glibc CRT instruction forms and their actual targets.

    Only address immediates vary in accepted forms. This is not general code
    interpretation: an unfamiliar instruction, register, branch, hook, ABI or
    callback shape is rejected. Selected callback bodies/state are retained.
    """
    def __init__(self, elf, static, relocations, dynsym, path):
        self.elf, self.relocations, self.dynsym, self.path = elf, relocations, dynsym, path
        self.symbols = {s['name']: s['address'] for s in static if isinstance(s['section'], int)}
        self.arch = ARCHITECTURES[elf['e_machine']]

    def check(self, condition, detail):
        if not condition:
            reject('UNSUPPORTED_CRT_CALLBACK_BODY', self.path, detail)

    def address(self, name):
        self.check(name in self.symbols, 'missing helper ' + name)
        return self.symbols[name]

    def read(self, address, size):
        for section in self.elf.iter_sections():
            if section['sh_flags'] & 6 == 6 and section['sh_addr'] <= address and \
                    address + size <= section['sh_addr'] + section['sh_size']:
                offset = address - section['sh_addr']
                return int.from_bytes(section.data()[offset:offset + size], 'little')
        reject('UNSUPPORTED_CRT_CALLBACK_BODY', self.path, 'unmapped code at ' + hex(address))

    def word(self, address, expected=None, mask=0xffffffff, size=4):
        word = self.read(address, size)
        if expected is not None:
            self.check(word & mask == expected,
                       '{}: unexpected CRT instruction {}'.format(hex(address), hex(word)))
        return word

    def named(self, address, name):
        if self.symbols.get(name) != address:
            reject('UNSUPPORTED_CRT_CALLBACK_TARGET', self.path,
                   '{} must name {}'.format(hex(address), name))

    def got(self, address, name, kind=None):
        relocation = self.relocations.get(address)
        if not relocation or relocation['r_info_type'] != (kind or self.arch['got']) or \
                self.dynsym.get_symbol(relocation['r_info_sym']).name != name or \
                relocation.get('r_addend', 0) != 0:
            reject('UNSUPPORTED_CRT_CALLBACK_TARGET', self.path,
                   '{} must be the unadjusted {} relocation'.format(hex(address), name))

    def arm_page(self, pc, register):
        word = self.word(pc, 0x90000000 | register, 0x9f00001f)
        immediate = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2)
        return (pc & ~4095) + signed(immediate, 21) * 4096

    def arm_pair(self, pc, register, load=False):
        page = self.arm_page(pc, register)
        opcode = 0xf9400000 if load else 0x91000000
        word = self.word(pc + 4, opcode | (register << 5) | register, 0xffc003ff)
        return page + ((word >> 10) & 4095) * (8 if load else 1)

    def arm_branch(self, pc, target=None, link=False):
        word = self.word(pc, 0x94000000 if link else 0x14000000, 0xfc000000)
        actual = pc + 4 * signed(word & 0x3ffffff, 26)
        if target is not None:
            self.check(actual == target, 'CRT branch target at ' + hex(pc))
        return actual

    def arm_plt(self, address, name):
        page = self.arm_page(address, 16)
        load = self.word(address + 4, 0xf9400211, 0xffc003ff)
        add = self.word(address + 8, 0x91000210, 0xffc003ff)
        self.word(address + 12, 0xd61f0220)
        slot = page + ((load >> 10) & 4095) * 8
        self.check(slot == page + ((add >> 10) & 4095), 'inconsistent PLT slot')
        self.got(slot, name, self.arch['plt'])

    def arm_init_fini(self, init, fini):
        for section, is_init in ((init, True), (fini, False)):
            if section is None or section['sh_size'] == 0:
                continue
            address, size = section['sh_addr'], section['sh_size']
            first = self.read(address, 4)
            pac = first == 0xd503233f
            nop = first == 0xd503201f  # One ordinary CRT hint, not a prefix-skipping loop.
            expected_size = (5 if is_init else 4) * 4 + (8 if pac else 4 if nop else 0)
            self.check(size == expected_size, 'unrecognized ' + section.name + ' size')
            pc = address + (4 if pac or nop else 0)
            self.word(pc, 0xa9bf7bfd)
            self.word(pc + 4, 0x910003fd)
            if is_init:
                helper = self.address('call_weak_fn')
                self.arm_branch(pc + 8, helper, link=True)
                self.got(self.arm_pair(helper, 0, load=True), '__gmon_start__')
                self.word(helper + 8, 0xb4000040)
                self.arm_plt(self.arm_branch(helper + 12), '__gmon_start__')
                self.word(helper + 16, 0xd65f03c0)
                pc += 4
            self.word(pc + 8, 0xa8c17bfd)
            if pac:
                self.word(pc + 12, 0xd50323bf)
                pc += 4
            self.word(pc + 12, 0xd65f03c0)

    def arm_callbacks(self):
        address = self.address('frame_dummy')
        if self.read(address, 4) == 0xd503245f:  # Optional BTI c emitted by GCC CRT.
            address += 4
        self.arm_branch(address, self.address('register_tm_clones'))
        for name in ('deregister_tm_clones', 'register_tm_clones'):
            address = self.address(name)
            self.named(self.arm_pair(address, 0), '__TMC_END__')
            self.named(self.arm_pair(address + 8, 1), '__TMC_END__')
            if name == 'deregister_tm_clones':
                words = {4: 0xeb00003f, 5: 0x540000c0, 8: 0xb4000061,
                         9: 0xaa0103f0, 10: 0xd61f0200, 11: 0xd65f03c0}
                self.got(self.arm_pair(address + 24, 1, load=True), '_ITM_deregisterTMCloneTable')
            else:
                words = {4: 0xcb000021, 5: 0xd37ffc22, 6: 0x8b810c41, 7: 0x9341fc21,
                         8: 0xb40000c1, 11: 0xb4000062, 12: 0xaa0203f0,
                         13: 0xd61f0200, 14: 0xd65f03c0}
                self.got(self.arm_pair(address + 36, 2, load=True), '_ITM_registerTMCloneTable')
            for offset, word in words.items():
                self.word(address + offset * 4, word)
        address = self.address('__do_global_dtors_aux')
        pac = self.read(address, 4) == 0xd503233f
        address += 4 if pac else 0
        for offset, word in {0: 0xa9be7bfd, 1: 0x910003fd, 2: 0xf9000bf3,
                             8: 0xb4000080, 13: 0x52800020, 15: 0xf9400bf3,
                             16: 0xa8c27bfd}.items():
            self.word(address + offset * 4, word)
        page = self.arm_page(address + 12, 19)
        load = self.word(address + 16, 0x39400260, 0xffc003ff)
        store = self.word(address + 56, 0x39000260, 0xffc003ff)
        self.named(page + ((load >> 10) & 4095), 'completed.0')
        self.named(page + ((store >> 10) & 4095), 'completed.0')
        self.check(self.read(address + 20, 4) in (0x37000140, 0x35000140),
                   'unrecognized completed-state branch')
        self.got(self.arm_pair(address + 24, 0, load=True), '__cxa_finalize')
        self.named(self.arm_pair(address + 36, 0, load=True), '__dso_handle')
        self.arm_plt(self.arm_branch(address + 44, link=True), '__cxa_finalize')
        self.arm_branch(address + 48, self.address('deregister_tm_clones'), link=True)
        if pac:
            self.word(address + 68, 0xd50323bf)
        self.word(address + 68 + (4 if pac else 0), 0xd65f03c0)

    def rv_pair(self, pc, register, operation=0):
        # operation is ADDI=0, LD=3 or LBU=4; operand registers stay fixed.
        upper = self.word(pc, (register << 7) | 0x17, 0xfff)
        opcode = 0x13 if operation == 0 else 0x03
        lower = self.word(pc + 4, (register << 15) | (operation << 12) |
                          (register << 7) | opcode, 0xfffff)
        return pc + signed(upper & 0xfffff000, 32) + signed(lower >> 20, 12)

    def rv_jal(self, pc, target, register=1):
        word = self.word(pc, (register << 7) | 0x6f, 0xfff)
        immediate = ((word >> 31) << 20) | (((word >> 12) & 255) << 12) | \
                    (((word >> 20) & 1) << 11) | (((word >> 21) & 1023) << 1)
        self.check(pc + signed(immediate, 21) == target, 'RISC-V CRT call target')

    def rv_cbranch(self, pc, register, target, nonzero=False):
        word = self.word(pc, (0xe001 if nonzero else 0xc001) | ((register - 8) << 7),
                         0xe383, size=2)
        immediate = (((word >> 12) & 1) << 8) | (((word >> 10) & 3) << 3) | \
                    (((word >> 5) & 3) << 6) | (((word >> 3) & 3) << 1) | (((word >> 2) & 1) << 5)
        self.check(pc + signed(immediate, 9) == target, 'RISC-V CRT conditional target')

    def rv_cjump(self, pc, name):
        word = self.word(pc, 0xa001, 0xe003, size=2)
        immediate = (((word >> 12) & 1) << 11) | (((word >> 11) & 1) << 4) | \
                    (((word >> 9) & 3) << 8) | (((word >> 8) & 1) << 10) | \
                    (((word >> 7) & 1) << 6) | (((word >> 6) & 1) << 7) | \
                    (((word >> 3) & 7) << 1) | (((word >> 2) & 1) << 5)
        self.named(pc + signed(immediate, 12), name)

    def rv_preinit(self, section, static):
        # glibc's RV executable CRT initializes GP before dependency constructors
        # and again at _start. Retain this array and its real callback; dropping
        # it would change the process-wide GP contract for selected libraries.
        # Some glibc builds emit crt1.o's .preinit_array with alignment 1; the
        # entry the loader reads must still be naturally aligned.
        self.check(section is not None and section['sh_size'] == 8 and
                   section['sh_type'] == 'SHT_PREINIT_ARRAY' and
                   section['sh_entsize'] == 8 and section['sh_flags'] == 3 and
                   section['sh_addr'] % 8 == 0,
                   'RV executable requires the single-entry CRT preinit array')
        self.check(not any(section['sh_addr'] <= address < section['sh_addr'] + 8
                           for address in self.relocations),
                   'RV non-PIE CRT preinit entry must be an unrelocated pointer')
        target = int.from_bytes(section.data(), 'little')
        self.named(target, 'load_gp')
        gp = [symbol['address'] for symbol in static
              if symbol['name'] == '__global_pointer$' and
              symbol['section'] == 'SHN_ABS' and symbol['type'] == 'STT_NOTYPE']
        self.check(len(gp) == 1 and gp[0] == self.rv_pair(target, 3),
                   'load_gp must initialize the linker-defined global pointer')
        self.word(target + 8, 0x8082, size=2)  # ret; no other callback effect.
        entry = self.elf['e_entry']
        if self.read(entry, 4) & 0xfff == 0x97:
            # The CRT's call stays an exact AUIPC ra / JALR ra,ra pair when
            # the program was linked without relaxation.
            # Validate both registers/opcodes and the actual call destination.
            upper = self.word(entry, 0x97, 0xfff)
            lower = self.word(entry + 4, 0x80e7, 0xfffff)
            destination = (entry + signed(upper & 0xfffff000, 32) +
                           signed(lower >> 20, 12)) & ~1
            self.check(destination == target, 'RISC-V CRT call-pair target')
        else:
            self.rv_jal(entry, target)

    def rv_callbacks(self):
        address = self.address('frame_dummy')
        if self.read(address, 2) == 0x1141:
            self.rv_frame_pointer_callbacks()
            return
        if self.read(address, 2) & 3 == 3:
            self.rv_jal(address, self.address('register_tm_clones'), register=0)
        else:
            self.rv_cjump(address, 'register_tm_clones')
        address = self.address('deregister_tm_clones')
        self.named(self.rv_pair(address, 10), '__TMC_END__')
        self.named(self.rv_pair(address + 8, 15), '__TMC_END__')
        self.word(address + 16, 0x00a78863)  # beq a5,a0,ret, +16.
        self.got(self.rv_pair(address + 20, 15, 3), '_ITM_deregisterTMCloneTable')
        self.rv_cbranch(address + 28, 15, address + 32)
        self.word(address + 30, 0x8782, size=2)
        self.word(address + 32, 0x8082, size=2)
        address = self.address('register_tm_clones')
        self.named(self.rv_pair(address, 10), '__TMC_END__')
        self.named(self.rv_pair(address + 8, 11), '__TMC_END__')
        for offset, word in {16: 0x8d89, 22: 0x91fd, 24: 0x95be, 26: 0x8585,
                             40: 0x8782, 42: 0x8082}.items():
            self.word(address + offset, word, size=2)
        self.word(address + 18, 0x4035d793)
        self.rv_cbranch(address + 28, 11, address + 42)
        self.got(self.rv_pair(address + 30, 15, 3), '_ITM_registerTMCloneTable')
        self.rv_cbranch(address + 38, 15, address + 42)
        address = self.address('__do_global_dtors_aux')
        self.named(self.rv_pair(address, 15, 4), 'completed.0')
        self.rv_cbranch(address + 8, 15, address + 54, nonzero=True)
        for offset, word in {10: 0x1141, 12: 0xe406, 32: 0x9782, 38: 0x60a2,
                             40: 0x4785, 50: 0x0141, 52: 0x8082, 54: 0x8082}.items():
            self.word(address + offset, word, size=2)
        self.got(self.rv_pair(address + 14, 15, 3), '__cxa_finalize')
        self.rv_cbranch(address + 22, 15, address + 34)
        self.named(self.rv_pair(address + 24, 10, 3), '__dso_handle')
        self.rv_jal(address + 34, self.address('deregister_tm_clones'))
        upper = self.word(address + 42, 0x717, 0xfff)  # auipc a4
        store = self.word(address + 46, 0x00f70023, 0x01fff07f)  # sb a5,imm(a4)
        immediate = ((store >> 25) << 5) | ((store >> 7) & 31)
        self.named(address + 42 + signed(upper & 0xfffff000, 32) + signed(immediate, 12),
                   'completed.0')

    def rv_frame_pointer_callbacks(self):
        # Ubuntu GCC 13 crtbeginS.o: one exact frame-pointer variant, not
        # arbitrary prologue/epilogue skipping or instruction interpretation.
        address = self.address('frame_dummy')
        for offset, word in {0: 0x1141, 2: 0xe422, 4: 0x0800, 6: 0x6422, 8: 0x0141}.items():
            self.word(address + offset, word, size=2)
        self.rv_cjump(address + 10, 'register_tm_clones')
        address = self.address('deregister_tm_clones')
        for offset, word in {0: 0x1141, 2: 0xe422, 4: 0x0800, 36: 0x6422, 38: 0x0141,
                             40: 0x8782, 42: 0x6422, 44: 0x0141, 46: 0x8082}.items():
            self.word(address + offset, word, size=2)
        self.named(self.rv_pair(address + 6, 10), '__TMC_END__')
        self.named(self.rv_pair(address + 14, 15), '__TMC_END__')
        self.word(address + 22, 0x00a78a63)  # beq a5,a0,epilogue, +20.
        self.got(self.rv_pair(address + 26, 15, 3), '_ITM_deregisterTMCloneTable')
        self.rv_cbranch(address + 34, 15, address + 42)
        address = self.address('register_tm_clones')
        self.named(self.rv_pair(address, 10), '__TMC_END__')
        self.named(self.rv_pair(address + 8, 11), '__TMC_END__')
        for offset, word in {16: 0x8d89, 18: 0x1141, 24: 0x91fd, 26: 0xe422,
                             28: 0x95be, 30: 0x0800, 32: 0x8585, 46: 0x6422,
                             48: 0x0141, 50: 0x8782, 52: 0x6422, 54: 0x0141,
                             56: 0x8082}.items():
            self.word(address + offset, word, size=2)
        self.word(address + 20, 0x4035d793)
        self.rv_cbranch(address + 34, 11, address + 52)
        self.got(self.rv_pair(address + 36, 15, 3), '_ITM_registerTMCloneTable')
        self.rv_cbranch(address + 44, 15, address + 52)
        address = self.address('__do_global_dtors_aux')
        for offset, word in {0: 0x1101, 2: 0xe822, 4: 0xe426, 6: 0xec06, 8: 0x1000,
                             42: 0x9782, 48: 0x4785, 54: 0x60e2, 56: 0x6442,
                             58: 0x64a2, 60: 0x6105, 62: 0x8082}.items():
            self.word(address + offset, word, size=2)
        self.named(self.rv_pair(address + 10, 9), 'completed.0')
        self.word(address + 18, 0x0004c783)  # lbu a5,0(s1)
        self.rv_cbranch(address + 22, 15, address + 54, nonzero=True)
        self.got(self.rv_pair(address + 24, 15, 3), '__cxa_finalize')
        self.rv_cbranch(address + 32, 15, address + 44)
        self.named(self.rv_pair(address + 34, 10, 3), '__dso_handle')
        self.rv_jal(address + 44, self.address('deregister_tm_clones'))
        self.word(address + 50, 0x00f48023)  # sb a5,0(s1), the same completed.0.


def validate_x64_init_fini(init, fini, relocations, dynsym, path):
    """Admit only the canonical CRT bodies, optionally preceded by one ENDBR64."""
    endbr64 = bytes.fromhex('f30f1efa')
    if init:
        data = init.data()
        offset = 4 if data.startswith(endbr64) else 0
        body = data[offset:]
        prefix, suffix = bytes.fromhex('4883ec08488b05'), bytes.fromhex('4885c07402ffd04883c408c3')
        if not (len(body) == 23 and body[:7] == prefix and body[11:] == suffix):
            reject('CUSTOM_DT_INIT', path, 'not the supported x64 glibc gmon-only CRT sequence')
        got = init['sh_addr'] + offset + 11 + struct.unpack('<i', body[7:11])[0]
        relocation = relocations.get(got)
        if not relocation or dynsym.get_symbol(relocation['r_info_sym']).name != '__gmon_start__':
            reject('CUSTOM_DT_INIT', path, 'init call is not the weak __gmon_start__ hook')
    if fini:
        data = fini.data()
        body = data[4:] if data.startswith(endbr64) else data
        if body != bytes.fromhex('4883ec084883c408c3'):
            reject('CUSTOM_DT_FINI', path, 'not the supported empty x64 glibc CRT sequence')

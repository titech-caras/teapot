"""Opt-in value translation: keep narrow data native, translate the dispatch value.

ARMore motivates translating original code locations; SAFER motivates retaining
original data. This compiler-code prototype uses function-local register facts,
not whole-program pointer provenance. Return-address arithmetic and pointer
construction hidden through memory/callees are outside its supported scope.
"""
from collections import defaultdict, deque
from dataclasses import dataclass

import gtirb
from capstone import CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_functions import Function
from gtirb_rewriting import Pass, Patch, RewritingContext, patch_constraints
from gtirb_rewriting._modify import make_modify_cache, split_block

from teapot.arch.aarch64.operands import aarch64_register_number
from teapot.utils.misc import symbol_address


@dataclass
class Dispatch:
    block: object
    load: object
    add: object
    branch: object
    base: int
    value: int
    result: int
    signed: bool
    width: int


def _regs(inst, write=False):
    return {n for r in inst.regs_access()[int(write)]
            if (n := aarch64_register_number(inst.reg_name(r))) is not None and n < 31}


def _word(inst):
    return int.from_bytes(inst.bytes, 'little')


def _expr(block, inst):
    return block.byte_interval.symbolic_expressions.get(block.offset + inst.address - block.address)


def _address(expr):
    if isinstance(expr, gtirb.SymAddrConst):
        at = symbol_address(expr.symbol)
        return at + expr.offset if at is not None else None


def _fail(inst, reason):
    raise ValueError(f'A64_VALUE_TRANSLATION: {inst.address:#x}: {reason}')


class AArch64ValueTranslationPass(Pass):
    """Stage (a): byte lists and normal execution; halfwords follow separately."""

    def __init__(self):
        self.records = []
        self.targets = set()

    @staticmethod
    def _definition(body, stop, reg):
        for n in range(stop - 1, -1, -1):
            if body[n].group(CS_GRP_CALL):
                return None
            if reg in _regs(body[n], True):
                return n

    def _base(self, block, body, stop, reg, code):
        n = self._definition(body, stop, reg)
        if n is None:
            return None
        inst, word = body[n], _word(body[n])
        if word & 0xffe0ffe0 == 0xaa0003e0:  # MOV Xd,Xm
            return self._base(block, body, n, (word >> 16) & 31, code)
        at = _address(_expr(block, inst))
        if inst.mnemonic == 'adr' and at in code and inst.operands[-1].imm == at:
            return at
        if inst.mnemonic == 'add' and word & 0xffc00000 == 0x91000000 and at in code:
            parent = self._definition(body, n, (word >> 5) & 31)
            if (parent is not None and body[parent].mnemonic == 'adrp' and
                    body[parent].operands[-1].imm + ((word >> 10) & 4095) == at):
                return at

    def _recognize(self, block, body, code):
        found, legacy = [], set()
        for k, branch in enumerate(body):
            if branch.mnemonic != 'br':
                continue
            result = (_word(branch) >> 5) & 31
            ai = self._definition(body, k, result)
            if ai is None or body[ai].mnemonic != 'add':
                continue
            add, aw = body[ai], _word(body[ai])
            value, base_reg = (aw >> 16) & 31, (aw >> 5) & 31
            li = self._definition(body, ai, value)
            base = self._base(block, body, ai, base_reg, code)
            if li is None or base is None:
                continue
            load = body[li]
            # Existing 32-bit dispatch recovery remains outside this option.
            if load.mnemonic == 'ldrsw' and aw & 0xffe0fc00 == 0x8b000000:
                legacy.add(branch.address)
                continue
            if load.mnemonic not in ('ldrb', 'ldrh') or load.writeback:
                continue
            width = 1 if load.mnemonic == 'ldrb' else 2
            shifted = aw & 0xffe0fc00 == 0x8b000800
            ext = (aw >> 13) & 7
            extended = aw & 0xffe01c00 == 0x8b200800 and ext in ((0, 4) if width == 1 else (1, 5))
            if not (shifted or extended) or result == 31 or value in (31, base_reg):
                continue
            if any(i.group(CS_GRP_CALL) or i.group(CS_GRP_JUMP) or i.group(CS_GRP_RET)
                   for i in body[li + 1:k]):
                continue
            if any(_expr(block, i) is not None for i in (load, add, branch)):
                _fail(branch, 'relocation on the dispatch computation')
            if width != 1:
                _fail(branch, 'halfword value translation is pending stage (b)')
            found.append(Dispatch(block, load, add, branch, base, value, result,
                                  extended and bool(ext & 4), width))
        return found, legacy

    def _local_checks(self, module, instructions, dispatches, legacy):
        """Only the requested local checks; eight-byte loads reset to pointer."""
        entries = {b.address for group in module.aux_data['functionEntries'].data.values() for b in group}
        bases = {}
        for pc, (block, inst) in instructions.items():
            at = _address(_expr(block, inst))
            if inst.mnemonic in ('adr', 'adrp', 'add') and at in instructions and at not in entries:
                if inst.mnemonic != 'add' or _word(inst) & 0xffc00000 == 0x91000000:
                    bases[pc] = at
        bits = {pc: 8 << n for n, pc in enumerate(sorted(bases))}
        dispatch = {d.branch.address: d for d in dispatches}
        allowed = {d.add.address for d in dispatches}
        for pc in legacy:
            block, branch = instructions[pc]
            body = [i for b, i in instructions.values() if b is block]
            n = self._definition(body, len(body) - 1, (_word(branch) >> 5) & 31)
            if n is not None:
                allowed.add(body[n].address)
        consumed = set()
        groups = list(module.aux_data['functionBlocks'].data.values())
        owned = set().union(*groups) if groups else set()
        groups += [{b} for b in module.code_blocks if b not in owned]
        # 1=loaded/received pointer, 2=scalar, 4=arithmetic, >=8=local code-base origins.
        for members in groups:
            pcs = {p for p, (b, _) in instructions.items() if b in members}
            pending, states = deque(sorted(pcs)), {p: (1,) * 31 for p in pcs}
            while pending:
                pc = pending.popleft()
                block, inst = instructions[pc]
                before = states[pc]
                reads, writes, word = _regs(inst), _regs(inst, True), _word(inst)
                if inst.group(CS_GRP_CALL):
                    reads.update(range(9))
                if inst.group(CS_GRP_RET):
                    reads.update((0, 1))
                moved = word & 0xffe0ffe0 == 0xaa0003e0
                low = inst.mnemonic == 'add' and word & 0xffc00000 == 0x91000000 and pc in bases
                reaching = 0
                for reg in reads:
                    reaching |= before[reg] & ~7
                if reaching and not (moved or low or pc in allowed):
                    _fail(inst, 'non-function code base has a use outside recognized dispatches')
                if pc in allowed:
                    consumed.update(origin for origin, bit in bits.items() if reaching & bit)
                if inst.mnemonic == 'br' and pc not in dispatch and pc not in legacy:
                    tag = before[(word >> 5) & 31]
                    if tag & ~1:
                        _fail(inst, 'unrecognized arithmetic or scalar source for BR')
                after = list(before)
                if inst.group(CS_GRP_CALL):
                    after[:19] = [1] * 19
                else:
                    pointer_load = inst.mnemonic in ('ldr', 'ldur', 'ldp')
                    for reg in writes:
                        names = {inst.reg_name(r) for r in inst.regs_access()[1]
                                 if aarch64_register_number(inst.reg_name(r)) == reg}
                        if pc in bits:
                            tag = bits[pc] | (reaching if low else 0)
                        elif moved:
                            tag = before[(word >> 16) & 31]
                        elif pointer_load and f'x{reg}' in names:
                            tag = 4 if inst.writeback and reg in reads else 1
                        elif inst.mnemonic in ('adr', 'adrp'):
                            tag = 1 if _address(_expr(block, inst)) in entries else 2
                        elif inst.mnemonic == 'add' and word & 0xffc00000 == 0x91000000 and _address(_expr(block, inst)) in entries:
                            tag = 1
                        elif low:
                            tag = bits[pc]
                        else:
                            tag = 2 if inst.mnemonic.startswith('ld') else 4
                        after[reg] = tag
                successors = [pc + 4]
                if inst.mnemonic == 'b':
                    successors = [inst.operands[-1].imm]
                elif inst.mnemonic.startswith('b.') or inst.mnemonic in ('cbz', 'cbnz', 'tbz', 'tbnz'):
                    successors.append(inst.operands[-1].imm)
                elif inst.mnemonic == 'br':
                    d = dispatch.get(pc)
                    successors = ([d.base + 4 * (v - 256 if d.signed and v >= 128 else v)
                                   for v in range(256)] if d else [])
                elif inst.group(CS_GRP_RET):
                    successors = []
                for target in successors:
                    if target not in pcs:
                        continue
                    joined = tuple(a | b for a, b in zip(states[target], after))
                    if joined != states[target]:
                        states[target] = joined
                        pending.append(target)
        unused = set(bases) - consumed
        if unused:
            _fail(instructions[min(unused)][1], 'non-function code base is not consumed by a recognized dispatch')

    @staticmethod
    def _label(module, name, block):
        if next(module.symbols_named(name), None) is not None:
            raise ValueError('reserved value-translation label already exists: ' + name)
        return gtirb.Symbol(name, payload=block, module=module)

    def _objects(self, module, dispatch, targets, address):
        section = gtirb.Section(name=f'.teapot.values.{dispatch.branch.address:x}', module=module,
            flags={gtirb.Section.Flag.Loaded, gtirb.Section.Flag.Initialized, gtirb.Section.Flag.Readable})
        data = gtirb.ByteInterval(section=section, address=address, contents=bytes(1024))
        owner = gtirb.DataBlock(byte_interval=data, size=1024)
        table = self._label(module, f'.L__teapot_values_{dispatch.branch.address:x}', owner)
        message = f'Teapot: unsupported narrow dispatch {dispatch.branch.address:#x}\n'.encode()
        stop_section = gtirb.Section(name=f'.text.teapot.value.stop.{dispatch.branch.address:x}', module=module,
            flags={gtirb.Section.Flag.Loaded, gtirb.Section.Flag.Initialized,
                   gtirb.Section.Flag.Readable, gtirb.Section.Flag.Executable})
        words = [0xd2800040, 0x10000001, 0xd2800002 | len(message) << 5, 0xd2800808,
                 0xd4000001, 0xd2800fa0, 0xd2800bc8, 0xd4000001, 0xd4200000]
        code = gtirb.ByteInterval(section=stop_section, address=address + 1024,
            contents=b''.join(w.to_bytes(4, 'little') for w in words) + message)
        stop = self._label(module, f'.L__teapot_value_stop_{dispatch.branch.address:x}',
                           gtirb.CodeBlock(byte_interval=code, size=36))
        msg = self._label(module, f'.L__teapot_value_message_{dispatch.branch.address:x}',
                          gtirb.DataBlock(byte_interval=code, offset=36, size=len(message)))
        code.symbolic_expressions[4] = gtirb.SymAddrConst(0, msg)
        sizes = module.aux_data['symbolicExpressionSizes'].data
        sizes[gtirb.Offset(code, 4)] = 4
        for v in range(256):
            target = targets.get(dispatch.base + 4 * (v - 256 if dispatch.signed and v >= 128 else v), stop)
            data.symbolic_expressions[4 * v] = gtirb.SymAddrAddr(1, 0, target, table)
            sizes[gtirb.Offset(data, 4 * v)] = 4
        module.aux_data['alignment'].data[owner] = 4
        self.records.append(dict(dispatch=hex(dispatch.branch.address), base=hex(dispatch.base),
                                 width=1, signed=dispatch.signed, entries=256, list_bytes=1024,
                                 stop_values=sum(e.symbol1 is stop for e in data.symbolic_expressions.values())))
        return table

    def end_module(self, module, functions):
        if module.isa != gtirb.Module.ISA.ARM64:
            return
        module.aux_data.setdefault('alignment', gtirb.AuxData({}, 'mapping<UUID,uint64_t>'))
        module.aux_data.setdefault('symbolicExpressionSizes', gtirb.AuxData({}, 'mapping<Offset,uint64_t>'))
        decoder = GtirbInstructionDecoder(module.isa)
        instructions, bodies = {}, {}
        for block in sorted(module.code_blocks, key=lambda b: b.address or 0):
            if not block.size:
                continue
            body = bodies[block] = tuple(decoder.get_instructions(block))
            if sum(i.size for i in body) != block.size:
                raise ValueError(f'A64_VALUE_TRANSLATION: undecoded code at {block.address:#x}')
            for inst in body:
                if inst.address in instructions:
                    _fail(inst, 'overlapping instruction owners')
                instructions[inst.address] = block, inst
        plans, legacy = [], set()
        for block, body in bodies.items():
            found, other = self._recognize(block, body, instructions)
            plans.extend(found)
            legacy.update(other)
        self._local_checks(module, instructions, plans, legacy)
        desired = {p.base + 4 * (v - 256 if p.signed and v >= 128 else v)
                   for p in plans for v in range(256)} & instructions.keys()
        splits = desired | {p.add.address for p in plans}
        with make_modify_cache(module, Function.build_functions(module)) as cache:
            for pc in sorted(splits, reverse=True):
                owners = [b for b in module.code_blocks_on(pc) if b.address <= pc < b.address + b.size]
                if len(owners) != 1 or pc % 4:
                    raise ValueError(f'A64_VALUE_TRANSLATION: ambiguous target {pc:#x}')
                owner, = owners
                if owner.address != pc:
                    split_block(cache, owner, pc - owner.address)
        targets = {pc: self._label(module, f'.L__teapot_value_target_{pc:x}',
                                   next(b for b in module.code_blocks_at(pc) if b.size)) for pc in sorted(desired)}
        self.targets = {s.referent for s in targets.values()}
        # Remove only the lift's interpretation; their original bytes never change.
        sizes = module.aux_data['symbolicExpressionSizes'].data
        for interval in module.byte_intervals:
            for pos, expression in list(interval.symbolic_expressions.items()):
                key = gtirb.Offset(interval, pos)
                if isinstance(expression, gtirb.SymAddrAddr) and expression.scale == 4 and sizes.get(key) in (1, 2):
                    del interval.symbolic_expressions[pos]
                    del sizes[key]
        address = (max(b.address + b.size for b in module.byte_intervals if b.address is not None) + 4095) & -4096
        context = RewritingContext(module, Function.build_functions(module))
        for plan in sorted(plans, key=lambda p: p.branch.address):
            table = self._objects(module, plan, targets, address)
            address += 4096
            def make_patch(p, name):
                @patch_constraints(scratch_registers=2,
                    reads_registers={f'x{p.value}', f'x{p.result}', f'x{(_word(p.add) >> 5) & 31}'})
                def patch(ctx):
                    ptr, index = ctx.scratch_registers
                    return (f'and {index}, x{p.value}, #255\n'
                            f'adrp {ptr}, {name}\nadd {ptr}, {ptr}, :lo12:{name}\n'
                            f'ldrsw x{p.result}, [{ptr}, {index}, lsl #2]\n'
                            f'add x{p.result}, {ptr}, x{p.result}')
                return Patch.from_function(patch)
            context.replace_at(next(b for b in module.code_blocks_at(plan.add.address) if b.size),
                               0, 4, make_patch(plan, table.name))
        context.apply()
        print(f'[teapot] value translation: {len(plans)} byte dispatches, {1024 * len(plans)} list bytes', flush=True)

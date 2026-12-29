"""Value translation: recognition, target choice, lists, stops, liveness and refusals."""
import unittest

import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_functions import Function
from gtirb_rewriting import RewritingContext
from gtirb_rewriting.abi import _ABIS
from teapot.arch import AArch64Architecture
from teapot.arch.aarch64.operands import aarch64_register_number
from teapot.arch.aarch64.value_translation import ValueLookupPass, ValueTranslation
from teapot.liveness import LiveRegisterManager
from test_live_register_preservation import make_module

BR_X9 = 0xd61f0120


def code(words):
    _, module, block, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64,
                                         b''.join(w.to_bytes(4, 'little') for w in words))
    return module, block


def byte_switch():
    """ADRP X12; ADD X10 (the table, 0x2000); NOP | CMP; B.HI | LDRB W9, [X10, W8, UXTW]; ADR X11 (the first case);
    ADD X9, X11, W9, SXTB #2; BR X9 | two cases, which go back to the CMP. The lift has the second entry only."""
    module, setup = code([0xb000000c, 0x9100018a, 0xd503201f, 0x7100051f, 0x540000c8,
                          0x38684949, 0x1000006b, 0x8b298969, 0xd61f0120, 0x17fffffa, 0x17fffff9])
    setup.size, interval = 12, setup.byte_interval
    guard = gtirb.CodeBlock(offset=12, size=8, byte_interval=interval)
    dispatch = gtirb.CodeBlock(offset=20, size=16, byte_interval=interval)
    cases = [gtirb.CodeBlock(offset=36 + i * 4, size=4, byte_interval=interval) for i in range(2)]
    targets = [gtirb.Symbol(f'case{i}', payload=b, module=module) for i, b in enumerate(cases)]
    functions = module.aux_data['functionBlocks'].data
    functions[next(iter(functions))] = {setup, guard, dispatch, *cases}
    kinds = gtirb.Edge.Type
    for source, target, *label in ((setup, guard, kinds.Fallthrough), (guard, dispatch, kinds.Fallthrough, True),
                                   (guard, cases[1], kinds.Branch, True),
                                   *((dispatch, case, kinds.Branch, False, False) for case in cases),
                                   *((case, guard, kinds.Branch) for case in cases)):
        module.ir.cfg.add(gtirb.Edge(source, target, gtirb.Edge.Label(*label)))
    data = gtirb.ByteInterval(address=0x2000, contents=b'\0\1end', section=gtirb.Section(name='.rodata', module=module))
    blocks = [gtirb.DataBlock(offset=at, size=size, byte_interval=data) for at, size in ((0, 1), (1, 1), (2, 3))]
    table = gtirb.Symbol('table', payload=blocks[0], module=module)
    interval.symbolic_expressions.update({
        0: gtirb.SymAddrConst(0, table), 4: gtirb.SymAddrConst(0, table, {gtirb.SymbolicExpression.Attribute.LO12}),
        24: gtirb.SymAddrConst(0, targets[0])})
    data.symbolic_expressions[1] = gtirb.SymAddrAddr(4, 0, targets[1], targets[0])
    module.aux_data['symbolicExpressionSizes'] = gtirb.AuxData({gtirb.Offset(data, 1): 1}, 'mapping<Offset,uint64_t>')
    return module, dispatch, data


def lists(plan, module):
    plan.emit(module)
    section = next(s for s in module.sections if s.name == '.teapot_value_lists')
    return [[expr.symbol1.name for _, expr in sorted(bi.symbolic_expressions.items())] for bi in section.byte_intervals]


class ValueTranslationTests(unittest.TestCase):
    def fixture(self, *, signed=True, half=False):
        module, block, data = byte_switch()
        if not signed:
            block.byte_interval.contents[28:32] = (0x8b090969).to_bytes(4, 'little')
        if half:
            block.byte_interval.contents[20:24] = (0x78685949).to_bytes(4, 'little')
            block.byte_interval.contents[28:32] = (0x8b29a969).to_bytes(4, 'little')
            data.contents[:4] = bytes((0, 0, 1, 0))
            data.symbolic_expressions.clear()
        return module, block, data

    def test_table_and_code_keep_their_bytes(self):
        for signed in (False, True):
            with self.subTest(signed=signed):
                module, block, data = self.fixture(signed=signed)
                before = bytes(data.contents), bytes(block.byte_interval.contents)
                plan = ValueTranslation()
                plan.plan(module)
                self.assertEqual((bytes(data.contents), bytes(block.byte_interval.contents)), before)
                self.assertFalse(data.symbolic_expressions)
                dispatch, = plan.dispatches
                self.assertEqual((dispatch.signed, dispatch.width, dispatch.count), (signed, 1, 256))

    def test_an_entry_that_no_known_dispatch_reads_is_refused(self):
        # Other code reads it (say a BLR). Its byte would keep the old distance, and that code jump to an old address.
        for base, labelled, accepted in (('case1', False, False),  # no dispatch counts from here
                                         ('case0', True, False),  # a second table with the base of a known one
                                         ('case0', False, True)):  # one more entry of the known table
            with self.subTest(base=base, labelled=labelled):
                module, _, data = self.fixture()
                symbol = next(module.symbols_named(base))
                data.symbolic_expressions[2] = gtirb.SymAddrAddr(4, 0, symbol, symbol)
                module.aux_data['symbolicExpressionSizes'].data[gtirb.Offset(data, 2)] = 1
                if labelled:
                    gtirb.Symbol('other', payload=next(b for b in data.blocks if b.offset == 2), module=module)
                if accepted:
                    ValueTranslation().plan(module)
                    self.assertFalse(data.symbolic_expressions)
                else:
                    with self.assertRaisesRegex(ValueError, '0x2002: no known dispatch reads this jump-table entry'):
                        ValueTranslation().plan(module)

    def test_gcc_32_bit_table_stays_if_the_lift_has_its_targets(self):
        for resolved in (True, False):
            with self.subTest(resolved=resolved):
                module, block, data = self.fixture()
                block.byte_interval.contents[20:24] = (0xb8685949).to_bytes(4, 'little')  # LDR W9, [X10, W8, UXTW #2]
                block.byte_interval.contents[28:32] = (0x8b29c969).to_bytes(4, 'little')  # ADD X9, X11, W9, SXTW #2
                for position in list(data.symbolic_expressions):
                    del data.symbolic_expressions[position]
                if not resolved:
                    for edge in list(block.outgoing_edges):
                        module.ir.cfg.discard(edge)
                plan = ValueTranslation()
                if resolved:
                    plan.plan(module)
                    self.assertEqual(plan.dispatches, [])
                else:
                    with self.assertRaisesRegex(ValueError, 'BR target computed at .* is no known dispatch'):
                        plan.plan(module)

    def test_list_names_original_addresses_and_one_stop(self):
        module, _, _ = self.fixture()
        plan = ValueTranslation()
        plan.plan(module)
        dispatch, = plan.dispatches
        entries, = lists(plan, module)
        for value, name in enumerate(entries):
            at = dispatch.targets.get(value)
            if at is None:
                self.assertEqual(name, f'.L__teapot_value_stop_{dispatch.address:x}')
            else:
                self.assertEqual(at, dispatch.base + 4 * (value - 256 if value > 127 else value))
                self.assertEqual(next(module.symbols_named(name)).referent.address, at)
        self.assertTrue(set(dispatch.targets) < set(range(256)))

    def test_every_target_gets_an_edge_and_the_masks_go_if_it_reads_more(self):
        for at_targets, kept in ((1 << 9, True), (3 << 9, False)):
            with self.subTest(at_targets=at_targets):
                module, block, _ = self.fixture()
                module.ir.cfg.discard(next(e for e in block.outgoing_edges if e.target.address == 0x1028))
                masks = {gtirb.Offset(b, at): 1 << 9 if b is block else at_targets
                         for b in module.code_blocks for at in range(0, b.size, 4)}
                module.aux_data['liveRegisterSets'] = gtirb.AuxData(masks, 'mapping<Offset,uint64_t>')
                plan = ValueTranslation()
                plan.plan(module)
                dispatch, = plan.dispatches
                reached = {e.target.address for e in dispatch.block.outgoing_edges if not e.label.direct}
                self.assertLessEqual(set(dispatch.targets.values()), reached)
                self.assertEqual(bool(module.aux_data['liveRegisterSets'].data), kept)

    def test_halfword_list_covers_the_known_range_only(self):
        module, _, _ = self.fixture(half=True)
        plan = ValueTranslation()
        plan.plan(module)
        dispatch, = plan.dispatches
        entries, = lists(plan, module)
        near = [(at - dispatch.base) // 4 for at in dispatch.targets.values()]
        self.assertEqual((dispatch.low, dispatch.count), (min(near), max(near) - min(near) + 1))
        self.assertEqual(len(entries), dispatch.count + 1)
        self.assertIn('stop', entries[-1])

    def test_refusals_name_the_site(self):
        for words, message in (
                ([0x91001009, BR_X9], '0x1004: BR target computed at 0x1000'),  # ADD X9, X0, #4
                ([0xd2800009, BR_X9], '0x1004: BR target computed at 0x1000'),  # MOV X9, #0
                ([0x91001008, 0x9a881009, BR_X9], '0x1008: BR target computed at 0x1000')):  # CSEL X9, X0, X8, NE
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                ValueTranslation().plan(code(words)[0])

    def test_received_and_loaded_pointers_are_accepted(self):
        for words in ([0xd61f0000], [0xf9400009, BR_X9], [0xaa0003e9, BR_X9], [0x9a811009, BR_X9]):
            with self.subTest(words=words):
                module, block = code(words)
                plan = ValueTranslation()
                plan.plan(module)
                self.assertEqual(plan.dispatches, [])

    def test_table_address_from_the_stack_and_across_a_call(self):
        # Behind the ADD that forms the address in X10, and in front of the LDRB that uses it.
        for spill, reload, message in (
                (0xf90013ea, 0xf94013ea, None),  # STR X10, [SP, #32]; LDR X10, [SP, #32]
                (0xf81e83aa, 0xf85e83aa, None),  # STUR and LDUR at [X29, #-24]
                (0xa9012be9, 0xf9400fea, None),  # STP X9, X10, [SP, #16]; LDR X10, [SP, #24]
                (0xf90013ea, 0xf94017ea, 'the start of its table is not known'),  # another slot
                (0xf90013e0, 0xf94013ea, 'the start of its table is not known'),  # the slot holds an argument
                (0x94000000, 0xd503201f, None)):  # BL; only GCC, which knows the callee, keeps X10 across it
            with self.subTest(spill=hex(spill), reload=hex(reload)):
                module, block, _ = self.fixture()
                block.byte_interval.contents[8:12] = spill.to_bytes(4, 'little')
                block.byte_interval.contents[12:16] = reload.to_bytes(4, 'little')
                plan = ValueTranslation()
                if message:
                    with self.assertRaisesRegex(ValueError, message):
                        plan.plan(module)
                else:
                    plan.plan(module)
                    self.assertEqual(plan.debug_starts, {plan.dispatches[0].add: {0x2000}})

    def test_dead_code_after_a_call_keeps_the_registers_of_the_caller(self):
        # ADD X19, X0, #4; BL (never returns, so the lift has no fallthrough edge); BR X19
        module, block = code([0x91001013, 0x94000000, 0xd61f0260])
        block.size = 8
        rest = gtirb.CodeBlock(offset=block.offset + 8, size=4, byte_interval=block.byte_interval)
        next(g for g in module.aux_data['functionBlocks'].data.values() if block in g).add(rest)
        with self.assertRaisesRegex(ValueError, '0x1008: BR target computed at 0x1000'):
            ValueTranslation().plan(module)

    def test_a_pointer_changed_and_spilled_is_a_known_limit(self):
        # ADD X9, X0, #4; STR X9, [SP, #16]; LDR X9, [SP, #16]; BR X9
        ValueTranslation().plan(code([0x91001009, 0xf9000be9, 0xf9400be9, BR_X9])[0])

    def test_the_target_survives_until_the_branch(self):
        # Clang: ADR X16; LDRB W17; ADD X16, X16, X17, LSL #2; BR X16. With the rewriter's own spills, X16 and X17
        # came back after the lookup, and the branch went to the base whatever the value was.
        for half in (False, True):
            for value, result in ((17, 16), (16, 17), (16, 16), (17, 17), (9, 16), (9, 17)):
                for live_set in ('few', 'all but the flags', 'all'):
                    with self.subTest(half=half, value=value, result=result, live=live_set):
                        module, block, _ = self.fixture(signed=False, half=half)
                        base = 11 if value == result else result
                        words = [(0x78685940 if half else 0x38684940) | value, 0x10000060 | base,
                                 (0x8b20a800 if half else 0x8b000800) | value << 16 | base << 5 | result,
                                 0xd61f0000 | result << 5]
                        block.byte_interval.contents[20:36] = b''.join(w.to_bytes(4, 'little') for w in words)
                        registers = module.aux_data['liveRegisterNames'].data
                        live = [r for r in registers if (r in (f'x{base}', f'x{value}', 'x10', 'x8') if live_set == 'few'
                                                         else live_set == 'all' or r != 'nzcv')]
                        mask = sum(1 << registers.index(r) for r in live)
                        module.aux_data['liveRegisterSets'].data.update(
                            {gtirb.Offset(b, at): mask for b in module.code_blocks for at in range(0, b.size, 4)})
                        plan = ValueTranslation()
                        plan.plan(module)
                        plan.emit(module)
                        functions = Function.build_functions(module)
                        abi = AArch64Architecture().register_abi(_ABIS)
                        context = RewritingContext(module, functions)
                        ValueLookupPass(plan.dispatches, lambda b: b, LiveRegisterManager(module, abi)).begin_module(
                            module, functions, context)
                        context.apply()
                        dispatch, = plan.dispatches
                        code = [i for b in sorted((b for b in module.code_blocks if b.byte_interval is block.byte_interval),
                                                  key=lambda b: b.offset)
                                for i in GtirbInstructionDecoder(module.isa).get_instructions(b)]
                        load = next(n for n, i in enumerate(code) if i.mnemonic == 'ldrsw')
                        branch = next(n for n, i in enumerate(code) if i.mnemonic == 'br')
                        saved, given_back = set(), set()
                        for n, inst in enumerate(code[:branch]):
                            if inst.mnemonic == 'str' and n < load:
                                saved.add(inst.op_str.split(',')[0])
                            written = {aarch64_register_number(inst.reg_name(r)) for r in inst.regs_access()[1]}
                            if n > load + 1:
                                self.assertNotIn(result, written, f'{inst.mnemonic} {inst.op_str}')
                                if inst.mnemonic == 'ldr':
                                    given_back.add(inst.op_str.split(',')[0])
                        target = code[load + 1]
                        self.assertEqual((target.mnemonic, target.op_str.split(', ')[0]), ('add', f'x{result}'))
                        self.assertEqual(saved, given_back)
                        self.assertEqual(bool(saved), live_set != 'few')
                        self.assertEqual([i.mnemonic for i in code[:branch]].count('msr'), half and live_set == 'all')


if __name__ == '__main__':
    unittest.main()

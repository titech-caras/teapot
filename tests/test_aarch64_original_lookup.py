"""Original ELF values and control flow required by the opt-in narrow-table proof."""
import unittest

import gtirb

from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
from test_live_register_preservation import make_module


RET = 0xd65f03c0
NOP = 0xd503201f
CMP_W8 = 0x7100051f  # CMP W8,#1
DISPATCH = ['load', 'origin', 0x8b09096b, 0xd61f0160]
EDGE = gtirb.Edge.Type


def switch(layout, *, register=20, omitted=(), additional=(), label=None, entry=None, bad_low=False,
           public=None):
    """Build actual linked instruction words and an independently editable lift."""
    layout = [*layout, ('case0', [RET]), ('case1', [RET])]
    base = 0x1000
    starts = {}
    pc = base
    for name, body in layout:
        starts[name] = pc
        pc += 4 * len(body)
    starts['callee'] = 0x4000
    ir, module, first, _, _ = make_module(AArch64Architecture(), gtirb.Module.ISA.ARM64, bytes(pc - base))
    text = first.byte_interval
    assert text.address == base
    first.size = len(layout[0][1]) * 4
    blocks = {layout[0][0]: first}
    for name, body in layout[1:]:
        blocks[name] = gtirb.CodeBlock(byte_interval=text, offset=starts[name]-base, size=len(body)*4)
    owner, = module.aux_data['functionBlocks'].data
    module.aux_data['functionBlocks'].data[owner] = set(blocks.values())
    if entry:
        module.aux_data['functionEntries'].data[owner].add(blocks[entry])
    external = gtirb.ByteInterval(section=text.section, address=starts['callee'], contents=RET.to_bytes(4,'little'))
    blocks['callee'] = gtirb.CodeBlock(byte_interval=external, size=4)
    if label:
        gtirb.Symbol('alternate_entry', payload=blocks[label], module=module)
    if public:
        alias = gtirb.Symbol('exported_entry', payload=blocks[public], module=module)
        module.aux_data['elfSymbolInfo'] = gtirb.AuxData(
            {alias: (0,'FUNC','GLOBAL','DEFAULT',1)}, 'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
    data = gtirb.ByteInterval(section=gtirb.Section(module=module, name='.rodata'), address=0x2000,
                              contents=bytes([0, 1]))
    table = gtirb.Symbol('fields', payload=gtirb.DataBlock(byte_interval=data, size=2), module=module)
    cases = [gtirb.Symbol(name, payload=blocks[name], module=module) for name in ('case0', 'case1')]
    for i, case in enumerate(cases):
        data.symbolic_expressions[i] = gtirb.SymAddrAddr(4, 0, case, cases[0])
    module.aux_data['symbolicExpressionSizes'] = gtirb.AuxData(
        {gtirb.Offset(data, i): 1 for i in range(2)}, 'mapping<Offset,uint64_t>')

    def edge(a, b, kind, conditional=False, direct=True):
        if (a, b) not in omitted:
            ir.cfg.add(gtirb.Edge(blocks[a], blocks[b], gtirb.Edge.Label(kind, conditional, direct)))

    for n, (name, body) in enumerate(layout):
        for i, op in enumerate(body):
            pc = starts[name] + 4*i
            if isinstance(op, tuple):
                mnemonic, target = op
                displacement = (starts[target] - pc) // 4
                if mnemonic in ('b', 'bl'):
                    word = (0x94000000 if mnemonic == 'bl' else 0x14000000) | (displacement & 0x3ffffff)
                    edge(name, target, EDGE.Call if mnemonic == 'bl' else EDGE.Branch)
                else:
                    opcode = {'hi': 0x54000008, 'ls': 0x54000009, 'eq': 0x54000000,
                              'tbnz': 0x37280009, 'cbz': 0x34000000}[mnemonic]
                    word = opcode | ((displacement & (0x3fff if mnemonic == 'tbnz' else 0x7ffff)) << 5)
                    edge(name, target, EDGE.Branch, True)
                if mnemonic != 'b':
                    edge(name, layout[n+1][0], EDGE.Fallthrough, mnemonic != 'bl')
            elif op in ('page', 'low', 'origin'):
                if op == 'origin':
                    word = 0x1000000b | (((starts['case0']-pc)//4 & 0x7ffff) << 5)
                    expression = gtirb.SymAddrConst(0, cases[0])
                elif op == 'page':
                    word = 0xb0000000 | register
                    expression = gtirb.SymAddrConst(0, table)
                else:
                    word = 0x91000000 | (4 << 10 if bad_low else 0) | register << 5 | register
                    expression = gtirb.SymAddrConst(0, table, {gtirb.SymbolicExpression.Attribute.LO12})
                text.symbolic_expressions[pc-base] = expression
            elif op == 'load':
                word = 0x38686809 | register << 5  # LDRB W9,[Xbase,X8]
            else:
                word = op
            text.contents[pc-base:pc-base+4] = word.to_bytes(4, 'little')
        if name == 'dispatch':
            for case in ('case0', 'case1'):
                edge(name, case, EDGE.Branch, direct=False)
        elif not isinstance(body[-1], tuple) and body[-1] != RET and n+1 < len(layout):
            edge(name, layout[n+1][0], EDGE.Fallthrough)
    for a,b in additional:
        edge(a,b,EDGE.Branch)
    (lookup, result), = NarrowTableIslands(()).snapshot(module, WidenAArch64ByteJumpTablesPass())
    if isinstance(result, str):
        return lookup.table, lookup.count, result
    return lookup.table, lookup.count, tuple(b.address for b in result.targets)


class OriginalLookupTests(unittest.TestCase):
    def accepted(self, row):
        table, count, targets = row
        self.assertEqual((table, count), (0x2000, 2))
        self.assertIsInstance(targets, tuple)
        self.assertEqual(targets[1] - targets[0], 4)

    def refused(self, row):
        self.assertEqual(row[2], 'unproved original table address or index bound')

    @staticmethod
    def guarded(guard, setup=(), **options):
        return switch([('guard', ['page', 'low', *guard, ('hi','case1')]),
                       ('dispatch', [*setup, *DISPATCH])], **options)

    def test_same_mask_of_one_original_register(self):
        masks = [0x12003d09, 0x92403d08]  # AND W9,W8,#0xffff; AND X8,X8,#0xffff
        self.accepted(self.guarded([*masks, 0x7100053f]))
        for code in ([masks[0], 0x92401d08], [masks[0], 0x2a0003e8, masks[1]],
                     [masks[0], 0x92083d08]):
            with self.subTest(words=code):
                self.refused(self.guarded([*code, 0x7100053f]))

    def test_zero_extend_the_checked_low_word(self):
        self.accepted(self.guarded([0x7100071f], [0x92407f08]))  # CMP W24; AND X8,X24,#0xffffffff
        self.refused(self.guarded([0x7100071f], [0xaa1803e8]))   # MOV X8,X24 keeps unknown high bits

    def test_unrelated_load_and_wide_index_clobbers(self):
        guard = [0x51000408, CMP_W8]  # SUB W8,W0,#1 clears high X8
        self.accepted(self.guarded(guard, [0xb9400017]))
        for word in (0xb9400008, 0xb8404d17):  # LDR W8,[X0]; LDR W23,[X8,#4]!
            with self.subTest(word=word):
                self.refused(self.guarded(guard, [word]))
        self.refused(self.guarded([CMP_W8], [0xb9400017]))

    def test_comparison_across_taken_and_fallthrough_bit_tests(self):
        for taken in (False, True):
            first = ('prefix', ['page', 'low', 0x51000408, CMP_W8, ('tbnz','guard' if taken else 'case1')])
            layout = [first, *([('outside',[RET])] if taken else []),
                      ('guard',[('hi','case1')]), ('dispatch',DISPATCH)]
            with self.subTest(taken=taken):
                self.accepted(switch(layout))
                self.refused(switch(layout, additional=[('case1','guard')]))
                self.refused(switch(layout, entry='guard'))
        clobber = [('prefix',['page','low',0x51000408,CMP_W8,('tbnz','case1')]),
                   ('guard',[0x3100042c,('hi','case1')]),('dispatch',DISPATCH)]
        self.refused(switch(clobber))

    def test_preceding_byte_definition_and_taken_unsigned_guard(self):
        layout = [('prefix',['page','low',0x39400008,0x7100051f,('eq','case1')]),
                  ('guard',[CMP_W8,('ls','dispatch')]),('outside',[RET]),('dispatch',DISPATCH)]
        self.accepted(switch(layout))
        self.refused(switch(layout, additional=[('case1','dispatch')]))
        self.refused(switch(layout, omitted=[('guard','outside')]))

    @staticmethod
    def pruned(*, call='callee', register=20, other=(), **options):
        return switch([('init',['page','low',('bl',call)]),('continuation',[NOP]),
                       ('guard',[0x2a0003e8,CMP_W8,('hi','case1')]),('dispatch',DISPATCH), *other],
                      register=register, omitted=[('init','continuation')], **options)

    def test_physical_direct_call_continuation_including_recursion(self):
        for callee in ('callee','init'):
            with self.subTest(callee=callee):
                self.accepted(self.pruned(call=callee))

    def test_unproved_continuations_still_refuse(self):
        for change in (dict(register=10), dict(entry='continuation'), dict(label='continuation'),
                       dict(public='guard'), dict(bad_low=True), dict(other=[('another_jump',[0xd61f0040])]),
                       dict(other=[('indirect_call',[0xd63f0040])])):
            with self.subTest(change=change):
                self.refused(self.pruned(**change))

    def test_missing_lifted_direct_edge_carries_conflicting_address(self):
        layout = [('init',['page','low',('cbz','clobber')]),('caller',[('bl','callee')]),
                  ('continuation',[NOP]),('guard',[0x2a0003e8,CMP_W8,('hi','case1')]),
                  ('dispatch',DISPATCH),('clobber',[0xaa1f03f4,('b','continuation')])]
        self.refused(switch(layout, omitted=[('caller','continuation'),('clobber','continuation')]))

    def test_raw_branch_bypassing_guard_invalidates_address_hypothesis(self):
        layout = [('init',['page','low',('cbz','bypass')]),('caller',[('bl','callee')]),('continuation',[NOP]),
                  ('guard',[0x2a0003e8,CMP_W8,('hi','case1')]),('dispatch',DISPATCH),
                  ('bypass',[('b','dispatch')])]
        self.refused(switch(layout, omitted=[('caller','continuation'),('bypass','dispatch')]))

"""Exercise explicit, input-specific narrow switch assumptions."""
import contextlib
import io
import unittest

import gtirb

from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
import test_aarch64_narrow_islands as fixtures


class AssumedIslandsTests(unittest.TestCase):
    def test_listed_extent_and_unlisted_refusal(self):
        _, module, data, cases = fixtures.NarrowIslandTests().fixture()
        text = cases[0].byte_interval
        text.contents[16:20] = (0x540000c1).to_bytes(4, 'little')  # B.NE does not bound the index.
        wide = WidenAArch64ByteJumpTablesPass()
        lookup, refusal = NarrowTableIslands(()).snapshot(module, wide)[0]
        self.assertEqual(refusal, 'unproved original table address or index bound')
        row = dict(table=hex(data.address), width=1, count=2)
        self.assertEqual(NarrowTableIslands((), {'0x1':row}).snapshot(module, wide)[0][1], refusal)
        islands = NarrowTableIslands((), {hex(lookup.load):row})
        with contextlib.redirect_stdout(io.StringIO()) as log:
            _, table = islands.snapshot(module, wide)[0]
        self.assertEqual(table.targets, tuple(cases))
        self.assertEqual(islands.waivers[lookup.load]['waived'], ['index_bound'])
        self.assertIn('WARNING', log.getvalue())
        self.assertIn(hex(lookup.load), log.getvalue())
        with self.assertRaisesRegex(ValueError, 'conflicts with lookup'):
            NarrowTableIslands((), {hex(lookup.load):dict(row,table='0x1234')}).snapshot(module, wide)

    def test_only_named_interior_target_is_split(self):
        ir, module, data, cases = fixtures.NarrowIslandTests().fixture()
        owner = cases[1]
        interval = owner.byte_interval
        # Move the second case's branch one instruction later, after a NOP.
        begin = owner.offset
        interval.contents[begin:begin+4] = (0xd503201f).to_bytes(4, 'little')
        interval.contents += (0x17fffff8).to_bytes(4, 'little')
        owner.size += 4
        interval.size = len(interval.contents)
        data.contents[0] = 2
        target = owner.address + 4
        wide = WidenAArch64ByteJumpTablesPass()
        lookup, refusal = NarrowTableIslands(()).snapshot(module, wide)[0]
        self.assertIn(hex(target), refusal)
        row = dict(table=hex(data.address), count=2, width=1)
        with self.assertRaisesRegex(ValueError, 'original block start'):
            NarrowTableIslands((), {hex(lookup.load):row}).snapshot(module, wide)
        islands = NarrowTableIslands((), {hex(lookup.load):dict(row, split=hex(target))})
        _, table = islands.snapshot(module, wide)[0]
        self.assertEqual([b.address for b in table.targets], [target, owner.address])
        self.assertTrue(any(e.target is table.targets[0] and e.label.type==gtirb.Edge.Type.Fallthrough
                            for e in owner.outgoing_edges))
        self.assertEqual(islands.waivers[lookup.load]['waived'], ['original_block_start'])
        self.assertEqual(islands.waivers[lookup.load]['split'], hex(target))

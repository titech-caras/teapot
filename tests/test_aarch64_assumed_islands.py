"""Exercise explicit, input-specific narrow switch assumptions."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import gtirb

from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.arch.aarch64.narrow_islands import (NarrowTableIslands, WAIVER_SCHEMA, load_waivers,
                                                unclaimed_fields_for, waiver_entry)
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


class LeaveUnclaimedFieldsTests(unittest.TestCase):
    """Opt-in manifest key leave_unclaimed_fields: listed residual scaled fields keep DDisasm's expression."""

    @staticmethod
    def residual_fixture(offsets=(2,)):
        # DDisasm extends the table's symbolic run past its guarded extent (two entries) over
        # following bytes, as in libpcre2-8 0x10f00 (17 guarded entries, run over 3 padding bytes).
        _, module, data, cases = fixtures.NarrowIslandTests().fixture()
        base = data.symbolic_expressions[1].symbol2
        sizes = module.aux_data['symbolicExpressionSizes'].data
        for offset in offsets:
            data.symbolic_expressions[offset] = gtirb.SymAddrAddr(4, 0, base, base)
            sizes[gtirb.Offset(data, offset)] = 1
        return module, data

    @staticmethod
    def apply(module, islands):
        from unittest.mock import patch
        with patch.object(WidenAArch64ByteJumpTablesPass, '_validate_base_uses',
                          side_effect=ValueError('unproved byte jump-table base exit')), \
                contextlib.redirect_stdout(io.StringIO()) as log:
            WidenAArch64ByteJumpTablesPass(islands=islands).end_module(module, [])
        return log.getvalue()

    def test_default_refuses_residual_field(self):
        module, data = self.residual_fixture()
        with self.assertRaisesRegex(ValueError, f'refused at {data.address + 2:#x}: no proved bounded lookup '
                                                'covers this field$'):
            self.apply(module, NarrowTableIslands(AArch64Architecture.MAGIC_WORDS))

    def test_refusal_lists_every_unlisted_field(self):
        module, data = self.residual_fixture((2, 3))
        a, b = data.address + 2, data.address + 3
        with self.assertRaisesRegex(ValueError, f'refused at {a:#x}: .* \\(2 unclaimed fields: {a:#x}, {b:#x}\\)'):
            self.apply(module, NarrowTableIslands(AArch64Architecture.MAGIC_WORDS))
        module, data = self.residual_fixture((2, 3))
        with self.assertRaisesRegex(ValueError, f'refused at {b:#x}: no proved bounded lookup covers this field$'):
            self.apply(module, NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, {}, {a}))

    def test_listed_field_keeps_lifted_expression(self):
        module, data = self.residual_fixture()
        field = data.address + 2
        kept = data.symbolic_expressions[2]
        islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, {}, {field})
        log = self.apply(module, islands)
        self.assertIs(data.symbolic_expressions[2], kept)
        self.assertEqual(islands.left_unclaimed, [dict(field=hex(field), original_field=hex(field), width=1,
                                                       target=hex(kept.symbol1.referent.address),
                                                       base=hex(kept.symbol2.referent.address))])
        self.assertIn('WARNING left unclaimed AArch64 narrow field as lifted', log)
        # The guarded table itself is still islanded: both of its fields now name island labels.
        for pos in (0, 1):
            self.assertTrue(data.symbolic_expressions[pos].symbol1.name.startswith('.L__teapot_island_body_'))

    def test_stale_listed_field_is_refused(self):
        module, data = self.residual_fixture()
        listed = {data.address + 2, data.address + 4}
        with self.assertRaisesRegex(ValueError, f'not residual scaled fields: {data.address + 4:#x}$'):
            self.apply(module, NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, {}, listed))
        module, data = self.residual_fixture()
        with self.assertRaisesRegex(ValueError, f'not residual scaled fields: {data.address + 1:#x}$'):
            # A claimed table field is not residual either.
            self.apply(module, NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, {}, {data.address + 1,
                                                                                    data.address + 2}))

    def test_moved_field_is_listed_by_its_original_address(self):
        # Widening grows replaced tables and moves the fields after them: the manifest names original addresses.
        from unittest.mock import patch
        from gtirb_rewriting._modify.edit import edit_byte_interval
        module, data = self.residual_fixture()
        original = data.address + 2
        kept = data.symbolic_expressions[2]
        real = WidenAArch64ByteJumpTablesPass._widen

        def grow(self, module, *args, **kwargs):
            result = real(self, module, *args, **kwargs)
            edit_byte_interval(data, 2, 0, bytes(4))    # widening ahead of the field (data is the interval)
            return result
        with patch.object(WidenAArch64ByteJumpTablesPass, '_widen', grow):
            # Listing the address after widening (the version-1 meaning) leaves the field unlisted; the refusal
            # names its original address.
            with self.assertRaisesRegex(ValueError, f'refused at {original:#x}: no proved bounded lookup'):
                self.apply(module, NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, {}, {original + 4}))
            module, data = self.residual_fixture()
            kept = data.symbolic_expressions[2]
            islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, {}, {original})
            self.apply(module, islands)
        self.assertEqual(islands.left_unclaimed, [dict(field=hex(original + 4), original_field=hex(original), width=1,
                                                       target=hex(kept.symbol1.referent.address),
                                                       base=hex(kept.symbol2.referent.address))])

    def test_manifest_key(self):
        self.assertEqual(unclaimed_fields_for(None), frozenset())
        self.assertEqual(unclaimed_fields_for(dict(lookups={})), frozenset())
        self.assertEqual(unclaimed_fields_for(dict(lookups={}, leave_unclaimed_fields=['0x36551', '0x36552'])),
                         frozenset({0x36551, 0x36552}))


class WaiverManifestTests(unittest.TestCase):
    SHA = 'ab' * 32

    def load(self, manifest):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'waivers.json'
            path.write_text(json.dumps(manifest))
            return load_waivers(path)

    def test_entry_is_selected_by_input_sha256(self):
        entry = dict(lookups={'0x10f00': dict(table='0x36540', count=17, width=1)},
                     leave_unclaimed_fields=['0x36551'])
        manifest = self.load(dict(schema=WAIVER_SCHEMA, version=2, components={self.SHA: entry}))
        self.assertEqual(waiver_entry(manifest, self.SHA), entry)
        self.assertIsNone(waiver_entry(manifest, 'cd' * 32))
        self.assertIsNone(waiver_entry(None, self.SHA))

    def test_lift_bound_and_malformed_manifests_are_refused(self):
        lookups = {'0x10f00': dict(table='0x36540', count=17, width=1)}
        for manifest, reason in ((dict(input_sha256=self.SHA, lift_sha256='cd' * 32, lookups=lookups), 'convert it'),
                                 (dict(schema=WAIVER_SCHEMA, version=2, components={'x': dict(lookups=lookups)}),
                                  'not an input sha256'),
                                 (dict(schema=WAIVER_SCHEMA, version=2,
                                       components={self.SHA: dict(lookups={'0x10f00': dict(lookups['0x10f00'], width=4)})}),
                                  'malformed'),
                                 (dict(schema=WAIVER_SCHEMA, version=2, components={self.SHA: dict(lookups=lookups, lift_sha256='x')}),
                                  'unknown keys')):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.load(manifest)

"""Review regressions for consumed metadata and ambiguous narrow extents."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import gtirb
import test_aarch64_narrow_guess as fixtures
from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
from teapot.arch.aarch64.narrow_lookup import original_lookups
from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass as W
from tools.sharedlib import aarch64_waivers as converter


class ReviewGuessTests(unittest.TestCase):
    def fixture(self):
        m, bi = fixtures.NarrowGuessTests().fixture()
        text = next(b for b in m.code_blocks if b.offset == 12).byte_interval
        text.contents[16:20] = (0x540000c1).to_bytes(4, 'little')
        return m, bi

    def run_guess(self, m):
        islands=NarrowTableIslands(fixtures.AArch64Architecture.MAGIC_WORDS, guess=True)
        with contextlib.redirect_stdout(io.StringIO()):
            snapshots=islands.snapshot(m,W())
        return islands,snapshots

    def test_snapshot_does_not_publish_speculative_record(self):
        m,_=self.fixture()
        islands,_=self.run_guess(m)
        self.assertEqual(islands.guessed_lookups,[])

    def test_already_widened_lookup_has_no_record_or_warning(self):
        m,_=self.fixture()
        islands,snapshots=self.run_guess(m)
        lookup,_=snapshots[0]
        bi=lookup.dispatch.byte_interval;pos=lookup.dispatch.offset+lookup.load_offset
        bi.contents[pos:pos+4]=(0xb8600800).to_bytes(4,'little')
        with patch.object(W,'_tables',return_value={}), contextlib.redirect_stdout(io.StringIO()) as log:
            islands.prepare(m,snapshots,W())
        self.assertEqual(islands.guessed_lookups,[])
        self.assertNotIn('WARNING guessed',log.getvalue())

    def test_consumed_lookup_has_one_record_and_warning(self):
        m,_=self.fixture()
        islands,snapshots=self.run_guess(m)
        with contextlib.redirect_stdout(io.StringIO()) as log:
            islands.prepare(m,snapshots,W())
        self.assertEqual(len(islands.guessed_lookups),1)
        self.assertEqual(islands.guessed_lookups[0]['count'],3)
        self.assertEqual(log.getvalue().count('WARNING guessed'),1)

    def test_overlong_guess_refuses_interior_symbol_reference(self):
        for addend in (False,True):
            with self.subTest(addend=addend):
                m,bi=self.fixture()
                if addend:
                    symbol=next(m.symbols_named('loop_table'));offset=2
                else:
                    symbol=gtirb.Symbol('unnamed_datum',payload=next(b for b in bi.blocks if b.offset==2),module=m);offset=0
                ref=gtirb.ByteInterval(address=0x5000,contents=bytes(8),section=bi.section)
                gtirb.DataBlock(size=8,byte_interval=ref)
                ref.symbolic_expressions[0]=gtirb.SymAddrConst(offset,symbol)
                islands,snapshots=self.run_guess(m)
                self.assertIsInstance(snapshots[0][1],str)
                self.assertEqual(islands.guessed_lookups,[])

    def test_short_guess_refuses_sized_symbol_inside_lifted_run(self):
        for raw_prefix in (False,True):
            with self.subTest(raw_prefix=raw_prefix):
                m,bi=self.fixture()
                if raw_prefix:
                    del bi.symbolic_expressions[1]
                symbol=gtirb.Symbol('last_entry',payload=next(b for b in bi.blocks if b.offset==2),module=m)
                m.aux_data['elfSymbolInfo'].data[symbol]=(1,'OBJECT','LOCAL','DEFAULT',1)
                _,snapshots=self.run_guess(m)
                self.assertIsInstance(snapshots[0][1],str)

    def test_short_guess_refuses_another_table_inside_extent(self):
        m,bi=self.fixture()
        lookup=next(original_lookups(m,W()))
        different=next(m.symbols_named('loop_case1'))
        bi.symbolic_expressions[2]=gtirb.SymAddrAddr(4,0,different,different)
        _,snapshots=self.run_guess(m)
        self.assertIsInstance(snapshots[0][1],str)

    def test_trailing_guess_refuses_external_addend_reference(self):
        m,bi=fixtures.NarrowGuessTests().fixture()
        symbol=next(m.symbols_named('loop_table'))
        # Put the reference in code, so the positive section-end boundary stays intact.
        text=next(b for b in m.code_blocks if b.offset==12).byte_interval
        text.symbolic_expressions[8]=gtirb.SymAddrConst(2,symbol)
        islands=NarrowTableIslands(fixtures.AArch64Architecture.MAGIC_WORDS,guess=True)
        with self.assertRaisesRegex(ValueError,'no proved bounded lookup'):
            fixtures.Helpers.apply(m,islands)

    def test_converter_rejects_retired_key_before_opening_input(self):
        for fields in ([],['0x123']):
            with self.subTest(fields=fields),self.assertRaisesRegex(ValueError,'leave_unclaimed_fields.*no longer supported'):
                converter.check_entry('/nonexistent',dict(lookups={},leave_unclaimed_fields=fields))

    def test_converter_map_rejects_retired_key_before_replay(self):
        with tempfile.TemporaryDirectory() as directory:
            spec=Path(directory)/'spec.json'
            spec.write_text(json.dumps(dict(mode='map',v1=dict(lookups={},leave_unclaimed_fields=[]))))
            with self.assertRaisesRegex(ValueError,'leave_unclaimed_fields.*no longer supported'):
                converter.replay(spec)

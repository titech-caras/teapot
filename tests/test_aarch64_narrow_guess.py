"""General residual guesses must be explicit and preserve ambiguity."""
import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
import gtirb
from teapot.arch.aarch64.narrow_islands import NarrowTableIslands, load_waivers, WAIVER_SCHEMA
from teapot.arch.aarch64.architecture import AArch64Architecture
from test_aarch64_assumed_islands import LeaveUnclaimedFieldsTests as Helpers


class NarrowGuessTests(unittest.TestCase):
    def fixture(self):
        m, bi = Helpers.residual_fixture()
        bi.contents = bytearray([0, 1, 0])
        bi.size = 3
        for block in bi.blocks:
            if block.offset == 2:
                block.size = 1
        for sym in list(m.symbols):
            if getattr(sym.referent, 'byte_interval', None) is bi and sym.referent.offset == 2:
                m.symbols.remove(sym)
        # The synthetic section ends exactly after the ambiguous field.
        return m, bi

    def test_explicit_guess_retains_expression(self):
        m, bi = self.fixture()
        original = bi.symbolic_expressions[2]
        islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, guess=True)
        log = Helpers.apply(m, islands)
        self.assertIs(bi.symbolic_expressions[2], original)
        self.assertEqual(len(islands.guessed_fields), 1)
        self.assertIn('ambiguous', islands.guessed_fields[0]['interpretation'])
        self.assertIn('WARNING guessed', log)

    def test_default_and_false_refuse(self):
        for options in ({}, {'guess':False}):
            m, _ = self.fixture()
            with self.assertRaisesRegex(ValueError, 'no proved bounded lookup'):
                Helpers.apply(m, NarrowTableIslands((), **options))

    def test_bad_raw_target_refuses(self):
        m, bi = self.fixture()
        bi.contents[2] = 100
        with self.assertRaisesRegex(ValueError, 'no proved bounded lookup'):
            Helpers.apply(m, NarrowTableIslands((), guess=True))

    def test_interior_symbol_refuses(self):
        m, bi = self.fixture()
        block = next(b for b in bi.blocks if b.offset == 2)
        gtirb.Symbol('interior_object', payload=block, module=m)
        with self.assertRaisesRegex(ValueError, 'no proved bounded lookup'):
            Helpers.apply(m, NarrowTableIslands((), guess=True))

    def test_missing_boundary_refuses(self):
        m, bi = self.fixture()
        bi.contents += bytes(8)
        bi.size += 8
        with self.assertRaisesRegex(ValueError, 'no proved bounded lookup'):
            Helpers.apply(m, NarrowTableIslands((), guess=True))

    def test_foreign_function_target_refuses(self):
        m, bi = self.fixture()
        expr = bi.symbolic_expressions[2]
        members = m.aux_data['functionBlocks'].data
        owner = next(key for key, blocks in members.items() if expr.symbol1.referent in blocks)
        members[owner].remove(expr.symbol1.referent)
        with self.assertRaisesRegex(ValueError, 'refused'):
            Helpers.apply(m, NarrowTableIslands((), guess=True))

    def test_general_count_guess(self):
        from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass as W
        m, bi = self.fixture()
        # Remove the guard proof; all three initialized bytes are valid entries.
        text = next(b for b in m.code_blocks if b.offset == 12).byte_interval
        text.contents[16:20] = (0x540000c1).to_bytes(4, 'little')
        islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, guess=True)
        with contextlib.redirect_stdout(io.StringIO()):
            lookup, table = islands.snapshot(m,W())[0]
        self.assertEqual(lookup.count,3)
        self.assertEqual(len(table.targets),3)
        self.assertEqual(islands.guessed_lookups,[])
        with contextlib.redirect_stdout(io.StringIO()):
            islands.prepare(m,[(lookup,table)],W())
        self.assertEqual(islands.guessed_lookups[0]['count'],3)

    def test_retired_manifest_key_is_hard_error_even_when_empty(self):
        for fields in ([], ['0x123']):
            with tempfile.TemporaryDirectory() as d:
                p = Path(d)/'waiver.json'
                p.write_text(json.dumps(dict(schema=WAIVER_SCHEMA, version=2,
                    components={'ab'*32:dict(lookups={}, leave_unclaimed_fields=fields)})))
                with self.assertRaisesRegex(ValueError, 'no longer supported'):
                    load_waivers(p)

"""The named SPEC spill exception still needs a bounded table and a unique direct initializer."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
import gtirb
from experiments.reusable_libraries import rewrite_components as driver
from teapot.arch.aarch64.architecture import AArch64Architecture
from teapot.arch.aarch64.narrow_islands import NarrowTableIslands
from teapot.arch.aarch64.spec_table_spills import SpecTableSpills, SpillSite
from teapot.passes.preprocessing.widen_aarch64_byte_jump_tables_pass import WidenAArch64ByteJumpTablesPass
import test_aarch64_narrow_islands as fixtures
from test_sharedlib_ambiguity_policy import args as cache_request, item as cache_item
from tools.sharedlib import convert as converter


class SpecTableSpillTests(unittest.TestCase):
    def fixture(self, change=None):
        fixture = fixtures.NarrowIslandTests()
        _, module, data, cases = fixture.fixture(width=2)
        members, = module.aux_data['functionBlocks'].data.values()
        setup, guard, dispatch = sorted(members, key=lambda b: b.address)[:3]
        fixture.insert_words(setup, 0, 0xa9be7bfd, 0x910003fd, 0xd10083ff)  # FP frame, SP = FP-32.
        if change in ('disjoint dynamic SP store', 'ambiguous dynamic SP store'):
            fixture.insert_words(setup, setup.size, 0xcb2163ff)  # SUB sp,sp,x1
        store_pc = setup.address + setup.size
        # STUR x10,[fp,#-24] followed by a forbidden pointer into the frame prefix.
        fixture.insert_words(setup, setup.size, 0xd503201f if change == 'no store' else 0xf81e83aa, 0x910023e3)
        fixture.insert_words(dispatch, 0, 0xf85e83aa)
        if change == 'different store on a case path':
            fixture.insert_words(cases[1], 0, 0xf81e83a0)
        elif change == 'partial overwrite':
            fixture.insert_words(cases[1], 0, 0xb81ec3bf)  # STUR wzr,[fp,#-20]
        elif change == 'ambiguous dynamic SP store':
            fixture.insert_words(cases[1], 0, 0xf90007ff)  # STR xzr,[sp,#8]
        elif change == 'disjoint dynamic SP store':
            fixture.insert_words(cases[1], 0, 0xf90003ff)  # STR xzr,[sp]
        elif change == 'unknown source':
            del setup.byte_interval.symbolic_expressions[setup.offset + 16]  # The ADD's original relocation.
        elif change == 'missing bound':
            guard.byte_interval.contents[guard.offset:guard.offset+4] = (0xd503201f).to_bytes(4,'little')
        return module, SpillSite(dispatch.address + 4, store_pc, data.address)

    def test_default_off_and_unlisted_lookup(self):
        for listed in (False, True):
            with self.subTest(listed=listed), TemporaryDirectory() as temp:
                module, site = self.fixture()
                receipt = Path(temp) / 'assumptions.json'
                other = SpillSite(site.lookup + 4, site.store, site.table)
                approval = SpecTableSpills('test-elf', 'test-lift', (other,), receipt) if listed else None
                islands = NarrowTableIslands((), spec_spills=approval) if listed else NarrowTableIslands(())
                out = StringIO()
                with redirect_stdout(out), self.assertRaises(ValueError):
                    WidenAArch64ByteJumpTablesPass(islands=islands).end_module(module, [])
                self.assertFalse(receipt.exists())
                self.assertNotIn('WARNING', out.getvalue())

    def test_named_spill_proof_and_receipt(self):
        for change, passes in [(None, True), ('disjoint dynamic SP store', True), ('no store', False),
                               ('different store on a case path', False), ('partial overwrite', False),
                               ('ambiguous dynamic SP store', False), ('unknown source', False), ('missing bound', False)]:
            with self.subTest(change=change), TemporaryDirectory() as temp:
                module, site = self.fixture(change)
                receipt = Path(temp) / 'assumptions.json'
                approval = SpecTableSpills('test-elf', 'test-lift', (site,), receipt)
                islands = NarrowTableIslands(AArch64Architecture.MAGIC_WORDS, spec_spills=approval)
                widening = WidenAArch64ByteJumpTablesPass(islands=islands)
                out = StringIO()
                with redirect_stdout(out):
                    if passes:
                        widening.end_module(module, [])
                    else:
                        with self.assertRaisesRegex(ValueError, 'narrow table refused'):
                            widening.end_module(module, [])
                if passes:
                    self.assertEqual(len(islands.groups), 1)
                    warnings = [line for line in out.getvalue().splitlines() if 'WARNING' in line]
                    self.assertEqual(len(warnings), 1)
                    for value in (site.lookup, site.table, site.store):
                        self.assertIn(hex(value), warnings[0])
                    record = json.loads(receipt.read_text())
                    self.assertEqual(record['tables'], [dict(table=hex(site.table), uses=[
                        dict(lookup=hex(site.lookup), store=hex(site.store), reload=hex(site.lookup-4), fp_offset=-24)])])
                    self.assertEqual(record['listed_lookups'], [hex(site.lookup)])
                else:
                    self.assertFalse(receipt.exists())
                    self.assertNotIn('WARNING', out.getvalue())

    def test_component_selection_requires_approved_elf_and_site(self):
        sha, = driver.SPEC_SPILL_SITES
        site, = driver.SPEC_SPILL_SITES[sha]
        item = dict(role='executable', machine='EM_AARCH64', sha256=sha)
        self.assertEqual(driver.approved_spill_sites(item, (), True), ())
        self.assertEqual(driver.approved_spill_sites(item, [site.lookup]*2, True), (site,))
        for source, sites, islands in [(dict(item, sha256='0'*64), [site.lookup], True),
                                       (item, [site.lookup, site.lookup+4], True),
                                       (item, [site.lookup], False), (dict(item, machine='EM_X86_64'), [site.lookup], True)]:
            with self.subTest(source=source, sites=sites), self.assertRaises(ValueError):
                driver.approved_spill_sites(source, sites, islands)
        self.assertEqual(driver.approved_spill_sites(dict(item, role='selected'), [site.lookup], True), ())

    def test_rejects_mismatched_lift_bytes(self):
        path = Path(sys.executable).resolve()
        with path.open('rb') as stream:
            original = ELFFile(stream).get_section_by_name('.text')
            addr, contents = original['sh_addr'], original.data()[:12]
        ir = gtirb.IR()
        module = gtirb.Module(name='identity', isa=gtirb.Module.ISA.ARM64,
                              file_format=gtirb.Module.FileFormat.ELF, ir=ir)
        text = gtirb.Section(name='.text', module=module)
        interval = gtirb.ByteInterval(address=addr, contents=contents, section=text)
        item = dict(path=path, sha256=driver.sha(path))
        sites = (SpillSite(addr, addr+4, addr+8),)
        with TemporaryDirectory() as temp:
            lift = Path(temp) / 'test.gtirb'
            ir.save_protobuf(lift)
            receipt = Path(temp) / 'receipt.json'
            self.assertEqual(driver.bind_spill_input(item, lift, module, sites, receipt).sites, sites)
            interval.contents[0] ^= 1
            with self.assertRaisesRegex(ValueError, 'lift differs from the authorized ELF'):
                driver.bind_spill_input(item, lift, module, sites, receipt)

    def test_component_cache_separates_the_opt_in_and_verifies_its_receipt(self):
        digest, = driver.SPEC_SPILL_SITES
        site, = driver.SPEC_SPILL_SITES[digest]
        source = dict(cache_item(), sha256=digest, machine='EM_AARCH64')
        context = dict(allow_ambiguous_data_pointers=False, bindings=[], selected_libraries=[],
                       runtime_contract=dict(coverage=False))

        def build(request, conv, src, key_data, key, selected, priority, directory):
            files = {}
            if request.spec_assume_untouched_table_spill:
                receipt = directory / driver.SPILL_RECEIPT
                receipt.write_text('{"tables": []}\n')
                files[receipt.name] = driver.sha(receipt)
            result = dict(component_id=key, coverage=False, files=files)
            driver.dump(directory / 'key.json', key_data)
            driver.dump(directory / 'component.json', result)
            return result

        with TemporaryDirectory() as temp, patch.object(driver, 'build_component', side_effect=build), \
                patch.object(driver, 'validate_object'):
            request = cache_request(False, Path(temp))
            request.aarch64_narrow_table_islands = True

            def fetch(lookups):
                request.spec_assume_untouched_table_spill = lookups
                return driver.cached_component(request, converter, source, context, frozenset(), 0)

            off, on = fetch(()), fetch([site.lookup])
            self.assertFalse(off['cache_hit'] or on['cache_hit'])
            self.assertNotEqual(off['component_id'], on['component_id'])
            self.assertTrue(fetch([site.lookup])['cache_hit'])
            receipt = Path(on['cache_path']) / driver.SPILL_RECEIPT
            receipt.write_text('changed\n')
            with self.assertRaisesRegex(ValueError, 'cached artifact hash mismatch'):
                fetch([site.lookup])
            self.assertTrue(fetch(())['cache_hit'])

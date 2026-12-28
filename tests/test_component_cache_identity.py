from pathlib import Path
import importlib.metadata
import importlib.util
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import gtirb_rewriting
import teapot

from teapot.components import common, identity, rewrite
from runtime_contract_support import runtime_contract
from frontend_diagnostic_support import component_frontend_fields


class CacheIdentityTests(unittest.TestCase):
    def test_toolchain_identity_skips_programs_the_driver_does_not_run(self):
        # clang prints a bare cc1: its compiler is built in, not a separate file.
        printed = {'-print-prog-name=as': '/usr/bin/as\n', '-print-prog-name=cc1': 'cc1\n'}
        with patch.object(identity, 'native_tool_identity', lambda path: {'path': path}), \
                patch.object(identity.subprocess, 'run',
                             lambda argv, **_: SimpleNamespace(stdout=printed[argv[1]])), \
                patch.object(identity.shutil, 'which', lambda name: None):
            found = identity.toolchain_identity('clang')
        self.assertEqual(found, {'driver': {'path': 'clang'}, 'as': {'path': '/usr/bin/as'},
                                    'cc1': None})

    def test_toolchain_identity_keeps_programs_found_on_path(self):
        # Native gcc prints a bare `as` and runs the one on PATH.
        printed = {'-print-prog-name=as': 'as\n', '-print-prog-name=cc1': '/usr/libexec/gcc/cc1\n'}
        with patch.object(identity, 'native_tool_identity', lambda path: {'path': path}), \
                patch.object(identity.subprocess, 'run',
                             lambda argv, **_: SimpleNamespace(stdout=printed[argv[1]])), \
                patch.object(identity.shutil, 'which', lambda name: '/usr/bin/as' if name == 'as' else None):
            found = identity.toolchain_identity('gcc')
        self.assertEqual(found, {'driver': {'path': 'gcc'}, 'as': {'path': 'as'},
                                    'cc1': {'path': '/usr/libexec/gcc/cc1'}})

    def test_tool_keys_leave_out_paths(self):
        installed = {'path': '/usr/local/bin/ddisasm', 'sha256': 'a',
                     'libraries': {'/usr/local/lib/libgtirb.so.2': 'b', '/lib/libc.so.6': 'c'}}
        mounted = {'path': '/newdd/bin/ddisasm', 'sha256': 'a',
                   'libraries': {'/newdd/lib/libgtirb.so.2': 'b', '/lib/libc.so.6': 'c'}}
        self.assertEqual(identity.portable_identity(installed), identity.portable_identity(mounted))
        mounted['libraries']['/newdd/lib/libgtirb.so.2'] = 'd'
        self.assertNotEqual(identity.portable_identity(installed), identity.portable_identity(mounted))
        self.assertIsNone(identity.portable_identity(None))

    def test_package_files_are_key_material(self):
        found = identity.dependency_versions()
        self.assertEqual(found, identity.dependency_versions())
        self.assertIn('networkx', {name for name, _ in found['installed']})
        for distribution, name in identity.OUTPUT_PACKAGES:
            with self.subTest(package=distribution):
                if importlib.util.find_spec(name) is None:
                    self.skipTest(f'{name} is not installed here')
                self.assertIsNotNone(found[distribution])

        def no_metadata(name):
            raise importlib.metadata.PackageNotFoundError(name)

        with tempfile.TemporaryDirectory() as directory:
            package = Path(directory) / 'teapot_fixture_package'
            package.mkdir()
            (package / '__init__.py').write_text('')
            (package / 'libfixture.so').write_bytes(b'v1')
            with patch.object(identity, 'OUTPUT_PACKAGES', (('fixture', 'teapot_fixture_package'),)), \
                    patch.object(sys, 'path', [directory] + sys.path):
                try:
                    with patch('importlib.metadata.version', lambda name: '1.0'):
                        before = identity.dependency_versions()['fixture']
                        (package / 'libfixture.so').write_bytes(b'v2')
                        after = identity.dependency_versions()['fixture']
                    # A checkout without distribution metadata is hashed all the same.
                    with patch('importlib.metadata.version', no_metadata):
                        checkout = identity.dependency_versions()['fixture']
                finally:
                    sys.modules.pop('teapot_fixture_package', None)
        self.assertEqual(before['version'], after['version'])
        self.assertNotEqual(before['files'], after['files'])
        self.assertEqual(checkout, {'version': None, 'files': after['files']})

    def test_runtime_abi_keys_components_but_capabilities_do_not(self):
        # Components depend on the runtime's ABI, by its fingerprint. Archives
        # with the same ABI (a BTI build) share components: each module record
        # lists what it needs, checked at link and start-up. The nested one has
        # the same ABI too, but its components contain more checkpoints.
        default = identity.contract_identity(runtime_contract("aarch64"))
        self.assertNotEqual(default, identity.contract_identity(runtime_contract("aarch64", nested=True)))
        self.assertEqual(default, identity.contract_identity(runtime_contract("aarch64-bti")))
        self.assertNotEqual(default, identity.contract_identity(runtime_contract("aarch64-mte")))
        self.assertNotEqual(default, identity.contract_identity(runtime_contract("x64")))
        # The coverage mode decides whether components push coverage guards: it
        # keys them, by the fingerprint and spelled out.
        for isa in ("x64", "aarch64", "riscv64"):
            plain = identity.contract_identity(runtime_contract(isa))
            covered = identity.contract_identity(runtime_contract(isa + "-coverage"))
            self.assertEqual((plain["coverage"], covered["coverage"]), (False, True))
            self.assertNotEqual(plain["fingerprint"], covered["fingerprint"])

    def test_cached_components_keep_their_coverage_mode(self):
        # Entries of the two coverage modes have different keys.
        item = {"sha256": "0" * 64, "role": "selected", "symbols": [], "application_fdes": [],
                "machine": "EM_X86_64", "path": "unused"}

        def build(args, item, key_data, key, selected_symbols, priority, directory):
            common.dump(directory / "key.json", key_data)
            result = {"component_id": key, "files": {},
                      **component_frontend_fields(directory, item, args.allow_ambiguous_data_pointers),
                      "coverage": key_data["context"]["runtime_contract"]["coverage"]}
            common.dump(directory / "component.json", result)
            return result

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(rewrite, "build_component", build), \
                patch.object(rewrite, "validate_object", lambda *args, **kwargs: None):
            args = SimpleNamespace(cache=Path(directory), allow_ambiguous_data_pointers=False, allow_runtime_symbol_lookup=False)
            entries = {}
            for name in ("x64", "x64-coverage"):
                context = {"selected_libraries": [], "bindings": [],
                           "allow_ambiguous_data_pointers": False,
                           "runtime_contract": identity.contract_identity(runtime_contract(name))}
                built = rewrite.cached_component(args, item, context, frozenset(), 100)
                self.assertFalse(built["cache_hit"])
                self.assertEqual(built["coverage"], name.endswith("-coverage"))
                hit = rewrite.cached_component(args, item, context, frozenset(), 100)
                self.assertTrue(hit["cache_hit"])
                entries[name] = built["cache_path"]
            self.assertNotEqual(entries["x64"], entries["x64-coverage"])

    def test_import_must_match_declared_source(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            actual, claimed = root / 'installed', root / 'checkout'
            actual.mkdir()
            claimed.mkdir()
            init = actual / '__init__.py'
            init.write_text('implementation = 1\n')
            (claimed / '__init__.py').write_text('implementation = 2\n')
            package = SimpleNamespace(__file__=str(init), __name__='fixture')
            with self.assertRaisesRegex(RuntimeError, 'outside declared source'):
                identity.imported_package_hash(package, claimed)
            key = identity.imported_package_hash(package, actual)
            init.write_text('implementation = 3\n')
            self.assertNotEqual(key, identity.imported_package_hash(package, actual))

    def test_checkout_and_site_packages_harness_paths(self):
        for package in (teapot, gtirb_rewriting):
            root = Path(package.__file__).resolve().parent
            with self.subTest(package=package.__name__):
                self.assertEqual(identity.imported_package_hash(package, root),
                                 identity.imported_package_hash(package, root.parent))
                self.assertIn('__init__.py', identity.imported_package_hash(package, root))

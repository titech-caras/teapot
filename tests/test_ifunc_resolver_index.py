from types import SimpleNamespace
import unittest
from unittest.mock import patch

import gtirb

from teapot.configs.blacklist import (
    ifunc_resolver_index, is_blacklisted_function, is_gnu_ifunc_resolver,
)
from teapot.passes.mixins.visitor_pass_mixin import VisitorPassMixin


class IfuncResolverIndexTests(unittest.TestCase):
    def setUp(self):
        self.module = gtirb.Module(name="fixture")
        section = gtirb.Section(name=".text", module=self.module)
        self.resolver = gtirb.CodeBlock(size=1)
        self.ordinary = gtirb.CodeBlock(size=1, offset=1)
        gtirb.ByteInterval(address=0x1000, size=2, contents=b"\xc3\xc3",
                           blocks=[self.resolver, self.ordinary], section=section)
        self.public = gtirb.Symbol(name="public_dispatch", payload=self.resolver,
                                   module=self.module)
        self.module.aux_data["elfSymbolInfo"] = gtirb.AuxData(
            {self.public: (1, "GNU_IFUNC", "GLOBAL", "DEFAULT", 1)},
            "mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>")

    def function(self, block, name):
        return SimpleNamespace(names=[name], get_entry_blocks=lambda: {block})

    def test_local_resolver_name_and_non_resolver(self):
        index = ifunc_resolver_index(self.module)
        resolver = self.function(self.resolver, "local_cpu_selector")
        ordinary = self.function(self.ordinary, "ordinary_function")
        for snapshot in (None, index):
            self.assertTrue(is_gnu_ifunc_resolver(resolver, snapshot))
            self.assertTrue(is_blacklisted_function(resolver, snapshot))
            self.assertFalse(is_blacklisted_function(ordinary, snapshot))

    def test_one_snapshot_per_pass_and_refresh_after_metadata_or_referent_change(self):
        transform = VisitorPassMixin()
        resolver = self.function(self.resolver, "local_cpu_selector")
        ordinary = self.function(self.ordinary, "ordinary_function")
        with patch("teapot.passes.mixins.visitor_pass_mixin.ifunc_resolver_index",
                   wraps=ifunc_resolver_index) as build:
            transform.begin_module(self.module, [], None)
            for _ in range(100):
                self.assertTrue(is_blacklisted_function(resolver, transform.ifunc_resolver_index))
                self.assertFalse(is_blacklisted_function(ordinary, transform.ifunc_resolver_index))
            self.assertEqual(build.call_count, 1)
            transform.end_module(self.module, [])
            self.assertFalse(hasattr(transform, "ifunc_resolver_index"))
            self.public.referent = self.ordinary
            transform.begin_module(self.module, [], None)
            self.assertFalse(is_blacklisted_function(resolver, transform.ifunc_resolver_index))
            self.assertTrue(is_blacklisted_function(ordinary, transform.ifunc_resolver_index))
            transform.end_module(self.module, [])
            self.module.aux_data["elfSymbolInfo"].data[self.public] = (1, "FUNC", "GLOBAL", "DEFAULT", 1)
            transform.begin_module(self.module, [], None)
            self.assertFalse(is_blacklisted_function(ordinary, transform.ifunc_resolver_index))
            self.assertEqual(build.call_count, 3)

    def test_foreign_snapshot_does_not_affect_result(self):
        other = gtirb.Module(name="other")
        self.assertTrue(is_gnu_ifunc_resolver(
            self.function(self.resolver, "local_cpu_selector"), ifunc_resolver_index(other)))


if __name__ == "__main__":
    unittest.main()

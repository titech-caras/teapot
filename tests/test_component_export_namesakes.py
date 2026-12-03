"""A private function may share an export's spelling (zstd 1.5.7: two ZSTD_decompressContinue)."""
import unittest

import gtirb

from tools.sharedlib import convert as converter

INFO_TYPE = "mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>"


def module_with(*definitions):
    """A .text interval at 0x1000 with one 16-byte code block per (name, binding) definition."""
    module = gtirb.Module(name="namesakes", isa=gtirb.Module.ISA.X64, file_format=gtirb.Module.FileFormat.ELF,
                          ir=gtirb.IR())
    text = gtirb.Section(name=".text", module=module, flags={gtirb.Section.Flag.Executable,
                                                             gtirb.Section.Flag.Loaded})
    interval = gtirb.ByteInterval(address=0x1000, contents=bytes(16 * len(definitions)), section=text)
    info, symbols = {}, []
    for index, (name, binding) in enumerate(definitions):
        block = gtirb.CodeBlock(offset=16 * index, size=16, byte_interval=interval)
        symbol = gtirb.Symbol(name, payload=block, module=module)
        info[symbol] = (16, "FUNC", binding, "DEFAULT", 1)
        symbols.append(symbol)
    module.aux_data["elfSymbolInfo"] = gtirb.AuxData(info, INFO_TYPE)
    return module, symbols


def forward_plt_stub(module, target):
    """A PLT stub whose by-name forwarding the frontend resolved to target."""
    stub = gtirb.Symbol("FUN_plt", payload=gtirb.ProxyBlock(module=module), module=module)
    module.aux_data["symbolForwarding"] = gtirb.AuxData({stub: target}, "mapping<UUID,UUID>")
    return stub


def item(name, address):
    return {"role": "selected", "symbols": [{"name": name, "type": "STT_FUNC", "binding": "STB_GLOBAL",
                                             "visibility": "STV_DEFAULT", "section": 12, "address": address}]}


def code_named(module, name):
    return [s for s in module.symbols_named(name) if isinstance(s.referent, gtirb.CodeBlock)]


class PrivateExportNamesakeTests(unittest.TestCase):
    def test_local_namesake_is_renamed_and_the_export_keeps_its_name(self):
        module, (exported, private) = module_with(("f", "GLOBAL"), ("f", "LOCAL"))
        stub = forward_plt_stub(module, private)
        rows = converter.rename_private_export_namesakes(module, item("f", 0x1000), {"f"})
        self.assertEqual(code_named(module, "f"), [exported])
        self.assertEqual(private.name, "__teapot_local_0")
        self.assertEqual(module.aux_data["elfSymbolInfo"].data[private][2], "LOCAL")
        # A dynamic relocation binds by name to the export, never to the LOCAL namesake.
        self.assertIs(module.aux_data["symbolForwarding"].data[stub], exported)
        self.assertEqual(rows, [{"export": "f", "address": 0x1000, "forwarding_rebound": ["FUN_plt"],
                                 "renamed": [["__teapot_local_0", 0x1010]]}])

    def test_unique_exports_are_untouched(self):
        module, (exported, other) = module_with(("f", "GLOBAL"), ("g", "LOCAL"))
        self.assertEqual(converter.rename_private_export_namesakes(module, item("f", 0x1000), {"f"}), [])
        self.assertEqual((exported.name, other.name), ("f", "g"))

    def test_ambiguous_shapes_stay_for_the_driver_to_refuse(self):
        cases = {
            # Two non-LOCAL definitions: neither is the export by binding.
            "two exported": (module_with(("f", "GLOBAL"), ("f", "WEAK")), 0x1000),
            # The dynamic symbol names the LOCAL body's address, not the GLOBAL one.
            "address mismatch": (module_with(("f", "GLOBAL"), ("f", "LOCAL")), 0x1010),
            # No exported definition at all.
            "only private": (module_with(("f", "LOCAL"), ("f", "LOCAL")), 0x1000),
        }
        for label, ((module, symbols), address) in cases.items():
            with self.subTest(label):
                stub = forward_plt_stub(module, symbols[1])
                self.assertEqual(converter.rename_private_export_namesakes(module, item("f", address), {"f"}), [])
                self.assertEqual([s.name for s in symbols], ["f", "f"])
                self.assertIs(module.aux_data["symbolForwarding"].data[stub], symbols[1])
                # rewrite_components.build_component refuses an export with more than one code definition.
                self.assertEqual(len(code_named(module, "f")), 2)


if __name__ == "__main__":
    unittest.main()

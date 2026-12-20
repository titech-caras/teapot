"""Real A64 DSO ADR-anchored loader GOT load, not optional --emit-relocs evidence."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from gtirb_capstone.instructions import GtirbInstructionDecoder
from gtirb_rewriting import PassManager

from teapot.passes.preprocessing.normalize_aarch64_got_anchors_pass import (
    NormalizeAArch64GotAnchorsPass, record_got_relocations,
)
from tools.sharedlib.convert import inspect

TOOLS = ("aarch64-linux-gnu-gcc", "ddisasm", "gtirb-pprinter", "qemu-aarch64", "ld.lld")

ASM = """
.text
.globl got_read
.type got_read,%function
got_read:
    adr x1, anchor
    {extra}
    ldr x1, [x1, :gotpage_lo15:provider_value]
    ldr x0, [x1]
    ldr x2, [x1]
    add x0, x0, x2
    ret
.size got_read,.-got_read
.section .data.rel.ro,"aw"
.balign 4096
.type anchor,%object
anchor: .xword 0
.size anchor,8
.section .note.GNU-stack,"",%progbits
"""
MAIN = """
#include <stdio.h>
unsigned long provider_value = 21;
extern unsigned long got_read(void);
int main(void) { unsigned long value = got_read(); printf("%lu\\n", value); return value != 42; }
"""
DEFINED_PROVIDER = """
.data
.balign 8
.globl provider_value
.type provider_value,%object
provider_value: .xword 21
.size provider_value,8
"""


@contextmanager
def artifact_directory(name):
    output = os.environ.get("TEAPOT_AARCH64_GOT_E2E_OUTPUT")
    if output:
        root = Path(output) / name
        root.mkdir(parents=True)
        yield root
    else:
        with tempfile.TemporaryDirectory(prefix="teapot-a64-got-") as output:
            yield Path(output)


@unittest.skipUnless(all(shutil.which(tool) for tool in TOOLS), "real A64 ELF/lift/print/run tools required")
class AArch64GotAnchorE2ETests(unittest.TestCase):
    def stage(self, root, name, argv):
        argv = list(map(str, argv))
        (root / (name + ".command.json")).write_text(json.dumps(argv) + "\n")
        result = subprocess.run(argv, capture_output=True, timeout=120)
        (root / (name + ".stdout")).write_bytes(result.stdout)
        (root / (name + ".stderr")).write_bytes(result.stderr)
        (root / (name + ".exit.txt")).write_text(str(result.returncode) + "\n")
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        return result

    def fixture(self, root, extra="", *, defined=False, local=False):
        provider = DEFINED_PROVIDER.replace(".globl provider_value", ".local provider_value") if local else DEFINED_PROVIDER
        (root / "input.S").write_text(ASM.format(extra=extra) + (provider if defined or local else ""))
        (root / "main.c").write_text(MAIN.replace("unsigned long provider_value = 21;\n", "") if defined or local else MAIN)
        cc = "aarch64-linux-gnu-gcc"
        self.stage(root, "COMPILE-DSO", [cc, "-B/usr/lib/llvm-18/bin/", "-fuse-ld=lld",
            "-shared", "-nostdlib", "-g", "-Wl,-z,separate-code", "-Wl,-soname,libanchor.so",
            root / "input.S", "-o", root / "libanchor.so"])
        item = inspect(root / "libanchor.so", "selected")
        self.assertEqual([row[1] for row in item["aarch64_got_relocations"]], [1027 if local else 1025])
        self.assertEqual(item["aarch64_got_relocations"][0][4], not defined or local)
        self.assertEqual(bool(item["aarch64_got_relocations"][0][5]), defined and not local)
        (root / "loader-relocations.json").write_text(json.dumps(item["aarch64_got_relocations"]) + "\n")
        self.stage(root, "LINK-MAIN", [cc, "-g", "-no-pie", "-rdynamic", root / "main.c",
            "-L" + str(root), "-lanchor", "-o", root / "main"])
        prefix = ["qemu-aarch64", "-R", "0x40000000000", "-L", "/usr/aarch64-linux-gnu",
                  "-E", "LD_LIBRARY_PATH=" + str(root)]
        baseline = self.stage(root, "RUN-BASELINE", prefix + [root / "main"])
        self.assertEqual(baseline.stdout, b"42\n")
        self.stage(root, "LIFT", ["ddisasm", root / "libanchor.so", "--ir", root / "input.gtirb", "-j", "1"])
        ir = gtirb.IR.load_protobuf(root / "input.gtirb")
        module = ir.modules[0]
        record_got_relocations(module, item)
        function = next(module.symbols_named("got_read")).referent
        decoded = list(GtirbInstructionDecoder(module.isa).get_instructions(function))
        self.assertEqual(decoded[0].mnemonic, "adr", "fixture must genuinely exercise ADR, not ADRP")
        return ir, prefix, baseline

    def test_real_adr_got_load_prints_links_and_runs(self):
        self.check_roundtrip(defined=False)

    def test_real_adr_got_load_of_defined_object(self):
        self.check_roundtrip(defined=True)

    def test_real_adr_relative_got_load_of_local_object(self):
        self.check_roundtrip(defined=False, local=True)

    def check_roundtrip(self, *, defined, local=False):
        with artifact_directory("relative-local" if local else "defined" if defined else "positive") as root:
            ir, prefix, baseline = self.fixture(root, defined=defined, local=local)
            normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(ir.modules[0].isa))
            manager = PassManager()
            manager.add(normalization)
            manager.run(ir)
            self.assertEqual(normalization.normalized, 1)
            ir.save_protobuf(root / "normalized.gtirb")
            self.stage(root, "PRINT", ["gtirb-pprinter", "--ir", root / "normalized.gtirb",
                "--asm", root / "normalized.S", "--policy", "complete", "--shared", "yes", "--layout"])
            assembly = (root / "normalized.S").read_text()
            self.assertIn(":got:provider_value", assembly)
            self.assertIn(":got_lo12:provider_value", assembly)
            self.stage(root, "ASSEMBLE", ["aarch64-linux-gnu-gcc", "-c",
                root / "normalized.S", "-o", root / "normalized.o"])
            normalized = root / "rewritten"
            normalized.mkdir()
            self.stage(root, "LINK-DSO", ["aarch64-linux-gnu-gcc", "-B/usr/lib/llvm-18/bin/",
                "-fuse-ld=lld", "-shared", "-nostdlib", "-Wl,-soname,libanchor.so",
                root / "normalized.o", "-o", normalized / "libanchor.so"])
            prefix[-1] = "LD_LIBRARY_PATH=" + str(normalized)
            rewritten = self.stage(root, "RUN-NORMALIZED", prefix + [root / "main"])
            self.assertEqual((rewritten.stdout, rewritten.stderr), (baseline.stdout, baseline.stderr))
            print("[test] real ADR loader-GOT DSO normalize/print/assemble/link/run PASS", flush=True)

    def relative_fixture(self, root, *, stored=True):
        """The lld DSO's RELATIVE slot to LOCAL provider_value.

        lld leaves the RELA slot zero, so DDisasm lifts no slot expression and
        the pass searches by addend. GNU ld writes the address, so DDisasm lifts
        SymAddrConst(0, target), as in QuickJS A; stored=True mirrors that.
        """
        ir, _, _ = self.fixture(root, local=True)
        module = ir.modules[0]
        self.assertEqual(module.aux_data["binaryType"].data, ["DYN", "SHARED"])
        facts = module.aux_data["teapotAArch64GotRelocations"].data
        offset = next(iter(facts))
        target = next(module.symbols_named("provider_value"))
        self.assertEqual(module.aux_data["elfSymbolInfo"].data[target][2:4], ("LOCAL", "DEFAULT"))
        self.assertNotIn(offset.displacement, offset.element_id.symbolic_expressions)
        if stored:
            offset.element_id.symbolic_expressions[offset.displacement] = gtirb.SymAddrConst(0, target)
        return ir, module, offset, target

    @staticmethod
    def bind(module, symbol, binding, visibility="DEFAULT"):
        info = module.aux_data["elfSymbolInfo"].data
        info[symbol] = tuple(info[symbol][:2]) + (binding, visibility) + tuple(info[symbol][4:])

    @staticmethod
    def alias(module, target, binding, visibility, *, defined=True):
        symbol = gtirb.Symbol(name="provider_alias", payload=target.referent)
        module.symbols.add(symbol)
        entry = module.aux_data["elfSymbolInfo"].data[target]
        module.aux_data["elfSymbolInfo"].data[symbol] = (
            tuple(entry[:2]) + (binding, visibility, entry[4] if defined else 0))

    def normalize_relative(self, ir, offset, target):
        normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(ir.modules[0].isa))
        manager = PassManager()
        manager.add(normalization)
        manager.run(ir)
        self.assertEqual(normalization.normalized, 1)
        stored = offset.element_id.symbolic_expressions[offset.displacement]
        self.assertIsInstance(stored, gtirb.SymAddrConst)
        self.assertIs(stored.symbol, target)
        self.assertEqual((stored.offset, stored.attributes), (0, set()))

    def refuse_relative(self, ir, offset, code, *, stored):
        module = ir.modules[0]
        original = {bi.uuid: bi.contents for bi in module.byte_intervals}
        normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(module.isa))
        manager = PassManager()
        manager.add(normalization)
        with self.assertRaisesRegex(ValueError, code):
            manager.run(ir)
        self.assertEqual(normalization.normalized, 0)
        self.assertEqual({bi.uuid: bi.contents for bi in module.byte_intervals}, original)
        self.assertEqual(offset.displacement in offset.element_id.symbolic_expressions, stored)

    def relative_refusal(self, mutate, code):
        with artifact_directory(code.lower()) as root:
            ir, module, offset, target = self.relative_fixture(root)
            facts = module.aux_data["teapotAArch64GotRelocations"].data
            stored = offset.element_id.symbolic_expressions[offset.displacement]
            mutate(module, facts, offset, stored)
            self.refuse_relative(ir, offset, code, stored=True)

    def test_relative_got_accepts_main_executable_global_target(self):
        # Every defined symbol of the main executable binds there, which is
        # why its linker emitted RELATIVE for GLOBAL DEFAULT targets.
        for binary_type, stored in ((["DYN", "PIE"], True), (["DYN", "PIE"], False), (["EXEC"], True)):
            name = "relative-exe-{}-{}".format("-".join(binary_type).lower(), "stored" if stored else "search")
            with self.subTest(binary_type=binary_type, stored=stored), artifact_directory(name) as root:
                ir, module, offset, target = self.relative_fixture(root, stored=stored)
                module.aux_data["binaryType"] = gtirb.AuxData(binary_type, "sequence<string>")
                self.bind(module, target, "GLOBAL")
                self.normalize_relative(ir, offset, target)

    def test_relative_got_rejects_shared_library_global_default_target(self):
        # A DSO's GLOBAL DEFAULT symbol is preemptible: relinking :got:symbol
        # would emit GLOB_DAT, not the original module-local RELATIVE binding.
        for stored, code in ((True, "A64_GOT_RELATIVE_NOT_LOCAL"), (False, "A64_GOT_RELATIVE_TARGET_ADDRESS")):
            with self.subTest(stored=stored), artifact_directory("relative-dso-global-" + str(stored)) as root:
                ir, module, offset, target = self.relative_fixture(root, stored=stored)
                self.bind(module, target, "GLOBAL")
                self.refuse_relative(ir, offset, code, stored=stored)

    def test_relative_got_accepts_shared_library_hidden_or_protected_target(self):
        for visibility in ("HIDDEN", "PROTECTED"):
            for stored in (True, False):
                name = "relative-dso-{}-{}".format(visibility.lower(), stored)
                with self.subTest(visibility=visibility, stored=stored), artifact_directory(name) as root:
                    ir, module, offset, target = self.relative_fixture(root, stored=stored)
                    self.bind(module, target, "GLOBAL", visibility)
                    self.normalize_relative(ir, offset, target)

    def test_relative_got_rejects_distinct_nonpreemptible_candidates(self):
        # LOCAL plus a second symbol at the addend that also binds in this
        # module: two candidates, so no target is chosen and nothing is changed.
        for binary_type, binding, visibility in ((["DYN", "SHARED"], "GLOBAL", "HIDDEN"),
                                                 (["DYN", "PIE"], "GLOBAL", "DEFAULT")):
            with self.subTest(binary_type=binary_type, alias=(binding, visibility)), \
                    artifact_directory("relative-ambiguous-" + "-".join(binary_type).lower()) as root:
                ir, module, offset, target = self.relative_fixture(root, stored=False)
                module.aux_data["binaryType"] = gtirb.AuxData(binary_type, "sequence<string>")
                self.alias(module, target, binding, visibility)
                self.refuse_relative(ir, offset, "A64_GOT_RELATIVE_TARGET_ADDRESS", stored=False)

    def test_relative_got_ignores_aliases_that_are_not_candidates(self):
        # An undefined alias, or a DSO's preemptible alias, at the addend is not
        # a candidate; the defined LOCAL symbol remains the only one.
        for binary_type, binding, defined in ((["DYN", "PIE"], "GLOBAL", False),
                                              (["DYN", "SHARED"], "GLOBAL", True)):
            with self.subTest(binary_type=binary_type, defined=defined), \
                    artifact_directory("relative-alias-" + "-".join(binary_type).lower()) as root:
                ir, module, offset, target = self.relative_fixture(root, stored=False)
                module.aux_data["binaryType"] = gtirb.AuxData(binary_type, "sequence<string>")
                self.alias(module, target, binding, "DEFAULT", defined=defined)
                self.normalize_relative(ir, offset, target)

    def test_relative_got_rejects_undefined_target(self):
        def mutate(module, facts, offset, stored):
            info = module.aux_data["elfSymbolInfo"].data
            entry = list(info[stored.symbol]); entry[4] = 0
            info[stored.symbol] = tuple(entry)
        self.relative_refusal(mutate, "A64_GOT_RELATIVE_NOT_LOCAL")

    def test_relative_got_rejects_tls_target(self):
        def mutate(module, facts, offset, stored):
            info = module.aux_data["elfSymbolInfo"].data
            entry = list(info[stored.symbol]); entry[1] = "TLS"
            info[stored.symbol] = tuple(entry)
        self.relative_refusal(mutate, "A64_GOT_RELATIVE_NOT_LOCAL")

    def test_relative_got_rejects_wrong_addend(self):
        def mutate(module, facts, offset, stored):
            row = list(facts[offset]); row[2] += 8; facts[offset] = tuple(row)
        self.relative_refusal(mutate, "A64_GOT_RELATIVE_TARGET_ADDRESS")

    def test_relative_got_rejects_symbol_offset(self):
        self.relative_refusal(lambda module, facts, offset, stored: setattr(stored, "offset", 8),
                              "A64_GOT_RELATIVE_EXPRESSION")

    def test_relative_got_rejects_named_loader_symbol(self):
        def mutate(module, facts, offset, stored):
            row = list(facts[offset]); row[1] = "provider_value"; facts[offset] = tuple(row)
        self.relative_refusal(mutate, "A64_GOT_RELATIVE_LOADER_SYMBOL")

    def test_relative_got_rejects_ambiguous_local_symbols(self):
        with artifact_directory("relative-ambiguous") as root:
            ir, _, _ = self.fixture(root, local=True)
            module = ir.modules[0]
            facts = module.aux_data["teapotAArch64GotRelocations"].data
            offset = next(iter(facts))
            # The loader addend is known, but two local names are not a unique
            # symbol proof. Do not choose one by name or insert a partial fact.
            self.assertNotIn(offset.displacement, offset.element_id.symbolic_expressions)
            target = next(module.symbols_named("provider_value"))
            alias = gtirb.Symbol(name="another_local", payload=target.referent)
            module.symbols.add(alias)
            module.aux_data["elfSymbolInfo"].data[alias] = module.aux_data["elfSymbolInfo"].data[target]
            normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(module.isa))
            manager = PassManager(); manager.add(normalization)
            with self.assertRaisesRegex(ValueError, "A64_GOT_RELATIVE_TARGET_ADDRESS"):
                manager.run(ir)
            self.assertEqual(normalization.normalized, 0)
            self.assertNotIn(offset.displacement, offset.element_id.symbolic_expressions)

    def test_real_two_use_adr_is_refused_before_rewrite(self):
        with artifact_directory("two-use") as root:
            ir, _, _ = self.fixture(root, "mov x3, x1")
            before = ir.modules[0].sections
            original = {bi.uuid: bi.contents for section in before for bi in section.byte_intervals}
            normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(ir.modules[0].isa))
            manager = PassManager()
            manager.add(normalization)
            with self.assertRaisesRegex(ValueError, "A64_GOT_ANCHOR_MULTIPLE_USES") as error:
                manager.run(ir)
            self.assertEqual(normalization.normalized, 0)
            self.assertEqual({bi.uuid: bi.contents for bi in ir.modules[0].byte_intervals}, original)
            (root / "refusal.txt").write_text(str(error.exception) + "\n")
            print("[test] real two-use ADR refusal PASS: " + str(error.exception), flush=True)


if __name__ == "__main__":
    unittest.main()

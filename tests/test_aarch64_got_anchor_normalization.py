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


# As GNU ld makes it with --fix-cortex-a53-843419: the ADRP at the end of a page becomes ADR. The object is not
# visible to other modules, so its loader slot is R_AARCH64_RELATIVE, and the start of the slot's page lies inside
# another object, so the lift takes the ADR for a reference to that object (seen in libssl.so of OpenSSL).
HIDDEN_ASM = """
.text
.balign 4096
.space 4096-4-16
.globl got_read
.type got_read,%function
got_read:
    adrp x2, :got:provider_value
    ldr x2, [x2, :got_lo12:provider_value]
    ldr x0, [x2]
    nop
    adrp x1, :got:provider_value
    {extra}
    ldr x1, [x1, :got_lo12:provider_value]
    ldr x2, [x1]
    add x0, x0, x2
    ret
.size got_read,.-got_read
.section .data.rel.ro,"aw"
.balign 8
.type anchor,%object
anchor: .fill 768, 8, 0
.size anchor,6144
.data
.balign 8
.type provider_value,%object
provider_value: .xword 21
.size provider_value,8
.section .note.GNU-stack,"",%progbits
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

    def fixture(self, root, extra="", *, defined=False, hidden=False):
        defined = defined or hidden
        (root / "input.S").write_text(HIDDEN_ASM.format(extra=extra) if hidden else
                                      ASM.format(extra=extra) + (DEFINED_PROVIDER if defined else ""))
        (root / "main.c").write_text(MAIN.replace("unsigned long provider_value = 21;\n", "") if defined else MAIN)
        cc = "aarch64-linux-gnu-gcc"
        linker = ["-Wl,--fix-cortex-a53-843419"] if hidden else ["-B/usr/lib/llvm-18/bin/", "-fuse-ld=lld"]
        self.stage(root, "COMPILE-DSO", [cc, *linker,
            "-shared", "-nostdlib", "-g", "-Wl,-z,separate-code", "-Wl,-soname,libanchor.so",
            root / "input.S", "-o", root / "libanchor.so"])
        item = inspect(root / "libanchor.so", "selected")
        self.assertEqual([row[1] for row in item["aarch64_got_relocations"]], [1027 if hidden else 1025])
        # RELATIVE has the null symbol, whose section index reads as undefined.
        self.assertEqual(item["aarch64_got_relocations"][0][4], hidden or not defined)
        self.assertEqual(bool(item["aarch64_got_relocations"][0][5]), defined and not hidden)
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
        self.assertEqual(decoded[4 if hidden else 0].mnemonic, "adr", "fixture must genuinely exercise ADR, not ADRP")
        return ir, prefix, baseline

    def test_real_adr_got_load_prints_links_and_runs(self):
        self.check_roundtrip(defined=False)

    def test_real_adr_got_load_of_defined_object(self):
        self.check_roundtrip(defined=True)

    def test_real_adr_got_load_of_hidden_object(self):
        self.check_roundtrip(defined=True, hidden=True)

    def test_relative_slot_that_does_not_prove_its_object_is_refused(self):
        def record(change):
            def edit(ir, offset, slot, facts):
                facts[offset] = change(*facts[offset])
            return edit
        def content(ir, offset, slot, facts):
            old = offset.element_id.symbolic_expressions[offset.displacement]
            offset.element_id.symbolic_expressions[offset.displacement] = gtirb.SymAddrConst(8, old.symbol)
        def forwarding(ir, offset, slot, facts):
            del ir.modules[0].aux_data["symbolForwarding"].data[slot]
        def visible(ir, offset, slot, facts):
            module = ir.modules[0]
            target = module.aux_data["symbolForwarding"].data[slot]
            info = module.aux_data["elfSymbolInfo"].data
            info[target] = (info[target][0], "OBJECT", "GLOBAL", "DEFAULT", info[target][4])
        cases = {
            "other addend": (record(lambda k, n, a, i, d: (k, n, a + 8, i, d)), "A64_GOT_FORWARDING_MISMATCH"),
            "named": (record(lambda k, n, a, i, d: (k, "provider_value", a, i, d)), "A64_GOT_RELOCATION_ADDEND"),
            "defined symbol": (record(lambda k, n, a, i, d: (k, n, a, False, a)), "A64_GOT_RELOCATION_ADDEND"),
            "no addend": (record(lambda k, n, a, i, d: (k, n, 0, i, d)), "A64_GOT_RELOCATION_ADDEND"),
            "IRELATIVE": (record(lambda k, n, a, i, d: (1032, n, a, i, d)), "A64_GOT_RELOCATION_TYPE"),
            "slot content with offset": (content, "A64_GOT_FORWARDING_MISMATCH"),
            "no forwarding": (forwarding, "A64_GOT_FORWARDING_MISSING"),
            "replaceable symbol": (visible, "A64_GOT_FORWARDING_MISMATCH"),
        }
        for name, (edit, code) in cases.items():
            with self.subTest(name), artifact_directory("relative-" + name.replace(" ", "-")) as root:
                ir, _, _ = self.fixture(root, hidden=True)
                module = ir.modules[0]
                facts = module.aux_data["teapotAArch64GotRelocations"].data
                offset, = facts
                address = offset.element_id.address + offset.displacement
                slot, = [symbol for symbol in module.aux_data["symbolForwarding"].data
                         if getattr(symbol.referent, "address", None) == address]
                edit(ir, offset, slot, facts)
                normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(module.isa))
                manager = PassManager()
                manager.add(normalization)
                with self.assertRaisesRegex(ValueError, code):
                    manager.run(ir)
                self.assertEqual(normalization.normalized, 0)
        print("[test] RELATIVE slots without a complete proof are refused PASS", flush=True)

    def check_roundtrip(self, *, defined, hidden=False):
        with artifact_directory("hidden" if hidden else "defined" if defined else "positive") as root:
            ir, prefix, baseline = self.fixture(root, defined=defined, hidden=hidden)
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
            print("[test] real ADR/GLOB_DAT DSO normalize/print/assemble/link/run PASS", flush=True)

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

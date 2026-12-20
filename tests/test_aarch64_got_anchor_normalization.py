"""Real A64 DSO ADR-anchored loader GOT load, not optional --emit-relocs evidence."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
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
GOT_CELL = """
.section .got,"aw",%progbits
.balign 8
.local target_slot
.type target_slot,%object
target_slot: .xword external_value
.size target_slot,8
"""
GOT_CELL_MAIN = """
#include <stdint.h>
#include <stdio.h>
unsigned long external_value = 21;
extern uintptr_t got_read(void);
int main(void) {
    uintptr_t result = got_read();
    puts(result == (uintptr_t)&external_value ? "address" : result == external_value ? "value" : "other");
}
"""
# A function returning the RELATIVE slot's value: the address of .Lsource.
GET_ADDRESS = ASM.format(extra="").replace(":gotpage_lo15:provider_value", ":gotpage_lo15:.Lsource").replace(
    "ldr x0, [x1]\n    ldr x2, [x1]\n    add x0, x0, x2", "mov x0, x1")
SKIPPED_SECTION_TARGETS = {
    "interp_name": """
.section .interp,"a",%progbits
.local interp_name
.type interp_name,%object
.Lsource:
interp_name: .asciz "/lib/ld-linux-aarch64.so.1"
.size interp_name,.-interp_name
""",
    "dispatch_stub": """
.section .plt,"ax",%progbits
.balign 4
.local dispatch_stub
.type dispatch_stub,%function
.Lsource:
dispatch_stub: mov w0,#21
    ret
.size dispatch_stub,.-dispatch_stub
""",
}
IN_LIBRARY_MAIN = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
extern const void *got_read(void);
int main(void) {
    Dl_info library, target;
    if (!dladdr((void *)got_read, &library)) return 2;
    int inside = dladdr(got_read(), &target) && target.dli_fbase == library.dli_fbase;
    puts(inside ? "in library" : "outside library");
    return 0;
}
"""
ARITHMETIC_NAME = """
.data
.balign 8
.local "sample+0"
.type "sample+0",%object
"sample+0": .xword 21
.size "sample+0",8
.local sample
.type sample,%object
sample: .xword 7
.size sample,8
"""
CC = "aarch64-linux-gnu-gcc"
QEMU = ["qemu-aarch64", "-R", "0x40000000000", "-L", "/usr/aarch64-linux-gnu", "-E"]


def got_reader(function, symbol, *, address=False):
    """The fixture's ADR-anchored GOT load, returning *symbol (or its address)."""
    return f"""
.text
.globl {function}
.type {function},%function
{function}:
    adr x1, anchor
    ldr x1, [x1, :gotpage_lo15:{symbol}]
    {"mov x0, x1" if address else "ldr x0, [x1]"}
    ret
.size {function},.-{function}
"""


def data_object(name, value, header=".local {name}"):
    return f"""
.data
.balign 8
{header.format(name=name)}
.type {name},%object
{name}: .xword {value}
.size {name},8
"""


ANCHOR = """
.section .data.rel.ro,"aw"
.balign 4096
.type anchor,%object
anchor: .xword 0
.size anchor,8
.section .note.GNU-stack,"",%progbits
"""
EXPORTED = ".globl {name}"
HIDDEN = ".globl {name}\n.hidden {name}"
# Independent Claude review of 38792e5 (F1-F4): library-internal globals that
# a "local: *" version script (or .hidden) makes LOCAL, not first in their
# section. (case, exported functions, source, caller, expected output)
LOCAL_TARGET_CASES = (
    ("second-in-data", "read_target",
     got_reader("read_target", "target") + ANCHOR + data_object("pad", 7) + data_object("target", 21, EXPORTED),
     '#include <stdio.h>\nextern unsigned long read_target(void);\n'
     'int main(void) { printf("%lu\\n", read_target()); return 0; }\n', b"21\n"),
    ("two-in-data", "read_a; read_b",
     got_reader("read_a", "obj_a") + got_reader("read_b", "obj_b") + ANCHOR + data_object("pad", 3)
     + data_object("obj_a", 21, EXPORTED) + data_object("obj_b", 7, EXPORTED),
     '#include <stdio.h>\nextern unsigned long read_a(void), read_b(void);\n'
     'int main(void) { printf("%lu %lu\\n", read_a(), read_b()); return 0; }\n', b"21 7\n"),
    ("hidden-second-in-data", "read_target",
     got_reader("read_target", "target") + ANCHOR + data_object("pad", 7) + data_object("target", 21, HIDDEN),
     '#include <stdio.h>\nextern unsigned long read_target(void);\n'
     'int main(void) { printf("%lu\\n", read_target()); return 0; }\n', b"21\n"),
    ("function-second-in-text", "get_fn", got_reader("get_fn", "helper", address=True) + """
.text
.local first_fn
.type first_fn,%function
first_fn: mov x0, #7
    ret
.size first_fn,.-first_fn
.globl helper
.type helper,%function
helper: mov x0, #21
    ret
.size helper,.-helper
""" + ANCHOR,
     '#include <stdio.h>\ntypedef unsigned long (*fn)(void);\nextern fn get_fn(void);\n'
     'int main(void) { printf("%lu\\n", get_fn()()); return 0; }\n', b"21\n"),
)
# REVIEW-GOT-3 on 38792e5: a target named like a needed ELF version, and one
# named "." (the location counter), followed by a witness object.
NAMED_TARGET = """
.data
.balign 8
.local {name}
.type {name},%object
{name}: .xword 21
.size {name},8
.globl witness
.type witness,%object
witness: .xword 17
.size witness,8
"""
USES_LIBC = """
.text
.globl uses_libc
.type uses_libc,%function
uses_libc: b puts
.size uses_libc,.-uses_libc
"""
WITNESS_MAIN = """
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
extern const void *got_read(void);
extern const unsigned char witness[];
int main(void) {
    Dl_info owner, result;
    if (!dladdr((void *)got_read, &owner)) return 2;
    const void *p = got_read();
    if ((uintptr_t)p + 8 == (uintptr_t)witness) puts("target");
    else if (dladdr(p, &result) && result.dli_fbase == owner.dli_fbase) puts("other in library");
    else puts("outside library");
    return 0;
}
"""
# REVIEW-2 P2 on 228b034: a GNU ld PIE (no libc) whose zero-size hidden
# data_end ends .data where hidden bss_first starts .bss; _start exits with
# data_end - arr, 16, loading data_end through the ADR-anchored GOT load.
BOUNDARY_PIE = """
.text
.globl _start
.type _start,%function
_start:
    bl compute
    mov x8, #93
    svc #0
.size _start,.-_start
compute:
    adr x1, anchor
    ldr x1, [x1, :gotpage_lo15:data_end]
    adrp x2, arr
    add x2, x2, :lo12:arr
    sub x0, x1, x2
    ret
.data
.balign 8
.globl arr
.hidden arr
.type arr,%object
arr: .xword 1, 2
.size arr,16
.globl data_end
.hidden data_end
.type data_end,%object
data_end:
.size data_end,0
.section .bss,"aw"
.balign 8
.globl bss_first
.hidden bss_first
.type bss_first,%object
bss_first: .zero 8
.size bss_first,8
""" + ANCHOR
# One object linked after the rewritten one, where the runtime archives
# (libcheckpoint.a, libhfuzz.a, libhfcommon.a) follow inst.o in the Exp2 link.
EXTRA_OBJECT = """
.data
.balign 8
.globl extra_data
.type extra_data,%object
extra_data: .xword 0x99
.size extra_data,8
.bss
.balign 64
.globl extra_bss
.type extra_bss,%object
extra_bss: .zero 64
.size extra_bss,64
.section .note.GNU-stack,"",%progbits
"""


def loader_got_facts(path):
    """A standalone executable's loader GOT relocations, read as the Exp2
    recorder (record_static_got.py) reads them: allocated RELA entries that
    relocate .got/.got.plt slots."""
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    rows = []
    with open(path, "rb") as stream:
        elf = ELFFile(stream)
        dynsym = elf.get_section_by_name(".dynsym")
        gots = [got for got in (elf.get_section_by_name(".got"), elf.get_section_by_name(".got.plt"))
                if got is not None]
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection) or not section["sh_flags"] & 2:
                continue
            for relocation in section.iter_relocations():
                address = relocation["r_offset"]
                if any(got["sh_addr"] <= address and address + 8 <= got["sh_addr"] + got["sh_size"]
                       for got in gots):
                    symbol = dynsym.get_symbol(relocation["r_info_sym"])
                    rows.append((address, relocation["r_info_type"], symbol.name,
                                 relocation.entry.get("r_addend", 0), symbol["st_shndx"] == "SHN_UNDEF", 0))
    return dict(machine="EM_AARCH64", aarch64_got_relocations=rows)


# A hidden provider_value after a pad object, at .data+8, where a LOCAL target
# would bind the section start (see LOCAL_TARGET_CASES). It is .globl in the
# input so GNU as keeps the input's GOT relocation on the symbol; the linker
# makes it LOCAL in the DSO and gives its GOT slot a RELATIVE relocation.
LOCAL_PROVIDER = data_object("pad", 7) + data_object("provider_value", 21, HIDDEN)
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
        provider = LOCAL_PROVIDER if local else DEFINED_PROVIDER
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

    def test_real_adr_relative_got_load_of_hidden_or_protected_object(self):
        # The lift records the linked definition as LOCAL; give it the GLOBAL
        # HIDDEN/PROTECTED entry the rule accepts (QuickJS A's tg_input_len is
        # GLOBAL HIDDEN). The printer then emits .globl/.hidden, so at .data+8
        # each linker binds the target RELATIVE again, not the section start.
        for visibility in ("HIDDEN", "PROTECTED"):
            for linker in ("lld", "bfd"):
                with self.subTest(visibility=visibility, linker=linker):
                    self.check_roundtrip(defined=False, local=True, visibility=visibility, linker=linker)

    def check_roundtrip(self, *, defined, local=False, visibility=None, linker="lld"):
        name = "relative-local" if local else "defined" if defined else "positive"
        if visibility:
            name += "-{}-{}".format(visibility.lower(), linker)
        with artifact_directory(name) as root:
            ir, prefix, baseline = self.fixture(root, defined=defined, local=local)
            if visibility:
                self.bind(ir.modules[0], next(ir.modules[0].symbols_named("provider_value")), "GLOBAL", visibility)
            normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(ir.modules[0].isa))
            manager = PassManager()
            manager.add(normalization)
            manager.run(ir)
            self.assertEqual(normalization.normalized, 1)
            ir.save_protobuf(root / "normalized.gtirb")
            # RELATIVE cases print as the library converter does (--shared no).
            self.stage(root, "PRINT", ["gtirb-pprinter", "--ir", root / "normalized.gtirb", "--asm",
                root / "normalized.S", "--policy", "complete", "--shared", "no" if local else "yes", "--layout"])
            assembly = (root / "normalized.S").read_text()
            self.assertIn(":got:provider_value", assembly)
            self.assertIn(":got_lo12:provider_value", assembly)
            self.stage(root, "ASSEMBLE", ["aarch64-linux-gnu-gcc", "-c",
                root / "normalized.S", "-o", root / "normalized.o"])
            normalized = root / "rewritten"
            normalized.mkdir()
            self.stage(root, "LINK-DSO", ["aarch64-linux-gnu-gcc"]
                + (["-B/usr/lib/llvm-18/bin/"] if linker == "lld" else [])
                + ["-fuse-ld=" + linker, "-shared", "-nostdlib", "-Wl,-soname,libanchor.so",
                   root / "normalized.o", "-o", normalized / "libanchor.so"])
            if local:  # The relinked slot must stay module-relative, not GLOB_DAT.
                # readelf, not inspect: inspect refuses any STV_PROTECTED symbol.
                relocations = subprocess.run(["readelf", "-rW", normalized / "libanchor.so"],
                                             capture_output=True, text=True, check=True).stdout
                self.assertEqual(re.findall(r"R_AARCH64_\w+", relocations), ["R_AARCH64_RELATIVE"])
            prefix[-1] = "LD_LIBRARY_PATH=" + str(normalized)
            rewritten = self.stage(root, "RUN-NORMALIZED", prefix + [root / "main"])
            self.assertEqual((rewritten.stdout, rewritten.stderr), (baseline.stdout, baseline.stderr))
            print("[test] real ADR loader-GOT DSO normalize/print/assemble/link/run PASS", flush=True)

    def relative_fixture(self, root, *, stored=True):
        """The lld DSO's RELATIVE slot to provider_value, made GLOBAL HIDDEN.

        The lift records the linked definition LOCAL; the accepted shape (and
        QuickJS A's tg_input_len) is GLOBAL HIDDEN. lld leaves the RELA slot
        zero, so DDisasm lifts no slot expression and the pass searches by
        addend. GNU ld writes the address, so DDisasm lifts SymAddrConst(0,
        target), as in QuickJS A; stored=True mirrors that.
        """
        ir, _, _ = self.fixture(root, local=True)
        module = ir.modules[0]
        self.assertEqual(module.aux_data["binaryType"].data, ["DYN", "SHARED"])
        facts = module.aux_data["teapotAArch64GotRelocations"].data
        offset = next(iter(facts))
        target = next(module.symbols_named("provider_value"))
        self.assertEqual(module.aux_data["elfSymbolInfo"].data[target][2], "LOCAL")
        self.assertNotIn(offset.displacement, offset.element_id.symbolic_expressions)
        self.bind(module, target, "GLOBAL", "HIDDEN")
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

    def test_relative_got_rejects_global_default_target_in_any_module(self):
        # A GLOBAL DEFAULT target is refused whatever DDisasm's binaryType says:
        # its PIE inference also matches a DSO with PT_INTERP and no SONAME,
        # where relinking :got:symbol emits a preemptible GLOB_DAT.
        for binary_type in (["DYN", "SHARED"], ["DYN", "PIE"], ["EXEC"]):
            for stored, code in ((True, "A64_GOT_RELATIVE_BINDING"), (False, "A64_GOT_RELATIVE_TARGET_ADDRESS")):
                name = "relative-global-{}-{}".format("-".join(binary_type).lower(), stored)
                with self.subTest(binary_type=binary_type, stored=stored), artifact_directory(name) as root:
                    ir, module, offset, target = self.relative_fixture(root, stored=stored)
                    module.aux_data["binaryType"] = gtirb.AuxData(binary_type, "sequence<string>")
                    self.bind(module, target, "GLOBAL")
                    self.refuse_relative(ir, offset, code, stored=stored)

    def test_relative_got_accepts_hidden_or_protected_target(self):
        for visibility in ("HIDDEN", "PROTECTED"):
            for stored in (True, False):
                name = "relative-dso-{}-{}".format(visibility.lower(), stored)
                with self.subTest(visibility=visibility, stored=stored), artifact_directory(name) as root:
                    ir, module, offset, target = self.relative_fixture(root, stored=stored)
                    self.bind(module, target, "GLOBAL", visibility)
                    self.normalize_relative(ir, offset, target)

    def test_relative_got_rejects_distinct_candidates(self):
        # A second HIDDEN/PROTECTED definition at the addend: two candidates,
        # so no target is chosen and nothing is changed.
        for binding, visibility in (("GLOBAL", "HIDDEN"), ("WEAK", "PROTECTED")):
            with self.subTest(alias=(binding, visibility)), \
                    artifact_directory("relative-ambiguous-" + visibility.lower()) as root:
                ir, module, offset, target = self.relative_fixture(root, stored=False)
                self.alias(module, target, binding, visibility)
                self.refuse_relative(ir, offset, "A64_GOT_RELATIVE_TARGET_ADDRESS", stored=False)

    def test_relative_got_ignores_aliases_that_are_not_candidates(self):
        # An undefined, LOCAL or preemptible alias at the addend is not a
        # candidate; the GLOBAL HIDDEN definition remains the only one.
        for binding, visibility, defined in (("GLOBAL", "HIDDEN", False), ("LOCAL", "DEFAULT", True),
                                             ("GLOBAL", "DEFAULT", True)):
            with self.subTest(alias=(binding, visibility), defined=defined), \
                    artifact_directory("relative-alias-{}-{}".format(binding, visibility).lower()) as root:
                ir, module, offset, target = self.relative_fixture(root, stored=False)
                self.alias(module, target, binding, visibility, defined=defined)
                self.normalize_relative(ir, offset, target)

    def test_relative_got_rejects_forwarded_target(self):
        # The printer names a forwarded symbol by its forwarding target, so
        # :got: would bind the import instead of the module-local address.
        for stored in (True, False):
            with self.subTest(stored=stored), artifact_directory("relative-forwarded-" + str(stored)) as root:
                ir, module, offset, target = self.relative_fixture(root, stored=stored)
                external = gtirb.Symbol(name="external_value", payload=gtirb.ProxyBlock(module=module),
                                        module=module)
                module.aux_data["elfSymbolInfo"].data[external] = (0, "OBJECT", "GLOBAL", "DEFAULT", 0)
                if "symbolForwarding" not in module.aux_data:
                    module.aux_data["symbolForwarding"] = gtirb.AuxData({}, "mapping<UUID,UUID>")
                module.aux_data["symbolForwarding"].data[target] = external
                self.refuse_relative(ir, offset, "A64_GOT_RELATIVE_FORWARDED", stored=stored)

    def review_dso(self, root, source, *, linker="lld", soname=True, extra=(), libs=(), rename=None):
        """Independent review fixtures (REVIEW-GOT*.md, claude-got-review): real DSOs.

        extra applies to the original link only (a version script); libs also
        to the relink; rename=(old, new) renames a symbol after linking.
        """
        flags = [CC, "-fuse-ld=" + linker, "-shared", "-nostdlib", "-Wl,-z,separate-code"]
        if linker == "lld":
            flags.append("-B/usr/lib/llvm-18/bin/")
        if soname:
            flags.append("-Wl,-soname,libanchor.so")
        (root / "input.s").write_text(source)
        self.stage(root, "COMPILE-DSO", flags + list(extra) + [root / "input.s", *libs, "-o", root / "libanchor.so"])
        if rename:
            self.stage(root, "RENAME", ["aarch64-linux-gnu-objcopy", "--redefine-sym", "=".join(rename),
                                        root / "libanchor.so"])
        item = inspect(root / "libanchor.so", "selected")
        self.stage(root, "LIFT", ["ddisasm", root / "libanchor.so", "--ir", root / "input.gtirb", "-j", "1"])
        ir = gtirb.IR.load_protobuf(root / "input.gtirb")
        record_got_relocations(ir.modules[0], item)
        return flags, ir, item

    def refuse_or_show_relink(self, root, ir, flags, code, check, libs=()):
        """Require refusal; if normalized, print as the library converter does
        (--policy complete --shared no), relink, and let check() show the binding."""
        normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(ir.modules[0].isa))
        manager = PassManager()
        manager.add(normalization)
        try:
            manager.run(ir)
        except ValueError as error:
            self.assertRegex(str(error), code)
            self.assertEqual(normalization.normalized, 0)
            return
        ir.save_protobuf(root / "normalized.gtirb")
        self.stage(root, "PRINT", ["gtirb-pprinter", "--ir", root / "normalized.gtirb", "--asm",
            root / "normalized.s", "--policy", "complete", "--shared", "no", "--layout"])
        (root / "rewritten").mkdir()
        self.stage(root, "LINK-DSO", flags + [root / "normalized.s", *libs, "-o", root / "rewritten" / "libanchor.so"])
        check(root / "rewritten" / "libanchor.so")
        self.fail("normalized instead of refusing with " + code)

    def test_relative_got_rejects_got_cell_that_forwards_to_import(self):
        # target_slot is a LOCAL GOT cell holding &external_value (ABS64), and
        # DDisasm forwards it to external_value. Printing :got:target_slot gives
        # :got:external_value, so the load returned the value, not the address.
        source = ASM.format(extra="").replace(":gotpage_lo15:provider_value", ":gotpage_lo15:target_slot")
        source = source.replace("    ldr x2, [x1]\n    add x0, x0, x2\n", "") + GOT_CELL
        for forwarded in (True, False):
            with self.subTest(forwarded=forwarded), artifact_directory("relative-got-cell-" + str(forwarded)) as root:
                flags, ir, item = self.review_dso(root, source)
                self.assertEqual(sorted(row[1] for row in item["aarch64_got_relocations"]), [257, 1027])
                module = ir.modules[0]
                self.assertEqual(module.aux_data["binaryType"].data, ["DYN", "SHARED"])
                slot = next(module.symbols_named("target_slot"))
                self.assertEqual(module.aux_data["elfSymbolInfo"].data[slot][2], "LOCAL")
                self.assertEqual(module.aux_data["symbolForwarding"].data[slot].name, "external_value")
                self.bind(module, slot, "GLOBAL", "HIDDEN")  # Past the binding rule.
                if not forwarded:  # The GOT-cell check alone must refuse it.
                    del module.aux_data["symbolForwarding"].data[slot]
                (root / "main.c").write_text(GOT_CELL_MAIN)
                self.stage(root, "LINK-MAIN", [CC, "-no-pie", "-rdynamic", root / "main.c",
                    "-L" + str(root), "-lanchor", "-o", root / "main"])
                prefix = ["qemu-aarch64", "-R", "0x40000000000", "-L", "/usr/aarch64-linux-gnu", "-E"]
                baseline = self.stage(root, "RUN-BASELINE", prefix + ["LD_LIBRARY_PATH=" + str(root), root / "main"])
                self.assertEqual(baseline.stdout, b"address\n")

                def same_output(library):
                    rerun = self.stage(root, "RUN-NORMALIZED",
                                       prefix + ["LD_LIBRARY_PATH=" + str(library.parent), root / "main"])
                    self.assertEqual(rerun.stdout, baseline.stdout)
                code = "A64_GOT_RELATIVE_FORWARDED" if forwarded else "A64_GOT_RELATIVE_SECTION"
                self.refuse_or_show_relink(root, ir, flags, code, same_output)

    def test_relative_got_rejects_interp_dso_global_default_target(self):
        # A -shared DSO with PT_INTERP, RELA and no SONAME: DDisasm infers PIE.
        # Its RELATIVE slot names a private label at exported provider_value;
        # relinking :got:provider_value gave GLOB_DAT for it on 1d11897.
        source = ASM.format(extra="").replace(":gotpage_lo15:provider_value", ":gotpage_lo15:.Lbacking")
        source += DEFINED_PROVIDER.replace("provider_value:", ".Lbacking:\nprovider_value:")
        source += '.section .interp,"a",%progbits\n.asciz "/lib/ld-linux-aarch64.so.1"\n'
        for linker, code in (("lld", "A64_GOT_RELATIVE_TARGET_ADDRESS"), ("bfd", "A64_GOT_RELATIVE_BINDING")):
            with self.subTest(linker=linker), artifact_directory("relative-interp-dso-" + linker) as root:
                flags, ir, item = self.review_dso(root, source, linker=linker, soname=False)
                self.assertEqual((item["role"], item["soname"]), ("selected", None))
                self.assertEqual([row[1] for row in item["aarch64_got_relocations"]], [1027])
                self.assertEqual(ir.modules[0].aux_data["binaryType"].data, ["DYN", "PIE"])

                def no_glob_dat(library):
                    rows = inspect(library, "selected")["aarch64_got_relocations"]
                    self.assertNotIn((1025, "provider_value"), [(row[1], row[2]) for row in rows])
                self.refuse_or_show_relink(root, ir, flags, code, no_glob_dat)

    def test_relative_got_rejects_target_in_section_the_printer_skips(self):
        # The complete printer omits .interp and .plt, so :got:symbol printed
        # as 0: the rewritten load returned a pointer outside the library.
        for name, definition in SKIPPED_SECTION_TARGETS.items():
            for linker in ("lld", "bfd"):
                with self.subTest(target=name, linker=linker), \
                        artifact_directory("relative-skipped-{}-{}".format(name, linker)) as root:
                    flags, ir, item = self.review_dso(root, GET_ADDRESS + definition, linker=linker)
                    self.assertEqual([row[1] for row in item["aarch64_got_relocations"]], [1027])
                    module = ir.modules[0]
                    target = next(module.symbols_named(name))
                    self.assertEqual(module.aux_data["elfSymbolInfo"].data[target][2], "LOCAL")
                    self.assertNotIn(target, module.aux_data["symbolForwarding"].data)
                    self.assertEqual(target.referent.address, item["aarch64_got_relocations"][0][3])
                    self.bind(module, target, "GLOBAL", "HIDDEN")  # Past the binding rule.
                    (root / "main.c").write_text(IN_LIBRARY_MAIN)
                    self.stage(root, "LINK-MAIN", [CC, "-fPIC", "-pie", root / "main.c",
                        "-L" + str(root), "-lanchor", "-ldl", "-o", root / "main"])
                    prefix = ["qemu-aarch64", "-R", "0x40000000000", "-L", "/usr/aarch64-linux-gnu", "-E"]
                    baseline = self.stage(root, "RUN-BASELINE",
                                          prefix + ["LD_LIBRARY_PATH=" + str(root), root / "main"])
                    self.assertEqual(baseline.stdout, b"in library\n")

                    def same_output(library):
                        rerun = self.stage(root, "RUN-NORMALIZED",
                                           prefix + ["LD_LIBRARY_PATH=" + str(library.parent), root / "main"])
                        self.assertEqual(rerun.stdout, baseline.stdout)
                    self.refuse_or_show_relink(root, ir, flags, "A64_GOT_RELATIVE_SECTION", same_output)

    def test_relative_got_rejects_name_that_is_not_one_assembler_symbol(self):
        # The patch text names the target; "sample+0" parses as sample + 0,
        # which is the other object eight bytes later.
        source = ASM.format(extra="").replace("provider_value", '"sample+0"') + ARITHMETIC_NAME
        for linker in ("lld", "bfd"):
            with self.subTest(linker=linker), artifact_directory("relative-arithmetic-name-" + linker) as root:
                _, ir, item = self.review_dso(root, source, linker=linker)
                module = ir.modules[0]
                target = next(module.symbols_named("sample+0"))
                other = next(module.symbols_named("sample"))
                self.assertNotEqual(target.referent.address, other.referent.address)
                self.assertEqual([(row[1], row[3]) for row in item["aarch64_got_relocations"]],
                                 [(1027, target.referent.address)])
                self.bind(module, target, "GLOBAL", "HIDDEN")  # Past the binding rule.
                normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(module.isa))
                manager = PassManager()
                manager.add(normalization)
                try:
                    manager.run(ir)
                except ValueError as error:
                    self.assertRegex(str(error), "A64_GOT_RELATIVE_NAME")
                    continue
                # Normalized: show which object the two :got: operands bind.
                operands = [expr for interval in module.byte_intervals if interval.section.name == ".text"
                            for expr in interval.symbolic_expressions.values()
                            if isinstance(expr, gtirb.SymAddrConst)
                            and gtirb.SymbolicExpression.Attribute.GOT in expr.attributes]
                self.assertEqual([(expr.symbol.referent.address, expr.offset) for expr in operands],
                                 [(target.referent.address, 0)] * 2)
                self.fail("normalized instead of refusing with A64_GOT_RELATIVE_NAME")

    def test_relative_got_rejects_name_shared_with_another_object(self):
        # Another object also named provider_value (say, a translation unit's
        # static): the name alone does not identify the target.
        for stored in (True, False):
            with self.subTest(stored=stored), artifact_directory("relative-shared-name-" + str(stored)) as root:
                ir, module, offset, target = self.relative_fixture(root, stored=stored)
                anchor = next(module.symbols_named("anchor"))
                twin = gtirb.Symbol(name="provider_value", payload=anchor.referent)
                module.symbols.add(twin)
                module.aux_data["elfSymbolInfo"].data[twin] = module.aux_data["elfSymbolInfo"].data[anchor]
                self.refuse_relative(ir, offset, "A64_GOT_RELATIVE_NAME", stored=stored)

    def test_relative_got_rejects_local_target(self):
        # The printer gives a LOCAL target no .globl/.hidden, and GNU as turns
        # :got:target into .data+8: GNU ld then loads the section start and
        # lld reads past its only GOT entry. 216ab98 refused these inputs.
        for case, exports, source, caller, expected in LOCAL_TARGET_CASES:
            for linker in ("lld", "bfd"):
                with self.subTest(case=case, linker=linker), \
                        artifact_directory("relative-local-{}-{}".format(case, linker)) as root:
                    (root / "exports.map").write_text("{ global: %s; local: *; };\n" % exports)
                    flags, ir, item = self.review_dso(root, source, linker=linker,
                                                      extra=["-Wl,--version-script," + str(root / "exports.map")])
                    rows = item["aarch64_got_relocations"]
                    self.assertTrue(rows and all(row[1] == 1027 for row in rows), rows)
                    module = ir.modules[0]
                    for row in rows:
                        target, = [symbol for symbol in module.symbols if symbol.referent is not None
                                   and getattr(symbol.referent, "address", None) == row[3]
                                   and symbol in module.aux_data["elfSymbolInfo"].data]
                        self.assertEqual(module.aux_data["elfSymbolInfo"].data[target][2], "LOCAL")
                        self.assertNotEqual(row[3], target.referent.section.address, "target starts its section")
                    (root / "main.c").write_text(caller)
                    self.stage(root, "LINK-MAIN", [CC, "-fPIC", "-pie", root / "main.c",
                        "-L" + str(root), "-lanchor", "-o", root / "main"])
                    baseline = self.stage(root, "RUN-BASELINE", QEMU + ["LD_LIBRARY_PATH=" + str(root), root / "main"])
                    self.assertEqual(baseline.stdout, expected)

                    def same_output(library):
                        rerun = self.stage(root, "RUN-NORMALIZED",
                                           QEMU + ["LD_LIBRARY_PATH=" + str(library.parent), root / "main"])
                        self.assertEqual(rerun.stdout, baseline.stdout)
                    code = "A64_GOT_RELATIVE_BINDING" if linker == "bfd" else "A64_GOT_RELATIVE_TARGET_ADDRESS"
                    self.refuse_or_show_relink(root, ir, flags, code, same_output)

    def test_relative_got_rejects_version_and_location_counter_names(self):
        # REVIEW-GOT-3: the printer omits a symbol named like a needed ELF
        # version (GLIBC_2.17), and ":got:." is the location counter. Refused
        # as lifted (LOCAL) and as the accepted GLOBAL HIDDEN shape.
        for name in ("GLIBC_2.17", "."):
            for linker in ("lld", "bfd"):
                local_code = "A64_GOT_RELATIVE_BINDING" if linker == "bfd" else "A64_GOT_RELATIVE_TARGET_ADDRESS"
                for hidden, code in ((False, local_code), (True, "A64_GOT_RELATIVE_NAME")):
                    label = "dot" if name == "." else name.lower()
                    with self.subTest(name=name, linker=linker, hidden=hidden), \
                            artifact_directory("relative-name-{}-{}-{}".format(label, linker, hidden)) as root:
                        source_name = "cell_real" if name == "." else name
                        source = GET_ADDRESS.replace(".Lsource", source_name)
                        libs = []
                        if name == ".":
                            source = source.replace("adr x1, anchor", "adr x1, anchor\n    nop")
                        else:
                            source += USES_LIBC
                            libs = ["-lc"]
                        flags, ir, item = self.review_dso(
                            root, source + NAMED_TARGET.format(name=source_name), linker=linker, libs=libs,
                            rename=("cell_real", ".") if name == "." else None)
                        module = ir.modules[0]
                        target, = module.symbols_named(name)
                        self.assertEqual(target.referent.section.name, ".data")
                        self.assertEqual(module.aux_data["elfSymbolInfo"].data[target][1:4],
                                         ("OBJECT", "LOCAL", "DEFAULT"))
                        self.assertEqual([row[3] for row in item["aarch64_got_relocations"] if row[1] == 1027],
                                         [target.referent.address])
                        needed = module.aux_data["elfSymbolVersions"].data[1].get("libc.so.6", {})
                        self.assertEqual("GLIBC_2.17" in needed.values(), name != ".")
                        if hidden:
                            self.bind(module, target, "GLOBAL", "HIDDEN")
                        (root / "main.c").write_text(WITNESS_MAIN)
                        self.stage(root, "LINK-MAIN", [CC, "-fPIC", "-pie", root / "main.c",
                            "-L" + str(root), "-lanchor", "-ldl", "-o", root / "main"])
                        baseline = self.stage(root, "RUN-BASELINE",
                                              QEMU + ["LD_LIBRARY_PATH=" + str(root), root / "main"])
                        self.assertEqual(baseline.stdout, b"target\n")

                        def same_output(library):
                            rerun = self.stage(root, "RUN-NORMALIZED",
                                               QEMU + ["LD_LIBRARY_PATH=" + str(library.parent), root / "main"])
                            self.assertEqual(rerun.stdout, baseline.stdout)
                        self.refuse_or_show_relink(root, ir, flags, code, same_output, libs=libs)

    def test_relative_got_rejects_target_at_section_boundary(self):
        # REVIEW-2 P2: the addend is both the end of .data (data_end, at_end)
        # and the start of .bss (bss_first). Normalized as :got:bss_first, an
        # object linked after the rewritten one lands between the two: the
        # program exits 64 (GNU ld) or 48 (lld) instead of 16.
        qemu = QEMU[:5]
        for stored in (True, False):
            with self.subTest(stored=stored), artifact_directory("relative-boundary-" + str(stored)) as root:
                (root / "input.s").write_text(BOUNDARY_PIE)
                self.stage(root, "LINK-PIE", [CC, "-fuse-ld=bfd", "-pie", "-nostdlib", "-nostartfiles",
                    "-Wl,-z,separate-code", root / "input.s", "-o", root / "prog"])
                self.assertEqual(subprocess.run(qemu + [root / "prog"], timeout=60).returncode, 16)
                item = loader_got_facts(root / "prog")
                self.assertEqual([row[1] for row in item["aarch64_got_relocations"]], [1027])
                addend = item["aarch64_got_relocations"][0][3]
                self.stage(root, "LIFT", ["ddisasm", root / "prog", "--ir", root / "input.gtirb", "-j", "1"])
                ir = gtirb.IR.load_protobuf(root / "input.gtirb")
                module = ir.modules[0]
                record_got_relocations(module, item)
                data_end = next(module.symbols_named("data_end"))
                bss_first = next(module.symbols_named("bss_first"))
                self.assertTrue(data_end.at_end)
                self.assertEqual(data_end.referent.address + data_end.referent.size, addend)
                self.assertEqual((bss_first.referent.section.name, bss_first.referent.address), (".bss", addend))
                self.assertEqual(module.aux_data["elfSymbolInfo"].data[bss_first][2:4], ("GLOBAL", "HIDDEN"))
                offset = next(iter(module.aux_data["teapotAArch64GotRelocations"].data))
                if not stored:  # The zero-slot form: the pass picks the target by addend.
                    offset.element_id.symbolic_expressions.pop(offset.displacement, None)
                normalization = NormalizeAArch64GotAnchorsPass(GtirbInstructionDecoder(module.isa))
                manager = PassManager()
                manager.add(normalization)
                try:
                    manager.run(ir)
                except ValueError as error:
                    self.assertRegex(str(error), "A64_GOT_RELATIVE_BOUNDARY")
                    self.assertEqual(normalization.normalized, 0)
                    continue
                # Normalized: print and relink as the Exp2 cells do, one object after it.
                ir.save_protobuf(root / "normalized.gtirb")
                self.stage(root, "PRINT", ["gtirb-pprinter", "--ir", root / "normalized.gtirb", "--asm",
                    root / "inst.S", "--policy", "complete", "--shared", "no"])
                self.stage(root, "ASSEMBLE", [CC, "-c", "-Wa,--fatal-warnings", root / "inst.S", "-o", root / "inst.o"])
                (root / "extra.s").write_text(EXTRA_OBJECT)
                self.stage(root, "ASSEMBLE-EXTRA", [CC, "-c", root / "extra.s", "-o", root / "extra.o"])
                exits = {}
                for label, argv in (("pie-bfd", [CC, "-fuse-ld=bfd", "-pie", "-nostdlib", "-nostartfiles"]),
                                    ("exp2-lld", [CC, "-B/usr/lib/llvm-18/bin/", "-fuse-ld=lld",
                                                  "-Wl,-z,separate-code", "-no-pie", "-static",
                                                  "-nostartfiles", "-nostdlib"])):
                    relinked = root / ("relinked-" + label)
                    self.stage(root, "LINK-" + label, argv + [root / "inst.o", root / "extra.o", "-o", relinked])
                    exits[label] = subprocess.run(qemu + [relinked], timeout=60).returncode
                self.assertEqual(exits, {"pie-bfd": 16, "exp2-lld": 16})
                self.fail("normalized instead of refusing with A64_GOT_RELATIVE_BOUNDARY")

    def test_relative_got_rejects_undefined_target(self):
        def mutate(module, facts, offset, stored):
            info = module.aux_data["elfSymbolInfo"].data
            entry = list(info[stored.symbol]); entry[4] = 0
            info[stored.symbol] = tuple(entry)
        self.relative_refusal(mutate, "A64_GOT_RELATIVE_BINDING")

    def test_relative_got_rejects_tls_target(self):
        def mutate(module, facts, offset, stored):
            info = module.aux_data["elfSymbolInfo"].data
            entry = list(info[stored.symbol]); entry[1] = "TLS"
            info[stored.symbol] = tuple(entry)
        self.relative_refusal(mutate, "A64_GOT_RELATIVE_BINDING")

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

"""A program-local signal_handler and the runtime's handler stay distinct after linking."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import capstone
import gtirb
import gtirb_rewriting
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection


@unittest.skipUnless(all(shutil.which(tool) for tool in
                        ("gcc", "g++", "cmake", "ddisasm", "gtirb-pprinter", "ld.lld")),
                     "native toolchain, frontend, printer and linker required")
class RuntimeLocalLinkTests(unittest.TestCase):
    def test_program_calls_and_runtime_references_reach_their_own_handlers(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(argv):
                result = subprocess.run(list(map(str, argv)), cwd=repo, text=True,
                                        capture_output=True, timeout=180,
                                        env={**os.environ, "ASAN_OPTIONS":
                                             "detect_leaks=0:verify_asan_link_order=false"})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return result.stdout.strip()

            source = root / "program.c"
            source.write_text('''
static volatile int received;
__attribute__((noinline)) static void signal_handler(int value) { received += value; }
void (*volatile program_handler)(int) = signal_handler;
int main(void) {
    signal_handler(7);
    program_handler(11);
    return received != 18;
}
''')
            original = root / "original"
            run(["gcc", "-O0", "-fno-pie", "-no-pie", "-Wl,--emit-relocs", source, "-o", original])
            runtime = root / "runtime"
            run(["cmake", "-S", repo / "libcheckpoint", "-B", runtime,
                 "-DCHECKPOINT_ARCH=x86_64", "-DTEAPOT_DIFT_LAYOUT=x64-la48-asan-new",
                 "-DTEAPOT_ENABLE_COVERAGE=OFF", "-DTEAPOT_BUILD_NESTED_RUNTIME=OFF",
                 "-DBUILD_TESTING=OFF"])
            run(["cmake", "--build", runtime, "--target", "checkpoint", "--parallel", "2"])
            component = root / "component"
            externals = []
            for library in ("libc.so.6", "ld-linux-x86-64.so.2"):
                externals += ["--external", run(["gcc", "-print-file-name=" + library])]
            run([sys.executable, repo / "experiments/reusable_libraries/rewrite_components.py",
                 "--executable", original, "--out", component, "--cache", root / "cache",
                 "--converter", repo / "tools/sharedlib/convert.py", "--teapot", repo,
                 "--rewriting", Path(gtirb_rewriting.__file__).parent,
                 "--runtime-contract", runtime / "libcheckpoint.contract.json",
                 "--ddisasm", shutil.which("ddisasm"), "--pprinter", shutil.which("gtirb-pprinter"),
                 "--cc", "gcc", "--mode", "x64", "--jobs", "1", "--preserve-weak-imports", *externals])
            manifest = json.loads((component / "components.json").read_text())
            entry = Path(manifest["components"][0]["cache_path"])
            lifted = gtirb.IR.load_protobuf(entry / "lift.gtirb").modules[0]
            local, = lifted.symbols_named("signal_handler")
            self.assertEqual(lifted.aux_data["elfSymbolInfo"].data[local][2], "LOCAL")
            rewritten = gtirb.IR.load_protobuf(entry / "instrumented.gtirb").modules[0]
            renamed = next(s.name for s in rewritten.symbols if s.uuid == local.uuid)
            self.assertNotEqual(renamed, "signal_handler")
            linked = root / "linked"
            run(["g++", "-fuse-ld=lld", "-no-pie", "-nostartfiles", "-Wl,--emit-relocs",
                 "-Wl,-z,noexecstack", "-Wl,-z,separate-code", "-Wl,--no-as-needed", "-fsanitize=address",
                 component / "component-000.o", *[component / p for p in manifest["link_support"]],
                 "-Wl,-T," + str(component / "layout.ld"), runtime / "libcheckpoint.a", "-lm", "-o", linked])
            run([sys.executable, "-m", "tools.sharedlib.validate_linked", "--inputs",
                 component / "inputs.json", linked])
            with linked.open("rb") as stream:
                elf = ELFFile(stream)
                table = elf.get_section_by_name(".symtab")
                own, = table.get_symbol_by_name(renamed)
                handler, = table.get_symbol_by_name("signal_handler")
                self.assertEqual(own["st_info"]["bind"], "STB_LOCAL")
                self.assertEqual(handler["st_info"]["bind"], "STB_GLOBAL")
                self.assertNotEqual(own["st_value"], handler["st_value"])

                # Check the actual call operand and data pointer in the final ELF.
                main, = table.get_symbol_by_name("main")
                text = elf.get_section(main["st_shndx"])
                start = main["st_value"] - text["sh_addr"]
                instructions = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(
                    text.data()[start:start + main["st_size"]], main["st_value"])
                direct_calls = [int(i.op_str, 16) for i in instructions
                                if i.mnemonic == "call" and i.op_str.startswith("0x")]
                # Teapot's direct entry skips the function's indirect-entry marker.
                self.assertTrue(any(own["st_value"] <= target < own["st_value"] + own["st_size"]
                                    for target in direct_calls), (own.entry, direct_calls))
                self.assertNotIn(handler["st_value"], direct_calls)
                pointer, = table.get_symbol_by_name("program_handler")
                data = elf.get_section(pointer["st_shndx"])
                offset = pointer["st_value"] - data["sh_addr"]
                self.assertEqual(int.from_bytes(data.data()[offset:offset + 8], "little"), own["st_value"])

                # The real runtime installer must relocate against the runtime's
                # global handler, not the renamed application-local function.
                setup, = table.get_symbol_by_name("setup_signal_handler")
                references = []
                for section in elf.iter_sections():
                    if isinstance(section, RelocationSection):
                        symbols = elf.get_section(section["sh_link"])
                        for relocation in section.iter_relocations():
                            if setup["st_value"] <= relocation["r_offset"] < setup["st_value"] + setup["st_size"]:
                                references.append(symbols.get_symbol(relocation["r_info_sym"]).name)
                self.assertIn("signal_handler", references)
                self.assertNotIn(renamed, references)
            run([linked])


if __name__ == "__main__":
    unittest.main()

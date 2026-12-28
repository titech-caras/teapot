"""Symbols in the padding behind a section keep their distance to the bytes in front of them."""
import io
from contextlib import redirect_stdout
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb

from teapot.pipeline import TeapotPipeline
from teapot.preprocess.section_padding import SHN_ABS, keep_padding_before_symbols
from teapot.utils.serialization import compact_for_pprinter, save_protobuf_ordered
from runtime_contract_support import fixture_contract

INFO_TYPE = "mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>"

# Without the C library: the exit status says how far behind the array the symbol lies.
PROGRAM = """
__attribute__((aligned(16))) char last[20]%(initializer)s;
__asm__(".globl limit\\n.set limit, last+%(distance)d");
extern char limit[];
int main(void) { return (int)(limit - last); }
"""
COMPILERS = {"x64": ("gcc", []), "riscv64": ("riscv64-linux-gnu-gcc", ["qemu-riscv64"]),
             "aarch64": ("aarch64-linux-gnu-gcc", ["qemu-aarch64"])}
START = {"x64": "call main; mov edi, eax; mov eax, 60; syscall", "aarch64": "bl main; mov x8, 93; svc 0",
         "riscv64": "call main; li a7, 93; ecall"}


def module_with(numbers, *, following=0x1020, use=()):
    """.data at 0x1000 with 20 bytes, then .bss; numbers: {name: (value, type, binding, section number)}."""
    ir = gtirb.IR()
    module = gtirb.Module(name="padding", isa=gtirb.Module.ISA.X64, file_format=gtirb.Module.FileFormat.ELF, ir=ir)
    info = {}
    for number, name, address, contents, size in ((22, ".data", 0x1000, b"\x01" * 20, 20), (23, ".bss", following, b"", 16)):
        section = gtirb.Section(name=name, module=module)
        interval = gtirb.ByteInterval(address=address, contents=contents, size=size, section=section)
        block = gtirb.DataBlock(size=size, byte_interval=interval)
        info[gtirb.Symbol(name=name + "_start", payload=block, module=module)] = (0, "OBJECT", "GLOBAL", "DEFAULT", number)
    for name, (value, kind, binding, number) in numbers.items():
        symbol = gtirb.Symbol(name=name, payload=value, module=module)
        info[symbol] = (0, kind, binding, "DEFAULT", number)
        if name in use:
            data = next(module.symbols_named(".data_start")).referent.byte_interval
            data.symbolic_expressions[0] = gtirb.SymAddrConst(0, symbol)
    module.aux_data["elfSymbolInfo"] = gtirb.AuxData(info, INFO_TYPE)
    return module, {symbol.name: symbol for symbol in module.symbols}


class SectionPaddingTests(unittest.TestCase):
    def test_padding_ends_at_each_symbol(self):
        module, symbols = module_with({"first": (0x1018, "OBJECT", "GLOBAL", 22), "second": (0x101e, "NOTYPE", "GLOBAL", 22),
                                       ".L_1018": (0x1018, "NONE", "LOCAL", 0), "in_bss": (0x1034, "NOTYPE", "GLOBAL", 23),
                                       "empty_section": (0x101e, "OBJECT", "GLOBAL", 30),
                                       "absolute": (0x1018, "NOTYPE", "GLOBAL", SHN_ABS), "thread": (0x1018, "TLS", "GLOBAL", 22)})
        self.assertEqual(keep_padding_before_symbols(module), 5)
        data, bss = (symbols[name].referent.byte_interval for name in (".data_start", ".bss_start"))
        self.assertEqual((data.size, data.initialized_size, bytes(data.contents)), (30, 30, b"\x01" * 20 + bytes(10)))
        self.assertEqual((bss.size, bss.initialized_size), (20, 0))
        for name, interval, end in (("first", data, 24), (".L_1018", data, 24), ("second", data, 30), ("empty_section", data, 30), ("in_bss", bss, 20)):
            block = symbols[name].referent
            self.assertTrue(symbols[name].at_end)
            self.assertEqual((block.byte_interval, block.offset + block.size), (interval, end), name)
        self.assertEqual((symbols["absolute"].value, symbols["thread"].value), (0x1018, 0x1018))

    def test_a_symbol_elsewhere_is_refused_only_if_something_uses_it(self):
        for place in ((0x20000, "NOTYPE", "GLOBAL", 22), (0xf00, "NOTYPE", "GLOBAL", 22), (0xf00, "NOTYPE", "GLOBAL", 30)):
            with self.subTest(place=place):
                module, symbols = module_with({"away": place})
                self.assertEqual(keep_padding_before_symbols(module), 0)
                self.assertEqual(symbols["away"].value, place[0])
                self.assertEqual(module.aux_data["elfSymbolInfo"].data[symbols["away"]][4], SHN_ABS)
                self.assertEqual(symbols[".data_start"].referent.byte_interval.size, 20)
                module, _ = module_with({"away": place}, use=("away",))
                with self.assertRaisesRegex(ValueError, f"uses the symbol away at {place[0]:#x}"):
                    keep_padding_before_symbols(module)

    def test_the_section_number_decides_not_the_address(self):
        # .bss starts right behind .data, so DDisasm binds the symbol of .data to a block of .bss.
        module, symbols = module_with({"limit": (0, "NOTYPE", "GLOBAL", 22)}, following=0x1014)
        block = symbols[".bss_start"].referent
        block.size = 4
        symbols["limit"].referent, symbols["limit"].at_end = block, True
        self.assertEqual(keep_padding_before_symbols(module), 1)
        place = symbols["limit"].referent
        self.assertIs(place.byte_interval, symbols[".data_start"].referent.byte_interval)
        self.assertEqual((place.offset, place.size), (20, 4))

    def check(self, isa, distance, initializer, *link_options):
        compiler, emulator = COMPILERS[isa]
        if not all(shutil.which(tool) for tool in (compiler, "ddisasm", "gtirb-pprinter", *emulator)):
            self.skipTest(f"{compiler}, its emulator, ddisasm and gtirb-pprinter are required")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(*command, status=0):
                result = subprocess.run(command, cwd=root, capture_output=True, text=True, timeout=300)
                self.assertEqual(result.returncode, status, f"{command}\n{result.stdout}\n{result.stderr}")
            syntax = ".intel_syntax noprefix\n" if isa == "x64" else ""
            (root / "start.S").write_text(f"{syntax}.globl _start\n_start: {START[isa]}\n")
            (root / "input.c").write_text(PROGRAM % dict(distance=distance, initializer=initializer))
            flags = ["-nostdlib", "-static", "-no-pie", *(["-Wl,--no-relax"] if isa == "riscv64" else []), *link_options]
            run(compiler, "-O1", "-fno-pie", *flags, "start.S", "input.c", "-o", "input")
            run(*emulator, "./input", status=distance)
            run("ddisasm", "input", "--ir", "lift.gtirb", "-j", "1")
            ir = gtirb.IR.load_protobuf(root / "lift.gtirb")
            with redirect_stdout(io.StringIO()):
                TeapotPipeline(ir, runtime_contract=fixture_contract(isa)).run()
            compact_for_pprinter(ir)
            save_protobuf_ordered(ir, root / "output.gtirb")
            run("gtirb-pprinter", "--ir", "output.gtirb", "--asm", "output.S", "--policy", "complete", "--shared", "no")
            run(compiler, *flags, "-Wl,--unresolved-symbols=ignore-all", "output.S", "-o", "output")
            result = subprocess.run([compiler[:-3] + "nm", "output"], cwd=root, capture_output=True, text=True, check=True)
            address = {line.split()[-1]: int(line.split()[0], 16) for line in result.stdout.splitlines() if len(line.split()) == 3}
            self.assertEqual(address["limit"] - address["last"], distance)

    def test_x64_data(self):
        self.check("x64", 24, " = {1}")

    def test_aarch64_data(self):
        self.check("aarch64", 24, " = {1}")

    def test_riscv64_bss(self):
        self.check("riscv64", 28, "")

    def test_x64_bss(self):
        self.check("x64", 40, "")

    def test_x64_with_relocations(self):
        self.check("x64", 24, " = {1}", "-Wl,--emit-relocs")

    def test_a_symbol_exactly_at_the_end(self):
        self.check("x64", 20, " = {1}")


if __name__ == "__main__":
    unittest.main()

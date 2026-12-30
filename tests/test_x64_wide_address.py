"""An access of a fixed address that has more than 32 bits (MOVABS to or from RAX): LEA cannot make this address."""
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import gtirb
from gtirb_rewriting import Assembler

from teapot.arch.x64.operands import X64OperandMixin

ROOT = Path(__file__).resolve().parents[1]

# A wrong path stores to a fixed address and loads from one, and has a gadget behind that.
PROGRAM = r"""
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
unsigned size = 16;
unsigned char *table, probe[256 * 512];
volatile unsigned char sink;
__attribute__((noinline)) unsigned char look(unsigned char x) {
    unsigned char found = 0;
    if (x < size) {
        __asm__("movb %1, %%al\nmovabsb %%al, 0x7d0000000010\nmovabsb 0x7d0000000011, %%al\nmovb %%al, %0" : "=m"(found) : "m"(x) : "rax", "memory");
        sink &= probe[table[x] * 512];
    }
    return found;
}
int main(int argc, char **argv) {
    unsigned char *page = mmap((void *)0x7d0000000000, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    unsigned char bytes[4];
    int sum = 0;
    page[17] = 7;
    table = calloc(size, 1);
    size_t n = fread(bytes, 1, sizeof bytes, stdin);
    for (size_t i = 0; i < n; i++)
        sum += look(bytes[i]) + page[16];
    printf("%d %d\n", sum, page[16]);
    return 0;
}
"""


class WideAddressTests(unittest.TestCase):
    def assembled(self, text):
        module = gtirb.Module(name="x", isa=gtirb.Module.ISA.X64, file_format=gtirb.Module.FileFormat.ELF)
        assembler = Assembler(module)
        assembler.assemble(".intel_syntax noprefix\n" + text)
        return bytes(assembler.finalize().text_section.data)

    def test_the_address_is_complete(self):
        for value in (0x80000000, 0x800000010, 0x7fff80001234, 0xffffffff7fffffff):
            code = self.assembled(X64OperandMixin.effective_address_snippet("r12", f"[{value:#x}]"))
            self.assertEqual(code, bytes.fromhex("49bc") + value.to_bytes(8, "little"), hex(value))
        for value in (0, 0x1234, 0x7fffffff, 0xffffffff80000000):  # what LEA can make stays as it was
            self.assertEqual(X64OperandMixin.effective_address_snippet("r12", f"[{value:#x}]"), f"lea r12, [{value:#x}]\n")
        self.assertIn("movabs r12, 0x800000000",
                      X64OperandMixin.effective_address_snippet("r12", "fs:[0x800000000]", "r13"))

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("ddisasm", "gtirb-pprinter", "cmake")), "needs the image")
    def test_a_wrong_path_goes_on_behind_the_access(self):
        def run(*command, **options):
            result = subprocess.run([str(part) for part in command], capture_output=True, text=True, timeout=300, cwd=ROOT, **options)
            self.assertEqual(result.returncode, 0, result.stdout[-1000:] + result.stderr[-2000:])
            return result
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "fixed.c").write_text(PROGRAM)
            run("gcc", "-O1", "-no-pie", "-Wl,--emit-relocs", root / "fixed.c", "-o", root / "original")
            run("cmake", "-S", ROOT / "libcheckpoint", "-B", root / "runtime", "-DBUILD_TESTING=OFF")
            run("cmake", "--build", root / "runtime", "--target", "checkpoint", "-j", "2")
            run(sys.executable, "-m", "teapot.components", "--executable", root / "original",
                "--external", "/lib/x86_64-linux-gnu/libc.so.6", "--external", "/lib64/ld-linux-x86-64.so.2",
                "--runtime-contract", root / "runtime/libcheckpoint.contract.json", "--cache", root / "cache",
                "--out", root / "out", "--ddisasm", "ddisasm", "--pprinter", "gtirb-pprinter", "--cc", "gcc")
            run("gcc", "-fuse-ld=lld", "-no-pie", "-nostartfiles", f"-Wl,-T,{root / 'out/layout.ld'}",
                root / "out/component-000.o", f"-L{root / 'runtime'}", "-lcheckpoint", "-lasan", "-o", root / "program")
            given = dict(input="\x03\x70\x04\x71")
            result = run(root / "program", **given)
            self.assertEqual(result.stdout, run(root / "original", **given).stdout)  # the stores are undone
            self.assertRegex(result.stderr, r"(?m)^\[teapot\], 4\d KASPER_MDS")


if __name__ == "__main__":
    unittest.main()

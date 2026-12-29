"""An address that the printer cannot write must stop the rewrite, not become 0."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from teapot.components.common import Unsupported
from teapot.components.rewrite import refuse_missing_addresses

# The start of an empty section: its address is also the start of .got.plt (LLD), which is not printed, or of .sdata (GNU ld).
SOURCE = """
#include <stdio.h>
extern char list_start[];
__asm__(".pushsection .my_list,\\"aw\\",@progbits\\n.globl list_start\\n.p2align 3\\nlist_start:\\n.popsection\\n"
        ".globl first_entry\\nfirst_entry: lui a0,%hi(list_start)\\naddi a0,a0,%lo(list_start)\\nret\\n");
void *first_entry(void);
int value = 7;
int main(void) { printf("%d %d\\n", first_entry() == list_start, value); return 0; }
"""
TOOLS = ("ddisasm", "gtirb-pprinter", "riscv64-linux-gnu-gcc", "qemu-riscv64")


def run(*command):
    return subprocess.run([str(word) for word in command], check=True, capture_output=True, text=True, timeout=60).stdout


class PrintedAddressTests(unittest.TestCase):
    def test_first_place_is_named(self):
        with self.assertRaisesRegex(Unsupported, "PRINTED_WITHOUT_ADDRESS: app: 2 addresses, first: adrp x5, 0 # WARNING"):
            refuse_missing_addresses("app", "main:\n  adrp x5, 0 # WARNING:0: no symbol for address 0x10\n"
                                            "  ldr x5,[x5,0] # WARNING:0: no symbol for address 0x10\n")
        refuse_missing_addresses("app", "main:\n  mov x0, #0\n")

    @unittest.skipUnless(all(map(shutil.which, TOOLS)), "needs the image")
    def test_start_of_an_empty_section(self):
        for linker, printed in (("-Wl,--no-relax-gp", True), ("-fuse-ld=lld", False)):
            with self.subTest(linker=linker), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "main.c").write_text(SOURCE)
                run("riscv64-linux-gnu-gcc", "-B/usr/lib/llvm-18/bin", "-O1", "-no-pie", "-mcmodel=medany", "-Wl,--emit-relocs",
                    linker, "-o", root / "app", root / "main.c")
                run("ddisasm", "--ir", root / "app.gtirb", root / "app")
                run("gtirb-pprinter", "--ir", root / "app.gtirb", "--asm", root / "app.S", "--policy", "complete", "--shared", "no")
                assembly = (root / "app.S").read_text()
                if not printed:
                    with self.assertRaisesRegex(Unsupported, "PRINTED_WITHOUT_ADDRESS"):
                        refuse_missing_addresses("app", assembly)
                    continue
                refuse_missing_addresses("app", assembly)
                # Something between the neighbours of the empty section must not come between the halves of its address.
                run("riscv64-linux-gnu-gcc", "-no-pie", "-nostartfiles", "-Wl,--section-start=.sdata=0x40000", "-o", root / "again",
                    root / "app.S")
                self.assertEqual(run("qemu-riscv64", "-L", "/usr/riscv64-linux-gnu", root / "again"), "1 7\n")


if __name__ == "__main__":
    unittest.main()

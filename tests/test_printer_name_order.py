"""The printer writes the names of one address in the same order in every run, also for very large modules.

The symbols of a large module lie in several memory regions, whose distance is random. A low limit for allocations with
a region of their own (glibc's mmap_threshold) gives a small module the same situation."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import gtirb

from teapot.utils.serialization import save_pprinter_input

BLOCKS = 8000
ROUTES = {
    "one file": {},
    "expressions beside it": dict(max_estimated_bytes=0),
    "bytes and tables beside it": dict(max_estimated_bytes=0, max_protobuf_bytes=0),
    "symbols beside it": dict(max_estimated_bytes=0, max_protobuf_bytes=0, stream_symbols=True),
}


def module_with_aliases():
    ir = gtirb.IR()
    module = gtirb.Module(name="names", isa=gtirb.Module.ISA.X64, file_format=gtirb.Module.FileFormat.ELF,
                          byte_order=gtirb.Module.ByteOrder.Little, ir=ir)
    flag = gtirb.Section.Flag
    section = gtirb.Section(name=".text", module=module,
                            flags={flag.Readable, flag.Executable, flag.Loaded, flag.Initialized})
    interval = gtirb.ByteInterval(address=0x401000, contents=b"\x90" * BLOCKS, section=section)
    info = {}
    for offset in range(BLOCKS):
        block = gtirb.CodeBlock(offset=offset, size=1, byte_interval=interval)
        for alias in range(2 + offset % 3):
            symbol = gtirb.Symbol(name=f"name_{offset * 7919 % BLOCKS}_{alias}", payload=block, module=module)
            info[symbol] = (0, "NOTYPE", "LOCAL", "DEFAULT", 0)
    tables = {
        "elfSymbolInfo": (info, "mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>"),
        "sectionProperties": ({section: (1, 6)}, "mapping<UUID,tuple<uint64_t,uint64_t>>"),
        "binaryType": (["EXEC"], "sequence<string>"),
        "functionEntries": ({}, "mapping<UUID,set<UUID>>"),
        "functionBlocks": ({}, "mapping<UUID,set<UUID>>"),
        "functionNames": ({}, "mapping<UUID,UUID>"),
    }
    module.aux_data.update({name: gtirb.AuxData(data, kind) for name, (data, kind) in tables.items()})
    return ir


@unittest.skipUnless(shutil.which("gtirb-pprinter") and Path("/opt/teapot-frontend/include").is_dir(),
                     "needs the printer of the image")
class PrinterNameOrderTests(unittest.TestCase):
    def test_every_run_and_every_route_gives_the_same_text(self):
        texts = {}
        for route, limits in ROUTES.items():
            with tempfile.TemporaryDirectory() as directory:
                ir, expressions = save_pprinter_input(module_with_aliases(), Path(directory) / "in.gtirb", **limits)
                for run in range(3):
                    out = Path(directory) / f"{run}.S"
                    command = ["gtirb-pprinter", "--ir", ir, "--asm", out, "--policy", "complete", "--shared", "no",
                               "--layout"]
                    if expressions is not None:
                        command += ["--symbolic-expression-sidecar", expressions]
                    if ir.with_suffix(".payload").exists():
                        command = [sys.executable, "-m", "teapot.components.printer_payload", "--ir", ir, "--", *command]
                    result = subprocess.run(command, capture_output=True, text=True,
                                            env={**os.environ, "GLIBC_TUNABLES": "glibc.malloc.mmap_threshold=8192"})
                    self.assertEqual(result.returncode, 0, result.stderr)
                    texts[route, run] = out.read_text()
        first = texts["one file", 0]
        self.assertIn(f"name_{BLOCKS - 1}_1:", first)
        for key, text in texts.items():
            with self.subTest(route=key[0], run=key[1]):
                self.assertTrue(text == first, "the names are in another order")


if __name__ == "__main__":
    unittest.main()

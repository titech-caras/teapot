"""A GCC section-anchor base past the end of .rodata (RV64 nghttp2, freetype): the lift binds it to
.eh_frame_hdr, which gtirb-pprinter skips, so the HI printed as `auipc rd,0` and the link failed."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import gtirb
from elftools.elf.elffile import ELFFile

PPRINTER = os.environ.get("PPRINTER_PATH", "gtirb-pprinter")
CC = "riscv64-linux-gnu-gcc"
FLAGS = ["-march=rv64gc", "-mabi=lp64d", "-nostdlib", "-static", "-no-pie",
         "-Wl,--no-relax,--build-id=none,--eh-frame-hdr"]
# GCC's shape (sfparse.s): `lla s1,.LANCHOR1` then `lw a0,-BIAS(s1 + 4*i)`, where the anchor lies past the end of
# the last .rodata object, here 4 bytes into the 20-byte .eh_frame_hdr that follows .rodata.
SOURCE = """
.option norelax
.text
.globl _start
.type _start,@function
_start:
    .cfi_startproc
    lla s1,.LANCHOR1
    li a0,3
    slli a0,a0,2
    add a0,a0,s1
    {uses}
    li a7,93
    ecall
    .cfi_endproc
.size _start,.-_start
.section .rodata
.align 3
index_tbl: .word 10,20,30,42,50,60,70,80
.set .LANCHOR1,index_tbl+36
"""
GOOD = "lw a0,-36(a0)"
# GCC libarchive's shape: a loop over the last .rodata object ends at a pointer one past it, which is the start of
# .eh_frame_hdr; the pointer is only compared. DDisasm finds the section by following the pointer of the loop back to
# where it is formed; an operation that it does not follow (the OR) hides that.
END_SOURCE = """
.option norelax
.text
.globl _start
.type _start,@function
_start:
    .cfi_startproc
    call sum
    li a7,93
    ecall
    .cfi_endproc
.size _start,.-_start
.type sum,@function
sum:
    .cfi_startproc
    lla t1,index_tbl
    lla t2,.LEND
    li a0,0
1:  lw t0,0(t1)
    add a0,a0,t0
    addi t1,t1,4
    {escape}
    bne t1,t2,1b
    {after}
    ret
    .cfi_endproc
.size sum,.-sum
.section .rodata
.align 3
index_tbl: .word 1,2,3,4,5,6,7,8
.set .LEND,index_tbl+32
"""
HIDDEN_SOURCE = END_SOURCE.replace("    lla t1,index_tbl\n", "    lla t1,index_tbl\n    or t1,t1,zero\n")


@unittest.skipUnless(all(shutil.which(tool) for tool in ("ddisasm", PPRINTER, CC, "qemu-riscv64")),
                     "local frontend/printer, RISC-V toolchain and qemu-riscv64 required")
class RISCV64SkippedAnchorTests(unittest.TestCase):
    def lift(self, root, text):
        source, binary, lift = root / "anchor.S", root / "original", root / "lift.gtirb"
        source.write_text(text)
        subprocess.run([CC, *FLAGS, str(source), "-o", str(binary)], check=True, capture_output=True)
        subprocess.run(["ddisasm", str(binary), "--ir", str(lift), "-j", "1"], check=True, capture_output=True)
        ir = gtirb.IR.load_protobuf(str(lift))
        return binary, ir, ir.modules[0]

    def print_and_link(self, root, ir, name):
        path, assembly, rebuilt = root / f"{name}.gtirb", root / f"{name}.S", root / name
        ir.save_protobuf(str(path))
        subprocess.run([PPRINTER, "--ir", str(path), "--asm", str(assembly), "--policy", "complete"],
                       check=True, capture_output=True)
        link = subprocess.run([CC, *FLAGS, str(assembly), "-o", str(rebuilt)], capture_output=True, text=True)
        return assembly.read_text(), link, rebuilt

    def test_anchor_past_rodata_is_rebound_and_runs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary, ir, module = self.lift(root, SOURCE.format(uses=GOOD))
            self.assertEqual(subprocess.run(["qemu-riscv64", str(binary)], timeout=10).returncode, 42)
            attrs = gtirb.SymbolicExpression.Attribute
            highs = [e for i in module.byte_intervals if i.section.name == ".text"
                     for e in i.symbolic_expressions.values()
                     if isinstance(e, gtirb.SymAddrConst) and {attrs.PCREL, attrs.HI} <= e.attributes]
            # The fixture reproduces the lift: the HI names a data block of .eh_frame_hdr.
            self.assertEqual([(e.symbol.referent.section.name, type(e.symbol.referent)) for e in highs],
                             [(".eh_frame_hdr", gtirb.DataBlock)])
            assembly, link, _ = self.print_and_link(root, ir, "unchanged")
            self.assertRegex(assembly, r"auipc s1,0 # WARNING")
            self.assertNotEqual(link.returncode, 0)

            from teapot.arch.riscv64.skipped_anchors import (
                PRINTER_SKIPPED_SECTIONS, rebind_skipped_anchors, remaining_skipped_highs)
            from teapot.components.validate_linked import validate_linked_riscv_anchors
            ir = gtirb.IR.load_protobuf(str(root / "lift.gtirb"))
            module = ir.modules[0]
            # Unrebound, the component-time check finds the HI the printer would print as 0.
            self.assertEqual([section for section, _ in remaining_skipped_highs(module, PRINTER_SKIPPED_SECTIONS)],
                             [".text"])
            records = rebind_skipped_anchors(module, "__teapot_rv_anchor_test_")
            self.assertEqual([(r["section"], r["delta"], r["uses"]) for r in records], [(".rodata", 36, [-36])])
            self.assertEqual(remaining_skipped_highs(module, PRINTER_SKIPPED_SECTIONS), [])
            assembly, link, rebuilt = self.print_and_link(root, ir, "rebound")
            self.assertNotIn("no symbol for address", assembly)
            self.assertEqual(link.returncode, 0, link.stderr)
            self.assertEqual(subprocess.run(["qemu-riscv64", str(rebuilt)], timeout=10).returncode, 42)
            component = dict(component_id="test", riscv_anchor_rebinds=[dict(records[0], labels=[records[0]["label"]])])
            with rebuilt.open("rb") as stream:
                validate_linked_riscv_anchors(ELFFile(stream), [component])
                component["riscv_anchor_rebinds"][0]["delta"] += 4
                with self.assertRaisesRegex(ValueError, "computes"):
                    validate_linked_riscv_anchors(ELFFile(stream), [component])

    def test_base_without_one_printed_data_section_is_refused(self):
        from teapot.arch.riscv64.skipped_anchors import rebind_skipped_anchors
        for uses, reason in (("mv a0,s1", "no memory access"),  # only passed on, as the exit status
                             (GOOD + "\n    lw a1,4(s1)", "not all in one printed data section")):
            with self.subTest(uses=uses), tempfile.TemporaryDirectory() as directory:
                _, _, module = self.lift(Path(directory), SOURCE.format(uses=uses))
                with self.assertRaisesRegex(ValueError, "RV64_SKIPPED_ANCHOR: .*" + reason):
                    rebind_skipped_anchors(module, "__teapot_rv_anchor_test_")

    def test_end_pointer_that_the_frontend_proves_needs_no_rebind(self):
        from teapot.arch.riscv64.skipped_anchors import rebind_skipped_anchors
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, ir, module = self.lift(root, END_SOURCE.format(escape="", after=""))
            self.assertEqual(rebind_skipped_anchors(module, "__teapot_rv_anchor_test_"), [])
            _, link, rebuilt = self.print_and_link(root, ir, "unchanged")
            self.assertEqual(link.returncode, 0, link.stderr)
            self.assertEqual(subprocess.run(["qemu-riscv64", str(rebuilt)], timeout=10).returncode, 36)

    def test_compared_only_end_pointer_is_rebound_and_runs(self):
        from teapot.arch.riscv64.skipped_anchors import rebind_skipped_anchors
        from teapot.components.validate_linked import validate_linked_riscv_anchors
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary, ir, module = self.lift(root, HIDDEN_SOURCE.format(escape="", after=""))
            self.assertEqual(subprocess.run(["qemu-riscv64", str(binary)], timeout=10).returncode, 36)
            # Default off: the strict rule refuses a base with no access.
            with self.assertRaisesRegex(ValueError, "RV64_SKIPPED_ANCHOR: .*compared only: --riscv64-compared-end-pointers"):
                rebind_skipped_anchors(module, "__teapot_rv_anchor_test_")
            records = rebind_skipped_anchors(module, "__teapot_rv_anchor_test_", compared_end_pointers=True)
            self.assertEqual([(r["lifted_section"], r["section"], r["delta"], r["uses"]) for r in records],
                             [(".eh_frame_hdr", ".rodata", 32, [])])
            assembly, link, rebuilt = self.print_and_link(root, ir, "rebound")
            self.assertNotIn("no symbol for address", assembly)
            self.assertEqual(link.returncode, 0, link.stderr)
            self.assertEqual(subprocess.run(["qemu-riscv64", str(rebuilt)], timeout=10).returncode, 36)
            with rebuilt.open("rb") as stream:
                validate_linked_riscv_anchors(ELFFile(stream), [dict(
                    component_id="test", riscv_anchor_rebinds=[dict(records[0], labels=[records[0]["label"]])])])
        # Stored (in the loop or after it), or added to a copy of itself, as well as compared: refused.
        for escape, after in (("sd t2,-8(sp)", ""), ("mv t3,t2\n    add t4,t2,t3", ""), ("", "sd t2,-8(sp)")):
            with self.subTest(escape=escape, after=after), tempfile.TemporaryDirectory() as directory:
                _, _, module = self.lift(Path(directory), HIDDEN_SOURCE.format(escape=escape, after=after))
                with self.assertRaisesRegex(ValueError, "RV64_SKIPPED_ANCHOR: .*escapes"):
                    rebind_skipped_anchors(module, "__teapot_rv_anchor_test_", compared_end_pointers=True)


if __name__ == "__main__":
    unittest.main()

"""Frontend-materialized RV64 pages get "addi rd,rd,%pcrel_lo" and run correctly when moved.

Needs a DDisasm with --riscv-spill-materialize-sha256 (DDISASM), gtirb-pprinter,
riscv64-linux-gnu-gcc and qemu-riscv64 (QEMU); skipped otherwise.
"""
from contextlib import redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import json

import gtirb
from gtirb_rewriting import PassManager
from gtirb_rewriting.abi import _ABIS

from teapot.arch import RISCV64Architecture
from teapot.utils.decoder import CachedGtirbInstructionDecoder

DDISASM = os.environ.get('DDISASM', 'ddisasm')
PPRINTER = os.environ.get('PPRINTER_PATH', 'gtirb-pprinter')
QEMU = os.environ.get('QEMU', 'qemu-riscv64-static')
LAYOUT = """ENTRY(_start)
SECTIONS {
  .text 0x10000 : { *(.text) }
  .data DATA : { *(.data) }
  /DISCARD/ : { *(.riscv.attributes) *(.comment) *(.note*) }
}
"""
# The spilled page reaches a callee as its argument; exit 0 iff both reads see the magic.
SOURCE = """.option norvc
.text
.globl _start
_start:
call check
li a7,93
ecall
check:
addi sp,sp,-32
sd ra,24(sp)
sd s1,16(sp)
.Lhi: auipc a0,%pcrel_hi(target)
sd a0,8(sp)
ld s1,%pcrel_lo(.Lhi)(a0)
ld a0,8(sp)
call user
li t0,0x1122334455667788
xor a0,a0,t0
xor s1,s1,t0
or a0,a0,s1
ld ra,24(sp)
ld s1,16(sp)
addi sp,sp,32
ret
user:
ld a0,%pcrel_lo(.Lhi)(a0)
ret
.data
.p2align 3
.zero 72
target: .dword 0x1122334455667788
"""


class RiscvMaterializePagesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for tool in (DDISASM, PPRINTER, QEMU, 'riscv64-linux-gnu-gcc'):
            if shutil.which(tool) is None:
                raise unittest.SkipTest(tool + ' is required')

    def link(self, root, name, text, data):
        (root / f'{name}.S').write_text(text)
        (root / f'{name}.ld').write_text(LAYOUT.replace('DATA', data))
        subprocess.run(['riscv64-linux-gnu-gcc', '-march=rv64gc', '-mabi=lp64d', '-nostdlib', '-static',
                        '-Wl,--no-relax', f'-Wl,-T,{root / (name + ".ld")}', str(root / f'{name}.S'),
                        '-o', str(root / name)], check=True, capture_output=True)
        return root / name

    def lift(self, root, source=SOURCE):
        binary = self.link(root, 'bin', source, '0x20000')
        self.assertEqual(subprocess.run([QEMU, str(binary)]).returncode, 0)
        digest = hashlib.sha256(binary.read_bytes()).hexdigest()
        result = subprocess.run([DDISASM, str(binary), '--ir', str(root / 'in.gtirb'), '-j', '1',
                                 '--riscv-spill-materialize-sha256', digest], capture_output=True, text=True)
        if result.returncode and 'unrecognised option' in result.stderr:
            self.skipTest('DDisasm lacks --riscv-spill-materialize-sha256')
        self.assertEqual(result.returncode, 0, result.stderr)
        return gtirb.IR.load_protobuf(str(root / 'in.gtirb'))

    def materialize(self, ir):
        from teapot.passes.preprocessing.riscv64_materialize_pages_pass import RISCV64MaterializePagesPass
        module = ir.modules[0]
        arch = RISCV64Architecture()
        arch.register_abi(_ABIS)
        normalization = RISCV64MaterializePagesPass(CachedGtirbInstructionDecoder(module.isa), arch)
        passes = PassManager()
        passes.add(normalization)
        with redirect_stdout(io.StringIO()):
            passes.run(ir)
        return normalization

    def test_moved_program_reads_the_target(self):
        self.check_moved(SOURCE)

    def test_moved_program_reads_through_a_got_page(self):
        self.check_moved(SOURCE.replace('%pcrel_hi(target)', '%got_pcrel_hi(target)')
                         .replace('ld s1,%pcrel_lo(.Lhi)(a0)', 'ld s1,%pcrel_lo(.Lhi)(a0)\nld s1,0(s1)')
                         .replace('ld a0,%pcrel_lo(.Lhi)(a0)\nret', 'ld a0,%pcrel_lo(.Lhi)(a0)\nld a0,0(a0)\nret'))

    def check_moved(self, source):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ir = self.lift(root, source)
            module = ir.modules[0]
            [high] = module.aux_data['riscvMaterializedPcrelPages'].data
            self.assertEqual(self.materialize(ir).materialized, 1)
            self.assertNotIn((high, high, 'materialized page'),
                             [tuple(r) for r in module.aux_data['riscvUnresolvedPcrelReferences'].data])
            ir.save_protobuf(str(root / 'out.gtirb'))
            subprocess.run([PPRINTER, '--ir', str(root / 'out.gtirb'), '--asm', str(root / 'out.S')],
                           check=True, capture_output=True)
            moved = self.link(root, 'moved', (root / 'out.S').read_text(), '0x23458')
            self.assertEqual(subprocess.run([QEMU, str(moved)]).returncode, 0)

    def check_ignored(self, source, cases):
        """cases: (completed address, None if admitted or the reason) for one ignored access of the lifted page"""
        from tools.sharedlib import convert as converter
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            module = self.lift(root, source).modules[0]
            [(high, target)] = module.aux_data['riscvMaterializedPcrelPages'].data.items()
            hi = next(bi.symbolic_expressions[high - bi.address] for bi in module.byte_intervals
                      if bi.address is not None and high - bi.address in bi.symbolic_expressions)
            page = hi.symbol.referent.address + hi.offset
            code = next(iter(module.code_blocks_on(high))).byte_interval
            words = {code.address + o: int.from_bytes(code.contents[o:o + 4], 'little') for o in range(0, code.size, 4)}
            # The low halves: ld with the page's displacement (.option norvc).
            lows = [a for a, w in words.items() if w & 0x707f == 0x3003 and w >> 20 == (target - page) & 0xfff]
            keys = root / 'keys.json'
            keys.write_text(json.dumps(['a' * 64]))
            item = dict(path='/fixture', sha256='a' * 64, machine='EM_RISCV')
            with patch.dict(os.environ, TEAPOT_RV_SPILL_GUESS_KEYS=str(keys)):
                for other, reason in cases(high, target):
                    warning = (f'WARNING: materialized RISC-V AUIPC page at 0x{high:x}: '
                               f'target 0x{target:x} (tier 0), page 0x{page:x} = target; '
                               f'lows{"".join(f" 0x{low:x}" for low in lows)}; ignored 0x{high + 4:x}->0x{other:x}; '
                               'replaces: test; target certain by 0x1;')
                    with self.subTest(other=other):
                        if reason is None:
                            converter.validate_materialized_page_warning(module, item, warning)
                        else:
                            with self.assertRaisesRegex(converter.Unsupported, reason):
                                converter.validate_materialized_page_warning(module, item, warning)

    def test_converter_admits_a_foreign_access_of_a_certain_page(self):
        # The low half on the straight line behind the AUIPC fixes the page's one displacement.
        self.check_ignored(SOURCE, lambda high, target: (
            (target + 1, None), (0, None), (0x30000, None),
            (0x10000, 'named address outside the target section')))

    def test_converter_needs_a_certain_page(self):
        # Every low half sits behind a branch: the text of the warning proves nothing.
        self.check_ignored(SOURCE.replace('ld s1,', 'beqz sp,1f\n1: ld s1,'), lambda high, target: (
            (target + 1, None), (0, 'outside the target section')))

    def test_the_page_must_survive_until_the_low_half(self):
        # The instruction between the AUIPC and its low half is replaced in the lifted bytes.
        from tools.sharedlib.convert import certain_page_target
        with tempfile.TemporaryDirectory() as directory:
            module = self.lift(Path(directory)).modules[0]
            [(high, target)] = module.aux_data['riscvMaterializedPcrelPages'].data.items()
            interval = next(iter(module.code_blocks_on(high))).byte_interval
            offset, low = high - interval.address + 4, high + 8
            for word, certain in ((0x00a13423, True),    # sd a0,8(sp): reads the page
                                  (0x00000013, True),    # nop
                                  (0x00050593, True),    # mv a1,a0
                                  (0x00813503, False),   # ld a0,8(sp)
                                  (0x00050513, False),   # mv a0,a0
                                  (0x00010463, False),   # beqz sp,.+8
                                  (0x008000ef, False),   # jal .+8
                                  (0x00100073, False)):  # ebreak
                with self.subTest(word=hex(word)):
                    code = bytearray(interval.contents)
                    code[offset:offset + 4] = word.to_bytes(4, 'little')
                    interval.contents = bytes(code)
                    self.assertEqual(certain_page_target(module, high, target, [low]), certain)
                    self.assertFalse(certain_page_target(module, high, target + 8, [low]))
                    self.assertFalse(certain_page_target(module, high, target, [low + 4]))

    def test_missing_refusal_row_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            ir = self.lift(Path(directory))
            ir.modules[0].aux_data['riscvUnresolvedPcrelReferences'].data = []
            with self.assertRaisesRegex(ValueError, 'lacks its frontend refusal row'):
                self.materialize(ir)


if __name__ == '__main__':
    unittest.main()

"""LLVM high-byte tag extraction must survive allocation to REX-only GPRs."""
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from teapot.arch import X64Architecture
from teapot.passes.text.dift.x64 import X64TextDiftPropagationLLVMPass

class HighByteReplayTest(unittest.TestCase):
    def test_byte_one_extraction_preserves_flags_source_and_stack(self):
        arch=X64Architecture()
        p=X64TextDiftPropagationLLVMPass(SimpleNamespace(abi=arch.abi),None,None,arch,
                                       dift_layout=SimpleNamespace(xor_mask=0))
        p.rewriting_ctx=SimpleNamespace(_abi=arch.abi)
        for source in 'abcd':
            for width,destination in [('l','esi'),('q','rsi'),('w','si')]:
                with self.subTest(source=source,width=width), tempfile.TemporaryDirectory() as tmp:
                    body=(f'movabsq $0x123456789abca55a, %r{source}x\n'
                          'movq $0x76543210, -8(%rsp)\nxorq %rsi, %rsi\nstc\n'
                          f'movzb{width} %{source}h, %{destination}\n'
                          'setc carry(%rip)\nsetz zero(%rip)\n'
                          f'movq %r{source}x, source_after(%rip)\n'
                          'movq %rsi, result(%rip)\nmovq -8(%rsp), %rsi\nmovq %rsi, redzone_after(%rip)\n')
                    usage=p._get_register_usage(body)
                    patch=p._build_optimized_dift_values_patch(body,usage)
                    asm=patch(SimpleNamespace(scratch_registers=[arch.abi.get_register(n) for n in ['r12','r13']]))
                    root=Path(tmp)
                    (root/'probe.S').write_text('.text\n.globl probe\nprobe:\npushq %r12\npushq %r13\n'+asm+'\npopq %r13\npopq %r12\nret\n.section .note.GNU-stack,"",@progbits\n')
                    (root/'main.c').write_text('''#include <stdint.h>
uint64_t old_rsp, result, source_after, redzone_after;
unsigned char scratchpad[1048576] __attribute__((aligned(16))),carry,zero;
extern void probe(void);
int main(void) { probe(); return result!=0xa5 || source_after!=0x123456789abca55aULL || carry!=1 || zero!=1 || redzone_after!=0x76543210; }
''')
                    built=subprocess.run(['gcc','-no-pie',str(root/'main.c'),str(root/'probe.S'),'-o',str(root/'probe')],capture_output=True,text=True)
                    self.assertEqual(built.returncode,0,built.stderr)
                    self.assertNotIn('tmpr',asm)
                    self.assertNotRegex(asm,r'%[abcd]h\b')
                    self.assertEqual(subprocess.run([str(root/'probe')]).returncode,0)

if __name__=='__main__':unittest.main()

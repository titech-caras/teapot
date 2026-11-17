"""LLVM high-byte replay instructions must retain a legal x86 encoding."""
from types import SimpleNamespace
from pathlib import Path
import subprocess,tempfile,unittest
from unittest.mock import Mock
import gtirb
from gtirb_rewriting import Assembler
from teapot.arch import X64Architecture
from teapot.liveness import LiveRegisterManager
from teapot.passes.text.dift.x64 import X64TextDiftPropagationLLVMPass
from test_live_register_preservation import make_module
from test_x64_rep_dift import wrapped_patch

class X64DiftHighByteTests(unittest.TestCase):
 def make_pass(self):
  arch=X64Architecture();d=X64TextDiftPropagationLLVMPass(SimpleNamespace(abi=arch.abi),None,None,arch,dift_layout=SimpleNamespace(xor_mask=0));d.rewriting_ctx=SimpleNamespace(_abi=arch.abi);return arch,d
 def test_extended_scratch_does_not_leave_high_byte_placeholder(self):
  arch,d=self.make_pass();body='movzbl %ah, %ebx\naddq %rdi, %rbx\n'
  patch=d._build_optimized_dift_values_patch(body,d._get_register_usage(body))
  scratch=[arch.abi.get_register(n) for n in ('r13','r14','r15')][:patch.constraints.scratch_registers]
  text=patch(SimpleNamespace(scratch_registers=scratch))
  self.assertNotIn('tmpr',text)
  _,module,_,_,_=make_module(arch,gtirb.Module.ISA.X64,b'\x90');asm=Assembler(module);asm.assemble(text);self.assertTrue(asm.finalize().text_section.data)
  self.assertEqual(patch.constraints.clobbers_registers,{'rax','rbx'})
 def test_live_allocator_does_not_reuse_fixed_replay_registers(self):
  arch,d=self.make_pass();body='movzbl %ah, %ebx\naddq %rdi, %rbx\n';patch=d._build_optimized_dift_values_patch(body,d._get_register_usage(body))
  mgr=LiveRegisterManager.__new__(LiveRegisterManager);mgr.abi=arch.abi;mgr._free_registers_ordered=Mock(return_value=[arch.abi.get_register(n) for n in ('rax','rbx','r13')]);mgr.live_registers=Mock(return_value={arch.abi.flag_register()})
  decorated=mgr.allocate_registers(None,None,0)(patch);allocation=arch.abi._allocate_patch_registers(decorated.constraints);text=decorated(SimpleNamespace(scratch_registers=allocation.scratch_registers.copy()))
  self.assertIn('addq %r13, %rbx',text);self.assertIn('movzbl %ah, %ebx',text)
 def test_all_legacy_high_bytes_preserve_values_and_flags(self):
  arch,d=self.make_pass()
  for src,high,dst in [('rax','ah','rbx'),('rbx','bh','rcx'),('rcx','ch','rdx'),('rdx','dh','rax')]:
   with self.subTest(source=high),tempfile.TemporaryDirectory() as td:
    p=Path(td);body=f'movabsq $0x12345678abcdef55, %{src}\ncmpq %{src}, %{src}\nmovzbl %{high}, %e{dst[1:]}\nmovq %{dst}, output(%rip)\nsete output+8(%rip)\n'
    patch=d._build_optimized_dift_values_patch(body,d._get_register_usage(body));text=wrapped_patch(arch,patch)
    (p/'patch.S').write_text('.text\n.globl probe\nprobe:\n'+text+'\nret\n.section .note.GNU-stack,"",@progbits\n')
    (p/'main.c').write_text('char scratchpad[1048576] __attribute__((aligned(16))); unsigned long old_rsp; unsigned long output[2]; void probe(void); int main(void){probe();return output[0]!=239 || output[1]!=1;}')
    r=subprocess.run(['cc','-no-pie',str(p/'patch.S'),str(p/'main.c'),'-o',str(p/'test')],capture_output=True,text=True);self.assertEqual(r.returncode,0,r.stderr);self.assertEqual(subprocess.run([str(p/'test')]).returncode,0)
if __name__=='__main__':unittest.main()

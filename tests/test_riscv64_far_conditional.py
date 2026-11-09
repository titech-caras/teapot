"""Conditional branches beyond assembler branch+JAL range must be relaxed."""
import unittest
import tempfile
import subprocess
from pathlib import Path
import gtirb
from gtirb_rewriting.abi import _ABIS
from gtirb_rewriting.decoder import GtirbInstructionDecoder
from teapot.arch.riscv64.architecture import RISCV64Architecture
from teapot.datacls.copied_section_mapping import CopiedSectionMapping


def fixture():
    ir=gtirb.IR()
    m=gtirb.Module(name='far-conditional',isa=gtirb.Module.ISA.ValidButUnsupported,
        file_format=gtirb.Module.FileFormat.ELF,byte_order=gtirb.Module.ByteOrder.Little,ir=ir)
    m.aux_data['archInfo']=gtirb.AuxData({'ISA':'RISCV64'},'mapping<string,string>')
    gtirb.Symbol('scratchpad',payload=gtirb.ProxyBlock(module=m),module=m)
    s=gtirb.Section(name='.text',module=m,flags={gtirb.Section.Flag.Executable,gtirb.Section.Flag.Readable})
    far=2*1024*1024
    bi=gtirb.ByteInterval(address=0x400000,contents=bytes.fromhex('6380070067800000')+bytes(far-8)+bytes.fromhex('67800000'),section=s)
    branch=gtirb.CodeBlock(size=4,byte_interval=bi)
    fall=gtirb.CodeBlock(size=4,offset=4,byte_interval=bi)
    gtirb.DataBlock(size=far-8,offset=8,byte_interval=bi)
    target=gtirb.CodeBlock(size=4,offset=far,byte_interval=bi)
    symbol=gtirb.Symbol('far_target',payload=target,module=m)
    bi.symbolic_expressions[0]=gtirb.SymAddrConst(0,symbol,set())
    ir.cfg.add(gtirb.Edge(branch,target,gtirb.Edge.Label(gtirb.Edge.Type.Branch,conditional=True)))
    ir.cfg.add(gtirb.Edge(branch,fall,gtirb.Edge.Label(gtirb.Edge.Type.Fallthrough)))
    m.aux_data['symbolicExpressionSizes']=gtirb.AuxData({gtirb.Offset(bi,0):4},'mapping<Offset,uint64_t>')
    return ir,m,s,branch,target


class FarConditionalTests(unittest.TestCase):
    def test_far_conditional_uses_register_preserving_long_transfer(self):
        ir,m,s,branch,target=fixture()
        self.assertGreater(target.address-branch.address,1<<20)
        arch=RISCV64Architecture();arch.register_abi(_ABIS)
        adjusted=arch.relax_late_branches(module=m,text_section=s,transient_section=s,
            text_transient_mapping=CopiedSectionMapping({}, {}, {}),landing_pad_targets=set(),
            run_pass_manager=lambda manager,label:manager.run(ir))
        self.assertGreater(adjusted[0],0)
        decoder=GtirbInstructionDecoder(m.isa)
        instructions=[i for b in s.code_blocks for i in decoder.get_instructions(b)]
        self.assertTrue(any(i.mnemonic=='jalr' for i in instructions))
        # No taken-path scratch register may be clobbered without the paired
        # first-spill/restore landing protocol.
        self.assertTrue(any('restore_landing' in symbol.name for symbol in m.symbols))

    def test_post_assembly_audit_rejects_assembler_generated_far_jal(self):
        from teapot.arch.riscv64.relocation_audit import audit_branch_relocations
        with tempfile.TemporaryDirectory() as temp:
            source=Path(temp)/'bad.S';obj=Path(temp)/'bad.o'
            source.write_text('.text\n.globl entry\nentry: beq a5,zero,target\n'
                              '.space 2097152\ntarget: ret\n')
            subprocess.run(['riscv64-linux-gnu-gcc','-c',source,'-o',obj],check=True)
            with self.assertRaisesRegex(ValueError,'final-layout branch range'):
                audit_branch_relocations(obj)

    def test_printed_fixed_fixture_links_beyond_one_mib(self):
        from teapot.arch.riscv64.relocation_audit import audit_branch_relocations
        ir,m,s,branch,target=fixture()
        entry=gtirb.Symbol('entry',payload=branch,module=m)
        m.entry_point=branch
        m.aux_data['elfSymbolInfo']=gtirb.AuxData({entry:(0,'FUNC','GLOBAL','DEFAULT',1)},
            'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
        m.aux_data['functionEntries']=gtirb.AuxData({entry.uuid:{branch}},'mapping<UUID,set<UUID>>')
        m.aux_data['functionBlocks']=gtirb.AuxData({entry.uuid:set(s.code_blocks)},'mapping<UUID,set<UUID>>')
        m.aux_data['functionNames']=gtirb.AuxData({entry.uuid:entry},'mapping<UUID,UUID>')
        m.aux_data['sectionProperties']=gtirb.AuxData({s:(1,6)},'mapping<UUID,tuple<uint64_t,uint64_t>>')
        arch=RISCV64Architecture();arch.register_abi(_ABIS)
        arch.relax_late_branches(module=m,text_section=s,transient_section=s,
            text_transient_mapping=CopiedSectionMapping({}, {}, {}),landing_pad_targets=set(),
            run_pass_manager=lambda manager,label:manager.run(ir))
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);ir.save_protobuf(root/'fixed.gtirb')
            subprocess.run(['gtirb-pprinter','--ir',root/'fixed.gtirb','--asm',root/'fixed.S',
                            '--policy','complete','--shared','no','--layout'],check=True)
            subprocess.run(['riscv64-linux-gnu-gcc','-c',root/'fixed.S','-o',root/'fixed.o'],check=True)
            audit_branch_relocations(root/'fixed.o')
            (root/'support.S').write_text('.bss\n.globl scratchpad\nscratchpad: .zero 2097152\n')
            subprocess.run(['riscv64-linux-gnu-gcc','-B/usr/lib/llvm-18/bin/','-fuse-ld=lld',
                '-nostdlib','-no-pie','-Wl,--no-relax','-Wl,--emit-relocs','-Wl,-e,entry',
                root/'fixed.o',root/'support.S','-o',root/'fixed'],check=True)
            audit_branch_relocations(root/'fixed')


if __name__=='__main__':unittest.main()

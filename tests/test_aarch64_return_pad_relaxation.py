"""A restoring landing must preserve hardware and explicit-LR return markers."""
import unittest
from types import SimpleNamespace
import gtirb
from gtirb_rewriting.abi import _ABIS
from teapot.arch import AArch64Architecture
from teapot.pipeline import TeapotPipeline
from teapot.passes.common.aarch64_preserving_transfers import PreservingTransfers, words
from teapot.passes.common.aarch64_relax_conditional_branches_pass import _BranchTarget, AArch64RelaxConditionalBranchesPass
from gtirb_capstone.instructions import GtirbInstructionDecoder

class ReturnPadRelaxationTests(unittest.TestCase):
    def fixture(self, bti=False):
        arch=AArch64Architecture()
        m=gtirb.Module(name='return-pad',byte_order=gtirb.Module.ByteOrder.Little,
                       isa=gtirb.Module.ISA.ARM64,file_format=gtirb.Module.FileFormat.ELF)
        ir=gtirb.IR(modules=[m]);s=gtirb.Section(name='.teapot_transient',module=m,
                                               flags={gtirb.Section.Flag.Executable})
        marker=words(*( (0xd50324df,arch.MAGIC_WORDS[1]) if bti else arch.MAGIC_WORDS))
        bi=gtirb.ByteInterval(address=0x1000,contents=words(0x94000000)+marker+words(0xd65f03c0),section=s)
        call=gtirb.CodeBlock(offset=0,size=4,byte_interval=bi)
        site=gtirb.CodeBlock(offset=4,size=12,byte_interval=bi)
        target=gtirb.Symbol('resume',payload=site,module=m)
        gtirb.Symbol('scratchpad',payload=gtirb.ProxyBlock(module=m),module=m)
        pipeline=SimpleNamespace(abi=arch.register_abi(_ABIS))
        return ir,m,bi,call,site,target,marker,pipeline

    def test_hardware_return_marker_and_strict_skip(self):
        for bti in (False,True):
            ir,m,bi,call,site,target,marker,pipeline=self.fixture(bti)
            p=PreservingTransfers(m);p.landing(_BranchTarget(target,0,site.address));p.apply({})
            actual=call.offset+call.size
            self.assertEqual(bytes(bi.contents[actual:actual+8]),marker)
            self.assertEqual(TeapotPipeline._verify_copy_return_sites(pipeline,site.section,{site.uuid}),(1,[]))
            bi.contents=bi.contents[:actual+8]+words(0xd503201f)+bi.contents[actual+12:]
            self.assertEqual(len(TeapotPipeline._verify_copy_return_sites(pipeline,site.section,{site.uuid})[1]),1)

    def test_explicit_lr_call_must_name_the_pad(self):
        ir,m,bi,call,site,target,marker,pipeline=self.fixture()
        farsection=gtirb.Section(name='.far',module=m,flags={gtirb.Section.Flag.Executable})
        farbi=gtirb.ByteInterval(address=0x10000000,contents=words(0xd65f03c0),section=farsection)
        far=gtirb.Symbol('callee',payload=gtirb.CodeBlock(size=4,byte_interval=farbi),module=m)
        bi.symbolic_expressions[0]=gtirb.SymAddrConst(0,far)
        m.aux_data['functionEntries']=gtirb.AuxData({},'mapping<UUID,set<UUID>>')
        relax=AArch64RelaxConditionalBranchesPass(GtirbInstructionDecoder(m.isa),direct_pads={})
        relax.begin_module(m,[],None)
        self.assertEqual(TeapotPipeline._verify_copy_return_sites(pipeline,site.section,{site.uuid}),(1,[]))
        ret=bi.symbolic_expressions[call.offset+call.size-8]
        bi.symbolic_expressions[call.offset+call.size-8]=gtirb.SymAddrConst(4,ret.symbol)
        self.assertEqual(len(TeapotPipeline._verify_copy_return_sites(pipeline,site.section,{site.uuid})[1]),1)

    def test_repeated_landing_skips_to_the_original_pad(self):
        for bti in (False, True):
            ir,m,bi,call,site,target,marker,pipeline=self.fixture(bti)
            # A later fixed-point iteration may need another private landing
            # at the same target. The first skip still names the original pad,
            # bypassing the newly inserted landing rather than its marker.
            for _ in range(2):
                p=PreservingTransfers(m)
                p.landing(_BranchTarget(target,0,site.address))
                p.apply({})
            actual=call.offset+call.size
            self.assertEqual(bytes(bi.contents[actual:actual+8]),marker)
            first_skip=bi.symbolic_expressions[actual+8]
            self.assertIs(first_skip.symbol.referent,site)
            self.assertGreater(site.offset,actual+20)
            self.assertEqual(TeapotPipeline._verify_copy_return_sites(
                pipeline,site.section,{site.uuid}),(1,[]))
            # A skip to arbitrary code after the marker remains unsafe.
            bad=gtirb.CodeBlock(offset=site.offset+8,size=4,byte_interval=bi)
            first_skip.symbol.referent=bad
            self.assertEqual(len(TeapotPipeline._verify_copy_return_sites(
                pipeline,site.section,{site.uuid})[1]),1)

if __name__=='__main__':unittest.main()

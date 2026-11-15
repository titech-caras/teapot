import unittest
import gtirb
from gtirb_rewriting.prepare import _assign_integral_symbols
from teapot.preprocess.unused_dynamic_anchors import remove_unused_dynamic_anchors

class DynamicAnchorTest(unittest.TestCase):
    def test_only_unused_local_empty_dynamic_anchor_is_removed(self):
        for referenced in (False, True):
            with self.subTest(referenced=referenced):
                m=gtirb.Module(name='test',isa=gtirb.Module.ISA.ARM64,file_format=gtirb.Module.FileFormat.ELF)
                gtirb.IR(modules=[m])
                s=gtirb.Section(name='.dynamic',module=m)
                bi=gtirb.ByteInterval(address=0x2000,contents=bytes(32),section=s)
                symbol=gtirb.Symbol(name='.L_2000',payload=0x2000,module=m)
                m.aux_data['elfSymbolInfo']=gtirb.AuxData({symbol:(0,'NONE','LOCAL','DEFAULT',0)},'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
                if referenced:
                    other=gtirb.ByteInterval(address=0x3000,contents=bytes(8),section=gtirb.Section(name='.data',module=m))
                    other.symbolic_expressions[0]=gtirb.SymAddrConst(0,symbol)
                self.assertEqual(remove_unused_dynamic_anchors(m),0 if referenced else 1)
                _assign_integral_symbols(m)
                self.assertEqual(bool(bi.blocks),referenced)

"""Module-level limits externalize bytes, opaque auxiliary tables and symbols exactly."""
from pathlib import Path
import os,subprocess,sys,tempfile,struct,uuid,unittest
from unittest.mock import patch
import gtirb
from google.protobuf.message import DecodeError
from test_serialization_sidecar import fixture,restore
from teapot.utils.serialization import save_pprinter_input,save_protobuf_ordered

def payload_restore(ir,path):
 def num(f):return struct.unpack('<Q',f.read(8))[0]
 def text(f):return f.read(num(f)).decode()
 with path.open('rb') as f:
  assert f.read(8)==b'GTIRBPL1'
  for _ in range(num(f)):
   bi=ir.get_by_uuid(uuid.UUID(bytes=f.read(16)));bi.contents=bytearray(f.read(num(f)))
  for _ in range(num(f)):
   id=uuid.UUID(bytes=f.read(16));node=ir if id==ir.uuid else ir.get_by_uuid(id)
   for _ in range(num(f)):
    name=text(f);type_name=text(f);raw=f.read(num(f));from gtirb.proto.AuxData_pb2 import AuxData
    node.aux_data[name]=gtirb.AuxData._from_protobuf(AuxData(type_name=type_name,data=raw),ir)
  if f.peek(8)[:8]==b'GTIRBSY1':
   f.read(8);from gtirb.proto.Symbol_pb2 import Symbol
   for _ in range(num(f)):
    module=ir.get_by_uuid(uuid.UUID(bytes=f.read(16)))
    for _ in range(num(f)):module.symbols.add(gtirb.Symbol._from_protobuf(Symbol.FromString(f.read(num(f))),ir))
  assert not f.read()

def symbol_fixture():
 ir=fixture();m=ir.modules[0];block=next(iter(m.code_blocks))
 # Two labels on one block, one at its end, one integral: the shapes the bridge must restore.
 gtirb.Symbol(name='a_alias',payload=block,module=m);gtirb.Symbol(name='a_end',payload=block,at_end=True,module=m)
 gtirb.Symbol(name='absolute',payload=0x1234,module=m);ir.modules[0].aux_data['opaque']=gtirb.AuxData([1,2,3],'sequence<uint64_t>')
 return ir

def normalized(message):
 for module in message.modules:
  module.symbols.sort(key=lambda x:x.uuid);module.sections.sort(key=lambda x:x.uuid)
  for section in module.sections:
   section.section_flags.sort()
   for bi in section.byte_intervals:bi.blocks.sort(key=lambda b:(b.offset,b.code.uuid,b.data.uuid))
 return message

CHECKER=r'''
#include <gtirb/gtirb.hpp>
#include <fstream>
#include <iostream>
#include <map>
#include <sstream>
int main(int,char** argv){gtirb::Context c;std::ifstream in(argv[1],std::ios::binary);auto ir=gtirb::IR::load(c,in);if(!ir)return 1;
 for(auto& m:(*ir)->modules()){std::map<std::string,std::string> lines;
  for(auto& s:m.symbols()){std::ostringstream o;o<<s.getAtEnd()<<' ';
   if(s.getReferent<gtirb::Node>())o<<"ref "<<uint64_t(*s.getAddress());else if(auto a=s.getAddress())o<<"value "<<uint64_t(*a);lines[s.getName()]=o.str();}
  for(auto& [k,v]:lines)std::cout<<k<<' '<<v<<'\n';
  for(auto& b:m.code_blocks()){std::cout<<"block "<<uint64_t(*b.getAddress());for(auto& s:m.findSymbols(b))std::cout<<' '<<s.getName();std::cout<<'\n';}}}
'''

class PayloadTests(unittest.TestCase):
 def test_roundtrip_bytes_aux_data_and_expressions(self):
  ir=fixture();ir.aux_data['opaque']=gtirb.AuxData('root','string');ir.modules[0].aux_data['opaque']=gtirb.AuxData([1,2,3],'sequence<uint64_t>');expected=ir._to_protobuf()
  with tempfile.TemporaryDirectory() as td:
   compact,se=save_pprinter_input(ir,Path(td)/'test.gtirb',max_estimated_bytes=0,max_protobuf_bytes=0);self.assertEqual(ir.aux_data['opaque'].data,'root');self.assertEqual(ir.modules[0].aux_data['opaque'].data,[1,2,3]);self.assertEqual(sum(len(bi.contents) for m in ir.modules for s in m.sections for bi in s.byte_intervals),32);loaded=gtirb.IR.load_protobuf(compact);payload_restore(loaded,compact.with_suffix('.payload'));restore(loaded,se)
   actual=loaded._to_protobuf()
   for message in [expected,actual]:
    for module in message.modules:
     module.symbols.sort(key=lambda x:x.uuid);module.sections.sort(key=lambda x:x.uuid)
     for section in module.sections:
      section.section_flags.sort()
      for bi in section.byte_intervals:bi.blocks.sort(key=lambda b:(b.offset,b.code.uuid,b.data.uuid))
   self.assertEqual(expected,actual)
 def test_module_error_after_expressions_uses_payload(self):
  ir=fixture();original=ir._to_protobuf
  def bounded():
   if any(bi.contents for m in ir.modules for s in m.sections for bi in s.byte_intervals):raise DecodeError("Error parsing message with type 'gtirb.proto.Module': Wire format was corrupt")
   return original()
  with tempfile.TemporaryDirectory() as td,patch.object(ir,'_to_protobuf',bounded):
   compact,se=save_pprinter_input(ir,Path(td)/'test.gtirb',max_estimated_bytes=0);self.assertTrue(compact.exists());self.assertTrue(compact.with_suffix('.payload').exists())
 def test_valid_residual_always_keeps_historical_protobuf(self):
  ir=fixture()
  with tempfile.TemporaryDirectory() as td:
   # The initial expression estimate forces SE1. Residual export must still
   # attempt the exact historical serializer, without creating a payload.
   compact,se=save_pprinter_input(ir,Path(td)/'test.gtirb',max_estimated_bytes=0)
   self.assertFalse(compact.with_suffix('.payload').exists())
   expected=Path(td)/'historical.gtirb';save_protobuf_ordered(ir,expected)
   self.assertEqual(compact.read_bytes(),expected.read_bytes())
 def test_bytes_only_module_can_use_payload(self):
  ir=fixture()
  for m in ir.modules:
   for s in m.sections:
    for bi in s.byte_intervals:bi.symbolic_expressions={}
  with tempfile.TemporaryDirectory() as td:
   compact,se=save_pprinter_input(ir,Path(td)/'test.gtirb',max_estimated_bytes=0,max_protobuf_bytes=0);self.assertTrue(compact.exists());self.assertTrue(se.exists())

class SymbolStreamTests(unittest.TestCase):
 def test_roundtrip_symbols_after_payload(self):
  ir=symbol_fixture();m=ir.modules[0];before={s.uuid:s for s in m.symbols};expected=ir._to_protobuf()
  with tempfile.TemporaryDirectory() as td:
   compact,se=save_pprinter_input(ir,Path(td)/'test.gtirb',max_estimated_bytes=0,max_protobuf_bytes=0,stream_symbols=True)
   self.assertEqual({s.uuid:s for s in m.symbols},before);self.assertTrue(all(s.module is m for s in m.symbols))
   loaded=gtirb.IR.load_protobuf(compact);self.assertFalse(loaded.modules[0].symbols)
   payload_restore(loaded,compact.with_suffix('.payload'));restore(loaded,se)
   self.assertEqual(normalized(expected),normalized(loaded._to_protobuf()))
 def test_module_error_after_payload_streams_symbols(self):
  ir=symbol_fixture();original=ir._to_protobuf
  def bounded():
   if any(m.symbols for m in ir.modules):raise DecodeError("Error parsing message with type 'gtirb.proto.Module': Wire format was corrupt")
   return original()
  with tempfile.TemporaryDirectory() as td,patch.object(ir,'_to_protobuf',bounded):
   compact,se=save_pprinter_input(ir,Path(td)/'test.gtirb',max_estimated_bytes=0)
   self.assertIn(b'GTIRBSY1',compact.with_suffix('.payload').read_bytes());self.assertEqual(len(ir.modules[0].symbols),5)
 @unittest.skipUnless(Path('/opt/teapot-frontend/include').is_dir(),'needs the pinned printer prefix')
 def test_bridge_restores_symbols_like_native_loader(self):
  # The payload-only export keeps symbols in protobuf (native loader); the
  # symbol stream must leave the loaded IR in the same state, block label order included.
  outputs=[]
  with tempfile.TemporaryDirectory() as td:
   checker=Path(td)/'check';(Path(td)/'check.cpp').write_text(CHECKER)
   subprocess.run(['c++','-std=c++17','-O2','-DGTIRB_WRAP_UTILS_IN_NAMESPACE','-I/opt/teapot-frontend/include',str(Path(td)/'check.cpp'),'-L/opt/teapot-frontend/lib','-lgtirb','-o',str(checker)],check=True)
   for stream in (False,True):
    ir=symbol_fixture();work=Path(td)/str(stream);work.mkdir()
    compact,se=save_pprinter_input(ir,work/'test.gtirb',max_estimated_bytes=0,max_protobuf_bytes=0,stream_symbols=stream)
    r=subprocess.run([sys.executable,'-m','teapot.components.printer_payload','--ir',str(compact),'--',checker.name,str(compact)],capture_output=True,text=True,
                     env={**os.environ,'PATH':td+os.pathsep+os.environ['PATH']})  # by its name, as the documents call the printer
    self.assertEqual(r.returncode,0,r.stderr);outputs.append(r.stdout)
  self.assertEqual(outputs[0],outputs[1]);self.assertEqual(outputs[0].count(' ref '),4);self.assertIn('absolute 0 value 4660',outputs[0]);self.assertIn('a_end 1 ref 4112',outputs[0])

if __name__=='__main__':unittest.main()

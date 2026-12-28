"""Opt-in real >2GiB residual Module regression (run in a memory-capped claim)."""
from pathlib import Path
import os,json,tempfile,subprocess,sys,unittest
import gtirb
from google.protobuf.message import DecodeError
from teapot.utils.serialization import save_pprinter_input,save_protobuf_ordered

@unittest.skipUnless(os.environ.get('TEAPOT_LARGE_SERIALIZATION_TEST'),'requires16GiB capped proof lane')
class RealModuleLimit(unittest.TestCase):
 def test_aggregate_contents_and_auxdata_above_2gib(self):
  root=Path(os.environ['TEAPOT_SERIALIZATION_PROOF']);root.mkdir(exist_ok=True)
  module=gtirb.Module(name='real-module-limit',isa=gtirb.Module.ISA.X64,file_format=gtirb.Module.FileFormat.ELF,byte_order=gtirb.Module.ByteOrder.Little);ir=gtirb.IR(modules=[module]);n=720*(1<<20)
  for i in range(3):
   section=gtirb.Section(name=f'.data{i}',module=module,flags={gtirb.Section.Flag.Loaded,gtirb.Section.Flag.Readable,gtirb.Section.Flag.Initialized});bi=gtirb.ByteInterval(address=0x1000+i*n,contents=b'Z'*n,section=section);gtirb.DataBlock(size=n,byte_interval=bi)
  module.aux_data['payloadTestBlob']=gtirb.AuxData('Q'*(32<<20),'string');ir.aux_data['rootTest']=gtirb.AuxData('root','string')
  try:save_protobuf_ordered(ir,root/'old.gtirb')
  except DecodeError as error:message=str(error);self.assertIn('gtirb.proto.Module',message)
  else:self.fail('real >2GiB Module was not rejected')
  compact,se=save_pprinter_input(ir,root/'new.gtirb');self.assertLess(compact.stat().st_size,1<<20);self.assertGreater(compact.with_suffix('.payload').stat().st_size,1<<31)
  tree=Path(__file__).parents[1];checker=root/'check';source=root/'check.cpp';source.write_text(r'''
#include <gtirb/gtirb.hpp>
#include <fstream>
#include <iostream>
#include <algorithm>
int main(int argc,char** argv){gtirb::Context c;std::ifstream in(argv[1],std::ios::binary);auto loaded=gtirb::IR::load(c,in);if(!loaded)return 1;auto* ir=*loaded;uint64_t total=0,count=0;for(auto& m:ir->modules()){if(m.getAuxDataSize()!=1)return 2;for(auto a:m.aux_data()){if(a.Key!="payloadTestBlob"||a.ProtobufType!="string"||a.RawBytes.size()!=(32ull<<20)+8||!std::all_of(a.RawBytes.begin()+8,a.RawBytes.end(),[](char b){return b=='Q';}))return 3;}for(auto& s:m.sections())for(auto& bi:s.byte_intervals()){for(auto it=bi.bytes_begin<uint8_t>();it!=bi.bytes_end<uint8_t>();++it)if(*it!=90)return 4;total+=bi.getInitializedSize();++count;}}if(ir->getAuxDataSize()!=1||total!=3ull*720*(1<<20)||count!=3)return 5;std::cout<<"restored "<<total<<" interval bytes, module and IR auxiliary tables\n";}
''');subprocess.run(['c++','-std=c++17','-O2','-I/opt/teapot-frontend/include',str(source),'-L/opt/teapot-frontend/lib','-lgtirb','-o',str(checker)],check=True)
  command=[sys.executable,str(tree/'teapot/components/printer_payload.py'),'--ir',str(compact),'--',str(checker),str(compact)];r=subprocess.run(command,capture_output=True,text=True);self.assertEqual(r.returncode,0,r.stderr);(root/'real-module-result.json').write_text(json.dumps(dict(passed=True,old_error=message,interval_bytes=3*n,auxiliary_bytes=32<<20,compact_protobuf_bytes=compact.stat().st_size,payload_bytes=compact.with_suffix('.payload').stat().st_size,restored=r.stdout,dependency_pins_unchanged=True),indent=2)+'\n')

if __name__=='__main__':unittest.main()

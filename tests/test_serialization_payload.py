"""Module-level limits externalize bytes and opaque auxiliary tables exactly."""
from pathlib import Path
import tempfile,struct,uuid,unittest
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
  assert not f.read()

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

if __name__=='__main__':unittest.main()

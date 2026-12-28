"""Versioned same-object COPY aliases pass; missing or unrelated slots refuse."""
import copy,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from teapot.components import common, validate_linked

class Relocations:
 def __getitem__(self,key):return {'sh_flags':2,'sh_link':1}[key]
 def iter_relocations(self):return iter([{'r_info_type':5}])
class ELF:
 def __getitem__(self,key):return 'EM_X86_64'
 def iter_sections(self):return [Relocations()]
 def get_section_by_name(self,name):return SimpleNamespace(iter_tags=lambda:iter([SimpleNamespace(entry=SimpleNamespace(d_tag='DT_NEEDED'),needed='libalias.so')]))

class CopyAliasValidationTests(unittest.TestCase):
 def fixture(self,path):
  original=dict(name='__environ',address=0x1000,section=4,size=8,type='STT_OBJECT',binding='STB_GLOBAL',visibility='STV_DEFAULT',version='VERSION_1',version_library='libalias.so')
  candidate=dict(original,name='environ',binding='STB_WEAK',address=0x2000)
  provider=dict(path=str(path),sha256=common.sha(path),soname='libalias.so',symbols=[dict(original,address=0x3000,version_library=None),dict(candidate,address=0x3000,version_library=None)])
  executable=dict(path='/original',copy_relocations=[dict(symbol=original,provider='libalias.so')])
  return executable,[provider],candidate,[candidate,dict(original,address=0x2000)]
 def validate(self,executable,providers,candidate,symbols,actual=True):
  with patch.object(validate_linked,'RelocationSection',Relocations),patch.object(validate_linked,'dynamic_symbol_records',return_value=(symbols,[],[])),patch.object(validate_linked,'copy_relocation_symbol',return_value=candidate):
   elf=ELF()
   if not actual:elf.iter_sections=lambda:[]
   validate_linked.validate_linked_copies(elf,executable,providers)
 def test_versioned_provider_alias_keeps_the_original_defined_slot(self):
  with tempfile.TemporaryDirectory() as td:
   p=Path(td)/'provider';p.write_bytes(b'fixture provider');self.validate(*self.fixture(p))
 def test_missing_copy_or_unrelated_alias_still_refuses(self):
  mutations={
   'missing_copy':lambda e,p,c,s:(False),
   'missing_original':lambda e,p,c,s:s.pop(),
   'original_elsewhere':lambda e,p,c,s:s[-1].update(address=0x2008),
   'wrong_final_size':lambda e,p,c,s:c.update(size=16),
   'wrong_final_version':lambda e,p,c,s:c.update(version='VERSION_2'),
   'wrong_final_library':lambda e,p,c,s:c.update(version_library='libother.so'),
   'different_provider_object':lambda e,p,c,s:p[0]['symbols'][1].update(address=0x3008),
   'different_provider_version':lambda e,p,c,s:p[0]['symbols'][1].update(version='VERSION_2'),
   'different_provider_library':lambda e,p,c,s:p[0].update(soname='libother.so'),
   'changed_provider_hash':lambda e,p,c,s:p[0].update(sha256='0'*64),
  }
  with tempfile.TemporaryDirectory() as td:
   path=Path(td)/'provider';path.write_bytes(b'fixture provider')
   for name,mutate in mutations.items():
    with self.subTest(name=name):
     e,p,candidate,symbols=self.fixture(path);mutate(e,p,candidate,symbols)
     with self.assertRaises(common.Unsupported):self.validate(e,p,candidate,symbols,actual=name!='missing_copy')

if __name__=='__main__':unittest.main()

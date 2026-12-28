"""A reused lift's undefined duplicate mapping label is not an LSDA identity."""
import unittest
from pathlib import Path
import gtirb
from teapot.components import convert


class ArmLsdaIdentityTests(unittest.TestCase):
    def fixture(self):
        ir = gtirb.IR()
        module = gtirb.Module(name='lsda', isa=gtirb.Module.ISA.ARM64, ir=ir)
        text = gtirb.Section(name='.text', module=module)
        code = gtirb.CodeBlock(size=4, byte_interval=gtirb.ByteInterval(
            address=0x1000, contents=bytes.fromhex('c0035fd6'), section=text))
        section = gtirb.Section(name='.gcc_except_table', flags={gtirb.Section.Flag.Loaded}, module=module)
        data = gtirb.DataBlock(size=4, byte_interval=gtirb.ByteInterval(address=0x2000, contents=bytes(4), section=section))
        wrong = gtirb.Symbol('$d.93', module=module)
        correct = gtirb.Symbol('$d.93', payload=data, module=module)
        directives = [('.cfi_lsda', [28], wrong.uuid)]
        module.aux_data['cfiDirectives'] = gtirb.AuxData({gtirb.Offset(code, 0): directives},
            'mapping<Offset,sequence<tuple<string,sequence<int64_t>,UUID>>>')
        item = dict(path=Path('fixture'), application_fdes=[dict(start=0x1000, lsda=0x2000, lsda_encoding=28)])
        return module, item, directives, wrong, correct

    def test_duplicate_mapping_label_uses_original_fde_address(self):
        module, item, directives, wrong, correct = self.fixture()
        # On the old converter this is the unchanged frontend result, which
        # prints an undefined _disambig_0_ symbol and fails CFI relocation.
        resolver = getattr(convert, 'resolve_arm64_lsda_references', lambda *_: [])
        records = resolver(module, item)
        self.assertEqual(directives[0][2], correct.uuid)
        self.assertEqual(len(records), 1)
        self.assertIsNone(wrong.referent)
        self.assertEqual(resolver(module, item), [])

    def test_missing_address_match_remains_an_error(self):
        module, item, _, _, _ = self.fixture()
        item['application_fdes'][0]['lsda'] = 0x3000
        with self.assertRaises(convert.Unsupported):
            convert.resolve_arm64_lsda_references(module, item)

    def test_valid_reference_is_byte_identical(self):
        module, item, directives, _, correct = self.fixture()
        directives[0] = ('.cfi_lsda', [28], correct.uuid)
        before = module._to_protobuf().aux_data['cfiDirectives'].data
        self.assertEqual(convert.resolve_arm64_lsda_references(module, item), [])
        self.assertEqual(module._to_protobuf().aux_data['cfiDirectives'].data, before)

    def test_other_lsda_names_keep_the_existing_policy(self):
        module, item, directives, _, correct = self.fixture()
        correct.name = '.Lordinary_lsda'
        directives[0] = ('.cfi_lsda', [28], correct.uuid)
        item['application_fdes'] = []
        before = module._to_protobuf().aux_data['cfiDirectives'].data
        self.assertEqual(convert.resolve_arm64_lsda_references(module, item), [])
        self.assertEqual(module._to_protobuf().aux_data['cfiDirectives'].data, before)

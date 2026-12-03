from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import gtirb

from experiments.reusable_libraries import rewrite_components as driver
from tools.sharedlib import convert


class GccRvAuipcDiagnosticsTests(unittest.TestCase):
    def setUp(self):
        self.log = (Path(__file__).parent / 'fixtures/gcc-rv-auipc.stderr').read_text()
        self.item = dict(path='cc1_r', role='executable', machine='EM_RISCV', sha256=convert.GCC_RV_ELF_SHA256)
        self.module = gtirb.Module(name='cc1_r', isa=gtirb.Module.ISA.RISCV64,
                                   file_format=gtirb.Module.FileFormat.ELF)
        gtirb.IR(modules=[self.module])
        self.text = gtirb.Section(name='.text', module=self.module)
        self.data = gtirb.Section(name='.bss', module=self.module)
        self.blocks = {}
        self.anchors = {}
        attrs = gtirb.SymbolicExpression.Attribute
        for address, (original, name, target) in convert.GCC_RV_HIGH.items():
            instruction = self.block(self.text, address, original, gtirb.CodeBlock)
            target_interval = self.block(self.data, target, '00', gtirb.DataBlock)
            target_block, = target_interval.blocks
            symbol = gtirb.Symbol(name, payload=target_block, module=self.module)
            instruction.symbolic_expressions[0] = gtirb.SymAddrConst(0, symbol, {attrs.PCREL, attrs.HI})
            anchor, = instruction.blocks
            self.anchors[address] = gtirb.Symbol(f'.L_{address:x}', payload=anchor, module=self.module)
        for low, (high, original) in convert.GCC_RV_REAL_LOW.items():
            instruction = self.block(self.text, low, original, gtirb.CodeBlock)
            instruction.symbolic_expressions[0] = gtirb.SymAddrConst(0, self.anchors[high], {attrs.PCREL, attrs.LO})
        for (_, user), original in convert.GCC_RV_WARNED_USERS.items():
            self.block(self.text, user, original, gtirb.CodeBlock)

    def block(self, section, address, original, block_type):
        contents = bytes.fromhex(original)
        interval = gtirb.ByteInterval(address=address, contents=contents, section=section)
        block_type(size=len(contents), byte_interval=interval)
        self.blocks[address] = interval
        return interval

    def validate(self, log=None, mapping_proofs=True, component_lift=None):
        # Existing mapping-label evidence is exercised independently in the
        # sharedlib tests and with the original ELF during the full replay.
        names = {line.rsplit(' ', 1)[-1] for line in self.log.splitlines()
                 if 'Moving symbol to first block of section:' in line}
        mapping = {name: {'category': 'unreferenced-mapping-symbol'} for name in names}
        with patch.object(convert, 'frontend_unused_symbol_proofs', return_value=mapping if mapping_proofs else {}):
            text = self.log if log is None else log
            if component_lift is not None:
                return driver.validate_component_frontend(convert, self.module, self.item, component_lift, text, False)
            return convert.validate_frontend_diagnostics(self.module, self.item, text)

    def unresolved_table(self):
        rows = [(high, low, 'multiple reaching definitions') for high, low in convert.GCC_RV_WARNED_USERS]
        table = gtirb.AuxData(rows, 'sequence<tuple<uint64_t,uint64_t,string>>')
        self.module.aux_data['riscvUnresolvedPcrelReferences'] = table
        return table

    def test_component_consumes_only_the_audited_lifts_proved_table(self):
        table = self.unresolved_table()
        with tempfile.TemporaryDirectory() as tmp:
            lifted = Path(tmp) / 'lift.gtirb'
            self.module.ir.save_protobuf(lifted)
            original = lifted.read_bytes()
            with self.assertRaisesRegex(ValueError, 'requires the audited lift'):
                self.validate(component_lift=lifted)
            self.assertEqual(len(table.data), 19)
            with patch.object(driver, 'GCC_RV_AUDITED_LIFT_SHA256', driver.sha(lifted)):
                with self.assertRaises(convert.Unsupported):
                    self.validate(component_lift=lifted, mapping_proofs=False)
                self.assertEqual(len(table.data), 19)
                table.data.reverse()
                self.validate(component_lift=lifted)
            self.assertEqual(table.data, [])
            self.assertEqual(lifted.read_bytes(), original)
            # The 14 symbolic lows and all literal object-field offsets survive.
            self.assertEqual(len([r for r in self.validate() if r['category'] == 'gcc-rv-numeric-auipc-user']), 19)

    def test_component_refuses_inconsistent_tables_without_partial_consumption(self):
        table = self.unresolved_table()
        rows = list(table.data)
        high, low, _ = rows[0]
        for invalid in (rows[:-1], rows + [rows[0]], rows + [(high, low + 2, rows[0][2])],
                        [(high, low, 'multiple completed addresses'), *rows[1:]]):
            with self.subTest(invalid=invalid):
                table.data = list(invalid)
                with self.assertRaisesRegex(ValueError, 'table differs'):
                    self.validate(component_lift=Path('unused'))
                self.assertEqual(table.data, invalid)
        del self.module.aux_data['riscvUnresolvedPcrelReferences']
        with self.assertRaisesRegex(ValueError, 'table differs'):
            self.validate(component_lift=Path('unused'))

    def test_component_leaves_unproved_diagnostics_for_the_gp_pass(self):
        table = self.unresolved_table()
        original = list(table.data)
        self.validate(log='', component_lift=Path('unused'))
        self.assertEqual(table.data, original)

    def test_exact_warnings_and_genuine_lows(self):
        rows = self.validate()
        accepted = {(row['auipc'], row['user']) for row in rows if row['category'] == 'gcc-rv-numeric-auipc-user'}
        self.assertEqual(accepted, set(convert.GCC_RV_WARNED_USERS))
        self.assertEqual(len(accepted), 19)
        self.assertEqual(len(convert.GCC_RV_REAL_LOW), 14)

    def test_changed_identity_or_transcript_still_refuses(self):
        for log in (self.log.replace('0x798c22', '0x798c24', 1), self.log + 'WARNING: extra\n'):
            with self.assertRaises(convert.Unsupported):
                self.validate(log)
        self.item['sha256'] = '0' * 64
        with self.assertRaises(convert.Unsupported):
            self.validate()

    def test_warning_user_must_stay_numeric(self):
        self.blocks[0x798c22].symbolic_expressions[0] = gtirb.SymAddrConst(0, self.anchors[0x798844])
        with self.assertRaises(convert.Unsupported):
            self.validate()

    def test_real_low_must_name_correct_auipc(self):
        attrs = gtirb.SymbolicExpression.Attribute
        self.blocks[0x798848].symbolic_expressions[0] = gtirb.SymAddrConst(
            0, self.anchors[0x79e516], {attrs.LO, attrs.PCREL})
        with self.assertRaises(convert.Unsupported):
            self.validate()

    def test_high_target_and_existing_warning_checks(self):
        with self.assertRaises(convert.Unsupported):
            self.validate(mapping_proofs=False)
        expression = self.blocks[0x798844].symbolic_expressions[0]
        self.blocks[0x798844].symbolic_expressions[0] = gtirb.SymAddrConst(
            4, expression.symbol, expression.attributes)
        with self.assertRaises(convert.Unsupported):
            self.validate()

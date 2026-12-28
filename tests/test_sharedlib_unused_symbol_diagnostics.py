"""Only inert local symbols can bypass the two symbol diagnostics."""
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

import gtirb

from teapot.components import convert as converter


class UnusedSymbolDiagnosticsTests(unittest.TestCase):
    def fixture(self, mapping=False):
        module = gtirb.Module(name='input', isa=gtirb.Module.ISA.RISCV64,
                              file_format=gtirb.Module.FileFormat.ELF)
        gtirb.IR(modules=[module])
        section = gtirb.Section(name='.eh_frame' if mapping else '.text', module=module)
        interval = gtirb.ByteInterval(address=0x10000, contents=bytes(16), section=section)
        block = (gtirb.DataBlock if mapping else gtirb.CodeBlock)(size=16, byte_interval=interval)
        symbol = gtirb.Symbol('$d.1' if mapping else '.L_10004',
                              payload=block if mapping else 0x10004, module=module)
        module.aux_data['elfSymbolInfo'] = gtirb.AuxData(
            {symbol: (0, 'NOTYPE' if mapping else 'NONE', 'LOCAL', 'DEFAULT', 1 if mapping else 0)},
            'mapping<UUID,tuple<uint64_t,string,string,string,uint64_t>>')
        module.aux_data['elfSymbolTabIdxInfo'] = gtirb.AuxData(
            {symbol: [('.symtab', 1)] if mapping else []},
            'mapping<UUID,sequence<tuple<string,uint64_t>>>')
        item = dict(machine='EM_RISCV', path='input', role='executable', entry=0x10000,
                    static_symbols=[], symbols=[])
        text = ('WARNING: Moving symbol to first block of section: $d.1' if mapping else
                'WARNING: Found integral symbol pointing into existing block:.L_10004')
        return module, item, symbol, interval, text

    def test_unused_inferred_integral_label(self):
        module, item, symbol, interval, text = self.fixture()
        proof, = converter.validate_frontend_diagnostics(module, item, text)
        self.assertEqual(proof['category'], 'unreferenced-integral-symbol')
        self.assertEqual(symbol.value, 0x10004)

    def test_both_symbolic_expression_operands_are_references(self):
        for second in (False, True):
            module, item, symbol, interval, text = self.fixture()
            other = gtirb.Symbol('other', payload=0x20000, module=module)
            interval.symbolic_expressions[0] = (gtirb.SymAddrAddr(1, 0, other, symbol)
                                                if second else gtirb.SymAddrConst(0, symbol))
            with self.subTest(second=second), self.assertRaises(converter.Unsupported):
                converter.validate_frontend_diagnostics(module, item, text)

    def test_auxiliary_references_including_unknown_schemas_reject(self):
        for key, value, schema in (
            ('cfiDirectives', 'cfi', 'mapping<Offset,sequence<tuple<string,sequence<int64_t>,UUID>>>'),
            ('symbolForwarding', 'forward', 'mapping<UUID,UUID>'),
            ('customReferences', 'custom', 'sequence<UUID>'),
        ):
            module, item, symbol, interval, text = self.fixture()
            data = ({gtirb.Offset(interval, 0): [('.cfi_lsda', [0], symbol)]} if value == 'cfi'
                    else {symbol: symbol} if value == 'forward' else [symbol.uuid])
            module.aux_data[key] = gtirb.AuxData(data, schema)
            with self.subTest(key=key), self.assertRaises(converter.Unsupported):
                converter.validate_frontend_diagnostics(module, item, text)

    def test_original_exported_missing_and_wrong_address_labels_reject(self):
        for change in ('original', 'exported', 'missing', 'boundary', 'alias'):
            module, item, symbol, interval, text = self.fixture()
            if change == 'original':
                module.aux_data['elfSymbolTabIdxInfo'].data[symbol] = [('.symtab', 1)]
            elif change == 'exported':
                module.aux_data['elfSymbolInfo'].data[symbol] = (0, 'NONE', 'GLOBAL', 'DEFAULT', 0)
            elif change == 'missing':
                module.symbols.remove(symbol)
            elif change == 'boundary':
                symbol.value = 0x10000
            else:
                gtirb.Symbol(symbol.name, payload=0x10004, module=module)
            with self.subTest(change=change), self.assertRaises(converter.Unsupported):
                converter.validate_frontend_diagnostics(module, item, text)

    def test_unused_mapping_requires_input_witness(self):
        module, item, symbol, interval, text = self.fixture(mapping=True)
        with patch.object(converter, 'frontend_mapping_symbol_witness', return_value={}):
            with self.assertRaises(converter.Unsupported):
                converter.validate_frontend_diagnostics(module, item, text)
        with patch.object(converter, 'frontend_mapping_symbol_witness', return_value={'$d.1': [1]}):
            proof, = converter.validate_frontend_diagnostics(module, item, text)
            self.assertEqual(proof['category'], 'unreferenced-mapping-symbol')
            # A duplicate without complete ELF identity bookkeeping is still refused.
            duplicate = gtirb.Symbol(symbol.name, payload=0x10000, module=module)
            interval.symbolic_expressions[0] = gtirb.SymAddrConst(0, duplicate)
            with self.assertRaises(converter.Unsupported):
                converter.validate_frontend_diagnostics(module, item, text)

    def test_riscv_compatibility_isa_uses_arch_info(self):
        module, item, symbol, interval, text = self.fixture(mapping=True)
        module.isa = gtirb.Module.ISA.ValidButUnsupported
        module.aux_data['archInfo'] = gtirb.AuxData({'ISA': 'RISCV64'}, 'mapping<string,string>')
        with patch.object(converter, 'frontend_mapping_symbol_witness', return_value={'$d.1': [1]}):
            proof, = converter.validate_frontend_diagnostics(module, item, text)
            self.assertEqual(proof['category'], 'unreferenced-mapping-symbol')
            module.aux_data['archInfo'].data['ISA'] = 'RISCV32'
            with self.assertRaises(converter.Unsupported):
                converter.validate_frontend_diagnostics(module, item, text)

    def test_referenced_same_name_lsda_does_not_reference_moved_label(self):
        module, item, moved, interval, text = self.fixture(mapping=True)
        section = gtirb.Section(name='.gcc_except_table', module=module)
        data = gtirb.ByteInterval(address=0x20000, contents=bytes(4), section=section)
        actual = gtirb.Symbol(moved.name, payload=gtirb.DataBlock(size=4, byte_interval=data),
                              module=module)
        module.aux_data['elfSymbolInfo'].data[actual] = (0, 'NOTYPE', 'LOCAL', 'DEFAULT', 2)
        module.aux_data['elfSymbolTabIdxInfo'].data[actual] = [('.symtab', 2)]
        interval.symbolic_expressions[0] = gtirb.SymAddrConst(0, actual)
        with patch.object(converter, 'frontend_mapping_symbol_witness',
                          return_value={moved.name: [1]}):
            proof, = converter.validate_frontend_diagnostics(module, item, text)
            self.assertEqual(proof['category'], 'unreferenced-mapping-symbol')
            interval.symbolic_expressions[0] = gtirb.SymAddrConst(0, moved)
            with self.assertRaises(converter.Unsupported):
                converter.validate_frontend_diagnostics(module, item, text)

    def test_input_relocation_blocks_mapping_even_if_ir_lost_reference(self):
        class Section(dict):
            name = '.eh_frame'
        class Table:
            def get_symbol(self, index):
                original = Section(st_value=0xfffc, st_size=0, st_shndx=1,
                                   st_info=dict(type='STT_NOTYPE', bind='STB_LOCAL'))
                original.name = '$d.1'
                return original
        class ELF:
            def get_section_by_name(self, name):
                return Table()
            def get_section(self, index):
                return Section(sh_addr=0x10000, sh_flags=2)
            def iter_sections(self):
                return ()
        module, item, symbol, interval, text = self.fixture(mapping=True)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'input'
            path.touch()
            item['path'] = str(path)
            with patch.object(converter, 'ELFFile', return_value=ELF()):
                self.assertIsNotNone(converter.frontend_mapping_symbol_witness(module, item, [symbol]))
            class Relocations(Section):
                def iter_relocations(self):
                    return iter([dict(r_info_sym=1)])
            relocations = Relocations(sh_link=2)
            elf = ELF()
            elf.iter_sections = lambda: (relocations,)
            elf.get_section = lambda index: (Section(sh_addr=0x10000, sh_flags=2)
                                             if index == 1 else type('Symtab', (), {'name': '.symtab'})())
            with patch.object(converter, 'ELFFile', return_value=elf), \
                    patch.object(converter, 'RelocationSection', Relocations):
                self.assertEqual(converter.frontend_mapping_symbol_witness(module, item, [symbol]), {})


if __name__ == '__main__':
    unittest.main()

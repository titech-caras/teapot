"""A private object can share a global object's spelling in a linked ELF."""
import unittest

import gtirb

from teapot.arch import X64Architecture
from teapot.utils.symbol_references import reference_expression
from test_live_register_preservation import make_module
from test_symbol_references import data_blocks, INFO_TYPE


class GlobalObjectCollisionTests(unittest.TestCase):
    def test_global_reference_disambiguates_private_object(self):
        for attributes in (set(), {gtirb.SymbolicExpression.Attribute.GOT}):
            with self.subTest(attributes=attributes):
                _, module, _, _, _ = make_module(X64Architecture(), gtirb.Module.ISA.X64, b'\xc3')
                first, second = data_blocks(module)
                exported = gtirb.Symbol('f', payload=first, module=module)
                private = gtirb.Symbol('f', payload=second, module=module)
                entries = {exported: (8, 'OBJECT', 'GLOBAL', 'DEFAULT', 1),
                           private: (8, 'OBJECT', 'LOCAL', 'DEFAULT', 1)}
                module.aux_data['elfSymbolInfo'] = gtirb.AuxData(entries, INFO_TYPE)
                original_reference = gtirb.SymAddrConst(4, private)
                expression = gtirb.SymAddrConst(0, exported, attributes)
                self.assertIs(reference_expression(expression), expression)
                self.assertEqual(exported.name, 'f')
                self.assertEqual(list(module.symbols_named('f')), [exported])
                self.assertNotEqual(private.name, 'f')
                self.assertIs(original_reference.symbol, private)
                self.assertIs(private.referent, second)
                self.assertEqual(module.aux_data['elfSymbolInfo'].data[private], entries[private])
                self.assertIs(reference_expression(expression), expression)


if __name__ == '__main__':
    unittest.main()

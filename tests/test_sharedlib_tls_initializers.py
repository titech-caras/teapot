"""TLS pointer initializers may follow named targets across a relayout."""
import copy
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from teapot.components import linked_tls, tls


class TlsInitializerTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def build(self, compiler, name, text, addend=0, retained=True, target='target'):
        source = self.root / (name + '.c')
        source.write_text(f'int {target}(void) {{ return 23; }}\n'
                          'int other(void) { return 29; }\n'
                          '__thread int (*callback)(void) = '
                          f'(int (*)(void))((char *){target} + {addend});\n'
                          '__thread unsigned long literal = 0x12345678;\n'
                          '__thread int zero;\n'
                          'int main(void) { return 0; }\n')
        output = self.root / name
        subprocess.run([compiler, '-O0', '-fno-pie', '-no-pie',
                        f'-Wl,-Ttext={text}', *(['-Wl,--emit-relocs'] if retained else []),
                        source, '-o', output], check=True, capture_output=True)
        return output

    def record(self, path):
        with path.open('rb') as stream:
            return {'tls_layout': tls.tls_layout(ELFFile(stream))}

    def validate(self, path, record):
        with path.open('rb') as stream:
            linked_tls.validate_linked_tls(ELFFile(stream), record)

    def changed_image(self, path, name, offset, value):
        data = bytearray(path.read_bytes())
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            segment = next(s for s in elf.iter_segments() if s['p_type'] == 'PT_TLS')
            start = segment['p_offset'] + offset
            data[start:start+len(value)] = value
        output = self.root / name
        output.write_bytes(data)
        return output

    def check_architecture(self, compiler):
        for addend in (0, 3):
            with self.subTest(compiler=compiler, addend=addend):
                original = self.build(compiler, 'original', '0x410000', addend)
                linked = self.build(compiler, 'linked', '0x510000', addend, retained=False)
                record = self.record(original)
                self.assertNotEqual(record['tls_layout']['image_sha256'],
                                    self.record(linked)['tls_layout']['image_sha256'])
                # Before the fix, this rejects the correctly relocated pointer.
                self.validate(linked, record)
                pointer, = record['tls_layout']['image_pointers']
                self.assertEqual((pointer['symbol'], pointer['addend']), ('target', addend))

                with linked.open('rb') as stream:
                    elf = ELFFile(stream)
                    symbols = elf.get_section_by_name('.symtab')
                    target, = symbols.get_symbol_by_name('target')
                    other, = symbols.get_symbol_by_name('other')
                    literal, = symbols.get_symbol_by_name('literal')
                wrong_target = self.changed_image(linked, 'wrong-target', pointer['offset'],
                    (other['st_value'] + addend).to_bytes(8, 'little'))
                with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                    self.validate(wrong_target, record)
                wrong_addend = self.changed_image(linked, 'wrong-addend', pointer['offset'],
                    (target['st_value'] + addend + 1).to_bytes(8, 'little'))
                with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                    self.validate(wrong_addend, record)
                wrong_literal = self.changed_image(linked, 'wrong-literal', literal['st_value'], b'\x79')
                with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                    self.validate(wrong_literal, record)
                renamed = self.build(compiler, 'renamed', '0x510000', addend,
                                     retained=False, target='different_symbol')
                with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                    self.validate(renamed, record)

                unretained = self.record(self.build(compiler, 'unretained', '0x410000',
                                                    addend, retained=False))
                self.assertNotIn('image_pointers', unretained['tls_layout'])
                with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                    self.validate(linked, unretained)
                legacy = copy.deepcopy(record)
                del legacy['tls_layout']['image_pointers']
                with self.assertRaisesRegex(ValueError, 'linked TLS layout differs'):
                    self.validate(linked, legacy)

    @unittest.skipUnless(shutil.which('gcc'), 'requires x64 GCC')
    def test_x64_pointer_relayout(self):
        self.check_architecture('gcc')

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'requires AArch64 GCC')
    def test_aarch64_pointer_relayout(self):
        self.check_architecture('aarch64-linux-gnu-gcc')

    @unittest.skipUnless(shutil.which('riscv64-linux-gnu-gcc'), 'requires RV64 GCC')
    def test_riscv64_pointer_relayout(self):
        self.check_architecture('riscv64-linux-gnu-gcc')


if __name__ == '__main__':
    unittest.main()

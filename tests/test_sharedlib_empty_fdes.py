"""Real linked ELF gates for inert empty FDEs and invalid nonempty ranges."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from empty_fde_fixture import set_fixture_range
from teapot.components import common, inspection


class EmptyFdeTests(unittest.TestCase):
    def test_empty_fde_is_executable_only_and_other_invalid_ranges_stay_refused(self):
        source = Path(__file__).parent/'fixtures/component_empty_fde.cpp'
        for triple in ('x86_64-linux-gnu', 'aarch64-linux-gnu', 'riscv64-linux-gnu'):
            for compiler in ('gcc', 'clang'):
                cc = 'g++' if triple.startswith('x86_64') else triple+'-g++'
                if not shutil.which(cc) or (compiler == 'clang' and not shutil.which('clang++')):
                    continue
                command = [cc] if compiler == 'gcc' else ['clang++', '--target='+triple]
                with self.subTest(triple=triple, compiler=compiler), tempfile.TemporaryDirectory() as temporary:
                    binary = Path(temporary)/'input'
                    subprocess.run([*command, '-O2', '-g', '-no-pie', '-Wl,--emit-relocs',
                                    source, '-o', binary], check=True, capture_output=True)
                    prior = inspection.inspect(binary, 'executable')
                    self.assertNotIn('zero_length_fde_count', prior)
                    address = set_fixture_range(binary)
                    item = inspection.inspect(binary, 'executable')
                    self.assertEqual(item['zero_length_fde_count'], 1)
                    self.assertEqual(item['fde_count'], prior['fde_count'])
                    self.assertEqual(item['application_fdes'],
                                     [f for f in prior['application_fdes'] if f['start'] != address])
                    for invalid in (-1, 0x7fffffff):
                        set_fixture_range(binary, invalid)
                        with self.assertRaisesRegex(common.Unsupported, 'INVALID_UNWIND_RANGE'):
                            inspection.inspect(binary, 'executable')
                    library = Path(temporary)/'libempty.so'
                    subprocess.run([*command, '-O2', '-g', '-shared', '-fPIC', '-nostdlib',
                                    '-DEMPTY_FDE_LIBRARY', '-Wl,-soname,libempty.so,-Bsymbolic,-z,nodelete',
                                    source, '-o', library], check=True, capture_output=True)
                    set_fixture_range(library)
                    with self.assertRaisesRegex(common.Unsupported, 'INVALID_UNWIND_RANGE'):
                        inspection.inspect(library, 'selected')


if __name__ == '__main__':
    unittest.main()

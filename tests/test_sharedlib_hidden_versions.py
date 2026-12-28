"""A selected library's hidden foo@V1 next to an external foo@@V2: references bind by version, as ld.so does."""
import copy
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from conversion_support import link_converted
from teapot.components import closure, common, elf_symbols, inspection
from teapot.components.validate_linked import validate_linked_version_namesakes

EXTERNAL = 'int foo(void) { return 2; }\n'
SELECTED = r'''
int foo(void);
int foo_v1(void) { return 1; }
__asm__(".symver foo_v1,foo@V1");
int api(void) { return foo() * 10 + 3; }
'''
MAIN = r'''
#include <stdio.h>
int api(void);
int main(void) { int v = api(); printf("%d\n", v); return v != 23; }
'''


@unittest.skipUnless(shutil.which('gcc'), 'requires an x64 ELF compiler')
class HiddenVersionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        for name, text in (('ext.c', EXTERNAL), ('sel.c', SELECTED), ('main.c', MAIN),
                           ('ext.map', 'V2 { global: foo; local: *; };\n'),
                           ('sel.map', 'V1 { global: foo; };\nV3 { global: api; local: *; } V1;\n')):
            (self.root / name).write_text(text)
        self.cc('-shared', '-fPIC', 'ext.c', '-Wl,--version-script=ext.map', '-Wl,-soname,libext.so', '-o', 'libext.so')
        self.cc('-shared', '-fPIC', 'sel.c', '-Wl,--version-script=sel.map', '-Wl,-soname,libsel.so',
                '-L.', '-lext', '-o', 'libsel.so')
        self.cc('-no-pie', 'main.c', '-L.', '-lsel', '-Wl,-rpath-link,.', '-o', 'main')
        self.externals = [self.root / 'libext.so'] + [Path(subprocess.check_output(
            ['gcc', '-print-file-name=' + name], text=True).strip()) for name in ('libc.so.6', 'ld-linux-x86-64.so.2')]

    def cc(self, *argv):
        result = subprocess.run(['gcc', '-O2', *argv], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def run_binary(self, binary):
        return subprocess.run([str(binary)], capture_output=True, text=True, env={'LD_LIBRARY_PATH': str(self.root)})

    def closure(self):
        executable = inspection.inspect(self.root / 'main', 'executable', True)
        selected = inspection.inspect(self.root / 'libsel.so', 'selected', True)
        return executable, selected, [inspection.inspect(path, 'external') for path in self.externals]

    def test_loader_binds_by_version_and_the_closure_records_it(self):
        # ld.so: libsel's foo@V2 reference reaches libext although libsel, first in scope, defines foo@V1.
        self.assertEqual(self.run_binary(self.root / 'main').stdout, '23\n')
        executable, selected, external = self.closure()
        self.assertEqual({(s['version'], s['section'] == 'SHN_UNDEF', s.get('version_default'))
                          for s in selected['symbols'] if s['name'] == 'foo'}, {('V1', False, False), ('V2', True, False)})
        closure.validate_closure(executable, [selected], external)
        self.assertEqual(selected['version_namesakes'], [{
            'name': 'foo', 'version': 'V1', 'bound': [('libext.so', 'V2')],
            'linker_name': elf_symbols.selected_version_name('libsel.so', 'foo', 'V1')}])

    def test_ambiguous_shapes_stay_refused(self):
        executable, selected, external = self.closure()
        reference = next(s for s in selected['symbols'] if s['name'] == 'foo' and s['section'] == 'SHN_UNDEF')
        definition = next(s for s in selected['symbols'] if s['name'] == 'foo' and s['section'] != 'SHN_UNDEF')
        unversioned = {k: v for k, v in reference.items() if k not in ('version', 'version_library')}
        cases = {
            # ld.so may bind an unversioned reference to the hidden index-2 definition.
            'unversioned reference': ('executable', dict(executable, symbols=executable['symbols'] + [unversioned])),
            'reference to the hidden version': ('selected', dict(selected, symbols=selected['symbols'] + [
                dict(reference, version='V1', version_library='libsel.so')])),
            'default selected version': ('selected', dict(selected, symbols=[
                dict(s, version_default=True) if s is definition else s for s in selected['symbols']])),
        }
        for label, (role, item) in cases.items():
            inputs = dict(dict(executable=executable, selected=selected), **{role: item})
            with self.subTest(label), self.assertRaisesRegex(common.Unsupported, '^AMBIGUOUS_GLOBAL_BINDING.* foo also'):
                closure.validate_closure(copy.deepcopy(inputs['executable']), [copy.deepcopy(inputs['selected'])],
                                         external)

    @unittest.skipUnless(shutil.which('ddisasm-x64') and shutil.which('gtirb-pprinter'), 'frontend and printer required')
    def test_merged_link_calls_the_external_version(self):
        out = self.root / 'out'
        records, _ = link_converted(out, self.root / 'main', [self.root / 'libsel.so'], self.externals,
                                    ddisasm='ddisasm-x64', resolve_selected_versions=True)
        executed = self.run_binary(out / 'program')
        self.assertEqual((executed.returncode, executed.stdout), (0, '23\n'), executed.stderr)
        executable, selected = records['executable'], records['selected']
        self.assertEqual([row['name'] for row in selected[0]['version_namesakes']], ['foo'])
        with (out / 'program').open('rb') as stream:
            validate_linked_version_namesakes(ELFFile(stream), executable, selected)
        # Refused: the unmerged original (no hidden body) and a link whose own code defines foo.
        (self.root / 'plain.c').write_text(SELECTED.replace('foo_v1', 'foo').replace('__asm__', '//'))
        self.cc('-no-pie', 'main.c', 'plain.c', '-o', 'plain')
        for binary, detail in (('main', 'hidden body'), ('plain', 'defines the name')):
            with self.subTest(binary), (self.root / binary).open('rb') as stream, \
                    self.assertRaisesRegex(common.Unsupported, 'linked foo@V1: .*' + detail):
                validate_linked_version_namesakes(ELFFile(stream), executable, selected)


if __name__ == '__main__':
    unittest.main()

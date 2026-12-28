"""A COPY relocation whose provider is a selected library: the merged link keeps one object, the library's."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from teapot.components import closure, common, inspection, validate_linked
from teapot.components.validate_linked import validate_linked_merged_copies

PROVIDER = r'''
#include <stdlib.h>
static int helper(void) { return HELPER; }
int (*hook)(void) = helper;
void *(*allocate)(size_t) = malloc;
long value = VALUE;
'''
MAIN = r'''
#include <stdlib.h>
extern int (*hook)(void);
extern void *(*allocate)(size_t);
extern long value;
int main(void) { void *p = allocate(1); free(p); return hook() + (int)value != 49; }
'''
# The library-evaluation links use LLVM 18's lld (runner cfg.LINK_FLAGS).
LLD = Path('/usr/lib/llvm-18/bin/ld.lld')
LINKERS = {'bfd': ['-fuse-ld=bfd'], 'lld': ['-B' + str(LLD.parent) + '/', '-fuse-ld=lld']}


@unittest.skipUnless(LLD.exists(), 'requires the pinned lld')
@unittest.skipUnless(shutil.which('gcc'), 'requires an x64 ELF compiler')
class MergedCopyTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / 'main.c').write_text(MAIN)

    def run_cc(self, *argv):
        result = subprocess.run(['gcc', '-O2', *map(str, argv)], cwd=self.root, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def provider(self, name, helper=7, value=42):
        (self.root / (name + '.c')).write_text(PROVIDER.replace('HELPER', str(helper)).replace('VALUE', str(value)))
        return self.root / (name + '.c')

    def closure(self):
        source = self.provider('prov')
        self.run_cc('-shared', '-fPIC', source, '-Wl,-soname,libprov.so', '-o', 'libprov.so')
        self.run_cc('-no-pie', 'main.c', '-L.', '-lprov', '-o', 'main')
        libc = next(Path(line.split('=>')[1].split()[0]) for line in subprocess.run(
            ['ldd', str(self.root / 'main')], capture_output=True, text=True,
            env={'LD_LIBRARY_PATH': str(self.root)}).stdout.splitlines() if 'libc.so.6' in line)
        executable = inspection.inspect(self.root / 'main', 'executable')
        selected = inspection.inspect(self.root / 'libprov.so', 'selected')
        external = [inspection.inspect(path, 'external') for path in
                    (libc, Path(common.ARCHITECTURES['EM_X86_64']['interpreter']).resolve())]
        return executable, selected, external

    def merged(self, name, linker, **provider):
        source = self.provider(name + '-prov', **provider)
        self.run_cc('-no-pie', *LINKERS[linker], 'main.c', source, '-o', name)
        return self.root / name

    def validate(self, binary, executable, selected):
        with binary.open('rb') as stream:
            elf = ELFFile(stream)
            validate_linked.validate_linked_copies(elf, executable, selected=[selected])
            validate_linked_merged_copies(elf, executable, [selected])

    def test_selected_provider_is_merged_into_one_object(self):
        executable, selected, external = self.closure()
        copies = {copy['symbol']['name'] for copy in executable['copy_relocations']}
        self.assertEqual(copies, {'hook', 'allocate', 'value'})
        closure.validate_closure(executable, [selected], external)
        self.assertEqual({copy['provider'] for copy in executable['copy_relocations']}, {'libprov.so'})
        for linker in LINKERS:
            with self.subTest(linker=linker):
                binary = self.merged('merged-' + linker, linker)
                self.validate(binary, executable, selected)
                self.assertEqual(subprocess.run([str(binary)]).returncode, 0)
                with self.assertRaisesRegex(common.Unsupported, 'merged COPY value: initializer differs'):
                    self.validate(self.merged('bad-value-' + linker, linker, value=43), executable, selected)

    def test_the_unmerged_link_and_wrong_targets_are_refused(self):
        executable, selected, external = self.closure()
        closure.validate_closure(executable, [selected], external)
        # The original link still imports the objects and copies them.
        with self.assertRaisesRegex(common.Unsupported, '^COPY_RELOCATION.*merged COPY'):
            self.validate(self.root / 'main', executable, selected)
        # The pointer must reach the library's own helper, not another function.
        (self.root / 'other.c').write_text(PROVIDER.replace('= helper', '= other').replace(
            'static int helper(void)', 'static int helper(void) { return 7; }\nstatic int other(void)')
            .replace('HELPER', '7').replace('VALUE', '42'))
        self.run_cc('-no-pie', *LINKERS['lld'], 'main.c', 'other.c', '-o', 'other')
        with self.assertRaisesRegex(common.Unsupported, 'merged COPY hook: initializer pointer'):
            self.validate(self.root / 'other', executable, selected)
        # Teapot binds a rewritten pointer to libc's malloc to the runtime's malloc wrapper; any other
        # function is refused.
        for name, target, ok in (('wrapped', 'malloc__dift_wrapper__', True), ('calloc', 'calloc_like', False)):
            (self.root / (name + '.c')).write_text(PROVIDER.replace('= malloc;', '= ' + target + ';').replace(
                'HELPER', '7').replace('VALUE', '42').replace('#include <stdlib.h>', '#include <stdlib.h>\nvoid *%s(size_t);' % target)
                + 'void *%s(size_t n) { return malloc(n); }\n' % target)
            self.run_cc('-no-pie', *LINKERS['lld'], 'main.c', name + '.c', '-o', name)
            if ok:
                self.validate(self.root / name, executable, selected)
            else:
                with self.assertRaisesRegex(common.Unsupported, 'merged COPY allocate: initializer pointer'):
                    self.validate(self.root / name, executable, selected)

    def test_symbolic_lookup_provider_stays_refused(self):
        executable, selected, external = self.closure()
        selected['symbolic_lookup'] = True
        with self.assertRaisesRegex(common.Unsupported, 'COPY provider is not an exact object: '):
            closure.validate_closure(executable, [selected], external)


if __name__ == '__main__':
    unittest.main()

"""A selected library's own TLS is merged: its __tls_get_addr calls become static helpers over its block."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from elftools.elf.elffile import ELFFile

from tools.sharedlib import convert
from tools.sharedlib.validate_linked import validate_linked_library_tls

LIBRARY = r'''
static __thread long counter = 5;
static __thread int flags;
static __thread char buffer[16];
int bump(int x) { counter += x; flags |= x; buffer[3] = (char)(buffer[3] + x); return (int)counter * 100 + flags * 10 + buffer[3]; }
'''
MAIN = r'''
#include <stdio.h>
int bump(int);
int main(void) { int a = bump(1), b = bump(2); printf("%d %d\n", a, b); return !(a == 611 && b == 833); }
'''
ISAS = {
    'x64': dict(cc='gcc', ld='ld', ddisasm='ddisasm-x64', run=[], libdir=None,
                model=['-ftls-model=local-dynamic']),
    'riscv64': dict(cc='riscv64-linux-gnu-gcc', ld='riscv64-linux-gnu-ld', ddisasm='ddisasm-riscv64',
                    run=['qemu-riscv64', '-L', '/usr/riscv64-linux-gnu'], libdir='/usr/riscv64-linux-gnu/lib',
                    model=[]),
}


class LibraryTlsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def build(self, isa, library=LIBRARY, model=None, main=MAIN):
        tools = ISAS[isa]
        directory = self.root / isa
        directory.mkdir(exist_ok=True)
        (directory / 'lib.c').write_text(library)
        (directory / 'main.c').write_text(main)
        flags = tools['model'] if model is None else model

        def cc(*argv):
            result = subprocess.run([tools['cc'], '-O2', *map(str, argv)], cwd=directory, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        cc('-shared', '-fPIC', *flags, 'lib.c', '-Wl,-soname,libtls.so', '-o', 'libtls.so')
        cc('-no-pie', 'main.c', '-L.', '-ltls', '-o', 'main')
        return directory

    def externals(self, isa):
        tools = ISAS[isa]
        names = ('libc.so.6', Path(convert.ARCHITECTURES[{'x64': 'EM_X86_64', 'riscv64': 'EM_RISCV'}[isa]]
                                   ['interpreter']).name)
        if tools['libdir']:
            return [str(Path(tools['libdir']) / name) for name in names]
        return [subprocess.check_output([tools['cc'], '-print-file-name=' + name], text=True).strip() for name in names]

    def convert(self, isa, directory):
        tools = ISAS[isa]
        out = directory / 'out'
        argv = [sys.executable, convert.__file__, '--executable', directory / 'main', '--select', directory / 'libtls.so',
                *[a for path in self.externals(isa) for a in ('--external', path)], '--out', out,
                '--ddisasm', shutil.which(tools['ddisasm']), '--pprinter', shutil.which('gtirb-pprinter'),
                '--cc', tools['cc'], '--linker', tools['ld'], '--jobs', '1', '--preserve-weak-imports']
        result = subprocess.run([str(a) for a in argv], capture_output=True, text=True)
        return result, out

    def check_isa(self, isa):
        tools = ISAS[isa]
        if not all(shutil.which(t) for t in (tools['cc'], tools['ddisasm'], 'gtirb-pprinter', *tools['run'][:1])):
            self.skipTest(isa + ' toolchain, frontend or emulator missing')
        directory = self.build(isa)
        run = lambda binary: subprocess.run([*tools['run'], str(binary)], capture_output=True, text=True,
                                            env={'LD_LIBRARY_PATH': str(directory)})
        self.assertEqual(run(directory / 'main').stdout, '611 833\n')
        result, out = self.convert(isa, directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        monolith = out / 'monolith'
        executed = run(monolith)
        self.assertEqual((executed.returncode, executed.stdout), (0, '611 833\n'), executed.stderr)
        manifest = json.loads((out / 'manifest.json').read_text())
        rewrite = json.loads((out / 'selected-000/library-tls.json').read_text())
        self.assertTrue(rewrite['sites'])
        with monolith.open('rb') as stream:
            elf = ELFFile(stream)
            validate_linked_library_tls(elf, manifest, None)
            segment = next(s for s in elf.iter_segments() if s['p_type'] == 'PT_TLS')
            helper = elf.get_section_by_name('.symtab').get_symbol_by_name(next(iter(rewrite['helpers'])))[0]
            text = next(s for s in elf.iter_sections() if s['sh_addr'] <= helper['st_value'] < s['sh_addr'] + s['sh_size'])
            helper_offset = helper['st_value'] - text['sh_addr'] + text['sh_offset']
        # A changed initializer or a helper that misses the block is refused.
        for name, position in (('image', segment['p_offset']), ('helper', helper_offset + 12)):
            bad = bytearray(monolith.read_bytes())
            bad[position] ^= 1
            (out / name).write_bytes(bad)
            with (out / name).open('rb') as stream, self.assertRaisesRegex(ValueError, 'linked library TLS'):
                validate_linked_library_tls(ELFFile(stream), manifest, None)

    def test_x64_local_dynamic_runs_after_merging(self):
        self.check_isa('x64')

    def test_riscv64_general_dynamic_runs_after_merging(self):
        self.check_isa('riscv64')

    @unittest.skipUnless(shutil.which('ddisasm-x64') and shutil.which('gtirb-pprinter'), 'frontend and printer required')
    def test_exported_tls_and_executable_tls_are_refused(self):
        # An exported TLS variable may be bound by other modules.
        directory = self.build('x64', library=LIBRARY.replace('static __thread int flags', '__thread int flags'))
        with self.assertRaisesRegex(convert.Unsupported, '^TLS_SYMBOL'):
            convert.inspect(directory / 'libtls.so', 'selected')
        # The executable's own TLS keeps its layout only without merged library TLS.
        directory = self.build('x64', main=MAIN.replace('int bump(int);', 'int bump(int); __thread int own = 1;')
                               .replace('return !', 'return own - 1 + !'))
        executable = convert.inspect(directory / 'main', 'executable')
        selected = convert.inspect(directory / 'libtls.so', 'selected')
        external = [convert.inspect(path, 'external') for path in self.externals('x64')]
        with self.assertRaisesRegex(convert.Unsupported, 'executable TLS together with selected-library TLS'):
            convert.validate_closure(executable, [selected], external)

    @unittest.skipUnless(shutil.which('aarch64-linux-gnu-gcc'), 'requires an AArch64 compiler')
    def test_aarch64_tlsdesc_is_refused_by_name(self):
        directory = self.root / 'arm'
        directory.mkdir()
        (directory / 'lib.c').write_text(LIBRARY)
        subprocess.run(['aarch64-linux-gnu-gcc', '-O2', '-shared', '-fPIC', 'lib.c', '-o', 'libtls.so'],
                       cwd=directory, check=True)
        with self.assertRaisesRegex(convert.Unsupported, '^UNSUPPORTED_TLS_MODEL: .*TLSDESC'):
            convert.inspect(directory / 'libtls.so', 'selected')


if __name__ == '__main__':
    unittest.main()

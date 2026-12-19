"""A selected library's own TLS is merged: its __tls_get_addr calls become static helpers over its block."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

from elftools.elf.elffile import ELFFile
import gtirb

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
# The shape of a logging callback kept per thread: one descriptor call per variable.
LOG_LIBRARY = r'''
typedef void (*log_fn)(int, const char *, void *);
static __thread log_fn log_cb;
static __thread void *log_userdata;
static __thread int log_level = 1;
int set_log(log_fn cb, void *userdata, int level) { log_cb = cb; log_userdata = userdata; log_level = level; return 0; }
int log_message(int verbosity, const char *message) {
    log_fn cb = log_cb;
    if (cb == 0 || verbosity > log_level) return 0;
    cb(verbosity, message, log_userdata);
    return 1;
}
'''
LOG_MAIN = r'''
#include <stdio.h>
typedef void (*log_fn)(int, const char *, void *);
int set_log(log_fn, void *, int);
int log_message(int, const char *);
static void sink(int verbosity, const char *message, void *userdata) { *(int *)userdata += verbosity; printf("%s\n", message); }
int main(void) {
    int total = 0, a = log_message(1, "early"), b, c;
    set_log(sink, &total, 2);
    b = log_message(2, "kept");
    c = log_message(3, "dropped");
    printf("%d %d %d %d\n", a, b, c, total);
    return !(a == 0 && b == 1 && c == 0 && total == 2);
}
'''
CLANG_AARCH64 = ['clang', '--target=aarch64-linux-gnu', '--sysroot=/', '--gcc-toolchain=/usr']
ISAS = {
    'x64': dict(cc='gcc', ld='ld', ddisasm='ddisasm-x64', run=[], libdir=None,
                model=['-ftls-model=local-dynamic']),
    'aarch64': dict(cc='aarch64-linux-gnu-gcc', ld='aarch64-linux-gnu-ld', ddisasm='ddisasm-aarch64',
                    run=['qemu-aarch64', '-L', '/usr/aarch64-linux-gnu'], libdir='/usr/aarch64-linux-gnu/lib',
                    model=[]),
    'riscv64': dict(cc='riscv64-linux-gnu-gcc', ld='riscv64-linux-gnu-ld', ddisasm='ddisasm-riscv64',
                    run=['qemu-riscv64', '-L', '/usr/riscv64-linux-gnu'], libdir='/usr/riscv64-linux-gnu/lib',
                    model=[]),
}


class LibraryTlsTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)

    def build(self, isa, library=LIBRARY, model=None, main=MAIN, compiler=None, link=()):
        tools = ISAS[isa]
        directory = self.root / isa
        directory.mkdir(exist_ok=True)
        (directory / 'lib.c').write_text(library)
        (directory / 'main.c').write_text(main)
        flags = tools['model'] if model is None else model

        def cc(*argv):
            result = subprocess.run([*(compiler or [tools['cc']]), '-O2', *map(str, argv)], cwd=directory,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
        cc('-shared', '-fPIC', *flags, *link, 'lib.c', '-Wl,-soname,libtls.so', '-o', 'libtls.so')
        cc('-no-pie', *link, 'main.c', '-L.', '-ltls', '-o', 'main')
        return directory

    def externals(self, isa):
        tools = ISAS[isa]
        names = ('libc.so.6', Path(convert.ARCHITECTURES[{'x64': 'EM_X86_64', 'riscv64': 'EM_RISCV',
                                                          'aarch64': 'EM_AARCH64'}[isa]]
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

    def check_isa(self, isa, compiler=None, link=(), library=LIBRARY, main=MAIN, expected='611 833\n',
                  descriptor_section=None):
        tools = ISAS[isa]
        if not all(shutil.which(t) for t in (tools['cc'], *(compiler or ())[:1], tools['ddisasm'], 'gtirb-pprinter',
                                             *tools['run'][:1])):
            self.skipTest(isa + ' toolchain, frontend or emulator missing')
        directory = self.build(isa, library=library, main=main, compiler=compiler, link=link)
        if descriptor_section:
            # The precondition of the case: the linker put every TLS descriptor in this section.
            with (directory / 'libtls.so').open('rb') as stream:
                elf = ELFFile(stream)
                slots = [r['r_offset'] for s in elf.iter_sections() if s['sh_type'] == 'SHT_RELA'
                         for r in s.iter_relocations() if r['r_info_type'] == 1031]
                names = {s.name for s in elf.iter_sections() for a in slots
                         if s['sh_addr'] <= a < s['sh_addr'] + s['sh_size']}
            self.assertTrue(slots)
            self.assertEqual(names, {descriptor_section})
        run = lambda binary: subprocess.run([*tools['run'], str(binary)], capture_output=True, text=True,
                                            env={'LD_LIBRARY_PATH': str(directory)})
        self.assertEqual(run(directory / 'main').stdout, expected)
        result, out = self.convert(isa, directory)
        self.assertEqual(result.returncode, 0, result.stderr)
        monolith = out / 'monolith'
        executed = run(monolith)
        self.assertEqual((executed.returncode, executed.stdout), (0, expected), executed.stderr)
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
        for name, position in (('image', segment['p_offset']), ('helper', helper_offset + (5 if isa == 'aarch64' else 12))):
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

    def test_aarch64_tlsdesc_runs_after_merging(self):
        self.check_isa('aarch64', descriptor_section='.got.plt')

    def test_aarch64_tlsdesc_in_got_runs_after_merging(self):
        # -z now merges .got.plt into .got (GNU ld): the frontend then prints the descriptor's
        # page and load as GOT accesses. The descriptor call sequence is the same.
        self.check_isa('aarch64', link=['-Wl,-z,now'], descriptor_section='.got')

    def test_aarch64_clang_tlsdesc_in_got_runs_after_merging(self):
        self.check_isa('aarch64', compiler=CLANG_AARCH64, link=['-Wl,-z,now'], descriptor_section='.got')

    def test_aarch64_got_descriptor_calls_are_all_rewritten(self):
        # The matcher alone, on the frontend's own lift: each descriptor call that Clang
        # emitted (adrp x0; ldr x1,[x0]; add x0,x0; blr x1 on a slot with an R_AARCH64_TLSDESC
        # relocation) becomes one helper call, with the page and load lifted as :got:.
        tools = ISAS['aarch64']
        if not all(shutil.which(t) for t in (CLANG_AARCH64[0], tools['ddisasm'])):
            self.skipTest('aarch64 Clang or frontend missing')
        directory = self.build('aarch64', library=LOG_LIBRARY, main=LOG_MAIN, compiler=CLANG_AARCH64,
                               link=['-Wl,-z,now'])
        library = directory / 'libtls.so'
        lifted = subprocess.run([shutil.which(tools['ddisasm']), library, '--ir', directory / 'lib.gtirb', '-j', '1'],
                                capture_output=True, text=True)
        self.assertEqual(lifted.returncode, 0, lifted.stderr)
        item = convert.inspect(library, 'selected')
        slots = dict(item['tls_index_slots'])
        with library.open('rb') as stream:
            text = ELFFile(stream).get_section_by_name('.text')
            base, data = text['sh_addr'], text.data()
        words = [int.from_bytes(data[i:i + 4], 'little') for i in range(0, len(data) - 3, 4)]
        calls = []
        for i in range(len(words) - 3):
            adrp, ldr, add, blr = words[i:i + 4]
            if (adrp & 0x9f00001f == 0x90000000 and ldr & 0xffc003ff == 0xf9400001 and add & 0xffc003ff == 0x91000000
                    and blr == 0xd63f0020):
                pc = base + 4 * i
                page = (pc & ~0xfff) + ((((adrp >> 5) & 0x7ffff) << 2 | (adrp >> 29) & 3) << 12)
                calls.append((pc + 12, page + ((ldr >> 10) & 0xfff) * 8))
        self.assertEqual(len(calls), 6)
        self.assertTrue(all(slot in slots for _, slot in calls))
        module = gtirb.IR.load_protobuf(str(directory / 'lib.gtirb')).modules[0]
        result = convert.rewrite_library_tls(module, item)
        self.assertEqual(sorted(result['sites']), sorted([pc, slots[slot]] for pc, slot in calls))

    def test_aarch64_clang_per_variable_descriptors_run_after_merging(self):
        self.check_isa('aarch64', compiler=CLANG_AARCH64, link=['-Wl,-z,now'], library=LOG_LIBRARY, main=LOG_MAIN,
                       expected='kept\n0 1 0 2\n', descriptor_section='.got')

if __name__ == '__main__':
    unittest.main()

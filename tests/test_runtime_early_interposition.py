"""ASan calls an executable's instrumented pthread shim before main."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import gtirb_rewriting
from elftools.elf.elffile import ELFFile


@unittest.skipUnless(all(shutil.which(tool) for tool in
                        ('gcc', 'g++', 'cmake', 'ddisasm', 'gtirb-pprinter', 'ld.lld', 'ld.bfd')),
                     'native toolchain, frontend, printer and both linkers required')
class RuntimeEarlyInterpositionTests(unittest.TestCase):
    def test_asan_initialization_calls_instrumented_program_export(self):
        repo = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(argv):
                result = subprocess.run(list(map(str, argv)), cwd=repo, text=True,
                                        capture_output=True, timeout=180,
                                        env={**os.environ, 'ASAN_OPTIONS':
                                             'detect_leaks=0:verify_asan_link_order=false'})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return result.stdout.strip()

            # A single-thread pthread shim, like SPEC CPython's: ASan allocates
            # a key and stores its thread state through the executable exports.
            source = root/'program.c'
            source.write_text('''
#include <pthread.h>
static unsigned keys;
static void *values[1024];
__attribute__((noinline)) int pthread_key_create(pthread_key_t *key, void (*destroy)(void *)) {
    (void)destroy;
    *key = keys++;
    return 0;
}
__attribute__((noinline)) int pthread_setspecific(pthread_key_t key, const void *value) {
    values[key] = (void *)value;
    return 0;
}
__attribute__((noinline)) void *pthread_getspecific(pthread_key_t key) { return values[key]; }
int main(void) {
    if (!keys) return 1; /* ASan must already have called our exported shim. */
    pthread_key_t own;
    pthread_key_create(&own, 0);
    pthread_setspecific(own, (void *)23);
    return pthread_getspecific(own) != (void *)23;
}
''')
            exports = ['-Wl,--export-dynamic-symbol='+name for name in
                       ('pthread_key_create', 'pthread_setspecific', 'pthread_getspecific')]
            original = root/'original'
            run(['gcc', '-O0', '-fno-pie', '-no-pie', *exports, source, '-o', original])
            runtime = root/'runtime'
            run(['cmake', '-S', repo/'libcheckpoint', '-B', runtime,
                 '-DCHECKPOINT_ARCH=x86_64', '-DTEAPOT_DIFT_LAYOUT=x64-la48-asan-new',
                 '-DTEAPOT_ENABLE_COVERAGE=OFF', '-DTEAPOT_BUILD_NESTED_RUNTIME=OFF',
                 '-DBUILD_TESTING=OFF'])
            run(['cmake', '--build', runtime, '--target', 'checkpoint', '--parallel', '2'])
            component = root/'component'
            external = []
            for library in ('libc.so.6', 'ld-linux-x86-64.so.2'):
                external += ['--external', run(['gcc', '-print-file-name='+library])]
            run([sys.executable, repo/'experiments/reusable_libraries/rewrite_components.py',
                 '--executable', original, '--out', component, '--cache', root/'cache',
                 '--converter', repo/'tools/sharedlib/convert.py', '--teapot', repo,
                 '--rewriting', Path(gtirb_rewriting.__file__).parent,
                 '--runtime-contract', runtime/'libcheckpoint.contract.json',
                 '--ddisasm', shutil.which('ddisasm'), '--pprinter', shutil.which('gtirb-pprinter'),
                 '--cc', 'gcc', '--mode', 'x64', '--jobs', '1', '--preserve-weak-imports', *external])
            manifest = json.loads((component/'components.json').read_text())
            flags = [arg for flag in manifest['required_linker_flags'] for arg in ('-Xlinker', flag)]
            for linker in ('lld', 'bfd'):
                with self.subTest(linker=linker):
                    binary = root/('linked-'+linker)
                    run(['g++', '-fuse-ld='+linker, '-no-pie', '-nostartfiles',
                         '-Wl,-z,noexecstack', '-Wl,-z,separate-code', '-Wl,--no-as-needed',
                         '-fsanitize=address', component/'component-000.o',
                         '-Wl,-T,'+str(component/'layout.ld'), runtime/'libcheckpoint.a',
                         '-lm', *flags, '-o', binary])
                    # On the old layout this faults in the key-creation shadow
                    # store during __asan_init, before main or runtime enable.
                    run([binary])
                    run([sys.executable, '-m', 'tools.sharedlib.validate_linked', '--inputs',
                         component/'inputs.json', binary])
                    with binary.open('rb') as stream:
                        elf = ELFFile(stream)
                        exported, = elf.get_section_by_name('.dynsym').get_symbol_by_name('pthread_key_create')
                        self.assertIsInstance(exported['st_shndx'], int)
                        array = elf.get_section_by_name('.preinit_array')
                        entry, = elf.get_section_by_name('.symtab').get_symbol_by_name('instrumentation_state_preinit')
                        self.assertEqual(entry['st_value'], array['sh_addr'])
                        self.assertEqual(array['sh_size'], 16)  # runtime, then ASan


if __name__ == '__main__':
    unittest.main()

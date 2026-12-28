"""C++ exceptions and longjmp leave no marks behind that ASan would report later."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = Path(__file__).resolve().parents[1]
CASES = ('return', 'throw', 'destructors', 'strings', 'library', 'rethrow', 'rethrow_pointer',
         'longjmp', 'checked_longjmp', 'siglongjmp', 'cold')


@unittest.skipUnless(all(shutil.which(tool) for tool in ('g++', 'cmake', 'ddisasm', 'gtirb-pprinter', 'ld.lld')),
                     'native toolchain, frontend, printer and lld required')
class StackMarksExecutionTests(unittest.TestCase):
    def test_frames_left_without_their_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def run(*argv):
                result = subprocess.run(list(map(str, argv)), cwd=REPO, text=True, capture_output=True, timeout=300,
                                        env={**os.environ, 'ASAN_OPTIONS': 'detect_leaks=0:verify_asan_link_order=false'})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                return result.stdout

            runtime = root/'runtime'
            run('cmake', '-S', REPO/'libcheckpoint', '-B', runtime, '-DBUILD_TESTING=OFF')
            run('cmake', '--build', runtime, '--target', 'checkpoint', '--parallel', '2')
            # With and without the parts that GCC splits off: their marks would hide the canary's.
            for name, options in (('split', ()), ('whole', ('-fno-reorder-blocks-and-partition',))):
                program = root/name
                run('g++', '-O2', '-U_FORTIFY_SOURCE', '-fstack-protector-strong', '-no-pie', *options,
                    REPO/'tests/fixtures/stack_marks.cpp', '-o', program)
                run('ddisasm', '--ir', f'{program}.gtirb', program)
                run(sys.executable, '-m', 'teapot.cmdline', '--runtime-contract', runtime/'libcheckpoint.contract.json',
                    f'{program}.gtirb', f'{program}.rewritten.gtirb')
                run('gtirb-pprinter', '--ir', f'{program}.rewritten.gtirb', '--asm', f'{program}.S')
                run('g++', '-fuse-ld=lld', '-no-pie', '-nostartfiles', f'-Wl,-T,{REPO}/scripts/X64EarlyRuntime.ld',
                    '-o', f'{program}.rewritten', f'{program}.S', f'-L{runtime}', '-lcheckpoint', '-lasan')
                for case in CASES:
                    with self.subTest(build=name, case=case):
                        expected = f"{case} {int(case not in ('return', 'cold'))}\n"
                        self.assertEqual(run(program, case), expected)
                        self.assertEqual(run(f'{program}.rewritten', case), expected)


if __name__ == '__main__':
    unittest.main()

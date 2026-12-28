"""Fully instrumented comparison of value translation with the widened tables (run inside the pinned image).

python3 tests/aarch64_value_e2e.py OUT RUNTIME ASAN [nested]
RUNTIME: a build folder with libcheckpoint.a and its contract (vma42), beside its source `libcheckpoint`;
ASAN: a folder with libasan_preinit.o and libasan.so.5 (GCC 13's own library does not start under this QEMU).
With `nested`, RUNTIME holds libcheckpoint_nested_hashed and the rewrite uses the campaigns' options.
The program (fixtures/aarch64_values/taint.c) is rewritten both ways and run under QEMU: same output as the
native program, same register tags after every jump, same reports, and simulated jumps to unknown values roll back.
"""
import collections
import re
import subprocess
import sys
from pathlib import Path

FIXTURES = Path(__file__).parent / 'fixtures/aarch64_values'
TREE = Path(__file__).resolve().parents[1]
SYSROOT = '/usr/aarch64-linux-gnu'
QEMU = ['qemu-aarch64', '-R', '0x40000000000', '-s', '33554432', '-L', SYSROOT,
        '-E', 'ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=false', '-E', f'LD_LIBRARY_PATH={sys.argv[3]}']
PROBE = r'''
#include <stdint.h>
#include <stdio.h>
#include "checkpoint.h"
#include "dift_support.h"
void probe(int where) {
    fprintf(stderr, "PROBE %d", where);
    for (int i = 0; i < 31; i++) fprintf(stderr, " %x", (unsigned)dift_reg_tags[i]);
    fprintf(stderr, "\n");
}
__attribute__((destructor)) static void show(void) {
    fprintf(stderr, "ROLLBACKS");
    for (int i = 0; i < 5; i++) fprintf(stderr, " %lu", (unsigned long)simulation_statistics.rollback_reason[i]);
    fprintf(stderr, "\nDEPTHS");
    for (int i = 0; i < MAX_CHECKPOINTS; i++) fprintf(stderr, " %lu", (unsigned long)simulation_statistics.ckpt_depth[i]);
    fprintf(stderr, "\n");
}
'''


def command(argv, log):
    done = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=600, cwd=log.parent)
    log.write_text(' '.join(map(str, argv)) + '\n' + done.stdout + done.stderr)
    if done.returncode:
        raise RuntimeError(f'{log}: exit {done.returncode}: {done.stderr[-1500:]}')
    return done


def symbols(binary):
    out = subprocess.run(['aarch64-linux-gnu-nm', '-n', binary], capture_output=True, text=True).stdout
    return [(int(a, 16), n) for a, k, n in (line.split()[:3] for line in out.splitlines() if len(line.split()) == 3)
            if k in 'tT' and n.split('__teapot__')[0] in ('guarded', 'secret', 'inside', 'main')]


def run(binary, data):
    p = subprocess.run([*QEMU, str(binary)], input=data, capture_output=True, timeout=300)
    where = symbols(binary)
    result = dict(exit=p.returncode, output=p.stdout, probes=[], reports=collections.Counter(), rollbacks=None, depths=None)
    for line in p.stderr.decode(errors='replace').splitlines():
        if line.startswith('PROBE'):
            result['probes'].append(line)
        elif line.startswith('ROLLBACKS'):
            result['rollbacks'] = [int(n) for n in line.split()[1:]]
        elif line.startswith('DEPTHS'):
            result['depths'] = [int(n) for n in line.split()[1:]]
        elif match := re.match(r'\[teapot\], (\d+ \w+), (0x[0-9a-f]+), 0x[0-9a-f]+, (0x[0-9a-f]+)', line):
            at = int(match[2], 16)
            result['reports'][match[1], next((n for a, n in reversed(where) if a <= at), '?'), match[3]] += 1
    return result


def main():
    out, runtime, asan = map(Path, sys.argv[1:4])
    out.mkdir(parents=True, exist_ok=True)
    nested = sys.argv[4:] == ['nested']
    library = runtime / ('libcheckpoint_nested_hashed' if nested else 'libcheckpoint')
    options = ['--transient-store-guard', '--fault-continue', '--nested-density', '0'] if nested else []
    (out / 'stub.c').write_text('void probe(int where) {}\n')
    (out / 'probe.c').write_text(PROBE)
    data = b''.join(bytes((n, y)) for n in (*range(20), *range(20, 256, 5)) for y in (3, 200)) + bytes(
        b for n in (3, 9, 0, 40, 100, 255) for b in (n, n, 0, 3, 17 + n % 7, 9))
    ok = True
    for cc, compiler in dict(clang=['clang', '--target=aarch64-linux-gnu', '-O2'], gcc=['aarch64-linux-gnu-gcc', '-O2'],
                             gcc0=['aarch64-linux-gnu-gcc', '-O0']).items():  # with 32-bit tables, which stay
        work = out / cc
        work.mkdir(exist_ok=True)
        command(['aarch64-linux-gnu-gcc', '-shared', '-fPIC', '-o', work / 'libprobe.so', out / 'stub.c'], work / 'stub.log')
        command([*compiler, '-fno-pie', '-no-pie', '-fno-stack-protector', FIXTURES / 'taint.c', '-o', work / 'native', work / 'libprobe.so',
                 f'-Wl,-rpath,{work}'], work / 'compile.log')
        native = run(work / 'native', data)
        command(['ddisasm-aarch64', work / 'native', '--ir', work / 'lift.gtirb', '-j', '1'], work / 'lift.log')
        runs = {}
        for name, flags in dict(widened=[], values=['--aarch64-value-translation']).items():
            command([sys.executable, '-B', '-m', 'teapot.cmdline', work / 'lift.gtirb', work / f'{name}.gtirb',
                     '--runtime-contract', f'{library}.contract.json', *options, *flags],
                    work / f'{name}.rewrite.log')
            command(['gtirb-pprinter', '--ir', work / f'{name}.gtirb', '--asm', work / f'{name}.S'], work / f'{name}.print.log')
            command(['aarch64-linux-gnu-gcc', '-o', work / name, work / f'{name}.S', out / 'probe.c', f'-I{runtime.parent}/libcheckpoint/include',
                     # The statistics' layout depends on the runtime's nesting mode.
                     '-DDIFT_XOR_MASK=0', *(['-DENABLE_NESTED_SPECULATION', '-DENABLE_HASHED_NESTED'] if nested else []),
                     '-no-pie', '-nostartfiles', '-B/usr/lib/llvm-18/bin/', '-fuse-ld=lld', f'-Wl,-T,{TREE}/scripts/X64EarlyRuntime.ld', 
                     asan / 'libasan_preinit.o', f'{library}.a', asan / 'libasan.so.5', '-lm'], work / f'{name}.link.log')
            runs[name] = run(work / name, data)
        old, new = runs['widened'], runs['values']
        checks = dict(
            output=native['output'] == old['output'] == new['output'] and native['exit'] == new['exit'] == 0,
            tags=old['probes'] == new['probes'] and len(new['probes']) > 0,
            reports=old['reports'] == new['reports'] and (cc != 'clang' or any(k[0].startswith('45') for k in new['reports'])),
            landing=any(k[1].startswith('inside') for k in new['reports']),
            nesting=bool(new['depths']) and any(new['depths'][1:]) == nested,
            unknown_rolls_back=new['rollbacks'] is not None and new['rollbacks'][4] > 0)
        print(cc, checks)
        for name, r in runs.items():
            print(' ', name, 'exit', r['exit'], r['output'], 'probes', len(r['probes']), 'rollbacks by reason', r['rollbacks'], 'checkpoints by depth', r['depths'])
            for key, count in sorted(r['reports'].items()):
                print('     ', *key, count)
        ok &= all(checks.values())
    raise SystemExit(0 if ok else 1)


if __name__ == '__main__':
    main()

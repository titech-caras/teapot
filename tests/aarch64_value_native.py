"""Native comparisons for the opt-in table pass (run inside the pinned image)."""
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback
from unittest.mock import patch

import gtirb
from elftools.elf.elffile import ELFFile
from gtirb_rewriting.abi import _ABIS, _ARM64_ELF
from teapot.arch.aarch64.value_translation import AArch64ValueTranslationPass

FIXTURES = Path(__file__).parent / 'fixtures/aarch64_values'
OUT = Path(sys.argv[1])
OUT.mkdir(exist_ok=True, parents=True)


def command(argv, work, name):
    result = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=120)
    (work / (name + '.log')).write_text(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(f'{name}: exit {result.returncode}: {result.stderr[-1500:]}')
    return result


def run(binary, index):
    p = subprocess.run(['qemu-aarch64', '-L', '/usr/aarch64-linux-gnu', str(binary), str(index)],
                       capture_output=True, timeout=5)
    return p.returncode, p.stdout


def data_object(binary, name):
    with open(binary, 'rb') as stream:
        elf = ELFFile(stream)
        symtab = elf.get_section_by_name('.symtab')
        symbol, = symtab.get_symbol_by_name(name)
        section = elf.get_section(symbol['st_shndx'])
        begin = symbol['st_value'] - section['sh_addr']
        return section.data()[begin:begin + symbol['st_size']]


def driver(case):
    head = f'#define main review_original_main\n#include "{FIXTURES / (case + ".c")}"\n#undef main\n'
    body = '''int main(int c, char **v) {
 unsigned n = c > 1 ? (unsigned)strtoul(v[1],0,0) : 1;
'''
    if case == 'a':
        body += '''struct buf x={40,100,0,3}, y={7,50,0,9}; unsigned char p[8]={0};
 struct bio s={{0},0,0,{&x,&y},5,plus};
 printf("%ld\\n",ctrl(&s,n,13,p,1,2,3,4));
 volatile const unsigned char *q=modes;
 for (int i=0;i<24;i++) printf("%u ",q[i]);
'''
    elif case == 'f':
        body += 'printf("%u\\n",f(&n,3336));\n'
    else:
        obj = 'modes' if case == 'd' else 'threes'
        body += f'''printf("%u\\n",f(n,3336));
 volatile const unsigned char *q={obj};
 for (int i=0;i<24;i++) printf("%u ",q[i]);
'''
    return head + body + 'return 0;\n}\n'


def compile_lift(work, source, compiler):
    command([*compiler, '-O2', source, '-o', work/'native'], work, 'compile')
    command(['ddisasm-aarch64', work/'native', '--ir', work/'input.gtirb', '-j', '1'], work, 'lift')


def rewrite(work):
    ir = gtirb.IR.load_protobuf(work/'input.gtirb')
    module = ir.modules[0]
    original_data = {bi.uuid: bytes(bi.contents) for section in module.sections
                     if gtirb.Section.Flag.Executable not in section.flags for bi in section.byte_intervals}
    value = AArch64ValueTranslationPass()
    with patch.dict(_ABIS, {(module.isa, module.file_format): _ARM64_ELF()}):
        value.end_module(module, [])
    for bi in module.byte_intervals:
        if bi.uuid in original_data:
            assert bytes(bi.contents) == original_data[bi.uuid]
    ir.save_protobuf(work/'values.gtirb')
    command(['gtirb-pprinter', '--ir', work/'values.gtirb', '--asm', work/'values.S',
             '--policy', 'dynamic'], work, 'print')
    command(['gtirb-pprinter', '--ir', work/'values.gtirb', '-b', work/'values',
             '--policy', 'dynamic', '--use-gcc', 'aarch64-linux-gnu-gcc'], work, 'link')
    return value.records


def review_case(case, cc):
    work = OUT / (case + '-' + cc)
    work.mkdir(exist_ok=True)
    source = work/'driver.c'
    source.write_text(driver(case))
    compiler = ['clang', '--target=aarch64-linux-gnu'] if cc == 'clang' else ['aarch64-linux-gnu-gcc']
    compile_lift(work, source, compiler)
    records = rewrite(work)
    defined = [i for i in range(256) if case == 'f' or
               not (20 <= i <= 40 if case == 'a' else 18 <= i <= 31)]
    mismatches = []
    for index in defined:
        native, changed = run(work/'native', index), run(work/'values', index)
        if native != changed:
            mismatches.append(dict(index=index, native=[native[0], native[1].decode(errors='replace')],
                                   values=[changed[0], changed[1].decode(errors='replace')]))
    object_name = {'a':'modes', 'd':'modes', 'g':'threes'}.get(case)
    objects_equal = (data_object(work/'native', object_name) == data_object(work/'values', object_name)
                     if object_name else True)
    assert records, 'no narrow dispatch exercised'
    return dict(case=case, compiler=cc, records=records, defined_indices=len(defined),
                undefined_indices=[i for i in range(256) if i not in defined],
                mismatches=mismatches, constant_object_equal=objects_equal,
                passed=not mismatches and objects_equal)


def exhaustive_source(signed):
    slots = []
    for n in range(256):
        if signed and n == 128 or not signed and n == 0:
            slots.append('.Lbase:')
        value = n - 128 if signed else n
        slots.append(f'b .Lcase_{value & 255}')
    bodies = [f'.Lcase_{n}:\nmov w0, #{n}\nret' for n in range(256)]
    extension = 'w10, sxtb #2' if signed else 'x10, lsl #2'
    return '''.text
.p2align 2
.global dispatch
.type dispatch,%function
dispatch:
 adrp x9, bytes
 add x9,x9,:lo12:bytes
 ldrb w10,[x9,w0,uxtw]
 adr x11,.Lbase
 add x12,x11,EXTENSION
 br x12
SLOTS
BODIES
.size dispatch,.-dispatch
.section .rodata
.global bytes
.type bytes,%object
bytes:
BYTES
.size bytes,.-bytes
.section .note.GNU-stack,"",%progbits
'''.replace('EXTENSION', extension).replace('SLOTS', '\n'.join(slots)).replace('BODIES', '\n'.join(bodies)).replace(
        'BYTES', '\n'.join(f'.byte {n}' for n in range(256)))


def exhaustive(signed):
    work = OUT / ('signed' if signed else 'unsigned')
    work.mkdir(exist_ok=True)
    (work/'dispatch.S').write_text(exhaustive_source(signed))
    (work/'main.c').write_text('#include <stdio.h>\n#include <stdlib.h>\nextern int dispatch(unsigned);\n'
                              'int main(int c,char**v){printf("%d\\n",dispatch(strtoul(v[1],0,0)));return 0;}\n')
    compile_lift(work, work/'main.c', ['aarch64-linux-gnu-gcc', work/'dispatch.S'])
    records = rewrite(work)
    bad = []
    for index in range(256):
        native, changed = run(work/'native', index), run(work/'values', index)
        if native != (0, f'{index}\n'.encode()) or changed != native:
            bad.append(index)
    return dict(case='signed' if signed else 'unsigned', records=records, defined_indices=256,
                mismatches=bad, constant_object_equal=data_object(work/'native','bytes') == data_object(work/'values','bytes'),
                passed=not bad)


rows = []
for case, cc in [(c, cc) for c in ('a','d','f','g') for cc in ('clang','gcc')]:
    try:
        row = review_case(case, cc)
    except Exception:
        row = dict(case=case, compiler=cc, passed=False, error=traceback.format_exc())
    rows.append(row)
    (OUT/'summary.json').write_text(json.dumps(rows, indent=2)+'\n')
    print(case, cc, row['passed'], row.get('error','')[-500:], flush=True)
for signed in (False, True):
    try:
        row = exhaustive(signed)
    except Exception:
        row = dict(case='signed' if signed else 'unsigned', passed=False, error=traceback.format_exc())
    rows.append(row)
    (OUT/'summary.json').write_text(json.dumps(rows, indent=2)+'\n')
    print(row['case'], row['passed'], row.get('error','')[-500:], flush=True)
raise SystemExit(0 if all(r['passed'] for r in rows) else 1)

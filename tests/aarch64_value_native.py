"""Value translation against the native program, for every defined index (run inside the pinned image).

Table pass, lookup, print, link and qemu, without other instrumentation:
python3 tests/aarch64_value_native.py OUT [CASE...]
"""
import json
import subprocess
import sys
import traceback
from pathlib import Path
from unittest.mock import patch

import gtirb
from elftools.elf.elffile import ELFFile
from gtirb_functions import Function
from gtirb_rewriting import RewritingContext
from gtirb_rewriting.abi import _ABIS
from teapot.arch.aarch64.abi import _ARM64_ELF
from teapot.arch.aarch64.value_translation import ValueLookupPass, ValueTranslation

FIXTURES = Path(__file__).parent / 'fixtures/aarch64_values'
COMPILERS = dict(clang=['clang', '--target=aarch64-linux-gnu'], gcc=['aarch64-linux-gnu-gcc'])


def command(argv, work, name):
    result = subprocess.run(list(map(str, argv)), capture_output=True, text=True, timeout=120)
    (work / (name + '.log')).write_text(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(f'{name}: exit {result.returncode}: {result.stderr[-1500:]}')


def run(binary, *arguments):
    # The lookup borrows registers on Teapot's shadow stack, 8 MiB below SP.
    p = subprocess.run(['qemu-aarch64', '-s', '33554432', '-L', '/usr/aarch64-linux-gnu', str(binary), *map(str, arguments)],
                       capture_output=True, timeout=60)
    return p.returncode, p.stdout, p.stderr


def rodata(binary):
    with open(binary, 'rb') as stream:
        return ELFFile(stream).get_section_by_name('.rodata').data()


def rewrite(work):
    ir = gtirb.IR.load_protobuf(work / 'input.gtirb')
    module = ir.modules[0]
    plan = ValueTranslation()
    with patch.dict(_ABIS, {(module.isa, module.file_format): _ARM64_ELF()}):
        plan.plan(module)
        plan.emit(module)
        functions = Function.build_functions(module)
        context = RewritingContext(module, functions)
        ValueLookupPass(plan, lambda block: block).begin_module(module, functions, context)
        context.apply()
    ir.save_protobuf(work / 'values.gtirb')
    command(['gtirb-pprinter', '--ir', work / 'values.gtirb', '--asm', work / 'values.S', '--policy', 'dynamic'],
            work, 'print')
    command(['gtirb-pprinter', '--ir', work / 'values.gtirb', '-b', work / 'values', '--policy', 'dynamic',
             '--use-gcc', 'aarch64-linux-gnu-gcc'], work, 'link')
    return [dict(dispatch=hex(d.address), width=d.width, signed=d.signed, low=d.low, entries=d.count,
                 known=len(d.targets)) for d in plan.dispatches]


def review_driver(case):
    """The review's programs, called for every index their source defines."""
    undefined = dict(a='n >= 20 && n <= 40', d='n >= 18 && n <= 31', g='n >= 18 && n <= 31').get(case, '0')
    if case in 'ad':
        undefined += ' || (!n && c < 2)'  # index 0 aborts: a run of its own
    body = f'''char scratchpad[1 << 20]; // of Teapot's runtime, for the rewriter's spills
#define main review_original_main
#include "{FIXTURES / (case + ".c")}"
#undef main
int main(int c, char **v) {{
 for (unsigned n = 0; n < 256; n++) {{
  if ({undefined}) continue;
'''
    if case == 'a':
        body += '''struct buf x={40,100,0,3}, y={7,50,0,9}; unsigned char p[8]={0};
  struct bio s={{0},0,0,{&x,&y},5,plus};
  printf("%u: %ld\\n",n,ctrl(&s,n,13,p,1,2,3,4));
'''
    elif case == 'f':
        body += 'printf("%u: %u\\n",n,f(&n,3336));\n'
    else:
        body += 'printf("%u: %u\\n",n,f(n,3336));\n'
    body += ' }\n'
    constants = dict(a='modes', d='modes', g='threes').get(case)
    if constants:
        body += f' volatile const unsigned char *q={constants}; for (int i=0;i<24;i++) printf("%u ",q[i]);\n'
    return body + ' return 0;\n}\n'


def table_source(width, signed, count, value=10, base=11, result=12):
    """A dispatch over `count` entries, all different, forwards and backwards; then a labelled datum whose
    value names code of the function that no table entry names. Behind the jump every other register and the
    flags must be as before; the registers of the dispatch are given by number."""
    low = -(count // 2) if signed else 0
    order = [(i * 7) % count for i in range(count)] if count % 7 else list(range(count))
    slots = []
    for slot in range(count + 1):
        if slot == -low:
            slots.append('.Lbase:')
        slots.append(f'b .Lcase_{slot}')
    entries = '\n'.join(f'.{"byte" if width == 1 else "hword"} {o + low}' for o in order)
    load, scale, extend = ('ldrb', '', 'b') if width == 1 else ('ldrh', ' #1', 'h')
    extension = f'w{value}, sxt{extend} #2' if signed else f'x{value}, lsl #2'
    others = [n for n in range(1, 18) if n not in (9, value, base, result)]
    fill = '\n'.join(f' mov x{n}, #{1000 + n}' for n in others)
    compare = '\n'.join(f' cmp x{n}, #{1000 + n}\n b.ne .Lchanged' for n in others)
    bodies = '\n'.join(f'.Lcase_{n}:\nmov w0, #{n}\nb .Lcheck' for n in range(count + 1))
    return f'''.text
.p2align 2
.global dispatch
.type dispatch,%function
dispatch:
{fill}
 mov x9, #0x60000000
 msr nzcv, x9
 adrp x9, table
 add x9, x9, :lo12:table
 {load} w{value}, [x9, w0, uxtw{scale}]
 adr x{base}, .Lbase
 add x{result}, x{base}, {extension}
 br x{result}
{chr(10).join(slots)}
{bodies}
.Lcheck:
 mrs x9, nzcv
 lsr x9, x9, #28
 cmp x9, #6
 b.ne .Lchanged
{compare}
 ret
.Lchanged:
 mov w0, #-1
 ret
.size dispatch, .-dispatch
.section .rodata
.balign 2
.global table
.type table, %object
table:
{entries}
.size table, .-table
.global after
.type after, %object
after:
.{"byte" if width == 1 else "hword"} {count + low}
.size after, .-after
.section .note.GNU-stack,"",%progbits
''', [str(o) for o in order]


def review_case(case, cc, work):
    (work / 'driver.c').write_text(review_driver(case))
    command([*COMPILERS[cc], '-O2', work / 'driver.c', '-o', work / 'native'], work, 'compile')
    return ()


def table_case(width, signed, count, work, registers=()):
    source, expected = table_source(width, signed, count, *registers)
    (work / 'dispatch.S').write_text(source)
    (work / 'main.c').write_text(f'''#include <stdio.h>
#include <stdlib.h>
char scratchpad[1 << 20]; // of Teapot's runtime, for the rewriter's spills
extern int dispatch(unsigned);
int main(int c, char **v) {{
 if (c > 1) return printf("%d\\n", dispatch(atoi(v[1]))) < 0;
 for (unsigned n = 0; n < {count}; n++) printf("%d\\n", dispatch(n));
 return 0;
}}
''')
    command(['aarch64-linux-gnu-gcc', '-O2', work / 'main.c', work / 'dispatch.S', '-o', work / 'native'], work, 'compile')
    return expected


CASES = {f'{case}-{cc}': (lambda work, case=case, cc=cc: review_case(case, cc, work))
         for case in 'adfg' for cc in COMPILERS}
CASES.update({f'{name}-{"signed" if signed else "unsigned"}-{count}':
              (lambda work, w=width, s=signed, c=count: table_case(w, s, c, work))
              for name, width, counts in (('byte', 1, (240, 20)), ('half', 2, (4000, 300)))
              for signed in (False, True) for count in counts})
# Through X16 and X17, as Clang jumps: value, base, result.
CASES.update({f'{name}-x{r[0]}-x{r[1]}-x{r[2]}': (lambda work, w=width, r=r: table_case(w, False, 20, work, r))
              for name, width in (('byte', 1), ('half', 2)) for r in ((17, 16, 16), (16, 17, 17), (17, 16, 17), (16, 17, 16),
                                                                      (10, 11, 16), (10, 11, 17), (16, 11, 12), (17, 11, 17))})


# The lift holds only the tail of this table, and its start is not visible: GCC keeps the address in x8 across a call.
REFUSED = {'spilled-start-gcc': (FIXTURES / 'g50008.c', 'the start of its table is not known')}


def check_refused(name, work):
    source, reason = REFUSED[name]
    work.mkdir(parents=True, exist_ok=True)
    command([*COMPILERS['gcc'], '-O2', '-fno-pie', '-no-pie', source, '-o', work / 'native'], work, 'compile')
    command(['ddisasm-aarch64', work / 'native', '--ir', work / 'input.gtirb', '-j', '1'], work, 'lift')
    try:
        records, refusal = rewrite(work), None
    except ValueError as error:
        records, refusal = None, str(error)
    return dict(case=name, records=records, refusal=refusal, passed=refusal is not None and reason in refusal)


def check(name, work):
    work.mkdir(parents=True, exist_ok=True)
    expected = CASES[name](work)
    command(['ddisasm-aarch64', work / 'native', '--ir', work / 'input.gtirb', '-j', '1'], work, 'lift')
    records = rewrite(work)
    assert records, 'no narrow dispatch exercised'
    native, changed = run(work / 'native'), run(work / 'values')
    row = dict(case=name, records=records, results=len(native[1].splitlines()), native=native[0], changed=changed[0],
               output_equal=native == changed and run(work / 'native', 0) == run(work / 'values', 0),
               # The link adds crt1's own _IO_stdin_used in front.
               rodata_kept=rodata(work / 'values').endswith(rodata(work / 'native')))
    passed = row['output_equal'] and row['rodata_kept'] and native[0] == 0
    if expected:
        assert native[1].decode().split() == expected
        beyond = len(expected)  # reads the labelled datum after the table
        assert run(work / 'native', beyond)[:2] == (0, f'{beyond}\n'.encode())
        stopped = run(work / 'values', beyond)
        row['stop'] = [stopped[0], stopped[2].decode(errors='replace').splitlines()[:1]]
        passed &= stopped[0] != 0 and records[0]['dispatch'].encode() in stopped[2]
    return dict(row, passed=passed)


def main():
    out, rows = Path(sys.argv[1]), []
    for name in sys.argv[2:] or [*CASES, *REFUSED]:
        try:
            row = (check_refused if name in REFUSED else check)(name, out / name)
        except Exception:
            row = dict(case=name, passed=False, error=traceback.format_exc())
        rows.append(row)
        print(name, 'passed' if row['passed'] else 'FAILED', row.get('error', '')[-800:], flush=True)
        (out / 'summary.json').write_text(json.dumps(rows, indent=1) + '\n')
    raise SystemExit(0 if all(r['passed'] for r in rows) else 1)


if __name__ == '__main__':
    main()

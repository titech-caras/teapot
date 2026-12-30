"""A program rewritten in several parts (teapot/parts.py) is the same program: same code, output and reports."""
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from elftools.elf.elffile import ELFFile
import gtirb

from teapot import parts
from teapot.datacls.linked_component import LinkedComponent
from teapot.parts import PartError, Plan, SHARED_PREFIX
from teapot.pipeline import TeapotPipeline
from teapot.arch.aarch64.transfer_audit import audit_landings
from teapot.utils.reproducible import load_ir
import linked_places
import live_registers
from runtime_contract_support import fixture_contract

ROOT = Path(__file__).resolve().parents[1]

# Calls and jumps between functions in both directions, a call that does not return, functions named only in data, a
# jump table, private functions with the same name as others get in other files, two gadgets in a function, and two whose
# wrong path goes through a function at the other end of the program: there and back, and there only.
PROGRAM = r"""
#include <stdio.h>
#include <stdlib.h>
unsigned size = 16;
unsigned char *table, probe[256 * 512];
volatile unsigned char sink;
__attribute__((noinline)) void look(unsigned char x) { if (x < size) sink &= probe[table[x] * 512]; }
__attribute__((noinline)) unsigned char fetch(unsigned char x);
__attribute__((noinline)) void touch(unsigned char x);
__attribute__((noinline)) void around(unsigned char x) { if (x < size) sink &= probe[fetch(x) * 512]; }
__attribute__((noinline)) void beyond(unsigned char x) { if (x < size) touch(x); }
__attribute__((noinline, noreturn)) void leave(int code) { printf("leaving\n"); exit(code); }
__attribute__((noinline)) int add(int a, int b) { return a + b; }
__attribute__((noinline)) int sub(int a, int b) { if (b > 1000) leave(3); return a - b; }
__attribute__((noinline)) int twice(int a, int b) { look(a); return add(a, b) + sub(a, b); }
int split(int x);
#ifndef __riscv
__attribute__((noinline)) int split(int x) { return x ? 2 * x + 1007 : 1007; }
#endif
int (*const operations[])(int, int) = {add, sub, twice};
int (*volatile chosen)(int, int);
__attribute__((noinline)) int choose(int kind, int a) {
    switch (kind) {
    case 0: return add(a, 1);
    case 1: return sub(a, 2) * 3;
    case 2: return twice(a, 3);
    case 3: look(a); return a ^ 5;
    case 4: return a << 3;
    case 5: puts("five"); return 7;
    case 6: return operations[a % 3](a, 4);
    case 7: return a * 11;
    case 8: return add(a, 8) ^ 21;
    case 9: return a - 90;
    case 10: return sub(a, 6) + 77;
    case 11: look(a); return a | 64;
    case 12: return twice(a, 5) - 9;
    case 13: return a / 3;
    case 14: puts("fourteen"); return 14;
    case 15: return operations[a % 3](a, 9);
    case 16: return a % 7;
    case 17: return add(a, 100) * 2;
    case 18: return ~a;
    default: return -1;
    }
}
__attribute__((noinline)) unsigned char fetch(unsigned char x) { return table[x]; }
__attribute__((noinline)) void touch(unsigned char x) { sink &= probe[table[x] * 512]; }
int main(int argc, char **argv) {
    unsigned char buf[16];
    FILE *f = fopen(argv[1], "rb");
    size_t n = fread(buf, 1, sizeof buf, f);
    int sum = 0;
    table = calloc(size, 1);
    chosen = argc > 1 ? add : sub;
    sum += chosen(n, 1);
    for (size_t i = 0; i < n; i++) {
        look(buf[i]);
        around(buf[i]);
        beyond(buf[i]);
        sum += split(buf[i] & 3);
        sum += choose(buf[i] % 20, buf[i]) + operations[buf[i] % 3](sum, buf[i]);
    }
    printf("read %zu bytes, %d\n", n, sum);
    if (n > 8) leave(4);
    return 0;
}
"""

# The same split() as compilers write a function with a rare half: far from each other, with registers live over both
# jumps, here t1, which a far jump between two ordinary functions may change.
SPLIT = """
.text
.globl split
.type split,@function
split: li t1,1000
addi t1,t1,7
bnez a0,1f
2: add a0,a0,t1
ret
1: jal zero,split_cold
.size split,.-split
.section .text.unlikely,"ax",@progbits
.type split_cold,@function
split_cold: slli a0,a0,1
jal zero,2b
.size split_cold,.-split_cold
.section .note.GNU-stack,"",@progbits
"""

# In place of a fuzzer: prints how often each coverage counter was hit.
COUNTERS = """
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static uint32_t *first, *last;
static unsigned hits[4096];
static void show(void) {
    fprintf(stderr, "COUNTERS");
    for (long i = 0; i < last - first; i++) fprintf(stderr, " %u", hits[i]);
    fprintf(stderr, "\\n");
}
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    first = start, last = stop;
    for (uint32_t i = 0; start + i < stop; i++) start[i] = i + 1;
    atexit(show);
}
void __sanitizer_cov_trace_pc_guard(uint32_t *guard) { hits[guard - first]++; }
void hfuzz_trace_pc(uintptr_t pc) { (void)pc; }
"""

# Exceptions that cross several functions, with clean-up on the way; one is thrown again. A part can begin behind apart(),
# not behind a function whose last instruction calls _Unwind_Resume.
CXX_PROGRAM = r"""
#include <cstdio>
#include <stdexcept>
#include <string>
unsigned size = 16;
unsigned char *table, probe[256 * 512];
volatile unsigned char sink;
int closed;
struct Guard { int &n; explicit Guard(int &n) : n(n) {} ~Guard() { n++; } };
__attribute__((noinline)) void look(unsigned char x) { if (x < size) sink &= probe[table[x] * 512]; }
__attribute__((noinline)) int fail(int kind) {
    Guard guard(closed);
    if (kind == 1) throw std::runtime_error("one");
    if (kind == 2) throw 42;
    if (kind == 3) throw std::string("three");
    look(kind);
    return kind;
}
__attribute__((noinline)) int apart(int x) { return 3 * x + 1; }
__attribute__((noinline)) int middle(int kind) {
    Guard guard(closed);
    try { return fail(kind) + 1; }
    catch (int value) { if (kind == 2) throw; return value; }
}
__attribute__((noinline)) int apart(int x, int y) { return x ^ 5 * y; }
__attribute__((noinline)) int outer(int kind) {
    try { return middle(kind); }
    catch (const std::exception &e) { printf("caught %s\n", e.what()); return -1; }
    catch (const std::string &s) { printf("caught string %s\n", s.c_str()); return -3; }
    catch (...) { puts("caught something"); return -2; }
}
int main(int argc, char **argv) {
    unsigned char buf[16];
    FILE *f = fopen(argv[1], "rb");
    size_t n = fread(buf, 1, sizeof buf, f);
    int sum = 0;
    table = new unsigned char[size]();
    for (size_t i = 0; i < n; i++) { look(buf[i]); sum += outer(buf[i] % 6) + apart(i) + apart(i, n); }
    printf("read %zu bytes, %d, closed %d\n", n, sum, closed);
}
"""

MACHINES = {
    "x64": dict(
        cc="gcc", objdump="objdump", cmake=[], link=["-lasan"], run=[],
        external=["/lib/x86_64-linux-gnu/libc.so.6", "/lib64/ld-linux-x86-64.so.2"]),
    "aarch64": dict(
        cc="aarch64-linux-gnu-gcc", objdump="aarch64-linux-gnu-objdump",
        cmake=["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=aarch64",
               "-DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc", "-DCMAKE_ASM_COMPILER=aarch64-linux-gnu-gcc"],
        link=["-B/usr/lib/llvm-18/bin", "-Wl,--emit-relocs", "-l:libasan.so.5"],
        run=["qemu-aarch64", "-R", "0x40000000000", "-s", "33554432", "-L", "/usr/aarch64-linux-gnu"],
        external=["/usr/aarch64-linux-gnu/lib/libc.so.6", "/usr/aarch64-linux-gnu/lib/ld-linux-aarch64.so.1"]),
    "riscv64": dict(
        cc="riscv64-linux-gnu-gcc", objdump="riscv64-linux-gnu-objdump",
        cmake=["-DCMAKE_SYSTEM_NAME=Linux", "-DCMAKE_SYSTEM_PROCESSOR=riscv64",
               "-DCMAKE_C_COMPILER=riscv64-linux-gnu-gcc", "-DCMAKE_ASM_COMPILER=riscv64-linux-gnu-gcc",
               "-DTEAPOT_DIFT_LAYOUT=riscv64-sv39"],
        link=["-B/usr/lib/llvm-18/bin", "-Wl,--no-relax", "-lasan"],
        run=["qemu-riscv64", "-R", "0x4000000000", "-s", "33554432", "-L", "/usr/riscv64-linux-gnu"],
        external=["/usr/riscv64-linux-gnu/lib/libc.so.6", "/usr/riscv64-linux-gnu/lib/ld-linux-riscv64-lp64d.so.1"]),
}


def run(*command, status=0, **options):
    result = subprocess.run([str(argument) for argument in command], capture_output=True, text=True, timeout=600,
                            **options)
    if status is not None and result.returncode != status:
        raise AssertionError(f"{command}: {result.returncode}\n{result.stdout[-2000:]}\n{result.stderr[-4000:]}")
    return result


# The driver, for a program whose code is too large for direct branches between its parts, although it is small.
FAR_DRIVER = """
import teapot.components.layout, teapot.parts
teapot.components.layout.BRANCH_RANGE = 1 << 14
from teapot.components.__main__ import main
main()
"""


def functions(objdump, nm, program):
    """{function or copy: instructions without the addresses, which depend on the place in the program}"""
    names = {}
    for line in run(nm, "-n", program).stdout.splitlines():
        address, kind, name = line.rsplit(maxsplit=2) if len(line.split()) == 3 else ("", "", "")
        if kind in ("t", "T") and not name.startswith((".", "$", "__teapot_part_", "__teapot_linked", "__guard")):
            names.setdefault(int(address, 16), name)
    code, current = {}, None
    listing = run(objdump, "-d", "--no-show-raw-insn", "-j", ".teapot_component_text", "-j", ".teapot_transient",
                  program).stdout
    for line in listing.splitlines():
        match = re.match(r"\s*([0-9a-f]+):\t(.*)", line)
        if match is None:
            continue
        if int(match[1], 16) in names:
            current = code.setdefault(names[int(match[1], 16)], [])
        text = re.sub(r"[#<].*|-?0x[0-9a-f]+(?=\(%rip\))|(?<![\w%$#-])[0-9a-f]{5,}\b", "", match[2])
        text = re.sub(r"0x[0-9a-f]+", lambda number: "ADDRESS" if 0x200000 <= int(number[0], 16) < 0x20000000
                      else number[0], text)
        instruction = re.sub(r"\s+", " ", text).strip()
        if current is not None and not re.match(r"nop|data16|cs nop|xchg %ax,%ax|udf", instruction):
            current.append(instruction)
    for instructions in code.values():
        while instructions and instructions[-1] == "int3":  # the linker fills the gap between two objects
            instructions.pop()
    return code


@unittest.skipUnless(all(shutil.which(tool) for tool in ("ddisasm", "gtirb-pprinter", "cmake")), "needs the image")
class PartsTests(unittest.TestCase):
    def build(self, machine, root, cxx, coverage=False, texts=None, far=False, driver=FAR_DRIVER):
        """{number of parts: linked program}, and the original. far: driver makes the parts; every second one lies at least
        128 MiB behind the one before."""
        tools = MACHINES[machine]
        (root / "input").write_bytes(bytes([1, 200, 4, 6, 14, 24, 3]))
        compiler, external = tools["cc"], list(tools["external"])
        if cxx:
            compiler = compiler.replace("gcc", "g++")
            for name in ("libstdc++.so.6", "libgcc_s.so.1", "libm.so.6"):
                external.append(run(compiler, "-print-file-name=" + name).stdout.strip())
        source = root / ("program.cpp" if cxx else "program.c")
        source.write_text(CXX_PROGRAM if cxx else PROGRAM)
        sources = [source]
        if texts is not None:
            source.write_text(texts[0])
        if texts is not None or machine == "riscv64" and not cxx:
            sources.append(root / "split.S")
            sources[1].write_text(texts[1] if texts is not None else SPLIT)
        # Position-independent code takes the address of a global function from the GOT on AArch64.
        # In a far program the functions stay in the order of the source, with their rare halves.
        order = ["-fno-toplevel-reorder", "-fno-reorder-blocks-and-partition"] if far else []
        run(compiler, "-O2", *(["-fPIC"] if machine == "aarch64" else []), *order, "-no-pie", "-Wl,--emit-relocs", *sources,
            "-o", root / "original")
        run("cmake", "-S", ROOT / "libcheckpoint", "-B", root / "runtime", "-DBUILD_TESTING=OFF",
            f"-DTEAPOT_ENABLE_COVERAGE={'ON' if coverage else 'OFF'}", *tools["cmake"])
        counters = []
        if coverage:
            (root / "counters.c").write_text(COUNTERS)
            counters.append(root / "counters.o")
            run(compiler, "-O2", "-mgeneral-regs-only", "-c", root / "counters.c", "-o", *counters)
        run("cmake", "--build", root / "runtime", "--target", "checkpoint", "-j", "2")
        programs, named = {}, {}
        # Far: nearly every function in a part of its own.
        for count in (1, 3 if not far else 16 if texts is None else 8):
            out = root / f"out{count}"
            for again in ("", "-again") if count > 1 else ("",):
                command = ["-c", driver] if far and count > 1 else ["-m", "teapot.components"]
                result = run(sys.executable, *command, "--executable", root / "original",
                             *(option for path in external for option in ("--external", path)),
                             "--runtime-contract", root / "runtime/libcheckpoint.contract.json",
                             "--cache", root / "cache", "--out", f"{out}{again}", "--ddisasm", "ddisasm",
                             "--pprinter", "gtirb-pprinter", "--cc", tools["cc"], "--parts", count, cwd=ROOT)
                self.assertIn(f'"cache_hits": {int(bool(again))}', result.stdout)
                if machine == "aarch64" and not cxx and not again and texts is None:
                    self.assertRegex(result.stdout, r"value translation: [1-9]\d* dispatches")
            objects = sorted(out.glob("component-*.o"))
            if far and count > 1:
                self.assertGreater(len(objects), 5)
            else:
                self.assertEqual(len(objects), count)
            programs[count] = root / f"program{count}"
            if far and count > 1:
                pieces = re.split(r"(?<=teapot_component_\d\d\d) ALIGN\(16\)", (out / "layout.ld").read_text())
                self.assertEqual(len(pieces) - 1, len(list(out.glob("component-*.o"))))
                layout = pieces[0] + "".join((" ALIGN(16)", " ALIGN(0x10000000)")[number % 2 == 0] + piece
                                             for number, piece in enumerate(pieces[1:]))
                (out / "layout.ld").write_text(layout)
            run(compiler, "-fuse-ld=lld", "-no-pie", "-nostartfiles", f"-Wl,-T,{out / 'layout.ld'}", *objects, *counters,
                f"-L{root / 'runtime'}", "-lcheckpoint", "-Wl,--emit-relocs", *tools["link"], "-o", programs[count])
            if machine != "x64" and driver == FAR_DRIVER:  # there the code is the same, instruction by instruction
                named[count] = linked_places.places(programs[count], objects)  # validate_linked can remove the relocations
            run(sys.executable, "-m", "teapot.components.validate_linked", "--inputs", out / "inputs.json",
                programs[count], cwd=ROOT)
        if named:
            self.assertGreater(sum(map(len, named[1].values())), 100)
            whole, cut = named.values()
            self.assertEqual(set(whole), set(cut))
            for function in whole:
                self.assertEqual(whole[function], cut[function], function)
        return programs, root / "original"

    def check(self, machine, cxx=False, far=False):
        tools = MACHINES[machine]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            programs, original = self.build(machine, root, cxx, far=far)
            expected = run(*tools["run"], original, root / "input")
            code = {count: functions(tools["objdump"], tools["objdump"].replace("objdump", "nm"), program)
                    for count, program in programs.items() if not far}
            if not far:
                self.assertEqual(set(code[1]), set(code[3]))
            reports = {}
            for count, program in programs.items():
                result = run(*tools["run"], program, root / "input")
                self.assertEqual(result.stdout, expected.stdout)
                reports[count] = [line.split(",")[1].strip() for line in result.stderr.splitlines()
                                  if line.startswith("[teapot], 4")]
            whole, cut = reports.values()
            self.assertTrue(whole)
            self.assertEqual(whole, cut)
            return code

    def test_registers_that_are_live_between_the_halves_of_a_function(self):
        for machine, far in [*((machine, False) for machine in MACHINES), ("aarch64", True)]:
            tools = MACHINES[machine]
            with self.subTest(machine=machine, far=far), tempfile.TemporaryDirectory() as directory:
                if not shutil.which(tools["cc"]):
                    self.skipTest("needs the image")
                root = Path(directory)
                programs, original = self.build(machine, root, False, texts=live_registers.program(machine), far=far)
                self.assertRegex(run(*tools["run"], original).stdout, "^0 registers wrong")
                halves = [re.search(rf"^\S+ t {name}$", run(tools["objdump"].replace("objdump", "nm"), part).stdout, re.M | re.I)
                          for name in ("live0", "live0_cold") for part in sorted((root / f"out{max(programs)}").glob("component-*.o"))]
                middle = len(halves) // 2
                self.assertNotEqual([bool(found) for found in halves[:middle]], [bool(found) for found in halves[middle:]])
                for count, program in programs.items():
                    with self.subTest(machine=machine, far=far, parts=count):
                        self.assertEqual(run(*tools["run"], program).stdout, run(*tools["run"], original).stdout)

    def test_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            programs, _ = self.build("x64", root, False, coverage=True)
            hits = {}
            for count, program in programs.items():
                line, = re.findall("^COUNTERS (.*)$", run(program, root / "input").stderr, re.M)
                hits[count] = sorted(int(number) for number in line.split() if number != "0")
            self.assertGreater(len(hits[1]), 10)
            self.assertEqual(hits[1], hits[3])

    def test_x64(self):
        for cxx in (False, True):
            code = self.check("x64", cxx)
            for name in code[1]:
                with self.subTest(cxx=cxx, function=name):
                    self.assertEqual(code[1][name], code[3][name])

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc") and shutil.which("qemu-aarch64"), "needs the image")
    def test_aarch64(self):
        for cxx in (False, True):
            with self.subTest(cxx=cxx):
                self.check("aarch64", cxx)

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc") and shutil.which("qemu-aarch64"), "needs the image")
    def test_aarch64_with_parts_that_are_far_apart(self):
        for cxx in (False, True):
            with self.subTest(cxx=cxx):
                self.check("aarch64", cxx, far=True)

    @unittest.skipUnless(shutil.which("aarch64-linux-gnu-gcc") and shutil.which("qemu-aarch64"), "needs the image")
    def test_a_wrong_way_into_a_far_part_is_refused(self):
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(AssertionError, "veneer paths enter"):
            # Direct branches, as in a small program: the linker adds veneers, which overwrite x16.
            self.build("aarch64", Path(directory), False, far=True,
                       driver="import teapot.components.rewrite, teapot.parts\nteapot.parts.GROWTH = 0" + FAR_DRIVER)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            program = self.build("aarch64", root, False, far=True)[0][16]

            def audit():
                with program.open("rb") as stream:
                    return audit_landings(ELFFile(stream))
            self.assertGreater(audit()["long_jumps"], 10)
            landings = [int(line.split()[0], 16) for line in run("aarch64-linux-gnu-nm", program).stdout.splitlines()
                        if "_restore__teapot__" in line]
            with program.open("r+b") as stream:
                sections = list(ELFFile(stream).iter_sections())
                places = [section["sh_offset"] + address - section["sh_addr"] + 4 for address in landings
                          for section in sections if section["sh_addr"] <= address < section["sh_addr"] + section["sh_size"]]
                self.assertEqual(len(places), len(landings))
                stream.seek(places[0])
                load = int.from_bytes(stream.read(4), "little")
                for word, message in ((0xd503201f, "arrive where nothing gives it back"),  # NOP
                                      (load + (1 << 10), "use 2 places for x16")):
                    with self.subTest(message=message):
                        for place in places:
                            stream.seek(place)
                            stream.write(word.to_bytes(4, "little"))
                        stream.flush()
                        with self.assertRaisesRegex(ValueError, message):
                            audit()

    @unittest.skipUnless(shutil.which("riscv64-linux-gnu-gcc") and shutil.which("qemu-riscv64"), "needs the image")
    def test_riscv64(self):
        for cxx in (False, True):
            with self.subTest(cxx=cxx):
                self.check("riscv64", cxx)


# The driver for a machine on which the parts DOOMED find no memory. With OTHER_CUT the same command cuts the program
# in other places.
KILLING_DRIVER = """
import os, signal
import teapot.parts as parts
rewrite, cuts = parts.rewrite_part, parts.Plan._cuts

def rewrite_or_die(pipeline, plan, number):
    if str(number) in os.environ["DOOMED"].split():
        os.kill(os.getpid(), signal.SIGKILL)
    rewrite(pipeline, plan, number)

parts.rewrite_part = rewrite_or_die
if "OTHER_CUT" in os.environ:
    parts.Plan._cuts = lambda plan, count: cuts(plan, count)[1:]
from teapot.components.__main__ import main
main()
"""


@unittest.skipUnless(all(shutil.which(tool) for tool in ("ddisasm", "gtirb-pprinter", "cmake")), "needs the image")
class RestartTests(unittest.TestCase):
    """An attempt that failed leaves finished parts. A new attempt takes them if, and only if, they fit."""

    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.root = root = Path(cls.directory.name)
        cls.tools = MACHINES["x64"]
        (root / "input").write_bytes(bytes([1, 200, 4, 6, 14, 24, 3]))
        (root / "program.c").write_text(PROGRAM)
        run(cls.tools["cc"], "-O2", "-no-pie", "-Wl,--emit-relocs", root / "program.c", "-o", root / "original")
        run("cmake", "-S", ROOT / "libcheckpoint", "-B", root / "runtime", "-DBUILD_TESTING=OFF",
            "-DTEAPOT_ENABLE_COVERAGE=OFF", *cls.tools["cmake"])
        run("cmake", "--build", root / "runtime", "--target", "checkpoint", "-j", "2")
        failed = cls.rewrite(root / "failed", "none", doomed="2", status=1)
        assert "part 2: the process was killed, probably for lack of memory" in failed.stderr, failed.stderr
        cls.attempt = next((root / "failed").glob("*.building-*")).name
        assert (root / "failed" / cls.attempt / "part-1/result.json").exists()

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    @classmethod
    def rewrite(cls, cache, out, doomed="", status=0, options=(), **environment):
        return run(sys.executable, "-c", KILLING_DRIVER, "--executable", cls.root / "original",
                   *(option for path in cls.tools["external"] for option in ("--external", path)),
                   "--runtime-contract", cls.root / "runtime/libcheckpoint.contract.json", "--cache", cache,
                   "--out", cls.root / out, "--ddisasm", "ddisasm", "--pprinter", "gtirb-pprinter",
                   "--cc", cls.tools["cc"], "--parts", 4, "--part-jobs", 1, *options, cwd=ROOT, status=status,
                   env={**os.environ, "DOOMED": doomed, **environment})

    def cache(self):
        """A copy of the cache that the failed attempt has left, and the folder of the attempt."""
        cache = self.root / self.id().rsplit(".", 1)[1]
        shutil.copytree(self.root / "failed", cache)
        return cache, cache / self.attempt

    def runs(self, out):
        """The parts are linked, the audit accepts the program, and it does what the original does."""
        out = self.root / out
        program = out.with_suffix(".linked")
        run(self.tools["cc"], "-fuse-ld=lld", "-no-pie", "-nostartfiles", f"-Wl,-T,{out / 'layout.ld'}",
            *sorted(out.glob("component-*.o")), f"-L{self.root / 'runtime'}", "-lcheckpoint", "-Wl,--emit-relocs",
            *self.tools["link"], "-o", program)
        run(sys.executable, "-m", "teapot.components.validate_linked", "--inputs", out / "inputs.json", program, cwd=ROOT)
        expected = run(*self.tools["run"], self.root / "original", self.root / "input").stdout
        result = run(*self.tools["run"], program, self.root / "input")
        self.assertEqual(result.stdout, expected)
        self.assertIn("[teapot], 4", result.stderr)

    def test_finished_parts_are_taken_and_only_the_others_are_made(self):
        cache, attempt = self.cache()
        before = {number: (attempt / f"part-{number}/component.o").read_bytes() for number in (0, 1)}
        result = self.rewrite(cache, "again", doomed="0 1")  # these two would die if they were made again
        self.assertIn("2 of 4 parts are taken from an earlier attempt", result.stdout)
        entry, = (path for path in cache.iterdir() if path.is_dir() and ".building-" not in path.name)
        for number, content in before.items():
            self.assertEqual((entry / f"part-{number}/component.o").read_bytes(), content)
        self.runs("again")
        # The entry is as good as one that was made in one go.
        self.assertIn('"cache_hits": 1', self.rewrite(cache, "third", doomed="0 1 2 3").stdout)

    def test_parts_of_another_plan_are_never_mixed_in(self):
        cache, attempt = self.cache()
        result = self.rewrite(cache, "other", OTHER_CUT="1")  # the same command and key, but cut in other places
        self.assertNotIn("are taken", result.stdout)
        old = {path.read_bytes() for path in attempt.glob("part-*/component.o")}
        new = {path.read_bytes() for path in (self.root / "other").glob("component-*.o")}
        self.assertEqual(len(new), 3)
        self.assertFalse(old & new)
        self.runs("other")

    def test_a_part_with_a_changed_file_or_record_is_made_again(self):
        cache, attempt = self.cache()
        with (attempt / "part-0/component.o").open("r+b") as file:  # one bit
            file.seek(1000)
            byte = file.read(1)[0]
            file.seek(1000)
            file.write(bytes([byte ^ 1]))
        record = attempt / "part-1/result.json"
        record.write_text(record.read_text()[:-20])  # killed while it wrote
        result = self.rewrite(cache, "changed")
        self.assertNotIn("are taken", result.stdout)
        self.runs("changed")

    def test_another_option_or_lift_has_no_use_for_them(self):
        cache, attempt = self.cache()
        self.assertNotIn("are taken", self.rewrite(cache, "option", options=("--no-fault-continue",)).stdout)
        (attempt / "lift.gtirb").unlink()  # a new lift names everything in another way
        self.assertNotIn("are taken", self.rewrite(cache, "lift").stdout)
        self.runs("lift")


@unittest.skipUnless(shutil.which("ddisasm"), "needs the image")
class PlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        root = Path(cls.directory.name)
        (root / "program.c").write_text(PROGRAM)
        run("gcc", "-O2", "-no-pie", "-Wl,--emit-relocs", root / "program.c", "-o", root / "program")
        run("ddisasm", root / "program", "--ir", root / "lift.gtirb")
        cls.root = root

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def prepared(self):
        pipeline = TeapotPipeline(load_ir(self.root / "lift.gtirb"), runtime_contract=fixture_contract("x64"),
                                  linked_component=LinkedComponent("a" * 64, frozenset(), frozenset()))
        pipeline.prepare()
        return pipeline

    def test_every_function_and_its_copy_are_in_one_part(self):
        pipeline = self.prepared()
        plan = Plan(pipeline, 4)
        self.assertGreater(plan.count, 2)
        for function in plan.functions:
            owners = {plan.part_of_original(block) for block in function.get_all_blocks()} - {None}
            self.assertLessEqual(len(owners), 1, function.get_name())
        for original, copy in plan.copies.items():
            self.assertEqual(plan._owner[original], plan._owner[copy.uuid])
        # No part begins behind a call: the pad for its return belongs to the caller.
        for first in plan.first:
            before = [block for block in plan.text.blocks if isinstance(block, gtirb.CodeBlock) and block.size and
                      block.offset + block.size <= first.offset]
            last = max(before, key=lambda block: block.offset + block.size)
            self.assertFalse([edge for edge in last.outgoing_edges if edge.label.type in
                              (gtirb.Edge.Type.Call, gtirb.Edge.Type.Fallthrough)])

    def test_a_use_that_nobody_shares_is_refused(self):
        pipeline = self.prepared()
        plan = Plan(pipeline, 3)
        self.assertTrue(all(name.startswith(SHARED_PREFIX) for name in plan.shared.values()))
        plan.shared.clear()
        with self.assertRaisesRegex(PartError, "which its owner does not share"):
            parts.rewrite_part(pipeline, plan, plan.count - 1)

    def test_the_parent_reports_what_went_wrong_in_a_part(self):
        pipeline = self.prepared()
        plan = Plan(pipeline, 3)
        directory = self.root / "failed"
        directory.mkdir()

        def rewrite(pipeline, plan, number):
            if number == 1:
                raise ValueError("this one fails")

        with patch.object(parts, "rewrite_part", rewrite):
            with self.assertRaisesRegex(PartError, "part 1: this one fails; its messages are in .*part-1/log"):
                parts.run_parts(pipeline, plan, 1, directory, lambda number, folder: {"number": number})
        self.assertFalse((directory / "part-2").exists())  # nothing is started after a failure
        directory = self.root / "killed"
        directory.mkdir()
        with patch.object(parts, "rewrite_part", lambda *_: os.kill(os.getpid(), signal.SIGKILL)):
            with self.assertRaisesRegex(PartError, "part 0: the process was killed, probably for lack of memory"):
                parts.run_parts(pipeline, plan, 1, directory, lambda *_: None)
        directory = self.root / "good"
        directory.mkdir()
        with patch.object(parts, "rewrite_part", lambda *_: None):
            self.assertEqual(parts.run_parts(pipeline, plan, 2, directory, lambda number, folder: {"number": number}),
                             [{"number": number} for number in range(plan.count)])


if __name__ == "__main__":
    unittest.main()

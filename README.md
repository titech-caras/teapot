# Teapot

Teapot finds Spectre gadgets in Linux programs without their source code. It rewrites a compiled program so that every conditional branch can also take the wrong side for a while, as a CPU does when it mispredicts, and then roll back. While the program runs or is fuzzed, Teapot follows the input through registers and memory and reports each place where the wrong path leaks data.

It supports x86-64, AArch64 and RISC-V (RV64) ELF programs. Stripped and position-independent programs work; relocations or debug information are not needed.

The method is described in "Teapot: Efficiently Uncovering Spectre Gadgets in COTS Binaries", [CGO 2025](https://dl.acm.org/doi/10.1145/3696443.3708936). That version, for x86-64 only, is the branch `main`; this is the branch `multiarch`.

[Listen to Teapot on suno.ai!](https://suno.com/song/907f1bb5-ad72-4a9f-9e08-053d121c696c)

## Quick start (x86-64)

Build the image once. It compiles the disassembler from source, which takes about half an hour and 15 GB of memory. The image holds all tools; Teapot itself is mounted from your checkout.

<!-- run: host -->
```shell
git clone --recurse-submodules -b multiarch https://github.com/titech-caras/teapot.git
cd teapot
docker build -t teapot-eval .
docker run --rm -it -v "$PWD:/workspace/teapot" teapot-eval
```

Inside the container, make a small program with a gadget. The input byte `x` is checked, but on the wrong path it still reads behind `table`:

<!-- run: x64 -->
```shell
mkdir -p /tmp/demo && cd /tmp/demo
cat > demo.c <<'END'
#include <stdio.h>
#include <stdlib.h>
unsigned size = 16;
unsigned char *table, probe[256 * 512];
volatile unsigned char sink;
__attribute__((noinline)) void look(unsigned char x) {
    if (x < size) sink &= probe[table[x] * 512];
}
int main(int argc, char **argv) {
    unsigned char buf[16];
    FILE *f = fopen(argv[1], "rb");
    size_t n = fread(buf, 1, sizeof buf, f);
    table = calloc(size, 1);
    for (size_t i = 0; i < n; i++) look(buf[i]);
    printf("read %zu bytes\n", n);
}
END
gcc -O2 -o demo demo.c
```

Then build the runtime library, rewrite the program and run it:

<!-- run: x64 -->
```shell
TEAPOT=/workspace/teapot
# 1. the runtime, and with it the contract file that tells Teapot how it was built
cmake -S $TEAPOT/libcheckpoint -B runtime && cmake --build runtime --target checkpoint -j4
# 2. disassemble
ddisasm --ir demo.gtirb demo
# 3. rewrite
python3 -m teapot.cmdline --runtime-contract runtime/libcheckpoint.contract.json demo.gtirb demo.inst.gtirb
# 4. print, assemble and link
gtirb-pprinter --ir demo.inst.gtirb --asm demo.inst.S
gcc -fuse-ld=lld -no-pie -nostartfiles -Wl,-T,$TEAPOT/scripts/X64EarlyRuntime.ld \
    -o demo.inst demo.inst.S -Lruntime -lcheckpoint -lasan
# 5. run with an input: byte 1 is inside the table, byte 0x40 is not
printf '\x01\x40' > input
./demo.inst input
```

The program behaves as before and writes its reports to `stderr`:

<!-- output: x64 -->
```
[teapot], Gadget Type, Gadget Address, Mem Access Address, Tag, Instruction Counter, Checkpoint Addresses
[teapot], 41 KASPER_MDS, 0x212533, 0x502000000050, 0x1, 0, 0x2074cf,
[teapot], 42 KASPER_CACHE, 0x21279a, 0x21df20, 0x3, 0, 0x2074cf,
read 2 bytes
```

Three things to keep in mind:

- Link with `lld` and with the linker script. GNU ld refuses programs that import versioned functions such as `fopen`, and without the script the runtime can start too late.
- Outside the image, set `ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=false`.
- `teapot` is the same command as `python3 -m teapot.cmdline` after `pip install .`

For AArch64 and RISC-V, with emulator or hardware, see [docs/architectures.md](docs/architectures.md).

## Reading a report

One line for each gadget, at its first occurrence: type, address of the instruction that leaks, address that it accessed, label, number of instructions since the misprediction, and the mispredicted branches, the innermost first.

| Type | On the wrong path, … |
|---|---|
| `41 KASPER_MDS` | a load reads a secret: its address comes from the input and is out of bounds, or it comes from a value that was itself read out of bounds |
| `42 KASPER_CACHE` | the address of a load depends on a secret |
| `43 KASPER_PORT` | the condition of a branch depends on a secret |
| `44 KASPER_CACHE_STORE` | the address of a store depends on a secret |
| `45 GADGET_TARGET` | the target of an indirect jump or call depends on a secret |

The label is a sum of 1 (from the input), 2 (secret, read through an address from the input), 4 (read out of bounds through another address) and 8 (secret, read through a value with label 4).

The addresses belong to the rewritten program. `addr2line -f -e demo.inst ADDRESS` names the function; the suffix `__teapot__` marks the copy of the code in which the wrong paths run. To get source lines for the branches, keep the debug information: [docs/source-lines.md](docs/source-lines.md).

## More

| Document | Content |
|---|---|
| [docs/options.md](docs/options.md) | all options of the rewriter |
| [docs/architectures.md](docs/architectures.md) | commands for AArch64 and RISC-V, memory tags, address layouts |
| [docs/fuzzing.md](docs/fuzzing.md) | fuzzing with honggfuzz, nested speculation |
| [docs/source-lines.md](docs/source-lines.md) | source lines for reports |
| [docs/internals.md](docs/internals.md) | how rewriter and runtime fit together, and the limits of the analysis |
| [TROUBLESHOOTING.md](TROUBLESHOOTING.md) | error messages and what to do |
| [docker/README.md](docker/README.md) | what the image contains, building it from local sources |
| [libcheckpoint](https://github.com/titech-caras/teapot-libcheckpoint/blob/multiarch/README.md) | the runtime library: build options, environment variables |
| [experiments/reusable_libraries/README.md](experiments/reusable_libraries/README.md) | rewriting a program together with its libraries |

## Limits

- One thread. Programs that start threads are not supported.
- Only rewritten code is checked. A program that calls into other shared libraries gets no reports from them.
- Out-of-bounds reads are recognized on the heap, at return addresses and at stack canaries. A finished binary has no gaps between its global arrays, so reads behind them are mostly missed.
- A call to a library function that Teapot does not know loses the labels of its result; the rewriter lists these functions.

[docs/internals.md](docs/internals.md#limits-of-the-analysis) has the complete list.

## Installing without the image

`pip install .` installs the rewriter (Python 3.10 or newer). It also needs our versions of the disassembler and the printer, because the originals do not provide the live registers and the RISC-V support that Teapot uses: [ddisasm](https://github.com/lin-toto/ddisasm) and [gtirb-pprinter](https://github.com/lin-toto/gtirb-pprinter). The [Dockerfile](Dockerfile) names the exact commits and shows how to build them. The linker scripts in `scripts/` are not part of the Python package, so keep the checkout.

## Tests

In the container, in `/workspace/teapot`:

<!-- run: tests -->
```shell
python3 -m unittest discover -s tests -p 'test_runtime_*.py'    # one group; leave -p out for all of them
```

All tests together take about five minutes on two CPUs. The runtime has its own tests, see [its README](https://github.com/titech-caras/teapot-libcheckpoint/blob/multiarch/README.md#tests).

## License

GPL-3.0, see [LICENSE](LICENSE). `teapot/dfsan/` contains files of LLVM under their own [license](teapot/dfsan/LICENSE.TXT).

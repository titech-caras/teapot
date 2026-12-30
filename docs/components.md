# A program together with its libraries

Teapot simulates and checks only code that it has rewritten. `python3 -m teapot.components` rewrites a program and the shared libraries that you select, each into its own object file, and prepares one link of all of them. Then reports come from the libraries, too, wrong paths continue across calls between the parts, and labels follow the input into the libraries.

Each rewritten part is kept in a cache. The next program that uses the same libraries only needs its own rewrite.

The result is one non-PIE executable. A rewritten library cannot be loaded on its own.

## Example (x86-64)

This continues the example of the [README](../README.md), in the container: `TEAPOT` is set, and `/tmp/demo` holds `runtime` and `input`. Here the gadget is in a library:

<!-- run: x64 -->
```shell
cd /tmp/demo
cat > table.c <<'END'
#include <stdlib.h>
unsigned size = 16;
unsigned char *table, probe[256 * 512];
volatile unsigned char sink;
void look(unsigned char x) {
    if (!table) table = calloc(size, 1);
    if (x < size) sink &= probe[table[x] * 512];
}
END
cat > app.c <<'END'
#include <stdio.h>
void look(unsigned char x);
int main(int argc, char **argv) {
    unsigned char buf[16];
    FILE *f = fopen(argv[1], "rb");
    size_t n = fread(buf, 1, sizeof buf, f);
    for (size_t i = 0; i < n; i++) look(buf[i]);
    printf("read %zu bytes\n", n);
}
END
gcc -O2 -shared -fPIC -Wl,-soname,libtable.so -o libtable.so table.c
gcc -O2 -no-pie -o app app.c libtable.so
```

Rewrite both, link the parts, check the link and run the program:

<!-- run: x64 -->
```shell
python3 -m teapot.components \
    --executable app --select libtable.so \
    --external /lib/x86_64-linux-gnu/libc.so.6 --external /lib64/ld-linux-x86-64.so.2 \
    --runtime-contract runtime/libcheckpoint.contract.json --cache cache --out parts \
    --ddisasm ddisasm --pprinter gtirb-pprinter
gcc -fuse-ld=lld -no-pie -nostartfiles -Wl,-T,parts/layout.ld -o app.inst parts/*.o -Lruntime -lcheckpoint -lasan
python3 -m teapot.components.validate_linked --inputs parts/inputs.json app.inst
./app.inst input
```

<!-- output: x64 -->
```
[teapot], Gadget Type, Gadget Address, Mem Access Address, Tag, Instruction Counter, Checkpoint Addresses
[teapot], 42 KASPER_CACHE, 0x214f12, 0x224e40, 0x3, 3, 0x20e8b6,
[teapot], 41 KASPER_MDS, 0x214989, 0x502000000050, 0x1, 0, 0x20e902,
read 2 bytes
```

The addresses belong to `look__teapot__`, the copy of the library function for wrong paths. The first report comes from the first call, on the wrong path that skips `calloc`: `table` is still zero, so the load of `table[x]` faults, gives 0, and the path goes on.

- `--select` names a library to rewrite, `--external` one that stays a normal shared library. Together they must cover everything that the program and its libraries need, down to libc and the dynamic loader.
- `parts` holds one object file for each part (`component-000.o` is the program), sometimes small extra objects, the linker script `layout.ld`, and the records `components.json` and `inputs.json`. The folder must not exist before.
- Link all object files, and use `layout.ld` instead of the scripts in `scripts/`; it contains them.
- `validate_linked` prints nothing if the link is right. Run it in the folder in which you ran the driver.
- A second program with the same `--cache` prints `"cache_hits": 1`: the library comes from the cache.

The program must not be position-independent (`-no-pie`), and neither the program nor the selected libraries may be stripped. [What is accepted](components-checks.md#what-is-accepted) has the complete list; a refusal prints a name from there, the file and the reason.

## Options

### If a file is refused

These options are off by default, because each accepts something that the driver cannot check completely.

| Option | Refusal | Meaning |
|---|---|---|
| `--resolve-selected-versions` | `SELECTED_SYMBOL_VERSION_DEFINITION`, `…_REFERENCE` | A selected library has versioned symbols. References are bound to the right version at the link. |
| `--preserve-selected-lifecycle` | `CUSTOM_CONSTRUCTOR_OR_DESTRUCTOR`, `CUSTOM_DT_INIT`, `UNSUPPORTED_CRT_CALLBACK…`, `NONLOCAL_UNWIND` for `__cxa_atexit` | Keeps constructors and destructors of selected libraries. Their order relative to those of other libraries can change. |
| `--preserve-nonlocal-jumps` | `NONLOCAL_UNWIND` for `longjmp`, `setcontext` and similar functions | Keeps these calls. |
| `--preserve-weak-imports` | `WEAK_BINDING` | Undefined weak symbols stay undefined and weak. |
| `--allow-executable-weak-callbacks` | `WEAK_BINDING` | A library calls a weak function that only the program defines. |
| `--allow-runtime-symbol-lookup` | `RUNTIME_SYMBOL_LOOKUP` | Allows `dlopen`, `dlsym` and similar functions. Libraries loaded this way are not rewritten, and `dlsym` may not find functions of selected libraries. |
| `--allow-ambiguous-data-pointers` | DDisasm stops at ambiguous data words | DDisasm guesses which numbers in the data are pointers and warns. A wrong guess changes a number of the program. Linking the inputs with `-Wl,--emit-relocs` is the better way. |
| `--relocation-complete-data` | | You assert that a relocation exists for every pointer in the data, so all other words are numbers. Only for inputs linked with `-Wl,--emit-relocs`. |
| `--riscv-materialize-pages` | On RISC-V, DDisasm refuses a spilled or copied AUIPC | DDisasm relocates the page that the AUIPC writes as a whole, and Teapot adds an instruction. |

### Architecture and runtime

The contract file says for which architecture, address layout, tag storage and RISC-V profile the runtime was built and whether it is the one for nested speculation; the driver follows it. The program must fit it. [architectures.md](architectures.md) has the CMake options of each runtime.

For another architecture, `--cc` names its GCC and `--external` its libraries, for example `/usr/aarch64-linux-gnu/lib/libc.so.6` and `/usr/aarch64-linux-gnu/lib/ld-linux-aarch64.so.1`. The link needs the options of [architectures.md](architectures.md), with `layout.ld` as the script: `-Wl,--emit-relocs` on AArch64, `-Wl,--no-relax` on RISC-V. If `components.json` has `required_linker_flags`, pass each of them with `-Xlinker` in front; they also keep names of the program visible that other libraries look up. On AArch64, `validate_linked` includes `transfer_audit` and removes the relocations afterwards.

`--target-identification aarch64-bti-pac` is described in [bti-pac.md](bti-pac.md).

### Rewriting

`--nested-density`, `--no-fault-continue`, `--fault-continue-secret-indirect` and `--no-transient-store-guard` mean the same as in [options.md](options.md) and hold for all parts. Adaptive prechecks, source lines and `--disable` are not available.

`--riscv64-compared-end-pointers` answers the refusal `RV64_SKIPPED_ANCHOR … compared only`: an address that points into a section that is not printed, and that is only compared, is taken as the end of the data block in front of it, as in a loop over an array.

### Very large programs

A rewrite needs about 90 KB of memory for each instruction, and one CPU core does the work. `--parts N` cuts the program into N parts and rewrites each in a process of its own, `--part-jobs M` of them at the same time (default 2). The program computes the same, and the inserted code is the same, except that a call or jump into another part takes a few instructions more on AArch64 and RISC-V. Code and data lie at other addresses, and wrong paths can read addresses as data, so the number of reports can change a little, as it does when the program is linked in another way. Three programs of SPEC CPU2006, in one part and in four parts at the same time:

| Program | Instructions | Parts | Memory of the largest process | Time |
|---|---|---|---|---|
| 464.h264ref, x86-64 | 100,000 | 1 | 9.7 GiB | 38 min |
| | | 4 | 2.8 GiB | 12 min |
| 471.omnetpp (C++), x86-64 | 119,000 | 1 | 8.7 GiB | 33 min |
| | | 4 | 3.5 GiB | 12 min |
| 400.perlbench, AArch64 | 231,000 | 1 | 20.9 GiB | 81 min |
| | | 4 | 6.8 GiB | 29 min |

The processes share the analysis of the whole program, here 1 to 3 GiB, which is contained in these numbers. The largest process times `--part-jobs`, and one more for the parent, is what a machine needs; the system kills a part for which there is no memory, and the rewrite ends with an error.

The analysis grows with the whole program, and a process gets its own copy of what it touches, however small its part is. An AArch64 program with 2.6 million instructions in 40 parts needs 37 GiB for the parent and 25 GiB for each part that runs at the same time.

If a part fails, call the same command again, for example with a smaller `--part-jobs`: the parts that were finished are taken from the attempt that failed (`KEY.building-…` in the cache), together with its disassembly. This happens only if the input, all options, the tools and the whole plan of the cut are the same and the files are unchanged; otherwise the parts are made again, so that parts of different plans are never linked together.

Each part becomes an object file of its own in the output folder, so nothing changes for the link. On AArch64 a direct branch reaches 128 MiB. If the code of a program has more than 1.49 MiB, its rewritten code can become larger than that (58 to 82 times in SPEC CPU2026), and the parts take the long form for all jumps into each other: X16 is saved, and a landing in front of the target gives it back. This is decided once, before the cut. A program below that whose parts still have more than 127 MiB together is refused (`PARTS_BEYOND_BRANCH_RANGE`). `validate_linked` checks that no veneer of the linker leads into rewritten code, that each long jump arrives at a landing, and that the program takes less than 2 GiB of addresses without its `.bss`: tables have signed distances of 32 bits, and LLD does not complain if they overflow. On RISC-V all jumps between parts reach 2 GiB in both directions. Libraries are not cut. The option does not work together with `--preserve-selected-lifecycle`.

To check the cutting itself with a program that also fits in one part: link both with `-Wl,--emit-relocs`, and compare what `places` of `tests/linked_places.py` returns for the two files, before `validate_linked`. It lists what each function names and uses only the finished files.

### Others

`--jobs N` (1 to 8, default 2) is the number of threads of DDisasm. `--ddisasm`, `--pprinter` and `--cc` name the tools; their contents are part of the cache key. Teapot and gtirb-rewriting are the ones that Python imports.

## Fuzzing

Build the runtime for fuzzing, rewrite with its contract and add honggfuzz's archives to the link as in [fuzzing.md](fuzzing.md). `validate_linked` fails for such a program, unless the archives are exactly the ones whose checksums it knows (`--fuzzer-archive`); check a link with the normal runtime instead. All parts share one numbering of the coverage points.

## The cache

An entry belongs to the contents of the input file and of everything that shapes the result: the names that the parts share, the other libraries, the options, the interface of the runtime, Teapot, DDisasm, printer, assembler and the Python packages. The program's own contents are not part of a library's key. Any change in Teapot renews all entries; delete the folder when it gets too big.

An entry holds the disassembly, the rewritten GTIRB, the assembly, the object file and all logs (`lift/stderr` has DDisasm's warnings). A rewrite that failed leaves its files in `KEY.building-…`. Files are checked against their SHA-256 at every use.

## Limits

- The limits of [Teapot itself](internals.md#limits-of-the-analysis), and those of [the accepted files](components-checks.md#what-is-accepted): the most important ones are no C++ exceptions, no IFUNCs and no exported thread-local variables in selected libraries. The program may use C++ exceptions if libstdc++ and libgcc stay external.
- Constructors of selected libraries run before those of the program, in the order of their dependencies.
- With nested speculation, each part numbers its branches from zero. Branches with the same number in different parts are sampled at the same positions.

# Checks and conversion for programs with shared libraries

To find gadgets in a program and its libraries, use the [component driver](../../experiments/reusable_libraries/README.md). This folder holds what works behind it: the inspection of the input files, the changes that turn a shared library into an object file that can be linked into the program, and the check of the final link.

| File | Purpose |
|---|---|
| `convert.py` | inspection and conversion; as a program, it makes one ordinary executable out of a program and its libraries |
| `validate_linked.py` | checks a linked, rewritten program |
| `aarch64_return_abi.py` | finds functions that return pointers, from the debug information if there is any; used for AArch64 jump tables |
| `aarch64_waivers.py` | checks lists for `--aarch64-narrow-table-islands-assume-unproved` |
| `pprinter_payload.py` | starts the printer for parts above protobuf's limit of 2 GiB; works only in the image |

## Converting without rewriting

`convert.py` alone does everything except the instrumentation. If a rewritten program misbehaves, this shows whether already taking it apart is the reason. With `app` and `libtable.so` from the [driver's example](../../experiments/reusable_libraries/README.md#example-x86-64):

<!-- run: x64 -->
```shell
cd /tmp/demo
python3 $TEAPOT/tools/sharedlib/convert.py --executable app --select libtable.so \
    --external /lib/x86_64-linux-gnu/libc.so.6 --external /lib64/ld-linux-x86-64.so.2 \
    --ddisasm ddisasm --pprinter gtirb-pprinter --out plain
./plain/monolith input
```

<!-- output: x64 -->
```
read 2 bytes
```

`plain/monolith` is the program with the library inside; it needs only libc. The folder also has the converted library as an archive (`selected.a`), the logs of all steps, and `manifest.json` with everything that was found in the inputs. If an input is refused, the program ends with status 2 and writes the reason to `rejection.json`.

`teapot` does not accept `monolith` as input: program and library each bring their own `__dso_handle`, and it stops at the second one. Use the driver to rewrite them.

The options for refused files are the [same as the driver's](../../experiments/reusable_libraries/README.md#if-a-file-is-refused). Others:

| Option | Meaning |
|---|---|
| `--cc`, `--ar`, `--linker` | the tools of the target architecture (default `gcc`, `ar`, `ld`) |
| `--jobs N` | threads of DDisasm, 1 to 8, default 4 |
| `--cache-dir DIR` | keeps disassembled files and converted objects for the next run. Use one folder for runs with `--relocation-complete-data` and another one for runs without it. |
| `--source-provenance JSON` | notes about the versions of the tools, stored with the results |

## Checking a link

```shell
python3 -m tools.sharedlib.validate_linked --inputs parts/inputs.json PROGRAM
```

Run it with the checkout in `PYTHONPATH`, in the folder in which the driver ran. It checks

- that the runtime starts before ASan, on RISC-V after the start code has set `gp`,
- that data that the program shares with its libraries exists once and is still initialized by the right library,
- that the program still exports what other libraries look up,
- that thread-local variables kept their places and initial values,
- on AArch64, that no jump inside rewritten code goes through a linker stub that changes registers. For this the link needs `-Wl,--emit-relocs`; the relocations are removed afterwards, unless you say `--keep-audit-relocs`.

A program linked with honggfuzz fails, because the fuzzer adds thread-local variables. `--fuzzer-archive ARCHIVE` allows them, but only for one certain build of `libhfuzz.a` and `libhfcommon.a`, whose checksums are in `convert.py`.

## What is accepted

Everything else is refused with the name in the last column, before anything is disassembled.

**Files**

| Rule | Name of the refusal |
|---|---|
| Linux ELF for x86-64, AArch64 or RV64 (LP64D, or LP64 with `--riscv-profile lp64-pure`), little-endian, all files alike | `UNSUPPORTED_ARCH`, `UNSUPPORTED_ABI_FLAGS`, `MIXED_…` |
| The program is not position-independent and starts at `_start` with the usual loader; selected files are shared libraries | `UNSUPPORTED_ELF_TYPE`, `NONSTANDARD_ENTRY_POINT`, `UNSUPPORTED_INTERPRETER` |
| Neither the program nor a selected library is stripped | `STRIPPED_STARTUP_CONTRACT` |
| No executable stack, no text relocations, no `DT_RELR`, no audit or filter entries | `EXECUTABLE_STACK`, `UNSUPPORTED_DYNAMIC_TAG` |
| AArch64 and RISC-V files have no GNU property note, which a link writes if all its objects use BTI or PAC | `UNSUPPORTED_PROPERTY_CONTRACT` |
| `--select` and `--external` cover all needed libraries, each with its own SONAME; no external library needs a selected one, and selected ones do not need each other in a circle | `INCOMPLETE_DEPENDENCY_CLOSURE`, `MISSING_SONAME`, `DUPLICATE_SONAME`, `EXTERNAL_DEPENDS_ON_SELECTED`, `SELECTED_DEPENDENCY_CYCLE` |

**Symbols**

| Rule | Name of the refusal |
|---|---|
| A name has one definition among program and selected libraries. The program may replace one normal function or variable of a library, as at run time, unless the library is linked with `-Bsymbolic`. | `AMBIGUOUS_GLOBAL_BINDING` |
| The program may define weak symbols, a selected library may not. Undefined weak symbols, except those of the start code, need `--preserve-weak-imports` or `--allow-executable-weak-callbacks`. | `WEAK_BINDING` |
| Unique C++ symbols only in the program; no IFUNCs; only default and hidden visibility | `GNU_UNIQUE_BINDING`, `IFUNC_SYMBOL`, `UNSUPPORTED_VISIBILITY` |
| Versions of selected libraries need `--resolve-selected-versions` | `SELECTED_SYMBOL_VERSION_…` |
| Variables of a library that the program uses directly must match in version and size | `COPY_RELOCATION` |

**Code**

| Rule | Name of the refusal |
|---|---|
| The start code is the one of GCC and glibc; the instructions are compared. Constructors of the program are fine, those of selected libraries need `--preserve-selected-lifecycle`. | `UNSUPPORTED_CRT_CALLBACK_…`, `CUSTOM_…` |
| The program may use C++ exceptions, selected libraries may not. `longjmp` and similar functions need `--preserve-nonlocal-jumps`. | `NONLOCAL_UNWIND`, `UNSUPPORTED_STARTUP_OR_UNWIND_SECTION` |
| `dlopen`, `dlsym` and similar functions in the program or a selected library need `--allow-runtime-symbol-lookup`. External libraries may always use them. | `RUNTIME_SYMBOL_LOOKUP` |
| Thread-local variables: the program's own with a fixed offset from the thread pointer (what `-no-pie` gives), or private ones of selected libraries, but not both in one program. None that are exported by a library. | `TLS_SYMBOL`, `TLS_SECTION`, `UNSUPPORTED_TLS_MODEL` |
| DDisasm gave no warning except those that are known to be harmless here. This is checked after disassembling. | `FRONTEND_DIAGNOSTIC` |

`LD_PRELOAD`, audit modules, `LD_DYNAMIC_WEAK` and replacing a library after the conversion are not supported. A successful link is no proof that DDisasm understood everything, so test the program.

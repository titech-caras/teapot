# Troubleshooting

## Rewriting

**DDisasm: "refusing RISC-V lift: AUIPC at … through a stack spill", "copied AUIPC page at …"**

The program keeps a part of an address in a stack slot or copies it, and DDisasm cannot see every use. Run it again with `--riscv-materialize-pages`; Teapot supports the result.

**"relift the input with the supported DDisasm"**

The GTIRB file has no live registers, or an older DDisasm wrote it. Disassemble the program again with the DDisasm version of the image. `python3 tools/mask_audit.py INPUT.gtirb` shows what Teapot sees. Background: [docs/internals.md](docs/internals.md#live-registers).

**"No module named 'teapot.runtime_exports'"**

The submodule `libcheckpoint` is missing. Run `git submodule update --init` in Teapot's checkout.

**"does not match this rewrite", "capability …"**

The runtime was built with other options than the rewrite needs. The message names the option to change.

**"unknown or missing capabilities"**

The contract file comes from an older or newer runtime than this Teapot is made for. Build the `libcheckpoint` that Teapot's checkout contains, and link the program with it.

**The rewrite seems to hang at `InsertCheckpointsPass` 100 %**

The changes are applied after that, which can take long for large programs. `--rewrite-progress` shows what happens. If it stays slow, check that the `gtirb-rewriting` version from `requirements.txt` is installed.

**A table or a jump is "refused" on AArch64**

Teapot does not understand how the program computes the target of a jump, or it found a table of jump distances that no known jump reads. In both cases the rewritten program could jump to a wrong place. Hand-written assembly and computed `goto` with distances instead of addresses are typical reasons. The message names the address in the original program. [How jump tables are treated](docs/internals.md#jump-tables-on-aarch64).

**Warnings**

These are normal:

- `successor to CodeBlock(uuid=UUID(...), ...) is ambiguous`
- `WARNING: Moving symbol to first block of section: __bss_start`
- `WARNING: found overlapping element at address xxyy`
- `Saved-return poisoning omitted for FUNCTION`: accesses to the return address of this function are not checked, everything else is.

These name an instruction that Teapot does not handle. The program still works, but labels can get lost there:

- `Warning: DIFT Propagation does not support <CsInsn ...>`
- `Warning: unsupported symexp at <CsInsn ...>`

Please open an issue if a program crashes or a gadget is missed after such a warning.

## Assembling and linking

**"unresolvable R_X86_64_PLT32 relocation against symbol `fopen'", "unresolvable R_AARCH64_ADR_GOT_PAGE relocation"**

GNU ld cannot link versioned functions of the C library here. Use lld: `-fuse-ld=lld`.

**"cannot find 'ld'" from a cross compiler with `-fuse-ld=lld`**

Tell it where lld is: `-B/usr/lib/llvm-18/bin`.

**"undefined reference to `xxx__dift_wrapper__`"**

The runtime has no wrapper for this library function. Functions that need zlib are in a library of their own (`TEAPOT_BUILD_DIFT_ZLIB_WRAPPERS=ON`, see the [runtime's README](https://github.com/titech-caras/teapot-libcheckpoint/blob/multiarch/README.md)). For others, add a wrapper in `libcheckpoint/src/dift_wrappers/`.

**"undefined reference to `__libcheckpoint_contract_…`"**

The program was rewritten for another runtime. Rewrite it with the contract file of the archive that you link.

**"undefined reference to `hfuzz_trace_pc`"**

The runtime was built for fuzzing. Link honggfuzz ([docs/fuzzing.md](docs/fuzzing.md)) or use a runtime without `TEAPOT_ENABLE_COVERAGE`.

**"missing `%pcrel_hi`", unknown `%got_pcrel_hi`, or no RISC-V support in the printer**

An upstream `gtirb-pprinter` is in use. Take the version from the Dockerfile and check `PATH` and `LD_LIBRARY_PATH`.

**`Warning: segment override on 'lea' is ineffectual`** is harmless.

**`relocation R_AARCH64_JUMP26 out of range` from `ld.lld`**

The program has more than 128 MB of code after the rewrite. Add `-mno-fix-cortex-a53-843419`: the compiler driver asks the linker for a repair of an old CPU erratum, whose jumps do not reach that far.

## Running

**`Map address … failed: Address already in use` or `File exists`**

Something occupies the addresses that Teapot reserves for the labels.

- Choose the layout that fits the machine, see [docs/architectures.md](docs/architectures.md#address-layouts).
- In QEMU, pass the `-R` value from that page.
- On x86-64 with a very old ASan library, build the runtime with `-DTEAPOT_DIFT_LAYOUT=x64-la48`.
- If it happens only sometimes, a shared library landed there by chance: start the program with `setarch -R`.

**The program crashes at once on AArch64 or RISC-V**

First test an empty program, built with `-fsanitize=address -no-pie`, with the same ASan library and the same emulator options. If it crashes too, the ASan library is broken or does not fit. Ubuntu's cross packages are broken; the image has others in their place, and [docs/architectures.md](docs/architectures.md) says where they come from. On AArch64 in the emulator, only `libasan.so.5` works with the reservation `-R 0x40000000000`; `libasan8` needs addresses above it.

If the message is about a stack overflow in QEMU, raise the stack with `-s 33554432`.

**"Teapot instrumented binaries must be linked with AddressSanitizer"**

Add `-lasan`, or use memory tags on AArch64.

**LeakSanitizer reports an error at the end, or "ASan runtime does not come first"**

Set `ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=false`. With QEMU, set it in the shell that starts QEMU.

**No reports, or fewer than expected**

- The read must go out of bounds on the heap, over a return address or over a stack canary, see the limits in the [README](README.md#limits). With memory tags, the heap must be tagged: `GLIBC_TUNABLES=glibc.mem.tagging=1`.
- The input must arrive through a function that Teapot labels, see [docs/internals.md](docs/internals.md#labels). In the printed assembly, calls of `fread` and the like must go to names that end in `__dift_wrapper__`.
- The branch has to run with a value for which its condition holds or does not hold, so that the other side is the one with the leak. Try more inputs, or a fuzzer.

**Different numbers of reports in different runs**

With memory tags, the tags are random; QEMU's `-seed` fixes them. To compare architectures or builds, compare places in the source, not totals.

**The program gives other results than the original**

Time limits inside the program are a common reason, because the rewritten program is much slower. Raise them first. If that is not it, please open an issue with the program.

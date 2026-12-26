# Teapot

Teapot is a static binary rewriting & dynamic fuzzing based Spectre gadget detector, 
described in the paper "Teapot: Efficiently Uncovering Spectre Gadgets in COTS Binaries" in [CGO 2025](https://dl.acm.org/doi/10.1145/3696443.3708936).

[Listen to Teapot on suno.ai!](https://suno.com/song/907f1bb5-ad72-4a9f-9e08-053d121c696c)

This repository contains the Teapot binary rewriter.
The submodule `libcheckpoint` contains the runtime library.

### Checkpoint efficiency options

DDisasm supplies the live-register masks, the condition flags included: the six
x64 arithmetic flags one by one and AArch64 NZCV as one. None is live into a
return, and a call kills them, except that a direct call to a known function
in the module passes on the flags its entry reads (some callees, such as
OpenSSL's `__rsaz_512_mulx`, take the carry their callers leave). DDisasm names
this rule `callee-entry` in `liveRegisterFlagRule`. Teapot runs no liveness
analysis of its own: it refuses a lift without these masks, or whose masks
follow another rule, such as the `call-boundary` of older DDisasm versions,
which killed the flags at every call; relift such an input with the supported
DDisasm.
`tools/mask_audit.py` reports a lift's coverage before rewriting, and the
rewrite prints how many original instructions lack a mask (they stay all-live).
`--conservative-flags` keeps the flags live at every instruction.
`--force-checkpoint-df` uses the DF-saving x64 entry everywhere; normally a CFG
scan selects it only where DF may be set.

`--x64-vector-state=auto` (default) selects each checkpoint independently:
integer-only saves no vector registers, low-XMM saves XMM0–7 with eight MOVAPS,
and full saves supported extended state with XSAVEOPT (XSAVE/FXSAVE on older
hosts). Separate fixed entries record their restore stub in each checkpoint;
rollback jumps through that pointer, including for mixed-profile nesting.
MXCSR is preserved independently, even when all vector registers are dead.
Checkpoint choices use DDisasm's per-instruction vector-piece masks (including
the `liveRegisterSetsHigh` word). Missing masks require full saves. Known local calls,
tails and returns carry vector dependencies interprocedurally: even ABI-volatile
vectors may survive a local call under IPA register allocation. Only external
and unknown calls use the vector ABI kill/argument summary. Returns also retain
XMM0–1, and missing masks, opaque state or unresolved
jumps force full. Explicit `xmm0-7`, `sse` and `avx` are **unsafe overrides**:
they bypass the liveness and extended-state safety checks and can silently
corrupt program results. In particular, forcing `xmm0-7` loses live higher
XMM registers, wide vector lanes, mask registers and x87 state. Use `auto` or
`full` unless the narrower state requirement has been independently proved;
choosing a smaller profile is not itself such a proof. Runtime builds can
override the profile with `-DTEAPOT_X64_VECTOR_STATE=...`, with the same risk.
Report callbacks always preserve full supported vector/x87 state.

Coverage callbacks are off in ordinary runtime builds. Build the runtime with
`-DTEAPOT_ENABLE_COVERAGE=ON` when linking honggfuzz; using `hfuzz-clang` or
`hfuzz-gcc` as the CMake compiler selects that default automatically. This does
not disable gadget reports or their DIFT instrumentation. The coverage mode is
part of the runtime contract (its ABI key `coverage`, in the fingerprint), and
Teapot takes it from `--runtime-contract`: it pushes the speculative coverage
guards only for a runtime built for a fuzzer, which replays them at each
rollback, and leaves out both the pushes and their register spills for an
ordinary runtime, which would discard them. A module rewritten for either mode
does not link with, or start on, an archive of the other. The mode is fixed when
the runtime is configured; no environment variable changes it.
`--disable-gadgets` skips the pushes for either runtime.

## Requirements

Teapot static rewriter requires Python 3.10 or newer (llvmlite 0.49, which provides LLVM 22).
It also requires the following packages for interfacing with GTIRB format:

- `gtirb`
- `gtirb-rewriting`
- `gtirb-functions`
- `gtirb-capstone`

Instructions are decoded with Capstone 6.0.0-Alpha11 (`capstone==6.0.0a11`,
also through `gtirb-capstone` 1.1.2 or newer); Capstone 5 is not supported.

Use the DDisasm and gtirb-pprinter revisions pinned in the Dockerfile. They
consume native Capstone 6 operands and recover relocatable startup addresses,
direct-transfer targets and AArch64 page references in the frontend. Teapot
no longer repairs these older frontend outputs: re-lift existing inputs with
the pinned DDisasm before rewriting them.

`requirements.txt` pins Teapot's `gtirb-rewriting` fork because its scoped
rewrite preparation reduces runtime and peak memory on large RV64 modules.
The Docker image verifies this API while building. For local development, mount
the fork at `/workspace/gtirb-rewriting`; the image's `PYTHONPATH` gives that
checkout precedence over the installed pinned package.

Teapot also requires `llvmlite` for generating optimized DIFT instrumentation.
Text DIFT uses LLVM `-O3` lowering, targeting RV64IMAFD on RISC-V and Armv8-A
FP/Advanced SIMD on AArch64. RISC-V patches declare that ISA to the assembler
without compression, preserving the rewriter's four-byte padding alignment;
compressed application instructions remain supported. Generated RISC snippets preserve any FP/SIMD
registers and control state they use; this does not extend application DIFT
tracking to vector registers. No RVV or SVE requirement is introduced.

The optional RV64 `lp64-pure` profile is separate from that unchanged LP64D
default. It uses a compiler whose recorded defaults match the integer card ISA
(including Zicond), an LP64 loader, and a runtime configured with
`-DTEAPOT_RISCV_PROFILE=lp64-pure -DTEAPOT_ENABLE_RISCV_FLOAT_STATE=OFF`. The
profile/ABI contract distinguishes it from the default, which still requires
FP checkpoint support. Check pure artifacts with the small objdump checker below.
RISC DIFT propagation, operand capture and LLVM replay use liveness to select
spare GPRs and omit unnecessary saves. Live fallback registers still use the
existing spill areas; missing liveness is all-live, and FP/SIMD saves remain.

Transient DIFT defaults to `--transient-dift=lazy`: the same LLVM tag model
batches propagation until a policy/tag reader or block boundary. A load's
queued tag is applied after its destination update. Memory-tag changes are
logged before mutation so rollback restores them; unread pending effects are
discarded on rollback. `--transient-dift=eager` flushes the same LLVM model at
every instruction for comparisons; it is not a separate tag implementation.
x64 REP keeps its dedicated per-element handling.

Teapot uses ddisasm's interprocedural `liveRegisterNames` and
`liveRegisterSets` metadata. Known internal calls are analyzed through the CFG,
including conditional tail calls and returns across recovered function boundaries;
external calls use the target ABI, and unresolved indirect transfers remain
conservative. Direct transfers to weak definitions retain the conservative
register policy, since relinking can replace their bodies. Rewriting migrates
masks for surviving instructions; normal and
transient copies retain independent entries. Each rewrite round refreshes the
analysis cache and explicitly retains masks for its state-preserving edits.
Teapot's liveness manager defaults to invalidating old masks after unspecified
edits, including potentially affected predecessors and callers, without running
Python analysis. Inserted/replaced instructions without metadata are all-live,
not reanalyzed in Python. Invalid individual entries are removed with a warning,
leaving the remaining DDisasm results intact. Missing or incompatible tables,
and masks without the flag rule, stop the rewrite with a request to relift:
there is no Python fallback.

Relayout preserves unmapped integral ELF symbols as absolute values. RISC-V
instruction anchors may be zero-size private CodeBlocks outside the function
metadata; passes walking section blocks must ignore empty blocks.

Teapot and the runtime share one contract. Configuring libcheckpoint writes
`libcheckpoint.contract.json` beside each archive (`libcheckpoint_nested_hashed.contract.json`
for the nested one), with every layout fact both sides depend on, read from the
runtime's compiled headers, and what that archive can do. Teapot needs the file
of the archive the rewrite will be linked with (`--runtime-contract`), compares
each fact with what it emits (`teapot/configs/runtime.py`, `teapot/configs/slots.py`)
and refuses a mismatch by field name, as well as options the archive cannot serve.
It takes the DIFT layout, application ranges included, from it. A RISC-V
rewrite with checkpoints needs an archive that restores the floating-point
state. Every rewritten module then carries a record that only links with an
archive of the same ABI and that the runtime checks again at start-up, from its
`.preinit_array` entry: before every `.init_array` constructor, but after the
`.preinit_array` entries of objects linked before it and after IFUNC resolvers.
See `libcheckpoint/README.md` ("Runtime contract").

The program must not use the names by which the rewrite refers to the runtime
(`TeapotPipeline.runtime_names`): those `ImportSymbolsPass` imports for
Teapot's code (the architecture's `checkpoint_lib_symbols`, from
`teapot/configs/runtime.py`, and the contract anchor), such as `scratchpad` or
`checkpoint_cnt`, and the wrappers that calls of `signal`, `sigaction` and,
with DIFT, `memcpy` and others are redirected to (`wrapper_destinations` in
`teapot/configs/blacklist.py`). The rewrite binds each name to the module's
symbol of that name, so a program's own static `scratchpad` would take the
runtime's place. Teapot refuses such a program before rewriting anything and
names each symbol and where it is, whatever its binding, type or version;
rename it in the program. Undefined references to these names are refused too,
except plain imports of the Sanitizer Coverage hooks, which a program built with
`-fsanitize-coverage` calls and the fuzzer's runtime provides: like Teapot's own
import, GLOBAL, DEFAULT, a function (or NOTYPE), without a version or
forwarding, and several of one hook only with the same ELF symbol entry. A
COMMON symbol is a definition (`teapot/preprocess/runtime_names.py`). The names
of the symbols Teapot generates are reserved too (`is_generated_name` in
`teapot/configs/runtime.py`): names containing `__teapot__`; starting with
`.L__teapot_`, `__teapot_bti_`, `__teapot_linked_`, `__teapot_component_` or
`__libcheckpoint_contract_`; ending in `__teapot_wrapper__` or
`__dift_wrapper__`; and the PAC marker `teapot_aarch64_bti_pac_rewrite_marker`.
The component driver (`experiments/reusable_libraries/rewrite_components.py`)
runs the same complete check (`refuse_reserved_names` in `teapot/pipeline.py`)
on each component's untouched lift, before its converter localizes symbols and
renames versioned ones.

With DIFT, a call to a library function Teapot does not instrument follows
DFSan's ABI lists (`teapot/dfsan_abilist.py`): Teapot's own
`teapot/dfsan/teapot_abilist.txt`, then LLVM's `done_abilist.txt`, vendored
unmodified. A function the runtime has a wrapper for (the `__dift_wrapper__`
names in `runtime_exports.json`) is redirected to it. Before any other call, the
result register's tag is set: for a functional function, the union of its
integer arguments' tags (`teapot/dfsan/functional_prototypes.txt`, written by
`tools/dfsan_prototypes.py`); otherwise, as for discard and unlisted functions,
no tag. Floating-point and vector registers carry no tags. The rewrite log names
the called functions that are on neither list.

See [`libcheckpoint/README.md`](libcheckpoint/README.md) for runtime
build options, shared AArch64 shadow-stack configuration, ASan/MTE tag-storage requirements, DIFT layout profiles,
optional wrapper libraries, and architecture-specific qemu notes.

Using the provided Dockerfile is an easy way to quickly test Teapot,
which contains all the necessary dependencies.
The image builds the pinned frontend from source and applies the three small
GTIRB, libehp and LIEF patches kept in `docker/dependency-patches/`. See [docker/README.md](docker/README.md)
for build options and local source contexts for unpublished commits.
It also includes an isolated Ubuntu arm64 sysroot with MTE-capable glibc at
`/opt/aarch64-mte-sysroot` and a newer static qemu runner at
`/usr/local/bin/qemu-aarch64-mte`; the normal `/usr/aarch64-linux-gnu` cross
sysroot is left unchanged.

## Current Analysis Limits

- Programs must not change Teapot-owned shadow/protected mappings or their
  accessibility. The default enforcing runtime contract mediates whole-module
  imported mapping-API identities, including constructor and function-pointer
  uses, and enables exact per-write software-shadow no-op elision. Raw syscalls,
  dlsym pointers, unrewritten DSOs/loader internals and other unmediated owned-page
  accessibility changes remain outside enforcement; they are not permitted
  ways to mutate those ranges. See the runtime's
  [owned-mapping contract](libcheckpoint/README.md#owned-mappings-and-unchanged-software-tag-stores)
  for the precise APIs, huge-page/address rules, post-startup address-mode
  stability requirement and unsupported routes. Legacy
  or explicit non-enforcing contracts retain eager logging/stores; they never
  receive elided code built for an enforcing runtime.
- AArch64/RV64 saved-return poisoning tracks one decoded LR/RA save and its
  matching reloads through the CFG, independently of unwind metadata. It
  poisons after the store and clears before each reload. Unsupported lifetimes
  produce per-function warnings, coverage counts and a reason histogram; arbitrary pointer aliases
  and nonlocal exits are not modeled. MTE omits return-slot poisoning rather
  than poison neighboring data sharing its 16-byte allocation-tag granule.
- Generic multi-byte DIFT loads currently sample the first byte's tag, not the
  union over the entire access. Tags appearing only in later bytes can be missed.
- x64 REP MOVS/STOS/LODS/CMPS/SCAS propagate tags in normal execution, including
  every byte of each completed element, direction, overlap and early stopping.
  LLVM batches flush at REP boundaries. Transient REP executes one element per
  instruction-budget unit, checking the limit before each iteration. Each
  executed element receives DIFT, memory history and enabled access policies;
  this is an iteration-cost approximation, not a hardware uop model.
  DIFT-blacklisted functions omit propagation, but retain the element loop,
  memory history and enabled checks.
  Reentrant signal-handler tag observations are not supported.
  Noncanonical REPNE copy/load/store encodings trigger a warning and rollback
  before transient execution, rather than aborting the rewrite. Transient REP
  requires checkpoints enabled to enforce its iteration budget.
- AArch64 GPR LDP/LDNP/LDPSW/STP/STNP use separate per-element tags in both
  transient and normal LLVM DIFT, including all bytes of each element. This does not
  establish equivalent precision for vector or atomic-pair transfers.
  Scalar pre/post-indexed loads and stores also keep address writeback tags
  separate from transferred data tags, retaining first-byte load sampling.
- RV64 GP-relative loads, stores and address calculations are normalized before
  the transient copy, using a destination register, a spare proved dead by liveness,
  or a 16-byte stack-spill frame. Later passes instrument those spill accesses.
  Unsupported metadata and out-of-range PC-relative relocations are errors.
  Raw copies of `gp` are also refused without symbolic metadata. Nonempty
  `riscvUnresolvedPcrelReferences` frontend diagnostics prevent rewriting;
  missing diagnostics produce a warning. Regenerate older inputs with the local
  frontend to obtain this check; an absent table is not an empty checked table.
  Unwinding through the temporary spill window is not supported. This does not
  fix raw printer-only GP relayout or add Teapot RV32 support.
- DDisasm's `--riscv-spill-materialize-sha256 INPUT_SHA256` lets it choose the target of RV64 AUIPC pages that
  are spilled or outlive their block (it needs the branch `libeval-rv-page-rule-20261226` of the DDisasm fork,
  not the revision that the Dockerfile pins); Teapot then prints the page as a relocated value. The option
  alone is no proof that a target is right: use it only together with the exact check of the lift against the
  relocations of a reference link.
- Inserted code names the program's symbols in assembly text, which the
  rewriter resolves by name. Where symbols that resolve differently share a
  name (each translation unit's `.LC0`, its statics; or one place with another
  ELF symbol entry, version or forwarding target), a LOCAL symbol referred to
  by its address gets an alias at its place
  (`teapot/utils/symbol_references.py`). Naming an external, GLOBAL, WEAK,
  versioned, forwarded, thread-local or GNU_IFUNC symbol of a shared name, or
  any symbol of a shared name through a GOT, PLT or TLS relocation, stops the
  rewrite with an error.
- The allocation-free reporting runtime passes all 120 AArch64 MTE `test_fuzz`
  inputs and all 341 `test_all` cases under QEMU. Native MTE remains separate;
  see [runtime tests](libcheckpoint/README.md).

## Usage

With `--enable-nested-speculation`, Teapot samples roots by branch outcome and uses hashed sampling inside each root. Configure libcheckpoint with `TEAPOT_BUILD_NESTED_RUNTIME=ON`, pass `libcheckpoint_nested_hashed.contract.json`, and link `checkpoint_nested_hashed`. The seed comes from the bytes of the file named by `argv[1]`. Set `TEAPOT_NESTED_SEED=<hex u64>` to supply a seed directly for stdin or replay. `--nested-density J` (0..3, default 0) takes 2^J samples per doubling of each branch outcome's visit count, for roots and for nested speculation; higher J costs more run time. All modules of a program must use the same J. Its `VERBOSE` statistics print the seed and density.

Hashed-mode automatic seeding reads only regular files; non-regular inputs use the no-input seed, so use `TEAPOT_NESTED_SEED` for streams.
A speculative application store that aliases the hashed site records can corrupt or rewind their tree/generation state; this inherited runtime-state aliasing limitation is accepted.

Relocations are optional precision evidence, not a requirement to rebuild a
supplied input. When available, retain them: they take precedence over pointer
heuristics and protect integer data. For new whole-program inputs, PIE or a
fixed-address link with `-Wl,--emit-relocs` can provide that evidence. The
selected-library converter independently requires a non-PIE `ET_EXEC`, not PIE;
its symbol/startup/unwind and dynamic-loader checks still apply.

By default DDisasm refuses ambiguous absolute data words. Its explicit
`--allow-ambiguous-data-pointers` option retains legacy symbolic guesses and
warns that address-shaped integers may be corrupted by relayout. The same
default-false opt-in is available in `tools/sharedlib/convert.py` and
`experiments/reusable_libraries/rewrite_components.py`, and must be selected
explicitly at each entry point or fresh lift. These drivers retain raw frontend
stderr and refuse unexplained warnings. Strict and opt-in artifacts have distinct
recovered-IR, ordinary-object and instrumented-component cache keys.
Opting in does not relax ABI-typed pointer arrays, return-ABI evidence, dynamic
relocation semantics or other validation.

1. Create a disassembly of the program of interest using Datalog Disassembly, generating the disassembled GTIRB file.
```shell
ddisasm --ir a.out.gtirb a.out
```
When validating frontend or pretty-printer changes, regenerate this GTIRB from
the binary instead of reusing an older IR file.

2. Call teapot to create an instrumented GTIRB file, naming the contract of the libcheckpoint
archive you will link with.
```shell
teapot --runtime-contract build-libcheckpoint/libcheckpoint.contract.json a.out.gtirb a.inst.gtirb
```
The DIFT address-space profile is a runtime build option (`-DTEAPOT_DIFT_LAYOUT=...`, profiles in
`libcheckpoint/cmake/DiftLayoutData.cmake`); Teapot takes it from the contract. `--dift-layout NAME`
only asserts which profile the runtime must have.

For an integer-only LP64 input, add `--riscv-profile lp64-pure`. This selects
integer LLVM/reporter code and an FP-free runtime contract. Replay patches use
mcasm's supported `rv64ima`; original Zicond instructions stay in the input
code for GNU as, not mcasm. Calling ABI, profile and FP policy are fingerprinted;
mixed profiles cannot share a runtime or component cache entry.

After linking, check the final ELF and built libraries with the selected
toolchain's objdump:
```shell
python -m teapot.riscv_pure_link --objdump TOOLCHAIN-OBJDUMP a.inst libasan.so.8
```
This is a post-link disassembly check for FP/vector mnemonics and FP/vector CSR
operands, not an IR seal or provider-closure attestation. It ignores harmless
markers and text padding. There is no sysroot scan or named-provider exception.
A real LP64 ASan runtime is still required; no dummy/no-ASan fallback is used.
Pure adaptive fault training/publishing remains unsupported.

Own RV final executable links use `-Wl,--no-relax`; pure links also use
`-Wl,-z,separate-code`. These are plain linker flags, not a captured-command
policy. Run the ELF directly with `-L SYSROOT` and its library search path:
```shell
qemu-riscv64 -R 0x4000000000 \
  -cpu rv64,f=false,d=false,zfa=false,zfh=false,zfhmin=false,zicond=true \
  -L SYSROOT -E LD_LIBRARY_PATH=LIBDIRS a.inst
```
FP/vector instructions are forbidden, and any
SIGILL during pure speculation is fatal rather than a normal rollback.
CACHE/PORT/MDS policies remain enabled. ROB is generated-module policy; the
runtime never reads `ROB_LEN`.

ASan shadow checks cover every granule touched by an access, including unaligned
crossings. Checks up to eight bytes use an unrolled path; wider accesses use a
range loop. AArch64 MTE uses the corresponding 16-byte granule checks in software.

On AArch64, Teapot ASan-style tag storage defaults to ASan shadow bytes.  The
experimental `--aarch64-tag-storage=mte` mode stores those tags in MTE
allocation tags instead; build libcheckpoint with
`-DTEAPOT_AARCH64_TAG_STORAGE=mte` and assemble Teapot output with an MTE-capable
target such as `armv8.5-a+memtag`.  Teapot still reads and checks tags in
software by comparing the pointer logical tag with the memory allocation tag.
MTE tag faults are disabled because recovering from tag-check signals is too
expensive for speculative simulation.  MTE mode does not need ASan for tag
storage; avoid linking ASan unless another experiment explicitly needs it.
The Docker sysroot's glibc supports `GLIBC_TUNABLES=glibc.mem.tagging=1` for
malloc MTE tagging, which uses the same pointer/allocation-tag matching
semantics.

Nested speculation is disabled by default.  Use
`--enable-nested-speculation` to also insert checkpoints in the transient copy,
and link the instrumented binary with the nested-capable `checkpoint_nested_hashed`
runtime target rather than the default `checkpoint` target; pass its
`libcheckpoint_nested_hashed.contract.json`.

3. Dump the assembly of the instrumented GTIRB file. The pinned `gtirb-pprinter` prints the flags of
Teapot's sections and its global symbols itself, so the output assembles as it is.
```shell
gtirb-pprinter --ir a.inst.gtirb --asm a.inst.S
```
RV numeric-pair refusal exempts only `.plt`, `.plt.sec`, and `.plt.got`, because
Teapot prints with `complete` (or `dynamic`) policy and lets the linker regenerate
them; `static` printer policy is unsupported for RV.
For RV64, use a RISC-V-capable `gtirb-pprinter` build and assembler path; see
[`TROUBLESHOOTING.md`](TROUBLESHOOTING.md) for the current smoke-test notes.
Adaptive RV fault output additionally requires the matching-IR preparation step
before assembly; directly assembling its raw listing is unsupported:
```shell
gtirb-pprinter --ir a.inst.gtirb --asm a.raw.S
python -m teapot.fault_risc_assembly a.inst.gtirb a.raw.S a.inst.S
riscv64-linux-gnu-gcc -Wa,--no-pad-sections -c a.inst.S -o a.inst.o
```
This adds scoped `norvc/norelax` options only around recorded cold stubs and
refuses missing, duplicate, malformed, nested or cross-section markers. It does
not modify ELF files. The `teapot.debug_lines` CLI shares this preparation after
its source-line pass; do not apply both commands to the same listing. Adaptive
pipeline source-line emission remains unsupported. Adaptive prechecks currently
require whole-program rewriting and reject component mode explicitly. The
component assembly driver also uses the same preparation if it receives owned
scope metadata; the standalone ELF-to-component converter refuses that input.
The runtime checks the linked fault table at startup. No-scope output passes
through byte-identically.
For emitted RV v4 output only, `-Wa,--no-pad-sections` is required so GNU as
does not append bytes beyond the final aligned isolation marker. The metadata-
checked flag helper is shared by supported assembly entrypoints; ordinary and
disabled output keep their existing assembler arguments. Link own RV output with
`-Wl,--no-relax -Wl,-z,separate-code`. Omitting the RV assembler
flag can produce a linked section that the runtime's startup check refuses.
Assembly preparation adds no global assembler relaxation flag and changes no
runtime compilation flags; final-link no-relax is a separate owned-output policy.

Adaptive AArch64/RV64 publishing uses v4 tables and an ISA-matched publishing
runtime contract. RV covered loads are whole four-byte instructions at their
natural halfword boundaries, without per-site alignment NOPs. A64 uses only the
startup-verified low-page predicate; RV enables a high predicate only after the
Linux hwprobe exclusive-end and effective PMLEN=0 queries succeed. Missing facts
leave that predicate disabled. MTE tag faults still use kernel handling.
Synchronous kernel-generated memory faults at copied loads are transient-only
and go directly to rollback; asynchronous faults and application notifications
keep baseline instrumentation-context routing. Handlers that modify interrupted speculative context remain
unsupported. Later low mappings/address-mode changes while adaptation is on,
multiple application threads, and fault tables rejected at startup are unsupported;
`TEAPOT_FAULT_ADAPTATION=0` retains original access execution (including required
RV encoding widening). QEMU checks correctness, never native cache/migration or speed.

4. Recompile the instrumented assembly file. Software mode needs no special layout: the speculative
copy's indirect-target check tests only the marker pair at the target, for branches, calls and returns
alike, so an ordinary link works.
```shell
gcc -o a.inst a.inst.S -no-pie -nostartfiles -lcheckpoint -lasan
```
AArch64 adaptive (`--adaptive-fault-precheck`) whole-program links require
`-Wl,-T,/path/to/teapot/scripts/AArch64AdaptiveFault.ld`. The fragment owns
`.__transient_end__teapot__`, includes linker-generated thunks in the fault
copy's bounds, and rounds the final `.teapot_transient` extent to 64 KiB before
`.plt`. Use the script from the source checkout (it is not included in the
Python wheel). Omitting it leaves the end symbol undefined and the link fails.
For example:
```shell
aarch64-linux-gnu-gcc -fuse-ld=lld -o a.inst a.inst.S -no-pie -nostartfiles \
    -Wl,-T,/path/to/teapot/scripts/AArch64AdaptiveFault.ld -lcheckpoint -lasan
```
This fragment is for adaptive software mode. BTI/PAC mode cannot be combined
with adaptive fault prechecks; its ordinary layout uses its own linker script below.

For Teapot-owned RV final links (LP64D and pure), append `-Wl,--no-relax`;
pure final executables also need `-Wl,-z,separate-code`. This applies to the
coverage link below as well. Baselines and `-c` assembly commands stay unchanged.

For a fuzzing build, configure the runtime with `TEAPOT_ENABLE_COVERAGE=ON` (see above) and
rewrite with that build's `libcheckpoint.contract.json`, so that the program pushes the guards
the runtime replays. Such a runtime requires the fuzzer: it refers to honggfuzz's `hfuzz_trace_pc`
and to `__sanitizer_cov_trace_pc_guard_init` and `__sanitizer_cov_trace_pc_guard` as ordinary
undefined symbols, with no fallback, so a link without `libhfuzz` fails. One module of
`libhfuzz.a` defines all three. With GNU ld, list `libhfuzz.a` and then `libhfcommon.a` after
`-lcheckpoint`, and that module is extracted for them; listed before it, it is not, and the link
fails (`ld.lld` extracts it in either order). ASan's runtime has weak Sanitizer Coverage callbacks
of its own, which lose to libhfuzz's, but no `hfuzz_trace_pc`. `hfuzz-cc` forces honggfuzz's
modules in as well, which its `memcmp` hooks need:
```shell
gcc -o a.inst a.inst.S -no-pie -nostartfiles -lcheckpoint -lasan \
    -Wl,-u,LIBHFUZZ_module_instrument -Wl,-u,LIBHFUZZ_module_memorycmp \
    honggfuzz/libhfuzz/libhfuzz.a honggfuzz/libhfcommon/libhfcommon.a -ldl -pthread -lrt -lm
```
An ordinary runtime refers to none of these and links without a fuzzer.
`make -C honggfuzz` in this checkout's `honggfuzz` submodule builds both archives.
For AArch64 MTE tag storage, compile with an MTE-capable target and omit
`-lasan`:
```shell
aarch64-linux-gnu-gcc -march=armv8.5-a+memtag -o a.inst a.inst.S -no-pie -nostartfiles -lcheckpoint
```
The `aarch64-bti-pac` mode links with `AArch64Bti.ld` instead (see
`experiments/hardware_targets/BTI.md`).
In the provided Docker image, run MTE smoke tests with:
```shell
qemu-aarch64-mte -cpu max -R 0x40000000000 -s 33554432 -L /opt/aarch64-mte-sysroot ./a.inst
```
Build and link optional DIFT wrapper libraries only when Teapot rewrites calls
to those wrapper symbols.

5. For ASan-linked shadow-tag binaries, set some environment variables to silence it.
This is preset in the provided Dockerfile.
```shell
export ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=false
```

6. The program can be executed, and it provides information the Spectre gadgets found to `stderr` in CSV format.
Alternatively, the program can be tested with a fuzzer.
```shell
$ ./a.inst input.txt
[teapot], Gadget Type, Gadget Address, Mem Access Address, Tag, Instruction Counter, Checkpoint Addresses
[teapot], 41 KASPER_MDS, 0x413a43, 0x603000000068, 0x207bc601, 149, 0x41381c, 0x409c56, 0x40b093, 0x409e54, 0x412c48, 0x401566,
[teapot], 42 KASPER_CACHE, 0x413b2b, 0x1f81b610, 0x11, 149, 0x41381c, 0x409c56, 0x40b093, 0x409e54, 0x412c48, 0x401566,
[teapot], 41 KASPER_MDS, 0x41416f, 0x603000000068, 0x207bc601, 153, 0x413f4d, 0x409c56, 0x40b093, 0x409e54, 0x412c48, 0x401566,
[teapot], 42 KASPER_CACHE, 0x414257, 0x1f81b610, 0x11, 153, 0x413f4d, 0x409c56, 0x40b093, 0x409e54, 0x412c48, 0x401566,
```

Store-address leaks use `44 KASPER_CACHE_STORE`, separately from load-only
`42 KASPER_CACHE`. Both test SECRET or SECRET_INDIRECT address tags with the
same ISA-specific base-register exemptions. Card comparisons can filter kind 44;
reporting does not change the simulated instruction budget or rollback policy.
Indirect calls and jumps use `45 GADGET_TARGET` when the target's tag intersects
`0x0a` (SECRET or SECRET_INDIRECT); attacker-only targets and returns are excluded.
The address field holds the target value and the tag field retains all its bits,
including any attacker bits combined with the secret bits.

The optional `HF_TEAPOT_REPORT_FD` pipe emits
`TPGADGET 2 <kind> <site-hex> <tag-decimal>` records. Honggfuzz accepts versions 1
and 2 and keeps store and target sites separate from the original three kinds.

## Source-line debug information (optional)

Source-line preservation is **off by default**. It supports linked ELF64 inputs
on x64, AArch64 and RV64, with DWARF 4 or 5. Keep the original, unstripped ELF:
the input GTIRB does not contain its DWARF. `pyelftools` (in `requirements.txt`)
reads the original line tables. For example:

```shell
ddisasm --ir app.gtirb app
teapot --runtime-contract libcheckpoint.contract.json --debug-source app app.gtirb app.inst.gtirb
gtirb-pprinter --ir app.inst.gtirb --asm app.raw.S
python -m teapot.debug_lines app.inst.gtirb app.raw.S app.inst.S
```

Then assemble/link `app.inst.S` with the matching target compiler and Teapot
runtime as above. Use the printer's normal **assembler** mode, not its debug
listing mode. Do not strip debug sections from the linked result. The extra
post-print step emits `.file`/`.loc` directives; GNU as creates the relocated
DWARF line table and compilation-unit information. No manual directives or
extra NOPs are needed. `--compact-output` is supported.

The normal copy's surviving original instructions map to their input source
files, lines, columns and discriminators. Paths resolve against each input
compilation unit's directory, so equally named files in different directories
remain distinct. A debugger can use these locations for line breakpoints,
source listing and stepping. Source files must still be available locally
(use the debugger's source-path substitution if the build directory moved).

This is **line information**, not a transplant of variable/type/inline DIEs or
a repair of unwind information. Backtrace unwinding still depends on the
existing frame information. Generated instrumentation and the transient copy
are deliberately unmapped (line zero). Original instructions wholly replaced
or removed by normalization are not assigned guessed locations; the rewrite
prints how many original instructions retain mappings. Gaps and non-instruction
line-table addresses are skipped safely. A mismatched ELF, absent DWARF, or no
matching lines is an error. This CLI path accepts one module, not the experimental
component-cache driver. With the option omitted, no source metadata, labels or
additional rewrite round is created.

## Troubleshooting

See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) for common issues.

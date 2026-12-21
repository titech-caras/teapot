# Reusable instrumented components (experimental)

`rewrite_components.py` instruments an executable and the shared libraries it selects as separate components,
caches each instrumented component by content, and leaves one final link to combine them with a single runtime. A
library instrumented once is reused by every executable with the same binding contract; the executable itself is
always rewritten and relinked.

This is a final-link pipeline. Its output is one non-PIE executable, never an instrumented DSO that could be loaded
on its own. The input contract is the selected-library converter's (`tools/sharedlib/README.md`): a non-PIE
executable, the selected compiled shared libraries and explicitly supplied external ELFs, all x86-64, AArch64 or
RV64. Whatever that contract does not cover is refused before anything is lifted.
Retained static relocations are optional precision evidence, not an input
rebuild requirement. For new non-PIE inputs, `-no-pie -Wl,--emit-relocs` can
preserve that evidence; existing records take precedence over heuristics.
Without proof, the strict default refuses ambiguous words. The explicit
default-false `--allow-ambiguous-data-pointers` flag passes the same opt-in to
the executable and all selected-library lifts, retaining DDisasm's exact
warning as **unproven heuristic** evidence. Address-shaped integers may be
corrupted by relayout; the flag is not proof of pointer identity. It does not
relax the independent `ET_EXEC`, symbol, binding, startup, liveness, unwind,
return-ABI, ABI-typed pointer-array or dynamic-loader checks. DDisasm and the
ordinary converter expose the same explicit option; select it at every entry
point that requires it rather than inferring it from missing relocations.

## Modes

The instrumentation mode fixes the DIFT layout, the AArch64 tag storage and the ASan runtime that the final link
must use (`targets.py`).

| Mode | ISA | DIFT layout | Tag storage | ASan runtime |
| --- | --- | --- | --- | --- |
| `x64` (x86-64 default) | X64 | `x64-la48-asan-new` | shadow | `libasan.so.8` |
| `aarch64-vma42` (AArch64 default) | ARM64 | `aarch64-vma42` | shadow | `libasan.so.5` |
| `aarch64-vma39` | ARM64 | `aarch64-vma39` | shadow | `libasan.so.5` |
| `aarch64-vma48` | ARM64 | `aarch64-vma48` | shadow | `libasan.so.5` |
| `aarch64-vma42-mte` | ARM64 | `aarch64-vma42` | MTE | none |
| `aarch64-vma48-mte` | ARM64 | `aarch64-vma48` | MTE | none |
| `riscv64` (RV64 default) | RISCV64 | `riscv64-sv39` | shadow | `libasan.so.8` |
| `riscv64-lp64-pure` (explicit profile only) | RISCV64 | `riscv64-sv39` | shadow | real LP64 `libasan.so.8` |

## Rewriting

```
python3 experiments/reusable_libraries/rewrite_components.py \
    --executable APP --select libfoo.so [--select ...] --external libc.so.6 [--external ...] \
    --out OUT --cache CACHE [--mode MODE] --converter tools/sharedlib/convert.py \
    --teapot TEAPOT --rewriting GTIRB_REWRITING \
    --runtime-contract CONTRACT.json --ddisasm DDISASM --pprinter GTIRB_PPRINTER [--cc CC] [--jobs N] \
    [--target-identification software|aarch64-bti-pac] \
    [--resolve-selected-versions] [--preserve-selected-lifecycle] [--preserve-nonlocal-jumps] \
    [--preserve-weak-imports] [--allow-ambiguous-data-pointers]
```

`--teapot` and `--rewriting` name the source trees whose Python files enter the cache key. The driver checks
that the imported packages really come from those paths and hashes the imported package directories. The dependency
paths may be checkout roots or their installed `site-packages` package directories. The driver imports Teapot
from its own checkout, so `--teapot` must name it; gtirb-rewriting follows the Python import path.
The runtime
contract is the `libcheckpoint.contract.json` beside the libcheckpoint archive of the final link. Its ABI
fingerprint enters the key, so archives with the same ABI share components; each component's record lists
the capabilities it needs. The runtime checks these records at startup. The conversion opt-in flags are the converter's.

Executable C++ exceptions and `__cxa_atexit` are accepted by default. Keep
libstdc++, libgcc_s, libc and libm external: the original code's symbolic LSDA
and CFI are preserved through instrumentation, while the transient copy has no
unwind entries. Static and function-local static destructors retain the
executable's CRT lifecycle without `--preserve-selected-lifecycle`.
Selected libraries still refuse exceptions; the other binding and loader
restrictions in the converter contract continue to apply.
Non-PIC executables may import libstdc++ weak typeinfo/vtable data through COPY
relocations. These keep loader COPY semantics and require an exact external
provider. Executable weak definitions, including inline/template COMDATs, retain
their original binding and are accepted by default. Undefined weak imports such
as `__cxa_pure_virtual` require `--preserve-weak-imports`. Selected-library weak
definitions/copies and GNU-unique objects remain refused. Defined GNU_UNIQUE
objects in the executable retain their binding, visibility and dynamic exports;
external GNU_UNIQUE definitions share the loader's original unique-object identity.
`LD_DYNAMIC_WEAK` is outside the converter contract.

Use the Dockerfile's pinned DDisasm: its liveness masks include exceptional
successors and preserve the registers read by the active CFI at calls, including
callbacks from external libraries. Older masks can let instrumentation overwrite
a value needed by a catch handler. Teapot continues to consume DDisasm's masks;
it does not impose a separate C++ register-allocation policy.

For integer-only LP64 inputs, explicitly pass `--riscv-profile lp64-pure`;
`riscv64-lp64-pure` is then the default mode for that profile. The normal
`riscv64` mode remains LP64D and does not accept a pure runtime. All executable,
selected and external providers must have the same LP64 calling ABI/profile.
Executables use the LP64 loader. The compiler's card-ISA defaults are
checked, never replaced by a guessed `-march`.

Pure cold builds use integer-only emission. Warm hits retain the ordinary
artifact/ABI checks, without redundant object disassembly. The final ELF and
built libraries are checked after linking. ABI/profile/FP policy and ROB enter cache keys;
an LP64D/ROB250 entry cannot be relabelled pure or ROB128.

### AArch64 BTI+PAC (opt-in)

`--target-identification aarch64-bti-pac` works with the AArch64 layout/tag-storage modes above;
BTI and PAC are one feature, enabled together. Build libcheckpoint
with `-DTEAPOT_EXPERIMENTAL_AARCH64_BTI=ON` and the same layout and tag storage.
Every executable and selected library must use the same target-identification mode. The
mode is part of each cache key and manifest. Software objects cannot be mixed into a BTI/PAC link.

Use the generated `layout.ld` **instead of** also passing `AArch64Bti.ld`: it collects all
components' `.teapot_bti_normal` inputs into one 64 KiB-aligned guarded output section,
defines the bounds once, and places the enforcement probes and padding beyond the allowed
application targets. The transient copy, native-landing detours, runtime and writable data
remain outside that region. Export markers start with `bti jc`; return and range checks remain.

Include **every** object in the manifest's `link_support`, including `bti-startup.o`. Its
preinit entry installs the runtime signal handler and verifies/enables BTI before selected
constructors, without enabling speculation early. Main enables speculation as before. The
new strong runtime entry rejects linking an old/non-BTI archive, and runtime activation
refuses unsupported CPUs/OS mappings rather than silently falling back. Constructors and
external, unrewritten code are not newly made speculative by this mode.

For each component the driver:

1. Validates the binding, dependency and startup contract. Each selected exported function must be recovered
   uniquely in `.text`.
2. Lifts the original ELF on its own and keeps DDisasm's standalone ABI liveness and CFI. Missing liveness masks
   mean all-live; the liveness of a particular linked caller is never imported.
3. Runs every default Teapot pass with ROB 250 and nesting off, in the mode's layout. Exported entries receive the
   complete indirect-branch marker before normal-path stack poisoning. Direct transfers to a validated provider may
   continue into its instrumented code; unknown or external transfers keep their rollback and checks.
4. Prints and assembles a real `ET_REL` object. The printed assembly is assembled as it is.

`OUT` then holds `component-000.o` (the executable), one object per selected library, any lifecycle support objects,
the linker script `layout.ld`, and the `components.json` and `inputs.json` manifests.

### Single-layout opt-ins (default off)

Each of these turns one refusal into a recorded assumption for one input ELF, named by its sha256. Use one only
for an ELF whose run needs it; the record says which assumption was made.

| Option | Input binding | Record in component.json |
|---|---|---|
| `--riscv64-compared-end-pointers SHA256` (repeatable) | that RV64 ELF | `riscv64_compared_end_pointers`, `riscv_anchor_rebinds` rows with no uses |
| `--aarch64-narrow-table-islands-assume-unproved WAIVERS.json` (repeatable; needs `--aarch64-narrow-table-islands`) | the entries' ELF sha256 keys; original ELF addresses | `aarch64_narrow_table_waivers` |
| `--aarch64-narrow-table-guess INPUT_ELF` | selected input SHA-256 only | `aarch64_narrow_table_guesses` |

Version-1 waiver manifests were bound to one DDisasm lift and named some fields after widening;
`tools/sharedlib/aarch64_waivers.py convert` turns them into version-2 manifests (one per ELF) and
`aarch64_waivers.py check` validates any manifest against its ELF. Each option enters only the cache key of the
component it names.

## Linking and validation

Link `component-000.o`, the library objects (or an archive of them) and the support objects as a non-PIE executable
without start files, using `OUT/layout.ld`, one runtime built for the same mode (libcheckpoint with its DIFT
wrapper archives, and after them honggfuzz's libhfuzz, which a coverage runtime requires) and the mode's ASan
runtime. The script gathers every component's normal and transient code into two application-wide ranges and
gives each component its own coverage-guard storage, based on the guard-start symbol after input-section
alignment.

If `components.json` contains `required_linker_flags`, pass every entry to the
final linker (with `-Xlinker` before each entry when using a compiler driver).
These preserve the executable's existing GNU_UNIQUE dynamic object exports and
definitions also provided by external DSOs (executable interposition);
the reconstructed objects retain their original binding and visibility.
GNU_UNIQUE definitions remain unsupported in selected libraries.

After the final link, validate retained COPY destinations and those original
dynamic exports against the admission record:

```sh
PYTHONPATH=. python3 -m tools.sharedlib.validate_linked --inputs OUT/inputs.json FINAL_ELF
```

When linking the pinned honggfuzz archives, repeat `--fuzzer-archive PATH` for
each archive in the validator command. On x64 and RV64 the generated layout
can retain an executable's own TLS alongside those archives. The validator
checks each original variable's thread-pointer displacement and the original
TLS initializer, including pointer relocations. On x64 a zero-filled archive
prefix can become part of the file image when the executable has initialized TLS.

Both RV profiles use `-Wl,--no-relax` at the owned instrumented final
compiler-driver link; pure also uses `-Wl,-z,separate-code`. These are plain
flags and do not change baseline or object-assembly flags.

Use the real LP64 ASan runtime and run the final ELF directly with
`qemu-riscv64 -R 0x4000000000 -cpu rv64,f=false,d=false,zfa=false,zfh=false,zfhmin=false,zicond=true`
and the LP64 sysroot/library paths. Pure SIGILL is fatal. Pure adaptive fault
training/publishing is not yet supported.

## Cache

Each cache entry is immutable and content-addressed. It holds the original and instrumented IR, the printed
assembly, the object, the command logs and SHA-256 manifests, and every file is re-hashed on a hit. The key covers
the input ELF bytes, its role and initializer priority, the selected and external libraries' bytes and binding
names, the Teapot and gtirb-rewriting sources, the converter, the driver, the runtime
contract (its ABI fingerprint and coverage mode, so objects with and without coverage pushes never share an entry),
the pass options, the ROB length, the mode and its layout. It also covers the bytes of every tool that
shapes the output, with its shared libraries: DDisasm, gtirb-pprinter, the compiler driver and the `as` and `cc1` it
runs (clang has no separate `cc1`). The Python side enters as the interpreter; the `.py` and `.so` files of gtirb,
pyelftools and protobuf; every file of llvmlite and its LLVM, mcasm, capstone, gtirb-capstone, gtirb-functions,
gtirb-layout and leb128; and the version of every installed distribution. Tool paths are not key material; each
run records them in `tools.json`. A library's key leaves out the executable's bytes but not its binding contract,
so another program with the same contract reuses the same instrumented library. This cache is separate from the
converter's cache of ordinary IR and objects.

The ambiguity opt-in remains explicit in the component cache key, component
result and final manifest. Strict and opt-in components use separate entries.
The original `lift/stderr`, command and IR remain checksummed cache artifacts.
Fresh lifts refuse unexplained frontend warnings.

## Limitations

- Restore points are placed from each component's standalone liveness. Near the ROB limit, instruction counters,
  and so which reports appear, can therefore differ from a whole-program rewrite of the same program.
- Nested speculation only with `--enable-nested-speculation` and the hashed nested runtime
  (`libcheckpoint_nested_hashed`) for every component; `--nested-density J` (default 0) applies to
  every component of the closure. Each component numbers its hashed checkpoint sites from zero, so
  equal site indices in different components share hash inputs.
- No parallel execution and no constructor ordering beyond the converter's contract.


For x64 final links, the generated `layout.ld` places libcheckpoint's existing
instrumentation-state preinit before ASan's preinit. ASan can call executable
exports such as `pthread_key_create` before main; the DIFT shadow must already
exist at that point. This keeps the program's original interposition and leaves
checkpoint enabling at main. `validate_linked` rejects an instrumented x64 ELF
whose runtime preinit is not first. For standalone Teapot output, add
`-Wl,-T,/path/to/teapot/scripts/X64EarlyRuntime.ld` to the final link. Existing
component objects can be relinked with that script, without rewriting them.

RV component links use `scripts/RISCV64EarlyRuntime.ld`: the validated CRT
`load_gp` pointer is emitted in `.teapot_crt_preinit`, placed first in the final
preinit array, followed by runtime shadow setup and then ASan. For a cached
component produced before this change, rename its single validated CRT
`.preinit_array` input section to `.teapot_crt_preinit` with target objcopy
before relinking. `validate_linked` checks the final pointer order.

AArch64 links also use `scripts/X64EarlyRuntime.ld` (the existing shared
early-runtime fragment): the runtime maps its helper and DIFT shadows before
ASan can call an interposed executable export. Cached component objects can
be relinked with this fragment; their instrumentation is unchanged. Use an
ARM runtime with allocation-free early stack-map discovery.


`--aarch64-narrow-table-guess INPUT_ELF` is a repeatable, per-file switch requiring
`--aarch64-narrow-table-islands`. It applies the same binary-only rule to each
selected AArch64 ELF. It guesses an unproved count only when the original table
address is known, checks the bytes and lifted relocations against decoded block
starts in the dispatching function, and logs the inferred extent. It can also
retain an ambiguous contiguous scaled suffix after a bounded lookup when a
neighbouring symbol, another table, or section end supplies its boundary and
all fields decode consistently to instructions in that same function.

The guard does not prove the suffix is unused, and the boundary does not prove
an index bound. Ordinary scalars or padding can decode as additional entries;
interior symbols or shared table suffixes can give a misleading extent. Missing
addresses, invalid targets, conflicting relocations, and ambiguous ownership
refuse. Guesses are warnings and recorded component metadata, never proof.
Keep a guessed cell only after every normal native-versus-Teapot case agrees
and there is no crash. The `leave_unclaimed_fields` manifest key is now a hard
error, including an empty list; remove it and use the uniform per-file switch.


Guess metadata and warnings are published only after the islands pass consumes
the lookup; a lookup already handled by widening has no guess record. Before
planning any guessed extent, code/data symbolic references (including constant
addends) are collected from the original module. An interior referenced address
refuses both count and trailing-field guesses. A sized-symbol boundary that
cuts through a lifted run also refuses. Another different-base table run is no
longer used as a positive count boundary: a run inside the extent or at its end
refuses because it could be a shared suffix. This can refuse adjacent real
tables, intentionally. It is not a proof that all remaining boundaries are
true table ends.

The waiver converter's check, replay and assembly paths reject the retired
`leave_unclaimed_fields` key, including an empty list. Conversion emits only
lookup waivers; it does not translate residual address exemptions.

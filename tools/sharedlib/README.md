# Selected shared-library conversion

`convert.py` turns one non-PIE executable and selected compiled shared libraries into a single non-PIE `ET_EXEC`
before instrumentation, so Teapot can instrument the whole program at once. Each selected library becomes genuine
`ET_REL` members of one archive that is linked into the executable; unselected system libraries stay dynamic. It is a
deliberately narrow converter, not a general-purpose ELF static linker: it works from compiled ELF files only, never
from workload sources, original objects or archives, and refuses what its contract below does not cover. Supported
targets are x86-64, AArch64 and RV64.

Input executables must be non-PIE `ET_EXEC`; retained static relocations are
optional precision evidence, not an input rebuild requirement. For new inputs,
`-no-pie -Wl,--emit-relocs` preserves useful evidence (`-fPIC` is compatible).
Existing relocation records keep precedence over pointer heuristics. Without
proof, the strict default refuses ambiguous words. The explicit default-false
`--allow-ambiguous-data-pointers` opt-in passes the same option to every input
lift and accepts only DDisasm's exact grouped override warning. Address-shaped
integers may then be changed by relayout: these are **unproven heuristic**
guesses, not proven data pointers. Symbol tables and the binding/startup/unwind
contract remain required; dynamic-loader relocations retain their semantics.
The ordinary output keeps `--emit-relocs` as useful evidence for a later lift,
not as a prerequisite on supplied inputs. Select the same explicit opt-in at
DDisasm and the reuse driver if those entry points need it; it is never inferred.

The library-rewriting pipeline, `experiments/reusable_libraries/rewrite_components.py`, builds on this converter: it
instruments each selected library once and reuses the instrumented archive across executables.

```
python3 tools/sharedlib/convert.py --executable APP --select libfoo.so [--select ...] \
    --external libc.so.6 [--external ...] --ddisasm DDISASM --pprinter GTIRB_PPRINTER --out DIR \
    [--cc gcc] [--ar ar] [--linker ld] [--cache-dir DIR] [--jobs N] \
    [--allow-ambiguous-data-pointers] [other opt-in flags below]
```

The steps are:

1. Validate the ELF binding, startup and unwind contract and the complete dependency set.
2. Lift each input independently with DDisasm.
3. Preserve symbolic GOT/PLT references, data pointers, symbol versions and CFI. Recovered in-text data boundaries
   are kept as sized local `OBJECT` symbols, so a fresh lift after relinking does not reinterpret those bytes as code.
   Print assembly and assemble real target-architecture `ET_REL` objects.
4. Put only the reconstructed selected objects into a deterministic archive and link the executable object and the
   whole archive into one non-PIE `ET_EXEC`, retaining static relocations with `--emit-relocs`. Check that selected SONAMEs are gone from `DT_NEEDED` and that every
   selected exported code and data symbol is defined in the output.
5. Check ordinary behavior before instrumenting, then lift the linked executable afresh, so calls between the selected
   libraries are visible to interprocedural liveness and control-flow instrumentation.
6. Run all Teapot passes and link one matching runtime, adding ASan only afterwards.

## Opt-in extensions

The input libraries may contain PIC, but the output is always an ordinary archive linked into a non-PIE executable
before instrumentation. There is no PIC instrumentation and no loadable instrumented DSO.

- `--resolve-selected-versions` binds each selected SONAME, name and version to a stable static-link identity and keeps
  the correct default alias. External libc versions stay versioned.
- `--preserve-selected-lifecycle` keeps custom init/fini callbacks and arrays of the selected libraries; RISC-V uses its
  array-based startup contract. Interleaving with sibling or external libraries' lifecycles is not established.
- `--preserve-nonlocal-jumps` allows the original libc context-restoration calls instead of redirecting them to Teapot
  rollback. This covers `longjmp`, `_longjmp`, `siglongjmp`, `setcontext`, `swapcontext`, and their glibc internal
  and fortified aliases. Without the opt-in these entries are refused.
- `--preserve-weak-imports` keeps undefined weak bindings and the original breadth-first external dependency scope.
  This includes C++ imports such as `__cxa_pure_virtual`. Supplied but unneeded providers are not linked;
  selected-library weak definitions and ambiguous selected exports are still refused.

AArch64's exhaustive candidate decoder may warn while reading literal tables. Only operand diagnostics covered
completely by recovered data blocks and, independently, by an input `OBJECT` or `$d` mapping range are accepted; any
other warning rejects the conversion.

## Explicit semantic contract

- ELF64 little-endian x86-64, AArch64 and RV64.
  Executable input must be `ET_EXEC`, shared inputs `ET_DYN`, and executable
  entry must name the preserved `_start`. All input/output machines must agree.
  Architecture-specific relocation numbers, interpreter, linker emulation and
  cache identity are checked. RV64 defaults to LP64D with optional RVC;
  explicit `--riscv-profile lp64-pure` instead uses LP64, the LP64 loader and
  card-ISA attributes. Mixed or unknown ABI bits are refused. The pure profile
  is recorded in cache recipes/output metadata. After linking, a small
  toolchain objdump check rejects FP/vector code and CSR accesses.
  There are no input/IR seals, sysroot scans or provider attestations.
  Pure refusals use the ordinary structured `rejection.json`/exit-2 path.
  This converter only reconstructs ordinary code;
  it does not select Teapot's checkpoint capability or validate a final
  instrumented runtime/ASan executable. Arm/RV GNU property notes require a separate preserved
  enforcement contract and are currently refused, not stripped.
- Complete supplied dependency closure, unique selected SONAMEs and unambiguous
  strong global binding are required. Selected dependency cycles, unreachable
  selections, selected/external conflicting definitions, selected GNU-unique bindings,
  selected-library weak definitions, and (without the explicit opt-in above)
  non-CRT weak imports are refused.
  Executable weak definitions of functions, objects and untyped symbols with
  default or hidden visibility are accepted with their original binding. This
  includes inline/template COMDAT definitions and compiler EH artifacts. The
  executable comes first in glibc's normal lookup scope; `LD_DYNAMIC_WEAK` is
  outside this contract. Existing duplicate-provider checks still apply.
  Defined GNU_UNIQUE objects are also accepted in the executable, retaining
  binding and visibility. Its existing `.dynsym` exports are preserved with
  `--export-dynamic-symbol` at final link; component manifests record these as
  `required_linker_flags`. The executable is first in lookup scope and is never
  unloaded, so external references retain the loader's unique-object identity.
  When the executable is the only non-external provider of a dynamic definition,
  duplicate definitions in external DSOs retain the original executable lookup
  precedence. Their original executable exports are also retained explicitly;
  the final ELF is checked for the same binding, visibility, type and version.
  One ordinary selected DSO may share an unversioned strong default-visibility
  function/data definition with the executable's dynamic symbol table. Its
  GOT/PLT references bind to the executable, first in the loader lookup scope;
  the DSO's own body/data becomes local. Other duplicate shapes, including
  `DT_SYMBOLIC` self-binding and selected/external conflicts, remain refused.
- Default/local/hidden definitions, ordinary GOT/PLT calls and data relocations
  are reconstructed symbolically. Executable COPY imports require a validated
  destination, exact external provider, recovered forwarding and final loader
  relocation. Providers may be GLOBAL, WEAK or GNU_UNIQUE objects of exactly
  the requested version and size; GNU_UNIQUE lookup retains the executable copy.
  Other COPY shapes and protected/internal visibility are refused. Dynamic symbol interposition via `LD_PRELOAD`, audit
  modules or hot-swapped providers is outside the contract.
- External version requirements are retained with `.symver`; selected version
  definitions/references require the explicit resolver above. There is no
  GOT/PLT/version text stripping.
- Selected TLS, IFUNC, unsupported dynamic-loader flags, text/RELR relocations,
  executable stacks, `dlopen`/`dlsym`/`dlvsym`/`dl_iterate_phdr` and related runtime
  lookup entry points are refused. Unselected system libraries can still use
  their normal loader features because they remain dynamic.
  `NOW`, `SYMBOLIC` under the unique-definition contract, and selected
  process-lifetime `NODELETE` are accepted; runtime unload remains unsupported.
- CFI is regenerated, not discarded as raw stale `.eh_frame` bytes. Original
  nonempty, non-PLT FDE starts must have recovered `.cfi_startproc`; emitted objects must
  contain the corresponding FDEs. The fixture checks actual cross-library
  stack unwinding. The executable may use C++ exceptions and `__cxa_atexit`
  without an opt-in. Its `.gcc_except_table` is recovered symbolically by
  DDisasm: call-site starts, lengths, landing pads and type-table references
  follow the original code/data blocks through rewriting, and `.cfi_lsda` /
  `.cfi_personality` regenerate the FDE associations. This is the existing
  whole-program Teapot mechanism. The transient copy gets no CFI or LSDA
  entries; speculative external calls roll back before entering the unwinder.
  Executable zero-length FDEs cover no instruction and produce no CFI directives;
  admission records their `zero_length_fde_count` when nonzero. The linker
  regenerates `.eh_frame_hdr`. Other invalid ranges and selected-library
  zero-length FDEs remain refused.
  The Dockerfile's DDisasm pin supplies exception-aware liveness: landing-pad
  successors retain their nonvolatile inputs, and calls retain registers the
  active CFI needs when unwinding to a caller, including an external caller.
  Registers saved in slots remain free unless a landing pad or another unwind
  rule needs their current value. AArch64 branch
  relaxation migrates CFI boundaries with the expanded instructions; the object
  validator reads Clang's PREL64 personality and LSDA references.
  GCC/Clang's hidden `DW.ref.__gxx_personality_v0`, `DW.ref._ZTI*` objects and
  `__clang_call_terminate` helper are accepted in the executable only.
  Weak typeinfo, vtable and other data COPY imports from external `libstdc++.so.6`
  are also accepted in the executable. They must be actual loader COPY destinations
  with one exact external provider; the existing symbol forwarding and final COPY
  relocation preserve the executable's copy and the DSO's binding to it.
  Undefined or non-object GNU-unique symbols remain refused. Selected libraries still refuse weak definitions
  and C++ exceptions/LSDA. Unsupported frontend
  diagnostics, `.ctors` and `.dtors` remain refused; nonlocal jumps require the opt-in above.
- The executable retains its original CRT, `__dso_handle`, init/fini arrays,
  static destructors and function-local static registration. It does not need
  `--preserve-selected-lifecycle`; that option extends selected-library lifecycle
  handling as described above.
- Selected library CRT callbacks, their arrays, local state and per-DSO
  `__dso_handle` are retained. Accepted callbacks must match narrow per-ISA glibc/GCC
  CRT instruction templates **and actual branch/GOT/data targets**. Names alone
  are not sufficient. Callable gmon/TM hooks and clone tables are rejected.
- Only byte-validated gmon-only `.init` and empty `.fini` stubs can be omitted from
  selected objects. Their dynamic tags must name those exact sections. Array
  address/size tags must describe retained arrays. Preinit arrays are rejected
  except for RV64's validated single executable `load_gp` CRT entry, which is
  retained with its callback. Its exact GP initialization and `_start` call are
  checked; selected-library/custom preinit remains unsupported.
  Without the lifecycle opt-in, custom constructors/destructors, renamed or
  body-mutated callback lookalikes, and redirected startup tags remain negative
  tests. The opt-in validates code ownership and preserves those callbacks.
- Array priorities respect the selected dependency graph. The accepted CRT
  registration callbacks are order-independent under the restricted contract;
  this is **not** a general emulation of loader ordering between sibling DSOs.
- Symbol tables are currently required to identify startup/unwind ownership.
  Stripped input support is not claimed. All binary recovery still depends on
  DDisasm's ordinary reconstruction accuracy; a successful link is not a proof
  over untested behavior.


## Ordinary-artifact cache

`--cache-dir` stores two immutable, content-addressed stages. Both hold ordinary, uninstrumented artifacts; the final
executable is always relinked and instrumented afresh.

| Stage | Key / reuse boundary |
| --- | --- |
| Recovered IR | Input ELF contents and basename; DDisasm binary and loaded native libraries; frontend source/patch provenance; frontend options |
| Ordinary ET_REL | Above plus converter source hash, role/array priority, the selected/external contents and ordering (and, for the executable's own object, the executable's contents), printing policy, printer/compiler/assembler/ar/linker identities, native dependencies, Python executable/package contents, and source provenance. A selected library's key leaves out the executable, so another executable with the same libraries reuses its object |

Every cached artifact has a SHA-256 entry in its manifest. Retrieval checks the recipe, the exact file set and hashes,
rejects symlinks and copies rather than hardlinks. Entries are installed atomically and never overwritten; corruption
fails with `CACHE_INTEGRITY`. Manifests are trusted local metadata, not signatures against a malicious writer. The
`ET_REL` key is deliberately conservative: even a change of executable or binding order invalidates object reuse, while
unchanged library IR can still be reused.

The explicit ambiguity boolean enters both stage keys. Strict and opt-in lifts
use separate cache entries. The original `lift/stderr` and lift command remain
cached artifacts; unexplained frontend warnings are refused on fresh lifts and
cache hits. The instrumented-component cache uses the same policy separation.

Executable EH acceptance is covered by the converter source hash in both the
ordinary-object and instrumented-component recipes. Older objects cannot be
reused under this contract; recovered IR keeps its existing frontend identity.

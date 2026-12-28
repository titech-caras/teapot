# Options of the rewriter

    teapot --runtime-contract CONTRACT.json [options] INPUT.gtirb OUTPUT.gtirb

`teapot` is available after `pip install .`; without it, use `python3 -m teapot.cmdline`. After the rewrite, Teapot prints what the final link needs.

## Needed

| Option | Meaning |
|---|---|
| `--runtime-contract JSON` | The contract file beside the runtime library that you will link: `libcheckpoint.contract.json`, or `libcheckpoint_nested_hashed.contract.json` for nested speculation. Teapot reads the address layout and the coverage mode from it and refuses a runtime that does not fit. |

## What is simulated

| Option | Default | Meaning |
|---|---|---|
| `--enable-nested-speculation` | off | Branches on a wrong path can be mispredicted, too, see [fuzzing.md](fuzzing.md#nested-speculation). |
| `--nested-density J` | 0 | 0 to 3: 2^J samples for each doubling of a branch outcome's visits. |
| `--fault-continue` | off | A load that faults on a wrong path gives 0 and the path goes on; a store that faults is dropped. Without it, a fault ends the wrong path. Needs a runtime with `TEAPOT_ENABLE_FAULT_CONTINUE=ON`. |
| `--fault-continue-secret-indirect` | off | With `--fault-continue`: the 0 gets label 8 if the address came from a value with label 4. |
| `--transient-store-guard` | off | Ends a wrong path that would write into the runtime's own data. Needs a runtime with `TEAPOT_ENABLE_TRANSIENT_STORE_GUARD=ON`. |
| `--transient-store-guard-gated` | off | With the guard: check only stores whose address has a label. |
| `--adaptive-fault-precheck` | off | Loads that often fault on wrong paths get a check in front, which is faster than the fault, see [adaptive-prechecks.md](adaptive-prechecks.md). |

## Architecture

| Option | Default | Meaning |
|---|---|---|
| `--aarch64-tag-storage shadow\|mte` | `shadow` | Where out-of-bounds marks are kept: ASan's shadow memory or the CPU's memory tags, see [architectures.md](architectures.md#aarch64-with-memory-tags). |
| `--target-identification software\|aarch64-bti-pac` | `software` | How targets of indirect jumps are recognized on wrong paths. `aarch64-bti-pac` uses the CPU's BTI and PAC, see [BTI.md](../experiments/hardware_targets/BTI.md). |
| `--riscv-profile lp64d\|lp64-pure` | `lp64d` | `lp64-pure` is for programs and runtimes without floating point, see [architectures.md](architectures.md#risc-v-without-floating-point). |
| `--dift-layout NAME` | from the contract | Only checks that the runtime was built with this address layout. |

## AArch64 jump tables

Compilers store some switch tables as bytes or halfwords, which are too small for the distances in the rewritten program. By default Teapot replaces such a table by a wider one where it can prove that nothing else reads it. A table that stays narrow is recorded and checked after the final link by `transfer_audit`; a table that Teapot does not understand stops the rewrite. The alternatives:

| Option | Meaning |
|---|---|
| `--aarch64-value-translation` | Leaves the tables as they are and translates the value that was loaded. |
| `--assume-private-jump-tables` | Widens also where the proof fails only because the table's address leaves the function, see [private-jump-tables.md](private-jump-tables.md). Unsafe if other code reads the table. |
| `--aarch64-narrow-table-islands` | Keeps the narrow tables and sends the jumps through stubs within reach. |
| `--aarch64-narrow-table-islands-assume-unproved FILE` | With the previous option: a list of tables in one certain program that are accepted without proof. |
| `--aarch64-narrow-table-islands-input-elf ELF` | The program that this list belongs to. |

## Speed and safety on x86-64

| Option | Default | Meaning |
|---|---|---|
| `--x64-vector-state auto\|full\|xmm0-7\|sse\|avx` | `auto` | Vector registers that are saved at a branch. `auto` decides for each branch by the registers in use; `full` always saves all. The other three can corrupt the program's results if it uses more than they save. |
| `--force-checkpoint-df` | off | Saves the direction flag at every branch, not only where it may be set. |
| `--conservative-flags` | off | Treats the condition flags as in use everywhere (all architectures). |

## Output

| Option | Default | Meaning |
|---|---|---|
| `--debug-source ELF` | off | Keeps source lines, see [source-lines.md](source-lines.md). |
| `--compact-output` | off | Leaves out data that the printer does not need. For large programs. |
| `--rewrite-progress` | off | Prints what the rewriter is doing. |

## Switching parts off

For measurements and for finding errors. A program rewritten with one of these options misses reports, may lose its rollback or may fail.

| Option | Leaves out |
|---|---|
| `--disable-dift` | following the input through registers and memory |
| `--transient-dift eager` | the batching of label updates on wrong paths; labels are updated after every instruction (default `lazy`) |
| `--disable-asan` | the marks at return addresses and stack canaries |
| `--disable-gadgets` | all gadget checks and the coverage of wrong paths |
| `--disable-mem-operand-gadgets` | the checks of load addresses |
| `--disable-port-gadgets` | the checks of branch conditions |
| `--disable-gadget-asan-check` | the out-of-bounds test in the check of load addresses |
| `--disable-memlog` | the log that undoes stores on wrong paths |
| `--disable-checkpoints` | the simulation itself |
| `--disable-indirect-transform` | the marks at targets of indirect jumps |
| `--disable-indirect-check` | the test of these marks on wrong paths |
| `--disable-aarch64-relax` | the replacement of AArch64 conditional branches whose target is out of reach |

## Other programs in the package

| Program | Purpose |
|---|---|
| `python3 -m teapot.debug_lines` | adds source lines to the printed assembly |
| `python3 -m teapot.fault_risc_assembly` | prepares the assembly of adaptive prechecks |
| `python3 -m teapot.arch.aarch64.transfer_audit --strip-relocs PROGRAM` | checks the jumps of a linked AArch64 program |
| `python3 -m teapot.riscv_pure_link --objdump OBJDUMP FILES…` | checks that linked files contain no floating-point or vector instructions |
| `python3 tools/mask_audit.py INPUT.gtirb` | shows for how many instructions the disassembler knows the live registers |

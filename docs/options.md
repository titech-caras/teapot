# Options of the rewriter

    teapot --runtime-contract CONTRACT.json [options] INPUT.gtirb OUTPUT.gtirb

`teapot` is available after `pip install .`; without it, use `python3 -m teapot.cmdline`. After the rewrite, Teapot prints what the final link needs.

## Needed

| Option | Meaning |
|---|---|
| `--runtime-contract JSON` | The contract file beside the runtime library that you will link: `libcheckpoint.contract.json`, or `libcheckpoint_nested_hashed.contract.json` for nested speculation. Address layout, tag storage (`shadow` or `mte`), RISC-V profile, coverage and nested speculation follow it; there are no options for them. A runtime that does not fit is refused. |

## What is simulated

| Option | Default | Meaning |
|---|---|---|
| `--nested-density J` | 0 | Only with the runtime for [nested speculation](fuzzing.md#nested-speculation). 0 to 3: 2^J samples for each doubling of a branch outcome's visits. |
| `--no-fault-continue` | | By default, a load that faults on a wrong path gives 0 and the path goes on; a store that faults is dropped. With this option, a fault ends the wrong path. |
| `--fault-continue-secret-indirect` | off | The 0 of a load that faults gets label 8 if the address came from a value with label 4. |
| `--no-transient-store-guard` | | By default, a wrong path ends before it writes into the runtime's own data. This option leaves out the check of every store. |
| `--target-identification software\|aarch64-bti-pac` | `software` | How targets of indirect jumps are recognized on wrong paths. `aarch64-bti-pac` uses the CPU's BTI and PAC, see [BTI.md](../experiments/hardware_targets/BTI.md). |
| `--adaptive-fault-precheck` | off | Loads that often fault on wrong paths get a check in front, which is faster than the fault, see [adaptive-prechecks.md](adaptive-prechecks.md). A fault then ends the wrong path. |

## AArch64 jump tables

Compilers store some switch tables as bytes or halfwords, which are too small for the distances in the rewritten program. By default Teapot replaces such a table by a wider one where it can prove that nothing else reads it. A table that stays narrow is recorded and checked after the final link by `transfer_audit`; a table that Teapot does not understand stops the rewrite. The alternatives:

| Option | Meaning |
|---|---|
| `--aarch64-value-translation` | Leaves the tables as they are and translates the value that was loaded. A table entry that no jump known to Teapot reads stops the rewrite. |
| `--assume-private-jump-tables` | Widens also where the proof fails only because the table's address leaves the function, see [private-jump-tables.md](private-jump-tables.md). Unsafe if other code reads the table. |
| `--aarch64-narrow-table-islands` | Keeps the narrow tables and sends the jumps through stubs within reach. |

## Output

| Option | Default | Meaning |
|---|---|---|
| `--debug-source ELF` | off | Keeps source lines, see [source-lines.md](source-lines.md). |
| `--rewrite-progress` | off | Prints what the rewriter is doing. |

## Switching parts off

`--disable NAME[,NAME…]` is for measurements and for finding errors. A program rewritten with it misses reports, may lose its rollback or may fail.

| Name | Leaves out |
|---|---|
| `dift` | following the input through registers and memory |
| `lazy-dift` | the batching of label updates on wrong paths; labels are updated after every instruction |
| `asan` | the marks at return addresses and stack canaries |
| `gadgets` | all gadget checks and the coverage of wrong paths |
| `mem-operand-gadgets` | the checks of load addresses |
| `port-gadgets` | the checks of branch conditions |
| `gadget-asan-check` | the out-of-bounds test in the check of load addresses |
| `memlog` | the log that undoes stores on wrong paths |
| `checkpoints` | the simulation itself |
| `indirect-transform` | the marks at targets of indirect jumps |
| `indirect-check` | the test of these marks on wrong paths |
| `aarch64-relax` | the replacement of AArch64 conditional branches whose target is out of reach |

## Other programs in the package

| Program | Purpose |
|---|---|
| `python3 -m teapot.debug_lines` | adds source lines to the printed assembly |
| `python3 -m teapot.fault_risc_assembly` | prepares the assembly of adaptive prechecks |
| `python3 -m teapot.arch.aarch64.transfer_audit --strip-relocs PROGRAM` | checks the jumps of a linked AArch64 program |
| `python3 -m teapot.riscv_pure_link --objdump OBJDUMP FILES…` | checks that linked files contain no floating-point or vector instructions |
| `python3 tools/mask_audit.py INPUT.gtirb` | shows for how many instructions the disassembler knows the live registers |

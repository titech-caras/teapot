`--assume-private-jump-tables` is off by default. It is available in the Teapot
CLI and reusable-component rewrite driver. The component cache identity includes
the option through InstrumentationOptions.

For AArch64 byte/halfword switch tables, enabling it assumes that a table pointer
escaping through an unproved call, return value or control-flow exit has no other
reader that depends on the original narrow representation. The pass expands the
table in place. This is an external assumption, not a proof supplied by Teapot.
It can be wrong if another function reads the original byte/halfword layout.

The option bypasses only those three lifetime checks. It retains checks for the
original base identity, other recognized uses of the base, table bounds, target
expressions, overlapping extents, data ownership and alignment. It emits one
WARNING per table actually widened under the assumption, naming the original
table address and the skipped lifetime checks. A later failing check still leaves
the table narrow and produces no assumption warning for it.

Assembler fatal warnings and the final narrow-table decode audit remain active.
A planner pass is not evidence that an instrumented component assembles or links.
This candidate is prepared for a decision; no production use is authorized here.

## SPEC original-width islands

The reusable-component rewrite driver has a separate default-off option for an
explicitly approved original table lookup. For 502.gcc_r with AArch64 islands,
add this argument to the existing plain or MTE rewrite command.

```text
--spec-assume-untouched-table-spill 0x8e1928
```

Lin approved the assumption that writes through escaped frame pointers leave
the eight-byte slot at FP−24 untouched between its initializer and reload in
`byte_re_match_2_internal`. The executable SHA-256 is
`1998cc6bf416957bbf2b0a0e17803ee3304ac2bf8b8afffdd8f4d88a1ea77ad2`.
The authorized lookup is `0x8e1928`, its reload is `0x8e1924`, its direct
store is `0x8e18a4`, and its original table is `0xbd18cc`.

The driver checks the executable hash and compares the lifted code and table
sections with the ELF. The pass verifies the index guard, the full-width
store and its address producer, and reaching paths including all recovered
case edges. A partial or competing direct write, an open path to the reload,
or an unresolved direct stack write that may overlap the slot causes a
refusal. The existing table-byte, relocation, target, landing-pad and linked
audit checks still apply. A different executable or unlisted lookup causes
an error. Selected libraries use their usual policy.

Each table accepted under the option produces one warning with the original
table, lookup and reaching store. The component build writes
`spec-table-spill-assumptions.json` when it plans the islands, hashes that
receipt in its cache entry, and copies it to the rewrite output directory on
success. The receipt includes the actual ELF and lift hashes. Reusing a cached
component verifies the receipt and repeats the warning. The normal Orion
validation remains required for plain and MTE.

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

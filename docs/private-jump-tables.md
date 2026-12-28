# --assume-private-jump-tables

On AArch64, Teapot normally replaces switch tables with byte or halfword entries by wider ones, in the same place (see [options.md](options.md#aarch64-jump-tables)). This is only right if nothing else reads the table in its old form. Teapot therefore follows the table's address through the function and leaves the table narrow if it gets out of sight:

- in a register that a called function might read,
- as a possible return value,
- over an edge that leaves the function or that the disassembler could not resolve.

`--assume-private-jump-tables` accepts these three cases. The rewriter prints a warning for each table that it widened this way, with the address and the reason.

**It is unsafe if another function reads the table**, for example a helper that gets the table's address as an argument: it then takes bytes of the new, wider entries for the old ones, and the program jumps to a wrong place or computes with wrong numbers. Neither the rewriter nor the check of the link notices this. Use the option only if you know the program, or to find out how far a refused program gets.

All other checks stay: the address and length of the table, its targets, overlapping tables, and other uses of the address inside the function. The component driver has the same option.

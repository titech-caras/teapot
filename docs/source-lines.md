# Source lines for reports

With `--debug-source` the rewritten program keeps a line table, so that a debugger or `addr2line` finds the source line of an address in the normal copy of the code, for example the mispredicted branch at the end of a report. It works for ELF64 inputs on all three architectures, with DWARF 4 or 5. Without the option nothing changes in the output.

Keep the original, unstripped program: the GTIRB file does not contain its debug information. One more step follows after printing:

<!-- run: x64 -->
```shell
cd /tmp/demo
gcc -g -O2 -o demo.dbg demo.c
ddisasm --ir demo.dbg.gtirb demo.dbg
python3 -m teapot.cmdline --runtime-contract runtime/libcheckpoint.contract.json \
    --debug-source demo.dbg demo.dbg.gtirb demo.dbg.inst.gtirb
gtirb-pprinter --ir demo.dbg.inst.gtirb --asm demo.dbg.raw.S
python3 -m teapot.debug_lines demo.dbg.inst.gtirb demo.dbg.raw.S demo.dbg.inst.S
gcc -fuse-ld=lld -no-pie -nostartfiles -Wl,-T,$TEAPOT/scripts/X64EarlyRuntime.ld \
    -o demo.dbg.inst demo.dbg.inst.S -Lruntime -lcheckpoint -lasan
branch=$(./demo.dbg.inst input 2>&1 | grep KASPER_CACHE | cut -d, -f7)
addr2line -f -e demo.dbg.inst $branch
```

The last command prints the function and the line of the bounds check:

<!-- output: x64 -->
```
look
/tmp/demo/demo.c:7
```

Use the normal assembler output of the printer, not its debug listing, and do not strip the result.

## What is kept

- The surviving original instructions of the normal copy keep file, line, column and discriminator. Paths are resolved against the directory of their compilation unit, so files with the same name in different folders stay apart. If the build folder has moved, use the debugger's path substitution.
- The code that Teapot adds and the copy for the wrong paths have no line. `addr2line -f` still names the function there. Instructions that Teapot replaced or removed get no guessed line; the rewriter prints how many instructions kept theirs.
- Only lines are kept: no variables, types or inlined functions, and the unwind information is not repaired.
- A program that does not match the GTIRB file, has no debug information or no matching line is an error. The option takes one module; the component driver does not have it.

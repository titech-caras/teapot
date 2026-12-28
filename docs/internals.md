# How it fits together

This page is for people who change Teapot or want to know why it refuses a program.

## Two copies of the code

The rewritten program has the original code (the normal copy) and a second one in the section `.teapot_transient`, whose functions end in `__teapot__`. At a conditional branch the normal copy saves the state (a checkpoint) and jumps to the wrong side in the second copy. There, stores are logged, addresses and labels are checked, and after at most 250 instructions (`ROB_LEN` in `teapot/configs/runtime.py`) or at a fault the state is restored and the program goes on where it was.

An indirect jump or call on a wrong path only continues if its target carries a mark that Teapot placed there; otherwise the wrong path ends. Libraries that are not rewritten have no marks.

## The runtime contract

Rewriter and runtime share many offsets, sizes and addresses. When the runtime is configured, it writes them to `libcheckpoint.contract.json` (`libcheckpoint_nested_hashed.contract.json` for nested speculation) beside the archive, read from its own compiled headers, together with what this archive can do. The rewriter takes the address layout from the file, compares everything else with what it emits (`teapot/configs/runtime.py`, `teapot/configs/slots.py`) and names each field that differs.

Every rewritten module carries a record that only links with an archive of the same contract. The runtime checks it again at the start, from its `.preinit_array` entry: before all `.init_array` constructors, but after IFUNC resolvers and the `.preinit_array` entries of objects that were linked before it. Details: [the runtime contract](https://github.com/titech-caras/teapot-libcheckpoint/blob/multiarch/docs/contract.md).

## Live registers

Teapot needs free registers for its own code and must know which ones the program still uses. DDisasm supplies this for every instruction (`liveRegisterNames`, `liveRegisterSets`), including the condition flags: the six arithmetic flags of x86-64 one by one, NZCV on AArch64 as one. Teapot has no such analysis of its own, so it refuses a GTIRB file without the tables or with flags that follow another rule than `callee-entry`: disassemble the program again with the DDisasm version of the image.

- Known calls are followed through the control flow graph, including tail calls and returns across functions. Calls to other libraries follow the ABI. Unresolved indirect jumps and weak functions, which the linker may replace, keep all registers live.
- No flag is live into a return, and a call destroys them, except for a direct call of a function in the module that reads them at its entry.
- An instruction without an entry counts as "all live", and so do instructions that Teapot inserts or replaces. An invalid entry is dropped with a warning. Each rewriting round keeps the entries of the instructions that it does not change.
- `tools/mask_audit.py` shows the coverage before a rewrite.

## What a checkpoint saves on x86-64

Each checkpoint saves what is live at its place: no vector registers, XMM0–7, or the full extended state with `XSAVEOPT` (`XSAVE` or `FXSAVE` on older CPUs). Each checkpoint records its own restore code, so nested checkpoints can differ. MXCSR is always kept. The direction flag is saved where the control flow graph says that it may be set.

## Labels

Every byte of memory and every general register has a label of eight bits; the bits are explained in the [README](../README.md#reading-a-report). Label 1 goes to the program's arguments, to mapped files and to what `read`, `fread`, `fgets`, `fgetc`, `getc` and `getchar` return, whatever the file is. Input that arrives in another way, for example through `recv`, `pread` or `getline`, has no label. The code that propagates labels is generated with LLVM (`llvmlite`).

- On wrong paths, label updates are collected and applied before something reads them, or at the end of the block. Changes of labels in memory are logged like stores and undone.
- A call to a function outside the program follows the lists of LLVM's DataFlowSanitizer in `teapot/dfsan/`: our own `teapot_abilist.txt` first, then LLVM's `done_abilist.txt`, unchanged. If the runtime has a wrapper for the function (`runtime_exports.json`), the call goes there. Otherwise the result of a function that the lists call "functional" gets the labels of its integer arguments (`functional_prototypes.txt`, written by `tools/dfsan_prototypes.py`), and every other result gets none. The rewriter prints the functions that are on no list.
- On AArch64, pairs of general registers (LDP, STP and their variants) have one label for each register. Address updates of scalar loads and stores keep the label of the address, not of the data.
- x86-64 string instructions with `REP` update labels for every element, in both directions and with overlap. On a wrong path each element counts as one instruction. `REPNE` with `MOVS`, `STOS` or `LODS` ends the wrong path.

## Out-of-bounds checks

A check covers all 8-byte units (16 bytes with MTE) that an access touches, also when it is not aligned. The marks come from ASan's allocator, from Teapot at saved return addresses and stack canaries, and at the runtime's own data.

Marks at return addresses are set after the return address was stored and removed before it is read again. On AArch64 and RISC-V this needs exactly one full save with matching reloads that Teapot can follow through the function; otherwise the function goes without, and a warning gives the reason. On x64, GCC moves rare code of a function into a part of its own, `name.cold`. If the unwind information shows that such a part starts in the middle of the frame, or if there is none, it gets no mark.

An exception, `longjmp` or `siglongjmp` leaves functions without removing their marks. ASan then clears the marks of the whole stack, as in programs that it instruments itself. Functions that are still active then stay without marks until they return.

## Names that the program must not use

Teapot's code refers to the runtime by symbol names, so the program must not define them: `scratchpad`, `checkpoint_cnt` and the others in `teapot/configs/runtime.py`, the wrappers in `teapot/configs/blacklist.py`, and all names that

- contain `__teapot__`,
- start with `.L__teapot_`, `__teapot_bti_`, `__teapot_linked_`, `__teapot_component_` or `__libcheckpoint_contract_`,
- end in `__teapot_wrapper__` or `__dift_wrapper__`,
- are `teapot_aarch64_bti_pac_rewrite_marker`.

Teapot checks this first and names each symbol; rename it in the program. The only imports allowed under such names are the hooks that `-fsanitize-coverage` calls.

Inserted code also names symbols of the program. If several places share a name, such as the `.LC0` of each source file, a local symbol gets an alias. Where no alias is possible (external, global, weak, versioned, thread-local or IFUNC symbols, and access through GOT, PLT or TLS), the rewrite stops.

## Pointers and numbers in data

A number in a data section can be a pointer or just a number, and in a rewritten program pointers have to change. Relocations settle the question, so keep them if you have them: position-independent programs do, others with `-Wl,--emit-relocs`. They are not required. Without them DDisasm decides by the code that uses the data and refuses words that stay ambiguous. Its option `--allow-ambiguous-data-pointers` guesses instead and warns; a wrong guess changes a number of the program.

On RISC-V, addresses relative to `gp` are replaced by normal ones before the code is copied. The rewrite stops if DDisasm left such an address or a PC-relative pair unresolved.

## Jump tables on AArch64

Compilers store some switch tables as bytes or halfwords: the distance from a place in the code to the case, in instructions. The rewritten program is larger, and these distances would not fit any more. Teapot leaves the tables as they are and translates the value after it was loaded, through a read-only list for each jump that has the new place for every old value. The list holds the places that the original table names. Any other value goes to a stop: a wrong path ends there, and in the normal execution the program ends with `Teapot: jump-table value without a known target`, which means that the analysis missed a case. Tables with 32-bit entries stay and get new distances.

The rewrite stops if a jump goes to a computed address that is no such table, if the code uses an address inside a function in another way, or if the disassembler found entries that none of the known jumps reads.

## Limits of the analysis

- One thread. The runtime does not support programs that start threads.
- A program must not change the memory that Teapot owns. Calls of `mmap`, `mprotect`, `munmap` and `mremap` in rewritten code are checked and stopped if they would. System calls made directly, function pointers from `dlsym` and libraries that are not rewritten escape this check. The address-tagging mode of the CPU must not change after the start. Details: [the runtime's memory](https://github.com/titech-caras/teapot-libcheckpoint/blob/multiarch/docs/mappings.md).
- Only rewritten code is simulated and checked.
- Global arrays of a finished binary have no gap behind them, so most out-of-bounds reads of globals are missed. Arrays on the stack are only bounded by the return address and the stack canary.
- A load of several bytes takes the label of its first byte. If only a later byte is labelled, the label is lost.
- Floating-point and vector registers have no labels.
- With nested speculation, a store on a wrong path can hit the table of the samples and disturb the selection.
- On RISC-V, unwinding through the few instructions in which Teapot has moved the stack pointer to save a register is not supported.
- On AArch64 without MTE, the marks stay if a signal handler leaves with `siglongjmp`, because the old ASan used there (`libasan.so.5`) does not clear them. A later library call that writes over the same part of the stack can then end the program with ASan's `unknown-crash`.

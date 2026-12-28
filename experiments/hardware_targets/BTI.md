# Jump targets checked by the CPU (AArch64 BTI and PAC)

On a wrong path, an indirect jump, call or return may only continue at a place that Teapot has marked; otherwise the path ends. By default the inserted code loads and compares the two words of the mark. With `--target-identification aarch64-bti-pac` the CPU's branch target identification (BTI) checks the targets of jumps and calls, and return addresses are signed (PAC).

The mode is experimental and off by default. The reports do not change. It has been developed with an emulator, where it is slightly slower than the software check. It exists only for AArch64: Linux has no switch by which an x86-64 program could turn on the corresponding check (IBT) for its own pages, and RISC-V is not implemented.

## How to use it

Rewriter, runtime and linker script have to match. This continues the example with memory tags of [docs/architectures.md](../../docs/architectures.md#aarch64-with-memory-tags); the mode also works with ASan instead of memory tags. The emulator has to be the image's `qemu-aarch64-mte` in both cases; Ubuntu's `qemu-aarch64` (8.2) does not carry out the BTI check, and the program refuses to start.

<!-- run: mte -->
```shell
cd /tmp/mte
cmake -S $TEAPOT/libcheckpoint -B runtime-bti -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
    -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc -DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++ \
    -DCMAKE_ASM_COMPILER=aarch64-linux-gnu-gcc -DTEAPOT_AARCH64_TAG_STORAGE=mte -DTEAPOT_EXPERIMENTAL_AARCH64_BTI=ON
cmake --build runtime-bti --target checkpoint -j4
python3 -m teapot.cmdline --target-identification=aarch64-bti-pac --aarch64-tag-storage=mte \
    --runtime-contract runtime-bti/libcheckpoint.contract.json demo.gtirb demo.bti.gtirb
gtirb-pprinter --ir demo.bti.gtirb --asm demo.bti.S
aarch64-linux-gnu-gcc -B/usr/lib/llvm-18/bin -fuse-ld=lld -march=armv8.5-a+memtag -no-pie -nostartfiles \
    -Wl,--emit-relocs -Wl,-T,$TEAPOT/scripts/X64EarlyRuntime.ld -Wl,-T,$TEAPOT/libcheckpoint/cmake/AArch64Bti.ld \
    -o demo.bti demo.bti.S -Lruntime-bti -lcheckpoint
python3 -m teapot.arch.aarch64.transfer_audit --strip-relocs demo.bti > audit.json
qemu-aarch64-mte -cpu max -R 0x40000000000 -s 33554432 -L /opt/aarch64-mte-sysroot \
    -E GLIBC_TUNABLES=glibc.mem.tagging=1 ./demo.bti input
```

The runtime reports that both checks are active and prints their counters at the end: how many wrong paths they ended (`rollbacks`), and how many jumps to unmarked places they let pass in the normal execution (`normal resumes`).

<!-- output: mte -->
```
[teapot-bti] active: 18 validated markers in normal and copied text, 131072 guarded bytes; range/return checks retained
[teapot-bti-pac] active: FPAC present; signed return addresses enforced
[teapot], Gadget Type, Gadget Address, Mem Access Address, Tag, Instruction Counter, Checkpoint Addresses
[teapot], 41 KASPER_MDS, 0x234e28, 0xf00015557f8a4e0, 0x1, 0, 0x2213f0,
[teapot], 42 KASPER_CACHE, 0x234fdc, 0x266b20, 0x3, 0, 0x2213f0,
[teapot-bti-pac] exit: fpac rollbacks=0
[teapot-bti] exit: malformed rollbacks=0 normal resumes=3
read 2 bytes
```

With the [component driver](../reusable_libraries/README.md), add the same option there. Every part must be rewritten with it. Use the generated `layout.ld` instead of both linker scripts, and link all object files of the output folder, `bti-startup.o` included.

The mode does not work together with `--adaptive-fault-precheck`, `--disable-indirect-transform`, `--disable-indirect-check` or `--disable-checkpoints`.

## What the rewriter changes

- The first word of a mark is `bti jc`, the second stays the same.
- For `br` and `blr` on a wrong path, the inserted code only tests that the target is aligned and lies between the start of the normal copy and the end of the copy for wrong paths; the CPU checks the landing. Any other target ends the wrong path. Returns are still compared with the complete mark, because BTI does not check them.
- `paciasp`, `autiasp` and their `b` variants of the original program become `pacia x30, sp` and so on, which do the same but are no landing places. Its `bti` instructions become `nop`. `brk` and `hlt` move to the section `.teapot_bti_native`.
- Functions that save the return address in a way that Teapot can follow, and leaf functions, sign it at the entry and check it before every return. The rewriter prints how many functions it signed and why it skipped others.

## What the runtime does

Both copies of the code lie together in the output section `.teapot_bti_normal`, aligned to 64 KiB. Only these pages are protected with `PROT_BTI`; libraries, runtime and data are not, and the program gets no BTI property note.

Before the constructors run, the runtime checks the CPU, the linker script and every word of this section, then switches the protection on and tests it in a child process. If something is missing, the program ends with status 78 and a line `[teapot-bti] refusing activation: REASON` or `[teapot-bti-pac] refusing activation: REASON`; it never runs with half of the checks. On such a machine, use a program that was rewritten without the option.

A jump to an unmarked place raises `SIGILL`. On a wrong path the runtime rolls back. In the normal execution it lets the program go on at the target, so programs without BTI of their own still work. A return address with a wrong signature also ends a wrong path; in the normal execution the program gets the signal. The runtime handles `SIGTRAP`, too, because `brk` as a jump target has priority over the BTI check.

## Limits

- The program must not change its code or the protection of its code pages after the start.
- Programs with `retaa`, `retab`, `blraa` and their variants (compiled for ARMv8.3 or newer with return address signing) are refused, in every mode.
- The original program may use BTI and PAC itself (`-mbranch-protection=standard`), but the component driver refuses files with a BTI property note.
- Handlers of the program for `brk` or `hlt` see an address in `.teapot_bti_native`, not the original one. Asynchronous unwinding in the middle of these moved instructions is not supported.

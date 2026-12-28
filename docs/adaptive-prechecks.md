# Adaptive prechecks

A load that faults on a wrong path ends this path through a signal, which is slow. With `--adaptive-fault-precheck` the runtime counts these faults, and at the second one it puts a short check in front of the load (on x86-64 also in front of stores). The check recognizes low addresses, as they come from null pointers, and on x86-64 and RISC-V also addresses that are too high to be valid, if CPU and kernel confirm the limit. Results and reports stay the same. How it works: [faults on wrong paths](https://github.com/titech-caras/teapot-libcheckpoint/blob/multiarch/docs/fault-adaptation.md).

The runtime needs two options. On x86-64:

<!-- run: x64 -->
```shell
cd /tmp/demo
cmake -S $TEAPOT/libcheckpoint -B runtime-adaptive \
    -DTEAPOT_ENABLE_FAULT_TRAINING=ON -DTEAPOT_ENABLE_FAULT_PUBLISHING=ON
cmake --build runtime-adaptive --target checkpoint -j4
python3 -m teapot.cmdline --adaptive-fault-precheck \
    --runtime-contract runtime-adaptive/libcheckpoint.contract.json demo.gtirb demo.adaptive.gtirb
gtirb-pprinter --ir demo.adaptive.gtirb --asm demo.adaptive.S
gcc -fuse-ld=lld -no-pie -nostartfiles -Wl,-z,separate-code -Wl,-T,$TEAPOT/scripts/X64EarlyRuntime.ld \
    -o demo.adaptive demo.adaptive.S -Lruntime-adaptive -lcheckpoint -lasan
./demo.adaptive input
```

On AArch64, add `-Wl,-T,$TEAPOT/scripts/AArch64AdaptiveFault.ld` to the link command; without it the symbol `.__transient_end__teapot__` is missing. On RISC-V, one step comes between printing and assembling, and the assembler and the linker need more options:

```shell
gtirb-pprinter --ir demo.inst.gtirb --asm demo.raw.S
python3 -m teapot.fault_risc_assembly demo.inst.gtirb demo.raw.S demo.inst.S
riscv64-linux-gnu-gcc -Wa,--no-pad-sections -c demo.inst.S -o demo.inst.o
# link demo.inst.o as usual, with -Wl,--no-relax -Wl,-z,separate-code
```

## Limits

- A load that faults ends the wrong path: `--adaptive-fault-precheck` switches fault-continue off and does not work with `--fault-continue`.
- For whole programs only: not with `--debug-source`, `--target-identification=aarch64-bti-pac`, an `lp64-pure` runtime or the component driver.
- One thread, because the runtime changes code while the program runs.
- Mappings at low addresses and changes of the address-tagging mode after the start are not supported.
- The program refuses to start if the linked tables do not fit, for example when a linker or assembler option is missing.
- `TEAPOT_FAULT_ADAPTATION=0` in the environment switches the checks off without a new rewrite.

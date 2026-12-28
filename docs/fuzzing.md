# Fuzzing

Teapot's version of honggfuzz (submodule `honggfuzz`) collects the reports of a rewritten program and keeps one input for each gadget. The runtime must be built for it: with `TEAPOT_ENABLE_COVERAGE=ON` the wrong paths count as coverage, too, and the rewriter reads this from the contract file. A program built for fuzzing does not link without the fuzzer, and the other way round.

This continues the example of the [README](../README.md), in the container:

<!-- run: x64 -->
```shell
cd /tmp/demo
cp -r $TEAPOT/honggfuzz honggfuzz && make -C honggfuzz -j4 honggfuzz libhfuzz/libhfuzz.a libhfcommon/libhfcommon.a
cmake -S $TEAPOT/libcheckpoint -B runtime-fuzz -DTEAPOT_ENABLE_COVERAGE=ON
cmake --build runtime-fuzz --target checkpoint -j4
python3 -m teapot.cmdline --runtime-contract runtime-fuzz/libcheckpoint.contract.json demo.gtirb demo.fuzz.gtirb
gtirb-pprinter --ir demo.fuzz.gtirb --asm demo.fuzz.S
gcc -fuse-ld=lld -no-pie -nostartfiles -Wl,-T,$TEAPOT/scripts/X64EarlyRuntime.ld \
    -o demo.fuzz demo.fuzz.S -Lruntime-fuzz -lcheckpoint -lasan \
    -Wl,-u,LIBHFUZZ_module_instrument -Wl,-u,LIBHFUZZ_module_memorycmp \
    honggfuzz/libhfuzz/libhfuzz.a honggfuzz/libhfcommon/libhfcommon.a -ldl -pthread -lrt -lm
mkdir -p seeds && printf 'aaaa' > seeds/a
honggfuzz/honggfuzz -i seeds -W found -n 1 --run_time 15 -v -- ./demo.fuzz ___FILE___
ls found
```

`found` then holds one file for each gadget. The name gives the type and the address from the report: `GADGET.TYPE.ADDRESS.TIME.fuzz`.

- The two `-u` options pull honggfuzz's comparison hooks out of its archive.
- With GNU ld, name `libhfuzz.a` and then `libhfcommon.a` after `-lcheckpoint`.
- `--linux_no_ptrace` runs without `ptrace`, for containers that forbid it. `--cov_report_timer SECONDS` prints the coverage at intervals.
- `make` in the submodule needs `libunwind` and `binutils-dev`; for cross builds, `BUILD_LINUX_NO_UNWIND=true` and `BUILD_LINUX_NO_BFD=true` leave them out.
- A different fuzzer can read the reports, too: the program writes lines `TPGADGET 2 TYPE ADDRESS LABEL` to the file descriptor whose number is in `HF_TEAPOT_REPORT_FD`. The address is hexadecimal, the label decimal.

## Nested speculation

By default, further branches on a wrong path go the way that their condition says. With nested speculation they can be mispredicted as well, up to six deep. Doing this at every branch and depth would be far too slow, so the runtime samples: often while a branch outcome is new, more rarely the more often it was seen, at positions that a hash of the input selects. The same input always gives the same samples.

It needs its own runtime. The rewriter sees in the contract file which one it is, and the library has another name:

<!-- run: x64 -->
```shell
cd /tmp/demo
cmake -S $TEAPOT/libcheckpoint -B runtime-nested -DTEAPOT_BUILD_NESTED_RUNTIME=ON
cmake --build runtime-nested --target checkpoint_nested_hashed -j4
python3 -m teapot.cmdline --runtime-contract runtime-nested/libcheckpoint_nested_hashed.contract.json \
    demo.gtirb demo.nested.gtirb
gtirb-pprinter --ir demo.nested.gtirb --asm demo.nested.S
gcc -fuse-ld=lld -no-pie -nostartfiles -Wl,-T,$TEAPOT/scripts/X64EarlyRuntime.ld \
    -o demo.nested demo.nested.S -Lruntime-nested -lcheckpoint_nested_hashed -lasan
./demo.nested input
```

The hash covers the bytes of the file named by the first argument of the program. For input from `stdin` or a pipe, or to repeat a run, set `TEAPOT_NESTED_SEED` to a hexadecimal number of up to 64 bits.

`--nested-density J` (0 to 3, default 0) takes 2^J samples each time the visits of a branch outcome double. More samples find more and take longer. All modules of a program need the same value.

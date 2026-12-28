# The image

`docker build -t teapot-eval .` in the root of the repository builds an x86-64 image (Ubuntu 24.04) with everything that Teapot needs except Teapot itself:

| Part | Where |
|---|---|
| DDisasm, gtirb-pprinter, Capstone 6, built from the commits that the [Dockerfile](../Dockerfile) names | `/opt/teapot-frontend` |
| Python with the packages of `requirements.txt` | `/opt/venv` |
| GCC, Clang, lld, and GCC for AArch64 and RISC-V | `/usr` |
| ASan libraries for AArch64 and RISC-V that work in the emulator | `/usr/aarch64-linux-gnu/lib`, `/usr/riscv64-linux-gnu/lib` |
| the command `teapot`, which runs the mounted checkout | `/usr/local/bin` |
| QEMU for AArch64 and RISC-V programs | `qemu-aarch64`, `qemu-riscv64` |
| QEMU and a C library with support for AArch64 memory tags | `qemu-aarch64-mte`, `/opt/aarch64-mte-sysroot` |

Mount your checkout at `/workspace/teapot`; it is on `PYTHONPATH`. The runtime library is built from the checkout, see the main [README](../README.md). The programs are on `PATH`, and `ASAN_OPTIONS` is set.

The build takes about half an hour. `--build-arg BUILD_JOBS=N` sets the compile jobs of each stage (default 8); stages run at the same time, so plan memory for more than one, about 15 GB with the default.

## Patches

Three dependencies get a small patch from `dependency-patches/`. A patch that does not apply stops the build.

| Patch | Why |
|---|---|
| `gtirb.patch` | The C++ reader accepts GTIRB files above 2 GiB. |
| `libehp.patch` | An unwind instruction of AArch64 without operands is kept instead of refused. |
| `lief.patch` | LIEF's own fix for its issue #1228, which 0.16.6 does not have yet. |

## Building from local sources

Each source is a stage with a name, which a local folder can replace:

```shell
docker build -t teapot-eval \
  --build-context ddisasm-src=/path/to/ddisasm \
  --build-context pprinter-src=/path/to/gtirb-pprinter .
```

The names are `capstone-src`, `gtirb-src`, `libehp-src`, `souffle-src`, `lief-src`, `pprinter-src` and `ddisasm-src`. The folder must hold the sources themselves, for GTIRB, libehp and LIEF without our patch.

Every commit is named once: those of the programs in the Dockerfile, the one of gtirb-rewriting in `requirements.txt`. To try a changed gtirb-rewriting, mount it at `/workspace/gtirb-rewriting`; it comes before the installed one.

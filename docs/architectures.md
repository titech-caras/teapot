# AArch64 and RISC-V

The steps are those of the [README](../README.md), with other compilers and options. All commands run in the container, as root, with `demo.c` from there; `TEAPOT` is `/workspace/teapot`. The image contains the cross compilers and QEMU.

| | Runtime option | Linker script | Extra link options | ASan | Emulator reservation |
|---|---|---|---|---|---|
| x86-64 | | `X64EarlyRuntime.ld` | `-lasan` | the distribution's | |
| AArch64, memory tags | `-DTEAPOT_AARCH64_TAG_STORAGE=mte` | `X64EarlyRuntime.ld` | `-Wl,--emit-relocs` | not used | `-R 0x40000000000` |
| AArch64, hardware | `-DTEAPOT_DIFT_LAYOUT=aarch64-vma48` | `X64EarlyRuntime.ld` | `-Wl,--emit-relocs -lasan` | the distribution's | |
| AArch64, emulator | | `X64EarlyRuntime.ld` | `-Wl,--emit-relocs`, ASan of GCC 9 | Ubuntu 20.04 | `-R 0x40000000000` |
| RISC-V, hardware (Sv39) or emulator | `-DTEAPOT_ENABLE_RISCV_FLOAT_STATE=ON -DTEAPOT_DIFT_LAYOUT=riscv64-sv39` | `RISCV64EarlyRuntime.ld` | `-Wl,--no-relax -lasan` | Ubuntu's `riscv64` package | `-R 0x4000000000` |

The ASan libraries of Ubuntu's cross compiler packages (`libasan8-arm64-cross`, `libasan8-riscv64-cross`) crash at the start of every program, also without Teapot. That is why the emulator recipes below take another one.

`X64EarlyRuntime.ld` serves x86-64 and AArch64. The cross compilers find `lld` only with `-B/usr/lib/llvm-18/bin`.

## AArch64 with memory tags

Teapot can keep its out-of-bounds marks in the memory tags of the CPU (MTE) and compare them in software; tag faults stay off. This needs no ASan. The image has an emulator and a C library with tag support; `glibc.mem.tagging=1` tells `malloc` to tag the heap, without it out-of-bounds reads of the heap are not seen.

<!-- run: mte -->
```shell
TEAPOT=/workspace/teapot
mkdir -p /tmp/mte && cd /tmp/mte && cp /tmp/demo/demo.c .
aarch64-linux-gnu-gcc -O2 -o demo demo.c
cmake -S $TEAPOT/libcheckpoint -B runtime -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
    -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc -DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++ \
    -DCMAKE_ASM_COMPILER=aarch64-linux-gnu-gcc -DTEAPOT_AARCH64_TAG_STORAGE=mte
cmake --build runtime --target checkpoint -j4
ddisasm --ir demo.gtirb demo
python3 -m teapot.cmdline --aarch64-tag-storage=mte --runtime-contract runtime/libcheckpoint.contract.json \
    demo.gtirb demo.inst.gtirb
gtirb-pprinter --ir demo.inst.gtirb --asm demo.inst.S
aarch64-linux-gnu-gcc -B/usr/lib/llvm-18/bin -fuse-ld=lld -march=armv8.5-a+memtag -no-pie -nostartfiles \
    -Wl,--emit-relocs -Wl,-T,$TEAPOT/scripts/X64EarlyRuntime.ld -o demo.inst demo.inst.S -Lruntime -lcheckpoint
python3 -m teapot.arch.aarch64.transfer_audit --strip-relocs demo.inst > audit.json
printf '\x01\x40' > input
qemu-aarch64-mte -cpu max -R 0x40000000000 -s 33554432 -L /opt/aarch64-mte-sysroot \
    -E GLIBC_TUNABLES=glibc.mem.tagging=1 ./demo.inst input
```

`transfer_audit` checks the jumps of the linked program and then removes the relocations that it needed; run it for every AArch64 program before the first start. The tags are random: a read that lands in another allocation is missed if both have the same tag, in about 1 of 15 cases. Return addresses are not marked in this mode, because a tag covers 16 bytes. The heap addresses in reports carry the tag in their upper bits.

## AArch64 without memory tags

On hardware with 48-bit addresses, which is the usual kernel setting, build the runtime with `-DTEAPOT_DIFT_LAYOUT=aarch64-vma48` and link with the distribution's `-lasan`. The program can be built in the image and copied to the machine.

The emulator cannot leave free the addresses that this layout needs. It works with the 42-bit layout, which is the default, and the ASan library of GCC 9, which Ubuntu 20.04 still has:

<!-- run: arm -->
```shell
TEAPOT=/workspace/teapot
mkdir -p /tmp/arm && cd /tmp/arm && cp /tmp/demo/demo.c .
dpkg --add-architecture arm64
sed -i 's/^Types: deb$/&\nArchitectures: amd64/' /etc/apt/sources.list.d/ubuntu.sources
cat > /etc/apt/sources.list.d/arm64.sources <<'END'
Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports
Suites: focal focal-updates
Components: main universe
Architectures: arm64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
END
apt-get update && apt-get download libasan5:arm64 libgcc-9-dev:arm64
for package in *.deb; do dpkg -x $package asan; done
ASAN=$PWD/asan/usr/lib
aarch64-linux-gnu-gcc -O2 -o demo demo.c
cmake -S $TEAPOT/libcheckpoint -B runtime -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64 \
    -DCMAKE_C_COMPILER=aarch64-linux-gnu-gcc -DCMAKE_CXX_COMPILER=aarch64-linux-gnu-g++ \
    -DCMAKE_ASM_COMPILER=aarch64-linux-gnu-gcc
cmake --build runtime --target checkpoint -j4
ddisasm --ir demo.gtirb demo
python3 -m teapot.cmdline --runtime-contract runtime/libcheckpoint.contract.json demo.gtirb demo.inst.gtirb
gtirb-pprinter --ir demo.inst.gtirb --asm demo.inst.S
aarch64-linux-gnu-gcc -B/usr/lib/llvm-18/bin -fuse-ld=lld -no-pie -nostartfiles \
    -Wl,--emit-relocs -Wl,-T,$TEAPOT/scripts/X64EarlyRuntime.ld -o demo.inst demo.inst.S \
    $ASAN/gcc/aarch64-linux-gnu/9/libasan_preinit.o -Lruntime -lcheckpoint $ASAN/aarch64-linux-gnu/libasan.so.5
python3 -m teapot.arch.aarch64.transfer_audit --strip-relocs demo.inst > audit.json
printf '\x01\x40' > input
qemu-aarch64 -R 0x40000000000 -s 33554432 -L /usr/aarch64-linux-gnu \
    -E LD_LIBRARY_PATH=$ASAN/aarch64-linux-gnu ./demo.inst input
```

## RISC-V

`TEAPOT_ENABLE_RISCV_FLOAT_STATE=ON` lets a rollback restore the floating-point registers; the rewriter refuses a runtime without it. Link everything with `-Wl,--no-relax`.

<!-- run: rv -->
```shell
TEAPOT=/workspace/teapot
mkdir -p /tmp/riscv && cd /tmp/riscv && cp /tmp/demo/demo.c .
dpkg --add-architecture riscv64
sed -i 's/^Types: deb$/&\nArchitectures: amd64/' /etc/apt/sources.list.d/ubuntu.sources
cat > /etc/apt/sources.list.d/riscv64.sources <<'END'
Types: deb
URIs: http://ports.ubuntu.com/ubuntu-ports
Suites: noble noble-updates
Components: main
Architectures: riscv64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
END
apt-get update && apt-get download libasan8:riscv64 && dpkg -x libasan8_*_riscv64.deb asan
riscv64-linux-gnu-gcc -O2 -o demo demo.c
cmake -S $TEAPOT/libcheckpoint -B runtime -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=riscv64 \
    -DCMAKE_C_COMPILER=riscv64-linux-gnu-gcc -DCMAKE_CXX_COMPILER=riscv64-linux-gnu-g++ \
    -DCMAKE_ASM_COMPILER=riscv64-linux-gnu-gcc \
    -DTEAPOT_ENABLE_RISCV_FLOAT_STATE=ON -DTEAPOT_DIFT_LAYOUT=riscv64-sv39
cmake --build runtime --target checkpoint -j4
ddisasm --ir demo.gtirb demo
python3 -m teapot.cmdline --runtime-contract runtime/libcheckpoint.contract.json demo.gtirb demo.inst.gtirb
gtirb-pprinter --ir demo.inst.gtirb --asm demo.inst.S
riscv64-linux-gnu-gcc -no-pie -nostartfiles -Wl,--no-relax -Wl,-T,$TEAPOT/scripts/RISCV64EarlyRuntime.ld \
    -o demo.inst demo.inst.S -Lruntime -lcheckpoint -lasan
printf '\x01\x40' > input
qemu-riscv64 -R 0x4000000000 -s 33554432 -L /usr/riscv64-linux-gnu \
    -E LD_LIBRARY_PATH=$PWD/asan/usr/lib/riscv64-linux-gnu ./demo.inst input
```

### RISC-V without floating point

`--riscv-profile lp64-pure` is for programs built for the integer calling convention LP64 on a CPU without floating-point registers. Everything has to match: a compiler and an ASan library for LP64, and a runtime with `-DTEAPOT_RISCV_PROFILE=lp64-pure -DTEAPOT_ENABLE_RISCV_FLOAT_STATE=OFF`. Link with `-Wl,--no-relax -Wl,-z,separate-code`, then check the program and the libraries that you built:

```shell
python3 -m teapot.riscv_pure_link --objdump riscv64-linux-gnu-objdump demo.inst libasan.so.8
```

The check disassembles the files and looks for floating-point and vector instructions. An illegal instruction on a wrong path ends such a program instead of being rolled back. In QEMU, switch the extensions off as well: `-cpu rv64,f=false,d=false,zfa=false,zfh=false,zfhmin=false,zicond=true`. The image has no compiler or ASan library for LP64.

## Address layouts

The labels of the input are stored in a part of the address space that the program does not use. The runtime option `TEAPOT_DIFT_LAYOUT` selects it; the rewriter takes it from the contract file.

| Layout | For |
|---|---|
| `x64-la48-asan-new` (default on x86-64) | the ASan library of GCC 13 or newer and of recent LLVM versions |
| `x64-la48` | older ASan libraries |
| `aarch64-vma42` (default on AArch64) | QEMU with `-R 0x40000000000` |
| `aarch64-vma48` | hardware with 48-bit addresses |
| `aarch64-vma39` | 39-bit addresses |
| `riscv64-sv39` | Sv39 hardware, QEMU with `-R 0x4000000000` |
| `riscv64-sv48` (default on RISC-V) | Sv48 |

`x64-la57` and `riscv64-sv57` exist for 57-bit addresses and are untested. A layout that does not fit stops the program at the start with `Map address … failed`.

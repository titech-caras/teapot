# syntax=docker/dockerfile:1.7

# Each source is a stage of its own with one fixed commit. --build-context can
# replace a stage by a local folder, see docker/README.md.
FROM scratch AS capstone-src
ADD --keep-git-dir=true https://github.com/capstone-engine/capstone.git#b2bf6327b5c7dc43829130b7ccdb02ef9a65a990 /

FROM scratch AS gtirb-src
ADD --keep-git-dir=true https://github.com/GrammaTech/gtirb.git#eb6a7af1bb9754de004147f292dc1c7728f62e56 /

# libehp's only submodule, ELFIO, points at a GitHub mirror that no longer
# exists, and a Git source always fetches submodules. The build does not use
# ELFIO (USE_ELFIO stays OFF), so take the commit's source archive instead.
FROM --platform=linux/amd64 ubuntu:24.04 AS libehp-archive
ADD https://github.com/GrammaTech/libehp/archive/5e41e26b88d415f3c7d3eb47f9f0d781cc519459.tar.gz /libehp.tar.gz
RUN mkdir /libehp && tar -xzf /libehp.tar.gz -C /libehp --strip-components=1

FROM scratch AS libehp-src
COPY --from=libehp-archive /libehp/ /

FROM scratch AS souffle-src
ADD --keep-git-dir=true https://github.com/souffle-lang/souffle.git#b60c8e9f3b9cc6b3e8b980a44fa53033328accee /

# Upstream 0.16.6. dependency-patches/lief.patch adds its iterator fix, which the
# evaluation stack already uses; GitHub no longer serves that fix's commit.
FROM scratch AS lief-src
ADD --keep-git-dir=true https://github.com/lief-project/LIEF.git#d52c66d6da4d67c69438989df83a5415236ae08b /

FROM scratch AS pprinter-src
ADD --keep-git-dir=true https://github.com/lin-toto/gtirb-pprinter.git#aebd06d988531d889d363cfaeb2752f5c57c47b6 /

FROM scratch AS ddisasm-src
ADD --keep-git-dir=true https://github.com/lin-toto/ddisasm.git#253cd6a25f60644662b473cdf227c440b43e5033 /

FROM --platform=linux/amd64 ubuntu:24.04 AS frontend-build-base
ENV DEBIAN_FRONTEND=noninteractive
# Compilation of the generated Datalog is memory hungry. Do not use nproc.
ARG BUILD_JOBS=8
ENV CMAKE_BUILD_PARALLEL_LEVEL=${BUILD_JOBS}
ENV CMAKE_PREFIX_PATH=/opt/teapot-frontend
ENV PATH=/opt/teapot-frontend/bin:${PATH}
ENV LD_LIBRARY_PATH=/opt/teapot-frontend/lib
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates git build-essential cmake ninja-build pkg-config \
    python3 bison flex mcpp libffi-dev zlib1g-dev \
    libprotobuf-dev protobuf-compiler \
    libboost-filesystem-dev libboost-program-options-dev libboost-system-dev \
    && rm -rf /var/lib/apt/lists/*

FROM frontend-build-base AS capstone-build
COPY --from=capstone-src / /src/capstone/
RUN cmake -S /src/capstone -B /build/capstone -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/teapot-frontend \
    -DCMAKE_INSTALL_LIBDIR=lib -DCAPSTONE_BUILD_SHARED_LIBS=ON \
    -DCAPSTONE_BUILD_STATIC_LIBS=ON -DCAPSTONE_BUILD_CSTOOL=ON \
    -DCAPSTONE_BUILD_CSTEST=OFF -DCAPSTONE_BUILD_LEGACY_TESTS=OFF \
    && cmake --build /build/capstone --target install

FROM frontend-build-base AS gtirb-build
COPY --from=gtirb-src / /src/gtirb/
COPY docker/dependency-patches/gtirb.patch /patches/gtirb.patch
# Never silently use unpatched or already-patched inputs.
RUN cd /src/gtirb && git apply /patches/gtirb.patch \
    && cmake -S /src/gtirb -B /build/gtirb -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/teapot-frontend \
    -DCMAKE_INSTALL_LIBDIR=lib -DGTIRB_ENABLE_TESTS=OFF \
    -DGTIRB_RUN_CLANG_TIDY=OFF -DGTIRB_PY_API=OFF \
    -DGTIRB_CL_API=OFF -DGTIRB_JAVA_API=OFF \
    && cmake --build /build/gtirb --target install

FROM frontend-build-base AS libehp-build
COPY --from=libehp-src / /src/libehp/
COPY docker/dependency-patches/libehp.patch /patches/libehp.patch
RUN cd /src/libehp && git apply /patches/libehp.patch \
    && cmake -S /src/libehp -B /build/libehp -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/teapot-frontend \
    -DCMAKE_INSTALL_LIBDIR=lib -DEHP_BUILD_SHARED_LIBS=OFF \
    && cmake --build /build/libehp --target install

FROM frontend-build-base AS souffle-build
COPY --from=souffle-src / /src/souffle/
RUN cmake -S /src/souffle -B /build/souffle -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/teapot-frontend \
    -DSOUFFLE_DOMAIN_64BIT=ON -DSOUFFLE_USE_CURSES=OFF \
    -DSOUFFLE_USE_SQLITE=OFF -DSOUFFLE_ENABLE_TESTING=OFF \
    -DBUILD_TESTING=OFF -DSOUFFLE_GIT=OFF -DSOUFFLE_VERSION=2.4 \
    -DPACKAGE_VERSION=2.4 \
    && cmake --build /build/souffle --target install

FROM frontend-build-base AS lief-build
COPY --from=lief-src / /src/lief/
COPY docker/dependency-patches/lief.patch /patches/lief.patch
RUN cd /src/lief && git apply /patches/lief.patch \
    && cmake -S /src/lief -B /build/lief -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/teapot-frontend \
    -DCMAKE_INSTALL_LIBDIR=lib -DBUILD_SHARED_LIBS=OFF \
    -DLIEF_PYTHON_API=OFF -DLIEF_TESTS=OFF -DLIEF_EXAMPLES=OFF \
    && cmake --build /build/lief --target install

FROM frontend-build-base AS pprinter-build
COPY --from=capstone-build /opt/teapot-frontend/ /opt/teapot-frontend/
COPY --from=gtirb-build /opt/teapot-frontend/ /opt/teapot-frontend/
COPY --from=pprinter-src / /src/pprinter/
RUN cmake -S /src/pprinter -B /build/pprinter -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/teapot-frontend \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_RPATH=/opt/teapot-frontend/lib \
    -DGTIRB_PPRINTER_BUILD_SHARED_LIBS=ON -DGTIRB_PPRINTER_STATIC_DRIVERS=OFF \
    -DGTIRB_PPRINTER_ENABLE_TESTS=OFF \
    -DCAPSTONE=/opt/teapot-frontend/lib/libcapstone.so \
    -DCSTOOL=/opt/teapot-frontend/bin/cstool \
    && cmake --build /build/pprinter --target gtirb-pprinter gtirb-layout \
    && cmake --install /build/pprinter

FROM frontend-build-base AS ddisasm-build
COPY --from=pprinter-build /opt/teapot-frontend/ /opt/teapot-frontend/
COPY --from=libehp-build /opt/teapot-frontend/ /opt/teapot-frontend/
COPY --from=souffle-build /opt/teapot-frontend/ /opt/teapot-frontend/
COPY --from=lief-build /opt/teapot-frontend/ /opt/teapot-frontend/
COPY --from=ddisasm-src / /src/ddisasm/
RUN cmake -S /src/ddisasm -B /build/ddisasm -G Ninja \
    -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX=/opt/teapot-frontend \
    -DCMAKE_INSTALL_LIBDIR=lib \
    -DCMAKE_INSTALL_RPATH=/opt/teapot-frontend/lib \
    -DCAPSTONE=/opt/teapot-frontend/lib/libcapstone.so \
    -DCSTOOL=/opt/teapot-frontend/bin/cstool \
    -DDDISASM_ENABLE_TESTS=OFF -DDDISASM_GENERATE_MANY=ON \
    -DDDISASM_X86_64=ON -DDDISASM_ARM_64=ON \
    -DDDISASM_RISCV_32=ON -DDDISASM_RISCV_64=ON \
    -DDDISASM_X86_32=OFF -DDDISASM_ARM_32=OFF -DDDISASM_MIPS_32=OFF \
    && cmake --build /build/ddisasm --target install \
    && ddisasm --version && gtirb-pprinter --version

FROM --platform=linux/arm64 ubuntu:24.04 AS aarch64-mte-sysroot

FROM scratch AS asan
ADD --checksum=sha256:ec567fa7633add1150d10adbfbbb4fd4f5f5fe2aef914c3e5ddf629af70bff48 https://launchpad.net/ubuntu/+archive/primary/+files/libasan8_14.2.0-4ubuntu2~24.04.2_arm64.deb /
ADD --checksum=sha256:72139dd6da25ac4a4a6bf3989f54d56b32303b2dc9378d03083edd9224cde636 https://launchpad.net/ubuntu/+archive/primary/+files/libasan8_14.2.0-4ubuntu2~24.04.2_riscv64.deb /
ADD --checksum=sha256:150a7bed3817474fc2ab94734c9fc34525fdb4b83ec6358b5f5c6f0084d276ff https://launchpad.net/ubuntu/+archive/primary/+files/libasan5_9.4.0-1ubuntu1~20.04.2_arm64.deb /

FROM --platform=linux/amd64 debian:trixie-slim AS qemu-user-mte

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && \
    apt-get -y install --no-install-recommends qemu-user-static && \
    rm -rf /var/lib/apt/lists/*

FROM --platform=linux/amd64 ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV ASAN_OPTIONS=detect_leaks=0:verify_asan_link_order=false
ENV PYTHONPATH=/workspace/gtirb-rewriting/src:/workspace/teapot
ENV AARCH64_MTE_SYSROOT=/opt/aarch64-mte-sysroot
ENV AARCH64_MTE_QEMU=/usr/local/bin/qemu-aarch64-mte
ENV PATH=/opt/venv/bin:/opt/teapot-frontend/bin:${PATH}
ENV LD_LIBRARY_PATH=/opt/teapot-frontend/lib

# Teapot itself is not in the image: mount the checkout at /workspace/teapot.
# A checkout of gtirb-rewriting at /workspace/gtirb-rewriting replaces the
# installed one.

RUN apt-get update && \
    apt-get -y install \
    ca-certificates \
    python3 python3-pip python3-venv \
    build-essential make cmake ninja-build pkg-config file \
    gcc g++ llvm clang lld git \
    binutils-dev libunwind-dev libblocksruntime-dev zlib1g-dev libffi-dev \
    libboost-filesystem-dev libboost-program-options-dev libboost-system-dev \
    libprotobuf-dev protobuf-compiler \
    gcc-aarch64-linux-gnu g++-aarch64-linux-gnu binutils-aarch64-linux-gnu \
    gcc-riscv64-linux-gnu g++-riscv64-linux-gnu binutils-riscv64-linux-gnu \
    qemu-user qemu-user-static \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ddisasm-build /opt/teapot-frontend/ /opt/teapot-frontend/
# Some tests call DDisasm by one name per architecture. One program serves all.
RUN for arch in x64 aarch64 riscv64; do ln -s ddisasm /opt/teapot-frontend/bin/ddisasm-$arch || exit 1; done
COPY --from=aarch64-mte-sysroot / /opt/aarch64-mte-sysroot/
COPY --from=qemu-user-mte /usr/bin/qemu-aarch64-static /usr/local/bin/qemu-aarch64-mte

# Ubuntu's ASan libraries for the cross compilers crash when they start: they are
# compiled without optimization, and there the assembler parts of the interceptors
# put a variable into the read-only code. Take the libraries that Ubuntu builds for
# the machines themselves. The one of GCC 9 is for Teapot's 42-bit layout on AArch64,
# which the emulator needs; the newer library wants 48-bit addresses.
COPY --from=asan / /tmp/asan/
RUN for package in /tmp/asan/*.deb; do dpkg -x "$package" /tmp/asan/root || exit 1; done \
    && cp /tmp/asan/root/usr/lib/aarch64-linux-gnu/libasan.so.[58].0.0 /usr/aarch64-linux-gnu/lib/ \
    && ln -s libasan.so.5.0.0 /usr/aarch64-linux-gnu/lib/libasan.so.5 \
    && cp /tmp/asan/root/usr/lib/riscv64-linux-gnu/libasan.so.8.0.0 /usr/riscv64-linux-gnu/lib/ \
    && rm -r /tmp/asan

COPY requirements.txt /tmp/teapot-requirements.txt
RUN python3 -m venv /opt/venv \
    && python3 -m pip install --no-cache-dir -r /tmp/teapot-requirements.txt

# The command that `pip install .` creates, for the mounted checkout.
RUN printf '#!/bin/sh\nexec python3 -m teapot.cmdline "$@"\n' > /usr/local/bin/teapot \
    && chmod +x /usr/local/bin/teapot

RUN mkdir /workspace
WORKDIR /workspace

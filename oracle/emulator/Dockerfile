# Stratum multi-arch emulator & cross-linker test image.
#
# DEVELOPMENT & VERIFICATION ONLY: bundles QEMU user-mode (19 ISA families including
# hexagon, or1k, microblaze, xtensa, nios2, cris) & system-mode (`qemu-system-rx`,
# `qemu-system-avr`, etc.), specialized open-source simulators (`simavr`, `simh` for VAX,
# `ucsim` (`s51`, `ucsim_i8048`, `ucsim_i8085`, `ucsim_m6800`, `ucsim_m6809`,
# `ucsim_mos6502`, `ucsim_m68hc08`), and `cc65` `sim65`), `gdb-multiarch`, and cross
# linkers so Stratum-assembled object files can be linked and executed end-to-end
# across architectures.
#
# Note: Ubuntu 24.04's `gdb-multiarch` is not built with `--enable-sim`; standalone GNU GDB
# `sim` binaries (`<target>-run` for Tier-2 embedded ISAs) can be layered onto a custom
# image and selected via `STRATUM_EMULATOR_IMAGE` or placed directly on the host `PATH`.
#
# Never linked into Stratum crates or shipped in Stratum releases.
# Do not publish or redistribute the built container image without satisfying the
# license obligations (including GPLv2/GPLv3 source-offer requirements and cc65's
# zlib notice) of QEMU, GNU Binutils, GNU GDB, simavr, uCsim, cc65, and the other
# bundled Ubuntu packages.
FROM ubuntu:24.04 AS base

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        file \
        gdb-multiarch \
        lld \
        llvm \
        qemu-user \
        qemu-system-misc \
        qemu-system-arm \
        qemu-system-mips \
        qemu-system-ppc \
        qemu-system-sparc \
        qemu-system-x86 \
        qemu-system-s390x \
        simavr \
        simh \
        binutils-multiarch \
        binutils-x86-64-linux-gnu \
        binutils-i686-linux-gnu \
        binutils-aarch64-linux-gnu \
        binutils-arm-linux-gnueabi \
        binutils-riscv64-linux-gnu \
        binutils-mips-linux-gnu \
        binutils-mips64-linux-gnuabi64 \
        binutils-powerpc-linux-gnu \
        binutils-powerpc64le-linux-gnu \
        binutils-sparc64-linux-gnu \
        binutils-s390x-linux-gnu \
        binutils-loongarch64-linux-gnu \
        binutils-alpha-linux-gnu \
        binutils-hppa-linux-gnu \
        binutils-m68k-linux-gnu \
        binutils-sh4-linux-gnu \
        binutils-avr \
        binutils-h8300-hms \
        binutils-msp430 \
        binutils-or1k-elf \
        binutils-xtensa-lx106 \
        python3 \
    && rm -rf /var/lib/apt/lists/*

FROM ubuntu:24.04 AS vintage-emus

ARG UCSIM_VERSION=0.9.12
ARG UCSIM_SHA256=e35ce4551af92cf2a4eb94c026ad21feaa33ae00da4cae364f60430bddb0a0f3
ARG CC65_VERSION=V2.19
ARG CC65_SHA256=157b8051aed7f534e5093471e734e7a95e509c577324099c3c81324ed9d0de77
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        wget \
        make \
        gcc \
        g++ \
        bison \
        flex \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/src
RUN wget -O ucsim-${UCSIM_VERSION}.tar.gz \
        https://github.com/danieldrotos/ucsim/archive/refs/tags/ucsim-${UCSIM_VERSION}.tar.gz \
    && echo "${UCSIM_SHA256}  ucsim-${UCSIM_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf ucsim-${UCSIM_VERSION}.tar.gz \
    && cd ucsim-ucsim-${UCSIM_VERSION} \
    && ./configure --prefix=/opt/vintage-emus \
    && make -j"$(nproc)" \
    && make install \
    && cd /opt/src \
    && rm -rf ucsim-ucsim-${UCSIM_VERSION} ucsim-${UCSIM_VERSION}.tar.gz

RUN wget -O cc65-${CC65_VERSION}.tar.gz \
        https://github.com/cc65/cc65/archive/refs/tags/${CC65_VERSION}.tar.gz \
    && echo "${CC65_SHA256}  cc65-${CC65_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf cc65-${CC65_VERSION}.tar.gz \
    && cd cc65-* \
    && make -j"$(nproc)" bin \
    && make -C src PREFIX=/opt/vintage-emus install \
    && cd /opt/src \
    && rm -rf cc65-*

FROM base

COPY --from=vintage-emus /opt/vintage-emus /usr/local

WORKDIR /work
CMD ["bash", "-c", "echo 'Stratum multi-arch emulator image ready'; ls /usr/bin/qemu-* /usr/bin/simavr /usr/bin/vax /usr/local/bin/s51 /usr/local/bin/ucsim_* /usr/local/bin/sim65 2>/dev/null"]

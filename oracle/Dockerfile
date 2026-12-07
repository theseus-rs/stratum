# Stratum GNU as & vintage assembler oracle image.
#
# OFFLINE FIXTURE GENERATION & CLEAN-ROOM BLACK-BOX VERIFICATION ONLY:
# this image builds upstream binutils 2.47 GAS plus pinned vintage assemblers
# (Macroassembler AS `asl`, `cc65` `ca65`, and `lwtools` `lwasm`) as black-box
# oracles so maintainers can verify and regenerate checked-in golden fixtures.
# It is intentionally not used by CI.
#
# Do not publish or redistribute this image without satisfying GPLv2/GPLv3
# corresponding-source obligations for GNU Binutils 2.47, Macroassembler AS,
# and lwtools (note `/opt/src` is stripped during build), the zlib notice
# requirement of cc65, and the GPL/LGPL license obligations of the bundled
# `debian:bookworm-slim` base-image packages. For Stratum releases, publish
# the generated fixtures and source inputs, not this helper image.
FROM debian:bookworm-slim AS binutils

ARG BINUTILS_VERSION=2.47
ARG BINUTILS_SHA256=154ab23b60070e8f27013c22977f1129425d67d1e8acd6e13010e617811e4cff
ARG ORACLE_FAMILIES=all
ARG TARGET_JOBS=4
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        wget \
        xz-utils \
        make \
        gcc \
        g++ \
        bison \
        flex \
        texinfo \
        python3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/src
RUN wget -O binutils-${BINUTILS_VERSION}.tar.xz \
        https://ftp.gnu.org/gnu/binutils/binutils-${BINUTILS_VERSION}.tar.xz \
    && echo "$BINUTILS_SHA256  binutils-${BINUTILS_VERSION}.tar.xz" | sha256sum -c - \
    && tar -xf binutils-${BINUTILS_VERSION}.tar.xz \
    && rm binutils-${BINUTILS_VERSION}.tar.xz

WORKDIR /opt/oracle
COPY targets.tsv build-toolchains.sh ./
RUN chmod +x ./build-toolchains.sh \
    && BINUTILS_SRC=/opt/src/binutils-${BINUTILS_VERSION} \
        JOBS="$(nproc)" \
        TARGET_JOBS="$TARGET_JOBS" \
        ORACLE_FAMILIES="$ORACLE_FAMILIES" \
        ./build-toolchains.sh \
    && rm -rf /opt/src /opt/oracle/build

FROM debian:bookworm-slim AS vintage

ARG ASL_VERSION=142-bld318
ARG ASL_SHA256=03fe06a69926d6b6bf629022c05202d92d15481d6a505d99153162c0b395573c
ARG CC65_VERSION=V2.19
ARG CC65_SHA256=157b8051aed7f534e5093471e734e7a95e509c577324099c3c81324ed9d0de77
ARG LWTOOLS_VERSION=4.25
ARG LWTOOLS_SHA256=9bb97e987d486d7abd85d04cb98a53f666f02785c108647b795c4a111c5eb09f
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        wget \
        make \
        gcc \
        g++ \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/src
RUN wget -O asl-current-${ASL_VERSION}.tar.gz \
        http://john.ccac.rwth-aachen.de:8000/ftp/as/source/c_version/asl-current-${ASL_VERSION}.tar.gz \
    && echo "${ASL_SHA256}  asl-current-${ASL_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf asl-current-${ASL_VERSION}.tar.gz \
    && cd asl-current \
    && cp Makefile.def-samples/Makefile.def-unknown-linux Makefile.def \
    && sed -i 's|^INSTROOT:=.*|INSTROOT:=/opt/oracle/vintage|' Makefile.def \
    && make -j"$(nproc)" binaries \
    && INSTROOT=/opt/oracle/vintage ./install.sh bin include/asl "" "" "" \
    && cd /opt/src \
    && rm -rf asl-current asl-current-${ASL_VERSION}.tar.gz

RUN wget -O cc65-${CC65_VERSION}.tar.gz \
        https://github.com/cc65/cc65/archive/refs/tags/${CC65_VERSION}.tar.gz \
    && echo "${CC65_SHA256}  cc65-${CC65_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf cc65-${CC65_VERSION}.tar.gz \
    && cd cc65-* \
    && make -j"$(nproc)" bin \
    && make -C src PREFIX=/opt/oracle/vintage install \
    && cd /opt/src \
    && rm -rf cc65-*

RUN wget -O lwtools-${LWTOOLS_VERSION}.tar.gz \
        http://www.lwtools.ca/releases/lwtools/lwtools-${LWTOOLS_VERSION}.tar.gz \
    && echo "${LWTOOLS_SHA256}  lwtools-${LWTOOLS_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf lwtools-${LWTOOLS_VERSION}.tar.gz \
    && cd lwtools-${LWTOOLS_VERSION} \
    && make -j"$(nproc)" PREFIX=/opt/oracle/vintage \
    && make PREFIX=/opt/oracle/vintage install \
    && cd /opt/src \
    && rm -rf lwtools-${LWTOOLS_VERSION} lwtools-${LWTOOLS_VERSION}.tar.gz

RUN { \
        printf 'asl\t%s\t%s\n' "${ASL_VERSION}" "$({ /opt/oracle/vintage/bin/asl -version 2>&1 || true; } | head -n 1)"; \
        printf 'ca65\t%s\t%s\n' "${CC65_VERSION}" "$(/opt/oracle/vintage/bin/ca65 --version 2>&1 | head -n 1)"; \
        printf 'lwasm\t%s\t%s\n' "${LWTOOLS_VERSION}" "$(/opt/oracle/vintage/bin/lwasm --version 2>&1 | head -n 1)"; \
    } > /opt/oracle/vintage/manifest.tsv

FROM binutils

COPY --from=vintage /opt/oracle/vintage /opt/oracle/vintage
COPY vintage-targets.tsv /opt/oracle/vintage-targets.tsv

ENV PATH="/opt/oracle/toolchains/bin:/opt/oracle/vintage/bin:${PATH}"
CMD ["bash", "-c", "echo 'GNU as & vintage oracle toolchains are on PATH under /opt/oracle/toolchains/bin and /opt/oracle/vintage/bin'; ls /opt/oracle/toolchains/bin /opt/oracle/vintage/bin"]

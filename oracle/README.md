# Black-Box Assembler Oracle

This directory builds development-only external assembler binaries used to validate
independently implemented Stratum codecs:

- **GNU Binutils `2.47`** (`<target>-as`) for the 73 active Binutils-supported families in
  `targets.tsv`
- **Vintage non-binutils assemblers** for the 7 vintage families in `vintage-targets.tsv`
  (`m6800`, `m6805`, `m6809`, `mos6502`, `mcs51`, `mcs48`, `i8085`):
  - **Macroassembler AS (`asl` + `p2bin`)** `142-bld318` (GPL-2.0-only OR GPL-3.0-only) — all 7
    vintage families (`6800`, `6805`, `6809`, `6502`, `8051`, `8048`, `8085`)
  - **`cc65` (`ca65`, `ld65`, `sim65`)** `V2.19` (Zlib license) — `mos6502`
  - **`lwtools` (`lwasm`, `lwlink`)** `4.25` (GPL-3.0-or-later) — `m6809`

Oracle programs and their source are not linked into, copied into, or consulted by production
backend generation. Only deliberate command inputs and observable outputs may cross the
clean-room boundary, and the image strips `/opt/src` and `/opt/oracle/build` during build so
only compiled executables remain.

`targets.tsv` mirrors every non-empty `binutils_target` in `targets/isa-support.toml` (all 73
active Binutils 2.47 targets; `nios2` was removed upstream prior to 2.47 and is maintained under
Stratum's `cleanroom-black-box` policy in `be/asm/nios2/AUDIT.md`, with `qemu-nios2` execution
validation). `vintage-targets.tsv` tracks the 7 non-binutils vintage families. Check lock-step
alignment of both inventories with:

```sh
oracle/check-targets.sh
```

Build every configured assembler (using `TARGET_JOBS` to parallelize cross builds):

```sh
docker build --build-arg TARGET_JOBS=8 -t stratum-gas-oracle:2.47 oracle
```

For focused work, build a space-separated subset of Binutils targets instead:

```sh
docker build \
  --build-arg 'ORACLE_FAMILIES=dlx m32r' \
  -t stratum-gas-oracle:dlx-m32r \
  oracle
```

Re-validate every active `fixtures/gas/*/insn/core.txt` instruction fixture against the
compiled GNU `as` 2.47 executables, and smoke-test the 7 vintage assemblers:

```sh
oracle/verify-fixtures.sh --strict
# Subset of oracle/targets.tsv families:
oracle/verify-fixtures.sh --strict x86 aarch64 arm riscv
# Vintage non-binutils targets in oracle/vintage-targets.tsv:
oracle/verify-fixtures.sh --vintage --strict
# Both GNU as and vintage targets:
oracle/verify-fixtures.sh --all --strict
```

The image places canonical `<target>-as` and `<family>-as` links in `/opt/oracle/toolchains/bin`
(with `/opt/oracle/toolchains/manifest.tsv`), and vintage tools (`asl`, `p2bin`, `ca65`, `ld65`,
`lwasm`, etc.) in `/opt/oracle/vintage/bin` (with `/opt/oracle/vintage/manifest.tsv`). Both
directories are added to `PATH`. The image is never a CI or release input. Because `/opt/src` is
removed during build, do not publish or redistribute this image without satisfying GPLv2/GPLv3
corresponding-source obligations for GNU Binutils 2.47, Macroassembler AS, and `lwtools`,
preserving the `cc65` zlib notice, and satisfying the GPL/LGPL obligations of the bundled
`debian:bookworm-slim` base-image packages.

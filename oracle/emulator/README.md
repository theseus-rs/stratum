# Multi-Arch Emulator Verification Image

This directory builds a development-only container bundling QEMU (`qemu-user` for 19 ISA families
including `hexagon`, `or1k`, `microblaze`, `xtensa`, `nios2`, and `cris`, plus `qemu-system-*`
including `qemu-system-rx`), specialized simulators (`simavr`, `simh` for `vax`), vintage
microcontroller/CPU simulators compiled from SHA-256-verified upstream source (`ucsim` `0.9.12`
providing `s51`, `ucsim_i8048`, `ucsim_i8085`, `ucsim_m6800`, `ucsim_m6809`, `ucsim_mos6502`,
`ucsim_m68hc08`, and `cc65` `V2.19` providing `sim65`), `gdb-multiarch`, and cross linkers
(`lld`, `binutils-*`) to execute Stratum-assembled programs end-to-end across architectures.

See [`docs/emulator-policy.md`](../../docs/emulator-policy.md) and
[`targets/isa-support.toml`](../../targets/isa-support.toml) for the per-family execution tier
policy, and [`../vintage-targets.tsv`](../vintage-targets.tsv) for the vintage target-to-simulator
mapping.

## Build the image

```sh
docker build -t stratum-emulator:latest oracle/emulator
```

## Run examples

Run a linked executable under QEMU user-mode (e.g., `qemu-x86_64`, `qemu-hexagon`, `qemu-or1k`,
`qemu-microblaze`, `qemu-xtensa`):

```sh
oracle/emulator/run-emu.sh qemu-x86_64 path/to/program
```

Run a bare-metal kernel ELF under QEMU system-mode (e.g., `qemu-system-rx`):

```sh
oracle/emulator/run-emu.sh --kernel qemu-system-rx path/to/kernel.elf -M gdbsim-r5f562n8 -nographic
```

Run a SIMH command script (e.g., `vax`):

```sh
oracle/emulator/run-emu.sh vax path/to/vax-script.ini
```

Run a vintage simulator (`ucsim` or `sim65`) on an Intel HEX / binary image (e.g., `s51`,
`ucsim_i8048`, `ucsim_i8085`, `ucsim_m6800`, `ucsim_m6809`, `sim65`):

```sh
oracle/emulator/run-emu.sh s51 path/to/program.ihx
```

## Optional GDB `sim` simulators

Ubuntu 24.04's `gdb-multiarch` package is not compiled with `--enable-sim`. For Tier-2 embedded
targets recorded with `emulator = "gdb-sim"` in `targets/isa-support.toml` (such as `h8300-elf-run`,
`v850-elf-run`, or `bfin-elf-run`), install standalone GNU GDB `sim` binaries either on the host
`PATH` or inside a custom Docker image selected via `STRATUM_EMULATOR_IMAGE`, and dispatch them via
`stratum_emu_external::GdbSimRunner`.

This image is strictly for black-box execution verification and is never linked into or
distributed with Stratum crates. Do not publish or redistribute the built container image without
satisfying all license obligations (including GPLv2/GPLv3 corresponding-source requirements and
`cc65`'s zlib notice) of QEMU, GNU Binutils, GNU GDB, `simavr`, `uCsim`, `cc65`, and the bundled
Ubuntu 24.04 packages.

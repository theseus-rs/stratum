# Stratum Emulator Policy

Stratum tracks **83 ISA families** in [`targets/isa-support.toml`](../targets/isa-support.toml),
but intentionally **does not** maintain clean-room native emulators for all 83 architectures.
Instead, every family is assigned an explicit execution verification tier (`emulator` and
`emulator_bin` in `targets/isa-support.toml`, mirrored in `stratum_emu_external::FAMILY_EMULATORS`
and enforced by `emu/external/tests/registry.rs`).

## Why not build native emulators for every ISA?

1. **Independent execution oracle**: Authoring both an encoder (`be/asm/<isa>`) and an executor
   (`emu/<isa>`) from the same specification reading risks circular validation where encoding
   misunderstandings cancel out. External runtimes (`qemu-user`, `qemu-system`, `wasmtime`,
   `simh`, GNU GDB `sim`) provide independent black-box execution oracles.
2. **Complexity and scope**: Complex modern, VLIW, and DSP ISAs (`x86_64`, `aarch64`, `arm`,
   `powerpc`, `systemz`, `ia64`, `kvx`, `hexagon`, `tic6x`, `spu`, `tilegx`, `metag`) would add
   tens of thousands of lines per target outside Stratum's core compiler pipeline.
3. **Workspace build, lint, and coverage budget**: Every `emu/*` crate is a workspace member
   gated by `#![deny(warnings)]`, strict Clippy pedantic rules, cross-platform builds, and
   workspace coverage checks.

## Execution Tiers

| Tier (`emulator`) | Count | Runner / Crate | Families |
| :--- | ---: | :--- | :--- |
| `native` | 16 | Clean-room `#![no_std]` `emu/<family>` (`stratum_emu_<family>`) | `avr`, `bpf`, `dlx`, `i8085`, `lm32`, `m6800`, `m6805`, `m6809`, `mcs48`, `mcs51`, `mos6502`, `moxie`, `msp430`, `pdp11`, `wdc65816`, `z80` |
| `qemu-user` | 19 | `DockerQemuRunner` via `oracle/emulator/run-emu.sh` | `x86`, `arm`, `aarch64`, `alpha`, `cris`, `hexagon`, `loongarch`, `m68k`, `microblaze`, `mips`, `nios2`, `or1k`, `parisc`, `powerpc`, `riscv`, `sparc`, `superh`, `systemz`, `xtensa` |
| `qemu-system` | 1 | `DockerQemuSystemRunner` via `oracle/emulator/run-emu.sh --kernel` | `rx` (`qemu-system-rx`) |
| `wasmtime` | 1 | `WasmtimeRunner` (`wasmtime`) | `wasm` |
| `simh` | 1 | `DockerSimhRunner` via `oracle/emulator/run-emu.sh` | `vax` (`vax`) |
| `gdb-sim` | 15 | `GdbSimRunner` (`<target>-run`, host `PATH` or custom Docker image) | `bfin`, `cr16`, `d10v`, `frv`, `ft32`, `h8300`, `iq2000`, `m32c`, `m32r`, `m68hc11`, `mcore`, `mn10300`, `pru`, `rl78`, `v850` |
| `none` | 30 | Encoding/disassembly + GNU `as` 2.47 golden oracle only | `arc`, `crx`, `csky`, `d30v`, `epiphany`, `fr30`, `ia64`, `ip2k`, `kvx`, `mep`, `metag`, `mmix`, `mn10200`, `mt`, `nds32`, `ns32k`, `pj`, `s12z`, `score`, `spu`, `tic30`, `tic4x`, `tic54x`, `tic6x`, `tilegx`, `tilepro`, `visium`, `xgate`, `xstormy16`, `z8k` |

`stratum_emu`, `stratum_emu_external`, and all 16 native clean-room emulators (7 Tier 1
official-specification ISAs recording bare hardware encoding facts only + 9 Tier 2 audited
two-team clean-room black-box ISAs: `dlx`, `i8085`, `m6800`, `m6805`, `m6809`, `mcs48`, `mcs51`,
`mos6502`, `pdp11`) are publishable.

## Freeze Policy for New Native `emu/*` Crates

New native clean-room emulator crates under `emu/*` are **frozen by default**. A new native
`emu/<family>` crate may be added **only** when all three criteria hold:

1. **No viable external black-box runner** exists (`qemu-user`, `qemu-system`, `wasmtime`, `simh`,
   or GNU GDB `sim`), or in-process CI execution without Docker is strictly required for a
   non-GAS family lacking a GNU `as` byte-identity oracle.
2. **Compact, well-specified ISA core** that fits cleanly in a small `#![no_std]` crate (roughly
   ~1,000–1,500 lines) with 100% workspace test coverage.
3. **Active consumer** in Stratum (an active MIR/LIR codegen backend or non-GAS assembler
   verification suite that requires execution testing).

When adding or changing a family's execution tier, update:
1. `emulator` and `emulator_bin` in [`targets/isa-support.toml`](../targets/isa-support.toml)
2. `FAMILY_EMULATORS` in [`emu/external/src/lib.rs`](../emu/external/src/lib.rs)
3. [`oracle/emulator/Dockerfile`](../oracle/emulator/Dockerfile) if a new containerized runner is
   introduced

`emu/external/tests/registry.rs` verifies in CI that `targets/isa-support.toml`,
`FAMILY_EMULATORS`, and the native crates under `emu/*` remain strictly synchronized.

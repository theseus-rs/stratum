# `stratum_emu_external`

External host and containerized emulator runners plus the per-family execution-tier policy
registry for Stratum (`wasmtime`, Docker QEMU user-mode and system-mode via
`oracle/emulator/run-emu.sh`, Docker SIMH, and GNU GDB `sim`).

See [docs/emulator-policy.md](https://github.com/theseus-rs/stratum/blob/main/docs/emulator-policy.md)
and [targets/isa-support.toml](https://github.com/theseus-rs/stratum/blob/main/targets/isa-support.toml)
for the tiered execution policy across all 83 ISA families.

## What it provides

- **`ExternalRunner`** *(requires `std`)*: common trait for host-process external runners
  (`is_available()`, `command_spec()`, and `run()`), implemented by:
  - `WasmtimeRunner` (`wasm`)
  - `DockerQemuRunner` (`qemu-user` for 19 families including `x86`, `arm`, `aarch64`, `riscv`,
    `hexagon`, `or1k`, `microblaze`, `xtensa`, `nios2`, and `cris`)
  - `DockerQemuSystemRunner` (`qemu-system-rx` via `run-emu.sh --kernel`)
  - `DockerSimhRunner` (`vax` via SIMH)
  - `GdbSimRunner` (host or Docker-hosted GNU GDB `sim` `<target>-run` binaries for embedded
    targets)
- **Family policy registry**: `EmulatorTier`, `FamilyEmulatorSpec`, `FAMILY_EMULATORS`,
  `emulator_spec_for_family()`, and *(with `std`)* `external_runner_for_family()`, kept
  synchronized with `targets/isa-support.toml` and `emu/*` by automated tests.
- **Command & execution helpers** *(requires `std`)*: `CommandSpec`, `ExternalRunResult`,
  `wasmtime_command_spec`, `docker_qemu_command_spec`, `docker_qemu_system_command_spec`,
  `docker_simh_command_spec`, `gdb_sim_command_spec`, `run_wasmtime`, `run_docker_qemu`,
  `run_docker_qemu_system`, `run_docker_simh`, `run_gdb_sim`, `wasmtime_available`,
  `gdb_sim_available`, and `docker_emulator_available`.

## Example

```rust
use stratum_emu_external::{EmulatorTier, emulator_spec_for_family};

let riscv = emulator_spec_for_family("riscv").unwrap();
assert_eq!(riscv.tier, EmulatorTier::QemuUser);
assert_eq!(riscv.runner_bin, "qemu-riscv64");

#[cfg(feature = "std")]
{
    use std::path::Path;
    use stratum_emu_external::external_runner_for_family;

    let runner = external_runner_for_family("wasm").unwrap();
    let spec = runner.command_spec(Path::new("prog.wasm"), &["--arg"]);
    assert_eq!(spec.program, "wasmtime");
    assert_eq!(spec.args, vec!["prog.wasm", "--arg"]);
}
```

## Features

- **`std`** *(enabled by default)*: enables `ExternalRunner`, all concrete runner types,
  `external_runner_for_family()`, `CommandSpec`, `ExternalRunResult`, and host process probing
  and execution helpers.
- Without `std` (`default-features = false`), the crate is `#![no_std]` and exposes the policy
  registry (`EmulatorTier`, `FamilyEmulatorSpec`, `FAMILY_EMULATORS`,
  `emulator_spec_for_family()`) and default configuration constants.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

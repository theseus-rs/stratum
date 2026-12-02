# `stratum_emu`

Common clean-room CPU/VM emulator interface and architecture-neutral memory primitives shared
across all `stratum_emu_*` crates.

See [docs/emulator-policy.md](https://github.com/theseus-rs/stratum/blob/main/docs/emulator-policy.md)
for the tiered execution policy and freeze criteria governing native `emu/*` crates versus
external runners in `stratum_emu_external`.

## What it provides

- **`Emulator` & `MemorySpace`**: object-safe trait with normalized byte-addressed `u64`
  addressing, `target()`, `pc()`/`set_pc()`, case-insensitive named register inspection
  (`register_names()`, `read_reg()`, `write_reg()`), `MemorySpace` (`Code` | `Data`)
  reads/writes, `step()`, `reset()`, default bounded `run()` returning
  `RunResult { reason, steps }`, and endianness-aware `read_u8..u64` / `write_u8..u64` helpers.
- **Structured errors & status types**: `Trap`, `EmuError`, `StepStatus`, `HaltReason`, and
  `RunResult` (all `no_std`, implementing `Display` and `core::error::Error`), plus range-check
  helpers (`checked_u8`, `checked_u16`, `checked_u32`, `checked_bits`).
- **Memory primitives**: `Ram64k` (64 KiB flat RAM for 16-bit-addressed CPUs), `LinearMemory`
  (bounds-checked configurable-endian linear memory for 32-bit cores), and slice bounds helpers
  (`checked_range`, `read_slice_checked`, `write_slice_checked`).
- **Target metadata**: re-exports `Architecture`, `Endianness`, `PtrWidth`, and `TargetSpec`
  from `stratum_oir`.

## Example

```rust
use stratum_emu::{Endianness, LinearMemory, MemorySpace, Ram64k};

let mut ram = Ram64k::new();
ram.write_le16(0x0100, 0x1234);
assert_eq!(ram.read_le16(0x0100), 0x1234);

let mut mem = LinearMemory::new(64, Endianness::Big);
mem.write_u32(0x10, 0xdead_beef).unwrap();
assert_eq!(mem.read_u32(0x10), Ok(0xdead_beef));

let mut buf = [0u8; 4];
mem.read_checked(MemorySpace::Data, 0x10, &mut buf).unwrap();
assert_eq!(buf, [0xde, 0xad, 0xbe, 0xef]);
```

## Features

`stratum_emu` is `#![no_std]` with `alloc` and depends only on `stratum_oir`. It defines no
optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_emu_mos6502`

Clean-room NMOS 6502 8-bit CPU emulator (`Mos6502`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 64 KiB unified
little-endian RAM (`Ram64k`), registers `A`, `X`, `Y`, `SP`, `PC`, status flags `P` (`NV-BDIZC`),
all standard addressing modes, and the documented NMOS 6502 instruction set with `BRK` (`0x00`)
halting execution cleanly.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_emu_wdc65816`

Clean-room WDC 65C816 8/16-bit CPU emulator (`Wdc65816`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 64 KiB unified
little-endian RAM (`Ram64k`), 16-bit accumulator `C` (`B:A`), index registers `X`/`Y`, stack pointer
`S`, direct page base `D`, `PC`, status register `P` (`NVMXDIZC`), and both 6502 emulation mode and
16-bit native mode.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

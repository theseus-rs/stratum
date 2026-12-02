# `stratum_emu_m6809`

Clean-room Motorola 6809 8/16-bit CPU emulator (`M6809`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 64 KiB unified
big-endian RAM (`Ram64k`), accumulators `A`/`B` (`D`), index registers `X`/`Y`, stack pointers
`U`/`S`, direct page register `DP`, `PC`, condition codes (`EFHINZVC`), and the Motorola 6809
instruction set including page-2 (`0x10`) prefixes, `MUL`, `TFR`, and stack operations.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

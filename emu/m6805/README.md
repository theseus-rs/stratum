# `stratum_emu_m6805`

Clean-room Motorola 6805 8-bit CPU emulator (`M6805`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 64 KiB unified
big-endian RAM (`Ram64k`), accumulator `A`, index register `X`, `SP`, `PC`, condition codes
(`HINZC`), and the core Motorola 6805 instruction set.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

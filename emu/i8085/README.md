# `stratum_emu_i8085`

Clean-room Intel 8085 8-bit CPU emulator (`I8085`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 64 KiB unified
RAM (`Ram64k`), registers `A`, `B`, `C`, `D`, `E`, `H`, `L`, `SP`, `PC`, status flags (`S`, `Z`,
`AC`, `P`, `C`), and the core Intel 8085 instruction set with `HLT` (`0x76`) halting execution
cleanly.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

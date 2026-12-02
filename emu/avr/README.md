# `stratum_emu_avr`

Clean-room AVR 8-bit RISC CPU emulator (`Avr`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 32 general-purpose
8-bit registers (`r0..r31`), `SREG` (`ITHSVNZC`), `SP`, 16-bit program flash (`MemorySpace::Code`,
2-byte-aligned byte addresses), 64 KiB SRAM (`MemorySpace::Data`), and the core AVR instruction set
with `BREAK` (`0x9598`) halting execution cleanly.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

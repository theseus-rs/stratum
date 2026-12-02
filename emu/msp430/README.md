# `stratum_emu_msp430`

Clean-room TI MSP430 16-bit CPU emulator (`Msp430`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 64 KiB unified
little-endian RAM (`Ram64k`), registers `R0` (`PC`), `R1` (`SP`), `R2` (`SR`/`CG1`), `R3` (`CG2`),
and `R4..R15`, Format I/II/III word and byte instructions with constant generators, and clean halt
on `SR_CPUOFF` or jump-to-self (`JMP $-2`, `0x3FFF`).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

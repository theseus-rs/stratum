# `stratum_emu_moxie`

Clean-room Moxie 32-bit big-endian RISC CPU emulator (`Moxie`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 16 32-bit
registers (`r0` = `$fp`, `r1` = `$sp`, `r2..r15` = `$r0..$r13`), condition code register `CC`,
`PC`, big-endian `LinearMemory` shared across `MemorySpace::Code` and `MemorySpace::Data`, and the
Moxie instruction set.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_emu_lm32`

Clean-room LatticeMico32 (`LM32`) 32-bit big-endian RISC CPU emulator (`Lm32`) for Stratum.

Implements the `stratum_emu::Emulator` interface (`#![no_std]` with `alloc`) with 32 general-purpose
32-bit registers (`r0` hardwired to zero, `r28` = `sp`, `r29` = `ra`), big-endian `LinearMemory`
shared across `MemorySpace::Code` and `MemorySpace::Data`, and the LM32 integer, multiply/divide,
branch, call, and memory instruction set.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and implements `stratum_emu::Emulator`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

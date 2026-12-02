# `stratum_gas_xtensa`

Xtensa (32-bit core and 16-bit Code Density) instruction encoder for the Stratum GAS frontend.

This crate implements a standalone clean-room Xtensa operand parser and
instruction encoder maintained under Stratum's two-team clean-room black-box
specification policy (`cleanroom-black-box`; companion backend audit and notices
live in [be/asm/xtensa/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/xtensa/AUDIT.md) and [be/asm/xtensa/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/xtensa/THIRD_PARTY_NOTICES.md)).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas`
assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

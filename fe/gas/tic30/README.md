# `stratum_gas_tic30`

GNU `as`-compatible TI `TMS320C3x` (TIC30) instruction encoder for the Stratum GAS frontend.

This crate implements a standalone clean-room TI `TMS320C3x` (TIC30) operand parser and instruction encoder
maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; companion backend audit and notices live in [be/asm/tic30/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/tic30/AUDIT.md) and
[be/asm/tic30/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/tic30/THIRD_PARTY_NOTICES.md)). GNU `as` 2.47 is used strictly as an offline black-box
byte-identity validation oracle.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

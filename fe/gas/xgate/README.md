# `stratum_gas_xgate`

GNU `as`-compatible Freescale/NXP XGATE instruction encoder for the Stratum GAS frontend.

This crate implements a standalone clean-room Freescale/NXP XGATE operand parser and instruction encoder
maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; companion backend audit and notices live in [be/asm/xgate/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/xgate/AUDIT.md) and
[be/asm/xgate/THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/xgate/THIRD_PARTY_NOTICES.md)). GNU `as` 2.47 is used strictly as an offline black-box
byte-identity validation oracle.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_mcore`

Clean-room GAS-compatible instruction parser and encoder for the Motorola / Freescale M-CORE
16-bit RISC ISA, delegating machine-code encoding to `stratum_asm_mcore`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

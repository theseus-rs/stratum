# `stratum_gas_iq2000`

Clean-room GAS-compatible instruction parser and encoder for the Vitesse / Sitera IQ2000 32-bit
big-endian ISA, delegating machine-code encoding to `stratum_asm_iq2000`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

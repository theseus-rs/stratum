# `stratum_gas_epiphany`

Clean-room GAS-compatible instruction parser and encoder for the Adapteva Epiphany (eCore) 16/32-bit
little-endian RISC ISA, delegating machine-code encoding to `stratum_asm_epiphany`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

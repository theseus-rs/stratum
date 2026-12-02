# `stratum_gas_lm32`

Instruction adapter for the source-audited LM32/LatticeMico32 backend.

The adapter parses numeric core instruction syntax, including register aliases
(`ba`, `gp`), CSR names, `hi()`/`lo()` constants, and base-plus-offset memory
operands. The public manual marks opcode `0x33` reserved, so the oracle-only
`user` spelling is intentionally rejected. Symbolic relocation forms are
preserved by the general GAS pipeline and are not encoded here.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

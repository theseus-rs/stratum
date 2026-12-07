# `stratum_gas_d30v`

Clean-room Mitsubishi / Renesas D30V GNU Assembler syntax adapter for Stratum.

Parses standalone D30V short and long instructions (with `/al`, `/tx`, `/fx`, `/xt`, `/xf`, `/tt`,
`/tf` predicates and `.s`/`.l` width overrides) as well as dual-issue VLIW packets (`A || B`,
`A -> B`, `A <- B`), applying automatic parallel unit-slot placement and operand parsing before
delegating to `stratum_asm_d30v`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

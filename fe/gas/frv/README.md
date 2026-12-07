# `stratum_gas_frv`

Clean-room Fujitsu FR-V GAS instruction adapter for Stratum.

Parses FR-V assembly syntax (registers `gr0`–`gr63`/`sp`/`fp`, `fr0`–`fr63`, `cpr0`–`cpr63`,
`acc0`–`acc63`, `accg0`–`accg63`, `icc0`–`icc3`, `fcc0`–`fcc3`, `cc0`–`cc7`, named and numeric
SPRs, `@(base, index)` and `@(base, disp)` memory operands, optional `#` immediates, `#hi(...)`/
`#lo(...)` modifiers, and `.p` VLIW packing suffixes) and delegates instruction encoding to
`stratum_asm_frv`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

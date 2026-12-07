# `stratum_gas_alpha`

Clean-room DEC Alpha GAS-syntax instruction adapter for Stratum.

This crate parses Alpha operand syntax — including ABI register aliases, standard
pseudo-instructions (`mov`, `clr`, `nop`, `unop`, `fnop`, `fmov`, `fneg`, `fabs`, `fclr`,
`not`, `negq`, `negl`, `sextl`), memory displacements, branches, and jumps — and delegates
instruction encoding to the clean-room `stratum_asm_alpha` backend
([be/asm/alpha/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/alpha/AUDIT.md)).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_cr16`

Clean-room National Semiconductor `CompactRISC` CR16C GAS-syntax instruction adapter for Stratum.

This crate parses CR16C assembly syntax (`r0..r15`/`ra`/`sp`, register pairs `(rH,rL)`,
processor registers, `b`/`w`/`d` ALU/move/mul/mac/shift forms, branches, jumps,
`push`/`pop`/`popret`, `loadm`/`storm`, `load*`/`stor*` memory addressing modes, bit
operations `cbit*`/`sbit*`/`tbit*`, `cinv`, `excp`, `s<cc>`, and `lpr`/`spr`) and lowers every
instruction onto the clean-room `stratum_asm_cr16` backend
([be/asm/cr16/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/cr16/AUDIT.md)).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

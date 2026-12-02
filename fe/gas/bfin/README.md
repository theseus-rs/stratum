# `stratum_gas_bfin`

GAS-facing Analog Devices Blackfin 16-bit and 32-bit ISA encoder for Stratum.

This crate parses GNU `as` Blackfin algebraic and mnemonic instruction syntax
(`R0..R7`, `P0..P5`, `SP`, `FP`, `I0..I3`, `M0..M3`, `B0..B3`, `L0..L3`,
`A0`/`A1`, `CC`, `LC0`/`LC1`, `LT0`/`LT1`, `LB0`/`LB1`, `RETS`/`RETI`,
`NOP`/`RTS`/`RTI`/`JUMP`/`CALL`/ALU/shifts/load-store/immediate/conditional/
`LINK`/`UNLINK`/push-pop), delegates the reviewed core-16 system/control/cache
forms to `stratum_asm_bfin` ([be/asm/bfin AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/bfin/AUDIT.md)),
and encodes the remaining 16-bit and 32-bit ISA forms using bare hardware encoding facts from the
official Analog Devices *Blackfin Processor Programming Reference* (Rev. 2.2). Extended
ALU/MAC/memory/branch forms remain outside the 31-form `be/asm/bfin` core-16 subset; see
`THIRD_PARTY_NOTICES.md`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

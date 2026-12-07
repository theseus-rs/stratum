# `stratum_gas_avr`

GAS-facing AVR instruction adapter for Stratum.

This crate parses GNU `as` AVR operands and delegates instruction encoding to the existing
`stratum_asm_avr` backend. Like GNU GAS, the default object profile is AVR2. The adapter also
supports concrete AVR3 and AVR5 profiles; the latter backs the committed
`fixtures/gas/avr/insn/core.txt` corpus captured offline from `avr-as -mmcu=avr5`.

Each profile gates instructions before encoding so ELF output can carry the matching
`EF_AVR_MACH_*` selector. The neutral backend preserves a wider AVR-family union for analysis, but
union-only instructions cannot silently enter a concrete AVR2/AVR3/AVR5 object.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_sparc`

GAS-facing SPARC instruction adapter for Stratum.

This crate parses GNU `as` SPARC operand syntax and implements a standalone SPARC V8/V9
instruction encoder using bare hardware encoding facts from the official SPARC International
*SPARC Architecture Manual, Version 8* (`SAV080SI9308`) and *Version 9* (`SAV09R1459912`; see
`THIRD_PARTY_NOTICES.md` and
[be/asm/sparc AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/sparc/AUDIT.md)).
The committed fixture in `fixtures/gas/sparc/insn/core.txt` is captured offline from
`sparc64-linux-gnu-as` strictly as a black-box byte oracle and checked by the shared GAS golden
integration test.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

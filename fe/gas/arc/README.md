# `stratum_gas_arc`

Clean-room `ARCompact` / `ARCv2` HS38 GAS-syntax instruction encoder for Stratum.

This crate parses ARC instruction syntax (32-bit and 16-bit `_s` compact forms, core registers
`r0..r31` and ABI aliases `gp`/`fp`/`sp`/`ilink`/`blink`/`lp_count`, flag `.f` / delay `.d` /
condition-code suffixes, and `[base, off]` memory operands), delegates control-core forms to
the clean-room `stratum_asm_arc` backend
([be/asm/arc/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/arc/AUDIT.md)),
and encodes extended `ARCv2` instruction forms under Stratum's two-team clean-room black-box
policy (`cleanroom-black-box`) verified against `arc-elf-as` (`2.47`).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

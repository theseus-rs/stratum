# `stratum_gas_metag`

GNU `as`-compatible `MetaG` adapter for Stratum.

Parses `MetaG` assembly syntax — including core data/address ALU, condition suffixes, cross-unit
moves, branches, base-offset and indexed/update addressing modes, multi-register transfers,
cache/system instructions, Floating-Point Unit (`F*`) and DSP (`D*`) prefixed forms (both split and
combined mnemonics), and little-endian raw-data directives (`.byte`, `.short`/`.word`, `.long`,
`.quad`, and aliases) — and encodes machine instructions through `stratum_asm_metag`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_mmix`

GNU `as` instruction adapter for MMIX.

The adapter parses a subset of the checked-in MMIX GNU-syntax fixture and delegates byte emission
to `stratum_asm_mmix`. Golden bytes are generated with `mmix-unknown-elf-as --gnu-syntax --no-expand` strictly as an
offline black-box validation oracle; production replay is active under `SeededCore` in
`stratum_gas_golden`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

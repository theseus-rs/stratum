# `stratum_asm_msp430`

This crate implements the complete base 16-bit MSP430 CPU and MSP430X CPUX
machine instruction sets for Stratum. It includes all documented base and
extended double-operand, single-operand, jump, repeat, compact 20-bit address,
`CALLA`, multi-register, multi-bit shift, and emulated forms.

The codec preserves CPUX extension-word repetition and zero-carry selectors,
validates reserved fields and instruction-specific operand restrictions, and
round-trips reserved or device-specific words through `insn`/`.word`/`.inst`.
The production implementation is derived only from official Texas Instruments
family user guides. Exact guide revisions, URLs, hashes, scope, and exhaustive
round-trip evidence are recorded in [`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/msp430/AUDIT.md) and `METADATA`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

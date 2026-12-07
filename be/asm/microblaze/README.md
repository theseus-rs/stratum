# `stratum_asm_microblaze`

MicroBlaze machine-instruction support for Stratum.

The backend is an independently written structured codec for the 270 forms in
`docs/provenance/cleanroom/microblaze.toml`. That neutral record derives opcode,
operand-field, feature, and byte-order facts from the public AMD MicroBlaze
Processor Reference Guide (UG984), release 2026.1.

Each documented operand is inserted and extracted directly. Optional 32-bit and
64-bit instruction families are feature-gated, and complete 32-bit instruction
words follow the selected MicroBlaze target endianness.

All 270 recorded forms are machine-complete and round-trip. The data-stream
forms use the distinct modifier positions shown in the UG984 `getd` and `putd`
images, independent of the register selector. The `bsefi`/`bsifi` codec applies
the documented width and shift constraints, including the assembler-level
`bsifi` transformation `Imm_W = shift + width - 1`.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_bfin`

Blackfin machine-code backend for Stratum.

The complete declared structured scope is the system, interrupt, indirect-control-flow,
condition-code, and cache-control block at the start of Analog Devices' 16-bit opcode table:
Table C-22 sheets 1-3 in the *Blackfin Processor Programming Reference*, Revision 2.2. The checked
[neutral manifest](https://github.com/theseus-rs/stratum/blob/main/be/asm/bfin/spec/blackfin-rev2.2-core16.tsv) contains 31 assignments. Register and immediate
fields are parameterized rather than stored as example byte strings, and reserved `TESTSET`
selectors are rejected.

Every other halfword remains byte-lossless through `insn16` or `.short`. `insn32`, `.word`, and
`.long` explicitly preserve a 32-bit value; because 32-bit Blackfin opcode assignments and
instruction-group packetization are outside this declared subset, decoding an undeclared byte
stream advances one halfword at a time instead of guessing a 32-bit boundary.

This is intentionally not a claim to implement the rest of Table C-22, the 32-bit assignments in
Table C-23, DSP operations, parallel instruction groups, loops, debug instructions, source parser
syntax, relocations, relaxation, or object-container layout. See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/bfin/AUDIT.md) for the exact
scope and proof.

Implementation provenance is separated:

- Analog Devices' public manual supplies neutral masks, values, selector ranges, operand classes,
  and little-endian instruction facts. The manual remains under Analog Devices' copyright and
  terms and is not redistributed in this crate.
- The manifest expression, generator, Rust codec, adapter, and tests are first-party work licensed
  Apache-2.0 OR MIT.
- Compatibility output is validation only and is not an implementation source.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

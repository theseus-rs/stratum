# `stratum_asm_mmix`

MMIX assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction facts and operand rules are derived from Donald E.
  Knuth's official MMIX documentation and public-domain `MMIXware` 1.0 source.
- The Stratum implementation and checked-in neutral expression are first-party
  work licensed Apache-2.0 OR MIT.

The backend covers all 256 opcode bytes through the 148 genuine MMIXAL
operation names and the two documented `SET`/`LDA` aliases. Invalid reserved
operand patterns remain available through raw 32-bit words. Encoded instruction
bytes use MMIX's big-endian order. See [`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/mmix/AUDIT.md) for exact source
digests and the exhaustive selector/form proof.

Compatibility validation is not an implementation source. Its evidence, scope,
tool versions, and current status are maintained in the authoritative
[global backend provenance inventory](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/backends/families.json).

Source parsing, directives, pseudo-instruction expansion, relaxation,
relocation selection, and object-container layout are outside this backend's
machine-code scope.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

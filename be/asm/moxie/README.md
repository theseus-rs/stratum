# `stratum_asm_moxie`

Moxie assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction facts are derived from Anthony Green's publicly
  available *Moxie Architecture Reference*.
- The Stratum implementation and checked-in neutral expression are first-party
  work licensed Apache-2.0 OR MIT.

The backend covers all 68 named encodings in the public reference: 54 form-1,
four form-2, and ten form-3 entries. Every other first-word bit pattern is
preserved through a raw instruction. Big-endian Moxie is canonical, and an
explicitly selected little-endian Moxie target remains supported. See
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/moxie/AUDIT.md) for the pinned source digest and exhaustive coverage
proof.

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

# `stratum_asm_parisc`

PA-RISC 1.1 machine-code backend for Stratum.

The complete declared structured scope contains 14 assignments from Hewlett-Packard's public
PA-RISC 1.1 reference: the `nop` and `copy` aliases, `sync`, five default-condition integer logical
and arithmetic forms, three default-completer indexed loads, two control-register moves, and
`ldsid`. Every general/control register field is parameterized. Conditions, indexed-load
completers, and space selectors outside their documented defaults are deliberately not guessed.

The checked selectors recognize exactly 265,217 of the 4,294,967,296 possible fixed 32-bit words.
The other 4,294,702,079 words round-trip through one exact raw form. `nop` is the most-specific
canonical spelling of `or r0,r0,r0`; `copy` canonically covers `or r, r0, t`; remaining OR words
decode as `or`. The public form count is 15: 14 source assignments plus the raw form.

This does not claim the complete PA-RISC 1.1 or 2.0 ISA. Non-default conditions/completers, other
integer instructions, immediate forms, branches, memory forms, floating-point, multimedia,
privileged/system operations, and PA-RISC 2.0 additions are excluded and remain raw. Parsing,
pseudo-operation expansion beyond the two declared aliases, symbol resolution, relocation
selection, relaxation, and object-container layout are outside this codec. See
[AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/parisc/AUDIT.md) for the exact boundary and proof.

Implementation provenance is separated:

- The public HP manual supplies neutral instruction facts only. Its copyright and terms remain
  with Hewlett-Packard and it is not redistributed in this crate.
- The checked neutral TSV, verifier, Rust codec, adapter, documentation, and tests are Stratum
  first-party work licensed Apache-2.0 OR MIT.
- Compatibility output is validation only and is not an implementation source.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

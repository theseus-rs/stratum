# `stratum_asm_cris`

CRIS v32 machine-code backend for Stratum.

The complete declared structured scope is the two 16-bit tables in the public Axis *ETRAX FS
Designer's Reference*: all 13 quick-immediate selector families and all 23 variable-size register
selector families. Those families include the complete condition-code branch space, quick integer
operations, `break`, the byte/word extend operations, byte/word/dword register arithmetic and
shifts, ACR forms, and the `setf`/`clearf` flag encodings. `nop` is the manual's zero-mask `setf`
alias. Register, immediate, condition, size, and flag fields are parameterized rather than reduced
to sample bytes.

The 36 checked selector families classify 31,504 of the 65,536 possible CRIS v32 first halfwords.
Every other halfword round-trips exactly through the raw form, so the decoder never guesses an
undeclared instruction or its possible extension length. All encoded halfwords use CRIS's
little-endian byte order. The public form count is 37: 36 structured families plus one raw
halfword form.

This scope deliberately excludes the other fixed-size register instructions and all indirect,
autoincrement, immediate-extension, memory, prefix, jump, special/support-register, system,
multiword, and legacy CRIS v0-v10 assignments. Execution semantics, parsing, pseudo-operations,
symbol resolution, relocation selection, relaxation, and object-container layout are also outside
this codec. See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/cris/AUDIT.md) for the exact source boundary and proof.

Implementation provenance is separated:

- Axis's public vendor manual supplies neutral instruction facts only. It remains under Axis's
  copyright and terms and is not redistributed in this crate.
- The checked neutral TSV, verifier, Rust codec, adapter, documentation, and tests are Stratum
  first-party work licensed Apache-2.0 OR MIT.
- Compatibility output is validation only and is not an implementation source.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

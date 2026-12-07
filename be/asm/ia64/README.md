# `stratum_asm_ia64`

Intel IA-64 / Itanium raw-bundle backend for Stratum.

The complete declared machine-code scope is the architectural 128-bit bundle container. Every one
of the `2^128` possible sixteen-byte bundle values is accepted and preserved, including reserved or
implementation-specific template/slot values. A bundle can be constructed from zero operands
(all-zero), one nonnegative `u128`-range value representable by the IR integer, two `u64` halves,
or sixteen independent byte operands. Decoding always emits the complete sixteen-byte form.

The aliases `bundle`, `insn`, `.bundle`, and `.inst` all name this one raw form. This crate does not
claim structured decoding of the three 41-bit instruction slots, semantic template validation,
instruction grouping, or source-language assembly. See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/ia64/AUDIT.md) for exact proof and
exclusions.

Implementation provenance is separated:

- The 128-bit/5-bit/three-times-41-bit layout comes from Intel's public *Itanium Architecture
  Software Developer's Manual*, Volume 3, Revision 2.3. Copyright and terms remain with Intel; the
  manual is not redistributed in the crate.
- The raw-bundle bijection, Rust adapter, documentation, and tests are first-party Stratum work
  licensed Apache-2.0 OR MIT.
- Compatibility output is validation only and is not an implementation source.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

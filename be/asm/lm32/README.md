# `stratum_asm_lm32`

`LatticeMico32` assembly backend for Stratum.

Implementation provenance is deliberately separated:

- Neutral instruction facts are derived from the publicly available *Lattice Semiconductor `LatticeMico32` Processor Reference Manual*.
- The Stratum implementation and checked-in neutral expression are first-party
  work licensed Apache-2.0 OR MIT.

The backend covers the public manual's complete architected instruction set:
base integer, signed and unsigned divide/modulus, branch, load/store, CSR,
exception, configured barrel-shift, and assembler-alias forms. Encoded
instructions are big-endian 32-bit words. The official manual marks selectors
`0x2a` and `0x33` reserved, so those words are preserved only as raw data.
Canonical decoding returns real machine instructions rather than assembler
pseudo-instruction names. All public general-register aliases and named core,
debug, breakpoint, watchpoint, and JTAG CSRs are mapped; numeric CSR operands
remain available for reserved five-bit indices.

The opcode table assigns signed `div` and `mod` to the documented RR format, so
they use the same `rX, rY, rZ` operand-field model as the manual's described
`divu` and `modu` instructions. The table also names a general `raise` selector,
but the public instruction descriptions and index define only the fixed
`break` and `scall` functions. Those two encodings are recognized; every other
unnamed `raise` payload remains losslessly available through the raw form rather
than being exposed under invented syntax.

The exact official PDF, digests, audited sections, and completeness rationale
are recorded in [`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/lm32/AUDIT.md).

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

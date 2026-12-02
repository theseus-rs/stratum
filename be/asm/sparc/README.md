# `stratum_asm_sparc`

SPARC V8/V9 machine-code backend for Stratum.

The complete declared scope is the checked 166-signature V8/V9 union: six fixed/alias forms,
19 integer-branch spellings, 16 floating-point branches, 16 traps, 41 integer operations,
21 memory operations, 35 floating-point operations, 11 directly implemented formats or aliases,
and one raw 32-bit word form. The exact signatures, selectors, operand contracts, availability,
and source-table groups are recorded in the [neutral manifest](https://github.com/theseus-rs/stratum/blob/main/be/asm/sparc/spec/sparc-v8-v9-declared.tsv).

The codec parameterizes register, displacement, immediate, condition, op3, and opf fields. It
enforces V8/V9 availability, four-byte branch/call scaling, reserved fields, V9 privileged-state
selectors, paired memory registers, floating-point alignment, FSR operand shapes, and lower
floating-register bounds. Undeclared, reserved, implementation-dependent, and excluded words
round-trip losslessly through `insn`; `.word` and `.inst` are spelling aliases for the same raw
form.

This is not a claim to implement every V8 or V9 instruction. Predicted branches, annulled branch
spellings, alternate-space operations, coprocessor forms, conditional moves, register-conditional
branches, atomic compare-and-swap, prefetch, implementation-dependent operations, and other forms
absent from the manifest remain raw. See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/sparc/AUDIT.md) for the precise scope and proof.

Implementation provenance is separated:

- SPARC International's public V8 and V9 architecture manuals supply neutral machine facts. The
  manuals remain under their publisher's copyright and terms and are not redistributed here.
- The neutral manifest, verifier, Rust codec, adapter, and tests are first-party work licensed
  Apache-2.0 OR MIT.
- Compatibility output is validation only and is not an implementation source.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_dlx`

Clean-room DLX assembly backend for Stratum.

The backend encodes and decodes all 91 instruction forms recorded in the approved two-team
clean-room black-box DLX specification (`docs/provenance/cleanroom/dlx.toml`). Instruction
words are emitted in architectural big-endian order. Decoding produces typed GPR, FPR,
special-register, immediate, branch, and memory operands; encoding checks field widths,
register banks, even-register requirements for double-precision pairs, the IAR selector,
and the optional `fpu` target feature.

Maintained under Stratum's two-team clean-room black-box specification policy
(`cleanroom-black-box`; see
[`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/dlx/AUDIT.md) and
[`docs/provenance/cleanroom/dlx.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/dlx.toml)).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

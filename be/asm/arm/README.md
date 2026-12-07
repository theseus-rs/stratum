# `stratum_asm_arm`

Arm assembly target backend for Stratum.

This crate implements the full 2,220-form A32, T16, and T32 instruction inventory (`1,099` A32 + `83` T16 + `1,038` T32 architectural forms) derived directly from bare hardware encoding facts in the official Arm Architecture Reference Manual (`ARM DDI 0487`, Issue `M.d`), anchored by 125 A32 data-processing (`AND`–`MVN`), stack-pointer `ADD`/`SUB`, and architectural `NOP` baseline forms.

`INSTRUCTION_FORMS` and `INSTRUCTIONS.len()` are `2,223`: `2,220` A32/T16/T32 forms plus exact A32 raw-word (`insn`), T16 raw-halfword (`.hword`), and T32 raw-word (`.inst.w`) preservation forms. Unallocated words remain byte-lossless, and decoded rotated immediates retain their original 12-bit representation so clearing cached bytes still reproduces noncanonical valid encodings exactly. Both little- and big-endian instruction storage are supported.

Execution semantics, feature availability gates, aliases outside declared spellings, relocation selection, relaxation, and object layout belong to other layers.

See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/arm/AUDIT.md) for the scope summary and Tier 1 specification details.

Implementation provenance is separated:

- Bare bitfield encoding facts (opcodes, bit masks, and field positions/widths) are derived from the official **Arm Architecture Reference Manual for A-profile architecture** (`ARM DDI 0487`, Issue `M.d`, `2026-09-29`, `https://documentation-service.arm.com/static/6abbec2a6db85c5e6614a4a1?token=`, PDF SHA-256 `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`), a copyrighted vendor specification from Arm Limited.
- The Rust codec, descriptor tables (`src/tables.rs`), and tests are first-party Stratum work independently licensed under `Apache-2.0 OR MIT`.
- External assembler output is compatibility validation only and is not an implementation source.

See [THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/arm/THIRD_PARTY_NOTICES.md) for the specification attribution notice.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, `INSTRUCTIONS`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

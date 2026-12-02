# `stratum_asm_aarch64`

AArch64 assembly target backend for Stratum.

This crate implements the full A64 instruction inventory derived from bare hardware encoding
facts in the official Arm Architecture Reference Manual for A-profile architecture (`ARM DDI 0487`,
Issue `M.d`, `INSTRUCTION_FORMS = 4,994`: 4,993 disjoint structured A64 forms across all 4,301
Chapter C4 leaf decode entries plus 1 lossless raw 32-bit word preservation form), anchored by
11 hand-verified core baseline forms (`adr`, `movz` 32/64-bit, `b.<cond>`, `svc`, `nop`, `br`,
`blr`, `ret`, `b`, and `bl`).

The first-party descriptor table in `src/a64_table.rs` records neutral sequential IDs, exact
mask/value pairs, and variable bitfields. Encoders and decoders share those masks. The backend
validates register width, zero-register versus stack-pointer use, immediate range and alignment,
optional `RET` and `MOVZ` operands, and both little- and big-endian instruction storage. Every
unassigned 32-bit word remains byte-lossless through `insn`, `.inst`, or `.word`.

See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/aarch64/AUDIT.md) for exact
completeness and provenance evidence.

Implementation provenance is separated:

- Bare A64 hardware encoding facts (opcodes, bit masks, bitfield positions/widths) come from the
  official Arm Architecture Reference Manual for A-profile architecture (`ARM DDI 0487`, Issue
  `M.d`, published `2026-09-29`, `DDI0487M_d_a-profile_architecture_reference_manual.pdf`, SHA-256
  `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`), a copyrighted vendor
  specification from Arm Limited.
- The Rust codec, descriptor tables, and tests are first-party Stratum work licensed
  `Apache-2.0 OR MIT`.
- Black-box assembler output is validation only and is not an implementation source.

The upstream copyright disclosure is reproduced in
[THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/aarch64/THIRD_PARTY_NOTICES.md).

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`,
`METADATA`, `INSTRUCTIONS`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

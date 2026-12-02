# `stratum_asm_m32c`

Complete clean-room M32C/80 instruction codec for Stratum.

The backend implements all 203 instruction-code forms in Chapter 4.2 of the
official Renesas *M32C/80 Series Software Manual*, Rev. 1.00, May 31, 2006,
REJ09B0319-0100. The reviewed PDF SHA-256 is
`f8c939dfba6ca6d6653e3bf713d6975fd570232840186b9f088fbe1b6f796427`.
Only neutral machine facts from that manual and first-party Stratum code are
production inputs.

The codec supports the documented byte, word, long, G/Q/S/Z, condition, and
direction variants; all general and bit addressing codes; signed and unsigned
address extensions; indirect-instruction prefixes; control and flag selectors;
PUSHM/POPM register lists; immediate maps; and every relative or absolute branch
width. Decode is deterministic and structurally re-encodes byte-for-byte.
`SBJNZ` and `ADJNZ` share the encoding specified by the manual, so decode uses
`ADJNZ` as the canonical spelling. Condition aliases similarly decode to one
stable primary name.

Concrete address widths that would otherwise canonicalize to a shorter form use
the target-specific wrappers `m32c.addr8`, `m32c.addr16`, and `m32c.addr24`.
`m32c.indirect` represents the manual's instruction-indirect prefix,
`m32c.bit` contains a bit index and bit-address operand, and
`m32c.register-list` contains PUSHM/POPM selections. Relative branch expressions
are target deltas from the instruction start; the codec applies each manual PC
bias when writing the field.

The neutral form inventory is reproducibly generated from
[`m32c.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/m32c.toml) by
[`generate_codec_data.py`](https://github.com/theseus-rs/stratum/blob/main/be/asm/m32c/generate_codec_data.py). The detailed source audit,
canonicalization decisions, and scope boundary are recorded in
[`cleanroom/GAPS.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/m32c/cleanroom/GAPS.md).

Source parsing, directives, pseudo-instruction expansion, relaxation,
relocation selection, and object-container layout remain outside this backend's
scope.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

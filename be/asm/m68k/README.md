# `stratum_asm_m68k`

M68k assembly target backend for Stratum.

This crate supplies the source-audited MC68000 backend consumed by
`stratum_asm_targets`. Neutral encoding facts come from Motorola's 1992
*M68000 Family Programmer's Reference Manual*, retrieved from NXP. The Rust
implementation is independent Stratum work licensed `Apache-2.0 OR MIT`.

The declared `m68000` mode covers every instruction in Appendix A, Table A-3:
fixed/system, move and multiple-register transfer, branch/condition, all base
effective-address forms, immediate, arithmetic/logical, bit, BCD, shift/rotate,
trap/link, and supervisor forms. This includes MOVEP, MOVEM, EXG, CMPM,
memory shifts/rotates, both register and predecrement forms of ABCD/SBCD and
ADDX/SUBX, logical immediates to CCR/SR, MOVE to CCR, MOVE from/to SR, and
MOVE USP.

Decoder legality follows the MC68000 columns in the instruction-specific
effective-address tables. Brief indexed addressing preserves the word/long
index selector, MOVEM preserves direction and predecrement mask ordering, and
reserved or later-family words are returned as raw `insn` operands. In
particular, MOVE from CCR and RTD are not MC68000 instructions even though
later M68000-family processors provide them.

The exact source, audited sections, exclusions, and exhaustive verification are
recorded in [`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/m68k/AUDIT.md). Compatibility-oracle output is validation
only and is not an implementation source.

Source parsing, directives, pseudo-instruction expansion, relaxation,
relocation selection, and object-container layout are outside this backend's
machine-code scope.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

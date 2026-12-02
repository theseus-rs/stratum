# `stratum_asm_wdc65816`

WDC 65C816 assembly target backend for Stratum.

The backend implements every entry in the W65C816S 256-byte opcode matrix. It
covers the datasheet's accumulator, immediate, direct, absolute, absolute-long,
indexed, indirect, stack-relative, signed PC-relative, block-move, and push-
address forms. `WDM`, although reserved for future use, remains a documented
two-byte instruction and is decoded as such.

Canonical decode uses typed registers and memory operands for direct forms and
target-specific wrappers where the encoded addressing width or indirection
must remain explicit. This prevents an absolute or absolute-long instruction
whose operand happens to be small from collapsing to a shorter direct form on
re-encode. Relative operands are resolved signed displacements.

Block-move operands use the public logical order `(source, destination)`. The
processor encoding is `opcode, destination-bank, source-bank`, as specified by
the datasheet; decode reverses the two machine bytes back to logical operand
order.

## Processor state

All opcodes function in both emulation and native modes. In emulation mode the
M and X status bits are fixed at one, so M/X-controlled immediates are always
one byte. Native mode makes those widths runtime state:

- target feature `m16` means M=0 and selects a two-byte immediate for
  accumulator-width instructions;
- target feature `x16` means X=0 and selects a two-byte immediate for index-
  width instructions.

Without a width feature, decode retains the historical one-byte default.
Encoding without a known mode remains backward-compatible and infers byte or
word width from the value; `imm16` can force a word. Emulation mode rejects a
word request, while `m16`/`x16` make even a small value encode and decode as a
word. Other emulation/native differences affect execution state, vectors, and
stack behavior rather than instruction bytes.

## Syntax and raw policy

Mnemonics are case-insensitive. The documented WDC aliases `BLT`, `BGE`,
`CMA`, `DEA`, `INA`, `TAD`, `TAS`, `TDA`, `TSA`, and `SWA` are accepted, as are
the documented long-forced `JMP`/`JSR` spellings. Decode always emits the WDC
canonical mnemonic (`BCC`, `BCS`, `DEC A`, `INC A`, `JML`, `JSL`, and so on).

Because all 256 first-byte values are documented, decode never invents a raw
instruction. The single `raw` metadata form is encoder-only: `insn`, `.byte`,
`.db`, `.inst`, and `db` accept one or more integer immediate/expression byte
values. Registers, memory operands, and target-specific operands are rejected.

## Provenance

Neutral ISA facts were audited against WDC's March 13, 2024
[W65C816S Datasheet](https://www.westerndesigncenter.com/wdc/documentation/w65c816s.pdf).
No WDC implementation, manual prose, binary, compatibility capture, fixture,
or external instruction implementation is included. The Rust codec and tests
are first-party Stratum work licensed Apache-2.0 OR MIT.

See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/wdc65816/AUDIT.md) for the exact source hash and sections, opcode-matrix
proof, lowering policy, boundary tests, and release assessment.

This crate does not claim textual parser parity, directives, macros, automatic
REP/SEP/PLP state-flow analysis, relocation selection, timing, or processor
execution emulation.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_z80`

Zilog Z80 assembly target backend for Stratum.

The codec implements the complete instruction inventory documented by Zilog
UM0080 revision 11-0816: 252 nonprefix root forms, 248 `CB` forms, 58 `ED`
forms, 39 non-bit forms for each of `IX` and `IY`, and 31 indexed-bit forms for
each index register. Together these are 698 documented encodings plus one raw
metadata form.

The `base`, `cb`, `ed`, `ix`, and `iy` feature names describe those reviewed
encoding groups; they do not gate instructions at runtime. The sole target mode
is `z80`.

## Canonical and raw policy

Every source-listed encoding decodes to typed operands. `ED 63` and `ED 6B` are
documented four-byte aliases for the shorter root encodings `22` and `2A` when
the register pair is HL. Decode identifies them as `ld`, preserves their exact
bytes in the encoding cache, and marks them noncanonical. Re-encoding after the
cache is removed selects the shorter canonical root form.

Source-unlisted `CB`, `ED`, `DD`, `FD`, `DD CB`, and `FD CB` slots decode as an
`insn` containing the exact bytes and the `raw` feature. A lone prefix or any
truncated documented form returns incomplete rather than inventing an
instruction. The raw encoder accepts nonempty integer immediate/expression
lists through case-insensitive `insn`, `.byte`, `.db`, `.inst`, and `db`; its
byte domain is `-128..=255`. Other operand kinds are rejected.

The codec does not assign documented semantics to `SLL`, IXH/IYH/IXL/IYL,
register-result indexed-bit encodings, repeated/ignored prefixes, or duplicate
ED encodings that UM0080 does not list.

## Operands, aliases, and ranges

Registers, memory, conditions, immediates, expressions, and I/O ports are
typed. Mnemonics, conditions, raw names, and register spellings are ASCII
case-insensitive. The alternate AF register accepts the source spelling `AF'`
(and Unicode `AF′`) plus the compatibility spellings `af_alt`, `afprime`, and
`af_prime`. No undocumented mnemonic aliases are claimed.

UM0080 Table 4 supplies the encoded domains:

- unsigned `n`: `0..=255`;
- unsigned `nn`: `0..=65535`;
- signed indexed displacement `d`: `-128..=127`;
- bit `b`: `0..=7`.

Relative operands in the codec are resolved signed displacements from the next
instruction, so their encoded domain is `-128..=127`. This corresponds to the
manual's source-level `e` target range of `-126..=129` measured from the jump
opcode address.

## Provenance

Neutral ISA facts were audited against Zilog's September 2016
[Z80 CPU User Manual UM0080](https://www.zilog.com/docs/z80/um0080.pdf),
revision 11-0816. No Zilog implementation or manual content, compatibility
fixture, captured assembler output, or external instruction implementation is
included. The Rust codec and tests are first-party Stratum work licensed
Apache-2.0 OR MIT.

See [AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/z80/AUDIT.md) for the exact source hash and sections, exhaustive
prefix-space proof, semantic corrections, and release assessment. Parser
syntax, directives, relocations, repeated-prefix execution behavior, timing,
flags, and CPU execution are outside this codec.

## Compatibility

This crate is `#![no_std]` (with `alloc` when needed) and exposes `Backend`, `backend()`, `METADATA`, and `INSTRUCTION_FORMS` implementing `stratum_asm::TargetBackend`.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

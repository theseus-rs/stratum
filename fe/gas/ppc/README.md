# `stratum_gas_ppc`

GNU Assembler (GAS) compatible PowerPC (`ppc32` and `ppc64`) operand parser and byte-identical
instruction encoder for the Stratum GAS frontend.

This crate covers 32-bit and 64-bit PowerPC integer, branch, condition-register, trap,
system-call, rotate/shift, and SPR/MSR instructions using bare hardware encoding facts from the
official OpenPOWER Foundation *Power ISA Version 3.1C* specification, together with ELF
relocation modifiers (`@l`, `@h`, `@ha`, `@higher`, `@highest`, `@plt`, `@toc`, `@toc@l`,
`@toc@ha`). The checked-in fixture corpus under `fixtures/gas/ppc/insn/` records byte output
generated offline with `powerpc-linux-gnu-as` (2.47) strictly as a black-box validation oracle.
See `THIRD_PARTY_NOTICES.md`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

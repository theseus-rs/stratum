# `stratum_gas_m68k`

GNU Assembler (GAS) compatible Motorola 68k operand parser and byte-identical instruction encoder
for the Stratum GAS frontend.

This crate mirrors the `fe/gas/x86` public shape: `encode`, `encode_with_relocs`, parsed `Operand` /
`Register` types, and ELF relocation requests. Bare hardware encoding facts cover M68000, M68020,
M68040, and M68881 FPU forms from the official NXP-hosted Motorola manuals (`M68000PM/AD`,
`MC68020UM`, `MC68040UM`, and `MC68881UM`): fixed control opcodes, `move` / `movea` / `moveq`,
`add` / `sub` / `and` / `or` / `cmp` / `eor`, quick and immediate ALU forms, shifts/rotates,
address-register indirect and absolute addressing, `lea`, `jsr`, FPU forms, and word-sized branch
relocations. `m68k-linux-gnu-as` (GNU Binutils 2.47) is used strictly as an offline black-box
validation oracle; see `THIRD_PARTY_NOTICES.md` and
[be/asm/m68k AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/m68k/AUDIT.md).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

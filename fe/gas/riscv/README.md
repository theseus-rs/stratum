# `stratum_gas_riscv`

GNU Assembler (GAS) compatible RISC-V operand parser and byte-identical instruction encoder for
the Stratum GAS frontend.

This crate covers RV32/RV64 GAS syntax across base integer (`I`), multiply/divide (`M`), atomics
(`A` with `.aq`/`.rl`/`.aqrl`), single/double/quad floating-point (`F`/`D`/`Q` with rounding modes),
compressed 16-bit (`C` + `Zcb`), bit-manipulation (`Zba`/`Zbb`/`Zbc`/`Zbs`), vector (`V`, including
`vsetvli`/`vsetivli`/`vsetvl` flags and `v0.t` masks), `Zicsr` (with architectural CSR names and
pseudos), `Zifencei`, `Zicond`, `Zihintpause`, privileged system instructions, relocation modifiers
(`%hi`, `%lo`, `%pcrel_hi`, `%pcrel_lo`, `%tprel_hi`, `%tprel_lo`, `%tprel_add`, `%got_pcrel_hi`),
and standard GAS pseudo-instructions.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.
The pipeline selects RV32 or RV64 forms and automatically shortens eligible instructions
under `.option rvc`. Symbolic branches are widened after layout when necessary, retaining
their ELF relocations. The standalone `encode_full` entry point accepts explicit compressed
instructions without shortening ordinary mnemonics.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_gas_fr30`

Clean-room Fujitsu FR30 GNU Assembler syntax adapter for Stratum.

Parses FR30 mnemonics (including `:d` delay-slot suffixes and `ldi8`/`ldi20`/`ldi32` aliases),
GPRs (`r0`–`r15`, `ac`, `fp`, `sp`), dedicated registers (`tbr`, `rp`, `ssp`, `usp`, `mdh`, `mdl`,
`ps`), coprocessor registers (`cr0`–`cr15`), optional-`#` immediates, `@reg`/`@(r13,rj)`/
`@(r14,disp)`/`@(r15,udisp6)`/`@r15+`/`@-r15`/`@r13+`/`@dir` memory operands, and `(rlist)` masks
with reversed bit order for `stm0`/`stm1`, delegating encoding to `stratum_asm_fr30`.

## Compatibility

This crate is `#![no_std]` (with `alloc`) and plugs into the `stratum_gas` assembler pipeline.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

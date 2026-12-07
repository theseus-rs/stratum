# `stratum_asm_mips`

First-party fixed32 MIPS32/MIPS64 instruction backend for Stratum.

## Declared scope

`stratum_asm_mips` covers all 343 fixed-width 32-bit MIPS32/MIPS32r2/MIPS64/MIPS64r2
instruction forms from the neutral clean-room specification
[`docs/provenance/cleanroom/mips.toml`](https://github.com/theseus-rs/stratum/blob/main/docs/provenance/cleanroom/mips.toml),
plus lossless raw 32-bit preservation (`insn`, `insn32`, `.word`, `.inst`):

- `INSTRUCTION_FORMS = 344` (279 pairwise-disjoint core forms + 64 canonical/shorthand aliases +
  1 raw `insn` form);
- Big-endian and little-endian encoding/decoding for `mips`, `mipsel`, `mips64`, and `mips64el`;
- Integer ALU, 64-bit `dadd*`/`dsub*`/`dsll*`/`dsrl*`/`dsra*`/`drotr*`, bitfield extract/insert
  (`ext`/`ins`/`dext*`/`dins*`), multiply/divide/MADD/MSUB, HI/LO moves, conditional moves
  (`movz`/`movn`/`movf`/`movt`), jumps (`j`/`jal`/`jr`/`jalr`), all branches
  (`beq*`/`bne*`/`bltz*`/`bgez*`/`bgtz*`/`blez*`/`b`/`bal`/`beqz`/`bnez`/`bc1*`), integer and
  floating-point loads & stores (`lb*`/`lh*`/`lw*`/`ld`/`ll*`/`sb`/`sh`/`sw`/`sd`/`sc*`/`lwl`/
  `lwr`/`swl`/`swr`/`ldl`/`ldr`/`sdl`/`sdr`/`lwc1`/`ldc1`/`swc1`/`sdc1`/`lwxc1`..`prefx`),
  `cache`/`pref`/`synci`, traps (`tge*`/`tlt*`/`teq*`/`tne*`),
  `syscall`/`break`/`sdbbp`/`sync`/`wait`/`eret`/`deret`/`tlb*`/`di`/`ei`, COP0 moves
  (`mfc0`/`dmfc0`/`mtc0`/`dmtc0`), `rdhwr`, and COP1 FPU arithmetic/conversions/comparisons.

## Verification

```text
cargo test -p stratum_asm_mips
cargo clippy -p stratum_asm_mips --all-targets --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc -p stratum_asm_mips --no-deps --document-private-items
```

See [`AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/mips/AUDIT.md) and
[`THIRD_PARTY_NOTICES.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/mips/THIRD_PARTY_NOTICES.md).

## Compatibility

This crate is `#![no_std]` (with `alloc`) and exposes `Backend`, `backend()`, `METADATA`,
`INSTRUCTIONS`, `INSTRUCTION_FORMS`, and `MANIFEST_SHA256`, implementing
`stratum_asm::TargetBackend`.

## License

Licensed under either of
[Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or
[MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

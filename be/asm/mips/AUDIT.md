# MIPS Backend Clean-Room Audit

Status: complete under Stratum Tier 2 two-team clean-room black-box provenance.

## Declared scope

`docs/provenance/cleanroom/mips.toml` (SHA-256
`95f093d5f5a589b8e4488c73609e921bac47faa12ac360de467a88bb35c9524b`) defines all 343 fixed
32-bit MIPS32/MIPS32r2/MIPS64/MIPS64r2 instruction forms (279 pairwise-disjoint core forms plus
64 canonical/shorthand aliases), plus 1 lossless raw 32-bit preservation form (`insn`):

- 279 pairwise-disjoint structured core instruction forms;
- 64 canonical/shorthand alias forms (`nop`, `ssnop`, `ehb`, `pause`, `b`, `bal`, `beqz`, `bnez`,
  1-op `jalr`/`jalr.hb`/`bc1*`, 0/1-op `syscall`/`break`/`sdbbp`/`sync`/`wait`/`di`/`ei`,
  2-op traps/COP0 moves/`c.<cond>.{s,d}`);
- 1 lossless raw 32-bit preservation form (`insn`, `insn32`, `.word`, `.inst`);
- `INSTRUCTION_FORMS = 344`.

## Two-team clean-room provenance

1. **Team A (Neutral Specification)**: Authored `docs/provenance/cleanroom/mips.toml` solely by
   probing compiled external black-box assemblers (`mips-linux-gnu-as` 2.47.20260726 and
   `llvm-mc` 20.1.6) without access to Stratum's prior MIPS backend, `fixtures/gas/`, vendor
   manuals, or third-party source code.
2. **Team B (Clean-Room Implementation)**: Authored the `#![no_std]` Rust encoder/decoder and
   static tables in `be/asm/mips/src/` solely from `docs/provenance/cleanroom/mips.toml` and
   Stratum's public IR/trait contracts (`ir/asm`), then round-trip verified all 343 structured
   forms and raw fallback across big- and little-endian MIPS32/MIPS64 targets against the
   compiled external black-box oracles.

## Rights

- Specification: neutral architectural encoding facts (`cleanroom-black-box`, zero third-party
  manual prose or copyrighted source tables).
- Implementation, tests, and documentation: Stratum first-party software licensed under
  `Apache-2.0 OR MIT`.

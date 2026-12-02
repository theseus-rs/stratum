# RISC-V clean-source audit

## Authoritative source

All instruction encodings, bit masks, field layouts, and architectural XLEN legality rules are derived solely as bare hardware encoding facts from the official **RISC-V International** specification release:

- **Title**: *The RISC-V Instruction Set Manual* (Unprivileged, Privileged, Profiles, and Debug/Trace)
- **Publisher**: RISC-V International
- **Release tag**: `riscv-isa-release-4c5188d-2026-12-04` (2026-12-04)
- **Official URL**: <https://github.com/riscv/riscv-isa-manual/releases/download/riscv-isa-release-4c5188d-2026-12-04/riscv-spec.pdf>
- **Verified PDF SHA-256**: `ad2d0f0ad9c8864f4a1d7277883fad5782336b540aa6bd6047a50a13b32ce801`
- **File size / pages**: 8,950,134 bytes, 1,208 pages
- **Specification terms**: Copyrighted official specification (RISC-V International; Creative Commons Attribution 4.0 International, CC-BY-4.0). Only uncopyrightable bare hardware encoding facts (opcodes, bit masks, bit positions, and architectural XLEN widths) are recorded; no specification prose or diagrams are copied into Stratum.
- **Audited locations**: Volume I Chapters 2, 4–9, 11, and Appendix A; Volume II Chapter 10; Volume IV Section 1.5 / Appendix A.2 (`dret`).

The handwritten Stratum implementation, tables, and tests remain independently licensed `Apache-2.0 OR MIT`.

## Exact declared scope

[`src/tables.rs`](src/tables.rs) records first-party Rust instruction tables derived from `riscv-spec.pdf`:

- **909** distinct width-specific machine assignments (**837** 32-bit + **72** 16-bit) covering RV32/RV64 I, M, A, F, D, Q, C, Zcb, Zcmp, Zcmt, V, Zvbb/Zvkb, Zvbc, Zvkg, Zvkned, Zvknha, Zvknhb, Zvksed, Zvksh, Zba, Zbb, Zbc, Zbs, Zbkb, Zbkc, Zbkx, Zknd, Zkne, Zknh, Zksed, Zksh, Zfh, Zfhmin, Zfbfmin, Zvfbfmin, Zvfbfwma, Zfa, Zicond, Zicbo, Zicsr, Zifencei, Zihintpause, Zihintntl, Zacas, Zabha, Zalasr, Zawrs, Zicfiss, System, S, H, Svinval, Sdext, Smrnmi, and Ssctr
- **897** unique regular instruction names (including RV32 width-restricted shift, bitmanip, and compressed assignments plus disjoint `c.ntl.*` compressed hints and `Zicfiss` shadow-stack instructions)
- **12** documented architectural aliases/hints (`nop`, `fence.tso`, `pause`, `ntl.p1`, `ntl.pall`, `ntl.s1`, `ntl.all`, `prefetch.i`, `prefetch.r`, `prefetch.w`, `zext.h`, `zext.w`)
- **2** raw preservation forms (`c.insn` and `insn`)

`INSTRUCTION_FORMS` and `INSTRUCTIONS.len()` are **911** (`897 + 12 + 2`). Acquire/release suffixes on AMO/LR/Zalasr instructions, static/dynamic floating-point rounding modes, vector mask operands (`v0.t`), and segmented vector load/store `nf` field multipliers (`seg2`..`seg8`) are modeled as structured fields of their base assignments rather than inflating form counts.

## Legality decisions and architectural disambiguation

- RV32 and RV64 width legality is enforced in both directions during both encoding and decoding.
- All 32-bit machine assignments are pairwise disjoint within each XLEN.
- Compressed 16-bit zero-register and non-zero immediate constraints (`c.addi`, `c.addi16sp`, `c.addi4spn`, `c.lui`, `c.slli`, `c.srli`, `c.srai`, `c.lwsp`, `c.ldsp`, `c.jr`, `c.jalr`, `c.mv`, `c.add`, `c.li`, `c.addiw`) are strictly enforced; reserved and HINT parcels remain preserved raw via `c.insn`.
- `Zcmp`/`Zcmt` share the `c.fsdsp` compressed encoding space per the ratified `Zc*` specification; standard decoding decodes `c.fsdsp`, while targets declaring `"zcmp"` or `"zcmt"` decode `cm.*` forms (with `cm.jt` for `index < 32` and `cm.jalt` for `index >= 32`). Both encode directly by mnemonic.
- Static floating-point rounding modes 5 and 6, non-`rtz` `fcvtmod.w.d` encodings, and `aes64ks1i` `rnum > 10` are reserved and preserved raw via `insn`.
- Standard `fence` requires `rd=0`, `rs1=0`, and `fm=0` (or the exact `fence.tso` / `pause` tuples); non-zero reserved `fence.i` fields remain raw.
- Memory offsets for LR/SC/AMO/Zalasr/H/CBO/Vector memory operations are zero.
- Absolute-expression arithmetic is checked for overflow.

## Verification evidence

- Unit tests check pairwise disjointness of all 32-bit definitions within each XLEN, decode every one of the 909 assignments in each legal XLEN without cached bytes, and require an exact byte-for-byte re-encode.
- Cache-free exhaustive tests enumerate all 65,536 first parcels across RV32, RV64, and Zcmp/Zcmt (and all instruction lengths from 2 through 24 bytes) and all 57,344 combinations of 32-bit opcode, `funct3`, `funct7`, and XLEN.
- All 909 assignments were independently verified against external black-box assemblers (`riscv64-linux-gnu-as` 2.47 and `llvm-mc`).

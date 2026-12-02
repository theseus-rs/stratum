# PowerPC backend completeness and provenance audit

Status: complete for 305 structured Power ISA Version 3.1C scalar fixed-point, branch, CR, trap,
system-call, and SPR/MSR instruction forms plus 1 raw preservation form (`INSTRUCTION_FORMS = 306`).

## Declared scope

The first-party production table (`src/tables.rs`) encodes uncopyrightable bare hardware encoding
facts (opcodes, bit masks, fixed bits, field layouts, and architectural invalid-form legality
predicates) derived directly from the official OpenPOWER Foundation **Power ISA Version 3.1C**
specification:

- 305 pairwise-disjoint structured selectors covering **2,391,823,724** valid 32-bit words;
- 1 raw preservation form (`insn`, with `.word`/`.inst` aliases) covering the remaining
  **1,903,143,572** 32-bit words;
- `INSTRUCTION_FORMS = 306`;
- `MANIFEST_SHA256`: `899b8146ec9a9931de50186d37a4b270dff8e1b3121601440d944c319a31f048`.

Invalid-form legality rules from Book I and Book II (`RA != 0` for store-with-update forms;
`RA != 0 && RA != RT` for load-with-update forms; `BO[2] = 1` for `bcctr`/`bcctrl`) are enforced
identically during classification and encoding. Reserved (`/`) bit positions are fixed to zero in
selector masks.

## Tier 1 official specification source

- Title: *Power ISA Version 3.1C* (May 26, 2024)
- Publisher: OpenPOWER Foundation
- Official URL:
  <https://files.openpowerfoundation.org/s/9izgC5Rogi5Ywmm/download/OPF_PowerISA_v3.1C.pdf>
- Official Landing Page: <https://openpowerfoundation.org/specifications/isa/>
- Verified PDF SHA-256: `56372d23ece7e9e2c1b381a639443982a3e16e38109df1c141d655b779b61fdb`
- Rights: Copyrighted official specification (OpenPOWER Foundation / IBM Corporation; OpenPOWER
  Power ISA EULA in PDF front matter; bare hardware encoding facts only). Stratum's Rust
  implementation and tables are licensed `Apache-2.0 OR MIT`.

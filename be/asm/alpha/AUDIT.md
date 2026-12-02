# DEC Alpha clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 505`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `alpha` encoder/decoder (`503` common-architecture numeric assignments plus `nop` alias and `1` lossless raw preservation word = `505`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/alpha.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/alpha.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation and neutral assignment table).
- Publication status: `be/asm/alpha` and `fe/gas/alpha` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled `alpha-linux-gnu-as` (`2.47`) in `stratum-gas-oracle:2.47`.
- No third-party assembler source code, vendor manual prose, or external testsuite inputs are copied or redistributed in this crate.

## Exact scope & proof

- `be/asm/alpha/tests/alpha-v4-assignments.tsv` records `503` common-architecture mnemonic/assignment pairs (`24` memory, `16` branch, `87` integer/operate, `360` floating-point/mixed, `11` memory-function, `4` jump, and numeric `CALL_PAL`). Tests prove exact set equality with the backend inventory, plus `nop` (`BIS R31,R31,R31`) and raw `insn` = `505`.
- Every assignment is encoded and decoded at field boundaries in both byte orders. Separate selector tests classify every 7-bit integer function, every 11-bit floating/mixed function, and all `65,536` memory-function selectors.
- Unused register fields, SBZ bits, repeated-register FPCR rules, and 14-bit jump hints are enforced by the codec.
- Symbolic OS-specific PALcode names, pseudo-operation expansion beyond `nop`, directives, relocation selection, relaxation, execution semantics, and object-container layout are outside this codec's completeness claim.

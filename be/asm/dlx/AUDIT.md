# DLX clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 91`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `dlx` encoder/decoder (`91` structured 32-bit big-endian instruction forms) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/dlx.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/dlx.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/dlx`, `fe/gas/dlx`, and `emu/dlx` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled `dlx-elf-as` (`2.47`) in `stratum-gas-oracle:2.47`.
- No third-party assembler source code, university mirror text, or external testsuite inputs are copied or redistributed in this crate.

## Coverage & exclusions

- Covers `91` big-endian 32-bit I/R/J DLX instruction forms across load/store, ALU, floating-point (`fpu` feature), move, branch/jump, `rfe`, and `trap`.
- Enforces field widths, register banks, even-register double-precision pairs, and declared special-register selectors (`PSR=0`, `IAR=1`, `FSR=8`).
- Directives, pseudo-instruction expansion, relocation selection, relaxation, and object-container layout are outside this codec's completeness claim.

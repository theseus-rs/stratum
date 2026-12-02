# Intel MCS-51 clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 256`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `mcs51` encoder/decoder (`255` structured forms plus `1` lossless raw preservation form for reserved `0xA5` = `256`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/mcs51.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/mcs51.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/mcs51` and `emu/mcs51` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled Macroassembler AS (`asl` `cpu=8051` + `p2bin`) and `s51` in `stratum-gas-oracle:2.47` / `stratum-emulator:latest`.
- No third-party assembler source code, vendor manual prose, or GPL testsuite inputs are copied or redistributed in this crate.

## Coverage & exclusions

- Exhaustive tests verify every opcode slot from `0x00` through `0xFF`, confirming `255` structured instruction forms across accumulator, carry, register, indirect-register, direct, bit, relative, 11-bit absolute, 16-bit absolute, `MOVX`, and `MOVC` modes plus `0xA5` preserved losslessly as raw data, exercising minimum and maximum operand boundaries and canonical decode/re-encode round-trips.
- Directives, pseudo-instruction expansion, relocation choice, object layout, and private encodings are outside this backend's completeness claim.

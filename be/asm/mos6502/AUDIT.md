# MOS 6502 clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 152`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `mos6502` encoder/decoder (`151` structured NMOS 6502 forms plus `1` lossless raw preservation form = `152`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/mos6502.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/mos6502.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/mos6502` and `emu/mos6502` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled Macroassembler AS (`asl` `cpu=6502` + `p2bin`), `ca65`/`ld65`, `sim65`, and `ucsim_mos6502` in `stratum-gas-oracle:2.47` / `stratum-emulator:latest`.
- No third-party assembler source code, vendor manual prose, or GPL testsuite inputs are copied or redistributed in this crate.

## Coverage & exclusions

- Unit tests encode and canonically decode all `151` structured NMOS 6502 opcode forms across implied, accumulator, immediate, zero-page, absolute, indexed, indirect, and relative branch addressing modes, and prove all `256` byte values are accounted for exactly once (`151` structured forms and `105` raw slots).
- The raw slots preserve bytes for inspection without asserting undocumented instruction behavior. Undocumented/private encodings, assembler syntax, directives, pseudo-instruction expansion, relocation choice, and object layout are outside this backend's completeness claim.

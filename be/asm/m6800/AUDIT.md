# Motorola 6800 clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 198`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `m6800` encoder/decoder (`197` documented forms plus `1` lossless raw preservation form = `198`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/m6800.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/m6800.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/m6800` and `emu/m6800` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled Macroassembler AS (`asl` `cpu=6800` + `p2bin`) and `ucsim_m6800` in `stratum-gas-oracle:2.47` / `stratum-emulator:latest`.
- No third-party assembler source code, vendor manual prose, or GPL testsuite inputs are copied or redistributed in this crate.

## Coverage & exclusions

- Unit tests prove that the `197` structured MC6800 opcode entries are unique, encode and canonically decode every form across inherent, accumulator, immediate, direct, indexed, extended, and relative addressing modes (with big-endian 16-bit operand ordering), and account for all `256` opcode slots exactly once (`197` structured forms plus `59` raw slots).
- Raw slots preserve undecoded bytes losslessly without asserting undocumented instruction behavior.
- Assembler syntax, directives, pseudo-instruction expansion, relocation choice, object layout, and private encodings are outside this backend's completeness claim.

# Motorola 6805 clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 206`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `m6805` encoder/decoder (`205` structured forms plus `1` lossless raw preservation form = `206`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/m6805.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/m6805.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/m6805` and `emu/m6805` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled Macroassembler AS (`asl` `cpu=6805` + `p2bin`) and `ucsim_m68hc08` in `stratum-gas-oracle:2.47` / `stratum-emulator:latest`.
- No third-party assembler source code, vendor manual prose, or GPL testsuite inputs are copied or redistributed in this crate.

## Coverage & exclusions

- Unit tests prove every documented form encodes and canonically decodes (with canonical `RSP` spelling at opcode `0x9c` and `ASL` accepted as an alias for `LSL`), all `256` opcode slots are accounted for exactly once (`205` structured and `51` raw), and the CMOS-only `STOP`/`WAIT` forms are gated by the `cmos` feature or `m146805` mode.
- With an HMOS target, `STOP`/`WAIT` bytes are preserved as raw data rather than misidentified as HMOS instructions.
- Raw slots make no claim about undocumented behavior. Assembler syntax, directives, pseudo-instruction expansion, relocation choice, object layout, and private encodings are outside this backend's completeness claim.

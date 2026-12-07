# DEC PDP-11 clean-room backend audit

Status: structured clean-room codec (204 structured instruction forms; publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `pdp11` encoder and decoder
(`INSTRUCTION_FORMS == 204`) under Stratum's formally adopted **two-team clean-room
black-box specification policy** (`cleanroom-black-box`, adopted `2026-12-02`;
see `docs/provenance/README.md`).

- Specification input: `docs/provenance/cleanroom/pdp11.toml` (`status = "approved"`,
  `cleanroom_policy = "two-team-black-box"`, verified black-box against `pdp11-aout-as`
  2.47.20260726 and SIMH PDP-11).
- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Scope: 16-bit little-endian PDP-11 instruction formats covering zero-operand
  control and condition-code forms, 3-bit register forms, immediates, branches,
  `sob`, single-operand and double-operand word/byte operations, EIS, FIS,
  CIS, FP-11/FPP forms, MXPS, SPL, MFPT, CSM, multiproc, ucode, all 8 addressing
  modes, and lossless raw preservation (`insn`, `insn16`, `insn8`).
- No third-party source code, machine-readable dataset, or copyrighted prose is
  copied or redistributed in this crate.

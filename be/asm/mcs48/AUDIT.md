# Intel MCS-48 (8048 / 8039) clean-room backend audit

Status: structured clean-room codec (publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `mcs48` encoder/decoder (`INSTRUCTION_FORMS = 100`,
covering all 230 defined 1-byte and 2-byte opcodes and lossless `insn8` preservation for the 26
unassigned opcode slots) under Stratum's **two-team clean-room black-box specification policy**
(`cleanroom-black-box`, updated `2026-12-04`; see `docs/provenance/README.md` and
`docs/provenance/cleanroom/mcs48.toml`).

- Neutral specification: `docs/provenance/cleanroom/mcs48.toml` (`status = "approved"`,
  `cleanroom_policy = "two-team-black-box"`), verified black-box against `asl -cpu 8048` + `p2bin`
  and `ucsim_i8048 -t 8048`.
- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party `#![no_std]` Rust implementation).
- Publication status: `be/asm/mcs48` is a first-party implementation of neutral encoding facts
  accompanied by `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- No third-party assembler source code, vendor manual prose, or third-party test suites are copied
  or redistributed in this crate.

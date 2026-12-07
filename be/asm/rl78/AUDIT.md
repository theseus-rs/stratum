# Renesas RL78 clean-room backend audit

Status: structured clean-room codec (publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `rl78` encoder/decoder (`INSTRUCTION_FORMS = FIXED_FORMS + MOV_FORMS + MOVW_FORMS + ALU_FORMS + INC_DEC_FORMS + ONE_CLR_FORMS + SHIFT_ROTATE_FORMS + STACK_FORMS + RAW_FORMS`)
under Stratum's formally adopted **two-team clean-room black-box specification policy**
(`cleanroom-black-box`, adopted `2026-12-02`; see `docs/provenance/README.md` and
`docs/provenance/cleanroom/process-log.md`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/rl78` and `fe/gas/rl78` are publishable under `Apache-2.0 OR MIT`
  as first-party implementations of neutral encoding facts accompanied by `AUDIT.md` and
  `THIRD_PARTY_NOTICES.md`.
- No third-party assembler source code, vendor manual prose, or GPL testsuite inputs are
  copied or redistributed in this crate.

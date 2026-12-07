# picoJava (PJ) clean-room backend audit

Status: structured clean-room codec (`cleanroom-black-box`; Stratum first-party implementation
licensed under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `pj` encoder/decoder (`INSTRUCTION_FORMS = 354`:
242 primary opcodes + 97 extended `0xFF`-prefixed opcodes + 12 architectural
`synthetic-operandized` forms + `wide` Format 2 `iinc` + `ipush` synthetic pseudo-op +
`insn8` raw transport preservation) under Stratum's formally adopted **two-team clean-room
black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and
`docs/provenance/cleanroom/pj.toml`).

- Neutral specification input: `docs/provenance/cleanroom/pj.toml` (Team A black-box
  specification verified against compiled `pj-elf-as 2.47.20260726`).
- Verified 5-byte layout notes: `invokeinterface` (`0xB9`, 2-byte index + 1-byte count + `0x00`),
  `goto_w` (`0xC8`, 4-byte branch offset), and `jsr_w` (`0xC9`, 4-byte branch offset) are 5 bytes
  as verified against `pj-elf-as 2.47.20260726`.
- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/pj` and `fe/gas/pj` are independently authored Stratum crates
  licensed under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- No third-party assembler source code, copyrighted vendor prose, or external testsuite inputs
  are copied or redistributed in this crate.

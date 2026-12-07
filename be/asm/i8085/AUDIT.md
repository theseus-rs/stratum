# Intel 8085 clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 256`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `i8085` encoder/decoder (`246` structured forms plus `10` lossless raw preservation slots = `256`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/i8085.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/i8085.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/i8085` and `emu/i8085` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled Macroassembler AS (`asl` `cpu=8085` + `p2bin`) and `ucsim_i8085` in `stratum-gas-oracle:2.47` / `stratum-emulator:latest`.
- No third-party assembler source code, vendor manual prose, or GPL testsuite inputs are copied or redistributed in this crate.

## Opcode-space coverage

- Exhaustive tests enumerate all `256` first bytes: `246` structured instruction slots (including 8085-specific `RIM` `0x20` and `SIM` `0x30`) and the exact ten blank raw slots (`0x08`, `0x10`, `0x18`, `0x28`, `0x38`, `0xCB`, `0xD9`, `0xDD`, `0xED`, `0xFD`).
- Each blank slot decodes losslessly as one canonical raw `insn` byte without assigning undocumented semantics.
- Operand lowering covers `r8` (`a,b,c,d,e,h,l`), HL memory (`M`), `pair` (`b,d,h,sp`), `stack_pair` (`b,d,h,psw`), 8-bit/16-bit immediates (little-endian), 16-bit direct addresses, I/O ports (`0..=255`), and restart codes (`0..=7`), rejecting `MOV M,M` (`0x76` is `HLT`).
- Decoder truncation is tested for every two- and three-byte opcode. Directives, macros, dialect compatibility, relocation selection, timing, execution semantics, and undocumented opcodes are outside this codec's completeness claim.

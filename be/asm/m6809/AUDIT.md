# Motorola 6809 clean-room backend audit

Status: complete (`INSTRUCTION_FORMS = 269`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `m6809` encoder/decoder (`268` structured forms plus `1` lossless raw preservation form = `269`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/m6809.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/m6809.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation).
- Publication status: `be/asm/m6809` and `emu/m6809` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled Macroassembler AS (`asl` `cpu=6809` + `p2bin`), `lwasm`, and `ucsim_m6809` in `stratum-gas-oracle:2.47` / `stratum-emulator:latest`.
- No third-party assembler source code, vendor manual prose, or GPL testsuite inputs are copied or redistributed in this crate.

## Coverage & exclusions

- Exhaustive tests cover all `766` primary, page-2 (`0x10`), and page-3 (`0x11`) map slots (`268` structured forms and `498` explicitly raw slots; the two prefix bytes are not standalone slots).
- Tests enumerate all `256` indexed postbytes (`217` structured, `39` raw; `12` PC-relative encodings with ignored selector bits decode losslessly as noncanonical and encode canonically with cleared bits; fixed extended-indirect is `0x9f`) and all `256` `EXG` register-pair postbytes (`52` same-width structured pairs and `204` raw undefined pairs).
- Structured 8- and 16-bit displacements enforce signed bounds. Raw encodings make no claim about undocumented behavior. Assembler syntax, directives, pseudo-instruction expansion, relocation choice, object layout, and private encodings are outside this backend's completeness claim.

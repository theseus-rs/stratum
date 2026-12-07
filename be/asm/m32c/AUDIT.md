# M32C/80 Backend Provenance Audit (`stratum_asm_m32c`)

- **Family**: `m32c` (`M32C/80`)
- **Source basis**: `public-specification` (`docs/provenance/cleanroom/m32c.toml`, `docs/provenance/spec-sources/m32c.toml`)
- **Implementation status**: `spec-derived` (`Apache-2.0 OR MIT`)
- **Primary specification**: Renesas *M32C/80 Series Software Manual*, Rev. 1.00 (May 31, 2006, `REJ09B0319-0100`, PDF SHA-256 `f8c939dfba6ca6d6653e3bf713d6975fd570232840186b9f088fbe1b6f796427`), Chapters 2, 3, and 4.2.
- **Reproducible generation**: `python3 be/asm/m32c/generate_codec_data.py` reproduces `be/asm/m32c/src/codec_data.rs` byte-for-byte from the 203 neutral instruction forms recorded in `docs/provenance/cleanroom/m32c.toml` (verified by `scripts/check-cleanroom-generation.py`).
- **Copyright boundary**: Only neutral hardware bit-mask, field-position, and addressing-mode facts are stored in `docs/provenance/cleanroom/m32c.toml` and `src/codec_data.rs`; Renesas manual prose and footnotes are excluded. See `THIRD_PARTY_NOTICES.md`.
- **Black-box validation**: GNU `as` (`binutils 2.47`, target `m32c-elf`) is used strictly as an offline black-box byte-identity oracle (`fixtures/gas/m32c/insn/core.txt`) and is never read as an implementation input.

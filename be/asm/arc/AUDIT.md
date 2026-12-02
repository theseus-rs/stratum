# ARCv2 clean-room backend audit

Status: complete for the declared ARCv2 Baseline/Compact control-core scope (`INSTRUCTION_FORMS = 17`, publishable under `Apache-2.0 OR MIT` with `AUDIT.md` and `THIRD_PARTY_NOTICES.md`).

## Provenance basis

This crate implements Stratum's structured `arc` encoder/decoder (`15` Baseline/Compact control-core forms plus `2` raw primary-opcode preservation forms = `17`) under Stratum's formally adopted **two-team clean-room black-box specification policy** (`cleanroom-black-box`; see `docs/provenance/README.md` and `docs/provenance/cleanroom/arc.toml`).

- Source basis: `cleanroom-black-box` (recorded in `docs/provenance/cleanroom/arc.toml` and `docs/provenance/backends/families.json`).
- Implementation license: `Apache-2.0 OR MIT` (Stratum first-party Rust implementation, generator, and neutral manifest).
- Publication status: `be/asm/arc` and `fe/gas/arc` are publishable under `Apache-2.0 OR MIT` alongside `AUDIT.md` and `THIRD_PARTY_NOTICES.md`.
- Black-box oracle verification: External compiled `arc-elf-as` (`2.47`) in `stratum-gas-oracle:2.47`.
- Neutral manifest: `be/asm/arc/spec/arc-blackbox-control.tsv` (SHA-256 `6e6821def8037083385cff812909c73d3d3ebae19cd9e1489498dbfb1ff8aa9f`, cross-checked with `docs/provenance/cleanroom/arc.toml`).
- No third-party assembler source code, vendor manual prose, or external testsuite inputs are copied or redistributed in this crate.

## Exact scope & proof strategy

- The checked TSV defines `15` pairwise-disjoint control-core forms: 32- and 16-bit `nop`/`nop_s`, `brk`/`brk_s`, `rtie`, `sync`, `sleep` (both `r0..r31` and 6-bit immediate), `j`/`jl` (both `r0..r31` and 6-bit immediate), `j_s`/`jl_s` (compact 3-bit `r0..r3`, `r12..r15`), and `j_s [blink]`.
- Two raw forms (`insn32` for primary opcodes `0x00..=0x07` and `insn16` for `0x08..=0x1f`) preserve undeclared Baseline/Compact instructions in both little-endian halfword and big-endian byte orders, for `17` total public forms.
- `be/asm/arc/generate_codec_data.py` validates all `15` sequential rows, mask/value partitions, and pairwise disjointness; its stdout reproduces `be/asm/arc/src/generated.rs` byte-for-byte.
- Exhaustive tests classify all `65,536` primary halfwords in both byte orders and verify all registers, immediates, compact registers, `blink`, and truncation/error paths.
- General arithmetic, loads/stores, relative branches, conditional/delay-slot forms, signed/long immediates, Vector DSP reinterpretations, directives, relocations, and object layout are outside this codec's declared scope.

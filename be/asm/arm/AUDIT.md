# Arm backend completeness and provenance audit

Status: complete for all 1,099 A32, 83 T16, and 1,038 T32 architectural forms (`2,220` total) derived directly from the official Arm Architecture Reference Manual (`ARM DDI 0487`, Issue `M.d`), plus 3 raw preservation forms (`2,223` total `INSTRUCTION_FORMS`).

## Declared machine-code scope

The backend covers the complete A32, T16, and T32 instruction sets from `ARM DDI 0487` Issue `M.d`:

| ISA set | Width | Forms | Scope |
|---------|------:|------:|-------|
| `A32`   | 32-bit | 1,099 | Data processing, branches, load/store, media, system, VFP, Advanced SIMD/NEON, Crypto |
| `T16`   | 16-bit | 83 | Complete Thumb-16 instruction set |
| `T32`   | 32-bit | 1,038 | Complete Thumb-32 (Thumb-2, VFP, NEON, Crypto, System) instruction set |
| **Total** | | **2,220** | Complete A32 + T16 + T32 architectural coverage |

The 125 A32 data-processing and NOP structured encodings remain fully backwards-compatible with their original register/immediate/shifted-register operand contracts. All 1,099 A32, 83 T16, and 1,038 T32 architectural forms are encoded in first-party Rust descriptor tables (`src/tables.rs`) containing bare hardware encoding facts (opcodes, bit masks, and variable field spans).

`INSTRUCTION_FORMS` and `INSTRUCTIONS.len()` are **2,223**: 1,099 A32 + 83 T16 + 1,038 T32 architectural forms plus 3 raw fallback forms (A32 32-bit `insn`, T16 16-bit `.hword`, T32 32-bit `.inst.w`) for unallocated encodings.

## Authoritative Tier 1 specification source

Bare hardware encoding facts (opcodes, bit masks, and bitfield positions/widths) were derived solely from the official publisher-hosted Arm architecture specification:

- Title: Arm Architecture Reference Manual for A-profile architecture
- Document ID: `ARM DDI 0487`
- Issue / Version: `M.d` (published `2026-09-29`)
- Official PDF URL: `https://documentation-service.arm.com/static/6abbec2a6db85c5e6614a4a1?token=`
- Canonical documentation URL: `https://support.arm.com/documentation/ddi0487/md/` (linked from `https://developer.arm.com/documentation/ddi0487/latest/`)
- Filename: `DDI0487M_d_a-profile_architecture_reference_manual.pdf` (`129,014,701` bytes)
- PDF SHA-256: `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`
- Chapters used: Part F (`F3` T32 Instruction Set Encoding, `F4` A32 Instruction Set Encoding, `F5` T32 and A32 Base Instruction Set Instruction Descriptions, `F6` T32 and A32 Advanced SIMD and Floating-point Instruction Descriptions)
- Rights disclosure: `ARM DDI 0487` is a copyrighted vendor specification (Copyright © 2013-2026 Arm Limited or its affiliates. All rights reserved; Non-Confidential). Only uncopyrightable bare hardware encoding facts are recorded; no specification prose or diagrams are redistributed. Stratum's Rust tables, codecs, and tests are first-party Stratum work independently licensed under `Apache-2.0 OR MIT`.

See `THIRD_PARTY_NOTICES.md` and `docs/provenance/spec-sources/arm.toml` for the pinned specification disclosure.

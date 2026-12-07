# AArch64 backend completeness and provenance audit

Status: complete for all 4,993 disjoint A64 encoding forms (derived from all 4,301 A64 leaf decode entries in ARM DDI 0487 M.d Chapter C4) plus lossless raw 32-bit fallback.

## Declared scope

The backend directly assembles and disassembles all A64 encoding groups defined in Arm Architecture Reference Manual for A-profile architecture (`ARM DDI 0487`, Issue `M.d`), Chapter C4:

| Encoding group | C4 leaf entries | Disjoint forms | Scope |
|----------------|----------------:|---------------:|-------|
| `dpimm`        |              44 |             44 | Data processing — immediate |
| `dpreg`        |             151 |            151 | Data processing — register |
| `control`      |             132 |            146 | Branches, exceptions, hints, system |
| `ldst`         |             996 |          1,209 | Loads, stores, LSE atomics, MTE, SIMD ld/st |
| `fp-simd`      |             839 |            962 | Scalar FP, Advanced SIMD/NEON, Crypto |
| `sve`          |           1,305 |          1,621 | SVE and SVE2 |
| `sme`          |             833 |            859 | SME and SME2 |
| `reserved`     |               1 |              1 | Permanently undefined (`udf`) |
| **Total**      |       **4,301** |      **4,993** | Complete A64 instruction set |

The 11 original structured base forms (`adr`, `movz` 32/64, `b.<cond>`, `svc`, `nop`, `br`, `blr`, `ret`, `b`, `bl`) remain fully backwards-compatible with their original register/immediate operand contracts. All 4,993 disjoint A64 encoding forms are represented in the first-party descriptor table (`src/a64_table.rs`).

`INSTRUCTION_FORMS` is **4,994**: 4,993 A64 structured forms plus 1 raw 32-bit fallback form (`insn`/`.inst`/`.word`) for unallocated 32-bit words.

## Tier 1 official specification source

Bare A64 hardware encoding facts (bit masks, fixed bit values, variable bitfield positions/widths, and mnemonics) were derived directly from the official Arm Architecture Reference Manual:

- Title: `Arm Architecture Reference Manual for A-profile architecture`
- Document ID: `ARM DDI 0487`, Issue `M.d` (published `2026-09-29`)
- Landing page: `https://developer.arm.com/documentation/ddi0487/latest/`
- Official PDF URL: `https://documentation-service.arm.com/static/6abbec2a6db85c5e6614a4a1?token=`
- Filename: `DDI0487M_d_a-profile_architecture_reference_manual.pdf` (`129,014,701` bytes)
- PDF SHA-256: `80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5`
- Rights: Copyright (c) 2013-2026 Arm Limited or its affiliates. All rights reserved. Stratum records only uncopyrightable bare hardware encoding facts; the Rust implementation is first-party Stratum code licensed `Apache-2.0 OR MIT`.

The upstream copyright notice is retained in `THIRD_PARTY_NOTICES.md`.

## Completeness and exactness verification

The Rust unit and integration tests verify:

- exact mask/value validity and pairwise disjointness across all 4,993 structured forms in `src/a64_table.rs` (with `hint` ordered after the 30 specific fixed hint forms);
- exact bitmask disjointness and coverage for the 11 base structured assignments;
- structural encode/decode/re-encode round-trip (after clearing cached bytes) for all 4,993 forms at both all-zero (`desc.value`) and all-one (`desc.value | !desc.mask`) variable-field boundaries;
- unallocated encodings (such as `0xffff_ffff` and reserved `MOVZ` 32-bit `hw=2` `0x52c0_0000`) fall back to raw 32-bit `insn`;
- mixed fixed-bit field validation, little- and big-endian byte orders, and incomplete-input handling;
- black-box cross-verification against GNU `as` 2.47 (`aarch64-linux-gnu-as`) and LLVM `llvm-mc`.

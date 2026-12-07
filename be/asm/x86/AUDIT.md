# x86 machine-code and provenance audit

Status: complete for the 13-form baseline subset + 5,326-form clean-room hardware table (`5,340` total forms including raw-byte preservation).

## Authoritative Tier 1 specifications (bare hardware facts only)

- **Intel® 64 and IA-32 Architectures Software Developer's Manual Combined Volumes: 1, 2A, 2B, 2C, 2D, 3A, 3B, 3C, 3D, and 4**
  - Order Number: `325462-093US` (September 2026)
  - Official URL: <https://cdrdv2-public.intel.com/929349/325462-093-sdm-vol-1-2abcd-3abcd-4.pdf>
  - Verified PDF SHA-256: `a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321`
- **AMD64 Architecture Programmer's Manual Volume 3: General-Purpose and System Instructions**
  - Publication No.: `24594`, Revision `3.39` (October 2026, release date `2026-10-28`)
  - Official URL: <https://docs.amd.com/api/khub/documents/BqEoC2FadIAgbrUdEzDJIg/content> (viewer: <https://docs.amd.com/v/u/en-US/24594_3.39_APM_Vol3>)
  - Verified PDF SHA-256: `b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45`

Only uncopyrightable bare hardware encoding facts (opcodes, prefix bytes, map escapes, ModRM/SIB/REX/VEX/EVEX bitfields, operand widths, and mode availability) are independently expressed in `src/table.rs` and `src/codec.rs`. Copyright in each vendor manual remains with its respective publisher; Stratum does not redistribute vendor manual PDFs, prose, examples, or diagrams. All Rust tables, codecs, adapters, and tests are first-party Stratum work licensed under `Apache-2.0 OR MIT`.

## Exact scope

The baseline core forms contain thirteen x86/x86-64 encoding assignments:

- `nop` (opcode `90`);
- near `ret` (opcode `c3` and opcode `c2 iw`);
- far `retf` (opcode `cb` and opcode `ca iw`), limited to 16-/32-bit modes;
- `int3` (`cc`), 64-bit `syscall` (`0f 05`), and `ud2` (`0f 0b`);
- 64-bit register-to-register `mov` (`REX.W 8b` and `REX.W 89`);
- the corresponding opcode `8b` and `89` 64-bit memory assignments using canonical REX.W,
  ModRM/SIB, base/index/scale, signed displacement, absolute SIB, and RIP-relative forms; and
- `mov` `b8+rd` with REX.W and a full unsigned 64-bit immediate.

An additional `5,326` pairwise-disjoint hardware encoding forms (`222` fixed, `915` legacy ModRM, `839` VEX, `3,216` EVEX, `10` `moffs` direct memory-offset, `57` `rel8`/`rel16`/`rel32` branch/call, `17` `+rd` register-in-opcode, and `50` accumulator/stack/port immediate forms across primary, `0F`, `0F 38`, `0F 3A`, and EVEX maps 5–6, including legacy 16/32/64-bit memory addressing, SSE/AVX/AVX2/AVX-512, system, and x87 encodings) are encoded in `src/table.rs` and `src/codec.rs`.

One raw form accepts one through fifteen byte operands and retains each byte exactly. The public form count is therefore `5,340` (`13` core + `5,326` table-driven + `1` raw), matching `INSTRUCTION_FORMS`, `INSTRUCTIONS.len()`, and `METADATA.instruction_forms`.

## Verification strategy

The Rust tests perform cache-free structural round trips for:

- every one of the 65,536 near-return immediates in each of 16-, 32-, and 64-bit mode;
- every far-return immediate in both permitted legacy modes;
- all 512 register/register combinations across the two `mov` opcode directions;
- all sixteen 64-bit destination registers at immediate boundary values including `u64::MAX`;
- 11,520 base/index/scale/displacement/direction memory combinations plus RIP-relative signed
  displacement boundaries;
- every one of the `5,326` table forms in `table::FORMS` in its permitted modes; and
- representative encodings across core, fixed, x87, legacy ModRM, `moffs`, `rel8`/`rel16`/`rel32`, `+rd`, immediate, VEX, and EVEX schemes cross-checked against external black-box assemblers (`x86_64-linux-gnu-as` 2.47 and `llvm-mc`).

## Explicit exclusions

Completeness does not extend beyond the 13 core forms and 5,326 table forms. Non-table-covered forms (such as XOP, REX2/APX, undeclared prefix combinations, general source-language aliases, and addressing-size override variants) remain outside the structured scope and are preserved losslessly as raw byte sequences.

The raw decoder contains a conservative length classifier for lossless stream traversal, but the crate does not claim a complete instruction-length decoder for undeclared encodings. Source parsing, directives, symbol resolution, relocation selection, relaxation, execution semantics, privilege checks, and object-container layout belong to other layers.

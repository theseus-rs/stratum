# H8/300 structured-codec audit

Status: **complete for the declared base H8/300 scope**.

This audit uses only Hitachi's official *H8/300 Programming Manual*,
ADE-602-025, 1st Edition, December 1989, from Renesas's public document page.
The reviewed PDF has SHA-256
`0ff800a836e07d4f329a08ff3592bb1cbf932870988cd47aed698631053d02d8`.
No compatibility fixture or assembler implementation supplies production facts.

## Implemented facts

- All 156 recorded base forms encode and decode as big-endian two- or four-byte
  instructions.
- Manual pages 21-26 and 32-36 define the field placement used by the codec.
  Eight-bit selectors `0000..0111` name `R0H..R7H`; selectors `1000..1111`
  name `R0L..R7L`. Three-bit selectors name `R0..R7`, with `SP` accepted as
  an input synonym for `R7`.
- Manual pages 27-31 define the eight addressing modes. Plain indirect,
  displacement, and absolute addresses use `MemoryOperand`. The update modes
  use `post-increment` and `pre-decrement` target-specific operands so they
  cannot be confused with plain indirect addressing. `@@aa:8` uses the
  `memory-indirect` target kind.
- Eight-bit absolute data addresses decode as `0xff00 | aa`. Memory-indirect
  vector addresses decode as `0x0000 | aa`. Sixteen-bit displacement and
  immediate fields retain their documented unsigned bit patterns.
- Manual pages 44-46 and 61 define PC-relative branches. The structured branch
  operand is the resolved signed 8-bit displacement added to the next PC;
  accepted values are the even range `-128..=126`. This corresponds to target
  addresses `-126..=128` bytes from the current instruction.
- Immediate bit numbers are restricted to `0..=7`. Register-selected bit
  instructions preserve the complete four-bit byte-register selector even
  though execution uses only that register's low three data bits.
- The implicit `#1`, `#2`, and `CCR` syntax operands are validated explicitly.
  All 16 encoded address bits are preserved for word absolute operands and
  direct `JMP`/`JSR` targets; for an odd value, the CPU regards bit 0 as zero
  when it performs the access or branch (manual page 28).

## Canonical decode policy

The manual explicitly identifies `POP Rn` as `MOV.W @SP+,Rn` and `PUSH Rn` as
`MOV.W Rn,@-SP`. Their identical encodings decode to `mov`. It also identifies
`BT`, `BF`, `BHS`, and `BLO` as synonyms for `BRA`, `BRN`, `BCC`, and `BCS`;
the primary spellings are canonical on decode. Every alias still encodes, and
decoded instructions re-encode byte-for-byte.

## Scope boundary

The approved manual covers the original 16-bit-address-space H8/300 CPU only.
H8/300H, H8S, and H8SX instructions, registers, addressing modes, and extensions
are not inferred from this source and are not claimed by this crate. Adding any
of those modes requires a separately pinned official specification and its own
neutral form inventory.

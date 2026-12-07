# AVR backend completeness and provenance audit

Status: complete for the declared DS40002198C encoding union.

## Declared scope

The backend implements the union of the AVR, AVRe, AVRe+, AVRxm, AVRxt, and AVRrc instruction
encodings documented in sections 5 and 6 of DS40002198C. Expanding every multi-syntax description
produces exactly 144 architecture forms:

- the 124 instruction-description sections;
- two additional ELPM forms;
- two additional LPM forms;
- eight additional LD/LDD pointer forms across X, Y, and Z;
- eight additional ST/STD pointer forms across X, Y, and Z;
- one additional `SPM Z+` form from the AVRxm/AVRxt description; and
- one subtraction for the no-operand SPM form duplicated by the AVRe and AVRxm/AVRxt descriptions.

`INSTRUCTION_FORMS` is 147: the 144 architecture forms plus the three raw spellings `insn`,
`.word`, and `.inst`. All valid two-word LDS, STS, JMP, and CALL encodings are structured. Reserved
or architecturally undefined 16-bit primary words are preserved as `insn`.

The backend exposes the union rather than selecting a particular device. `lds16` and `sts16` are
the explicit AVRrc spellings. Device availability, instruction timing, execution semantics,
relocation selection, and source-assembler parsing are outside this byte-codec scope.

## Authoritative source

- Publisher: Microchip Technology Inc.
- Document: *AVR Instruction Set Manual*, DS40002198C
- Revision: November 2024 (revision history section 8.1)
- URL:
  <https://ww1.microchip.com/downloads/aemDocuments/documents/MCU08/ProductDocuments/ReferenceManuals/AVR-InstructionSet-Manual-DS40002198.pdf>
- Retrieved: 2026-07-11
- Reviewed-copy SHA-256:
  `10356c30d3625b56a47cfd8a1192135f4e008d790a54042006bf84f86351c98e`
- PDF properties: 147 pages, creation date 2024-11-11, author Microchip Technology Inc.
- Reviewed material: core descriptions and instruction summary on pages 18-23; instruction syntax,
  operand ranges, undefined combinations, widths, and opcode diagrams in sections 6.1-6.124;
  revision history on page 145; publication notice on page 147.

Only neutral facts were transcribed: mnemonic/syntax names, fixed opcode bits, operand-field
positions and ranges, instruction widths, core grouping, and explicitly undefined encodings. No
publisher prose, examples, software, or expressive tables are included. The Rust implementation,
inventory expression, validation logic, and tests are first-party Stratum work under
Apache-2.0 OR MIT. The source document's copyright and terms remain separate and are not asserted
to apply to Stratum code.

## Representation decisions

- AVR instruction words are little-endian in byte storage.
- Relative branch/call operands are signed displacements in instruction words, matching the encoded
  `k` field.
- JMP and CALL use even OIR byte addresses. Encoding divides by two for the manual's 22-bit program
  word address; decoding restores the byte address. Odd or out-of-range byte addresses are rejected.
- Direct and displaced X/Y/Z accesses use register or memory operands. Pointer updates use a
  `TargetSpecific` operand named `post-increment` or `pre-decrement` with one X/Y/Z register field.
- Alias encoders are supported, while decoding chooses one canonical spelling and still re-encodes
  the identical bytes. CBR complements its source mask before emitting the ANDI encoding.
- The manual's undefined update combinations (where the data register overlaps the updated pointer)
  and LPM/ELPM `r30`/`r31, Z+` combinations are rejected by the encoder and decoded as raw words.

## Completeness and exactness evidence

The checked-in tests provide independent, deterministic evidence:

- `ARCHITECTURE_FORMS` lists all 144 syntax/operand forms. The all-form test constructs, encodes,
  decodes, removes cached bytes, and structurally re-encodes every entry exactly once.
- Boundary tests cover every operand-field family at its minimum and maximum: general/high/even
  registers, immediates, status and I/O bits, I/O addresses, word pairs, signed branches, data
  addresses, displacements, long byte addresses, and all pointer modes.
- Every one of the 65,536 possible primary words is decoded and re-encoded byte-for-byte. Exactly
  63,702 classify as declared structured words (including valid two-word prefixes with a fixed test
  suffix); the remaining 1,834 classify as raw.
- Every two-word prefix is recognized with its full variable-bit mask. A truncated prefix of two or
  three bytes returns incomplete rather than being misclassified as a raw 16-bit instruction.
- Explicit tests require raw fallback for each family of undefined pointer overlap and for reserved
  words.

The audit corrected incomplete or inaccurate prior behavior: missing MOVW encoding; missing X/Y/Z
pre-decrement and post-increment LD/ST forms; CBR mask complementation; SPM `Z+` representation;
pointer-overlap legality; long-address range/alignment validation; truncated two-word handling; and
the variable low address bit in JMP/CALL prefix decoding.

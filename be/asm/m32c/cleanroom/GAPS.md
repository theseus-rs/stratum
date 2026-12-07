# M32C/80 structured-codec audit

Status: **complete for the declared M32C/80 scope**.

The implementation basis is Renesas's official *M32C/80 Series Software
Manual*, Rev. 1.00, May 31, 2006, REJ09B0319-0100. The reviewed PDF has
SHA-256
`f8c939dfba6ca6d6653e3bf713d6975fd570232840186b9f088fbe1b6f796427`.
No compatibility fixture, GNU source, or third-party assembler implementation
supplies production facts.

## Implemented facts

- All 203 Chapter 4.2 forms encode and decode, including B/W/L sizes, G/Q/S/Z
  formats, condition aliases, MOVDir variants, and all operand-free forms.
- The 5-bit general-address map covers size-dependent data registers, A0/A1,
  `[A0]`/`[A1]`, A/SB/FB-relative 8-, 16-, and 24-bit displacements, and
  16-/24-bit absolute memory. A/SB and absolute values are unsigned; FB and
  `dsp:8[SP]` are signed.
- Address extensions occur in syntax operand order, before immediate data;
  branch extensions occur last. Little-endian order is used throughout.
- The manual's instruction-indirect prefixes are emitted only by diagrams that
  permit them: `0x41` for source, `0x09` for one operand or destination, and
  `0x49` for both operands. Data-register and bit operands cannot use the
  prefix.
- Bit operands retain the complete three-bit bit number and concrete general
  bit address. `BTST:S` retains its distinct absolute-16 layout.
- Immediate tables implement the non-linear ADD, ADJNZ/SBJNZ, ROT, SHA, and SHL
  maps and their exact ranges. JMPS/JSRS special-page numbers, INT, LDIPL, and
  long shift counts have explicit bounds.
- Relative branches use target deltas from the instruction start. Jcc/JMP.B
  and JMP.W/JSR.W encode `delta - 1`; ADJNZ/SBJNZ encode `delta - 2`; JMP.S
  accepts `2..=9`. Absolute JMP.A/JSR.A targets are unsigned 24-bit values.
- Flag, control, DMA, and MOVA selector sets are distinct. LDC/STC include the
  documented SVP/VCT selectors that POPC/PUSHC reserve. POPM and PUSHM use
  their opposite register-list bit orders.
- Cross-size operations validate their actual source and destination classes:
  EXTS.B/EXTZ are byte-to-word, ADDX/CMPX/MOVX/SUBX target long data, long
  control transfers use long operands, SCCnd uses word operands, and MOVDir
  uses byte operands. MULEX, word multiply destinations, PUSHA, MOVA, and
  fixed-R1H shifts enforce their narrower manual subsets.

## Canonical decode policy

The manual states that `SBJNZ` and `ADJNZ` have the same opcode; SBJNZ negates
the IMM4 interpretation. Both spellings encode, and the shared bytes decode to
`ADJNZ`. Condition synonyms encode normally and decode to `LTU`, `NE`, `GEU`,
or `EQ` for the NC/NZ/C/Z pairs. Concrete non-minimal address widths decode
through `m32c.addr8`, `m32c.addr16`, or `m32c.addr24`, so clearing preserved
bytes and re-encoding still reproduces the original instruction.

## Verification

The test suite parses and validates all 203 reviewed graphical layouts, builds
an encodable sample for every form, decodes it deterministically, clears the
preserved encoding, and reproduces the bytes from structured operands. Every
shorter prefix of every sample is rejected for that form. Focused tests cover
address-width and signedness boundaries, all branch endpoints and PC biases,
indirect prefixes, selectors, register-list order, bit bounds, condition and
MOVDir fields, immediate maps, extension order, aliases, and invalid
instruction-specific operands. The generated inventory is checked
byte-for-byte against its checked-in artifact.

## Scope boundary

The declared mode is the M32C/80 architecture described by the pinned manual.
The `m16c` metadata alias is a selection convenience, not a claim that every
separate M16C-family revision or undocumented derivative is covered. Source
syntax, directives, pseudo expansion, relocation choice, relaxation, object
layout, and private encodings remain outside the crate.

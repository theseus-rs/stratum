# LatticeMico32 clean-source audit

The backend was audited against Lattice Semiconductor's official
*LatticeMico32 Processor Reference Manual*, December 2012:

- official PDF: <https://www.latticesemi.com/-/media/LatticeSemi/Documents/UserManuals/JL/LatticeMico32ProcessorReferenceManual38.ashx?document_id=51739>
- current official download SHA-256: `da6b033ad4e74dc67275bd22e597cf8559b3e032987ad39fa764927f161ac7cd`
- pinned December 2012 audit copy SHA-256: `ff76cd756d7efa47659f8fbc2b8abb45d2364c52c997e7bd91b2a56287522edb`
- copyright and document terms: PDF page 2
- programmer-model GPR and CSR tables: printed pages 7-9 and 27-29 (PDF
  pages 15-17 and 35-37)
- Chapter 5 formats and opcode lookup: printed pages 49-50 (PDF pages 57-58)
- pseudo-instruction mappings: printed page 51 (PDF page 59)
- public instruction descriptions: printed pages 52-88 (PDF pages 60-96)
- public instruction index: PDF pages 97-101

The manual remains copyrighted by Lattice Semiconductor. Stratum transcribes
only neutral machine facts and maintains its implementation independently
under `Apache-2.0 OR MIT`; source rights and implementation licensing are
separate `METADATA` records.

## Audit result

The manual's pseudo-instruction table says disassemblers show the underlying
machine instruction. Decode therefore canonicalizes `nop`, `ret`, `mv`, `not`,
`mvi`/`mvu`, and `mvhi` encodings to `addi`, `b`, `or`, `xnor`, `ori`, and
`orhi` as appropriate. The aliases remain accepted for encoding.

Printed page 49 defines the RR word as opcode, `Reg 0`, `Reg 1`, `Reg 2`, and
eleven mandatory zero bits. Printed page 50 assigns signed `div` to selector
`0x27` and signed `mod` to selector `0x35`. The backend maps those two selectors
through the same three-register `rX, rY, rZ` field order used by the manual's
described `divu` and `modu` forms. This is an encoding transcription from the
manual's own format and selector tables, not an inference from an assembler.

Selectors `0x2a` and `0x33` are explicitly reserved. The opcode table names the
`0x2b` class `raise`, but the public instruction-description sequence and index
enumerate only the fixed `break` (`0xac000002`) and `scall` (`0xac000007`)
exception instructions; they do not publish a general `raise` assembly syntax
or names for other payloads. The backend therefore recognizes those two fixed
forms and preserves all other `0x2b` words through raw `insn` rather than
inventing public machine facts.

Tests enumerate all 64 opcode selectors, exercise every supported named form,
and remove cached instruction bytes before asserting encode/decode round trips.
They also cover the signed 26-bit immediate boundaries, mandatory-zero shift
bits, five-bit CSR bounds, both fixed exception functions, reserved selectors,
representative unnamed `raise` payloads, all public register aliases, and every
named core/debug CSR.

Within the machine-code scope declared in the package README, this backend is
release-complete. No fixture or assembler implementation was used to fill the
table or field mappings.

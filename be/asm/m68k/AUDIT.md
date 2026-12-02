# MC68000 clean-source audit

The backend was audited against Motorola's 1992 *M68000 Family Programmer's
Reference Manual*:

- official NXP PDF: <https://www.nxp.com/docs/en/reference-manual/M68000PRM.pdf>
- SHA-256: `06e4864b78da0e815054cead9326b7ec9914661f240fd39a455f2061ff47c4e8`
- document identity and copyright: PDF page 2
- exact MC68000/MC68008 instruction inventory: Appendix A, Table A-3,
  printed pages A-12 to A-13 (PDF pages 608-609)
- base effective-address inventory: Appendix A, Table A-5, printed page A-16
  (PDF page 612)
- integer instruction formats and per-instruction EA tables: Section 4,
  PDF pages 106-298
- privileged instruction formats: Section 6, PDF pages 456-481

The manual remains copyrighted by Motorola. Stratum records only neutral
machine facts; its implementation is maintained separately under
`Apache-2.0 OR MIT`.

## Scope and result

The production mode is deliberately MC68000-only. Every Table A-3 mnemonic is
implemented, including all direction, size, register, autoupdate, and
instruction-specific effective-address forms. Table A-3 excludes MOVE from
CCR (MC68010 and later), RTD (MC68010 and later), MOVEC/MOVES, long
multiply/divide, bit fields, scaled/full extension words, and other later-family
instructions; those encodings remain raw.

The audit closed the prior functional gaps in MOVEP, MOVEM, EXG, CMPM, memory
shift/rotate, predecrement multiprecision/BCD operations, CCR/SR logical
immediates, MOVE to CCR, MOVE from/to SR, and MOVE USP. MOVEM uses a structured
register-list operand and reverses mask correspondence only for
register-to-memory predecrement, exactly as printed page 4-130 specifies.

Tests assert exact reference encodings for every formerly missing family,
directional MOVEM masks, special registers, indexed word/long selectors,
zero-displacement addressing, immediate and displacement boundaries, and
illegal EA combinations. An exhaustive sweep decodes every 16-bit primary word
with extension data; every structured result must re-encode without cached
bytes to the exact consumed byte sequence. Reserved and out-of-scope primary
words must remain losslessly available through `insn`.

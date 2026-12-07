# SPARC machine-code and provenance audit

Status: complete for the declared 166-signature SPARC V8/V9 union.

## Authoritative sources

- SPARC International, *The SPARC Architecture Manual, Version 8*, revision SAV080SI9308.
  - official publisher locator: <https://sparc.org/technical-documents/specifications/>
  - official artifact locator:
    <https://sparc.org/wp-content/uploads/2014/01/v8.pdf.gz>
  - reviewed PDF SHA-256:
    `af9b4db1d2d4a2eb5678694fe415ff7eed64964af0bb3ba2b36f6af3f2817c38`
  - reviewed source: Appendix F, Tables F-1 through F-7, printed pages 227-231, together with the
    corresponding instruction definitions.
- SPARC International, *The SPARC Architecture Manual, Version 9*, revision SAV09R1459912.
  - official publisher locator: <https://sparc.org/technical-documents/specifications/>
  - official artifact locator:
    <https://sparc.org/wp-content/uploads/2014/01/SPARCV9.pdf.gz>
  - reviewed PDF SHA-256:
    `72cd5534f2c5826cea3afa5a1b778ea289a0a7e3386f4f2cf0c3169714740d62`
  - reviewed source: normative Appendix A instruction definitions and Appendix E opcode maps,
    Tables 30-34.
- neutral manifest SHA-256:
  `feb3cca65c4816a4f66b909d5359941df0c81de8cc365658f11c3b10d0cfceb5`

The manuals remain subject to SPARC International's copyright and terms. Stratum independently
records only neutral interoperability facts: mnemonics, fixed words, primary selectors, condition
values, op3/opf assignments, operand shapes, field widths, alignment, mode availability, and byte
order. No manual prose, figures, or publisher implementation is copied. The manifest, verifier,
codec, adapter, and tests are first-party work under `Apache-2.0 OR MIT`.

## Exact scope

The 166 public signatures comprise:

- 6 fixed and conventional forms (`nop`, both returns, operand-less `restore`, `done`, `retry`);
- 19 integer-branch spellings, including the published carry/unsigned and always aliases;
- all 16 declared four-bit floating-point branch conditions and all 16 trap conditions;
- 41 integer table signatures: the selected V8 arithmetic/logical/multiply/divide/tagged group,
  three 32-bit and three V9 64-bit shifts, `save`, and parameterized `restore`;
- 21 selected integer, floating-point, FSR, and atomic memory signatures;
- 35 selected unary, binary, conversion, square-root, and comparison floating-point signatures;
- 11 directly implemented formats/aliases (`sethi`, `call`, `jmpl`, `flush`, `membar`, `rd`, `wr`,
  `rdpr`, `wrpr`, `mov`, and `cmp`); and
- one semantic raw 32-bit form, with `.word` and `.inst` aliases.

V9-only signatures are rejected in V8 mode. Floating-point operands are intentionally the common
lower f0-f31 register subset; double and quad operands enforce their architectural alignment.
Branches and calls expose byte displacements and therefore require four-byte alignment.

## Proof strategy

`spec/verify_manifest.py` reconstructs every public table signature from the production source,
requires exact ordered equality with the checked 167-line TSV (header plus 166 signatures), and
reports its digest. The unit tests independently assemble at least one typed instance of every
signature and remove cached bytes before re-encoding every structured decode.

The primary-selector Cartesian test covers all op2 values, every op3 value, every rd and rs1 field,
and canonical plus reserved boundary patterns for register, shift, and simm13 fields. It checks
4,721,676 complete words across V8 big-endian, V9 big-endian, and V9 little-endian modes. Every word
must decode as either a valid declared form or raw, lose its cached bytes, and re-encode exactly.
Separate tests cover truncation, source examples, all table rows, mode gating, register classes,
immediate boundaries, and raw range rejection.

## Explicit exclusions

Completeness applies only to the checked signature inventory. Annulled branch variants, predicted
branches, register-conditional branches, alternate address spaces, coprocessor operations,
conditional moves, multiply-wide conversions omitted from the table, CAS/CASX, prefetch, V9 upper
floating registers f32-f63, deferred-queue operations, implementation-dependent opcodes, and every
other instruction absent from the manifest are raw-only.

Execution semantics, trap effects, privilege policy beyond form availability, memory-model
behavior, implementation-specific ASRs, timing, source parsing, pseudo expansion, symbol
resolution, relocation selection, relaxation, and object-container layout are outside this codec.

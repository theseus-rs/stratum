# SystemZ machine-code and provenance audit

Status: complete for the declared 153-form IBM z/Architecture subset.

## Authoritative source

- IBM Corporation, *z/Architecture Principles of Operation*, Fourteenth Edition (May 2022),
  publication SA22-7832-13.
- official artifact:
  <https://www.ibm.com/docs/en/module_1678991624569/pdf/SA22-7832-13.pdf>
- reviewed PDF SHA-256:
  `87ca981964864012417fd6e259024f03bb3ba18b4d0309fdded7c74e6ded0d9a`
- reviewed sections: Chapter 5 instruction formats, the individual instruction definitions in
  Chapters 7 and 10, and Appendix B's instruction-by-mnemonic summary.
- neutral manifest SHA-256:
  `7c5eeea89dd8e2b5851234e5a8076302b19397f4612a95519ae7d124d14d0b4e`

IBM retains all rights in the manual, which is not redistributed in this repository. Stratum
independently records only neutral interoperability facts: mnemonics, format names, numeric opcode
assignments, field widths, signedness, displacement scaling, reserved fields, and the instruction
length rule. No prose, figures, or IBM implementation is copied. The checked manifest, verifier,
codec, adapters, documentation, and tests are first-party work licensed Apache-2.0 OR MIT.

## Exact declared scope

The 153 public forms contain 130 manual-listed assignments:

- 21 RR/I assignments;
- 28 RRE assignments;
- 9 RI and 11 RIL assignments;
- 25 RX, 2 RS, and 6 SI assignments; and
- 19 RXY, 4 RSY, and 5 SIY assignments.

Twenty additional public signatures are explicit first-party aliases/adapters: `nop`, `br`, `nopr`,
`brc`, `brcl`, `jg`, and fourteen short condition aliases. Three raw forms preserve the complete
architectural 16-, 32-, and 48-bit instruction containers. Alias encodings intentionally overlap
their underlying `bc`, `bcr`, `brc`, or `brcl` assignment; the decoder selects one documented
canonical spelling.

Addresses expose unsigned 12-bit or signed 20-bit displacements according to their format.
Relative branches expose byte displacement and require even alignment because the machine field is
in halfwords. Register 0 in a base/index field means no register and is therefore rejected as an
explicit address register. Structured registers must have a consistent `gpr` class, `r0`-`r15`
name, and index.

## Proof strategy

`spec/verify_manifest.py` parses every production definition, reconstructs the exact 154-line TSV
(header plus 153 forms), requires byte-for-byte equality with the checked manifest, and reports its
digest. When passed the official PDF it verifies the PDF digest, title, edition, publication number,
Appendix B markers, and each of the 130 mnemonic/opcode pairs.

Unit tests exhaust all 16,384 possible architectural two-byte instructions and establish the exact
partition of 5,136 structured versus 11,248 raw halfwords. A separate test exhausts all 65,536
possible first-two-byte combinations with the required 2-/4-/6-byte container and re-encodes each
without cached bytes. Format proofs enumerate every byte value independently in every operand byte,
all primary/final opcode selector values, reserved RRE bytes, sign boundaries, condition masks,
register pairs, base/index nibbles, displacement components, and a Cartesian set of cross-field
boundaries. Every case must decode, discard cached bytes, and reproduce the original bytes.

## Explicit exclusions

Completeness applies only to the checked manifest. All instructions absent from it are raw-only,
including the remaining general instructions, decimal, hexadecimal/binary/decimal floating-point,
vector, crypto, compression, transactional-execution, guarded-storage, timing, control, I/O,
facility-dependent, and implementation-defined assignments. Historical ESA/390-only availability,
facility discovery, execution semantics, condition-code effects, exceptions, privilege policy,
memory ordering, source-language pseudo expansion, symbol resolution, relocation selection,
relaxation, and object-container layout are outside this codec.

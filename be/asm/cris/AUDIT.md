# CRIS v32 machine-code and provenance audit

Status: complete for the declared CRIS v32 quick-immediate and variable-size register scope.

## Authoritative source

- Axis Communications AB, *ETRAX FS Designer's Reference*, 21 August 2007, CRIS v32 CPU.
- publisher locator:
  <https://www.axis.com/dam/public/41/22/b1/etrax-fs-designers-reference-en-US-34120.pdf>
- reviewed PDF SHA-256:
  `6bb9cb0d1c67c66f83129b2e33fc199f83074de435e3cc98c75ff5af91e3e88e`
- reviewed PDF size and extent: 8,069,357 bytes and 1,598 pages.
- reviewed pages: 53-55 (general instruction word, modes, sizes, and quick/register formats),
  96 (Table 2.32 quick-immediate assignments and Table 2.33 size selectors), 97 (Table 2.34
  variable-size register assignments and fixed `setf`/`clearf` rows), 179 (`nop` alias), and 191
  (`setf` flag layout).
- neutral manifest SHA-256:
  `dae52ad7e25dbf9c5266385b20c85166802858923545961870e51cd0d533129c`

The manual remains subject to Axis's copyright and terms. Stratum independently records only
neutral interoperability facts: assignment names, fixed bit patterns, size rules, operand order,
immediate ranges, condition values, register fields, and little-endian storage. No manual prose,
figures, or vendor implementation is copied. The manifest, verifier, codec, documentation, and
tests are first-party work under `Apache-2.0 OR MIT`.

## Exact scope

The checked TSV contains 36 pairwise-disjoint selector families:

- all 13 rows of Table 2.32: the 16 condition-code `bcc` spellings, `addoq`, `break`, and ten
  quick arithmetic, comparison, logical, bit-test, and shift families;
- all 23 rows of Table 2.34's variable-size register table: six byte/word extend families and
  seventeen byte/word/dword shift, multiply, bound, arithmetic, comparison, and logical families;
- the ACR operand contracts for `addoq` and the three-operand `addi` row; and
- `setf` and `clearf`, including the complete eight-bit architectural flag mask; `nop` is the
  zero-mask `setf` alias documented on page 179.

These selectors cover exactly 31,504 first words. The remaining 34,032 words use one exact raw
halfword form. Thus all 65,536 possible 16-bit words have a deterministic, lossless decode path.
The public form count is 37.

## Proof strategy

`spec/verify_manifest.py` pins the public PDF by byte size, page count, and SHA-256; extracts and
checks the reviewed table anchors; requires the exact 36-row source set; validates each 16-bit
pattern and size rule; proves pairwise disjointness; and exhaustively reproduces the structured/raw
word counts.

Rust tests exercise field boundaries, signed and unsigned immediates, every condition spelling,
all general registers, ACR class validation, all allowed sizes, flag aliases, raw validation,
truncated input, and wrong operand/register classes. The exhaustive test decodes every one of the
65,536 possible first words, removes cached bytes, and requires canonical re-encoding to reproduce
the original little-endian halfword.

## Explicit exclusions

Completeness is confined to Tables 2.32 and 2.34 plus the two reviewed flag rows and documented
`nop` alias. Other fixed-size register assignments, indirect and autoincrement addressing,
immediate extension words, memory operations, prefix instructions, jumps, special/support-register
operations beyond ACR, system instructions, multiword instructions, and legacy CRIS v0-v10
encodings are excluded. Excluded first words remain exactly preservable as raw halfwords; the codec
does not claim or infer their full architectural instruction length.

Instruction semantics, privilege checks, timing, source parser syntax, pseudo-operations, symbol
resolution, PC-relative address calculation, relocation selection, relaxation, and object-container
layout are outside this codec. Private or customer-defined encodings absent from the public manual
are also outside scope.

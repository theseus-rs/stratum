# IA-64 raw-bundle completeness and provenance audit

Status: complete for the declared 128-bit architectural bundle-container domain.

## Authoritative source

- Intel Corporation, *Intel Itanium Architecture Software Developer's Manual, Volume 3: Intel
  Itanium Instruction Set Reference*.
- Revision 2.3, May 2010, document number 323207.
- official Intel locator:
  <https://www.intel.fr/content/dam/www/public/us/en/documents/manuals/itanium-architecture-vol-3-manual.pdf>
- reviewed PDF SHA-256:
  `67cdd91b3d3781fc432fc1c2c1b31053d1f611ddc5064209431fc32029ffe6f2`.
- Chapter 4, Figure 4-1, printed page 3:293: one 128-bit aligned bundle consists of a five-bit
  template and three 41-bit instruction slots.

The manual remains subject to Intel's copyright and terms. The implementation records only neutral
container facts: total width, byte count, and bit-field widths/order. The Rust codec and tests are
first-party work under `Apache-2.0 OR MIT`; no external assembler or decoder supplies machine
facts.

## Exact scope

The backend's sole public form is a raw sixteen-byte bundle. Its domain is all 128-bit values, not
only architecturally valid combinations. This intentional choice preserves reserved templates,
reserved slot encodings, and implementation-specific values without interpreting them.

Input conventions are aliases of the same form:

- zero operands produce the zero bundle;
- one operand supplies the little-endian aggregate value available through the signed IR integer;
- two operands supply independent low and high unsigned 64-bit halves; and
- sixteen operands supply all bytes independently and cover the complete `2^128` domain.

Decoding consumes exactly sixteen bytes, emits sixteen byte operands, and marks the result raw and
noncanonical. Removing cached bytes therefore exercises the sixteen-byte encoder.

## Proof strategy

The proof test places every one of the 256 byte values at every one of the sixteen independent byte
positions, encodes, decodes, removes cached bytes, and re-encodes exactly. Since the production
mapping is the Cartesian concatenation of those sixteen independent byte conversions, this proves
the full `256^16 = 2^128` bundle domain without infeasible enumeration.

Additional tests cover zero, `i128::MAX`, both `u64::MAX` halves, the all-`0xa5` byte form, every
invalid operand count, negative/out-of-range values, preserved-encoding width, all truncated input
lengths from zero through fifteen, and exact consumption of one bundle when trailing bytes exist.

## Explicit exclusions

No individual A/I/M/F/B/L/X instruction assignment is structured. Template legality, stop bits,
slot-to-unit mapping, extended two-slot instructions, predicates, completers, relocations, bundle
scheduling, execution semantics, and fault behavior are outside the declared raw-container scope.

Source parsing, directives, symbol resolution, relaxation, instruction grouping, and
object-container layout belong to other layers.

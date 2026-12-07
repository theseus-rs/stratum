# MMIX clean-room audit

The backend was checked against Donald E. Knuth's official MMIX materials:

- opcode reference: <https://cs.stanford.edu/~knuth/mmop.html>
- reviewed opcode-page SHA-256:
  `1efcf02f295230c543080330c85c949023640db7fd30e2353ab290a2f009dd8e`
- frozen MMIXware 1.0 source (2013-10-17):
  <https://cs.stanford.edu/~knuth/programs/mmix-20131017.tgz>
- reviewed MMIXware archive SHA-256:
  `aa64c4b9dc3cf51f07b330791f8ce542b0ae8a1132e098fa95a19b31350050b4`
- relevant public-domain files: `mmixal.w` (operation grammar, opcode table,
  aliases, special registers, relative-field construction) and `mmix-doc.w`
  (machine legality and instruction semantics)

Knuth's MMIXware page expressly places all programs in the book in the public
domain. The separate opcode web page is used for neutral names and encoding
facts only. Stratum's independently maintained implementation is licensed
`Apache-2.0 OR MIT`; source rights and implementation rights are recorded
separately in `METADATA`.

## Coverage

The official opcode page assigns all 256 opcode-byte values. MMIXAL exposes
148 genuine symbolic operation names because it selects immediate (`I`) and
backward (`B`) opcode variants from operand kinds and relative direction. It
also defines the two aliases `SET` and `LDA`. The backend contains those exact
150 symbolic forms and accounts for all 256 opcode selectors.

Tests prove that every symbolic form encodes and canonically decodes at both
ends of its fields, and that every opcode byte selects a documented operation.
They separately cover signed forward/backward branch and jump boundaries,
register-versus-immediate selection, all five rounding modes, all 32 special
register selectors, MMIX's idiosyncratic forms, aliases, and rejected reserved
operand patterns. Invalid operand patterns remain losslessly available through
the raw form without being assigned invented semantics.

Relative branch, `PUSHJ`, `GETA`, and `JMP` operands at this backend layer are
signed tetrabyte displacements. Symbol resolution and conversion from source
addresses are frontend responsibilities.

Source parsing, directives, pseudo-operation expansion other than the two
documented instruction aliases, relaxation, relocation selection, and object
layout are outside this backend's machine-code completeness claim.

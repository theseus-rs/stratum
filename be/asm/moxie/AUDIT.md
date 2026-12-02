# Moxie clean-room audit

The backend's neutral instruction facts were checked against Anthony Green's
public Moxie architecture reference:

- public reference: <http://moxielogic.org/blog/pages/architecture.html>
- page revision: updated 2014-12-29; HTTP `Last-Modified` 2019-12-15
- reviewed copy SHA-256:
  `2cb64f51e171967c63f2e22406d9d9c5cca833c6e2bdd28c68a2400d1e0f792a`
- relevant sections: Registers and Instruction Set

The reference remains copyrighted by its author. Stratum transcribes only
neutral instruction names, fixed opcode bits, operand fields, immediate widths,
and byte-order facts. The implementation is independently maintained under
`Apache-2.0 OR MIT`; source rights and implementation rights are recorded
separately in `METADATA`.

## Coverage

The public instruction section contains exactly 68 named encoding entries:
54 form-1 entries, four form-2 entries, and ten form-3 entries. The checked-in
table contains the same 68 entries. Tests encode and decode every entry at both
ends of each register/immediate field, reject register indices and immediate
values that cannot fit their fields, and prove lossless decoding and re-encoding
for all 65,536 possible first instruction words in both documented byte orders.

The reference states that unallocated opcode space executes as `bad`; Stratum
does not invent names or semantics for those bit patterns. It preserves them
through the raw `insn` form. For branch forms, the structured immediate is the
signed 10-bit encoded word-displacement field; relocation and address
resolution remain frontend responsibilities.

Source parsing, directives, pseudo-instruction expansion, relaxation,
relocation selection, object layout, and private encodings are outside this
backend's machine-code completeness claim.

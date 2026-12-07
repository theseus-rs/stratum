# BPF machine-code audit

The declared eBPF scope was checked against the current IETF standard and its
authoritative instruction registry:

- IETF RFC 9669, *BPF Instruction Set Architecture (ISA)*, October 2024:
  <https://www.rfc-editor.org/rfc/rfc9669.txt>
  - reviewed text SHA-256:
    `54f2d19798d73937befd63ebf7fa65f1a2f1d4a5be29404fb641ca73bb8a1469`
- IANA, *BPF Instructions*, updated 2024-11-22:
  <https://www.iana.org/assignments/bpf-instructions/bpf-instructions.xml>
  - reviewed XML SHA-256:
    `7c1ade2ac0d174bc9ff01efc5ca95c0de4d14a991407ca92971565ea7d9e3449`
  - checked-in neutral selector manifest SHA-256:
    `b3fe97996e309dc7b3865401db4c58445b306c432f358a6f42d2d0d3e7d1393a`

The standards material remains subject to its publisher's terms. Stratum uses
it only for neutral facts: opcode and selector values, field widths, reserved
zeros, register bounds, byte order, and instruction lengths. The implementation
and its independently expressed tests are first-party work licensed under
`Apache-2.0 OR MIT`.

## Coverage

The backend exposes 172 forms. Of those, 170 are semantic assignments defined
by RFC 9669: 72 arithmetic/byte-swap forms, 28 load/store forms, 20 atomic
forms, and 50 jump/call forms. The remaining two forms preserve arbitrary
64-bit and 128-bit instruction bytes.

The IANA export contains 168 rows. One is the non-semantic second slot of a
wide instruction, leaving 167 semantic registry rows. RFC 9669 Section 5.2
also defines three sign-extending memory loads (`MEMSX` B/H/W) that are absent
from the initial IANA export, and the fourth orthogonal 2-bit size selector
(`BPF_MEMSX | BPF_DW`, `0x99`) completes the 4-size `MEMSX` matrix for
compatibility spelling round-trips.
from that initial registry export. Thus the normative union contains exactly
170 semantic assignments. The checked-in five-column manifest transcribes all
168 IANA selector rows without descriptions, and a test decodes and
structured-reencodes every semantic row plus the three RFC-only `MEMSX` rows.

Additional tests cover every table-defined form, both documented byte orders,
all seven wide-immediate subtypes, all three call subtypes, field boundaries,
registers r0 through r10, malformed wide second slots, reserved fields, and
unassigned selectors. Unknown or malformed bytes are preserved as `insn` or
`insn128`; they are never assigned invented semantics.

## Explicit exclusions

The completeness claim is for RFC 9669 eBPF machine instructions in `bpfel`
and `bpfeb` byte order. Classic cBPF is not a separate target. Platform-specific
extensions that are not registered by IANA or defined by RFC 9669, including
the register-call encoding sometimes called `callx`, remain raw.

Source parsing, directives, pseudo-instruction expansion, verifier policy,
helper-function catalogs, relocation selection, relaxation, and object-container
layout are outside the codec's scope.

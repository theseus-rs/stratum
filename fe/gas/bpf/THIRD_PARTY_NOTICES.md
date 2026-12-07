# Third-party notices

This crate (`stratum_gas_bpf`) implements a GAS-facing eBPF operand parser and instruction
encoder. Its Rust source, documentation, and tests are first-party Stratum work licensed under
`Apache-2.0 OR MIT` alongside the companion backend audit record
([be/asm/bpf/AUDIT.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/bpf/AUDIT.md)).

Neutral eBPF instruction-encoding facts (opcodes, register fields, and immediate/offset widths)
were independently transcribed from the public IETF specification and IANA registry:

- IETF RFC 9669, *BPF Instruction Set Architecture (ISA)*, October 2024
  (<https://www.rfc-editor.org/rfc/rfc9669.txt>, SHA-256
  `54f2d19798d73937befd63ebf7fa65f1a2f1d4a5be29404fb641ca73bb8a1469`).
  Copyright (c) 2024 IETF Trust and the persons identified as the document authors. All rights
  reserved. Subject to BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents
  (<https://trustee.ietf.org/license-info>).
- IANA, *BPF Instructions* registry, updated 2024-11-22
  (<https://www.iana.org/assignments/bpf-instructions/bpf-instructions.xml>, SHA-256
  `7c1ade2ac0d174bc9ff01efc5ca95c0de4d14a991407ca92971565ea7d9e3449`).

No RFC prose, XML descriptions, or third-party code are redistributed; only neutral hardware
opcode/field/width facts are recorded.

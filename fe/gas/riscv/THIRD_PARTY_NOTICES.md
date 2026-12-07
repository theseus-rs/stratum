# Third-party notices

## RISC-V International Instruction Set Manual

RISC-V instruction encodings, bit masks, field widths, CSR addresses, and architectural legality facts in this crate were derived directly from the official RISC-V International specification:

- **Title**: *The RISC-V Instruction Set Manual* (Unprivileged, Privileged, Profiles, and Debug/Trace)
- **Publisher**: RISC-V International
- **Copyright**: Copyright (c) RISC-V International
- **Release tag**: `riscv-isa-release-4c5188d-2026-12-04` (2026-12-04)
- **Official URL**: <https://github.com/riscv/riscv-isa-manual/releases/download/riscv-isa-release-4c5188d-2026-12-04/riscv-spec.pdf>
- **Verified PDF SHA-256**: `ad2d0f0ad9c8864f4a1d7277883fad5782336b540aa6bd6047a50a13b32ce801`

The upstream manual is a copyrighted specification owned by RISC-V International and licensed under Creative Commons Attribution 4.0 International (<https://creativecommons.org/licenses/by/4.0/>), provided "AS-IS" without warranties of any kind (per CC-BY-4.0 Section 5). Stratum records only uncopyrightable bare hardware encoding facts (opcodes, bit masks, operand bit positions, CSR addresses, and architectural legality)—no manual prose or diagrams are copied or redistributed—and RISC-V International does not endorse Stratum or its use of the specification.

The Stratum GAS frontend implementation, documentation, and tests in this crate are first-party work licensed under `Apache-2.0 OR MIT`.

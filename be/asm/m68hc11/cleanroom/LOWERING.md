# M68HC11 neutral-token lowering

This package lowers the 316 forms in
`docs/provenance/cleanroom/m68hc11.toml`. All fixed opcode and prebyte sequences
come from that manifest; extension bytes follow the order shown by each form's
documented token sequence.

| Token | Canonical typed operand | Range and byte order |
| --- | --- | --- |
| `ii`, `mm` | `Operand::Immediate` | unsigned 8-bit |
| `jj:kk` | `Operand::Immediate` | unsigned 16-bit, high byte first |
| `dd` | `Operand::Memory` for data addresses; `Operand::Expression` for the source-recorded direct target | unsigned 8-bit |
| `hh:ll` | `Operand::Memory` for data addresses; `Operand::Expression` for the source-recorded absolute target | unsigned 16-bit, high byte first |
| `ff` | `Operand::Memory` with canonical base register `x` or `y` as stated by the form | unsigned 8-bit displacement |
| `rr` | `Operand::Expression` containing an already-resolved displacement from the following instruction | signed 8-bit |

Direct and extended memory operands have no base or index register, scale one,
and an integer displacement. Indexed operands require exactly the documented
`x` or `y` base, no second index, scale one, and an integer displacement.
Symbolic and relocation-bearing expressions remain the responsibility of the
assembly fixup layer and are rejected by this concrete machine codec.

Eight source-listed alias forms share encodings. Decode selects the first
manifest form as the canonical spelling: `lsl`/`lsld` over `asl`/`asld`, `bcc`
over `bhs`, and `bcs` over `blo`. Encoding accepts every recorded alias by its
own mnemonic and form opcode.

Completion count: **316 lowered, 0 blocked**. No bit-position inference is
involved: every operand is represented by one or two complete extension bytes
explicitly named in the neutral source record.

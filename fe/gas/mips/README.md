# `stratum_gas_mips`

GNU Assembler (GAS) compatible MIPS operand parser and **byte-identical** instruction encoder
for the Stratum assembly frontend.

This crate follows the `stratum_gas_x86` crate as its structural template: it turns a mnemonic
plus raw MIPS operand text into exactly the machine-code bytes `mips-linux-gnu-as` (2.47) emits
for a core MIPS32/MIPS64 instruction set, targeting **big-endian** (`mips`, not `mipsel`).
See [`THIRD_PARTY_NOTICES.md`](https://github.com/theseus-rs/stratum/blob/main/fe/gas/mips/THIRD_PARTY_NOTICES.md)
and [`be/asm/mips/AUDIT.md`](https://github.com/theseus-rs/stratum/blob/main/be/asm/mips/AUDIT.md)
for Tier 2 clean-room black-box provenance details.

## What it provides

- **`parse_operands`**: parses the operand text following a mnemonic into a typed
  `Vec<Operand>`. Registers are written `$name` (both numeric `$0`..`$31` and the ABI names
  `$zero`/`$at`/`$v0`/`$a0`/`$t0`/`$s0`/`$ra` etc.), immediates and shift amounts are bare
  expressions, and memory operands use the GAS form `offset($base)`.
- **`encode`**: `encode(mnemonic, operands) -> Result<Vec<u8>>` produces the byte-identical
  big-endian 32-bit instruction word.
- **`encode_with_relocs`**: returns the same bytes plus relocation requests for symbolic
  jumps (`R_MIPS_26`), branches (`R_MIPS_PC16`), and split address and GP/GOT operands.
- **`Register` / `RegClass` / `Mem` / `Operand` / `RelocKind`**: the typed operand and
  relocation model.

The crate is `#![no_std]` (with `alloc`), performs no indexing or panics, and matches the
workspace lint policy.

## Fixtures and the `.set` requirement

GAS reorders and macro-expands by default. The checked-in fixtures in
`fixtures/gas/mips/insn/` were assembled with `.set noreorder`, `.set nomacro`, and
`.set noat` at the top, so each line is the RAW single-instruction encoding (no delay-slot
reordering, no macro expansion, no `$at` scratch use). Each fixture line is
`HEXBYTES<TAB>INSTRUCTION`, where `HEXBYTES` is the instruction word in big-endian byte order.

## Covered core (byte-identical vs `mips-linux-gnu-as` 2.47, big-endian)

- `nop`: no operands (`sll $0,$0,0`)
- `sll`, `srl`, `sra`: `rd, rt, sa` (shift amount `0`..`31`)
- `rotr`: `MIPS32r2` `rd, rt, sa` (shift amount `0`..`31`); the composed frontend gates it on
  an architecture directive that enables `MIPS32r2` or later
- `add`, `addu`, `sub`, `subu`, `and`, `or`, `xor`, `nor`, `slt`, `sltu`: `rd, rs, rt`
- `addi`, `addiu`, `slti`, `sltiu`: `rt, rs, imm16` (signed/unsigned `-32768`..`65535`)
- `andi`, `ori`, `xori`: `rt, rs, imm16` (unsigned `0`..`65535`)
- `lui`: `rt, imm16` (unsigned `0`..`65535`)
- `j`, `jal`: `target` (absolute aligned target, with `R_MIPS_26` for symbols)
- `beq`, `bne`, zero comparisons, and comparison pseudo-branches support symbolic targets.
  The pipeline resolves same-section local targets and retains external PC16 relocations.
- `lw`, `sw`, `lb`, `sb`, `lh`, `sh`: `rt, offset($base)` (signed offset `-32768`..`32767`)
- `jr`: `rs`
- `jalr`: `rs` (links `$ra`, requires `rs != $ra`) · `rd, rs` (requires `rd != rs`)
- `move`: `rd, rs` (= `or rd, rs, $zero`, the form GAS emits under `.set nomacro`)
- `li`: `rt, imm` for `-32768`..`32767` (= `addiu rt,$zero,imm`) and `32768`..`65535` (= `ori
  rt,$zero,imm`)

## Deferrals

- General instruction scheduling and out-of-range branch relaxation are not implemented.
- Multi-instruction assembler macros are deferred: `li` for constants outside
  `-32768`..`65535` (which GAS expands to `lui`+`ori` or a single `lui` when the low half is
  zero), and `la`. Only the single-instruction `li` forms above are covered.
- Coprocessor, floating-point, multiply/divide (`mult`, `div`, `mflo`, ...), branch, and
  trap instructions are out of the core set.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

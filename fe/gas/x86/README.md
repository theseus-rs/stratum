# `stratum_gas_x86`

GNU Assembler (GAS) compatible AT&T-syntax x86-64 operand parser and **byte-identical**
instruction encoder for the Stratum assembly frontend.

This crate is the **reusable per-ISA template** for the GAS-compatible frontend: it turns a
mnemonic plus raw AT&T operand text into exactly the machine-code bytes GNU `as` 2.47 emits,
and is structured so later ISA families can copy its layout.

## What it provides

- **`parse_operands`**: parses the AT&T operand text following a mnemonic into a typed
  `Vec<Operand>`. Registers are `%name`, immediates `$expr`, and memory operands use the GAS
  AT&T form `disp(base,index,scale)` (including RIP-relative `sym(%rip)`).
- **`encode`**: `encode(mnemonic, operands) -> Result<Vec<u8>>` produces byte-identical x86-64
  machine code, choosing REX prefixes, ModRM/SIB bytes, displacement sizing (disp8 vs disp32),
  immediate sizing, the `0x66` operand-size prefix, and RIP-relative encoding exactly as GAS
  does.
- **`encode_with_relocs`**: preserves simple symbolic immediates and memory displacements as
  exact `R_X86_64_8`/`16`/`32`/`32S`/`64` relocation requests.
- **`Register` / `RegClass` / `Mem` / `Operand`**: the typed operand model.

The crate is `#![no_std]` (with `alloc`), performs no indexing or panics, and matches the
workspace lint policy. The operand-size of an instruction is taken from an explicit AT&T size
suffix (`b`/`w`/`l`/`q`) when present, otherwise inferred from a register operand.

## Covered core (byte-identical vs GNU `as` 2.47)

The covered forms are exercised against the checked-in fixtures in
`fixtures/gas/x86_64-linux-gnu/insn/`, every entry of which was produced by the local GNU `as`.

| Mnemonic | Covered forms |
| --- | --- |
| `nop`, `ret`/`retw`/`retq`, `leave` | no operands (`retw` carries the GNU x86-64 operand-size override) |
| `push`, `pop` | register (16-bit, 64-bit); `push` also accepts constant or symbolic immediates |
| `mov` / `movb`/`movw`/`movl`/`movq` | reg,reg · imm,reg · imm,mem · reg,mem · mem,reg (all four widths) |
| `movabs` | imm64,reg64 |
| `add`/`or`/`and`/`sub`/`xor`/`cmp` (+ `b`/`w`/`l`/`q`) | reg,reg · reg,mem · mem,reg · imm,reg · imm,mem (all four widths) |
| `test` (+ suffixes) | reg,reg · imm,reg · imm,mem (all four widths) |
| `xchg` (+ suffixes) | reg,reg, including the accumulator `90+r` short form |
| `inc`, `dec` (+ suffixes) | register (all four widths) |
| `lea` (+ `w`/`l`/`q`) | mem,reg |
| `call`, `jmp` | rel32 to a symbolic / PC-relative target |

Memory operands cover base, base+index+scale, index-only, RIP-relative, displacement-only
absolute addresses, and numeric or symbolic displacements, with GAS-faithful disp8/disp32
selection. The general-purpose registers
`%al`/`%ax`/`%eax`/`%rax` through `%r15` (with their `b`/`w`/`d` variants) and `%rip` are
modelled.

## Deferred (documented follow-ups)

These are valid x86 but outside this first byte-identical core:

- The legacy high-byte registers `%ah`/`%bh`/`%ch`/`%dh`.
- 32-bit address-size memory operands (`(%eax)`, which need the `0x67` prefix) and segment
  overrides.
- `inc`/`dec` and `xchg` with memory.
- Indirect `call`/`jmp` (`call *%rax`), conditional jumps, shifts, multiplies, string ops,
  SSE/AVX, and the rest of the x86 opcode space.
- Target-specific symbolic-immediate modifiers outside the modeled relocation set.
- The pathological `xchg %eax,%eax` / `xchg %rax,%rax` self-exchange special cases.

Full x86 coverage is a documented follow-up; this crate delivers a correct byte-identical core
plus the parser/encoder framework.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

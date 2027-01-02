# GNU Assembler (GAS) compatibility

Stratum ships a **GAS-compatible assembly frontend** that lives *alongside* the canonical
Stratum assembly surface (`fe/asm/*`). Its goal is **byte-identical** output versus GNU `as`
(**GNU Binutils 2.47**). Full object-file byte identity is verified for supported x86-64 ELF
inputs (`object_identity: Complete`). Five other families have byte-identical ELF smoke
objects (`object_identity: Partial`): AArch64, ARM, M68K, MIPS and RISC-V. Eleven
families ship relocation emitters (`relocations: Partial`), and all 74 GNU `as` CPU families in
`stratum_gas_golden` are `SeededCore` (`instructions: Partial`; 73 active Binutils 2.47 oracle
targets verified via `oracle/verify-fixtures.sh --strict`, plus `nios2`, which upstream binutils
removed prior to 2.47 and which is validated against its public specification and `qemu-nios2`).

This document describes the GAS frontend layer, what is currently byte-identical, how it is
tested, and what remains.

## Architecture

```text
GAS source (.s)
      |
      v
+-------------------------------------------------------------+
|  fe/gas  (the GAS-compatible frontend layer)                |
|                                                             |
|  lexer ──► macros ──► conditionals ──► directives ──► layout|
|  (tokens) (expand)    (.if/.else)      (build AsmModule)     |
|     │         │            │                │           │   |
|     └── expr (operands/conditions) ─────────┘           │   |
|                                                         │   |
|  pipeline (stratum_gas): composes the passes ───────────┘   |
+-------------------------------------------------------------+
      |  AsmModule + Layout (+ seeded ISA instruction encodings)
      v
   emit (stratum_gas_emit): GAS-faithful multi-arch ELF/COFF/Mach-O/a.out/Wasm writer
      |
      v
   byte-identical x86-64 ELF .o & multi-arch ELF parity  ==  GNU as 2.47 output
```

The frontend reuses the neutral `stratum_asm::AsmModule` IR, so the GAS path joins the same
`AsmModule → OIR → object` chain as the rest of Stratum.

## Crates (`fe/gas/*`)

ISA-adapter rows describe each crate's syntax surface, not a compatibility grade. The
`SeededCore` / `OracleCaptured` / `Pending` registry below is authoritative. The 11 core
passes (`lexer`, `expr`, `symbols`, `directives`, `macros`, `conditionals`, `cfi`, `layout`,
`golden`, `harness`, `conformance`), `stratum_gas_emit`, all 74 per-ISA adapters (26 Tier 1
`public-specification` families recording bare hardware facts only + 48 Tier 2 audited
`cleanroom-black-box` families), the all-ISA `stratum_gas` pipeline, and the `stratum_gas_as`
CLI are publishable (all 88 `fe/gas/*` crates).

| Crate                                        | Role                                                                                                                   |
|----------------------------------------------|------------------------------------------------------------------------------------------------------------------------|
| `stratum_gas_lexer`                          | GAS-faithful tokenizer, value decoders, per-target `Syntax` policy                                                     |
| `stratum_gas_expr`                           | GAS expression parser + evaluator (exact GAS precedence and `-1`/`1` truth values) and lowering to `stratum_asm::Expr` |
| `stratum_gas_symbols`                        | GAS symbol model / table (reuses `stratum_oir` binding/kind/flags)                                                     |
| `stratum_gas_directives`                     | Statement parser + directive engine building `AsmModule`; pluggable `InstructionEncoder` hook                          |
| `stratum_gas_macros`                         | `.macro`/`.irp`/`.irpc`/`.rept`/altmacro expansion (source-to-source)                                                  |
| `stratum_gas_conditionals`                   | `.if`/`.ifdef`/`.ifc`/`.ifeqs`/`.else`/`.elseif`/`.endif` conditional assembly                                         |
| `stratum_gas_cfi`                            | CFI state machine (`.cfi_*`) + `.file`/`.loc` line-table model                                                         |
| `stratum_gas_layout`                         | Two-pass layout + relaxation seam (`InstructionSizer`) + constant folding + fixup generation                           |
| `stratum_gas_aarch64`                        | AArch64 GAS operand parser; compatibility status is registry-defined |
| `stratum_gas_alpha`                          | Alpha GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_arc`                            | ARC GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_arm`                            | ARM GAS operand parser; compatibility status is registry-defined |
| `stratum_gas_avr`                            | AVR GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_bfin`                           | Blackfin GAS statement adapter; compatibility status is registry-defined |
| `stratum_gas_bpf`                            | BPF GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_cr16`                           | CR16 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_cris`                           | CRIS `criself` GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_crx`                            | CRX GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_csky`                           | CSKY GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_d10v`                           | D10V GAS packet adapter; compatibility status is registry-defined |
| `stratum_gas_d30v`                           | D30V GAS packet adapter; compatibility status is registry-defined |
| `stratum_gas_dlx`                            | DLX GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_epiphany`                       | Epiphany GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_fr30`                           | FR30 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_frv`                            | FR-V GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_h8300`                          | H8/300 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_ft32`                           | FT32 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_hppa`                           | HPPA/PA-RISC GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_ia64`                           | IA-64 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_ip2k`                           | IP2K GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_iq2000`                         | IQ2000 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_kvx`                            | KVX GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_lm32`                           | LM32 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_loongarch`                      | LoongArch GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_m32c`                           | M32C GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_m32r`                           | M32R GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_m68hc11`                        | M68HC11/M68HC12 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_m68k`                           | M68K GAS operand parser; compatibility status is registry-defined |
| `stratum_gas_mcore`                          | MCore GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_mep`                            | MeP GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_metag`                          | MetaG GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_microblaze`                     | MicroBlaze GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_mn10200`                        | MN10200 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_mn10300`                        | MN10300/AM33 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_mt`                             | Morpho MT GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_mips`                           | MIPS GAS operand parser; compatibility status is registry-defined |
| `stratum_gas_mmix`                           | MMIX GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_moxie`                          | Moxie GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_msp430`                         | MSP430 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_nds32`                          | Andes NDS32 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_nios2`                          | Altera Nios II GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_ns32k`                          | NS32K GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_or1k`                           | OpenRISC 1000 (OR1K) GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_pdp11`                          | PDP-11 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_pj`                             | PicoJava GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_ppc`                            | PowerPC GAS operand parser; compatibility status is registry-defined |
| `stratum_gas_pru`                            | TI PRU GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_riscv`                          | RISC-V GAS operand parser; compatibility status is registry-defined |
| `stratum_gas_rl78`                           | Renesas RL78 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_rx`                             | Renesas RX GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_s12z`                           | NXP S12Z GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_s390`                           | IBM Z/SystemZ GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_score`                          | Sunplus S+core GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_sh`                             | SuperH GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_sparc`                          | SPARC GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_spu`                            | IBM Cell SPU GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_tic30`                          | TI TMS320C30 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_tic4x`                          | TI TMS320C4x GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_tic54x`                         | TI TMS320C54x GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_tic6x`                          | TI TMS320C6x GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_tilegx`                         | Tilera TILE-Gx GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_tilepro`                        | Tilera TILEPro GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_v850`                           | Renesas V850 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_vax`                            | DEC VAX GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_visium`                         | Visium GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_wasm`                           | WebAssembly GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_x86`                            | AT&T x86-64 operand parser + byte-identical instruction encoder                                                        |
| `stratum_gas_xgate`                          | Freescale XGATE GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_xstormy16`                      | Sanyo XStormy16 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_xtensa`                         | Xtensa GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_z80`                            | Z80 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_z8k`                            | Zilog Z8000 GAS operand adapter; compatibility status is registry-defined |
| `stratum_gas_emit`                           | GAS-faithful ELF64 `ET_REL` object writer                                                                              |
| `stratum_gas` (`fe/gas/pipeline`)            | Composes the passes: `assemble(source, target, options) → (AsmModule, Layout, diagnostics)`                            |
| `stratum_gas_as` (`fe/gas/as`)               | Drop-in `as`-compatible CLI (`stratum-gas-as`)                                                                         |
| `stratum_gas_golden` / `stratum_gas_harness` / `stratum_gas_conformance` | Golden fixture format, byte comparison, conformance corpus parser, and run-and-compare driver |

## The `stratum-gas-as` CLI

`stratum-gas-as` implements `-o`, `-I`, source-order `.include`, `--defsym SYM=VAL`, `--64`, ordered
`-W`/`--warn`/`--no-warn`/`--fatal-warnings`, `-Z`, `--elf-stt-common=no`, `@file` response
files, multiple inputs, and stdin (`-`). `--target` selects the architecture and container.
The GNU `wasm32-elf` target emits ELF; `wasm32-unknown-unknown` emits native WebAssembly.
ARM accepts `-mthumb`, `-march=armv7-a`, and supported Cortex-A CPUs. MIPS accepts
the architecture names recognized by `.module arch=`. RISC-V accepts compact
`-march` profiles such as `rv32imac` and `rv64gc` and the corresponding `-mabi`
values, including `ilp32` and `lp64d`. The AVR driver accepts
`-mmcu=avr2`, `-mmcu=avr3`, and `-mmcu=avr5`. C-SKY defaults
to CK800 and accepts `-mcpu=ck860f -mhard-float`. See `stratum-gas-as --help` for the
other recognized options. Parsing a tuning option does not imply full target-specific behavior.

## What is byte-identical today

- **x86-64 ELF object container**: ELF64 `ET_REL` for programs built from sections, data directives
  (`.byte` / `.word` / `.long` / `.quad` / `.ascii` / `.asciz` / `.string` / `.string8` /
  `.string16` / `.string32` / `.string64` / `.float` / `.double` / `.dc.s` / `.dc.d` / `.zero` /
  `.skip`/…), the `.struct` / `.offset` absolute-section symbol mechanism (`*ABS*` symbols +
  location counter), symbols (`.globl` / `.local` / `.weak` / `.set` / `.size` / `.type`/…), and
  alignment. Section ordering, the symbol table ordering (locals before globals, `sh_info`), string
  tables, `.note.GNU-stack`, `.note.gnu.property`, padding, and the ELF/section headers all match
  GNU `as` 2.47 byte-for-byte across 30 original `fixtures/gas/x86_64-linux-gnu/emit/*.o`
  fixtures and `sample.manifest`. A GNU `as` 2.45 object also checks sharing of string-table
  suffixes across symbols.
- **Multi-architecture ELF smoke parity**: the pipeline compares entire objects, including
  padding, section and symbol tables, attributes and relocations. The AArch64, ARM and
  RISC-V smoke objects use GNU `as` 2.47. Additional [2.46.1 references](provenance/object-fixtures.md)
  cover M68000, MIPS32r2, Thumb local branches, external calls and branch widening,
  and RV32/RV64 compressed instruction selection, local and external branch
  relocation, long-branch expansion, scoped architecture changes, PIC address
  loads, TLS references, paired PC-relative relocations and relaxable alignment.
  These examples do not establish whole-family parity.
- **x86-64 instructions**: a core instruction set (`mov`, `add`/`sub`/`and`/`or`/`xor`/`cmp`,
  `push`/`pop`, `lea`, `inc`/`dec`, `test`, `xchg`, `call`/`jmp` rel32, `nop`/`ret`/`leave`,
  `movabs`, …) in AT&T syntax with exact REX/ModRM/SIB/displacement/immediate selection.
  Instruction-bearing `.text` programs (including symbolic relocations) emit a byte-identical
  object.
- **Seeded core instruction encoders (74 / 74 families)**: all 74 GNU `as` CPU families in
  `stratum_gas_golden` are `SeededCore` with committed first-party fixtures (6,214 instructions
  total) replayed instruction-by-instruction against production adapters and through the CLI
  driver. Every active Binutils
  2.47 target (73 families, 6,164 instructions) is verified byte-for-byte against the
  source-stripped `stratum-gas-oracle:2.47` Docker oracle via `oracle/verify-fixtures.sh --strict`;
  `nios2` (removed upstream prior to Binutils 2.47, 50 instructions) retains full Stratum backend,
  GAS adapter, and `qemu-nios2` execution validation.
- **ISA-family registry**: `stratum_gas_golden` tracks all 74 GNU `as` CPU families: 74
  `SeededCore`, 0 `OracleCaptured`, and 0 `Pending`, with rubric axes honestly reflecting verified
  parity (`instructions`: 74 `Partial`; `relocations`: 11 `Partial`, 63 `NotStarted`;
  `object_identity`: 1 `Complete`, 5 `Partial`, 68 `NotStarted`; `fully_compliant_count()`: 0).

## Testing & CI

- **Golden fixtures** are generated offline by real GNU `as` and checked in under
  `fixtures/gas/`. The byte-identity tests live **in-crate** and compare Stratum's output to
  the checked-in reference bytes — **CI runs no assembler**.
- **ISA golden integration tests**: `cargo test -p stratum_gas -p stratum_gas_as --test isa_golden`
  exercises both the direct encoders and each registry triple through the driver. The latter
  reads each emitted ELF, COFF, or a.out object and compares its text bytes, including MIPS
  section padding. C-SKY raw instruction words use the oracle's fetch-order halfword notation.
  A separate executable test in `fe/gas/as/tests/cli.rs` compares the entire file for
  every checked-in `emit/*.o` reference.
- All `fe/gas/*` crates are workspace members, so the existing CI steps (`cargo test --workspace`
  and the workspace coverage gate) cover and gate them automatically. No CI workflow change is
  required.
- To regenerate golden manifests (developers, offline, using `stratum-gas-oracle:2.47` or cross `as`): `scripts/gen-golden.sh`.
- To re-validate all 73 active GNU `as` 2.47 instruction fixtures against the offline Docker oracle: `oracle/verify-fixtures.sh --strict`.

## Deferred / roadmap

- **Relocations**: extend symbolic operands, local fixups and per-architecture REL/RELA emission.
- **Full x86 instruction set** (memory ALU forms, conditional/indirect jumps, shifts, mul,
  string ops, SSE/AVX, 32-bit address size, segment overrides).
- **Full per-ISA rubric expansion**: expanding seeded instruction subsets into complete target
  relocation models, target-specific directives, driver option parity, and end-to-end object
  byte identity across all 74 families.
- **Debug info**: expand cross-target byte comparisons for `.eh_frame` and `.debug_line`.
- **Other object formats**: extend whole-object comparisons beyond ELF to each family's
  default format.

## Relationship to the canonical surface

The canonical Stratum assembly parser/printer (`fe/asm/*`) and IR remain unchanged; the GAS
layer is purely additive and reuses the shared `stratum_asm`/`stratum_oir` model.

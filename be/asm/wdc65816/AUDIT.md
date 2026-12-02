# W65C816S codec audit

## Scope and clean-source rule

This audit covers the instruction codec in `be/asm/wdc65816/**`. Architecture
facts were checked only against the official public WDC datasheet identified
below. Implementation and validation behavior were checked only from
first-party Stratum code and package tests. No compatibility fixture, captured
assembler output, GNU/binutils or other external implementation, or third-party
instruction table was inspected or used.

The WDC publication is copyrighted reference material. It contributes only
neutral interface facts: opcode assignments, addressing fields, byte order,
status-controlled instruction length, aliases, and numeric ranges. No WDC
software, prose, diagram, or generated artifact is included. The Rust codec and
tests are first-party Stratum work under `Apache-2.0 OR MIT`. These external and
first-party records remain separate in `METADATA.provenance`.

## Exact public source

- The Western Design Center, Inc., *W65C816S Datasheet*.
- Version date: March 13, 2024.
- Official locator:
  <https://www.westerndesigncenter.com/wdc/documentation/w65c816s.pdf>
- SHA-256:
  `b9177e1b045d2c8a801d1b23619abb4e5b29b88868fa491df7296dbc0b13447e`
- Relevant sections:
  - Section 2.8, emulation/native compatibility and fixed emulation M/X state;
  - Section 3.5, the 24 addressing modes, especially 3.5.7 absolute long and
    3.5.9 block move;
  - Tables 5-1, 5-4, and 5-5, instruction inventory and opcode/address-mode
    matrices;
  - Sections 6.3.2 and 6.3.3 with Tables 6-1 and 6-2, mnemonic aliases, operand
    syntax, signed/unsigned constant precision, and forced address widths;
  - Sections 7.8 and 7.18, all-mode opcode behavior, M/X limitations, and the
    block-move destination-bank byte.

The source is publicly downloadable from WDC, but it is not relicensed as
MIT/Apache-2.0. Only the neutral facts above are represented in this package.

## Completeness proof

The datasheet lists 92 operations and fills every position in the 16-by-16
opcode matrix. The package contains one definition for each first byte from
`00` through `FF`; there are no undocumented/raw decode slots. `WDM` at `42` is
retained as the documented two-byte reserved instruction.

The exhaustive source-matrix test independently records all 16 mnemonic rows
and all 16 internal addressing-mode rows derived from Table 5-4. It requires
every opcode definition to match its source mnemonic, mode, opcode identity,
and default encoded length. A second exhaustive test decodes both a representative
operand and an all-zero operand for every opcode, verifies every truncated
prefix, verifies exact consumption with a trailing byte, removes the cached
encoding, and requires canonical re-encoding to reproduce the original bytes.
This all-zero pass is important: it proves that forced absolute and long forms
do not collapse to shorter direct forms merely because their numeric value is
small.

Where Table 5-4 uses the `JMP` spelling for a long form, the mnemonic rows are
normalized to the canonical `JML`/`JSL` names identified by Table 6-1. The
Table 5-4 spellings remain accepted encoder aliases and are covered separately.

The public `INSTRUCTIONS` constant contains three representative smoke entries.
It is not the completeness source; the reviewed 256-entry codec and exhaustive
tests are.

## Typed operand and addressing policy

| Datasheet form | Canonical Stratum representation |
| --- | --- |
| implied | no operands |
| accumulator `A` | register `a`, class `wdc65816`, index 0 |
| direct/direct-X/direct-Y | `MemoryOperand` with displacement and optional X/Y index |
| forced absolute/long and indexed variants | target-specific mode plus value and canonical index register |
| direct/absolute indirect variants | target-specific mode preserving brackets, parentheses, and index |
| fixed 8-bit immediate | `Operand::Immediate` |
| M/X-controlled 8-bit immediate | `Operand::Immediate` |
| M/X-controlled 16-bit immediate | target-specific `imm16` containing the immediate |
| relative/relative-long | signed resolved displacement in `Operand::Immediate` |
| PEA address | 16-bit expression |
| block move | two immediates in logical source, destination order |

Unforced direct expressions select the smallest instruction form able to carry
the value. Target-specific forms force a particular addressing width. All
multi-byte integer fields are little-endian.

Block move has intentionally different logical and physical orders. The public
operand order is source bank, destination bank; Section 3.5.9 specifies machine
bytes as opcode, destination bank, source bank. Decode and encode are exhaustive
in both directions, and Section 7.18's statement that the second byte becomes
the Data Bank Register provides an independent check.

## Emulation/native and M/X state

Section 7.8 states that every opcode functions in both operating modes. The
codec therefore does not gate opcodes by mode. Encoding differences arise only
for immediate operands controlled by status bits M and X:

- `emulation` mode fixes M=X=1 and therefore uses one operand byte;
- native target feature `m16` represents M=0 for ADC/AND/BIT/CMP/EOR/LDA/ORA/SBC
  immediate forms;
- native target feature `x16` represents X=0 for CPX/CPY/LDX/LDY immediate
  forms;
- without either width hint, decode keeps its backward-compatible 8-bit
  default;
- without a known mode, encode retains its prior value-based byte/word
  inference and accepts explicit `imm16`;
- a 16-bit `m16`/`x16` immediate request in emulation mode is rejected as
  contradictory.

Word-width decode consumes three instruction bytes, emits `imm16`, and records
the applicable `m16` or `x16` predicate. The codec does not attempt control-flow
analysis of REP, SEP, or PLP; callers must update target state when those
instructions change the runtime flag values.

Other emulation/native differences concern vectors, stack/register behavior,
and execution semantics; they do not change opcode assignment or addressing
bytes and are outside this instruction codec.

## Aliases, boundaries, and raw policy

Mnemonic matching is case-insensitive. The encoder accepts the aliases in
Table 6-1: `BLT`, `BGE`, `CMA`, `DEA`, `INA`, `TAD`, `TAS`, `TDA`, `TSA`, and
`SWA`. It also accepts `JMP` and `JSR` when the operand forces the corresponding
long `JML` or `JSL` form. Decode always emits the reviewed WDC canonical name.

Numeric field boundaries follow Section 6.3.3's signed/unsigned two's-
complement constant model:

- byte fields: `-128..=255`;
- word fields: `-32768..=65535`;
- 24-bit fields: `-8388608..=16777215`;
- 8-bit relative displacement: `-128..=127`;
- 16-bit relative displacement: `-32768..=32767`.

Every endpoint and the adjacent rejected value is tested. Relative fields are
strictly signed because the datasheet defines `r` and `rl` as signed
displacements.

Since every opcode is documented, the decoder never emits a raw instruction.
The one `raw` metadata form is an encoder-only byte-emission escape hatch.
`insn`, `.byte`, `.db`, `.inst`, and `db` accept nonempty immediate/expression
lists and reject registers, memory, target-specific operands, empty lists, and
out-of-range bytes.

## Release assessment

- Exact source identity, locator, sections, and hash: **pass**.
- 256/256 opcode and addressing-mode matrix: **pass**.
- Emulation/native byte semantics and explicit native M/X decode state:
  **pass**.
- Canonical lowering, alias, block-move order, truncation, and range behavior:
  **pass**.
- Package-local MIT/Apache-2.0 provenance separation: **pass**.

The family is complete enough for the global release manifest for the March
13, 2024 W65C816S datasheet baseline, within the parser, relocation, state-flow,
timing, and execution exclusions stated above.

## Verification (2026-07-10)

- `cargo fmt -p stratum_asm_wdc65816 -- --check`: pass;
- `cargo test -p stratum_asm_wdc65816`: 16 passed, 0 failed;
- `cargo clippy -p stratum_asm_wdc65816 --all-targets -- -D warnings`: pass;
- `RUSTDOCFLAGS="-D warnings" cargo doc -p stratum_asm_wdc65816 --no-deps`:
  pass;
- `cargo llvm-cov -p stratum_asm_wdc65816 --summary-only`: 100.00% functions,
  100.00% lines, 94.37% regions;
- `bash scripts/audit-licenses.sh`: pass, including clean-source manifests,
  provenance/source separation, and oracle target inventory;
- global provenance manifest JSON parse and scoped whitespace/diff check: pass.

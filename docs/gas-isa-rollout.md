# GAS ISA rollout template & licensing policy

This is the contributor-facing, repeatable process for taking one GNU `as` ISA family from a
"smoke" stub to **byte-identical GNU `as` compatibility** with full regression coverage. It
operationalizes the program goal described in [`docs/gas-compatibility.md`](gas-compatibility.md)
and is gated by the per-family Definition-of-Done rubric encoded in
[`fe/gas/golden/src/isa.rs`](../fe/gas/golden/src/isa.rs).

## Definition of Done (per family)

A family is complete only when **all seven rubric axes** in `Rubric` (`fe/gas/golden/src/isa.rs`)
are `AxisState::Complete`:

| Axis | Meaning |
| --- | --- |
| `instructions` | Full instruction-set encoding parity with GNU `as`. |
| `relocations` | Relocation selection/emission parity. |
| `directives` | Target-specific directive parity (on top of the shared directive engine). |
| `driver` | `stratum-gas-as` accepts the family's targets/options like GNU `as`. |
| `object_identity` | Output object is **byte-for-byte identical** to GNU `as` (ELF first). |
| `negatives` | Error/warning text and exit codes match where fixtures require. |
| `coverage` | 100% line/function coverage for the family crates. |

Progress is visible in the registry (`GAS_ISA_FAMILIES`) and asserted by
`fe/gas/pipeline/tests/isa_golden.rs`. Never advance a rubric axis that is not backed by a
committed golden fixture or test.

## The rollout steps

For family `<isa>`:

1. **Derive the instruction table** in `be/asm/<isa>` from an approved source (see policy below).
   Replace raw/round-trip-only forms with structured encoders. Update `INSTRUCTION_FORMS` and the
   `TableProvenance` `source`/`license`/`baseline` fields to cite the approved source.
2. **Implement the GAS surface** in `fe/gas/<isa>`: replace the stub `encode` with a real operand
   parser (registers, addressing modes, immediates, relocation operators) and target directives.
3. **Wire dispatch**: register the backend in `be/asm/targets/src/lib.rs` + `Cargo.toml`, and add
   the family to driver target selection (`fe/gas/as`). Follow `be/asm/README.md` "Adding Or
   Extending A Backend".
4. **Generate golden fixtures offline** with the matching cross `as` (binutils baseline pinned in
   `targets/isa-support.toml`) via [`scripts/gen-golden.sh`](../scripts/gen-golden.sh). Commit a
   byte-exact object manifest and grow the per-category corpus
   (`insn/ directives/ expr/ macros/ cond/ cfi/ sections/ symbols/ errors/`). Promote the
   lightweight `fixtures/gas/<isa>/insn/core.txt` smoke checks to full object manifests.
5. **Reach 100% coverage** for the family crates; fixture-driven tests must exercise every table
   row and error path under the workspace coverage gate.
6. **Advance the rubric** in `fe/gas/golden/src/isa.rs` (NotStarted → Partial → Complete per axis)
   and update `targets/isa-support.toml` notes + `docs/gas-compatibility.md`.

Sequence families flagship-first (x86, aarch64, arm, riscv, mips, ppc, s390, sparc, m68k), then
mid-tier, then the long tail of GAS-only micro-ISAs.

## Golden oracle model

- GNU `as` is run **offline**, never in CI. Its byte output is captured into checked-in fixtures
  under `fixtures/gas/<isa>/`; CI only *replays* committed fixtures against the Stratum pipeline.
- Pin the binutils version (`[baselines].binutils` in `targets/isa-support.toml`). Record the
  generating command in each manifest (`generated_by`).
- Byte identity is strict: match GNU `as` relaxation, alignment/nop padding, section ordering,
  symbol-table layout, and default relocation choices — not just opcode bytes.

## Licensing & provenance policy

Stratum must remain MIT/Apache-licensable. Therefore:

- **GNU `as` is a black-box byte oracle only.** Use its *output* (captured into fixtures).
  **Never read or derive from its source** for instruction tables, operand models, or first-party
  code.
- **Approved derivation sources for tables:**
  1. **Pinned official publisher ISA specifications** (recording only uncopyrightable bare
     hardware encoding facts with verified official URLs and SHA-256 digests; restrictive-rights
     or third-party-mirror manuals are prohibited in Tier 1 and require Tier 2 clean-room
     implementation).
  2. **First-party Stratum implementation notes and generated tables** checked in under the
     workspace license.
  3. **Two-team clean-room black-box specifications (`cleanroom-black-box`, adopted 2026-12-02)**
     for legacy/specialty families, publishable under `Apache-2.0 OR MIT` when accompanied by
     `be/asm/<family>/AUDIT.md`, crate-level `THIRD_PARTY_NOTICES.md`, and workspace license files.
- **Restrictive-rights manual crates are not publishable.** Keep affected `be/asm/*`, companion
  `fe/gas/*`, and `emu/*` crates `publish = false` and tracked in `docs/provenance/` until
  re-derived from a pinned official publisher specification (bare hardware encoding facts only) or
  rewritten under Tier 2 `cleanroom-black-box`.
- **No first-party source file may cite restricted-license assembler source as provenance.**
  Every backend's `TableProvenance` must separate source rights from Stratum's `Apache-2.0 OR MIT`
  implementation license; `cleanroom-black-box` crates must explicitly reference their `AUDIT.md`
  and `cleanroom-black-box` policy.

# `stratum_asm_targets`

Aggregate assembly target backend registry for Stratum.

This crate is the compatibility facade over the 83 per-ISA backend crates under
[`be/asm/`](https://github.com/theseus-rs/stratum/blob/main/be/asm/README.md). It selects and
dispatches to every ISA family tracked in
[`targets/isa-support.toml`](https://github.com/theseus-rs/stratum/blob/main/targets/isa-support.toml)
without requiring callers to depend on each family crate individually.

## What it provides

- **`ALL_FAMILIES`**: the ordered slice of all 83 modeled `IsaFamily` values.
- **`AnyTargetBackend`** (aliased as **`StaticTargetBackend`**): an enum wrapping every per-ISA
  backend plus `Other(SeedTargetBackend)` and implementing `stratum_asm::TargetBackend`.
- **`backend_for_family`**: selects the concrete `AnyTargetBackend` for an `IsaFamily` (returning
  an empty `SeedTargetBackend` for `IsaFamily::Other`).
- **`metadata_for_family` and `all_family_metadata`**: expose `FamilyMetadata` (aliases, modes,
  features, operand kinds, provenance, and checked-in instruction-form counts).
- **Re-exports**: `FamilyMetadata`, `OperandKind`, `SeedTargetBackend`, `StaticInstructionDef`,
  and `TableProvenance` from `stratum_asm`.

### Coverage scope

Coverage depth varies by ISA family while every registry family provides checked-in byte-lossless
round-trip coverage (all 83 per-ISA `be/asm/*` crates and this `stratum_asm_targets`
aggregate facade are publishable under `Apache-2.0 OR MIT`: 28 Tier 1 `public-specification`
backends recording only uncopyrightable bare hardware encoding facts from copyrighted official
specifications + 55 Tier 2 `cleanroom-black-box` backends):

- **x86**: 5,170-form encoder/decoder (`13` core baseline forms + `5,156` table-driven legacy,
  REX, ModRM/SIB, VEX, EVEX, SSE/AVX/AVX2/AVX-512, system, and x87 forms from Intel SDM
  `325462-093US` and AMD64 APM Vol. 3 `24594` Rev. 3.39) plus first-party 1–15-byte raw fallback.
- **`AArch64` & Arm**: 4,994-form A64 (`4,993` structured + `1` raw) and 2,223-form A32/T16/T32
  (`1,099` A32 + `83` T16 + `1,038` T32 + `3` raw) tables derived directly from bare hardware
  encoding facts in `ARM DDI 0487` Issue `M.d` plus lossless raw word fallback.
- **RISC-V**: 911-form RV32/RV64/C/V/Z* table (`897` unique regular forms + `12` aliases + `2`
  raw) derived directly from bare hardware encoding facts in *The RISC-V Instruction Set Manual*
  (`riscv-isa-release-4c5188d-2026-12-04`) plus raw preservation.
- **PowerPC**: 306-form scalar fixed-point, branch, CR, trap, system-call, and SPR/MSR table
  (`305` structured forms + `1` raw) derived directly from OpenPOWER Foundation *Power ISA
  Version 3.1C*.
- **`SystemZ` & PA-RISC**: checked-in official specification-derived encoders and decoders (IBM
  `z/Architecture Principles of Operation` `SA22-7832-13` and HP PA-RISC 1.1) plus raw word
  round trips.
- **SPARC / SPARC64**: complete checked coverage for its 166-signature V8/V9 union plus raw
  32-bit word round trips.
- **WebAssembly**: variable-length `wasm32` / `wasm64` instruction encoders and decoders for core,
  bulk-memory, SIMD128, and atomic forms (W3C WebAssembly Core 2.0 and official W3C proposals)
  plus raw byte round trips.
- **Other Tier 1 public-specification & 8-/16-bit families**: neutral official-specification
  codecs with raw byte fallback (AVR, Blackfin, BPF, CRIS, H8/300, Hexagon, IA-64, LM32, M32C,
  M32R, M68HC11, M68k, MicroBlaze, MMIX, Moxie, MSP430, SuperH, WDC 65C816, and Z80).
- **Tier 2 two-team clean-room black-box families (55 crates)**: independently authored from
  neutral Team A specs (`docs/provenance/cleanroom/<family>.toml`) and black-box oracle
  verification (`alpha`, `arc`, `cr16`, `crx`, `csky`, `d10v`, `d30v`, `dlx`, `epiphany`, `fr30`,
  `frv`, `ft32`, `i8085`, `ip2k`, `iq2000`, `kvx`, `loongarch`, `m6800`, `m6805`, `m6809`,
  `mcore`, `mcs48`, `mcs51`, `mep`, `metag`, `mips`, `mn10200`, `mn10300`, `mos6502`, `mt`,
  `nds32`, `nios2`, `ns32k`, `or1k`, `pdp11`, `pj`, `pru`, `rl78`, `rx`, `s12z`, `score`, `spu`,
  `tic30`, `tic4x`, `tic54x`, `tic6x`, `tilegx`, `tilepro`, `v850`, `vax`, `visium`, `xgate`,
  `xstormy16`, `xtensa`, `z8k`; see `docs/provenance/README.md`).

Third-party specification notices are collected in
[THIRD_PARTY_NOTICES.md](https://github.com/theseus-rs/stratum/blob/main/be/asm/targets/THIRD_PARTY_NOTICES.md).

## Example

```rust
use stratum_asm::{AsmModule, Instruction, IsaFamily, TargetBackend};
use stratum_asm_targets::{ALL_FAMILIES, backend_for_family, metadata_for_family};
use stratum_oir::TargetSpec;

let backend = backend_for_family(IsaFamily::X86);
let meta = metadata_for_family(IsaFamily::X86);
assert_eq!(backend.family(), meta.family);
assert!(ALL_FAMILIES.contains(&IsaFamily::X86));

let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
let nop = module.intern("nop")?;
let bytes = backend.encode_instruction(&module, &Instruction::new(1, nop))?;
assert_eq!(bytes, [0x90]);

let (decoded, consumed) = backend
    .decode_instruction(&mut module, &bytes)?
    .expect("nop decodes");
assert_eq!(consumed, 1);
assert_eq!(module.resolve(decoded.mnemonic)?, "nop");
# Ok::<(), stratum_asm::Error>(())
```

## Features

This crate is `#![no_std]` (using `alloc`) and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

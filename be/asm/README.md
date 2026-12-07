# Assembly Backends

`be/asm` contains Stratum's checked-in instruction backends. Each per-family crate implements
`stratum_asm::TargetBackend` for one `IsaFamily`; `be/asm/targets` is the aggregate facade that
selects and dispatches to those concrete backends.

The neutral assembly model lives in `ir/asm` (`stratum_asm`). It owns `AsmModule`, sections,
symbols, expressions, instructions, operands, fixups, `InstructionEncoding`, and the
`TargetBackend` trait. The crates in this directory translate between that neutral instruction
model and target bytes. They do not own source syntax or object container layout: canonical
assembly parsing lives under `fe/asm`, the GNU Assembler compatible surface lives under
`fe/gas`, and ELF, Mach-O, PE/COFF, and Wasm container details live in OIR and `be/object`.

The current backend registry models 83 ISA families. All 84 crates under `be/asm/` are
publishable: 28 Tier 1 public-specification backends (recording only uncopyrightable bare
hardware encoding facts from copyrighted official specifications), 55 Tier 2 audited two-team
clean-room black-box codecs, and the aggregate `stratum_asm_targets` facade. Some backends
include lossless raw
byte/word preservation alongside canonical smoke forms. The family README, `AUDIT.md`, and
`METADATA` record the support scope and provenance for each backend.

## Layout

```text
be/asm/
  <family>/                Per-ISA backend crate.
    Cargo.toml
    README.md              Family-specific support notes.
    src/lib.rs             Backend implementation, metadata, encode/decode logic.
    src/table.rs           Optional generated or fixture-derived tables.
    src/generated.rs       Optional generated checked-in tables.
  targets/                 Aggregate facade over every modeled family backend.
    Cargo.toml
    README.md
    src/lib.rs

targets/isa-support.toml   Machine-readable support registry and policy notes.
```

Every family crate follows the same public shape:

- `Backend`: a small backend value implementing `stratum_asm::TargetBackend`.
- `backend()`: constructor used by callers and the aggregate facade.
- `METADATA`: `FamilyMetadata` with aliases, modes, features, operand kinds, provenance, and
  instruction-form count.
- `INSTRUCTION_FORMS`: the checked-in form count reported by `Backend::instruction_count()`.
- Optional `INSTRUCTIONS`: compatibility seed forms for callers that inspect smoke tables.

All crates in this directory are `#![no_std]`; crates use `alloc` when variable-sized data is
needed and enable `std` only for tests.

## Crates

`targets/isa-support.toml` is the source of truth for aliases, pointer widths, object formats,
baselines, and policy notes. `be/asm/targets/src/lib.rs` is the source of truth for the aggregate
dispatch surface.

| Directory    | Crate                    | Family                            |
|--------------|--------------------------|-----------------------------------|
| `aarch64`    | `stratum_asm_aarch64`    | AArch64                           |
| `alpha`      | `stratum_asm_alpha`      | DEC Alpha                         |
| `arc`        | `stratum_asm_arc`        | ARC                               |
| `arm`        | `stratum_asm_arm`        | Arm/Thumb                         |
| `avr`        | `stratum_asm_avr`        | AVR                               |
| `bfin`       | `stratum_asm_bfin`       | Blackfin                          |
| `bpf`        | `stratum_asm_bpf`        | BPF/eBPF                          |
| `cr16`       | `stratum_asm_cr16`       | CR16                              |
| `cris`       | `stratum_asm_cris`       | CRIS                              |
| `crx`        | `stratum_asm_crx`        | CRX                               |
| `csky`       | `stratum_asm_csky`       | C-SKY                             |
| `d10v`       | `stratum_asm_d10v`       | Mitsubishi D10V                   |
| `d30v`       | `stratum_asm_d30v`       | Mitsubishi D30V                   |
| `dlx`        | `stratum_asm_dlx`        | DLX                               |
| `epiphany`   | `stratum_asm_epiphany`   | Adapteva Epiphany                 |
| `fr30`       | `stratum_asm_fr30`       | Fujitsu FR30                      |
| `frv`        | `stratum_asm_frv`        | Fujitsu FR-V                      |
| `ft32`       | `stratum_asm_ft32`       | FT32                              |
| `h8300`      | `stratum_asm_h8300`      | Renesas H8/300                    |
| `hexagon`    | `stratum_asm_hexagon`    | Qualcomm Hexagon/QDSP6            |
| `i8085`      | `stratum_asm_i8085`      | Intel 8085                        |
| `ia64`       | `stratum_asm_ia64`       | Intel IA-64 / Itanium             |
| `ip2k`       | `stratum_asm_ip2k`       | Ubicom/Scenix IP2K                |
| `iq2000`     | `stratum_asm_iq2000`     | Vitesse/Sitera IQ2000             |
| `kvx`        | `stratum_asm_kvx`        | Kalray KVX                        |
| `lm32`       | `stratum_asm_lm32`       | LatticeMico32                     |
| `loongarch`  | `stratum_asm_loongarch`  | LoongArch                         |
| `m32c`       | `stratum_asm_m32c`       | Renesas M32C                      |
| `m32r`       | `stratum_asm_m32r`       | Renesas/Mitsubishi M32R           |
| `m6800`      | `stratum_asm_m6800`      | Motorola 6800                     |
| `m6805`      | `stratum_asm_m6805`      | Motorola 6805                     |
| `m6809`      | `stratum_asm_m6809`      | Motorola 6809                     |
| `m68hc11`    | `stratum_asm_m68hc11`    | Motorola/Freescale 68HC11/68HC12  |
| `m68k`       | `stratum_asm_m68k`       | Motorola 68000 family             |
| `mcore`      | `stratum_asm_mcore`      | Motorola MCore                    |
| `mcs48`      | `stratum_asm_mcs48`      | Intel MCS-48 / 8039               |
| `mcs51`      | `stratum_asm_mcs51`      | Intel MCS-51 / 8051               |
| `mep`        | `stratum_asm_mep`        | Toshiba MeP                       |
| `metag`      | `stratum_asm_metag`      | Imagination MetaG                 |
| `microblaze` | `stratum_asm_microblaze` | Xilinx MicroBlaze                 |
| `mips`       | `stratum_asm_mips`       | MIPS                              |
| `mmix`       | `stratum_asm_mmix`       | MMIX                              |
| `mn10200`    | `stratum_asm_mn10200`    | Matsushita/Panasonic MN10200      |
| `mn10300`    | `stratum_asm_mn10300`    | Matsushita/Panasonic MN10300/AM33 |
| `mos6502`    | `stratum_asm_mos6502`    | MOS 6502                          |
| `moxie`      | `stratum_asm_moxie`      | Moxie                             |
| `msp430`     | `stratum_asm_msp430`     | MSP430                            |
| `mt`         | `stratum_asm_mt`         | Morpho Technologies MT/MRISC      |
| `nds32`      | `stratum_asm_nds32`      | Andes NDS32                       |
| `nios2`      | `stratum_asm_nios2`      | Altera/Intel Nios II              |
| `ns32k`      | `stratum_asm_ns32k`      | National Semiconductor NS32K      |
| `or1k`       | `stratum_asm_or1k`       | OpenRISC 1000 (OR1K)              |
| `parisc`     | `stratum_asm_parisc`     | PA-RISC                           |
| `pdp11`      | `stratum_asm_pdp11`      | PDP-11                            |
| `pj`         | `stratum_asm_pj`         | picoJava                          |
| `powerpc`    | `stratum_asm_powerpc`    | PowerPC                           |
| `pru`        | `stratum_asm_pru`        | TI PRU                            |
| `riscv`      | `stratum_asm_riscv`      | RISC-V                            |
| `rl78`       | `stratum_asm_rl78`       | Renesas RL78                      |
| `rx`         | `stratum_asm_rx`         | Renesas RX                        |
| `s12z`       | `stratum_asm_s12z`       | NXP/Freescale S12Z                |
| `score`      | `stratum_asm_score`      | Sunplus S+core                    |
| `sparc`      | `stratum_asm_sparc`      | SPARC/SPARC64                     |
| `spu`        | `stratum_asm_spu`        | IBM Cell SPU                      |
| `superh`     | `stratum_asm_superh`     | Renesas SuperH                    |
| `systemz`    | `stratum_asm_systemz`    | IBM Z / System z                  |
| `targets`    | `stratum_asm_targets`    | Aggregate facade                  |
| `tic30`      | `stratum_asm_tic30`      | TI TMS320C30                      |
| `tic4x`      | `stratum_asm_tic4x`      | TI TMS320C4x                      |
| `tic54x`     | `stratum_asm_tic54x`     | TI TMS320C54x                     |
| `tic6x`      | `stratum_asm_tic6x`      | TI TMS320C6x                      |
| `tilegx`     | `stratum_asm_tilegx`     | Tilera TILE-Gx                    |
| `tilepro`    | `stratum_asm_tilepro`    | Tilera TILEPro                    |
| `v850`       | `stratum_asm_v850`       | Renesas V850                      |
| `vax`        | `stratum_asm_vax`        | DEC VAX                           |
| `visium`     | `stratum_asm_visium`     | Visium                            |
| `wasm`       | `stratum_asm_wasm`       | WebAssembly                       |
| `wdc65816`   | `stratum_asm_wdc65816`   | WDC 65C816                        |
| `x86`        | `stratum_asm_x86`        | x86                               |
| `xgate`      | `stratum_asm_xgate`      | Freescale XGATE                   |
| `xstormy16`  | `stratum_asm_xstormy16`  | Sanyo XStormy16                   |
| `xtensa`     | `stratum_asm_xtensa`     | Xtensa LX                         |
| `z80`        | `stratum_asm_z80`        | Zilog Z80                         |
| `z8k`        | `stratum_asm_z8k`        | Zilog Z8000                       |

## Current Aggregate API

`stratum_asm_targets` is the compatibility entry point for callers that do not want to depend on
a single backend crate. It exposes:

- `ALL_FAMILIES`: the 83 modeled `IsaFamily` values in aggregate dispatch order.
- `AnyTargetBackend`: an enum with one variant per modeled family plus `Other`.
- `StaticTargetBackend`: a compatibility alias for `AnyTargetBackend`.
- `backend_for_family(family)`: returns an `AnyTargetBackend` wrapping the selected concrete
  backend. `IsaFamily::Other(_)` returns an empty seed backend.
- `metadata_for_family(family)`: returns the family `METADATA`; `Other(_)` returns empty
  placeholder metadata.
- `all_family_metadata()`: returns metadata for all modeled families in `ALL_FAMILIES` order.

Code that already knows its target family can depend directly on that family crate and call
`stratum_asm_<family>::backend()`.

## Architecture

The assembly path is split by responsibility:

```text
frontend source or object bytes
        |
        v
stratum_asm::AsmModule
        |
        | TargetBackend::encode_instruction / decode_instruction
        v
be/asm/<family>::Backend
        |
        v
stratum_asm::ObjectLowering
        |
        v
stratum_oir::ObjectModule
        |
        v
be/object/{elf,macho,pe,wasm}
```

Lowering calls a target backend to turn `Instruction` items into bytes before OIR object
emission. `ObjectLowering` uses `InstructionEncoding.bytes` directly when present, then falls
back to `TargetBackend::encode_instruction`.

Raising decodes executable section bytes through the selected backend. A decoded instruction
stores its original bytes in `InstructionEncoding` so an ASM/OIR round trip can preserve target
bytes even when the structured form is incomplete. If a backend returns `Ok(None)`,
`ObjectLowering` emits one `AsmItem::OpaqueBytes` byte and continues.

## Design

The backend design is data-oriented and loss-preserving:

- **Bytes are first-class.** Backends preserve decoded bytes and usually accept raw `.inst`,
  `insn`, `.byte`, `.short`, `.word`, or family-specific raw forms for unsupported structured
  encodings.
- **Structured encoders are incremental.** Stable or fixture-covered forms get checked-in
  operand validation and encoding logic; reserved or vendor-specific encodings can still
  round-trip as raw data where the backend supports that width.
- **Target facts stay separate from object facts.** `AsmTarget` carries `IsaFamily`, optional
  mode/features, and optional `TargetSpec`. `TargetSpec` carries OIR facts such as
  `Architecture`, `Endianness`, and `PtrWidth`.
- **Metadata is API.** Aliases, modes, features, operand kinds, provenance, and form counts are
  exposed through `FamilyMetadata`.
- **The aggregate facade is explicit.** Adding a family requires an enum variant and match arms
  in `stratum_asm_targets`, keeping dispatch coverage visible.
- **The registry controls policy.** `targets/isa-support.toml` records modeled families,
  baseline toolchain policy, aliases, widths, object formats, and notes.

## Relationship To GAS

`be/asm` is not the GAS compatibility registry. It provides reusable target byte backends for
the neutral ASM/OIR path. The GAS-compatible frontend under `fe/gas` has its own source-syntax
adapters, fixture registry, and byte-identity goals.

Every one of the 74 GNU `as` CPU families tracked by `fe/gas/golden/src/isa.rs` has a
corresponding `be/asm/<family>` backend crate (with GNU key aliases mapping `i386` → `x86`,
`hppa` → `parisc`, `ppc` → `powerpc`, `s390` → `systemz`, `sh` → `superh`, and `wasm32` → `wasm`).
The remaining 9 backends in `be/asm` (`i8085`, `m6800`, `m6805`, `m6809`, `mcs48`, `mcs51`,
`mos6502`, `wdc65816`, and `hexagon`) model additional 8/16-bit and DSP families outside GNU `as`.

## Adding Or Extending A Backend

For a new ISA family:

1. Add or extend neutral family and target facts in `ir/asm` and `ir/oir` if needed.
2. Add `be/asm/<family>` with package name `stratum_asm_<family>`.
3. Implement `Backend`, `backend()`, `METADATA`, `INSTRUCTION_FORMS`, and `TargetBackend`.
4. Document support scope and provenance in `be/asm/<family>/README.md`.
5. Add the crate to workspace dependencies in the root `Cargo.toml`.
6. Wire the crate into `be/asm/targets/Cargo.toml` and `be/asm/targets/src/lib.rs`.
7. Update `targets/isa-support.toml`.
8. Add focused family tests and aggregate dispatch tests in `stratum_asm_targets`.

For an existing backend, keep changes local to the family crate unless the public registry,
target facts, parser surface, or aggregate facade must change. Prefer preserving undecoded or
unsupported encodings as raw operands over rejecting bytes that can be represented losslessly.

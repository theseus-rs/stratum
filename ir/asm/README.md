# `stratum_asm`

The neutral **Assembly Intermediate Representation (ASM)** for Stratum.

ASM sits between LIR lowering and OIR object emission:

```text
HIR <-> MIR <-> LIR <-> ASM <-> OIR <-> Binary
```

This crate does not parse toolchain-specific assembly dialects directly; instead, it defines
the target-aware, object-format-neutral data model shared by assembly frontends, per-ISA
instruction encoders/decoders, and the bidirectional bridge to `stratum_oir`. Instructions,
labels, expressions, data directives, alignment, and fixups live here, while container details
for ELF, Mach-O, PE/COFF, and WebAssembly remain in `stratum_oir` and the object codecs.

## What it provides

- **`AsmModule` / `AsmSection` / `AsmSymbol` / `Fixup`**: arena-backed storage for sections,
  loader segment overlays, items, symbols, fixups, spans, and debug provenance.
- **`AsmTarget` / `IsaFamily`**: canonical ISA family identity, target modes, enabled features,
  and optional `TargetSpec` metadata.
- **`AsmItem` / `Instruction` / `Operand` / `Expr` / `Data` / `Align`**: structured vocabulary
  for canonical assembly items and expressions.
- **`AsmBridge` / `TargetBackend` / `ObjectLowering`**: bidirectional `ASM <-> OIR` lowering
  and raising parameterized by per-ISA instruction backends (`TableCodecBackend`,
  `StaticTargetBackend`, and `RawByteTargetBackend`).
- **Deterministic dump & parser**: `AsmModule::dump` and `parse_dump` for round-trip snapshot
  testing.

Depends on `stratum_arena`, `stratum_diagnostics`, and `stratum_oir`.

## Example

```rust
use stratum_asm::{AsmItem, AsmModule, AsmSection, Data, parse_dump};
use stratum_diagnostics::{FileId, Span};
use stratum_oir::{SectionFlags, SectionKind, TargetSpec};

let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
let text_name = module.intern(".text").unwrap();
let text = module
    .add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        16,
        SectionFlags::code(),
    ))
    .unwrap();

let span = Span::point(FileId::from_raw(0), 0);
module
    .add_item(text, AsmItem::Data(Data::bytes(vec![0x90, 0xc3])), span)
    .unwrap();

let dumped = module.dump();
let reparsed = parse_dump(&dumped).unwrap();
assert_eq!(reparsed.dump(), dumped);
```

## Features

`stratum_asm` is `#![no_std]` and uses `alloc`. It defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

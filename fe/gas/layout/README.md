# `stratum_gas_layout`

Two-pass section **layout**, branch **relaxation**, and **fixup generation** for the Stratum
assembly frontend.

This crate is the bridge between a parsed `stratum_asm::AsmModule` and the object writers that
consume resolved offsets and relocations. It assigns a byte offset to every item and label in
every section, computes each section's total size, folds constant expressions, and emits a
`stratum_asm::Fixup` for every relocatable value that cannot be materialized in place.

## What it provides

- **`lay_out` / `lay_out_with`**: run the layout engine over an `AsmModule`, returning a
  `Layout` of section sizes, item offsets, resolved symbol values (`SymbolValue`),
  materialized data values, and generated fixups.
- **`lay_out_and_apply`**: lays out a mutable `AsmModule`, applies materialized section-difference
  data values, and attaches the generated fixups through `AsmModule::add_fixup`.
- **`InstructionSizer` / `DefaultSizer` / `LayoutContext`**: the per-ISA sizing seam. The
  layout engine asks an `InstructionSizer` for the encoded size of every instruction on each
  pass, exposing the prior pass's offsets via `LayoutContext`. `DefaultSizer` reports the
  length of any preserved `InstructionEncoding` (or `0` otherwise), converging in one pass.
- **Relaxation loop**: repeats layout until item offsets reach a fixed point, capping passes
  and returning `Error::NonConvergent` if offsets never settle.
- **Constant folding (`fold`)**: evaluates a `stratum_asm::Expr` to an `i128` when every
  referenced symbol is a defined, internal label, returning `None` for external/unresolved
  symbols or relocation modifiers.
- **`reloc_kind` / `LayoutOptions`**: selects a neutral `stratum_oir::RelocKind` from a field
  width and whether the reference is PC-relative.

## Example

```rust
use stratum_asm::{Align, AsmItem, AsmModule, AsmSection, Data};
use stratum_diagnostics::{FileId, Span};
use stratum_gas_layout::{DefaultSizer, lay_out};
use stratum_oir::{SectionFlags, SectionKind, TargetSpec};

let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
let text_name = module.intern(".text").expect("intern section");
let section = module
    .add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        16,
        SectionFlags::code(),
    ))
    .expect("add section");
let span = Span::new(FileId::from_raw(0), 0, 0);
module
    .add_item(section, AsmItem::Data(Data::bytes(vec![0x90, 0x90, 0x90])), span)
    .expect("add data");
module
    .add_item(section, AsmItem::Align(Align { bytes: 4, fill: None }), span)
    .expect("add align");
module
    .add_item(section, AsmItem::Data(Data::bytes(vec![0xc3])), span)
    .expect("add ret");

let layout = lay_out(&module, &DefaultSizer)?;
assert_eq!(layout.section_sizes.get(&section).copied(), Some(5));
# Ok::<(), stratum_gas_layout::Error>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no
indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

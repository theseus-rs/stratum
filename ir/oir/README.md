# `stratum_oir`

The **Object Intermediate Representation (OIR)**: a format-neutral, arena-based representation
of relocatable objects and linked executable images, plus the symmetric `OirBridge` read/write
seam that every concrete container format (ELF, Mach-O, PE/COFF, WebAssembly) implements.

OIR is the binary-end mirror of `stratum_hir`. Where the frontend dissolves language-specific
syntax at `HirBridge`, the backend dissolves container-format uniqueness here: format-private
codecs parse raw bytes into an `ObjectModule` and serialize an `ObjectModule` back out. Generic
tables cover sections, segments, symbols, relocations, imports, exports, entry points, target
facts, and debug provenance. When a format carries metadata that cannot be reconstructed
losslessly from generic tables, `FormatFacts` (`ElfFacts`, `WasmFacts`) preserves it explicitly.

## What it provides

- **`ObjectModule` / `Section` / `Segment` / `SymbolEntry` / `Relocation`**: arena-backed,
  format-neutral object tables addressed by strongly-typed handles (`SectionId`, `SymbolId`,
  `RelocationId`), plus `FormatFacts` for lossless container metadata.
- **`OirBridge`**: symmetric `read(&self, &[u8]) -> Result<ObjectModule>` and
  `write(&self, &ObjectModule) -> Result<Vec<u8>>` trait for concrete binary codecs.
- **`TargetSpec` / `Architecture` / `Endianness` / `PtrWidth` / `BinaryFormat`**: data-driven
  target and container descriptors shared across object codecs, assembly IR, and emulators.
- **`ByteReader` / `ByteWriter`**: bounds-checked, endian-aware binary cursor and growable
  buffer with LEB128 encoding/decoding, alignment padding, and symbolic label fixups.
- **`DebugInfo` / `Import` / `Export`**: neutral address-to-source debug tables and dynamic
  linkage entries.
- **Deterministic dumper**: `ObjectModule::dump` for debugging and round-trip snapshot testing.

Depends on `stratum_arena` and `stratum_diagnostics`.

## Example

```rust
use stratum_oir::{
    BinaryFormat, ObjectKind, ObjectModule, Section, SectionFlags, SectionKind, SymbolBinding,
    SymbolEntry, SymbolFlags, SymbolKind, TargetSpec,
};

let mut module = ObjectModule::new(BinaryFormat::Elf, TargetSpec::x86_64());
module.set_kind(ObjectKind::Executable);
module.set_entry(0x401000);

let text_name = module.intern(".text").unwrap();
let text = module
    .add_section(Section {
        name: text_name,
        kind: SectionKind::Text,
        address: 0x401000,
        align: 16,
        flags: SectionFlags::code(),
        data: vec![0xc3],
        size: 1,
    })
    .unwrap();

let entry_name = module.intern("_start").unwrap();
module
    .add_symbol(SymbolEntry {
        name: entry_name,
        value: 0x401000,
        size: 1,
        section: Some(text),
        kind: SymbolKind::Function,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::none(),
    })
    .unwrap();

let dump = module.dump();
assert!(dump.contains("module format=elf kind=executable arch=x86_64"));
assert!(dump.contains("entry 0x401000"));
```

## Features

`stratum_oir` is `#![no_std]` and uses `alloc`. It defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

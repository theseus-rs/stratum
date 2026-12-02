# `stratum_dwarf`

A compact DWARF v5 provenance codec that maps machine-address ranges to and from source spans and
function records — the debug seam for the ELF, Mach-O, and WebAssembly codecs.

## What it provides

- **`DebugTable`, `LineEntry`, and `FuncEntry`**: self-contained provenance records pairing
  machine-address ranges with `stratum_diagnostics::Span`-equivalent file/byte offsets and
  function extents.
- **`encode` and `decode`**: round-trip a `DebugTable` through a deterministic section package
  containing `.debug_abbrev`, `.debug_info`, `.debug_line`, `.debug_str`, and `.debug_aranges`.
- **`encode_sections`, `decode_sections`, and `DwarfSections`**: encode and decode individual
  DWARF v5 section payloads directly.
- **`from_object` and `apply_to_object`**: bridge between `DebugTable` and the format-neutral
  `stratum_oir::DebugInfo` attached to an `ObjectModule`.

### Scope and limitations

The emitted DIE tree contains a `DW_TAG_compile_unit`, `DW_TAG_subprogram` DIEs for function
provenance (with `DW_AT_name`, `DW_AT_low_pc`, and `DW_AT_high_pc`), a `DW_TAG_base_type`, and a
`DW_TAG_variable` referencing that base type. Line provenance is carried by a standard DWARF v5
line-number program; no non-standard line-program trailer is emitted or accepted.

Full DWARF expression evaluation, rich type modeling, variable locations, and lexical scopes are
intentionally out of scope until the MIR/LIR/codegen stages exist to populate them.

## Example

```rust
use stratum_dwarf::{DebugTable, FuncEntry, LineEntry, decode, encode};

let table = DebugTable {
    lines: vec![LineEntry {
        address: 0x1000,
        length: 4,
        file: 0,
        start: 0,
        end: 12,
    }],
    funcs: vec![FuncEntry {
        address: 0x1000,
        length: 0x10,
        name: "_start".to_string(),
    }],
};

let bytes = encode(&table)?;
let decoded = decode(&bytes)?;
assert_eq!(decoded, table);
# Ok::<(), stratum_oir::Error>(())
```

## Features

This crate is `#![no_std]` (using `alloc`) and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

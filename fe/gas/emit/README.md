# `stratum_gas_emit`

GNU Assembler (GAS) faithful multi-architecture, multi-container relocatable object writer for
the Stratum assembly frontend.

This crate turns a laid-out `stratum_asm::AsmModule` and `stratum_gas_layout::Layout` into
relocatable object bytes across ELF, Mach-O, COFF/PE, `a.out`, and WebAssembly. For x86-64
ELF64 it reproduces GNU `as` 2.47 byte-for-byte, preserving GNU section metadata including
groups, COMDAT selection, link order, retain, merge, string, TLS, large-model, and exclusion
flags.

## What it provides

- **`write_elf`**: writes multi-architecture ELF32 and ELF64 `ET_REL` objects (`SHT_RELA` and
  `SHT_REL`, little- and big-endian, extended section numbering `>= SHN_LORESERVE`, and
  architecture-aware code-alignment NOP padding). Retained sections, GNU-unique symbols, and
  GNU-IFUNC symbols select `ELFOSABI_GNU` (OSABI 3), implicit group signatures are emitted in
  the synthetic `.group` section, and `.addrsig` metadata is emitted as an excluded
  `SHT_LLVM_ADDRSIG` section with ULEB128 symbol indices.
- **`write_macho`**: writes relocatable 32-bit and 64-bit Mach-O object files.
- **`write_coff`**: writes relocatable COFF/PE object files (including TI and Z8000 targets).
- **`write_aout`**: writes relocatable `a.out` object files (for targets such as PDP-11 and
  NS32K).
- **`write_wasm`**: writes relocatable WebAssembly `.o` objects with linking metadata.
- **`write_object` / `write_default_object`**: dispatches by an explicit
  `stratum_oir::BinaryFormat` or selects each architecture's default GNU `as` container.
- **`Error` / `ErrorKind`**: structured emission diagnostics covering unsupported features,
  field overflows, output-size limits, dangling references, and interner errors.

## Example

```rust
use stratum_asm::{AsmItem, AsmModule, AsmSection, Data};
use stratum_diagnostics::{FileId, Span};
use stratum_gas_emit::write_elf;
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
module
    .add_item(
        section,
        AsmItem::Data(Data::bytes(vec![0xc3])),
        Span::new(FileId::from_raw(0), 0, 0),
    )
    .expect("add code byte");

let layout = lay_out(&module, &DefaultSizer).expect("layout succeeds");
let elf = write_elf(&module, &layout)?;
assert_eq!(&elf[..4], b"\x7fELF");
# Ok::<(), stratum_gas_emit::Error>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no
indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

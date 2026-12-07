# `stratum_pe`

A read/write codec mapping the Portable Executable / COFF container to and from the format-neutral
Stratum object model (`stratum_oir`).

## What it provides

- **`Pe`**: zero-sized `OirBridge` implementation delegating to `read` and `write`.
- **`read` and `write`**: parse and emit canonical, deterministic PE32 and PE32+ executable
  images from and to an `ObjectModule`.
- **`samples`**: runnable Windows console "Hello, world!" fixtures (`x86_64`, `aarch64`),
  per-machine fixtures, PE32 import fixtures, and export/base-relocation directory fixtures.

### Scope and limitations

The writer lays out a DOS stub, `PE\0\0` signature, COFF header, optional header with data
directories, section table, section bodies, and a COFF symbol table plus string table when symbols
are present. Supported machine types are `IMAGE_FILE_MACHINE_AMD64`, `IMAGE_FILE_MACHINE_ARM64`,
`IMAGE_FILE_MACHINE_I386`, and `IMAGE_FILE_MACHINE_ARMNT`.

Data-directory support covers imports, exports, base relocations, and `CodeView` debug
directories. Console "Hello, world!" fixtures use an import table targeting `kernel32.dll`
(`GetStdHandle`, `WriteFile`, `ExitProcess`). Additional fixtures exercise PE32 imports,
export-directory parsing, base-reloc directory validation, and COFF symbol/string-table
round-tripping.

The reader parses supported PE/COFF images back into an `ObjectModule`, preserving sections, entry
point, imports, exports, and COFF symbols so that `write -> read -> write` is byte-identical for
images Stratum produces. Runnable Windows samples exist for `x86_64` and `aarch64`; execution is
`cfg`-gated to matching native Windows runners, and validation uses the native PE reader for
emitted images.

## Example

```rust
use stratum_oir::{BinaryFormat, OirBridge};
use stratum_pe::{Pe, samples};

let module = samples::hello_world_x86_64_windows()?;
let bytes = Pe.write(&module)?;
let reparsed = Pe.read(&bytes)?;

assert_eq!(reparsed.format(), BinaryFormat::Pe);
assert_eq!(reparsed.entry(), Some(0x1000));
assert_eq!(Pe.write(&reparsed)?, bytes);
# Ok::<(), stratum_oir::Error>(())
```

## Features

This crate is `#![no_std]` (using `alloc`) and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

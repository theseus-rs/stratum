# `stratum_macho`

A read/write codec mapping the Mach-O container to and from the format-neutral Stratum object
model (`stratum_oir`).

## What it provides

- **`MachO`**: zero-sized `OirBridge` implementation delegating to `read` and `write`.
- **`read` and `write`**: parse and emit 32- and 64-bit little-endian Mach-O images for `arm64`,
  `x86_64`, `i386`, and 32-bit `arm` structural fixtures.
- **`consts`**: on-disk Mach-O header, load-command, symbol, relocation, and code-signature
  constants.
- **`sha256`**: dependency-free SHA-256 implementation used to compute embedded ad-hoc code
  signatures.
- **`samples`**: freestanding macOS "Hello, world!" (`arm64`, `x86_64`) and 32-bit structural
  (`i386`, `arm`) `ObjectModule` builders.

### Scope and limitations

The writer emits segments and sections, `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_DYLD_INFO_ONLY`,
`LC_LOAD_DYLINKER`, `LC_LOAD_DYLIB`, `LC_BUILD_VERSION`, `LC_MAIN`, and `LC_CODE_SIGNATURE` load
commands, plus symbol, string, dynamic-symbol, empty dyld-info, dylib, and relocation-table data
as needed for self-emitted fixtures.

Runnable samples are dyld-loaded executables: a `__PAGEZERO` segment, a `__TEXT` segment carrying
the Mach header, load commands, and code, and a `__LINKEDIT` segment holding an **ad-hoc code
signature**. The program body issues raw BSD syscalls (`svc #0x80` on `arm64`; `syscall` on
`x86_64`) and links no `libC`, while still loading through `/usr/lib/dyld` with `LC_LOAD_DYLIB`
for `libSystem`. The signature (an embedded `SuperBlob` with a SHA-256 `CodeDirectory`) is
computed in pure Rust so produced `arm64` binaries satisfy the macOS signing requirement.

The reader parses matching 32-/64-bit images back into an `ObjectModule`, recovering segments,
sections, the `LC_MAIN` entry point, symbols, imports, and relocations used by Stratum's fixtures
so that `write -> read -> write` is byte-identical. Native execution is gated to the matching
macOS runner (`arm64` or `x86_64` where available); structural tests cover the other Mach-O CPU
families, with optional `otool` and `codesign` validation.

## Example

```rust
use stratum_macho::{MachO, samples};
use stratum_oir::{BinaryFormat, OirBridge};

let module = samples::hello_world_aarch64_macos()?;
let bytes = MachO.write(&module)?;
let reparsed = MachO.read(&bytes)?;

assert_eq!(reparsed.format(), BinaryFormat::MachO);
assert!(reparsed.entry().is_some());
assert_eq!(MachO.write(&reparsed)?, bytes);
# Ok::<(), stratum_oir::Error>(())
```

## Features

This crate is `#![no_std]` (using `alloc`) and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

# `stratum_asm_sema`

Semantic validation for the Stratum assembly frontend.

This crate sits between `stratum_asm_parser` and backend lowering. It walks the target-neutral
`AsmModule` model, reports structural and expression diagnostics with source spans, and
deliberately defers per-ISA instruction, operand, and feature availability checks to backend
lowering.

## What it provides

- **`analyze`**: validates an `AsmModule` for section/item integrity, label and symbol
  definitions, alignment constraints, expression references, and fixup targets, returning a
  `SemaResult`.
- **`SemaResult`**: holds the collected `Diagnostic`s and provides `has_errors()`.

## Example

```rust
use stratum_asm::AsmTarget;
use stratum_asm_parser::parse;
use stratum_asm_sema::analyze;
use stratum_oir::TargetSpec;

let module = parse(
    ".text\n_start:\nnop\n",
    AsmTarget::from_spec(TargetSpec::x86_64()),
)
.unwrap();

let sema = analyze(&module);
assert!(!sema.has_errors());
```

## Features

This crate is `#![no_std]` with `alloc` and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

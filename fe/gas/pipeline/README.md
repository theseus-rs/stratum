# `stratum_gas`

The integrated GNU Assembler (GAS) compatible **frontend pipeline** for the Stratum assembly
surface.

This is the umbrella crate that composes the individual GAS passes and per-ISA instruction
adapters into a single call. It is the entry point that the `stratum_gas_as` command-line
driver and object emitters consume: hand it GAS source text and an `AsmTarget`, and get back
a laid-out `AsmModule`, its `Layout`, and the diagnostics collected along the way.

## What it provides

- **`assemble`**: runs the full pipeline over a source string for a given `AsmTarget` and
  `Options`, returning a `PipelineResult`.
- **`assemble_with_includes`**: additionally accepts an `IncludeLoader` and injects active
  `.include` and `.incbin` files in source order. Macro-generated directives work, inactive
  branches do not call the loader, and include cycles, nesting depth, and cumulative bytes are
  bounded.
- **`Options`**: seeds the pipeline before assembly — `with_define` (`--defsym` bindings),
  `with_defined` (defined without a value), `with_keep_going` (partial emission recovery), and
  `with_elf_stt_common` (`STT_COMMON` policy).
- **`PipelineResult`**: the assembled `module`, its `layout`, collected `diagnostics`, and
  `included_sources` needed to render child-file spans, with `has_errors()` and
  `prepare_partial_emission()`.
- **Re-exports**: convenience re-exports of `AsmModule`, `AsmTarget`, `Diagnostic`,
  `Environment`, and `Layout`.

## The pipeline

`assemble` runs three main stages, stopping early and returning diagnostics gathered so far if
a stage fails (unless `Options::keep_going` is enabled):

1. **Interleaved source read-loop** — macro expansion, conditional resolution, optional active
   `.include` injection, and source-order symbol tracking run statement-by-statement. Active
   `.set`/assignment, `.comm`/`.lcomm`, and labels update the shared conditional `Environment`
   before later `.if`/`.ifdef` directives are evaluated.
2. **Directive, statement, and target-instruction assembly** — `stratum_gas_directives` parses
   the resolved text into an `AsmModule` while invoking the selected ISA adapter to encode
   instructions and retain CFI/debug-line metadata.
3. **Layout and debug-section attachment** — `stratum_gas_layout` resolves local control flow,
   folds constants, assigns offsets, applies fixups, and attaches address-aware `.eh_frame`
   and `.debug_line` sections.

## Example

```rust
use stratum_gas::{AsmTarget, Options, assemble};
use stratum_oir::TargetSpec;

let source = "\
    .text\n\
    .globl answer\n\
answer:\n\
    mov $VAL, %eax\n\
    ret\n";

let options = Options::new().with_define("VAL", 42);
let result = assemble(source, AsmTarget::from_spec(TargetSpec::x86_64()), &options);

assert!(!result.has_errors());
assert!(!result.layout.section_sizes.is_empty());
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no source
indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

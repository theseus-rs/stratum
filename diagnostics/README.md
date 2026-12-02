# `stratum_diagnostics`

Uniform source locations, provenance tracking, and compiler diagnostics shared across every
Stratum frontend.

All frontends emit the same `Span` type and report problems through the same `Diagnostic` type,
so source-mapping and rendering logic is shared regardless of which language produced an error.
The provenance model lets preprocessors attribute generated tokens back to both their point of
use and their point of definition without altering downstream passes.

## What it provides

- **`FileId` / `Span`**: compact `(file, start..end)` half-open byte ranges used uniformly by
  every frontend.
- **`SourceMap` / `SourceFile` / `Origin` / `LineCol`**: provenance-aware source registry
  tracking root inputs, `#include` stacks, and macro expansions, with byte-offset to 1-based
  line/column resolution and snippet extraction.
- **`Diagnostic` / `Severity` / `Label`**: structured compiler messages (`Note`, `Warning`,
  `Error`) with a deterministic plain-text renderer (`Diagnostic::render`) that displays source
  excerpts and caret underlines.
- **`Error` / `Result`**: error reporting for file capacity limits and unknown `FileId` lookups.

## Example

```rust
use stratum_diagnostics::{Diagnostic, Label, Severity, SourceMap, Span};

let mut map = SourceMap::new();
let file = map.add_root("main.c", "int x = ;\n").unwrap();
let diag = Diagnostic::error("expected an expression")
    .with_label(Label::new(Span::new(file, 8, 9), "unexpected `;`"));

assert_eq!(diag.severity(), Severity::Error);
let rendered = diag.render(&map);
assert!(rendered.contains("--> main.c:1:9"));
assert!(rendered.contains("^ unexpected `;`"));
```

## Features

`stratum_diagnostics` is `#![no_std]` with `alloc`, has zero crate dependencies, and defines no
optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

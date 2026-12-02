# `stratum_c_sema`

Basic semantic analysis for the Stratum C frontend.

This crate sits between `stratum_c_parser` and `stratum_c_bridge`. It performs a scoped walk
of a `CAst`, building a `SymbolTable` in C's ordinary-identifier namespace: it records
typedefs, variables, functions, parameters, and enumeration constants, and reports semantic
errors (such as a name being redeclared as a different kind of symbol).

It is deliberately **minimal** while occupying a real pipeline slot. `stratum_c_driver` runs
this pass before lowering to collect diagnostics, while `stratum_c_bridge` does not consume
the symbol table yet. Full tag namespaces, type checking, integer promotions, linkage, and
tentative-definition handling are future work that will grow behind this interface.

## What it provides

- **`analyze`**: walks a `CAst` and returns a `SemaResult` containing the populated
  `SymbolTable` and any `Diagnostic`s.
- **`SymbolTable` / `SymbolInfo` / `SymbolKind`**: lexically scoped symbol table tracking
  typedefs, variables, functions, parameters, and enumeration constants in C's ordinary
  identifier namespace.

## Example

```rust
use stratum_arena::Interner;
use stratum_c_lexer::lex;
use stratum_c_parser::{finalize, parse};
use stratum_c_sema::{SymbolKind, analyze};
use stratum_diagnostics::SourceMap;

let src = "typedef int MyInt; MyInt answer(void) { return 42; }";
let mut map = SourceMap::new();
let file = map.add_root("main.c", src).unwrap();
let mut interner = Interner::new();

let lexed = lex(src, file, &mut interner).unwrap();
let finalized = finalize(&lexed.tokens, &mut interner);
let parsed = parse(&finalized.tokens, interner).unwrap();
let sema = analyze(&parsed.ast);

assert!(!sema.has_errors());
let sym = parsed.ast.interner().get("answer").unwrap();
assert_eq!(sema.symbols.lookup(sym).map(|info| info.kind), Some(SymbolKind::Function));
```

## Features

This crate is `#![no_std]` with `alloc` and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

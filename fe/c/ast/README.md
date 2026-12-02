# `stratum_c_ast`

The data-oriented C abstract syntax tree for Stratum.

This crate defines the C frontend's **private** AST. It is private in the architectural sense:
only the C parser, semantic analyzer, driver, and bridge touch it, and it makes no attempt to be
a "universal" tree; that role belongs to
[`stratum_hir`](https://github.com/theseus-rs/stratum/blob/main/ir/hir/README.md). Following
Stratum's data-oriented design, nodes are stored in a flat `CAst` arena and referenced by
`CNodeId`.

The tree records *syntax*, not *meaning*: names are unresolved `Symbol`s and numbers keep their
raw spellings. Semantic analysis in `stratum_c_sema` collects basic symbol information, and
lowering to HIR happens in `stratum_c_bridge`.

## What it provides

- **`CNode` / `CNodeId`**: the C node vocabulary (declarations, declarators with derivations,
  type specifiers, expressions, statements, external declarations, dialect-gated C11/C23 forms,
  and designated initializers / compound literals) stored in a flat arena with a parallel span
  array.
- **`CAst`**: the translation-unit container owning the node arena, parallel spans, string
  interner, and root node, plus deterministic S-expression dumpers (`dump_root`, `dump`, and
  `dump_expr`).
- **Operator and literal helpers**: `BinaryOp`, `UnaryOp`, `PostfixOp`, `AssignOp`,
  `parse_integer`, `decode_char_literal`, and `decode_string_literal`.

## Example

```rust
use stratum_c_ast::{CAst, CNode};
use stratum_diagnostics::{SourceMap, Span};

let mut map = SourceMap::new();
let file = map.add_root("example.c", "42;").unwrap();

let mut ast = CAst::new();
let sym = ast.intern("42").unwrap();
let lit = ast.alloc(CNode::IntLiteral(sym), Span::new(file, 0, 2)).unwrap();
let stmt = ast.alloc(CNode::ExprStmt(Some(lit)), Span::new(file, 0, 3)).unwrap();
let root = ast.alloc(CNode::TranslationUnit(vec![stmt]), Span::new(file, 0, 3)).unwrap();
ast.set_root(root);

assert_eq!(ast.node_count(), 3);
assert_eq!(ast.dump_root(), "(tu (expr 42))");
```

## Features

This crate is `#![no_std]` with `alloc` and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

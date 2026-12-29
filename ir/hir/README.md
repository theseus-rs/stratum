# `stratum_hir`

The shared **High-level Intermediate Representation (HIR)** for Stratum.

HIR is the universal language of the compiler frontend: every source language lowers its private
AST into this single representation, after which middle- and back-end stages (`MIR`, `LIR`,
`ASM`, `OIR`) no longer need to know which language the code came from.

Compared with a raw syntax tree, HIR drops concrete punctuation and keywords while keeping a
faithful, structured model of source constructs: control flow retains `While`, `DoWhile`,
`For`, `Conditional`, `Switch`/`Case`/`Default`, `Label`/`Goto`, and
`Break`/`Continue`/`Return`; expressions preserve casts, `sizeof`, `alignof`, member access,
subscripting, ternary and comma operators, compound assignment, pre/post increment, `nullptr`,
and C11 `_Generic` selections; declarations carry storage classes, qualifiers, aggregates,
enumerations, `typedef`s, bit-fields, designated initializers, and compound literals. Symbol
and type resolution are intentionally deferred so unresolved names survive as `HirNode::Name`
and `HirType::Named`.

## What it provides

- **`HirContext` / `HirNodeId` / `HirTypeId`**: arenas for `HirNode`s and `HirType`s paired
  with a parallel `Span` array and string `Interner`.
- **`HirNode` / `HirType`**: structured, target-neutral node and type vocabularies.
- **`HirBridge`**: the bidirectional `AST <-> HIR` trait each language frontend implements
  (`lower` converges a private AST into HIR; `raise` reconstructs equivalent source text).
- **Semantic resolution (`resolve` / `resolve_with_layout` -> `ResolvedHir`)**: reusable symbol,
  type, record/bit-field layout, `_Generic`, and C11/C23 constant-evaluation analysis, plus
  IEEE-754 floating-point literal utilities (`float_lit`).
- **Textual dumper**: deterministic iterative rendering (`HirContext::dump`,
  `HirContext::dump_root`, and `HirContext::type_to_string`) for debugging and snapshot testing.

Depends only on `stratum_arena`, `stratum_diagnostics`, and `stratum_utils`.

## Example

```rust
use stratum_diagnostics::{SourceMap, Span};
use stratum_hir::{BinaryOp, HirContext, HirNode};

let mut map = SourceMap::new();
let file = map.add_root("expr.c", "1 + 2").unwrap();
let span = Span::new(file, 0, 5);

let mut hir = HirContext::new();
let lhs = hir.alloc(HirNode::IntLiteral(1), Span::new(file, 0, 1)).unwrap();
let rhs = hir.alloc(HirNode::IntLiteral(2), Span::new(file, 4, 5)).unwrap();
let add = hir
    .alloc(
        HirNode::Binary {
            op: BinaryOp::Add,
            lhs,
            rhs,
        },
        span,
    )
    .unwrap();
hir.set_root(add);

assert_eq!(hir.dump_root(), "binary `+`\n  int 1\n  int 2\n");
```

## Features

`stratum_hir` is `#![no_std]` and uses `alloc`. It defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

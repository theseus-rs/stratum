# `stratum_c_bridge`

The **bidirectional bridge** between the private C AST and the shared, language-neutral
[`stratum_hir`](https://github.com/theseus-rs/stratum/blob/main/ir/hir/README.md).

This crate is the **convergence seam** of the C frontend: in the forward direction it consumes
a `CAst` and emits `HirNode`s into a `HirContext`; in the reverse direction it raises that HIR
back into equivalent C source for the modeled HIR surface. `stratum_c_driver` runs
[`stratum_c_sema`](https://github.com/theseus-rs/stratum/blob/main/fe/c/sema/README.md) before
lowering to collect diagnostics, though the current bridge does not consume sema's symbol table
yet. After the forward step, nothing downstream needs to know the code originated from C.

## Structure-preserving lowering

Because the HIR has dedicated representations for the C89/C99 core, lowering is
structure-preserving for that surface:

- `while`, `do`/`while`, and `for` each lower to the matching HIR loop (no break-guard
  rewriting); `switch`/`case`/`default`, labels, and `goto` are preserved.
- `if`/`else` becomes a `Conditional`.
- Subscripting, member access, casts, `sizeof`, the conditional and comma operators, compound
  assignment, and pre/post increment all map to dedicated HIR nodes; nothing is desugared away.
- C99 designated initializers and compound literals are preserved as structured initializer
  trees.

Some newer dialect constructs currently reuse existing HIR nodes instead of dedicated semantic
forms: boolean constants and `nullptr` lower to integer literals, `_Alignof` / `alignof` reuse
`sizeof` nodes, and `_Generic` lowers to a selected expression according to the current bridge
implementation.

The `CAst` and `HirContext` own *separate* string interners, so every name is re-interned
through a single helper as it crosses the boundary.

## What it provides

- **`lower` / `lower_with_data_model`**: forward entry points returning a
  `Result<LowerResult>` carrying the populated `HirContext` and any diagnostics, parameterized
  by `CDataModel` (`lp64` by default, or `llp64`).
- **`raise`**: the reverse entry point, rendering equivalent C source from a populated
  `HirContext`.
- **`CBridge`**: a zero-sized marker implementing the `HirBridge` contract in both directions.
- **`lower::CLowering`**: the lowering driver that `CBridge`'s forward direction delegates to.
- **`Error` / `Result`**: error types for lowering and raising failures.

## Example

```rust
use stratum_arena::Interner;
use stratum_c_bridge::{lower, raise};
use stratum_c_lexer::lex;
use stratum_c_parser::{finalize, parse};
use stratum_diagnostics::SourceMap;
use stratum_hir::HirNode;

# fn main() -> Result<(), Box<dyn std::error::Error>> {
let src = "int main(void) { return 0; }";
let mut map = SourceMap::new();
let file = map.add_root("main.c", src)?;
let mut interner = Interner::new();

let lexed = lex(src, file, &mut interner)?;
let finalized = finalize(&lexed.tokens, &mut interner);
let parsed = parse(&finalized.tokens, interner)?;

let lowered = lower(&parsed.ast)?;
assert!(!lowered.has_errors());
let root = lowered.hir.root().expect("lowering sets a module root");
assert!(matches!(lowered.hir.node(root), HirNode::Module(_)));

let raised = raise(&lowered.hir)?;
assert!(raised.contains("main"));
# Ok(())
# }
```

## Features

This crate is `#![no_std]` with `alloc` and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

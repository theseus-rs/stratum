# `stratum_gas_macros`

GNU Assembler (GAS) compatible macro and iteration preprocessor for the Stratum assembly
frontend.

This crate is the macro-expansion layer of the **GAS-compatible frontend**. It is a standalone
source-to-source pass: it takes assembly text in and produces assembly text out, with every
GAS macro and repetition construct expanded. A later stage re-lexes the result, mirroring the
way GAS itself performs textual macro expansion before the main assembly pass.

## What it provides

- **`expand` / `expand_with_syntax`**: one-shot entry points that expand a GAS source string
  using a fresh engine and default or target-specific lexical `Syntax`.
- **`Macros`**: a reusable expansion engine that retains defined macros, the `\@` counter,
  `.altmacro` state, and expansion/definition budgets across incremental calls.
- **`MacroBlockTracker` / `BlockCompleteness`**: incremental block-boundary recognition for
  interleaving macro capture with conditional assembly and `.include` injection in the
  composed pipeline.
- **`ExpandedSource` / `ExpansionOriginRun` / `InjectedSource` / `MacroWarning`**: provenance
  and recoverable warning types for callers integrating macro expansion with downstream spans.
- **`Error` / `ErrorKind`**: diagnostics for malformed headers, unterminated blocks, nesting
  exhaustion (`ErrorKind::RecursionLimit`), and iteration/output/storage limits
  (`ErrorKind::ExpansionLimit`).

## Supported GAS constructs

- **`.macro NAME [params]` … `.endm`** definitions, including positional parameters, default
  values (`a=VAL`), required parameters (`a:req`), and a trailing variadic parameter
  (`a:vararg`).
- **Invocation** of a defined macro when it appears as the first field of a statement, with
  positional or `name=value` keyword arguments (keyword passing is disabled in altmacro mode,
  matching GAS).
- **Body substitution**: `\param`, `\@` (per-expansion counter), `\+` (iteration counter),
  `\()` (token-pasting separator), and — under `.altmacro` — bare-name substitution and `&`.
- **`.exitm`** to stop expanding the current macro body early, and **`.purgem NAME`** to
  undefine a macro.
- **`.altmacro` / `.noaltmacro`**: alternate macro mode with `<...>` argument quoting, `!`
  single-character escapes, and `%expr` expression evaluation via `stratum_gas_expr`.
- **Iteration**: `.irp SYM,vals...`, `.irpc SYM,STRING`, and `.rept COUNT`, each terminated by
  `.endr`.

Lines that are not macro-related pass through unchanged. Other directives (`.if`, `.byte`,
etc.) are left verbatim for downstream stages.

## Example

```rust
use stratum_gas_macros::expand;

let source = "\
.macro emit_pair a, b=0\n\
    .byte \\a, \\b\n\
.endm\n\
emit_pair 1, 2\n\
emit_pair 3\n";

let expanded = expand(source)?;
assert!(expanded.contains(".byte 1, 2"));
assert!(expanded.contains(".byte 3, 0"));
# Ok::<(), stratum_gas_macros::Error>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`), performs no source
indexing, and never panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

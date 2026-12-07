# `stratum_gas_cfi`

GNU Assembler (GAS) compatible CFI and debug-line directive model for the Stratum assembly
frontend.

This crate is the **CFI / debug-line stage** of the GAS-compatible frontend. It reads GAS
source text, extracts call-frame-information (`.cfi_*`) and DWARF line-table (`.file` /
`.loc`) directives, and turns them into neutral, well-typed models. Non-CFI and non-debug
lines are ignored; the composed `stratum_gas` pipeline pairs these models with final section
addresses to emit `.eh_frame` and `.debug_line`.

## What it provides

- **`process` / `process_with_syntax`**: top-level entry points that tokenize GAS source with
  `stratum_gas_lexer`, group it into statements, and collect CFI and debug directives into a
  `DebugModel`.
- **`process_with_syntax_and_registers`**: additionally accepts a target-specific
  named-register to DWARF-number resolver, so ordinary compiler spellings such as `%rbp`,
  `ra`, `r31`, and `%fp` remain target policy rather than being hard-coded into the neutral
  model.
- **`process_tokens` / `process_tokens_with_registers` / `process_tokens_with_resolvers`**:
  consume an existing lexer token slice so the composed assembler can extract CFI without
  retaining a second whole-source token vector.
- **`DebugModel`**: the collected output — per-function CFI `Fde`s, the `LineProgram`
  (`FileEntry`, `LocEntry`, `LocOptions`, `LocView`, `MarkLabelsEntry`), and lightly-modeled
  tertiary directives (`CfiSections`, `Stab`, `GnuAttribute`).
- **CFI state machine**: each `Fde` holds an ordered list of `CfiInstruction`s (`CfiOp`)
  between `.cfi_startproc` and `.cfi_endproc` with symbolic monotonic advance markers that a
  later address-aware stage converts into real code deltas.
- **Structural validation**: enforces `.cfi_startproc`/`.cfi_endproc` pairing, rejects nested
  or unterminated procedures, and validates `.cfi_remember_state`/`.cfi_restore_state`
  balance.

## Example

```rust
use stratum_gas_cfi::{CfiOp, process};

let source = "\
    .file 1 \"example.c\"\n\
    .loc 1 10 0\n\
    .cfi_startproc\n\
    .cfi_def_cfa_offset 16\n\
    .cfi_endproc\n";

let model = process(source)?;
assert_eq!(model.fdes.len(), 1);
assert_eq!(
    model.fdes[0].instructions[0].op,
    CfiOp::DefCfaOffset { offset: 16 }
);
assert_eq!(model.lines.files.len(), 1);
assert_eq!(model.lines.locations.len(), 1);
# Ok::<(), stratum_gas_cfi::Error>(())
```

## Features

This crate has no Cargo features. It is `#![no_std]` (requiring `alloc`) and performs no source
indexing or panics, matching the workspace lint policy.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

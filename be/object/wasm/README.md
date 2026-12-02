# `stratum_wasm`

A read/write codec mapping a WebAssembly (`wasm32`) module to and from the format-neutral Stratum
object model (`stratum_oir`).

## What it provides

- **`Wasm`**: zero-sized `OirBridge` implementation delegating to `read` and `write`.
- **`read` and `write`**: validate, parse, and emit `wasm32` binary modules from and to an
  `ObjectModule`.
- **`samples`**: deterministic `wasm32-wasi` "Hello, wasm!" and full-featured sample builders
  (`hello_module`, `full_featured_module`, `hello_world_wasm32_wasi`, `hello_bytes`,
  `full_featured_bytes`).

### Scope and limitations

The writer supports `wasm32` executable modules. When an `ObjectModule` carries Wasm format facts,
the writer serializes those standard and custom section payloads directly after checking that
generic imports, exports, and entry metadata still agree with the preserved facts. For legacy OIR
samples without Wasm facts it can still lay out a canonical `wasm32-wasi` command module with
type, import, function, memory, export, code, and data sections.

For high-fidelity fixtures the writer also preserves raw OIR sections named for every standard
WebAssembly section: `custom`, `type`, `import`, `function`, `table`, `memory`, `global`,
`export`, `start`, `element`, `code`, `data`, and `data-count`. The custom `name` section is
represented as `wasm.custom.name` and maps to OIR debug-style section data.

The reader validates and parses the listed `wasm32` core sections and custom sections back into an
`ObjectModule`, recovering exact section payload facts, import/export metadata, code/data roles,
and an entry function only when the module declares a `start` section or exports `_start`.
Absence of an entry point is preserved. Native execution uses `wasmtime` when available, and
optional validation uses `wasm-tools`.

Validation and projection support the `wasm32` proposals representable by this model, including
reference types, bulk/multi-memory operations, SIMD (including `v128.const`), threads/shared
memory, tail calls, and extended numeric constant expressions. `Memory64`, exception tag sections,
GC/typed-function-reference types, and component binaries are rejected because their structure
cannot yet be projected losslessly into these OIR facts.

## Example

```rust
use stratum_oir::{BinaryFormat, OirBridge};
use stratum_wasm::{Wasm, samples};

let module = samples::hello_world_wasm32_wasi()?;
let bytes = Wasm.write(&module)?;
let reparsed = Wasm.read(&bytes)?;

assert_eq!(reparsed.format(), BinaryFormat::Wasm);
assert_eq!(reparsed.entry(), Some(1));
assert_eq!(Wasm.write(&reparsed)?, bytes);
# Ok::<(), stratum_oir::Error>(())
```

## Features

This crate is `#![no_std]` (using `alloc`) and defines no optional Cargo features.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/theseus-rs/stratum/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/theseus-rs/stratum/blob/main/LICENSE-MIT) at your option.

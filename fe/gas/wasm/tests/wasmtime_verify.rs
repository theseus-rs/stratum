//! Integration tests (`wasmtime_verify`) for `stratum_gas_wasm`.

use std::path::Path;
use std::process::Command;
use stratum_gas_wasm::encode;

fn push_uleb(out: &mut Vec<u8>, mut value: usize) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn push_section(module: &mut Vec<u8>, id: u8, payload: &[u8]) {
    module.push(id);
    push_uleb(module, payload.len());
    module.extend_from_slice(payload);
}

fn assemble_body(locals: &[(usize, u8)], insns: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    push_uleb(&mut body, locals.len());
    for &(count, valtype) in locals {
        push_uleb(&mut body, count);
        body.push(valtype);
    }
    for &(mnemonic, operands) in insns {
        let bytes = encode(mnemonic, operands)
            .map_err(|err| format!("failed to encode `{mnemonic} {operands}`: {err}"))?;
        body.extend_from_slice(&bytes);
    }
    let mut framed = Vec::new();
    push_uleb(&mut framed, body.len());
    framed.extend_from_slice(&body);
    Ok(framed)
}

fn build_test_module() -> Result<Vec<u8>, String> {
    // Function 0: fib(n: i32) -> i32 (recursive)
    let fib_body = assemble_body(
        &[],
        &[
            ("local.get", "0"),
            ("i32.const", "2"),
            ("i32.lt_s", ""),
            ("if", "i32"),
            ("local.get", "0"),
            ("else", ""),
            ("local.get", "0"),
            ("i32.const", "1"),
            ("i32.sub", ""),
            ("call", "0"),
            ("local.get", "0"),
            ("i32.const", "2"),
            ("i32.sub", ""),
            ("call", "0"),
            ("i32.add", ""),
            ("end", ""),
            ("end", ""),
        ],
    )?;

    // Function 1: simd_add(x: i32) -> i32: splat x, add [1, 2, 3, 4], extract lane 2 (= x + 3)
    let simd_body = assemble_body(
        &[],
        &[
            ("local.get", "0"),
            ("i32x4.splat", ""),
            ("v128.const", "i32x4 1 2 3 4"),
            ("i32x4.add", ""),
            ("i32x4.extract_lane", "2"),
            ("end", ""),
        ],
    )?;

    // Function 2: mem_rt(x: i32) -> i32: store x at offset 16, bulk-copy 4 bytes to 32, load at 32
    let mem_body = assemble_body(
        &[],
        &[
            ("i32.const", "16"),
            ("local.get", "0"),
            ("i32.store", "offset=0 align=4"),
            ("i32.const", "32"),
            ("i32.const", "16"),
            ("i32.const", "4"),
            ("memory.copy", "0, 0"),
            ("i32.const", "0"),
            ("i32.load", "a=2 32"),
            ("end", ""),
        ],
    )?;

    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section: 1 type: (i32) -> (i32)
    push_section(&mut wasm, 1, &[0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f]);
    // Function section: 3 functions of type 0
    push_section(&mut wasm, 3, &[0x03, 0x00, 0x00, 0x00]);
    // Memory section: 1 memory, min 1 page
    push_section(&mut wasm, 5, &[0x01, 0x00, 0x01]);
    // Export section: fib (0), simd_add (1), mem_rt (2)
    let mut exports = vec![0x03];
    for (name, idx) in [("fib", 0_u8), ("simd_add", 1_u8), ("mem_rt", 2_u8)] {
        push_uleb(&mut exports, name.len());
        exports.extend_from_slice(name.as_bytes());
        exports.push(0x00);
        exports.push(idx);
    }
    push_section(&mut wasm, 7, &exports);

    // Code section: 3 bodies
    let mut code = vec![0x03];
    code.extend_from_slice(&fib_body);
    code.extend_from_slice(&simd_body);
    code.extend_from_slice(&mem_body);
    push_section(&mut wasm, 10, &code);

    Ok(wasm)
}

#[test]
fn assembled_wasm_executes_correctly_in_wasmtime() -> Result<(), String> {
    let wasm = build_test_module()?;
    let wasmtime = Path::new("/Users/brianheineman/.wasmtime/bin/wasmtime");
    if !wasmtime.exists() {
        return Ok(());
    }

    let tmp_path = std::env::temp_dir().join(format!(
        "stratum_gas_wasm_verify_{}.wasm",
        std::process::id()
    ));
    std::fs::write(&tmp_path, &wasm).map_err(|err| err.to_string())?;

    let cases = [
        ("fib", "10", "55"),
        ("simd_add", "39", "42"),
        ("mem_rt", "123456", "123456"),
    ];
    for (func, arg, expected) in cases {
        let output = Command::new(wasmtime)
            .arg("--invoke")
            .arg(func)
            .arg(&tmp_path)
            .arg(arg)
            .output()
            .map_err(|err| err.to_string())?;
        if !output.status.success() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort temporary file cleanup"
            )]
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!(
                "wasmtime failed on {func}({arg}): {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if stdout != expected {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort temporary file cleanup"
            )]
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("{func}({arg}): expected {expected}, got {stdout}"));
        }
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort temporary file cleanup"
    )]
    let _ = std::fs::remove_file(&tmp_path);
    Ok(())
}

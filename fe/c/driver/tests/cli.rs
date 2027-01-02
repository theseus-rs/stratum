//! Integration tests (`cli`) for `stratum_c_driver`.

#![cfg(feature = "std")]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn fixture_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("stratum-driver-{name}-{}", std::process::id()))
}

#[test]
fn binary_compiles_input_file() {
    let input = fixture_path("ok.c");
    fs::write(&input, "int main(void) { return 0; }\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=ast")
        .arg(&input)
        .output()
        .unwrap();

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("(tu"));

    fs::remove_file(input).unwrap();
}

#[test]
fn binary_emits_each_stage_and_uses_include_dirs() {
    let dir = fixture_path("include-dir");
    let input = dir.join("stages.c");
    let header = dir.join("hdr.h");
    fs::create_dir_all(&dir).unwrap();
    fs::write(&header, "#define VALUE 7\nint from_header;\n").unwrap();
    fs::write(
        &input,
        r#"#include "hdr.h"
#define X 1
#define ADD(a, b) a + b
#define STR(x) #x
#define HASH_TAIL(x) #
#define HASH_PLUS(x) # + x
#define CAT(a, b) a ## b
#define VA(a, ...) a + __VA_ARGS__
#if defined X
int sum = ADD(1, 2);
#elif 1
int skipped;
#else
int skipped_else;
#endif
#undef X
#ifndef X
const char *s = STR(hello   world);
int CAT(ma, in) = VA(1, 2);
#endif
#if 0
#error skipped
#else
int live;
#endif
int x = VALUE;
"#,
    )
    .unwrap();

    let pp_tokens = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("-I")
        .arg(&dir)
        .arg("--emit")
        .arg("pptokens")
        .arg(&input)
        .output()
        .unwrap();
    assert!(pp_tokens.status.success());
    let pp_output = String::from_utf8_lossy(&pp_tokens.stdout);
    assert!(pp_output.contains("number 7"));
    assert!(pp_output.contains("string \"hello world\""));
    assert!(pp_output.contains("ident main"));

    let tokens = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("-I")
        .arg(&dir)
        .arg("--emit=tokens")
        .arg(&input)
        .output()
        .unwrap();
    assert!(tokens.status.success());
    let token_output = String::from_utf8_lossy(&tokens.stdout);
    assert!(token_output.contains("keyword int"));
    assert!(token_output.contains("int 7"));

    let hir = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg(format!("-I{}", dir.display()))
        .arg("--emit")
        .arg("hir")
        .arg(&input)
        .output()
        .unwrap();
    assert!(hir.status.success());
    assert!(String::from_utf8_lossy(&hir.stdout).contains("var x"));

    let hash_input = dir.join("hash.c");
    fs::write(
        &hash_input,
        "#define HASH_TAIL(x) #\n#define HASH_PLUS(x) # + x\nHASH_TAIL(a)\nHASH_PLUS(a)\n",
    )
    .unwrap();
    let hash = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=pptokens")
        .arg(&hash_input)
        .output()
        .unwrap();
    assert!(hash.status.success());
    assert!(String::from_utf8_lossy(&hash.stdout).contains("punct #"));

    let error_input = dir.join("error.c");
    fs::write(&error_input, "#error forced\nint after;\n").unwrap();
    let error = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=pptokens")
        .arg(&error_input)
        .output()
        .unwrap();
    assert_eq!(error.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&error.stderr).contains("#error forced"));

    fs::remove_file(error_input).unwrap();
    fs::remove_file(hash_input).unwrap();
    fs::remove_file(input).unwrap();
    fs::remove_file(header).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn binary_enforces_requested_std() {
    let input = fixture_path("std.c");
    fs::write(
        &input,
        "int f(void) { int x = 0; x = 1; int y = x; return y; }\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--std=c89")
        .arg("--emit=ast")
        .arg(&input)
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(1));
    assert_eq!(output.stdout, [] as [u8; 0]);
    assert_ne!(output.stderr, [] as [u8; 0]);

    fs::remove_file(input).unwrap();
}

#[test]
fn binary_prints_help_to_stdout_and_exits_zero() {
    let output = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--help")
        .output()
        .unwrap();

    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("usage: stratum-c"));
    assert_eq!(output.stderr, [] as [u8; 0]);
}

#[test]
fn binary_reports_malformed_arguments_and_missing_files() {
    let bad_emit = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=bad")
        .arg("input.c")
        .output()
        .unwrap();
    assert_eq!(bad_emit.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_emit.stderr).contains("unknown --emit"));

    let bad_std = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--std")
        .arg("bad")
        .arg("input.c")
        .output()
        .unwrap();
    assert_eq!(bad_std.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_std.stderr).contains("unknown --std"));

    let missing = fixture_path("missing.c");
    let missing_file = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg(&missing)
        .output()
        .unwrap();
    assert_eq!(missing_file.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_file.stderr).contains("cannot read"));
}

#[test]
fn binary_prints_version_and_embedded_license_notices() {
    let version = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    let version_out = String::from_utf8_lossy(&version.stdout);
    assert!(version_out.contains("stratum-c"));
    assert!(version_out.contains("Apache-2.0 OR MIT"));

    let license = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--license")
        .output()
        .unwrap();
    assert!(license.status.success());
    let license_out = String::from_utf8_lossy(&license.stdout);
    assert!(license_out.contains("MIT License"));
    assert!(license_out.contains("Apache License"));
    assert!(license_out.contains("Third-Party Notices"));
}

#[test]
fn binary_emits_optimized_mir() {
    let input = fixture_path("mir.c");
    fs::write(&input, "int main(void) { int x = 20; return x + 22; }\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=mir")
        .arg("-O2")
        .arg("--layout=lp64")
        .arg(&input)
        .output()
        .unwrap();

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("layout little ptr=8/8 int=8 f128=16"));
    assert!(stdout.contains("func external @main() -> i32"));
    assert!(stdout.contains("const i32 42"));

    fs::remove_file(input).unwrap();
}

#[test]
fn binary_hir_omits_tentative_generic_selection_and_c23_decimal_literals_emit_mir() {
    let gen_input = fixture_path("generic_tentative.c");
    fs::write(
        &gen_input,
        "struct S { int x; };\nint f(struct S s) { return _Generic(s.x, double: 1, int: 2); }\n",
    )
    .unwrap();

    let hir_out = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=hir")
        .arg(&gen_input)
        .output()
        .unwrap();
    assert!(hir_out.status.success());
    let hir_stdout = String::from_utf8_lossy(&hir_out.stdout);
    assert!(hir_stdout.contains("generic-selection\n"));
    assert!(!hir_stdout.contains("generic-selection selected 0"));

    let c23_input = fixture_path("c23_decimals.c");
    fs::write(
        &c23_input,
        "int main(void) { return (int)1.0df + (int)2.0dd + (int)3.0dl + (int)sizeof(1.0dl); }\n",
    )
    .unwrap();
    let mir_out = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--std=c23")
        .arg("--layout=lp64")
        .arg("--emit=mir")
        .arg("-O2")
        .arg(&c23_input)
        .output()
        .unwrap();
    assert!(
        mir_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mir_out.stderr)
    );
    let mir_stdout = String::from_utf8_lossy(&mir_out.stdout);
    assert!(mir_stdout.contains("const i32 22"));

    // `--emit=mir --target=<T>` derives consistent CDataModel and MIR DataLayout from `<T>`.
    let ptr_input = fixture_path("mir_target_ptr.c");
    fs::write(
        &ptr_input,
        "int main(void) { return (int)sizeof(void *); }\n",
    )
    .unwrap();
    for (triple, layout_pat, ret_pat) in [
        ("avr", "layout little ptr=2/", "const i16 2"),
        ("i686-linux-gnu", "layout little ptr=4/", "const i32 4"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
            .arg("--emit=mir")
            .arg(format!("--target={triple}"))
            .arg("-O2")
            .arg(&ptr_input)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "stderr ({triple}): {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains(layout_pat),
            "expected `{layout_pat}` for {triple}, got:\n{stdout}"
        );
        assert!(
            stdout.contains(ret_pat),
            "expected `{ret_pat}` for {triple}, got:\n{stdout}"
        );
    }
    fs::remove_file(ptr_input).unwrap();

    fs::remove_file(gen_input).unwrap();
    fs::remove_file(c23_input).unwrap();
}

#[cfg(unix)]
#[test]
fn binary_handles_non_utf8_argv_without_panicking() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    let bin = env!("CARGO_BIN_EXE_stratum-c");

    let bad_flag = Command::new(bin)
        .arg(OsStr::from_bytes(b"--bad_\xff"))
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_flag.stderr).contains("unknown option"));

    let missing_non_utf8 = Command::new(bin)
        .arg(OsStr::from_bytes(b"/nonexistent/stratum_\xff.c"))
        .output()
        .unwrap();
    assert_eq!(missing_non_utf8.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_non_utf8.stderr).contains("cannot read"));

    let valid_input = fixture_path("non_utf8_out.c");
    fs::write(&valid_input, "int main(void) { return 0; }\n").unwrap();
    let bad_out_non_utf8 = Command::new(bin)
        .arg("--emit=lir")
        .arg(OsStr::from_bytes(
            b"--output=/nonexistent/stratum_\xff/out.lir",
        ))
        .arg(&valid_input)
        .output()
        .unwrap();
    fs::remove_file(valid_input).unwrap();
    assert_eq!(bad_out_non_utf8.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&bad_out_non_utf8.stderr);
    assert!(
        !stderr.contains("unknown option"),
        "--output=<non-utf8> must not be rejected as unknown option: {stderr}"
    );
    assert!(
        stderr.contains("cannot write"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end CLI codegen verification across formats"
)]
fn binary_emits_lir_asm_and_elf_object_files() {
    let input = fixture_path("codegen.c");
    let lir_out_path = fixture_path("codegen.lir");
    let obj_out_path = fixture_path("codegen.o");
    fs::write(&input, "int add(int a, int b) { return a + b; }\n").unwrap();

    let lir = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit")
        .arg("lir")
        .arg("--target")
        .arg("aarch64-linux-gnu")
        .arg("-O2")
        .arg("-o")
        .arg(&lir_out_path)
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        lir.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&lir.stderr)
    );
    let lir_text = fs::read_to_string(&lir_out_path).unwrap();
    assert!(lir_text.contains("target aarch64-linux-gnu"));
    assert!(lir_text.contains("stage framed"));

    let asm = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=asm")
        .arg("--target=x86_64-linux-gnu")
        .arg("-O2")
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        asm.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&asm.stderr)
    );
    let asm_text = String::from_utf8_lossy(&asm.stdout);
    assert!(asm_text.contains(".text"));
    assert!(asm_text.contains("add"));

    let obj = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=obj")
        .arg("--target=riscv64-linux-gnu")
        .arg("--output")
        .arg(&obj_out_path)
        .arg(&input)
        .output()
        .unwrap();
    assert!(
        obj.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&obj.stderr)
    );
    let elf_bytes = fs::read(&obj_out_path).unwrap();
    assert!(elf_bytes.starts_with(b"\x7fELF"));

    // --emit=obj without -o fails cleanly with exit code 2.
    let no_out = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=obj")
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(no_out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&no_out.stderr).contains("-o <path>"));

    // Unknown --target fails cleanly with exit code 2.
    let bad_target = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--target=no-such-isa")
        .arg(&input)
        .output()
        .unwrap();
    assert_eq!(bad_target.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&bad_target.stderr).contains("unknown --target"));

    // Win64 target automatically selects LLP64 data model (`sizeof(long) == 4`).
    let win_input = fixture_path("win64_long.c");
    fs::write(
        &win_input,
        "int sz_long(void) { return (int)sizeof(long); }\n",
    )
    .unwrap();
    let win_lir = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=lir")
        .arg("--target=x86_64-windows-msvc")
        .arg("-O2")
        .arg(format!("--output={}", lir_out_path.display()))
        .arg(&win_input)
        .output()
        .unwrap();
    assert!(win_lir.status.success());
    let win_text = fs::read_to_string(&lir_out_path).unwrap();
    assert!(win_text.contains("const.int"));
    assert!(win_text.contains(", 4"));

    // Multi-format native object emission: Wasm32, PE (Win64), Mach-O (Darwin), and ELF (AVR/MIPS64).
    for (triple, magic) in [
        ("wasm32", &b"\0asm"[..]),
        ("x86_64-windows-msvc", &[0x64_u8, 0x86_u8][..]),
        ("aarch64-apple-darwin", &b"\xCF\xFA\xED\xFE"[..]),
        ("avr", &b"\x7fELF"[..]),
        ("mips64", &b"\x7fELF"[..]),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
            .arg("--emit=obj")
            .arg(format!("--target={triple}"))
            .arg("--output")
            .arg(&obj_out_path)
            .arg(&input)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "target {triple} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let bytes = fs::read(&obj_out_path).unwrap();
        assert!(
            bytes.starts_with(magic),
            "unexpected magic for target {triple}: {:?}",
            bytes.get(..bytes.len().min(8))
        );
    }

    // 8-bit MCS-48 rejects 16-bit C `int` cleanly and emits valid ELF for 8-bit-only C.
    let mcs48_wide = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=obj")
        .arg("--target=mcs48")
        .arg("--output")
        .arg(&obj_out_path)
        .arg(&input)
        .output()
        .unwrap();
    assert!(!mcs48_wide.status.success());
    assert!(
        String::from_utf8_lossy(&mcs48_wide.stderr)
            .contains("scalar type exceeds target native register width")
    );
    let mcs48_input = fixture_path("lir_mcs48.c");
    fs::write(
        &mcs48_input,
        "signed char id(signed char x) { return x; }\n",
    )
    .unwrap();
    let mcs48_ok = Command::new(env!("CARGO_BIN_EXE_stratum-c"))
        .arg("--emit=obj")
        .arg("--target=mcs48")
        .arg("--output")
        .arg(&obj_out_path)
        .arg(&mcs48_input)
        .output()
        .unwrap();
    assert!(
        mcs48_ok.status.success(),
        "target mcs48 (i8) failed: {}",
        String::from_utf8_lossy(&mcs48_ok.stderr)
    );
    assert!(fs::read(&obj_out_path).unwrap().starts_with(b"\x7fELF"));
    fs::remove_file(mcs48_input).unwrap();

    fs::remove_file(win_input).unwrap();
    fs::remove_file(input).unwrap();
    fs::remove_file(lir_out_path).unwrap();
    fs::remove_file(obj_out_path).unwrap();
}

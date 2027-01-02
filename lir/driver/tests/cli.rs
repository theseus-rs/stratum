//! Integration CLI tests for `stratum-lir` (`stratum_lir_driver`).

#![cfg(feature = "std")]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn tmp(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("stratum-lir-cli-{name}-{}", std::process::id()))
}

const SAMPLE_MIR: &str = "\
layout little ptr=8/8 int=8 f128=16

func external @main() -> i32 {
  bb0:
    %0 = const i32 42
    ret %0
}
";

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end CLI subcommand and metadata integration test"
)]
fn cli_full_pipeline_subcommands_and_metadata_flags() {
    let mir_path = tmp("in.mir");
    let lir_path = tmp("mid.lir");
    let alloc_path = tmp("framed.lir");
    let raised_path = tmp("raised.mir");
    let asm_path = tmp("out.s");
    let obj_path = tmp("out.o");
    fs::write(&mir_path, SAMPLE_MIR).unwrap();

    let bin = env!("CARGO_BIN_EXE_stratum-lir");

    // --help, --version, --license, --third-party-notices
    let help = Command::new(bin).arg("--help").output().unwrap();
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("stratum-lir parse"));

    let ver = Command::new(bin).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("stratum-lir"));

    let lic = Command::new(bin).arg("--license").output().unwrap();
    assert!(lic.status.success());
    let lic_s = String::from_utf8_lossy(&lic.stdout);
    assert!(lic_s.contains("Apache License") && lic_s.contains("MIT License"));

    let tpn = Command::new(bin)
        .arg("--third-party-notices")
        .output()
        .unwrap();
    assert!(tpn.status.success());

    // lower MIR -> LIR (virtual)
    let lower = Command::new(bin)
        .args(["lower", "--target=aarch64-apple-darwin", "-o"])
        .arg(&lir_path)
        .arg(&mir_path)
        .output()
        .unwrap();
    assert!(
        lower.status.success(),
        "{}",
        String::from_utf8_lossy(&lower.stderr)
    );
    let lir_txt = fs::read_to_string(&lir_path).unwrap();
    assert!(lir_txt.contains("target aarch64-apple-darwin"));
    assert!(lir_txt.contains("stage virtual"));

    // parse (both normal & --compact)
    let parse_out = Command::new(bin)
        .args(["parse", "--compact"])
        .arg(&lir_path)
        .output()
        .unwrap();
    assert!(parse_out.status.success());
    assert!(!String::from_utf8_lossy(&parse_out.stdout).contains("!span"));

    // verify
    let verify_out = Command::new(bin)
        .arg("verify")
        .arg(&lir_path)
        .output()
        .unwrap();
    assert!(verify_out.status.success());

    // alloc (framed)
    let alloc_out = Command::new(bin)
        .args(["alloc", "--output"])
        .arg(&alloc_path)
        .arg(&lir_path)
        .output()
        .unwrap();
    assert!(
        alloc_out.status.success(),
        "{}",
        String::from_utf8_lossy(&alloc_out.stderr)
    );
    assert!(
        fs::read_to_string(&alloc_path)
            .unwrap()
            .contains("stage framed")
    );

    // run
    let run_out = Command::new(bin)
        .args(["run", "--entry=main", "--fuel=10000"])
        .arg(&alloc_path)
        .output()
        .unwrap();
    assert!(
        run_out.status.success(),
        "{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    assert!(String::from_utf8_lossy(&run_out.stdout).contains("i32 42"));

    // raise LIR -> MIR (prints to stdout)
    let raise_out = Command::new(bin)
        .arg("raise")
        .arg(&alloc_path)
        .output()
        .unwrap();
    assert!(
        raise_out.status.success(),
        "{}",
        String::from_utf8_lossy(&raise_out.stderr)
    );
    assert!(String::from_utf8_lossy(&raise_out.stdout).contains("@main"));

    // emit-asm
    let asm_out = Command::new(bin)
        .args(["emit-asm", "-o"])
        .arg(&asm_path)
        .arg(&alloc_path)
        .output()
        .unwrap();
    assert!(asm_out.status.success());
    assert!(fs::read_to_string(&asm_path).unwrap().contains(".text"));

    // emit-obj (aarch64-apple-darwin emits a native 64-bit Mach-O binary)
    let obj_out = Command::new(bin)
        .args(["emit-obj", "-o"])
        .arg(&obj_path)
        .arg(&alloc_path)
        .output()
        .unwrap();
    assert!(
        obj_out.status.success(),
        "{}",
        String::from_utf8_lossy(&obj_out.stderr)
    );
    assert!(
        fs::read(&obj_path)
            .unwrap()
            .starts_with(b"\xCF\xFA\xED\xFE")
    );

    for p in [mir_path, lir_path, alloc_path, asm_path, obj_path] {
        fs::remove_file(p).unwrap();
    }
    let _ = raised_path;
}

#[test]
fn cli_reports_errors_cleanly() {
    let bin = env!("CARGO_BIN_EXE_stratum-lir");
    let bad_arg = Command::new(bin).arg("not-a-cmd").output().unwrap();
    assert_eq!(bad_arg.status.code(), Some(2));

    let missing = tmp("does-not-exist.lir");
    let miss_out = Command::new(bin)
        .arg("verify")
        .arg(&missing)
        .output()
        .unwrap();
    assert_eq!(miss_out.status.code(), Some(2));

    let bad_lir = tmp("bad.lir");
    fs::write(&bad_lir, "target invalid\n").unwrap();
    let bad_out = Command::new(bin)
        .arg("verify")
        .arg(&bad_lir)
        .output()
        .unwrap();
    assert_eq!(bad_out.status.code(), Some(1));
    fs::remove_file(bad_lir).unwrap();
}

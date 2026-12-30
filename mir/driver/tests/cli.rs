//! Integration tests for the `stratum-mir` binary.

#![cfg(feature = "std")]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn fixture_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("stratum-mir-cli-{name}-{}", std::process::id()))
}

#[test]
fn binary_runs_parse_verify_opt_run_raise_and_metadata_flags() {
    let bin = env!("CARGO_BIN_EXE_stratum-mir");

    let version = Command::new(bin).arg("--version").output().ok();
    assert!(version.as_ref().is_some_and(|o| o.status.success()));
    assert!(
        version
            .as_ref()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("stratum-mir"))
    );

    let license = Command::new(bin).arg("--license").output().ok();
    assert!(license.as_ref().is_some_and(|o| o.status.success()));
    assert!(
        license
            .as_ref()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("Apache License"))
    );

    let input = fixture_path("sample.mir");
    let src = "\
func external @main() -> i32 {
  slot %s0: i32
bb0:
  %v0 = stack_addr %s0
  %v1 = const i32 20
  %v2 = const i32 22
  %v3 = add i32 %v1, %v2
  store i32 %v3, %v0
  %v4 = load i32, %v0
  ret %v4
}
";
    assert!(fs::write(&input, src).is_ok());

    let parsed = Command::new(bin).arg("parse").arg(&input).output().ok();
    assert!(parsed.as_ref().is_some_and(|o| o.status.success()));

    let verified = Command::new(bin).arg("verify").arg(&input).output().ok();
    assert!(verified.as_ref().is_some_and(|o| o.status.success()));

    let opt = Command::new(bin)
        .args(["opt", "-O2", "--compact"])
        .arg(&input)
        .output()
        .ok();
    assert!(opt.as_ref().is_some_and(|o| {
        o.status.success() && String::from_utf8_lossy(&o.stdout).contains("const i32 42")
    }));

    let ran = Command::new(bin).arg("run").arg(&input).output().ok();
    assert!(ran.as_ref().is_some_and(|o| {
        o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "i32 42"
    }));

    let raised = Command::new(bin).arg("raise").arg(&input).output().ok();
    assert!(raised.as_ref().is_some_and(|o| {
        o.status.success() && String::from_utf8_lossy(&o.stdout).contains("function main")
    }));

    let bad = Command::new(bin).arg("bogus").output().ok();
    assert_eq!(bad.and_then(|o| o.status.code()), Some(2));

    let empty_passes = Command::new(bin)
        .args(["opt", "--passes", ""])
        .arg(&input)
        .output()
        .ok();
    assert_eq!(empty_passes.as_ref().and_then(|o| o.status.code()), Some(2));
    assert!(
        empty_passes
            .as_ref()
            .is_some_and(|o| !String::from_utf8_lossy(&o.stderr).starts_with("error: error:"))
    );

    drop(fs::remove_file(&input));
}

#[test]
fn sccp_unreachable_ssa_dependency_roundtrips_through_cli() {
    let bin = env!("CARGO_BIN_EXE_stratum-mir");
    let input = fixture_path("sccp_unreach.mir");
    let dumped = fixture_path("sccp_unreach_out.mir");
    // Constant branch discards bb2 -> bb1 where bb2 defines %v and bb1 uses %v.
    let src = "\
func external @main() -> i32 {
bb0:
  %c = const i1 0
  br %c, bb2, bb3
bb1:
  %r = add i32 %v, %v
  ret %r
bb2:
  %v = const i32 21
  jump bb1
bb3:
  %z = const i32 7
  ret %z
}
";
    assert!(fs::write(&input, src).is_ok());

    let opt = Command::new(bin)
        .args(["opt", "--passes", "sccp"])
        .arg(&input)
        .output()
        .ok();
    assert!(opt.as_ref().is_some_and(|o| o.status.success()));
    let opt_text = opt.map_or_default(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    assert!(fs::write(&dumped, &opt_text).is_ok());

    let verified = Command::new(bin).arg("verify").arg(&dumped).output().ok();
    assert!(
        verified.as_ref().is_some_and(|o| o.status.success()),
        "sccp dump failed verify:\n{opt_text}"
    );
    let ran = Command::new(bin).arg("run").arg(&dumped).output().ok();
    assert!(ran.as_ref().is_some_and(
        |o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "i32 7"
    ));

    drop(fs::remove_file(&input));
    drop(fs::remove_file(&dumped));
}

#[cfg(unix)]
#[test]
fn binary_handles_non_utf8_argv_without_panicking() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;

    let bin = env!("CARGO_BIN_EXE_stratum-mir");

    let bad_subcmd = Command::new(bin)
        .arg(OsStr::from_bytes(b"sub_\xff"))
        .output()
        .ok();
    assert_eq!(bad_subcmd.as_ref().and_then(|o| o.status.code()), Some(2));
    assert!(
        bad_subcmd
            .as_ref()
            .is_some_and(|o| String::from_utf8_lossy(&o.stderr).contains("unknown subcommand"))
    );

    let bad_flag = Command::new(bin)
        .arg("parse")
        .arg(OsStr::from_bytes(b"--bad_\xff"))
        .output()
        .ok();
    assert_eq!(bad_flag.as_ref().and_then(|o| o.status.code()), Some(2));
    assert!(
        bad_flag
            .as_ref()
            .is_some_and(|o| String::from_utf8_lossy(&o.stderr).contains("unknown option"))
    );

    let missing_non_utf8 = Command::new(bin)
        .arg("parse")
        .arg(OsStr::from_bytes(b"/nonexistent/stratum_\xff.mir"))
        .output()
        .ok();
    assert_eq!(
        missing_non_utf8.as_ref().and_then(|o| o.status.code()),
        Some(2)
    );
    assert!(
        missing_non_utf8
            .as_ref()
            .is_some_and(|o| String::from_utf8_lossy(&o.stderr).contains("cannot read"))
    );
}

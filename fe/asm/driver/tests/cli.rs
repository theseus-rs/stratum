//! Integration tests (`cli`) for `stratum_asm_driver`.

#![cfg(feature = "std")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn temp_dir(name: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("stratum-asm-cli-{name}-{}", std::process::id()));
    match std::fs::remove_dir_all(&dir) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("cannot clean temp dir {}: {err}", dir.display())),
    }
    std::fs::create_dir_all(&dir)
        .map_err(|err| format!("cannot create temp dir {}: {err}", dir.display()))?;
    Ok(dir)
}

fn assemble(bin: &str, input: &Path, output: &Path) -> Result<Output, String> {
    Command::new(bin)
        .arg("assemble")
        .arg(input)
        .arg("-o")
        .arg(output)
        .output()
        .map_err(|err| format!("cannot run stratum-asm assemble: {err}"))
}

fn assert_canonical_target_guards(
    bin: &str,
    dir: &Path,
    canonical: &Path,
    disassembled: &[u8],
) -> Result<(), String> {
    let conflict_object = dir.join("conflict.o");
    let conflict = Command::new(bin)
        .arg("assemble")
        .arg("--arch=x86_64")
        .arg(canonical)
        .arg("-o")
        .arg(&conflict_object)
        .output()
        .map_err(|err| format!("cannot test conflicting canonical target: {err}"))?;
    if conflict.status.code() != Some(1)
        || !String::from_utf8_lossy(&conflict.stderr).contains("conflicts with explicit --arch")
        || conflict_object.exists()
    {
        return Err(format!(
            "explicit conflict was not rejected: status={:?} stderr={}",
            conflict.status.code(),
            String::from_utf8_lossy(&conflict.stderr)
        ));
    }

    let duplicate_source = dir.join("duplicate-target.s");
    let mut duplicate_text = b".target arch=aarch64 endian=little ptr=64\n".to_vec();
    duplicate_text.extend_from_slice(disassembled);
    std::fs::write(&duplicate_source, duplicate_text)
        .map_err(|err| format!("cannot write {}: {err}", duplicate_source.display()))?;
    let duplicate_object = dir.join("duplicate.o");
    let duplicate = assemble(bin, &duplicate_source, &duplicate_object)?;
    if duplicate.status.code() != Some(1)
        || !String::from_utf8_lossy(&duplicate.stderr)
            .contains("duplicate canonical target directive")
        || duplicate_object.exists()
    {
        return Err(format!(
            "duplicate target was not rejected: status={:?} stderr={}",
            duplicate.status.code(),
            String::from_utf8_lossy(&duplicate.stderr)
        ));
    }

    let rebuilt = dir.join("rebuilt.o");
    let matching = Command::new(bin)
        .arg("assemble")
        .arg("--arch=aarch64")
        .arg(canonical)
        .arg("-o")
        .arg(&rebuilt)
        .output()
        .map_err(|err| format!("cannot reassemble AArch64 canonical source: {err}"))?;
    if !matching.status.success() {
        return Err(format!(
            "matching target failed: {}",
            String::from_utf8_lossy(&matching.stderr)
        ));
    }
    let bytes = std::fs::read(&rebuilt)
        .map_err(|err| format!("cannot read {}: {err}", rebuilt.display()))?;
    let target = stratum_elf::read(&bytes)
        .map_err(|err| format!("cannot parse {}: {err}", rebuilt.display()))?
        .target();
    if target != stratum_oir::TargetSpec::aarch64() {
        return Err(format!("rebuilt object has wrong target: {target:?}"));
    }
    Ok(())
}

#[test]
fn binary_main_covers_success_and_argument_error_paths() -> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_stratum-asm");
    let dir = temp_dir("main")?;
    let input = dir.join("input.s");
    std::fs::write(&input, ".text\nnop\n")
        .map_err(|err| format!("cannot write {}: {err}", input.display()))?;

    let success = Command::new(bin)
        .arg("parse")
        .arg(&input)
        .output()
        .map_err(|err| format!("cannot run stratum-asm parse: {err}"))?;
    if !success.status.success() {
        return Err(format!(
            "parse failed with status {:?}: {}",
            success.status.code(),
            String::from_utf8_lossy(&success.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&success.stdout);
    if !stdout.contains("mnemonic=nop") {
        return Err(format!("unexpected parse stdout: {stdout}"));
    }

    for arguments in [
        &["--help"][..],
        &["parse", "--help"][..],
        &["assemble", "-h"][..],
        &["disassemble", "--help"][..],
    ] {
        let help = Command::new(bin)
            .args(arguments)
            .output()
            .map_err(|err| format!("cannot run stratum-asm {arguments:?}: {err}"))?;
        if !help.status.success() {
            return Err(format!(
                "help {arguments:?} failed with status {:?}: {}",
                help.status.code(),
                String::from_utf8_lossy(&help.stderr)
            ));
        }
        if !help.stderr.is_empty() {
            return Err(format!(
                "help {arguments:?} unexpectedly wrote stderr: {}",
                String::from_utf8_lossy(&help.stderr)
            ));
        }
        let stdout = String::from_utf8_lossy(&help.stdout);
        if !stdout.contains("usage: stratum-asm") {
            return Err(format!("unexpected help stdout: {stdout}"));
        }
    }

    for arguments in [&[][..], &["unknown"][..], &["parse"][..]] {
        let failure = Command::new(bin)
            .args(arguments)
            .output()
            .map_err(|err| format!("cannot run stratum-asm {arguments:?}: {err}"))?;
        if failure.status.code() != Some(2) {
            return Err(format!(
                "argument error {arguments:?} returned {:?}",
                failure.status.code()
            ));
        }
        if !failure.stdout.is_empty() || failure.stderr.is_empty() {
            return Err(format!(
                "argument error {arguments:?} used the wrong stream: stdout={} stderr={}",
                String::from_utf8_lossy(&failure.stdout),
                String::from_utf8_lossy(&failure.stderr)
            ));
        }
    }
    Ok(())
}

#[test]
fn binary_refuses_lexical_symlink_and_hardlink_output_aliases() -> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_stratum-asm");
    let dir = temp_dir("same-file")?;
    let original = ".text\nnop\n";

    let lexical = dir.join("lexical.s");
    std::fs::write(&lexical, original)
        .map_err(|err| format!("cannot write {}: {err}", lexical.display()))?;
    let result = assemble(bin, &lexical, &lexical)?;
    if result.status.code() != Some(2)
        || !String::from_utf8_lossy(&result.stderr).contains("same file")
    {
        return Err(format!(
            "lexical alias was not rejected: status={:?} stderr={}",
            result.status.code(),
            String::from_utf8_lossy(&result.stderr)
        ));
    }
    let after = std::fs::read_to_string(&lexical)
        .map_err(|err| format!("cannot reread {}: {err}", lexical.display()))?;
    if after != original {
        return Err("lexical alias modified the input".to_string());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let source = dir.join("symlink-source.s");
        let alias = dir.join("symlink-alias.s");
        std::fs::write(&source, original)
            .map_err(|err| format!("cannot write {}: {err}", source.display()))?;
        symlink(&source, &alias)
            .map_err(|err| format!("cannot symlink {}: {err}", alias.display()))?;
        let result = assemble(bin, &source, &alias)?;
        if result.status.code() != Some(2)
            || !String::from_utf8_lossy(&result.stderr).contains("same file")
        {
            return Err("symlink alias was not rejected".to_string());
        }
        if std::fs::read_to_string(&source)
            .map_err(|err| format!("cannot reread {}: {err}", source.display()))?
            != original
            || !std::fs::symlink_metadata(&alias)
                .map_err(|err| format!("cannot inspect {}: {err}", alias.display()))?
                .file_type()
                .is_symlink()
        {
            return Err("symlink alias modified or removed the input path".to_string());
        }

        let source = dir.join("hardlink-source.s");
        let alias = dir.join("hardlink-alias.s");
        std::fs::write(&source, original)
            .map_err(|err| format!("cannot write {}: {err}", source.display()))?;
        std::fs::hard_link(&source, &alias)
            .map_err(|err| format!("cannot hard-link {}: {err}", alias.display()))?;
        let result = assemble(bin, &source, &alias)?;
        if result.status.code() != Some(2)
            || !String::from_utf8_lossy(&result.stderr).contains("same file")
        {
            return Err("hardlink alias was not rejected".to_string());
        }
        if std::fs::read_to_string(&source)
            .map_err(|err| format!("cannot reread {}: {err}", source.display()))?
            != original
            || !alias.exists()
        {
            return Err("hardlink alias modified or removed the input path".to_string());
        }
    }
    Ok(())
}

#[test]
fn binary_aarch64_canonical_text_drives_default_reassembly_and_rejects_conflicts()
-> Result<(), String> {
    let bin = env!("CARGO_BIN_EXE_stratum-asm");
    let dir = temp_dir("aarch64-target")?;
    let source = dir.join("aarch64.s");
    let object = dir.join("aarch64.o");
    std::fs::write(&source, ".text\nnop\n")
        .map_err(|err| format!("cannot write {}: {err}", source.display()))?;
    let first = Command::new(bin)
        .arg("assemble")
        .arg("--arch")
        .arg("aarch64")
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .map_err(|err| format!("cannot assemble AArch64 source: {err}"))?;
    if !first.status.success() {
        return Err(format!(
            "AArch64 assembly failed: {}",
            String::from_utf8_lossy(&first.stderr)
        ));
    }

    let disassembled = Command::new(bin)
        .arg("disassemble")
        .arg(&object)
        .output()
        .map_err(|err| format!("cannot disassemble AArch64 object: {err}"))?;
    if !disassembled.status.success()
        || !String::from_utf8_lossy(&disassembled.stdout)
            .starts_with(".target arch=aarch64 endian=little ptr=64\n")
    {
        return Err(format!(
            "AArch64 disassembly lost its target: {}",
            String::from_utf8_lossy(&disassembled.stdout)
        ));
    }
    let canonical = dir.join("canonical.s");
    std::fs::write(&canonical, &disassembled.stdout)
        .map_err(|err| format!("cannot write {}: {err}", canonical.display()))?;

    let default_object = dir.join("default.o");
    let inherited = assemble(bin, &canonical, &default_object)?;
    if !inherited.status.success() {
        return Err(format!(
            "default reassembly did not inherit AArch64: {}",
            String::from_utf8_lossy(&inherited.stderr)
        ));
    }
    let bytes = std::fs::read(&default_object)
        .map_err(|err| format!("cannot read {}: {err}", default_object.display()))?;
    let target = stratum_elf::read(&bytes)
        .map_err(|err| format!("cannot parse {}: {err}", default_object.display()))?
        .target();
    if target != stratum_oir::TargetSpec::aarch64() {
        return Err(format!(
            "default rebuilt object has wrong target: {target:?}"
        ));
    }

    assert_canonical_target_guards(bin, &dir, &canonical, &disassembled.stdout)
}

#[test]
fn binary_prints_version_and_embedded_license_notices() {
    let bin = env!("CARGO_BIN_EXE_stratum-asm");

    for flag in ["--version", "-V"] {
        let version = Command::new(bin).arg(flag).output().unwrap();
        assert!(version.status.success(), "{flag}");
        assert!(version.stderr.is_empty(), "{flag}");
        let version_out = String::from_utf8_lossy(&version.stdout);
        assert!(version_out.contains("stratum-asm"), "{flag}: {version_out}");
        assert!(
            version_out.contains("Apache-2.0 OR MIT"),
            "{flag}: {version_out}"
        );
    }

    for flag in ["--license", "--third-party-notices"] {
        let license = Command::new(bin).arg(flag).output().unwrap();
        assert!(license.status.success(), "{flag}");
        assert!(license.stderr.is_empty(), "{flag}");
        let license_out = String::from_utf8_lossy(&license.stdout);
        assert!(license_out.contains("MIT License"), "{flag}");
        assert!(license_out.contains("Apache License"), "{flag}");
        assert!(license_out.contains("Third-Party Notices"), "{flag}");
        assert_eq!(license_out, stratum_asm_driver::license_notice());
    }
}

#[test]
fn library_api_reports_argument_frontend_object_and_canonical_target_errors() {
    use stratum_asm_driver::{
        Command, Options, assemble_source, check_source, disassemble_bytes, parse_args, run,
    };
    use stratum_oir::TargetSpec;

    let bad_arch = parse_args(&[
        "parse".to_string(),
        "--arch".to_string(),
        "nonexistent-arch".to_string(),
        "input.s".to_string(),
    ]);
    assert!(
        bad_arch
            .err()
            .is_some_and(|err| err.contains("unknown architecture"))
    );

    assert!(check_source("nop\n", TargetSpec::x86_64()).is_err());
    assert!(
        check_source(".text\nop imm(missing)\n", TargetSpec::x86_64())
            .err()
            .is_some_and(|err| err.contains("undefined symbol"))
    );
    assert!(assemble_source(".text\nbadop\n", TargetSpec::x86_64()).is_err());
    assert!(disassemble_bytes(&[0, 1, 2, 3]).is_err());

    let dir = temp_dir("lib-errors").unwrap();
    for (index, source) in [
        ".target\n",
        ".target nope\n",
        ".target arch=aarch64 endian=little\n",
        ".target arch=unknown endian=big ptr=32\n",
        ".target arch=other(0xnope) endian=big ptr=32\n",
    ]
    .into_iter()
    .enumerate()
    {
        let path = dir.join(format!("malformed-{index}.s"));
        std::fs::write(&path, source).unwrap();
        let code = run(&Options {
            command: Command::Parse {
                input: path,
                target: None,
            },
        });
        assert_eq!(code, 1, "{source}");
    }
}

//! Host-aware "Hello, world!" integration tests for emitted ELF executables.

mod support;

use stratum_elf::{read, samples, write};

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
use std::path::PathBuf;

#[test]
fn public_api_surface_is_covered() {
    support::exercise_public_api_surface();
}

fn x86_64_bytes() -> stratum_oir::Result<Vec<u8>> {
    let module = samples::hello_world_x86_64_linux()?;
    write(&module)
}

fn aarch64_bytes() -> stratum_oir::Result<Vec<u8>> {
    let module = samples::hello_world_aarch64_linux()?;
    write(&module)
}

fn read_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    Some(u64::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64")
))]
fn artifact_path(name: &str) -> std::io::Result<PathBuf> {
    let mut path = std::env::current_dir()?.join("target");
    std::fs::create_dir_all(&path)?;
    path.push(format!("stratum_{name}_{}.elf", std::process::id()));
    Ok(path)
}

#[test]
fn hello_load_segments_map_entry_to_text() {
    for bytes in [x86_64_bytes().unwrap(), aarch64_bytes().unwrap()] {
        let entry = read_u64(&bytes, 24);
        let phoff = read_u64(&bytes, 32).and_then(|value| usize::try_from(value).ok());
        let segment_offset =
            phoff.and_then(|offset| offset.checked_add(8).and_then(|at| read_u64(&bytes, at)));
        let segment_vaddr =
            phoff.and_then(|offset| offset.checked_add(16).and_then(|at| read_u64(&bytes, at)));

        assert_eq!(entry, Some(0x40_1000));
        assert_eq!(segment_offset, Some(0x1000));
        assert_eq!(segment_vaddr, entry);
    }
}

#[test]
fn x86_64_elf_is_structurally_valid() {
    let bytes = x86_64_bytes().unwrap();
    assert!(bytes.starts_with(b"\x7fELF"), "ELF magic");
    assert_eq!(bytes.get(4).copied(), Some(2), "ELFCLASS64");
    assert_eq!(bytes.get(5).copied(), Some(1), "little endian");
    let e_type = u16::from_le_bytes(bytes.get(16..18).and_then(|s| s.try_into().ok()).unwrap());
    let e_machine = u16::from_le_bytes(bytes.get(18..20).and_then(|s| s.try_into().ok()).unwrap());
    assert_eq!(e_type, 2);
    assert_eq!(e_machine, 62);
}

#[test]
fn aarch64_elf_is_structurally_valid() {
    let bytes = aarch64_bytes().unwrap();
    assert!(bytes.starts_with(b"\x7fELF"), "ELF magic");
    assert_eq!(bytes.get(4).copied(), Some(2), "ELFCLASS64");
    assert_eq!(bytes.get(5).copied(), Some(1), "little endian");
    let e_machine = u16::from_le_bytes(bytes.get(18..20).and_then(|s| s.try_into().ok()).unwrap());
    assert_eq!(e_machine, 183);
}

#[test]
fn native_reader_accepts_hello_fixtures() {
    for (name, bytes) in [
        ("x86_64", x86_64_bytes().unwrap()),
        ("aarch64", aarch64_bytes().unwrap()),
    ] {
        let parsed = read(&bytes).unwrap();
        assert_eq!(parsed.entry(), Some(0x40_1000), "{name}: entry");
        assert_eq!(write(&parsed).unwrap(), bytes, "{name}: write/read/write");
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn x86_64_elf_runs_and_prints_hello() {
    use std::os::unix::fs::PermissionsExt;

    let path = artifact_path("run_x86_64").unwrap();
    std::fs::write(&path, x86_64_bytes().unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let output = std::process::Command::new(&path).output().unwrap();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort temporary file cleanup"
    )]
    let _ = std::fs::remove_file(&path);
    assert!(
        output.status.success(),
        "process failed: {:?}",
        output.status
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        samples::HELLO_MESSAGE
    );
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[test]
fn aarch64_elf_runs_and_prints_hello() {
    use std::os::unix::fs::PermissionsExt;

    let path = artifact_path("run_aarch64").unwrap();
    std::fs::write(&path, aarch64_bytes().unwrap()).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let output = std::process::Command::new(&path).output().unwrap();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort temporary file cleanup"
    )]
    let _ = std::fs::remove_file(&path);
    assert!(
        output.status.success(),
        "process failed: {:?}",
        output.status
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        samples::HELLO_MESSAGE
    );
}

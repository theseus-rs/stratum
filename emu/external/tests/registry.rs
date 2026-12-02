//! Verifies that `targets/isa-support.toml`, `stratum_emu_external::FAMILY_EMULATORS`,
//! and the native `emu/*` workspace crates stay strictly synchronized.

#![cfg(feature = "std")]

extern crate alloc;

use alloc::collections::BTreeSet;
use std::fs;
use std::path::Path;
use stratum_emu_external::{
    EmulatorTier, FAMILY_EMULATORS, emulator_spec_for_family, external_runner_for_family,
};

const REGISTRY: &str = include_str!("../../../targets/isa-support.toml");

#[derive(Debug, PartialEq, Eq)]
struct RegistryEntry {
    name: String,
    emulator: String,
    emulator_bin: String,
}

fn quoted_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let line = line.trim();
    let (name, value) = line.split_once('=')?;
    if name.trim() != key {
        return None;
    }
    let value = value.trim().strip_prefix('"')?;
    let (quoted, _) = value.split_once('"')?;
    Some(quoted)
}

fn parse_registry_entries() -> Result<Vec<RegistryEntry>, String> {
    let mut entries = Vec::new();
    let mut in_family = false;
    let mut name: Option<String> = None;
    let mut emulator: Option<String> = None;
    let mut emulator_bin: Option<String> = None;

    let flush = |entries: &mut Vec<RegistryEntry>,
                 name: &mut Option<String>,
                 emulator: &mut Option<String>,
                 emulator_bin: &mut Option<String>|
     -> Result<(), String> {
        let family_name = name
            .take()
            .ok_or_else(|| "registry [[families]] block missing `name`".to_owned())?;
        let tier = emulator
            .take()
            .ok_or_else(|| format!("family `{family_name}` missing `emulator` field"))?;
        let runner_bin = emulator_bin
            .take()
            .ok_or_else(|| format!("family `{family_name}` missing `emulator_bin` field"))?;
        entries.push(RegistryEntry {
            name: family_name,
            emulator: tier,
            emulator_bin: runner_bin,
        });
        Ok(())
    };

    for line in REGISTRY.lines() {
        let trimmed = line.trim();
        if trimmed == "[[families]]" {
            if in_family {
                flush(&mut entries, &mut name, &mut emulator, &mut emulator_bin)?;
            }
            in_family = true;
            continue;
        }
        if !in_family {
            continue;
        }
        if let Some(val) = quoted_value(trimmed, "name") {
            name = Some(val.to_owned());
        } else if let Some(val) = quoted_value(trimmed, "emulator") {
            emulator = Some(val.to_owned());
        } else if let Some(val) = quoted_value(trimmed, "emulator_bin") {
            emulator_bin = Some(val.to_owned());
        }
    }
    if in_family {
        flush(&mut entries, &mut name, &mut emulator, &mut emulator_bin)?;
    }

    Ok(entries)
}

fn verify_entry(
    entry: &RegistryEntry,
    spec: &stratum_emu_external::FamilyEmulatorSpec,
    native_declared: &mut BTreeSet<String>,
) -> Result<(), String> {
    if entry.name != spec.family {
        return Err(format!(
            "family order mismatch: registry has `{}`, FAMILY_EMULATORS has `{}`",
            entry.name, spec.family
        ));
    }
    let parsed_tier = EmulatorTier::parse(&entry.emulator).ok_or_else(|| {
        format!(
            "family `{}` has unknown emulator tier `{}`",
            entry.name, entry.emulator
        )
    })?;
    if parsed_tier != spec.tier {
        return Err(format!(
            "family `{}` tier mismatch: registry `{parsed_tier}` vs table `{}`",
            entry.name, spec.tier
        ));
    }
    if entry.emulator_bin != spec.runner_bin {
        return Err(format!(
            "family `{}` runner_bin mismatch: registry `{}` vs table `{}`",
            entry.name, entry.emulator_bin, spec.runner_bin
        ));
    }
    if emulator_spec_for_family(&entry.name) != Some(spec) {
        return Err(format!("lookup failed for family `{}`", entry.name));
    }

    match spec.tier {
        EmulatorTier::None => {
            if !spec.runner_bin.is_empty() {
                return Err(format!(
                    "family `{}` with tier `none` must have empty `emulator_bin`",
                    entry.name
                ));
            }
            if external_runner_for_family(&entry.name).is_some() {
                return Err(format!(
                    "family `{}` with tier `none` unexpectedly produced an external runner",
                    entry.name
                ));
            }
        }
        EmulatorTier::Native => {
            let expected_crate = format!("stratum_emu_{}", entry.name);
            if spec.runner_bin != expected_crate {
                return Err(format!(
                    "native family `{}` expected `emulator_bin = \"{expected_crate}\"`, got `{}`",
                    entry.name, spec.runner_bin
                ));
            }
            if external_runner_for_family(&entry.name).is_some() {
                return Err(format!(
                    "native family `{}` unexpectedly produced an external runner",
                    entry.name
                ));
            }
            native_declared.insert(entry.name.clone());
        }
        EmulatorTier::QemuUser
        | EmulatorTier::QemuSystem
        | EmulatorTier::Wasmtime
        | EmulatorTier::Simh
        | EmulatorTier::GdbSim => {
            if spec.runner_bin.is_empty() {
                return Err(format!(
                    "external family `{}` must declare a non-empty `emulator_bin`",
                    entry.name
                ));
            }
            let runner = external_runner_for_family(&entry.name).ok_or_else(|| {
                format!(
                    "external family `{}` did not return an ExternalRunner",
                    entry.name
                )
            })?;
            let cmd = runner.command_spec(Path::new("/tmp/sample.bin"), &[]);
            let mentions_bin =
                cmd.program == spec.runner_bin || cmd.args.iter().any(|arg| arg == spec.runner_bin);
            if !mentions_bin {
                return Err(format!(
                    "runner for `{}` did not reference `{}` in {cmd:?}",
                    entry.name, spec.runner_bin
                ));
            }
        }
    }
    Ok(())
}

fn discover_native_emu_crates() -> Result<BTreeSet<String>, String> {
    let emu_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut native_on_disk = BTreeSet::new();
    let dir_iter = fs::read_dir(&emu_root)
        .map_err(|err| format!("failed to read {}: {err}", emu_root.display()))?;
    for dir_entry in dir_iter {
        let dir_entry = dir_entry.map_err(|err| err.to_string())?;
        let path = dir_entry.path();
        if !path.is_dir() || !path.join("Cargo.toml").is_file() {
            continue;
        }
        let dir_name = dir_entry.file_name().to_string_lossy().into_owned();
        if dir_name == "core" || dir_name == "external" {
            continue;
        }
        native_on_disk.insert(dir_name);
    }
    Ok(native_on_disk)
}

#[test]
fn registry_emulator_policy_matches_external_table_and_native_crates() -> Result<(), String> {
    let entries = parse_registry_entries()?;
    if entries.len() != 83 {
        return Err(format!(
            "expected 83 families in targets/isa-support.toml, found {}",
            entries.len()
        ));
    }
    if entries.len() != FAMILY_EMULATORS.len() {
        return Err(format!(
            "FAMILY_EMULATORS length ({}) != registry length ({})",
            FAMILY_EMULATORS.len(),
            entries.len()
        ));
    }

    let mut native_declared = BTreeSet::new();
    for (entry, spec) in entries.iter().zip(FAMILY_EMULATORS.iter()) {
        verify_entry(entry, spec, &mut native_declared)?;
    }

    let native_on_disk = discover_native_emu_crates()?;
    if native_declared != native_on_disk {
        return Err(format!(
            "native emulator mismatch between targets/isa-support.toml ({native_declared:?}) and emu/* crates ({native_on_disk:?})"
        ));
    }

    Ok(())
}

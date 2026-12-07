//! Integration tests (`registry`) for `stratum_asm_targets`.

use stratum_asm_targets::{ALL_FAMILIES, metadata_for_family};

const REGISTRY: &str = include_str!("../../../../targets/isa-support.toml");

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

fn registry_contains_family(name: &str) -> bool {
    REGISTRY
        .lines()
        .filter_map(|line| quoted_value(line, "name"))
        .any(|registry_name| registry_name == name)
}

#[test]
fn registry_covers_all_named_families_and_matches_metadata() -> Result<(), String> {
    if ALL_FAMILIES.len() != 83 {
        return Err(format!(
            "expected 83 named families, found {}",
            ALL_FAMILIES.len()
        ));
    }

    for family in ALL_FAMILIES {
        let name = family.name();
        if !registry_contains_family(name) {
            return Err(format!("registry is missing family {name}"));
        }

        let metadata = metadata_for_family(*family);
        if metadata.instruction_forms == 0 {
            return Err(format!("family {name} has no instruction forms"));
        }
        if metadata.provenance.is_empty() {
            return Err(format!("family {name} has no provenance"));
        }
    }

    Ok(())
}

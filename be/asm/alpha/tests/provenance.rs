//! Integration tests (`provenance`) for `stratum_asm_alpha`.

use stratum_asm_alpha::{INSTRUCTION_FORMS, METADATA};

#[test]
fn provenance_has_clean_room_spec_and_first_party_implementation() {
    assert_eq!(METADATA.provenance.len(), 2);
    let spec = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert_eq!(INSTRUCTION_FORMS, 505);
    assert_eq!(METADATA.instruction_forms, 505);
    assert!(!spec.license.contains("Apache-2.0 OR MIT"));
    assert!(spec.license.contains("cleanroom-black-box"));
    assert!(spec.source.contains("docs/provenance/cleanroom/alpha.toml"));
    assert!(spec.source.contains("AUDIT.md"));
    assert!(!spec.source.starts_with("Stratum first-party"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(implementation.baseline.contains("families.json"));

    for record in METADATA.provenance {
        let text = format!("{} {} {}", record.source, record.license, record.baseline)
            .to_ascii_lowercase();
        for forbidden in [
            "fixture",
            "gnu",
            "binutils",
            "gpl",
            "golden",
            "oracle",
            "ece.lsu.edu",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

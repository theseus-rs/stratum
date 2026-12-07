//! Integration tests (`provenance`) for `stratum_asm_arc`.

use stratum_asm_arc::{INSTRUCTION_FORMS, MANIFEST_SHA256, METADATA};

#[test]
fn provenance_has_clean_room_spec_and_first_party_implementation() {
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(INSTRUCTION_FORMS, 17);
    assert_eq!(METADATA.instruction_forms, 17);
    assert_eq!(
        MANIFEST_SHA256,
        "6e6821def8037083385cff812909c73d3d3ebae19cd9e1489498dbfb1ff8aa9f"
    );
    let spec = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(!spec.license.contains("Apache-2.0 OR MIT"));
    assert!(spec.license.contains("cleanroom-black-box"));
    assert!(spec.source.contains("docs/provenance/cleanroom/arc.toml"));
    assert!(spec.source.contains("AUDIT.md"));
    assert!(
        spec.baseline
            .contains("6e6821def8037083385cff812909c73d3d3ebae19cd9e1489498dbfb1ff8aa9f")
    );
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(implementation.baseline.contains("arc-blackbox-control.tsv"));
    assert!(
        implementation
            .baseline
            .contains("docs/provenance/cleanroom/arc.toml")
    );

    for record in METADATA.provenance {
        let mut text = format!("{} {} {}", record.source, record.license, record.baseline);
        text.make_ascii_lowercase();
        for forbidden in [
            "fixture",
            "gnu",
            "binutils",
            "gpl",
            "golden",
            "oracle",
            "lucho.ddns.net",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

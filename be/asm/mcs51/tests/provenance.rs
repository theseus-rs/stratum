//! Integration tests (`provenance`) for `stratum_asm_mcs51`.

use stratum_asm_mcs51::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA};

#[test]
fn provenance_has_clean_room_spec_and_first_party_implementation() {
    const {
        assert!(INSTRUCTION_FORMS == 256);
        assert!(METADATA.instruction_forms == INSTRUCTION_FORMS);
        assert!(!INSTRUCTIONS.is_empty());
    }
    assert_eq!(METADATA.provenance.len(), 2);

    let spec = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(!spec.license.contains("Apache-2.0 OR MIT"));
    assert!(spec.license.contains("cleanroom-black-box"));
    assert!(spec.source.contains("docs/provenance/cleanroom/mcs51.toml"));
    assert!(spec.source.contains("AUDIT.md"));
    assert_eq!(
        implementation.source,
        "Stratum first-party MCS-51 backend implementation"
    );
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");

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
            "bitsavers",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

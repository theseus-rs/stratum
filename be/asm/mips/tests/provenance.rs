//! Integration tests (`provenance`) for `stratum_asm_mips`.

use stratum_asm_mips::{INSTRUCTION_FORMS, INSTRUCTIONS, MANIFEST_SHA256, METADATA};

#[test]
fn provenance_declares_tier2_cleanroom_black_box_and_first_party_implementation() {
    assert_eq!(INSTRUCTION_FORMS, 344);
    assert_eq!(INSTRUCTIONS.len(), 344);
    assert_eq!(METADATA.instruction_forms, 344);
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(
        MANIFEST_SHA256,
        "95f093d5f5a589b8e4488c73609e921bac47faa12ac360de467a88bb35c9524b"
    );

    let source = METADATA.provenance.first().unwrap();
    assert!(
        source
            .source
            .contains("docs/provenance/cleanroom/mips.toml")
    );
    assert!(source.license.contains("cleanroom-black-box"));
    assert!(source.baseline.contains("cleanroom-black-box"));
    assert!(source.baseline.contains("be/asm/mips/AUDIT.md"));
    assert!(source.baseline.contains(MANIFEST_SHA256));

    let implementation = METADATA.provenance.get(1).unwrap();
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(implementation.baseline.contains("be/asm/mips/AUDIT.md"));
    assert!(implementation.baseline.contains(MANIFEST_SHA256));

    for record in METADATA.provenance {
        let text = format!("{} {} {}", record.source, record.license, record.baseline)
            .to_ascii_lowercase();
        for forbidden in [
            "sail",
            "cheri",
            "bsd-2-clause",
            "md00087",
            "fixture",
            "gnu",
            "binutils",
            "golden",
            "eula",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

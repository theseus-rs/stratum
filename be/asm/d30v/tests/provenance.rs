//! Integration tests (`provenance`) for `stratum_asm_d30v`.

use stratum_asm_d30v::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA};

#[test]
fn provenance_has_clean_room_spec_and_first_party_implementation() {
    const {
        assert!(INSTRUCTION_FORMS > 1);
        assert!(METADATA.instruction_forms == INSTRUCTION_FORMS);
        assert!(!INSTRUCTIONS.is_empty());
    }
    assert_eq!(METADATA.provenance.len(), 2);

    let spec = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(!spec.license.contains("Apache-2.0 OR MIT"));
    assert!(spec.license.contains("cleanroom-black-box"));
    assert!(spec.source.contains("AUDIT.md"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");

    for record in METADATA.provenance {
        let mut text = String::new();
        text.push_str(record.source);
        text.push(' ');
        text.push_str(record.license);
        text.push(' ');
        text.push_str(record.baseline);
        text.make_ascii_lowercase();
        for forbidden in ["fixture", "gnu", "binutils", "gpl", "golden", "oracle"] {
            assert!(
                !text.contains(forbidden),
                "forbidden token {forbidden} in {text}"
            );
        }
    }
}

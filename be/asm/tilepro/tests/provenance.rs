//! Integration tests (`provenance`) for `stratum_asm_tilepro`.

use stratum_asm_tilepro::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA};

#[test]
fn provenance_separates_specification_and_implementation_rights() {
    const {
        assert!(INSTRUCTION_FORMS > 1);
        assert!(METADATA.instruction_forms == INSTRUCTION_FORMS);
        assert!(!INSTRUCTIONS.is_empty());
        assert!(METADATA.provenance.len() == 2);
    }

    let [specification, implementation] = METADATA.provenance else {
        assert_eq!(METADATA.provenance.len(), 2);
        return;
    };

    assert!(specification.license.contains("neutral facts only"));
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert_eq!(
        implementation.baseline,
        "Validation evidence is maintained separately in docs/provenance/backends/families.json"
    );
    for record in METADATA.provenance {
        assert_ne!(record.source, "");
        assert_ne!(record.license, "");
        assert_ne!(record.baseline, "");
    }
}

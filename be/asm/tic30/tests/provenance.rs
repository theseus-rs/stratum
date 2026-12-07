//! Integration tests (`provenance`) for `stratum_asm_tic30`.

use stratum_asm_tic30::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA};

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    if let [specification, implementation] = METADATA.provenance {
        assert!(specification.license.contains("neutral facts only"));
        assert!(!specification.license.contains("Apache-2.0 OR MIT"));
        assert!(implementation.source.starts_with("Stratum first-party"));
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
        assert_eq!(
            implementation.baseline,
            "Validation evidence is maintained separately in docs/provenance/backends/families.json"
        );
    }
    assert_ne!(INSTRUCTION_FORMS, 0);
    assert_ne!(INSTRUCTIONS.len(), 0);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
}

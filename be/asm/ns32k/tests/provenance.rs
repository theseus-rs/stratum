//! Integration tests (`provenance`) for `stratum_asm_ns32k`.

use stratum_asm::IsaFamily;
use stratum_asm_ns32k::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};

#[test]
fn provenance_separates_specification_and_implementation() {
    assert_eq!(METADATA.family, IsaFamily::Ns32k);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    const { assert!(INSTRUCTION_FORMS > 0) };
    const { assert!(!INSTRUCTIONS.is_empty()) };
    const { assert!(backend().instruction_count() == INSTRUCTION_FORMS) };
    assert_eq!(METADATA.provenance.len(), 2);

    if let [specification, implementation] = METADATA.provenance {
        assert!(specification.license.contains("neutral facts only"));
        assert!(!specification.license.contains("Apache-2.0 OR MIT"));
        assert_ne!(specification.source, "");
        assert_ne!(specification.baseline, "");

        assert!(implementation.source.starts_with("Stratum first-party"));
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
        assert_eq!(
            implementation.baseline,
            "Validation evidence is maintained separately in docs/provenance/backends/families.json"
        );
    }
}

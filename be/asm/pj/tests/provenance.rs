//! Integration tests (`provenance`) for `stratum_asm_pj`.

use stratum_asm::IsaFamily;
use stratum_asm_pj::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};

#[test]
fn provenance_separates_specification_and_implementation() {
    assert_eq!(METADATA.family, IsaFamily::Pj);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    const { assert!(INSTRUCTION_FORMS >= 343) };
    const { assert!(!INSTRUCTIONS.is_empty()) };
    assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
    assert_eq!(backend().family(), IsaFamily::Pj);
    assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(backend().metadata(), METADATA);
    assert_eq!(METADATA.provenance.len(), 2);

    if let [specification, implementation] = METADATA.provenance {
        assert!(specification.license.contains("cleanroom-black-box"));
        assert!(specification.license.contains("neutral facts only"));
        assert!(!specification.license.contains("Apache-2.0 OR MIT"));
        assert!(
            specification
                .source
                .contains("docs/provenance/cleanroom/pj.toml")
        );
        assert!(specification.source.contains("AUDIT.md"));
        assert!(specification.baseline.contains("cleanroom-black-box"));

        assert!(implementation.source.starts_with("Stratum first-party"));
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
        assert_ne!(implementation.baseline, "");
    }
}

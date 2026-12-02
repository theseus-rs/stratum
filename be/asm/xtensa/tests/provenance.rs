//! Integration tests (`provenance`) for `stratum_asm_xtensa`.

use stratum_asm::IsaFamily;
use stratum_asm_xtensa::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};

#[test]
fn provenance_separates_specification_and_implementation() {
    assert_eq!(METADATA.family, IsaFamily::Xtensa);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    const { assert!(INSTRUCTION_FORMS == 200) };
    const { assert!(INSTRUCTIONS.len() == INSTRUCTION_FORMS) };
    assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(METADATA.provenance.len(), 2);

    if let [specification, implementation] = METADATA.provenance {
        assert!(
            specification
                .source
                .contains("docs/provenance/cleanroom/xtensa.toml")
        );
        assert!(specification.source.contains("be/asm/xtensa/AUDIT.md"));
        assert!(specification.license.contains("cleanroom-black-box"));
        assert!(specification.license.contains("neutral facts only"));
        assert!(!specification.license.contains("Apache-2.0 OR MIT"));
        assert!(specification.baseline.starts_with("2026-12-04;"));

        assert_eq!(
            implementation.source,
            "Stratum first-party Xtensa backend implementation"
        );
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
        assert!(implementation.baseline.starts_with("2026-12-04;"));
    }
}

//! Integration tests (`provenance`) for `stratum_asm_csky`.

use stratum_asm::IsaFamily;
use stratum_asm_csky::{
    DEFAULT_ELF_FLAGS, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend, parse_fpr_name,
    parse_gpr_name,
};

#[test]
fn provenance_separates_specification_and_implementation() {
    assert_eq!(METADATA.family, IsaFamily::Csky);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    const { assert!(INSTRUCTION_FORMS >= 258) };
    assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
    assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
    assert_eq!(DEFAULT_ELF_FLAGS, 0x2100_001F);
    assert_eq!(METADATA.provenance.len(), 2);

    if let [specification, implementation] = METADATA.provenance {
        assert!(
            specification
                .source
                .contains("docs/provenance/cleanroom/csky.toml")
        );
        assert!(specification.source.contains("be/asm/csky/AUDIT.md"));
        assert!(specification.license.contains("cleanroom-black-box"));
        assert!(specification.license.contains("neutral facts only"));
        assert!(!specification.license.contains("Apache-2.0 OR MIT"));
        assert!(specification.baseline.contains("cleanroom-black-box"));

        assert!(implementation.source.starts_with("Stratum first-party"));
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
        assert!(implementation.baseline.contains("cleanroom-black-box"));
    }

    assert_eq!(parse_gpr_name("sp"), Some(14));
    assert_eq!(parse_fpr_name("fr0"), Some(0));
}

//! Integration tests (`provenance`) for `stratum_asm_loongarch`.

use stratum_asm::IsaFamily;
use stratum_asm_loongarch::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, backend};

#[test]
fn provenance_separates_specification_and_implementation() {
    assert_eq!(METADATA.family, IsaFamily::LoongArch);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    assert_eq!(backend().family(), IsaFamily::LoongArch);
    assert_eq!(backend().metadata().family, IsaFamily::LoongArch);
    const { assert!(INSTRUCTION_FORMS >= 423) };
    const { assert!(INSTRUCTIONS.len() == 451) };
    assert_eq!(backend().instruction_count(), INSTRUCTION_FORMS);
    assert!(backend().supports_mnemonic("add.w"));
    assert!(backend().supports_mnemonic("csrxchg"));
    assert!(backend().supports_mnemonic("gcsrxchg"));
    assert!(backend().supports_mnemonic("vldi"));
    assert!(backend().supports_mnemonic("nop"));
    assert_eq!(METADATA.provenance.len(), 2);

    if let [specification, implementation] = METADATA.provenance {
        assert!(specification.source.contains("loongarch.toml"));
        assert!(specification.source.contains("AUDIT.md"));
        assert_eq!(
            specification.license,
            "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)"
        );
        assert!(!specification.license.contains("Apache-2.0 OR MIT"));
        assert!(specification.baseline.starts_with("2026-12-02;"));
        assert!(specification.baseline.contains("cleanroom-black-box"));

        assert_eq!(
            implementation.source,
            "Stratum first-party LoongArch64 backend implementation"
        );
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
        assert!(implementation.baseline.starts_with("2026-12-02;"));
        assert!(
            implementation
                .baseline
                .contains("docs/provenance/backends/families.json")
        );
    }
}

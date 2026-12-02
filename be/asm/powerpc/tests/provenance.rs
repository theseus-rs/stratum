//! Integration tests (`provenance`) for `stratum_asm_powerpc`.

use stratum_asm_powerpc::{INSTRUCTION_FORMS, INSTRUCTIONS, MANIFEST_SHA256, METADATA};

#[test]
fn provenance_separates_tier1_spec_and_first_party_implementation() {
    assert_eq!(INSTRUCTION_FORMS, 306);
    assert_eq!(METADATA.instruction_forms, 306);
    assert!(!INSTRUCTIONS.is_empty());
    assert_eq!(METADATA.modes, &["ppc32", "ppc64"]);
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(
        MANIFEST_SHA256,
        "899b8146ec9a9931de50186d37a4b270dff8e1b3121601440d944c319a31f048"
    );

    if let Some(source) = METADATA.provenance.first() {
        assert!(source.source.contains("Power ISA Version 3.1C"));
        assert!(source.source.contains("public-specification"));
        assert!(!source.license.contains("Apache-2.0 OR MIT"));
        assert!(
            source
                .baseline
                .contains("56372d23ece7e9e2c1b381a639443982a3e16e38109df1c141d655b779b61fdb")
        );
        assert!(source.baseline.contains("305 scalar fixed-point"));
    }

    if let Some(implementation) = METADATA.provenance.get(1) {
        assert!(implementation.source.starts_with("Stratum first-party"));
        assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    }

    for record in METADATA.provenance {
        let text = format!("{} {} {}", record.source, record.license, record.baseline)
            .to_ascii_lowercase();
        for forbidden in [
            "gnu",
            "binutils",
            "fixture",
            "oracle",
            "power-fv",
            "power_fv",
            "bsd-2-clause",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

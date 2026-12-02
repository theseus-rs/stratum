//! Integration tests (`provenance`) for `stratum_asm_systemz`.

use stratum_asm_systemz::{INSTRUCTION_FORMS, MANIFEST_SHA256, METADATA};

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(INSTRUCTION_FORMS, 153);
    assert_eq!(METADATA.instruction_forms, 153);
    assert_eq!(
        MANIFEST_SHA256,
        "7c5eeea89dd8e2b5851234e5a8076302b19397f4612a95519ae7d124d14d0b4e"
    );

    let specification = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();
    assert_eq!(
        specification.source,
        "IBM z/Architecture Principles of Operation, SA22-7832-13"
    );
    assert!(
        specification
            .license
            .contains("neutral interoperability facts only")
    );
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(
        specification
            .baseline
            .contains("87ca981964864012417fd6e259024f03bb3ba18b4d0309fdded7c74e6ded0d9a")
    );

    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(implementation.baseline.contains(MANIFEST_SHA256));
    assert!(implementation.baseline.contains("cache-free"));

    for record in METADATA.provenance {
        let text = format!("{} {}", record.source, record.baseline).to_ascii_lowercase();
        for forbidden in [
            "fixture",
            "gnu",
            "binutils",
            "golden",
            "black-box",
            "oracle",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

//! Integration tests (`provenance`) for `stratum_asm_lm32`.

use stratum_asm_lm32::METADATA;

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    let specification = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(
        specification
            .license
            .contains("neutral instruction-encoding facts")
    );
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert_eq!(
        implementation.baseline,
        "Validation evidence is maintained separately in docs/provenance/backends/families.json"
    );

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

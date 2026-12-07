//! Integration tests (`provenance`) for `stratum_asm_parisc`.

use stratum_asm_parisc::{INSTRUCTION_FORMS, MANIFEST_SHA256, METADATA};

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(INSTRUCTION_FORMS, 45);
    assert_eq!(METADATA.instruction_forms, 45);
    assert_eq!(
        MANIFEST_SHA256,
        "ed323b3ac320f6a45ce0430cc7432417f018dcb2d3c2b32f7ac39ef6606dd7c0"
    );
    let specification = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(specification.license.contains("neutral facts only"));
    assert!(specification.license.contains("source copyright and terms"));
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(!specification.source.starts_with("Stratum first-party"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(implementation.baseline.contains("pa11-declared.tsv"));
    assert!(implementation.baseline.contains("265,217"));
    assert!(
        specification
            .baseline
            .contains("9ebb5eb9a178202027f26d415ade387710f0800fa10aa932662227f8b0510949")
    );
    assert!(specification.baseline.contains(MANIFEST_SHA256));

    for record in METADATA.provenance {
        let mut text = format!("{} {}", record.source, record.baseline);
        text.make_ascii_lowercase();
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

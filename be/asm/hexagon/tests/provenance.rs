//! Integration tests (`provenance`) for `stratum_asm_hexagon`.

use stratum_asm_hexagon::{INSTRUCTION_FORMS, METADATA};

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(INSTRUCTION_FORMS, 47);
    assert_eq!(METADATA.instruction_forms, 47);
    let specification = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(specification.license.contains("neutral facts only"));
    assert!(specification.license.contains("source copyright and terms"));
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(!specification.source.starts_with("Stratum first-party"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(
        specification
            .baseline
            .contains("fdff411d007d8403ccfff3237f5d7267d81d50066107d8e1abe25c041289d8cc")
    );
    assert!(
        specification
            .baseline
            .contains("68fe71275e11f73cdeba18ff4e6f3eaa147a6ac14fc6ce6ca1a2b24b22550870")
    );
    assert!(
        implementation
            .baseline
            .contains("hexagon-v68-standalone.tsv")
    );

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

//! Integration tests (`provenance`) for `stratum_asm_bfin`.

use stratum_asm_bfin::{INSTRUCTION_FORMS, METADATA};

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(INSTRUCTION_FORMS, 33);
    assert_eq!(METADATA.instruction_forms, 33);
    let specification = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(specification.license.contains("neutral facts only"));
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(
        specification
            .baseline
            .contains("f07b8930875d892be5885b750580cd799ec9a64ea84764824942aafab752777f")
    );
    assert!(
        specification
            .baseline
            .contains("b8f6b5bad38794d627ac1013a952e462d09b55ad3830d9501366e2c77b9bc17f")
    );
    assert!(
        implementation
            .baseline
            .contains("blackfin-rev2.2-core16.tsv")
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

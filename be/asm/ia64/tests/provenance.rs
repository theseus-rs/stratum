//! Integration tests (`provenance`) for `stratum_asm_ia64`.

use stratum_asm_ia64::{INSTRUCTION_FORMS, METADATA};

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(INSTRUCTION_FORMS, 1);
    assert_eq!(METADATA.instruction_forms, 1);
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
            .contains("67cdd91b3d3781fc432fc1c2c1b31053d1f611ddc5064209431fc32029ffe6f2")
    );
    assert!(
        implementation
            .baseline
            .contains("128-bit raw-bundle domain")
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

//! Integration tests (`provenance`) for `stratum_asm_epiphany`.

use stratum_asm_epiphany::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA};

#[test]
fn provenance_separates_specification_and_implementation_rights() {
    const { assert!(INSTRUCTION_FORMS > 1) };
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    const { assert!(!INSTRUCTIONS.is_empty()) };
    assert_eq!(METADATA.provenance.len(), 2);

    let spec = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();
    assert!(!spec.license.contains("Apache-2.0 OR MIT"));
    assert!(spec.license.contains("cleanroom-black-box"));
    assert!(spec.source.contains("AUDIT.md"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");

    for record in [spec, implementation] {
        let text = format!("{} {} {}", record.source, record.license, record.baseline)
            .to_ascii_lowercase();
        for forbidden in [
            "fixture", "gnu", "gas", "binutils", "gpl", "golden", "oracle",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

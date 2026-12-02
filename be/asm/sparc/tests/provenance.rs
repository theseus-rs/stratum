//! Integration tests (`provenance`) for `stratum_asm_sparc`.

use stratum_asm_sparc::{INSTRUCTION_FORMS, MANIFEST_SHA256, METADATA};

#[test]
fn provenance_separates_specifications_implementation_and_validation() {
    assert_eq!(INSTRUCTION_FORMS, 166);
    assert_eq!(METADATA.instruction_forms, 166);
    assert_eq!(
        MANIFEST_SHA256,
        "feb3cca65c4816a4f66b909d5359941df0c81de8cc365658f11c3b10d0cfceb5"
    );
    assert_eq!(METADATA.provenance.len(), 3);

    let v8 = METADATA.provenance.first().unwrap();
    let v9 = METADATA.provenance.get(1).unwrap();
    let implementation = METADATA.provenance.get(2).unwrap();
    for specification in [v8, v9] {
        assert!(specification.license.contains("neutral facts only"));
        assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    }
    assert!(
        v8.baseline
            .contains("af9b4db1d2d4a2eb5678694fe415ff7eed64964af0bb3ba2b36f6af3f2817c38")
    );
    assert!(
        v9.baseline
            .contains("72cd5534f2c5826cea3afa5a1b778ea289a0a7e3386f4f2cf0c3169714740d62")
    );
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(implementation.baseline.contains(MANIFEST_SHA256));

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

//! Integration tests (`provenance`) for `stratum_asm_cris`.

use stratum_asm_cris::{INSTRUCTION_FORMS, MANIFEST_SHA256, METADATA};

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(INSTRUCTION_FORMS, 37);
    assert_eq!(METADATA.instruction_forms, 37);
    assert!(
        MANIFEST_SHA256 == "dae52ad7e25dbf9c5266385b20c85166802858923545961870e51cd0d533129c",
        "unexpected manifest hash: {MANIFEST_SHA256}"
    );
    let specification = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(specification.license.contains("neutral facts only"));
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert!(
        implementation.license == "Apache-2.0 OR MIT",
        "unexpected license: {}",
        implementation.license
    );
    assert!(implementation.baseline.contains("cris-v32-scope.tsv"));
    assert!(
        specification
            .baseline
            .contains("6bb9cb0d1c67c66f83129b2e33fc199f83074de435e3cc98c75ff5af91e3e88e")
    );
    assert!(
        specification
            .baseline
            .contains("dae52ad7e25dbf9c5266385b20c85166802858923545961870e51cd0d533129c")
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

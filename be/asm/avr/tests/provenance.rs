//! Integration tests (`provenance`) for `stratum_asm_avr`.

use stratum_asm_avr::METADATA;

#[test]
fn provenance_separates_specification_implementation_and_validation() {
    assert_eq!(METADATA.provenance.len(), 2);
    assert_eq!(METADATA.instruction_forms, 147);
    assert_eq!(
        METADATA.modes,
        &[
            "avr2", "avr3", "avr5", "avr", "avre", "avre+", "avrxm", "avrxt", "avrrc"
        ]
    );
    let specification = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(specification.license.contains("neutral facts only"));
    assert!(specification.license.contains("source copyright and terms"));
    assert!(specification.source.contains("DS40002198C"));
    assert!(specification.baseline.contains("November 2024"));
    assert!(
        specification
            .baseline
            .contains("all 144 documented syntax forms")
    );
    assert!(
        specification
            .baseline
            .contains("10356c30d3625b56a47cfd8a1192135f4e008d790a54042006bf84f86351c98e")
    );
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(!specification.source.starts_with("Stratum first-party"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert_eq!(
        implementation.baseline,
        "Validation evidence is maintained separately in docs/provenance/backends/families.json"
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

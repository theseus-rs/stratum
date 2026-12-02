//! Integration tests (`provenance`) for `stratum_asm_msp430`.

use stratum_asm_msp430::METADATA;

#[test]
fn provenance_separates_specification_and_implementation_rights() {
    assert_eq!(METADATA.provenance.len(), 3);
    let base_guide = METADATA.provenance.first().unwrap();
    let cpuxv2_guide = METADATA.provenance.get(1).unwrap();
    let implementation = METADATA.provenance.get(2).unwrap();

    assert!(base_guide.source.contains("SLAU144K"));
    assert!(
        base_guide
            .source
            .contains("841493836042c4dc2979ebe9a7b42f4e6f373a01edc34ee6d26445ae38a2f7b2")
    );
    assert!(cpuxv2_guide.source.contains("SLAU208Q"));
    assert!(
        cpuxv2_guide
            .source
            .contains("e2005587ff6dc6763e2520789a4fcb3010380ab3a02a64c88d0ae22858b5d896")
    );
    assert!(!base_guide.license.contains("Apache-2.0 OR MIT"));
    assert!(!cpuxv2_guide.license.contains("Apache-2.0 OR MIT"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");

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

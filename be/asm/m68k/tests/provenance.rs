//! Integration tests (`provenance`) for `stratum_asm_m68k`.

use stratum_asm_m68k::METADATA;

#[test]
fn provenance_separates_specification_and_implementation_rights() {
    assert_eq!(METADATA.provenance.len(), 2);
    let specification = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert!(specification.source.contains("M68000PRM.pdf"));
    assert!(
        specification
            .source
            .contains("06e4864b78da0e815054cead9326b7ec9914661f240fd39a455f2061ff47c4e8")
    );
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");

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

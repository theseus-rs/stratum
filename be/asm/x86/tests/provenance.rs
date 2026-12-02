//! Integration tests (`provenance`) for `stratum_asm_x86`.

use stratum_asm_x86::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA};

#[test]
fn official_spec_sources_and_first_party_implementation_are_separated() {
    const {
        assert!(INSTRUCTION_FORMS >= 5108);
    }
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
    assert_eq!(METADATA.provenance.len(), 2);

    let source = METADATA.provenance.first().unwrap();
    assert!(source.source.contains("Intel 64 and IA-32"));
    assert!(
        source
            .source
            .contains("AMD64 Architecture Programmer's Manual")
    );
    assert_eq!(
        source.license,
        "Copyrighted official vendor specifications; Stratum records only uncopyrightable bare hardware encoding facts"
    );
    assert!(
        source
            .baseline
            .contains("a4a62e6a7ba11a76c7753a195b825087306812aac39b930973f9168ee599f321")
    );
    assert!(
        source
            .baseline
            .contains("b598514b19f204d973040d9867a7ffc48c949009a8b3dc86b20c9188e721ee45")
    );

    let implementation = METADATA.provenance.get(1).unwrap();
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");

    for record in METADATA.provenance {
        let text = format!("{} {} {}", record.source, record.license, record.baseline)
            .to_ascii_lowercase();
        for forbidden in [
            "fixture",
            "gnu",
            "binutils",
            "golden",
            "black-box",
            "oracle",
            "xed",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

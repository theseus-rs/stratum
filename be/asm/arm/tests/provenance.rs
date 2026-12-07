//! Integration tests (`provenance`) for `stratum_asm_arm`.

use stratum_asm_arm::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA};

macro_rules! some {
    ($option:expr $(,)?) => {{
        let option = $option;
        assert!(option.is_some(), "unexpected None");
        match option {
            Some(value) => value,
            None => std::process::abort(),
        }
    }};
}

#[test]
fn provenance_pins_compatible_source_and_first_party_implementation_separately() {
    assert_eq!(INSTRUCTION_FORMS, 2223);
    assert_eq!(METADATA.instruction_forms, 2223);
    assert_eq!(INSTRUCTIONS.len(), 2223);
    assert_eq!(METADATA.provenance.len(), 2);
    let specification = some!(METADATA.provenance.first());
    let implementation = some!(METADATA.provenance.get(1));

    assert_eq!(
        specification.source,
        "Arm Architecture Reference Manual for A-profile architecture (ARM DDI 0487)"
    );
    assert!(
        specification
            .license
            .starts_with("Copyrighted vendor specification")
    );
    assert!(!specification.license.contains("Apache-2.0 OR MIT"));
    for expected in [
        "ARM DDI 0487 Issue M.d (2026-09-29)",
        "80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5",
        "1099 A32, 83 T16, and 1038 T32 forms",
    ] {
        assert!(specification.baseline.contains(expected), "{expected}");
    }

    assert_eq!(
        implementation.source,
        "Stratum first-party Arm backend implementation"
    );
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert_eq!(
        implementation.baseline,
        "Validation evidence is maintained separately in docs/provenance/backends/families.json"
    );

    for record in METADATA.provenance {
        let text = format!("{} {} {}", record.source, record.license, record.baseline)
            .to_ascii_lowercase();
        for forbidden in [
            "fixture",
            "gnu",
            "gas",
            "binutils",
            "gpl",
            "golden",
            "black-box",
            "oracle",
            "aarchmrs",
            "non-restrictive",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

#[test]
fn static_instructions_have_the_declared_cardinality() {
    assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
    assert_eq!(INSTRUCTIONS.len(), 2223);
}

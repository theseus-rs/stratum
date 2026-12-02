//! Integration tests (`provenance`) for `stratum_asm_aarch64`.

use stratum_asm_aarch64::{INSTRUCTION_FORMS, METADATA};

#[test]
fn provenance_separates_compatible_source_implementation_and_validation() {
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    const { assert!(METADATA.instruction_forms >= 4350) };
    assert_eq!(METADATA.instruction_forms, 4994);
    assert_eq!(METADATA.modes, &["a64"]);
    for required in [
        "a64-fixed32",
        "base-control-flow",
        "dpimm",
        "dpreg",
        "ldst",
        "lse",
        "fp-simd",
        "crypto",
        "mte",
        "system",
        "sve",
        "sve2",
        "sme",
        "sme2",
        "raw",
    ] {
        assert!(METADATA.features.contains(&required), "missing {required}");
    }
    assert_eq!(METADATA.provenance.len(), 2);
    let source = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();
    assert!(source.source.contains("ARM DDI 0487"));
    assert!(source.license.starts_with("public-specification"));
    assert!(source.baseline.contains("Issue M.d"));
    assert!(
        source
            .baseline
            .contains("80d589a4645feba6bdb9d77edfaf04d4394d5d5444a4c41f97cf4fdd20eee3d5")
    );
    assert!(!source.license.contains("Apache-2.0 OR MIT"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");

    for record in METADATA.provenance {
        let text = format!("{} {}", record.source, record.baseline).to_ascii_lowercase();
        for forbidden in [
            "fixture",
            "gnu",
            "gas",
            "binutils",
            "gpl",
            "golden",
            "oracle",
            "black-box",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

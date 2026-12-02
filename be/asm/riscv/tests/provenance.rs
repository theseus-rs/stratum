//! Integration tests (`provenance`) for `stratum_asm_riscv`.

use stratum_asm_riscv::{INSTRUCTION_FORMS, INSTRUCTIONS, METADATA};

#[test]
fn provenance_separates_official_spec_facts_and_implementation_rights() {
    const { assert!(INSTRUCTION_FORMS >= 905) };
    assert_eq!(INSTRUCTION_FORMS, 911);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    assert_eq!(INSTRUCTIONS.len(), INSTRUCTION_FORMS);
    assert_eq!(METADATA.provenance.len(), 2);

    let spec = METADATA.provenance.first().unwrap();
    assert!(spec.source.contains("RISC-V International"));
    assert!(spec.source.contains("public-specification"));
    assert!(spec.license.contains("Copyrighted official specification"));
    assert!(spec.license.contains("bare hardware encoding facts only"));
    assert!(
        spec.baseline
            .contains("riscv-isa-release-4c5188d-2026-12-04")
    );
    assert!(
        spec.baseline
            .contains("https://github.com/riscv/riscv-isa-manual/releases/download/riscv-isa-release-4c5188d-2026-12-04/riscv-spec.pdf")
    );
    assert!(
        spec.baseline
            .contains("ad2d0f0ad9c8864f4a1d7277883fad5782336b540aa6bd6047a50a13b32ce801")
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
            "gas",
            "binutils",
            "gpl",
            "golden",
            "black-box",
            "oracle",
            "riscv-opcodes",
            "bsd-3-clause",
            "non-restrictive",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

#[test]
fn full_ratified_isa_features_are_declared() {
    for feature in [
        "i",
        "m",
        "a",
        "f",
        "d",
        "q",
        "c",
        "v",
        "zba",
        "zbb",
        "zbc",
        "zbs",
        "zbkb",
        "zbkc",
        "zbkx",
        "zknd",
        "zkne",
        "zknh",
        "zksed",
        "zksh",
        "zvbb",
        "zvbc",
        "zvkb",
        "zvkg",
        "zvkned",
        "zvknha",
        "zvknhb",
        "zvksed",
        "zvksh",
        "zfh",
        "zfhmin",
        "zfbfmin",
        "zvfbfmin",
        "zvfbfwma",
        "zfa",
        "zcb",
        "zcmp",
        "zcmt",
        "zicond",
        "zicbo",
        "zicsr",
        "zifencei",
        "zihintpause",
        "zihintntl",
        "zacas",
        "zabha",
        "zalasr",
        "zawrs",
        "zicfiss",
        "system",
        "s",
        "h",
        "svinval",
        "sdext",
        "smrnmi",
        "ssctr",
        "raw",
    ] {
        assert!(
            METADATA.features.contains(&feature),
            "missing feature {feature}"
        );
    }
}

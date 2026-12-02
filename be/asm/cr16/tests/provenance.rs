//! Integration tests (`provenance`) for `stratum_asm_cr16`.

#![expect(
    clippy::expect_used,
    reason = "generator availability is a hard provenance-test prerequisite"
)]

use stratum_asm_cr16::{INSTRUCTION_FORMS, METADATA};

#[test]
fn generated_codec_is_byte_for_byte_reproducible() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let output = std::process::Command::new("python3")
        .arg(root.join("generate_codec_data.py"))
        .output()
        .expect("run CR16C generator");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, include_bytes!("../src/generated.rs"));
}

#[test]
fn provenance_has_clean_room_spec_and_first_party_implementation() {
    assert_eq!(METADATA.provenance.len(), 2);
    let spec = METADATA.provenance.first().unwrap();
    let implementation = METADATA.provenance.get(1).unwrap();

    assert_eq!(INSTRUCTION_FORMS, 324);
    assert_eq!(METADATA.instruction_forms, INSTRUCTION_FORMS);
    assert!(!spec.license.contains("Apache-2.0 OR MIT"));
    assert!(spec.license.contains("cleanroom-black-box"));
    assert!(spec.source.contains("docs/provenance/cleanroom/cr16.toml"));
    assert!(spec.source.contains("AUDIT.md"));
    assert!(implementation.source.starts_with("Stratum first-party"));
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(
        implementation
            .baseline
            .contains("cr16c-v3.1-assignments.tsv")
    );
    assert!(implementation.baseline.contains("validation evidence"));

    for record in METADATA.provenance {
        let text = format!("{} {} {}", record.source, record.license, record.baseline)
            .to_ascii_lowercase();
        for forbidden in [
            "fixture",
            "gnu",
            "binutils",
            "gpl",
            "golden",
            "oracle",
            "web.archive",
        ] {
            assert!(!text.contains(forbidden), "{forbidden}: {text}");
        }
    }
}

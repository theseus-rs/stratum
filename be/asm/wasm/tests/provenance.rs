//! Integration tests (`provenance`) for `stratum_asm_wasm`.

use stratum_asm_wasm::METADATA;

#[test]
fn specification_and_first_party_rights_are_separate() {
    assert_eq!(METADATA.provenance.len(), 2);
    let [specification, implementation] = METADATA.provenance else {
        std::process::abort();
    };

    assert!(
        specification
            .source
            .contains("World Wide Web Consortium (W3C)")
    );
    assert!(specification.source.contains("public-specification"));
    assert!(specification.license.contains("neutral facts only"));
    assert!(
        specification
            .baseline
            .contains("913d5fc170e3bb9c5ecb71dffcc5cda16618acdaeca7d483a72aabdcf69aeed2")
    );
    assert!(
        specification
            .baseline
            .contains("e889fed1c6e82575071722c1436f58d747f9f523497a0fa3eb58acf3e76da8b1")
    );
    assert_eq!(implementation.license, "Apache-2.0 OR MIT");
    assert!(implementation.source.starts_with("Stratum first-party"));
}

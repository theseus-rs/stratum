//! Integration tests (`octa_bridge`) for `stratum_gas`.

use stratum_asm::{AsmBridge, AsmTarget, Error, ObjectLowering};
use stratum_asm_targets::backend_for_family;
use stratum_gas::{Options, assemble};
use stratum_oir::{BinaryFormat, TargetSpec};

const SOURCE: &str = ".data\n.octa 0x00112233445566778899aabbccddeeff\n";

#[test]
fn gas_octa_lowers_to_exact_target_endian_oir_bytes() {
    for (spec, expected) in [
        (
            TargetSpec::x86_64(),
            [
                0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                0x11, 0x00,
            ],
        ),
        (
            TargetSpec::mips(),
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ],
        ),
    ] {
        let result = assemble(SOURCE, AsmTarget::from_spec(spec), &Options::new());
        assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        assert_eq!(
            object.sections().next().unwrap().1.data,
            expected,
            "{spec:?}"
        );
    }
}

#[test]
fn gas_symbolic_octa_is_rejected_as_an_unsupported_relocation_width() {
    let result = assemble(
        ".data\n.octa external\n",
        AsmTarget::from_spec(TargetSpec::x86_64()),
        &Options::new(),
    );
    assert!(!result.has_errors(), "{:?}", result.diagnostics);
    let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
    assert!(matches!(
        bridge.lower_to_oir(&result.module, BinaryFormat::Elf),
        Err(Error::Unsupported("relocatable integer data width"))
    ));
}

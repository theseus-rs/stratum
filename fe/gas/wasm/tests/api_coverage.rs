//! Public API integration tests exercising all WebAssembly GAS encoding and error surfaces.

use core::error::Error as _;
use stratum_gas_wasm::{
    Error, ErrorKind, RelocKind, encode, encode_wasm64, encode_with_relocs,
    encode_with_relocs_wasm64,
};

#[test]
fn public_encoding_relocation_and_error_api_surface() {
    let err = Error::from(stratum_asm::Error::UnknownSection);
    assert_eq!(err.kind(), ErrorKind::Backend);
    assert_eq!(err.kind().message(), "backend encoding failed");
    assert_eq!(format!("{}", err.kind()), "backend encoding failed");
    assert_eq!(format!("{err}"), "backend encoding failed");
    assert!(err.source().is_some());

    assert_eq!(RelocKind::FunctionIndexLeb.wasm_type(), 0);
    assert_eq!(
        RelocKind::FunctionIndexLeb.name(),
        "R_WASM_FUNCTION_INDEX_LEB"
    );

    assert_eq!(
        encode_wasm64("i64.load", "offset=0x100000000"),
        Ok(vec![0x29, 0x03, 0x80, 0x80, 0x80, 0x80, 0x10])
    );
    assert_eq!(
        encode_wasm64("i64.load", "offset=-1")
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::ImmediateOutOfRange)
    );
    assert!(encode_with_relocs_wasm64("i64.const", "buf").is_ok());
    assert_eq!(
        encode_with_relocs_wasm64("i64.const", "1bad")
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::InvalidOperand)
    );

    assert!(encode_with_relocs("try_table", "i32 catch 0 1 catch_all 2").is_ok());
    assert!(encode("try", "200").is_ok());
    assert!(encode("rethrow", "0").is_ok());
    assert!(encode_with_relocs("throw", "my_tag").is_ok());
    assert!(encode_with_relocs("call_indirect", "sig_t, tbl").is_ok());
    assert!(encode_with_relocs("i32.const", "buf").is_ok());
    assert!(encode("br_table", "{0, 1}").is_ok());
    assert!(encode("select", "i32").is_ok());
    assert!(encode("ref.null", "func").is_ok());
    assert!(encode("v128.const", "i8x16 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15").is_ok());
    assert!(encode("v128.const", "i16x8 0 1 2 3 4 5 6 7").is_ok());
    assert!(encode("v128.const", "i64x2 0 1").is_ok());
    assert!(encode("i32.load", "a=2 memory=1 8").is_ok());
    assert!(encode("i32.store", "offset=4 memory=1").is_ok());
    assert!(encode("f32.const", "1.0").is_ok());
    assert!(encode("f32.const", "nan:0X1").is_ok());
    assert!(encode("f32.const", "0X1.8P1").is_ok());
    assert!(encode("f64.const", "1.0").is_ok());
    assert!(encode("f64.const", "nan:0X1").is_ok());

    for (mn, ops, expected) in [
        ("try_table", "catch", ErrorKind::OperandCount),
        ("try_table", "catch 0", ErrorKind::OperandCount),
        ("try_table", "catch_all", ErrorKind::OperandCount),
        ("try", "-5", ErrorKind::ImmediateOutOfRange),
        ("rethrow", "-1", ErrorKind::ImmediateOutOfRange),
        ("throw", "-1", ErrorKind::ImmediateOutOfRange),
        ("throw", "1bad", ErrorKind::InvalidOperand),
        ("i32.const", "1bad", ErrorKind::InvalidOperand),
        ("block", "-99", ErrorKind::ImmediateOutOfRange),
        ("unknown.load", "", ErrorKind::UnknownMnemonic),
        ("i32.load", "a=2 bad=1 8", ErrorKind::InvalidOperand),
        ("i32.load", "offset=-1", ErrorKind::ImmediateOutOfRange),
        ("i32.load", "offset=1bad", ErrorKind::InvalidOperand),
        ("f32.const", "-1", ErrorKind::ImmediateOutOfRange),
        ("f32.const", "bad", ErrorKind::InvalidOperand),
        ("f32.const", "nan:0xzz", ErrorKind::InvalidOperand),
        ("f32.const", "0x1pbad", ErrorKind::InvalidOperand),
        ("f32.const", "0xg.1p1", ErrorKind::InvalidOperand),
        ("f32.const", "0x1.gp1", ErrorKind::InvalidOperand),
        ("f64.const", "-1", ErrorKind::ImmediateOutOfRange),
        ("f64.const", "bad", ErrorKind::InvalidOperand),
        ("f64.const", "nan:0xzz", ErrorKind::InvalidOperand),
    ] {
        assert_eq!(
            encode(mn, ops).err().map(|e| e.kind()),
            Some(expected),
            "{mn} {ops}"
        );
    }
}

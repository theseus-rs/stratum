//! Integration tests for `stratum_gas_pdp11`.

use core::error::Error as _;
use stratum_gas_pdp11::{Error, ErrorKind, encode, encode_at};

type TestResult = Result<(), String>;

fn check_bytes(actual: Result<Vec<u8>, Error>, expected: &[u8], label: &str) -> TestResult {
    let bytes = actual.map_err(|e| format!("{label}: unexpected error {e}"))?;
    if bytes == expected {
        Ok(())
    } else {
        Err(format!(
            "{label}: expected {expected:02x?}, got {bytes:02x?}"
        ))
    }
}

#[test]
fn addressing_modes_and_pc_relative_encodings() -> TestResult {
    check_bytes(encode("mov", "r0, r1"), &[0x01, 0x10], "mov r0, r1")?;
    check_bytes(encode("mov", "sp, pc"), &[0x87, 0x11], "mov sp, pc")?;
    check_bytes(
        encode("mov", "$0x1234, r0"),
        &[0xc0, 0x15, 0x34, 0x12],
        "mov $imm",
    )?;
    check_bytes(
        encode("mov", "$-1, r0"),
        &[0xc0, 0x15, 0xff, 0xff],
        "mov $-1",
    )?;
    check_bytes(
        encode("mov", "$010, r0"),
        &[0xc0, 0x15, 0x08, 0x00],
        "mov $010",
    )?;
    check_bytes(
        encode("mov", "$'A, r0"),
        &[0xc0, 0x15, 0x41, 0x00],
        "mov $'A",
    )?;

    check_bytes(encode("mov", "(r0), r1"), &[0x01, 0x12], "(r0)")?;
    check_bytes(encode("mov", "@r0, r1"), &[0x01, 0x12], "@r0")?;
    check_bytes(encode("mov", "*r0, r1"), &[0x01, 0x12], "*r0")?;
    check_bytes(encode("mov", "(r0)+, r1"), &[0x01, 0x14], "(r0)+")?;
    check_bytes(encode("mov", "@(r0)+, r1"), &[0x01, 0x16], "@(r0)+")?;
    check_bytes(encode("mov", "*(r0)+, r1"), &[0x01, 0x16], "*(r0)+")?;
    check_bytes(encode("mov", "-(r0), r1"), &[0x01, 0x18], "-(r0)")?;
    check_bytes(encode("mov", "@-(r0), r1"), &[0x01, 0x1a], "@-(r0)")?;
    check_bytes(encode("mov", "*-(r0), r1"), &[0x01, 0x1a], "*-(r0)")?;
    check_bytes(
        encode("mov", "4(r0), r1"),
        &[0x01, 0x1c, 0x04, 0x00],
        "4(r0)",
    )?;
    check_bytes(
        encode("mov", "@4(r0), r1"),
        &[0x01, 0x1e, 0x04, 0x00],
        "@4(r0)",
    )?;
    check_bytes(
        encode("mov", "*4(r0), r1"),
        &[0x01, 0x1e, 0x04, 0x00],
        "*4(r0)",
    )?;
    check_bytes(
        encode("mov", "@(r0), r1"),
        &[0x01, 0x1e, 0x00, 0x00],
        "@(r0)",
    )?;
    check_bytes(
        encode("mov", "@$0x0240, r1"),
        &[0xc1, 0x17, 0x40, 0x02],
        "@$abs",
    )?;
    check_bytes(
        encode("mov", "*$0x0240, r1"),
        &[0xc1, 0x17, 0x40, 0x02],
        "*$abs",
    )?;

    check_bytes(
        encode_at("mov", "0x100, r1", 0x0036),
        &[0xc1, 0x1d, 0xc6, 0x00],
        "pc-rel",
    )?;
    check_bytes(
        encode_at("mov", "@0x100, r1", 0x003a),
        &[0xc1, 0x1f, 0xc2, 0x00],
        "pc-rel def",
    )?;
    check_bytes(
        encode_at("mov", "0x100, 0x200", 0x0000),
        &[0xf7, 0x1d, 0xfc, 0x00, 0xfa, 0x01],
        "dual pc-rel",
    )?;
    check_bytes(
        encode_at("mov", "$0x100, 0x200", 0x0000),
        &[0xf7, 0x15, 0x00, 0x01, 0xfa, 0x01],
        "imm + pc-rel",
    )?;
    Ok(())
}

#[test]
fn branches_extensions_and_directives() -> TestResult {
    check_bytes(encode_at("br", ".", 0x0046), &[0xff, 0x01], "br .")?;
    check_bytes(encode_at("bne", ".+4", 0x0048), &[0x01, 0x02], "bne .+4")?;
    check_bytes(encode_at("beq", ".+12", 0x004a), &[0x05, 0x03], "beq .+12")?;
    check_bytes(encode_at("sob", "r0, .-8", 0x004c), &[0x05, 0x7e], "sob")?;
    check_bytes(
        encode_at("jsr", "pc, @$0x0240", 0x004e),
        &[0xdf, 0x09, 0x40, 0x02],
        "jsr",
    )?;
    check_bytes(encode("rts", "pc"), &[0x87, 0x00], "rts")?;

    check_bytes(encode("mul", "$1000, r0"), &[0x17, 0x70, 0xe8, 0x03], "mul")?;
    check_bytes(encode("div", "$100, r0"), &[0x17, 0x72, 0x64, 0x00], "div")?;
    check_bytes(encode("ash", "$-3, r0"), &[0x17, 0x74, 0xfd, 0xff], "ash")?;
    check_bytes(encode("ashc", "$4, r0"), &[0x17, 0x76, 0x04, 0x00], "ashc")?;
    check_bytes(encode("xor", "r3, r5"), &[0xc5, 0x78], "xor")?;
    check_bytes(encode("fadd", "r2"), &[0x02, 0x7a], "fadd")?;
    check_bytes(encode("spl", "5"), &[0x9d, 0x00], "spl")?;
    check_bytes(encode("mark", "7"), &[0x07, 0x0d], "mark")?;
    check_bytes(encode("emt", "010"), &[0x08, 0x88], "emt")?;
    check_bytes(encode("trap", "0"), &[0x00, 0x89], "trap")?;
    check_bytes(encode("sys", "3"), &[0x03, 0x89], "sys")?;
    check_bytes(encode("xfc", "5"), &[0xc5, 0x7d], "xfc")?;

    check_bytes(encode("addf", "fr4, fr0"), &[0x04, 0xf4], "addf fr4, fr0")?;
    check_bytes(encode("addf", "ac0, ac1"), &[0x40, 0xf4], "addf ac0, ac1")?;
    check_bytes(encode("stf", "fr2, -(r3)"), &[0xa3, 0xf8], "stf")?;
    check_bytes(encode("ldcif", "(r0), fr0"), &[0x08, 0xfe], "ldcif")?;
    check_bytes(encode("stcfi", "fr1, (r2)"), &[0x4a, 0xfb], "stcfi")?;
    check_bytes(encode("movc", ""), &[0x18, 0x7c], "movc")?;
    check_bytes(encode("l2dr", "r3"), &[0x13, 0x7c], "l2dr")?;
    check_bytes(encode("l2d", "r1"), &[0x11, 0x7c], "l2d")?;
    check_bytes(encode("l3dr", "r3"), &[0x33, 0x7c], "l3dr")?;
    check_bytes(encode("l3d", "r3"), &[0x33, 0x7c], "l3d")?;
    check_bytes(
        encode(".word", "0x1234, 010, -1"),
        &[0x34, 0x12, 0x08, 0x00, 0xff, 0xff],
        ".word",
    )?;
    Ok(())
}

#[test]
fn error_reporting_and_validation() {
    let err = encode("nope", "").err();
    assert!(matches!(
        err.as_ref().map(Error::kind),
        Some(ErrorKind::InvalidMnemonic)
    ));
    if let Some(e) = err {
        assert_ne!(e.message(), "");
        assert!(e.source().is_none());
        assert!(format!("{e}").contains("invalid mnemonic"));
    }

    assert_eq!(
        encode("clrf", "r0").err().map(|e| e.kind()),
        Some(ErrorKind::InvalidOperand)
    );
    assert_eq!(
        encode("addf", "fr0, fr4").err().map(|e| e.kind()),
        Some(ErrorKind::InvalidOperand)
    );
    assert_eq!(
        encode("br", ".+3").err().map(|e| e.kind()),
        Some(ErrorKind::OutOfRange)
    );
    assert_eq!(
        encode("spl", "8").err().map(|e| e.kind()),
        Some(ErrorKind::OutOfRange)
    );
    assert_eq!(
        encode("sob", "r0, .+4").err().map(|e| e.kind()),
        Some(ErrorKind::OutOfRange)
    );
}

#[test]
fn all_registers_directives_and_comments() -> TestResult {
    check_bytes(encode("mov", "r4, r6"), &[0x06, 0x11], "mov r4, r6")?;
    check_bytes(
        encode("mov", "r7, r0 # trailing comment"),
        &[0xc0, 0x11],
        "mov r7, r0",
    )?;
    check_bytes(encode("clr", "r0"), &[0x00, 0x0a], "clr r0")?;
    check_bytes(encode("clrf", "fr0"), &[0x00, 0xf1], "clrf fr0")?;
    check_bytes(encode("addf", "ac2, ac3"), &[0xc2, 0xf4], "addf ac2, ac3")?;
    check_bytes(encode("addf", "fr3, fr0"), &[0x03, 0xf4], "addf fr3, fr0")?;
    check_bytes(encode("addf", "ac4, fr0"), &[0x04, 0xf4], "addf ac4, fr0")?;
    check_bytes(encode("addf", "fr5, fr0"), &[0x05, 0xf4], "addf fr5, fr0")?;
    check_bytes(encode("addf", "ac5, fr0"), &[0x05, 0xf4], "addf ac5, fr0")?;

    check_bytes(
        encode("mov", "-4(r0), r1"),
        &[0x01, 0x1c, 0xfc, 0xff],
        "negative indexed displacement",
    )?;
    check_bytes(
        encode_at("mov", "((1+2)), r0", 0),
        &[0xc0, 0x1d, 0xff, 0xff],
        "nested parenthesized pc-rel",
    )?;
    check_bytes(
        encode_at("mov", "(')+1), r0", 0),
        &[0xc0, 0x1d, 0x26, 0x00],
        "char rparen inside parens",
    )?;
    check_bytes(
        encode_at("mov", "1+'), r0", 0),
        &[0xc0, 0x1d, 0x26, 0x00],
        "trailing char rparen without lparen",
    )?;
    check_bytes(
        encode_at("mov", "(1+2)+(3+4), r0", 0),
        &[0xc0, 0x1d, 0x06, 0x00],
        "sum of parenthesized expressions",
    )?;

    check_bytes(
        encode(".word", "0x1234, 0X5678, 0b1010, 0B1100, 1_000, 0"),
        &[
            0x34, 0x12, 0x78, 0x56, 0x0a, 0x00, 0x0c, 0x00, 0xe8, 0x03, 0x00, 0x00,
        ],
        ".word radices",
    )?;
    check_bytes(encode(".short", "1"), &[0x01, 0x00], ".short")?;
    check_bytes(encode(".hword", "2"), &[0x02, 0x00], ".hword")?;
    check_bytes(encode("insn", "3"), &[0x03, 0x00], "insn")?;
    check_bytes(encode("insn16", "4"), &[0x04, 0x00], "insn16")?;
    check_bytes(
        encode(".byte", "0, 255, -1, -128"),
        &[0x00, 0xff, 0xff, 0x80],
        ".byte signed and unsigned",
    )?;
    check_bytes(encode("insn8", "0x42"), &[0x42], "insn8")?;
    Ok(())
}

#[test]
fn expression_operators_and_char_literals() -> TestResult {
    check_bytes(
        encode(
            ".word",
            "'A', '\\n', '\\r', '\\t', '\\0', '\\\\', '\\#' # comment",
        ),
        &[
            0x41, 0x00, 0x0a, 0x00, 0x0d, 0x00, 0x09, 0x00, 0x00, 0x00, 0x5c, 0x00, 0x23, 0x00,
        ],
        "quoted and escaped char literals",
    )?;
    check_bytes(
        encode(".word", "(1 | 2), (7 ^ 2), (7 & 3), (1 << 4), (32 >> 2)"),
        &[0x03, 0x00, 0x05, 0x00, 0x03, 0x00, 0x10, 0x00, 0x08, 0x00],
        "bitwise and shift ops",
    )?;
    check_bytes(
        encode(".word", "3 * 4, 10 / 2, 10 % 3, +5, -5, ~0, !0, !5"),
        &[
            0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x05, 0x00, 0xfb, 0xff, 0xff, 0xff, 0x01, 0x00,
            0x00, 0x00,
        ],
        "mul div rem unary ops",
    )?;
    check_bytes(
        encode(".word", "1 + 2 - 1"),
        &[0x02, 0x00],
        "spaced add sub",
    )?;
    Ok(())
}

#[test]
fn error_types_and_expr_errors() {
    for (kind, expected) in [
        (ErrorKind::InvalidMnemonic, "invalid mnemonic"),
        (ErrorKind::InvalidOperand, "invalid operand"),
        (ErrorKind::Syntax, "syntax error"),
        (ErrorKind::OutOfRange, "value out of range"),
        (ErrorKind::Unsupported, "unsupported construct"),
    ] {
        assert_eq!(format!("{kind}"), expected);
        let err = Error::new(kind, "detail");
        assert_eq!(err.kind(), kind);
        assert_eq!(err.message(), "detail");
        assert_eq!(format!("{err}"), format!("{expected}: detail"));
    }

    assert_eq!(
        Error::from(stratum_asm::Error::ValueOutOfRange("imm")).kind(),
        ErrorKind::OutOfRange
    );
    assert_eq!(
        Error::from(stratum_asm::Error::Unsupported("op")).kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        Error::from(stratum_asm::Error::Malformed("bad")).kind(),
        ErrorKind::InvalidOperand
    );
    assert_eq!(
        Error::from(stratum_asm::Error::UnknownSection).kind(),
        ErrorKind::Syntax
    );

    for (mn, ops, kind) in [
        (".word", "'", ErrorKind::Syntax),
        (".word", "'\\", ErrorKind::Syntax),
        (".word", ".sym", ErrorKind::Unsupported),
        (".word", "._sym", ErrorKind::Unsupported),
        (".word", ".$sym", ErrorKind::Unsupported),
        (".word", "1 < 2", ErrorKind::Syntax),
        (".word", "2 > 1", ErrorKind::Syntax),
        (".word", "0x", ErrorKind::Syntax),
        (".word", "0b_", ErrorKind::Syntax),
        (".word", "09", ErrorKind::Syntax),
        (".word", "0xg", ErrorKind::Syntax),
        (".word", "?", ErrorKind::Syntax),
        (".word", "1 << -1", ErrorKind::OutOfRange),
        (".word", "1 >> -1", ErrorKind::OutOfRange),
        (".word", "10 / 0", ErrorKind::OutOfRange),
        (".word", "10 % 0", ErrorKind::OutOfRange),
        (".word", "(1 2)", ErrorKind::Syntax),
        (".word", "()", ErrorKind::Syntax),
        (".word", "1 2", ErrorKind::Syntax),
        ("mov", "$, r0", ErrorKind::Syntax),
    ] {
        assert_eq!(
            encode(mn, ops).err().as_ref().map(Error::kind),
            Some(kind),
            "expected {kind:?} for `{mn} {ops}`"
        );
    }
}

#[test]
fn operand_and_range_errors() {
    for (mn, ops, kind) in [
        ("mov", "r0), r1", ErrorKind::Syntax),
        ("mov", "(r0,r1), r2", ErrorKind::InvalidOperand),
        ("mov", ", r1", ErrorKind::Syntax),
        ("mov", "(r0, r1", ErrorKind::Syntax),
        ("mov", "r0,", ErrorKind::Syntax),
        ("mov", "@, r0", ErrorKind::Syntax),
        ("mov", "*, r0", ErrorKind::Syntax),
        ("mov", "1+, r0", ErrorKind::Syntax),
        ("mov", "4(), r0", ErrorKind::Syntax),
        ("mov", "(pc)+, r0", ErrorKind::Syntax),
        ("mov", "@(pc)+, r0", ErrorKind::InvalidOperand),
        ("rts", "fr0", ErrorKind::InvalidOperand),
        ("rts", "r9", ErrorKind::InvalidOperand),
        ("mov", "@fr0, r1", ErrorKind::InvalidOperand),
        ("mov", "fr0, r1", ErrorKind::InvalidOperand),
        ("mov", "4(fr0), r1", ErrorKind::InvalidOperand),
        (".word", "0x10000", ErrorKind::OutOfRange),
        (".word", "-40000", ErrorKind::OutOfRange),
        (".byte", "256", ErrorKind::OutOfRange),
        (".byte", "-129", ErrorKind::OutOfRange),
        ("spl", "-1", ErrorKind::OutOfRange),
        (".word", "", ErrorKind::Syntax),
        (".byte", "", ErrorKind::Syntax),
        ("halt", "r0", ErrorKind::InvalidOperand),
        ("clr", "", ErrorKind::InvalidOperand),
        ("mov", "r0", ErrorKind::InvalidOperand),
        ("addf", "fr0", ErrorKind::InvalidOperand),
        ("", "", ErrorKind::InvalidMnemonic),
        ("   ", "", ErrorKind::InvalidMnemonic),
    ] {
        assert_eq!(
            encode(mn, ops).err().as_ref().map(Error::kind),
            Some(kind),
            "expected {kind:?} for `{mn} {ops}`"
        );
    }

    assert_eq!(
        encode_at("br", ".+300", 0).err().as_ref().map(Error::kind),
        Some(ErrorKind::OutOfRange)
    );
    assert_eq!(
        encode_at("br", ".-300", 0x0200)
            .err()
            .as_ref()
            .map(Error::kind),
        Some(ErrorKind::OutOfRange)
    );
    assert_eq!(
        encode_at("sob", "r0, .-1", 0x004c)
            .err()
            .as_ref()
            .map(Error::kind),
        Some(ErrorKind::OutOfRange)
    );
    assert_eq!(
        encode_at("sob", "r0, .-128", 0x0100)
            .err()
            .as_ref()
            .map(Error::kind),
        Some(ErrorKind::OutOfRange)
    );
}

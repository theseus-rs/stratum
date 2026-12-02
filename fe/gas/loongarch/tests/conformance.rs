//! Conformance integration tests for `stratum_gas_loongarch`.

use stratum_gas_loongarch::{ErrorKind, encode};

#[test]
fn encodes_register_aliases_and_expressions() {
    // GPR ABI aliases including $zero, $ra, $sp, $v0/$a0, $x, $fp/$s9, $s0..$s8
    assert_eq!(
        encode("add.d", "$s9, $v0, $zero").unwrap(),
        encode("add.d", "$r22, $r4, $r0").unwrap()
    );
    assert_eq!(
        encode("sub.w", "$x, $tp, $sp").unwrap(),
        encode("sub.w", "$r21, $r2, $r3").unwrap()
    );

    // FPR ABI aliases
    assert_eq!(
        encode("fadd.d", "$fv0, $ft15, $fs7").unwrap(),
        encode("fadd.d", "$f0, $f23, $f31").unwrap()
    );

    // Octal, binary, char literal, and parenthesized arithmetic
    assert_eq!(
        encode("addi.w", "$a0, $a1, 010").unwrap(),
        encode("addi.w", "$a0, $a1, 8").unwrap()
    );
    assert_eq!(
        encode("addi.w", "$a0, $a1, 0b1010").unwrap(),
        encode("addi.w", "$a0, $a1, 10").unwrap()
    );
    assert_eq!(
        encode("addi.w", "$a0, $a1, 'A'").unwrap(),
        encode("addi.w", "$a0, $a1, 65").unwrap()
    );
    assert_eq!(
        encode("addi.w", "$a0, $a1, (1 + 2 * 3)").unwrap(),
        encode("addi.w", "$a0, $a1, 7").unwrap()
    );

    // Relocation modifier with constant 0
    assert_eq!(
        encode("pcalau12i", "$a0, %pc_hi20(0)").unwrap(),
        [0x04, 0x00, 0x00, 0x1a]
    );
    assert_eq!(
        encode("addi.d", "$a0, $a0, %pc_lo12(0)").unwrap(),
        [0x84, 0x00, 0xc0, 0x02]
    );

    // .word directive and csrxchg/gcsrxchg
    assert_eq!(
        encode(".word", "0x12345678").unwrap(),
        [0x78, 0x56, 0x34, 0x12]
    );
    assert_eq!(encode(".word", "-1").unwrap(), [0xff, 0xff, 0xff, 0xff]);
    assert_eq!(
        encode("csrxchg", "$a0, $a1, 0").unwrap(),
        [0xa4, 0x00, 0x00, 0x04]
    );
    assert_eq!(
        encode("gcsrxchg", "$a0, $a1, 0").unwrap(),
        [0xa4, 0x00, 0x00, 0x05]
    );
}

#[test]
fn rejects_invalid_syntax_ranges_and_constraints() {
    assert_eq!(
        encode("csrxchg", "$a0, $r0, 0").unwrap_err().kind(),
        ErrorKind::InvalidRegister
    );
    assert_eq!(
        encode("gcsrxchg", "$a0, $ra, 0").unwrap_err().kind(),
        ErrorKind::InvalidRegister
    );
    assert_eq!(
        encode(".word", "0x100000000").unwrap_err().kind(),
        ErrorKind::ValueOutOfRange
    );
    assert_eq!(
        encode("add.w", "$a0, $a1,").unwrap_err().kind(),
        ErrorKind::InvalidSyntax
    );
    assert_eq!(
        encode("b", "2").unwrap_err().kind(),
        ErrorKind::ValueOutOfRange
    );
    assert_eq!(
        encode("vldi", "$vr0, 4096").unwrap_err().kind(),
        ErrorKind::ValueOutOfRange
    );
    assert_eq!(
        encode("vpickve2gr.w", "$a0, $vr1, 4").unwrap_err().kind(),
        ErrorKind::ValueOutOfRange
    );
    assert_eq!(
        encode("vinsgr2vr.b", "$vr0, $a1, 16").unwrap_err().kind(),
        ErrorKind::ValueOutOfRange
    );
    assert_eq!(
        encode("amcas.w", "$a0, $a1, $a0").unwrap_err().kind(),
        ErrorKind::InvalidRegister
    );
    assert_eq!(
        encode("li.w", "$a0, 0x100000000").unwrap_err().kind(),
        ErrorKind::ValueOutOfRange
    );

    // Exercise Error message/Display and all public pseudo/expression error paths.
    let err = encode("", "").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidMnemonic);
    assert_eq!(err.message(), "empty mnemonic");
    assert_eq!(err.to_string(), "empty mnemonic");

    assert_eq!(encode("nop", "").unwrap(), [0x00, 0x00, 0x40, 0x03]);
    assert_eq!(encode("ret", "").unwrap(), [0x20, 0x00, 0x00, 0x4c]);
    assert_eq!(encode("jr", "$ra").unwrap(), [0x20, 0x00, 0x00, 0x4c]);
    assert_eq!(
        encode("move", "$a0, $a1").unwrap(),
        [0xa4, 0x00, 0x15, 0x00]
    );
    assert_eq!(
        encode("la.local", "$a0, sym").unwrap_err().kind(),
        ErrorKind::Unsupported
    );
    assert_eq!(
        encode("li.d", "$a0, 0x123456789abcdef0").unwrap(),
        [
            0xa4, 0x79, 0x35, 0x15, 0x84, 0xc0, 0xbb, 0x03, 0x04, 0xcf, 0x8a, 0x16, 0x84, 0x8c,
            0x04, 0x03
        ]
    );
    assert_eq!(
        encode("addi.w", "$a0, $a1, (1 | 2) ^ (6 & 3)").unwrap(),
        encode("addi.w", "$a0, $a1, 1").unwrap()
    );
    assert_eq!(
        encode("addi.w", "$a0, $a1, (1 << 3) + (16 >> 2)").unwrap(),
        encode("addi.w", "$a0, $a1, 12").unwrap()
    );

    for expr in ["1 2", "08"] {
        assert_eq!(
            encode("addi.w", &format!("$a0, $a1, {expr}"))
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidImmediate
        );
    }

    for expr in [
        "1 << -1",
        "1 << 128",
        "16 >> -1",
        "16 >> 128",
        "0x7fffffffffffffffffffffffffffffff + 1",
        "-0x7fffffffffffffffffffffffffffffff - 2",
        "0x7fffffffffffffffffffffffffffffff * 2",
        "(-0x7fffffffffffffffffffffffffffffff - 1) / -1",
        "(-0x7fffffffffffffffffffffffffffffff - 1) % -1",
        "-(-0x7fffffffffffffffffffffffffffffff - 1)",
    ] {
        assert_eq!(
            encode("addi.w", &format!("$a0, $a1, {expr}"))
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
    }
}

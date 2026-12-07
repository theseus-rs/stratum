//! Integration tests for `stratum_gas_kvx`.

use core::error::Error as _;
use stratum_gas_kvx::{Error, ErrorKind, Revision, encode, encode_for_revision};

fn words_from_bytes(bytes: &[u8]) -> Vec<u32> {
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&chunk| u32::from_le_bytes(chunk))
        .collect()
}

#[test]
fn encodes_core_kv3_v1_instructions_and_bundles() {
    assert_eq!(words_from_bytes(&encode("nop", "").unwrap()), [0x7f03_f000]);
    assert_eq!(
        words_from_bytes(&encode("nop", ";;").unwrap()),
        [0x7f03_f000]
    );
    assert_eq!(words_from_bytes(&encode("ret", "").unwrap()), [0x0fd0_0000]);
    assert_eq!(
        words_from_bytes(&encode("addw", "$r0 = $r1, $r2").unwrap()),
        [0x7101_1081]
    );
    assert_eq!(
        words_from_bytes(&encode("addw", "$sp = $tp, $fp ;;").unwrap()),
        [0x7131_138d]
    );
    assert_eq!(
        words_from_bytes(&encode("addd", "$r0 = $r1, 0x123456").unwrap()),
        [0xe100_1581, 0x0000_048d]
    );
    assert_eq!(
        words_from_bytes(&encode("make", "$r2 = 0x123456789abcdef0").unwrap()),
        [0xe008_bc00, 0x8626_af37, 0x0091_a2b3]
    );
    assert_eq!(
        words_from_bytes(&encode("ld", "$r3 = 0x123456[$r4]").unwrap()),
        [0xb80c_1584, 0x1800_048d]
    );
    assert_eq!(
        words_from_bytes(&encode("lq", "$r0r1 = 16[$r2]").unwrap()),
        [0x3c00_0402]
    );
    assert_eq!(
        words_from_bytes(&encode("lo", "$r4r5r6r7 = -32[$r8]").unwrap()),
        [0x3c14_f808]
    );
    assert_eq!(
        words_from_bytes(&encode("cb.dnez", "$r0 ? .").unwrap()),
        [0x0800_0000]
    );
    assert_eq!(
        words_from_bytes(&encode("faddw.rn.s", "$r0 = $r1, $r2").unwrap()),
        [0x5c02_8081]
    );
    assert_eq!(
        words_from_bytes(&encode("compw.eq", "$r0 = $r1, 0x123456").unwrap()),
        [0xf101_b581, 0x0000_91a2]
    );
    assert_eq!(
        words_from_bytes(&encode("set", "$ra = $r5").unwrap()),
        [0x0fc0_00c5]
    );
    assert_eq!(
        words_from_bytes(&encode("wfxl", "$pcr, $r5").unwrap()),
        [0x0fb8_0085]
    );
    assert_eq!(
        words_from_bytes(&encode("wfxm", "$pcr, $r5").unwrap()),
        [0x0fbc_0085]
    );
    assert_eq!(
        words_from_bytes(&encode("iget", "$r5").unwrap()),
        [0x0fcc_0005]
    );
    assert_eq!(
        words_from_bytes(&encode("iorw", "$r0 = $r1, $r2").unwrap()),
        [0x7a01_1081]
    );
    assert_eq!(
        words_from_bytes(&encode("iord", "$r0 = $r1, 5").unwrap()),
        [0x6a00_0141]
    );
    assert_eq!(
        words_from_bytes(&encode("eorw", "$r0 = $r1, $r2").unwrap()),
        [0x7c01_1081]
    );
    assert_eq!(
        words_from_bytes(&encode("eord", "$r0 = $r1, 0x123456").unwrap()),
        [0xec00_1581, 0x0000_048d]
    );
}

#[test]
fn encodes_multi_syllable_bundle_with_eu_ordering() {
    let bytes = encode("addd", "$r2 = $r3, 0x123456\nld $r0 = 8[$r1]\n;;").unwrap();
    assert_eq!(
        words_from_bytes(&bytes),
        [0xe108_1583, 0xb800_0201, 0x0000_048d]
    );
}

#[test]
fn encodes_kv3_v2_revision_differences() {
    assert_eq!(
        words_from_bytes(&encode_for_revision(Revision::Kv3V2, "fence", "").unwrap()),
        [0x3cfc_0000]
    );
    assert_eq!(
        words_from_bytes(&encode_for_revision(Revision::Kv3V2, "addw", "$r4 = $r1, $r2").unwrap()),
        [0x7211_1081]
    );
    assert_eq!(
        words_from_bytes(
            &encode_for_revision(Revision::Kv3V2, "ffmaw.rn", "$r0 = $r1, $r2").unwrap()
        ),
        [0x4000_0081]
    );
    assert_eq!(
        words_from_bytes(&encode_for_revision(Revision::Kv3V2, "muld", "$r0 = $r1, 5").unwrap()),
        [0xd400_1141, 0x1000_0000]
    );
    assert!(encode_for_revision(Revision::Kv3V2, "dzerol", "0[$r1]").is_err());
}

#[test]
fn reports_structured_errors() {
    let mnem_err = encode("bogusop", "").unwrap_err();
    assert_eq!(mnem_err.kind(), ErrorKind::InvalidMnemonic);
    assert_ne!(mnem_err.message(), "");
    assert!(mnem_err.source().is_none());

    let reg_err = encode("addw", "$r99 = $r1, $r2").unwrap_err();
    assert_eq!(reg_err.kind(), ErrorKind::InvalidRegister);

    let bracket_err = encode("lwz", "$r0 = [$r1]").unwrap_err();
    assert_eq!(bracket_err.kind(), ErrorKind::InvalidSyntax);

    let custom = Error::new(ErrorKind::BundleError, "bundle error");
    assert_eq!(custom.to_string(), "bundle error");
}

#[test]
fn encodes_extended_instruction_families_and_bundles() {
    assert_eq!(encode("syncgroup", "$r1").unwrap().len(), 4);
    assert_eq!(encode("scall", "1").unwrap().len(), 4);
    assert_eq!(encode("immx.alu", "1").unwrap().len(), 4);
    assert_eq!(encode("immx.lsu", "1").unwrap().len(), 4);
    assert_eq!(encode("goto", ".").unwrap().len(), 4);
    assert_eq!(encode("call", "16").unwrap().len(), 4);
    assert_eq!(encode("loopdo", "$r0, .").unwrap().len(), 4);
    assert_eq!(encode("loopdo", "$r1, 16").unwrap().len(), 4);
    assert_eq!(encode("get", "$r0 = $ra").unwrap().len(), 4);
    assert_eq!(encode("cmoved.dnez", "$r0 ? $r1 = $r2").unwrap().len(), 4);
    assert_eq!(encode("cmoved.dnez", "$r0 ? $r1 = 5").unwrap().len(), 4);
    assert_eq!(encode("dtouchl", "0[$r1]").unwrap().len(), 4);
    assert_eq!(encode("sd", "0[$r1] = $r2").unwrap().len(), 4);
    assert_eq!(encode("sd", "$r3[$r1] = $r2").unwrap().len(), 4);
    assert_eq!(encode("sq", "0[$r1] = $r2r3").unwrap().len(), 4);
    assert_eq!(encode("so", "0[$r1] = $r0r1r2r3").unwrap().len(), 4);
    assert_eq!(encode("ld", "$r3 = $r2[$r4]").unwrap().len(), 4);
    assert_eq!(encode("extfz", "$r0 = $r1, 7, 0").unwrap().len(), 4);
    assert_eq!(encode("copyw", "$r0 = $r1").unwrap().len(), 4);
    assert_eq!(encode("fmulw.rn.s", "$r0 = $r1, $r2").unwrap().len(), 4);

    // Comments and multi-EU bundles.
    assert_eq!(
        words_from_bytes(&encode("nop", "# hash comment").unwrap()),
        [0x7f03_f000]
    );
    assert_eq!(
        words_from_bytes(&encode("nop", "// slash comment").unwrap()),
        [0x7f03_f000]
    );
    assert_eq!(
        words_from_bytes(&encode("nop", "; semi comment").unwrap()),
        [0x7f03_f000]
    );
    let bundle = encode(
        "immx.alu",
        "1\nrfe\nld $r3 = 8[$r4]\nfaddw.rn.s $r0 = $r1, $r2\naddd $r2 = $r3, 0x123456\nret ;;\n# empty\n;; ;;\nnop\nret",
    )
    .unwrap();
    assert_eq!(words_from_bytes(&bundle).len(), 9);
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "comprehensive expression-parser and error-path test suite"
)]
fn exercises_expression_parser_and_error_paths() {
    assert_eq!(
        encode("addd", "$r0 = $r1, ( 1 | 2 ) + (3 ^ 1) + (3 & 1)").unwrap(),
        encode("addd", "$r0 = $r1, 6").unwrap()
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, (1 << 3) + (16 >> 2) - 2").unwrap(),
        encode("addd", "$r0 = $r1, 10").unwrap()
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, (2 * 6) / 3 % 3 + +5 + -2 + ~0").unwrap(),
        encode("addd", "$r0 = $r1, 3").unwrap()
    );
    assert_eq!(
        encode(
            "addd",
            "$r0 = $r1, 0x10 + 0X10 + 0b10 + 0B01 + 0o10 + 0O10 + 010 + 0 + 1_0"
        )
        .unwrap(),
        encode("addd", "$r0 = $r1, 69").unwrap()
    );

    assert_eq!(
        encode("", "").unwrap_err().kind(),
        ErrorKind::InvalidMnemonic
    );
    assert_eq!(
        encode("nop;;", "").unwrap_err().kind(),
        ErrorKind::InvalidMnemonic
    );
    assert_eq!(
        encode("faddw.bogus", "$r0 = $r1, $r2").unwrap_err().kind(),
        ErrorKind::InvalidMnemonic
    );
    assert_eq!(
        encode("addw.rn.s", "$r0 = $r1, $r2").unwrap_err().kind(),
        ErrorKind::InvalidMnemonic
    );
    assert_eq!(
        encode("nop", "$r0").unwrap_err().kind(),
        ErrorKind::InvalidOperand
    );

    assert_eq!(
        encode("addw", "$r0, $r1, $r2").unwrap_err().kind(),
        ErrorKind::InvalidSyntax
    );
    assert_eq!(
        encode("lq", "$r1r2 = 0[$r0]").unwrap_err().kind(),
        ErrorKind::InvalidRegister
    );
    assert_eq!(
        encode("lo", "$r1r2r3r4 = 0[$r0]").unwrap_err().kind(),
        ErrorKind::InvalidRegister
    );
    assert_eq!(
        encode("get", "$r0 = $bogus").unwrap_err().kind(),
        ErrorKind::InvalidRegister
    );

    assert_eq!(
        encode("dtouchl", "0").unwrap_err().kind(),
        ErrorKind::InvalidSyntax
    );
    assert_eq!(
        encode("ld", "$r0 = 0[$r1").unwrap_err().kind(),
        ErrorKind::InvalidSyntax
    );
    assert_eq!(
        encode("ld", "$r0 = 0]$r1[").unwrap_err().kind(),
        ErrorKind::InvalidSyntax
    );
    assert_eq!(
        encode("ld", "$r0 = 0[$r1]extra").unwrap_err().kind(),
        ErrorKind::InvalidSyntax
    );
    assert_eq!(
        encode("dtouchl", "$r2[$r1]").unwrap_err().kind(),
        ErrorKind::InvalidOperand
    );

    assert_eq!(
        encode("scall", "999999").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("faddw.rn.s", "$r0 = $r1, 5").unwrap_err().kind(),
        ErrorKind::InvalidRegister
    );
    assert_eq!(
        encode("clzw", "$r0 = $r1, $r2").unwrap_err().kind(),
        ErrorKind::InvalidOperand
    );

    assert_eq!(
        encode("addd", "$r0 = $r1, 1 << -1").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, 1 << 200").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, 8 >> -1").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, 8 >> 200").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode(
            "addd",
            "$r0 = $r1, 0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff + 1"
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode(
            "addd",
            "$r0 = $r1, (-0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff - 1) - 1"
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode(
            "addd",
            "$r0 = $r1, 0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff * 2"
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, 8 / 0").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, 8 % 0").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode(
            "addd",
            "$r0 = $r1, -(-0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff - 1)"
        )
        .unwrap_err()
        .kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, (1 + 2").unwrap_err().kind(),
        ErrorKind::InvalidSyntax
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, abc").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, ").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, 0x").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, 0xZZ").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
    assert_eq!(
        encode("addd", "$r0 = $r1, 1 2").unwrap_err().kind(),
        ErrorKind::InvalidImmediate
    );
}

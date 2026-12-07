//! Integration tests (`relocations`) for `stratum_gas_m68k`.

use core::error::Error as _;
use stratum_gas_m68k::{ElfRelocKind, ErrorKind, RelocKind, encode, encode_with_relocs};

#[test]
fn gnu_long_immediate_relocations_are_exact() {
    let fixtures = [
        ("move.l", "#ext,%d0", "203c00000000"),
        ("movea.l", "#ext,%a0", "207c00000000"),
        ("addi.l", "#ext,%d0", "068000000000"),
        ("add.l", "#ext,%d1", "068100000000"),
        ("subi.l", "#ext+4,%d2", "048200000000"),
        ("sub.l", "#ext+4,%d3", "048300000000"),
        ("cmpi.l", "#ext-2,%d4", "0c8400000000"),
        ("cmp.l", "#ext-2,%d5", "0c8500000000"),
        ("andi.l", "#ext,%d6", "028600000000"),
        ("and.l", "#ext,%d7", "028700000000"),
        ("ori.l", "#ext,%d0", "008000000000"),
        ("or.l", "#ext,%d1", "008100000000"),
        ("eori.l", "#ext,%d2", "0a8200000000"),
        ("eor.l", "#ext,%d3", "0a8300000000"),
    ];

    for (mnemonic, operands, expected_hex) in fixtures {
        let encoded = encode_with_relocs(mnemonic, operands).unwrap();
        assert_eq!(hex(&encoded.bytes), expected_hex, "{mnemonic} {operands}");
        assert_eq!(encoded.relocations.len(), 1, "{mnemonic} {operands}");
        let relocation = encoded.relocations.first().unwrap();
        assert_eq!(relocation.offset, 2, "{mnemonic} {operands}");
        assert_eq!(relocation.kind, RelocKind::Abs32, "{mnemonic} {operands}");
        assert_eq!(relocation.symbol, "ext", "{mnemonic} {operands}");
        let expected_addend = if operands.contains("+4") {
            4
        } else if operands.contains("-2") {
            -2
        } else {
            0
        };
        assert_eq!(relocation.addend, expected_addend, "{mnemonic} {operands}");
    }
}

#[test]
fn multiple_absolute_fields_keep_their_real_offsets() {
    for (mnemonic, expected_hex) in [
        ("move.l", "23fc0000000000000000"),
        ("ori.l", "00b90000000000000000"),
    ] {
        let encoded = encode_with_relocs(mnemonic, "#source,destination").unwrap();
        assert_eq!(hex(&encoded.bytes), expected_hex);
        assert_eq!(encoded.relocations.len(), 2);
        let mut relocations = encoded.relocations.iter();
        let source = relocations.next().unwrap();
        assert_eq!(source.offset, 2);
        assert_eq!(source.symbol, "source");
        let destination = relocations.next().unwrap();
        assert_eq!(destination.offset, 6);
        assert_eq!(destination.symbol, "destination");
        assert!(
            encoded
                .relocations
                .iter()
                .all(|relocation| relocation.kind == RelocKind::Abs32)
        );
    }
}

#[test]
fn unresolved_forms_are_never_encoded_without_a_fixup() {
    for (mnemonic, operands) in [
        ("move.w", "#ext,%d0"),
        ("move.b", "#ext,%d0"),
        ("move.l", "ext:w,%d0"),
        ("move.l", "%a0@(ext),%d0"),
    ] {
        assert_eq!(
            encode_with_relocs(mnemonic, operands).unwrap_err().kind(),
            ErrorKind::UnsupportedForm,
            "{mnemonic} {operands}"
        );
    }

    for (mnemonic, operands) in [
        ("move.l", "#ext+other,%d0"),
        ("move.l", "ext+other,%d0"),
        ("move.l", "%a0@(ext+other),%d0"),
        ("bra", "ext+other"),
        ("move.l", "#ext@GOT,%d0"),
        ("move.l", "#ext+9223372036854775808,%d0"),
    ] {
        assert_eq!(
            encode_with_relocs(mnemonic, operands).unwrap_err().kind(),
            ErrorKind::UnsupportedForm,
            "{mnemonic} {operands}"
        );
    }
}

#[test]
fn public_api_exercises_instruction_error_and_reloc_metadata() {
    let cases = [
        ("nop", "", "4e71"),
        ("stop", "#0x2700", "4e722700"),
        ("link.w", "%a6, #-16", "4e56fff0"),
        ("unlk", "%a6", "4e5e"),
        ("swap", "%d0", "4840"),
        ("ext.w", "%d0", "4880"),
        ("cinva", "bc", "f4d8"),
        ("lea", "8(%a0), %a1", "43e80008"),
        ("fmove.x", "%fp0, %fp1", "f2000080"),
        ("addq.l", "#1, %d0", "5280"),
        ("add.l", "#1, %d0", "5280"),
        ("move.l", "0x100, %d0", "20380100"),
    ];
    for (mnemonic, operands, expected_hex) in cases {
        let bytes = encode(mnemonic, operands).unwrap();
        assert_eq!(hex(&bytes), expected_hex, "{mnemonic} {operands}");
    }

    let unknown = encode("bogus", "").unwrap_err();
    assert_eq!(unknown.kind(), ErrorKind::UnknownMnemonic);
    assert_eq!(unknown.kind().message(), "unknown or unsupported mnemonic");
    assert_eq!(
        unknown.kind().to_string(),
        "unknown or unsupported mnemonic"
    );
    assert_eq!(unknown.to_string(), "unknown or unsupported mnemonic");
    assert!(unknown.source().is_some());

    assert_eq!(
        encode("move.l", "\"unterminated, %d0").unwrap_err().kind(),
        ErrorKind::Lex
    );
    assert_eq!(
        encode("move.l", "#1+, %d0").unwrap_err().kind(),
        ErrorKind::Expr
    );

    assert_eq!(RelocKind::Abs32.elf_type(), 1);
    assert_eq!(RelocKind::Pc16.elf_type(), 5);
    assert_eq!(ElfRelocKind::Abs32.elf_type(), 1);
    assert_eq!(ElfRelocKind::Abs32.name(), "R_68K_32");
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(nibble(byte >> 4));
        out.push(nibble(byte & 0x0f));
    }
    out
}

fn nibble(value: u8) -> char {
    match value {
        0..=9 => char::from(b'0' + value),
        10..=15 => char::from(b'a' + (value - 10)),
        _ => '?',
    }
}

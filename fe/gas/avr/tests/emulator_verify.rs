//! Integration tests (`emulator_verify`) for `stratum_gas_avr`.

use core::error::Error as _;
use stratum_gas_avr::{
    ErrorKind, RelocKind, encode, encode_for_arch, encode_for_arch_with_relocs, encode_with_relocs,
};

#[test]
fn assembled_avr_fib10_matches_qemu_verified_machine_code() -> Result<(), String> {
    let program = [
        ("ldi", "r20, 0x08"),
        ("sts", "0x00c1, r20"),
        ("ldi", "r16, 10"),
        ("ldi", "r17, 0"),
        ("ldi", "r18, 1"),
        // loop:
        ("cpi", "r16, 0"),
        ("breq", ".+12"),
        ("mov", "r19, r17"),
        ("add", "r19, r18"),
        ("mov", "r17, r18"),
        ("mov", "r18, r19"),
        ("dec", "r16"),
        ("rjmp", ".-16"),
        // done:
        ("sts", "0x00c6, r17"),
        // halt:
        ("cli", ""),
        ("sleep", ""),
        ("rjmp", ".-6"),
    ];

    let mut bytes = Vec::new();
    for (mnemonic, operands) in program {
        let insn = encode_for_arch("avr5", mnemonic, operands)
            .map_err(|err| format!("failed to encode `{mnemonic} {operands}`: {err}"))?;
        bytes.extend_from_slice(&insn);
    }

    let expected: [u8; 38] = [
        0x48, 0xe0, // ldi r20, 0x08
        0x40, 0x93, 0xc1, 0x00, // sts 0x00c1, r20
        0x0a, 0xe0, // ldi r16, 10
        0x10, 0xe0, // ldi r17, 0
        0x21, 0xe0, // ldi r18, 1
        0x00, 0x30, // cpi r16, 0
        0x31, 0xf0, // breq .+12
        0x31, 0x2f, // mov r19, r17
        0x32, 0x0f, // add r19, r18
        0x12, 0x2f, // mov r17, r18
        0x23, 0x2f, // mov r18, r19
        0x0a, 0x95, // dec r16
        0xf8, 0xcf, // rjmp .-16
        0x10, 0x93, 0xc6, 0x00, // sts 0x00c6, r17
        0xf8, 0x94, // cli
        0x88, 0x95, // sleep
        0xfd, 0xcf, // rjmp .-6
    ];

    if bytes != expected {
        return Err(format!(
            "AVR fib(10) mismatch:\n  actual:   {bytes:02x?}\n  expected: {expected:02x?}"
        ));
    }

    Ok(())
}

#[test]
fn public_api_relocations_pointers_and_errors_work() {
    assert_eq!(encode("ld", "r0, X+"), Ok(vec![0x0d, 0x90]));
    assert_eq!(encode("ldd", "r0, Y+5"), Ok(vec![0x0d, 0x80]));
    assert_eq!(encode("ldi", "r16, lo8(0x1234)"), Ok(vec![0x04, 0xe3]));
    assert_eq!(encode("ldi", "r16, (0x0f)"), Ok(vec![0x0f, 0xe0]));

    let rjmp = encode_with_relocs("rjmp", "target+2").unwrap();
    assert_eq!(rjmp.bytes, vec![0x00, 0xc0]);
    let rjmp_reloc = rjmp.relocations.first().unwrap();
    assert_eq!(rjmp_reloc.kind, RelocKind::Pcrel13);
    assert_eq!(rjmp_reloc.kind.elf_type(), 3);
    assert_eq!(rjmp_reloc.kind.name(), "R_AVR_13_PCREL");
    assert_eq!(rjmp_reloc.symbol, "target");
    assert_eq!(rjmp_reloc.addend, 2);

    let ldi = encode_with_relocs("ldi", "r16, lo8(sym)").unwrap();
    assert_eq!(ldi.bytes, vec![0x00, 0xe0]);
    assert_eq!(ldi.relocations.first().unwrap().kind, RelocKind::Lo8Ldi);

    let call = encode_for_arch_with_relocs("avr5", "call", "foo").unwrap();
    assert_eq!(call.bytes, vec![0x0e, 0x94, 0x00, 0x00]);
    assert_eq!(call.relocations.first().unwrap().kind, RelocKind::Call);

    let err = encode("bogus", "").unwrap_err();
    assert_eq!(err.kind(), ErrorKind::UnknownMnemonic);
    assert_eq!(err.kind().message(), "unknown or unsupported mnemonic");
    assert_eq!(format!("{}", err.kind()), "unknown or unsupported mnemonic");
    assert_eq!(format!("{err}"), "unknown or unsupported mnemonic");
    assert!(err.source().is_some());

    assert_eq!(
        encode("ldi", "r16, )").unwrap_err().kind(),
        ErrorKind::InvalidOperand
    );
    assert_eq!(
        encode("rjmp", "1bad").unwrap_err().kind(),
        ErrorKind::InvalidOperand
    );
    assert_eq!(
        encode_for_arch("avr5", "call", "1bad").unwrap_err().kind(),
        ErrorKind::InvalidOperand
    );
    assert_eq!(
        encode("lds", "r16, 1bad").unwrap_err().kind(),
        ErrorKind::InvalidOperand
    );
}

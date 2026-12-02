//! Integration tests (`full_isa`) for `stratum_gas_arm`.

use stratum_gas_arm::{
    ErrorKind, Operand, RelocKind, encode, encode_thumb_with_relocs, encode_with_relocs,
    parse_operands,
};

const A32_CASES: &[(&str, &str)] = &[
    ("02008100", "addeq r0, r1, r2"),
    ("01004112", "subne r0, r1, #1"),
    ("02000120", "andcs r0, r1, r2"),
    ("02000120", "andhs r0, r1, r2"),
    ("02008131", "orrcc r0, r1, r2"),
    ("02008131", "orrlo r0, r1, r2"),
    ("02002140", "eormi r0, r1, r2"),
    ("0200c151", "bicpl r0, r1, r2"),
    ("0100a061", "movvs r0, r1"),
    ("0100e071", "mvnvc r0, r1"),
    ("04008182", "addhi r0, r1, #4"),
    ("04004192", "subls r0, r1, #4"),
    ("000061a2", "rsbge r0, r1, #0"),
    ("0200a1b0", "adclt r0, r1, r2"),
    ("0200c1c0", "sbcgt r0, r1, r2"),
    ("0200e1d0", "rscle r0, r1, r2"),
    ("020081e0", "addal r0, r1, r2"),
    ("02009100", "addseq r0, r1, r2"),
    ("05005112", "subsne r0, r1, #5"),
    ("02001100", "andseq r0, r1, r2"),
    ("0100b013", "movsne r0, #1"),
    ("02009100", "addeqs r0, r1, r2"),
    ("05005112", "subnes r0, r1, #5"),
    ("820181e0", "add r0, r1, r2, lsl #3"),
    ("220241e0", "sub r0, r1, r2, lsr #4"),
    ("c20201e0", "and r0, r1, r2, asr #5"),
    ("620381e1", "orr r0, r1, r2, ror #6"),
    ("620021e0", "eor r0, r1, r2, rrx"),
    ("1203c1e1", "bic r0, r1, r2, lsl r3"),
    ("320381e0", "add r0, r1, r2, lsr r3"),
    ("520341e0", "sub r0, r1, r2, asr r3"),
    ("720381e1", "orr r0, r1, r2, ror r3"),
    ("220081e0", "add r0, r1, r2, lsr #32"),
    ("420041e0", "sub r0, r1, r2, asr #32"),
    ("010110e1", "tst r0, r1, lsl #2"),
    ("ff0030e3", "teq r0, #0xff"),
    ("c10050e1", "cmp r0, r1, asr #1"),
    ("100070e3", "cmn r0, #16"),
    ("0000e0e3", "mvn r0, #0"),
    ("340201e3", "movw r0, #0x1234"),
    ("cd0b4ae3", "movt r0, #0xabcd"),
    ("78160503", "movweq r1, #0x5678"),
    ("8102a0e1", "lsl r0, r1, #5"),
    ("2100a0e1", "lsr r0, r1, #32"),
    ("4102a0e1", "asr r0, r1, #4"),
    ("e103a0e1", "ror r0, r1, #7"),
    ("6100a0e1", "rrx r0, r1"),
    ("1102b0e1", "lsls r0, r1, r2"),
    ("3102b0e1", "lsrs r0, r1, r2"),
    ("5102b0e1", "asrs r0, r1, r2"),
    ("7102b0e1", "rors r0, r1, r2"),
    ("6100b0e1", "rrxs r0, r1"),
    ("910200e0", "mul r0, r1, r2"),
    ("910210e0", "muls r0, r1, r2"),
    ("913220e0", "mla r0, r1, r2, r3"),
    ("913230e0", "mlas r0, r1, r2, r3"),
    ("913260e0", "mls r0, r1, r2, r3"),
    ("920381e0", "umull r0, r1, r2, r3"),
    ("920391e0", "umulls r0, r1, r2, r3"),
    ("9203a1e0", "umlal r0, r1, r2, r3"),
    ("9203b1e0", "umlals r0, r1, r2, r3"),
    ("9203c1e0", "smull r0, r1, r2, r3"),
    ("9203d1e0", "smulls r0, r1, r2, r3"),
    ("9203e1e0", "smlal r0, r1, r2, r3"),
    ("9203f1e0", "smlals r0, r1, r2, r3"),
    ("11f210e7", "sdiv r0, r1, r2"),
    ("11f230e7", "udiv r0, r1, r2"),
    ("11f21007", "sdiveq r0, r1, r2"),
    ("110f6fe1", "clz r0, r1"),
    ("310fffe6", "rbit r0, r1"),
    ("310fbfe6", "rev r0, r1"),
    ("b10fbfe6", "rev16 r0, r1"),
    ("7100efe6", "uxtb r0, r1"),
    ("7104efe6", "uxtb r0, r1, ror #8"),
    ("7108ffe6", "uxth r0, r1, ror #16"),
    ("7100afe6", "sxtb r0, r1"),
    ("710cbfe6", "sxth r0, r1, ror #24"),
    ("5102e7e7", "ubfx r0, r1, #4, #8"),
    ("5102a7e7", "sbfx r0, r1, #4, #8"),
    ("1102cbe7", "bfi r0, r1, #4, #8"),
    ("1f02cbe7", "bfc r0, #4, #8"),
    ("000091e5", "ldr r0, [r1]"),
    ("0c0091e5", "ldr r0, [r1, #12]"),
    ("0c0011e5", "ldr r0, [r1, #-12]"),
    ("0400b1e5", "ldr r0, [r1, #4]!"),
    ("040011e4", "ldr r0, [r1], #-4"),
    ("020091e7", "ldr r0, [r1, r2]"),
    ("020011e7", "ldr r0, [r1, -r2]"),
    ("020191e7", "ldr r0, [r1, r2, lsl #2]"),
    ("0201b1e7", "ldr r0, [r1, r2, lsl #2]!"),
    ("c20011e6", "ldr r0, [r1], -r2, asr #1"),
    ("080081e5", "str r0, [r1, #8]"),
    ("04002de5", "str r0, [sp, #-4]!"),
    ("040081e4", "str r0, [r1], #4"),
    ("020181e7", "str r0, [r1, r2, lsl #2]"),
    ("0100d1e5", "ldrb r0, [r1, #1]"),
    ("010061e5", "strb r0, [r1, #-1]!"),
    ("0200d1e7", "ldrb r0, [r1, r2]"),
    ("b600d1e1", "ldrh r0, [r1, #6]"),
    ("b20061e1", "strh r0, [r1, #-2]!"),
    ("b200d1e0", "ldrh r0, [r1], #2"),
    ("b20091e1", "ldrh r0, [r1, r2]"),
    ("b20001e1", "strh r0, [r1, -r2]"),
    ("d300d1e1", "ldrsb r0, [r1, #3]"),
    ("d20091e1", "ldrsb r0, [r1, r2]"),
    ("f40051e1", "ldrsh r0, [r1, #-4]"),
    ("f20091e1", "ldrsh r0, [r1, r2]"),
    ("d800c2e1", "ldrd r0, r1, [r2, #8]"),
    ("f8206de1", "strd r2, r3, [sp, #-8]!"),
    ("d40082e1", "ldrd r0, [r2, r4]"),
    ("0e0090e8", "ldm r0, {r1-r3}"),
    ("0e00b0e8", "ldmia r0!, {r1-r3}"),
    ("060090e9", "ldmib r0, {r1, r2}"),
    ("060030e8", "ldmda r0!, {r1, r2}"),
    ("060010e9", "ldmdb r0, {r1, r2}"),
    ("0e0080e8", "stm r0, {r1-r3}"),
    ("0e00a0e8", "stmia r0!, {r1-r3}"),
    ("060080e9", "stmib r0, {r1, r2}"),
    ("060020e8", "stmda r0!, {r1, r2}"),
    ("f0402de9", "stmdb sp!, {r4-r7, lr}"),
    ("30402de9", "stmfd sp!, {r4, r5, lr}"),
    ("3080bde8", "ldmfd sp!, {r4, r5, pc}"),
    ("f0402de9", "push {r4-r7, lr}"),
    ("f080bde8", "pop {r4-r7, pc}"),
    ("04002de5", "push {r0}"),
    ("04009de4", "pop {r0}"),
    ("020000ea", "b .+16"),
    ("fcffffeb", "bl .-8"),
    ("0100000a", "beq .+12"),
    ("fdffff1a", "bne .-4"),
    ("1eff2fe1", "bx lr"),
    ("10ff2f01", "bxeq r0"),
    ("33ff2fe1", "blx r3"),
    ("020000fa", "blx .+16"),
    ("000000ef", "svc #0"),
    ("230100ef", "svc #0x123"),
    ("0100000f", "svceq #1"),
    ("5ff07ff5", "dmb sy"),
    ("5bf07ff5", "dmb ish"),
    ("4af07ff5", "dsb ishst"),
    ("6ff07ff5", "isb"),
    ("6ff07ff5", "isb sy"),
    ("810a30ee", "vadd.f32 s0, s1, s2"),
    ("020b31ee", "vadd.f64 d0, d1, d2"),
    ("621a72ee", "vsub.f32 s3, s4, s5"),
    ("453b34ee", "vsub.f64 d3, d4, d5"),
    ("810a20ee", "vmul.f32 s0, s1, s2"),
    ("020b21ee", "vmul.f64 d0, d1, d2"),
    ("810a80ee", "vdiv.f32 s0, s1, s2"),
    ("020b81ee", "vdiv.f64 d0, d1, d2"),
    ("810a300e", "vaddeq.f32 s0, s1, s2"),
    ("600ab0ee", "vmov s0, s1"),
    ("110121f2", "vmov d0, d1"),
    ("103a01ee", "vmov s2, r3"),
    ("103a11ee", "vmov r3, s2"),
    ("600ab4ee", "vcmp.f32 s0, s1"),
    ("410bb4ee", "vcmp.f64 d0, d1"),
    ("400ab5ee", "vcmp.f32 s0, #0.0"),
    ("400bb5ee", "vcmp.f64 d0, #0.0"),
    ("10faf1ee", "vmrs apsr_nzcv, fpscr"),
    ("100af1ee", "vmrs r0, fpscr"),
    ("e00ab7ee", "vcvt.f64.f32 d0, s1"),
    ("c10bb7ee", "vcvt.f32.f64 s0, d1"),
    ("e00abdee", "vcvt.s32.f32 s0, s1"),
    ("e00abcee", "vcvt.u32.f32 s0, s1"),
    ("c10bbdee", "vcvt.s32.f64 s0, d1"),
    ("c10bbcee", "vcvt.u32.f64 s0, d1"),
    ("e00ab8ee", "vcvt.f32.s32 s0, s1"),
    ("600ab8ee", "vcvt.f32.u32 s0, s1"),
    ("e00bb8ee", "vcvt.f64.s32 d0, s1"),
    ("600bb8ee", "vcvt.f64.u32 d0, s1"),
    ("020a90ed", "vldr s0, [r0, #8]"),
    ("041b00ed", "vstr d1, [r0, #-16]"),
    ("040a2ded", "vpush {s0-s3}"),
    ("060bbdec", "vpop {d0-d2}"),
    ("020801f2", "vadd.i8 d0, d1, d2"),
    ("440812f2", "vadd.i16 q0, q1, q2"),
    ("440822f2", "vadd.i32 q0, q1, q2"),
    ("440802f3", "vsub.i8 q0, q1, q2"),
    ("020811f3", "vsub.i16 d0, d1, d2"),
    ("020821f3", "vsub.i32 d0, d1, d2"),
];

const THUMB_CASES: &[(&str, &str)] = &[
    ("00bf", "nop"),
    ("7047", "bx lr"),
    ("9847", "blx r3"),
    ("00df", "svc #0"),
    ("0846", "mov r0, r1"),
    ("8846", "mov r8, r1"),
    ("2a20", "movs r0, #42"),
    ("0800", "movs r0, r1"),
    ("8818", "adds r0, r1, r2"),
    ("881a", "subs r0, r1, r2"),
    ("c81c", "adds r0, r1, #3"),
    ("c81e", "subs r0, r1, #3"),
    ("6430", "adds r0, #100"),
    ("6438", "subs r0, #100"),
    ("4044", "add r0, r8"),
    ("04b0", "add sp, #16"),
    ("84b0", "sub sp, #16"),
    ("02a8", "add r0, sp, #8"),
    ("0840", "ands r0, r1"),
    ("4840", "eors r0, r1"),
    ("0843", "orrs r0, r1"),
    ("8843", "bics r0, r1"),
    ("4841", "adcs r0, r1"),
    ("8841", "sbcs r0, r1"),
    ("c843", "mvns r0, r1"),
    ("4842", "negs r0, r1"),
    ("4843", "muls r0, r1, r0"),
    ("0a28", "cmp r0, #10"),
    ("8842", "cmp r0, r1"),
    ("8845", "cmp r8, r1"),
    ("c842", "cmn r0, r1"),
    ("0842", "tst r0, r1"),
    ("c800", "lsls r0, r1, #3"),
    ("0809", "lsrs r0, r1, #4"),
    ("4811", "asrs r0, r1, #5"),
    ("8840", "lsls r0, r1"),
    ("c840", "lsrs r0, r1"),
    ("0841", "asrs r0, r1"),
    ("c841", "rors r0, r1"),
    ("8868", "ldr r0, [r1, #8]"),
    ("8860", "str r0, [r1, #8]"),
    ("0398", "ldr r0, [sp, #12]"),
    ("0390", "str r0, [sp, #12]"),
    ("c878", "ldrb r0, [r1, #3]"),
    ("c870", "strb r0, [r1, #3]"),
    ("c888", "ldrh r0, [r1, #6]"),
    ("c880", "strh r0, [r1, #6]"),
    ("8858", "ldr r0, [r1, r2]"),
    ("8850", "str r0, [r1, r2]"),
    ("885c", "ldrb r0, [r1, r2]"),
    ("8854", "strb r0, [r1, r2]"),
    ("885a", "ldrh r0, [r1, r2]"),
    ("8852", "strh r0, [r1, r2]"),
    ("8856", "ldrsb r0, [r1, r2]"),
    ("885e", "ldrsh r0, [r1, r2]"),
    ("f0b5", "push {r4-r7, lr}"),
    ("f0bd", "pop {r4-r7, pc}"),
    ("0ec8", "ldmia r0!, {r1-r3}"),
    ("0ec0", "stmia r0!, {r1-r3}"),
    ("02e0", "b .+8"),
    ("01d0", "beq .+6"),
    ("fcd1", "bne .-4"),
    ("10b1", "cbz r0, .+8"),
    ("21b9", "cbnz r1, .+12"),
    ("08ba", "rev r0, r1"),
    ("48ba", "rev16 r0, r1"),
    ("c8b2", "uxtb r0, r1"),
    ("88b2", "uxth r0, r1"),
    ("48b2", "sxtb r0, r1"),
    ("08b2", "sxth r0, r1"),
    ("aff30080", "nop.w"),
    ("41f23420", "movw r0, #0x1234"),
    ("caf6cd30", "movt r0, #0xabcd"),
    ("4ff48078", "mov.w r8, #0x100"),
    ("4fea0100", "mov.w r0, r1"),
    ("01f58070", "add.w r0, r1, #0x100"),
    ("a9f50078", "sub.w r8, r9, #0x200"),
    ("01eb8200", "add.w r0, r1, r2, lsl #2"),
    ("a1ebd200", "sub.w r0, r1, r2, lsr #3"),
    ("01f0ff10", "and.w r0, r1, #0xff00ff"),
    ("41ea6200", "orr.w r0, r1, r2, asr #1"),
    ("81ea0200", "eor.w r0, r1, r2"),
    ("21f0f000", "bic.w r0, r1, #0xf0"),
    ("6fea4100", "mvn.w r0, r1, lsl #1"),
    ("b8f5807f", "cmp r8, #0x100"),
    ("01fb02f0", "mul r0, r1, r2"),
    ("01fb0230", "mla r0, r1, r2, r3"),
    ("01fb1230", "mls r0, r1, r2, r3"),
    ("91fbf2f0", "sdiv r0, r1, r2"),
    ("b1fbf2f0", "udiv r0, r1, r2"),
    ("b1fa81f0", "clz r0, r1"),
    ("91faa1f0", "rbit r0, r1"),
    ("99fa89f8", "rev.w r8, r9"),
    ("5ffa89f8", "uxtb.w r8, r9"),
    ("4ffa89f8", "sxtb.w r8, r9"),
    ("d1f86400", "ldr.w r0, [r1, #100]"),
    ("41f8100c", "str.w r0, [r1, #-16]"),
    ("51f8040f", "ldr.w r0, [r1, #4]!"),
    ("41f80409", "str.w r0, [r1], #-4"),
    ("51f82200", "ldr.w r0, [r1, r2, lsl #2]"),
    ("99f80580", "ldrb.w r8, [r9, #5]"),
    ("a9f80680", "strh.w r8, [r9, #6]"),
    ("91f90100", "ldrsb.w r0, [r1, #1]"),
    ("b1f90200", "ldrsh.w r0, [r1, #2]"),
    ("2de9f04f", "push.w {r4-r11, lr}"),
    ("bde8f08f", "pop.w {r4-r11, pc}"),
    ("00f006b8", "b.w .+16"),
    ("00f006f8", "bl .+16"),
    ("bff35f8f", "dmb sy"),
    ("bff34b8f", "dsb ish"),
    ("bff36f8f", "isb"),
    ("08bf", "it eq"),
    ("14bf", "ite ne"),
    ("bcbf", "itt lt"),
    ("aebf", "itee ge"),
];

fn to_hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[test]
fn full_a32_and_thumb_match_architecture_encodings() {
    let mut failures = Vec::new();
    for &(expected_hex, insn) in A32_CASES {
        let (mnem, ops) = insn.split_once(' ').unwrap_or((insn, ""));
        match encode(mnem, ops) {
            Ok(bytes) => {
                let got = to_hex(&bytes);
                if got != expected_hex {
                    failures.push(format!("A32 {insn}: got {got}, expected {expected_hex}"));
                }
            }
            Err(e) => failures.push(format!("A32 {insn}: err {e:?}")),
        }
    }
    for &(expected_hex, insn) in THUMB_CASES {
        let (mnem, ops) = insn.split_once(' ').unwrap_or((insn, ""));
        match encode_thumb_with_relocs(mnem, ops) {
            Ok(enc) => {
                let got = to_hex(&enc.bytes);
                if got != expected_hex {
                    failures.push(format!("THUMB {insn}: got {got}, expected {expected_hex}"));
                }
            }
            Err(e) => failures.push(format!("THUMB {insn}: err {e:?}")),
        }
    }
    assert_eq!(failures, Vec::<String>::new());
}

#[test]
fn assemble_real_arm_linux_program() {
    // Program:
    //  1. Compute 42 using mov, mul, add, sub, push/pop, cmp, conditional addeq
    //  2. Linux write(1, msg, 24) -> syscall 4 (r7=4, svc #0)
    //  3. Linux exit(42) -> syscall 1 (r7=1, svc #0)
    let program: &[(&str, &str)] = &[
        ("mov", "r4, #7"),       // 0x00: r4 = 7
        ("mov", "r5, #6"),       // 0x04: r5 = 6
        ("mul", "r6, r4, r5"),   // 0x08: r6 = 42
        ("push", "{r6, r7}"),    // 0x0c: save
        ("mov", "r6, #0"),       // 0x10: clobber
        ("pop", "{r6, r7}"),     // 0x14: restore r6 = 42
        ("cmp", "r6, #42"),      // 0x18: eq
        ("addeq", "r6, r6, #0"), // 0x1c: r6 = 42
        // write(1, msg, 24): pc at 0x24 is 0x24 + 8 = 0x2c; msg is at 0x40 => pc + 20
        ("mov", "r0, #1"),      // 0x20
        ("add", "r1, pc, #20"), // 0x24: r1 = 0x2c + 20 = 0x40
        ("mov", "r2, #24"),     // 0x28
        ("mov", "r7, #4"),      // 0x2c
        ("svc", "#0"),          // 0x30
        // exit(r6) == exit(42)
        ("mov", "r0, r6"), // 0x34
        ("mov", "r7, #1"), // 0x38
        ("svc", "#0"),     // 0x3c
    ];
    let mut code = Vec::new();
    for &(mnem, ops) in program {
        code.extend_from_slice(&encode(mnem, ops).unwrap());
    }
    assert_eq!(code.len(), 0x40);
    code.extend_from_slice(b"Hello from Stratum ARM!\n");
    assert_eq!(code.len(), 0x40 + 24);
    if let Ok(path) = std::env::var("STRATUM_EMIT_ARM_BIN") {
        std::fs::write(path, &code).unwrap();
    }
}

#[test]
fn public_api_errors_operands_and_relocs() {
    use core::error::Error as _;

    assert_eq!(encode("nop", "").unwrap(), vec![0x00, 0x00, 0xa0, 0xe1]);
    assert_eq!(encode("b", "8").unwrap(), vec![0x00, 0x00, 0x00, 0xea]);

    let sym_err = encode("add", "r0, r1, #sym").unwrap_err();
    assert_eq!(sym_err.kind(), ErrorKind::UnsupportedForm);
    assert_eq!(sym_err.kind().message(), "unsupported instruction form");
    assert_eq!(format!("{}", sym_err.kind()), sym_err.kind().message());
    assert_eq!(format!("{sym_err}"), sym_err.kind().message());
    assert!(sym_err.source().is_some());

    assert_eq!(
        encode("b", "foo+bar").unwrap_err().kind(),
        ErrorKind::UnsupportedForm
    );
    assert_eq!(
        encode("b", "1-.").unwrap_err().kind(),
        ErrorKind::UnsupportedForm
    );
    assert_eq!(
        encode("add", "\"unterminated").unwrap_err().kind(),
        ErrorKind::Lex
    );
    assert_eq!(
        encode("add", "r0, r1, #").unwrap_err().kind(),
        ErrorKind::Expr
    );

    let parsed = parse_operands("sp, {r0}").unwrap();
    assert_eq!(parsed.len(), 2);
    let sp = match parsed.first() {
        Some(Operand::Register(reg)) => Some(*reg),
        _ => None,
    }
    .unwrap();
    assert_eq!(sp.name(), "sp");
    assert!(sp.is_stack_pointer());
    let list = match parsed.get(1) {
        Some(Operand::List(list)) => Some(*list),
        _ => None,
    }
    .unwrap();
    assert!(!list.is_empty());

    let reloc_enc = encode_with_relocs("b", "target").unwrap();
    let reloc = reloc_enc.relocations.first().unwrap();
    assert_eq!(reloc.kind, RelocKind::Jump24);
    assert_eq!(reloc.kind.elf_type(), 29);
}

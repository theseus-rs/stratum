//! Integration tests (`full_isa`) for `stratum_gas_aarch64`.

use core::error::Error as _;
use stratum_gas_aarch64::{
    ErrorKind, Operand, RelocKind, encode, encode_with_relocs, parse_operands,
};

const CASES: &[(&str, &str)] = &[
    ("2000028b", "add x0, x1, x2"),
    ("200c028b", "add x0, x1, x2, lsl #3"),
    ("2010420b", "add w0, w1, w2, lsr #4"),
    ("2014828b", "add x0, x1, x2, asr #5"),
    ("208c0491", "add x0, x1, #0x123"),
    ("208c4491", "add x0, x1, #0x123, lsl #12"),
    ("ff430091", "add sp, sp, #16"),
    ("e063218b", "add x0, sp, x1"),
    ("2048228b", "add x0, x1, w2, uxtw #2"),
    ("20c0228b", "add x0, x1, w2, sxtw"),
    ("2004228b", "add x0, x1, w2, uxtb #1"),
    ("20ac228b", "add x0, x1, w2, sxth #3"),
    ("2070228b", "add x0, x1, x2, uxtx #4"),
    ("20e0228b", "add x0, x1, x2, sxtx"),
    ("ff6f218b", "add sp, sp, x1, lsl #3"),
    ("200002ab", "adds x0, x1, x2"),
    ("20a80031", "adds w0, w1, #42"),
    ("200002cb", "sub x0, x1, x2"),
    ("ff8300d1", "sub sp, sp, #32"),
    ("200402eb", "subs x0, x1, x2, lsl #1"),
    ("2000029a", "adc x0, x1, x2"),
    ("2000023a", "adcs w0, w1, w2"),
    ("200002da", "sbc x0, x1, x2"),
    ("2000027a", "sbcs w0, w1, w2"),
    ("1f0001eb", "cmp x0, x1"),
    ("1f280071", "cmp w0, #10"),
    ("ff0300f1", "cmp sp, #0"),
    ("1fc421eb", "cmp x0, w1, sxtw #1"),
    ("1f0881ab", "cmn x0, x1, asr #2"),
    ("1f140031", "cmn w0, #5"),
    ("2000028a", "and x0, x1, x2"),
    ("201cc28a", "and x0, x1, x2, ror #7"),
    ("201c4092", "and x0, x1, #0xff"),
    ("20cc0012", "and w0, w1, #0x0f0f0f0f"),
    ("3fec7c92", "and sp, x1, #0xfffffffffffffff0"),
    ("200002ea", "ands x0, x1, x2"),
    ("200440f2", "ands x0, x1, #0x3"),
    ("200002aa", "orr x0, x1, x2"),
    ("20f000b2", "orr x0, x1, #0x5555555555555555"),
    ("20000132", "orr w0, w1, #0x80000000"),
    ("200022aa", "orn x0, x1, x2"),
    ("2008222a", "orn w0, w1, w2, lsl #2"),
    ("200002ca", "eor x0, x1, x2"),
    ("20cc04d2", "eor x0, x1, #0xf0f0f0f0f0f0f0f0"),
    ("200022ca", "eon x0, x1, x2"),
    ("2000228a", "bic x0, x1, x2"),
    ("200c62ea", "bics x0, x1, x2, lsr #3"),
    ("1f0001ea", "tst x0, x1"),
    ("1f1c40f2", "tst x0, #0xff"),
    ("1f001c72", "tst w0, #0x10"),
    ("e00301aa", "mov x0, x1"),
    ("1f000091", "mov sp, x0"),
    ("e0030091", "mov x0, sp"),
    ("000080d2", "mov x0, #0"),
    ("804682d2", "mov x0, #0x1234"),
    ("00008092", "mov x0, #-1"),
    ("e09f00b2", "mov x0, #0x00ff00ff00ff00ff"),
    ("e09f0032", "mov w0, #0x00ff00ff"),
    ("ff1f40b2", "mov sp, #0xff"),
    ("e00321aa", "mvn x0, x1"),
    ("e013212a", "mvn w0, w1, lsl #4"),
    ("e00301cb", "neg x0, x1"),
    ("e00b814b", "neg w0, w1, asr #2"),
    ("e00301eb", "negs x0, x1"),
    ("8046a2d2", "movz x0, #0x1234, lsl #16"),
    ("a079d592", "movn x0, #0xabcd, lsl #32"),
    ("00cfeaf2", "movk x0, #0x5678, lsl #48"),
    ("80000010", "adr x0, .+16"),
    ("00000090", "adrp x0, .+4096"),
    ("20e87bd3", "lsl x0, x1, #5"),
    ("20701d53", "lsl w0, w1, #3"),
    ("2020c29a", "lsl x0, x1, x2"),
    ("2020c21a", "lsl w0, w1, w2"),
    ("20fc45d3", "lsr x0, x1, #5"),
    ("207c0353", "lsr w0, w1, #3"),
    ("2024c29a", "lsr x0, x1, x2"),
    ("2024c21a", "lsr w0, w1, w2"),
    ("20fc4593", "asr x0, x1, #5"),
    ("207c0313", "asr w0, w1, #3"),
    ("2028c29a", "asr x0, x1, x2"),
    ("2028c21a", "asr w0, w1, w2"),
    ("2014c193", "ror x0, x1, #5"),
    ("200c8113", "ror w0, w1, #3"),
    ("202cc29a", "ror x0, x1, x2"),
    ("202cc21a", "ror w0, w1, w2"),
    ("201cc293", "extr x0, x1, x2, #7"),
    ("200c8213", "extr w0, w1, w2, #3"),
    ("202842d3", "ubfm x0, x1, #2, #10"),
    ("20200113", "sbfm w0, w1, #1, #8"),
    ("203044b3", "bfm x0, x1, #4, #12"),
    ("202c44d3", "ubfx x0, x1, #4, #8"),
    ("201c0253", "ubfx w0, w1, #2, #6"),
    ("202c4493", "sbfx x0, x1, #4, #8"),
    ("201c0213", "sbfx w0, w1, #2, #6"),
    ("201c0053", "uxtb w0, w1"),
    ("203c0053", "uxth w0, w1"),
    ("201c0013", "sxtb w0, w1"),
    ("201c4093", "sxtb x0, w1"),
    ("203c0013", "sxth w0, w1"),
    ("203c4093", "sxth x0, w1"),
    ("207c4093", "sxtw x0, w1"),
    ("207c029b", "mul x0, x1, x2"),
    ("207c021b", "mul w0, w1, w2"),
    ("200c029b", "madd x0, x1, x2, x3"),
    ("208c021b", "msub w0, w1, w2, w3"),
    ("207ca29b", "umull x0, w1, w2"),
    ("207c229b", "smull x0, w1, w2"),
    ("2008c29a", "udiv x0, x1, x2"),
    ("2008c21a", "udiv w0, w1, w2"),
    ("200cc29a", "sdiv x0, x1, x2"),
    ("200cc21a", "sdiv w0, w1, w2"),
    ("2010c0da", "clz x0, x1"),
    ("2010c05a", "clz w0, w1"),
    ("2000c0da", "rbit x0, x1"),
    ("2000c05a", "rbit w0, w1"),
    ("200cc0da", "rev x0, x1"),
    ("2008c05a", "rev w0, w1"),
    ("2004c0da", "rev16 x0, x1"),
    ("2004c05a", "rev16 w0, w1"),
    ("2008c0da", "rev32 x0, x1"),
    ("2000829a", "csel x0, x1, x2, eq"),
    ("2010821a", "csel w0, w1, w2, ne"),
    ("20b4829a", "csinc x0, x1, x2, lt"),
    ("20a082da", "csinv x0, x1, x2, ge"),
    ("208482da", "csneg x0, x1, x2, hi"),
    ("e0179f9a", "cset x0, eq"),
    ("e0379f1a", "cset w0, hs"),
    ("e0239fda", "csetm x0, lo"),
    ("20d4819a", "cinc x0, x1, gt"),
    ("20c081da", "cinv x0, x1, le"),
    ("205481da", "cneg x0, x1, mi"),
    ("200040f9", "ldr x0, [x1]"),
    ("200840f9", "ldr x0, [x1, #16]"),
    ("200840b9", "ldr w0, [x1, #8]"),
    ("20805ff8", "ldr x0, [x1, #-8]"),
    ("204040f8", "ldr x0, [x1, #4]"),
    ("200c41f8", "ldr x0, [x1, #16]!"),
    ("200441f8", "ldr x0, [x1], #16"),
    ("206862f8", "ldr x0, [x1, x2]"),
    ("207862f8", "ldr x0, [x1, x2, lsl #3]"),
    ("20d862f8", "ldr x0, [x1, w2, sxtw #3]"),
    ("204862f8", "ldr x0, [x1, w2, uxtw]"),
    ("e00700f9", "str x0, [sp, #8]"),
    ("20cc1fb8", "str w0, [x1, #-4]!"),
    ("20841ff8", "str x0, [x1], #-8"),
    ("207822f8", "str x0, [x1, x2, lsl #3]"),
    ("200c4039", "ldrb w0, [x1, #3]"),
    ("201c0038", "strb w0, [x1, #1]!"),
    ("20686238", "ldrb w0, [x1, x2]"),
    ("20786238", "ldrb w0, [x1, x2, lsl #0]"),
    ("20084079", "ldrh w0, [x1, #4]"),
    ("20240078", "strh w0, [x1], #2"),
    ("20786278", "ldrh w0, [x1, x2, lsl #1]"),
    ("20048039", "ldrsb x0, [x1, #1]"),
    ("2004c039", "ldrsb w0, [x1, #1]"),
    ("20048079", "ldrsh x0, [x1, #2]"),
    ("2004c079", "ldrsh w0, [x1, #2]"),
    ("200480b9", "ldrsw x0, [x1, #4]"),
    ("20005ff8", "ldur x0, [x1, #-16]"),
    ("20c01fb8", "stur w0, [x1, #-4]"),
    ("80000058", "ldr x0, .+16"),
    ("40000018", "ldr w0, .+8"),
    ("60000098", "ldrsw x0, .+12"),
    ("fd7bffa9", "ldp x29, x30, [sp, #-16]!"),
    ("fd7bbfa9", "stp x29, x30, [sp, #-16]!"),
    ("4004c128", "ldp w0, w1, [x2], #8"),
    ("e007016d", "stp d0, d1, [sp, #16]"),
    ("000441ad", "ldp q0, q1, [x0, #32]"),
    ("200440bd", "ldr s0, [x1, #4]"),
    ("200400fd", "str d0, [x1, #8]"),
    ("2004c03d", "ldr q0, [x1, #16]"),
    ("2004003d", "str b0, [x1, #1]"),
    ("2004407d", "ldr h0, [x1, #2]"),
    ("207c5fc8", "ldxr x0, [x1]"),
    ("207c5f88", "ldxr w0, [x1]"),
    ("207c02c8", "stxr w2, x0, [x1]"),
    ("207c0288", "stxr w2, w0, [x1]"),
    ("20fc5fc8", "ldaxr x0, [x1]"),
    ("20fc02c8", "stlxr w2, x0, [x1]"),
    ("20fcdfc8", "ldar x0, [x1]"),
    ("20fc9fc8", "stlr x0, [x1]"),
    ("207c5f08", "ldxrb w0, [x1]"),
    ("207c0208", "stxrb w2, w0, [x1]"),
    ("20fcdf08", "ldarb w0, [x1]"),
    ("20fc9f08", "stlrb w0, [x1]"),
    ("207c5f48", "ldxrh w0, [x1]"),
    ("207c0248", "stxrh w2, w0, [x1]"),
    ("20fcdf48", "ldarh w0, [x1]"),
    ("20fc9f48", "stlrh w0, [x1]"),
    ("417ca0c8", "cas x0, x1, [x2]"),
    ("417ce088", "casa w0, w1, [x2]"),
    ("41fca0c8", "casl x0, x1, [x2]"),
    ("41fce0c8", "casal x0, x1, [x2]"),
    ("417ca008", "casb w0, w1, [x2]"),
    ("417ca048", "cash w0, w1, [x2]"),
    ("410020f8", "ldadd x0, x1, [x2]"),
    ("4100a0b8", "ldadda w0, w1, [x2]"),
    ("410060f8", "ldaddl x0, x1, [x2]"),
    ("4100e0f8", "ldaddal x0, x1, [x2]"),
    ("41002038", "ldaddb w0, w1, [x2]"),
    ("41002078", "ldaddh w0, w1, [x2]"),
    ("418020f8", "swp x0, x1, [x2]"),
    ("4180a0b8", "swpa w0, w1, [x2]"),
    ("418060f8", "swpl x0, x1, [x2]"),
    ("4180e0f8", "swpal x0, x1, [x2]"),
    ("41802038", "swpb w0, w1, [x2]"),
    ("41802078", "swph w0, w1, [x2]"),
    ("04000014", "b .+16"),
    ("feffff97", "bl .-8"),
    ("60000054", "b.eq .+12"),
    ("e1ffff54", "b.ne .-4"),
    ("42000054", "b.hs .+8"),
    ("43000054", "b.lo .+8"),
    ("2b000054", "b.lt .+4"),
    ("2a000054", "b.ge .+4"),
    ("800000b4", "cbz x0, .+16"),
    ("c0ffff34", "cbz w0, .-8"),
    ("610000b5", "cbnz x1, .+12"),
    ("400018b6", "tbz x0, #35, .+8"),
    ("e1ff3f37", "tbnz w1, #7, .-4"),
    ("00001fd6", "br x0"),
    ("20003fd6", "blr x1"),
    ("c0035fd6", "ret"),
    ("a0005fd6", "ret x5"),
    ("010000d4", "svc #0"),
    ("220000d4", "hvc #1"),
    ("430000d4", "smc #2"),
    ("600020d4", "brk #3"),
    ("1f2003d5", "nop"),
    ("3f2003d5", "yield"),
    ("5f2003d5", "wfe"),
    ("7f2003d5", "wfi"),
    ("9f2003d5", "sev"),
    ("bf3f03d5", "dmb sy"),
    ("bf3b03d5", "dmb ish"),
    ("bf3a03d5", "dmb ishst"),
    ("9f3b03d5", "dsb ish"),
    ("9f3503d5", "dsb nshld"),
    ("df3f03d5", "isb"),
    ("df3f03d5", "isb sy"),
    ("40d03bd5", "mrs x0, tpidr_el0"),
    ("01423bd5", "mrs x1, nzcv"),
    ("42e03bd5", "mrs x2, cntvct_el0"),
    ("43d03bd5", "mrs x3, s3_3_c13_c0_2"),
    ("40d01bd5", "msr tpidr_el0, x0"),
    ("01421bd5", "msr nzcv, x1"),
    ("02441bd5", "msr fpcr, x2"),
    ("2028221e", "fadd s0, s1, s2"),
    ("2028621e", "fadd d0, d1, d2"),
    ("2038221e", "fsub s0, s1, s2"),
    ("2038621e", "fsub d0, d1, d2"),
    ("2008221e", "fmul s0, s1, s2"),
    ("2008621e", "fmul d0, d1, d2"),
    ("2018221e", "fdiv s0, s1, s2"),
    ("2018621e", "fdiv d0, d1, d2"),
    ("200c021f", "fmadd s0, s1, s2, s3"),
    ("200c421f", "fmadd d0, d1, d2, d3"),
    ("208c021f", "fmsub s0, s1, s2, s3"),
    ("208c421f", "fmsub d0, d1, d2, d3"),
    ("0020211e", "fcmp s0, s1"),
    ("0020611e", "fcmp d0, d1"),
    ("0820201e", "fcmp s0, #0.0"),
    ("0820601e", "fcmp d0, #0.0"),
    ("2040201e", "fmov s0, s1"),
    ("2040601e", "fmov d0, d1"),
    ("2000271e", "fmov s0, w1"),
    ("2000261e", "fmov w0, s1"),
    ("2000679e", "fmov d0, x1"),
    ("2000669e", "fmov x0, d1"),
    ("20c0221e", "fcvt d0, s1"),
    ("2040621e", "fcvt s0, d1"),
    ("2000381e", "fcvtzs w0, s1"),
    ("2000789e", "fcvtzs x0, d1"),
    ("2000799e", "fcvtzu x0, d1"),
    ("2000629e", "scvtf d0, x1"),
    ("2000231e", "ucvtf s0, w1"),
    ("20d4224e", "fadd v0.4s, v1.4s, v2.4s"),
    ("20d4e24e", "fsub v0.2d, v1.2d, v2.2d"),
    ("20dc222e", "fmul v0.2s, v1.2s, v2.2s"),
    ("20fc226e", "fdiv v0.4s, v1.4s, v2.4s"),
    ("2084224e", "add v0.16b, v1.16b, v2.16b"),
    ("2084a24e", "add v0.4s, v1.4s, v2.4s"),
    ("2084e26e", "sub v0.2d, v1.2d, v2.2d"),
    ("2084626e", "sub v0.8h, v1.8h, v2.8h"),
    ("201c224e", "and v0.16b, v1.16b, v2.16b"),
    ("201ca20e", "orr v0.8b, v1.8b, v2.8b"),
    ("201c226e", "eor v0.16b, v1.16b, v2.16b"),
    ("0070404c", "ld1 {v0.16b}, [x0]"),
    ("00a8df4c", "ld1 {v0.4s, v1.4s}, [x0], #32"),
    ("007c814c", "st1 {v0.2d}, [x0], x1"),
    ("0020000c", "st1 {v0.8b, v1.8b, v2.8b, v3.8b}, [x0]"),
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
fn full_a64_isa_matches_architecture_encodings() {
    let mut failures = Vec::new();
    for &(expected_hex, insn) in CASES {
        let (mnem, ops) = insn.split_once(' ').unwrap_or((insn, ""));
        match encode(mnem, ops) {
            Ok(bytes) => {
                let got = to_hex(&bytes);
                if got != expected_hex {
                    failures.push(format!("{insn}: got {got}, expected {expected_hex}"));
                }
            }
            Err(e) => failures.push(format!("{insn}: err {e:?}")),
        }
    }
    assert_eq!(failures, Vec::<String>::new());
}

#[test]
fn assemble_real_aarch64_linux_program() {
    // Program:
    //  1. Compute 42 using mul, udiv, add, sub, stp/ldp, csel, fmov/scvtf/fadd/fcvtzs
    //  2. Linux write(1, msg, 28) -> syscall 64
    //  3. Linux exit(42) -> syscall 93
    // Layout: 23 instructions (92 bytes) followed immediately by the 28-byte ASCII message.
    let program: &[(&str, &str)] = &[
        ("mov", "x10, #7"),               // 0x00: x10 = 7
        ("mov", "x11, #6"),               // 0x04: x11 = 6
        ("mul", "x12, x10, x11"),         // 0x08: x12 = 42
        ("mov", "x13, #80"),              // 0x0c: x13 = 80
        ("mov", "x14, #4"),               // 0x10: x14 = 4
        ("udiv", "x15, x13, x14"),        // 0x14: x15 = 20
        ("add", "x12, x12, x15"),         // 0x18: x12 = 62
        ("sub", "x12, x12, #20"),         // 0x1c: x12 = 42
        ("stp", "x12, x15, [sp, #-16]!"), // 0x20: push (42, 20)
        ("ldp", "x19, x20, [sp], #16"),   // 0x24: pop  x19=42, x20=20
        ("cmp", "x19, #42"),              // 0x28: eq
        ("csel", "x19, x19, x20, eq"),    // 0x2c: x19 = 42
        ("scvtf", "d0, x19"),             // 0x30: d0 = 42.0
        ("mov", "x21, #0"),               // 0x34: x21 = 0
        ("scvtf", "d1, x21"),             // 0x38: d1 = 0.0
        ("fadd", "d0, d0, d1"),           // 0x3c: d0 = 42.0
        ("fcvtzs", "x19, d0"),            // 0x40: x19 = 42
        // write(1, msg, 28)
        ("mov", "x0, #1"),  // 0x44
        ("adr", "x1, #28"), // 0x48: PC(0x48) + 28 = 0x64 (after 25 insns)
        ("mov", "x2, #28"), // 0x4c
        ("mov", "x8, #64"), // 0x50
        ("svc", "#0"),      // 0x54
        // exit(x19) == exit(42)
        ("mov", "x0, x19"), // 0x58
        ("mov", "x8, #93"), // 0x5c
        ("svc", "#0"),      // 0x60
    ];
    let mut code = Vec::new();
    for &(mnem, ops) in program {
        code.extend_from_slice(&encode(mnem, ops).unwrap());
    }
    assert_eq!(code.len(), 0x64);
    code.extend_from_slice(b"Hello from Stratum AArch64!\n");
    assert_eq!(code.len(), 0x64 + 28);
    if let Ok(path) = std::env::var("STRATUM_EMIT_A64_BIN") {
        std::fs::write(path, &code).unwrap();
    }
}

#[test]
fn public_api_relocations_operands_and_errors() {
    let b_add = encode_with_relocs("b", "8+target").unwrap();
    let req = b_add.relocations.first().unwrap();
    assert_eq!(req.kind, RelocKind::Jump26);
    assert_eq!(req.kind.elf_type(), 282);
    assert_eq!(req.symbol, "target");
    assert_eq!(req.addend, 8);

    let add_rel = encode_with_relocs("add", "x0, x1, :lo12:sym").unwrap();
    assert_eq!(
        add_rel.relocations.first().unwrap().kind,
        RelocKind::AddAbsLo12Nc
    );

    let ldr_rel = encode_with_relocs("ldr", "x0, [x1, :lo12:sym]").unwrap();
    assert_eq!(
        ldr_rel.relocations.first().unwrap().kind,
        RelocKind::Ldst64AbsLo12Nc
    );

    assert!(encode("add", "x0, x1, #-1").is_ok());

    let parsed = parse_operands("x0, #4").unwrap();
    assert!(matches!(parsed.first(), Some(Operand::Register { .. })));
    if let Some(Operand::Register { reg, .. }) = parsed.first() {
        assert_eq!(reg.name(), "x0");
        assert_eq!(reg.width(), 64);
    }

    let range_err = encode("svc", "#0x10000").unwrap_err();
    assert_eq!(range_err.kind(), ErrorKind::ImmediateOutOfRange);
    assert_eq!(range_err.kind().message(), "immediate out of range");
    assert_eq!(range_err.kind().to_string(), "immediate out of range");
    assert_eq!(range_err.to_string(), "immediate out of range");
    assert!(range_err.source().is_some());

    assert_eq!(
        encode("mov", "x0, sym").unwrap_err().kind(),
        ErrorKind::UnsupportedForm
    );
    assert_eq!(
        encode_with_relocs("b", "a+b").unwrap_err().kind(),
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
        encode("add", "x0, x1, #1+").unwrap_err().kind(),
        ErrorKind::Expr
    );
}

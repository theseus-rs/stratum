//! Clean-room PDP-11 instruction tables derived from `docs/provenance/cleanroom/pdp11.toml`.

use stratum_asm::{OperandKind, StaticInstructionDef};

/// Number of structured PDP-11 instruction forms in [`INSTRUCTIONS`].
pub const INSTRUCTION_FORMS: usize = FORMS.len();

/// Returns `true` if the 6-bit PDP-11 general operand `op6` (`mode[5:3] | reg[2:0]`)
/// requires a trailing 16-bit extension word in the instruction stream.
///
/// Extension words are emitted for indexed modes (`mode == 6` or `mode == 7`) and for
/// PC-immediate / PC-absolute modes (`reg == 7` with `mode == 2` or `mode == 3`).
#[must_use]
pub const fn operand_has_ext_word(op6: u16) -> bool {
    let mode = (op6 >> 3) & 7;
    let reg = op6 & 7;
    mode == 6 || mode == 7 || (reg == 7 && (mode == 2 || mode == 3))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FormShape {
    Nullary,
    DoubleOp,
    SingleOp,
    SingleFppOp,
    Branch8,
    RegDst,
    DstReg,
    Reg3,
    Sob,
    FppSrcAc,
    FppAcDst,
    FppIntSrcAc,
    FppAcIntDst,
    Imm8,
    Imm6,
    Imm3,
}

const OP_NULLARY: &[OperandKind] = &[];
const OP_DOUBLE: &[OperandKind] = &[OperandKind::Memory, OperandKind::Memory];
const OP_SINGLE: &[OperandKind] = &[OperandKind::Memory];
const OP_BRANCH: &[OperandKind] = &[OperandKind::Expression];
const OP_REG_MEM: &[OperandKind] = &[OperandKind::Register, OperandKind::Memory];
const OP_MEM_REG: &[OperandKind] = &[OperandKind::Memory, OperandKind::Register];
const OP_REG: &[OperandKind] = &[OperandKind::Register];
const OP_SOB: &[OperandKind] = &[OperandKind::Register, OperandKind::Expression];
const OP_IMM: &[OperandKind] = &[OperandKind::Immediate];

macro_rules! shape_operands {
    (Nullary) => {
        OP_NULLARY
    };
    (DoubleOp) => {
        OP_DOUBLE
    };
    (SingleOp) => {
        OP_SINGLE
    };
    (SingleFppOp) => {
        OP_SINGLE
    };
    (Branch8) => {
        OP_BRANCH
    };
    (RegDst) => {
        OP_REG_MEM
    };
    (FppAcDst) => {
        OP_REG_MEM
    };
    (FppAcIntDst) => {
        OP_REG_MEM
    };
    (DstReg) => {
        OP_MEM_REG
    };
    (FppSrcAc) => {
        OP_MEM_REG
    };
    (FppIntSrcAc) => {
        OP_MEM_REG
    };
    (Reg3) => {
        OP_REG
    };
    (Sob) => {
        OP_SOB
    };
    (Imm8) => {
        OP_IMM
    };
    (Imm6) => {
        OP_IMM
    };
    (Imm3) => {
        OP_IMM
    };
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Pdp11Form {
    pub(crate) opcode: u32,
    pub(crate) mnemonic: &'static str,
    pub(crate) mask: u16,
    pub(crate) value: u16,
    pub(crate) feature: &'static str,
    pub(crate) shape: FormShape,
}

macro_rules! define_forms {
    ($(($opcode:expr, $mnemonic:expr, $mask:expr, $value:expr, $feature:expr, $shape:ident)),* $(,)?) => {
        pub(crate) const FORMS: &[Pdp11Form] = &[
            $(
                Pdp11Form {
                    opcode: $opcode,
                    mnemonic: $mnemonic,
                    mask: $mask,
                    value: $value,
                    feature: $feature,
                    shape: FormShape::$shape,
                },
            )*
        ];

        static STATIC_DEFS: [StaticInstructionDef; FORMS.len()] = [
            $(
                StaticInstructionDef {
                    opcode: $opcode,
                    mnemonic: $mnemonic,
                    operands: shape_operands!($shape),
                    little: &const { u16::to_le_bytes($value) },
                    big: None,
                },
            )*
        ];
    };
}

define_forms! {
    // Double-operand base instructions (12)
    (1, "mov", 0xf000, 0x1000, "base", DoubleOp),
    (2, "cmp", 0xf000, 0x2000, "base", DoubleOp),
    (3, "bit", 0xf000, 0x3000, "base", DoubleOp),
    (4, "bic", 0xf000, 0x4000, "base", DoubleOp),
    (5, "bis", 0xf000, 0x5000, "base", DoubleOp),
    (6, "add", 0xf000, 0x6000, "base", DoubleOp),
    (7, "movb", 0xf000, 0x9000, "base", DoubleOp),
    (8, "cmpb", 0xf000, 0xa000, "base", DoubleOp),
    (9, "bitb", 0xf000, 0xb000, "base", DoubleOp),
    (10, "bicb", 0xf000, 0xc000, "base", DoubleOp),
    (11, "bisb", 0xf000, 0xd000, "base", DoubleOp),
    (12, "sub", 0xf000, 0xe000, "base", DoubleOp),
    // Single-operand word base instructions (14)
    (13, "swab", 0xffc0, 0x00c0, "base", SingleOp),
    (14, "clr", 0xffc0, 0x0a00, "base", SingleOp),
    (15, "com", 0xffc0, 0x0a40, "base", SingleOp),
    (16, "inc", 0xffc0, 0x0a80, "base", SingleOp),
    (17, "dec", 0xffc0, 0x0ac0, "base", SingleOp),
    (18, "neg", 0xffc0, 0x0b00, "base", SingleOp),
    (19, "adc", 0xffc0, 0x0b40, "base", SingleOp),
    (20, "sbc", 0xffc0, 0x0b80, "base", SingleOp),
    (21, "tst", 0xffc0, 0x0bc0, "base", SingleOp),
    (22, "ror", 0xffc0, 0x0c00, "base", SingleOp),
    (23, "rol", 0xffc0, 0x0c40, "base", SingleOp),
    (24, "asr", 0xffc0, 0x0c80, "base", SingleOp),
    (25, "asl", 0xffc0, 0x0cc0, "base", SingleOp),
    (26, "sxt", 0xffc0, 0x0dc0, "base", SingleOp),
    // Single-operand byte base instructions (12)
    (27, "clrb", 0xffc0, 0x8a00, "base", SingleOp),
    (28, "comb", 0xffc0, 0x8a40, "base", SingleOp),
    (29, "incb", 0xffc0, 0x8a80, "base", SingleOp),
    (30, "decb", 0xffc0, 0x8ac0, "base", SingleOp),
    (31, "negb", 0xffc0, 0x8b00, "base", SingleOp),
    (32, "adcb", 0xffc0, 0x8b40, "base", SingleOp),
    (33, "sbcb", 0xffc0, 0x8b80, "base", SingleOp),
    (34, "tstb", 0xffc0, 0x8bc0, "base", SingleOp),
    (35, "rorb", 0xffc0, 0x8c00, "base", SingleOp),
    (36, "rolb", 0xffc0, 0x8c40, "base", SingleOp),
    (37, "asrb", 0xffc0, 0x8c80, "base", SingleOp),
    (38, "aslb", 0xffc0, 0x8cc0, "base", SingleOp),
    // Branches (17)
    (39, "br", 0xff00, 0x0100, "base", Branch8),
    (40, "bne", 0xff00, 0x0200, "base", Branch8),
    (41, "beq", 0xff00, 0x0300, "base", Branch8),
    (42, "bge", 0xff00, 0x0400, "base", Branch8),
    (43, "blt", 0xff00, 0x0500, "base", Branch8),
    (44, "bgt", 0xff00, 0x0600, "base", Branch8),
    (45, "ble", 0xff00, 0x0700, "base", Branch8),
    (46, "bpl", 0xff00, 0x8000, "base", Branch8),
    (47, "bmi", 0xff00, 0x8100, "base", Branch8),
    (48, "bhi", 0xff00, 0x8200, "base", Branch8),
    (49, "blos", 0xff00, 0x8300, "base", Branch8),
    (50, "bvc", 0xff00, 0x8400, "base", Branch8),
    (51, "bvs", 0xff00, 0x8500, "base", Branch8),
    (52, "bcc", 0xff00, 0x8600, "base", Branch8),
    (53, "bhis", 0xff00, 0x8600, "base", Branch8),
    (54, "bcs", 0xff00, 0x8700, "base", Branch8),
    (55, "blo", 0xff00, 0x8700, "base", Branch8),
    // Jump, subroutine, loop, and system control (40)
    (56, "jmp", 0xffc0, 0x0040, "base", SingleOp),
    (57, "jsr", 0xfe00, 0x0800, "base", RegDst),
    (58, "rts", 0xfff8, 0x0080, "base", Reg3),
    (59, "sob", 0xfe00, 0x7e00, "eis", Sob),
    (60, "mark", 0xffc0, 0x0d00, "base", Imm6),
    (61, "spl", 0xfff8, 0x0098, "spl", Imm3),
    (62, "emt", 0xff00, 0x8800, "base", Imm8),
    (63, "trap", 0xff00, 0x8900, "base", Imm8),
    (64, "sys", 0xff00, 0x8900, "base", Imm8),
    (65, "halt", 0xffff, 0x0000, "base", Nullary),
    (66, "wait", 0xffff, 0x0001, "base", Nullary),
    (67, "rti", 0xffff, 0x0002, "base", Nullary),
    (68, "bpt", 0xffff, 0x0003, "base", Nullary),
    (69, "iot", 0xffff, 0x0004, "base", Nullary),
    (70, "reset", 0xffff, 0x0005, "base", Nullary),
    (71, "rtt", 0xffff, 0x0006, "base", Nullary),
    (72, "mfpt", 0xffff, 0x0007, "mfpt", Nullary),
    (73, "ldub", 0xffff, 0xf003, "ucode", Nullary),
    (74, "med", 0xffff, 0x7d80, "ucode", Nullary),
    (75, "xfc", 0xffc0, 0x7dc0, "ucode", Imm6),
    (76, "mtps", 0xffc0, 0x8d00, "mxps", SingleOp),
    (77, "mfps", 0xffc0, 0x8dc0, "mxps", SingleOp),
    (78, "mfpi", 0xffc0, 0x0d40, "base", SingleOp),
    (79, "mtpi", 0xffc0, 0x0d80, "base", SingleOp),
    (80, "mfpd", 0xffc0, 0x8d40, "base", SingleOp),
    (81, "mtpd", 0xffc0, 0x8d80, "base", SingleOp),
    (82, "csm", 0xffc0, 0x0e00, "csm", SingleOp),
    (83, "tstset", 0xffc0, 0x0e40, "multiproc", SingleOp),
    (84, "wrtlck", 0xffc0, 0x0e80, "multiproc", SingleOp),
    (85, "nop", 0xffff, 0x00a0, "base", Nullary),
    (86, "clc", 0xffff, 0x00a1, "base", Nullary),
    (87, "clv", 0xffff, 0x00a2, "base", Nullary),
    (88, "clz", 0xffff, 0x00a4, "base", Nullary),
    (89, "cln", 0xffff, 0x00a8, "base", Nullary),
    (90, "ccc", 0xffff, 0x00af, "base", Nullary),
    (91, "sec", 0xffff, 0x00b1, "base", Nullary),
    (92, "sev", 0xffff, 0x00b2, "base", Nullary),
    (93, "sez", 0xffff, 0x00b4, "base", Nullary),
    (94, "sen", 0xffff, 0x00b8, "base", Nullary),
    (95, "scc", 0xffff, 0x00bf, "base", Nullary),
    // EIS (5, plus sob above)
    (96, "mul", 0xfe00, 0x7000, "eis", DstReg),
    (97, "div", 0xfe00, 0x7200, "eis", DstReg),
    (98, "ash", 0xfe00, 0x7400, "eis", DstReg),
    (99, "ashc", 0xfe00, 0x7600, "eis", DstReg),
    (100, "xor", 0xfe00, 0x7800, "eis", RegDst),
    // FIS (4)
    (101, "fadd", 0xfff8, 0x7a00, "fis", Reg3),
    (102, "fsub", 0xfff8, 0x7a08, "fis", Reg3),
    (103, "fmul", 0xfff8, 0x7a10, "fis", Reg3),
    (104, "fdiv", 0xfff8, 0x7a18, "fis", Reg3),
    // FPP / FP-11 (46)
    (105, "cfcc", 0xffff, 0xf000, "fpp", Nullary),
    (106, "setf", 0xffff, 0xf001, "fpp", Nullary),
    (107, "seti", 0xffff, 0xf002, "fpp", Nullary),
    (108, "setd", 0xffff, 0xf009, "fpp", Nullary),
    (109, "setl", 0xffff, 0xf00a, "fpp", Nullary),
    (110, "ldfps", 0xffc0, 0xf040, "fpp", SingleOp),
    (111, "stfps", 0xffc0, 0xf080, "fpp", SingleOp),
    (112, "stst", 0xffc0, 0xf0c0, "fpp", SingleOp),
    (113, "clrf", 0xffc0, 0xf100, "fpp", SingleFppOp),
    (114, "tstf", 0xffc0, 0xf140, "fpp", SingleFppOp),
    (115, "absf", 0xffc0, 0xf180, "fpp", SingleFppOp),
    (116, "negf", 0xffc0, 0xf1c0, "fpp", SingleFppOp),
    (117, "clrd", 0xffc0, 0xf100, "fpp", SingleFppOp),
    (118, "tstd", 0xffc0, 0xf140, "fpp", SingleFppOp),
    (119, "absd", 0xffc0, 0xf180, "fpp", SingleFppOp),
    (120, "negd", 0xffc0, 0xf1c0, "fpp", SingleFppOp),
    (121, "mulf", 0xff00, 0xf200, "fpp", FppSrcAc),
    (122, "modf", 0xff00, 0xf300, "fpp", FppSrcAc),
    (123, "addf", 0xff00, 0xf400, "fpp", FppSrcAc),
    (124, "ldf", 0xff00, 0xf500, "fpp", FppSrcAc),
    (125, "subf", 0xff00, 0xf600, "fpp", FppSrcAc),
    (126, "cmpf", 0xff00, 0xf700, "fpp", FppSrcAc),
    (127, "divf", 0xff00, 0xf900, "fpp", FppSrcAc),
    (128, "muld", 0xff00, 0xf200, "fpp", FppSrcAc),
    (129, "modd", 0xff00, 0xf300, "fpp", FppSrcAc),
    (130, "addd", 0xff00, 0xf400, "fpp", FppSrcAc),
    (131, "ldd", 0xff00, 0xf500, "fpp", FppSrcAc),
    (132, "subd", 0xff00, 0xf600, "fpp", FppSrcAc),
    (133, "cmpd", 0xff00, 0xf700, "fpp", FppSrcAc),
    (134, "divd", 0xff00, 0xf900, "fpp", FppSrcAc),
    (135, "stf", 0xff00, 0xf800, "fpp", FppAcDst),
    (136, "std", 0xff00, 0xf800, "fpp", FppAcDst),
    (137, "stexp", 0xff00, 0xfa00, "fpp", FppAcIntDst),
    (138, "stcfi", 0xff00, 0xfb00, "fpp", FppAcIntDst),
    (139, "stcfl", 0xff00, 0xfb00, "fpp", FppAcIntDst),
    (140, "stcdi", 0xff00, 0xfb00, "fpp", FppAcIntDst),
    (141, "stcdl", 0xff00, 0xfb00, "fpp", FppAcIntDst),
    (142, "ldexp", 0xff00, 0xfd00, "fpp", FppIntSrcAc),
    (143, "ldcif", 0xff00, 0xfe00, "fpp", FppIntSrcAc),
    (144, "ldclf", 0xff00, 0xfe00, "fpp", FppIntSrcAc),
    (145, "ldcid", 0xff00, 0xfe00, "fpp", FppIntSrcAc),
    (146, "ldcld", 0xff00, 0xfe00, "fpp", FppIntSrcAc),
    (147, "stcfd", 0xff00, 0xfc00, "fpp", FppAcDst),
    (148, "stcdf", 0xff00, 0xfc00, "fpp", FppAcDst),
    (149, "ldcfd", 0xff00, 0xff00, "fpp", FppSrcAc),
    (150, "ldcdf", 0xff00, 0xff00, "fpp", FppSrcAc),
    // CIS (54)
    (151, "l2dr", 0xfff8, 0x7c10, "cis", Reg3),
    (152, "l2d", 0xfff8, 0x7c10, "cis", Reg3),
    (153, "l3dr", 0xfff8, 0x7c30, "cis", Reg3),
    (154, "l3d", 0xfff8, 0x7c30, "cis", Reg3),
    (155, "movc", 0xffff, 0x7c18, "cis", Nullary),
    (156, "movrc", 0xffff, 0x7c19, "cis", Nullary),
    (157, "movtc", 0xffff, 0x7c1a, "cis", Nullary),
    (158, "locc", 0xffff, 0x7c20, "cis", Nullary),
    (159, "skpc", 0xffff, 0x7c21, "cis", Nullary),
    (160, "scanc", 0xffff, 0x7c22, "cis", Nullary),
    (161, "spanc", 0xffff, 0x7c23, "cis", Nullary),
    (162, "cmpc", 0xffff, 0x7c24, "cis", Nullary),
    (163, "matc", 0xffff, 0x7c25, "cis", Nullary),
    (164, "addn", 0xffff, 0x7c28, "cis", Nullary),
    (165, "subn", 0xffff, 0x7c29, "cis", Nullary),
    (166, "cmpn", 0xffff, 0x7c2a, "cis", Nullary),
    (167, "cvtnl", 0xffff, 0x7c2b, "cis", Nullary),
    (168, "cvtpn", 0xffff, 0x7c2c, "cis", Nullary),
    (169, "cvtnp", 0xffff, 0x7c2d, "cis", Nullary),
    (170, "ashn", 0xffff, 0x7c2e, "cis", Nullary),
    (171, "cvtln", 0xffff, 0x7c2f, "cis", Nullary),
    (172, "addp", 0xffff, 0x7c38, "cis", Nullary),
    (173, "subp", 0xffff, 0x7c39, "cis", Nullary),
    (174, "cmpp", 0xffff, 0x7c3a, "cis", Nullary),
    (175, "cvtpl", 0xffff, 0x7c3b, "cis", Nullary),
    (176, "mulp", 0xffff, 0x7c3c, "cis", Nullary),
    (177, "divp", 0xffff, 0x7c3d, "cis", Nullary),
    (178, "ashp", 0xffff, 0x7c3e, "cis", Nullary),
    (179, "cvtlp", 0xffff, 0x7c3f, "cis", Nullary),
    (180, "movci", 0xffff, 0x7c58, "cis", Nullary),
    (181, "movrci", 0xffff, 0x7c59, "cis", Nullary),
    (182, "movtci", 0xffff, 0x7c5a, "cis", Nullary),
    (183, "locci", 0xffff, 0x7c60, "cis", Nullary),
    (184, "skpci", 0xffff, 0x7c61, "cis", Nullary),
    (185, "scanci", 0xffff, 0x7c62, "cis", Nullary),
    (186, "spanci", 0xffff, 0x7c63, "cis", Nullary),
    (187, "cmpci", 0xffff, 0x7c64, "cis", Nullary),
    (188, "matci", 0xffff, 0x7c65, "cis", Nullary),
    (189, "addni", 0xffff, 0x7c68, "cis", Nullary),
    (190, "subni", 0xffff, 0x7c69, "cis", Nullary),
    (191, "cmpni", 0xffff, 0x7c6a, "cis", Nullary),
    (192, "cvtnli", 0xffff, 0x7c6b, "cis", Nullary),
    (193, "cvtpni", 0xffff, 0x7c6c, "cis", Nullary),
    (194, "cvtnpi", 0xffff, 0x7c6d, "cis", Nullary),
    (195, "ashni", 0xffff, 0x7c6e, "cis", Nullary),
    (196, "cvtlni", 0xffff, 0x7c6f, "cis", Nullary),
    (197, "addpi", 0xffff, 0x7c78, "cis", Nullary),
    (198, "subpi", 0xffff, 0x7c79, "cis", Nullary),
    (199, "cmppi", 0xffff, 0x7c7a, "cis", Nullary),
    (200, "cvtpli", 0xffff, 0x7c7b, "cis", Nullary),
    (201, "mulpi", 0xffff, 0x7c7c, "cis", Nullary),
    (202, "divpi", 0xffff, 0x7c7d, "cis", Nullary),
    (203, "ashpi", 0xffff, 0x7c7e, "cis", Nullary),
    (204, "cvtlpi", 0xffff, 0x7c7f, "cis", Nullary),
}

/// Static instruction definition slice covering all 204 structured PDP-11 forms.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &STATIC_DEFS;

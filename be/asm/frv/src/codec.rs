use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegClass {
    Gr,
    Fr,
    Cpr,
    Acc,
    Accg,
    Icc,
    Fcc,
    Cc,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Form {
    // Integer 3-reg ALU (op = 0x00, 0x01, 0x0B, 0x46)
    Alu3Gr,
    Alu3GrIcc,
    Alu2GrIcc,
    Alu2GrJk,
    Alu2GrIj,
    // Immediate Integer ALU (op = 0x10..0x2F, 0x3D..0x3F, 0x47)
    ImmS12Gr,
    ImmS10GrIcc,
    SetU16,
    SetS16,
    // Loads & Stores (indexed & displacement)
    LdIdx(RegClass),
    StIdx(RegClass),
    LdImm(RegClass),
    StImm(RegClass),
    MemIdxOnly,
    MemIdxU1,
    // Misc op = 0x03, 0x04, 0x05, 0x0A, 0x0C, 0x0D, 0x0E, 0x0F, 0x37
    MovGs,
    MovSg,
    MovFg,
    MovGf,
    Lra,
    Tlbpr,
    GrGrU1,
    GrIOnly,
    ZeroOp,
    Rei,
    Rett,
    Call24,
    JmpIdx,
    JmpImm,
    Bctrlr,
    RegKOnly(RegClass),
    Cr3,
    Cr2,
    // Predicated (op = 0x58..0x77)
    Pred3(RegClass, RegClass, RegClass),
    Pred2Jk(RegClass, RegClass),
    Pred2Kj(RegClass, RegClass),
    PredLd(RegClass),
    PredSt(RegClass),
    PredJmp(u8),
    PredImmU(u8),
    // FP / Media SIMD / Coprocessor (op = 0x78..0x7F)
    Ope3(RegClass, RegClass, RegClass),
    Ope2Jk(RegClass, RegClass),
    Ope2Ik(RegClass, RegClass),
    OpeImmU(RegClass, u8),
    OpeImmS6,
    MhSetS12,
    MhSetS5,
    Mclracc,
    Cop,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AliasForm {
    Cmp,
    Cmpi,
    MovGr,
    Nop,
    RetAlias,
    PredCcmp,
    PredCmov,
    Mnop,
}

#[derive(Clone, Copy)]
pub(crate) struct FixedDesc {
    pub(crate) mnemonic: &'static str,
    pub(crate) op: u8,
    pub(crate) sub: u8,
    pub(crate) form: Form,
}

#[derive(Clone, Copy)]
struct AliasDesc {
    mnemonic: &'static str,
    op: u8,
    sub: u8,
    form: AliasForm,
}

macro_rules! fd {
    ($mnemonic:expr, $op:expr, $sub:expr, $form:expr $(,)?) => {
        FixedDesc {
            mnemonic: $mnemonic,
            op: $op,
            sub: $sub,
            form: $form,
        }
    };
}

macro_rules! fa {
    ($mnemonic:expr, $op:expr, $sub:expr, $form:expr $(,)?) => {
        AliasDesc {
            mnemonic: $mnemonic,
            op: $op,
            sub: $sub,
            form: $form,
        }
    };
}

pub(crate) const ICONDS: [&str; 16] = [
    "no", "c", "v", "lt", "eq", "ls", "n", "le", "ra", "nc", "nv", "ge", "ne", "hi", "p", "gt",
];

pub(crate) const FCONDS: [&str; 16] = [
    "no", "u", "gt", "ug", "lt", "ul", "lg", "ne", "eq", "ue", "ge", "uge", "le", "ule", "o", "ra",
];

pub(crate) const SINGLE_SPRS: &[(u16, &str)] = &[
    (0x000, "psr"),
    (0x001, "pcsr"),
    (0x002, "bpcsr"),
    (0x003, "tbr"),
    (0x004, "bpsr"),
    (0x100, "ccr"),
    (0x107, "cccr"),
    (0x110, "lr"),
    (0x111, "lcr"),
    (0x118, "iacc0h"),
    (0x119, "iacc0l"),
    (0x120, "isr"),
    (0x400, "fsr0"),
    (0x440, "fqop0"),
    (0x441, "fqst0"),
    (0x780, "amcr"),
    (0x785, "iamvr1"),
    (0x787, "damvr1"),
    (0x790, "cxnr"),
    (0x791, "ttbr"),
    (0x792, "tplr"),
    (0x793, "tppr"),
    (0x794, "tpxr"),
    (0x7A0, "timerh"),
    (0x7A1, "timerl"),
    (0x7A2, "timerd"),
    (0x800, "dcr"),
    (0x801, "brr"),
    (0x802, "nmar"),
    (0x803, "btbr"),
    (0x80C, "dbdr00"),
    (0x80D, "dbdr01"),
    (0x80E, "dbdr02"),
    (0x80F, "dbdr03"),
    (0x810, "dbdr10"),
    (0x811, "dbdr11"),
    (0x81C, "dbmr00"),
    (0x81D, "dbmr01"),
    (0x81E, "dbmr02"),
    (0x81F, "dbmr03"),
    (0x820, "dbmr10"),
    (0x821, "dbmr11"),
];

pub(crate) const INDEXED_SPRS: &[(u16, u16, &str)] = &[
    (0x010, 4, "hsr"),
    (0x1B0, 2, "gner"),
    (0x1B2, 2, "fner"),
    (0x200, 2, "epcr"),
    (0x240, 16, "esr"),
    (0x2A0, 2, "esfr"),
    (0x340, 4, "scr"),
    (0x500, 2, "msr"),
    (0x600, 16, "ear"),
    (0x640, 2, "edr"),
    (0x680, 8, "iamlr"),
    (0x6C0, 8, "iampr"),
    (0x700, 12, "damlr"),
    (0x740, 12, "dampr"),
    (0x804, 4, "ibar"),
    (0x808, 4, "dbar"),
];

pub(crate) const FIXED_INSNS: &[FixedDesc] = &[
    // 4.1 3-Register Integer ALU (op = 0x00, 0x01, 0x0B, 0x46)
    fd!("add", 0x00, 0x00, Form::Alu3Gr),
    fd!("addcc", 0x00, 0x01, Form::Alu3GrIcc),
    fd!("addx", 0x00, 0x02, Form::Alu3GrIcc),
    fd!("addxcc", 0x00, 0x03, Form::Alu3GrIcc),
    fd!("sub", 0x00, 0x04, Form::Alu3Gr),
    fd!("subcc", 0x00, 0x05, Form::Alu3GrIcc),
    fd!("subx", 0x00, 0x06, Form::Alu3GrIcc),
    fd!("subxcc", 0x00, 0x07, Form::Alu3GrIcc),
    fd!("smul", 0x00, 0x08, Form::Alu3Gr),
    fd!("smulcc", 0x00, 0x09, Form::Alu3GrIcc),
    fd!("umul", 0x00, 0x0A, Form::Alu3Gr),
    fd!("umulcc", 0x00, 0x0B, Form::Alu3GrIcc),
    fd!("cmpb", 0x00, 0x0C, Form::Alu2GrIcc),
    fd!("cmpba", 0x00, 0x0D, Form::Alu2GrIcc),
    fd!("sdiv", 0x00, 0x0E, Form::Alu3Gr),
    fd!("udiv", 0x00, 0x0F, Form::Alu3Gr),
    fd!("and", 0x01, 0x00, Form::Alu3Gr),
    fd!("andcc", 0x01, 0x01, Form::Alu3GrIcc),
    fd!("or", 0x01, 0x02, Form::Alu3Gr),
    fd!("orcc", 0x01, 0x03, Form::Alu3GrIcc),
    fd!("xor", 0x01, 0x04, Form::Alu3Gr),
    fd!("xorcc", 0x01, 0x05, Form::Alu3GrIcc),
    fd!("not", 0x01, 0x06, Form::Alu2GrJk),
    fd!("sll", 0x01, 0x08, Form::Alu3Gr),
    fd!("sllcc", 0x01, 0x09, Form::Alu3GrIcc),
    fd!("srl", 0x01, 0x0A, Form::Alu3Gr),
    fd!("srlcc", 0x01, 0x0B, Form::Alu3GrIcc),
    fd!("sra", 0x01, 0x0C, Form::Alu3Gr),
    fd!("sracc", 0x01, 0x0D, Form::Alu3GrIcc),
    fd!("nsdiv", 0x01, 0x0E, Form::Alu3Gr),
    fd!("nudiv", 0x01, 0x0F, Form::Alu3Gr),
    fd!("scan", 0x0B, 0x00, Form::Alu3Gr),
    fd!("addss", 0x46, 0x00, Form::Alu3Gr),
    fd!("subss", 0x46, 0x01, Form::Alu3Gr),
    fd!("slass", 0x46, 0x02, Form::Alu3Gr),
    fd!("scutss", 0x46, 0x04, Form::Alu2GrJk),
    fd!("smu", 0x46, 0x05, Form::Alu2GrIj),
    fd!("smass", 0x46, 0x06, Form::Alu2GrIj),
    fd!("smsss", 0x46, 0x07, Form::Alu2GrIj),
    // 4.2 Immediate Integer ALU
    fd!("addi", 0x10, 0, Form::ImmS12Gr),
    fd!("addicc", 0x11, 0, Form::ImmS10GrIcc),
    fd!("addxi", 0x12, 0, Form::ImmS10GrIcc),
    fd!("addxicc", 0x13, 0, Form::ImmS10GrIcc),
    fd!("subi", 0x14, 0, Form::ImmS12Gr),
    fd!("subicc", 0x15, 0, Form::ImmS10GrIcc),
    fd!("subxi", 0x16, 0, Form::ImmS10GrIcc),
    fd!("subxicc", 0x17, 0, Form::ImmS10GrIcc),
    fd!("smuli", 0x18, 0, Form::ImmS12Gr),
    fd!("smulicc", 0x19, 0, Form::ImmS10GrIcc),
    fd!("umuli", 0x1A, 0, Form::ImmS12Gr),
    fd!("umulicc", 0x1B, 0, Form::ImmS10GrIcc),
    fd!("sdivi", 0x1E, 0, Form::ImmS12Gr),
    fd!("udivi", 0x1F, 0, Form::ImmS12Gr),
    fd!("andi", 0x20, 0, Form::ImmS12Gr),
    fd!("andicc", 0x21, 0, Form::ImmS10GrIcc),
    fd!("ori", 0x22, 0, Form::ImmS12Gr),
    fd!("oricc", 0x23, 0, Form::ImmS10GrIcc),
    fd!("xori", 0x24, 0, Form::ImmS12Gr),
    fd!("xoricc", 0x25, 0, Form::ImmS10GrIcc),
    fd!("slli", 0x28, 0, Form::ImmS12Gr),
    fd!("sllicc", 0x29, 0, Form::ImmS10GrIcc),
    fd!("srli", 0x2A, 0, Form::ImmS12Gr),
    fd!("srlicc", 0x2B, 0, Form::ImmS10GrIcc),
    fd!("srai", 0x2C, 0, Form::ImmS12Gr),
    fd!("sraicc", 0x2D, 0, Form::ImmS10GrIcc),
    fd!("nsdivi", 0x2E, 0, Form::ImmS12Gr),
    fd!("nudivi", 0x2F, 0, Form::ImmS12Gr),
    fd!("setlo", 0x3D, 0, Form::SetU16),
    fd!("sethi", 0x3E, 0, Form::SetU16),
    fd!("setlos", 0x3F, 0, Form::SetS16),
    fd!("scani", 0x47, 0, Form::ImmS12Gr),
    // 5.1 Indexed Loads (op = 0x02)
    fd!("ldsb", 0x02, 0x00, Form::LdIdx(RegClass::Gr)),
    fd!("ldsbu", 0x02, 0x10, Form::LdIdx(RegClass::Gr)),
    fd!("nldsb", 0x02, 0x20, Form::LdIdx(RegClass::Gr)),
    fd!("nldsbu", 0x02, 0x30, Form::LdIdx(RegClass::Gr)),
    fd!("ldub", 0x02, 0x01, Form::LdIdx(RegClass::Gr)),
    fd!("ldubu", 0x02, 0x11, Form::LdIdx(RegClass::Gr)),
    fd!("nldub", 0x02, 0x21, Form::LdIdx(RegClass::Gr)),
    fd!("nldubu", 0x02, 0x31, Form::LdIdx(RegClass::Gr)),
    fd!("ldsh", 0x02, 0x02, Form::LdIdx(RegClass::Gr)),
    fd!("ldshu", 0x02, 0x12, Form::LdIdx(RegClass::Gr)),
    fd!("nldsh", 0x02, 0x22, Form::LdIdx(RegClass::Gr)),
    fd!("nldshu", 0x02, 0x32, Form::LdIdx(RegClass::Gr)),
    fd!("lduh", 0x02, 0x03, Form::LdIdx(RegClass::Gr)),
    fd!("lduhu", 0x02, 0x13, Form::LdIdx(RegClass::Gr)),
    fd!("nlduh", 0x02, 0x23, Form::LdIdx(RegClass::Gr)),
    fd!("nlduhu", 0x02, 0x33, Form::LdIdx(RegClass::Gr)),
    fd!("ld", 0x02, 0x04, Form::LdIdx(RegClass::Gr)),
    fd!("ldu", 0x02, 0x14, Form::LdIdx(RegClass::Gr)),
    fd!("nld", 0x02, 0x24, Form::LdIdx(RegClass::Gr)),
    fd!("nldu", 0x02, 0x34, Form::LdIdx(RegClass::Gr)),
    fd!("ldd", 0x02, 0x05, Form::LdIdx(RegClass::Gr)),
    fd!("lddu", 0x02, 0x15, Form::LdIdx(RegClass::Gr)),
    fd!("nldd", 0x02, 0x25, Form::LdIdx(RegClass::Gr)),
    fd!("nlddu", 0x02, 0x35, Form::LdIdx(RegClass::Gr)),
    fd!("ldq", 0x02, 0x06, Form::LdIdx(RegClass::Gr)),
    fd!("ldqu", 0x02, 0x16, Form::LdIdx(RegClass::Gr)),
    fd!("nldq", 0x02, 0x26, Form::LdIdx(RegClass::Gr)),
    fd!("nldqu", 0x02, 0x36, Form::LdIdx(RegClass::Gr)),
    fd!("ldbf", 0x02, 0x08, Form::LdIdx(RegClass::Fr)),
    fd!("ldbfu", 0x02, 0x18, Form::LdIdx(RegClass::Fr)),
    fd!("nldbf", 0x02, 0x28, Form::LdIdx(RegClass::Fr)),
    fd!("nldbfu", 0x02, 0x38, Form::LdIdx(RegClass::Fr)),
    fd!("ldhf", 0x02, 0x09, Form::LdIdx(RegClass::Fr)),
    fd!("ldhfu", 0x02, 0x19, Form::LdIdx(RegClass::Fr)),
    fd!("nldhf", 0x02, 0x29, Form::LdIdx(RegClass::Fr)),
    fd!("nldhfu", 0x02, 0x39, Form::LdIdx(RegClass::Fr)),
    fd!("ldf", 0x02, 0x0A, Form::LdIdx(RegClass::Fr)),
    fd!("ldfu", 0x02, 0x1A, Form::LdIdx(RegClass::Fr)),
    fd!("nldf", 0x02, 0x2A, Form::LdIdx(RegClass::Fr)),
    fd!("nldfu", 0x02, 0x3A, Form::LdIdx(RegClass::Fr)),
    fd!("lddf", 0x02, 0x0B, Form::LdIdx(RegClass::Fr)),
    fd!("lddfu", 0x02, 0x1B, Form::LdIdx(RegClass::Fr)),
    fd!("nlddf", 0x02, 0x2B, Form::LdIdx(RegClass::Fr)),
    fd!("nlddfu", 0x02, 0x3B, Form::LdIdx(RegClass::Fr)),
    fd!("ldqf", 0x02, 0x0C, Form::LdIdx(RegClass::Fr)),
    fd!("ldqfu", 0x02, 0x1C, Form::LdIdx(RegClass::Fr)),
    fd!("nldqf", 0x02, 0x2C, Form::LdIdx(RegClass::Fr)),
    fd!("nldqfu", 0x02, 0x3C, Form::LdIdx(RegClass::Fr)),
    fd!("ldc", 0x02, 0x0D, Form::LdIdx(RegClass::Cpr)),
    fd!("ldcu", 0x02, 0x1D, Form::LdIdx(RegClass::Cpr)),
    fd!("lddc", 0x02, 0x0E, Form::LdIdx(RegClass::Cpr)),
    fd!("lddcu", 0x02, 0x1E, Form::LdIdx(RegClass::Cpr)),
    fd!("ldqc", 0x02, 0x0F, Form::LdIdx(RegClass::Cpr)),
    fd!("ldqcu", 0x02, 0x1F, Form::LdIdx(RegClass::Cpr)),
    // 5.2 Indexed Stores, Swap, Moves, Cache, TLB, Barriers (op = 0x03)
    fd!("stb", 0x03, 0x00, Form::StIdx(RegClass::Gr)),
    fd!("stbu", 0x03, 0x10, Form::StIdx(RegClass::Gr)),
    fd!("sth", 0x03, 0x01, Form::StIdx(RegClass::Gr)),
    fd!("sthu", 0x03, 0x11, Form::StIdx(RegClass::Gr)),
    fd!("st", 0x03, 0x02, Form::StIdx(RegClass::Gr)),
    fd!("stu", 0x03, 0x12, Form::StIdx(RegClass::Gr)),
    fd!("std", 0x03, 0x03, Form::StIdx(RegClass::Gr)),
    fd!("stdu", 0x03, 0x13, Form::StIdx(RegClass::Gr)),
    fd!("stq", 0x03, 0x04, Form::StIdx(RegClass::Gr)),
    fd!("stqu", 0x03, 0x14, Form::StIdx(RegClass::Gr)),
    fd!("swap", 0x03, 0x05, Form::LdIdx(RegClass::Gr)),
    fd!("movgs", 0x03, 0x06, Form::MovGs),
    fd!("movsg", 0x03, 0x07, Form::MovSg),
    fd!("stbf", 0x03, 0x08, Form::StIdx(RegClass::Fr)),
    fd!("stbfu", 0x03, 0x18, Form::StIdx(RegClass::Fr)),
    fd!("sthf", 0x03, 0x09, Form::StIdx(RegClass::Fr)),
    fd!("sthfu", 0x03, 0x19, Form::StIdx(RegClass::Fr)),
    fd!("stf", 0x03, 0x0A, Form::StIdx(RegClass::Fr)),
    fd!("stfu", 0x03, 0x1A, Form::StIdx(RegClass::Fr)),
    fd!("stdf", 0x03, 0x0B, Form::StIdx(RegClass::Fr)),
    fd!("stdfu", 0x03, 0x1B, Form::StIdx(RegClass::Fr)),
    fd!("stqf", 0x03, 0x0C, Form::StIdx(RegClass::Fr)),
    fd!("stqfu", 0x03, 0x1C, Form::StIdx(RegClass::Fr)),
    fd!("movfg", 0x03, 0x0D, Form::MovFg),
    fd!("movfgd", 0x03, 0x0E, Form::MovFg),
    fd!("movfgq", 0x03, 0x0F, Form::MovFg),
    fd!("movgf", 0x03, 0x15, Form::MovGf),
    fd!("movgfd", 0x03, 0x16, Form::MovGf),
    fd!("movgfq", 0x03, 0x17, Form::MovGf),
    fd!("lrai", 0x03, 0x20, Form::Lra),
    fd!("lrad", 0x03, 0x21, Form::Lra),
    fd!("tlbpr", 0x03, 0x24, Form::Tlbpr),
    fd!("stc", 0x03, 0x25, Form::StIdx(RegClass::Cpr)),
    fd!("stcu", 0x03, 0x2D, Form::StIdx(RegClass::Cpr)),
    fd!("stdc", 0x03, 0x26, Form::StIdx(RegClass::Cpr)),
    fd!("stdcu", 0x03, 0x2E, Form::StIdx(RegClass::Cpr)),
    fd!("stqc", 0x03, 0x27, Form::StIdx(RegClass::Cpr)),
    fd!("stqcu", 0x03, 0x2F, Form::StIdx(RegClass::Cpr)),
    fd!("icpl", 0x03, 0x30, Form::GrGrU1),
    fd!("dcpl", 0x03, 0x34, Form::GrGrU1),
    fd!("icul", 0x03, 0x31, Form::GrIOnly),
    fd!("dcul", 0x03, 0x35, Form::GrIOnly),
    fd!("witlb", 0x03, 0x32, Form::StIdx(RegClass::Gr)),
    fd!("wdtlb", 0x03, 0x36, Form::StIdx(RegClass::Gr)),
    fd!("itlbi", 0x03, 0x33, Form::MemIdxOnly),
    fd!("dtlbi", 0x03, 0x37, Form::MemIdxOnly),
    fd!("ici", 0x03, 0x38, Form::MemIdxOnly),
    fd!("dci", 0x03, 0x3C, Form::MemIdxOnly),
    fd!("dcf", 0x03, 0x3D, Form::MemIdxOnly),
    fd!("icei", 0x03, 0x39, Form::MemIdxU1),
    fd!("dcei", 0x03, 0x3A, Form::MemIdxU1),
    fd!("dcef", 0x03, 0x3B, Form::MemIdxU1),
    fd!("bar", 0x03, 0x3E, Form::ZeroOp),
    fd!("membar", 0x03, 0x3F, Form::ZeroOp),
    // 5.3 Immediate-Displacement Loads, Stores, Swap, rei
    fd!("ldsbi", 0x30, 0, Form::LdImm(RegClass::Gr)),
    fd!("ldshi", 0x31, 0, Form::LdImm(RegClass::Gr)),
    fd!("ldi", 0x32, 0, Form::LdImm(RegClass::Gr)),
    fd!("lddi", 0x33, 0, Form::LdImm(RegClass::Gr)),
    fd!("ldqi", 0x34, 0, Form::LdImm(RegClass::Gr)),
    fd!("ldubi", 0x35, 0, Form::LdImm(RegClass::Gr)),
    fd!("lduhi", 0x36, 0, Form::LdImm(RegClass::Gr)),
    fd!("rei", 0x37, 0, Form::Rei),
    fd!("ldbfi", 0x38, 0, Form::LdImm(RegClass::Fr)),
    fd!("ldhfi", 0x39, 0, Form::LdImm(RegClass::Fr)),
    fd!("ldfi", 0x3A, 0, Form::LdImm(RegClass::Fr)),
    fd!("lddfi", 0x3B, 0, Form::LdImm(RegClass::Fr)),
    fd!("ldqfi", 0x3C, 0, Form::LdImm(RegClass::Fr)),
    fd!("nldsbi", 0x40, 0, Form::LdImm(RegClass::Gr)),
    fd!("nldubi", 0x41, 0, Form::LdImm(RegClass::Gr)),
    fd!("nldshi", 0x42, 0, Form::LdImm(RegClass::Gr)),
    fd!("nlduhi", 0x43, 0, Form::LdImm(RegClass::Gr)),
    fd!("nldi", 0x44, 0, Form::LdImm(RegClass::Gr)),
    fd!("nlddi", 0x45, 0, Form::LdImm(RegClass::Gr)),
    fd!("nldbfi", 0x48, 0, Form::LdImm(RegClass::Fr)),
    fd!("nldhfi", 0x49, 0, Form::LdImm(RegClass::Fr)),
    fd!("nldfi", 0x4A, 0, Form::LdImm(RegClass::Fr)),
    fd!("nlddfi", 0x4B, 0, Form::LdImm(RegClass::Fr)),
    fd!("nldqfi", 0x4C, 0, Form::LdImm(RegClass::Fr)),
    fd!("swapi", 0x4D, 0, Form::LdImm(RegClass::Gr)),
    fd!("stbfi", 0x4E, 0, Form::StImm(RegClass::Fr)),
    fd!("sthfi", 0x4F, 0, Form::StImm(RegClass::Fr)),
    fd!("stbi", 0x50, 0, Form::StImm(RegClass::Gr)),
    fd!("sthi", 0x51, 0, Form::StImm(RegClass::Gr)),
    fd!("sti", 0x52, 0, Form::StImm(RegClass::Gr)),
    fd!("stdi", 0x53, 0, Form::StImm(RegClass::Gr)),
    fd!("stqi", 0x54, 0, Form::StImm(RegClass::Gr)),
    fd!("stfi", 0x55, 0, Form::StImm(RegClass::Fr)),
    fd!("stdfi", 0x56, 0, Form::StImm(RegClass::Fr)),
    fd!("stqfi", 0x57, 0, Form::StImm(RegClass::Fr)),
    // 6. Control Flow, Traps, CR Logic (fixed-mnemonic subset)
    fd!("mtrap", 0x04, 0x02, Form::ZeroOp),
    fd!("break", 0x04, 0x03, Form::ZeroOp),
    fd!("rett", 0x05, 0, Form::Rett),
    fd!("clrgr", 0x0A, 0x00, Form::RegKOnly(RegClass::Gr)),
    fd!("clrga", 0x0A, 0x01, Form::ZeroOp),
    fd!("clrfr", 0x0A, 0x02, Form::RegKOnly(RegClass::Fr)),
    fd!("clrfa", 0x0A, 0x03, Form::ZeroOp),
    fd!("commitgr", 0x0A, 0x04, Form::RegKOnly(RegClass::Gr)),
    fd!("commitga", 0x0A, 0x05, Form::ZeroOp),
    fd!("commitfr", 0x0A, 0x06, Form::RegKOnly(RegClass::Fr)),
    fd!("commitfa", 0x0A, 0x07, Form::ZeroOp),
    fd!("andcr", 0x0A, 0x08, Form::Cr3),
    fd!("orcr", 0x0A, 0x09, Form::Cr3),
    fd!("xorcr", 0x0A, 0x0A, Form::Cr3),
    fd!("notcr", 0x0A, 0x0B, Form::Cr2),
    fd!("nandcr", 0x0A, 0x0C, Form::Cr3),
    fd!("norcr", 0x0A, 0x0D, Form::Cr3),
    fd!("andncr", 0x0A, 0x10, Form::Cr3),
    fd!("orncr", 0x0A, 0x11, Form::Cr3),
    fd!("nandncr", 0x0A, 0x14, Form::Cr3),
    fd!("norncr", 0x0A, 0x15, Form::Cr3),
    fd!("jmpl", 0x0C, 0, Form::JmpIdx),
    fd!("calll", 0x0C, 1, Form::JmpIdx),
    fd!("jmpil", 0x0D, 0, Form::JmpImm),
    fd!("callil", 0x0D, 1, Form::JmpImm),
    fd!("bctrlr", 0x0E, 0, Form::Bctrlr),
    fd!("call", 0x0F, 0, Form::Call24),
    // 7. Predicated Instructions (op = 0x58..0x77)
    fd!(
        "cadd",
        0x58,
        0,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csub",
        0x58,
        1,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csmul",
        0x58,
        2,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csdiv",
        0x58,
        3,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "caddcc",
        0x59,
        0,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csubcc",
        0x59,
        1,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csmulcc",
        0x59,
        2,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "cudiv",
        0x59,
        3,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "cand",
        0x5A,
        0,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "cor",
        0x5A,
        1,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "cxor",
        0x5A,
        2,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!("cnot", 0x5A, 3, Form::Pred2Jk(RegClass::Gr, RegClass::Gr)),
    fd!(
        "candcc",
        0x5B,
        0,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "corcc",
        0x5B,
        1,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "cxorcc",
        0x5B,
        2,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csll",
        0x5C,
        0,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csrl",
        0x5C,
        1,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csra",
        0x5C,
        2,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csllcc",
        0x5D,
        0,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csrlcc",
        0x5D,
        1,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!(
        "csracc",
        0x5D,
        2,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!("cldsb", 0x5E, 0, Form::PredLd(RegClass::Gr)),
    fd!("cldub", 0x5E, 1, Form::PredLd(RegClass::Gr)),
    fd!("cldsh", 0x5E, 2, Form::PredLd(RegClass::Gr)),
    fd!("clduh", 0x5E, 0x3, Form::PredLd(RegClass::Gr)),
    fd!("cld", 0x5F, 0, Form::PredLd(RegClass::Gr)),
    fd!("cldd", 0x5F, 1, Form::PredLd(RegClass::Gr)),
    fd!("cldq", 0x5F, 2, Form::PredLd(RegClass::Gr)),
    fd!("cldbf", 0x60, 0, Form::PredLd(RegClass::Fr)),
    fd!("cldhf", 0x60, 1, Form::PredLd(RegClass::Fr)),
    fd!("cldf", 0x60, 2, Form::PredLd(RegClass::Fr)),
    fd!("clddf", 0x60, 3, Form::PredLd(RegClass::Fr)),
    fd!("cldsbu", 0x61, 0, Form::PredLd(RegClass::Gr)),
    fd!("cldubu", 0x61, 1, Form::PredLd(RegClass::Gr)),
    fd!("cldshu", 0x61, 2, Form::PredLd(RegClass::Gr)),
    fd!("clduhu", 0x61, 3, Form::PredLd(RegClass::Gr)),
    fd!("cldu", 0x62, 0, Form::PredLd(RegClass::Gr)),
    fd!("clddu", 0x62, 1, Form::PredLd(RegClass::Gr)),
    fd!("cldqu", 0x62, 2, Form::PredLd(RegClass::Gr)),
    fd!("cldbfu", 0x63, 0, Form::PredLd(RegClass::Fr)),
    fd!("cldhfu", 0x63, 1, Form::PredLd(RegClass::Fr)),
    fd!("cldfu", 0x63, 2, Form::PredLd(RegClass::Fr)),
    fd!("clddfu", 0x63, 3, Form::PredLd(RegClass::Fr)),
    fd!("cstb", 0x64, 0, Form::PredSt(RegClass::Gr)),
    fd!("csth", 0x64, 1, Form::PredSt(RegClass::Gr)),
    fd!("cst", 0x64, 2, Form::PredSt(RegClass::Gr)),
    fd!("cstd", 0x64, 3, Form::PredSt(RegClass::Gr)),
    fd!("cstq", 0x65, 0, Form::PredSt(RegClass::Gr)),
    fd!("cswap", 0x65, 2, Form::PredLd(RegClass::Gr)),
    fd!(
        "cscan",
        0x65,
        3,
        Form::Pred3(RegClass::Gr, RegClass::Gr, RegClass::Gr),
    ),
    fd!("cstbf", 0x66, 0, Form::PredSt(RegClass::Fr)),
    fd!("csthf", 0x66, 1, Form::PredSt(RegClass::Fr)),
    fd!("cstf", 0x66, 2, Form::PredSt(RegClass::Fr)),
    fd!("cstdf", 0x66, 3, Form::PredSt(RegClass::Fr)),
    fd!("cstbu", 0x67, 0, Form::PredSt(RegClass::Gr)),
    fd!("csthu", 0x67, 1, Form::PredSt(RegClass::Gr)),
    fd!("cstu", 0x67, 2, Form::PredSt(RegClass::Gr)),
    fd!("cstdu", 0x67, 3, Form::PredSt(RegClass::Gr)),
    fd!("cstbfu", 0x68, 0, Form::PredSt(RegClass::Fr)),
    fd!("csthfu", 0x68, 1, Form::PredSt(RegClass::Fr)),
    fd!("cstfu", 0x68, 2, Form::PredSt(RegClass::Fr)),
    fd!("cstdfu", 0x68, 3, Form::PredSt(RegClass::Fr)),
    fd!("cmovgf", 0x69, 0, Form::Pred2Jk(RegClass::Gr, RegClass::Fr)),
    fd!(
        "cmovgfd",
        0x69,
        1,
        Form::Pred2Jk(RegClass::Gr, RegClass::Fr),
    ),
    fd!("cmovfg", 0x69, 2, Form::Pred2Kj(RegClass::Fr, RegClass::Gr)),
    fd!(
        "cmovfgd",
        0x69,
        3,
        Form::Pred2Kj(RegClass::Fr, RegClass::Gr),
    ),
    fd!("cjmpl", 0x6A, 2, Form::PredJmp(0)),
    fd!("ccalll", 0x6A, 2, Form::PredJmp(1)),
    fd!("cfitos", 0x6B, 0, Form::Pred2Jk(RegClass::Fr, RegClass::Fr)),
    fd!("cfstoi", 0x6B, 1, Form::Pred2Jk(RegClass::Fr, RegClass::Fr)),
    fd!("cfmovs", 0x6C, 0, Form::Pred2Jk(RegClass::Fr, RegClass::Fr)),
    fd!("cfnegs", 0x6C, 1, Form::Pred2Jk(RegClass::Fr, RegClass::Fr)),
    fd!("cfabss", 0x6C, 2, Form::Pred2Jk(RegClass::Fr, RegClass::Fr)),
    fd!(
        "cfadds",
        0x6D,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cfsubs",
        0x6D,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cfcmps",
        0x6D,
        2,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fcc),
    ),
    fd!(
        "cfmuls",
        0x6E,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cfdivs",
        0x6E,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cfsqrts",
        0x6E,
        2,
        Form::Pred2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cfmadds",
        0x6F,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cfmsubs",
        0x6F,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cfmas",
        0x6F,
        2,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cfmss",
        0x6F,
        3,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmand",
        0x70,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmor",
        0x70,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmxor",
        0x70,
        2,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!("cmnot", 0x70, 3, Form::Pred2Jk(RegClass::Fr, RegClass::Fr)),
    fd!(
        "cmaddhss",
        0x71,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmaddhus",
        0x71,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmsubhss",
        0x71,
        2,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmsubhus",
        0x71,
        3,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmmulhs",
        0x72,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmmulhu",
        0x72,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmmachs",
        0x72,
        2,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmmachu",
        0x72,
        3,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmqaddhss",
        0x73,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmqaddhus",
        0x73,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmqsubhss",
        0x73,
        2,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmqsubhus",
        0x73,
        3,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "cmqmulhs",
        0x74,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmqmulhu",
        0x74,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmqmachs",
        0x74,
        2,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmqmachu",
        0x74,
        3,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmcpxrs",
        0x75,
        0,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmcpxru",
        0x75,
        1,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmcpxis",
        0x75,
        2,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "cmcpxiu",
        0x75,
        3,
        Form::Pred3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!("cmexpdhw", 0x76, 2, Form::PredImmU(1)),
    fd!("cmexpdhd", 0x76, 3, Form::PredImmU(2)),
    fd!("cmbtoh", 0x77, 0, Form::Pred2Jk(RegClass::Fr, RegClass::Fr)),
    fd!("cmhtob", 0x77, 1, Form::Pred2Jk(RegClass::Fr, RegClass::Fr)),
    fd!(
        "cmbtohe",
        0x77,
        2,
        Form::Pred2Jk(RegClass::Fr, RegClass::Fr),
    ),
    // 8.1 Floating-Point Single/Dual-Single (op = 0x79)
    fd!(
        "fitos",
        0x79,
        0x00,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fstoi",
        0x79,
        0x01,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmovs",
        0x79,
        0x02,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fnegs",
        0x79,
        0x03,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fabss",
        0x79,
        0x04,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fsqrts",
        0x79,
        0x05,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fadds",
        0x79,
        0x06,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fsubs",
        0x79,
        0x07,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmuls",
        0x79,
        0x08,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdivs",
        0x79,
        0x09,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fcmps",
        0x79,
        0x0A,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fcc),
    ),
    fd!(
        "fmadds",
        0x79,
        0x0B,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmsubs",
        0x79,
        0x0C,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!("fnop", 0x79, 0x0D, Form::ZeroOp),
    fd!(
        "fmas",
        0x79,
        0x0E,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmss",
        0x79,
        0x0F,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fditos",
        0x79,
        0x10,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdstoi",
        0x79,
        0x11,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdmovs",
        0x79,
        0x12,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdnegs",
        0x79,
        0x13,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdabss",
        0x79,
        0x14,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdsqrts",
        0x79,
        0x15,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdadds",
        0x79,
        0x16,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdsubs",
        0x79,
        0x17,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdmuls",
        0x79,
        0x18,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fddivs",
        0x79,
        0x19,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdcmps",
        0x79,
        0x1A,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fcc),
    ),
    fd!(
        "fdmadds",
        0x79,
        0x1B,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdmas",
        0x79,
        0x1C,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdmss",
        0x79,
        0x1D,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdsads",
        0x79,
        0x1E,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdmulcs",
        0x79,
        0x1F,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfitos",
        0x79,
        0x20,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfstoi",
        0x79,
        0x21,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfsqrts",
        0x79,
        0x25,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfadds",
        0x79,
        0x26,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfsubs",
        0x79,
        0x27,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfmuls",
        0x79,
        0x28,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdivs",
        0x79,
        0x29,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfmadds",
        0x79,
        0x2B,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfmsubs",
        0x79,
        0x2C,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfmas",
        0x79,
        0x2E,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfmss",
        0x79,
        0x2F,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfditos",
        0x79,
        0x30,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdstoi",
        0x79,
        0x31,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdsqrts",
        0x79,
        0x35,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdadds",
        0x79,
        0x36,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdsubs",
        0x79,
        0x37,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdmuls",
        0x79,
        0x38,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfddivs",
        0x79,
        0x39,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdcmps",
        0x79,
        0x3A,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fcc),
    ),
    fd!(
        "nfdmadds",
        0x79,
        0x3B,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdmas",
        0x79,
        0x3C,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdmss",
        0x79,
        0x3D,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdsads",
        0x79,
        0x3E,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "nfdmulcs",
        0x79,
        0x3F,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    // 8.1 Floating-Point Double (op = 0x7A)
    fd!(
        "fitod",
        0x7A,
        0x00,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdtoi",
        0x7A,
        0x01,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmovd",
        0x7A,
        0x02,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fnegd",
        0x7A,
        0x03,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fabsd",
        0x7A,
        0x04,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fsqrtd",
        0x7A,
        0x05,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "faddd",
        0x7A,
        0x06,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fsubd",
        0x7A,
        0x07,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmuld",
        0x7A,
        0x08,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fdivd",
        0x7A,
        0x09,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fcmpd",
        0x7A,
        0x0A,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fcc),
    ),
    fd!(
        "fmaddd",
        0x7A,
        0x0B,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmsubd",
        0x7A,
        0x0C,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmad",
        0x7A,
        0x0E,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "fmsd",
        0x7A,
        0x0F,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    // 8.2 Media SIMD (op = 0x78)
    fd!(
        "mqxmachs",
        0x78,
        0x00,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqxmacxhs",
        0x78,
        0x01,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqmacxhs",
        0x78,
        0x02,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "maddaccs",
        0x78,
        0x04,
        Form::Ope2Ik(RegClass::Acc, RegClass::Acc),
    ),
    fd!(
        "msubaccs",
        0x78,
        0x05,
        Form::Ope2Ik(RegClass::Acc, RegClass::Acc),
    ),
    fd!(
        "mdaddaccs",
        0x78,
        0x06,
        Form::Ope2Ik(RegClass::Acc, RegClass::Acc),
    ),
    fd!(
        "mdsubaccs",
        0x78,
        0x07,
        Form::Ope2Ik(RegClass::Acc, RegClass::Acc),
    ),
    fd!(
        "masaccs",
        0x78,
        0x08,
        Form::Ope2Ik(RegClass::Acc, RegClass::Acc),
    ),
    fd!(
        "mdasaccs",
        0x78,
        0x09,
        Form::Ope2Ik(RegClass::Acc, RegClass::Acc),
    ),
    fd!(
        "mabshs",
        0x78,
        0x0A,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!("mdrotli", 0x78, 0x0B, Form::OpeImmU(RegClass::Fr, 5)),
    fd!("mcplhi", 0x78, 0x0C, Form::OpeImmU(RegClass::Fr, 4)),
    fd!("mcpli", 0x78, 0x0D, Form::OpeImmU(RegClass::Fr, 5)),
    fd!("mdcutssi", 0x78, 0x0E, Form::OpeImmS6),
    fd!(
        "mqsaths",
        0x78,
        0x0F,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mqlclrhs",
        0x78,
        0x10,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!("mqsllhi", 0x78, 0x11, Form::OpeImmU(RegClass::Fr, 6)),
    fd!("mqsrahi", 0x78, 0x13, Form::OpeImmU(RegClass::Fr, 6)),
    fd!(
        "mqlmths",
        0x78,
        0x14,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!("mhsetlos", 0x78, 0x20, Form::MhSetS12),
    fd!("mhsetloh", 0x78, 0x21, Form::MhSetS5),
    fd!("mhsethis", 0x78, 0x22, Form::MhSetS12),
    fd!("mhsethih", 0x78, 0x23, Form::MhSetS5),
    fd!("mhdsets", 0x78, 0x24, Form::MhSetS12),
    fd!("mhdseth", 0x78, 0x25, Form::MhSetS5),
    // 8.2 Media SIMD (op = 0x7B)
    fd!(
        "mand",
        0x7B,
        0x00,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mor",
        0x7B,
        0x01,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mxor",
        0x7B,
        0x02,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!("mnot", 0x7B, 0x03, Form::Ope2Jk(RegClass::Fr, RegClass::Fr)),
    fd!("mrotli", 0x7B, 0x04, Form::OpeImmU(RegClass::Fr, 5)),
    fd!("mrotri", 0x7B, 0x05, Form::OpeImmU(RegClass::Fr, 5)),
    fd!(
        "mwcut",
        0x7B,
        0x06,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!("mwcuti", 0x7B, 0x07, Form::OpeImmU(RegClass::Fr, 5)),
    fd!(
        "maveh",
        0x7B,
        0x08,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!("msllhi", 0x7B, 0x09, Form::OpeImmU(RegClass::Fr, 6)),
    fd!("msrlhi", 0x7B, 0x0A, Form::OpeImmU(RegClass::Fr, 4)),
    fd!("msrahi", 0x7B, 0x0B, Form::OpeImmU(RegClass::Fr, 6)),
    fd!(
        "msaths",
        0x7B,
        0x0C,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "msathu",
        0x7B,
        0x0D,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mcmpsh",
        0x7B,
        0x0E,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fcc),
    ),
    fd!(
        "mcmpuh",
        0x7B,
        0x0F,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fcc),
    ),
    fd!(
        "maddhss",
        0x7B,
        0x10,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "maddhus",
        0x7B,
        0x11,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "msubhss",
        0x7B,
        0x12,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "msubhus",
        0x7B,
        0x13,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mmulhs",
        0x7B,
        0x14,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mmulhu",
        0x7B,
        0x15,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mmachs",
        0x7B,
        0x16,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mmachu",
        0x7B,
        0x17,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqaddhss",
        0x7B,
        0x18,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mqaddhus",
        0x7B,
        0x19,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mqsubhss",
        0x7B,
        0x1A,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mqsubhus",
        0x7B,
        0x1B,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mqmulhs",
        0x7B,
        0x1C,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqmulhu",
        0x7B,
        0x1D,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqmachs",
        0x7B,
        0x1E,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqmachu",
        0x7B,
        0x1F,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mcpxrs",
        0x7B,
        0x20,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mcpxru",
        0x7B,
        0x21,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mcpxis",
        0x7B,
        0x22,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mcpxiu",
        0x7B,
        0x23,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqcpxrs",
        0x7B,
        0x24,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqcpxru",
        0x7B,
        0x25,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqcpxis",
        0x7B,
        0x26,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqcpxiu",
        0x7B,
        0x27,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mmulxhs",
        0x7B,
        0x28,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mmulxhu",
        0x7B,
        0x29,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqmulxhs",
        0x7B,
        0x2A,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mqmulxhu",
        0x7B,
        0x2B,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mcut",
        0x7B,
        0x2C,
        Form::Ope3(RegClass::Acc, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mcutss",
        0x7B,
        0x2D,
        Form::Ope3(RegClass::Acc, RegClass::Fr, RegClass::Fr),
    ),
    fd!("mcuti", 0x7B, 0x2E, Form::OpeImmS6),
    fd!("mcutssi", 0x7B, 0x2F, Form::OpeImmS6),
    fd!(
        "mmrdhs",
        0x7B,
        0x30,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mmrdhu",
        0x7B,
        0x31,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Acc),
    ),
    fd!("mexpdhw", 0x7B, 0x32, Form::OpeImmU(RegClass::Fr, 1)),
    fd!("mexpdhd", 0x7B, 0x33, Form::OpeImmU(RegClass::Fr, 2)),
    fd!(
        "mpackh",
        0x7B,
        0x34,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "munpackh",
        0x7B,
        0x35,
        Form::Ope2Ik(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mdpackh",
        0x7B,
        0x36,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mdunpackh",
        0x7B,
        0x37,
        Form::Ope2Ik(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mbtoh",
        0x7B,
        0x38,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mhtob",
        0x7B,
        0x39,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mbtohe",
        0x7B,
        0x3A,
        Form::Ope2Jk(RegClass::Fr, RegClass::Fr),
    ),
    fd!("mclracc", 0x7B, 0x3B, Form::Mclracc),
    fd!(
        "mrdacc",
        0x7B,
        0x3C,
        Form::Ope2Ik(RegClass::Acc, RegClass::Fr),
    ),
    fd!(
        "mwtacc",
        0x7B,
        0x3D,
        Form::Ope2Ik(RegClass::Fr, RegClass::Acc),
    ),
    fd!(
        "mrdaccg",
        0x7B,
        0x3E,
        Form::Ope2Ik(RegClass::Accg, RegClass::Fr),
    ),
    fd!(
        "mwtaccg",
        0x7B,
        0x3F,
        Form::Ope2Ik(RegClass::Fr, RegClass::Accg),
    ),
    // 8.3 Coprocessor Operations (op = 0x7C..0x7F)
    fd!(
        "mcop1",
        0x7C,
        0x00,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!(
        "mcop2",
        0x7D,
        0x00,
        Form::Ope3(RegClass::Fr, RegClass::Fr, RegClass::Fr),
    ),
    fd!("cop1", 0x7E, 0x00, Form::Cop),
    fd!("cop2", 0x7F, 0x00, Form::Cop),
];

const ALIAS_INSNS: &[AliasDesc] = &[
    fa!("cmp", 0x00, 0x05, AliasForm::Cmp),
    fa!("cmpi", 0x15, 0, AliasForm::Cmpi),
    fa!("mov", 0x22, 0, AliasForm::MovGr),
    fa!("nop", 0x22, 0, AliasForm::Nop),
    fa!("ret", 0x0E, 0, AliasForm::RetAlias),
    fa!("ccmp", 0x59, 1, AliasForm::PredCcmp),
    fa!("cmov", 0x5A, 1, AliasForm::PredCmov),
    fa!("mnop", 0x7B, 0x3B, AliasForm::Mnop),
];

/// Total structured forms: fixed + alias tables + 14 conditional families * 16 + 2 raw fallbacks (`insn32`, `insn8`).
pub(crate) const TOTAL_INSTRUCTION_FORMS: usize =
    FIXED_INSNS.len() + ALIAS_INSNS.len() + 14 * 16 + 2;

const fn err_count() -> Error {
    Error::Malformed("frv operand count")
}

const fn err_form() -> Error {
    Error::Malformed("frv operand form")
}

const fn err_range() -> Error {
    Error::ValueOutOfRange("frv immediate")
}

const fn err_insn() -> Error {
    Error::Unsupported("frv instruction")
}

fn imm_val(op: &Operand) -> Result<i128> {
    match op {
        Operand::Immediate(Expr::Integer(v)) => Ok(*v),
        _ => Err(err_form()),
    }
}

fn imm_u(op: &Operand, bits: u8) -> Result<u32> {
    let v = imm_val(op)?;
    let max = (1_i128 << bits) - 1;
    if v < 0 || v > max {
        return Err(err_range());
    }
    Ok(u32::try_from(v).unwrap_or_default())
}

fn imm_s_val(v: i128, bits: u8) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if v < min || v > max {
        return Err(err_range());
    }
    let mask = (1_i128 << bits) - 1;
    Ok(u32::try_from(v & mask).unwrap_or_default())
}

fn imm_s(op: &Operand, bits: u8) -> Result<u32> {
    imm_s_val(imm_val(op)?, bits)
}

fn imm_disp(op: &Operand, word_bits: u8) -> Result<u32> {
    let v = imm_val(op)?;
    if (v & 3) != 0 {
        return Err(err_range());
    }
    let w = v >> 2;
    let min = -(1_i128 << (word_bits - 1));
    let max = (1_i128 << (word_bits - 1)) - 1;
    if w < min || w > max {
        return Err(err_range());
    }
    let mask = (1_i128 << word_bits) - 1;
    Ok(u32::try_from(w & mask).unwrap_or_default())
}

fn parse_reg_name(name: &str, class: RegClass) -> Option<u32> {
    let (prefix, limit) = match class {
        RegClass::Gr => {
            if name.eq_ignore_ascii_case("sp") {
                return Some(1);
            }
            if name.eq_ignore_ascii_case("fp") {
                return Some(2);
            }
            ("gr", 64_u32)
        }
        RegClass::Fr => ("fr", 64),
        RegClass::Cpr => ("cpr", 64),
        RegClass::Acc => ("acc", 64),
        RegClass::Accg => ("accg", 64),
        RegClass::Icc => ("icc", 4),
        RegClass::Fcc => ("fcc", 4),
        RegClass::Cc => ("cc", 8),
    };
    let lower = name.to_ascii_lowercase();
    let digits = lower.strip_prefix(prefix)?;
    let idx: u32 = digits.parse().ok()?;
    (idx < limit).then_some(idx)
}

fn reg_idx(module: &AsmModule, op: &Operand, class: RegClass) -> Result<u32> {
    let Operand::Register(r) = op else {
        return Err(err_form());
    };
    let name = module.resolve(r.name)?;
    parse_reg_name(name, class).ok_or_else(err_form)
}

fn parse_spr_name(name: &str) -> Option<u32> {
    let lower = name.to_ascii_lowercase();
    for &(num, spr) in SINGLE_SPRS {
        if lower == spr {
            return Some(u32::from(num));
        }
    }
    for &(base, count, prefix) in INDEXED_SPRS {
        if let Some(digits) = lower.strip_prefix(prefix)
            && let Ok(offset) = digits.parse::<u16>()
            && offset < count
        {
            return Some(u32::from(base + offset));
        }
    }
    None
}

fn spr_idx(module: &AsmModule, op: &Operand) -> Result<u32> {
    match op {
        Operand::Register(r) => {
            let name = module.resolve(r.name)?;
            parse_spr_name(name).ok_or_else(err_form)
        }
        Operand::Immediate(_) => imm_u(op, 12),
        _ => Err(err_form()),
    }
}

fn mem_idx(module: &AsmModule, op: &Operand) -> Result<(u32, u32)> {
    let Operand::Memory(m) = op else {
        return Err(err_form());
    };
    if m.scale != 1 || m.displacement.is_some() {
        return Err(err_form());
    }
    let (Some(base), Some(index)) = (&m.base, &m.index) else {
        return Err(err_form());
    };
    let b = parse_reg_name(module.resolve(base.name)?, RegClass::Gr).ok_or_else(err_form)?;
    let i = parse_reg_name(module.resolve(index.name)?, RegClass::Gr).ok_or_else(err_form)?;
    Ok((b, i))
}

fn mem_disp(module: &AsmModule, op: &Operand) -> Result<(u32, u32)> {
    let Operand::Memory(m) = op else {
        return Err(err_form());
    };
    if m.scale != 1 || m.index.is_some() {
        return Err(err_form());
    }
    let (Some(base), Some(Expr::Integer(disp))) = (&m.base, &m.displacement) else {
        return Err(err_form());
    };
    let b = parse_reg_name(module.resolve(base.name)?, RegClass::Gr).ok_or_else(err_form)?;
    let s12 = imm_s(&Operand::Immediate(Expr::Integer(*disp)), 12)?;
    Ok((b, s12))
}

fn cc_check_dst(module: &AsmModule, op: &Operand, is_fp: bool) -> Result<u32> {
    let cc = reg_idx(module, op, RegClass::Cc)?;
    if is_fp {
        if cc > 3 {
            return Err(err_form());
        }
        Ok(cc)
    } else {
        if cc < 4 {
            return Err(err_form());
        }
        Ok(cc - 4)
    }
}

fn pack_word(p_bit: u32, rk: u32, op: u8, ri: u32, ope: u32, rj: u32) -> u32 {
    p_bit | (rk << 25) | (u32::from(op) << 18) | (ri << 12) | (ope << 6) | rj
}

fn pack_pred(p_bit: u32, rk: u32, op: u8, ri: u32, pred: (u32, u32, u8), rj: u32) -> u32 {
    let (cc, hint, op2) = pred;
    pack_word(
        p_bit,
        rk,
        op,
        ri,
        (cc << 3) | (hint << 2) | u32::from(op2),
        rj,
    )
}

fn cond_index(table: &[&str; 16], suffix: &str) -> Option<u32> {
    table
        .iter()
        .position(|&c| c == suffix)
        .map(|i| u32::try_from(i).unwrap_or_default())
}

#[derive(Clone, Copy)]
enum CondFamily {
    B,
    Fb,
    Blr,
    Bclr,
    Fblr,
    Fcblr,
    T,
    Ft,
    Ti,
    Fti,
    Ck,
    Fck,
    Cck,
    Cfck,
}

fn parse_cond_mnemonic(base: &str) -> Option<(CondFamily, u32)> {
    if let Some(mid) = base.strip_prefix("fcb").and_then(|s| s.strip_suffix("lr"))
        && let Some(c) = cond_index(&FCONDS, mid)
    {
        return Some((CondFamily::Fcblr, c));
    }
    if let Some(mid) = base.strip_prefix("fb").and_then(|s| s.strip_suffix("lr"))
        && let Some(c) = cond_index(&FCONDS, mid)
    {
        return Some((CondFamily::Fblr, c));
    }
    if let Some(mid) = base.strip_prefix("bc").and_then(|s| s.strip_suffix("lr"))
        && let Some(c) = cond_index(&ICONDS, mid)
    {
        return Some((CondFamily::Bclr, c));
    }
    if let Some(mid) = base.strip_prefix('b').and_then(|s| s.strip_suffix("lr"))
        && let Some(c) = cond_index(&ICONDS, mid)
    {
        return Some((CondFamily::Blr, c));
    }
    if let Some(cc) = base.strip_prefix("fb")
        && let Some(c) = cond_index(&FCONDS, cc)
    {
        return Some((CondFamily::Fb, c));
    }
    if let Some(cc) = base.strip_prefix('b')
        && let Some(c) = cond_index(&ICONDS, cc)
    {
        return Some((CondFamily::B, c));
    }
    if let Some(cc) = base.strip_prefix("fti")
        && let Some(c) = cond_index(&FCONDS, cc)
    {
        return Some((CondFamily::Fti, c));
    }
    if let Some(cc) = base.strip_prefix("ti")
        && let Some(c) = cond_index(&ICONDS, cc)
    {
        return Some((CondFamily::Ti, c));
    }
    if let Some(cc) = base.strip_prefix("ft")
        && let Some(c) = cond_index(&FCONDS, cc)
    {
        return Some((CondFamily::Ft, c));
    }
    if let Some(cc) = base.strip_prefix('t')
        && let Some(c) = cond_index(&ICONDS, cc)
    {
        return Some((CondFamily::T, c));
    }
    if let Some(cc) = base.strip_prefix("cfck")
        && let Some(c) = cond_index(&FCONDS, cc)
    {
        return Some((CondFamily::Cfck, c));
    }
    if let Some(cc) = base.strip_prefix("cck")
        && let Some(c) = cond_index(&ICONDS, cc)
    {
        return Some((CondFamily::Cck, c));
    }
    if let Some(cc) = base.strip_prefix("fck")
        && let Some(c) = cond_index(&FCONDS, cc)
    {
        return Some((CondFamily::Fck, c));
    }
    if let Some(cc) = base.strip_prefix("ck")
        && let Some(c) = cond_index(&ICONDS, cc)
    {
        return Some((CondFamily::Ck, c));
    }
    None
}

#[expect(
    clippy::too_many_lines,
    reason = "central fixed-format instruction encoder dispatching across FR-V opcode forms"
)]
fn encode_fixed(module: &AsmModule, desc: FixedDesc, ops: &[Operand], p_bit: u32) -> Result<u32> {
    let op = desc.op;
    let sub = desc.sub;
    match desc.form {
        Form::Alu3Gr => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            let rk = reg_idx(module, c, RegClass::Gr)?;
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), rj))
        }
        Form::Alu3GrIcc => {
            let [a, b, c, d] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            let rk = reg_idx(module, c, RegClass::Gr)?;
            let icc = reg_idx(module, d, RegClass::Icc)?;
            Ok(pack_word(
                p_bit,
                rk,
                op,
                ri,
                (icc << 4) | u32::from(sub),
                rj,
            ))
        }
        Form::Alu2GrIcc => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            let icc = reg_idx(module, c, RegClass::Icc)?;
            Ok(pack_word(p_bit, 0, op, ri, (icc << 4) | u32::from(sub), rj))
        }
        Form::Alu2GrJk => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let rj = reg_idx(module, a, RegClass::Gr)?;
            let rk = reg_idx(module, b, RegClass::Gr)?;
            Ok(pack_word(p_bit, rk, op, 0, u32::from(sub), rj))
        }
        Form::Alu2GrIj => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            Ok(pack_word(p_bit, 0, op, ri, u32::from(sub), rj))
        }
        Form::ImmS12Gr => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let s12 = imm_s(b, 12)?;
            let rk = reg_idx(module, c, RegClass::Gr)?;
            Ok(p_bit | (rk << 25) | (u32::from(op) << 18) | (ri << 12) | s12)
        }
        Form::ImmS10GrIcc => {
            let [a, b, c, d] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let s10 = imm_s(b, 10)?;
            let rk = reg_idx(module, c, RegClass::Gr)?;
            let icc = reg_idx(module, d, RegClass::Icc)?;
            Ok(p_bit | (rk << 25) | (u32::from(op) << 18) | (ri << 12) | (icc << 10) | s10)
        }
        Form::SetU16 => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let u16v = imm_u(a, 16)?;
            let rk = reg_idx(module, b, RegClass::Gr)?;
            Ok(p_bit | (rk << 25) | (u32::from(op) << 18) | u16v)
        }
        Form::SetS16 => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let raw = imm_val(a)?;
            let wrapped = if (0xFFFF_8000_i128..=0xFFFF_FFFF_i128).contains(&raw) {
                raw - (1_i128 << 32)
            } else {
                raw
            };
            let s16v = imm_s_val(wrapped, 16)?;
            let rk = reg_idx(module, b, RegClass::Gr)?;
            Ok(p_bit | (rk << 25) | (u32::from(op) << 18) | s16v)
        }
        Form::LdIdx(rc) => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let (ri, rj) = mem_idx(module, a)?;
            let rk = reg_idx(module, b, rc)?;
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), rj))
        }
        Form::StIdx(rc) => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let rk = reg_idx(module, a, rc)?;
            let (ri, rj) = mem_idx(module, b)?;
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), rj))
        }
        Form::LdImm(rc) => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let (ri, s12) = mem_disp(module, a)?;
            let rk = reg_idx(module, b, rc)?;
            Ok(p_bit | (rk << 25) | (u32::from(op) << 18) | (ri << 12) | s12)
        }
        Form::StImm(rc) => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let rk = reg_idx(module, a, rc)?;
            let (ri, s12) = mem_disp(module, b)?;
            Ok(p_bit | (rk << 25) | (u32::from(op) << 18) | (ri << 12) | s12)
        }
        Form::MemIdxOnly => {
            let [a] = ops else {
                return Err(err_count());
            };
            let (ri, rj) = mem_idx(module, a)?;
            Ok(pack_word(p_bit, 0, op, ri, u32::from(sub), rj))
        }
        Form::MemIdxU1 => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let (ri, rj) = mem_idx(module, a)?;
            let u1v = imm_u(b, 1)?;
            Ok(pack_word(p_bit, u1v, op, ri, u32::from(sub), rj))
        }
        Form::MovGs => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let rj = reg_idx(module, a, RegClass::Gr)?;
            let spr = spr_idx(module, b)?;
            Ok(pack_word(
                p_bit,
                spr >> 6,
                op,
                spr & 0x3F,
                u32::from(sub),
                rj,
            ))
        }
        Form::MovSg => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let spr = spr_idx(module, a)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            Ok(pack_word(
                p_bit,
                spr >> 6,
                op,
                spr & 0x3F,
                u32::from(sub),
                rj,
            ))
        }
        Form::MovFg => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let rk = reg_idx(module, a, RegClass::Fr)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            Ok(pack_word(p_bit, rk, op, 0, u32::from(sub), rj))
        }
        Form::MovGf => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let rj = reg_idx(module, a, RegClass::Gr)?;
            let rk = reg_idx(module, b, RegClass::Fr)?;
            Ok(pack_word(p_bit, rk, op, 0, u32::from(sub), rj))
        }
        Form::Lra => {
            let [op0, op1, op2, op3, op4] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, op0, RegClass::Gr)?;
            let rk = reg_idx(module, op1, RegClass::Gr)?;
            let b5 = imm_u(op2, 1)?;
            let b4 = imm_u(op3, 1)?;
            let b3 = imm_u(op4, 1)?;
            let rj = (b5 << 5) | (b4 << 4) | (b3 << 3);
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), rj))
        }
        Form::Tlbpr => {
            let [a, b, c, d] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            let ae3 = imm_u(c, 3)?;
            let f1 = imm_u(d, 1)?;
            let rk = (ae3 << 1) | f1;
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), rj))
        }
        Form::GrGrU1 => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            let u1v = imm_u(c, 1)?;
            Ok(pack_word(p_bit, u1v, op, ri, u32::from(sub), rj))
        }
        Form::GrIOnly => {
            let [a] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            Ok(pack_word(p_bit, 0, op, ri, u32::from(sub), 0))
        }
        Form::ZeroOp => {
            if !ops.is_empty() {
                return Err(err_count());
            }
            Ok(pack_word(p_bit, 0, op, 0, u32::from(sub), 0))
        }
        Form::Rei => {
            let [a] = ops else {
                return Err(err_count());
            };
            let u4v = imm_u(a, 4)?;
            Ok(p_bit | (u32::from(op) << 18) | (u4v << 12))
        }
        Form::Rett => {
            let [a] = ops else {
                return Err(err_count());
            };
            let u1v = imm_u(a, 1)?;
            Ok(p_bit | (u1v << 25) | (u32::from(op) << 18))
        }
        Form::Call24 => {
            let [a] = ops else {
                return Err(err_count());
            };
            let w24 = imm_disp(a, 24)?;
            Ok(p_bit | (((w24 >> 18) & 0x3F) << 25) | (u32::from(op) << 18) | (w24 & 0x3_FFFF))
        }
        Form::JmpIdx => {
            let [a] = ops else {
                return Err(err_count());
            };
            let (ri, rj) = mem_idx(module, a)?;
            Ok(pack_word(p_bit, u32::from(sub), op, ri, 0, rj))
        }
        Form::JmpImm => {
            let [a] = ops else {
                return Err(err_count());
            };
            let (ri, s12) = mem_disp(module, a)?;
            Ok(p_bit | (u32::from(sub) << 25) | (u32::from(op) << 18) | (ri << 12) | s12)
        }
        Form::Bctrlr => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let u1v = imm_u(a, 1)?;
            let hint2 = imm_u(b, 2)?;
            Ok(p_bit | (u32::from(op) << 18) | (hint2 << 16) | 0x2000 | (u1v << 12))
        }
        Form::RegKOnly(rc) => {
            let [a] = ops else {
                return Err(err_count());
            };
            let rk = reg_idx(module, a, rc)?;
            Ok(pack_word(p_bit, rk, op, 0, u32::from(sub), 0))
        }
        Form::Cr3 => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ci = reg_idx(module, a, RegClass::Cc)?;
            let cj = reg_idx(module, b, RegClass::Cc)?;
            let ck = reg_idx(module, c, RegClass::Cc)?;
            Ok(pack_word(p_bit, ck, op, ci, u32::from(sub), cj))
        }
        Form::Cr2 => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let cj = reg_idx(module, a, RegClass::Cc)?;
            let ck = reg_idx(module, b, RegClass::Cc)?;
            Ok(pack_word(p_bit, ck, op, 0, u32::from(sub), cj))
        }
        Form::Pred3(c1, c2, c3) => {
            let [op0, op1, op2, op3, op4] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, op0, c1)?;
            let rj = reg_idx(module, op1, c2)?;
            let rk = reg_idx(module, op2, c3)?;
            let cc = reg_idx(module, op3, RegClass::Cc)?;
            let hint = imm_u(op4, 1)?;
            Ok(pack_pred(p_bit, rk, op, ri, (cc, hint, sub), rj))
        }
        Form::Pred2Jk(c1, c2) => {
            let [op0, op1, op2, op3] = ops else {
                return Err(err_count());
            };
            let rj = reg_idx(module, op0, c1)?;
            let rk = reg_idx(module, op1, c2)?;
            let cc = reg_idx(module, op2, RegClass::Cc)?;
            let hint = imm_u(op3, 1)?;
            Ok(pack_pred(p_bit, rk, op, 0, (cc, hint, sub), rj))
        }
        Form::Pred2Kj(c1, c2) => {
            let [op0, op1, op2, op3] = ops else {
                return Err(err_count());
            };
            let rk = reg_idx(module, op0, c1)?;
            let rj = reg_idx(module, op1, c2)?;
            let cc = reg_idx(module, op2, RegClass::Cc)?;
            let hint = imm_u(op3, 1)?;
            Ok(pack_pred(p_bit, rk, op, 0, (cc, hint, sub), rj))
        }
        Form::PredLd(rc) => {
            let [op0, op1, op2, op3] = ops else {
                return Err(err_count());
            };
            let (ri, rj) = mem_idx(module, op0)?;
            let rk = reg_idx(module, op1, rc)?;
            let cc = reg_idx(module, op2, RegClass::Cc)?;
            let hint = imm_u(op3, 1)?;
            Ok(pack_pred(p_bit, rk, op, ri, (cc, hint, sub), rj))
        }
        Form::PredSt(rc) => {
            let [op0, op1, op2, op3] = ops else {
                return Err(err_count());
            };
            let rk = reg_idx(module, op0, rc)?;
            let (ri, rj) = mem_idx(module, op1)?;
            let cc = reg_idx(module, op2, RegClass::Cc)?;
            let hint = imm_u(op3, 1)?;
            Ok(pack_pred(p_bit, rk, op, ri, (cc, hint, sub), rj))
        }
        Form::PredJmp(rk_fixed) => {
            let [op0, op1, op2] = ops else {
                return Err(err_count());
            };
            let (ri, rj) = mem_idx(module, op0)?;
            let cc = reg_idx(module, op1, RegClass::Cc)?;
            let hint = imm_u(op2, 1)?;
            Ok(pack_pred(
                p_bit,
                u32::from(rk_fixed),
                op,
                ri,
                (cc, hint, sub),
                rj,
            ))
        }
        Form::PredImmU(bits) => {
            let [op0, op1, op2, op3, op4] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, op0, RegClass::Fr)?;
            let uv = imm_u(op1, bits)?;
            let rk = reg_idx(module, op2, RegClass::Fr)?;
            let cc = reg_idx(module, op3, RegClass::Cc)?;
            let hint = imm_u(op4, 1)?;
            Ok(pack_pred(p_bit, rk, op, ri, (cc, hint, sub), uv))
        }
        Form::Ope3(c1, c2, c3) => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, c1)?;
            let rj = reg_idx(module, b, c2)?;
            let rk = reg_idx(module, c, c3)?;
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), rj))
        }
        Form::Ope2Jk(c1, c2) => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let rj = reg_idx(module, a, c1)?;
            let rk = reg_idx(module, b, c2)?;
            Ok(pack_word(p_bit, rk, op, 0, u32::from(sub), rj))
        }
        Form::Ope2Ik(c1, c2) => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, c1)?;
            let rk = reg_idx(module, b, c2)?;
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), 0))
        }
        Form::OpeImmU(c1, bits) => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, c1)?;
            let uv = imm_u(b, bits)?;
            let rk = reg_idx(module, c, RegClass::Fr)?;
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), uv))
        }
        Form::OpeImmS6 => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Acc)?;
            let s6 = imm_s(b, 6)?;
            let rk = reg_idx(module, c, RegClass::Fr)?;
            Ok(pack_word(p_bit, rk, op, ri, u32::from(sub), s6))
        }
        Form::MhSetS12 => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let s12 = imm_s(a, 12)?;
            let rk = reg_idx(module, b, RegClass::Fr)?;
            Ok(pack_word(
                p_bit,
                rk,
                op,
                s12 >> 6,
                u32::from(sub),
                s12 & 0x3F,
            ))
        }
        Form::MhSetS5 => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let s5 = imm_s(a, 5)?;
            let rk = reg_idx(module, b, RegClass::Fr)?;
            Ok(pack_word(p_bit, rk, op, 0, u32::from(sub), s5))
        }
        Form::Mclracc => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let rk = reg_idx(module, a, RegClass::Acc)?;
            let u1v = imm_u(b, 1)?;
            Ok(pack_word(p_bit, rk, op, u1v << 5, u32::from(sub), 0))
        }
        Form::Cop => {
            let [a, b, c, d] = ops else {
                return Err(err_count());
            };
            let u6v = imm_u(a, 6)?;
            let ri = reg_idx(module, b, RegClass::Cpr)?;
            let rj = reg_idx(module, c, RegClass::Cpr)?;
            let rk = reg_idx(module, d, RegClass::Cpr)?;
            Ok(pack_word(p_bit, rk, op, ri, u6v, rj))
        }
    }
}

fn encode_alias(module: &AsmModule, desc: AliasDesc, ops: &[Operand], p_bit: u32) -> Result<u32> {
    let op = desc.op;
    let sub = desc.sub;
    match desc.form {
        AliasForm::Cmp => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let rj = reg_idx(module, b, RegClass::Gr)?;
            let icc = reg_idx(module, c, RegClass::Icc)?;
            Ok(pack_word(p_bit, 0, op, ri, (icc << 4) | u32::from(sub), rj))
        }
        AliasForm::Cmpi => {
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let s10 = imm_s(b, 10)?;
            let icc = reg_idx(module, c, RegClass::Icc)?;
            Ok(p_bit | (u32::from(op) << 18) | (ri << 12) | (icc << 10) | s10)
        }
        AliasForm::MovGr => {
            let [a, b] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, a, RegClass::Gr)?;
            let rk = reg_idx(module, b, RegClass::Gr)?;
            Ok(p_bit | (rk << 25) | (u32::from(op) << 18) | (ri << 12))
        }
        AliasForm::Nop => {
            if !ops.is_empty() {
                return Err(err_count());
            }
            Ok(p_bit | (u32::from(op) << 18))
        }
        AliasForm::RetAlias => {
            if !ops.is_empty() {
                return Err(err_count());
            }
            Ok(p_bit | (8 << 27) | (0x0E << 18) | (2 << 16) | 0x4000)
        }
        AliasForm::PredCcmp => {
            let [op0, op1, op2, op3] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, op0, RegClass::Gr)?;
            let rj = reg_idx(module, op1, RegClass::Gr)?;
            let cc = reg_idx(module, op2, RegClass::Cc)?;
            let hint = imm_u(op3, 1)?;
            Ok(pack_pred(p_bit, 0, op, ri, (cc, hint, sub), rj))
        }
        AliasForm::PredCmov => {
            let [op0, op1, op2, op3] = ops else {
                return Err(err_count());
            };
            let ri = reg_idx(module, op0, RegClass::Gr)?;
            let rk = reg_idx(module, op1, RegClass::Gr)?;
            let cc = reg_idx(module, op2, RegClass::Cc)?;
            let hint = imm_u(op3, 1)?;
            Ok(pack_pred(p_bit, rk, op, ri, (cc, hint, sub), 0))
        }
        AliasForm::Mnop => {
            if !ops.is_empty() {
                return Err(err_count());
            }
            Ok(pack_word(p_bit, 63, op, 1 << 5, u32::from(sub), 0))
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "conditional FR-V instruction encoder dispatching across condition families"
)]
fn encode_cond(
    module: &AsmModule,
    family: CondFamily,
    cond: u32,
    ops: &[Operand],
    p_bit: u32,
) -> Result<u32> {
    let is_fp = matches!(
        family,
        CondFamily::Fb
            | CondFamily::Fblr
            | CondFamily::Fcblr
            | CondFamily::Ft
            | CondFamily::Fti
            | CondFamily::Fck
            | CondFamily::Cfck
    );
    let cc_class = if is_fp { RegClass::Fcc } else { RegClass::Icc };
    let ra_cond = if is_fp { 0xF } else { 0x8 };
    let is_no = cond == 0;
    let is_ra = cond == ra_cond;

    match family {
        CondFamily::B | CondFamily::Fb => {
            let op = if is_fp { 0x07_u32 } else { 0x06_u32 };
            if is_no {
                if !ops.is_empty() {
                    return Err(err_count());
                }
                return Ok(p_bit | (op << 18));
            }
            if is_ra {
                let [a] = ops else {
                    return Err(err_count());
                };
                let w16 = imm_disp(a, 16)?;
                return Ok(p_bit | (cond << 27) | (op << 18) | (2 << 16) | w16);
            }
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let cc_idx = reg_idx(module, a, cc_class)?;
            let hint2 = imm_u(b, 2)?;
            let w16 = imm_disp(c, 16)?;
            Ok(p_bit | (cond << 27) | (cc_idx << 25) | (op << 18) | (hint2 << 16) | w16)
        }
        CondFamily::Blr | CondFamily::Fblr => {
            let tag = if is_fp { 0xC000_u32 } else { 0x4000_u32 };
            if is_no {
                if !ops.is_empty() {
                    return Err(err_count());
                }
                return Ok(p_bit | (0x0E << 18) | tag);
            }
            if is_ra {
                if !ops.is_empty() {
                    return Err(err_count());
                }
                return Ok(p_bit | (cond << 27) | (0x0E << 18) | (2 << 16) | tag);
            }
            let [a, b] = ops else {
                return Err(err_count());
            };
            let cc_idx = reg_idx(module, a, cc_class)?;
            let hint2 = imm_u(b, 2)?;
            Ok(p_bit | (cond << 27) | (cc_idx << 25) | (0x0E << 18) | (hint2 << 16) | tag)
        }
        CondFamily::Bclr | CondFamily::Fcblr => {
            let tag = if is_fp { 0xE000_u32 } else { 0x6000_u32 };
            if is_no {
                if !ops.is_empty() {
                    return Err(err_count());
                }
                return Ok(p_bit | (0x0E << 18) | tag);
            }
            if is_ra {
                let [a] = ops else {
                    return Err(err_count());
                };
                let u1v = imm_u(a, 1)?;
                return Ok(p_bit | (cond << 27) | (0x0E << 18) | (2 << 16) | tag | (u1v << 12));
            }
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let cc_idx = reg_idx(module, a, cc_class)?;
            let u1v = imm_u(b, 1)?;
            let hint2 = imm_u(c, 2)?;
            Ok(p_bit
                | (cond << 27)
                | (cc_idx << 25)
                | (0x0E << 18)
                | (hint2 << 16)
                | tag
                | (u1v << 12))
        }
        CondFamily::T | CondFamily::Ft => {
            let ope = u32::from(is_fp);
            if is_no {
                if !ops.is_empty() {
                    return Err(err_count());
                }
                return Ok(pack_word(p_bit, 0, 0x04, 0, ope, 0));
            }
            if is_ra {
                let [a, b] = ops else {
                    return Err(err_count());
                };
                let ri = reg_idx(module, a, RegClass::Gr)?;
                let rj = reg_idx(module, b, RegClass::Gr)?;
                return Ok(pack_word(p_bit, cond << 2, 0x04, ri, ope, rj));
            }
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let cc_idx = reg_idx(module, a, cc_class)?;
            let ri = reg_idx(module, b, RegClass::Gr)?;
            let rj = reg_idx(module, c, RegClass::Gr)?;
            Ok(pack_word(p_bit, (cond << 2) | cc_idx, 0x04, ri, ope, rj))
        }
        CondFamily::Ti | CondFamily::Fti => {
            let op = if is_fp { 0x1D_u32 } else { 0x1C_u32 };
            if is_no {
                if !ops.is_empty() {
                    return Err(err_count());
                }
                return Ok(p_bit | (op << 18));
            }
            if is_ra {
                let [a, b] = ops else {
                    return Err(err_count());
                };
                let ri = reg_idx(module, a, RegClass::Gr)?;
                let s12 = imm_s(b, 12)?;
                return Ok(p_bit | (cond << 27) | (op << 18) | (ri << 12) | s12);
            }
            let [a, b, c] = ops else {
                return Err(err_count());
            };
            let cc_idx = reg_idx(module, a, cc_class)?;
            let ri = reg_idx(module, b, RegClass::Gr)?;
            let s12 = imm_s(c, 12)?;
            Ok(p_bit | (cond << 27) | (cc_idx << 25) | (op << 18) | (ri << 12) | s12)
        }
        CondFamily::Ck | CondFamily::Fck => {
            let op = if is_fp { 0x09_u32 } else { 0x08_u32 };
            if is_no || is_ra {
                let [a] = ops else {
                    return Err(err_count());
                };
                let cck = cc_check_dst(module, a, is_fp)?;
                return Ok(p_bit | (cond << 27) | (cck << 25) | (op << 18));
            }
            let [a, b] = ops else {
                return Err(err_count());
            };
            let cc_idx = reg_idx(module, a, cc_class)?;
            let cck = cc_check_dst(module, b, is_fp)?;
            Ok(p_bit | (cond << 27) | (cck << 25) | (op << 18) | cc_idx)
        }
        CondFamily::Cck | CondFamily::Cfck => {
            let op2 = u8::from(is_fp);
            if is_no || is_ra {
                let [op0, op1, op2_imm] = ops else {
                    return Err(err_count());
                };
                let cck = cc_check_dst(module, op0, is_fp)?;
                let cc = reg_idx(module, op1, RegClass::Cc)?;
                let hint = imm_u(op2_imm, 1)?;
                return Ok(pack_pred(
                    p_bit,
                    (cond << 2) | cck,
                    0x6A,
                    0,
                    (cc, hint, op2),
                    0,
                ));
            }
            let [op0, op1, op2_cc, op3] = ops else {
                return Err(err_count());
            };
            let cc_idx = reg_idx(module, op0, cc_class)?;
            let cck = cc_check_dst(module, op1, is_fp)?;
            let cc = reg_idx(module, op2_cc, RegClass::Cc)?;
            let hint = imm_u(op3, 1)?;
            Ok(pack_pred(
                p_bit,
                (cond << 2) | cck,
                0x6A,
                0,
                (cc, hint, op2),
                cc_idx,
            ))
        }
    }
}

pub(crate) fn encode(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnem = module.resolve(instruction.mnemonic)?.to_ascii_lowercase();
    let ops = instruction.operands.as_slice();
    if mnem == "insn8" {
        let [op] = ops else {
            return Err(err_count());
        };
        let byte = u8::try_from(imm_u(op, 8)?).unwrap_or_default();
        return Ok(vec![byte]);
    }
    if mnem == "insn32" {
        let [op] = ops else {
            return Err(err_count());
        };
        let word = imm_u(op, 32)?;
        return Ok(word.to_be_bytes().to_vec());
    }

    let (base, packed) = match mnem.strip_suffix(".p") {
        Some(b) => (b, true),
        None => (mnem.as_str(), false),
    };
    let p_bit = if packed { 0_u32 } else { 1_u32 << 31 };

    if let Some(&desc) = FIXED_INSNS.iter().find(|d| d.mnemonic == base) {
        let word = encode_fixed(module, desc, ops, p_bit)?;
        return Ok(word.to_be_bytes().to_vec());
    }
    if let Some(&desc) = ALIAS_INSNS.iter().find(|d| d.mnemonic == base) {
        let word = encode_alias(module, desc, ops, p_bit)?;
        return Ok(word.to_be_bytes().to_vec());
    }
    if let Some((family, cond)) = parse_cond_mnemonic(base) {
        let word = encode_cond(module, family, cond, ops, p_bit)?;
        return Ok(word.to_be_bytes().to_vec());
    }
    Err(err_insn())
}

// ---------------------------------------------------------------------------
// Decoder
// ---------------------------------------------------------------------------

fn sign_ext(val: u32, bits: u8) -> i128 {
    let sign = 1_u32 << (bits - 1);
    let mask = (1_u32 << bits) - 1;
    let v = val & mask;
    if (v & sign) != 0 {
        i128::from(v) - (1_i128 << bits)
    } else {
        i128::from(v)
    }
}

fn mk_reg(module: &mut AsmModule, class: RegClass, idx: u32) -> Result<Register> {
    let prefix = match class {
        RegClass::Gr => "gr",
        RegClass::Fr => "fr",
        RegClass::Cpr => "cpr",
        RegClass::Acc => "acc",
        RegClass::Accg => "accg",
        RegClass::Icc => "icc",
        RegClass::Fcc => "fcc",
        RegClass::Cc => "cc",
    };
    let name = format!("{prefix}{idx}");
    Ok(Register {
        name: module.intern(&name)?,
        class: None,
        index: u16::try_from(idx).ok(),
    })
}

fn mk_reg_op(module: &mut AsmModule, class: RegClass, idx: u32) -> Result<Operand> {
    Ok(Operand::Register(mk_reg(module, class, idx)?))
}

fn mk_imm(val: i128) -> Operand {
    Operand::Immediate(Expr::Integer(val))
}

fn mk_mem_idx(module: &mut AsmModule, ri: u32, rj: u32) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(mk_reg(module, RegClass::Gr, ri)?),
        index: Some(mk_reg(module, RegClass::Gr, rj)?),
        scale: 1,
        displacement: None,
    }))
}

fn mk_mem_disp(module: &mut AsmModule, ri: u32, s12: i128) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(mk_reg(module, RegClass::Gr, ri)?),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(s12)),
    }))
}

fn spr_to_operand(module: &mut AsmModule, spr: u32) -> Result<Operand> {
    for &(num, name) in SINGLE_SPRS {
        if u32::from(num) == spr {
            return Ok(Operand::Register(Register {
                name: module.intern(name)?,
                class: None,
                index: Some(num),
            }));
        }
    }
    for &(base, count, prefix) in INDEXED_SPRS {
        let base32 = u32::from(base);
        let end32 = base32 + u32::from(count);
        if spr >= base32 && spr < end32 {
            let name = format!("{prefix}{}", spr - base32);
            return Ok(Operand::Register(Register {
                name: module.intern(&name)?,
                class: None,
                index: u16::try_from(spr).ok(),
            }));
        }
    }
    Ok(mk_imm(i128::from(spr)))
}

fn make_insn(
    module: &mut AsmModule,
    base: &str,
    packed: bool,
    operands: Vec<Operand>,
    bytes: &[u8],
    canonical: bool,
) -> Result<Instruction> {
    let mnem_str = if packed {
        format!("{base}.p")
    } else {
        String::from(base)
    };
    let mut insn = Instruction::new(0, module.intern(&mnem_str)?);
    insn.operands = operands;
    insn.encoding = Some(InstructionEncoding {
        bytes: bytes.to_vec(),
        canonical,
    });
    Ok(insn)
}

#[expect(
    clippy::too_many_lines,
    reason = "central fixed-format instruction decoder dispatching across FR-V opcode forms"
)]
fn decode_fixed_desc(
    module: &mut AsmModule,
    desc: FixedDesc,
    word: u32,
) -> Result<Option<Vec<Operand>>> {
    let rk = (word >> 25) & 0x3F;
    let ri = (word >> 12) & 0x3F;
    let ope = (word >> 6) & 0x3F;
    let rj = word & 0x3F;
    let cc = (word >> 9) & 0x7;
    let h = (word >> 8) & 0x1;

    match desc.form {
        Form::Alu3Gr => {
            if (ope >> 4) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Gr, ri)?,
                mk_reg_op(module, RegClass::Gr, rj)?,
                mk_reg_op(module, RegClass::Gr, rk)?,
            ]))
        }
        Form::Alu3GrIcc => Ok(Some(vec![
            mk_reg_op(module, RegClass::Gr, ri)?,
            mk_reg_op(module, RegClass::Gr, rj)?,
            mk_reg_op(module, RegClass::Gr, rk)?,
            mk_reg_op(module, RegClass::Icc, ope >> 4)?,
        ])),
        Form::Alu2GrIcc => {
            if rk != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Gr, ri)?,
                mk_reg_op(module, RegClass::Gr, rj)?,
                mk_reg_op(module, RegClass::Icc, ope >> 4)?,
            ]))
        }
        Form::Alu2GrJk => {
            if ri != 0 || (ope >> 4) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Gr, rj)?,
                mk_reg_op(module, RegClass::Gr, rk)?,
            ]))
        }
        Form::Alu2GrIj => {
            if rk != 0 || (ope >> 4) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Gr, ri)?,
                mk_reg_op(module, RegClass::Gr, rj)?,
            ]))
        }
        Form::ImmS12Gr => Ok(Some(vec![
            mk_reg_op(module, RegClass::Gr, ri)?,
            mk_imm(sign_ext(word & 0xFFF, 12)),
            mk_reg_op(module, RegClass::Gr, rk)?,
        ])),
        Form::ImmS10GrIcc => Ok(Some(vec![
            mk_reg_op(module, RegClass::Gr, ri)?,
            mk_imm(sign_ext(word & 0x3FF, 10)),
            mk_reg_op(module, RegClass::Gr, rk)?,
            mk_reg_op(module, RegClass::Icc, (word >> 10) & 3)?,
        ])),
        Form::SetU16 => {
            if ((word >> 16) & 3) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_imm(i128::from(word & 0xFFFF)),
                mk_reg_op(module, RegClass::Gr, rk)?,
            ]))
        }
        Form::SetS16 => {
            if ((word >> 16) & 3) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_imm(sign_ext(word & 0xFFFF, 16)),
                mk_reg_op(module, RegClass::Gr, rk)?,
            ]))
        }
        Form::LdIdx(rc) => Ok(Some(vec![
            mk_mem_idx(module, ri, rj)?,
            mk_reg_op(module, rc, rk)?,
        ])),
        Form::StIdx(rc) => Ok(Some(vec![
            mk_reg_op(module, rc, rk)?,
            mk_mem_idx(module, ri, rj)?,
        ])),
        Form::LdImm(rc) => Ok(Some(vec![
            mk_mem_disp(module, ri, sign_ext(word & 0xFFF, 12))?,
            mk_reg_op(module, rc, rk)?,
        ])),
        Form::StImm(rc) => Ok(Some(vec![
            mk_reg_op(module, rc, rk)?,
            mk_mem_disp(module, ri, sign_ext(word & 0xFFF, 12))?,
        ])),
        Form::MemIdxOnly => {
            if rk != 0 {
                return Ok(None);
            }
            Ok(Some(vec![mk_mem_idx(module, ri, rj)?]))
        }
        Form::MemIdxU1 => {
            if (rk >> 1) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_mem_idx(module, ri, rj)?,
                mk_imm(i128::from(rk)),
            ]))
        }
        Form::MovGs => Ok(Some(vec![
            mk_reg_op(module, RegClass::Gr, rj)?,
            spr_to_operand(module, (rk << 6) | ri)?,
        ])),
        Form::MovSg => Ok(Some(vec![
            spr_to_operand(module, (rk << 6) | ri)?,
            mk_reg_op(module, RegClass::Gr, rj)?,
        ])),
        Form::MovFg => {
            if ri != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Fr, rk)?,
                mk_reg_op(module, RegClass::Gr, rj)?,
            ]))
        }
        Form::MovGf => {
            if ri != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Gr, rj)?,
                mk_reg_op(module, RegClass::Fr, rk)?,
            ]))
        }
        Form::Lra => {
            if (rj & 0x7) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Gr, ri)?,
                mk_reg_op(module, RegClass::Gr, rk)?,
                mk_imm(i128::from((rj >> 5) & 1)),
                mk_imm(i128::from((rj >> 4) & 1)),
                mk_imm(i128::from((rj >> 3) & 1)),
            ]))
        }
        Form::Tlbpr => {
            if (rk >> 4) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Gr, ri)?,
                mk_reg_op(module, RegClass::Gr, rj)?,
                mk_imm(i128::from((rk >> 1) & 7)),
                mk_imm(i128::from(rk & 1)),
            ]))
        }
        Form::GrGrU1 => {
            if (rk >> 1) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Gr, ri)?,
                mk_reg_op(module, RegClass::Gr, rj)?,
                mk_imm(i128::from(rk)),
            ]))
        }
        Form::GrIOnly => {
            if rk != 0 || rj != 0 {
                return Ok(None);
            }
            Ok(Some(vec![mk_reg_op(module, RegClass::Gr, ri)?]))
        }
        Form::ZeroOp => {
            if rk != 0 || ri != 0 || rj != 0 {
                return Ok(None);
            }
            Ok(Some(Vec::new()))
        }
        Form::Rei => {
            if (word & 0x7E03_0FFF) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![mk_imm(i128::from((word >> 12) & 0xF))]))
        }
        Form::Rett => {
            if (word & 0x7C03_FFFF) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![mk_imm(i128::from((word >> 25) & 1))]))
        }
        Form::Call24 => {
            let w24 = (rk << 18) | (word & 0x3_FFFF);
            Ok(Some(vec![mk_imm(sign_ext(w24, 24) << 2)]))
        }
        Form::JmpIdx => {
            if ope != 0 {
                return Ok(None);
            }
            Ok(Some(vec![mk_mem_idx(module, ri, rj)?]))
        }
        Form::JmpImm => {
            let mem = mk_mem_disp(module, ri, sign_ext(word & 0xFFF, 12))?;
            Ok(Some(vec![mem]))
        }
        Form::Bctrlr => {
            if rk != 0 || (word & 0x0FFF) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_imm(i128::from((word >> 12) & 1)),
                mk_imm(i128::from((word >> 16) & 3)),
            ]))
        }
        Form::RegKOnly(rc) => {
            if ri != 0 || rj != 0 {
                return Ok(None);
            }
            Ok(Some(vec![mk_reg_op(module, rc, rk)?]))
        }
        Form::Cr3 => {
            if (rk >> 3) != 0 || (ri >> 3) != 0 || (rj >> 3) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Cc, ri)?,
                mk_reg_op(module, RegClass::Cc, rj)?,
                mk_reg_op(module, RegClass::Cc, rk)?,
            ]))
        }
        Form::Cr2 => {
            if (rk >> 3) != 0 || ri != 0 || (rj >> 3) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Cc, rj)?,
                mk_reg_op(module, RegClass::Cc, rk)?,
            ]))
        }
        Form::Pred3(c1, c2, c3) => {
            if c3 == RegClass::Fcc && (rk >> 2) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, c1, ri)?,
                mk_reg_op(module, c2, rj)?,
                mk_reg_op(module, c3, rk)?,
                mk_reg_op(module, RegClass::Cc, cc)?,
                mk_imm(i128::from(h)),
            ]))
        }
        Form::Pred2Jk(c1, c2) => {
            if ri != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, c1, rj)?,
                mk_reg_op(module, c2, rk)?,
                mk_reg_op(module, RegClass::Cc, cc)?,
                mk_imm(i128::from(h)),
            ]))
        }
        Form::Pred2Kj(c1, c2) => {
            if ri != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, c1, rk)?,
                mk_reg_op(module, c2, rj)?,
                mk_reg_op(module, RegClass::Cc, cc)?,
                mk_imm(i128::from(h)),
            ]))
        }
        Form::PredLd(rc) => Ok(Some(vec![
            mk_mem_idx(module, ri, rj)?,
            mk_reg_op(module, rc, rk)?,
            mk_reg_op(module, RegClass::Cc, cc)?,
            mk_imm(i128::from(h)),
        ])),
        Form::PredSt(rc) => Ok(Some(vec![
            mk_reg_op(module, rc, rk)?,
            mk_mem_idx(module, ri, rj)?,
            mk_reg_op(module, RegClass::Cc, cc)?,
            mk_imm(i128::from(h)),
        ])),
        Form::PredJmp(_) => Ok(Some(vec![
            mk_mem_idx(module, ri, rj)?,
            mk_reg_op(module, RegClass::Cc, cc)?,
            mk_imm(i128::from(h)),
        ])),
        Form::PredImmU(bits) => {
            if (rj >> bits) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Fr, ri)?,
                mk_imm(i128::from(rj)),
                mk_reg_op(module, RegClass::Fr, rk)?,
                mk_reg_op(module, RegClass::Cc, cc)?,
                mk_imm(i128::from(h)),
            ]))
        }
        Form::Ope3(c1, c2, c3) => {
            if c3 == RegClass::Fcc && (rk >> 2) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, c1, ri)?,
                mk_reg_op(module, c2, rj)?,
                mk_reg_op(module, c3, rk)?,
            ]))
        }
        Form::Ope2Jk(c1, c2) => {
            if ri != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, c1, rj)?,
                mk_reg_op(module, c2, rk)?,
            ]))
        }
        Form::Ope2Ik(c1, c2) => {
            if rj != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, c1, ri)?,
                mk_reg_op(module, c2, rk)?,
            ]))
        }
        Form::OpeImmU(c1, bits) => {
            if (rj >> bits) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, c1, ri)?,
                mk_imm(i128::from(rj)),
                mk_reg_op(module, RegClass::Fr, rk)?,
            ]))
        }
        Form::OpeImmS6 => Ok(Some(vec![
            mk_reg_op(module, RegClass::Acc, ri)?,
            mk_imm(sign_ext(rj, 6)),
            mk_reg_op(module, RegClass::Fr, rk)?,
        ])),
        Form::MhSetS12 => Ok(Some(vec![
            mk_imm(sign_ext((ri << 6) | rj, 12)),
            mk_reg_op(module, RegClass::Fr, rk)?,
        ])),
        Form::MhSetS5 => {
            if ri != 0 || (rj >> 5) != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_imm(sign_ext(rj, 5)),
                mk_reg_op(module, RegClass::Fr, rk)?,
            ]))
        }
        Form::Mclracc => {
            if (ri & 0x1F) != 0 || rj != 0 {
                return Ok(None);
            }
            Ok(Some(vec![
                mk_reg_op(module, RegClass::Acc, rk)?,
                mk_imm(i128::from(ri >> 5)),
            ]))
        }
        Form::Cop => Ok(Some(vec![
            mk_imm(i128::from(ope)),
            mk_reg_op(module, RegClass::Cpr, ri)?,
            mk_reg_op(module, RegClass::Cpr, rj)?,
            mk_reg_op(module, RegClass::Cpr, rk)?,
        ])),
    }
}

fn find_fixed_decode(op: u8, word: u32) -> Option<FixedDesc> {
    let rk = (word >> 25) & 0x3F;
    let ope = (word >> 6) & 0x3F;
    let op2 = (word >> 6) & 0x3;
    for &desc in FIXED_INSNS {
        if desc.op != op {
            continue;
        }
        let matches = match desc.form {
            Form::Alu3Gr | Form::Alu3GrIcc | Form::Alu2GrIcc | Form::Alu2GrJk | Form::Alu2GrIj => {
                u32::from(desc.sub) == (ope & 0xF)
            }
            Form::ImmS12Gr
            | Form::ImmS10GrIcc
            | Form::SetU16
            | Form::SetS16
            | Form::LdImm(_)
            | Form::StImm(_)
            | Form::Rei
            | Form::Rett
            | Form::Call24
            | Form::Cop => true,
            Form::JmpIdx | Form::JmpImm => u32::from(desc.sub) == rk,
            Form::Bctrlr => ((word >> 13) & 0x7) == 0b001,
            Form::Pred3(..)
            | Form::Pred2Jk(..)
            | Form::Pred2Kj(..)
            | Form::PredLd(_)
            | Form::PredSt(_)
            | Form::PredImmU(_) => u32::from(desc.sub) == op2,
            Form::PredJmp(rk_fixed) => u32::from(desc.sub) == op2 && u32::from(rk_fixed) == rk,
            _ => u32::from(desc.sub) == ope,
        };
        if matches {
            return Some(desc);
        }
    }
    None
}

fn cond_name(table: &[&'static str; 16], cond: u32) -> &'static str {
    table
        .get(usize::try_from(cond).unwrap_or(0))
        .copied()
        .unwrap_or("no")
}

#[expect(
    clippy::too_many_lines,
    reason = "conditional FR-V instruction decoder dispatching across condition families"
)]
fn decode_cond(
    module: &mut AsmModule,
    op: u8,
    word: u32,
) -> Result<Option<(String, Vec<Operand>)>> {
    let cond = (word >> 27) & 0xF;
    let cc_idx = (word >> 25) & 0x3;
    let hint2 = (word >> 16) & 0x3;
    let ri = (word >> 12) & 0x3F;
    let ope = (word >> 6) & 0x3F;
    let rj = word & 0x3F;

    match op {
        0x06 | 0x07 => {
            let is_fp = op == 0x07;
            let table = if is_fp { &FCONDS } else { &ICONDS };
            let ra = if is_fp { 0xF } else { 0x8 };
            let prefix = if is_fp { "fb" } else { "b" };
            let mnem = format!("{prefix}{}", cond_name(table, cond));
            let disp = sign_ext(word & 0xFFFF, 16) << 2;
            if cond == 0 {
                if cc_idx != 0 || hint2 != 0 || disp != 0 {
                    return Ok(None);
                }
                return Ok(Some((mnem, Vec::new())));
            }
            if cond == ra {
                if cc_idx != 0 || hint2 != 2 {
                    return Ok(None);
                }
                return Ok(Some((mnem, vec![mk_imm(disp)])));
            }
            let rc = if is_fp { RegClass::Fcc } else { RegClass::Icc };
            Ok(Some((
                mnem,
                vec![
                    mk_reg_op(module, rc, cc_idx)?,
                    mk_imm(i128::from(hint2)),
                    mk_imm(disp),
                ],
            )))
        }
        0x0E => {
            if (word & 0x0FFF) != 0 {
                return Ok(None);
            }
            let nibble = (word >> 12) & 0xF;
            let (is_fp, has_u1) = match nibble {
                0x4 => (false, false),
                0x6 | 0x7 => (false, true),
                0xC => (true, false),
                0xE | 0xF => (true, true),
                _ => return Ok(None),
            };
            let table = if is_fp { &FCONDS } else { &ICONDS };
            let ra = if is_fp { 0xF } else { 0x8 };
            let prefix = match (is_fp, has_u1) {
                (false, false) => "b",
                (false, true) => "bc",
                (true, false) => "fb",
                (true, true) => "fcb",
            };
            let mnem = format!("{prefix}{}lr", cond_name(table, cond));
            let u1v = (word >> 12) & 1;
            if cond == 0 {
                if cc_idx != 0 || hint2 != 0 || (has_u1 && u1v != 0) {
                    return Ok(None);
                }
                return Ok(Some((mnem, Vec::new())));
            }
            if cond == ra {
                if cc_idx != 0 || hint2 != 2 {
                    return Ok(None);
                }
                let ops = if has_u1 {
                    vec![mk_imm(i128::from(u1v))]
                } else {
                    Vec::new()
                };
                return Ok(Some((mnem, ops)));
            }
            let rc = if is_fp { RegClass::Fcc } else { RegClass::Icc };
            let mut ops = vec![mk_reg_op(module, rc, cc_idx)?];
            if has_u1 {
                ops.push(mk_imm(i128::from(u1v)));
            }
            ops.push(mk_imm(i128::from(hint2)));
            Ok(Some((mnem, ops)))
        }
        0x04 if ope <= 1 => {
            let is_fp = ope == 1;
            let table = if is_fp { &FCONDS } else { &ICONDS };
            let ra = if is_fp { 0xF } else { 0x8 };
            let prefix = if is_fp { "ft" } else { "t" };
            let mnem = format!("{prefix}{}", cond_name(table, cond));
            if cond == 0 {
                if cc_idx != 0 || ri != 0 || rj != 0 {
                    return Ok(None);
                }
                return Ok(Some((mnem, Vec::new())));
            }
            if cond == ra {
                if cc_idx != 0 {
                    return Ok(None);
                }
                return Ok(Some((
                    mnem,
                    vec![
                        mk_reg_op(module, RegClass::Gr, ri)?,
                        mk_reg_op(module, RegClass::Gr, rj)?,
                    ],
                )));
            }
            let rc = if is_fp { RegClass::Fcc } else { RegClass::Icc };
            Ok(Some((
                mnem,
                vec![
                    mk_reg_op(module, rc, cc_idx)?,
                    mk_reg_op(module, RegClass::Gr, ri)?,
                    mk_reg_op(module, RegClass::Gr, rj)?,
                ],
            )))
        }
        0x1C | 0x1D => {
            let is_fp = op == 0x1D;
            let table = if is_fp { &FCONDS } else { &ICONDS };
            let ra = if is_fp { 0xF } else { 0x8 };
            let prefix = if is_fp { "fti" } else { "ti" };
            let mnem = format!("{prefix}{}", cond_name(table, cond));
            let s12 = sign_ext(word & 0xFFF, 12);
            if cond == 0 {
                if cc_idx != 0 || ri != 0 || s12 != 0 {
                    return Ok(None);
                }
                return Ok(Some((mnem, Vec::new())));
            }
            if cond == ra {
                if cc_idx != 0 {
                    return Ok(None);
                }
                return Ok(Some((
                    mnem,
                    vec![mk_reg_op(module, RegClass::Gr, ri)?, mk_imm(s12)],
                )));
            }
            let rc = if is_fp { RegClass::Fcc } else { RegClass::Icc };
            Ok(Some((
                mnem,
                vec![
                    mk_reg_op(module, rc, cc_idx)?,
                    mk_reg_op(module, RegClass::Gr, ri)?,
                    mk_imm(s12),
                ],
            )))
        }
        0x08 | 0x09 => {
            if (word & 0x0003_FFFC) != 0 {
                return Ok(None);
            }
            let is_fp = op == 0x09;
            let table = if is_fp { &FCONDS } else { &ICONDS };
            let ra = if is_fp { 0xF } else { 0x8 };
            let prefix = if is_fp { "fck" } else { "ck" };
            let mnem = format!("{prefix}{}", cond_name(table, cond));
            let cck_reg = if is_fp { cc_idx } else { cc_idx + 4 };
            let src_cc = word & 0x3;
            if cond == 0 || cond == ra {
                if src_cc != 0 {
                    return Ok(None);
                }
                return Ok(Some((
                    mnem,
                    vec![mk_reg_op(module, RegClass::Cc, cck_reg)?],
                )));
            }
            let rc = if is_fp { RegClass::Fcc } else { RegClass::Icc };
            Ok(Some((
                mnem,
                vec![
                    mk_reg_op(module, rc, src_cc)?,
                    mk_reg_op(module, RegClass::Cc, cck_reg)?,
                ],
            )))
        }
        0x6A if (ope & 3) <= 1 => {
            if ri != 0 || (rj >> 2) != 0 {
                return Ok(None);
            }
            let is_fp = (ope & 3) == 1;
            let table = if is_fp { &FCONDS } else { &ICONDS };
            let ra = if is_fp { 0xF } else { 0x8 };
            let prefix = if is_fp { "cfck" } else { "cck" };
            let mnem = format!("{prefix}{}", cond_name(table, cond));
            let cck_reg = if is_fp { cc_idx } else { cc_idx + 4 };
            let pred_cc = (word >> 9) & 0x7;
            let h = (word >> 8) & 0x1;
            let src_cc = rj & 0x3;
            if cond == 0 || cond == ra {
                if src_cc != 0 {
                    return Ok(None);
                }
                return Ok(Some((
                    mnem,
                    vec![
                        mk_reg_op(module, RegClass::Cc, cck_reg)?,
                        mk_reg_op(module, RegClass::Cc, pred_cc)?,
                        mk_imm(i128::from(h)),
                    ],
                )));
            }
            let rc = if is_fp { RegClass::Fcc } else { RegClass::Icc };
            Ok(Some((
                mnem,
                vec![
                    mk_reg_op(module, rc, src_cc)?,
                    mk_reg_op(module, RegClass::Cc, cck_reg)?,
                    mk_reg_op(module, RegClass::Cc, pred_cc)?,
                    mk_imm(i128::from(h)),
                ],
            )))
        }
        _ => Ok(None),
    }
}

pub(crate) fn decode(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let Some(&b0) = bytes.first() else {
        return Ok(None);
    };
    let Some((&raw, _)) = bytes.split_first_chunk::<4>() else {
        let ops = vec![mk_imm(i128::from(b0))];
        let insn = make_insn(module, "insn8", false, ops, &[b0], false)?;
        return Ok(Some((insn, 1)));
    };

    let word = u32::from_be_bytes(raw);
    let packed = (word >> 31) == 0;
    let op = u8::try_from((word >> 18) & 0x7F).unwrap_or(0);

    if let Some(desc) = find_fixed_decode(op, word)
        && let Some(ops) = decode_fixed_desc(module, desc, word)?
    {
        let insn = make_insn(module, desc.mnemonic, packed, ops, &raw, true)?;
        return Ok(Some((insn, 4)));
    }
    if let Some((mnem, ops)) = decode_cond(module, op, word)? {
        let insn = make_insn(module, &mnem, packed, ops, &raw, true)?;
        return Ok(Some((insn, 4)));
    }

    let ops = vec![mk_imm(i128::from(word))];
    let insn = make_insn(module, "insn32", false, ops, &raw, false)?;
    Ok(Some((insn, 4)))
}

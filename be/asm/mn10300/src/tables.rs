//! Compact encoding and decoding tables for MN10300 / AM30 / AM33 / `AM33_2`.

/// Short branch conditions (`0xC0..=0xCA`) and hardware loop conditions (`0xD0..=0xDA` / `0xF7 0xE0`).
pub const CC_SHORT: [&str; 11] = [
    "lt", "gt", "ge", "le", "cs", "hi", "cc", "ls", "eq", "ne", "ra",
];

/// Extended branch conditions (`0xF8 0xE8..=0xEB`).
pub const CC_EXT: [&str; 4] = ["bvc", "bvs", "bnc", "bns"];

/// `AM33_2` FPU condition suffixes (`fcc = 0..=13`, used by `fb<cc>` and `fl<cc>`).
pub const FPU_CC: [&str; 14] = [
    "eq", "ne", "gt", "ge", "lt", "le", "uo", "lg", "leg", "ug", "uge", "ul", "ule", "ue",
];

/// Immediate payload kind for AM33 unified ALU / MAC instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImmKind {
    Signed8_24_32,
    Unsigned8_24_32,
    Unsigned8Only,
    Imm32Only,
}

/// Multi-register form kind for AM33 unified ALU / MAC instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultiReg {
    None,
    Three(u8),
    Four(u8),
}

/// Metadata for an AM33 unified ALU / MAC / DSP operation.
#[derive(Debug, Clone, Copy)]
pub struct Am33Op {
    pub mnemonic: &'static str,
    pub op2: Option<u8>,
    pub op_imm: Option<(u8, ImmKind)>,
    pub multi: MultiReg,
    pub unary_only: bool,
    pub allows_unary: bool,
}

pub const AM33_OPS: &[Am33Op] = &[
    Am33Op {
        mnemonic: "mov",
        op2: Some(0x08),
        op_imm: Some((0x08, ImmKind::Signed8_24_32)),
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "movu",
        op2: None,
        op_imm: Some((0x18, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "ext",
        op2: Some(0x18),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: true,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "extb",
        op2: Some(0x28),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "extbu",
        op2: Some(0x38),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "exth",
        op2: Some(0x48),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "exthu",
        op2: Some(0x58),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "clr",
        op2: Some(0x68),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: true,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "add",
        op2: Some(0x78),
        op_imm: Some((0x78, ImmKind::Signed8_24_32)),
        multi: MultiReg::Three(0x7C),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "addc",
        op2: Some(0x88),
        op_imm: Some((0x88, ImmKind::Signed8_24_32)),
        multi: MultiReg::Three(0x8C),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "sub",
        op2: Some(0x98),
        op_imm: Some((0x98, ImmKind::Signed8_24_32)),
        multi: MultiReg::Three(0x9C),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "subc",
        op2: Some(0xA8),
        op_imm: Some((0xA8, ImmKind::Signed8_24_32)),
        multi: MultiReg::Three(0xAC),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "inc",
        op2: Some(0xB8),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: true,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "inc4",
        op2: Some(0xC8),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: true,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "cmp",
        op2: Some(0xD8),
        op_imm: Some((0xD8, ImmKind::Signed8_24_32)),
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "and",
        op2: Some(0x09),
        op_imm: Some((0x09, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Three(0x0D),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "or",
        op2: Some(0x19),
        op_imm: Some((0x19, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Three(0x1D),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "xor",
        op2: Some(0x29),
        op_imm: Some((0x29, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Three(0x2D),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "not",
        op2: Some(0x39),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: true,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "asr",
        op2: Some(0x49),
        op_imm: Some((0x49, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Three(0x4D),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "lsr",
        op2: Some(0x59),
        op_imm: Some((0x59, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Three(0x5D),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "asl",
        op2: Some(0x69),
        op_imm: Some((0x69, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Three(0x6D),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "asl2",
        op2: Some(0x79),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: true,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "ror",
        op2: Some(0x89),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: true,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "rol",
        op2: Some(0x99),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: true,
        allows_unary: true,
    },
    Am33Op {
        mnemonic: "mul",
        op2: Some(0xA9),
        op_imm: Some((0xA9, ImmKind::Signed8_24_32)),
        multi: MultiReg::Four(0xAD),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "mulu",
        op2: Some(0xB9),
        op_imm: Some((0xB9, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Four(0xBD),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "div",
        op2: Some(0xC9),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "divu",
        op2: Some(0xD9),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "btst",
        op2: None,
        op_imm: Some((0xE9, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "mac",
        op2: Some(0x0B),
        op_imm: Some((0x0B, ImmKind::Signed8_24_32)),
        multi: MultiReg::Four(0x0F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "macu",
        op2: Some(0x1B),
        op_imm: Some((0x1B, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Four(0x1F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "macb",
        op2: Some(0x2B),
        op_imm: Some((0x2B, ImmKind::Signed8_24_32)),
        multi: MultiReg::Three(0x2F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "macbu",
        op2: Some(0x3B),
        op_imm: Some((0x3B, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Three(0x3F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "mach",
        op2: Some(0x4B),
        op_imm: Some((0x4B, ImmKind::Signed8_24_32)),
        multi: MultiReg::Four(0x4F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "machu",
        op2: Some(0x5B),
        op_imm: Some((0x5B, ImmKind::Unsigned8_24_32)),
        multi: MultiReg::Four(0x5F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "dmach",
        op2: Some(0x6B),
        op_imm: Some((0x6B, ImmKind::Imm32Only)),
        multi: MultiReg::Three(0x6F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "dmachu",
        op2: Some(0x7B),
        op_imm: Some((0x7B, ImmKind::Imm32Only)),
        multi: MultiReg::Three(0x7F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "dmulh",
        op2: Some(0x8B),
        op_imm: Some((0x8B, ImmKind::Imm32Only)),
        multi: MultiReg::Four(0x8F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "dmulhu",
        op2: Some(0x9B),
        op_imm: Some((0x9B, ImmKind::Imm32Only)),
        multi: MultiReg::Four(0x9F),
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "sat16",
        op2: Some(0xAB),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "mcste",
        op2: Some(0xBB),
        op_imm: Some((0xBB, ImmKind::Unsigned8Only)),
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "swap",
        op2: Some(0xCB),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "swaph",
        op2: Some(0xDB),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "swhw",
        op2: Some(0xEB),
        op_imm: None,
        multi: MultiReg::None,
        unary_only: false,
        allows_unary: false,
    },
    Am33Op {
        mnemonic: "bsch",
        op2: Some(0xFB),
        op_imm: None,
        multi: MultiReg::Three(0xFF),
        unary_only: false,
        allows_unary: false,
    },
];

pub fn find_am33_op(mnemonic: &str) -> Option<&'static Am33Op> {
    AM33_OPS.iter().find(|entry| entry.mnemonic == mnemonic)
}

/// AM33 `0xF7` dual-issue unit operation descriptor.
#[derive(Debug, Clone, Copy)]
pub struct PairOpInfo {
    pub name: &'static str,
    pub e_reg: Option<u8>,
    pub e_imm: Option<u8>,
    pub m_reg: Option<u8>,
    pub m_imm: Option<u8>,
    pub imm_unsigned: bool,
    pub writes_dst: bool,
}

pub const PAIR_OPS: &[PairOpInfo] = &[
    PairOpInfo {
        name: "add",
        e_reg: Some(0x0),
        e_imm: Some(0x4),
        m_reg: Some(0x0),
        m_imm: Some(0x1),
        imm_unsigned: false,
        writes_dst: true,
    },
    PairOpInfo {
        name: "cmp",
        e_reg: Some(0x1),
        e_imm: Some(0x5),
        m_reg: Some(0x4),
        m_imm: Some(0x5),
        imm_unsigned: false,
        writes_dst: false,
    },
    PairOpInfo {
        name: "sub",
        e_reg: Some(0x2),
        e_imm: Some(0x6),
        m_reg: Some(0x2),
        m_imm: Some(0x3),
        imm_unsigned: false,
        writes_dst: true,
    },
    PairOpInfo {
        name: "mov",
        e_reg: Some(0x3),
        e_imm: Some(0x7),
        m_reg: Some(0x6),
        m_imm: Some(0x7),
        imm_unsigned: false,
        writes_dst: true,
    },
    PairOpInfo {
        name: "and",
        e_reg: Some(0x8),
        e_imm: None,
        m_reg: None,
        m_imm: None,
        imm_unsigned: false,
        writes_dst: true,
    },
    PairOpInfo {
        name: "dmach",
        e_reg: Some(0x9),
        e_imm: None,
        m_reg: None,
        m_imm: None,
        imm_unsigned: false,
        writes_dst: false,
    },
    PairOpInfo {
        name: "xor",
        e_reg: Some(0xA),
        e_imm: None,
        m_reg: None,
        m_imm: None,
        imm_unsigned: false,
        writes_dst: true,
    },
    PairOpInfo {
        name: "swhw",
        e_reg: Some(0xB),
        e_imm: None,
        m_reg: None,
        m_imm: None,
        imm_unsigned: false,
        writes_dst: true,
    },
    PairOpInfo {
        name: "or",
        e_reg: Some(0xC),
        e_imm: None,
        m_reg: None,
        m_imm: None,
        imm_unsigned: false,
        writes_dst: true,
    },
    PairOpInfo {
        name: "sat16",
        e_reg: Some(0xD),
        e_imm: None,
        m_reg: None,
        m_imm: None,
        imm_unsigned: false,
        writes_dst: true,
    },
    PairOpInfo {
        name: "asr",
        e_reg: None,
        e_imm: None,
        m_reg: Some(0x8),
        m_imm: Some(0x9),
        imm_unsigned: true,
        writes_dst: true,
    },
    PairOpInfo {
        name: "lsr",
        e_reg: None,
        e_imm: None,
        m_reg: Some(0xA),
        m_imm: Some(0xB),
        imm_unsigned: true,
        writes_dst: true,
    },
    PairOpInfo {
        name: "asl",
        e_reg: None,
        e_imm: None,
        m_reg: Some(0xC),
        m_imm: Some(0xD),
        imm_unsigned: true,
        writes_dst: true,
    },
];

pub fn find_pair_op(name: &str) -> Option<&'static PairOpInfo> {
    PAIR_OPS.iter().find(|entry| entry.name == name)
}

/// FPU binary arithmetic ops (`fadd`, `fsub`, `fmul`, `fdiv`).
pub const FPU_BIN_OPS: [(&str, u8); 4] = [
    ("fadd", 0x60),
    ("fsub", 0x64),
    ("fmul", 0x70),
    ("fdiv", 0x74),
];

/// FPU 4-reg FMA ops (`fmadd`, `fmsub`, `fnmadd`, `fnmsub`).
pub const FPU_FMA_OPS: [(&str, u8); 4] = [
    ("fmadd", 0x80),
    ("fmsub", 0x84),
    ("fnmadd", 0x90),
    ("fnmsub", 0x94),
];

/// FPU unary ops `(mnemonic, f9_base, fb_base)`.
pub const FPU_UNARY_OPS: [(&str, u8, u8); 4] = [
    ("fabs", 0x44, 0x44),
    ("fneg", 0x46, 0x46),
    ("frsqrt", 0x50, 0x50),
    ("fsqrt", 0x52, 0x54),
];

//! Register classification, encoding hints, and immediate range helpers for MN10300.

use stratum_asm::{AsmModule, Error, Expr, MemoryOperand, Operand, Register, Result};

/// Encoding width/prefix hint stored in `Instruction::opcode`.
///
/// `Auto` (`0`) selects the canonical shortest encoding for the instruction operands.
/// Nonzero hints preserve the exact decoded wire format across cache-free round-trips.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Hint {
    Auto = 0,
    Base = 1,
    Wide16 = 2,
    Wide32 = 3,
    PrefixF0 = 4,
    PrefixF1 = 5,
    PrefixF2 = 6,
    PrefixF3 = 7,
    PrefixF4 = 8,
    PrefixF5 = 9,
    PrefixF6 = 10,
    PrefixF8 = 11,
    PrefixFA = 12,
    PrefixFC = 13,
    PrefixF9 = 14,
    PrefixFB = 15,
    PrefixFD = 16,
    PrefixFE = 17,
}

impl Hint {
    pub const fn from_opcode(opcode: u32) -> Result<Self> {
        match opcode {
            0 => Ok(Self::Auto),
            1 => Ok(Self::Base),
            2 => Ok(Self::Wide16),
            3 => Ok(Self::Wide32),
            4 => Ok(Self::PrefixF0),
            5 => Ok(Self::PrefixF1),
            6 => Ok(Self::PrefixF2),
            7 => Ok(Self::PrefixF3),
            8 => Ok(Self::PrefixF4),
            9 => Ok(Self::PrefixF5),
            10 => Ok(Self::PrefixF6),
            11 => Ok(Self::PrefixF8),
            12 => Ok(Self::PrefixFA),
            13 => Ok(Self::PrefixFC),
            14 => Ok(Self::PrefixF9),
            15 => Ok(Self::PrefixFB),
            16 => Ok(Self::PrefixFD),
            17 => Ok(Self::PrefixFE),
            _ => Err(Error::Unsupported("instruction opcode hint")),
        }
    }

    pub const fn allows(self, expected: Self) -> bool {
        matches!(self, Self::Auto) || (self as u32) == (expected as u32)
    }
}

/// Unified MN10300 / AM30 / AM33 / `AM33_2` register classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reg {
    /// Unified 4-bit GPR: `0..=7` (`e0..e7`/`r0..r7`), `8..=11` (`a0..a3`/`r8..r11`),
    /// `12..=15` (`d0..d3`/`r12..r15`).
    Gpr(u8),
    /// Stack pointer (`sp` / `xr0`).
    Sp,
    /// User stack pointer (`usp`, AM33 `movm` / `mov`).
    Usp,
    /// System stack pointer (`ssp`).
    Ssp,
    /// Monitor stack pointer (`msp`).
    Msp,
    /// Program counter (`pc`, source of `mov pc, aN`).
    Pc,
    /// AM30 multiply/divide register (`mdr`).
    Mdr,
    /// AM30 processor status word (`psw`).
    Psw,
    /// AM30 extended processor status word (`epsw`).
    Epsw,
    /// AM33 extended special register `xr1..=xr3` (`mdrq`=1, `mcrh`=2, `mcrl`=3).
    Xr(u8),
    /// `AM33_2` single-precision FPU register `fs0..fs31` (`0..=31`).
    Fs(u8),
    /// `AM33_2` double-precision FPU register `fd0..fd30` (even `0..=30`).
    Fd(u8),
    /// `AM33_2` FPU control register (`fpcr`).
    Fpcr,
}

impl Reg {
    pub const fn d_idx(self) -> Option<u8> {
        match self {
            Self::Gpr(r) if r >= 12 => Some(r - 12),
            _ => None,
        }
    }

    pub const fn a_idx(self) -> Option<u8> {
        match self {
            Self::Gpr(r) if r >= 8 && r < 12 => Some(r - 8),
            _ => None,
        }
    }

    pub const fn e_idx(self) -> Option<u8> {
        match self {
            Self::Gpr(r) if r < 8 => Some(r),
            _ => None,
        }
    }

    pub const fn gpr_idx(self) -> Option<u8> {
        match self {
            Self::Gpr(r) => Some(r),
            _ => None,
        }
    }

    pub const fn xr_idx(self) -> Option<u8> {
        match self {
            Self::Sp => Some(0),
            Self::Xr(x) => Some(x),
            _ => None,
        }
    }
}

pub fn parse_reg(module: &AsmModule, reg: &Register) -> Result<Reg> {
    let name = module.resolve(reg.name)?;
    parse_reg_name(name).ok_or(Error::Malformed("unknown register"))
}

pub fn parse_reg_name(name: &str) -> Option<Reg> {
    let bytes = name.as_bytes();
    match name {
        "sp" | "xr0" => return Some(Reg::Sp),
        "usp" => return Some(Reg::Usp),
        "ssp" => return Some(Reg::Ssp),
        "msp" => return Some(Reg::Msp),
        "pc" => return Some(Reg::Pc),
        "mdr" => return Some(Reg::Mdr),
        "psw" => return Some(Reg::Psw),
        "epsw" => return Some(Reg::Epsw),
        "mdrq" | "xr1" => return Some(Reg::Xr(1)),
        "mcrh" | "xr2" => return Some(Reg::Xr(2)),
        "mcrl" | "xr3" => return Some(Reg::Xr(3)),
        "fpcr" => return Some(Reg::Fpcr),
        _ => {}
    }
    if let Some(rest) = name.strip_prefix("fs") {
        let idx = parse_u8_dec(rest)?;
        return (idx < 32).then_some(Reg::Fs(idx));
    }
    if let Some(rest) = name.strip_prefix("fd") {
        let idx = parse_u8_dec(rest)?;
        return (idx < 32 && idx.is_multiple_of(2)).then_some(Reg::Fd(idx));
    }
    match bytes {
        [b'd', c] if (b'0'..=b'3').contains(c) => Some(Reg::Gpr(12 + (c - b'0'))),
        [b'a', c] if (b'0'..=b'3').contains(c) => Some(Reg::Gpr(8 + (c - b'0'))),
        [b'e', c] if (b'0'..=b'7').contains(c) => Some(Reg::Gpr(c - b'0')),
        [b'r', ..] => {
            let idx = parse_u8_dec(name.get(1..)?)?;
            (idx < 16).then_some(Reg::Gpr(idx))
        }
        _ => None,
    }
}

fn parse_u8_dec(text: &str) -> Option<u8> {
    if text.is_empty() {
        return None;
    }
    let mut val = 0_u16;
    for b in text.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u16::from(b - b'0');
        if val > 255 {
            return None;
        }
    }
    u8::try_from(val).ok()
}

pub const GPR_NAMES: [&str; 16] = [
    "e0", "e1", "e2", "e3", "e4", "e5", "e6", "e7", "a0", "a1", "a2", "a3", "d0", "d1", "d2", "d3",
];

pub const XR_NAMES: [&str; 4] = ["sp", "mdrq", "mcrh", "mcrl"];

pub const FS_NAMES: [&str; 32] = [
    "fs0", "fs1", "fs2", "fs3", "fs4", "fs5", "fs6", "fs7", "fs8", "fs9", "fs10", "fs11", "fs12",
    "fs13", "fs14", "fs15", "fs16", "fs17", "fs18", "fs19", "fs20", "fs21", "fs22", "fs23", "fs24",
    "fs25", "fs26", "fs27", "fs28", "fs29", "fs30", "fs31",
];

pub const FD_NAMES: [&str; 16] = [
    "fd0", "fd2", "fd4", "fd6", "fd8", "fd10", "fd12", "fd14", "fd16", "fd18", "fd20", "fd22",
    "fd24", "fd26", "fd28", "fd30",
];

pub fn mk_reg(module: &mut AsmModule, name: &str, index: Option<u16>) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index,
    })
}

pub fn mk_gpr(module: &mut AsmModule, idx: u8) -> Result<Register> {
    let name = GPR_NAMES
        .get(usize::from(idx))
        .copied()
        .ok_or(Error::ValueOutOfRange("gpr index"))?;
    mk_reg(module, name, Some(u16::from(idx)))
}

pub fn mk_fs(module: &mut AsmModule, idx: u8) -> Result<Register> {
    let name = FS_NAMES
        .get(usize::from(idx))
        .copied()
        .ok_or(Error::ValueOutOfRange("fs index"))?;
    mk_reg(module, name, Some(u16::from(idx)))
}

pub fn mk_fd(module: &mut AsmModule, idx: u8) -> Result<Register> {
    let name = FD_NAMES
        .get(usize::from(idx >> 1))
        .copied()
        .ok_or(Error::ValueOutOfRange("fd index"))?;
    mk_reg(module, name, Some(u16::from(idx)))
}

/// Decoded memory addressing mode extracted from a `MemoryOperand`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemKind {
    /// `(abs)`
    Abs(i128),
    /// `(base)`
    Indirect(Reg),
    /// `(disp, base)`
    Disp(Reg, i128),
    /// `(index, base)`
    Indexed { index: Reg, base: Reg },
    /// `(base+)` or `(base+, disp)`
    PostInc { base: Reg, disp: Option<i128> },
}

pub fn parse_mem(module: &AsmModule, mem: &MemoryOperand) -> Result<MemKind> {
    let disp = match mem.displacement.as_ref() {
        Some(Expr::Integer(v)) => Some(*v),
        Some(_) => return Err(Error::Malformed("non-integer memory displacement")),
        None => None,
    };
    let base = match mem.base.as_ref() {
        Some(r) => Some(parse_reg(module, r)?),
        None => None,
    };
    let index = match mem.index.as_ref() {
        Some(r) => Some(parse_reg(module, r)?),
        None => None,
    };
    match (mem.scale, base, index, disp) {
        (2, Some(b), None, d) => Ok(MemKind::PostInc { base: b, disp: d }),
        (1, None, None, Some(addr)) => Ok(MemKind::Abs(addr)),
        (1, Some(b), None, None) => Ok(MemKind::Indirect(b)),
        (1, Some(b), None, Some(d)) => Ok(MemKind::Disp(b, d)),
        (1, Some(b), Some(i), None) => Ok(MemKind::Indexed { index: i, base: b }),
        _ => Err(Error::Malformed("unsupported memory addressing mode")),
    }
}

pub fn imm_val(op: &Operand) -> Result<i128> {
    match op {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Malformed("expected integer immediate")),
    }
}

pub fn reg_val(module: &AsmModule, op: &Operand) -> Result<Reg> {
    match op {
        Operand::Register(r) => parse_reg(module, r),
        _ => Err(Error::Malformed("expected register operand")),
    }
}

pub fn fits_s4(v: i128) -> Option<u8> {
    if !(-8..=7).contains(&v) {
        return None;
    }
    i8::try_from(v).ok().map(|x| x.cast_unsigned() & 0x0F)
}

pub fn fits_u4(v: i128) -> Option<u8> {
    if !(0..=15).contains(&v) {
        return None;
    }
    u8::try_from(v).ok()
}

pub fn fits_s8(v: i128) -> Option<u8> {
    i8::try_from(v).ok().map(i8::cast_unsigned)
}

pub fn fits_u8(v: i128) -> Option<u8> {
    u8::try_from(v).ok()
}

pub fn fits_s16(v: i128) -> Option<[u8; 2]> {
    i16::try_from(v).ok().map(i16::to_le_bytes)
}

pub fn fits_u16(v: i128) -> Option<[u8; 2]> {
    u16::try_from(v).ok().map(u16::to_le_bytes)
}

pub fn fits_s24(v: i128) -> Option<[u8; 3]> {
    if !(-0x0080_0000..=0x007F_FFFF).contains(&v) {
        return None;
    }
    let [b0, b1, b2, _] = i32::try_from(v).ok()?.to_le_bytes();
    Some([b0, b1, b2])
}

pub fn fits_u24(v: i128) -> Option<[u8; 3]> {
    if !(0..=0x00FF_FFFF).contains(&v) {
        return None;
    }
    let [b0, b1, b2, _] = u32::try_from(v).ok()?.to_le_bytes();
    Some([b0, b1, b2])
}

pub fn fits_i32(v: i128) -> Option<[u8; 4]> {
    if let Ok(x) = u32::try_from(v) {
        Some(x.to_le_bytes())
    } else {
        i32::try_from(v).ok().map(i32::to_le_bytes)
    }
}

pub fn fits_u32(v: i128) -> Option<[u8; 4]> {
    u32::try_from(v).ok().map(u32::to_le_bytes)
}

pub fn sign_ext_24(b: [u8; 3]) -> i128 {
    let [b0, b1, b2] = b;
    let raw = u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16);
    if (raw & 0x0080_0000) != 0 {
        i128::from((raw | 0xFF00_0000).cast_signed())
    } else {
        i128::from(raw)
    }
}

pub fn zero_ext_24(b: [u8; 3]) -> i128 {
    let [b0, b1, b2] = b;
    i128::from(u32::from(b0) | (u32::from(b1) << 8) | (u32::from(b2) << 16))
}

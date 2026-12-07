#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec::Vec;
use core::fmt;

/// A classification of a NIOS2 GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// A register reference named no known register.
    UnknownRegister,
    /// An operand was syntactically malformed.
    InvalidOperand,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// An immediate value did not fit its encodable field.
    ImmediateOutOfRange,
    /// The operand combination is outside the covered seed.
    UnsupportedForm,
    /// The backend rejected the instruction for a non-parser reason.
    Backend,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownMnemonic => "unknown or unsupported mnemonic",
            Self::UnknownRegister => "unknown register",
            Self::InvalidOperand => "malformed operand",
            Self::OperandCount => "wrong number of operands",
            Self::ImmediateOutOfRange => "immediate out of range",
            Self::UnsupportedForm => "unsupported instruction form",
            Self::Backend => "backend encoding failed",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A NIOS2 GAS adapter failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Creates an error of `kind`.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    /// Returns the classification of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

/// Convenience result alias for fallible NIOS2 GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

const OP_RTYPE: u32 = 0x3a;

const fn encode_r(a: u32, b: u32, c: u32, opx: u32, imm5: u32) -> [u8; 4] {
    let word = ((a & 0x1f) << 27)
        | ((b & 0x1f) << 22)
        | ((c & 0x1f) << 17)
        | ((opx & 0x3f) << 11)
        | ((imm5 & 0x1f) << 6)
        | OP_RTYPE;
    word.to_le_bytes()
}

fn encode_i(a: u32, b: u32, imm16: u16, op: u32) -> [u8; 4] {
    let word = ((a & 0x1f) << 27) | ((b & 0x1f) << 22) | (u32::from(imm16) << 6) | (op & 0x3f);
    word.to_le_bytes()
}

const fn encode_j(imm26: u32, op: u32) -> [u8; 4] {
    let word = ((imm26 & 0x03ff_ffff) << 6) | (op & 0x3f);
    word.to_le_bytes()
}

fn parse_reg(token: &str) -> Result<u32> {
    let s = token.trim();
    match s {
        "zero" => return Ok(0),
        "at" => return Ok(1),
        "et" => return Ok(24),
        "bt" => return Ok(25),
        "gp" => return Ok(26),
        "sp" => return Ok(27),
        "fp" => return Ok(28),
        "ea" => return Ok(29),
        "ba" | "sstatus" => return Ok(30),
        "ra" => return Ok(31),
        _ => {}
    }
    if let Some(rest) = s.strip_prefix('r')
        && let Ok(num) = rest.parse::<u32>()
        && num < 32
    {
        return Ok(num);
    }
    Err(Error::new(ErrorKind::UnknownRegister))
}

fn parse_ctl_reg(token: &str) -> Result<u32> {
    let s = token.trim();
    match s {
        "status" => return Ok(0),
        "estatus" => return Ok(1),
        "bstatus" => return Ok(2),
        "ienable" => return Ok(3),
        "ipending" => return Ok(4),
        "cpuid" => return Ok(5),
        "exception" => return Ok(7),
        "pteaddr" => return Ok(8),
        "tlbacc" => return Ok(9),
        "tlbmisc" => return Ok(10),
        "eccinj" => return Ok(11),
        "badaddr" => return Ok(12),
        "config" => return Ok(13),
        "mpubase" => return Ok(14),
        "mpuacc" => return Ok(15),
        _ => {}
    }
    if let Some(rest) = s.strip_prefix("ctl")
        && let Ok(num) = rest.parse::<u32>()
        && num < 32
    {
        return Ok(num);
    }
    Err(Error::new(ErrorKind::UnknownRegister))
}

fn parse_int(token: &str) -> Result<i64> {
    let s = token.trim();
    if s.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let (neg, digits) = if let Some(rest) = s.strip_prefix('-') {
        (true, rest.trim())
    } else if let Some(rest) = s.strip_prefix('+') {
        (false, rest.trim())
    } else {
        (false, s)
    };
    let value = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        i64::from_str_radix(hex, 16)
    } else if let Some(bin) = digits
        .strip_prefix("0b")
        .or_else(|| digits.strip_prefix("0B"))
    {
        i64::from_str_radix(bin, 2)
    } else {
        digits.parse::<i64>()
    }
    .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    Ok(if neg { -value } else { value })
}

fn parse_simm16(token: &str) -> Result<u16> {
    let value = parse_int(token)?;
    let narrow = i16::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(narrow.cast_unsigned())
}

fn parse_uimm16(token: &str) -> Result<u16> {
    let value = parse_int(token)?;
    u16::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))
}

fn parse_imm5(token: &str) -> Result<u32> {
    let value = parse_int(token)?;
    let narrow = u8::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    if narrow > 31 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok(u32::from(narrow))
}

fn parse_mem(token: &str) -> Result<(u16, u32)> {
    let s = token.trim();
    let Some(open) = s.find('(') else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let Some(close) = s.rfind(')') else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    if close <= open || close + 1 != s.len() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let disp_str = s.get(..open).unwrap_or("").trim();
    let reg_str = s.get(open + 1..close).unwrap_or("").trim();
    let disp = if disp_str.is_empty() {
        0
    } else {
        parse_simm16(disp_str)?
    };
    let base = parse_reg(reg_str)?;
    Ok((disp, base))
}

fn split_operands(operands: &str) -> Vec<&str> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed.split(',').map(str::trim).collect()
}

fn require_count<'a, const N: usize>(ops: &[&'a str]) -> Result<[&'a str; N]> {
    ops.try_into()
        .map_err(|_| Error::new(ErrorKind::OperandCount))
}

fn r_alu_opx(mnemonic: &str) -> Option<u32> {
    match mnemonic {
        "rol" => Some(0x03),
        "nor" => Some(0x06),
        "mulxuu" => Some(0x07),
        "cmpge" => Some(0x08),
        "ror" => Some(0x0b),
        "and" => Some(0x0e),
        "cmplt" => Some(0x10),
        "sll" => Some(0x13),
        "or" => Some(0x16),
        "mulxsu" => Some(0x17),
        "cmpne" => Some(0x18),
        "srl" => Some(0x1b),
        "xor" => Some(0x1e),
        "mulxss" => Some(0x1f),
        "cmpeq" => Some(0x20),
        "divu" => Some(0x24),
        "div" => Some(0x25),
        "mul" => Some(0x27),
        "cmpgeu" => Some(0x28),
        "cmpltu" => Some(0x30),
        "add" => Some(0x31),
        "sub" => Some(0x39),
        "sra" => Some(0x3b),
        _ => None,
    }
}

fn i_alu_spec(mnemonic: &str) -> Option<(u32, bool)> {
    // (opcode, signed_imm16)
    match mnemonic {
        "addi" => Some((0x04, true)),
        "cmpgei" => Some((0x08, true)),
        "andi" => Some((0x0c, false)),
        "cmplti" => Some((0x10, true)),
        "ori" => Some((0x14, false)),
        "cmpnei" => Some((0x18, true)),
        "xori" => Some((0x1c, false)),
        "cmpeqi" => Some((0x20, true)),
        "muli" => Some((0x24, true)),
        "cmpgeui" => Some((0x28, false)),
        "andhi" => Some((0x2c, false)),
        "cmpltui" => Some((0x30, false)),
        "orhi" => Some((0x34, false)),
        "xorhi" => Some((0x3c, false)),
        _ => None,
    }
}

fn mem_opcode(mnemonic: &str) -> Option<u32> {
    match mnemonic {
        "ldbu" => Some(0x03),
        "stb" => Some(0x05),
        "ldb" => Some(0x07),
        "ldhu" => Some(0x0b),
        "sth" => Some(0x0d),
        "ldh" => Some(0x0f),
        "stw" => Some(0x15),
        "ldw" => Some(0x17),
        "ldbuio" => Some(0x23),
        "stbio" => Some(0x25),
        "ldbio" => Some(0x27),
        "ldhuio" => Some(0x2b),
        "sthio" => Some(0x2d),
        "ldhio" => Some(0x2f),
        "stwio" => Some(0x35),
        "ldwio" => Some(0x37),
        _ => None,
    }
}

fn branch_spec(mnemonic: &str) -> Option<(u32, bool)> {
    // (opcode, swap_ab)
    match mnemonic {
        "bge" => Some((0x0e, false)),
        "blt" => Some((0x16, false)),
        "bne" => Some((0x1e, false)),
        "beq" => Some((0x26, false)),
        "bgeu" => Some((0x2e, false)),
        "bltu" => Some((0x36, false)),
        "ble" => Some((0x0e, true)),
        "bgt" => Some((0x16, true)),
        "bleu" => Some((0x2e, true)),
        "bgtu" => Some((0x36, true)),
        _ => None,
    }
}

fn encode_zero_or_unary_misc(mnemonic: &str, ops: &[&str]) -> Option<Result<Vec<u8>>> {
    let word = match mnemonic {
        "nop" | "ret" | "eret" | "bret" | "flushp" | "sync" => {
            if !ops.is_empty() {
                return Some(Err(Error::new(ErrorKind::OperandCount)));
            }
            match mnemonic {
                "nop" => encode_r(0, 0, 0, 0x31, 0),
                "ret" => encode_r(31, 0, 0, 0x05, 0),
                "eret" => encode_r(29, 30, 0, 0x01, 0),
                "bret" => encode_r(30, 0, 0, 0x09, 0),
                "flushp" => encode_r(0, 0, 0, 0x04, 0),
                _ => encode_r(0, 0, 0, 0x36, 0),
            }
        }
        "trap" | "break" => {
            let (c, opx) = if mnemonic == "trap" {
                (29, 0x2d)
            } else {
                (30, 0x34)
            };
            let imm5 = if ops.is_empty() {
                0
            } else if let [imm] = ops {
                match parse_imm5(imm) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                }
            } else {
                return Some(Err(Error::new(ErrorKind::OperandCount)));
            };
            encode_r(0, 0, c, opx, imm5)
        }
        "jmp" | "callr" | "flushi" | "initi" => {
            let [a] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let ra = match parse_reg(a) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let (c, opx) = match mnemonic {
                "jmp" => (0, 0x0d),
                "callr" => (31, 0x1d),
                "flushi" => (0, 0x0c),
                _ => (0, 0x29),
            };
            encode_r(ra, 0, c, opx, 0)
        }
        "nextpc" => {
            let [c] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let rc = match parse_reg(c) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            encode_r(0, 0, rc, 0x1c, 0)
        }
        _ => return None,
    };
    Some(Ok(word.to_vec()))
}

fn encode_mov_and_subi_pseudo(mnemonic: &str, ops: &[&str]) -> Option<Result<Vec<u8>>> {
    let word = match mnemonic {
        "mov" => {
            let [c, a] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let (rc, ra) = match (parse_reg(c), parse_reg(a)) {
                (Ok(rc), Ok(ra)) => (rc, ra),
                (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
            };
            encode_r(ra, 0, rc, 0x31, 0)
        }
        "movi" | "movui" | "movhi" => {
            let [b, imm] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let rb = match parse_reg(b) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let (op, imm16) = match mnemonic {
                "movi" => match parse_simm16(imm) {
                    Ok(v) => (0x04, v),
                    Err(e) => return Some(Err(e)),
                },
                "movui" => match parse_uimm16(imm) {
                    Ok(v) => (0x14, v),
                    Err(e) => return Some(Err(e)),
                },
                _ => match parse_uimm16(imm) {
                    Ok(v) => (0x34, v),
                    Err(e) => return Some(Err(e)),
                },
            };
            encode_i(0, rb, imm16, op)
        }
        "subi" => {
            let [b, a, imm] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let (rb, ra, raw) = match (parse_reg(b), parse_reg(a), parse_int(imm)) {
                (Ok(rb), Ok(ra), Ok(v)) => (rb, ra, v),
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
            };
            let Ok(neg) = i16::try_from(-raw) else {
                return Some(Err(Error::new(ErrorKind::ImmediateOutOfRange)));
            };
            encode_i(ra, rb, neg.cast_unsigned(), 0x04)
        }
        "cmpgt" | "cmple" | "cmpgtu" | "cmpleu" => {
            let [c, a, b] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let (rc, ra, rb) = match (parse_reg(c), parse_reg(a), parse_reg(b)) {
                (Ok(rc), Ok(ra), Ok(rb)) => (rc, ra, rb),
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
            };
            let opx = match mnemonic {
                "cmpgt" => 0x10,
                "cmple" => 0x08,
                "cmpgtu" => 0x30,
                _ => 0x28,
            };
            encode_r(rb, ra, rc, opx, 0)
        }
        _ => return None,
    };
    Some(Ok(word.to_vec()))
}

fn encode_system_and_jump(mnemonic: &str, ops: &[&str]) -> Option<Result<Vec<u8>>> {
    let word = match mnemonic {
        "call" | "jmpi" => {
            let [target] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let val = match parse_int(target) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let Ok(word_idx) = u32::try_from(val >> 2) else {
                return Some(Err(Error::new(ErrorKind::ImmediateOutOfRange)));
            };
            if (val & 3) != 0 || word_idx > 0x03ff_ffff {
                return Some(Err(Error::new(ErrorKind::ImmediateOutOfRange)));
            }
            encode_j(word_idx, u32::from(mnemonic != "call"))
        }
        "br" => {
            let [offset] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let imm16 = match parse_simm16(offset) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            encode_i(0, 0, imm16, 0x06)
        }
        "roli" | "slli" | "srli" | "srai" => {
            let [c, a, imm] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let (rc, ra, imm5) = match (parse_reg(c), parse_reg(a), parse_imm5(imm)) {
                (Ok(rc), Ok(ra), Ok(imm5)) => (rc, ra, imm5),
                (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return Some(Err(e)),
            };
            let opx = match mnemonic {
                "roli" => 0x02,
                "slli" => 0x12,
                "srli" => 0x1a,
                _ => 0x3a,
            };
            encode_r(ra, 0, rc, opx, imm5)
        }
        "rdctl" | "wrctl" => {
            let [first, second] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            if mnemonic == "rdctl" {
                let (rc, n) = match (parse_reg(first), parse_ctl_reg(second)) {
                    (Ok(rc), Ok(n)) => (rc, n),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                encode_r(0, 0, rc, 0x26, n)
            } else {
                let (n, ra) = match (parse_ctl_reg(first), parse_reg(second)) {
                    (Ok(n), Ok(ra)) => (n, ra),
                    (Err(e), _) | (_, Err(e)) => return Some(Err(e)),
                };
                encode_r(ra, 0, 0, 0x2e, n)
            }
        }
        "initd" | "initda" | "flushd" | "flushda" => {
            let [addr] = match require_count(ops) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let (disp, ra) = match parse_mem(addr) {
                Ok(v) => v,
                Err(e) => return Some(Err(e)),
            };
            let op = match mnemonic {
                "initda" => 0x13,
                "flushda" => 0x1b,
                "initd" => 0x33,
                _ => 0x3b,
            };
            encode_i(ra, 0, disp, op)
        }
        _ => return None,
    };
    Some(Ok(word.to_vec()))
}

/// Encodes a single NIOS2 Classic instruction into little-endian 32-bit machine code.
///
/// Covers the full Nios II Classic R-type, I-type, J-type, memory, branch, control-register,
/// cache, and standard pseudo-instruction repertoire.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand count or syntax is invalid,
/// a register name is unrecognized, or an immediate value is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);

    if let Some(opx) = r_alu_opx(&mnem) {
        let [c, a, b] = require_count(&ops)?;
        return Ok(encode_r(parse_reg(a)?, parse_reg(b)?, parse_reg(c)?, opx, 0).to_vec());
    }
    if let Some((op, signed)) = i_alu_spec(&mnem) {
        let [b, a, imm] = require_count(&ops)?;
        let imm16 = if signed {
            parse_simm16(imm)?
        } else {
            parse_uimm16(imm)?
        };
        return Ok(encode_i(parse_reg(a)?, parse_reg(b)?, imm16, op).to_vec());
    }
    if let Some(op) = mem_opcode(&mnem) {
        let [b, addr] = require_count(&ops)?;
        let rb = parse_reg(b)?;
        let (disp, ra) = parse_mem(addr)?;
        return Ok(encode_i(ra, rb, disp, op).to_vec());
    }
    if let Some((op, swap)) = branch_spec(&mnem) {
        let [a, b, offset] = require_count(&ops)?;
        let (ra, rb) = (parse_reg(a)?, parse_reg(b)?);
        let imm16 = parse_simm16(offset)?;
        let (lhs, rhs) = if swap { (rb, ra) } else { (ra, rb) };
        return Ok(encode_i(lhs, rhs, imm16, op).to_vec());
    }
    if let Some(res) = encode_zero_or_unary_misc(&mnem, &ops) {
        return res;
    }
    if let Some(res) = encode_mov_and_subi_pseudo(&mnem, &ops) {
        return res;
    }
    if let Some(res) = encode_system_and_jump(&mnem, &ops) {
        return res;
    }
    Err(Error::new(ErrorKind::UnknownMnemonic))
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, Result, encode};
    use alloc::format;
    use core::error::Error as _;

    #[test]
    fn r_type_alu_and_shift_instructions_encode() {
        assert_eq!(encode("nop", ""), Ok([0x3a, 0x88, 0x01, 0x00].to_vec()));
        assert_eq!(
            encode("add", "r4, r2, r3"),
            Ok(0x10c9_883a_u32.to_le_bytes().to_vec())
        );
        for mnem in [
            "rol", "nor", "mulxuu", "cmpge", "ror", "and", "cmplt", "sll", "or", "mulxsu", "cmpne",
            "srl", "xor", "mulxss", "cmpeq", "divu", "div", "mul", "cmpgeu", "cmpltu", "add",
            "sub", "sra",
        ] {
            assert_eq!(encode(mnem, "r3, r1, r2").map(|v| v.len()), Ok(4));
        }
        for mnem in ["roli", "slli", "srli", "srai"] {
            assert_eq!(encode(mnem, "r4, r5, 3").map(|v| v.len()), Ok(4));
        }
        for mnem in ["cmpgt", "cmple", "cmpgtu", "cmpleu"] {
            assert_eq!(encode(mnem, "r4, r5, r6").map(|v| v.len()), Ok(4));
        }
    }

    #[test]
    fn i_type_memory_branch_and_jump_instructions_encode() {
        assert_eq!(
            encode("addi", "r2, zero, 42"),
            Ok(0x0080_0a84_u32.to_le_bytes().to_vec())
        );
        for mnem in [
            "addi", "cmpgei", "andi", "cmplti", "ori", "cmpnei", "xori", "cmpeqi", "muli",
            "cmpgeui", "andhi", "cmpltui", "orhi", "xorhi",
        ] {
            assert_eq!(encode(mnem, "r4, r5, 0x10").map(|v| v.len()), Ok(4));
        }
        for mnem in [
            "ldbu", "stb", "ldb", "ldhu", "sth", "ldh", "stw", "ldw", "ldbuio", "stbio", "ldbio",
            "ldhuio", "sthio", "ldhio", "stwio", "ldwio",
        ] {
            assert_eq!(encode(mnem, "r4, -4(sp)").map(|v| v.len()), Ok(4));
            assert_eq!(encode(mnem, "r4, (fp)").map(|v| v.len()), Ok(4));
        }
        for mnem in [
            "bge", "blt", "bne", "beq", "bgeu", "bltu", "ble", "bgt", "bleu", "bgtu",
        ] {
            assert_eq!(encode(mnem, "r4, r5, -8").map(|v| v.len()), Ok(4));
        }
        assert_eq!(encode("br", "+12").map(|v| v.len()), Ok(4));
        assert_eq!(encode("call", "0x100").map(|v| v.len()), Ok(4));
        assert_eq!(encode("jmpi", "0b1000").map(|v| v.len()), Ok(4));
    }

    #[test]
    fn pseudos_system_and_abi_registers_encode() {
        for reg in ["zero", "at", "et", "bt", "gp", "sp", "fp", "ea", "ba", "ra"] {
            assert_eq!(encode("mov", &format!("r2, {reg}")).map(|v| v.len()), Ok(4));
        }
        for ctl in [
            "status",
            "estatus",
            "bstatus",
            "ienable",
            "ipending",
            "cpuid",
            "exception",
            "pteaddr",
            "tlbacc",
            "tlbmisc",
            "eccinj",
            "badaddr",
            "config",
            "mpubase",
            "mpuacc",
            "ctl0",
        ] {
            assert_eq!(
                encode("rdctl", &format!("r2, {ctl}")).map(|v| v.len()),
                Ok(4)
            );
            assert_eq!(
                encode("wrctl", &format!("{ctl}, r2")).map(|v| v.len()),
                Ok(4)
            );
        }
        for mnem in ["ret", "eret", "bret", "flushp", "sync", "trap", "break"] {
            assert_eq!(encode(mnem, "").map(|v| v.len()), Ok(4));
        }
        assert_eq!(encode("trap", "0").map(|v| v.len()), Ok(4));
        assert_eq!(encode("break", "7").map(|v| v.len()), Ok(4));
        for mnem in ["jmp", "callr", "flushi", "initi", "nextpc"] {
            assert_eq!(encode(mnem, "ra").map(|v| v.len()), Ok(4));
        }
        assert_eq!(encode("movi", "r2, -1").map(|v| v.len()), Ok(4));
        assert_eq!(encode("movui", "r2, 0xffff").map(|v| v.len()), Ok(4));
        assert_eq!(encode("movhi", "r2, 0x1234").map(|v| v.len()), Ok(4));
        assert_eq!(encode("subi", "r2, r3, 1").map(|v| v.len()), Ok(4));
        for mnem in ["initd", "initda", "flushd", "flushda"] {
            assert_eq!(encode(mnem, "0(r4)").map(|v| v.len()), Ok(4));
        }
    }

    #[test]
    fn error_paths_and_diagnostics_are_covered() {
        assert_eq!(
            encode("unknown", ""),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
        assert_eq!(
            encode("nop", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("ret", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("eret", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("bret", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("flushp", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("sync", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("trap", "1, 2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("trap", "32"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(encode("jmp", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("jmp", "r32"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("nextpc", ""),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("nextpc", "bogus"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("mov", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("mov", "bad, r1"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("movi", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movi", "bad, 1"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("movi", "r1, 40000"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movui", "r1, -1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movhi", "r1, 70000"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("subi", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("subi", "r1, r2, bad"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("subi", "r1, r2, -32768"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn system_and_diagnostic_error_paths_are_covered() {
        assert_eq!(encode("call", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("call", "-4"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("call", "bad"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("call", "3"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(encode("br", ""), Err(Error::new(ErrorKind::OperandCount)));
        assert_eq!(
            encode("br", "40000"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("slli", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("slli", "r1, r2, 32"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("rdctl", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("rdctl", "r1, ctl99"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("wrctl", "status"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("wrctl", "badctl, r1"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("initd", ""),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("initd", "r1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("initd", "0(r1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("initd", "0(r1)x"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("cmpgt", "r1, r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("cmpgt", "bad, r1, r2"),
            Err(Error::new(ErrorKind::UnknownRegister))
        );
        assert_eq!(
            encode("addi", "r1, r2, "),
            Err(Error::new(ErrorKind::InvalidOperand))
        );

        let cases = [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::UnknownRegister, "unknown register"),
            (ErrorKind::InvalidOperand, "malformed operand"),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::ImmediateOutOfRange, "immediate out of range"),
            (ErrorKind::UnsupportedForm, "unsupported instruction form"),
            (ErrorKind::Backend, "backend encoding failed"),
        ];
        for (kind, message) in cases {
            assert_eq!(kind.message(), message);
            assert_eq!(format!("{kind}"), message);
        }
        let error = Error::new(ErrorKind::InvalidOperand);
        assert_eq!(error.kind(), ErrorKind::InvalidOperand);
        assert_eq!(format!("{error}"), "malformed operand");
        assert!(error.source().is_some());
        let result: Result<()> = Ok(());
        assert!(result.is_ok());
    }

    #[test]
    fn remaining_operand_error_paths_are_covered() {
        let cases = [
            ("add", "r1, r2", ErrorKind::OperandCount),
            ("add", "bad, r1, r2", ErrorKind::UnknownRegister),
            ("add", "r1, bad, r2", ErrorKind::UnknownRegister),
            ("add", "r1, r2, bad", ErrorKind::UnknownRegister),
            ("add", "rx, r1, r2", ErrorKind::UnknownRegister),
            ("addi", "r1, r2", ErrorKind::OperandCount),
            ("addi", "bad, r1, 1", ErrorKind::UnknownRegister),
            ("addi", "r1, bad, 1", ErrorKind::UnknownRegister),
            ("andi", "r1, r2, bad", ErrorKind::InvalidOperand),
            ("andi", "r1, r2, -1", ErrorKind::ImmediateOutOfRange),
            ("ldw", "r1", ErrorKind::OperandCount),
            ("ldw", "bad, 0(r1)", ErrorKind::UnknownRegister),
            ("ldw", "r1, bad", ErrorKind::InvalidOperand),
            ("ldw", "r1, )(r1", ErrorKind::InvalidOperand),
            ("ldw", "r1, 40000(r1)", ErrorKind::ImmediateOutOfRange),
            ("ldw", "r1, 0(bad)", ErrorKind::UnknownRegister),
            ("beq", "r1, r2", ErrorKind::OperandCount),
            ("beq", "bad, r2, 0", ErrorKind::UnknownRegister),
            ("beq", "r1, bad, 0", ErrorKind::UnknownRegister),
            ("beq", "r1, r2, 40000", ErrorKind::ImmediateOutOfRange),
            ("mov", "r1, bad", ErrorKind::UnknownRegister),
            ("subi", "bad, r1, 1", ErrorKind::UnknownRegister),
            ("subi", "r1, bad, 1", ErrorKind::UnknownRegister),
            ("cmpgt", "r1, bad, r2", ErrorKind::UnknownRegister),
            ("cmpgt", "r1, r2, bad", ErrorKind::UnknownRegister),
            ("slli", "bad, r1, 1", ErrorKind::UnknownRegister),
            ("slli", "r1, bad, 1", ErrorKind::UnknownRegister),
            ("trap", "bad", ErrorKind::InvalidOperand),
            ("trap", "-1", ErrorKind::ImmediateOutOfRange),
            ("rdctl", "bad, status", ErrorKind::UnknownRegister),
            ("rdctl", "r1, ctlx", ErrorKind::UnknownRegister),
            ("wrctl", "status, bad", ErrorKind::UnknownRegister),
            ("call", "0x20000000", ErrorKind::ImmediateOutOfRange),
        ];
        for (mnem, ops, kind) in cases {
            assert_eq!(encode(mnem, ops), Err(Error::new(kind)));
        }
    }
}

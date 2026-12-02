#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::String;
    pub use alloc::vec::Vec;
}

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_asm_d30v::Unit;
use stratum_oir::TargetSpec;

/// A classification of a D30V GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the available instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is not supported.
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
            Self::OperandCount => "wrong number of operands",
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

/// A D30V GAS adapter failure.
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

impl From<stratum_asm::Error> for Error {
    fn from(error: stratum_asm::Error) -> Self {
        match error {
            stratum_asm::Error::Malformed(what) => {
                if what.contains("operand count") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("instruction") {
                    Self::new(ErrorKind::UnknownMnemonic)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_)
            | stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible D30V GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy)]
enum PacketSep {
    Parallel,
    LeftToRight,
    RightToLeft,
}

/// Encodes a single D30V instruction or dual-issue VLIW packet (`||`, `->`, `<-`).
///
/// # Errors
///
/// Returns [`ErrorKind::UnknownMnemonic`], [`ErrorKind::OperandCount`],
/// [`ErrorKind::UnsupportedForm`], or [`ErrorKind::Backend`] if parsing or encoding fails.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim();
    if mnem.is_empty() {
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }
    let full = if operands.trim().is_empty() {
        alloc::string::String::from(mnem)
    } else {
        format!("{mnem} {}", operands.trim())
    };
    let mut module = AsmModule::from_target_spec(TargetSpec::d30v());

    if let Some((lhs, sep, rhs)) = split_packet(&full) {
        return encode_packet(&mut module, lhs, sep, rhs);
    }

    let (m, ops) = parse_stmt(&mut module, &full)?;
    let insn = build_insn(&mut module, &m, ops)?;
    stratum_asm_d30v::backend()
        .encode_instruction(&module, &insn)
        .map_err(Error::from)
}

fn split_packet(line: &str) -> Option<(&str, PacketSep, &str)> {
    for (pat, sep) in [
        ("||", PacketSep::Parallel),
        ("->", PacketSep::LeftToRight),
        ("<-", PacketSep::RightToLeft),
    ] {
        if let Some((lhs, rhs)) = line.split_once(pat) {
            return Some((lhs.trim(), sep, rhs.trim()));
        }
    }
    None
}

fn encode_packet(module: &mut AsmModule, lhs: &str, sep: PacketSep, rhs: &str) -> Result<Vec<u8>> {
    if lhs.is_empty() || rhs.is_empty() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let (m1, o1) = parse_stmt(module, lhs)?;
    let (m2, o2) = parse_stmt(module, rhs)?;
    let i1 = build_insn(module, &m1, o1)?;
    let i2 = build_insn(module, &m2, o2)?;

    let backend = stratum_asm_d30v::backend();
    let (sub1, u1) = backend.encode_short_sub(module, &i1)?;
    let (sub2, u2) = backend.encode_short_sub(module, &i2)?;

    let (pkt_mnem, sub_l, sub_r) = match sep {
        PacketSep::Parallel => {
            if (u1 == Unit::Mu && u2 == Unit::Mu) || (u1 == Unit::Iu && u2 == Unit::Iu) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            if u1 == Unit::Iu || u2 == Unit::Mu {
                ("pkt.par", sub2, sub1)
            } else {
                ("pkt.par", sub1, sub2)
            }
        }
        PacketSep::LeftToRight => {
            if is_branch_mnemonic(&m1) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            ("pkt.lr", sub1, sub2)
        }
        PacketSep::RightToLeft => {
            if is_branch_mnemonic(&m2) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            ("pkt.rl", sub1, sub2)
        }
    };

    let pkt_ops = vec![
        Operand::Immediate(Expr::Integer(i128::from(sub_l))),
        Operand::Immediate(Expr::Integer(i128::from(sub_r))),
    ];
    let pkt = build_insn(module, pkt_mnem, pkt_ops)?;
    backend
        .encode_instruction(module, &pkt)
        .map_err(Error::from)
}

fn is_branch_mnemonic(mnem: &str) -> bool {
    let base = mnem.split_once('/').map_or(mnem, |(head, _)| head);
    let base = base.strip_suffix(".s").unwrap_or(base);
    matches!(
        base,
        "bra"
            | "jmp"
            | "bsr"
            | "jsr"
            | "bratzr"
            | "bratnz"
            | "jmptzr"
            | "jmptnz"
            | "bsrtzr"
            | "bsrtnz"
            | "jsrtzr"
            | "jsrtnz"
            | "dbra"
            | "djmp"
            | "dbsr"
            | "djsr"
            | "dbrai"
            | "djmpi"
            | "dbsri"
            | "djsri"
            | "repeat"
            | "repeati"
    )
}

fn parse_stmt(module: &mut AsmModule, stmt: &str) -> Result<(alloc::string::String, Vec<Operand>)> {
    let stmt = stmt.trim();
    let (mnem_raw, ops_raw) = match stmt.find(char::is_whitespace) {
        Some(idx) => {
            let (head, tail) = stmt.split_at(idx);
            (head, tail.trim())
        }
        None => (stmt, ""),
    };
    let parts = split_top_level(ops_raw)?;
    let mut ops = Vec::with_capacity(parts.len());
    for part in parts {
        ops.push(parse_operand(module, part)?);
    }
    Ok((mnem_raw.to_ascii_lowercase(), ops))
}

fn build_insn(module: &mut AsmModule, mnemonic: &str, ops: Vec<Operand>) -> Result<Instruction> {
    let id = module.intern(mnemonic)?;
    let mut insn = Instruction::new(0, id);
    insn.operands = ops;
    Ok(insn)
}

fn split_top_level(text: &str) -> Result<Vec<&str>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                let item = trimmed.split_at(idx).0.split_at(start).1.trim();
                if item.is_empty() {
                    return Err(Error::new(ErrorKind::OperandCount));
                }
                out.push(item);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let tail = trimmed.split_at(start).1.trim();
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    out.push(tail);
    Ok(out)
}

fn parse_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some(rest) = text.strip_prefix('@') {
        return parse_mem_operand(module, rest.trim());
    }
    if is_reg_name(text) {
        return Ok(Operand::Register(Register {
            name: module.intern(&text.to_ascii_lowercase())?,
            class: None,
            index: None,
        }));
    }
    let val = parse_integer(text)?;
    Ok(Operand::Immediate(Expr::Integer(val)))
}

fn parse_mem_operand(module: &mut AsmModule, rest: &str) -> Result<Operand> {
    if let Some(inner) = rest.strip_prefix('(') {
        let inner = inner
            .strip_suffix(')')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let parts = split_top_level(inner)?;
        match parts.as_slice() {
            [base_only] => {
                if !is_gpr(base_only) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(reg_sym(module, base_only)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(0)),
                }));
            }
            [lhs, rhs] => {
                let (base_s, scale) = if let Some(b) = lhs.strip_suffix('+') {
                    (b.trim(), 2_u8)
                } else if let Some(b) = lhs.strip_suffix('-') {
                    (b.trim(), 3_u8)
                } else {
                    (*lhs, 1_u8)
                };
                if !is_gpr(base_s) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                if is_gpr(rhs) {
                    return Ok(Operand::Memory(MemoryOperand {
                        base: Some(reg_sym(module, base_s)?),
                        index: Some(reg_sym(module, rhs)?),
                        scale,
                        displacement: None,
                    }));
                }
                if scale != 1 {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                let disp = parse_integer(rhs)?;
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(reg_sym(module, base_s)?),
                    index: None,
                    scale: 1,
                    displacement: Some(Expr::Integer(disp)),
                }));
            }
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    }
    if is_gpr(rest) {
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(reg_sym(module, rest)?),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(0)),
        }));
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn reg_sym(module: &mut AsmModule, name: &str) -> Result<Register> {
    Ok(Register {
        name: module.intern(&name.to_ascii_lowercase())?,
        class: None,
        index: None,
    })
}

fn is_gpr(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "link" | "sp") {
        return true;
    }
    if let Some(digits) = lower.strip_prefix('r')
        && let Ok(idx) = digits.parse::<u8>()
    {
        return idx < 64;
    }
    false
}

fn is_reg_name(text: &str) -> bool {
    if is_gpr(text) {
        return true;
    }
    let lower = text.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "a0" | "a1"
            | "f0"
            | "f1"
            | "f2"
            | "f3"
            | "f4"
            | "f5"
            | "f6"
            | "f7"
            | "s"
            | "v"
            | "va"
            | "c"
            | "psw"
            | "pswl"
            | "pswh"
            | "bpsw"
            | "pc"
            | "bpc"
            | "dpsw"
            | "dpc"
            | "rpt_c"
            | "rpt_s"
            | "rpt_e"
            | "mod_s"
            | "mod_e"
            | "iba"
            | "eit_vb"
            | "int_s"
            | "int_m"
    ) {
        return true;
    }
    if let Some(digits) = lower.strip_prefix("cr")
        && let Ok(idx) = digits.parse::<u8>()
    {
        return idx <= 18;
    }
    false
}

fn parse_integer(text: &str) -> Result<i128> {
    let raw = text.trim();
    let raw = raw.strip_prefix('#').unwrap_or(raw).trim();
    let (negative, digits) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };
    let (radix, digits) = if let Some(hex) = digits.strip_prefix("0x") {
        (16, hex)
    } else if let Some(hex) = digits.strip_prefix("0X") {
        (16, hex)
    } else {
        (10, digits)
    };
    let value =
        i128::from_str_radix(digits, radix).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
    if negative {
        value
            .checked_neg()
            .ok_or(Error::new(ErrorKind::UnsupportedForm))
    } else {
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_d30v_short_long_predicated_and_vliw_packets() {
        assert_eq!(
            encode("nop", ""),
            Ok(vec![0x00, 0xF0, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("add", "r1, r2, r3"),
            Ok(vec![0x08, 0x00, 0x10, 0x83, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("add/tx", "r1, r2, r3"),
            Ok(vec![0x18, 0x00, 0x10, 0x83, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("add", "r1, r2, 0x2A4C6E80"),
            Ok(vec![0x88, 0x08, 0x10, 0x8A, 0x89, 0x30, 0x6E, 0x80])
        );
        assert_eq!(
            encode("cmpeq/fx", "f2, r3, #-4"),
            Ok(vec![0x22, 0xC8, 0x20, 0xFC, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("ldw", "r1, @(r2+, r3)"),
            Ok(vec![0x04, 0x44, 0x10, 0x83, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("stw", "r1, @(r2-, r3)"),
            Ok(vec![0x05, 0x4C, 0x10, 0x83, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("ldw", "r1, @(sp)"),
            Ok(vec![0x04, 0x48, 0x1F, 0xC0, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("ldw", "r1, @link"),
            Ok(vec![0x04, 0x48, 0x1F, 0x80, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("ldw", "r1, @(r2, +0X10)"),
            Ok(vec![0x04, 0x48, 0x10, 0x90, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("mvtsys", "cr7, r2"),
            Ok(vec![0x00, 0xE0, 0x70, 0x80, 0x00, 0xF0, 0x00, 0x00])
        );
        // IU-only standalone -> Right slot
        assert_eq!(
            encode("mul", "r1, r2, r3"),
            Ok(vec![0x00, 0xF0, 0x00, 0x00, 0x0B, 0x00, 0x10, 0x83])
        );
        // Parallel, auto-swap IU || MU, sequential -> and <-
        assert_eq!(
            encode("nop", "|| add r1, r2, r3"),
            Ok(vec![0x00, 0xF0, 0x00, 0x00, 0x08, 0x00, 0x10, 0x83])
        );
        assert_eq!(
            encode("mul", "r1, r2, r3 || ldw r4, @(r5, r6)"),
            Ok(vec![0x04, 0x40, 0x41, 0x46, 0x0B, 0x00, 0x10, 0x83])
        );
        assert_eq!(
            encode("nop", "|| ldw r4, @(r5, r6)"),
            Ok(vec![0x04, 0x40, 0x41, 0x46, 0x00, 0xF0, 0x00, 0x00])
        );
        assert_eq!(
            encode("add", "r1, r2, r3 -> sub r4, r5, r6"),
            Ok(vec![0x08, 0x00, 0x10, 0x83, 0x88, 0x20, 0x41, 0x46])
        );
        assert_eq!(
            encode("add", "r1, r2, r3 <- sub r4, r5, r6"),
            Ok(vec![0x88, 0x00, 0x10, 0x83, 0x08, 0x20, 0x41, 0x46])
        );
    }

    #[test]
    fn encodes_short_vs_long_branches() {
        for (mnem, ops, expected) in [
            (
                "bra",
                "0x0",
                [0x00, 0x08, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                "0x8",
                [0x00, 0x08, 0x00, 0x01, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                "-0x8",
                [0x00, 0x0B, 0xFF, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                "0x4a28",
                [0x00, 0x08, 0x09, 0x45, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bsr",
                "0x4a28",
                [0x00, 0x28, 0x09, 0x45, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "jmp",
                "0x4a28",
                [0x00, 0x18, 0x09, 0x45, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "jsr",
                "0x4a28",
                [0x00, 0x38, 0x09, 0x45, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                "0x20000",
                [0x00, 0x08, 0x40, 0x00, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                "0xffff8",
                [0x00, 0x09, 0xFF, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                "0xfffff",
                [0x00, 0x09, 0xFF, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                "-0x100000",
                [0x00, 0x0A, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra.l",
                "0x4a28",
                [0x80, 0x08, 0x00, 0x00, 0x80, 0x00, 0x4A, 0x28],
            ),
            (
                "bra",
                "0x100000",
                [0x80, 0x08, 0x00, 0x00, 0x80, 0x40, 0x00, 0x00],
            ),
            (
                "bra",
                "0x1ffff8",
                [0x80, 0x08, 0x00, 0x00, 0x80, 0x73, 0xFF, 0xF8],
            ),
            (
                "bra",
                "0x200000",
                [0x80, 0x08, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00],
            ),
            (
                "bra",
                "-0x100008",
                [0x80, 0x08, 0x00, 0x3F, 0x8F, 0xB3, 0xFF, 0xF8],
            ),
        ] {
            assert_eq!(encode(mnem, ops), Ok(expected.to_vec()), "{mnem} {ops}");
        }
    }

    #[test]
    fn encodes_repeats_and_branch_packets() {
        for (mnem, ops, expected) in [
            (
                "repeati",
                "0x6, 0x1208",
                [0x01, 0xA8, 0x62, 0x41, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                "0x6, 0x3ff8",
                [0x01, 0xA8, 0x67, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                "0x6, 0x3fff",
                [0x01, 0xA8, 0x67, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                "0x6, -0x8",
                [0x01, 0xA8, 0x6F, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                "0x6, -0x4000",
                [0x01, 0xA8, 0x68, 0x00, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeat",
                "r1, 0x1208",
                [0x01, 0x88, 0x12, 0x41, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "dbra",
                "r1, 0x3ff8",
                [0x01, 0x08, 0x17, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                "0x6, 0x4000",
                [0x81, 0xA8, 0x60, 0x00, 0x80, 0x00, 0x40, 0x00],
            ),
            (
                "repeati.l",
                "0x6, 0x1208",
                [0x81, 0xA8, 0x60, 0x00, 0x80, 0x00, 0x12, 0x08],
            ),
            (
                "repeati",
                "0x6, -0x4008",
                [0x81, 0xA8, 0x60, 0x3F, 0x8F, 0xF3, 0xBF, 0xF8],
            ),
            (
                "dbra",
                "r1, 0x4a28",
                [0x81, 0x08, 0x10, 0x00, 0x80, 0x00, 0x4A, 0x28],
            ),
            (
                "bra",
                "0x8 || nop",
                [0x00, 0x08, 0x00, 0x01, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "nop",
                "-> bra 0x8",
                [0x00, 0xF0, 0x00, 0x00, 0x80, 0x08, 0x00, 0x01],
            ),
            (
                "bra",
                "0x8 <- nop",
                [0x80, 0x08, 0x00, 0x01, 0x00, 0xF0, 0x00, 0x00],
            ),
        ] {
            assert_eq!(encode(mnem, ops), Ok(expected.to_vec()), "{mnem} {ops}");
        }
        assert_eq!(
            encode("bra", "0x8 -> nop").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("nop", "<- bra/tx 0x8").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn covers_error_paths_and_contract() {
        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("unknown", "", ErrorKind::UnknownMnemonic),
            ("nop", "||", ErrorKind::UnsupportedForm),
            ("||", "nop", ErrorKind::UnsupportedForm),
            (
                "ldw",
                "r1, @(r2, r3) || stw r4, @(r5, r6)",
                ErrorKind::UnsupportedForm,
            ),
            (
                "mul",
                "r1, r2, r3 || mul r4, r5, r6",
                ErrorKind::UnsupportedForm,
            ),
            ("add", "r1, r2, 100 || nop", ErrorKind::UnsupportedForm),
            ("add", "r1, ", ErrorKind::OperandCount),
            ("add", ", r1", ErrorKind::OperandCount),
            ("add", "r1), r2, r3", ErrorKind::UnsupportedForm),
            ("add", "(r1, r2", ErrorKind::UnsupportedForm),
            ("ldw", "r1, @(r2", ErrorKind::UnsupportedForm),
            ("ldw", "r1, @(bad)", ErrorKind::UnsupportedForm),
            ("ldw", "r1, @(bad, r3)", ErrorKind::UnsupportedForm),
            ("ldw", "r1, @(r2+, 4)", ErrorKind::UnsupportedForm),
            ("ldw", "r1, @(r2, r3, r4)", ErrorKind::UnsupportedForm),
            ("ldw", "r1, @bad", ErrorKind::UnsupportedForm),
            ("add", "r1, r2, badimm", ErrorKind::UnsupportedForm),
            (
                "add",
                "r1, r2, --170141183460469231731687303715884105728",
                ErrorKind::UnsupportedForm,
            ),
            ("add", "r1, r2, r64", ErrorKind::UnsupportedForm),
            ("add", "r1, r2, rbad", ErrorKind::UnsupportedForm),
            ("mvfsys", "r1, cr19", ErrorKind::UnsupportedForm),
            ("mvfsys", "r1, crbad", ErrorKind::UnsupportedForm),
        ] {
            assert_eq!(
                encode(mnem, ops).unwrap_err().kind(),
                expected,
                "{mnem} {ops}"
            );
        }

        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::UnsupportedForm, "unsupported instruction form"),
            (ErrorKind::Backend, "backend encoding failed"),
        ] {
            let error = Error::new(kind);
            assert_eq!(kind.message(), message);
            assert_eq!(format!("{kind}"), message);
            assert_eq!(format!("{error}"), message);
            assert_eq!(error.kind(), kind);
            assert!(error.source().is_some());
        }
        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("operand count"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("form"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}

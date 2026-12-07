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
use stratum_asm_d10v::Unit;
use stratum_oir::TargetSpec;

/// A classification of a D10V GAS adapter failure.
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

/// A D10V GAS adapter failure.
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

/// Convenience result alias for fallible D10V GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy)]
enum PacketSep {
    Parallel,
    LeftToRight,
    RightToLeft,
}

/// Encodes a single D10V instruction or dual-issue VLIW packet (`||`, `->`, `<-`).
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
    let mut module = AsmModule::from_target_spec(TargetSpec::d10v());

    if let Some((lhs, sep, rhs)) = split_packet(&full) {
        return encode_packet(&mut module, lhs, sep, rhs);
    }

    let (mnem_lower, ops) = parse_single_stmt(&mut module, &full, false)?;
    let insn = build_insn(&mut module, &mnem_lower, ops)?;
    stratum_asm_d10v::backend()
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
    let (m1, o1) = parse_single_stmt(module, lhs, true)?;
    let (m2, o2) = parse_single_stmt(module, rhs, true)?;
    let i1 = build_insn(module, &m1, o1)?;
    let i2 = build_insn(module, &m2, o2)?;

    let backend = stratum_asm_d10v::backend();
    let (sub1, u1) = backend.encode_short_sub(module, &i1)?;
    let (sub2, u2) = backend.encode_short_sub(module, &i2)?;

    if (u1 == Unit::Mu && u2 == Unit::Mu) || (u1 == Unit::Iu && u2 == Unit::Iu) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let swap = u1 == Unit::Iu || u2 == Unit::Mu;
    let (pkt_mnem, sub_l, sub_r) = match sep {
        PacketSep::Parallel => {
            if swap {
                ("pkt.par", sub2, sub1)
            } else {
                ("pkt.par", sub1, sub2)
            }
        }
        PacketSep::LeftToRight => {
            if swap {
                ("pkt.rl", sub2, sub1)
            } else {
                ("pkt.lr", sub1, sub2)
            }
        }
        PacketSep::RightToLeft => {
            if swap {
                ("pkt.lr", sub2, sub1)
            } else {
                ("pkt.rl", sub1, sub2)
            }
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

fn parse_single_stmt(
    module: &mut AsmModule,
    stmt: &str,
    short_only: bool,
) -> Result<(alloc::string::String, Vec<Operand>)> {
    let stmt = stmt.trim();
    let (mnem_raw, ops_raw) = match stmt.find(char::is_whitespace) {
        Some(idx) => {
            let (head, tail) = stmt.split_at(idx);
            (head, tail.trim())
        }
        None => (stmt, ""),
    };
    let mut mnem = mnem_raw.to_ascii_lowercase();
    let parts = split_top_level(ops_raw)?;
    let mut ops = Vec::with_capacity(parts.len());
    for part in parts {
        ops.push(parse_operand(module, part)?);
    }

    // Auto-select .s vs .l for unsuffixed variable-width mnemonics
    match mnem.as_str() {
        "cmpeqi" | "cmpi" | "ldi" => {
            if let [_, Operand::Immediate(Expr::Integer(v))] = ops.as_slice() {
                if short_only || (-8..=7).contains(v) {
                    mnem.push_str(".s");
                } else {
                    mnem.push_str(".l");
                }
            }
        }
        "bra" | "bl" | "brf0f" | "brf0t" => {
            if let [Operand::Immediate(Expr::Integer(v))] = ops.as_slice() {
                if short_only || (-128..=127).contains(v) {
                    mnem.push_str(".s");
                } else {
                    mnem.push_str(".l");
                }
            }
        }
        _ => {}
    }

    Ok((mnem, ops))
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
    if is_reg_or_flag(text) {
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
        let [disp_s, base_s] = parts.as_slice() else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        if !is_gpr(base_s) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let disp = parse_integer(disp_s)?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern(&base_s.to_ascii_lowercase())?,
                class: None,
                index: None,
            }),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(disp)),
        }));
    }
    if let Some(reg_s) = rest.strip_prefix('-') {
        let r = reg_s.trim();
        if !is_gpr(r) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern(&r.to_ascii_lowercase())?,
                class: None,
                index: None,
            }),
            index: None,
            scale: 4,
            displacement: None,
        }));
    }
    if let Some(reg_s) = rest.strip_suffix('+') {
        let r = reg_s.trim();
        if !is_gpr(r) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern(&r.to_ascii_lowercase())?,
                class: None,
                index: None,
            }),
            index: None,
            scale: 2,
            displacement: None,
        }));
    }
    if let Some(reg_s) = rest.strip_suffix('-') {
        let r = reg_s.trim();
        if !is_gpr(r) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern(&r.to_ascii_lowercase())?,
                class: None,
                index: None,
            }),
            index: None,
            scale: 3,
            displacement: None,
        }));
    }
    if is_gpr(rest) {
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(Register {
                name: module.intern(&rest.to_ascii_lowercase())?,
                class: None,
                index: None,
            }),
            index: None,
            scale: 1,
            displacement: None,
        }));
    }
    let addr = parse_integer(rest)?;
    Ok(Operand::Memory(MemoryOperand {
        base: None,
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(addr)),
    }))
}

fn is_gpr(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    if lower == "sp" {
        return true;
    }
    if let Some(digits) = lower.strip_prefix('r')
        && let Ok(idx) = digits.parse::<u8>()
    {
        return idx < 16;
    }
    false
}

fn is_reg_or_flag(text: &str) -> bool {
    if is_gpr(text) {
        return true;
    }
    let lower = text.trim().to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "a0" | "a1"
            | "f0"
            | "f1"
            | "c"
            | "psw"
            | "bpsw"
            | "pc"
            | "bpc"
            | "rpt_c"
            | "rpt_s"
            | "rpt_e"
            | "mod_s"
            | "mod_e"
            | "iba"
    ) {
        return true;
    }
    if let Some(digits) = lower.strip_prefix("cr")
        && let Ok(idx) = digits.parse::<u8>()
    {
        return idx < 16;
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
    fn encodes_d10v_standalone_short_and_long_instructions() {
        assert_eq!(encode("nop", ""), Ok(vec![0x2F, 0x00, 0x5E, 0x00]));
        assert_eq!(encode("add", "r4, r5"), Ok(vec![0x01, 0x45, 0x5E, 0x00]));
        assert_eq!(encode("addi", "r2, 16"), Ok(vec![0x01, 0x20, 0xDE, 0x00]));
        assert_eq!(encode("ldi", "r3, -1"), Ok(vec![0x20, 0x3F, 0xDE, 0x00]));
        assert_eq!(
            encode("ldi", "r3, 0x1234"),
            Ok(vec![0xE0, 0x30, 0x12, 0x34])
        );
        assert_eq!(encode("ldi.l", "r3, 1"), Ok(vec![0xE0, 0x30, 0x00, 0x01]));
        assert_eq!(encode("bra", "4"), Ok(vec![0x24, 0x02, 0x5E, 0x00]));
        assert_eq!(encode("bra", "0x200"), Ok(vec![0xE4, 0x00, 0x02, 0x00]));
        assert_eq!(encode("mvtc", "r3, psw"), Ok(vec![0x2B, 0x03, 0x5E, 0x00]));
        assert_eq!(encode("mvfc", "r3, cr7"), Ok(vec![0x29, 0x37, 0x5E, 0x00]));
        assert_eq!(encode("cpfg", "f1, c"), Ok(vec![0x27, 0x17, 0xDE, 0x00]));

        // MU-only standalone -> Left slot
        assert_eq!(encode("ld", "r1, @r2+"), Ok(vec![0x30, 0x12, 0xDE, 0x00]));
        assert_eq!(encode("st", "r1, @-sp"), Ok(vec![0x36, 0x1F, 0xDE, 0x00]));
        assert_eq!(encode("st", "r1, @r2-"), Ok(vec![0x36, 0x12, 0xDE, 0x00]));
        assert_eq!(
            encode("ld", "r1, @(0x10, r2)"),
            Ok(vec![0xF0, 0x12, 0x00, 0x10])
        );
        assert_eq!(
            encode("ld", "r1, @0x0400"),
            Ok(vec![0xF2, 0x11, 0x04, 0x00])
        );

        // IU-only standalone -> Right slot
        assert_eq!(
            encode("mac", "a0, r1, r2"),
            Ok(vec![0x2F, 0x00, 0x2A, 0x24])
        );
        assert_eq!(
            encode("rac", "r2, a0, -2"),
            Ok(vec![0x2F, 0x00, 0x52, 0x4D])
        );
        assert_eq!(
            encode("add3", "r4, r5, 0X6"),
            Ok(vec![0xC1, 0x45, 0x00, 0x06])
        );
        assert_eq!(
            encode("divs", "r2, +r3".replace('+', "").as_str()),
            Ok(vec![0xD4, 0x23, 0x28, 0x46])
        );
        assert_eq!(
            encode("add3", "r4, r5, #+6"),
            Ok(vec![0xC1, 0x45, 0x00, 0x06])
        );
    }

    #[test]
    fn encodes_d10v_vliw_packets_and_swaps_parallel_units() {
        // nop || exef0f
        assert_eq!(encode("nop", "|| exef0f"), Ok(vec![0x2F, 0x00, 0x4E, 0x04]));
        // IU || MU auto-swaps to MU in Left, IU in Right!
        assert_eq!(
            encode("mac", "a0, r1, r2 || ld r3, @r4"),
            Ok(((0x6068_u32 << 15) | 0x2A24).to_be_bytes().to_vec())
        );
        // Sequential L -> R and L <- R
        assert_eq!(
            encode("add", "r1, r2 -> sub r3, r4"),
            Ok(((1_u32 << 30) | (0x0224 << 15) | 0x0068)
                .to_be_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("add", "r1, r2 <- sub r3, r4"),
            Ok(((2_u32 << 30) | (0x0224 << 15) | 0x0068)
                .to_be_bytes()
                .to_vec())
        );

        // Addendum: sub ad, rs (all GPRs including odd), add ad, rs (even only), and unit-aware packet placement
        assert_eq!(encode("sub", "a0, r0"), Ok(vec![0x2F, 0x00, 0x10, 0x01]));
        assert_eq!(encode("sub", "a0, r1"), Ok(vec![0x2F, 0x00, 0x10, 0x03]));
        assert_eq!(encode("sub", "a0, r5"), Ok(vec![0x2F, 0x00, 0x10, 0x0B]));
        assert_eq!(encode("sub", "a0, r15"), Ok(vec![0x2F, 0x00, 0x10, 0x1F]));
        assert_eq!(encode("sub", "a1, r0"), Ok(vec![0x2F, 0x00, 0x11, 0x01]));
        assert_eq!(encode("sub", "a1, r5"), Ok(vec![0x2F, 0x00, 0x11, 0x0B]));
        assert_eq!(encode("sub", "a1, r15"), Ok(vec![0x2F, 0x00, 0x11, 0x1F]));
        assert_eq!(encode("sub", "a0, a1"), Ok(vec![0x2F, 0x00, 0x10, 0x13]));
        assert_eq!(encode("add", "a0, r4"), Ok(vec![0x2F, 0x00, 0x12, 0x09]));
        assert_eq!(encode("cmp", "a0, a1"), Ok(vec![0x2F, 0x00, 0x16, 0x13]));
        assert_eq!(encode("cmpeq", "a0, a1"), Ok(vec![0x2F, 0x00, 0x14, 0x13]));
        assert_eq!(
            encode("sub", "a0, r5 || ld r0, @r1"),
            Ok(vec![0x30, 0x01, 0x10, 0x0B])
        );
        assert_eq!(
            encode("ld", "r0, @r1 || sub a0, r5"),
            Ok(vec![0x30, 0x01, 0x10, 0x0B])
        );
        assert_eq!(
            encode("sub", "a0, r5 -> nop"),
            Ok(vec![0xAF, 0x00, 0x10, 0x0B])
        );
        assert_eq!(
            encode("nop", "-> sub a0, r5"),
            Ok(vec![0x6F, 0x00, 0x10, 0x0B])
        );
        assert_eq!(
            encode("sub", "a0, r5 <- nop"),
            Ok(vec![0x6F, 0x00, 0x10, 0x0B])
        );
        assert!(encode("add", "a0, r5").is_err());
        assert!(encode("cmp", "a0, r0").is_err());
        assert!(encode("cmpeq", "a0, r0").is_err());
        assert!(encode("sub.s", "a0, r5").is_err());
        assert!(encode("sub.l", "a0, r5").is_err());
        assert!(encode("sub", "r0, a0").is_err());
        assert!(encode("add", "r0, a0").is_err());
    }

    #[test]
    fn covers_error_paths_and_contract() {
        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("unknown", "", ErrorKind::UnknownMnemonic),
            ("nop", "||", ErrorKind::UnsupportedForm),
            ("||", "nop", ErrorKind::UnsupportedForm),
            ("ld", "r0, @r1 || ld r2, @r3", ErrorKind::UnsupportedForm),
            (
                "mac",
                "a0, r0, r1 || mac a1, r2, r3",
                ErrorKind::UnsupportedForm,
            ),
            ("ldi", "r0, 100 || nop", ErrorKind::Backend),
            ("ldi", "r0, r1", ErrorKind::UnknownMnemonic),
            ("bra", "r0", ErrorKind::UnknownMnemonic),
            ("bra", "200 || nop", ErrorKind::Backend),
            ("add", "r0, ", ErrorKind::OperandCount),
            ("add", ", r0", ErrorKind::OperandCount),
            ("add", "r0), r1", ErrorKind::UnsupportedForm),
            ("add", "(r0, r1", ErrorKind::UnsupportedForm),
            ("ld", "r0, @(4, r1", ErrorKind::UnsupportedForm),
            ("ld", "r0, @(4), r1", ErrorKind::UnsupportedForm),
            ("ld", "r0, @(4, bad)", ErrorKind::UnsupportedForm),
            ("st", "r0, @-bad", ErrorKind::UnsupportedForm),
            ("ld", "r0, @bad+", ErrorKind::UnsupportedForm),
            ("ld", "r0, @bad-", ErrorKind::UnsupportedForm),
            ("add", "r0, badimm", ErrorKind::UnsupportedForm),
            (
                "add",
                "r0, --170141183460469231731687303715884105728",
                ErrorKind::UnsupportedForm,
            ),
            ("add", "r0, r16", ErrorKind::UnsupportedForm),
            ("add", "r0, rx", ErrorKind::UnsupportedForm),
            ("mvfc", "r0, cr16", ErrorKind::UnsupportedForm),
            ("mvfc", "r0, crx", ErrorKind::UnsupportedForm),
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

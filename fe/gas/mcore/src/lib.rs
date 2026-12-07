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

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

const RAW_MNEMONICS: &[&str] = &[
    ".byte", ".dc.b", ".short", ".2byte", ".hword", ".word", ".dc", ".dc.w", ".long", ".int",
    ".4byte", ".dc.l",
];

const MEM_MNEMONICS: &[&str] = &[
    "ld.w", "ldw", "ld", "st.w", "stw", "st", "ld.b", "ldb", "st.b", "stb", "ld.h", "ldh", "st.h",
    "sth",
];

/// A classification of a `MCore` GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is unsupported.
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

/// A `MCore` GAS adapter failure.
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

/// Convenience result alias for fallible `MCore` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a little-endian `MCore` instruction or literal data directive.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand syntax or count is invalid, or an
/// immediate or register operand is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    if RAW_MNEMONICS.contains(&mnemonic.as_str()) {
        return encode_raw(&mnemonic, operands);
    }

    let mut module = AsmModule::from_target_spec(TargetSpec::mcore());
    let parsed = parse_operands(&mut module, &mnemonic, operands)?;
    let sym = module.intern(&mnemonic)?;
    let mut instruction = Instruction::new(0, sym);
    instruction.operands = parsed;
    Ok(stratum_asm_mcore::backend().encode_instruction(&module, &instruction)?)
}

fn parse_operands(module: &mut AsmModule, mnemonic: &str, operands: &str) -> Result<Vec<Operand>> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    if matches!(mnemonic, "psrclr" | "psrset") {
        let mask = parse_psr_flags(trimmed)?;
        return Ok(vec![Operand::Immediate(Expr::Integer(i128::from(mask)))]);
    }
    let parts = split_operands(trimmed)?;
    match mnemonic {
        "ldq" | "stq" => parse_quad_operands(module, &parts),
        "ldm" | "stm" => parse_multi_operands(module, &parts),
        "mfcr" | "mtcr" => {
            let [first, second] = parts.as_slice() else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let gpr = parse_gpr(module, first)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let cr = parse_cr(module, second)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            Ok(vec![Operand::Register(gpr), Operand::Register(cr)])
        }
        "jmpi" | "jsri" | "jbsr" => {
            let [first] = parts.as_slice() else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            Ok(vec![parse_pcrel_target(first)?])
        }
        "lrw" => {
            let [first, second] = parts.as_slice() else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rz = parse_gpr(module, first)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            Ok(vec![Operand::Register(rz), parse_pcrel_target(second)?])
        }
        "bt" | "jbt" | "bf" | "jbf" | "br" | "jbr" | "bsr" => {
            let [first] = parts.as_slice() else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            Ok(vec![Operand::Expression(Expr::Integer(parse_branch_expr(
                first,
            )?))])
        }
        "loopt" => {
            let [first, second] = parts.as_slice() else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let ry = parse_gpr(module, first)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            Ok(vec![
                Operand::Register(ry),
                Operand::Expression(Expr::Integer(parse_branch_expr(second)?)),
            ])
        }
        _ if MEM_MNEMONICS.contains(&mnemonic) => {
            let [first, second] = parts.as_slice() else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let rz = parse_gpr(module, first)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let mem = parse_memory(module, second)?;
            Ok(vec![Operand::Register(rz), Operand::Memory(mem)])
        }
        _ => {
            let mut out = Vec::with_capacity(parts.len());
            for token in parts {
                if let Some(gpr) = parse_gpr(module, token)? {
                    out.push(Operand::Register(gpr));
                } else {
                    out.push(Operand::Immediate(Expr::Integer(parse_bare_integer(
                        token,
                    )?)));
                }
            }
            Ok(out)
        }
    }
}

fn split_operands(operands: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (idx, ch) in operands.char_indices() {
        match ch {
            '(' | '[' => depth = depth.saturating_add(1),
            ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                let piece = operands.get(start..idx).map_or_default(str::trim);
                if piece.is_empty() {
                    return Err(Error::new(ErrorKind::OperandCount));
                }
                parts.push(piece);
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = operands.get(start..).map_or_default(str::trim);
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    parts.push(tail);
    Ok(parts)
}

fn parse_psr_flags(text: &str) -> Result<u8> {
    let mut mask = 0_u8;
    let mut saw_af = false;
    let mut count = 0_usize;
    for part in text.split(',') {
        let flag = part.trim().to_ascii_lowercase();
        if flag.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        count += 1;
        match flag.as_str() {
            "af" => saw_af = true,
            "ie" => mask |= 1,
            "fe" => mask |= 2,
            "ee" => mask |= 4,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    }
    if saw_af && count > 1 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(mask)
}

fn parse_quad_operands(module: &mut AsmModule, parts: &[&str]) -> Result<Vec<Operand>> {
    let [range, base] = parts else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let (lo, hi) = range
        .split_once('-')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if parse_gpr_num(lo.trim()) != Some(4) || parse_gpr_num(hi.trim()) != Some(7) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let inner = base
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let rx = parse_gpr(module, inner.trim())?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(vec![Operand::Register(rx)])
}

fn parse_multi_operands(module: &mut AsmModule, parts: &[&str]) -> Result<Vec<Operand>> {
    let [range, base] = parts else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    let (lo, hi) = range
        .split_once('-')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let rf = parse_gpr(module, lo.trim())?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if parse_gpr_num(hi.trim()) != Some(15) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let inner = base
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if parse_gpr_num(inner.trim()) != Some(0) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(vec![Operand::Register(rf)])
}

fn parse_memory(module: &mut AsmModule, token: &str) -> Result<MemoryOperand> {
    let inner = token
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let (base_text, disp) = if let Some((b, d)) = inner.split_once(',') {
        (b.trim(), parse_bare_integer(d.trim())?)
    } else {
        (inner.trim(), 0)
    };
    let base = parse_gpr(module, base_text)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    Ok(MemoryOperand {
        base: Some(base),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(disp)),
    })
}

fn parse_pcrel_target(token: &str) -> Result<Operand> {
    let token = token.trim();
    if let Some(inner) = token.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return Ok(Operand::Expression(Expr::Integer(parse_bare_integer(
            inner.trim(),
        )?)));
    }
    Ok(Operand::Immediate(Expr::Integer(parse_bare_integer(
        token,
    )?)))
}

fn parse_branch_expr(token: &str) -> Result<i128> {
    if let Some(rest) = token.strip_prefix('.') {
        let rest = rest.trim();
        let dot_offset = if rest.is_empty() {
            0
        } else {
            parse_bare_integer(rest)?
        };
        return Ok(dot_offset - 2);
    }
    parse_bare_integer(token)
}

fn parse_gpr_num(token: &str) -> Option<u16> {
    if token.eq_ignore_ascii_case("sp") {
        return Some(0);
    }
    let digits = token
        .strip_prefix('r')
        .or_else(|| token.strip_prefix('R'))?;
    let idx: u16 = digits.parse().ok()?;
    (idx < 16).then_some(idx)
}

fn parse_gpr(module: &mut AsmModule, token: &str) -> Result<Option<Register>> {
    let Some(idx) = parse_gpr_num(token) else {
        return Ok(None);
    };
    let lower = token.to_ascii_lowercase();
    Ok(Some(Register {
        name: module.intern(&lower)?,
        class: Some(module.intern("gpr")?),
        index: Some(idx),
    }))
}

fn parse_cr(module: &mut AsmModule, token: &str) -> Result<Option<Register>> {
    let lower = token.to_ascii_lowercase();
    let idx = match lower.as_str() {
        "psr" => Some(0),
        "vbr" => Some(1),
        "epsr" => Some(2),
        "fpsr" => Some(3),
        "epc" => Some(4),
        "fpc" => Some(5),
        "ss0" => Some(6),
        "ss1" => Some(7),
        "ss2" => Some(8),
        "ss3" => Some(9),
        "ss4" => Some(10),
        "gcr" => Some(11),
        "gsr" => Some(12),
        _ => lower
            .strip_prefix("cr")
            .and_then(|d| d.parse::<u16>().ok())
            .filter(|idx| *idx < 32),
    };
    let Some(idx) = idx else {
        return Ok(None);
    };
    Ok(Some(Register {
        name: module.intern(&lower)?,
        class: Some(module.intern("cr")?),
        index: Some(idx),
    }))
}

fn encode_raw(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let operand = single_operand(operands)?;
    let value = parse_integer(operand)?;
    match mnemonic {
        ".byte" | ".dc.b" => {
            let byte = u8::try_from(value).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
            Ok([byte].to_vec())
        }
        ".short" | ".2byte" | ".hword" | ".word" | ".dc" | ".dc.w" => {
            let word = u16::try_from(value).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
            Ok(word.to_le_bytes().to_vec())
        }
        ".long" | ".int" | ".4byte" | ".dc.l" => {
            let word = u32::try_from(value).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
            Ok(word.to_le_bytes().to_vec())
        }
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

fn single_operand(operands: &str) -> Result<&str> {
    let mut operands = operands.split(',').map(str::trim);
    let operand = operands.next().unwrap_or_default();
    if operand.is_empty() || operands.next().is_some() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    Ok(operand)
}

fn parse_integer(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    parse_bare_integer(stripped)
}

fn parse_bare_integer(text: &str) -> Result<i128> {
    let text = text.trim();
    let (negative, digits) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest)
    } else {
        (false, text)
    };
    let (radix, digits) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or((10, digits), |digits| (16, digits));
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
    use super::{Error, ErrorKind, encode, encode_raw, parse_integer};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn serializes_literal_data_directives() {
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".dc.b", "0x34"), Ok(vec![0x34]));
        assert_eq!(encode(".2byte", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".word", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".dc.w", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(
            encode(".long", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
    }

    #[test]
    fn encodes_core_mcore_instructions_and_aliases() {
        assert_eq!(encode("nop", ""), Ok(0x1200_u16.to_le_bytes().to_vec()));
        assert_eq!(encode("bkpt", ""), Ok(0x0000_u16.to_le_bytes().to_vec()));
        assert_eq!(encode("rts", ""), Ok(0x00CF_u16.to_le_bytes().to_vec()));
        assert_eq!(
            encode("addc", "r3,r4"),
            Ok(0x0643_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("rolc", "r5,1"),
            Ok(0x0655_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("ld", "r3,(r4,4)"),
            Ok(0x8314_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("st.b", "r2,(sp)"),
            Ok(0xB200_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("ldq", "r4-r7,(r8)"),
            Ok(0x0048_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("stq", "r4-r7,(r4)"),
            Ok(0x0054_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("ldm", "r6-r15,(sp)"),
            Ok(0x0066_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("stm", "r2-r15,(r0)"),
            Ok(0x0072_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("xtrb3", "r1,r7"),
            Ok(0x0107_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("divu", "r3,r1"),
            Ok(0x2C13_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("bmaski", "r2,4"),
            Ok(0x60F2_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("bgeni", "r2,3"),
            Ok(0x6082_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("mgeni", "r2,128"),
            Ok(0x3272_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("rori", "r2,4"),
            Ok(0x39C2_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("cmplei", "r2,5"),
            Ok(0x2252_u16.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn encodes_branches_psr_and_control_registers() {
        assert_eq!(
            encode("jmpi", "[16]"),
            Ok(0x7004_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("lrw", "r5,[24]"),
            Ok(0x7506_u16.to_le_bytes().to_vec())
        );
        // Bare numeric constants synthesize a 4-byte aligned 32-bit literal pool
        assert_eq!(
            encode("jmpi", "0x2B4D"),
            Ok(vec![0x01, 0x70, 0x00, 0x00, 0x4D, 0x2B, 0x00, 0x00])
        );
        assert_eq!(
            encode("jsri", "0x2B4D"),
            Ok(vec![0x01, 0x7F, 0x00, 0x00, 0x4D, 0x2B, 0x00, 0x00])
        );
        assert_eq!(
            encode("jbsr", "0x2B4D"),
            Ok(vec![0x01, 0x7F, 0x00, 0x00, 0x4D, 0x2B, 0x00, 0x00])
        );
        assert_eq!(
            encode("lrw", "r6, 0x2B4D"),
            Ok(vec![0x01, 0x76, 0x00, 0x00, 0x4D, 0x2B, 0x00, 0x00])
        );
        assert_eq!(
            encode("lrw", "r6, 0x2A4C6E80"),
            Ok(vec![0x01, 0x76, 0x00, 0x00, 0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode("lrw", "r6, 0"),
            Ok(vec![0x01, 0x76, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        );
        assert_eq!(
            encode("lrw", "r6, 0x7f"),
            Ok(vec![0x01, 0x76, 0x00, 0x00, 0x7F, 0x00, 0x00, 0x00])
        );
        assert!(encode("lrw", "r0, 0x2B4D").is_err());
        assert!(encode("lrw", "r15, 0x2B4D").is_err());
        assert_eq!(encode("br", ".+6"), Ok(0xF002_u16.to_le_bytes().to_vec()));
        assert_eq!(encode("br", "4"), Ok(0xF002_u16.to_le_bytes().to_vec()));
        assert_eq!(
            encode("loopt", "r8,."),
            Ok(0x048F_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("loopt", "r8,.-30"),
            Ok(0x0480_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("psrclr", "af"),
            Ok(0x11F0_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("psrset", "ie,fe,ee"),
            Ok(0x11FF_u16.to_le_bytes().to_vec())
        );
        for (cr_name, idx) in [
            ("psr", 0_u16),
            ("vbr", 1),
            ("epsr", 2),
            ("fpsr", 3),
            ("epc", 4),
            ("fpc", 5),
            ("ss0", 6),
            ("ss1", 7),
            ("ss2", 8),
            ("ss3", 9),
            ("ss4", 10),
            ("gcr", 11),
            ("gsr", 12),
            ("cr20", 20),
        ] {
            assert_eq!(
                encode("mtcr", &format!("r1,{cr_name}")),
                Ok((0x1801_u16 | (idx << 4)).to_le_bytes().to_vec())
            );
        }
    }

    #[test]
    fn rejects_invalid_syntax_and_constraints() {
        assert_eq!(
            encode("unknown", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("psrclr", "af,ie").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("psrclr", "bad").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("psrclr", "ie,").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("ldq", "r4-r7").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("ldq", "r3-r7,(r8)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("ldq", "r4-r6,(r8)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("ldq", "r4-r7,(r5)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("ldm", "r1-r15").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("ldm", "r1-r14,(r0)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("ldm", "r1-r15,(r1)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mfcr", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("mfcr", "r1,badcr").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("jmpi", "4,8").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("jmpi", "[bad]").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("jmpi", "bad").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("lrw", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("br", "2,4").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("br", "bad").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov", "r1,bad").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("loopt", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("ld", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("ld", "r1,bad").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov", "r1,,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("mov", "r1,").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
    }

    #[test]
    fn covers_literal_and_error_boundaries() {
        assert_eq!(
            encode(".byte", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode(".word", "65536").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(parse_integer(" #+0X2a ").unwrap(), 42);
        assert_eq!(parse_integer("-42").unwrap(), -42);
        assert!(parse_integer("invalid").is_err());
        assert!(parse_integer("--170141183460469231731687303715884105728").is_err());
        assert_eq!(
            encode(".byte", "1,2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        for operands in [",1", "1,", "1,,2", ","] {
            assert_eq!(
                encode(".byte", operands).unwrap_err().kind(),
                ErrorKind::OperandCount,
                "{operands}"
            );
        }
        for (mnemonic, value) in [
            (".byte", "256"),
            (".short", "65536"),
            (".long", "4294967296"),
        ] {
            assert_eq!(
                encode(mnemonic, value).unwrap_err().kind(),
                ErrorKind::UnsupportedForm
            );
        }
        assert_eq!(
            encode_raw("unknown", "0").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_error_contract();
    }

    fn assert_error_contract() {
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

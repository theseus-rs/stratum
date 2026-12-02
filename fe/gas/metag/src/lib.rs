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
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{
    AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
    TargetBackend,
};

const RAW_MNEMONICS: &[&str] = &[
    ".byte", ".dc.b", ".short", ".2byte", ".hword", ".dc", ".dc.w", ".word", ".long", ".int",
    ".4byte", ".dc.l", ".8byte", ".quad",
];

const MEM_NO_UPDATE: u8 = 1;
const MEM_POST_UPDATE: u8 = 2;
const MEM_PRE_UPDATE: u8 = 3;
const MEM_POST_DEC: u8 = 4;
const MEM_PRE_DEC: u8 = 5;

/// A classification of a `MetaG` GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is outside the supported forms.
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

/// A `MetaG` GAS adapter failure.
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

/// Convenience result alias for fallible `MetaG` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `MetaG` instruction or raw-data directive.
///
/// Supports both split prefixed forms (e.g. `encode("D", "ADD D0.0, D0.1, D0.2")`,
/// `encode("F", "ADD FX.0, FX.1, FX.2")`) and combined prefixed forms
/// (e.g. `encode("D ADD", "D0.0, D0.1, D0.2")`).
///
/// # Errors
///
/// Returns [`ErrorKind::UnknownMnemonic`], [`ErrorKind::OperandCount`],
/// [`ErrorKind::UnsupportedForm`], or [`ErrorKind::Backend`] if parsing or encoding fails.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let lower_mnem = mnemonic.trim().to_ascii_lowercase();
    if lower_mnem.is_empty() {
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }

    if RAW_MNEMONICS.contains(&lower_mnem.as_str()) {
        let operand_text = operands.trim();
        if operand_text.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return encode_raw(&lower_mnem, parse_integer(operand_text)?);
    }

    let (full_mnem, op_text) = normalize_mnemonic(&lower_mnem, operands)?;
    let is_dsp_template_op = full_mnem
        .split_once(' ')
        .is_some_and(|(pfx, _)| is_dsp_prefix(pfx) && pfx.contains('t'));
    let raw_parts = split_top_level(op_text)?;
    let mut parts = Vec::with_capacity(raw_parts.len() + 1);
    for part in raw_parts {
        if is_dsp_template_op {
            parts.extend(split_top_level_ws(part));
        } else {
            parts.push(part);
        }
    }
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Metag));
    let mut parsed = Vec::with_capacity(parts.len());
    for part in parts {
        parsed.push(parse_operand(&mut module, part)?);
    }

    let mnem_id = module.intern(&full_mnem)?;
    let mut insn = Instruction::new(0, mnem_id);
    insn.operands = parsed;
    stratum_asm_metag::backend()
        .encode_instruction(&module, &insn)
        .map_err(Error::from)
}

const DUAL_COND_CODES: &[[u8; 2]] = &[
    *b"eq", *b"ne", *b"nz", *b"cs", *b"lo", *b"cc", *b"hs", *b"hi", *b"ls", *b"le",
];
const DUAL_COND_E_CODES: &[[u8; 2]] = &[*b"cs", *b"eq", *b"lo"];

fn is_dsp_flags(bytes: &[u8]) -> bool {
    bytes.iter().all(|b| {
        matches!(
            b,
            b'l' | b'm'
                | b'o'
                | b'u'
                | b'p'
                | b'n'
                | b'z'
                | b'b'
                | b'g'
                | b'r'
                | b'q'
                | b't'
                | b'w'
                | b'h'
        )
    })
}

fn is_dsp_prefix(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('d') else {
        return false;
    };
    let bytes = rest.as_bytes();
    for i in 0..bytes.len().saturating_sub(2) {
        let (before, tail) = bytes.split_at(i);
        let (cond, after) = tail.split_at(3);
        let is_dual = match cond {
            [b'h' | b'l', a, b] => DUAL_COND_CODES.contains(&[*a, *b]),
            [b'e', a, b] => DUAL_COND_E_CODES.contains(&[*a, *b]),
            _ => false,
        };
        if is_dual && is_dsp_flags(before) && is_dsp_flags(after) {
            return true;
        }
    }
    is_dsp_flags(bytes)
}

fn is_fpu_prefix(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('f') else {
        return false;
    };
    let mut seen = 0_u8;
    for b in rest.bytes() {
        let bit = match b {
            b'd' => 1 << 0,
            b'l' => 1 << 1,
            b'i' => 1 << 2,
            b'a' => 1 << 3,
            b'q' => 1 << 4,
            b'z' => 1 << 5,
            _ => return false,
        };
        if (seen & bit) != 0 {
            return false;
        }
        seen |= bit;
    }
    (seen & 3) != 3
}

fn normalize_mnemonic<'a>(lower_mnem: &str, operands: &'a str) -> Result<(String, &'a str)> {
    if let Some((pfx, rest)) = lower_mnem.split_once(char::is_whitespace) {
        return Ok((format!("{pfx} {}", rest.trim()), operands));
    }
    if is_dsp_prefix(lower_mnem) || is_fpu_prefix(lower_mnem) {
        let trimmed = operands.trim();
        if trimmed.is_empty() {
            return Err(Error::new(ErrorKind::UnknownMnemonic));
        }
        let (op, rest) = trimmed
            .split_once(char::is_whitespace)
            .map_or((trimmed, ""), |(head, tail)| (head, tail.trim()));
        return Ok((format!("{lower_mnem} {}", op.to_ascii_lowercase()), rest));
    }
    Ok((String::from(lower_mnem), operands))
}

fn encode_raw(mnemonic: &str, value: i128) -> Result<Vec<u8>> {
    let out_of_range = |_| Error::new(ErrorKind::Backend);
    match mnemonic {
        ".byte" | ".dc.b" => Ok(u8::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        ".short" | ".2byte" | ".hword" | ".dc" | ".dc.w" | ".word" => Ok(u16::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        ".long" | ".int" | ".4byte" | ".dc.l" => Ok(u32::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        ".8byte" | ".quad" => Ok(u64::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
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
            '[' => depth += 1,
            ']' => {
                if depth == 0 {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                let item = trimmed
                    .get(start..idx)
                    .ok_or(Error::new(ErrorKind::UnsupportedForm))?
                    .trim();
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
    let tail = trimmed
        .get(start..)
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?
        .trim();
    if tail.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    out.push(tail);
    Ok(out)
}

fn split_top_level_ws(item: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start: Option<usize> = None;
    for (idx, ch) in item.char_indices() {
        match ch {
            '[' => {
                start.get_or_insert(idx);
                depth += 1;
            }
            ']' => {
                depth = depth.saturating_sub(1);
            }
            c if c.is_whitespace() && depth == 0 => {
                if let Some(s) = start.take() {
                    parts.extend(item.get(s..idx));
                }
            }
            _ => {
                start.get_or_insert(idx);
            }
        }
    }
    if let Some(s) = start {
        parts.extend(item.get(s..));
    }
    parts
}

fn starts_like_immediate(text: &str) -> bool {
    matches!(
        text.as_bytes().first(),
        Some(b'#' | b'+' | b'-' | b'0'..=b'9')
    )
}

fn make_reg(module: &mut AsmModule, text: &str) -> Result<Register> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(Register {
        name: module.intern(&trimmed.to_ascii_lowercase())?,
        class: None,
        index: None,
    })
}

fn parse_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let trimmed = text.trim();
    if let Some(inner) = trimmed.strip_prefix('[') {
        let body = inner
            .strip_suffix(']')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return parse_memory(module, body.trim());
    }
    if starts_like_immediate(trimmed) {
        return Ok(Operand::Immediate(Expr::Integer(parse_integer(trimmed)?)));
    }
    Ok(Operand::Register(make_reg(module, trimmed)?))
}

fn parse_memory(module: &mut AsmModule, inner: &str) -> Result<Operand> {
    if inner.is_empty() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if let Some(rest) = inner.strip_prefix("++") {
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(make_reg(module, rest)?),
            index: None,
            scale: MEM_PRE_UPDATE,
            displacement: None,
        }));
    }
    if let Some(rest) = inner.strip_prefix("--") {
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(make_reg(module, rest)?),
            index: None,
            scale: MEM_PRE_DEC,
            displacement: None,
        }));
    }
    if let Some(rest) = inner.strip_suffix("--") {
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(make_reg(module, rest)?),
            index: None,
            scale: MEM_POST_DEC,
            displacement: None,
        }));
    }
    if let Some(rest) = inner.strip_suffix("++") {
        let body = rest.trim();
        if !body.contains(['+', '-']) {
            return Ok(Operand::Memory(MemoryOperand {
                base: Some(make_reg(module, body)?),
                index: None,
                scale: MEM_POST_UPDATE,
                displacement: None,
            }));
        }
        return parse_base_plus_offset(module, body, MEM_POST_UPDATE);
    }
    if let Some((lhs, rhs)) = inner.split_once("++") {
        return parse_split_offset(module, lhs, rhs, MEM_PRE_UPDATE, false);
    }
    if let Some((lhs, rhs)) = inner.split_once("--") {
        return parse_split_offset(module, lhs, rhs, MEM_PRE_UPDATE, true);
    }
    if inner.contains(['+', '-']) {
        return parse_base_plus_offset(module, inner, MEM_NO_UPDATE);
    }
    Ok(Operand::Memory(MemoryOperand {
        base: Some(make_reg(module, inner)?),
        index: None,
        scale: MEM_NO_UPDATE,
        displacement: None,
    }))
}

fn parse_base_plus_offset(module: &mut AsmModule, body: &str, scale: u8) -> Result<Operand> {
    if let Some((lhs, rhs)) = body.split_once('+') {
        return parse_split_offset(module, lhs, rhs, scale, false);
    }
    let (lhs, rhs) = body
        .split_once('-')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    parse_split_offset(module, lhs, rhs, scale, true)
}

fn parse_split_offset(
    module: &mut AsmModule,
    lhs: &str,
    rhs: &str,
    scale: u8,
    negate_imm: bool,
) -> Result<Operand> {
    let base = make_reg(module, lhs)?;
    let rhs = rhs.trim();
    if rhs.is_empty() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    if negate_imm || starts_like_immediate(rhs) {
        let mut val = parse_integer(rhs)?;
        if negate_imm {
            val = val
                .checked_neg()
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        }
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale,
            displacement: Some(Expr::Integer(val)),
        }));
    }
    Ok(Operand::Memory(MemoryOperand {
        base: Some(base),
        index: Some(make_reg(module, rhs)?),
        scale,
        displacement: None,
    }))
}

fn parse_integer(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let raw = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    let (negative, digits) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest)
    } else {
        (false, raw)
    };
    let (radix, digits) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or((10, digits), |hex| (16, hex));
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
    fn encodes_literal_data_directives() {
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".dc.b", "18"), Ok(vec![0x12]));
        assert_eq!(encode(".word", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".short", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".hword", "4660"), Ok(vec![0x34, 0x12]));
        assert_eq!(encode(".2byte", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".dc", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".dc.w", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(
            encode(".long", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode(".4byte", "305419896"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(encode(".int", "1"), Ok(vec![1, 0, 0, 0]));
        assert_eq!(encode(".dc.l", "1"), Ok(vec![1, 0, 0, 0]));
        assert_eq!(
            encode(".quad", "0x1122334455667788"),
            Ok(vec![0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        );
        assert_eq!(encode(".8byte", "1"), Ok(vec![1, 0, 0, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn encodes_core_alu_shifts_mul_cmp_and_abi_aliases() {
        // Spec reference encodings
        assert_eq!(
            encode("ADD", "D0.0, D0.1, #0x12"),
            Ok(0x0600_44A2_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("ADD", "A0.0, A0.1, #0x12"),
            Ok(0x8600_44A6_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("ADDEQ", "D0.0, D0.1, #5"),
            Ok(0x0600_4142_u32.to_le_bytes().to_vec())
        );
        // ABI aliases & cross-unit O2R
        assert_eq!(
            encode("MOV", "D0Re0, D0Re0"),
            Ok(0x0000_0004_u32.to_le_bytes().to_vec())
        );
        assert_eq!(encode("ADD", "D0Re0, D0.7, D1.7").unwrap().len(), 4);
        assert_eq!(encode("SUBS", "D1Re0, D1Ar5, D0Ar6").unwrap().len(), 4);
        assert_eq!(encode("ADD", "A0StP, CPC0, #16").unwrap().len(), 4);
        assert_eq!(encode("SUB", "A1GbP, CPC1, A1LbP").unwrap().len(), 4);
        assert_eq!(encode("MOVT", "D0Ar2, #0x2A4C").unwrap().len(), 4);
        assert_eq!(encode("NEG", "D0FrT, #-12").unwrap().len(), 4);
        assert_eq!(encode("ANDMB", "D0.0, D0.0, #0x00FF").unwrap().len(), 4);
        assert_eq!(encode("ORQ", "D0.0, D0.1, D0.2, A0.3").unwrap().len(), 4);
        assert_eq!(encode("LSLS", "D0.0, D0.1, #4").unwrap().len(), 4);
        assert_eq!(encode("ASREQ", "D1.0, D1.1, D1.2").unwrap().len(), 4);
        assert_eq!(encode("MULD", "D0.0, D0.1, D0.2").unwrap().len(), 4);
        assert_eq!(encode("MULWT", "D0.0, D0.0, #0x10").unwrap().len(), 4);
        assert_eq!(encode("CMP", "D0.0, #-1").unwrap().len(), 4);
        assert_eq!(encode("TSTNZ", "D0.0, #0x80").unwrap().len(), 4);
        assert_eq!(encode("FFB", "D0.0, D0.1").unwrap().len(), 4);
        assert_eq!(encode("NORM", "D0.0, D0.1").unwrap().len(), 4);
        assert_eq!(encode("ABS", "D0.0, D0.1").unwrap().len(), 4);
        assert_eq!(encode("MIN", "D0.0, D0.1, D0.2").unwrap().len(), 4);
        assert_eq!(encode("MAX", "D0.0, D0.1, D0.2").unwrap().len(), 4);
        assert_eq!(encode("NMIN", "D0.0, D0.1, D0.2").unwrap().len(), 4);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive control, memory, cache, linked, and XFR GAS vectors"
    )]
    fn encodes_control_mem_cache_multi_and_xfr() {
        assert_eq!(
            encode("NOP", ""),
            Ok(0xA0FF_FFFE_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("RTI", ""),
            Ok(0xA3FF_FFFF_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("RTH", ""),
            Ok(0xA37F_FFFF_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("LOCK0", ""),
            Ok(0xA800_0000_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("LOCK1", ""),
            Ok(0xA800_0001_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("LOCK2", ""),
            Ok(0xA800_0003_u32.to_le_bytes().to_vec())
        );
        assert_eq!(encode("BEQ", "#+16").unwrap().len(), 4);
        assert_eq!(encode("BR", "#-8").unwrap().len(), 4);
        assert_eq!(encode("MOV", "TXENABLE, D0Re0").unwrap().len(), 4);
        assert_eq!(encode("SWAP", "D0.0, D1.0").unwrap().len(), 4);
        assert_eq!(encode("KICK", "D0.0, TXSTAT").unwrap().len(), 4);
        assert_eq!(encode("TTMOV", "GTEXEC, A0.1").unwrap().len(), 4);
        assert_eq!(encode("CALLR", "D1RtP, #+32").unwrap().len(), 4);
        assert_eq!(encode("JUMP", "A0FrP, #0").unwrap().len(), 4);
        assert_eq!(encode("CALL", "A0.2, #-4").unwrap().len(), 4);
        assert_eq!(encode("SWITCH", "#0x400000").unwrap().len(), 4);
        assert_eq!(encode("XSDB", "D0.0, D0.1").unwrap().len(), 4);
        assert_eq!(encode("BEXL", "D0.0, D1.1").unwrap().len(), 4);

        // Addressing modes: base, offset, +/-, pre/post inc/dec, indexed
        for (mnem, ops) in [
            ("GETD", "D0.0, [A0StP]"),
            ("GETD", "D0.0, [A0StP+#16]"),
            ("GETD", "D0.0, [A0StP-#16]"),
            ("GETD", "D0.0, [A0StP++]"),
            ("GETD", "D0.0, [++A0StP]"),
            ("GETD", "D0.0, [A0StP--]"),
            ("GETD", "D0.0, [--A0StP]"),
            ("GETD", "D0.0, [A0.2+#8++]"),
            ("GETD", "D0.0, [A0.2-#8++]"),
            ("GETD", "D0.0, [A0.2++#8]"),
            ("GETD", "D0.0, [A0.0+A0.1]"),
            ("GETD", "D0.0, [A0.0+A0.1++]"),
            ("GETD", "D0.0, [A0.0++A0.1]"),
            ("SETDEQ", "[A0.0], D0.0"),
            ("SETD", "[A0StP+#4], RD"),
            ("SETDEQ", "[A0StP], RD"),
            ("LNKSETB", "[A0.0], D0.0"),
            ("LNKSETWNE", "[A0.0], D0.0"),
            ("LNKSETD", "[A0.0], RD"),
            ("LNKSETL", "[A0.0], D0.0, D1.0"),
            ("SETW", "[A0FrP+#-4], D0.1"),
            ("GETD", "D0.0, [A0.2--#8]"),
            ("MOVL", "RA, [A0.0+#8]"),
            ("DCACHE", "[A0.0+#64], D0.0"),
            ("CACHEWD", "[A0.0+#-64], D0.0"),
            ("CACHEWL", "[A0.0+#128], D0.0, D1.0"),
            ("CACHERD", "D0.0, [A0.0+#-4]"),
            ("CACHERL", "D0.0, D1.0, [A0.0+#16]"),
            ("LNKGETB", "D0.0, [A0.0+#31]"),
            ("LNKGETW", "D0.0, [A0.0+#62]"),
            ("LNKGETD", "D0.0, [A0.0+#124]"),
            ("LNKGETL", "D0.0, D1.0, [A0.0+#248]"),
            ("ICACHE", "#-64, #3"),
            ("MSETD", "[A0StP++], D0.0, D0.2"),
            ("MGETL", "FX.0, FX.2, [A0StP++]"),
            ("MMOVD", "RAWX, RAWX, RAWX, [A0.0++]"),
            ("MMOVD", "D0.0, D0.1, RD"),
            ("MMOVL", "D0.0, D1.0, D0.1, D1.1, RD"),
            ("MDRD", "#3"),
            ("XFRD", "[A0.0+A0.1++], [A1.0+A1.1++]"),
            ("XFRL", "[A0.0++A0.1], [A1.0+A1.1]"),
        ] {
            assert_eq!(encode(mnem, ops).unwrap().len(), 4, "{mnem} {ops}");
        }
        // RD/A4 and ORQ/ORSQ checks via GAS frontend
        assert_eq!(
            encode("MOV", "D0Re0, RD"),
            Ok(0x0000_2005_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("SETD", "[A0StP+#4], RD"),
            Ok(0xB680_016C_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("SETDEQ", "[A0StP], RD"),
            Ok(0xA480_1A62_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("ORQ", "D0.0, D0.1, #0x42, A0.2"),
            Ok(0x3600_50A3_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("ORSQ", "D0.0, D0.1, D0.2, A0.3"),
            Ok(0x3800_44C0_u32.to_le_bytes().to_vec())
        );
    }

    #[test]
    fn encodes_fpu_and_dsp_split_and_combined_prefixes() {
        // Split and combined forms produce identical bytes
        assert_eq!(
            encode("D", "ADD D0Re0, D0Re0, D0Re0"),
            encode("D ADD", "D0Re0, D0Re0, D0Re0")
        );
        assert_eq!(
            encode("F", "ADD FX.0, FX.1, FX.2"),
            encode("F ADD", "FX.0, FX.1, FX.2")
        );
        // Order-independent DSP prefixes produce identical bytes
        assert_eq!(
            encode("DLMWT", "ADD D0Re0,D0Re0,D0Re0 [A0.7--],T0"),
            encode("DWTML", "ADD D0Re0,D0Re0,D0Re0 [A0.7--],T0")
        );
        assert_eq!(
            encode("DWT", "ADD D0Re0,D0Re0,D0Re0 [A0.7--],T0"),
            Ok(0x003C_C103_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("DLBWT", "ASR D1.0, AC1.0, D1.2 [A1.0++], TA"),
            Ok(0x5184_55FF_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("DO", "ADD D0Re0, D0Re0, RD"),
            Ok(0x0000_2121_u32.to_le_bytes().to_vec())
        );
        for (mnem, ops) in [
            ("F", "MOV FX.0, #0x3F80"),
            ("FD", "SUB FX.0, FX.2, FX.4"),
            ("FLI", "MUL FX.0, FX.2, FX.4"),
            ("F", "PACK FX.0, FX.1, FX.2"),
            ("FLZ", "FTOI FX.0, FX.1"),
            ("F", "FTOX FX.0, FX.1, #8"),
            ("FDAQ", "CMP FX.0, #0"),
            ("FL", "ADDRE FX.0, FX.2, FX.4"),
            ("FD", "MXA1 FX.0, FX.2, FX.4"),
            ("FDIQ", "MAC ACF.0, FX.2, FX.4"),
            ("F", "RCP FX.0, FX.1"),
            ("DLMO", "ADD [D0AW.0+D0AWI.0++], [D0AR.0+D0ARI.1++], AC0.0"),
            ("DLMP", "MUL AC0.0, D0.1, D0.2"),
            ("DLM", "MUL D0.0, D0.1, D0.2"),
            ("DUN", "MUL AC0.0, D0.1, D0.2"),
            ("DZ", "MUL AC0.0, D0.1, D0.2"),
            ("DG", "LSR D0.0, AC0.1, #4"),
            ("DLQ", "ANDQ D0.0, D0.1, D0.2, A0.3"),
            ("DLM", "ADDB8 D0.0, D0.1, D0.2"),
            ("DR", "ASL D0.0, D0.1, D0.2"),
            ("D", "ADD D0.0, D0.0, #-100"),
            ("DL", "MOV D0AR.0, #-12"),
            ("D", "MOV D0.1, D0AR.0"),
            ("D", "XSDW D0.0, D0.1"),
            ("D", "T0 D0.0, [D0AR.0++], AC0.1, #4"),
            ("D", "TA #5, #6, #7"),
            ("D", "TF #1, #2, #3, #4"),
            (
                "DT",
                "ADD D0.0, [D0AR.0 + D0ARI.0++], AC0.0 T0, [A0.0 + A0.1++]",
            ),
            ("DWT", "MOV D0.0, D0.1 [A1.0++], T1"),
            ("DH", "GETD AC0.0, [A0.0--]"),
            ("D", "SETL [A0.0+A0.1++], AC0.0, AC1.0"),
            ("D", "GETL D0AR.0, D1AR.0, [A0.0++]"),
            ("DBH", "MMOVD RA, RA, RA, [A0.0++]"),
            ("DW", "MMOVL D0Re0, RD"),
        ] {
            assert_eq!(encode(mnem, ops).unwrap().len(), 4, "{mnem} {ops}");
        }
    }

    #[test]
    fn encodes_fpu_cross_unit_and_dsp_templates() {
        // Extended FPU, cross-unit, and DSP template checks via GAS frontend
        for (mnem, ops, expected) in [
            ("F", "DTOF FX.6, FX.1", 0xF230_4121_u32),
            ("F", "FTOD FX.0, FX.2", 0xF200_8101),
            ("F", "DTOXL FX.2, FX.4, #6", 0xF211_06A0),
            ("F", "XLTOD FX.2, FX.4, #7", 0xF211_07A1),
            ("FZ", "FTOI FX.1, FX.2", 0xF208_B100),
            ("FZ", "DTOL FX.2, FX.4", 0xF211_3320),
            ("F", "ADD FX.0, D0Re0, D0Re0", 0x0400_0120),
            ("F", "ADD FX.0, D0.1, D1.2", 0x0400_5521),
            ("F", "ADD FX.0, D0.1, #5", 0x0600_4172),
            ("F", "MUL FX.0, D0.1, D0.2", 0x6400_4472),
            ("F", "MOV FX.0, D0.1", 0xA308_0520),
            ("F", "MOV D0.1, FX.2", 0xA310_6420),
            ("F", "SETL [A0StP+#8], FX.2, FX.3", 0xB710_0172),
            ("F", "GETL FX.2, FX.3, [A0StP+#8]", 0xC710_0172),
            ("LSL", "PC, D0Re0, D0.7", 0x5400_0E2A),
            ("MULW", "PC, D0Re0, #5", 0x6600_016A),
            ("MULD", "D1Re0, D0Re0, #5", 0x6600_0165),
            ("D", "LSR D1Re0, D0Re0, D0.7", 0x5400_0F64),
            ("D", "ASLS TXSTAT, AC0.0, D0Re0", 0x5C04_01AF),
            ("D", "ADD D0Re0, D0Re0, A1LbP", 0x0000_0301),
            ("D", "ORQ D1Re0, D1Re0, A0.3, A1.3", 0x3100_37C1),
            ("ADDNV", "TXENABLE, A0FrP, CPC0", 0x8400_601E),
            ("ADD", "A0.1, CPC0, #4", 0x8288_0020),
            ("D", "SUBNV [D0AW.0], [D0AR.0], A1.7", 0x1484_0FFF),
            ("D", "ASRNV D0Re0, D0Re0, #5", 0x5600_0BDE),
            ("DHNE", "ADDPL D0Re0, D0Re0, D0.7", 0x0400_0FEC),
            ("DLNE", "ADDNE D0Re0, D0.7, [D0AR.0]", 0x0401_E1E4),
            ("DLLS", "ADDLS D0Re0, D0Re0, [D0AR.0]", 0x0400_21F4),
            ("DLLNE", "ADDNE D0Re0, D0Re0, D0.7", 0x0400_0FF4),
            ("DRT", "LSR D0Re0, D0Re0, D0Re0 [D0AW.0++], T5", 0x508E_0B46),
            (
                "DGT",
                "ASRS D0Re0, AC0.0, D0Re0 [D0AW.0+D0AWI.0++], T3",
                0x5896_07CB,
            ),
            (
                "DT",
                "ADD D0Re0, D0Re0, D0Re0 T5, [D0BR.1+D0BRI.1++]",
                0x00FE_2B02,
            ),
            ("DWT", "ADD D0Re0, D0Re0, D0Re0 [D0AW.0++], T5", 0x008E_0B02),
            (
                "D",
                "XSDW [D0AW.0+D0AWI.0++], [D0AR.0+D0ARI.0++]",
                0xAA94_8102,
            ),
            ("DL", "XSDSB [D0AW.0], [D0AR.0++]", 0xAA84_4118),
            ("DL", "RTDW [D1AW.0+D1AWI.1++], [D1AR.1]", 0xAA9D_0117),
        ] {
            assert_eq!(
                encode(mnem, ops),
                Ok(expected.to_le_bytes().to_vec()),
                "{mnem} {ops}"
            );
        }
    }

    #[test]
    fn encodes_port_aliases_branches_and_dsp_edge_cases() {
        for (mnem, ops, expected) in [
            ("MOVGT", "D0Re0, TXGPIOI", 0xA328_1C3A_u32),
            ("ADDGE", "TXGPIOO, D0Re0, A1.7", 0x0438_0EF7),
            ("MOVT", "TXIDLECYC, #0x7fff", 0xA9FB_FFF9),
            ("MOVL", "RAWZ, [D1.1++]", 0xC7C8_41CD),
            ("MMOVD", "RAWZ, RAWZ, [A0.0++]", 0xCAC8_00E0),
            ("MULWPL", "D0Re0, D0Re0, #0xff", 0x6600_3FCC),
            ("MULDNE", "D1.1, D1.2, #0x05", 0x6708_8145),
            ("MOVBNV", "D1Re0, RD", 0xA180_005E),
            ("F", "MOVWLE FX.0, RD", 0xA180_013D),
            ("MOVLLE", "D1Re0, D0.7, RD", 0xA280_0E5C),
            ("MOVLLT", "TTREC, A0FrP, A1LbP", 0xA208_6199),
            ("MOV", "TTEXEC, #0xffff", 0xA907_FFFC),
            ("BEXL", "D0Re0, D1.7", 0xAA01_C015),
            ("TTMOVNV", "TXENABLE, D0Re0", 0xA300_061F),
            ("BNV", "#+262143", 0xA07F_FFFE),
            ("CALLR", "A1.7, #-1", 0xABFF_FFE7),
            ("F", "MOVL D0Re0, FX.0", 0x0800_0154),
            ("F", "MMOVD D1.0, D1.3, D1.7, FX.0, FX.1, FX.2", 0xBE00_2203),
            ("FL", "SWAP FX.6, FX.0", 0xF030_01C0),
            ("FD", "MAW1 FX.4, FX.6", 0xF601_0C29),
            ("FLIZ", "RSQ FX.6, FX.4", 0xF731_05C0),
            ("FLI", "ADDRE FX.6, FX.4, FX.2", 0xF431_0480),
            ("DECS", "ADDLE D0Re0, D0Re0, A0FrP", 0x0400_33FD),
            ("DECS", "ANDQLE D0.16, D0Re0, D1Re0, A0.2", 0x2480_11DD),
            ("DEEQ", "ADDEQ D0Re0, D0Re0, D0.7", 0x0400_0FE2),
            ("DELO", "ADDLO D0Re0, D0Re0, D0.7", 0x0400_0FE6),
            ("D", "ANDQNV D0Re0, [D0AR.0], D1.7, A0.2", 0x2404_1FDF),
            ("D", "ORQEQ D1Re0, D1Re0, D1.7, A1.3", 0x3500_0FE2),
            ("D", "ADD AC0.0, AC0.2, AC1.0", 0x0090_0140),
            (
                "DT",
                "ADD AC0.0, AC0.0, AC1.0 [A0FrP+A0.7++], T0",
                0x0009_C142,
            ),
            (
                "DWT",
                "SUB AC0.0, AC0.0, AC1.0 T1, [A1LbP+A1LbP++]",
                0x1088_6343,
            ),
            ("D", "ADD [D0AW.0], [D0AR.0], #-0x1", 0x0287_FFFB),
            ("DL", "ADDS D0Re0, D0Re0, #-0x8000", 0x0A04_0007),
            ("D", "CMP [D0AR.0++], #0x7fff", 0x728B_FFFB),
            ("DH", "TF #0x0, #0x0, #0x0, #0x3", 0x9500_003F),
            ("D", "LSRSNV D0.16, AC0.0, D0.7", 0x5C84_0F5F),
            ("DL", "MOV D0.16, D0AWI.0", 0x9282_8004),
            // 0xA2 BU2, U=6 port aliases, and F SWAP
            ("MOVLLE", "A1LbP, A0.7, RD", 0xA280_4E1C),
            ("MOVLLT", "A1.7, A0FrP, RD", 0xA281_C218),
            ("MOVLLE", "D0Re0, D1.7, RD", 0xA280_0E3C),
            ("MOVLLE", "A0FrP, A1.7, RD", 0xA280_4E7C),
            ("MOV", "RADZ, D0Re0", 0xA306_84C0),
            ("MOVL", "RADZ, [D0.2++]", 0xC7D0_81AD),
            ("MOVL", "RABX, [D1.2++]", 0xC7E0_81CD),
            ("MOVL", "RADX, [D1.3++]", 0xC7F0_C1CD),
            ("MOVL", "RAM16X, [A0.2++]", 0xC7F8_81ED),
            ("F", "SWAP FX.2, D1Re0", 0xA300_8B20),
            ("F", "SWAP D1Re0, FX.1", 0xA308_2640),
            ("F", "SWAPEQ FX.2, D1Re0", 0xA300_8B22),
            ("F", "SWAP PC, FX.1", 0xA308_26A0),
        ] {
            assert_eq!(
                encode(mnem, ops),
                Ok(expected.to_le_bytes().to_vec()),
                "{mnem} {ops}"
            );
        }
    }

    #[test]
    fn covers_parser_integer_and_error_contracts() {
        assert_eq!(parse_integer(" #+0X2a ").unwrap(), 42);
        assert_eq!(parse_integer("-42").unwrap(), -42);
        assert!(parse_integer("invalid").is_err());
        assert!(parse_integer("--170141183460469231731687303715884105728").is_err());

        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("unknown", "", ErrorKind::UnknownMnemonic),
            ("D ", "D0.0, D0.1", ErrorKind::UnknownMnemonic),
            ("D", "", ErrorKind::UnknownMnemonic),
            ("D", "BADOP", ErrorKind::UnknownMnemonic),
            ("F", "", ErrorKind::UnknownMnemonic),
            ("FDD", "ADD FX.0, FX.1, FX.2", ErrorKind::UnknownMnemonic),
            ("FDL", "ADD FX.0, FX.1, FX.2", ErrorKind::UnknownMnemonic),
            ("DX", "ADD D0.0, D0.1, D0.2", ErrorKind::UnknownMnemonic),
            ("DXHEQ", "ADD D0.0, D0.1, D0.2", ErrorKind::UnknownMnemonic),
            ("DHEQX", "ADD D0.0, D0.1, D0.2", ErrorKind::UnknownMnemonic),
            ("DHMI", "ADDMI D0.0, D0.1, D0.2", ErrorKind::UnknownMnemonic),
            ("FX", "ADD FX.0, FX.1, FX.2", ErrorKind::UnknownMnemonic),
            (".byte", "", ErrorKind::OperandCount),
            (".byte", "256", ErrorKind::Backend),
            ("ADD", "D0.0, ", ErrorKind::OperandCount),
            ("ADD", ", D0.0", ErrorKind::OperandCount),
            ("GETD", "D0.0, [A0.0", ErrorKind::UnsupportedForm),
            ("GETD", "D0.0, A0.0]", ErrorKind::UnsupportedForm),
            ("GETD", "D0.0, []", ErrorKind::UnsupportedForm),
            ("GETD", "D0.0, [A0.0+]", ErrorKind::UnsupportedForm),
            ("GETD", "D0.0, [++]", ErrorKind::UnsupportedForm),
            (
                "GETD",
                "D0.0, [A0.0-#-170141183460469231731687303715884105728]",
                ErrorKind::UnsupportedForm,
            ),
            ("GETD", "D0.0, [A0.0-4", ErrorKind::UnsupportedForm),
            ("F", "ADD FX.0, FX.1, D0Re0", ErrorKind::UnsupportedForm),
        ] {
            assert_eq!(
                encode(mnem, ops).unwrap_err().kind(),
                expected,
                "{mnem} {ops}"
            );
        }
        assert_eq!(
            encode_raw("unknown", 0).unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(super::split_top_level("[a,b], c"), Ok(vec!["[a,b]", "c"]));
        assert_eq!(super::split_top_level_ws("  a   [b c]  "), ["a", "[b c]"]);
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

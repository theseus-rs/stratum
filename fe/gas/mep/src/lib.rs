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

/// A classification of a `MeP` GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is outside the supported syntax.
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

/// A `MeP` GAS adapter failure.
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

/// Convenience result alias for fallible `MeP` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `MeP` machine instruction or raw-data directive.
///
/// # Errors
///
/// Returns [`ErrorKind::UnknownMnemonic`], [`ErrorKind::OperandCount`],
/// [`ErrorKind::UnsupportedForm`], or [`ErrorKind::Backend`] if parsing or encoding fails.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    if mnemonic_text.is_empty() {
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }
    if RAW_MNEMONICS.contains(&mnemonic_text.as_str()) {
        let operand_text = operands.trim();
        if operand_text.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return encode_raw(&mnemonic_text, parse_integer(operand_text)?);
    }

    let parts = split_operands(operands)?;
    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Mep));
    let mut ops = Vec::with_capacity(parts.len());
    for part in parts {
        ops.push(parse_operand(&mut module, &mnemonic_text, part)?);
    }
    let mnem_id = module.intern(&mnemonic_text)?;
    let mut insn = Instruction::new(0, mnem_id);
    insn.operands = ops;
    stratum_asm_mep::backend()
        .encode_instruction(&module, &insn)
        .map_err(Error::from)
}

fn split_operands(text: &str) -> Result<Vec<&str>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let item = part.trim();
        if item.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        out.push(item);
    }
    Ok(out)
}

fn parse_operand(module: &mut AsmModule, mnemonic: &str, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some((mod_name, inner)) = split_reloc_modifier(text) {
        return Ok(Operand::Immediate(build_reloc_modifier(
            module, mod_name, inner,
        )?));
    }
    if let Some(rest) = text.strip_suffix(')') {
        let (prefix, inner) = rest
            .rsplit_once('(')
            .ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))?;
        let prefix = prefix.trim();
        let inner = inner.trim();
        if prefix.is_empty() {
            return parse_paren_operand(module, mnemonic, text, inner);
        }
        if inner.starts_with('$') {
            let base = parse_register(module, inner)?;
            let disp = parse_expr(module, prefix)?;
            return Ok(Operand::Memory(MemoryOperand {
                base: Some(base),
                index: None,
                scale: 1,
                displacement: Some(disp),
            }));
        }
        return Ok(Operand::Immediate(Expr::Integer(parse_integer(text)?)));
    }
    if text.starts_with('$') {
        return Ok(Operand::Register(parse_register(module, text)?));
    }
    Ok(Operand::Immediate(Expr::Integer(parse_integer(text)?)))
}

fn parse_paren_operand(
    module: &mut AsmModule,
    mnemonic: &str,
    full: &str,
    inner: &str,
) -> Result<Operand> {
    if let Some(reg_text) = inner.strip_suffix('+') {
        let base = parse_register(module, reg_text.trim())?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 2,
            displacement: None,
        }));
    }
    if inner.starts_with('$') {
        let base = parse_register(module, inner)?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(base),
            index: None,
            scale: 1,
            displacement: None,
        }));
    }
    if matches!(mnemonic, "sw" | "lw") {
        let addr = parse_integer(inner)?;
        return Ok(Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(addr)),
        }));
    }
    Ok(Operand::Immediate(Expr::Integer(parse_integer(full)?)))
}

fn split_reloc_modifier(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix('%')?;
    let (modifier, after_open) = rest.split_once('(')?;
    let inner = after_open.strip_suffix(')')?;
    let mut depth = 1_u32;
    for (idx, ch) in after_open.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return (idx + 1 == after_open.len())
                        .then_some((modifier.trim(), inner.trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn is_symbol_name(text: &str) -> bool {
    let [first, rest @ ..] = text.as_bytes() else {
        return false;
    };
    (first.is_ascii_alphabetic() || matches!(first, b'_' | b'.'))
        && rest
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.'))
}

fn parse_register(module: &mut AsmModule, text: &str) -> Result<Register> {
    if !text.starts_with('$') {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(Register {
        name: module.intern(&text.to_ascii_lowercase())?,
        class: None,
        index: None,
    })
}

fn parse_expr(module: &mut AsmModule, text: &str) -> Result<Expr> {
    let text = text.trim();
    if let Some((mod_name, inner)) = split_reloc_modifier(text) {
        return build_reloc_modifier(module, mod_name, inner);
    }
    Ok(Expr::Integer(parse_integer(text)?))
}

fn build_reloc_modifier(module: &mut AsmModule, mod_name: &str, inner: &str) -> Result<Expr> {
    let mod_name = mod_name.trim();
    if mod_name.is_empty() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let sym = module.intern(&mod_name.to_ascii_lowercase())?;
    if let Ok(value) = parse_integer(inner) {
        return Ok(Expr::reloc_modifier(sym, Expr::Integer(value)));
    }
    if is_symbol_name(inner) {
        return Ok(Expr::reloc_modifier(
            sym,
            Expr::Symbol(module.intern(inner)?),
        ));
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn encode_raw(mnemonic: &str, value: i128) -> Result<Vec<u8>> {
    let out_of_range = |_| Error::new(ErrorKind::Backend);
    match mnemonic {
        ".byte" | ".dc.b" => Ok(u8::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        ".short" | ".2byte" | ".hword" | ".dc" | ".dc.w" => Ok(u16::try_from(value)
            .map_err(out_of_range)?
            .to_le_bytes()
            .to_vec()),
        ".word" | ".long" | ".int" | ".4byte" | ".dc.l" => Ok(u32::try_from(value)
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

struct ConstExprParser<'a> {
    rest: &'a str,
}

impl<'a> ConstExprParser<'a> {
    fn new(text: &'a str) -> Self {
        let trimmed = text.trim();
        let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
        Self { rest: stripped }
    }

    fn skip_ws(&mut self) {
        self.rest = self.rest.trim_start();
    }

    fn eat(&mut self, prefix: &str) -> bool {
        self.skip_ws();
        if let Some(next) = self.rest.strip_prefix(prefix) {
            self.rest = next;
            true
        } else {
            false
        }
    }

    fn parse_add(&mut self) -> Result<i128> {
        let mut lhs = self.parse_mul()?;
        loop {
            if self.eat("+") {
                lhs = lhs.wrapping_add(self.parse_mul()?);
            } else if self.eat("-") {
                lhs = lhs.wrapping_sub(self.parse_mul()?);
            } else {
                return Ok(lhs);
            }
        }
    }

    fn parse_mul(&mut self) -> Result<i128> {
        let mut lhs = self.parse_unary()?;
        while self.eat("*") {
            lhs = lhs.wrapping_mul(self.parse_unary()?);
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i128> {
        if self.eat("-") {
            return Ok(self.parse_unary()?.wrapping_neg());
        }
        if self.eat("+") {
            return self.parse_unary();
        }
        if self.eat("(") {
            let val = self.parse_add()?;
            if !self.eat(")") {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            return Ok(val);
        }
        if self.eat(".") {
            return Ok(0);
        }
        self.parse_literal()
    }

    fn parse_literal(&mut self) -> Result<i128> {
        self.skip_ws();
        let len = self
            .rest
            .find(|c: char| !c.is_ascii_alphanumeric())
            .unwrap_or(self.rest.len());
        let (token, rest) = self.rest.split_at(len);
        self.rest = rest;
        let (radix, digits) = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
            .map_or((10, token), |hex| (16, hex));
        i128::from_str_radix(digits, radix).map_err(|_| Error::new(ErrorKind::UnsupportedForm))
    }
}

fn parse_integer(text: &str) -> Result<i128> {
    let mut parser = ConstExprParser::new(text);
    let value = parser.parse_add()?;
    parser.skip_ws();
    if !parser.rest.is_empty() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, encode_raw, is_symbol_name, parse_integer};
    use alloc::{format, vec};
    use core::error::Error as _;

    #[test]
    fn encodes_literal_data_directives() {
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".dc.b", "0x34"), Ok(vec![0x34]));
        assert_eq!(encode(".short", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".2byte", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".hword", "4660"), Ok(vec![0x34, 0x12]));
        assert_eq!(encode(".dc", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(encode(".dc.w", "0x2A4C"), Ok(vec![0x4C, 0x2A]));
        assert_eq!(
            encode(".word", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode(".long", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode(".int", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(
            encode(".4byte", "305419896"),
            Ok(vec![0x78, 0x56, 0x34, 0x12])
        );
        assert_eq!(
            encode(".dc.l", "0x2A4C6E80"),
            Ok(vec![0x80, 0x6E, 0x4C, 0x2A])
        );
        assert_eq!(encode(".8byte", "1"), Ok(vec![1, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(
            encode(".quad", "0x1122334455667788"),
            Ok(vec![0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11])
        );
    }

    #[test]
    fn encodes_mep_16bit_alu_mem_and_cop_instructions() {
        assert_eq!(encode("nop", ""), Ok(vec![0x00, 0x00]));
        assert_eq!(encode("mov", "$1, $2"), Ok(vec![0x20, 0x01]));
        assert_eq!(encode("neg", "$3, $4"), Ok(vec![0x41, 0x03]));
        assert_eq!(encode("slt3", "$0, $1, $2"), Ok(vec![0x22, 0x01]));
        assert_eq!(encode("sltu3", "$0, $1, $2"), Ok(vec![0x23, 0x01]));
        assert_eq!(encode("sub", "$5, $6"), Ok(vec![0x64, 0x05]));
        assert_eq!(encode("sbvck3", "$0, $1, $2"), Ok(vec![0x25, 0x01]));
        assert_eq!(encode("advck3", "$0, $1, $2"), Ok(vec![0x27, 0x01]));
        assert_eq!(encode("sb", "$7, ($fp)"), Ok(vec![0x88, 0x07]));
        assert_eq!(encode("sh", "$1, ($2)"), Ok(vec![0x29, 0x01]));
        assert_eq!(encode("sw", "$1, ($2)"), Ok(vec![0x2A, 0x01]));
        assert_eq!(encode("lbu", "$1, ($2)"), Ok(vec![0x2B, 0x01]));
        assert_eq!(encode("lb", "$1, ($2)"), Ok(vec![0x2C, 0x01]));
        assert_eq!(encode("lh", "$1, ($2)"), Ok(vec![0x2D, 0x01]));
        assert_eq!(encode("lw", "$1, ($2)"), Ok(vec![0x2E, 0x01]));
        assert_eq!(encode("lhu", "$1, ($2)"), Ok(vec![0x2F, 0x01]));
        assert_eq!(encode("or", "$1, $2"), Ok(vec![0x20, 0x11]));
        assert_eq!(encode("and", "$1, $2"), Ok(vec![0x21, 0x11]));
        assert_eq!(encode("xor", "$1, $2"), Ok(vec![0x22, 0x11]));
        assert_eq!(encode("nor", "$1, $2"), Ok(vec![0x23, 0x11]));
        assert_eq!(encode("mul", "$1, $2"), Ok(vec![0x24, 0x11]));
        assert_eq!(encode("mulu", "$1, $2"), Ok(vec![0x25, 0x11]));
        assert_eq!(encode("mulr", "$1, $2"), Ok(vec![0x26, 0x11]));
        assert_eq!(encode("mulru", "$1, $2"), Ok(vec![0x27, 0x11]));
        assert_eq!(encode("div", "$1, $2"), Ok(vec![0x28, 0x11]));
        assert_eq!(encode("divu", "$1, $2"), Ok(vec![0x29, 0x11]));
        assert_eq!(encode("ssarb", "2($3)"), Ok(vec![0x3C, 0x12]));
        assert_eq!(encode("extb", "$4"), Ok(vec![0x0D, 0x14]));
        assert_eq!(encode("exth", "$4"), Ok(vec![0x2D, 0x14]));
        assert_eq!(encode("extub", "$4"), Ok(vec![0x8D, 0x14]));
        assert_eq!(encode("extuh", "$4"), Ok(vec![0xAD, 0x14]));
        assert_eq!(encode("jmp", "$5"), Ok(vec![0x5E, 0x10]));
        assert_eq!(encode("jsr", "$5"), Ok(vec![0x5F, 0x10]));
        assert_eq!(encode("jsrv", "$5"), Ok(vec![0x5F, 0x18]));
        assert_eq!(encode("bsetm", "($3), 5"), Ok(vec![0x30, 0x25]));
        assert_eq!(encode("bclrm", "($3), 5"), Ok(vec![0x31, 0x25]));
        assert_eq!(encode("bnotm", "($3), 5"), Ok(vec![0x32, 0x25]));
        assert_eq!(encode("btstm", "$0, ($3), 5"), Ok(vec![0x33, 0x25]));
        assert_eq!(encode("tas", "$1, ($2)"), Ok(vec![0x24, 0x21]));
        assert_eq!(encode("sl1ad3", "$0, $1, $2"), Ok(vec![0x26, 0x21]));
        assert_eq!(encode("sl2ad3", "$0, $1, $2"), Ok(vec![0x27, 0x21]));
        assert_eq!(encode("srl", "$1, $2"), Ok(vec![0x2C, 0x21]));
        assert_eq!(encode("sra", "$1, $2"), Ok(vec![0x2D, 0x21]));
        assert_eq!(encode("sll", "$1, $2"), Ok(vec![0x2E, 0x21]));
        assert_eq!(encode("fsft", "$1, $2"), Ok(vec![0x2F, 0x21]));
        assert_eq!(encode("swcpi", "$c1, ($2+)"), Ok(vec![0x20, 0x31]));
        assert_eq!(encode("lwcpi", "$c1, ($2+)"), Ok(vec![0x21, 0x31]));
        assert_eq!(encode("smcpi", "$c1, ($2+)"), Ok(vec![0x22, 0x31]));
        assert_eq!(encode("lmcpi", "$c1, ($2+)"), Ok(vec![0x23, 0x31]));
        assert_eq!(encode("swcp", "$c1, ($2)"), Ok(vec![0x28, 0x31]));
        assert_eq!(encode("lwcp", "$c1, 0($2)"), Ok(vec![0x29, 0x31]));
        assert_eq!(encode("smcp", "$c1, ($2)"), Ok(vec![0x2A, 0x31]));
        assert_eq!(encode("lmcp", "$c1, ($2)"), Ok(vec![0x2B, 0x31]));
    }

    #[test]
    fn encodes_mep_16bit_short_sp_tp_imm_ctrl_and_branch_instructions() {
        assert_eq!(encode("add3", "$1, $sp, 12"), Ok(vec![0x0C, 0x41]));
        assert_eq!(encode("sw", "$1, 8($sp)"), Ok(vec![0x0A, 0x41]));
        assert_eq!(encode("lw", "$1, 8($sp)"), Ok(vec![0x0B, 0x41]));
        assert_eq!(encode("sw", "$2, 8($tp)"), Ok(vec![0x8A, 0x42]));
        assert_eq!(encode("lw", "$2, %tpoff(8)($tp)"), Ok(vec![0x8B, 0x42]));
        assert_eq!(encode("lbu", "$2, 5($tp)"), Ok(vec![0x85, 0x4A]));
        assert_eq!(encode("sb", "$2, 5($tp)"), Ok(vec![0x05, 0x82]));
        assert_eq!(encode("sh", "$2, 6($tp)"), Ok(vec![0x86, 0x82]));
        assert_eq!(encode("lb", "$2, 5($tp)"), Ok(vec![0x05, 0x8A]));
        assert_eq!(encode("lh", "$2, 6($tp)"), Ok(vec![0x86, 0x8A]));
        assert_eq!(encode("lhu", "$2, 6($tp)"), Ok(vec![0x87, 0x8A]));
        assert_eq!(encode("mov", "$1, -1"), Ok(vec![0xFF, 0x51]));
        assert_eq!(encode("add", "$2, -4"), Ok(vec![0xF0, 0x62]));
        assert_eq!(encode("slt3", "$0, $1, 5"), Ok(vec![0x29, 0x61]));
        assert_eq!(encode("srl", "$1, 5"), Ok(vec![0x2A, 0x61]));
        assert_eq!(encode("sra", "$1, 5"), Ok(vec![0x2B, 0x61]));
        assert_eq!(encode("sltu3", "$0, $1, 5"), Ok(vec![0x2D, 0x61]));
        assert_eq!(encode("sll", "$1, 5"), Ok(vec![0x2E, 0x61]));
        assert_eq!(encode("sll3", "$0, $1, 5"), Ok(vec![0x2F, 0x61]));
        assert_eq!(encode("add3", "$3, $1, $2"), Ok(vec![0x23, 0x91]));
        assert_eq!(encode("di", ""), Ok(vec![0x00, 0x70]));
        assert_eq!(encode("ei", ""), Ok(vec![0x10, 0x70]));
        assert_eq!(encode("syncm", ""), Ok(vec![0x11, 0x70]));
        assert_eq!(encode("synccp", ""), Ok(vec![0x21, 0x70]));
        assert_eq!(encode("ret", ""), Ok(vec![0x02, 0x70]));
        assert_eq!(encode("reti", ""), Ok(vec![0x12, 0x70]));
        assert_eq!(encode("halt", ""), Ok(vec![0x22, 0x70]));
        assert_eq!(encode("break", ""), Ok(vec![0x32, 0x70]));
        assert_eq!(encode("dret", ""), Ok(vec![0x13, 0x70]));
        assert_eq!(encode("dbreak", ""), Ok(vec![0x33, 0x70]));
        assert_eq!(encode("cache", "3, ($4)"), Ok(vec![0x44, 0x73]));
        assert_eq!(encode("swi", "2"), Ok(vec![0x26, 0x70]));
        assert_eq!(encode("stc", "$1, $psw"), Ok(vec![0x09, 0x71]));
        assert_eq!(encode("ldc", "$2, $lp"), Ok(vec![0x1A, 0x72]));
        assert_eq!(encode("ldc", "$2, 28"), Ok(vec![0xCB, 0x72]));
        assert_eq!(encode("beqz", "$1, -4"), Ok(vec![0xFC, 0xA1]));
        assert_eq!(encode("bnez", "$1, 8"), Ok(vec![0x09, 0xA1]));
        assert_eq!(encode("bra", "0x20"), Ok(vec![0x20, 0xB0]));
        assert_eq!(encode("bsr", "-16"), Ok(vec![0xF1, 0xBF]));
    }

    #[test]
    fn encodes_mep_32bit_alu_mem_and_branch_instructions() {
        let cases: &[(&str, &str, [u8; 4])] = &[
            ("add3", "$1, $2, 1000", [0x20, 0xC1, 0xE8, 0x03]),
            ("mov", "$1, 1000", [0x01, 0xC1, 0xE8, 0x03]),
            ("movu", "$8, 0x2A4C", [0x11, 0xC8, 0x4C, 0x2A]),
            ("movu", "$1, %lo(0x2A4C6E80)", [0x11, 0xC1, 0x80, 0x6E]),
            ("movh", "$1, %hi(0x2A4C8000)", [0x21, 0xC1, 0x4D, 0x2A]),
            ("movh", "$1, %uhi(0x2A4C8000)", [0x21, 0xC1, 0x4C, 0x2A]),
            ("slt3", "$1, $2, 5", [0x22, 0xC1, 0x05, 0x00]),
            ("sltu3", "$1, $2, 0x100", [0x23, 0xC1, 0x00, 0x01]),
            ("or3", "$1, $2, 0x00FF", [0x24, 0xC1, 0xFF, 0x00]),
            ("and3", "$1, $2, 0x0F0F", [0x25, 0xC1, 0x0F, 0x0F]),
            ("xor3", "$1, $2, 0xFFFF", [0x26, 0xC1, 0xFF, 0xFF]),
            ("sw", "$9, 3($8)", [0x8A, 0xC9, 0x03, 0x00]),
            ("lw", "$1, %sdaoff(16)($gp)", [0xEE, 0xC1, 0x10, 0x00]),
            ("movu", "$3, 0x2A4C56", [0x56, 0xD3, 0x4C, 0x2A]),
            ("bcpeq", "5, 0x20", [0x54, 0xD8, 0x10, 0x00]),
            ("bcpne", "5, -0x20", [0x55, 0xD8, 0xF0, 0xFF]),
            ("bcpat", "5, 8", [0x56, 0xD8, 0x04, 0x00]),
            ("bcpaf", "5, 16", [0x57, 0xD8, 0x08, 0x00]),
            ("jmp", "0x2A4C08", [0x48, 0xD8, 0x4C, 0x2A]),
            ("bsr", "0x010008", [0x49, 0xD8, 0x00, 0x01]),
            ("bsrv", "0x001008", [0x4B, 0xD8, 0x10, 0x00]),
            ("beqi", "$1, 2, 16", [0x20, 0xE1, 0x08, 0x00]),
            ("bnei", "$1, 2, -16", [0x24, 0xE1, 0xF8, 0xFF]),
            ("bgei", "$1, 2, 32", [0x28, 0xE1, 0x10, 0x00]),
            ("blti", "$1, 2, 64", [0x2C, 0xE1, 0x20, 0x00]),
            ("beq", "$1, $2, 8", [0x21, 0xE1, 0x04, 0x00]),
            ("bne", "$1, $2, -8", [0x25, 0xE1, 0xFC, 0xFF]),
            ("repeat", "$3, 32", [0x09, 0xE3, 0x10, 0x00]),
            ("erepeat", "64", [0x19, 0xE0, 0x20, 0x00]),
            ("sw", "$2, (0x2A4C10)", [0x12, 0xE2, 0x4C, 0x2A]),
            ("lw", "$2, (0x2A4C10)", [0x13, 0xE2, 0x4C, 0x2A]),
        ];
        for &(mnem, ops, expected) in cases {
            assert_eq!(encode(mnem, ops), Ok(expected.to_vec()), "{mnem} {ops}");
        }
    }

    #[test]
    fn encodes_mep_32bit_dsp_ctrl_and_cop_instructions() {
        let cases: &[(&str, &str, [u8; 4])] = &[
            ("ldz", "$1, $2", [0x21, 0xF1, 0x00, 0x00]),
            ("ave", "$1, $2", [0x21, 0xF1, 0x02, 0x00]),
            ("abs", "$1, $2", [0x21, 0xF1, 0x03, 0x00]),
            ("sadd", "$1, $2", [0x21, 0xF1, 0x08, 0x00]),
            ("clip", "$1, 5", [0x01, 0xF1, 0x28, 0x10]),
            ("clipu", "$1, 5", [0x01, 0xF1, 0x29, 0x10]),
            ("madd", "$1, $2", [0x21, 0xF1, 0x04, 0x30]),
            ("stcb", "$2, 0x2A4C", [0x04, 0xF2, 0x4C, 0x2A]),
            ("ldcb", "$2, 0x3B5D", [0x14, 0xF2, 0x5D, 0x3B]),
            ("swcp", "$c3, 16($4)", [0x4C, 0xF3, 0x10, 0x00]),
            ("lwcp", "$c3, -16($4)", [0x4D, 0xF3, 0xF0, 0xFF]),
            ("smcp", "$c3, 32($4)", [0x4E, 0xF3, 0x20, 0x00]),
            ("lmcp", "$c3, 48($4)", [0x4F, 0xF3, 0x30, 0x00]),
            ("sbcpa", "$c1, ($2+), 3", [0x25, 0xF1, 0x03, 0x00]),
            ("lwcpm0", "$c1, ($2+), -4", [0x25, 0xF1, 0xFC, 0x68]),
            ("lmcpm1", "$c1, ($2+), 8", [0x25, 0xF1, 0x08, 0x7C]),
        ];
        for &(mnem, ops, expected) in cases {
            assert_eq!(encode(mnem, ops), Ok(expected.to_vec()), "{mnem} {ops}");
        }
    }

    #[test]
    fn encodes_paren_exprs_and_reloc_zero_shortening() {
        assert!(!is_symbol_name(""));

        // 1. Parenthesized constant expressions in control-register operands
        assert_eq!(encode("ldc", "$0, (3 + 5)"), Ok(vec![0x8A, 0x70]));
        assert_eq!(encode("stc", "$0, (3 + 5)"), Ok(vec![0x88, 0x70]));
        assert_eq!(encode("ldc", "$0, (2 + 3 * 3)"), Ok(vec![0xBA, 0x70]));
        assert_eq!(encode("ldc", "$0, (0x1f)"), Ok(vec![0xFB, 0x70]));
        assert_eq!(encode("ldc", "$0, ((3) + (6))"), Ok(vec![0x9A, 0x70]));
        assert_eq!(
            encode("ldc", "$0, (32)").unwrap_err().kind(),
            ErrorKind::Backend
        );

        // 2. Relocation-modifier zero-offset shortening vs non-zero 32-bit form
        assert_eq!(encode("sb", "$0, %lo(0)($0)"), Ok(vec![0x08, 0x00]));
        assert_eq!(encode("sh", "$0, %lo(0)($0)"), Ok(vec![0x09, 0x00]));
        assert_eq!(encode("sw", "$0, %lo(0)($0)"), Ok(vec![0x0A, 0x00]));
        assert_eq!(encode("lbu", "$0, %lo(0)($0)"), Ok(vec![0x0B, 0x00]));
        assert_eq!(encode("lb", "$0, %lo(0)($0)"), Ok(vec![0x0C, 0x00]));
        assert_eq!(encode("lh", "$0, %lo(0)($0)"), Ok(vec![0x0D, 0x00]));
        assert_eq!(encode("lw", "$0, %lo(0)($0)"), Ok(vec![0x0E, 0x00]));
        assert_eq!(encode("lhu", "$0, %lo(0)($0)"), Ok(vec![0x0F, 0x00]));
        assert_eq!(encode("sw", "$0, %hi(0)($0)"), Ok(vec![0x0A, 0x00]));
        assert_eq!(encode("sw", "$0, %uhi(0)($0)"), Ok(vec![0x0A, 0x00]));
        assert_eq!(encode("sw", "$0, %sdaoff(0)($0)"), Ok(vec![0x0A, 0x00]));
        assert_eq!(encode("sw", "$0, %lo(4-4)($0)"), Ok(vec![0x0A, 0x00]));
        assert_eq!(encode("sw", "$1, %lo(0)($2)"), Ok(vec![0x2A, 0x01]));
        assert_eq!(encode("sw", "$1, %lo(0)($sp)"), Ok(vec![0xFA, 0x01]));
        assert_eq!(encode("sw", "$1, %sdaoff(0)($gp)"), Ok(vec![0xEA, 0x01]));
        assert_eq!(encode("sw", "$0, %tpoff(0)($tp)"), Ok(vec![0xDA, 0x00]));

        assert_eq!(
            encode("sw", "$0, %lo(4)($0)"),
            Ok(vec![0x0A, 0xC0, 0x04, 0x00])
        );
        assert_eq!(
            encode("lw", "$0, %lo(4)($0)"),
            Ok(vec![0x0E, 0xC0, 0x04, 0x00])
        );
        assert_eq!(
            encode("sw", "$0, %hi(0x10000)($0)"),
            Ok(vec![0x0A, 0xC0, 0x01, 0x00])
        );
        assert_eq!(
            encode("sw", "$0, %sdaoff(4)($0)"),
            Ok(vec![0x0A, 0xC0, 0x04, 0x00])
        );
        assert_eq!(
            encode("sw", "$1, %lo(0x10000)($2)"),
            Ok(vec![0x2A, 0xC1, 0x00, 0x00])
        );
        assert_eq!(
            encode("sw", "$1, %hi(0x7fff)($2)"),
            Ok(vec![0x2A, 0xC1, 0x00, 0x00])
        );
        assert_eq!(
            encode("sw", "$1, %uhi(0xffff)($2)"),
            Ok(vec![0x2A, 0xC1, 0x00, 0x00])
        );
        assert_eq!(
            encode("sw", "$1, %lo(4)($sp)"),
            Ok(vec![0xFA, 0xC1, 0x04, 0x00])
        );
        assert_eq!(encode("sw", "$1, 4($sp)"), Ok(vec![0x06, 0x41]));
        assert_eq!(encode("sw", "$0, %tpoff(4)($tp)"), Ok(vec![0x86, 0x40]));
        assert_eq!(
            encode("sw", "$0, %lo(stratum_sym)($0)"),
            Ok(vec![0x0A, 0xC0, 0x00, 0x00])
        );
        assert_eq!(
            encode("sw", "$0, %lo(1bad)($0)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn encodes_dot_branch_ranges_and_relaxations() {
        // 3. PC-relative `.` arithmetic & branch range / relaxation boundaries
        assert_eq!(encode("bra", ".-2048"), Ok(vec![0x00, 0xB8]));
        assert_eq!(encode("bra", ".-2050+4"), Ok(vec![0x02, 0xB8]));
        assert_eq!(encode("bra", ".+2046"), Ok(vec![0xFE, 0xB7]));
        assert_eq!(encode("bra", ".+2048"), Ok(vec![0x01, 0xE0, 0x00, 0x04]));
        assert_eq!(encode("bra", ".-2050"), Ok(vec![0x01, 0xE0, 0xFF, 0xFB]));

        assert_eq!(encode("beqz", "$0, .-130+4"), Ok(vec![0x82, 0xA0]));
        assert_eq!(encode("bnez", "$0, .-130+4"), Ok(vec![0x83, 0xA0]));
        assert_eq!(encode("beqz", "$0, .-128"), Ok(vec![0x80, 0xA0]));
        assert_eq!(encode("beqz", "$0, .+126"), Ok(vec![0x7E, 0xA0]));
        assert_eq!(
            encode("beqz", "$0, .-130"),
            Ok(vec![0x00, 0xE0, 0xBF, 0xFF])
        );
        assert_eq!(
            encode("beqz", "$0, .+128"),
            Ok(vec![0x00, 0xE0, 0x40, 0x00])
        );

        assert_eq!(
            encode("beqi", "$0, 0, .-65536+4"),
            Ok(vec![0x00, 0xE0, 0x02, 0x80])
        );
        assert_eq!(
            encode("bnei", "$0, 0, .-65536+4"),
            Ok(vec![0x04, 0xE0, 0x02, 0x80])
        );
        assert_eq!(
            encode("blti", "$0, 0, .-65536+4"),
            Ok(vec![0x0C, 0xE0, 0x02, 0x80])
        );
        assert_eq!(
            encode("bgei", "$0, 0, .-65536+4"),
            Ok(vec![0x08, 0xE0, 0x02, 0x80])
        );
        assert_eq!(
            encode("beqi", "$0, 0, .+65534"),
            Ok(vec![0x00, 0xE0, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("beqi", "$0, 0, .+65536"),
            Ok(vec![0x00, 0xE0, 0x00, 0x80])
        );
        assert_eq!(
            encode("beqi", "$0, 0, .-65536"),
            Ok(vec![0x04, 0xE0, 0x04, 0x00, 0x08, 0xD8, 0x00, 0x00])
        );
        assert_eq!(
            encode("beqi", "$0, 0, .+65538"),
            Ok(vec![0x04, 0xE0, 0x04, 0x00, 0x08, 0xD8, 0x00, 0x00])
        );

        assert_eq!(
            encode("bcpeq", "0, .-65536+4"),
            Ok(vec![0x04, 0xD8, 0x02, 0x80])
        );
        assert_eq!(
            encode("bcpne", "0, .-65536+4"),
            Ok(vec![0x05, 0xD8, 0x02, 0x80])
        );
        assert_eq!(
            encode("bcpat", "0, .-65536+4"),
            Ok(vec![0x06, 0xD8, 0x02, 0x80])
        );
        assert_eq!(
            encode("bcpaf", "0, .-65536+4"),
            Ok(vec![0x07, 0xD8, 0x02, 0x80])
        );
        assert_eq!(
            encode("bcpeq", "0, .-65536"),
            Ok(vec![0x05, 0xD8, 0x04, 0x00, 0x08, 0xD8, 0x00, 0x00])
        );
    }

    #[test]
    fn encodes_beq_repeat_bsr_and_bsrv_boundaries() {
        assert_eq!(
            encode("beq", "$0, $1, .-65536+4"),
            Ok(vec![0x11, 0xE0, 0x02, 0x80])
        );
        assert_eq!(
            encode("beq", "$0, $1, .-65536"),
            Ok(vec![0x11, 0xE0, 0x00, 0x80])
        );
        assert_eq!(
            encode("repeat", "$0, .-65536+4"),
            Ok(vec![0x09, 0xE0, 0x02, 0x80])
        );
        assert_eq!(
            encode("erepeat", ".-65536+4"),
            Ok(vec![0x19, 0xE0, 0x02, 0x80])
        );
        assert_eq!(
            encode("beq", "$0, $1, .+65536").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("beq", "$0, $1, .-65538").unwrap_err().kind(),
            ErrorKind::Backend
        );

        assert_eq!(encode("bsr", ".-2050+4"), Ok(vec![0x03, 0xB8]));
        assert_eq!(
            encode("bsr", ".-0x800000+4"),
            Ok(vec![0x29, 0xD8, 0x00, 0x80])
        );
        assert_eq!(
            encode("bsr", ".-0x800000"),
            Ok(vec![0x09, 0xD8, 0x00, 0x80])
        );
        assert_eq!(
            encode("bsr", ".+0x7ffffe"),
            Ok(vec![0xF9, 0xDF, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("bsr", ".+0x800000"),
            Ok(vec![0x09, 0xD8, 0x00, 0x80])
        );

        assert_eq!(
            encode("bsrv", ".+4-0x800000"),
            Ok(vec![0x2B, 0xD8, 0x00, 0x80])
        );
        assert_eq!(
            encode("bsrv", ".-0x800000+4"),
            Ok(vec![0x2B, 0xD8, 0x00, 0x80])
        );
        assert_eq!(
            encode("bsrv", ".-0x800000"),
            Ok(vec![0x0B, 0xD8, 0x00, 0x80])
        );
        assert_eq!(
            encode("bsrv", ".+0x7ffffe"),
            Ok(vec![0xFB, 0xDF, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("bsrv", ".+0x800000").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("ldc", "$0, (1 + 2").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("ldc", "$0, 1 2").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn encodes_odd_disp17_and_branch_boundaries() {
        // 4.1 Odd-displacement disp17 outputs (delta = +32763+4 = +32767, hw = 0x3FFF)
        let odd_disp17_cases: &[(&str, &str, [u8; 4])] = &[
            ("beqi", "$0, 0, .+32763+4", [0x00, 0xE0, 0xFF, 0x3F]),
            ("bnei", "$0, 0, .+32763+4", [0x04, 0xE0, 0xFF, 0x3F]),
            ("blti", "$0, 0, .+32763+4", [0x0C, 0xE0, 0xFF, 0x3F]),
            ("bgei", "$0, 0, .+32763+4", [0x08, 0xE0, 0xFF, 0x3F]),
            ("beq", "$0, $0, .+32763+4", [0x01, 0xE0, 0xFF, 0x3F]),
            ("bne", "$0, $0, .+32763+4", [0x05, 0xE0, 0xFF, 0x3F]),
            ("repeat", "$0, .+32763+4", [0x09, 0xE0, 0xFF, 0x3F]),
            ("erepeat", ".+32763+4", [0x19, 0xE0, 0xFF, 0x3F]),
            ("bcpeq", "0, .+32763+4", [0x04, 0xD8, 0xFF, 0x3F]),
            ("bcpne", "0, .+32763+4", [0x05, 0xD8, 0xFF, 0x3F]),
            ("bcpat", "0, .+32763+4", [0x06, 0xD8, 0xFF, 0x3F]),
            ("bcpaf", "0, .+32763+4", [0x07, 0xD8, 0xFF, 0x3F]),
        ];
        for &(mnem, ops, expected) in odd_disp17_cases {
            assert_eq!(encode(mnem, ops), Ok(expected.to_vec()), "{mnem} {ops}");
        }

        // 4.2 Post-shift halfword boundaries for beqz/bnez, bra, beqi..bcpaf, beq..erepeat
        assert_eq!(encode("beqz", "$0, .+127"), Ok(vec![0x7E, 0xA0]));
        assert_eq!(
            encode("beqz", "$0, .-129"),
            Ok(vec![0x00, 0xE0, 0xBF, 0xFF])
        );
        assert_eq!(encode("bra", ".+2047"), Ok(vec![0xFE, 0xB7]));
        assert_eq!(encode("bra", ".-2049"), Ok(vec![0x01, 0xE0, 0xFF, 0xFB]));
        assert_eq!(
            encode("beqi", "$0, 0, .+65537"),
            Ok(vec![0x00, 0xE0, 0x00, 0x80])
        );
        assert_eq!(
            encode("beqi", "$0, 0, .-65534"),
            Ok(vec![0x00, 0xE0, 0x01, 0x80])
        );
        assert_eq!(
            encode("beqi", "$0, 0, .-65535"),
            Ok(vec![0x04, 0xE0, 0x04, 0x00, 0x08, 0xD8, 0x00, 0x00])
        );
        assert_eq!(
            encode("bcpeq", "0, .+65537"),
            Ok(vec![0x04, 0xD8, 0x00, 0x80])
        );
        assert_eq!(
            encode("bcpeq", "0, .-65535"),
            Ok(vec![0x05, 0xD8, 0x04, 0x00, 0x08, 0xD8, 0x00, 0x00])
        );
        assert_eq!(
            encode("beq", "$0, $0, .+65535"),
            Ok(vec![0x01, 0xE0, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("beq", "$0, $0, .-65535"),
            Ok(vec![0x01, 0xE0, 0x00, 0x80])
        );
        assert_eq!(
            encode("beq", "$0, $0, .-65537").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("repeat", "$0, .+65535"),
            Ok(vec![0x09, 0xE0, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("erepeat", ".-65535"),
            Ok(vec![0x19, 0xE0, 0x00, 0x80])
        );
        assert_eq!(
            encode("erepeat", ".-65537").unwrap_err().kind(),
            ErrorKind::Backend
        );
    }

    #[test]
    fn encodes_bsr_bsrv_and_jmp_boundaries() {
        // 4.3 bsr 16-bit odd boundary & 32-bit modulo-2^24 wrapping vectors
        assert_eq!(encode("bsr", ".+2047"), Ok(vec![0xFF, 0xB7]));
        assert_eq!(encode("bsr", ".-2049"), Ok(vec![0xF9, 0xDF, 0xF7, 0xFF]));
        let bsr_cases: &[(&str, [u8; 4])] = &[
            (".+0x7ffffa+4", [0xF9, 0xDF, 0xFF, 0x7F]),
            (".+0x7ffffb+4", [0xF9, 0xDF, 0xFF, 0x7F]),
            (".+0x7ffffc+4", [0x09, 0xD8, 0x00, 0x80]),
            (".+0x7ffffe+4", [0x19, 0xD8, 0x00, 0x80]),
            (".+0x7fffff+4", [0x19, 0xD8, 0x00, 0x80]),
            (".+0x1000000", [0x09, 0xD8, 0x00, 0x00]),
            (".-0x800001", [0xF9, 0xDF, 0xFF, 0x7F]),
        ];
        for &(ops, expected) in bsr_cases {
            assert_eq!(encode("bsr", ops), Ok(expected.to_vec()), "bsr {ops}");
        }

        // 4.3 bsrv strict signed 23-bit halfword bounds
        assert_eq!(
            encode("bsrv", ".+4+0x7ffffa"),
            Ok(vec![0xFB, 0xDF, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("bsrv", ".+4+0x7ffffb"),
            Ok(vec![0xFB, 0xDF, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("bsrv", ".+4+0x7ffffc").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("bsrv", ".-0x800000"),
            Ok(vec![0x0B, 0xD8, 0x00, 0x80])
        );
        assert_eq!(
            encode("bsrv", ".-0x800001").unwrap_err().kind(),
            ErrorKind::Backend
        );

        // Absolute jmp strictly rejects odd targets
        assert_eq!(
            encode("jmp", "0x1001").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("jmp", "0xffffff").unwrap_err().kind(),
            ErrorKind::Backend
        );
    }

    #[test]
    fn covers_integer_parser_errors_and_contract() {
        assert_eq!(parse_integer(" #+0X2a ").unwrap(), 42);
        assert_eq!(parse_integer("-42").unwrap(), -42);
        assert!(parse_integer("invalid").is_err());
        assert!(parse_integer("--170141183460469231731687303715884105728").is_err());

        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("unknown", "", ErrorKind::UnknownMnemonic),
            (".byte", "", ErrorKind::OperandCount),
            (".byte", "256", ErrorKind::Backend),
            ("mov", "$1, ", ErrorKind::OperandCount),
            ("mov", ", $1", ErrorKind::OperandCount),
            ("mov", "$1", ErrorKind::OperandCount),
            ("mov", "$1, )", ErrorKind::UnsupportedForm),
            ("mov", "$1, %(0)", ErrorKind::UnsupportedForm),
            ("mov", "$1, %bogus(0)", ErrorKind::UnsupportedForm),
            ("lw", "$1, 16(42)", ErrorKind::UnsupportedForm),
            ("lw", "$1, %lo(0($2)", ErrorKind::UnsupportedForm),
            ("lw", "$1, %lo)($2)", ErrorKind::UnsupportedForm),
            ("lw", "$1, ()", ErrorKind::UnsupportedForm),
            ("swcpi", "$c1, (42+)", ErrorKind::UnsupportedForm),
            ("add", "$1, 100", ErrorKind::Backend),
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

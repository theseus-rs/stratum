#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

mod reloc;

pub use reloc::{Encoded, RelocKind, RelocReq};

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an AVR GAS adapter failure.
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
    /// The operand combination or profile is outside the supported instruction set.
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

/// An AVR GAS adapter failure.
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
                if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::InvalidOperand)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_) => Self::new(ErrorKind::ImmediateOutOfRange),
            stratum_asm::Error::Unsupported(what) if what.contains("profile") => {
                Self::new(ErrorKind::UnsupportedForm)
            }
            stratum_asm::Error::Unsupported(_) => Self::new(ErrorKind::UnknownMnemonic),
            stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible AVR GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single AVR instruction into the little-endian byte order emitted by GNU `as`
/// using the default `avr2` machine profile.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, or the instruction is outside the `avr2` profile.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    encode_for_arch("avr2", mnemonic, operands)
}

/// Encodes a single AVR instruction together with any symbolic relocations using the default
/// `avr2` machine profile.
///
/// # Errors
///
/// Returns an [`Error`] under the same conditions as [`encode`].
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    encode_for_arch_with_relocs("avr2", mnemonic, operands)
}

/// Encodes one instruction for a concrete GNU AVR object-machine profile.
///
/// Supported profiles are `avr2` (the GNU default), `avr3`, `avr5`, `avr6`, `avr`, `avre`,
/// `avre+`, `avrxm`, `avrxt`, and `avrrc`.
///
/// # Errors
///
/// Returns an [`Error`] for an unknown profile or under the same conditions as [`encode`].
pub fn encode_for_arch(architecture: &str, mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    Ok(encode_for_arch_with_relocs(architecture, mnemonic, operands)?.bytes)
}

/// Encodes one AVR instruction for `architecture`, reporting any symbolic ELF relocations.
///
/// # Errors
///
/// Returns an [`Error`] for an unknown profile or under the same conditions as [`encode`].
pub fn encode_for_arch_with_relocs(
    architecture: &str,
    mnemonic: &str,
    operands: &str,
) -> Result<Encoded> {
    let backend_mode = validate_architecture(architecture)?;
    let lower = mnemonic.to_ascii_lowercase();
    if architecture == "avr6"
        && matches!(
            lower.as_str(),
            "des" | "lac" | "las" | "lat" | "lds16" | "sts16" | "xch"
        )
    {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }

    let mut module = AsmModule::from_target_spec(TargetSpec::avr());
    let mode = module.intern(backend_mode)?;
    module.target_mut().mode = Some(mode);
    let interned = module.intern(&lower)?;
    let mut instruction = Instruction::new(0, interned);
    let mut relocations = Vec::new();
    instruction.operands = parse_operands(&mut module, &lower, operands, &mut relocations)?;
    let bytes = stratum_asm_avr::backend().encode_instruction(&module, &instruction)?;
    Ok(Encoded { bytes, relocations })
}

fn validate_architecture(architecture: &str) -> Result<&'static str> {
    match architecture {
        "avr2" => Ok("avr2"),
        "avr3" => Ok("avr3"),
        "avr5" => Ok("avr5"),
        "avr6" | "avr" => Ok("avr"),
        "avre" => Ok("avre"),
        "avre+" => Ok("avre+"),
        "avrxm" => Ok("avrxm"),
        "avrxt" => Ok("avrxt"),
        "avrrc" => Ok("avrrc"),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn parse_operands(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: &str,
    relocations: &mut Vec<RelocReq>,
) -> Result<Vec<Operand>> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parts = split_operands(trimmed)?;
    let mut out = Vec::with_capacity(parts.len());
    for (index, part) in parts.iter().enumerate() {
        let piece = part.trim();
        out.push(parse_operand_for_slot(
            module,
            mnemonic,
            index,
            piece,
            relocations,
        )?);
    }
    Ok(out)
}

fn split_operands(operands: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0_u8;
    for (index, ch) in operands.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
            }
            ',' if depth == 0 => {
                parts.push(
                    operands
                        .get(start..index)
                        .ok_or(Error::new(ErrorKind::InvalidOperand))?,
                );
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    parts.push(
        operands
            .get(start..)
            .ok_or(Error::new(ErrorKind::InvalidOperand))?,
    );
    Ok(parts)
}

fn parse_operand_for_slot(
    module: &mut AsmModule,
    mnemonic: &str,
    slot: usize,
    operand: &str,
    relocations: &mut Vec<RelocReq>,
) -> Result<Operand> {
    if operand.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }

    if is_pointer_slot(mnemonic, slot)
        && let Some(ptr_operand) = try_parse_pointer_operand(module, operand)?
    {
        return Ok(ptr_operand);
    }

    if let Some(index) = register_index(operand) {
        return register(module, operand, index);
    }

    if is_branch_target_slot(mnemonic, slot) {
        return parse_branch_operand(mnemonic, operand, relocations);
    }

    if is_call_target_slot(mnemonic, slot) {
        return parse_call_operand(operand, relocations);
    }

    if is_data_addr_slot(mnemonic, slot) {
        return parse_data_addr_operand(operand, relocations);
    }

    if is_high_imm_slot(mnemonic, slot) {
        return parse_high_imm_operand(operand, relocations);
    }

    let value = eval_const_expr(operand)?;
    Ok(Operand::Immediate(Expr::Integer(value)))
}

fn is_pointer_slot(mnemonic: &str, slot: usize) -> bool {
    matches!(
        (mnemonic, slot),
        ("ld" | "ldd" | "lpm" | "elpm", 1)
            | ("st" | "std" | "spm" | "xch" | "las" | "lac" | "lat", 0)
    )
}

fn is_branch_target_slot(mnemonic: &str, slot: usize) -> bool {
    matches!(
        (mnemonic, slot),
        (
            "rjmp"
                | "rcall"
                | "brcs"
                | "brlo"
                | "breq"
                | "brmi"
                | "brvs"
                | "brlt"
                | "brhs"
                | "brts"
                | "brie"
                | "brcc"
                | "brsh"
                | "brne"
                | "brpl"
                | "brvc"
                | "brge"
                | "brhc"
                | "brtc"
                | "brid",
            0,
        ) | ("brbs" | "brbc", 1)
    )
}

fn is_call_target_slot(mnemonic: &str, slot: usize) -> bool {
    slot == 0 && matches!(mnemonic, "jmp" | "call")
}

fn is_data_addr_slot(mnemonic: &str, slot: usize) -> bool {
    matches!((mnemonic, slot), ("lds", 1) | ("sts", 0))
}

fn is_high_imm_slot(mnemonic: &str, slot: usize) -> bool {
    slot == 1
        && matches!(
            mnemonic,
            "ldi" | "cpi" | "sbci" | "subi" | "ori" | "sbr" | "andi" | "cbr"
        )
}

fn try_parse_pointer_operand(module: &mut AsmModule, text: &str) -> Result<Option<Operand>> {
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    let lower = compact.to_ascii_lowercase();
    match lower.as_str() {
        "x+" => return Ok(Some(pointer_update(module, "x", 26, "post-increment")?)),
        "y+" => return Ok(Some(pointer_update(module, "y", 28, "post-increment")?)),
        "z+" => return Ok(Some(pointer_update(module, "z", 30, "post-increment")?)),
        "-x" => return Ok(Some(pointer_update(module, "x", 26, "pre-decrement")?)),
        "-y" => return Ok(Some(pointer_update(module, "y", 28, "pre-decrement")?)),
        "-z" => return Ok(Some(pointer_update(module, "z", 30, "pre-decrement")?)),
        _ => {}
    }
    if let Some(disp_str) = lower.strip_prefix("y+") {
        let disp = eval_const_expr(disp_str)?;
        return Ok(Some(pointer_disp(module, "y", 28, disp)?));
    }
    if let Some(disp_str) = lower.strip_prefix("z+") {
        let disp = eval_const_expr(disp_str)?;
        return Ok(Some(pointer_disp(module, "z", 30, disp)?));
    }
    Ok(None)
}

fn pointer_update(
    module: &mut AsmModule,
    name: &'static str,
    index: u16,
    kind: &'static str,
) -> Result<Operand> {
    let ptr = Operand::Register(Register {
        name: module.intern(name)?,
        class: Some(module.intern("ptr")?),
        index: Some(index),
    });
    Ok(Operand::TargetSpecific {
        kind: module.intern(kind)?,
        fields: vec![ptr],
    })
}

fn pointer_disp(
    module: &mut AsmModule,
    name: &'static str,
    index: u16,
    displacement: i128,
) -> Result<Operand> {
    let mut mem = MemoryOperand::new();
    mem.base = Some(Register {
        name: module.intern(name)?,
        class: Some(module.intern("ptr")?),
        index: Some(index),
    });
    mem.displacement = Some(Expr::Integer(displacement));
    Ok(Operand::Memory(mem))
}

fn parse_branch_operand(
    mnemonic: &str,
    text: &str,
    relocations: &mut Vec<RelocReq>,
) -> Result<Operand> {
    if let Some(word_disp) = parse_dot_branch_offset(text)? {
        return Ok(Operand::Immediate(Expr::Integer(word_disp)));
    }
    if let Ok(value) = eval_const_expr(text) {
        return Ok(Operand::Immediate(Expr::Integer(value)));
    }
    let (symbol, addend) =
        parse_symbol_expr(text).ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    let kind = if matches!(mnemonic, "rjmp" | "rcall") {
        RelocKind::Pcrel13
    } else {
        RelocKind::Pcrel7
    };
    relocations.push(RelocReq {
        offset: 0,
        kind,
        symbol,
        addend,
    });
    Ok(Operand::Immediate(Expr::Integer(0)))
}

fn parse_dot_branch_offset(text: &str) -> Result<Option<i128>> {
    let compact: String = text.chars().filter(|ch| !ch.is_whitespace()).collect();
    if compact == "." {
        return Ok(Some(0));
    }
    let Some(rest) = compact.strip_prefix('.') else {
        return Ok(None);
    };
    if !rest.starts_with('+') && !rest.starts_with('-') {
        return Ok(None);
    }
    let byte_offset = parse_integer(rest)?;
    if byte_offset & 1 != 0 {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    Ok(Some(byte_offset / 2))
}

fn parse_call_operand(text: &str, relocations: &mut Vec<RelocReq>) -> Result<Operand> {
    if let Ok(value) = eval_const_expr(text) {
        return Ok(Operand::Immediate(Expr::Integer(value)));
    }
    let (symbol, addend) =
        parse_symbol_expr(text).ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    relocations.push(RelocReq {
        offset: 0,
        kind: RelocKind::Call,
        symbol,
        addend,
    });
    Ok(Operand::Immediate(Expr::Integer(0)))
}

fn parse_data_addr_operand(text: &str, relocations: &mut Vec<RelocReq>) -> Result<Operand> {
    if let Ok(value) = eval_const_expr(text) {
        return Ok(Operand::Immediate(Expr::Integer(value)));
    }
    if let Some((modifier, inner)) = split_modifier(text)
        && matches!(modifier, "pm" | "gs")
        && let Some((symbol, addend)) = parse_symbol_expr(inner)
    {
        relocations.push(RelocReq {
            offset: 2,
            kind: RelocKind::Abs16Pm,
            symbol,
            addend,
        });
        return Ok(Operand::Immediate(Expr::Integer(0)));
    }
    let (symbol, addend) =
        parse_symbol_expr(text).ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    relocations.push(RelocReq {
        offset: 2,
        kind: RelocKind::Abs16,
        symbol,
        addend,
    });
    Ok(Operand::Immediate(Expr::Integer(0)))
}

fn parse_high_imm_operand(text: &str, relocations: &mut Vec<RelocReq>) -> Result<Operand> {
    if let Ok(value) = eval_const_expr(text) {
        return Ok(Operand::Immediate(Expr::Integer(value)));
    }
    let Some((modifier, inner)) = split_modifier(text) else {
        return Err(Error::new(ErrorKind::InvalidOperand));
    };
    let (kind, sym_expr) = resolve_ldi_modifier(modifier, inner)?;
    let (symbol, addend) =
        parse_symbol_expr(sym_expr).ok_or(Error::new(ErrorKind::InvalidOperand))?;
    relocations.push(RelocReq {
        offset: 0,
        kind,
        symbol,
        addend,
    });
    Ok(Operand::Immediate(Expr::Integer(0)))
}

fn resolve_ldi_modifier<'a>(modifier: &str, inner: &'a str) -> Result<(RelocKind, &'a str)> {
    let trimmed = inner.trim();
    if let Some((nested_mod, nested_inner)) = split_modifier(trimmed) {
        return match (modifier, nested_mod) {
            ("lo8", "pm") => Ok((RelocKind::Lo8LdiPm, nested_inner)),
            ("hi8", "pm") => Ok((RelocKind::Hi8LdiPm, nested_inner)),
            ("hh8" | "hlo8", "pm") => Ok((RelocKind::Hh8LdiPm, nested_inner)),
            ("lo8", "gs") => Ok((RelocKind::Lo8LdiGs, nested_inner)),
            ("hi8", "gs") => Ok((RelocKind::Hi8LdiGs, nested_inner)),
            _ => Err(Error::new(ErrorKind::UnsupportedForm)),
        };
    }
    if let Some(negated) = trimmed.strip_prefix('-') {
        return match modifier {
            "lo8" => Ok((RelocKind::Lo8LdiNeg, negated.trim())),
            "hi8" => Ok((RelocKind::Hi8LdiNeg, negated.trim())),
            "hh8" | "hlo8" => Ok((RelocKind::Hh8LdiNeg, negated.trim())),
            _ => Err(Error::new(ErrorKind::UnsupportedForm)),
        };
    }
    match modifier {
        "lo8" => Ok((RelocKind::Lo8Ldi, trimmed)),
        "hi8" => Ok((RelocKind::Hi8Ldi, trimmed)),
        "hh8" | "hlo8" => Ok((RelocKind::Hh8Ldi, trimmed)),
        "hhi8" => Ok((RelocKind::Ms8Ldi, trimmed)),
        "pm_lo8" => Ok((RelocKind::Lo8LdiPm, trimmed)),
        "pm_hi8" => Ok((RelocKind::Hi8LdiPm, trimmed)),
        "pm_hh8" => Ok((RelocKind::Hh8LdiPm, trimmed)),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn split_modifier(text: &str) -> Option<(&str, &str)> {
    let trimmed = text.trim();
    let open = trimmed.find('(')?;
    let close = trimmed.rfind(')')?;
    if close != trimmed.len() - 1 {
        return None;
    }
    let name = trimmed.get(..open)?.trim();
    if name.is_empty() {
        return None;
    }
    let inner = trimmed.get(open + 1..close)?;
    Some((name, inner))
}

fn eval_const_expr(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    if let Some((modifier, inner)) = split_modifier(trimmed) {
        let value = eval_const_expr(inner)?;
        return apply_const_modifier(modifier, value);
    }
    if let Some(inner) = trimmed.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        return eval_const_expr(inner);
    }
    if let Some(rest) = trimmed.strip_prefix('~') {
        return Ok(!eval_const_expr(rest)?);
    }
    parse_integer(trimmed)
}

fn apply_const_modifier(modifier: &str, value: i128) -> Result<i128> {
    match modifier {
        "lo8" => Ok(value & 0xff),
        "hi8" => Ok((value >> 8) & 0xff),
        "hh8" | "hlo8" => Ok((value >> 16) & 0xff),
        "hhi8" => Ok((value >> 24) & 0xff),
        "pm" | "gs" => Ok(value >> 1),
        "pm_lo8" => Ok((value >> 1) & 0xff),
        "pm_hi8" => Ok((value >> 9) & 0xff),
        "pm_hh8" => Ok((value >> 17) & 0xff),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn register(module: &mut AsmModule, name: &str, index: u16) -> Result<Operand> {
    let name = module.intern(&name.to_ascii_lowercase())?;
    let class = module.intern("gpr")?;
    Ok(Operand::Register(Register {
        name,
        class: Some(class),
        index: Some(index),
    }))
}

fn register_index(name: &str) -> Option<u16> {
    let lower = name.to_ascii_lowercase();
    let raw = match lower.as_str() {
        "x" | "xl" => return Some(26),
        "xh" => return Some(27),
        "y" | "yl" => return Some(28),
        "yh" => return Some(29),
        "z" | "zl" => return Some(30),
        "zh" => return Some(31),
        _ => lower.strip_prefix('r')?,
    };
    let value = raw.parse::<u16>().ok()?;
    (value < 32).then_some(value)
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text.trim();
    let (negative, raw) = match text.strip_prefix('-') {
        Some(raw) => (true, raw),
        None => match text.strip_prefix('+') {
            Some(raw) => (false, raw),
            None => (false, text),
        },
    };
    if raw.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let (radix, digits) =
        if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
            (16, hex)
        } else if let Some(binary) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) {
            (2, binary)
        } else if let Some(octal) = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")) {
            (8, octal)
        } else {
            (10, raw)
        };
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(Error::new(ErrorKind::InvalidOperand))
}

fn parse_symbol_expr(text: &str) -> Option<(String, i64)> {
    let text = text.trim();
    if text.is_empty() {
        return None;
    }
    if let Some(pos) = text.find(['+', '-']) {
        let sym = text.get(..pos)?.trim();
        if !is_valid_symbol(sym) {
            return None;
        }
        let rest = text.get(pos..)?.trim();
        let addend_val = parse_integer(rest).ok()?;
        let addend = i64::try_from(addend_val).ok()?;
        return Some((sym.to_string(), addend));
    }
    if is_valid_symbol(text) {
        Some((text.to_string(), 0))
    } else {
        None
    }
}

fn is_valid_symbol(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || matches!(first, '_' | '.' | '$')) {
        return false;
    }
    chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '$'))
}

#[cfg(test)]
mod tests {
    use super::{
        Error, ErrorKind, RelocKind, encode, encode_for_arch, encode_for_arch_with_relocs,
        encode_with_relocs, is_valid_symbol, parse_integer, parse_operand_for_slot,
        parse_symbol_expr, register_index, split_modifier,
    };
    use crate::alloc_prelude::*;
    use alloc::format;
    use core::error::Error as _;
    use stratum_asm::AsmModule;
    use stratum_oir::TargetSpec;

    fn hex(bytes: &[u8]) -> String {
        let mut out = String::new();
        for byte in bytes {
            out.push(nibble(byte >> 4));
            out.push(nibble(byte & 0x0f));
        }
        out
    }

    fn nibble(value: u8) -> char {
        match value {
            0..=9 => char::from(b'0' + value),
            10..=15 => char::from(b'a' + (value - 10)),
            _ => '?',
        }
    }

    fn enc(mnemonic: &str, operands: &str) -> String {
        encode(mnemonic, operands)
            .ok()
            .map_or_default(|bytes| hex(&bytes))
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands)
            .err()
            .map_or(ErrorKind::Backend, |error| error.kind())
    }

    fn enc_arch(architecture: &str, mnemonic: &str, operands: &str) -> String {
        encode_for_arch(architecture, mnemonic, operands)
            .ok()
            .map_or_default(|bytes| hex(&bytes))
    }

    #[test]
    fn fixed_and_register_forms_encode() {
        assert_eq!(enc("nop", ""), "0000");
        assert_eq!(enc("ret", ""), "0895");
        assert_eq!(enc("com", "r16"), "0095");
        assert_eq!(enc("add", "r18,r19"), "230f");
        assert_eq!(enc("clr", "r23"), "7727");
        assert_eq!(enc("movw", "r24, r22"), "cb01");
        assert_eq!(enc("sbr", "r16, 0x0f"), "0f60");
        assert_eq!(enc("cbr", "r16, 0x0f"), "007f");
    }

    #[test]
    fn immediate_pointer_and_wide_forms_encode() {
        assert_eq!(enc("ldi", "r16,42"), "0ae2");
        assert_eq!(enc("ori", "r17,0x5a"), "1a65");
        assert_eq!(enc("adiw", "r24,63"), "cf96");
        assert_eq!(enc("adiw", "X, 10"), "1a96");
        assert_eq!(enc("adiw", "XL, 10"), "1a96");
        assert_eq!(enc("in", "r5,0x1f"), "5fb2");
        assert_eq!(enc("lds", "r24,0x1234"), "80913412");
        assert_eq!(enc_arch("avr3", "jmp", "0"), "0c940000");
        assert_eq!(enc_arch("avr5", "mul", "r24,r25"), "899f");
        assert_eq!(enc_arch("avr6", "eijmp", ""), "1994");
        assert_eq!(enc_arch("avr6", "eicall", ""), "1995");
        assert_eq!(enc_arch("avrxm", "xch", "Z, r16"), "0493");
        assert_eq!(enc_arch("avrxt", "las", "Z, r16"), "0593");
        assert_eq!(enc_arch("avre", "spm", ""), "e895");
        assert_eq!(enc_arch("avre+", "spm", "Z+"), "f895");
        assert_eq!(enc_arch("avrrc", "lds16", "r16, 1"), "01a0");

        // All indirect / auto-update / displacement pointer modes (verified against avr-as)
        assert_eq!(enc("ld", "r0, X"), "0c90");
        assert_eq!(enc("ld", "r0, X+"), "0d90");
        assert_eq!(enc("ld", "r0, -X"), "0e90");
        assert_eq!(enc("ld", "r0, Y"), "0880");
        assert_eq!(enc("ld", "r0, Y+"), "0990");
        assert_eq!(enc("ld", "r0, -Y"), "0a90");
        assert_eq!(enc("ldd", "r0, Y+5"), "0d80");
        assert_eq!(enc("ld", "r0, Z"), "0080");
        assert_eq!(enc("ld", "r0, Z+"), "0190");
        assert_eq!(enc("ld", "r0, -Z"), "0290");
        assert_eq!(enc("ldd", "r0, Z+63"), "07ac");
        assert_eq!(enc("st", "X, r0"), "0c92");
        assert_eq!(enc("st", "X+, r0"), "0d92");
        assert_eq!(enc("st", "-X, r0"), "0e92");
        assert_eq!(enc("std", "Y+5, r0"), "0d82");
        assert_eq!(enc("std", "Z+63, r0"), "07ae");
        assert_eq!(enc("lpm", "r16, Z"), "0491");
        assert_eq!(enc("lpm", "r16, Z+"), "0591");
        assert_eq!(enc_arch("avr5", "elpm", "r16, Z"), "0691");
        assert_eq!(enc_arch("avr5", "elpm", "r16, Z+"), "0791");
    }

    #[test]
    fn gas_modifiers_and_dot_branches_match_avr_as() {
        assert_eq!(enc("ldi", "r16, lo8(0x1234)"), "04e3");
        assert_eq!(enc("ldi", "r17, hi8(0x1234)"), "12e1");
        assert_eq!(enc("ldi", "r18, pm_lo8(0x1234)"), "2ae1");
        assert_eq!(enc("ldi", "r19, pm_hi8(0x1234)"), "39e0");
        assert_eq!(enc("ldi", "r20, hh8(0x123456)"), "42e1");
        assert_eq!(enc("ldi", "r20, hlo8(0x123456)"), "42e1");
        assert_eq!(enc("ldi", "r21, hhi8(0x12345678)"), "52e1");
        assert_eq!(enc("ldi", "r22, pm_hh8(0x246800)"), "62e1");
        assert_eq!(enc("ldi", "r23, lo8(pm(0x1234))"), "7ae1");
        assert_eq!(enc("ldi", "r24, lo8(gs(0x1234))"), "8ae1");
        assert_eq!(enc("ldi", "r16, (0x0f)"), "0fe0");
        assert_eq!(enc("ldi", "r16, lo8(~0xf0)"), "0fe0");

        // Dot-relative branches (verified against avr-as + avr-ld)
        assert_eq!(enc("rjmp", "."), "00c0");
        assert_eq!(enc("rjmp", ".+0"), "00c0");
        assert_eq!(enc("rjmp", ".+2"), "01c0");
        assert_eq!(enc("rjmp", ".+4"), "02c0");
        assert_eq!(enc("rjmp", ".-2"), "ffcf");
        assert_eq!(enc("breq", ".+2"), "09f0");
        assert_eq!(enc("breq", ".-2"), "f9f3");
        assert_eq!(enc("brbs", "0, .+2"), "08f0");
        assert_eq!(enc("rjmp", "0"), "00c0");
    }

    #[test]
    fn avr_relocations_are_emitted_accurately() {
        let rjmp = encode_with_relocs("rjmp", "target+2").unwrap();
        assert_eq!(hex(&rjmp.bytes), "00c0");
        assert_eq!(rjmp.relocations.len(), 1);
        assert_eq!(rjmp.relocations.first().unwrap().kind, RelocKind::Pcrel13);
        assert_eq!(rjmp.relocations.first().unwrap().offset, 0);
        assert_eq!(rjmp.relocations.first().unwrap().symbol, "target");
        assert_eq!(rjmp.relocations.first().unwrap().addend, 2);

        let local_label = encode_with_relocs("rjmp", ".L1").unwrap();
        assert_eq!(hex(&local_label.bytes), "00c0");
        assert_eq!(local_label.relocations.first().unwrap().symbol, ".L1");
        assert_eq!(
            local_label.relocations.first().unwrap().kind,
            RelocKind::Pcrel13
        );

        let breq = encode_with_relocs("breq", "loop_top").unwrap();
        assert_eq!(hex(&breq.bytes), "01f0");
        assert_eq!(breq.relocations.first().unwrap().kind, RelocKind::Pcrel7);

        let brbc = encode_with_relocs("brbc", "7, done").unwrap();
        assert_eq!(hex(&brbc.bytes), "07f4");
        assert_eq!(brbc.relocations.first().unwrap().kind, RelocKind::Pcrel7);

        let call = encode_for_arch_with_relocs("avr5", "call", "foo").unwrap();
        assert_eq!(hex(&call.bytes), "0e940000");
        assert_eq!(call.relocations.first().unwrap().kind, RelocKind::Call);
        assert_eq!(call.relocations.first().unwrap().offset, 0);

        let lds = encode_with_relocs("lds", "r16, var").unwrap();
        assert_eq!(hex(&lds.bytes), "00910000");
        assert_eq!(lds.relocations.first().unwrap().kind, RelocKind::Abs16);
        assert_eq!(lds.relocations.first().unwrap().offset, 2);

        let sts_pm = encode_with_relocs("sts", "pm(fn_sym), r16").unwrap();
        assert_eq!(hex(&sts_pm.bytes), "00930000");
        assert_eq!(sts_pm.relocations.first().unwrap().kind, RelocKind::Abs16Pm);
        assert_eq!(sts_pm.relocations.first().unwrap().offset, 2);

        let modifier_cases = [
            ("lo8(sym)", RelocKind::Lo8Ldi),
            ("hi8(sym)", RelocKind::Hi8Ldi),
            ("hh8(sym)", RelocKind::Hh8Ldi),
            ("hlo8(sym)", RelocKind::Hh8Ldi),
            ("hhi8(sym)", RelocKind::Ms8Ldi),
            ("pm_lo8(sym)", RelocKind::Lo8LdiPm),
            ("pm_hi8(sym)", RelocKind::Hi8LdiPm),
            ("pm_hh8(sym)", RelocKind::Hh8LdiPm),
            ("lo8(pm(sym))", RelocKind::Lo8LdiPm),
            ("hi8(pm(sym))", RelocKind::Hi8LdiPm),
            ("hh8(pm(sym))", RelocKind::Hh8LdiPm),
            ("lo8(gs(sym))", RelocKind::Lo8LdiGs),
            ("hi8(gs(sym))", RelocKind::Hi8LdiGs),
            ("lo8(-sym)", RelocKind::Lo8LdiNeg),
            ("hi8(-sym)", RelocKind::Hi8LdiNeg),
            ("hh8(-sym)", RelocKind::Hh8LdiNeg),
        ];
        for (expr, expected_kind) in modifier_cases {
            let enc = encode_with_relocs("ldi", &format!("r16, {expr}")).unwrap();
            assert_eq!(hex(&enc.bytes), "00e0", "{expr}");
            assert_eq!(
                enc.relocations.first().unwrap().kind,
                expected_kind,
                "{expr}"
            );
            assert_eq!(enc.relocations.first().unwrap().offset, 0, "{expr}");
        }
    }

    #[test]
    fn default_avr2_rejects_forms_that_require_a_different_machine_profile() {
        for (mnemonic, operands) in [
            ("call", "0"),
            ("des", "1"),
            ("eicall", ""),
            ("eijmp", ""),
            ("elpm", ""),
            ("fmul", "r16,r17"),
            ("fmuls", "r16,r17"),
            ("fmulsu", "r16,r17"),
            ("jmp", "0"),
            ("lac", "Z,r16"),
            ("las", "Z,r16"),
            ("lat", "Z,r16"),
            ("lds16", "r16,1"),
            ("mul", "r16,r17"),
            ("muls", "r16,r17"),
            ("mulsu", "r16,r17"),
            ("sts16", "1,r16"),
            ("xch", "Z,r16"),
        ] {
            assert_eq!(err(mnemonic, operands), ErrorKind::UnsupportedForm);
        }
        assert_eq!(err("EIJMP", ""), ErrorKind::UnsupportedForm);
        assert_eq!(
            encode_for_arch("avr99", "nop", "").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode_for_arch("avr6", "des", "1").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode_for_arch("avr3", "des", "1").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn parse_and_backend_errors_are_classified() {
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("ldi", "r16"), ErrorKind::OperandCount);
        assert_eq!(err("ldi", "r32,1"), ErrorKind::InvalidOperand);
        assert_eq!(err("ldi", "r16,not_int"), ErrorKind::InvalidOperand);
        assert_eq!(err("ldi", "r15,1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ldi", "r16,256"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ldi", "r16, lo8(sym"), ErrorKind::InvalidOperand);
        assert_eq!(err("ldi", "r16, lo8)sym("), ErrorKind::InvalidOperand);
        assert_eq!(err("ldi", "r16, lo8(1, 2)"), ErrorKind::InvalidOperand);
        assert_eq!(err("ldi", "r16, bogus(0x10)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("adiw", "r24, bogus(1)"), ErrorKind::InvalidOperand);
        assert_eq!(err("ldi", "r16, bogus(sym)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("ldi", "r16, lo8(1bad)"), ErrorKind::InvalidOperand);
        assert_eq!(err("ldi", "r16, hhi8(-sym)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("ldi", "r16, hhi8(pm(sym))"), ErrorKind::UnsupportedForm);
        assert_eq!(err("rjmp", ".+3"), ErrorKind::InvalidOperand);
        assert_eq!(err("rjmp", "1bad"), ErrorKind::InvalidOperand);
        assert_eq!(
            encode_for_arch("avr5", "call", "1bad").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(err("lds", "r16, 1bad"), ErrorKind::InvalidOperand);
        assert_eq!(err("lds", "r16, pm(1bad)"), ErrorKind::InvalidOperand);
    }

    #[test]
    fn parser_and_error_contract_cover_every_boundary() {
        let mut module = AsmModule::from_target_spec(TargetSpec::avr());
        let mut relocs = Vec::new();
        assert!(parse_operand_for_slot(&mut module, "ldi", 0, "", &mut relocs).is_err());
        assert!(!is_valid_symbol(""));
        assert!(!is_valid_symbol("1abc"));
        assert!(is_valid_symbol("_foo.1"));
        assert_eq!(parse_symbol_expr(""), None);
        assert_eq!(parse_symbol_expr("1bad+2"), None);
        assert_eq!(split_modifier("foo(x)y"), None);
        assert_eq!(split_modifier("(x)"), None);
        for (name, expected) in [
            ("x", Some(26)),
            ("XL", Some(26)),
            ("xh", Some(27)),
            ("y", Some(28)),
            ("yl", Some(28)),
            ("yh", Some(29)),
            ("z", Some(30)),
            ("zl", Some(30)),
            ("zh", Some(31)),
            ("r0", Some(0)),
            ("R31", Some(31)),
            ("r", None),
            ("rx", None),
            ("r32", None),
            ("plain", None),
        ] {
            assert_eq!(register_index(name), expected, "{name}");
        }
        for (text, expected) in [
            ("+42", 42),
            ("-42", -42),
            ("0x2a", 42),
            ("0X2A", 42),
            ("0b101010", 42),
            ("0o52", 42),
        ] {
            assert_eq!(parse_integer(text).unwrap(), expected);
        }
        for text in [
            "",
            "+",
            "-",
            "++1",
            "0x+1",
            "0x80000000000000000000000000000000",
            "0xg",
            "0b2",
            "0o8",
            "bad",
        ] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
        assert_eq!(nibble(16), '?');

        for (kind, message) in [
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
                ErrorKind::InvalidOperand,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("value"),
                ErrorKind::ImmediateOutOfRange,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("instruction outside selected profile"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}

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

/// A classification of a CRX GAS adapter failure.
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

/// A CRX GAS adapter failure.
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

/// Convenience result alias for fallible CRX GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

#[derive(Clone, Copy)]
enum ListClass {
    Gpr,
    User,
    Cop,
    CopSpec,
}

/// Encodes a single CRX instruction.
///
/// # Errors
///
/// Returns [`ErrorKind::UnknownMnemonic`], [`ErrorKind::OperandCount`],
/// [`ErrorKind::UnsupportedForm`], or [`ErrorKind::Backend`] if parsing or encoding fails.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    if mnem.is_empty() {
        return Err(Error::new(ErrorKind::UnknownMnemonic));
    }
    let parts = split_top_level(operands)?;
    let mut module = AsmModule::from_target_spec(TargetSpec::crx());
    let ops = parse_instruction_operands(&mut module, &mnem, &parts)?;
    let mnem_id = module.intern(&mnem)?;
    let mut insn = Instruction::new(0, mnem_id);
    insn.operands = ops;
    stratum_asm_crx::backend()
        .encode_instruction(&module, &insn)
        .map_err(Error::from)
}

fn parse_instruction_operands(
    module: &mut AsmModule,
    mnem: &str,
    parts: &[&str],
) -> Result<Vec<Operand>> {
    if mnem == "cinv" {
        let [flags] = parts else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let mask = parse_cinv_flags(flags)?;
        return Ok(vec![Operand::Immediate(Expr::Integer(i128::from(mask)))]);
    }

    let is_mem_load = matches!(mnem, "loadb" | "loadw" | "loadd");
    let is_mem_stor = matches!(mnem, "storb" | "storw" | "stord");
    let is_bit = matches!(
        mnem,
        "cbitb" | "sbitb" | "tbitb" | "cbitw" | "sbitw" | "tbitw" | "cbitd" | "sbitd" | "tbitd"
    );

    let list_class = match mnem {
        "loadma" | "storma" => Some(ListClass::User),
        "loadmcr" | "stormcr" => Some(ListClass::Cop),
        "loadmcsr" | "stormcsr" => Some(ListClass::CopSpec),
        "loadm" | "storm" | "push" | "pop" | "popret" | "pushx" => Some(ListClass::Gpr),
        _ => None,
    };

    let mut out = Vec::with_capacity(parts.len());
    for (idx, &part) in parts.iter().enumerate() {
        if let Some(cls) = list_class
            && part.starts_with('{')
        {
            let mask = parse_reglist(part, cls)?;
            out.push(Operand::Immediate(Expr::Integer(i128::from(mask))));
            continue;
        }
        let expect_mem = (is_mem_load && idx == 0)
            || (is_mem_stor && idx == 1)
            || (is_bit && idx == 1 && !is_gpr_name(part));
        if expect_mem {
            out.push(parse_memory_operand(module, part)?);
        } else {
            out.push(parse_scalar_operand(module, part)?);
        }
    }
    Ok(out)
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
            '(' | '{' | '[' => depth += 1,
            ')' | '}' | ']' => {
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

fn parse_cinv_flags(text: &str) -> Result<u8> {
    let inner = text
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?
        .trim();
    if inner.is_empty() {
        return Ok(0);
    }
    let mut mask = 0_u8;
    for tok in inner.split(',') {
        let bit = match tok.trim().to_ascii_lowercase().as_str() {
            "u" => 1_u8,
            "i" => 2,
            "d" => 4,
            "b" => 8,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        mask |= bit;
    }
    Ok(mask)
}

fn parse_reglist(text: &str, class: ListClass) -> Result<u16> {
    let inner = text
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?
        .trim();
    if inner.is_empty() {
        return Ok(0);
    }
    let mut mask = 0_u16;
    for tok in inner.split(',') {
        let idx = parse_list_reg(tok.trim(), class)?;
        mask |= 1_u16 << idx;
    }
    Ok(mask)
}

fn parse_list_reg(tok: &str, class: ListClass) -> Result<u8> {
    let lower = tok.to_ascii_lowercase();
    let idx = match class {
        ListClass::Gpr => parse_gpr_idx(&lower),
        ListClass::User => lower.strip_prefix('u').and_then(parse_reg16),
        ListClass::Cop => lower.strip_prefix('c').and_then(parse_reg16),
        ListClass::CopSpec => lower.strip_prefix("cs").and_then(parse_reg16),
    };
    idx.ok_or(Error::new(ErrorKind::UnsupportedForm))
}

fn parse_memory_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some((disp_raw, rest)) = text.split_once('(') {
        let (body, post_inc) = if let Some(s) = rest.strip_suffix(")+") {
            (s, true)
        } else if let Some(s) = rest.strip_suffix(')') {
            (s, false)
        } else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        let disp_str = disp_raw.trim();
        let disp = if disp_str.is_empty() {
            0
        } else {
            parse_bare_integer(disp_str)?
        };
        let inner = split_top_level(body)?;
        match inner.as_slice() {
            [rb_s] => {
                if !is_gpr_name(rb_s) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(reg_sym(module, rb_s)?),
                    index: None,
                    scale: if post_inc { 2 } else { 1 },
                    displacement: Some(Expr::Integer(disp)),
                }));
            }
            [base_s, idx_s] => {
                if post_inc || !is_gpr_name(base_s) || !is_gpr_name(idx_s) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(reg_sym(module, base_s)?),
                    index: Some(reg_sym(module, idx_s)?),
                    scale: 1,
                    displacement: Some(Expr::Integer(disp)),
                }));
            }
            [base_s, idx_s, sc_s] => {
                if post_inc || !is_gpr_name(base_s) || !is_gpr_name(idx_s) {
                    return Err(Error::new(ErrorKind::UnsupportedForm));
                }
                let sc_val = parse_bare_integer(sc_s)?;
                let scale =
                    u8::try_from(sc_val).map_err(|_| Error::new(ErrorKind::UnsupportedForm))?;
                return Ok(Operand::Memory(MemoryOperand {
                    base: Some(reg_sym(module, base_s)?),
                    index: Some(reg_sym(module, idx_s)?),
                    scale,
                    displacement: Some(Expr::Integer(disp)),
                }));
            }
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        }
    }
    let addr = parse_bare_integer(text)?;
    Ok(Operand::Memory(MemoryOperand {
        base: None,
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(addr)),
    }))
}

fn parse_scalar_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let text = text.trim();
    if let Some(imm_s) = text.strip_prefix('$') {
        let val = parse_bare_integer(imm_s)?;
        return Ok(Operand::Immediate(Expr::Integer(val)));
    }
    if let Some(rel) = text.strip_prefix('*') {
        let rel = rel.trim();
        let val = if rel.is_empty() {
            0
        } else {
            parse_bare_integer(rel)?
        };
        return Ok(Operand::Immediate(Expr::Integer(val)));
    }
    if is_named_reg_or_vec(text) {
        return Ok(Operand::Register(reg_sym(module, text)?));
    }
    let val = parse_bare_integer(text)?;
    Ok(Operand::Immediate(Expr::Integer(val)))
}

fn reg_sym(module: &mut AsmModule, name: &str) -> Result<Register> {
    Ok(Register {
        name: module.intern(&name.trim().to_ascii_lowercase())?,
        class: None,
        index: None,
    })
}

fn parse_reg16(digits: &str) -> Option<u8> {
    let idx: u8 = digits.parse().ok()?;
    (idx < 16).then_some(idx)
}

fn parse_gpr_idx(lower: &str) -> Option<u8> {
    match lower {
        "ra" => Some(14),
        "sp" => Some(15),
        _ => lower.strip_prefix('r').and_then(parse_reg16),
    }
}

fn is_gpr_name(text: &str) -> bool {
    parse_gpr_idx(&text.trim().to_ascii_lowercase()).is_some()
}

fn is_named_reg_or_vec(text: &str) -> bool {
    let lower = text.trim().to_ascii_lowercase();
    if parse_gpr_idx(&lower).is_some() {
        return true;
    }
    if matches!(
        lower.as_str(),
        "hi" | "lo"
            | "psr"
            | "intbase"
            | "isp"
            | "cfg"
            | "usp"
            | "uhi"
            | "ulo"
            | "nmi"
            | "svc"
            | "dvz"
            | "flg"
            | "bpt"
            | "und"
    ) {
        return true;
    }
    if let Some(d) = lower.strip_prefix("cs")
        && parse_reg16(d).is_some()
    {
        return true;
    }
    if let Some(d) = lower.strip_prefix('c')
        && parse_reg16(d).is_some()
    {
        return true;
    }
    false
}

fn parse_bare_integer(text: &str) -> Result<i128> {
    let raw = text.trim();
    let (negative, digits) = if let Some(rest) = raw.strip_prefix('-') {
        (true, rest.trim_start())
    } else if let Some(rest) = raw.strip_prefix('+') {
        (false, rest.trim_start())
    } else {
        (false, raw)
    };
    let (radix, digits) = if let Some(hex) = digits.strip_prefix("0x") {
        (16, hex)
    } else if let Some(hex) = digits.strip_prefix("0X") {
        (16, hex)
    } else if let Some(octal) = digits.strip_prefix('0')
        && !octal.is_empty()
    {
        (8, octal)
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
    fn encodes_crx_alu_shifts_branches_memory_and_bits() {
        assert_eq!(encode("nop", ""), Ok(vec![0x02, 0x30]));
        assert_eq!(encode("excp", "svc"), Ok(vec![0xF5, 0xFF]));
        assert_eq!(encode("addb", "$0x1 , r5"), Ok(vec![0x15, 0x01]));
        assert_eq!(encode("addd", "$-4, r2"), Ok(vec![0x52, 0x21]));
        assert_eq!(
            encode("addd", "$0x2A4C6E80, r2"),
            Ok(vec![0xF2, 0x21, 0x4C, 0x2A, 0x80, 0x6E])
        );
        assert_eq!(encode("sllb", "$3, r1"), Ok(vec![0x31, 0xFC]));
        assert_eq!(encode("rotd", "$5, r2"), Ok(vec![0x08, 0x30, 0x52, 0xF0]));
        assert_eq!(encode("jump", "sp"), Ok(vec![0xEF, 0xBA]));
        assert_eq!(encode("br", "*+16"), Ok(vec![0x08, 0x7E]));
        assert_eq!(encode("beq", "*-8"), Ok(vec![0xFC, 0x70]));
        assert_eq!(encode("br", "*"), Ok(vec![0x00, 0x7E]));
        assert_eq!(
            encode("cmpbeqb", "$0X1, r2, 16"),
            Ok(vec![0xC1, 0x30, 0x08, 0x20])
        );
        assert_eq!(
            encode("cmovned", "r1, r2"),
            Ok(vec![0x08, 0x30, 0x12, 0x71])
        );

        // All 7 memory addressing modes
        assert_eq!(encode("loadd", "(r2), r1"), Ok(vec![0x02, 0xA1]));
        assert_eq!(encode("loadd", "0(r2), r1"), Ok(vec![0x02, 0xA1]));
        assert_eq!(encode("loadd", "8(r2), r1"), Ok(vec![0x22, 0xA1]));
        assert_eq!(
            encode("loadd", "100(r2), r1"),
            Ok(vec![0xE2, 0xA1, 0x64, 0x00])
        );
        assert_eq!(
            encode("loadd", "0x102000, r1"),
            Ok(vec![0x21, 0x33, 0x10, 0x00, 0x00, 0x20])
        );
        assert_eq!(
            encode("loadd", "16(r2)+, r1"),
            Ok(vec![0xA1, 0x32, 0x10, 0x20])
        );
        assert_eq!(
            encode("loadd", "4(r2, r3, 4), r1"),
            Ok(vec![0xE1, 0x32, 0x84, 0x23])
        );
        assert_eq!(
            encode("loadd", "(r2, r3), r1"),
            Ok(vec![0xE1, 0x32, 0x00, 0x23])
        );
        assert_eq!(
            encode("stord", "$5, 16(r2)"),
            Ok(vec![0x65, 0x36, 0x10, 0x20])
        );

        // Bit ops
        assert_eq!(encode("cbitb", "$3, (r2)"), Ok(vec![0x32, 0xFE]));
        assert_eq!(encode("sbitd", "$5, r2"), Ok(vec![0x08, 0x30, 0x52, 0xF8]));
        assert_eq!(encode("tbitd", "r1, r2"), Ok(vec![0x08, 0x30, 0x12, 0x3A]));
    }

    #[test]
    fn encodes_crx_stack_sys_cop_ram_and_ext() {
        assert_eq!(encode("push", "r3"), Ok(vec![0xB3, 0xFF]));
        assert_eq!(
            encode("push", "sp, {r0, r1, ra}"),
            Ok(vec![0x6F, 0x34, 0x03, 0x40])
        );
        assert_eq!(
            encode("loadma", "r1, {u0, u2}"),
            Ok(vec![0x51, 0x32, 0x05, 0x00])
        );
        assert_eq!(encode("loadm", "r1, {}"), Ok(vec![0x41, 0x32, 0x00, 0x00]));
        assert_eq!(encode("mtpr", "r1, psr"), Ok(vec![0x09, 0x30, 0x12, 0x01]));
        assert_eq!(
            encode("mfpr", "intbase, r2"),
            Ok(vec![0x0A, 0x30, 0x02, 0x13])
        );
        assert_eq!(
            encode("cinv", "[u, i, d, b]"),
            Ok(vec![0x10, 0x30, 0x0F, 0x00])
        );
        assert_eq!(encode("cinv", "[]"), Ok(vec![0x10, 0x30, 0x00, 0x00]));
        assert_eq!(
            encode("loadmcr", "$3, r1, {c2,c3,c5}"),
            Ok(vec![0x13, 0x31, 0x01, 0x30, 0x2C, 0x00])
        );
        assert_eq!(
            encode("stormcsr", "$3, r1, {cs0, cs15}"),
            Ok(vec![0x13, 0x31, 0x31, 0x30, 0x01, 0x80])
        );
        assert_eq!(
            encode("mtcr", "$1, r2, c3"),
            Ok(vec![0x11, 0x30, 0x23, 0x30])
        );
        assert_eq!(
            encode("mtcsr", "$1, r2, cs3"),
            Ok(vec![0x11, 0x30, 0x23, 0x32])
        );
        assert_eq!(
            encode("ram", "$1, $2, $3, r4, r5"),
            Ok(vec![0x04, 0x3E, 0x45, 0x43])
        );
        assert_eq!(encode("bswap", "r1, r2"), Ok(vec![0x08, 0x30, 0x12, 0x3F]));
    }

    #[test]
    fn encodes_octal_literals_and_immediate_widths() {
        // Octal integer literals across ALU, shifts, bit ops, cmpb
        assert_eq!(
            encode("andd", "$06100, r1"),
            Ok(vec![0xE1, 0x23, 0x40, 0x0C])
        );
        assert_eq!(
            encode("andd", "$-0543, r1"),
            Ok(vec![0xE1, 0x23, 0x9D, 0xFE])
        );
        assert_eq!(encode("andd", "$037, r1"), Ok(vec![0xE1, 0x23, 0x1F, 0x00]));
        assert_eq!(
            encode("andd", "$017777777777, r1"),
            Ok(vec![0xF1, 0x23, 0xFF, 0x7F, 0xFF, 0xFF])
        );
        assert_eq!(
            encode("andd", "$-017777777777, r1"),
            Ok(vec![0xF1, 0x23, 0x00, 0x80, 0x01, 0x00])
        );
        assert_eq!(encode("andd", "$020, r1"), Ok(vec![0x91, 0x23]));
        assert_eq!(encode("andd", "$060, r1"), Ok(vec![0xD1, 0x23]));
        assert_eq!(
            encode("andd", "$-027, r1"),
            Ok(vec![0xE1, 0x23, 0xE9, 0xFF])
        );
        assert_eq!(encode("sraw", "$013, r6"), Ok(vec![0xB6, 0xB8]));
        assert_eq!(encode("srad", "$017, r4"), Ok(vec![0xF4, 0xF4]));
        assert_eq!(encode("sbitd", "$014, (r3)"), Ok(vec![0xC3, 0xF8]));
        assert_eq!(
            encode("andd", "$08, r1").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );

        // 2. Signed 32-bit wrapping & immediate width selection
        assert_eq!(encode("andd", "$0xffffffff, r1"), Ok(vec![0x61, 0x23]));
        assert_eq!(encode("andd", "$4294967295, r1"), Ok(vec![0x61, 0x23]));
        assert_eq!(encode("subcd", "$0xffffffff, r1"), Ok(vec![0x61, 0x28]));
        assert_eq!(encode("xord", "$0xffffffff, r1"), Ok(vec![0x61, 0x29]));
        assert_eq!(encode("muld", "$0xffffffff, r1"), Ok(vec![0x61, 0x2A]));
        assert_eq!(encode("andd", "$0xfffffffc, r1"), Ok(vec![0x51, 0x23]));
        assert_eq!(
            encode("andd", "$4294967294, r1"),
            Ok(vec![0xE1, 0x23, 0xFE, 0xFF])
        );
        assert_eq!(
            encode("subcd", "$4294967294, r1"),
            Ok(vec![0xE1, 0x28, 0xFE, 0xFF])
        );
        assert_eq!(
            encode("xord", "$4294967294, r1"),
            Ok(vec![0xE1, 0x29, 0xFE, 0xFF])
        );
        assert_eq!(
            encode("muld", "$4294967294, r1"),
            Ok(vec![0xE1, 0x2A, 0xFE, 0xFF])
        );
        assert_eq!(
            encode("andd", "$0xffff8000, r1"),
            Ok(vec![0xE1, 0x23, 0x00, 0x80])
        );
        assert_eq!(
            encode("andd", "$32768, r1"),
            Ok(vec![0xF1, 0x23, 0x00, 0x00, 0x00, 0x80])
        );
        assert_eq!(
            encode("andd", "$0xffff7fff, r1"),
            Ok(vec![0xF1, 0x23, 0xFF, 0xFF, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("andw", "$0xffff, r1").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(encode("andw", "$-1, r1"), Ok(vec![0x61, 0x13]));
        assert_eq!(
            encode("andb", "$0xff, r1"),
            Ok(vec![0xE1, 0x03, 0xFF, 0x00])
        );
        assert_eq!(encode("andb", "$-1, r1"), Ok(vec![0x61, 0x03]));
    }

    #[test]
    fn encodes_branch_and_cmpb_boundaries() {
        // Branch (b<cc>) & compare-and-branch (cmpb<cc>w) displacement wrapping & boundaries
        assert_eq!(encode("blo", "*+4294967294"), Ok(vec![0xFF, 0x7A]));
        assert_eq!(encode("blo", "*+0xfffffffe"), Ok(vec![0xFF, 0x7A]));
        assert_eq!(encode("blo", "*-2"), Ok(vec![0xFF, 0x7A]));
        assert_eq!(encode("blo", "*-256"), Ok(vec![0x80, 0x7A]));
        assert_eq!(encode("blo", "*+252"), Ok(vec![0x7E, 0x7A, 0x7E, 0x00]));
        assert_eq!(encode("blo", "*+254"), Ok(vec![0x7E, 0x7A, 0x7F, 0x00]));
        assert_eq!(encode("blo", "*-258"), Ok(vec![0x7E, 0x7A, 0x7F, 0xFF]));
        assert_eq!(encode("blo", "*-0x10000"), Ok(vec![0x7E, 0x7A, 0x00, 0x80]));
        assert_eq!(encode("blo", "*+0xfffe"), Ok(vec![0x7E, 0x7A, 0xFF, 0x7F]));
        assert_eq!(
            encode("blo", "*+0x10000"),
            Ok(vec![0x7F, 0x7A, 0x00, 0x00, 0x00, 0x80])
        );
        assert_eq!(
            encode("blo", "*-0x10002"),
            Ok(vec![0x7F, 0x7A, 0xFF, 0xFF, 0xFF, 0x7F])
        );
        assert_eq!(
            encode("blo", "*+0x1000000"),
            Ok(vec![0x7F, 0x7A, 0x80, 0x00, 0x00, 0x00])
        );

        assert_eq!(
            encode("cmpbgew", "$024, r5, *+254"),
            Ok(vec![0xDB, 0x30, 0x7F, 0x5D])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, *-256"),
            Ok(vec![0xDB, 0x30, 0x80, 0x5D])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, -0x100"),
            Ok(vec![0xDB, 0x30, 0x80, 0x5D])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, 4294967294"),
            Ok(vec![0xDB, 0x30, 0xFF, 0x5D])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, -0x100000"),
            Ok(vec![0xDB, 0x31, 0xF8, 0x5D, 0x00, 0x00])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, *-0x100000"),
            Ok(vec![0xDB, 0x31, 0xF8, 0x5D, 0x00, 0x00])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, 0x100000"),
            Ok(vec![0xDB, 0x31, 0x08, 0x5D, 0x00, 0x00])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, *+256"),
            Ok(vec![0xDB, 0x31, 0x00, 0x5D, 0x80, 0x00])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, *-258"),
            Ok(vec![0xDB, 0x31, 0xFF, 0x5D, 0x7F, 0xFF])
        );
        assert_eq!(
            encode("cmpbgew", "$024, r5, 0x1000000").unwrap_err().kind(),
            ErrorKind::Backend
        );
    }

    #[test]
    fn covers_error_paths_and_contract() {
        for (mnem, ops, expected) in [
            ("", "", ErrorKind::UnknownMnemonic),
            ("unknown", "", ErrorKind::UnknownMnemonic),
            ("cinv", "", ErrorKind::OperandCount),
            ("cinv", "i", ErrorKind::UnsupportedForm),
            ("cinv", "[z]", ErrorKind::UnsupportedForm),
            ("addb", "$1, ", ErrorKind::OperandCount),
            ("addb", ", r1", ErrorKind::OperandCount),
            ("addb", "$1), r1", ErrorKind::UnsupportedForm),
            ("addb", "($1, r1", ErrorKind::UnsupportedForm),
            ("loadm", "r1, {r0", ErrorKind::UnsupportedForm),
            ("loadm", "r1, {bad}", ErrorKind::UnsupportedForm),
            ("loadd", "4(r2, r1", ErrorKind::UnsupportedForm),
            ("loadd", "(r2)x, r1", ErrorKind::UnsupportedForm),
            ("loadd", "(bad), r1", ErrorKind::UnsupportedForm),
            ("loadd", "(r2, r3)+, r1", ErrorKind::UnsupportedForm),
            ("loadd", "(bad, r3), r1", ErrorKind::UnsupportedForm),
            ("loadd", "(r2, bad), r1", ErrorKind::UnsupportedForm),
            ("loadd", "(r2, r3, 4)+, r1", ErrorKind::UnsupportedForm),
            ("loadd", "(bad, r3, 4), r1", ErrorKind::UnsupportedForm),
            ("loadd", "(r2, r3, 256), r1", ErrorKind::UnsupportedForm),
            ("loadd", "(r2, bad, 4), r1", ErrorKind::UnsupportedForm),
            ("loadd", "(r2, r3, 4, 5), r1", ErrorKind::UnsupportedForm),
            ("addb", "$bad, r1", ErrorKind::UnsupportedForm),
            (
                "addb",
                "$--170141183460469231731687303715884105728, r1",
                ErrorKind::UnsupportedForm,
            ),
            ("addb", "c16, r1", ErrorKind::UnsupportedForm),
            ("addb", "cs16, r1", ErrorKind::UnsupportedForm),
            ("sllb", "$8, r1", ErrorKind::Backend),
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

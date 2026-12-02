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

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::{format, vec};
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of an Alpha GAS adapter failure.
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

/// An Alpha GAS adapter failure.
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
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("operand") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::UnknownMnemonic)
                }
            }
            stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible Alpha GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single Alpha instruction into the byte order emitted by GNU `as`.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, or the requested operand combination is outside the supported ISA.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::alpha());
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let operands = parse_operands(&mut module, operands)?;
    let (mnemonic, operands) = normalize_instruction(&mut module, &mnemonic, operands)?;
    let mnemonic = module.intern(&mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = operands;
    Ok(stratum_asm_alpha::backend().encode_instruction(&module, &instruction)?)
}

fn normalize_instruction(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> Result<(String, Vec<Operand>)> {
    if let Some(expanded) = expand_pseudo(module, mnemonic, &operands)? {
        return Ok(expanded);
    }
    if is_jump_mnemonic(mnemonic) {
        return normalize_jump(module, mnemonic, operands);
    }
    if !is_branch_mnemonic(mnemonic) {
        return Ok((mnemonic.to_string(), operands));
    }
    normalize_branch(module, mnemonic, &operands)
}

fn expand_pseudo(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<Option<(String, Vec<Operand>)>> {
    let expanded = match mnemonic {
        "unop" => {
            require_operands(operands, 0)?;
            let sp = register(module, 30, RegClass::Gpr)?;
            let zero = register(module, 31, RegClass::Gpr)?;
            let memory = MemoryOperand {
                base: Some(sp),
                index: None,
                scale: 1,
                displacement: None,
            };
            (
                "ldq_u",
                vec![Operand::Register(zero), Operand::Memory(memory)],
            )
        }
        "fnop" => {
            require_operands(operands, 0)?;
            let fzero = Operand::Register(register(module, 31, RegClass::Fpr)?);
            ("cpys", vec![fzero.clone(), fzero.clone(), fzero])
        }
        "clr" => {
            let [dst] = exact_slice::<1>(operands)?;
            let zero = Operand::Register(register(module, 31, RegClass::Gpr)?);
            ("bis", vec![zero.clone(), zero, dst.clone()])
        }
        "fclr" => {
            let [dst] = exact_slice::<1>(operands)?;
            let fzero = Operand::Register(register(module, 31, RegClass::Fpr)?);
            ("cpys", vec![fzero.clone(), fzero, dst.clone()])
        }
        "mov" => return Ok(Some(expand_mov(module, operands)?)),
        "not" => expand_unary_zero(module, "ornot", operands)?,
        "negq" => expand_unary_zero(module, "subq", operands)?,
        "negl" => expand_unary_zero(module, "subl", operands)?,
        "negq/v" => expand_unary_zero(module, "subq/v", operands)?,
        "negl/v" => expand_unary_zero(module, "subl/v", operands)?,
        "sextl" => expand_unary_zero(module, "addl", operands)?,
        "fmov" => {
            let [src, dst] = exact_slice::<2>(operands)?;
            ("cpys", vec![src.clone(), src.clone(), dst.clone()])
        }
        "fneg" => {
            let [src, dst] = exact_slice::<2>(operands)?;
            ("cpysn", vec![src.clone(), src.clone(), dst.clone()])
        }
        "fabs" => {
            let [src, dst] = exact_slice::<2>(operands)?;
            let fzero = Operand::Register(register(module, 31, RegClass::Fpr)?);
            ("cpys", vec![fzero, src.clone(), dst.clone()])
        }
        _ => return Ok(None),
    };
    Ok(Some((expanded.0.to_string(), expanded.1)))
}

fn expand_mov(module: &mut AsmModule, operands: &[Operand]) -> Result<(String, Vec<Operand>)> {
    let [src, dst] = exact_slice::<2>(operands)?;
    let zero = register(module, 31, RegClass::Gpr)?;
    if let Operand::Immediate(Expr::Integer(value)) = src
        && !(0..=255).contains(value)
    {
        let memory = MemoryOperand {
            base: Some(zero),
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(*value)),
        };
        return Ok((
            "lda".to_string(),
            vec![dst.clone(), Operand::Memory(memory)],
        ));
    }
    Ok((
        "bis".to_string(),
        vec![Operand::Register(zero), src.clone(), dst.clone()],
    ))
}

fn expand_unary_zero(
    module: &mut AsmModule,
    target: &'static str,
    operands: &[Operand],
) -> Result<(&'static str, Vec<Operand>)> {
    let [src, dst] = exact_slice::<2>(operands)?;
    let zero = Operand::Register(register(module, 31, RegClass::Gpr)?);
    Ok((target, vec![zero, src.clone(), dst.clone()]))
}

fn require_operands(operands: &[Operand], expected: usize) -> Result<()> {
    if operands.len() == expected {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn exact_slice<const N: usize>(operands: &[Operand]) -> Result<&[Operand; N]> {
    operands
        .try_into()
        .map_err(|_| Error::new(ErrorKind::OperandCount))
}

fn normalize_branch(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: &[Operand],
) -> Result<(String, Vec<Operand>)> {
    let (register_op, offset_op) = match operands {
        [offset] if mnemonic == "br" => (
            Operand::Register(register(module, 31, RegClass::Gpr)?),
            offset.clone(),
        ),
        [reg, offset] => (reg.clone(), offset.clone()),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let offset = immediate_value(&offset_op)?;
    if offset % 4 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok((
        mnemonic.to_string(),
        vec![register_op, Operand::Immediate(Expr::Integer(offset / 4))],
    ))
}

fn normalize_jump(
    module: &mut AsmModule,
    mnemonic: &str,
    operands: Vec<Operand>,
) -> Result<(String, Vec<Operand>)> {
    let default_hint = i128::from(matches!(mnemonic, "ret" | "jsr_coroutine"));
    match operands.as_slice() {
        [] => Ok((mnemonic.to_string(), operands)),
        [target] => {
            let base = unwrap_jump_target(target)?;
            let default_ra = if matches!(mnemonic, "jsr" | "jsr_coroutine") {
                26
            } else {
                31
            };
            Ok((
                mnemonic.to_string(),
                vec![
                    Operand::Register(register(module, default_ra, RegClass::Gpr)?),
                    base,
                    Operand::Immediate(Expr::Integer(default_hint)),
                ],
            ))
        }
        [destination, target] => {
            let base = unwrap_jump_target(target)?;
            Ok((
                mnemonic.to_string(),
                vec![
                    destination.clone(),
                    base,
                    Operand::Immediate(Expr::Integer(default_hint)),
                ],
            ))
        }
        [destination, target, hint] => {
            let Operand::Memory(memory) = target else {
                return Ok((mnemonic.to_string(), operands));
            };
            let base = extract_jump_base(memory)?;
            let hint = if matches!(mnemonic, "jmp" | "jsr") {
                Operand::Immediate(Expr::Integer(immediate_value(hint)? / 4))
            } else {
                hint.clone()
            };
            Ok((
                mnemonic.to_string(),
                vec![destination.clone(), Operand::Register(base), hint],
            ))
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn unwrap_jump_target(target: &Operand) -> Result<Operand> {
    match target {
        Operand::Memory(memory) => extract_jump_base(memory).map(Operand::Register),
        Operand::Register(reg) => Ok(Operand::Register(*reg)),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn extract_jump_base(memory: &MemoryOperand) -> Result<Register> {
    if memory.index.is_some() || memory.scale != 1 || memory.displacement.is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    memory
        .base
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))
}

fn is_jump_mnemonic(mnemonic: &str) -> bool {
    matches!(mnemonic, "jmp" | "jsr" | "ret" | "jsr_coroutine")
}

fn is_branch_mnemonic(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "br" | "fbeq"
            | "fblt"
            | "fble"
            | "bsr"
            | "fbne"
            | "fbge"
            | "fbgt"
            | "blbc"
            | "beq"
            | "blt"
            | "ble"
            | "blbs"
            | "bne"
            | "bge"
            | "bgt"
    )
}

fn parse_operands(module: &mut AsmModule, operands: &str) -> Result<Vec<Operand>> {
    let operands = operands.trim();
    if operands.is_empty() {
        return Ok(Vec::new());
    }
    operands
        .split(',')
        .map(str::trim)
        .map(|operand| parse_operand(module, operand))
        .collect()
}

fn parse_operand(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    if operand.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    if operand.ends_with(')') && operand.contains('(') {
        return parse_memory(module, operand);
    }
    if let Some((index, class)) = register_index(operand) {
        return register(module, index, class).map(Operand::Register);
    }
    let value = parse_integer(operand)?;
    Ok(Operand::Immediate(Expr::Integer(value)))
}

fn parse_memory(module: &mut AsmModule, operand: &str) -> Result<Operand> {
    let (displacement, rest) = operand
        .split_once('(')
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    let base = rest
        .strip_suffix(')')
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?
        .trim();
    let displacement = displacement.trim();
    let Some((index, RegClass::Gpr)) = register_index(base) else {
        return Err(Error::new(ErrorKind::UnknownRegister));
    };
    let displacement = if displacement.is_empty() {
        None
    } else {
        let value = parse_integer(displacement)?;
        (value != 0).then_some(Expr::Integer(value))
    };
    Ok(Operand::Memory(MemoryOperand {
        base: Some(register(module, index, RegClass::Gpr)?),
        index: None,
        scale: 1,
        displacement,
    }))
}

fn register(module: &mut AsmModule, index: u16, class: RegClass) -> Result<Register> {
    let name = match class {
        RegClass::Gpr => match index {
            15 => "fp".to_string(),
            30 => "sp".to_string(),
            31 => "zero".to_string(),
            _ => format!("r{index}"),
        },
        RegClass::Fpr => format!("f{index}"),
    };
    let class_name = match class {
        RegClass::Gpr => "gpr",
        RegClass::Fpr => "fpr",
    };
    Ok(Register {
        name: module.intern(&name)?,
        class: Some(module.intern(class_name)?),
        index: Some(index),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegClass {
    Gpr,
    Fpr,
}

fn register_index(name: &str) -> Option<(u16, RegClass)> {
    let explicitly_register = name.starts_with(['$', '%']);
    let lower = name.trim_start_matches(['$', '%']).to_ascii_lowercase();
    if let Some(index) = abi_gpr_alias(&lower) {
        return Some((index, RegClass::Gpr));
    }
    if let Some(raw) = lower.strip_prefix('r') {
        let value = raw.parse::<u16>().ok()?;
        return (value <= 31).then_some((value, RegClass::Gpr));
    }
    if let Some(raw) = lower.strip_prefix('f') {
        let value = raw.parse::<u16>().ok()?;
        return (value <= 31).then_some((value, RegClass::Fpr));
    }
    if explicitly_register {
        let value = lower.parse::<u16>().ok()?;
        return (value <= 31).then_some((value, RegClass::Gpr));
    }
    None
}

fn abi_gpr_alias(name: &str) -> Option<u16> {
    Some(match name {
        "v0" => 0,
        "t0" => 1,
        "t1" => 2,
        "t2" => 3,
        "t3" => 4,
        "t4" => 5,
        "t5" => 6,
        "t6" => 7,
        "t7" => 8,
        "s0" => 9,
        "s1" => 10,
        "s2" => 11,
        "s3" => 12,
        "s4" => 13,
        "s5" => 14,
        "s6" | "fp" => 15,
        "a0" => 16,
        "a1" => 17,
        "a2" => 18,
        "a3" => 19,
        "a4" => 20,
        "a5" => 21,
        "t8" => 22,
        "t9" => 23,
        "t10" => 24,
        "t11" => 25,
        "ra" => 26,
        "t12" | "pv" => 27,
        "at" => 28,
        "gp" => 29,
        "sp" => 30,
        "zero" => 31,
        _ => return None,
    })
}

fn immediate_value(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) => Ok(*value),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn parse_integer(text: &str) -> Result<i128> {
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

#[cfg(test)]
mod tests {
    use super::{
        Error, ErrorKind, RegClass, encode, immediate_value, normalize_instruction, parse_integer,
        parse_memory, parse_operand, register, register_index,
    };
    use crate::alloc_prelude::*;
    use core::error::Error as _;
    use stratum_asm::{AsmModule, Expr, MemoryOperand, Operand};
    use stratum_oir::TargetSpec;

    const ALPHA_CORE_FIXTURE: &str = include_str!("../../../../fixtures/gas/alpha/insn/core.txt");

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
        hex(&encode(mnemonic, operands).unwrap())
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands).unwrap_err().kind()
    }

    #[test]
    fn fib10_program_assembles_cleanly() {
        let program = [
            ("lda", "$t0, 0($zero)"),
            ("lda", "$t1, 1($zero)"),
            ("lda", "$t2, 10($zero)"),
            ("beq", "$t2, 20"),
            ("addq", "$t0, $t1, $t3"),
            ("mov", "$t1, $t0"),
            ("mov", "$t3, $t1"),
            ("subq", "$t2, 1, $t2"),
            ("br", "$zero, -24"),
            ("mov", "$t0, $a0"),
            ("lda", "$v0, 1($zero)"),
            ("call_pal", "0x83"),
        ];
        let mut bytes = Vec::new();
        for (mnem, ops) in program {
            bytes.extend_from_slice(&encode(mnem, ops).unwrap());
        }
        assert_eq!(bytes.len(), 48);
        assert_eq!(
            hex(&bytes),
            "00003f2001005f200a007f20050060e4040422400104e2470204e44723356040faffffc31004e14701001f2083000000"
        );
    }

    #[test]
    fn replays_all_alpha_core_fixtures() {
        let mut count = 0_usize;
        for (line_number, raw_line) in ALPHA_CORE_FIXTURE.lines().enumerate() {
            let line = raw_line.trim();
            if line.starts_with('#') {
                continue;
            }
            let (expected_hex, insn) = line.split_once('\t').unwrap();
            let mut parts = insn.splitn(2, char::is_whitespace);
            let mnemonic = parts.next().unwrap_or("");
            let operands = parts.next().unwrap_or("").trim();
            let actual = enc(mnemonic, operands);
            let line_no = line_number + 1;
            assert_eq!(actual, expected_hex, "fixture line {line_no}: `{insn}`");
            count += 1;
        }
        assert!(count > 0);
    }

    #[test]
    fn fixed_memory_and_operate_forms_encode() {
        assert_eq!(enc("nop", ""), "1f04ff47");
        assert_eq!(enc("ret", ""), "0180fa6b");
        assert_eq!(enc("lda", "$1, 8($2)"), "08002220");
        assert_eq!(enc("ldbu", "$1, 1($2)"), "01002228");
        assert_eq!(enc("addq", "$1,5,$3"), "03b42040");
        assert_eq!(enc("mulq", "$a0,$a1,$v0"), enc("mulq", "$16,$17,$0"));
        assert_eq!(enc("adds", "$f1,$f2,$f3"), enc("adds", "f1,f2,f3"));
        assert_eq!(enc("muls", "$f1,$f2,$f3"), enc("muls", "f1,f2,f3"));
        assert_eq!(enc("mult", "$f1,$f2,$f3"), enc("mult", "f1,f2,f3"));
    }

    #[test]
    fn pseudos_and_abi_aliases_encode() {
        assert_eq!(enc("mov", "$a0,$v0"), enc("bis", "$31,$16,$0"));
        assert_eq!(enc("mov", "42,$v0"), enc("bis", "$31,42,$0"));
        assert_eq!(enc("mov", "-5,$v0"), enc("lda", "$0,-5($31)"));
        assert_eq!(enc("mov", "300,$v0"), enc("lda", "$0,300($31)"));
        assert_eq!(enc("clr", "$t0"), enc("bis", "$31,$31,$1"));
        assert_eq!(enc("unop", ""), enc("ldq_u", "$31,0($30)"));
        assert_eq!(enc("fnop", ""), enc("cpys", "$f31,$f31,$f31"));
        assert_eq!(enc("fmov", "$f1,$f2"), enc("cpys", "$f1,$f1,$f2"));
        assert_eq!(enc("fneg", "$f1,$f2"), enc("cpysn", "$f1,$f1,$f2"));
        assert_eq!(enc("fabs", "$f1,$f2"), enc("cpys", "$f31,$f1,$f2"));
        assert_eq!(enc("fclr", "$f2"), enc("cpys", "$f31,$f31,$f2"));
        assert_eq!(enc("not", "$t1,$t2"), enc("ornot", "$31,$2,$3"));
        assert_eq!(enc("negq", "$t3,$t4"), enc("subq", "$31,$4,$5"));
        assert_eq!(enc("negl", "$t5,$t6"), enc("subl", "$31,$6,$7"));
        assert_eq!(enc("negq/v", "$t7,$s0"), enc("subq/v", "$31,$8,$9"));
        assert_eq!(enc("negl/v", "$s1,$s2"), enc("subl/v", "$31,$10,$11"));
        assert_eq!(enc("sextl", "$s3,$s4"), enc("addl", "$31,$12,$13"));
        assert_eq!(enc("br", "4"), enc("br", "$31,4"));
        assert_eq!(enc("jmp", "($ra)"), enc("jmp", "$31,($26),0"));
        assert_eq!(enc("jsr", "($pv)"), enc("jsr", "$26,($27),0"));
        assert_eq!(enc("ret", "($ra)"), enc("ret", "$31,($26),1"));
        assert_eq!(
            enc("jsr_coroutine", "($t12)"),
            enc("jsr_coroutine", "$26,($27),1")
        );
        assert_eq!(enc("jmp", "$s5,($gp)"), enc("jmp", "$14,($29),0"));
        assert_eq!(enc("ret", "$zero,($at)"), enc("ret", "$31,($28),1"));
        assert_eq!(enc("jmp", "$ra"), enc("jmp", "$31,($26),0"));
        assert_eq!(err("unop", "$1"), ErrorKind::OperandCount);
        assert_eq!(err("clr", ""), ErrorKind::OperandCount);
        assert_eq!(err("mov", "$1"), ErrorKind::OperandCount);
        assert_eq!(err("beq", "4"), ErrorKind::OperandCount);
        assert_eq!(err("jmp", "1"), ErrorKind::InvalidOperand);
        assert_eq!(err("jmp", "4($ra)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("jmp", "$1,$2,$3,$4"), ErrorKind::OperandCount);
    }

    #[test]
    fn misc_jump_branch_and_float_forms_encode() {
        assert_eq!(enc("mb", ""), "00400060");
        assert_eq!(enc("rpcc", "$1"), "00c03f60");
        assert_eq!(enc("jsr", "$26,($27),1"), "00405b6b");
        assert_eq!(enc("beq", "$1,4"), "010020e4");
        assert_eq!(enc("cpys", "$f1,$f2,$f3"), "0304225c");
    }

    #[test]
    fn parse_and_backend_errors_are_classified() {
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("addq", "$1,$2"), ErrorKind::OperandCount);
        assert_eq!(err("addq", "$32,$2,$3"), ErrorKind::InvalidOperand);
        assert_eq!(err("addq", "$1,not_int,$3"), ErrorKind::InvalidOperand);
        assert_eq!(err("beq", "$1,2"), ErrorKind::ImmediateOutOfRange);
    }

    #[test]
    fn normalization_covers_branch_and_jump_boundaries() {
        let mut module = AsmModule::from_target_spec(TargetSpec::alpha());
        let r1 = Operand::Register(register(&mut module, 1, RegClass::Gpr).unwrap());
        assert!(normalize_instruction(&mut module, "beq", Vec::new()).is_err());
        let bad = Operand::Opaque(module.intern("bad").unwrap());
        assert!(normalize_instruction(&mut module, "beq", vec![r1.clone(), bad]).is_err());
        let (_, branch) = normalize_instruction(
            &mut module,
            "beq",
            vec![r1.clone(), Operand::Immediate(Expr::Integer(8))],
        )
        .unwrap();
        assert!(matches!(
            branch.get(1),
            Some(Operand::Immediate(Expr::Integer(2)))
        ));

        let hint = Operand::Immediate(Expr::Integer(8));
        let (_, unchanged) = normalize_instruction(
            &mut module,
            "jsr",
            vec![r1.clone(), r1.clone(), hint.clone()],
        )
        .unwrap();
        assert!(matches!(unchanged.get(1), Some(Operand::Register(_))));
        let mut invalid_memory = MemoryOperand::new();
        invalid_memory.base = Some(register(&mut module, 2, RegClass::Gpr).unwrap());
        invalid_memory.scale = 2;
        assert!(
            normalize_instruction(
                &mut module,
                "jsr",
                vec![r1.clone(), Operand::Memory(invalid_memory), hint.clone()]
            )
            .is_err()
        );
        let mut indexed_memory = MemoryOperand::new();
        indexed_memory.base = Some(register(&mut module, 2, RegClass::Gpr).unwrap());
        indexed_memory.index = Some(register(&mut module, 3, RegClass::Gpr).unwrap());
        assert!(
            normalize_instruction(
                &mut module,
                "jsr",
                vec![r1.clone(), Operand::Memory(indexed_memory), hint.clone()]
            )
            .is_err()
        );
        assert!(
            normalize_instruction(
                &mut module,
                "jsr",
                vec![
                    r1.clone(),
                    Operand::Memory(MemoryOperand::new()),
                    hint.clone()
                ]
            )
            .is_err()
        );
        let mut valid_memory = MemoryOperand::new();
        valid_memory.base = Some(register(&mut module, 2, RegClass::Gpr).unwrap());
        let (_, normalized) = normalize_instruction(
            &mut module,
            "ret",
            vec![r1, Operand::Memory(valid_memory), hint],
        )
        .unwrap();
        assert!(matches!(
            normalized.get(2),
            Some(Operand::Immediate(Expr::Integer(8)))
        ));
    }

    #[test]
    fn operand_register_and_integer_boundaries_are_checked() {
        let mut module = AsmModule::from_target_spec(TargetSpec::alpha());
        for operand in [
            "$0", "%31", "$f0", "f31", "0", "+42", "-42", "0X2A", "0(r1)",
        ] {
            assert!(parse_operand(&mut module, operand).is_ok(), "{operand}");
        }
        for operand in [
            "", "r32", "f32", "$32", "(", ")", "1(r32)", "1(f1)", "1(r1)x",
        ] {
            assert!(parse_operand(&mut module, operand).is_err(), "{operand}");
        }
        assert!(parse_memory(&mut module, "1(r1)x").is_err());
        assert!(parse_memory(&mut module, ")(").is_err());
        assert!(parse_memory(&mut module, "plain").is_err());
        assert!(parse_memory(&mut module, "(").is_err());
        for (name, expected) in [
            ("$v0", Some((0, RegClass::Gpr))),
            ("$t0", Some((1, RegClass::Gpr))),
            ("$t1", Some((2, RegClass::Gpr))),
            ("$t2", Some((3, RegClass::Gpr))),
            ("$t3", Some((4, RegClass::Gpr))),
            ("$t4", Some((5, RegClass::Gpr))),
            ("$t5", Some((6, RegClass::Gpr))),
            ("$t6", Some((7, RegClass::Gpr))),
            ("$t7", Some((8, RegClass::Gpr))),
            ("$s0", Some((9, RegClass::Gpr))),
            ("$s1", Some((10, RegClass::Gpr))),
            ("$s2", Some((11, RegClass::Gpr))),
            ("$s3", Some((12, RegClass::Gpr))),
            ("$s4", Some((13, RegClass::Gpr))),
            ("$s5", Some((14, RegClass::Gpr))),
            ("$s6", Some((15, RegClass::Gpr))),
            ("fp", Some((15, RegClass::Gpr))),
            ("$a0", Some((16, RegClass::Gpr))),
            ("$a1", Some((17, RegClass::Gpr))),
            ("$a2", Some((18, RegClass::Gpr))),
            ("$a3", Some((19, RegClass::Gpr))),
            ("$a4", Some((20, RegClass::Gpr))),
            ("$a5", Some((21, RegClass::Gpr))),
            ("$t8", Some((22, RegClass::Gpr))),
            ("$t9", Some((23, RegClass::Gpr))),
            ("$t10", Some((24, RegClass::Gpr))),
            ("$t11", Some((25, RegClass::Gpr))),
            ("$ra", Some((26, RegClass::Gpr))),
            ("$t12", Some((27, RegClass::Gpr))),
            ("$pv", Some((27, RegClass::Gpr))),
            ("$at", Some((28, RegClass::Gpr))),
            ("$gp", Some((29, RegClass::Gpr))),
            ("sp", Some((30, RegClass::Gpr))),
            ("zero", Some((31, RegClass::Gpr))),
            ("r1", Some((1, RegClass::Gpr))),
            ("f2", Some((2, RegClass::Fpr))),
            ("$3", Some((3, RegClass::Gpr))),
            ("r", None),
            ("f", None),
            ("$bad", None),
            ("plain", None),
        ] {
            assert_eq!(register_index(name), expected, "{name}");
        }
        for (index, class) in [
            (15, RegClass::Gpr),
            (30, RegClass::Gpr),
            (31, RegClass::Gpr),
            (1, RegClass::Gpr),
            (1, RegClass::Fpr),
        ] {
            assert!(register(&mut module, index, class).is_ok());
        }
        assert!(immediate_value(&Operand::Opaque(module.intern("bad").unwrap())).is_err());
        for (text, expected) in [("+42", 42), ("-42", -42), ("0x2a", 42), ("0X2A", 42)] {
            assert_eq!(parse_integer(text).unwrap(), expected);
        }
        for text in [
            "",
            "+",
            "-",
            "++1",
            "0xg",
            "bad",
            "0x80000000000000000000000000000000",
        ] {
            assert!(parse_integer(text).is_err(), "{text}");
        }
        assert_eq!(nibble(16), '?');
    }

    #[test]
    fn error_contract_covers_every_classification() {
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
                stratum_asm::Error::Malformed("operand"),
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
                stratum_asm::Error::Unsupported("operand"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }
}

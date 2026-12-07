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
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

/// A classification of a DLX GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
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

/// A DLX GAS adapter failure.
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

/// Convenience result alias for fallible DLX GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single DLX source line through the source-derived backend.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand count or addressing syntax is
/// invalid, or an immediate is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);

    if let Some(word) = encode_elf_extension(&mnemonic_text, &ops)? {
        return Ok(word.to_be_bytes().to_vec());
    }

    let mut module = AsmModule::from_target_spec(TargetSpec::dlx());
    let (backend_mnemonic, typed_operands) = lower_to_backend(&mut module, &mnemonic_text, &ops)?;
    let mnemonic = module.intern(backend_mnemonic)?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.operands = typed_operands;
    Ok(stratum_asm_dlx::backend().encode_instruction(&module, &instruction)?)
}

fn encode_elf_extension(mnemonic: &str, ops: &[&str]) -> Result<Option<u32>> {
    if mnemonic == "nop" {
        if !ops.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return Ok(Some(0));
    }

    if let Some(func) = elf_rtype_func(mnemonic) {
        let [rd_text, rs1_text, rs2_text] = ops else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let rd = parse_gpr(rd_text)?;
        let rs1 = parse_gpr(rs1_text)?;
        let rs2 = parse_gpr(rs2_text)?;
        return Ok(Some((rs1 << 21) | (rs2 << 16) | (rd << 11) | func));
    }

    if let Some(func) = elf_move_func(mnemonic) {
        let [rd_text, rs1_text] = ops else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let rd = parse_gpr(rd_text)?;
        let rs1 = parse_gpr(rs1_text)?;
        return Ok(Some((rs1 << 21) | (rd << 11) | func));
    }

    if let Some((opcode, unsigned)) = elf_itype_opcode(mnemonic) {
        let [rd_text, rs1_text, imm_text] = ops else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let rd = parse_gpr(rd_text)?;
        let rs1 = parse_gpr(rs1_text)?;
        let imm = encode_imm16(parse_integer(imm_text)?, unsigned)?;
        return Ok(Some((opcode << 26) | (rs1 << 21) | (rd << 16) | imm));
    }

    if let Some(opcode) = elf_load_opcode(mnemonic) {
        let [rd_text, mem_text] = ops else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let rd = parse_gpr(rd_text)?;
        let (base, disp) = parse_memory_raw(mem_text)?;
        let disp16 = encode_imm16(disp, false)?;
        return Ok(Some((opcode << 26) | (base << 21) | (rd << 16) | disp16));
    }

    if mnemonic == "break" {
        let [imm_text] = ops else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let value = parse_integer(imm_text)?;
        if !(0..=(1_i128 << 26) - 1).contains(&value) {
            return Err(Error::new(ErrorKind::Backend));
        }
        let field = u32::try_from(value).unwrap_or(0);
        return Ok(Some((0x14_u32 << 26) | field));
    }

    Ok(None)
}

fn elf_rtype_func(mnemonic: &str) -> Option<u32> {
    Some(match mnemonic {
        "mult" => 0x05,
        "multu" => 0x06,
        "div" => 0x07,
        "divu" => 0x08,
        "sequ" => 0x10,
        "sneu" => 0x11,
        "sltu" => 0x12,
        "sgtu" => 0x13,
        "sleu" => 0x14,
        "sgeu" => 0x15,
        "bswap" => 0x32,
        "lut" => 0x33,
        _ => return None,
    })
}

fn elf_move_func(mnemonic: &str) -> Option<u32> {
    Some(match mnemonic {
        "mvts" => 0x30,
        "mvfs" => 0x31,
        _ => return None,
    })
}

fn elf_itype_opcode(mnemonic: &str) -> Option<(u32, bool)> {
    Some(match mnemonic {
        "sequi" => (0x30, true),
        "sneui" => (0x31, true),
        "sltui" => (0x32, true),
        "sgtui" => (0x33, true),
        "sleui" => (0x34, true),
        "sgeui" => (0x35, true),
        "slli" => (0x36, true),
        "srli" => (0x37, true),
        "srai" => (0x38, true),
        _ => return None,
    })
}

fn elf_load_opcode(mnemonic: &str) -> Option<u32> {
    Some(match mnemonic {
        "ldstbu" => 0x26,
        "ldsthu" => 0x27,
        "ldstw" => 0x2c,
        _ => return None,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "single flat dispatch table covering DLX GAS aliases and operand lowering"
)]
fn lower_to_backend<'a>(
    module: &mut AsmModule,
    mnemonic: &'a str,
    ops: &[&str],
) -> Result<(&'a str, Vec<Operand>)> {
    match mnemonic {
        "ret" | "return" => {
            if !ops.is_empty() {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            Ok(("jr", alloc::vec![gpr_operand(module, 31)?]))
        }
        "mov" | "movu" => {
            let [rd_text, src_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let target = if mnemonic == "mov" { "addi" } else { "addui" };
            let rd = gpr_operand(module, parse_gpr(rd_text)?)?;
            if let Ok(rs) = parse_gpr(src_text) {
                Ok((
                    target,
                    alloc::vec![
                        rd,
                        gpr_operand(module, rs)?,
                        Operand::Immediate(Expr::Integer(0)),
                    ],
                ))
            } else {
                let imm = parse_integer(src_text)?;
                Ok((
                    target,
                    alloc::vec![
                        rd,
                        gpr_operand(module, 0)?,
                        Operand::Immediate(Expr::Integer(imm)),
                    ],
                ))
            }
        }
        "lui" | "sethi" | "lhi" => {
            let [rd_text, imm_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            Ok((
                "lhi",
                alloc::vec![
                    gpr_operand(module, parse_gpr(rd_text)?)?,
                    Operand::Immediate(Expr::Integer(parse_integer(imm_text)?)),
                ],
            ))
        }
        "beq" | "beqz" | "bne" | "bnez" => {
            let [rs_text, off_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let target = if matches!(mnemonic, "beq" | "beqz") {
                "beqz"
            } else {
                "bnez"
            };
            Ok((
                target,
                alloc::vec![
                    gpr_operand(module, parse_gpr(rs_text)?)?,
                    Operand::Expression(Expr::Integer(parse_integer(off_text)?)),
                ],
            ))
        }
        "j" | "call" | "jal" | "bfpt" | "bfpf" => {
            let [off_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let target = if mnemonic == "call" { "j" } else { mnemonic };
            Ok((
                target,
                alloc::vec![Operand::Expression(Expr::Integer(parse_integer(off_text)?))],
            ))
        }
        "retr" | "jr" | "jalr" => {
            let [rs_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            let target = if mnemonic == "retr" { "jr" } else { mnemonic };
            Ok((
                target,
                alloc::vec![gpr_operand(module, parse_gpr(rs_text)?)?],
            ))
        }
        "trap" => {
            let [imm_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            Ok((
                "trap",
                alloc::vec![Operand::Immediate(Expr::Integer(parse_integer(imm_text)?))],
            ))
        }
        "lb" | "lbu" | "lh" | "lhu" | "lw" => {
            let [rd_text, mem_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            Ok((
                mnemonic,
                alloc::vec![
                    gpr_operand(module, parse_gpr(rd_text)?)?,
                    parse_memory_operand(module, mem_text)?,
                ],
            ))
        }
        "sb" | "sh" | "sw" => {
            let [mem_text, rs_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            Ok((
                mnemonic,
                alloc::vec![
                    parse_memory_operand(module, mem_text)?,
                    gpr_operand(module, parse_gpr(rs_text)?)?,
                ],
            ))
        }
        "addi" | "addui" | "subi" | "subui" | "andi" | "ori" | "xori" | "seqi" | "snei"
        | "slti" | "sgti" | "slei" | "sgei" => {
            let [rd_text, rs1_text, imm_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            Ok((
                mnemonic,
                alloc::vec![
                    gpr_operand(module, parse_gpr(rd_text)?)?,
                    gpr_operand(module, parse_gpr(rs1_text)?)?,
                    Operand::Immediate(Expr::Integer(parse_integer(imm_text)?)),
                ],
            ))
        }
        "add" | "addu" | "sub" | "subu" | "and" | "or" | "xor" | "sll" | "srl" | "sra" | "seq"
        | "sne" | "slt" | "sgt" | "sle" | "sge" => {
            let [rd_text, rs1_text, rs2_text] = ops else {
                return Err(Error::new(ErrorKind::OperandCount));
            };
            Ok((
                mnemonic,
                alloc::vec![
                    gpr_operand(module, parse_gpr(rd_text)?)?,
                    gpr_operand(module, parse_gpr(rs1_text)?)?,
                    gpr_operand(module, parse_gpr(rs2_text)?)?,
                ],
            ))
        }
        _ => {
            let mut operands = Vec::with_capacity(ops.len());
            for &op in ops {
                operands.push(Operand::Opaque(module.intern(op)?));
            }
            Ok((mnemonic, operands))
        }
    }
}

fn split_operands(operands: &str) -> Vec<&str> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed.split(',').map(str::trim).collect()
}

const GPR_NAMES: [&str; 32] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
    "r28", "r29", "r30", "r31",
];

fn gpr_operand(module: &mut AsmModule, index: u32) -> Result<Operand> {
    let idx = u16::try_from(index).unwrap_or(0);
    Ok(Operand::Register(Register {
        name: module.intern(gpr_name(index))?,
        class: Some(module.intern("gpr")?),
        index: Some(idx),
    }))
}

fn gpr_name(index: u32) -> &'static str {
    GPR_NAMES
        .get(usize::try_from(index).unwrap_or(31))
        .copied()
        .unwrap_or("r31")
}

fn parse_gpr(text: &str) -> Result<u32> {
    let lower = text.trim().to_ascii_lowercase();
    if let Some(num_text) = lower
        .strip_prefix('r')
        .or_else(|| lower.strip_prefix('$'))
        .or_else(|| lower.strip_prefix('%'))
        && let Ok(num) = num_text.parse::<u32>()
        && num <= 31
    {
        return Ok(num);
    }
    let named = match lower.as_str() {
        "zero" => 0,
        "at" => 1,
        "v0" => 2,
        "v1" => 3,
        "a0" => 4,
        "a1" => 5,
        "a2" => 6,
        "a3" => 7,
        "t0" => 8,
        "t1" => 9,
        "t2" => 10,
        "t3" => 11,
        "t4" => 12,
        "t5" => 13,
        "t6" => 14,
        "t7" => 15,
        "s0" => 16,
        "s1" => 17,
        "s2" => 18,
        "s3" => 19,
        "s4" => 20,
        "s5" => 21,
        "s6" => 22,
        "s7" => 23,
        "t8" => 24,
        "t9" => 25,
        "k0" => 26,
        "k1" => 27,
        "gp" => 28,
        "sp" => 29,
        "fp" | "s8" => 30,
        "ra" => 31,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(named)
}

fn parse_memory_raw(text: &str) -> Result<(u32, i128)> {
    let trimmed = text.trim();
    let (disp_text, base_text) = if let Some(rest) = trimmed.strip_suffix(')') {
        rest.split_once('(')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?
    } else if let Some(rest) = trimmed.strip_suffix(']') {
        rest.split_once('[')
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?
    } else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let base = parse_gpr(base_text)?;
    let disp = if disp_text.trim().is_empty() {
        0
    } else {
        parse_integer(disp_text)?
    };
    Ok((base, disp))
}

fn parse_memory_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let (base, disp) = parse_memory_raw(text)?;
    let idx = u16::try_from(base).unwrap_or(0);
    Ok(Operand::Memory(MemoryOperand {
        base: Some(Register {
            name: module.intern(gpr_name(base))?,
            class: Some(module.intern("gpr")?),
            index: Some(idx),
        }),
        index: None,
        scale: 1,
        displacement: Some(Expr::Integer(disp)),
    }))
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
        return Err(Error::new(ErrorKind::UnsupportedForm));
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
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn encode_imm16(value: i128, unsigned: bool) -> Result<u32> {
    let valid = if unsigned {
        (0..=65_535).contains(&value)
    } else {
        (-32_768..=32_767).contains(&value)
    };
    if !valid {
        return Err(Error::new(ErrorKind::Backend));
    }
    Ok(u32::try_from(value & 0xffff).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, parse_gpr, parse_integer};
    use alloc::{format, string::String};
    use core::error::Error as _;
    use core::fmt::Write as _;

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/dlx/insn/core.txt");
        let mut count = 0usize;
        for (expected, insn) in fixture
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('\t'))
        {
            let (mnemonic, operands) = insn
                .split_once(char::is_whitespace)
                .map_or((insn, ""), |(m, o)| (m, o.trim()));
            let bytes = encode(mnemonic, operands).unwrap_or_default();
            let mut actual = String::new();
            for byte in bytes {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write for String is infallible"
                )]
                let _ = write!(&mut actual, "{byte:02x}");
            }
            assert_eq!(actual, expected, "{insn}");
            count += 1;
        }
        assert_eq!(count, 98);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive boundary and error-path test suite"
    )]
    fn covers_registers_integers_and_error_paths() {
        for (idx, name) in [
            "zero", "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5",
            "t6", "t7", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "t8", "t9", "k0", "k1",
            "gp", "sp", "fp", "ra",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(parse_gpr(name).ok(), u32::try_from(idx).ok());
        }
        assert_eq!(parse_gpr("s8"), Ok(30));
        assert!(parse_gpr("r32").is_err());
        assert!(parse_gpr("bad").is_err());

        for (text, expected) in [
            ("+5", Ok(5)),
            ("-5", Ok(-5)),
            ("0x10", Ok(16)),
            ("0b101", Ok(5)),
            ("0o10", Ok(8)),
        ] {
            assert_eq!(parse_integer(text), expected);
        }
        for bad in [
            "",
            "+",
            "-",
            "++1",
            "0x80000000000000000000000000000000",
            "0xgg",
            "0b2",
            "0o8",
            "bad",
        ] {
            assert!(parse_integer(bad).is_err());
        }

        assert_eq!(
            encode("lw", "r1,(r2)").ok(),
            Some(alloc::vec![0x8c, 0x41, 0x00, 0x00])
        );
        assert_eq!(
            encode("unknown", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("unknown", "x").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("nop", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("mult", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("mvts", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("slli", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("slli", "r1,r2,70000").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("ldstw", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("ldstw", "r1,bad").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("ldstw", "r1,40000(r2)").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("break", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("break", "-1").unwrap_err().kind(),
            ErrorKind::Backend
        );
        assert_eq!(
            encode("ret", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("mov", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("lhi", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("beqz", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(encode("j", "").unwrap_err().kind(), ErrorKind::OperandCount);
        assert_eq!(
            encode("jr", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("trap", "").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("lw", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("sw", "r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("addi", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("add", "r1,r2").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
    }

    #[test]
    fn error_contract_covers_every_classification() {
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

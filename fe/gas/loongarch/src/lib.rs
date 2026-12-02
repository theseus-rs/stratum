#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod parse;
mod pseudo;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use parse::{canonical_register_name, parse_imm_expr, parse_register, split_operands};
use pseudo::{ExpandedOperand, try_expand_pseudo};
use stratum_asm::{
    AsmModule, Error as AsmError, Expr, Instruction, Operand, OperandKind, Register, TargetBackend,
};
use stratum_asm_loongarch::{INSTRUCTIONS, backend};
use stratum_oir::TargetSpec;

/// Classification of errors produced by the LoongArch GAS frontend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Unknown or empty instruction mnemonic.
    InvalidMnemonic,
    /// Wrong number of operands for the instruction form.
    InvalidOperandCount,
    /// Unrecognized or wrong-class register operand.
    InvalidRegister,
    /// Malformed or non-constant immediate expression.
    InvalidImmediate,
    /// Immediate value out of range or misaligned for the field.
    ValueOutOfRange,
    /// Syntax error in the operand string.
    InvalidSyntax,
    /// Valid GAS construct requiring relocations or unsupported encoding mode.
    Unsupported,
}

/// Error returned when parsing or encoding a LoongArch GAS instruction fails.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    /// Creates a new LoongArch GAS error.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Returns the error category.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the human-readable error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl core::error::Error for Error {}

/// Result alias for LoongArch GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Parses and encodes one LoongArch GAS instruction into little-endian machine code bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand syntax or count is invalid,
/// a register has the wrong class, an immediate is out of range or unaligned, or the instruction
/// requires an unresolved relocation.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim();
    if mnemonic.is_empty() {
        return Err(Error::new(ErrorKind::InvalidMnemonic, "empty mnemonic"));
    }

    let op_tokens = split_operands(operands)?;
    let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
    let target_backend = backend();

    if mnemonic == ".word" {
        return encode_word_directive(&mut module, &op_tokens);
    }

    if let Some(expanded) = try_expand_pseudo(mnemonic, &op_tokens) {
        return encode_pseudo_sequence(&mut module, expanded?);
    }

    let Some(def) = INSTRUCTIONS.iter().find(|def| def.mnemonic == mnemonic) else {
        return Err(Error::new(
            ErrorKind::InvalidMnemonic,
            format!("unsupported LoongArch mnemonic `{mnemonic}`"),
        ));
    };

    if op_tokens.len() != def.operands.len() {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            format!(
                "`{mnemonic}` expects {} operand(s), got {}",
                def.operands.len(),
                op_tokens.len()
            ),
        ));
    }

    let mut insn = Instruction::new(def.opcode, module.intern(mnemonic).map_err(map_asm_error)?);
    let mut gpr_indices = Vec::with_capacity(def.operands.len());

    for (tok, kind) in op_tokens.iter().zip(def.operands) {
        let (operand, gpr) = parse_operand(&mut module, tok, *kind)?;
        insn.operands.push(operand);
        gpr_indices.push(gpr);
    }

    validate_gas_constraints(mnemonic, &gpr_indices)?;

    target_backend
        .encode_instruction(&module, &insn)
        .map_err(map_asm_error)
}

fn parse_operand(
    module: &mut AsmModule,
    tok: &str,
    kind: OperandKind,
) -> Result<(Operand, Option<u16>)> {
    match kind {
        OperandKind::Register => {
            let Some((class, idx)) = parse_register(tok) else {
                return Err(Error::new(
                    ErrorKind::InvalidRegister,
                    format!("invalid LoongArch register `{tok}`"),
                ));
            };
            let gpr = if class == parse::RegClass::Gpr {
                Some(idx)
            } else {
                None
            };
            let name_str = canonical_register_name(class, idx);
            let reg = Register {
                name: module.intern(&name_str).map_err(map_asm_error)?,
                class: Some(module.intern(class.as_str()).map_err(map_asm_error)?),
                index: Some(idx),
            };
            Ok((Operand::Register(reg), gpr))
        }
        OperandKind::Immediate => {
            let val = parse_imm_expr(tok)?;
            Ok((Operand::Immediate(Expr::Integer(val)), None))
        }
        OperandKind::Expression => {
            let val = parse_imm_expr(tok)?;
            Ok((Operand::Expression(Expr::Integer(val)), None))
        }
        _ => Err(Error::new(
            ErrorKind::Unsupported,
            "unsupported LoongArch operand kind",
        )),
    }
}

fn encode_word_directive(module: &mut AsmModule, ops: &[&str]) -> Result<Vec<u8>> {
    if ops.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidOperandCount,
            ".word requires at least one 32-bit expression",
        ));
    }
    let target_backend = backend();
    let sym = module.intern("insn32").map_err(map_asm_error)?;
    let mut out = Vec::with_capacity(ops.len() * 4);
    for tok in ops {
        let imm = parse_imm_expr(tok)?;
        if !(-0x8000_0000_i128..=0xffff_ffff_i128).contains(&imm) {
            return Err(Error::new(
                ErrorKind::ValueOutOfRange,
                ".word value outside 32-bit range",
            ));
        }
        let word = (imm.cast_unsigned() & 0xffff_ffff) as u32;
        let mut insn = Instruction::new(0, sym);
        insn.operands
            .push(Operand::Immediate(Expr::Integer(i128::from(word))));
        let encoded = target_backend
            .encode_instruction(module, &insn)
            .map_err(map_asm_error)?;
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

fn encode_pseudo_sequence(
    module: &mut AsmModule,
    sequence: Vec<pseudo::ExpandedInsn>,
) -> Result<Vec<u8>> {
    let target_backend = backend();
    let mut out = Vec::with_capacity(sequence.len() * 4);
    for item in sequence {
        let sym = module.intern(item.mnemonic).map_err(map_asm_error)?;
        let mut insn = Instruction::new(0, sym);
        for op in item.operands {
            match op {
                ExpandedOperand::Gpr(idx) => {
                    let name_str = canonical_register_name(parse::RegClass::Gpr, idx);
                    let reg = Register {
                        name: module.intern(&name_str).map_err(map_asm_error)?,
                        class: Some(
                            module
                                .intern(parse::RegClass::Gpr.as_str())
                                .map_err(map_asm_error)?,
                        ),
                        index: Some(idx),
                    };
                    insn.operands.push(Operand::Register(reg));
                }
                ExpandedOperand::Imm(val) => {
                    insn.operands.push(Operand::Immediate(Expr::Integer(val)));
                }
            }
        }
        let encoded = target_backend
            .encode_instruction(module, &insn)
            .map_err(map_asm_error)?;
        out.extend_from_slice(&encoded);
    }
    Ok(out)
}

fn validate_gas_constraints(mnemonic: &str, gprs: &[Option<u16>]) -> Result<()> {
    if mnemonic.starts_with("am")
        && let [Some(rd), Some(rj), Some(rk), ..] = *gprs
        && rd != 0
        && (rd == rj || rd == rk)
    {
        return Err(Error::new(
            ErrorKind::InvalidRegister,
            format!("`{mnemonic}` requires $rd != $rj && $rd != $rk when $rd != $r0"),
        ));
    }
    if matches!(mnemonic, "csrxchg" | "gcsrxchg")
        && let [_, Some(rj), ..] = *gprs
        && (rj == 0 || rj == 1)
    {
        return Err(Error::new(
            ErrorKind::InvalidRegister,
            format!("`{mnemonic}` requires $rj != $r0 && $rj != $r1"),
        ));
    }
    Ok(())
}

fn map_asm_error(err: AsmError) -> Error {
    match err {
        AsmError::ValueOutOfRange(msg) => Error::new(ErrorKind::ValueOutOfRange, msg),
        AsmError::Malformed(msg) => Error::new(ErrorKind::InvalidSyntax, msg),
        AsmError::Unsupported(msg) => {
            if msg.contains("register") {
                Error::new(ErrorKind::InvalidRegister, msg)
            } else {
                Error::new(ErrorKind::Unsupported, msg)
            }
        }
        AsmError::Arena(e) => Error::new(ErrorKind::Unsupported, format!("{e}")),
        AsmError::Oir(e) => Error::new(ErrorKind::Unsupported, format!("{e}")),
        AsmError::UnknownSection | AsmError::UnknownItem | AsmError::UnknownSymbol => {
            Error::new(ErrorKind::Unsupported, format!("{err}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_basic_and_pseudo_instructions() {
        assert_eq!(encode("nop", "").unwrap(), [0x00, 0x00, 0x40, 0x03]);
        assert_eq!(encode("ret", "").unwrap(), [0x20, 0x00, 0x00, 0x4c]);
        assert_eq!(encode("jr", "$ra").unwrap(), [0x20, 0x00, 0x00, 0x4c]);
        assert_eq!(encode("jr", "$t0").unwrap(), [0x80, 0x01, 0x00, 0x4c]);
        assert_eq!(
            encode("move", "$a0, $a1").unwrap(),
            [0xa4, 0x00, 0x15, 0x00]
        );
        assert_eq!(
            encode("add.w", "$a0, $a1, $a2").unwrap(),
            [0xa4, 0x18, 0x10, 0x00]
        );
        assert_eq!(
            encode(".word", "0x12345678, -1").unwrap(),
            [0x78, 0x56, 0x34, 0x12, 0xff, 0xff, 0xff, 0xff]
        );
        assert_eq!(
            encode("movgr2fcsr", "$fcsr0, $a0").unwrap(),
            [0x80, 0xc0, 0x14, 0x01]
        );
        assert_eq!(
            encode("movfcsr2gr", "$a0, $fcsr3").unwrap(),
            [0x64, 0xc8, 0x14, 0x01]
        );
        assert!(encode("amadd.w", "$r0, $r0, $a1").is_ok());
        assert!(encode("amadd.w", "$a0, $a1, $a2").is_ok());
        assert!(encode("csrxchg", "$a0, $a1, 0").is_ok());
    }

    #[test]
    fn encodes_li_w_and_li_d_expansions() {
        assert_eq!(encode("li.w", "$a0, 0").unwrap(), [0x04, 0x00, 0x15, 0x00]);
        assert_eq!(encode("li.w", "$a0, 42").unwrap(), [0x04, 0xa8, 0x80, 0x03]);
        assert_eq!(encode("li.w", "$a0, -1").unwrap(), [0x04, 0xfc, 0xbf, 0x02]);
        assert_eq!(
            encode("li.w", "$a0, 0x12345000").unwrap(),
            [0xa4, 0x68, 0x24, 0x14]
        );
        assert_eq!(
            encode("li.w", "$a0, 0x12345678").unwrap(),
            [0xa4, 0x68, 0x24, 0x14, 0x84, 0xe0, 0x99, 0x03]
        );
        assert_eq!(encode("li.d", "$a0, 0").unwrap(), [0x04, 0x00, 0x15, 0x00]);
        assert_eq!(encode("li.d", "$a0, 42").unwrap(), [0x04, 0xa8, 0x80, 0x03]);
        assert_eq!(
            encode("li.d", "$a0, 0x0010000000000001").unwrap(),
            [0x04, 0x04, 0x80, 0x03, 0x84, 0x04, 0x00, 0x03]
        );
        assert_eq!(
            encode("li.d", "$a0, 0x123456789abcdef0").unwrap(),
            [
                0xa4, 0x79, 0x35, 0x15, 0x84, 0xc0, 0xbb, 0x03, 0x04, 0xcf, 0x8a, 0x16, 0x84, 0x8c,
                0x04, 0x03
            ]
        );
        assert_eq!(
            encode("li.d", "$a0, 0xfff0000000000000").unwrap(),
            [0x04, 0xfc, 0x3f, 0x03]
        );
        assert_eq!(
            encode("li.d", "$a0, 0xfff8000000000000").unwrap(),
            [0x04, 0x00, 0x15, 0x00, 0x04, 0x00, 0x00, 0x17]
        );
        assert_eq!(
            encode("li.d", "$a0, 0x0008000000000000").unwrap(),
            [
                0x04, 0x00, 0x15, 0x00, 0x04, 0x00, 0x00, 0x17, 0x84, 0x00, 0x00, 0x03
            ]
        );
    }

    #[test]
    fn encodes_all_gpr_and_fpr_aliases() {
        let gprs = [
            ("$zero", 0_u16),
            ("$ra", 1),
            ("$tp", 2),
            ("$sp", 3),
            ("$a0", 4),
            ("$v0", 4),
            ("$a1", 5),
            ("$v1", 5),
            ("$a2", 6),
            ("$a3", 7),
            ("$a4", 8),
            ("$a5", 9),
            ("$a6", 10),
            ("$a7", 11),
            ("$t0", 12),
            ("$t1", 13),
            ("$t2", 14),
            ("$t3", 15),
            ("$t4", 16),
            ("$t5", 17),
            ("$t6", 18),
            ("$t7", 19),
            ("$t8", 20),
            ("$x", 21),
            ("$fp", 22),
            ("$s9", 22),
            ("$s0", 23),
            ("$s1", 24),
            ("$s2", 25),
            ("$s3", 26),
            ("$s4", 27),
            ("$s5", 28),
            ("$s6", 29),
            ("$s7", 30),
            ("$s8", 31),
        ];
        for (alias, idx) in gprs {
            assert_eq!(parse_register(alias), Some((parse::RegClass::Gpr, idx)));
        }

        let fprs = [
            ("$fa0", 0_u16),
            ("$fv0", 0),
            ("$fa1", 1),
            ("$fv1", 1),
            ("$fa2", 2),
            ("$fa3", 3),
            ("$fa4", 4),
            ("$fa5", 5),
            ("$fa6", 6),
            ("$fa7", 7),
            ("$ft0", 8),
            ("$ft1", 9),
            ("$ft2", 10),
            ("$ft3", 11),
            ("$ft4", 12),
            ("$ft5", 13),
            ("$ft6", 14),
            ("$ft7", 15),
            ("$ft8", 16),
            ("$ft9", 17),
            ("$ft10", 18),
            ("$ft11", 19),
            ("$ft12", 20),
            ("$ft13", 21),
            ("$ft14", 22),
            ("$ft15", 23),
            ("$fs0", 24),
            ("$fs1", 25),
            ("$fs2", 26),
            ("$fs3", 27),
            ("$fs4", 28),
            ("$fs5", 29),
            ("$fs6", 30),
            ("$fs7", 31),
        ];
        for (alias, idx) in fprs {
            assert_eq!(parse_register(alias), Some((parse::RegClass::Fpr, idx)));
        }
    }

    #[test]
    fn encodes_fpu_and_lsx_and_branches() {
        assert_eq!(
            encode("fadd.d", "$f0, $f1, $f2").unwrap(),
            [0x20, 0x08, 0x01, 0x01]
        );
        assert_eq!(
            encode("vadd.b", "$vr0, $vr1, $vr2").unwrap(),
            [0x20, 0x08, 0x0a, 0x70]
        );
        assert_eq!(
            encode("vldi", "$vr0, -1").unwrap(),
            [0xe0, 0xff, 0xe3, 0x73]
        );
        assert_eq!(
            encode("fcmp.caf.s", "$fcc0, $f1, $f2").unwrap(),
            [0x20, 0x08, 0x10, 0x0c]
        );
        assert_eq!(
            encode("fsel", "$f0, $f1, $f2, $fcc3").unwrap(),
            [0x20, 0x88, 0x01, 0x0d]
        );
        assert_eq!(encode("bl", "-16").unwrap(), [0xff, 0xf3, 0xff, 0x57]);
        assert_eq!(encode("beqz", "$a0, 16").unwrap(), [0x80, 0x10, 0x00, 0x40]);
        assert_eq!(
            encode("bceqz", "$fcc0, 16").unwrap(),
            [0x00, 0x10, 0x00, 0x48]
        );
    }

    #[test]
    fn evaluates_expressions_escapes_and_modifiers() {
        let cases = [
            ("1 | 2", 3_i128),
            ("5 ^ 3", 6),
            ("6 & 3", 2),
            ("1 << 3", 8),
            ("16 >> 2", 4),
            ("10 - 3", 7),
            ("20 / 4", 5),
            ("21 % 4", 1),
            ("+5", 5),
            ("~0", -1),
            ("!0", 1),
            ("!5", 0),
            ("0X10", 16),
            ("0B101", 5),
            ("010", 8),
            ("'A'", 65),
            (r"'\n'", 10),
            (r"'\r'", 13),
            (r"'\t'", 9),
            (r"'\\'", 92),
            (r"'\''", 39),
            (r"'\0'", 0),
            ("%pc_hi20(0)", 0),
            ("%pc_lo12(0)", 0),
        ];
        for (expr, expected) in cases {
            assert_eq!(
                encode("addi.w", &format!("$a0, $a1, {expr}")).unwrap(),
                encode("addi.w", &format!("$a0, $a1, {expected}")).unwrap(),
            );
        }
    }

    #[test]
    fn rejects_invalid_forms_and_ranges() {
        let empty_err = encode("   ", "").unwrap_err();
        assert_eq!(empty_err.kind(), ErrorKind::InvalidMnemonic);
        assert_eq!(empty_err.message(), "empty mnemonic");
        assert_eq!(format!("{empty_err}"), "empty mnemonic");

        assert_eq!(
            encode("unknown.op", "$a0").unwrap_err().kind(),
            ErrorKind::InvalidMnemonic
        );
        assert_eq!(
            encode("add.w", "$a0, $a1").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode(".word", "").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode(".word", "0x100000000").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("add.w", "$f0, $a1, $a2").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("add.w", "r0, $a1, $a2").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("add.w", "$r, $a1, $a2").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("add.w", "$r01, $a1, $a2").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("add.w", "$r32, $a1, $a2").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("add.w", "$bad, $a1, $a2").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("bstrins.w", "$a0, $a1, 4, 8").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("amadd.w", "$a0, $a0, $a1").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("amadd.w", "$a0, $a1, $a0").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("amadd.w", "$f0, $a1, $a2").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("csrxchg", "$a0, $r0, 0").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("csrxchg", "$a0, $f1, 0").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
    }

    #[test]
    fn rejects_invalid_pseudo_forms() {
        assert_eq!(
            encode("la.local", "$a0, target").unwrap_err().kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            encode("nop", "$a0").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode("ret", "$a0").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode("jr", "").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode("jr", "$f0").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("move", "$a0").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode("la", "$a0").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode("li.w", "$a0").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode("li.d", "$a0").unwrap_err().kind(),
            ErrorKind::InvalidOperandCount
        );
        assert_eq!(
            encode("li.d", "$a0, 0x10000000000000000")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
    }

    #[test]
    fn rejects_syntax_and_expression_errors() {
        let syntax_cases = [
            ("addi.w", "$a0, $a1, )"),
            ("add.w", ", $a1, $a2"),
            ("add.w", "$a0, $a1,"),
            ("addi.w", "$a0, $a1, 'A"),
            ("addi.w", "$a0, $a1, (1 + 2"),
            ("addi.w", "$a0, $a1, %pc_hi20"),
            ("addi.w", "$a0, $a1, %pc_hi20(0 1)"),
        ];
        for (mnem, ops) in syntax_cases {
            assert_eq!(
                encode(mnem, ops).unwrap_err().kind(),
                ErrorKind::InvalidSyntax
            );
        }

        let imm_cases = [
            "1 2", "1 || 2", "1 && 2", "1 < 2", "1 > 2", "(1, 2)", "(1 2)", "20 / 0", "21 % 0",
            "@", r"'\x'", "''", "'AB'", "0x", "1_0", "08",
        ];
        for expr in imm_cases {
            assert_eq!(
                encode("addi.w", &format!("$a0, $a1, {expr}"))
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidImmediate
            );
        }
        assert_eq!(
            parse_imm_expr(r"'\").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );

        let range_cases = [
            "1 << -1",
            "1 << 128",
            "16 >> -1",
            "16 >> 128",
            "0x7fffffffffffffffffffffffffffffff + 1",
            "-0x7fffffffffffffffffffffffffffffff - 2",
            "0x7fffffffffffffffffffffffffffffff * 2",
            "(-0x7fffffffffffffffffffffffffffffff - 1) / -1",
            "(-0x7fffffffffffffffffffffffffffffff - 1) % -1",
            "-(-0x7fffffffffffffffffffffffffffffff - 1)",
        ];
        for expr in range_cases {
            assert_eq!(
                encode("addi.w", &format!("$a0, $a1, {expr}"))
                    .unwrap_err()
                    .kind(),
                ErrorKind::ValueOutOfRange
            );
        }

        let unsupported_cases = ["foo", "_sym", ".L0", "$sym", "%bogus(0)", "%pc_hi20(4)"];
        for expr in unsupported_cases {
            assert_eq!(
                encode("addi.w", &format!("$a0, $a1, {expr}"))
                    .unwrap_err()
                    .kind(),
                ErrorKind::Unsupported
            );
        }
    }

    #[test]
    fn maps_internal_asm_and_operand_errors() {
        let mut module = AsmModule::from_target_spec(TargetSpec::loongarch64());
        assert_eq!(
            parse_operand(&mut module, "$a0", OperandKind::Memory)
                .unwrap_err()
                .kind(),
            ErrorKind::Unsupported
        );

        let mut other = AsmModule::from_target_spec(TargetSpec::loongarch64());
        let foreign_sym = other.intern("foreign").unwrap();
        let arena_err = module.resolve(foreign_sym).unwrap_err();
        assert_eq!(map_asm_error(arena_err).kind(), ErrorKind::Unsupported);
        assert_eq!(
            map_asm_error(AsmError::Malformed("bad")).kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            map_asm_error(AsmError::Unsupported("feature disabled")).kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            map_asm_error(AsmError::Oir(stratum_oir::Error::BadMagic)).kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            map_asm_error(AsmError::UnknownSection).kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            map_asm_error(AsmError::UnknownItem).kind(),
            ErrorKind::Unsupported
        );
        assert_eq!(
            map_asm_error(AsmError::UnknownSymbol).kind(),
            ErrorKind::Unsupported
        );
    }
}

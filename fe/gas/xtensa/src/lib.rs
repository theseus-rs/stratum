#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{
    AsmModule, AsmTarget, Error as AsmError, Expr, Instruction, IsaFamily, Operand, Register,
    TargetBackend,
};
use stratum_asm_xtensa::{INSTRUCTIONS, SPECIAL_REGISTERS, USER_REGISTERS, backend};

/// Categories of errors produced by the Xtensa GAS encoder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// The instruction mnemonic is unknown or unsupported.
    UnsupportedMnemonic,
    /// The operand syntax, count, or register class is invalid.
    InvalidOperand,
    /// An immediate or branch offset is out of range or misaligned.
    ValueOutOfRange,
    /// The underlying backend rejected the instruction encoding.
    Backend,
}

/// Error returned when parsing or encoding an Xtensa GAS instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    /// Creates a new error with `kind` and `message`.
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

    /// Returns the human-readable error description.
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

/// Result type returned by Xtensa GAS encoding entrypoints.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes one Xtensa GAS instruction from `mnemonic` and `operands`.
///
/// Supports 24-bit core and 16-bit Code Density (`*.n`) instructions from
/// `docs/provenance/cleanroom/xtensa.toml`, including `a0..a15`, `sp`, `f0..f15`, `b0..b15`,
/// named and numeric special/user registers, `mov` alias, `rsr.<sr>`/`wsr.<sr>`/`xsr.<sr>`/
/// `rur.<ur>`/`wur.<ur>` forms, and `.`-relative branch/call/`l32r` offset expressions.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand syntax or count is invalid, an
/// immediate or branch offset is out of range/misaligned, or the backend rejects the encoding.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem = mnemonic.trim().to_ascii_lowercase();
    if mnem.is_empty() {
        return Err(Error::new(
            ErrorKind::UnsupportedMnemonic,
            "empty Xtensa mnemonic",
        ));
    }

    let cleaned_operands = strip_comment(operands).trim();
    let tokens = split_operands(cleaned_operands)?;

    let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Xtensa));
    let instruction = build_instruction(&mut module, &mnem, &tokens)?;

    backend()
        .encode_instruction(&module, &instruction)
        .map_err(map_backend_error)
}

fn strip_comment(input: &str) -> &str {
    match input.find('#') {
        Some(idx) => input.get(..idx).unwrap_or(input),
        None => input,
    }
}

fn split_operands(input: &str) -> Result<Vec<&str>> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let mut parts = Vec::new();
    let mut depth = 0_usize;
    let mut start = 0_usize;

    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(Error::new(
                        ErrorKind::InvalidOperand,
                        "unmatched ')' in operands",
                    ));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                let piece = input.get(start..idx).unwrap_or("").trim();
                if piece.is_empty() {
                    return Err(Error::new(
                        ErrorKind::InvalidOperand,
                        "empty operand before ','",
                    ));
                }
                parts.push(piece);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            "unclosed '(' in operands",
        ));
    }
    let tail = input.get(start..).unwrap_or("").trim();
    if tail.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            "trailing ',' in operands",
        ));
    }
    parts.push(tail);
    Ok(parts)
}

fn build_instruction(module: &mut AsmModule, mnem: &str, tokens: &[&str]) -> Result<Instruction> {
    if mnem == "mov" {
        let [dst, src] = tokens else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "mov requires 2 register operands",
            ));
        };
        let dst_reg = parse_ar_operand(module, dst)?;
        let src_reg = parse_ar_operand(module, src)?;
        let or_sym = intern_str(module, "or")?;
        let mut insn = Instruction::new(0, or_sym);
        insn.operands = Vec::from([dst_reg, src_reg.clone(), src_reg]);
        return Ok(insn);
    }

    if let Some((base_mnem, reg_name)) = parse_dotted_sysreg_mnemonic(mnem) {
        let [target] = tokens else {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                format!("{mnem} requires 1 register operand"),
            ));
        };
        let target_reg = parse_ar_operand(module, target)?;
        let sysreg_val = if matches!(base_mnem, "rur" | "wur") {
            resolve_ur(reg_name)?
        } else {
            resolve_sr(reg_name)?
        };
        let base_sym = intern_str(module, base_mnem)?;
        let mut insn = Instruction::new(0, base_sym);
        insn.operands = Vec::from([
            target_reg,
            Operand::Immediate(Expr::Integer(i128::from(sysreg_val))),
        ]);
        return Ok(insn);
    }

    let def = INSTRUCTIONS
        .iter()
        .find(|def| def.mnemonic == mnem)
        .ok_or_else(|| {
            Error::new(
                ErrorKind::UnsupportedMnemonic,
                format!("unsupported Xtensa mnemonic '{mnem}'"),
            )
        })?;

    if tokens.len() != def.operands.len() {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            format!(
                "mnemonic '{mnem}' expects {} operand(s), got {}",
                def.operands.len(),
                tokens.len()
            ),
        ));
    }

    let mut parsed_ops = Vec::with_capacity(tokens.len());
    for (idx, token) in tokens.iter().enumerate() {
        let op = parse_operand_for_form(module, mnem, idx, token)?;
        parsed_ops.push(op);
    }

    let mnem_sym = intern_str(module, def.mnemonic)?;
    let mut insn = Instruction::new(def.opcode, mnem_sym);
    insn.operands = parsed_ops;
    Ok(insn)
}

fn parse_dotted_sysreg_mnemonic(mnem: &str) -> Option<(&'static str, &str)> {
    for prefix in ["rsr.", "wsr.", "xsr.", "rur.", "wur."] {
        if let Some(suffix) = mnem.strip_prefix(prefix)
            && !suffix.is_empty()
        {
            let base = match prefix {
                "rsr." => "rsr",
                "wsr." => "wsr",
                "xsr." => "xsr",
                "rur." => "rur",
                _ => "wur",
            };
            return Some((base, suffix));
        }
    }
    None
}

fn parse_operand_for_form(
    module: &mut AsmModule,
    mnem: &str,
    idx: usize,
    token: &str,
) -> Result<Operand> {
    if matches!(mnem, "rsr" | "wsr" | "xsr") && idx == 1 {
        let sr = resolve_sr(token)?;
        return Ok(Operand::Immediate(Expr::Integer(i128::from(sr))));
    }
    if matches!(mnem, "rur" | "wur") && idx == 1 {
        let ur = resolve_ur(token)?;
        return Ok(Operand::Immediate(Expr::Integer(i128::from(ur))));
    }

    match expected_operand_class(mnem, idx) {
        ExpectedOp::Ar => parse_ar_operand(module, token),
        ExpectedOp::Fr => parse_fr_operand(module, token),
        ExpectedOp::Br => parse_br_operand(module, token),
        ExpectedOp::Imm => {
            let val = eval_gas_expr(token)?;
            Ok(Operand::Immediate(Expr::Integer(val)))
        }
        ExpectedOp::Branch => {
            let val = eval_gas_expr(token)?;
            Ok(Operand::Expression(Expr::Integer(val)))
        }
    }
}

#[derive(Clone, Copy)]
enum ExpectedOp {
    Ar,
    Fr,
    Br,
    Imm,
    Branch,
}

fn expected_operand_class(mnem: &str, idx: usize) -> ExpectedOp {
    match (mnem, idx) {
        // Floating-point registers
        (
            "add.s" | "sub.s" | "mul.s" | "madd.s" | "msub.s" | "abs.s" | "neg.s" | "mov.s"
            | "moveqz.s" | "movnez.s" | "movltz.s" | "movgez.s" | "movf.s" | "movt.s",
            0 | 1,
        )
        | ("add.s" | "sub.s" | "mul.s" | "madd.s" | "msub.s", 2)
        | (
            "wfr" | "lsi" | "ssi" | "lsiu" | "ssiu" | "lsx" | "ssx" | "lsxu" | "ssxu" | "float.s"
            | "ufloat.s",
            0,
        )
        | ("rfr" | "trunc.s" | "utrunc.s" | "round.s" | "ceil.s" | "floor.s", 1)
        | ("un.s" | "oeq.s" | "ueq.s" | "olt.s" | "ult.s" | "ole.s" | "ule.s", 1 | 2) => {
            ExpectedOp::Fr
        }
        // Boolean registers
        ("un.s" | "oeq.s" | "ueq.s" | "olt.s" | "ult.s" | "ole.s" | "ule.s" | "bt" | "bf", 0)
        | ("andb" | "andbc" | "orb" | "orbc" | "xorb", 0..=2)
        | ("all4" | "all8" | "any4" | "any8", 0 | 1)
        | ("movf.s" | "movt.s", 2) => ExpectedOp::Br,
        // PC-relative branch/call/loop targets
        ("j" | "call0" | "call4" | "call8" | "call12", 0)
        | (
            "beqz" | "bnez" | "bgez" | "bltz" | "beqz.n" | "bnez.n" | "loop" | "loopnez"
            | "loopgtz" | "bt" | "bf",
            1,
        )
        | (
            "beq" | "bne" | "blt" | "bge" | "bltu" | "bgeu" | "ball" | "bnall" | "bany" | "bnone"
            | "bbc" | "bbs" | "beqi" | "bnei" | "blti" | "bgei" | "bltui" | "bgeui" | "bbci"
            | "bbsi",
            2,
        ) => ExpectedOp::Branch,
        // Immediates
        (
            "waiti" | "ssai" | "rotw" | "break" | "break.n" | "rfi" | "insn24" | "insn16" | "insn8",
            0,
        )
        | (
            "rsil" | "movi.n" | "movi" | "entry" | "l32r" | "dpfr" | "dpfw" | "dpfro" | "dpfwo"
            | "dhwb" | "dhwbi" | "dhi" | "dii" | "ipf" | "ihi" | "iii" | "dpfl" | "beqi" | "bnei"
            | "blti" | "bgei" | "bltui" | "bgeui" | "bbci" | "bbsi" | "break",
            1,
        )
        | (
            "sext" | "clamps" | "addi.n" | "addi" | "addmi" | "slli" | "srli" | "srai" | "extui"
            | "l8ui" | "l16si" | "l16ui" | "l32i" | "s8i" | "s16i" | "s32i" | "l32ai" | "s32ri"
            | "s32c1i" | "l32i.n" | "s32i.n" | "lsi" | "ssi" | "lsiu" | "ssiu" | "float.s"
            | "ufloat.s" | "trunc.s" | "utrunc.s" | "round.s" | "ceil.s" | "floor.s",
            2,
        )
        | ("extui", 3) => ExpectedOp::Imm,
        // General-purpose AR registers (default)
        _ => ExpectedOp::Ar,
    }
}

fn parse_ar_operand(module: &mut AsmModule, token: &str) -> Result<Operand> {
    let trimmed = token.trim();
    let idx = if trimmed.eq_ignore_ascii_case("sp") {
        1
    } else {
        parse_reg_index(trimmed, b'a')?
    };
    make_reg_operand(module, &format!("a{idx}"), "ar", idx)
}

fn parse_fr_operand(module: &mut AsmModule, token: &str) -> Result<Operand> {
    let idx = parse_reg_index(token.trim(), b'f')?;
    make_reg_operand(module, &format!("f{idx}"), "fr", idx)
}

fn parse_br_operand(module: &mut AsmModule, token: &str) -> Result<Operand> {
    let idx = parse_reg_index(token.trim(), b'b')?;
    make_reg_operand(module, &format!("b{idx}"), "br", idx)
}

fn parse_reg_index(token: &str, prefix: u8) -> Result<u16> {
    let bytes = token.as_bytes();
    let first = *bytes
        .first()
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand, "empty register operand"))?;
    if !first.eq_ignore_ascii_case(&prefix) {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            format!("expected '{}' register, got '{token}'", char::from(prefix)),
        ));
    }
    let rest = token.get(1..).unwrap_or("");
    if rest.is_empty() || (rest.len() > 1 && rest.starts_with('0')) {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            format!("invalid register '{token}'"),
        ));
    }
    let idx: u16 = rest.parse().map_err(|_| {
        Error::new(
            ErrorKind::InvalidOperand,
            format!("invalid register '{token}'"),
        )
    })?;
    if idx >= 16 {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            format!("register index out of range: '{token}'"),
        ));
    }
    Ok(idx)
}

fn make_reg_operand(
    module: &mut AsmModule,
    name: &str,
    class: &str,
    index: u16,
) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: intern_str(module, name)?,
        class: Some(intern_str(module, class)?),
        index: Some(index),
    }))
}

fn resolve_sr(token: &str) -> Result<u8> {
    let trimmed = token.trim();
    if let Some((_, num)) = SPECIAL_REGISTERS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(trimmed))
    {
        return Ok(*num);
    }
    parse_sysreg_number(trimmed, "special")
}

fn resolve_ur(token: &str) -> Result<u8> {
    let trimmed = token.trim();
    if let Some((_, num)) = USER_REGISTERS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(trimmed))
    {
        return Ok(*num);
    }
    parse_sysreg_number(trimmed, "user")
}

fn parse_sysreg_number(token: &str, kind: &str) -> Result<u8> {
    let val = eval_gas_expr(token).map_err(|_| {
        Error::new(
            ErrorKind::InvalidOperand,
            format!("unknown Xtensa {kind} register '{token}'"),
        )
    })?;
    u8::try_from(val).map_err(|_| {
        Error::new(
            ErrorKind::ValueOutOfRange,
            format!("Xtensa {kind} register number out of range: {val}"),
        )
    })
}

fn intern_str(module: &mut AsmModule, text: &str) -> Result<stratum_asm::Symbol> {
    module.intern(text).map_err(map_backend_error)
}

fn map_backend_error(err: AsmError) -> Error {
    match err {
        AsmError::ValueOutOfRange(msg) => Error::new(ErrorKind::ValueOutOfRange, msg.to_string()),
        AsmError::Unsupported(msg) => Error::new(ErrorKind::InvalidOperand, msg.to_string()),
        other => Error::new(ErrorKind::Backend, format!("{other}")),
    }
}

struct ExprParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> ExprParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self { src: input, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.src.as_bytes().get(self.pos) {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.as_bytes().get(self.pos).copied()
    }

    fn eat(&mut self, expected: u8) -> bool {
        if self.peek() == Some(expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn parse_bitor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_bitxor()?;
        while self.eat(b'|') {
            lhs |= self.parse_bitxor()?;
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_bitand()?;
        while self.eat(b'^') {
            lhs ^= self.parse_bitand()?;
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<i128> {
        let mut lhs = self.parse_shift()?;
        while self.eat(b'&') {
            lhs &= self.parse_shift()?;
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<i128> {
        let mut lhs = self.parse_add()?;
        loop {
            self.skip_ws();
            if self.src.as_bytes().get(self.pos..self.pos + 2) == Some(b"<<") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                let sh = u32::try_from(rhs)
                    .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "invalid shift count"))?;
                lhs = lhs
                    .checked_shl(sh)
                    .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "shift overflow"))?;
            } else if self.src.as_bytes().get(self.pos..self.pos + 2) == Some(b">>") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                let sh = u32::try_from(rhs)
                    .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "invalid shift count"))?;
                lhs = lhs
                    .checked_shr(sh)
                    .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "shift overflow"))?;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i128> {
        let mut lhs = self.parse_mul()?;
        loop {
            if self.eat(b'+') {
                let rhs = self.parse_mul()?;
                lhs = lhs
                    .checked_add(rhs)
                    .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "integer overflow"))?;
            } else if self.eat(b'-') {
                let rhs = self.parse_mul()?;
                lhs = lhs
                    .checked_sub(rhs)
                    .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "integer overflow"))?;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<i128> {
        let mut lhs = self.parse_unary()?;
        loop {
            if self.eat(b'*') {
                let rhs = self.parse_unary()?;
                lhs = lhs
                    .checked_mul(rhs)
                    .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "integer overflow"))?;
            } else if self.eat(b'/') {
                let rhs = self.parse_unary()?;
                lhs = lhs.checked_div(rhs).ok_or_else(|| {
                    Error::new(ErrorKind::ValueOutOfRange, "division by zero or overflow")
                })?;
            } else if self.eat(b'%') {
                let rhs = self.parse_unary()?;
                lhs = lhs.checked_rem(rhs).ok_or_else(|| {
                    Error::new(ErrorKind::ValueOutOfRange, "remainder by zero or overflow")
                })?;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i128> {
        if self.eat(b'+') {
            self.parse_unary()
        } else if self.eat(b'-') {
            self.parse_unary()?
                .checked_neg()
                .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "integer overflow"))
        } else if self.eat(b'~') {
            Ok(!self.parse_unary()?)
        } else if self.eat(b'!') {
            Ok(i128::from(self.parse_unary()? == 0))
        } else {
            self.parse_atom()
        }
    }

    fn parse_atom(&mut self) -> Result<i128> {
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                let inner = self.parse_bitor()?;
                if !self.eat(b')') {
                    return Err(Error::new(
                        ErrorKind::InvalidOperand,
                        "expected ')' in expression",
                    ));
                }
                Ok(inner)
            }
            Some(b'.') => {
                self.pos += 1;
                Ok(0)
            }
            Some(b'0'..=b'9') => self.parse_number(),
            _ => Err(Error::new(
                ErrorKind::InvalidOperand,
                "expected immediate or offset expression",
            )),
        }
    }

    fn parse_number(&mut self) -> Result<i128> {
        let start = self.pos;
        while let Some(&b) = self.src.as_bytes().get(self.pos) {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = self.src.get(start..self.pos).unwrap_or("");

        let (digits, radix) =
            if let Some(rest) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                (rest, 16)
            } else if let Some(rest) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) {
                (rest, 2)
            } else if let Some(rest) = raw.strip_prefix("0o").or_else(|| raw.strip_prefix("0O")) {
                (rest, 8)
            } else if raw.len() > 1 && raw.starts_with('0') {
                (raw.get(1..).unwrap_or(""), 8)
            } else {
                (raw, 10)
            };

        if digits.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                format!("invalid integer literal '{raw}'"),
            ));
        }

        i128::from_str_radix(digits, radix).map_err(|_| {
            Error::new(
                ErrorKind::InvalidOperand,
                format!("invalid integer literal '{raw}'"),
            )
        })
    }
}

fn eval_gas_expr(token: &str) -> Result<i128> {
    let mut parser = ExprParser::new(token);
    let value = parser.parse_bitor()?;
    if parser.peek().is_some() {
        return Err(Error::new(
            ErrorKind::InvalidOperand,
            format!("unexpected trailing tokens in '{token}'"),
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_core_and_density_instructions() {
        assert_eq!(encode("nop", "").unwrap(), [0xf0, 0x20, 0x00]);
        assert_eq!(encode("nop.n", "").unwrap(), [0x3d, 0xf0]);
        assert_eq!(encode("ret", "").unwrap(), [0x80, 0x00, 0x00]);
        assert_eq!(encode("ret.n", "").unwrap(), [0x0d, 0xf0]);
        assert_eq!(encode("retw", "").unwrap(), [0x90, 0x00, 0x00]);
        assert_eq!(encode("retw.n", "").unwrap(), [0x1d, 0xf0]);
        assert_eq!(encode("addi", "a2, a3, 10").unwrap(), [0x22, 0xc3, 0x0a]);
        assert_eq!(encode("addi.n", "a2, a3, -1").unwrap(), [0x0b, 0x23]);
        assert_eq!(encode("addi.n", "a2, a3, 15").unwrap(), [0xfb, 0x23]);
        assert_eq!(encode("movi.n", "a2, -32").unwrap(), [0x6c, 0x02]);
        assert_eq!(encode("movi.n", "a2, 95").unwrap(), [0x5c, 0xf2]);
        assert_eq!(
            encode("addmi", "a2, a3, -32768").unwrap(),
            [0x22, 0xd3, 0x80]
        );
        assert_eq!(
            encode("addmi", "a2, a3, 32512").unwrap(),
            [0x22, 0xd3, 0x7f]
        );
    }

    #[test]
    fn encodes_shifts_extui_entry_sp_and_sysregs() {
        assert_eq!(encode("slli", "a2, a3, 5").unwrap(), [0xb0, 0x23, 0x11]);
        assert_eq!(encode("extui", "a2, a3, 3, 4").unwrap(), [0x30, 0x23, 0x34]);
        assert_eq!(encode("entry", "sp, 32").unwrap(), [0x36, 0x41, 0x00]);
        assert_eq!(encode("mov", "sp, a2").unwrap(), [0x20, 0x12, 0x20]);
        assert_eq!(encode("mov.n", "sp, a2").unwrap(), [0x1d, 0x02]);
        assert_eq!(encode("rsr", "a2, sar").unwrap(), [0x20, 0x03, 0x03]);
        assert_eq!(encode("rsr.sar", "a2").unwrap(), [0x20, 0x03, 0x03]);
        assert_eq!(encode("rsr", "a2, ps").unwrap(), [0x20, 0xe6, 0x03]);
        assert_eq!(encode("rsr", "a2, epc1").unwrap(), [0x20, 0xb1, 0x03]);
        assert_eq!(encode("rur", "a2, threadptr").unwrap(), [0x70, 0x2e, 0xe3]);
        assert_eq!(encode("wur.threadptr", "a2").unwrap(), [0x20, 0xe7, 0xf3]);
    }

    #[test]
    fn encodes_branches_calls_l32r_loops_fpu_and_boolean() {
        assert_eq!(encode("j", ". + 4").unwrap(), [0x06, 0x00, 0x00]);
        assert_eq!(encode("j", ". + 8").unwrap(), [0x06, 0x01, 0x00]);
        assert_eq!(encode("call0", ". + 4").unwrap(), [0x05, 0x00, 0x00]);
        assert_eq!(encode("call8", ". + 8").unwrap(), [0x65, 0x00, 0x00]);
        assert_eq!(encode("l32r", "a2, . - 4").unwrap(), [0x21, 0xff, 0xff]);
        assert_eq!(encode("beqz.n", "a2, . + 4").unwrap(), [0x8c, 0x02]);
        assert_eq!(encode("loop", "a2, . + 4").unwrap(), [0x76, 0x82, 0x00]);
        assert_eq!(encode("beqi", "a2, -1, 35").unwrap(), [0x26, 0x02, 0x1f]);
        assert_eq!(
            encode("bltui", "a2, 32768, 29").unwrap(),
            [0xb6, 0x02, 0x19]
        );
        assert_eq!(encode("all4", "b0, b4").unwrap(), [0x00, 0x94, 0x00]);
        assert_eq!(encode("all8", "b0, b8").unwrap(), [0x00, 0xb8, 0x00]);
        assert_eq!(encode("add.s", "f2, f3, f4").unwrap(), [0x40, 0x23, 0x0a]);
        assert_eq!(encode("oeq.s", "b1, f2, f3").unwrap(), [0x30, 0x12, 0x2b]);
    }

    #[test]
    fn rejects_invalid_inputs_with_clear_error_types() {
        let unknown = encode("not_an_insn", "").unwrap_err();
        assert_eq!(unknown.kind(), ErrorKind::UnsupportedMnemonic);

        let bad_op = encode("addi", "f0, a1, 2").unwrap_err();
        assert_eq!(bad_op.kind(), ErrorKind::InvalidOperand);

        let out_of_range = encode("extui", "a2, a3, 31, 16").unwrap_err();
        assert_eq!(out_of_range.kind(), ErrorKind::ValueOutOfRange);
        assert_ne!(out_of_range.message(), "");
        assert_ne!(format!("{out_of_range}"), "");
        assert!(core::error::Error::source(&out_of_range).is_none());
    }

    #[test]
    fn encodes_comments_dotted_sysregs_and_numeric_sysregs() {
        assert_eq!(
            encode("addi", "a2, a3, (1 + 9) # trailing comment").unwrap(),
            [0x22, 0xc3, 0x0a]
        );
        assert_eq!(encode("nop", "# comment only").unwrap(), [0xf0, 0x20, 0x00]);
        assert_eq!(encode("addi", "a10, a15, 0").unwrap(), [0xa2, 0xcf, 0x00]);

        assert_eq!(encode("wsr.sar", "a2").unwrap(), [0x20, 0x03, 0x13]);
        assert_eq!(encode("xsr.sar", "a2").unwrap(), [0x20, 0x03, 0x61]);
        assert_eq!(encode("rur.threadptr", "a2").unwrap(), [0x70, 0x2e, 0xe3]);
        assert_eq!(encode("rsr", "a2, 3").unwrap(), [0x20, 0x03, 0x03]);
        assert_eq!(encode("rur", "a2, 231").unwrap(), [0x70, 0x2e, 0xe3]);
    }

    #[test]
    fn rejects_malformed_mnemonics_operands_registers_and_sysregs() {
        assert_eq!(
            encode("   ", "").unwrap_err().kind(),
            ErrorKind::UnsupportedMnemonic
        );
        assert_eq!(
            encode("rsr.", "a2").unwrap_err().kind(),
            ErrorKind::UnsupportedMnemonic
        );

        assert_eq!(
            encode("addi", "a2, a3, 1)").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("addi", "a2, a3, (1 + 2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("addi", ", a3, 10").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("addi", "a2, a3,").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("j", "(1, 2)").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        assert_eq!(
            encode("mov", "a2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("rsr.sar", "a2, a3").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("addi", "a2, a3").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        assert_eq!(
            parse_reg_index("", b'a').unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("addi", "a, a3, 1").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("addi", "a01, a3, 1").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("addi", "ax, a3, 1").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("addi", "a16, a3, 1").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        assert_eq!(
            encode("rsr", "a2, bogus_sr").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("rur", "a2, bogus_ur").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            encode("rsr", "a2, 256").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            encode("rur", "a2, -1").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );

        assert_eq!(
            map_backend_error(AsmError::Unsupported("bad op")).kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            map_backend_error(AsmError::Malformed("bad insn")).kind(),
            ErrorKind::Backend
        );
    }

    #[test]
    fn evaluates_gas_expressions_and_literals() {
        assert_eq!(eval_gas_expr("1 | 2").unwrap(), 3);
        assert_eq!(eval_gas_expr("6 ^ 3").unwrap(), 5);
        assert_eq!(eval_gas_expr("6 & 3").unwrap(), 2);
        assert_eq!(eval_gas_expr("1 << 4").unwrap(), 16);
        assert_eq!(eval_gas_expr("32 >> 2").unwrap(), 8);
        assert_eq!(eval_gas_expr("3 * 4").unwrap(), 12);
        assert_eq!(eval_gas_expr("12 / 3").unwrap(), 4);
        assert_eq!(eval_gas_expr("13 % 5").unwrap(), 3);
        assert_eq!(eval_gas_expr("+7").unwrap(), 7);
        assert_eq!(eval_gas_expr("~0").unwrap(), -1);
        assert_eq!(eval_gas_expr("!0").unwrap(), 1);
        assert_eq!(eval_gas_expr("!5").unwrap(), 0);
        assert_eq!(eval_gas_expr("(2 + 3) * 4").unwrap(), 20);

        assert_eq!(eval_gas_expr("0x10").unwrap(), 16);
        assert_eq!(eval_gas_expr("0X1a").unwrap(), 26);
        assert_eq!(eval_gas_expr("0b1010").unwrap(), 10);
        assert_eq!(eval_gas_expr("0B11").unwrap(), 3);
        assert_eq!(eval_gas_expr("0o10").unwrap(), 8);
        assert_eq!(eval_gas_expr("0O7").unwrap(), 7);
        assert_eq!(eval_gas_expr("010").unwrap(), 8);
        assert_eq!(eval_gas_expr("0").unwrap(), 0);
        assert_eq!(eval_gas_expr("1 + 2").unwrap(), 3);
    }

    #[test]
    fn rejects_invalid_and_overflowing_gas_expressions() {
        let max = format!("{}", i128::MAX);
        assert_eq!(
            eval_gas_expr(&format!("{max} + 1")).unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr("(1 << 127) - 1").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr(&format!("{max} * 2")).unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr("1 / 0").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr("1 % 0").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr("1 << -1").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr("1 << 128").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr("1 >> -1").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr("1 >> 128").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            eval_gas_expr("-(1 << 127)").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );

        assert_eq!(
            eval_gas_expr("(1 + 2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            eval_gas_expr("").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            eval_gas_expr("0x").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            eval_gas_expr("1_0").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            eval_gas_expr("0xgg").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(
            eval_gas_expr("1 2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
    }
}

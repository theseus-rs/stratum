#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::{String, ToString};
    pub use alloc::vec::Vec;
}

use alloc::vec::Vec;
use core::fmt;

/// A classification of a `V850` GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// An operand was syntactically malformed.
    InvalidOperand,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// An immediate value did not fit its encodable field.
    ImmediateOutOfRange,
    /// The operand combination is outside the covered seed.
    UnsupportedForm,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownMnemonic => "unknown or unsupported mnemonic",
            Self::InvalidOperand => "malformed operand",
            Self::OperandCount => "wrong number of operands",
            Self::ImmediateOutOfRange => "immediate out of range",
            Self::UnsupportedForm => "unsupported instruction form",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A `V850` GAS adapter failure.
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
        fmt::Display::fmt(&self.kind, f)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

/// Convenience result alias for fallible `V850` GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single `V850` core instruction into the little-endian bytes GNU `as` emits.
///
/// Covers the seeded core: Format I register-register ALU and `jmp`, Format II 5-bit immediate
/// ALU and shifts, Format IV `ep`-relative loads/stores, Format VI `movhi`/`movea`/`addi`,
/// Format VII register-relative loads/stores, branches, `setf`, `jr`/`jarl`, and fixed system forms.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, an operand is malformed or of the wrong
/// count, or an immediate does not fit its field.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic = mnemonic.trim().to_ascii_lowercase();
    let ops = split_operands(operands);
    match mnemonic.as_str() {
        "nop" => fixed(&ops, &[0x00, 0x00]),
        "ei" => fixed(&ops, &[0xe0, 0x87, 0x60, 0x01]),
        "di" => fixed(&ops, &[0xe0, 0x07, 0x60, 0x01]),
        "halt" => fixed(&ops, &[0xe0, 0x07, 0x20, 0x01]),
        "reti" => fixed(&ops, &[0xe0, 0x07, 0x40, 0x01]),
        "jmp" => encode_jmp(&ops),
        "jr" => jump_disp(&ops, false),
        "jarl" => jump_disp(&ops, true),
        "not" => reg_reg(&ops, 0x01),
        "divh" => reg_reg(&ops, 0x02),
        "satsubr" => reg_reg(&ops, 0x04),
        "satsub" => reg_reg(&ops, 0x05),
        "or" => reg_reg(&ops, 0x08),
        "xor" => reg_reg(&ops, 0x09),
        "and" => reg_reg(&ops, 0x0a),
        "tst" => reg_reg(&ops, 0x0b),
        "subr" => reg_reg(&ops, 0x0c),
        "sub" => reg_reg(&ops, 0x0d),
        "mov" => reg_or_imm5(&ops, 0x00, 0x10),
        "satadd" => reg_or_imm5(&ops, 0x06, 0x11),
        "mulh" => reg_or_imm5(&ops, 0x07, 0x17),
        "add" => reg_or_imm5(&ops, 0x0e, 0x12),
        "cmp" => reg_or_imm5(&ops, 0x0f, 0x13),
        "shr" => shift_imm5(&ops, 0x14),
        "sar" => shift_imm5(&ops, 0x15),
        "shl" => shift_imm5(&ops, 0x16),
        "addi" => imm16_reg_reg(&ops, 0x30),
        "movhi" => imm16_reg_reg(&ops, 0x32),
        "movea" => imm16_reg_reg(&ops, 0x31),
        "ld.b" => reg_indirect_load(&ops, 0x38, MemSize::Byte),
        "ld.h" => reg_indirect_load(&ops, 0x39, MemSize::Half),
        "ld.w" => reg_indirect_load(&ops, 0x39, MemSize::Word),
        "st.b" => reg_indirect_store(&ops, 0x3a, MemSize::Byte),
        "st.h" => reg_indirect_store(&ops, 0x3b, MemSize::Half),
        "st.w" => reg_indirect_store(&ops, 0x3b, MemSize::Word),
        "sld.b" => ep_load(&ops, 0x6),
        "sld.h" => ep_load_scaled(&ops, 0x0400, 1),
        "sld.w" => ep_load_scaled(&ops, 0x0500, 2),
        "sst.b" => ep_store(&ops, 0x7),
        "sst.h" => ep_store_scaled(&ops, 0x0480, 1),
        "sst.w" => ep_store_scaled(&ops, 0x0501, 2),
        "setf" => setf(&ops),
        "bv" => branch(&ops, 0x0),
        "bl" | "bc" => branch(&ops, 0x1),
        "be" | "bz" => branch(&ops, 0x2),
        "bnh" => branch(&ops, 0x3),
        "br" => branch(&ops, 0x5),
        "blt" => branch(&ops, 0x6),
        "ble" => branch(&ops, 0x7),
        "bnv" => branch(&ops, 0x8),
        "bnl" | "bnc" => branch(&ops, 0x9),
        "bne" | "bnz" => branch(&ops, 0x0a),
        "bh" => branch(&ops, 0x0b),
        "bge" => branch(&ops, 0x0e),
        "bgt" => branch(&ops, 0x0f),
        _ => Err(Error::new(ErrorKind::UnknownMnemonic)),
    }
}

#[derive(Clone, Copy)]
enum MemSize {
    Byte,
    Half,
    Word,
}

fn split_operands(operands: &str) -> Vec<&str> {
    operands
        .split(',')
        .map(str::trim)
        .filter(|operand| !operand.is_empty())
        .collect()
}

fn operand<'a>(ops: &[&'a str], index: usize) -> Result<&'a str> {
    ops.get(index)
        .copied()
        .ok_or(Error::new(ErrorKind::OperandCount))
}

fn exact(ops: &[&str], count: usize) -> Result<()> {
    if ops.len() == count {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn fixed(ops: &[&str], bytes: &[u8]) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(bytes.to_vec())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn emit16(value: u16) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn is_register(text: &str) -> bool {
    matches!(text.as_bytes().first(), Some(b'r' | b'R'))
}

fn parse_reg(text: &str) -> Result<u16> {
    let body = text
        .strip_prefix('r')
        .or_else(|| text.strip_prefix('R'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let number: u16 = body
        .parse()
        .map_err(|_| Error::new(ErrorKind::InvalidOperand))?;
    if number <= 31 {
        Ok(number)
    } else {
        Err(Error::new(ErrorKind::InvalidOperand))
    }
}

fn parse_imm(text: &str) -> Result<i64> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let magnitude = parse_unsigned(rest)?;
    let signed =
        i64::try_from(magnitude).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(if negative { -signed } else { signed })
}

fn parse_unsigned(text: &str) -> Result<u64> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse::<u64>(),
    };
    parsed.map_err(|_| Error::new(ErrorKind::InvalidOperand))
}

fn signed5_field(imm: i64) -> Result<u16> {
    if (-16..=15).contains(&imm) {
        Ok(u16::try_from(imm & 0x1f).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn unsigned5_field(imm: i64) -> Result<u16> {
    if (0..=31).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn imm16_field(imm: i64) -> Result<u16> {
    if (-32768..=65535).contains(&imm) {
        Ok(u16::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_ep_displacement(text: &str) -> Result<u16> {
    let inner = text
        .strip_suffix("[ep]")
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let imm = parse_imm(inner.trim())?;
    if (0..=127).contains(&imm) {
        Ok(u16::try_from(imm).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn reg_reg(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let reg1 = parse_reg(operand(ops, 0)?)?;
    let reg2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16((reg2 << 11) | (opcode << 5) | reg1))
}

fn reg_or_imm5(ops: &[&str], opcode_reg: u16, opcode_imm: u16) -> Result<Vec<u8>> {
    let first = operand(ops, 0)?;
    let reg2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    if is_register(first) {
        let reg1 = parse_reg(first)?;
        Ok(emit16((reg2 << 11) | (opcode_reg << 5) | reg1))
    } else {
        let field = signed5_field(parse_imm(first)?)?;
        Ok(emit16((reg2 << 11) | (opcode_imm << 5) | field))
    }
}

fn shift_imm5(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let field = unsigned5_field(parse_imm(operand(ops, 0)?)?)?;
    let reg2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16((reg2 << 11) | (opcode << 5) | field))
}

fn imm16_reg_reg(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let imm = imm16_field(parse_imm(operand(ops, 0)?)?)?;
    let reg1 = parse_reg(operand(ops, 1)?)?;
    let reg2 = parse_reg(operand(ops, 2)?)?;
    exact(ops, 3)?;
    let mut bytes = emit16((reg2 << 11) | (opcode << 5) | reg1);
    bytes.extend_from_slice(&imm.to_le_bytes());
    Ok(bytes)
}

fn ep_load(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let disp = parse_ep_displacement(operand(ops, 0)?)?;
    let reg2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16((reg2 << 11) | (opcode << 7) | disp))
}

fn ep_store(ops: &[&str], opcode: u16) -> Result<Vec<u8>> {
    let reg2 = parse_reg(operand(ops, 0)?)?;
    let disp = parse_ep_displacement(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16((reg2 << 11) | (opcode << 7) | disp))
}

fn signed16_field(imm: i64) -> Result<u16> {
    if (-32768..=32767).contains(&imm) {
        Ok(u16::try_from(imm & 0xffff).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn parse_reg_displacement(text: &str) -> Result<(u16, u16)> {
    let (disp_text, rest) = text
        .split_once('[')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let reg_text = rest
        .strip_suffix(']')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let disp = signed16_field(parse_imm(disp_text.trim())?)?;
    let reg = parse_reg(reg_text.trim())?;
    Ok((disp, reg))
}

fn size_adjusted_disp(disp: u16, size: MemSize) -> u16 {
    match size {
        MemSize::Byte => disp,
        MemSize::Half => disp & !1,
        MemSize::Word => disp | 1,
    }
}

fn reg_indirect_load(ops: &[&str], opcode: u16, size: MemSize) -> Result<Vec<u8>> {
    let (disp, reg1) = parse_reg_displacement(operand(ops, 0)?)?;
    let reg2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let mut bytes = emit16((reg2 << 11) | (opcode << 5) | reg1);
    bytes.extend_from_slice(&size_adjusted_disp(disp, size).to_le_bytes());
    Ok(bytes)
}

fn reg_indirect_store(ops: &[&str], opcode: u16, size: MemSize) -> Result<Vec<u8>> {
    let reg2 = parse_reg(operand(ops, 0)?)?;
    let (disp, reg1) = parse_reg_displacement(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let mut bytes = emit16((reg2 << 11) | (opcode << 5) | reg1);
    bytes.extend_from_slice(&size_adjusted_disp(disp, size).to_le_bytes());
    Ok(bytes)
}

fn parse_ep_scaled_displacement(text: &str, align_shift: u16) -> Result<u16> {
    let inner = text
        .strip_suffix("[ep]")
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let imm = parse_imm(inner.trim())?;
    if (0..=127).contains(&imm) {
        let imm = u16::try_from(imm).unwrap_or(0);
        let mask = !((1_u16 << align_shift) - 1);
        Ok((imm & mask) >> 1)
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn ep_load_scaled(ops: &[&str], base: u16, align_shift: u16) -> Result<Vec<u8>> {
    let disp = parse_ep_scaled_displacement(operand(ops, 0)?, align_shift)?;
    let reg2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    Ok(emit16((reg2 << 11) | base | disp))
}

fn ep_store_scaled(ops: &[&str], base: u16, align_shift: u16) -> Result<Vec<u8>> {
    let reg2 = parse_reg(operand(ops, 0)?)?;
    let disp = parse_ep_scaled_displacement(operand(ops, 1)?, align_shift)?;
    exact(ops, 2)?;
    Ok(emit16((reg2 << 11) | base | disp))
}

fn condition_code(text: &str) -> Result<u16> {
    match text.trim().to_ascii_lowercase().as_str() {
        "v" => Ok(0x0),
        "c" | "l" => Ok(0x1),
        "e" | "z" => Ok(0x2),
        "nh" => Ok(0x3),
        "lt" => Ok(0x6),
        "le" => Ok(0x7),
        "nv" => Ok(0x8),
        "nc" | "nl" => Ok(0x9),
        "ne" | "nz" => Ok(0x0a),
        "h" => Ok(0x0b),
        "ge" => Ok(0x0e),
        "gt" => Ok(0x0f),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn setf(ops: &[&str]) -> Result<Vec<u8>> {
    let cond = condition_code(operand(ops, 0)?)?;
    let reg2 = parse_reg(operand(ops, 1)?)?;
    exact(ops, 2)?;
    let mut bytes = emit16((reg2 << 11) | 0x07e0 | cond);
    bytes.extend_from_slice(&[0, 0]);
    Ok(bytes)
}

fn branch(ops: &[&str], cond: u16) -> Result<Vec<u8>> {
    let disp = parse_imm(operand(ops, 0)?)?;
    exact(ops, 1)?;
    if !(-512..=510).contains(&disp) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let field = u16::try_from((disp >> 1) & 0x01ff).unwrap_or(0);
    Ok(emit16(
        ((field >> 3) << 11) | ((field & 0x07) << 4) | 0x0580 | cond,
    ))
}

fn jump_disp(ops: &[&str], link: bool) -> Result<Vec<u8>> {
    let disp = parse_imm(operand(ops, 0)?)?;
    if !(-2_097_152..=2_097_151).contains(&disp) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let field = u32::try_from(disp & 0x003f_ffff).unwrap_or(0);
    let reg2 = if link {
        let reg = parse_reg(operand(ops, 1)?)?;
        exact(ops, 2)?;
        reg
    } else {
        exact(ops, 1)?;
        0
    };
    let low = u16::try_from(field & 0xffff).unwrap_or(0);
    let high = u16::try_from((field >> 16) & 0x3f).unwrap_or(0);
    let mut bytes = emit16((reg2 << 11) | 0x0780 | high);
    bytes.extend_from_slice(&low.to_le_bytes());
    Ok(bytes)
}

fn encode_jmp(ops: &[&str]) -> Result<Vec<u8>> {
    let target = operand(ops, 0)?;
    exact(ops, 1)?;
    let inner = target
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    let reg1 = parse_reg(inner.trim())?;
    Ok(emit16((0x03_u16 << 5) | reg1))
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode};
    use crate::alloc_prelude::*;
    use alloc::format;

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        for byte in bytes {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/v850/insn/core.txt");
        let mut count = 0;
        for line in fixture.lines() {
            let line = line.trim_end();
            if line.starts_with('#') {
                continue;
            }
            let (expected, insn) = line.split_once('\t').unwrap();
            let (mnemonic, operands) = match insn.split_once(char::is_whitespace) {
                Some((mnemonic, operands)) => (mnemonic, operands),
                None => (insn, ""),
            };
            let bytes = encode(mnemonic, operands).unwrap();
            assert_eq!(hex(&bytes), expected, "instruction {insn:?}");
            count += 1;
        }
        assert_eq!(count, 66);
    }

    #[test]
    fn encodes_immediate_edge_cases() {
        assert_eq!(hex(&encode("mov", "-1, r2").unwrap()), "1f12");
        assert_eq!(hex(&encode("mov", "+5, r2").unwrap()), "0512");
        assert_eq!(hex(&encode("movhi", "0x10, r0, r2").unwrap()), "40161000");
        assert_eq!(hex(&encode("add", "-16, r4").unwrap()), "5022");
        assert_eq!(hex(&encode("shl", "31, r5").unwrap()), "df2a");
        assert_eq!(hex(&encode("sld.b", "0[ep], r1").unwrap()), "000b");
    }

    #[test]
    fn encodes_new_form_edge_cases() {
        assert_eq!(hex(&encode("addi", "-32768, r1, r2").unwrap()), "01160080");
        assert_eq!(hex(&encode("ld.w", "2[r1], r2").unwrap()), "21170300");
        assert_eq!(hex(&encode("ld.h", "1[r1], r2").unwrap()), "21170000");
        assert_eq!(hex(&encode("sst.w", "r1, 2[ep]").unwrap()), "010d");
        assert_eq!(hex(&encode("sst.h", "r1, 1[ep]").unwrap()), "800c");
        assert_eq!(hex(&encode("bgt", "-2").unwrap()), "fffd");
        assert_eq!(hex(&encode("jr", "-2").unwrap()), "bf07feff");
        assert_eq!(hex(&encode("jarl", "-2, r31").unwrap()), "bffffeff");
    }

    #[test]
    fn encodes_all_setf_conditions() {
        for (cond, expected) in [
            ("v", "e00f0000"),
            ("c", "e10f0000"),
            ("l", "e10f0000"),
            ("e", "e20f0000"),
            ("z", "e20f0000"),
            ("nh", "e30f0000"),
            ("lt", "e60f0000"),
            ("le", "e70f0000"),
            ("nv", "e80f0000"),
            ("nc", "e90f0000"),
            ("nl", "e90f0000"),
            ("ne", "ea0f0000"),
            ("nz", "ea0f0000"),
            ("h", "eb0f0000"),
            ("ge", "ee0f0000"),
            ("gt", "ef0f0000"),
        ] {
            assert_eq!(
                hex(&encode("setf", &format!("{cond}, r1")).unwrap()),
                expected
            );
        }
    }

    #[test]
    fn rejects_unknown_mnemonics() {
        assert_eq!(encode("", ""), Err(Error::new(ErrorKind::UnknownMnemonic)));
        assert_eq!(
            encode("bogus", "r1, r2"),
            Err(Error::new(ErrorKind::UnknownMnemonic))
        );
    }

    #[test]
    fn rejects_wrong_operand_counts() {
        assert_eq!(
            encode("nop", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("add", "r1, r2, r3"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("movhi", "1, r0"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("jmp", "[r1], r2"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("jr", "8, r1"),
            Err(Error::new(ErrorKind::OperandCount))
        );
        assert_eq!(
            encode("jarl", "8"),
            Err(Error::new(ErrorKind::OperandCount))
        );
    }

    #[test]
    fn rejects_malformed_operands() {
        assert_eq!(
            encode("and", "x1, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("and", "rz, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("add", "r99, r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("shl", "zz, r5"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("jmp", "r1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("sld.b", "4(ep), r5"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ld.b", "0(r1), r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("ld.b", "0[rx], r2"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("sld.h", "2(ep), r1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
        assert_eq!(
            encode("setf", "never, r1"),
            Err(Error::new(ErrorKind::InvalidOperand))
        );
    }

    #[test]
    fn rejects_out_of_range_immediates() {
        assert_eq!(
            encode("mov", "100, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("shl", "40, r5"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("movhi", "100000, r0, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("sld.b", "200[ep], r5"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("mov", "18446744073709551615, r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("ld.b", "40000[r1], r2"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("sld.h", "200[ep], r1"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("bgt", "512"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
        assert_eq!(
            encode("jr", "3000000"),
            Err(Error::new(ErrorKind::ImmediateOutOfRange))
        );
    }

    #[test]
    fn error_kind_messages_and_source_are_stable() {
        for kind in [
            ErrorKind::UnknownMnemonic,
            ErrorKind::InvalidOperand,
            ErrorKind::OperandCount,
            ErrorKind::ImmediateOutOfRange,
            ErrorKind::UnsupportedForm,
        ] {
            assert_ne!(kind.message(), "");
            assert_eq!(kind.to_string(), kind.message());
        }
        let error = Error::new(ErrorKind::UnsupportedForm);
        assert_eq!(error.kind(), ErrorKind::UnsupportedForm);
        assert_eq!(error.to_string(), "unsupported instruction form");
        assert_eq!(
            core::error::Error::source(&error).map(ToString::to_string),
            Some(String::from("unsupported instruction form"))
        );
        for (mnem, cond) in [("bv", 0x0u8), ("bl", 0x1), ("bnh", 0x3), ("bnv", 0x8)] {
            assert_eq!(encode(mnem, "0").unwrap(), [0x80 | cond, 0x05]);
        }
    }
}

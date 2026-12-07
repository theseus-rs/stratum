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

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

const MEM_BASES: &[&str] = &[
    "ldrb", "ldrh", "ldr", "ldrd", "strb", "strh", "str", "strd", "testsetb", "testseth", "testset",
];

const BRANCH_BASES: &[&str] = &[
    "beq", "bne", "bgtu", "bgteu", "blteu", "bltu", "bgt", "bgte", "blt", "blte", "bbeq", "bbne",
    "bblt", "bblte", "b", "bl",
];

const SPECIAL_REGS: &[&str] = &[
    "config",
    "status",
    "pc",
    "debug",
    "iab",
    "lc",
    "ls",
    "le",
    "iret",
    "imask",
    "ilat",
    "ilatst",
    "ilatcl",
    "ipend",
    "ctimer0",
    "ctimer1",
    "hstatus",
    "dma0config",
    "dma0stride",
    "dma0count",
    "dma0srcaddr",
    "dma0dstaddr",
    "dma0auto0",
    "dma0auto1",
    "dma0status",
    "dma1config",
    "dma1stride",
    "dma1count",
    "dma1srcaddr",
    "dma1dstaddr",
    "dma1auto0",
    "dma1auto1",
    "dma1status",
    "memconfig",
    "memstatus",
    "memprotect",
    "memreserve",
    "meshconfig",
    "coreid",
    "meshmulticast",
    "swreset",
];

/// A classification of an Epiphany GAS adapter failure.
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

/// An Epiphany GAS adapter failure.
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

/// Convenience result alias for fallible Epiphany GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single Epiphany instruction or raw directive.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand syntax or count is invalid, or an
/// immediate or register operand is out of range.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mut module = AsmModule::from_target_spec(TargetSpec::epiphany());
    let mut mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    let base = strip_size_suffix(&mnemonic_text);
    let (parsed, force_long_mov) = parse_operands(&mut module, &mnemonic_text, base, operands)?;
    if force_long_mov && mnemonic_text == "mov" {
        mnemonic_text = String::from("mov.l");
    }
    let sym = module.intern(&mnemonic_text)?;
    let mut instruction = Instruction::new(0, sym);
    instruction.operands = parsed;
    Ok(stratum_asm_epiphany::backend().encode_instruction(&module, &instruction)?)
}

fn strip_size_suffix(mnemonic: &str) -> &str {
    mnemonic
        .strip_suffix(".s")
        .or_else(|| mnemonic.strip_suffix(".b"))
        .or_else(|| mnemonic.strip_suffix(".l"))
        .unwrap_or(mnemonic)
}

fn parse_operands(
    module: &mut AsmModule,
    full_mnemonic: &str,
    base: &str,
    operands: &str,
) -> Result<(Vec<Operand>, bool)> {
    let trimmed = operands.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), false));
    }
    let parts = split_operands(trimmed)?;

    if MEM_BASES.contains(&base) {
        return Ok((parse_mem_operands(module, &parts)?, false));
    }
    if BRANCH_BASES.contains(&base) {
        let [target] = parts.as_slice() else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        let disp = parse_branch_expr(target)?;
        return Ok((vec![Operand::Expression(Expr::Integer(disp))], false));
    }
    if matches!(base, "movfs" | "movts") {
        let [o0, o1] = parts.as_slice() else {
            return Err(Error::new(ErrorKind::OperandCount));
        };
        if base == "movfs" {
            let rd = parse_gpr(module, o0)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let sr = parse_sreg(module, o1)?;
            return Ok((vec![Operand::Register(rd), sr], false));
        }
        let sr = parse_sreg(module, o0)?;
        let rd = parse_gpr(module, o1)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        return Ok((vec![sr, Operand::Register(rd)], false));
    }

    let mut out = Vec::with_capacity(parts.len());
    let mut force_long_mov = false;
    for (idx, token) in parts.iter().enumerate() {
        if let Some(reg) = parse_gpr(module, token)? {
            out.push(Operand::Register(reg));
        } else {
            let (value, saw_reloc) = parse_imm_or_reloc(token, base, full_mnemonic, idx)?;
            if saw_reloc {
                force_long_mov = true;
            }
            out.push(Operand::Immediate(Expr::Integer(value)));
        }
    }
    Ok((out, force_long_mov))
}

fn parse_mem_operands(module: &mut AsmModule, parts: &[&str]) -> Result<Vec<Operand>> {
    match parts {
        [rd_tok, addr_tok] => {
            let rd = parse_gpr(module, rd_tok)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let mem = parse_pre_addr(module, addr_tok)?;
            Ok(vec![Operand::Register(rd), mem])
        }
        [rd_tok, base_tok, post_tok] => {
            let rd = parse_gpr(module, rd_tok)?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let inner = base_tok
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let rn =
                parse_gpr(module, inner.trim())?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            let mem = parse_offset_or_index(module, rn, post_tok, true)?;
            Ok(vec![Operand::Register(rd), mem])
        }
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn parse_pre_addr(module: &mut AsmModule, addr_tok: &str) -> Result<Operand> {
    let inner = addr_tok
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    if let Some((base_str, off_str)) = inner.split_once(',') {
        let rn =
            parse_gpr(module, base_str.trim())?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        parse_offset_or_index(module, rn, off_str.trim(), false)
    } else {
        let rn = parse_gpr(module, inner.trim())?.ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let kind = module.intern("mem_disp")?;
        Ok(Operand::TargetSpecific {
            kind,
            fields: vec![
                Operand::Register(rn),
                Operand::Immediate(Expr::Integer(0)),
                Operand::Immediate(Expr::Integer(0)),
            ],
        })
    }
}

fn parse_offset_or_index(
    module: &mut AsmModule,
    rn: Register,
    tok: &str,
    post_modify: bool,
) -> Result<Operand> {
    let tok = tok.trim();
    let (explicit_sign, is_sub, stripped) = if let Some(rest) = tok.strip_prefix('+') {
        (true, false, rest.trim())
    } else if let Some(rest) = tok.strip_prefix('-') {
        (true, true, rest.trim())
    } else {
        (false, false, tok)
    };
    if let Some(rm) = parse_gpr(module, stripped)? {
        let kind = module.intern("mem_idx")?;
        return Ok(Operand::TargetSpecific {
            kind,
            fields: vec![
                Operand::Register(rn),
                Operand::Register(rm),
                Operand::Immediate(Expr::Integer(i128::from(u8::from(post_modify)))),
                Operand::Immediate(Expr::Integer(i128::from(u8::from(is_sub)))),
                Operand::Immediate(Expr::Integer(i128::from(u8::from(explicit_sign)))),
            ],
        });
    }
    let val = parse_hash_integer(tok)?;
    let kind = module.intern("mem_disp")?;
    Ok(Operand::TargetSpecific {
        kind,
        fields: vec![
            Operand::Register(rn),
            Operand::Immediate(Expr::Integer(val)),
            Operand::Immediate(Expr::Integer(i128::from(u8::from(post_modify)))),
        ],
    })
}

fn split_operands(operands: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (idx, ch) in operands.char_indices() {
        match ch {
            '[' | '(' => depth = depth.saturating_add(1),
            ']' | ')' => depth = depth.saturating_sub(1),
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

fn parse_gpr(module: &mut AsmModule, token: &str) -> Result<Option<Register>> {
    let lower = token.trim().to_ascii_lowercase();
    let idx = match lower.as_str() {
        "a1" => Some(0),
        "a2" => Some(1),
        "a3" => Some(2),
        "a4" => Some(3),
        "v1" => Some(4),
        "v2" => Some(5),
        "v3" => Some(6),
        "v4" => Some(7),
        "v5" => Some(8),
        "v6" | "sb" => Some(9),
        "v7" | "sl" => Some(10),
        "v8" | "fp" => Some(11),
        "ip" => Some(12),
        "sp" => Some(13),
        "lr" => Some(14),
        _ => lower
            .strip_prefix('r')
            .and_then(|d| d.parse::<u16>().ok())
            .filter(|i| *i < 64),
    };
    let Some(idx) = idx else {
        return Ok(None);
    };
    Ok(Some(Register {
        name: module.intern(&lower)?,
        class: Some(module.intern("gpr")?),
        index: Some(idx),
    }))
}

fn parse_sreg(module: &mut AsmModule, token: &str) -> Result<Operand> {
    let lower = token.trim().to_ascii_lowercase();
    if !SPECIAL_REGS.contains(&lower.as_str()) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(Operand::Opaque(module.intern(&lower)?))
}

fn parse_branch_expr(token: &str) -> Result<i128> {
    let token = token.trim();
    if let Some(rest) = token.strip_prefix('.') {
        let rest = rest.trim();
        return if rest.is_empty() {
            Ok(0)
        } else {
            parse_bare_integer(rest)
        };
    }
    parse_hash_integer(token)
}

fn parse_imm_or_reloc(
    token: &str,
    base: &str,
    full_mnemonic: &str,
    idx: usize,
) -> Result<(i128, bool)> {
    let stripped = token
        .trim()
        .strip_prefix('#')
        .unwrap_or_else(|| token.trim())
        .trim();
    let lower = stripped.to_ascii_lowercase();
    if let Some(inner) = lower
        .strip_prefix("%low(")
        .and_then(|s| s.strip_suffix(')'))
    {
        if base != "mov" || full_mnemonic == "mov.b" || idx != 1 {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let val = parse_bare_integer(inner.trim())?;
        return Ok((val & 0xFFFF, true));
    }
    if let Some(inner) = lower
        .strip_prefix("%high(")
        .and_then(|s| s.strip_suffix(')'))
    {
        if base != "movt" || idx != 1 {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let val = parse_bare_integer(inner.trim())?;
        return Ok(((val >> 16) & 0xFFFF, false));
    }
    Ok((parse_bare_integer(stripped)?, false))
}

fn parse_hash_integer(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed).trim();
    parse_bare_integer(stripped)
}

fn parse_bare_integer(text: &str) -> Result<i128> {
    let text = text.trim();
    let (negative, digits) = if let Some(rest) = text.strip_prefix('-') {
        (true, rest.trim())
    } else if let Some(rest) = text.strip_prefix('+') {
        (false, rest.trim())
    } else {
        (false, text)
    };
    let (radix, digits) = if let Some(hex) = digits.strip_prefix("0x") {
        (16, hex)
    } else if let Some(hex) = digits.strip_prefix("0X") {
        (16, hex)
    } else {
        (10, digits)
    };
    let Ok(value) = i128::from_str_radix(digits, radix) else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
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
    fn encodes_core_epiphany_instructions_and_width_selection() {
        assert_eq!(encode("nop", ""), Ok(vec![0xA2, 0x01]));
        assert_eq!(encode("rts", ""), Ok(vec![0x4F, 0x19, 0x02, 0x04]));
        assert_eq!(encode("unimpl", ""), Ok(vec![0x0F, 0x00, 0x0F, 0x00]));
        assert_eq!(
            encode("add", "r3,r2,r1"),
            Ok((0x001A_u16 | (3 << 13) | (2 << 10) | (1 << 7))
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("add", "a1,a2,#3"),
            Ok((0x0013_u16 | (1 << 10) | (3 << 7)).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("add", "r0,r1,#100"),
            Ok(
                (0x0000_001B_u32 | (1 << 10) | ((0x64 >> 3) << 16) | ((0x64 & 7) << 7))
                    .to_le_bytes()
                    .to_vec()
            )
        );
        assert_eq!(
            encode("ldr", "r3,[r2,4]"),
            Ok((0x0044_u16 | (3 << 13) | (2 << 10) | (4 << 7))
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("ldr", "r3,[r2]"),
            Ok((0x0044_u16 | (3 << 13) | (2 << 10)).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("str", "r3,[r2,-4]"),
            Ok((0x0100_005C_u32 | (3 << 13) | (2 << 10) | (4 << 7))
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("ldr", "r3,[r2,r1]"),
            Ok((0x0041_u16 | (3 << 13) | (2 << 10) | (1 << 7))
                .to_le_bytes()
                .to_vec())
        );
        // Explicit +rm forces 32-bit even for r0..r7
        assert_eq!(
            encode("ldr", "r3,[r2,+r1]"),
            Ok((0x0000_0049_u32 | (3 << 13) | (2 << 10) | (1 << 7))
                .to_le_bytes()
                .to_vec())
        );
        // Post-modify displacement and indexed
        assert_eq!(
            encode("str", "r3,[r2],#+4"),
            Ok((0x0200_005C_u32 | (3 << 13) | (2 << 10) | (4 << 7))
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("ldr", "r3,[r2],-r1"),
            Ok((0x0010_004D_u32 | (3 << 13) | (2 << 10) | (1 << 7))
                .to_le_bytes()
                .to_vec())
        );
        // jr with ABI aliases
        assert_eq!(
            encode("jr", "ip"),
            Ok((0x0002_014F_u32 | (1 << 26) | (4 << 10))
                .to_le_bytes()
                .to_vec())
        );
        // Branches with ., .+-offset, and numeric
        assert_eq!(encode("b", "."), Ok(vec![0xE0, 0x00]));
    }

    #[test]
    fn encodes_addendum_post_modify_load_store_and_doubleword_rules() {
        // 16-bit post-modify ldrd/strd accept odd rd
        for (mnem, ops, expected) in [
            ("ldrd", "r3, [r2], r1", vec![0xE5, 0x68]),
            ("strd", "r3, [r2], r1", vec![0xF5, 0x68]),
            ("ldrd", "r4, [r2], r1", vec![0xE5, 0x88]),
            ("ldrd", "r5, [r2], r1", vec![0xE5, 0xA8]),
            ("strd", "r2, [r2], r1", vec![0xF5, 0x48]),
            ("ldrd", "r4, [r2], +r1", vec![0xED, 0x88, 0x00, 0x00]),
            ("ldrd", "r4, [r2], -r1", vec![0xED, 0x88, 0x10, 0x00]),
            ("strd", "r4, [r2], +r1", vec![0xFD, 0x88, 0x00, 0x00]),
            ("strd", "r4, [r2], -r1", vec![0xFD, 0x88, 0x10, 0x00]),
            ("strd", "r2, [r2], -r1", vec![0xFD, 0x48, 0x10, 0x00]),
            ("ldrd", "r8, [r2], r1", vec![0xED, 0x08, 0x00, 0x20]),
            ("ldrd", "r2, [r8], r1", vec![0xED, 0x40, 0x00, 0x04]),
            ("ldrd", "r4, [r2], r8", vec![0x6D, 0x88, 0x80, 0x00]),
            ("ldrd", "r8, [r10], -r11", vec![0xED, 0x09, 0x90, 0x24]),
            ("strd", "r8, [r9], -r10", vec![0x7D, 0x05, 0x90, 0x24]),
            ("ldr.l", "r3, [r2], r1", vec![0xCD, 0x68, 0x00, 0x00]),
            ("str", "r2, [r2], r1", vec![0xD5, 0x48]),
            ("ldrb", "r3, [r2], r1", vec![0x85, 0x68]),
            ("ldrb", "r3, [r2], +r1", vec![0x8D, 0x68, 0x00, 0x00]),
            ("ldrb", "r3, [r2], -r1", vec![0x8D, 0x68, 0x10, 0x00]),
            ("ldrb", "r8, [r2], r1", vec![0x8D, 0x08, 0x00, 0x20]),
            ("ldrb", "r3, [r8], r1", vec![0x8D, 0x60, 0x00, 0x04]),
            ("ldrb", "r3, [r2], r8", vec![0x0D, 0x68, 0x80, 0x00]),
            ("ldrh", "r3, [r2], r1", vec![0xA5, 0x68]),
            ("ldrh", "r3, [r2], -r1", vec![0xAD, 0x68, 0x10, 0x00]),
            ("ldr", "r3, [r2], r1", vec![0xC5, 0x68]),
            ("ldr", "r3, [r2], -r1", vec![0xCD, 0x68, 0x10, 0x00]),
            ("strb", "r3, [r2], r1", vec![0x95, 0x68]),
            ("strb", "r3, [r2], -r1", vec![0x9D, 0x68, 0x10, 0x00]),
            ("strh", "r3, [r2], r1", vec![0xB5, 0x68]),
            ("strh", "r3, [r2], -r1", vec![0xBD, 0x68, 0x10, 0x00]),
            ("str", "r3, [r2], r1", vec![0xD5, 0x68]),
            ("str", "r3, [r2], -r1", vec![0xDD, 0x68, 0x10, 0x00]),
            ("str", "r8, [r9], -r10", vec![0x5D, 0x05, 0x90, 0x24]),
        ] {
            assert_eq!(encode(mnem, ops), Ok(expected), "{mnem} {ops}");
        }

        // 32-bit/indexed odd rd and post-modify load overlap hazards are rejected
        for (mnem, ops) in [
            ("ldrd", "r3, [r2], -r1"),
            ("ldrd", "r3, [r2], +r1"),
            ("strd", "r3, [r2], -r1"),
            ("strd", "r3, [r2], +r1"),
            ("ldrd", "r9, [r2], r1"),
            ("ldrd", "r5, [r8], r1"),
            ("ldrd", "r3, [r2, r1]"),
            ("ldrd.l", "r3, [r2], r1"),
            ("ldrd.s", "r3, [r2], r1"),
            ("ldr", "r2, [r2], r1"),
            ("ldrd", "r2, [r2], r1"),
            ("ldrd", "r2, [r3], r1"),
            ("ldrd", "r1, [r2], r1"),
            ("ldrd", "r8, [r9], -r10"),
        ] {
            assert!(
                encode(mnem, ops).is_err(),
                "expected error for {mnem} {ops}"
            );
        }
    }

    #[test]
    fn encodes_branches_relocations_and_special_registers() {
        assert_eq!(encode("beq.s", ".+4"), Ok(vec![0x00, 0x02]));
        assert_eq!(
            encode("bl.l", "0x20"),
            Ok(0x0000_10F8_u32.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("bl.l", "0X20"),
            Ok(0x0000_10F8_u32.to_le_bytes().to_vec())
        );
        // mov %low / movt %high & special registers
        assert_eq!(
            encode("mov", "r0,%low(0x12340005)"),
            Ok((0x0002_000B_u32 | (5 << 5)).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("mov.l", "r0,%low(0x12340005)"),
            Ok((0x0002_000B_u32 | (5 << 5)).to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("movt", "r0,%high(0x12345678)"),
            Ok((0x1002_000B_u32 | (0x12 << 20) | (0x34 << 5))
                .to_le_bytes()
                .to_vec())
        );
        assert_eq!(
            encode("movfs", "a1,config"),
            Ok(0x0112_u16.to_le_bytes().to_vec())
        );
        assert_eq!(
            encode("movts", "coreid,lr"),
            Ok((0x0032_010F_u32 | (1 << 29) | (6 << 13) | (1 << 10))
                .to_le_bytes()
                .to_vec())
        );
        // Exercise remaining ABI register names
        for alias in [
            "a3", "a4", "v1", "v2", "v3", "v4", "v5", "v6", "sb", "v7", "sl", "v8", "fp", "sp",
        ] {
            assert!(encode("jr", alias).is_ok());
        }
    }

    #[test]
    fn rejects_invalid_syntax_and_unknown_mnemonics() {
        assert_eq!(
            encode("unknown", "").unwrap_err().kind(),
            ErrorKind::UnknownMnemonic
        );
        assert_eq!(
            encode("b", "4,8").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("movfs", "r0").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("movfs", "r0,badsreg").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov", "r0,%high(0x1234)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov.b", "r0,%low(0x1234)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("add", "r0,%low(0x1234)").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("mov", "%low(0x1234),r0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("movt", "%high(0x12345678),r0").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("ldr", "r0").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("ldr", "r0,r1").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("add", "r0,,r1").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("add", "r0,").unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode("add", "r0,r1,badimm").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode("add", "r0,r1,--170141183460469231731687303715884105728")
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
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

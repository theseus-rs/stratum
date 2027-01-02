//! IBM z/Architecture GAS operand parser.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{self, RegClass, Register};

/// Symbolic relocation modifier (`@PLT`, `@GOT`, `@GOTENT`, `@PCDBL`, `@GOTOFF`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymMod {
    /// No explicit modifier.
    None,
    /// `@PLT`
    Plt,
    /// `@GOT`
    Got,
    /// `@GOTENT`
    GotEnt,
    /// `@PCDBL`
    PcDbl,
    /// `@GOTOFF`
    GotOff,
}

/// A symbolic expression with an optional `@MOD` suffix and constant byte addend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymExpr {
    /// Target symbol name.
    pub symbol: String,
    /// Explicit relocation modifier.
    pub modifier: SymMod,
    /// Constant byte addend.
    pub addend: i64,
}

/// Displacement component of a z/Architecture `D(B)`, `D(X,B)`, or `D(L,B)` memory operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Disp {
    /// Constant integer displacement.
    Imm(i128),
    /// Symbolic displacement (`sym@GOT(%r12)` or `sym(%r1)`).
    Sym(SymExpr),
}

/// A parsed z/Architecture base/index/length displacement memory operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    /// Displacement (default 0 when omitted).
    pub disp: Disp,
    /// Base register (`0..=15`, 0 when omitted).
    pub base: u8,
    /// Optional index register (`0..=15`).
    pub index: Option<u8>,
    /// Optional SS-format byte length (`1..=256`) when parsed as `D(L,B)`.
    pub length: Option<u16>,
}

/// A parsed s390 / s390x GAS operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand.
    Reg(Register),
    /// A constant integer immediate or mask.
    Imm(i128),
    /// A symbolic reference (`target`, `printf@PLT`, `var@GOTENT`, etc.).
    Sym(SymExpr),
    /// A memory operand (`d(b)`, `d(x,b)`, `d(l,b)`).
    Mem(Mem),
}

/// Splits and parses a comma-separated s390x operand list.
///
/// # Errors
///
/// Returns an [`Error`] if any operand is empty or syntactically malformed.
pub fn parse(operands: &str) -> Result<Vec<Operand>> {
    let operands = operands.trim();
    if operands.is_empty() {
        return Ok(Vec::new());
    }
    split_top_level(operands)
        .into_iter()
        .map(|part| parse_one(part.trim()))
        .collect()
}

fn split_top_level(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0;
    for (index, ch) in text.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.extend(text.get(start..index));
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.extend(text.get(start..));
    parts
}

fn parse_one(text: &str) -> Result<Operand> {
    if text.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    if let Some((disp_str, rest)) = text.split_once('(') {
        return parse_memory(disp_str, rest).map(Operand::Mem);
    }
    if let Some(register) = reg::parse(text) {
        return Ok(Operand::Reg(register));
    }
    if let Ok(value) = parse_integer(text) {
        return Ok(Operand::Imm(value));
    }
    if text.starts_with('%') {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    parse_sym(text).map(Operand::Sym)
}

fn parse_memory(disp_str: &str, rest: &str) -> Result<Mem> {
    let inner = rest
        .strip_suffix(')')
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?
        .trim();
    if inner.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }

    let disp_str = disp_str.trim();
    let disp = if disp_str.is_empty() {
        Disp::Imm(0)
    } else if let Ok(val) = parse_integer(disp_str) {
        Disp::Imm(val)
    } else {
        Disp::Sym(parse_sym(disp_str)?)
    };

    if let Some((first, second)) = inner.split_once(',') {
        let first = first.trim();
        let second = second.trim();
        let base = if second.is_empty() {
            0
        } else {
            parse_gpr_index(second)?
        };
        if first.is_empty() {
            return Ok(Mem {
                disp,
                base,
                index: None,
                length: None,
            });
        }
        if let Some(reg) = reg::parse(first) {
            if !matches!(reg.class, RegClass::Gpr) {
                return Err(Error::new(ErrorKind::InvalidOperand));
            }
            return Ok(Mem {
                disp,
                base,
                index: Some(reg.index),
                length: None,
            });
        }
        let raw_len = parse_integer(first)?;
        let len = u16::try_from(raw_len).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
        if len == 0 || len > 256 {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        return Ok(Mem {
            disp,
            base,
            index: None,
            length: Some(len),
        });
    }

    let base = parse_gpr_index(inner)?;
    Ok(Mem {
        disp,
        base,
        index: None,
        length: None,
    })
}

fn parse_gpr_index(text: &str) -> Result<u8> {
    match reg::parse(text) {
        Some(reg) if matches!(reg.class, RegClass::Gpr) => Ok(reg.index),
        _ => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn parse_sym(text: &str) -> Result<SymExpr> {
    let text = text.trim();
    let (before_mod, modifier) = match text.split_once('@') {
        Some((sym_part, mod_part)) => {
            let modifier = match mod_part.trim().to_ascii_uppercase().as_str() {
                "PLT" => SymMod::Plt,
                "GOT" => SymMod::Got,
                "GOTENT" => SymMod::GotEnt,
                "PCDBL" => SymMod::PcDbl,
                "GOTOFF" => SymMod::GotOff,
                _ => return Err(Error::new(ErrorKind::InvalidOperand)),
            };
            (sym_part.trim(), modifier)
        }
        None => (text, SymMod::None),
    };
    let (sym_name, addend) = split_sym_addend(before_mod)?;
    if !is_valid_symbol(sym_name) {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    Ok(SymExpr {
        symbol: sym_name.to_string(),
        modifier,
        addend,
    })
}

fn split_sym_addend(text: &str) -> Result<(&str, i64)> {
    for (index, ch) in text.char_indices() {
        if matches!(ch, '+' | '-') && index > 0 {
            let lhs = text.get(..index).unwrap_or("").trim();
            let rhs = text.get(index + 1..).unwrap_or("").trim();
            let raw = parse_integer(rhs)?;
            let signed = if ch == '-' { -raw } else { raw };
            let addend =
                i64::try_from(signed).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
            return Ok((lhs, addend));
        }
    }
    Ok((text, 0))
}

fn is_valid_symbol(name: &str) -> bool {
    if let Some(number) = name.strip_suffix(['b', 'f'])
        && !number.is_empty()
        && number.bytes().all(|byte| byte.is_ascii_digit())
    {
        return number.parse::<u32>().is_ok();
    }
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let first_ok = first.is_ascii_alphabetic() || matches!(first, '_' | '.');
    first_ok && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '$'))
}

/// Parses a signed decimal, hexadecimal (`0x`), binary (`0b`), or octal (`0o`) integer literal.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidOperand`] if `text` is not a valid integer literal.
pub fn parse_integer(text: &str) -> Result<i128> {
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

#[cfg(test)]
mod tests {
    use super::{Disp, Mem, Operand, SymExpr, SymMod, parse, parse_integer};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reg::{RegClass, Register};

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "table-driven parser proof covers every s390 operand and error boundary"
    )]
    fn parses_memory_registers_symbols_and_integers() {
        assert_eq!(parse(""), Ok(Vec::new()));
        assert_eq!(
            parse("%r1, 16(%r2,%r15), -8(%r15), (%r1), 0(16,%r1), 0(,%r2)"),
            Ok(vec![
                Operand::Reg(Register::new(RegClass::Gpr, 1)),
                Operand::Mem(Mem {
                    disp: Disp::Imm(16),
                    base: 15,
                    index: Some(2),
                    length: None,
                }),
                Operand::Mem(Mem {
                    disp: Disp::Imm(-8),
                    base: 15,
                    index: None,
                    length: None,
                }),
                Operand::Mem(Mem {
                    disp: Disp::Imm(0),
                    base: 1,
                    index: None,
                    length: None,
                }),
                Operand::Mem(Mem {
                    disp: Disp::Imm(0),
                    base: 1,
                    index: None,
                    length: Some(16),
                }),
                Operand::Mem(Mem {
                    disp: Disp::Imm(0),
                    base: 2,
                    index: None,
                    length: None,
                }),
            ])
        );
        assert_eq!(
            parse(
                "foo+4@PLT, bar@GOT, baz@GOTENT, qux-8@PCDBL, sym@GOTOFF, var@GOT(%r12), 4(%r1,)"
            ),
            Ok(vec![
                Operand::Sym(SymExpr {
                    symbol: String::from("foo"),
                    modifier: SymMod::Plt,
                    addend: 4,
                }),
                Operand::Sym(SymExpr {
                    symbol: String::from("bar"),
                    modifier: SymMod::Got,
                    addend: 0,
                }),
                Operand::Sym(SymExpr {
                    symbol: String::from("baz"),
                    modifier: SymMod::GotEnt,
                    addend: 0,
                }),
                Operand::Sym(SymExpr {
                    symbol: String::from("qux"),
                    modifier: SymMod::PcDbl,
                    addend: -8,
                }),
                Operand::Sym(SymExpr {
                    symbol: String::from("sym"),
                    modifier: SymMod::GotOff,
                    addend: 0,
                }),
                Operand::Mem(Mem {
                    disp: Disp::Sym(SymExpr {
                        symbol: String::from("var"),
                        modifier: SymMod::Got,
                        addend: 0,
                    }),
                    base: 12,
                    index: None,
                    length: None,
                }),
                Operand::Mem(Mem {
                    disp: Disp::Imm(4),
                    base: 0,
                    index: Some(1),
                    length: None,
                }),
            ])
        );
        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0X2A", Ok(42)),
            ("0b101010", Ok(42)),
            ("0o52", Ok(42)),
        ] {
            assert_eq!(parse_integer(text), expected, "{text}");
        }
        for (bad, expected) in [
            ("%r1,,%r2", ErrorKind::InvalidOperand),
            ("0(%r1", ErrorKind::InvalidOperand),
            ("0()", ErrorKind::InvalidOperand),
            ("0(%f0,%r1)", ErrorKind::InvalidOperand),
            ("0(0,%r1)", ErrorKind::ImmediateOutOfRange),
            ("0(257,%r1)", ErrorKind::ImmediateOutOfRange),
            ("0(-1,%r1)", ErrorKind::ImmediateOutOfRange),
            ("0(%f0)", ErrorKind::InvalidOperand),
            ("%r16", ErrorKind::InvalidOperand),
            ("sym@BOGUS", ErrorKind::InvalidOperand),
            ("@PLT", ErrorKind::InvalidOperand),
            ("123bad", ErrorKind::InvalidOperand),
            (
                "sym+999999999999999999999999",
                ErrorKind::ImmediateOutOfRange,
            ),
            ("sym+", ErrorKind::InvalidOperand),
            ("-foo", ErrorKind::InvalidOperand),
        ] {
            assert_eq!(parse(bad).err().map(|e| e.kind()), Some(expected), "{bad}");
        }
        for bad_int in [
            "",
            "+",
            "-",
            "0xgg",
            "0b2",
            "0o8",
            "bad",
            "--5",
            "-+5",
            "++5",
            "-0x+1",
            "--170141183460469231731687303715884105728",
            "-0x-80000000000000000000000000000000",
            "0x80000000000000000000000000000000",
        ] {
            assert!(parse_integer(bad_int).is_err(), "{bad_int}");
        }
    }
}

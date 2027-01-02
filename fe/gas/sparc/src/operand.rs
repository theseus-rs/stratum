//! SPARC V8/V9 GAS operand parser.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{self, RegClass, Register};
use crate::reloc::RelocKind;

/// A symbolic expression with an optional relocation operator and constant addend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymExpr {
    /// Explicit relocation operator if specified (`%hi`, `%lo`, `%hh`, etc.).
    pub reloc: Option<RelocKind>,
    /// Target symbol name.
    pub symbol: String,
    /// Constant byte addend.
    pub addend: i64,
}

/// The second component of a SPARC memory address (`[rs1 + op2]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AddrIndex {
    /// Register index (`[%rs1 + %rs2]`).
    Reg(u8),
    /// Signed 13-bit constant displacement (`[%rs1 + simm13]`).
    Imm(i128),
    /// Symbolic displacement (`[%rs1 + %lo(sym)]`).
    Sym(SymExpr),
}

/// Optional alternate address space identifier attached to a memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsiSpec {
    /// Immediate 8-bit ASI value (`[%rs1] 0x80`).
    Imm(u8),
    /// Indirect ASI from the `%asi` register (`[%rs1] %asi`).
    Reg,
}

/// A parsed SPARC memory operand (`[base + index] [asi]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    /// Base integer register (0 for `%g0` when omitted, e.g. `[%lo(sym)]`).
    pub base: u8,
    /// Offset or index register.
    pub index: AddrIndex,
    /// Optional ASI specifier for alternate-space instructions.
    pub asi: Option<AsiSpec>,
}

/// A parsed SPARC GAS operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand.
    Reg(Register),
    /// A constant integer immediate (including `membar` `#...` masks).
    Imm(i128),
    /// A symbolic or relocated expression (`sym`, `sym+4`, `%hi(sym)`, etc.).
    Sym(SymExpr),
    /// A bracketed memory address (`[%rs1 + %rs2]`, `[%rs1 + imm]`, etc.).
    Mem(Mem),
}

/// Splits and parses a comma-separated SPARC operand list.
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
    let mut paren = 0_u32;
    let mut bracket = 0_u32;
    let mut start = 0;
    for (index, ch) in text.char_indices() {
        match ch {
            '(' => paren = paren.saturating_add(1),
            ')' => paren = paren.saturating_sub(1),
            '[' => bracket = bracket.saturating_add(1),
            ']' => bracket = bracket.saturating_sub(1),
            ',' if paren == 0 && bracket == 0 => {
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
    if let Some(rest) = text.strip_prefix('[') {
        return parse_memory(rest).map(Operand::Mem);
    }
    if text.starts_with('#') {
        return parse_membar_mask(text).map(Operand::Imm);
    }
    if let Some(sym) = parse_reloc_expr(text)? {
        return Ok(Operand::Sym(sym));
    }
    if let Some(register) = reg::parse(text) {
        return Ok(Operand::Reg(register));
    }
    if let Ok(value) = parse_int_expr(text) {
        return Ok(Operand::Imm(value));
    }
    if text.starts_with(['%', '$']) {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    parse_bare_sym(text).map(Operand::Sym)
}

fn parse_memory(rest: &str) -> Result<Mem> {
    let (inner, after) = rest
        .split_once(']')
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
    let inner = inner.trim();
    if inner.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    let asi = parse_asi_suffix(after.trim())?;
    let (base, index) = parse_addr_inner(inner)?;
    Ok(Mem { base, index, asi })
}

fn parse_asi_suffix(text: &str) -> Result<Option<AsiSpec>> {
    if text.is_empty() {
        return Ok(None);
    }
    if text.eq_ignore_ascii_case("%asi") {
        return Ok(Some(AsiSpec::Reg));
    }
    let val = parse_integer(text)?;
    let asi = u8::try_from(val).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    Ok(Some(AsiSpec::Imm(asi)))
}

fn parse_addr_inner(inner: &str) -> Result<(u8, AddrIndex)> {
    if let Some((lhs, op, rhs)) = split_addr_add_sub(inner) {
        let base_reg = reg::parse(lhs)
            .filter(|r| matches!(r.class, RegClass::Gpr))
            .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?;
        if op == '+' {
            if let Some(idx_reg) = reg::parse(rhs).filter(|r| matches!(r.class, RegClass::Gpr)) {
                return Ok((base_reg.index, AddrIndex::Reg(idx_reg.index)));
            }
            if let Some(sym) = parse_reloc_expr(rhs)? {
                return Ok((base_reg.index, AddrIndex::Sym(sym)));
            }
            let disp = parse_int_expr(rhs)?;
            return Ok((base_reg.index, AddrIndex::Imm(disp)));
        }
        let disp = parse_int_expr(rhs)?;
        return Ok((base_reg.index, AddrIndex::Imm(-disp)));
    }

    if let Some(base_reg) = reg::parse(inner).filter(|r| matches!(r.class, RegClass::Gpr)) {
        return Ok((base_reg.index, AddrIndex::Imm(0)));
    }
    if let Some(sym) = parse_reloc_expr(inner)? {
        return Ok((0, AddrIndex::Sym(sym)));
    }
    let disp = parse_int_expr(inner)?;
    Ok((0, AddrIndex::Imm(disp)))
}

fn split_addr_add_sub(text: &str) -> Option<(&str, char, &str)> {
    let mut paren = 0_u32;
    for (index, ch) in text.char_indices() {
        if ch == '(' {
            paren = paren.saturating_add(1);
        } else if ch == ')' {
            paren = paren.saturating_sub(1);
        } else if matches!(ch, '+' | '-') && paren == 0 && index > 0 {
            let lhs = text.get(..index)?.trim();
            let rhs = text.get(index + 1..)?.trim();
            if !lhs.is_empty() && !rhs.is_empty() {
                return Some((lhs, ch, rhs));
            }
        }
    }
    None
}

fn parse_reloc_expr(text: &str) -> Result<Option<SymExpr>> {
    let Some(rest) = text.strip_prefix('%') else {
        return Ok(None);
    };
    let Some((op_name, tail)) = rest.split_once('(') else {
        return Ok(None);
    };
    let inner = tail
        .strip_suffix(')')
        .ok_or_else(|| Error::new(ErrorKind::InvalidOperand))?
        .trim();
    let kind = match op_name.to_ascii_lowercase().as_str() {
        "hi" => RelocKind::Hi22,
        "lo" => RelocKind::Lo10,
        "hh" | "uhi" => RelocKind::Hh22,
        "hm" | "ulo" => RelocKind::Hm10,
        "lm" => RelocKind::Lm22,
        "h44" => RelocKind::H44,
        "m44" => RelocKind::M44,
        "l44" => RelocKind::L44,
        "pc22" => RelocKind::Pc22,
        "pc10" => RelocKind::Pc10,
        "got22" => RelocKind::Got22,
        "got10" => RelocKind::Got10,
        "got13" => RelocKind::Got13,
        "gdop_hix22" => RelocKind::GdopHix22,
        "gdop_lox10" => RelocKind::GdopLox10,
        "gdop" => RelocKind::Gdop,
        _ => return Err(Error::new(ErrorKind::InvalidOperand)),
    };
    let mut sym = parse_bare_sym(inner)?;
    sym.reloc = Some(kind);
    Ok(Some(sym))
}

fn parse_bare_sym(text: &str) -> Result<SymExpr> {
    let text = text.trim();
    let (base, plt) = match text
        .strip_suffix("@plt")
        .or_else(|| text.strip_suffix("@PLT"))
    {
        Some(stripped) => (stripped.trim(), true),
        None => (text, false),
    };
    let (sym_name, addend) = split_sym_addend(base)?;
    if !is_valid_symbol(sym_name) {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    Ok(SymExpr {
        reloc: plt.then_some(RelocKind::WPlt30),
        symbol: sym_name.to_string(),
        addend,
    })
}

fn split_sym_addend(text: &str) -> Result<(&str, i64)> {
    if let Some((lhs, op, rhs)) = split_addr_add_sub(text) {
        let raw = parse_integer(rhs)?;
        let signed = if op == '-' { -raw } else { raw };
        let addend =
            i64::try_from(signed).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
        return Ok((lhs, addend));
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

fn parse_membar_mask(text: &str) -> Result<i128> {
    let mut mask = 0_i128;
    for part in text.split('|') {
        let bit = match part.trim().to_ascii_lowercase().as_str() {
            "#loadload" => 0x01,
            "#storeload" => 0x02,
            "#loadstore" => 0x04,
            "#storestore" => 0x08,
            "#lookaside" => 0x10,
            "#memissue" => 0x20,
            "#sync" => 0x40,
            _ => return Err(Error::new(ErrorKind::InvalidOperand)),
        };
        mask |= bit;
    }
    Ok(mask)
}

fn parse_int_expr(text: &str) -> Result<i128> {
    let text = text.trim();
    if let Ok(val) = parse_integer(text) {
        return Ok(val);
    }
    if let Some((lhs, op, rhs)) = split_addr_add_sub(text) {
        let left = parse_integer(lhs)?;
        let right = parse_integer(rhs)?;
        return Ok(if op == '+' {
            left + right
        } else {
            left - right
        });
    }
    Err(Error::new(ErrorKind::InvalidOperand))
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
    use super::{AddrIndex, AsiSpec, Mem, Operand, SymExpr, parse, parse_integer};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reg::{RegClass, Register};
    use crate::reloc::RelocKind;

    #[test]
    fn parses_registers_immediates_symbols_memory_and_masks() {
        assert_eq!(parse(""), Ok(Vec::new()));
        assert_eq!(
            parse("%g1, [%sp - 16], %hi(foo+8)"),
            Ok(vec![
                Operand::Reg(Register::new(RegClass::Gpr, 1)),
                Operand::Mem(Mem {
                    base: 14,
                    index: AddrIndex::Imm(-16),
                    asi: None,
                }),
                Operand::Sym(SymExpr {
                    reloc: Some(RelocKind::Hi22),
                    symbol: String::from("foo"),
                    addend: 8,
                }),
            ])
        );
        assert_eq!(
            parse("[%o0 + %o1] 0x80, [%o0] %asi, [%lo(bar)], [16]"),
            Ok(vec![
                Operand::Mem(Mem {
                    base: 8,
                    index: AddrIndex::Reg(9),
                    asi: Some(AsiSpec::Imm(0x80)),
                }),
                Operand::Mem(Mem {
                    base: 8,
                    index: AddrIndex::Imm(0),
                    asi: Some(AsiSpec::Reg),
                }),
                Operand::Mem(Mem {
                    base: 0,
                    index: AddrIndex::Sym(SymExpr {
                        reloc: Some(RelocKind::Lo10),
                        symbol: String::from("bar"),
                        addend: 0,
                    }),
                    asi: None,
                }),
                Operand::Mem(Mem {
                    base: 0,
                    index: AddrIndex::Imm(16),
                    asi: None,
                }),
            ])
        );
        assert_eq!(
            parse("[%fp + %lo(x-4)], [%fp + 8], target@plt, 10 + 5, 10 - 3"),
            Ok(vec![
                Operand::Mem(Mem {
                    base: 30,
                    index: AddrIndex::Sym(SymExpr {
                        reloc: Some(RelocKind::Lo10),
                        symbol: String::from("x"),
                        addend: -4,
                    }),
                    asi: None,
                }),
                Operand::Mem(Mem {
                    base: 30,
                    index: AddrIndex::Imm(8),
                    asi: None,
                }),
                Operand::Sym(SymExpr {
                    reloc: Some(RelocKind::WPlt30),
                    symbol: String::from("target"),
                    addend: 0,
                }),
                Operand::Imm(15),
                Operand::Imm(7),
            ])
        );
        assert_eq!(
            parse(
                "#LoadLoad | #StoreLoad | #LoadStore | #StoreStore | #Lookaside | #MemIssue | #Sync"
            ),
            Ok(vec![Operand::Imm(0x7f)])
        );
    }

    #[test]
    fn parses_relocations_integers_and_rejects_malformed() {
        for (expr, expected) in [
            ("%hh(s)", RelocKind::Hh22),
            ("%uhi(s)", RelocKind::Hh22),
            ("%hm(s)", RelocKind::Hm10),
            ("%ulo(s)", RelocKind::Hm10),
            ("%lm(s)", RelocKind::Lm22),
            ("%h44(s)", RelocKind::H44),
            ("%m44(s)", RelocKind::M44),
            ("%l44(s)", RelocKind::L44),
            ("%pc22(s)", RelocKind::Pc22),
            ("%pc10(s)", RelocKind::Pc10),
            ("%got22(s)", RelocKind::Got22),
            ("%got10(s)", RelocKind::Got10),
            ("%got13(s)", RelocKind::Got13),
            ("%gdop_hix22(s)", RelocKind::GdopHix22),
            ("%gdop_lox10(s)", RelocKind::GdopLox10),
            ("%gdop(s)", RelocKind::Gdop),
        ] {
            assert_eq!(
                parse(expr),
                Ok(vec![Operand::Sym(SymExpr {
                    reloc: Some(expected),
                    symbol: String::from("s"),
                    addend: 0,
                })]),
                "{expr}"
            );
        }

        for (text, expected) in [
            ("+42", Ok(42)),
            ("-42", Ok(-42)),
            ("0x2a", Ok(42)),
            ("0X2A", Ok(42)),
            ("0b101010", Ok(42)),
            ("0o52", Ok(42)),
            ("42", Ok(42)),
        ] {
            assert_eq!(parse_integer(text), expected, "{text}");
        }

        for (bad, expected) in [
            ("%g1,,%g2", ErrorKind::InvalidOperand),
            ("[", ErrorKind::InvalidOperand),
            ("[]", ErrorKind::InvalidOperand),
            ("[%f0 + 4]", ErrorKind::InvalidOperand),
            ("%hi(foo", ErrorKind::InvalidOperand),
            ("%hi()", ErrorKind::InvalidOperand),
            ("%bogus(foo)", ErrorKind::InvalidOperand),
            ("#Bogus", ErrorKind::InvalidOperand),
            ("%g32", ErrorKind::InvalidOperand),
            ("123bad", ErrorKind::InvalidOperand),
            ("foo+", ErrorKind::InvalidOperand),
            ("[%g1] 256", ErrorKind::ImmediateOutOfRange),
            (
                "foo + 999999999999999999999999",
                ErrorKind::ImmediateOutOfRange,
            ),
            ("%hi(a,b)", ErrorKind::InvalidOperand),
            ("[a,b]", ErrorKind::InvalidOperand),
        ] {
            assert_eq!(parse(bad).err().map(|e| e.kind()), Some(expected), "{bad}");
        }
        assert_eq!(
            parse("[%hi(foo+4)], [-4]"),
            Ok(vec![
                Operand::Mem(Mem {
                    base: 0,
                    index: AddrIndex::Sym(SymExpr {
                        reloc: Some(RelocKind::Hi22),
                        symbol: String::from("foo"),
                        addend: 4,
                    }),
                    asi: None,
                }),
                Operand::Mem(Mem {
                    base: 0,
                    index: AddrIndex::Imm(-4),
                    asi: None,
                }),
            ])
        );
        assert_eq!(super::split_addr_add_sub(" +1"), None);
        assert_eq!(super::split_addr_add_sub("+1"), None);
        for bad_int in [
            "",
            "+",
            "-",
            "++1",
            "0x+1",
            "0x80000000000000000000000000000000",
            "0xgg",
            "0b2",
            "0o8",
            "bad",
        ] {
            assert!(parse_integer(bad_int).is_err(), "{bad_int}");
        }
    }
}

//! The typed M68K operand model and parser covering all 12 addressing modes in both
//! Motorola (`(%an)`, `(%an)+`, `-(%an)`, `d16(%an)`, `d8(%an,%xn.w/l*scale)`, `d16(%pc)`,
//! `d8(%pc,%xn.w/l*scale)`) and MIT/GAS (`%an@`, `%an@+`, `%an@-`, `%an@(d16)`,
//! `%an@(d8,%xn:w/l:scale)`, `%pc@(d16)`, `%pc@(d8,%xn:w/l:scale)`) syntax.

use crate::error::{Error, ErrorKind, Result};
use crate::reg::{RegClass, Register, lookup};
use alloc::string::ToString;
use alloc::vec::Vec;
use stratum_diagnostics::FileId;
use stratum_gas_expr::{Expr, parse_one};
use stratum_gas_lexer::{Syntax, TokenKind, lex};

/// An absolute-address size qualifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbsSize {
    /// Let GAS choose short or long absolute encoding from the expression value.
    Auto,
    /// Force absolute short (`:w` or `.w`).
    Word,
    /// Force absolute long (`:l` or `.l`).
    Long,
}

/// The addressing mode of a parsed M68K memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemMode {
    /// Address register indirect: `(%an)` or `%an@` (mode 2).
    Indirect,
    /// Address register indirect with postincrement: `(%an)+` or `%an@+` (mode 3).
    PostInc,
    /// Address register indirect with predecrement: `-(%an)` or `%an@-` (mode 4).
    PreDec,
    /// Address register indirect with displacement: `d16(%an)` or `%an@(d16)` (mode 5).
    Disp,
    /// Address register indirect with index: `d8(%an,%xn.w/l*scale)` (mode 6).
    Indexed,
    /// Program counter indirect with displacement: `d16(%pc)` or `%pc@(d16)` (mode 7/2).
    PcDisp,
    /// Program counter indirect with index: `d8(%pc,%xn.w/l*scale)` (mode 7/3).
    PcIndexed,
}

/// Index register width in indexed effective-address modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexSize {
    /// Sign-extended 16-bit word index (`.w` / `:w`).
    Word,
    /// Full 32-bit long index (`.l` / `:l`).
    Long,
}

/// Decoded index register specification for M68K indexed addressing modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemIndex {
    /// Data or address index register (`%d0`..`%d7`, `%a0`..`%a7`).
    pub reg: Register,
    /// Index register size (`.w` or `.l`).
    pub size: IndexSize,
    /// Scale factor (`1`, `2`, `4`, or `8`; `1` on 68000, `1`/`2`/`4`/`8` on 68020+).
    pub scale: u8,
}

/// A parsed M68K memory operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mem {
    mode: MemMode,
    base: Register,
    displacement: Option<Expr>,
    index: Option<MemIndex>,
}

impl Mem {
    /// Returns the memory addressing mode.
    #[must_use]
    pub const fn mode(&self) -> MemMode {
        self.mode
    }

    /// Returns the base register (`%a0`..`%a7`, or `%pc` for PC-relative modes).
    #[must_use]
    pub const fn base(&self) -> Register {
        self.base
    }

    /// Returns the optional displacement expression.
    #[must_use]
    pub const fn displacement(&self) -> Option<&Expr> {
        self.displacement.as_ref()
    }

    /// Returns the optional index register descriptor.
    #[must_use]
    pub const fn index(&self) -> Option<MemIndex> {
        self.index
    }
}

/// A single parsed M68K operand.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    /// A register operand, for example `%d0`, `%a6`, `%sp`, `%fp`, `%sr`, `%ccr`, `%usp`, `%fp0`.
    Register(Register),
    /// An immediate expression, spelled `#expr` in GAS Motorola syntax.
    Immediate(Expr),
    /// A memory operand in Motorola or MIT syntax.
    Memory(Mem),
    /// An absolute expression operand, optionally forced with `:w`/`.w` or `:l`/`.l`.
    Absolute(Expr, AbsSize),
    /// A bare expression used as a branch target or absolute address.
    Target(Expr),
}

/// Parses the operand text following a mnemonic into a list of [`Operand`]s.
///
/// # Errors
///
/// Returns an [`Error`] if the text cannot be tokenized, names an unknown register, contains a
/// malformed memory operand, or has trailing tokens that do not form an operand.
pub fn parse(operands: &str) -> Result<Vec<Operand>> {
    let mut out = Vec::new();
    for part in split_operands(operands)? {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            return Err(Error::new(ErrorKind::InvalidOperand));
        }
        out.push(parse_operand(trimmed)?);
    }
    Ok(out)
}

pub(crate) fn split_operands(operands: &str) -> Result<Vec<&str>> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0_u8;
    let mut saw_text = false;
    for (index, ch) in operands.char_indices() {
        match ch {
            '(' => {
                depth = depth.saturating_add(1);
                saw_text = true;
            }
            ')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or(Error::new(ErrorKind::InvalidMemory))?;
                saw_text = true;
            }
            ',' if depth == 0 => {
                parts.push(
                    operands
                        .get(start..index)
                        .ok_or(Error::new(ErrorKind::InvalidOperand))?,
                );
                start = index + ch.len_utf8();
                saw_text = true;
            }
            _ => saw_text |= !ch.is_whitespace(),
        }
    }
    if depth != 0 {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    if saw_text {
        parts.push(
            operands
                .get(start..)
                .ok_or(Error::new(ErrorKind::InvalidOperand))?,
        );
    }
    Ok(parts)
}

pub(crate) fn parse_operand(text: &str) -> Result<Operand> {
    if let Some(expr) = text.strip_prefix('#') {
        if expr.trim().is_empty() {
            return Err(Error::new(ErrorKind::Expr));
        }
        return Ok(Operand::Immediate(parse_expr(expr)?));
    }
    if text.starts_with('%') {
        if text.contains('@') {
            return parse_mit_memory(text).map(Operand::Memory);
        }
        return parse_register(text).map(Operand::Register);
    }
    if let Some(mem) = try_parse_motorola_memory(text)? {
        return Ok(Operand::Memory(mem));
    }
    let (expr, size) = strip_abs_size(text);
    let parsed = parse_expr(expr)?;
    if size == AbsSize::Auto {
        Ok(Operand::Target(parsed))
    } else {
        Ok(Operand::Absolute(parsed, size))
    }
}

fn strip_abs_size(text: &str) -> (&str, AbsSize) {
    if let Some(expr) = text
        .strip_suffix(":w")
        .or_else(|| text.strip_suffix(":W"))
        .or_else(|| text.strip_suffix(".w"))
        .or_else(|| text.strip_suffix(".W"))
    {
        (expr, AbsSize::Word)
    } else if let Some(expr) = text
        .strip_suffix(":l")
        .or_else(|| text.strip_suffix(":L"))
        .or_else(|| text.strip_suffix(".l"))
        .or_else(|| text.strip_suffix(".L"))
    {
        (expr, AbsSize::Long)
    } else {
        (text, AbsSize::Auto)
    }
}

fn try_parse_motorola_memory(text: &str) -> Result<Option<Mem>> {
    // Predecrement: `-(%an)`
    if let Some(inner) = text.strip_prefix("-(").and_then(|s| s.strip_suffix(')'))
        && inner.trim().starts_with('%')
    {
        let base = parse_address_reg(inner.trim())?;
        return Ok(Some(Mem {
            mode: MemMode::PreDec,
            base,
            displacement: None,
            index: None,
        }));
    }

    // Postincrement: `(%an)+`
    if let Some(inner) = text.strip_prefix('(').and_then(|s| s.strip_suffix(")+"))
        && inner.trim().starts_with('%')
    {
        let base = parse_address_reg(inner.trim())?;
        return Ok(Some(Mem {
            mode: MemMode::PostInc,
            base,
            displacement: None,
            index: None,
        }));
    }

    // Check for trailing `(...)` that contains a base register (`%an` or `%pc`).
    let Some(close_idx) = text.rfind(')') else {
        return Ok(None);
    };
    if close_idx != text.len() - 1 {
        return Ok(None);
    }
    let Some(open_idx) = find_matching_open_paren(text, close_idx) else {
        return Err(Error::new(ErrorKind::InvalidMemory));
    };
    let inner = text
        .get(open_idx + 1..close_idx)
        .ok_or(Error::new(ErrorKind::InvalidMemory))?
        .trim();
    let prefix = text
        .get(..open_idx)
        .ok_or(Error::new(ErrorKind::InvalidMemory))?
        .trim();

    if !inner.starts_with('%') {
        return Ok(None);
    }

    let items = split_operands(inner)?;
    match items.as_slice() {
        [base_tok] => {
            let base = parse_base_or_pc(base_tok.trim())?;
            if base.is_pc() {
                let displacement = if prefix.is_empty() {
                    None
                } else {
                    Some(parse_expr(prefix)?)
                };
                Ok(Some(Mem {
                    mode: MemMode::PcDisp,
                    base,
                    displacement,
                    index: None,
                }))
            } else if prefix.is_empty() {
                Ok(Some(Mem {
                    mode: MemMode::Indirect,
                    base,
                    displacement: None,
                    index: None,
                }))
            } else {
                Ok(Some(Mem {
                    mode: MemMode::Disp,
                    base,
                    displacement: Some(parse_expr(prefix)?),
                    index: None,
                }))
            }
        }
        [base_tok, index_tok] => {
            let base = parse_base_or_pc(base_tok.trim())?;
            let index = parse_index_spec(index_tok.trim())?;
            let displacement = if prefix.is_empty() {
                None
            } else {
                Some(parse_expr(prefix)?)
            };
            let mode = if base.is_pc() {
                MemMode::PcIndexed
            } else {
                MemMode::Indexed
            };
            Ok(Some(Mem {
                mode,
                base,
                displacement,
                index: Some(index),
            }))
        }
        _ => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn find_matching_open_paren(text: &str, close_idx: usize) -> Option<usize> {
    let mut depth = 0_u8;
    for (idx, ch) in text.get(..=close_idx)?.char_indices().rev() {
        match ch {
            ')' => depth = depth.saturating_add(1),
            '(' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_mit_memory(text: &str) -> Result<Mem> {
    let (reg_text, rest) = text
        .split_once('@')
        .ok_or(Error::new(ErrorKind::InvalidMemory))?;
    let base = parse_base_or_pc(reg_text.trim())?;
    if rest.is_empty() {
        if base.is_pc() {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        return Ok(Mem {
            mode: MemMode::Indirect,
            base,
            displacement: None,
            index: None,
        });
    }
    if rest == "+" {
        if base.is_pc() {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        return Ok(Mem {
            mode: MemMode::PostInc,
            base,
            displacement: None,
            index: None,
        });
    }
    if rest == "-" {
        if base.is_pc() {
            return Err(Error::new(ErrorKind::InvalidMemory));
        }
        return Ok(Mem {
            mode: MemMode::PreDec,
            base,
            displacement: None,
            index: None,
        });
    }
    let Some(inner) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) else {
        return Err(Error::new(ErrorKind::InvalidMemory));
    };
    let inner = inner.trim();
    if inner.is_empty() {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let items = split_operands(inner)?;
    match items.as_slice() {
        [single] => {
            let trimmed = single.trim();
            if trimmed.starts_with('%') {
                let index = parse_index_spec(trimmed)?;
                return Ok(Mem {
                    mode: if base.is_pc() {
                        MemMode::PcIndexed
                    } else {
                        MemMode::Indexed
                    },
                    base,
                    displacement: None,
                    index: Some(index),
                });
            }
            Ok(Mem {
                mode: if base.is_pc() {
                    MemMode::PcDisp
                } else {
                    MemMode::Disp
                },
                base,
                displacement: Some(parse_expr(trimmed)?),
                index: None,
            })
        }
        [disp_tok, index_tok] => {
            let displacement = Some(parse_expr(disp_tok.trim())?);
            let index = parse_index_spec(index_tok.trim())?;
            Ok(Mem {
                mode: if base.is_pc() {
                    MemMode::PcIndexed
                } else {
                    MemMode::Indexed
                },
                base,
                displacement,
                index: Some(index),
            })
        }
        _ => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn parse_index_spec(text: &str) -> Result<MemIndex> {
    // Supports Motorola (`%d1.w`, `%d1.l*4`, `%a1*2`) and MIT (`%d1:w`, `%d1:l:4`, `%d1:l*4`).
    let (reg_and_size, scale_opt) = if let Some((lhs, rhs)) = text.split_once('*') {
        (lhs.trim(), Some(rhs.trim()))
    } else if let Some((lhs, rhs)) = text.rsplit_once(':')
        && lhs.matches(':').count() == 1
    {
        (lhs.trim(), Some(rhs.trim()))
    } else {
        (text.trim(), None)
    };

    let scale = match scale_opt {
        None => 1_u8,
        Some(scale_str) => match scale_str.parse::<u8>() {
            Ok(s @ (1 | 2 | 4 | 8)) => s,
            _ => return Err(Error::new(ErrorKind::InvalidMemory)),
        },
    };

    let (reg_str, size) = if let Some((r, sz)) = reg_and_size
        .split_once('.')
        .or_else(|| reg_and_size.split_once(':'))
    {
        let size = match sz.trim() {
            "w" | "W" => IndexSize::Word,
            "l" | "L" => IndexSize::Long,
            _ => return Err(Error::new(ErrorKind::InvalidMemory)),
        };
        (r.trim(), size)
    } else {
        (reg_and_size, IndexSize::Word)
    };

    let reg = parse_register(reg_str)?;
    if !matches!(reg.class(), RegClass::Data | RegClass::Address) {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    Ok(MemIndex { reg, size, scale })
}

fn parse_address_reg(text: &str) -> Result<Register> {
    let reg = parse_register(text)?;
    if reg.class() == RegClass::Address {
        Ok(reg)
    } else {
        Err(Error::new(ErrorKind::InvalidMemory))
    }
}

fn parse_base_or_pc(text: &str) -> Result<Register> {
    let reg = parse_register(text)?;
    if reg.class() == RegClass::Address || reg.is_pc() {
        Ok(reg)
    } else {
        Err(Error::new(ErrorKind::InvalidMemory))
    }
}

pub(crate) fn parse_register(text: &str) -> Result<Register> {
    let name = text
        .strip_prefix('%')
        .ok_or(Error::new(ErrorKind::InvalidOperand))?;
    if name.is_empty() {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    lookup(name).ok_or(Error::new(ErrorKind::UnknownRegister))
}

pub(crate) fn parse_expr(text: &str) -> Result<Expr> {
    let source = text.trim().to_string();
    if source.is_empty() {
        return Err(Error::new(ErrorKind::Expr));
    }
    let file = FileId::from_raw(0);
    let tokens = lex(&source, file, m68k_syntax())?;
    let (expr, consumed) = parse_one(&tokens, &source, file)?;
    let rest = tokens.get(consumed..).unwrap_or(&[]);
    if rest
        .iter()
        .any(|token| !matches!(token.kind, TokenKind::Eof | TokenKind::Newline))
    {
        return Err(Error::new(ErrorKind::InvalidOperand));
    }
    Ok(expr)
}

fn m68k_syntax() -> Syntax {
    Syntax {
        comment_chars: "|",
        line_comment_chars: "|",
        ..Syntax::gnu_default()
    }
}

#[cfg(test)]
mod tests {
    use super::{AbsSize, IndexSize, Mem, MemMode, Operand, parse, split_operands, strip_abs_size};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reg::{RegClass, Register};

    fn as_register(operand: &Operand) -> Option<Register> {
        match operand {
            Operand::Register(reg) => Some(*reg),
            _ => None,
        }
    }

    fn as_memory(operand: Operand) -> Option<Mem> {
        match operand {
            Operand::Memory(mem) => Some(mem),
            _ => None,
        }
    }

    fn err(text: &str) -> ErrorKind {
        parse(text).unwrap_err().kind()
    }

    #[test]
    fn empty_operands() {
        assert_eq!(parse("").unwrap(), []);
        assert_eq!(parse("   ").unwrap(), []);
    }

    #[test]
    fn register_names_parse() {
        let operands = parse("%d0,%a6,%sp,%fp,%sr,%ccr,%usp,%fp0").unwrap();
        assert_eq!(operands.len(), 8);
        assert_eq!(operands.first().and_then(as_register).unwrap().number(), 0);
        assert_eq!(
            operands.get(1).and_then(as_register).unwrap().class(),
            RegClass::Address
        );
        assert_eq!(operands.get(2).and_then(as_register).unwrap().number(), 7);
        assert_eq!(operands.get(3).and_then(as_register).unwrap().number(), 6);
        assert_eq!(
            operands.get(7).and_then(as_register).unwrap().class(),
            RegClass::Fp
        );
    }

    #[test]
    fn all_twelve_addressing_modes_parse_in_motorola_and_mit_syntax() {
        let operands = parse(
            "#1,0x1234,foo:l,bar:w,baz.w,qux.l,(%a0),(%a1)+,-(%a2),16(%a3),8(%a4,%d1.l*4),(%a5,%a0.w*2),16(%pc),8(%pc,%d2.w*2),(%pc)",
        )
        .unwrap();
        assert_eq!(operands.len(), 15);
        assert_eq!(
            operands.get(6).cloned().and_then(as_memory).unwrap().mode(),
            MemMode::Indirect
        );
        assert_eq!(
            operands.get(7).cloned().and_then(as_memory).unwrap().mode(),
            MemMode::PostInc
        );
        assert_eq!(
            operands.get(8).cloned().and_then(as_memory).unwrap().mode(),
            MemMode::PreDec
        );
        let disp = operands.get(9).cloned().and_then(as_memory).unwrap();
        assert_eq!(disp.mode(), MemMode::Disp);
        assert!(disp.displacement().is_some());

        let idx = operands.get(10).cloned().and_then(as_memory).unwrap();
        assert_eq!(idx.mode(), MemMode::Indexed);
        assert_eq!(idx.index().unwrap().size, IndexSize::Long);
        assert_eq!(idx.index().unwrap().scale, 4);

        let pc_disp = operands.get(12).cloned().and_then(as_memory).unwrap();
        assert_eq!(pc_disp.mode(), MemMode::PcDisp);
        assert!(pc_disp.base().is_pc());

        let pc_idx = operands.get(13).cloned().and_then(as_memory).unwrap();
        assert_eq!(pc_idx.mode(), MemMode::PcIndexed);
        assert_eq!(pc_idx.index().unwrap().scale, 2);

        let mit = parse(
            "%a0@,%a0@+,%a0@-,%a1@(4),%a0@(8,%d1:l:4),%a0@(%d2),%pc@(16),%pc@(8,%d2:w:2),%pc@(%d3:l)",
        )
        .unwrap();
        assert_eq!(mit.len(), 9);
        assert_eq!(
            mit.first().cloned().and_then(as_memory).unwrap().mode(),
            MemMode::Indirect
        );
        assert_eq!(
            mit.get(1).cloned().and_then(as_memory).unwrap().mode(),
            MemMode::PostInc
        );
        assert_eq!(
            mit.get(2).cloned().and_then(as_memory).unwrap().mode(),
            MemMode::PreDec
        );
        assert_eq!(
            mit.get(4)
                .cloned()
                .and_then(as_memory)
                .unwrap()
                .index()
                .unwrap()
                .scale,
            4
        );
        assert_eq!(
            mit.get(5)
                .cloned()
                .and_then(as_memory)
                .unwrap()
                .index()
                .unwrap()
                .size,
            IndexSize::Word
        );
        assert_eq!(
            mit.get(6).cloned().and_then(as_memory).unwrap().mode(),
            MemMode::PcDisp
        );
        assert_eq!(
            mit.get(7).cloned().and_then(as_memory).unwrap().mode(),
            MemMode::PcIndexed
        );
        assert_eq!(
            mit.get(8).cloned().and_then(as_memory).unwrap().mode(),
            MemMode::PcIndexed
        );
        assert_ne!(format!("{operands:?}"), "");
    }

    #[test]
    fn helpers_cover_edge_cases() {
        assert_eq!(split_operands("%a0@(1,2)").unwrap().len(), 1);
        assert_eq!(strip_abs_size("foo:W"), ("foo", AbsSize::Word));
        assert_eq!(strip_abs_size("foo:L"), ("foo", AbsSize::Long));
        assert_eq!(strip_abs_size("foo.w"), ("foo", AbsSize::Word));
        assert_eq!(strip_abs_size("foo.L"), ("foo", AbsSize::Long));
        assert_eq!(strip_abs_size("foo"), ("foo", AbsSize::Auto));
        let reg_ops = parse("%d0").unwrap();
        assert!(as_memory(reg_ops.into_iter().next().unwrap()).is_none());
        let imm_ops = parse("#1").unwrap();
        assert!(as_register(imm_ops.first().unwrap()).is_none());
        // Parenthesized expression (not a register) parses as Target expression.
        assert!(matches!(
            parse("(1+2)").unwrap().first(),
            Some(Operand::Target(_))
        ));
        assert!(matches!(
            parse("(1+(2))").unwrap().first(),
            Some(Operand::Target(_))
        ));
        assert!(matches!(
            parse("-(1+2)").unwrap().first(),
            Some(Operand::Target(_))
        ));
        assert!(matches!(
            parse("(1+2)+3").unwrap().first(),
            Some(Operand::Target(_))
        ));
        assert_eq!(super::find_matching_open_paren("1)", 1), None);
        assert_eq!(
            super::try_parse_motorola_memory("1)").unwrap_err().kind(),
            ErrorKind::InvalidMemory
        );
    }

    #[test]
    fn parse_errors() {
        assert_eq!(err("%d8"), ErrorKind::UnknownRegister);
        assert_eq!(err("%"), ErrorKind::InvalidOperand);
        assert_eq!(err("%d0 %d1"), ErrorKind::UnknownRegister);
        assert_eq!(err("\"unterminated"), ErrorKind::Lex);
        assert_eq!(err("#"), ErrorKind::Expr);
        assert_eq!(err(",%d0"), ErrorKind::InvalidOperand);
        assert_eq!(err("%d0@(4)"), ErrorKind::InvalidMemory);
        assert_eq!(err("%a0@x"), ErrorKind::InvalidMemory);
        assert_eq!(err("%pc@"), ErrorKind::InvalidMemory);
        assert_eq!(err("%pc@+"), ErrorKind::InvalidMemory);
        assert_eq!(err("%pc@-"), ErrorKind::InvalidMemory);
        assert_eq!(err("%a0@()"), ErrorKind::InvalidMemory);
        assert_eq!(err("%a0@(4"), ErrorKind::InvalidMemory);
        assert_eq!(err("%a0@(4))"), ErrorKind::InvalidMemory);
        assert_eq!(err("%a0@(1,2,3)"), ErrorKind::InvalidMemory);
        assert_eq!(err("-(%d0)"), ErrorKind::InvalidMemory);
        assert_eq!(err("(%d0)+"), ErrorKind::InvalidMemory);
        assert_eq!(err("(1)+"), ErrorKind::Expr);
        assert_eq!(err("(%a0,%d0.x)"), ErrorKind::InvalidMemory);
        assert_eq!(err("(%a0,%d0.l*3)"), ErrorKind::InvalidMemory);
        assert_eq!(err("(%a0,%sr.l)"), ErrorKind::InvalidMemory);
        assert_eq!(err("(%a0,%d0,%d1)"), ErrorKind::InvalidMemory);
        assert_eq!(err("foo bar"), ErrorKind::InvalidOperand);
        assert_eq!(err(":w"), ErrorKind::Expr);
    }
}

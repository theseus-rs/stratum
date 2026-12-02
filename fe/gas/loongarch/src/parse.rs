//! Operand splitting, register parsing, and constant expression evaluation for LoongArch GAS syntax.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{Error, ErrorKind, Result};

/// Register class tag recognized by the LoongArch GAS parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RegClass {
    Gpr,
    Fpr,
    Fcc,
    Fcsr,
    Vr,
}

impl RegClass {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Gpr => "gpr",
            Self::Fpr => "fpr",
            Self::Fcc => "fcc",
            Self::Fcsr => "fcsr",
            Self::Vr => "vr",
        }
    }

    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Self::Gpr => "$r",
            Self::Fpr => "$f",
            Self::Fcc => "$fcc",
            Self::Fcsr => "$fcsr",
            Self::Vr => "$vr",
        }
    }
}

pub(crate) fn canonical_register_name(class: RegClass, index: u16) -> String {
    alloc::format!("{}{index}", class.prefix())
}

/// Splits a comma-separated operand string, respecting parentheses and character literals.
pub(crate) fn split_operands(input: &str) -> Result<Vec<&str>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    let mut start = 0_usize;
    let mut paren_depth = 0_u32;
    let mut in_quote = false;
    let mut escaped = false;

    for (idx, ch) in trimmed.char_indices() {
        if in_quote {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '\'' {
                in_quote = false;
            }
            continue;
        }
        match ch {
            '\'' => in_quote = true,
            '(' => paren_depth = paren_depth.saturating_add(1),
            ')' => {
                if paren_depth == 0 {
                    return Err(Error::new(
                        ErrorKind::InvalidSyntax,
                        "unmatched closing parenthesis",
                    ));
                }
                paren_depth -= 1;
            }
            ',' if paren_depth == 0 => {
                let part = trimmed.split_at(idx).0.split_at(start).1.trim();
                if part.is_empty() {
                    return Err(Error::new(
                        ErrorKind::InvalidSyntax,
                        "empty operand before comma",
                    ));
                }
                out.push(part);
                start = idx + 1;
            }
            _ => {}
        }
    }

    if in_quote || paren_depth != 0 {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            "unterminated literal or parenthesis in operands",
        ));
    }

    let tail = trimmed.split_at(start).1.trim();
    if tail.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            "trailing comma in operand list",
        ));
    }
    out.push(tail);
    Ok(out)
}

/// Parses a LoongArch register token (`$r0`..`$r31`, `$zero`..`$s9`, `$f0`..`$f31`,
/// `$fa0`..`$fs7`, `$fcc0`..`$fcc7`, `$fcsr0`..`$fcsr3`, `$vr0`..`$vr31`).
pub(crate) fn parse_register(token: &str) -> Option<(RegClass, u16)> {
    let tok = token.trim();
    if !tok.starts_with('$') {
        return None;
    }
    if let Some(idx) = parse_prefixed_index(tok, "$r", 31) {
        return Some((RegClass::Gpr, idx));
    }
    if let Some(idx) = parse_gpr_alias(tok) {
        return Some((RegClass::Gpr, idx));
    }
    if let Some(idx) = parse_prefixed_index(tok, "$f", 31) {
        return Some((RegClass::Fpr, idx));
    }
    if let Some(idx) = parse_fpr_alias(tok) {
        return Some((RegClass::Fpr, idx));
    }
    if let Some(idx) = parse_prefixed_index(tok, "$fcc", 7) {
        return Some((RegClass::Fcc, idx));
    }
    if let Some(idx) = parse_prefixed_index(tok, "$fcsr", 3) {
        return Some((RegClass::Fcsr, idx));
    }
    if let Some(idx) = parse_prefixed_index(tok, "$vr", 31) {
        return Some((RegClass::Vr, idx));
    }
    None
}

fn parse_prefixed_index(name: &str, prefix: &str, max: u16) -> Option<u16> {
    let rest = name.strip_prefix(prefix)?;
    if rest.is_empty() || (rest.len() > 1 && rest.starts_with('0')) {
        return None;
    }
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx: u16 = rest.parse().ok()?;
    if idx <= max { Some(idx) } else { None }
}

fn parse_gpr_alias(name: &str) -> Option<u16> {
    match name {
        "$zero" => Some(0),
        "$ra" => Some(1),
        "$tp" => Some(2),
        "$sp" => Some(3),
        "$a0" | "$v0" => Some(4),
        "$a1" | "$v1" => Some(5),
        "$a2" => Some(6),
        "$a3" => Some(7),
        "$a4" => Some(8),
        "$a5" => Some(9),
        "$a6" => Some(10),
        "$a7" => Some(11),
        "$t0" => Some(12),
        "$t1" => Some(13),
        "$t2" => Some(14),
        "$t3" => Some(15),
        "$t4" => Some(16),
        "$t5" => Some(17),
        "$t6" => Some(18),
        "$t7" => Some(19),
        "$t8" => Some(20),
        "$x" => Some(21),
        "$fp" | "$s9" => Some(22),
        "$s0" => Some(23),
        "$s1" => Some(24),
        "$s2" => Some(25),
        "$s3" => Some(26),
        "$s4" => Some(27),
        "$s5" => Some(28),
        "$s6" => Some(29),
        "$s7" => Some(30),
        "$s8" => Some(31),
        _ => None,
    }
}

fn parse_fpr_alias(name: &str) -> Option<u16> {
    match name {
        "$fa0" | "$fv0" => Some(0),
        "$fa1" | "$fv1" => Some(1),
        "$fa2" => Some(2),
        "$fa3" => Some(3),
        "$fa4" => Some(4),
        "$fa5" => Some(5),
        "$fa6" => Some(6),
        "$fa7" => Some(7),
        "$ft0" => Some(8),
        "$ft1" => Some(9),
        "$ft2" => Some(10),
        "$ft3" => Some(11),
        "$ft4" => Some(12),
        "$ft5" => Some(13),
        "$ft6" => Some(14),
        "$ft7" => Some(15),
        "$ft8" => Some(16),
        "$ft9" => Some(17),
        "$ft10" => Some(18),
        "$ft11" => Some(19),
        "$ft12" => Some(20),
        "$ft13" => Some(21),
        "$ft14" => Some(22),
        "$ft15" => Some(23),
        "$fs0" => Some(24),
        "$fs1" => Some(25),
        "$fs2" => Some(26),
        "$fs3" => Some(27),
        "$fs4" => Some(28),
        "$fs5" => Some(29),
        "$fs6" => Some(30),
        "$fs7" => Some(31),
        _ => None,
    }
}

/// Evaluates a constant GAS immediate expression.
pub(crate) fn parse_imm_expr(token: &str) -> Result<i128> {
    let mut parser = ExprParser::new(token);
    let value = parser.parse_bitor()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(Error::new(
            ErrorKind::InvalidImmediate,
            alloc::format!("unexpected trailing token in immediate: {}", parser.rest()),
        ));
    }
    Ok(value)
}

struct ExprParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> ExprParser<'a> {
    const fn new(input: &'a str) -> Self {
        Self { src: input, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn peek_next(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos + 1).copied()
    }

    fn rest(&self) -> String {
        self.src.get(self.pos..).unwrap_or("").to_string()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b.is_ascii_whitespace() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_bitor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_bitxor()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b'|') && self.peek_next() != Some(b'|') {
                self.pos += 1;
                let rhs = self.parse_bitxor()?;
                lhs |= rhs;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_bitand()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b'^') {
                self.pos += 1;
                let rhs = self.parse_bitand()?;
                lhs ^= rhs;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<i128> {
        let mut lhs = self.parse_shift()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b'&') && self.peek_next() != Some(b'&') {
                self.pos += 1;
                let rhs = self.parse_shift()?;
                lhs &= rhs;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<i128> {
        let mut lhs = self.parse_add()?;
        loop {
            self.skip_ws();
            if self.peek() == Some(b'<') && self.peek_next() == Some(b'<') {
                self.pos += 2;
                let rhs = self.parse_add()?;
                let shift = u32::try_from(rhs)
                    .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "invalid shift count"))?;
                lhs = lhs
                    .checked_shl(shift)
                    .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "left shift overflow"))?;
            } else if self.peek() == Some(b'>') && self.peek_next() == Some(b'>') {
                self.pos += 2;
                let rhs = self.parse_add()?;
                let shift = u32::try_from(rhs)
                    .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "invalid shift count"))?;
                lhs = lhs.checked_shr(shift).ok_or_else(|| {
                    Error::new(ErrorKind::ValueOutOfRange, "right shift overflow")
                })?;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i128> {
        let mut lhs = self.parse_mul()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'+') => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    lhs = lhs.checked_add(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::ValueOutOfRange, "integer addition overflow")
                    })?;
                }
                Some(b'-') => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    lhs = lhs.checked_sub(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::ValueOutOfRange, "integer subtraction overflow")
                    })?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<i128> {
        let mut lhs = self.parse_unary()?;
        loop {
            self.skip_ws();
            match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = lhs.checked_mul(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::ValueOutOfRange, "integer multiply overflow")
                    })?;
                }
                Some(b'/') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0 {
                        return Err(Error::new(ErrorKind::InvalidImmediate, "division by zero"));
                    }
                    lhs = lhs.checked_div(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::ValueOutOfRange, "integer division overflow")
                    })?;
                }
                Some(b'%') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    if rhs == 0 {
                        return Err(Error::new(ErrorKind::InvalidImmediate, "remainder by zero"));
                    }
                    lhs = lhs.checked_rem(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::ValueOutOfRange, "integer remainder overflow")
                    })?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i128> {
        self.skip_ws();
        match self.peek() {
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(b'-') => {
                self.pos += 1;
                let val = self.parse_unary()?;
                val.checked_neg().ok_or_else(|| {
                    Error::new(ErrorKind::ValueOutOfRange, "integer negation overflow")
                })
            }
            Some(b'~') => {
                self.pos += 1;
                Ok(!self.parse_unary()?)
            }
            Some(b'!') => {
                self.pos += 1;
                Ok(i128::from(self.parse_unary()? == 0))
            }
            _ => self.parse_atom(),
        }
    }

    fn parse_atom(&mut self) -> Result<i128> {
        self.skip_ws();
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                let val = self.parse_bitor()?;
                self.skip_ws();
                if self.peek() != Some(b')') {
                    return Err(Error::new(
                        ErrorKind::InvalidImmediate,
                        "expected closing parenthesis",
                    ));
                }
                self.pos += 1;
                Ok(val)
            }
            Some(b'\'') => self.parse_char_literal(),
            Some(b'%') => self.parse_reloc_modifier(),
            Some(b) if b.is_ascii_digit() => self.parse_number(),
            Some(b) if b.is_ascii_alphabetic() || b == b'_' || b == b'.' || b == b'$' => {
                Err(Error::new(
                    ErrorKind::Unsupported,
                    "symbolic expressions require relocation",
                ))
            }
            _ => Err(Error::new(
                ErrorKind::InvalidImmediate,
                "expected immediate integer expression",
            )),
        }
    }

    fn parse_char_literal(&mut self) -> Result<i128> {
        self.pos += 1; // skip opening '\''
        let ch = match self.peek() {
            Some(b'\\') => {
                self.pos += 1;
                let Some(esc) = self.peek() else {
                    return Err(Error::new(
                        ErrorKind::InvalidImmediate,
                        "unterminated character literal",
                    ));
                };
                self.pos += 1;
                match esc {
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'\\' => b'\\',
                    b'\'' => b'\'',
                    b'0' => b'\0',
                    _ => {
                        return Err(Error::new(
                            ErrorKind::InvalidImmediate,
                            "unsupported escape in character literal",
                        ));
                    }
                }
            }
            Some(b) if b != b'\'' => {
                self.pos += 1;
                b
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidImmediate,
                    "empty or malformed character literal",
                ));
            }
        };
        if self.peek() != Some(b'\'') {
            return Err(Error::new(
                ErrorKind::InvalidImmediate,
                "unterminated character literal",
            ));
        }
        self.pos += 1;
        Ok(i128::from(ch))
    }

    fn parse_reloc_modifier(&mut self) -> Result<i128> {
        self.pos += 1; // skip '%'
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let name = self.src.split_at(self.pos).0.split_at(start).1;
        if !matches!(
            name,
            "pc_hi20"
                | "pc_lo12"
                | "got_pc_hi20"
                | "got_pc_lo12"
                | "abs_hi20"
                | "abs_lo12"
                | "abs64_lo20"
                | "abs64_hi12"
                | "b16"
                | "b21"
                | "b26"
        ) {
            return Err(Error::new(
                ErrorKind::Unsupported,
                alloc::format!("unsupported LoongArch relocation modifier %{name}"),
            ));
        }
        self.skip_ws();
        if self.peek() != Some(b'(') {
            return Err(Error::new(
                ErrorKind::InvalidSyntax,
                "expected '(' after relocation modifier",
            ));
        }
        self.pos += 1;
        let inner = self.parse_bitor()?;
        self.skip_ws();
        if self.peek() != Some(b')') {
            return Err(Error::new(
                ErrorKind::InvalidSyntax,
                "expected ')' closing relocation modifier",
            ));
        }
        self.pos += 1;
        if inner == 0 {
            Ok(0)
        } else {
            Err(Error::new(
                ErrorKind::Unsupported,
                "non-zero relocation modifier expression requires relocation emission",
            ))
        }
    }

    fn parse_number(&mut self) -> Result<i128> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        let raw = self.src.split_at(self.pos).0.split_at(start).1;

        let (radix, digits) =
            if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                (16, hex)
            } else if let Some(bin) = raw.strip_prefix("0b").or_else(|| raw.strip_prefix("0B")) {
                (2, bin)
            } else if raw.len() > 1 && raw.starts_with('0') {
                (8, raw)
            } else {
                (10, raw)
            };

        if digits.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidImmediate,
                alloc::format!("empty integer literal: {raw}"),
            ));
        }

        i128::from_str_radix(digits, radix).map_err(|_| {
            Error::new(
                ErrorKind::InvalidImmediate,
                alloc::format!("invalid integer literal: {raw}"),
            )
        })
    }
}

//! Clean-room expression parser and evaluator for PDP-11 GAS syntax.

use alloc::format;

use crate::{Error, ErrorKind, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Num(i64),
    Dot,
    Plus,
    Minus,
    Tilde,
    Bang,
    Star,
    Slash,
    Percent,
    Shl,
    Shr,
    Amp,
    Caret,
    Pipe,
    LParen,
    RParen,
}

fn read_char_literal(bytes: &[u8], pos: &mut usize) -> Result<i64> {
    let Some(&ch) = bytes.get(*pos + 1) else {
        return Err(Error::new(
            ErrorKind::Syntax,
            "unterminated character literal",
        ));
    };
    *pos += 2;
    let val = if ch == b'\\' {
        let Some(&esc) = bytes.get(*pos) else {
            return Err(Error::new(ErrorKind::Syntax, "unterminated escape literal"));
        };
        *pos += 1;
        match esc {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'0' => 0,
            other => other,
        }
    } else {
        ch
    };
    if bytes.get(*pos) == Some(&b'\'') {
        *pos += 1;
    }
    Ok(i64::from(val))
}

fn tokenize(input: &str) -> Result<alloc::vec::Vec<Token>> {
    let bytes = input.as_bytes();
    let mut out = alloc::vec::Vec::new();
    let mut i = 0usize;

    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let simple = match b {
            b'+' => Some(Token::Plus),
            b'-' => Some(Token::Minus),
            b'~' => Some(Token::Tilde),
            b'!' => Some(Token::Bang),
            b'*' => Some(Token::Star),
            b'/' => Some(Token::Slash),
            b'%' => Some(Token::Percent),
            b'&' => Some(Token::Amp),
            b'^' => Some(Token::Caret),
            b'|' => Some(Token::Pipe),
            b'(' => Some(Token::LParen),
            b')' => Some(Token::RParen),
            _ => None,
        };
        if let Some(tok) = simple {
            out.push(tok);
            i += 1;
            continue;
        }
        match b {
            b'.' => {
                if bytes
                    .get(i + 1)
                    .is_some_and(|n| n.is_ascii_alphanumeric() || *n == b'_' || *n == b'$')
                {
                    return Err(Error::new(
                        ErrorKind::Unsupported,
                        "symbolic identifier in PDP-11 expression",
                    ));
                }
                out.push(Token::Dot);
                i += 1;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                out.push(Token::Shl);
                i += 2;
            }
            b'>' if bytes.get(i + 1) == Some(&b'>') => {
                out.push(Token::Shr);
                i += 2;
            }
            b'\'' => out.push(Token::Num(read_char_literal(bytes, &mut i)?)),
            b'0'..=b'9' => {
                let mut lit = alloc::string::String::new();
                while let Some(&c) = bytes.get(i) {
                    if c.is_ascii_alphanumeric() || c == b'_' {
                        lit.push(char::from(c));
                        i += 1;
                    } else {
                        break;
                    }
                }
                out.push(Token::Num(parse_int_literal(&lit)?));
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::Syntax,
                    format!("unexpected character in expression: `{}`", char::from(b)),
                ));
            }
        }
    }

    Ok(out)
}

fn parse_int_literal(lit: &str) -> Result<i64> {
    let cleaned: alloc::string::String = lit.chars().filter(|&c| c != '_').collect();
    let (radix, digits) = if let Some(rest) = cleaned
        .strip_prefix("0x")
        .or_else(|| cleaned.strip_prefix("0X"))
    {
        (16, rest)
    } else if let Some(rest) = cleaned
        .strip_prefix("0b")
        .or_else(|| cleaned.strip_prefix("0B"))
    {
        (2, rest)
    } else if let Some(rest) = cleaned.strip_prefix('0') {
        if rest.is_empty() {
            return Ok(0);
        }
        (8, rest)
    } else {
        (10, cleaned.as_str())
    };
    if digits.is_empty() {
        return Err(Error::new(
            ErrorKind::Syntax,
            format!("empty integer literal `{lit}`"),
        ));
    }
    let val = u64::from_str_radix(digits, radix).map_err(|_| {
        Error::new(
            ErrorKind::Syntax,
            format!("invalid integer literal `{lit}`"),
        )
    })?;
    Ok(i64::from_le_bytes(val.to_le_bytes()))
}

struct Parser<'a> {
    tokens: &'a [Token],
    pos: usize,
    pc: u16,
}

impl<'a> Parser<'a> {
    const fn new(tokens: &'a [Token], pc: u16) -> Self {
        Self { tokens, pos: 0, pc }
    }

    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<Token> {
        let tok = self.peek()?;
        self.pos += 1;
        Some(tok)
    }

    fn parse_or(&mut self) -> Result<i64> {
        let mut lhs = self.parse_xor()?;
        while self.peek() == Some(Token::Pipe) {
            self.bump();
            let rhs = self.parse_xor()?;
            lhs |= rhs;
        }
        Ok(lhs)
    }

    fn parse_xor(&mut self) -> Result<i64> {
        let mut lhs = self.parse_and()?;
        while self.peek() == Some(Token::Caret) {
            self.bump();
            let rhs = self.parse_and()?;
            lhs ^= rhs;
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<i64> {
        let mut lhs = self.parse_shift()?;
        while self.peek() == Some(Token::Amp) {
            self.bump();
            let rhs = self.parse_shift()?;
            lhs &= rhs;
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<i64> {
        let mut lhs = self.parse_add()?;
        loop {
            match self.peek() {
                Some(Token::Shl) => {
                    self.bump();
                    let rhs = self.parse_add()?;
                    let shift = u32::try_from(rhs).map_err(|_| {
                        Error::new(ErrorKind::OutOfRange, "negative or huge shift count")
                    })?;
                    lhs = lhs.wrapping_shl(shift);
                }
                Some(Token::Shr) => {
                    self.bump();
                    let rhs = self.parse_add()?;
                    let shift = u32::try_from(rhs).map_err(|_| {
                        Error::new(ErrorKind::OutOfRange, "negative or huge shift count")
                    })?;
                    lhs = lhs.wrapping_shr(shift);
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i64> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.peek() {
                Some(Token::Plus) => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = lhs.wrapping_add(rhs);
                }
                Some(Token::Minus) => {
                    self.bump();
                    let rhs = self.parse_mul()?;
                    lhs = lhs.wrapping_sub(rhs);
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<i64> {
        let mut lhs = self.parse_unary()?;
        loop {
            match self.peek() {
                Some(Token::Star) => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    lhs = lhs.wrapping_mul(rhs);
                }
                Some(Token::Slash) => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    if rhs == 0 {
                        return Err(Error::new(
                            ErrorKind::OutOfRange,
                            "division by zero in expression",
                        ));
                    }
                    lhs = lhs.wrapping_div(rhs);
                }
                Some(Token::Percent) => {
                    self.bump();
                    let rhs = self.parse_unary()?;
                    if rhs == 0 {
                        return Err(Error::new(
                            ErrorKind::OutOfRange,
                            "modulo by zero in expression",
                        ));
                    }
                    lhs = lhs.wrapping_rem(rhs);
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i64> {
        match self.peek() {
            Some(Token::Plus) => {
                self.bump();
                self.parse_unary()
            }
            Some(Token::Minus) => {
                self.bump();
                Ok(self.parse_unary()?.wrapping_neg())
            }
            Some(Token::Tilde) => {
                self.bump();
                Ok(!self.parse_unary()?)
            }
            Some(Token::Bang) => {
                self.bump();
                let v = self.parse_unary()?;
                Ok(i64::from(v == 0))
            }
            _ => self.parse_primary(),
        }
    }

    fn parse_primary(&mut self) -> Result<i64> {
        match self.bump() {
            Some(Token::Num(v)) => Ok(v),
            Some(Token::Dot) => Ok(i64::from(self.pc)),
            Some(Token::LParen) => {
                let inner = self.parse_or()?;
                if self.bump() != Some(Token::RParen) {
                    return Err(Error::new(ErrorKind::Syntax, "expected closing `)`"));
                }
                Ok(inner)
            }
            _ => Err(Error::new(ErrorKind::Syntax, "expected expression value")),
        }
    }
}

pub(crate) fn eval_expr(input: &str, pc: u16) -> Result<i64> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(Error::new(ErrorKind::Syntax, "empty expression"));
    }
    let tokens = tokenize(trimmed)?;
    let mut parser = Parser::new(&tokens, pc);
    let value = parser.parse_or()?;
    if parser.pos != tokens.len() {
        return Err(Error::new(
            ErrorKind::Syntax,
            "trailing tokens in expression",
        ));
    }
    Ok(value)
}

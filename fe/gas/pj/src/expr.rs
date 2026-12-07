//! Integer expression parser and operand splitter for picoJava GAS syntax.

use crate::error::{Error, ErrorKind, Result};
use alloc::vec::Vec;

/// Splits an operand string into individual expression slices.
///
/// If top-level commas are present (outside parentheses and character literals), splits on commas
/// and requires each field to be a complete expression. Otherwise parses whitespace-separated
/// greedy expressions matching GNU `as` behavior.
pub(crate) fn parse_operands(input: &str) -> Result<Vec<i128>> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }

    if has_top_level_comma(trimmed)? {
        let mut out = Vec::new();
        for part in split_top_level_commas(trimmed) {
            let part = part.trim();
            if part.is_empty() {
                return Err(Error::new(
                    ErrorKind::Syntax,
                    "empty operand between commas",
                ));
            }
            out.push(eval_expr(part)?);
        }
        return Ok(out);
    }

    let mut out = Vec::new();
    let mut rest = trimmed;
    while !rest.is_empty() {
        let (val, next) = parse_expr_prefix(rest)?;
        out.push(val);
        rest = next.trim_start();
    }
    Ok(out)
}

pub(crate) fn eval_expr(input: &str) -> Result<i128> {
    let (val, rest) = parse_expr_prefix(input)?;
    if !rest.trim().is_empty() {
        return Err(Error::new(
            ErrorKind::Syntax,
            "unexpected trailing tokens in expression",
        ));
    }
    Ok(val)
}

fn parse_expr_prefix(input: &str) -> Result<(i128, &str)> {
    let mut parser = Parser::new(input);
    let value = parser.parse_bitor()?;
    Ok((value, parser.remaining()))
}

fn has_top_level_comma(input: &str) -> Result<bool> {
    let mut depth = 0_usize;
    let mut chars = input.char_indices();
    while let Some((_, ch)) = chars.next() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| Error::new(ErrorKind::Syntax, "unmatched ')'"))?;
            }
            '\'' => {
                if let Some((_, next)) = chars.next()
                    && next == '\\'
                {
                    let _ = chars.next();
                }
                if let Some((_, close)) = chars.next()
                    && close != '\''
                {
                    return Err(Error::new(
                        ErrorKind::Syntax,
                        "unterminated character literal",
                    ));
                }
            }
            ',' if depth == 0 => return Ok(true),
            _ => {}
        }
    }
    Ok(false)
}

fn split_top_level_commas(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0_usize;
    let mut depth = 0_usize;
    let mut chars = input.char_indices();
    while let Some((idx, ch)) = chars.next() {
        match ch {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            '\'' => {
                if let Some((_, next)) = chars.next()
                    && next == '\\'
                {
                    let _ = chars.next();
                }
                let _ = chars.next();
            }
            ',' if depth == 0 => {
                parts.push(input.get(start..idx).unwrap_or(""));
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(input.get(start..).unwrap_or(""));
    parts
}

struct Parser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    const fn new(src: &'a str) -> Self {
        Self { src, pos: 0 }
    }

    fn remaining(&self) -> &'a str {
        self.src.get(self.pos..).unwrap_or("")
    }

    fn skip_ws(&mut self) {
        while let Some(ch) = self.peek_char() {
            if ch == ' ' || ch == '\t' {
                self.pos += ch.len_utf8();
            } else {
                break;
            }
        }
    }

    fn peek_char(&self) -> Option<char> {
        self.remaining().chars().next()
    }

    fn starts_with(&self, pat: &str) -> bool {
        self.remaining().starts_with(pat)
    }

    fn parse_bitor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_bitxor()?;
        loop {
            self.skip_ws();
            if self.starts_with("|") && !self.starts_with("||") {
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
            if self.starts_with("^") {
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
        let mut lhs = self.parse_cmp()?;
        loop {
            self.skip_ws();
            if self.starts_with("&") && !self.starts_with("&&") {
                self.pos += 1;
                let rhs = self.parse_cmp()?;
                lhs &= rhs;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<i128> {
        let mut lhs = self.parse_shift()?;
        loop {
            self.skip_ws();
            if self.starts_with("==") {
                self.pos += 2;
                let rhs = self.parse_shift()?;
                lhs = i128::from(lhs == rhs);
            } else if self.starts_with("!=") {
                self.pos += 2;
                let rhs = self.parse_shift()?;
                lhs = i128::from(lhs != rhs);
            } else if self.starts_with("<=") {
                self.pos += 2;
                let rhs = self.parse_shift()?;
                lhs = i128::from(lhs <= rhs);
            } else if self.starts_with(">=") {
                self.pos += 2;
                let rhs = self.parse_shift()?;
                lhs = i128::from(lhs >= rhs);
            } else if self.starts_with("<") {
                self.pos += 1;
                let rhs = self.parse_shift()?;
                lhs = i128::from(lhs < rhs);
            } else if self.starts_with(">") {
                self.pos += 1;
                let rhs = self.parse_shift()?;
                lhs = i128::from(lhs > rhs);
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
            if self.starts_with("<<") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                let shift = u32::try_from(rhs)
                    .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "invalid shift count"))?;
                lhs = lhs.wrapping_shl(shift);
            } else if self.starts_with(">>") {
                self.pos += 2;
                let rhs = self.parse_add()?;
                let shift = u32::try_from(rhs)
                    .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "invalid shift count"))?;
                lhs = lhs.wrapping_shr(shift);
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
            if self.starts_with("+") {
                self.pos += 1;
                let rhs = self.parse_mul()?;
                lhs = lhs
                    .checked_add(rhs)
                    .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "integer overflow"))?;
            } else if self.starts_with("-") {
                self.pos += 1;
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
            self.skip_ws();
            if self.starts_with("*") {
                self.pos += 1;
                let rhs = self.parse_unary()?;
                lhs = lhs
                    .checked_mul(rhs)
                    .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "integer overflow"))?;
            } else if self.starts_with("/") {
                self.pos += 1;
                let rhs = self.parse_unary()?;
                lhs = lhs
                    .checked_div(rhs)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidOperand, "division by zero"))?;
            } else if self.starts_with("%") {
                self.pos += 1;
                let rhs = self.parse_unary()?;
                lhs = lhs
                    .checked_rem(rhs)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidOperand, "remainder by zero"))?;
            } else {
                break;
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i128> {
        self.skip_ws();
        if self.starts_with("+") {
            self.pos += 1;
            self.parse_unary()
        } else if self.starts_with("-") {
            self.pos += 1;
            self.parse_unary()?
                .checked_neg()
                .ok_or_else(|| Error::new(ErrorKind::ValueOutOfRange, "integer overflow"))
        } else if self.starts_with("~") {
            self.pos += 1;
            Ok(!self.parse_unary()?)
        } else if self.starts_with("!") && !self.starts_with("!=") {
            self.pos += 1;
            Ok(i128::from(self.parse_unary()? == 0))
        } else {
            self.parse_primary()
        }
    }

    fn parse_primary(&mut self) -> Result<i128> {
        self.skip_ws();
        if self.starts_with("(") {
            self.pos += 1;
            let val = self.parse_bitor()?;
            self.skip_ws();
            if !self.starts_with(")") {
                return Err(Error::new(ErrorKind::Syntax, "expected ')'"));
            }
            self.pos += 1;
            return Ok(val);
        }
        if self.starts_with("'") {
            return self.parse_char_literal();
        }
        self.parse_integer_literal()
    }

    fn parse_char_literal(&mut self) -> Result<i128> {
        self.pos += 1;
        let rem = self.remaining();
        let mut chars = rem.char_indices();
        let Some((_, ch)) = chars.next() else {
            return Err(Error::new(
                ErrorKind::Syntax,
                "unterminated character literal",
            ));
        };
        let (code, consumed_after) = if ch == '\\' {
            let Some((_, esc)) = chars.next() else {
                return Err(Error::new(ErrorKind::Syntax, "unterminated escape in char"));
            };
            match esc {
                'n' => (i128::from(b'\n'), 2),
                'r' => (i128::from(b'\r'), 2),
                't' => (i128::from(b'\t'), 2),
                '\\' => (i128::from(b'\\'), 2),
                '\'' => (i128::from(b'\''), 2),
                '0' => (0, 2),
                'x' => {
                    let hex_slice = rem
                        .get(2..4)
                        .ok_or_else(|| Error::new(ErrorKind::Syntax, "short \\x escape"))?;
                    let byte = u8::from_str_radix(hex_slice, 16)
                        .map_err(|_| Error::new(ErrorKind::Syntax, "invalid \\x hex escape"))?;
                    (i128::from(byte), 4)
                }
                _ => (i128::from(u32::from(esc)), 1 + esc.len_utf8()),
            }
        } else {
            (i128::from(u32::from(ch)), ch.len_utf8())
        };
        self.pos += consumed_after;
        if !self.starts_with("'") {
            return Err(Error::new(
                ErrorKind::Syntax,
                "expected closing '\'' on character literal",
            ));
        }
        self.pos += 1;
        Ok(code)
    }

    fn parse_integer_literal(&mut self) -> Result<i128> {
        let rem = self.remaining();
        if rem.is_empty() {
            return Err(Error::new(ErrorKind::Syntax, "expected integer expression"));
        }
        if rem.starts_with("0x") || rem.starts_with("0X") {
            let digits = take_digits(rem.get(2..).unwrap_or(""), |c| c.is_ascii_hexdigit());
            if digits.is_empty() {
                return Err(Error::new(ErrorKind::Syntax, "empty hexadecimal literal"));
            }
            self.pos += 2 + digits.len();
            return i128::from_str_radix(digits, 16).map_err(|_| {
                Error::new(ErrorKind::ValueOutOfRange, "hexadecimal literal overflow")
            });
        }
        if rem.starts_with("0b") || rem.starts_with("0B") {
            let digits = take_digits(rem.get(2..).unwrap_or(""), |c| c == '0' || c == '1');
            if digits.is_empty() {
                return Err(Error::new(ErrorKind::Syntax, "empty binary literal"));
            }
            self.pos += 2 + digits.len();
            return i128::from_str_radix(digits, 2)
                .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "binary literal overflow"));
        }
        if rem.starts_with('0') && rem.as_bytes().get(1).is_some_and(u8::is_ascii_digit) {
            let digits = take_digits(rem, |c| matches!(c, '0'..='7'));
            if digits.len() != take_digits(rem, |c| c.is_ascii_digit()).len() {
                return Err(Error::new(
                    ErrorKind::Syntax,
                    "invalid digit in octal literal",
                ));
            }
            self.pos += digits.len();
            return i128::from_str_radix(digits, 8)
                .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "octal literal overflow"));
        }
        let digits = take_digits(rem, |c| c.is_ascii_digit());
        if digits.is_empty() {
            return Err(Error::new(ErrorKind::Syntax, "expected expression"));
        }
        self.pos += digits.len();
        digits
            .parse::<i128>()
            .map_err(|_| Error::new(ErrorKind::ValueOutOfRange, "decimal literal overflow"))
    }
}

fn take_digits(input: &str, pred: fn(char) -> bool) -> &str {
    let mut end = 0_usize;
    for (idx, ch) in input.char_indices() {
        if pred(ch) {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    input.get(..end).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn parses_comma_and_whitespace_operands_and_delimiters() {
        assert_eq!(parse_operands("").unwrap(), vec![]);
        assert_eq!(parse_operands("(1 + 2), (3 + 4)").unwrap(), vec![3, 7]);
        assert_eq!(parse_operands("'a', '\\n'").unwrap(), vec![97, 10]);
        assert_eq!(parse_operands("1\t+\t2").unwrap(), vec![3]);
        assert_eq!(parse_operands("1, '\\x41'").unwrap(), vec![1, 0x41]);

        assert_eq!(
            parse_operands("1, , 2").unwrap_err().kind(),
            ErrorKind::Syntax
        );
        assert_eq!(
            parse_operands("1 2, 3").unwrap_err().kind(),
            ErrorKind::Syntax
        );
        assert_eq!(parse_operands("1)").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(
            parse_operands("(1, 2)").unwrap_err().kind(),
            ErrorKind::Syntax
        );
        assert_eq!(
            parse_operands("1, (2, 3)").unwrap_err().kind(),
            ErrorKind::Syntax
        );
        assert_eq!(
            parse_operands("1, '").unwrap_err().kind(),
            ErrorKind::Syntax
        );
    }

    #[test]
    fn evaluates_all_operators_and_errors() {
        assert_eq!(parse_operands("1 | 2").unwrap(), vec![3]);
        assert_eq!(
            parse_operands("1 || 2").unwrap_err().kind(),
            ErrorKind::Syntax
        );
        assert_eq!(parse_operands("5 ^ 3").unwrap(), vec![6]);
        assert_eq!(parse_operands("6 & 3").unwrap(), vec![2]);
        assert_eq!(
            parse_operands("1 && 2").unwrap_err().kind(),
            ErrorKind::Syntax
        );

        assert_eq!(parse_operands("2 == 2").unwrap(), vec![1]);
        assert_eq!(parse_operands("2 == 3").unwrap(), vec![0]);
        assert_eq!(parse_operands("2 != 3").unwrap(), vec![1]);
        assert_eq!(parse_operands("2 != 2").unwrap(), vec![0]);
        assert_eq!(parse_operands("2 <= 2").unwrap(), vec![1]);
        assert_eq!(parse_operands("3 <= 2").unwrap(), vec![0]);
        assert_eq!(parse_operands("3 >= 2").unwrap(), vec![1]);
        assert_eq!(parse_operands("2 >= 3").unwrap(), vec![0]);
        assert_eq!(parse_operands("1 < 2").unwrap(), vec![1]);
        assert_eq!(parse_operands("2 < 1").unwrap(), vec![0]);
        assert_eq!(parse_operands("2 > 1").unwrap(), vec![1]);
        assert_eq!(parse_operands("1 > 2").unwrap(), vec![0]);

        assert_eq!(parse_operands("1 << 4").unwrap(), vec![16]);
        assert_eq!(parse_operands("16 >> 2").unwrap(), vec![4]);
        assert_eq!(
            parse_operands("1 << -1").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            parse_operands("16 >> -1").unwrap_err().kind(),
            ErrorKind::ValueOutOfRange
        );

        assert_eq!(
            parse_operands("170141183460469231731687303715884105727 + 1")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(
            parse_operands("(-170141183460469231731687303715884105727 - 1) - 1")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );

        assert_eq!(parse_operands("3 * 4").unwrap(), vec![12]);
        assert_eq!(
            parse_operands("170141183460469231731687303715884105727 * 2")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(parse_operands("12 / 3").unwrap(), vec![4]);
        assert_eq!(
            parse_operands("12 / 0").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );
        assert_eq!(parse_operands("13 % 5").unwrap(), vec![3]);
        assert_eq!(
            parse_operands("13 % 0").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        assert_eq!(parse_operands("+5").unwrap(), vec![5]);
        assert_eq!(
            parse_operands("-(-170141183460469231731687303715884105727 - 1)")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(parse_operands("!0").unwrap(), vec![1]);
        assert_eq!(parse_operands("!5").unwrap(), vec![0]);
        assert_eq!(
            parse_operands("!= 1").unwrap_err().kind(),
            ErrorKind::Syntax
        );
        assert_eq!(
            parse_operands("(1 + 2").unwrap_err().kind(),
            ErrorKind::Syntax
        );
    }

    #[test]
    fn parses_char_and_integer_literals_and_errors() {
        assert_eq!(parse_operands("'\\n'").unwrap(), vec![10]);
        assert_eq!(parse_operands("'\\r'").unwrap(), vec![13]);
        assert_eq!(parse_operands("'\\t'").unwrap(), vec![9]);
        assert_eq!(parse_operands("'\\\\'").unwrap(), vec![92]);
        assert_eq!(parse_operands("'\\''").unwrap(), vec![39]);
        assert_eq!(parse_operands("'\\0'").unwrap(), vec![0]);
        assert_eq!(parse_operands("'\\a'").unwrap(), vec![i128::from(b'a')]);
        assert_eq!(eval_expr("'\\x41'").unwrap(), 0x41);
        assert_eq!(eval_expr("'\\x'").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(eval_expr("'\\xzz'").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(eval_expr("'ab'").unwrap_err().kind(), ErrorKind::Syntax);

        assert_eq!(parse_operands("'").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(parse_operands("'a").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(
            parse_operands("'ab'").unwrap_err().kind(),
            ErrorKind::Syntax
        );
        assert_eq!(parse_operands("'\\").unwrap_err().kind(), ErrorKind::Syntax);

        assert_eq!(parse_operands("1 +").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(parse_operands("0X1a + 1").unwrap(), vec![0x1b]);
        assert_eq!(parse_operands("0x").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(
            parse_operands("0x100000000000000000000000000000000")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(parse_operands("0B101 + 1").unwrap(), vec![6]);
        assert_eq!(parse_operands("0b").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(
            parse_operands(
                "0b10000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            )
            .unwrap_err()
            .kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(parse_operands("08").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(
            parse_operands("077777777777777777777777777777777777777777777")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
        assert_eq!(parse_operands("foo").unwrap_err().kind(), ErrorKind::Syntax);
        assert_eq!(
            parse_operands("999999999999999999999999999999999999999")
                .unwrap_err()
                .kind(),
            ErrorKind::ValueOutOfRange
        );
    }
}

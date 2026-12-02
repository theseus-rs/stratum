//! Decoders that turn token lexemes into their numeric value or decoded bytes.
//!
//! The lexer keeps tokens payload-free; these helpers interpret a token's verbatim spelling.
//! They follow GAS conventions: `0x`/`0b` radix prefixes and leading-zero octal for integers,
//! and GAS escape sequences for character and string constants.

use crate::error::ErrorKind;
use alloc::vec::Vec;
use core::str::Chars;

/// Largest decimal number GNU `as` accepts for a numeric local-label definition.
pub const MAX_LOCAL_LABEL_NUMBER: u32 = i32::MAX as u32;

/// Decodes the decimal number portion of a GAS numeric local label.
///
/// Numeric local labels use canonical decimal spelling: `0` is valid, but a multi-digit
/// spelling may not start with zero. GNU `as` stores the number in a signed 32-bit field, so
/// values greater than [`MAX_LOCAL_LABEL_NUMBER`] are rejected.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidNumber`] for an empty spelling, [`ErrorKind::Malformed`] for a
/// leading zero, [`ErrorKind::InvalidDigit`] for a non-decimal character, and
/// [`ErrorKind::Overflow`] when the value exceeds GNU's supported range.
pub fn decode_local_label_number(lexeme: &str) -> Result<u32, ErrorKind> {
    if lexeme.is_empty() {
        return Err(ErrorKind::InvalidNumber);
    }
    if lexeme.len() > 1 && lexeme.starts_with('0') {
        return Err(ErrorKind::Malformed);
    }
    let value = fold_digits(lexeme, 10)?;
    u32::try_from(value)
        .ok()
        .filter(|value| *value <= MAX_LOCAL_LABEL_NUMBER)
        .ok_or(ErrorKind::Overflow)
}

/// Decodes an integer literal lexeme (as produced for [`crate::TokenKind::Integer`]) to its value.
///
/// Accepts `0x`/`0X` hexadecimal, `0b`/`0B` binary, leading-zero octal, and decimal spellings.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidNumber`] if a radix prefix has no digits,
/// [`ErrorKind::InvalidDigit`] for a digit invalid in the chosen radix, and
/// [`ErrorKind::Overflow`] if the value exceeds `u128`.
pub fn decode_integer(lexeme: &str) -> Result<u128, ErrorKind> {
    if let Some(rest) = strip_radix(lexeme, "0x").or_else(|| strip_radix(lexeme, "0X")) {
        return fold_digits(rest, 16);
    }
    if let Some(rest) = strip_radix(lexeme, "0b").or_else(|| strip_radix(lexeme, "0B")) {
        return fold_digits(rest, 2);
    }
    let mut chars = lexeme.chars();
    match chars.next() {
        Some('0') => {
            let rest = chars.as_str();
            if rest.is_empty() {
                Ok(0)
            } else {
                fold_digits(rest, 8)
            }
        }
        Some(_) => fold_digits(lexeme, 10),
        None => Err(ErrorKind::InvalidNumber),
    }
}

fn strip_radix<'a>(lexeme: &'a str, prefix: &str) -> Option<&'a str> {
    lexeme.strip_prefix(prefix)
}

fn fold_digits(digits: &str, radix: u32) -> Result<u128, ErrorKind> {
    if digits.is_empty() {
        return Err(ErrorKind::InvalidNumber);
    }
    let mut value: u128 = 0;
    for ch in digits.chars() {
        let digit = ch.to_digit(radix).ok_or(ErrorKind::InvalidDigit)?;
        value = value
            .checked_mul(u128::from(radix))
            .and_then(|scaled| scaled.checked_add(u128::from(digit)))
            .ok_or(ErrorKind::Overflow)?;
    }
    Ok(value)
}

/// Decodes a `'c` character-constant lexeme (as produced for [`crate::TokenKind::Char`]) to its value.
///
/// The lexeme must begin with a single quote followed by one character or escape sequence; any
/// trailing quote is ignored, matching GAS.
///
/// # Errors
///
/// Returns [`ErrorKind::Malformed`] if the lexeme does not begin with a quote,
/// [`ErrorKind::EmptyCharConstant`] if no character follows the quote, and
/// [`ErrorKind::InvalidEscape`] for a malformed escape sequence.
pub fn decode_char(lexeme: &str) -> Result<u32, ErrorKind> {
    let mut chars = lexeme.chars();
    if chars.next() != Some('\'') {
        return Err(ErrorKind::Malformed);
    }
    loop {
        match chars.next() {
            Some('\\') => {
                if let Some(value) = scan_escape(&mut chars, false)? {
                    return Ok(value);
                }
            }
            Some('\'') | None => return Err(ErrorKind::EmptyCharConstant),
            Some(ch) => return Ok(ch as u32),
        }
    }
}

/// Decodes a `"..."` string-literal lexeme (as produced for [`crate::TokenKind::String`]) to bytes.
///
/// The surrounding quotes are required. Escape sequences are decoded; values wider than a byte
/// (for example a large `\x` escape) are truncated to their low 8 bits, matching GAS.
///
/// # Errors
///
/// Returns [`ErrorKind::Malformed`] if the lexeme is not a quoted string and
/// [`ErrorKind::InvalidEscape`] for a malformed escape sequence.
pub fn decode_string(lexeme: &str) -> Result<Vec<u8>, ErrorKind> {
    let inner = lexeme
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .ok_or(ErrorKind::Malformed)?;
    let mut bytes = Vec::new();
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            if let Some(value) = scan_escape(&mut chars, true)? {
                bytes.push(low_byte(value));
            }
        } else {
            let mut buffer = [0_u8; 4];
            bytes.extend_from_slice(ch.encode_utf8(&mut buffer).as_bytes());
        }
    }
    Ok(bytes)
}

fn low_byte(value: u32) -> u8 {
    u8::try_from(value & 0xFF).unwrap_or(0)
}

fn scan_escape(chars: &mut Chars<'_>, empty_hex_is_zero: bool) -> Result<Option<u32>, ErrorKind> {
    match chars.next() {
        Some('\n') => Ok(None),
        Some('\r') if consume_line_feed(chars) => Ok(None),
        Some('n') => Ok(Some(0x0A)),
        Some('t') => Ok(Some(0x09)),
        Some('r') => Ok(Some(0x0D)),
        Some('f') => Ok(Some(0x0C)),
        Some('b') => Ok(Some(0x08)),
        Some('v') => Ok(Some(0x0B)),
        Some('\\') => Ok(Some(0x5C)),
        Some('"') => Ok(Some(0x22)),
        Some('\'') => Ok(Some(0x27)),
        Some(first @ '0'..='9') => Ok(Some(scan_numeric_escape(first, chars))),
        Some('x' | 'X') => match scan_hex_escape(chars) {
            Ok(value) => Ok(Some(value)),
            Err(ErrorKind::InvalidEscape) if empty_hex_is_zero => Ok(Some(0)),
            Err(error) => Err(error),
        },
        Some(other) => Ok(Some(other as u32)),
        None => Err(ErrorKind::InvalidEscape),
    }
}

fn consume_line_feed(chars: &mut Chars<'_>) -> bool {
    let mut lookahead = chars.clone();
    if lookahead.next() == Some('\n') {
        *chars = lookahead;
        true
    } else {
        false
    }
}

fn scan_numeric_escape(first: char, chars: &mut Chars<'_>) -> u32 {
    let mut value = first.to_digit(10).unwrap_or(0);
    for _ in 0..2 {
        let mut lookahead = chars.clone();
        match lookahead.next().and_then(|ch| ch.to_digit(10)) {
            Some(digit) => {
                value = value.wrapping_mul(8).wrapping_add(digit);
                *chars = lookahead;
            }
            None => break,
        }
    }
    value
}

fn scan_hex_escape(chars: &mut Chars<'_>) -> Result<u32, ErrorKind> {
    let mut seen = false;
    let mut value: u32 = 0;
    loop {
        let mut lookahead = chars.clone();
        match lookahead.next().and_then(|ch| ch.to_digit(16)) {
            Some(digit) => {
                value = value.wrapping_mul(16).wrapping_add(digit);
                seen = true;
                *chars = lookahead;
            }
            None => break,
        }
    }
    if seen {
        Ok(value)
    } else {
        Err(ErrorKind::InvalidEscape)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        MAX_LOCAL_LABEL_NUMBER, decode_char, decode_integer, decode_local_label_number,
        decode_string,
    };
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;

    #[test]
    fn integers_in_every_radix() {
        assert_eq!(decode_integer("0"), Ok(0));
        assert_eq!(decode_integer("42"), Ok(42));
        assert_eq!(decode_integer("0x1F"), Ok(31));
        assert_eq!(decode_integer("0Xbeef"), Ok(0xbeef));
        assert_eq!(decode_integer("0b1010"), Ok(10));
        assert_eq!(decode_integer("0B1101"), Ok(13));
        assert_eq!(decode_integer("0755"), Ok(0o755));
    }

    #[test]
    fn integer_error_paths() {
        assert_eq!(decode_integer("0x"), Err(ErrorKind::InvalidNumber));
        assert_eq!(decode_integer("0b"), Err(ErrorKind::InvalidNumber));
        assert_eq!(decode_integer("089"), Err(ErrorKind::InvalidDigit));
        assert_eq!(decode_integer("12a"), Err(ErrorKind::InvalidDigit));
        assert_eq!(decode_integer(""), Err(ErrorKind::InvalidNumber));
        let huge = "0x1ffffffffffffffffffffffffffffffff";
        assert_eq!(decode_integer(huge), Err(ErrorKind::Overflow));
    }

    #[test]
    fn local_label_numbers_use_canonical_bounded_decimal() {
        assert_eq!(decode_local_label_number("0"), Ok(0));
        assert_eq!(decode_local_label_number("10"), Ok(10));
        assert_eq!(
            decode_local_label_number("2147483647"),
            Ok(MAX_LOCAL_LABEL_NUMBER)
        );
        assert_eq!(decode_local_label_number(""), Err(ErrorKind::InvalidNumber));
        assert_eq!(decode_local_label_number("00"), Err(ErrorKind::Malformed));
        assert_eq!(decode_local_label_number("01"), Err(ErrorKind::Malformed));
        assert_eq!(
            decode_local_label_number("1x"),
            Err(ErrorKind::InvalidDigit)
        );
        assert_eq!(
            decode_local_label_number("2147483648"),
            Err(ErrorKind::Overflow)
        );
        assert_eq!(
            decode_local_label_number("9999999999999999999999999999999999999999"),
            Err(ErrorKind::Overflow)
        );
    }

    #[test]
    fn characters_and_escapes() {
        assert_eq!(decode_char("'A"), Ok(u32::from(b'A')));
        assert_eq!(decode_char("'\\n"), Ok(0x0A));
        assert_eq!(decode_char("'\\101"), Ok(0o101));
        assert_eq!(decode_char("'\\x41"), Ok(0x41));
        assert_eq!(decode_char("'\\q"), Ok(u32::from(b'q')));
        assert_eq!(decode_char("'\\\nA"), Ok(u32::from(b'A')));
        assert_eq!(decode_char("'\\\r\nB"), Ok(u32::from(b'B')));
        assert_eq!(decode_char("A"), Err(ErrorKind::Malformed));
        assert_eq!(decode_char("'"), Err(ErrorKind::EmptyCharConstant));
        assert_eq!(decode_char("''"), Err(ErrorKind::EmptyCharConstant));
        assert_eq!(decode_char("'\\x"), Err(ErrorKind::InvalidEscape));
        assert_eq!(decode_char("'\\"), Err(ErrorKind::InvalidEscape));
    }

    #[test]
    fn strings_decode_to_bytes() {
        assert_eq!(decode_string("\"abc\""), Ok(b"abc".to_vec()));
        assert_eq!(decode_string("\"a\\tb\""), Ok(vec![b'a', 0x09, b'b']));
        // `\x` greedily consumes every following hex digit, then truncates to a byte.
        assert_eq!(decode_string("\"\\x1ff\""), Ok(vec![0xFF]));
        // A non-hex character ends the escape and is kept verbatim.
        assert_eq!(decode_string("\"\\x41z\""), Ok(vec![0x41, b'z']));
        assert_eq!(decode_string("\"\\012\""), Ok(vec![0o12]));
        assert_eq!(decode_string("\"a\\\nb\""), Ok(b"ab".to_vec()));
        assert_eq!(decode_string("\"a\\\r\nb\""), Ok(b"ab".to_vec()));
        assert_eq!(decode_string("\"a\\\rb\""), Ok(b"a\rb".to_vec()));
        assert_eq!(decode_string("\"\""), Ok(Vec::new()));
        assert_eq!(
            decode_string("\"caf\u{e9}\""),
            Ok("caf\u{e9}".as_bytes().to_vec())
        );
    }

    #[test]
    fn string_error_paths() {
        assert_eq!(decode_string("abc"), Err(ErrorKind::Malformed));
        assert_eq!(decode_string("\"abc"), Err(ErrorKind::Malformed));
        assert_eq!(decode_string("\"a\\x\""), Ok(vec![b'a', 0]));
    }

    #[test]
    fn every_simple_escape_and_short_octal() {
        assert_eq!(
            decode_string(r#""\r\f\b\a\v\\\"\'""#),
            Ok(vec![0x0D, 0x0C, 0x08, b'a', 0x0B, 0x5C, 0x22, 0x27])
        );
        // GAS accumulates as octal but accepts decimal digits 8 and 9 in the three-digit field.
        assert_eq!(decode_char("'\\7"), Ok(7));
        assert_eq!(decode_string(r#""\1""#), Ok(vec![1]));
        assert_eq!(decode_string(r#""\8\9\89\98""#), Ok(vec![8, 9, 0x49, 0x50]));
    }
}

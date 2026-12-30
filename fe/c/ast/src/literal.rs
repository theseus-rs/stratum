//! Shared C literal parsing helpers.

use crate::alloc_prelude::*;

/// Validates an ISO C11 §6.4.4.1 integer constant suffix, returning `(unsigned, long_count)`
/// where `long_count` is `0` (none), `1` (`l`/`L`), or `2` (`ll`/`LL`).
#[must_use]
pub fn parse_integer_suffix(suffix: &str) -> Option<(bool, u8)> {
    match suffix {
        "" => Some((false, 0)),
        "u" | "U" => Some((true, 0)),
        "l" | "L" => Some((false, 1)),
        "ll" | "LL" => Some((false, 2)),
        "ul" | "uL" | "Ul" | "UL" | "lu" | "lU" | "Lu" | "LU" => Some((true, 1)),
        "ull" | "uLL" | "Ull" | "ULL" | "llu" | "llU" | "LLu" | "LLU" => Some((true, 2)),
        _ => None,
    }
}

/// Parses a C integer constant, returning its value and whether it carries an unsigned suffix.
///
/// Validates integer suffixes per ISO C11 §6.4.4.1 and rejects values exceeding `u64::MAX`.
#[inline(never)]
#[must_use]
pub fn parse_integer(raw: &str) -> Option<(i128, bool)> {
    let digits = raw.trim_end_matches(['u', 'U', 'l', 'L']);
    let suffix = raw.get(digits.len()..).unwrap_or("");
    if digits.is_empty() || !digits.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return None;
    }
    let (unsigned, _) = parse_integer_suffix(suffix)?;
    let value = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()?
    } else if let Some(octal) = digits.strip_prefix('0')
        && !octal.is_empty()
    {
        if !octal.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        u64::from_str_radix(octal, 8).ok()?
    } else {
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u64>().ok()?
    };
    Some((i128::from(value), unsigned))
}

/// Classification of a C floating-point constant's type suffix (ISO C11/C23 §6.4.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloatSuffix {
    /// No suffix (`double`).
    None,
    /// `f` or `F` (`float`).
    Float,
    /// `l` or `L` (`long double`).
    LongDouble,
    /// `df` or `DF` (`_Decimal32`, C23 decimal floating constant only).
    Decimal32,
    /// `dd` or `DD` (`_Decimal64`, C23 decimal floating constant only).
    Decimal64,
    /// `dl` or `DL` (`_Decimal128`, C23 decimal floating constant only).
    Decimal128,
}

impl FloatSuffix {
    /// Returns `true` if this is a C23 decimal floating-point suffix (`df`/`dd`/`dl` or uppercase).
    #[must_use]
    pub const fn is_decimal(self) -> bool {
        matches!(self, Self::Decimal32 | Self::Decimal64 | Self::Decimal128)
    }
}

/// Validated metadata for a C floating-point constant (ISO C99/C11/C23 §6.4.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloatLiteralInfo {
    /// Whether the constant uses hexadecimal (`0x`/`0X`) notation (requires C99 or later).
    pub is_hex: bool,
    /// The validated floating-point suffix.
    pub suffix: FloatSuffix,
}

/// Validates a C floating-point constant spelling per ISO C99/C11/C23 §6.4.4.2 and returns its
/// radix and suffix classification, or `None` if syntactically malformed.
#[must_use]
pub fn parse_float_literal(raw: &str) -> Option<FloatLiteralInfo> {
    if raw.is_empty() {
        return None;
    }
    if let Some(hex_rest) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        let p_pos = hex_rest.find(['p', 'P'])?;
        let mant = hex_rest.get(..p_pos)?;
        let after_p = hex_rest.get(p_pos + 1..)?;
        let (int_hex, frac_hex) = match mant.split_once('.') {
            Some((i, f)) => {
                if f.contains('.') {
                    return None;
                }
                (i, f)
            }
            None => (mant, ""),
        };
        if int_hex.is_empty() && frac_hex.is_empty() {
            return None;
        }
        if !int_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || !frac_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let exp_body = after_p
            .strip_prefix('+')
            .or_else(|| after_p.strip_prefix('-'))
            .unwrap_or(after_p);
        let exp_len = exp_body.bytes().take_while(u8::is_ascii_digit).count();
        if exp_len == 0 {
            return None;
        }
        let suffix_str = exp_body.get(exp_len..)?;
        let suffix = match suffix_str {
            "" => FloatSuffix::None,
            "f" | "F" => FloatSuffix::Float,
            "l" | "L" => FloatSuffix::LongDouble,
            _ => return None,
        };
        return Some(FloatLiteralInfo {
            is_hex: true,
            suffix,
        });
    }

    let bytes = raw.as_bytes();
    let mut pos = 0;
    let int_start = pos;
    while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
        pos += 1;
    }
    let int_len = pos - int_start;
    let (has_dot, frac_len) = if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        (true, pos - frac_start)
    } else {
        (false, 0)
    };
    if int_len == 0 && frac_len == 0 {
        return None;
    }
    let mut has_exp = false;
    if matches!(bytes.get(pos), Some(b'e' | b'E')) {
        has_exp = true;
        pos += 1;
        if matches!(bytes.get(pos), Some(b'+' | b'-')) {
            pos += 1;
        }
        let exp_start = pos;
        while bytes.get(pos).is_some_and(u8::is_ascii_digit) {
            pos += 1;
        }
        if pos == exp_start {
            return None;
        }
    }
    if !has_dot && !has_exp {
        return None;
    }
    let suffix_str = raw.get(pos..)?;
    let suffix = match suffix_str {
        "" => FloatSuffix::None,
        "f" | "F" => FloatSuffix::Float,
        "l" | "L" => FloatSuffix::LongDouble,
        "df" | "DF" => FloatSuffix::Decimal32,
        "dd" | "DD" => FloatSuffix::Decimal64,
        "dl" | "DL" => FloatSuffix::Decimal128,
        _ => return None,
    };
    Some(FloatLiteralInfo {
        is_hex: false,
        suffix,
    })
}

/// Decodes and validates a C character constant such as `'A'`, `'\n'`, `u8'a'`, `u'€'`, `U'😀'`, or
/// `L'a'`.
///
/// Enforces encoding-specific single-character and code-unit range rules:
/// - `u8'...'`: single character (`<= 0x7F` unescaped, `<= 0xFF` escape)
/// - `u'...'`: single character (`<= 0xFFFF` non-surrogate unescaped, `<= 0xFFFF` escape)
/// - `U'...'` and `L'...'`: single character (`<= u32::MAX`; target `wchar_t` width checked downstream)
/// - `'...'` (narrow): validates all characters/escapes in the body (`u32` numeric escapes allowed
///   and converted to target `int` width in HIR/MIR)
#[inline(never)]
#[must_use]
pub fn decode_char_literal(raw: &str) -> Option<u32> {
    if let Ok(value) = raw.parse::<u32>() {
        return Some(value);
    }
    let encoding = char_literal_encoding(raw);
    let body = literal_body(raw, '\'', '\'')?;
    let mut chars = body.chars();
    let mut first_val: Option<u32> = None;
    while let Some(ch) = chars.next() {
        let (val, is_escape) = if ch == '\\' {
            (decode_escape(&mut chars)?, true)
        } else {
            (ch as u32, false)
        };
        if encoding != CharEncoding::Narrow && first_val.is_some() {
            return None;
        }
        match encoding {
            CharEncoding::Utf8 => {
                if is_escape {
                    if val > 0xff {
                        return None;
                    }
                } else if val > 0x7f {
                    return None;
                }
            }
            CharEncoding::Utf16 => {
                if val > 0xffff {
                    return None;
                }
            }
            // Narrow character constants have type `int` and convert escapes > 0xff to target
            // `int` width downstream; `Wide` target `wchar_t` width is also checked downstream.
            CharEncoding::Narrow | CharEncoding::Wide | CharEncoding::Utf32 => {}
        }
        if first_val.is_none() {
            first_val = Some(val);
        }
    }
    first_val
}

/// Decodes a C string literal's contents, stripping prefixes and quotes.
#[inline(never)]
#[must_use]
pub fn decode_string_literal(raw: &str) -> Option<String> {
    let body = literal_body(raw, '"', '"').unwrap_or(raw);
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let value = decode_escape(&mut chars)?;
            out.push(char::from_u32(value)?);
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

/// Decodes a narrow C string literal's exact byte sequence, stripping prefixes and quotes.
///
/// Unlike [`decode_string_literal`], numeric escapes (`\xNN`, `\NNN`) emit a single raw byte
/// rather than UTF-8-encoding a Unicode scalar value, so `"\xff"` yields `[0xff]` instead of
/// `[0xc3, 0xbf]`. Unescaped characters are encoded as their UTF-8 bytes.
#[inline(never)]
#[must_use]
pub fn decode_string_literal_bytes(raw: &str) -> Option<Vec<u8>> {
    let body = literal_body(raw, '"', '"').unwrap_or(raw);
    let mut out = Vec::new();
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let value = decode_escape(&mut chars)?;
            out.push(u8::try_from(value).ok()?);
        } else {
            let mut buf = [0_u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    Some(out)
}

/// Encoding prefix carried by a C character constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CharEncoding {
    /// Ordinary narrow character constant (`'a'`).
    #[default]
    Narrow,
    /// UTF-8 character constant (`u8'a'`).
    Utf8,
    /// Wide character constant (`L'a'`).
    Wide,
    /// UTF-16 character constant (`u'a'`).
    Utf16,
    /// UTF-32 character constant (`U'a'`).
    Utf32,
}

impl CharEncoding {
    /// Returns the source-language prefix spelling (empty for [`Self::Narrow`]).
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Narrow => "",
            Self::Utf8 => "u8",
            Self::Wide => "L",
            Self::Utf16 => "u",
            Self::Utf32 => "U",
        }
    }
}

/// Detects the encoding prefix of a raw C character constant token spelling.
#[must_use]
pub fn char_literal_encoding(raw: &str) -> CharEncoding {
    if raw.starts_with("u8'") {
        CharEncoding::Utf8
    } else if raw.starts_with("L'") {
        CharEncoding::Wide
    } else if raw.starts_with("u'") {
        CharEncoding::Utf16
    } else if raw.starts_with("U'") {
        CharEncoding::Utf32
    } else {
        CharEncoding::Narrow
    }
}

/// Encoding prefix carried by a C string literal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum StringEncoding {
    /// Ordinary narrow string literal (`"..."`).
    #[default]
    Narrow,
    /// UTF-8 string literal (`u8"..."`).
    Utf8,
    /// Wide string literal (`L"..."`).
    Wide,
    /// UTF-16 string literal (`u"..."`).
    Utf16,
    /// UTF-32 string literal (`U"..."`).
    Utf32,
}

/// Detects the encoding prefix of a raw C string literal token spelling.
#[must_use]
pub fn string_literal_encoding(raw: &str) -> StringEncoding {
    if raw.starts_with("u8\"") {
        StringEncoding::Utf8
    } else if raw.starts_with("L\"") {
        StringEncoding::Wide
    } else if raw.starts_with("u\"") {
        StringEncoding::Utf16
    } else if raw.starts_with("U\"") {
        StringEncoding::Utf32
    } else {
        StringEncoding::Narrow
    }
}

/// Decodes a C string literal's code units under `encoding`, stripping prefixes and quotes.
///
/// For [`StringEncoding::Utf16`], unescaped characters are UTF-16 encoded and numeric escapes
/// must fit in `u16`. For [`StringEncoding::Wide`] and [`StringEncoding::Utf32`], each character
/// or numeric escape produces one `u32` code unit directly.
#[inline(never)]
#[must_use]
pub fn decode_string_literal_units(raw: &str, encoding: StringEncoding) -> Option<Vec<u32>> {
    decode_string_literal_units_tagged(raw, encoding)
        .map(|tagged| tagged.into_iter().map(|(u, _)| u).collect())
}

/// Decodes a C string literal's code units under `encoding`, tagging each unit with `true` if it
/// originated from an escape sequence (`\...`) and `false` if it came from an unescaped source
/// character.
#[inline(never)]
#[must_use]
pub fn decode_string_literal_units_tagged(
    raw: &str,
    encoding: StringEncoding,
) -> Option<Vec<(u32, bool)>> {
    let body = literal_body(raw, '"', '"').unwrap_or(raw);
    let mut out = Vec::new();
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let value = decode_escape(&mut chars)?;
            if encoding == StringEncoding::Utf16 && value > 0xffff {
                return None;
            }
            out.push((value, true));
        } else if encoding == StringEncoding::Utf16 {
            let mut buf = [0_u16; 2];
            for unit in ch.encode_utf16(&mut buf) {
                out.push((u32::from(*unit), false));
            }
        } else {
            out.push((ch as u32, false));
        }
    }
    Some(out)
}

/// Encodes tagged `(code_unit, is_escape)` pairs as a `"t:"`-prefixed lowercase hexadecimal
/// ASCII string (5 bytes per unit: 4-byte big-endian `u32` followed by `0x00`/`0x01`).
#[must_use]
pub fn encode_tagged_units_hex(units: &[(u32, bool)]) -> String {
    let mut bytes = Vec::with_capacity(units.len() * 5);
    for &(u, esc) in units {
        bytes.extend_from_slice(&u.to_be_bytes());
        bytes.push(u8::from(esc));
    }
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("t:");
    out.push_str(&encode_bytes_hex(&bytes));
    out
}

/// Decodes a `"t:"`-prefixed hexadecimal ASCII string produced by [`encode_tagged_units_hex`]
/// back into `(code_unit, is_escape)` pairs.
#[must_use]
pub fn decode_tagged_units_hex(hex: &str) -> Option<Vec<(u32, bool)>> {
    let body = hex.strip_prefix("t:")?;
    let bytes = decode_bytes_hex(body)?;
    let (chunks, remainder) = bytes.as_chunks::<5>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[b0, b1, b2, b3, flag] in chunks {
        if flag > 1 {
            return None;
        }
        out.push((u32::from_be_bytes([b0, b1, b2, b3]), flag != 0));
    }
    Some(out)
}

/// Encodes `u32` code units as big-endian lowercase hexadecimal ASCII digits (8 digits per unit).
#[must_use]
pub fn encode_units_hex(units: &[u32]) -> String {
    let mut bytes = Vec::with_capacity(units.len() * 4);
    for &u in units {
        bytes.extend_from_slice(&u.to_be_bytes());
    }
    encode_bytes_hex(&bytes)
}

/// Decodes a hexadecimal ASCII string produced by [`encode_units_hex`] back into `u32` code units.
#[must_use]
pub fn decode_units_hex(hex: &str) -> Option<Vec<u32>> {
    let bytes = decode_bytes_hex(hex)?;
    let (chunks, remainder) = bytes.as_chunks::<4>();
    if !remainder.is_empty() {
        return None;
    }
    Some(chunks.iter().map(|&c| u32::from_be_bytes(c)).collect())
}

/// Encodes `bytes` as lowercase hexadecimal ASCII digits.
#[must_use]
pub fn encode_bytes_hex(bytes: &[u8]) -> String {
    const fn nibble_hex(n: u8) -> char {
        match n & 0x0f {
            d @ 0..=9 => (b'0' + d) as char,
            d => (b'a' + (d - 10)) as char,
        }
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(nibble_hex(b >> 4));
        out.push(nibble_hex(b));
    }
    out
}

/// Decodes a lowercase/uppercase hexadecimal ASCII string produced by [`encode_bytes_hex`].
#[must_use]
pub fn decode_bytes_hex(hex: &str) -> Option<Vec<u8>> {
    let (chunks, remainder) = hex.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(chunks.len());
    for &[hi_b, lo_b] in chunks {
        let hi = hex_nibble(hi_b)?;
        let lo = hex_nibble(lo_b)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[inline(never)]
fn literal_body(raw: &str, open: char, close: char) -> Option<&str> {
    let body = raw
        .strip_prefix("u8")
        .or_else(|| raw.strip_prefix('L'))
        .or_else(|| raw.strip_prefix('u'))
        .or_else(|| raw.strip_prefix('U'))
        .unwrap_or(raw);
    body.strip_prefix(open)?.strip_suffix(close)
}

#[inline(never)]
fn decode_escape(chars: &mut core::str::Chars<'_>) -> Option<u32> {
    let escape = chars.next()?;
    let value = match escape {
        'n' => u32::from(b'\n'),
        't' => u32::from(b'\t'),
        'r' => u32::from(b'\r'),
        '\\' => u32::from(b'\\'),
        '\'' => u32::from(b'\''),
        '"' => u32::from(b'"'),
        '?' => u32::from(b'?'),
        'a' => 0x07,
        'b' => 0x08,
        'f' => 0x0C,
        'v' => 0x0B,
        'x' => decode_hex_escape(chars)?,
        '0'..='7' => decode_octal_escape(escape, chars),
        _ => return None,
    };
    Some(value)
}

#[inline(never)]
fn decode_hex_escape(chars: &mut core::str::Chars<'_>) -> Option<u32> {
    let mut digits = String::new();
    while let Some(ch) = chars.clone().next() {
        if !ch.is_ascii_hexdigit() {
            break;
        }
        digits.push(ch);
        let _ = chars.next();
    }
    if digits.is_empty() {
        return None;
    }
    u32::from_str_radix(&digits, 16).ok()
}

#[inline(never)]
fn decode_octal_escape(first: char, chars: &mut core::str::Chars<'_>) -> u32 {
    let mut digits = String::new();
    digits.push(first);
    for _ in 0..2 {
        let Some(ch) = chars.clone().next() else {
            break;
        };
        if !matches!(ch, '0'..='7') {
            break;
        }
        digits.push(ch);
        let _ = chars.next();
    }
    digits
        .bytes()
        .fold(0, |value, digit| value * 8 + u32::from(digit - b'0'))
}

#[cfg(test)]
mod tests {
    use super::{
        CharEncoding, FloatLiteralInfo, FloatSuffix, StringEncoding, decode_bytes_hex,
        decode_char_literal, decode_string_literal, decode_string_literal_bytes,
        decode_string_literal_units, decode_string_literal_units_tagged, decode_tagged_units_hex,
        decode_units_hex, encode_bytes_hex, encode_tagged_units_hex, encode_units_hex,
        parse_float_literal, parse_integer, string_literal_encoding,
    };
    use crate::alloc_prelude::*;

    #[test]
    fn integer_parser_covers_bases_suffixes_and_invalid_digits() {
        assert_eq!(parse_integer(""), None);
        assert_eq!(parse_integer("0x"), None);
        assert_eq!(parse_integer("0X"), None);
        assert_eq!(parse_integer("0xU"), None);
        assert_eq!(parse_integer("0x10ul"), Some((16, true)));
        assert_eq!(parse_integer("0xzz"), None);
        assert_eq!(parse_integer("0Xzz"), None);
        assert_eq!(parse_integer("010"), Some((8, false)));
        assert_eq!(parse_integer("42"), Some((42, false)));
        assert_eq!(parse_integer("1a"), None);
        assert_eq!(parse_integer("09"), None);
        assert_eq!(parse_integer("bad"), None);
        // Valid C11 §6.4.4.1 suffix combinations and u64::MAX boundary.
        assert_eq!(parse_integer("1uLL"), Some((1, true)));
        assert_eq!(parse_integer("1LLu"), Some((1, true)));
        assert_eq!(
            parse_integer("18446744073709551615ULL"),
            Some((i128::from(u64::MAX), true))
        );
        // Reject overflow > u64::MAX and malformed C11 suffixes.
        assert_eq!(parse_integer("18446744073709551616"), None);
        assert_eq!(parse_integer("18446744073709551616ULL"), None);
        assert_eq!(parse_integer("1uu"), None);
        assert_eq!(parse_integer("1lll"), None);
        assert_eq!(parse_integer("1lul"), None);
        assert_eq!(parse_integer("1lL"), None);
        assert_eq!(parse_integer("1Ll"), None);
        assert_eq!(parse_integer("0x1uLu"), None);
    }

    #[test]
    fn float_parser_covers_hex_literals_and_errors() {
        assert_eq!(parse_float_literal(""), None);
        assert_eq!(
            parse_float_literal("0x1p4"),
            Some(FloatLiteralInfo {
                is_hex: true,
                suffix: FloatSuffix::None,
            })
        );
        assert_eq!(
            parse_float_literal("0X1.8p+2f"),
            Some(FloatLiteralInfo {
                is_hex: true,
                suffix: FloatSuffix::Float,
            })
        );
        assert_eq!(
            parse_float_literal("0x.8P-1F"),
            Some(FloatLiteralInfo {
                is_hex: true,
                suffix: FloatSuffix::Float,
            })
        );
        assert_eq!(
            parse_float_literal("0x1.p0l"),
            Some(FloatLiteralInfo {
                is_hex: true,
                suffix: FloatSuffix::LongDouble,
            })
        );
        assert_eq!(
            parse_float_literal("0xAp10L"),
            Some(FloatLiteralInfo {
                is_hex: true,
                suffix: FloatSuffix::LongDouble,
            })
        );
        assert_eq!(parse_float_literal("0x1.2"), None);
        assert_eq!(parse_float_literal("0x1.2.3p4"), None);
        assert_eq!(parse_float_literal("0xp0"), None);
        assert_eq!(parse_float_literal("0x.p0"), None);
        assert_eq!(parse_float_literal("0xgp0"), None);
        assert_eq!(parse_float_literal("0x1.gp0"), None);
        assert_eq!(parse_float_literal("0x1p"), None);
        assert_eq!(parse_float_literal("0x1p+"), None);
        assert_eq!(parse_float_literal("0x1p2df"), None);
    }

    #[test]
    fn float_parser_covers_decimal_literals_suffixes_and_errors() {
        for (raw, suffix) in [
            ("1.0", FloatSuffix::None),
            (".5", FloatSuffix::None),
            ("1e+2f", FloatSuffix::Float),
            ("1.0E-2F", FloatSuffix::Float),
            ("1.0l", FloatSuffix::LongDouble),
            ("1.0L", FloatSuffix::LongDouble),
            ("1.0df", FloatSuffix::Decimal32),
            ("1.0DF", FloatSuffix::Decimal32),
            ("1.0dd", FloatSuffix::Decimal64),
            ("1.0DD", FloatSuffix::Decimal64),
            ("1.0dl", FloatSuffix::Decimal128),
            ("1.0DL", FloatSuffix::Decimal128),
        ] {
            assert_eq!(
                parse_float_literal(raw),
                Some(FloatLiteralInfo {
                    is_hex: false,
                    suffix,
                })
            );
        }
        assert_eq!(parse_float_literal("."), None);
        assert_eq!(parse_float_literal(".e1"), None);
        assert_eq!(parse_float_literal("abc"), None);
        assert_eq!(parse_float_literal("1e"), None);
        assert_eq!(parse_float_literal("1e+"), None);
        assert_eq!(parse_float_literal("123"), None);
        assert_eq!(parse_float_literal("1.0z"), None);

        assert!(!FloatSuffix::None.is_decimal());
        assert!(!FloatSuffix::Float.is_decimal());
        assert!(!FloatSuffix::LongDouble.is_decimal());
        assert!(FloatSuffix::Decimal32.is_decimal());
        assert!(FloatSuffix::Decimal64.is_decimal());
        assert!(FloatSuffix::Decimal128.is_decimal());
    }

    #[test]
    fn encoding_helpers_and_string_unit_decoders_cover_all_variants() {
        assert_eq!(CharEncoding::Narrow.prefix(), "");
        assert_eq!(CharEncoding::Utf8.prefix(), "u8");
        assert_eq!(CharEncoding::Wide.prefix(), "L");
        assert_eq!(CharEncoding::Utf16.prefix(), "u");
        assert_eq!(CharEncoding::Utf32.prefix(), "U");

        assert_eq!(string_literal_encoding("\"a\""), StringEncoding::Narrow);
        assert_eq!(string_literal_encoding("u8\"a\""), StringEncoding::Utf8);
        assert_eq!(string_literal_encoding("L\"a\""), StringEncoding::Wide);
        assert_eq!(string_literal_encoding("u\"a\""), StringEncoding::Utf16);
        assert_eq!(string_literal_encoding("U\"a\""), StringEncoding::Utf32);

        assert_eq!(
            decode_string_literal_bytes("\"a\\xff\\n\""),
            Some(vec![b'a', 0xff, b'\n'])
        );
        assert_eq!(decode_string_literal_bytes("\"\\x100\""), None);
        assert_eq!(decode_string_literal_bytes("\"\\z\""), None);

        assert_eq!(
            decode_string_literal_units("u\"A😀\\xffff\"", StringEncoding::Utf16),
            Some(vec![0x41, 0xd83d, 0xde00, 0xffff])
        );
        assert_eq!(
            decode_string_literal_units_tagged("u\"\\x10000\"", StringEncoding::Utf16),
            None
        );
        assert_eq!(
            decode_string_literal_units_tagged("u\"\\z\"", StringEncoding::Utf16),
            None
        );
        assert_eq!(
            decode_string_literal_units_tagged("L\"A\\x10000\"", StringEncoding::Wide),
            Some(vec![(0x41, false), (0x10000, true)])
        );
        assert_eq!(
            decode_string_literal_units("U\"A\\x1f600\"", StringEncoding::Utf32),
            Some(vec![0x41, 0x1f600])
        );
    }

    #[test]
    fn hex_codec_helpers_cover_round_trips_and_errors() {
        let encoded_bytes = encode_bytes_hex(&[0x00, 0x09, 0xaf, 0xff]);
        assert_eq!(encoded_bytes, "0009afff");
        assert_eq!(
            decode_bytes_hex(&encoded_bytes),
            Some(vec![0x00, 0x09, 0xaf, 0xff])
        );
        assert_eq!(decode_bytes_hex("09afAF"), Some(vec![0x09, 0xaf, 0xaf]));
        assert_eq!(decode_bytes_hex("abc"), None);
        assert_eq!(decode_bytes_hex("g0"), None);
        assert_eq!(decode_bytes_hex("0g"), None);

        let encoded_units = encode_units_hex(&[0x41, 0x1f600]);
        assert_eq!(decode_units_hex(&encoded_units), Some(vec![0x41, 0x1f600]));
        assert_eq!(decode_units_hex("zzzzzzzz"), None);
        assert_eq!(decode_units_hex("0011"), None);

        let tagged = vec![(0x41, false), (0x1f600, true)];
        let encoded_tagged = encode_tagged_units_hex(&tagged);
        assert_eq!(decode_tagged_units_hex(&encoded_tagged), Some(tagged));
        assert_eq!(decode_tagged_units_hex("0000004100"), None);
        assert_eq!(decode_tagged_units_hex("t:zzzzzzzzzz"), None);
        assert_eq!(decode_tagged_units_hex("t:00112233"), None);
        assert_eq!(decode_tagged_units_hex("t:0000004102"), None);
    }

    #[test]
    fn char_parser_covers_simple_hex_octal_and_invalid_escapes() {
        assert_eq!(decode_char_literal("65"), Some(65));
        assert_eq!(decode_char_literal("'A'"), Some(65));
        assert_eq!(decode_char_literal("'\\n'"), Some(u32::from(b'\n')));
        assert_eq!(decode_char_literal("'\\t'"), Some(u32::from(b'\t')));
        assert_eq!(decode_char_literal("'\\r'"), Some(u32::from(b'\r')));
        assert_eq!(decode_char_literal("'\\\\'"), Some(u32::from(b'\\')));
        assert_eq!(decode_char_literal("'\\''"), Some(u32::from(b'\'')));
        assert_eq!(decode_char_literal("'\\\"'"), Some(u32::from(b'"')));
        assert_eq!(decode_char_literal("'\\?'"), Some(u32::from(b'?')));
        assert_eq!(decode_char_literal("'\\a'"), Some(0x07));
        assert_eq!(decode_char_literal("'\\b'"), Some(0x08));
        assert_eq!(decode_char_literal("'\\f'"), Some(0x0c));
        assert_eq!(decode_char_literal("'\\v'"), Some(0x0b));
        assert_eq!(decode_char_literal("'\\x41'"), Some(65));
        assert_eq!(decode_char_literal("'\\101'"), Some(65));
        assert_eq!(decode_char_literal("'\\12x'"), Some(u32::from(b'\n')));
        assert_eq!(decode_char_literal("'\\z'"), None);
        assert_eq!(decode_char_literal("''"), None);
        // Encoding-specific prefixed char constant validation and trailing escape validation.
        assert_eq!(decode_char_literal("u8'A'"), Some(65));
        assert_eq!(decode_char_literal("u8'\\xff'"), Some(0xff));
        assert_eq!(decode_char_literal("u8'é'"), None);
        assert_eq!(decode_char_literal("u8'€'"), None);
        assert_eq!(decode_char_literal("u8'\\x100'"), None);
        assert_eq!(decode_char_literal("u8'ab'"), None);
        assert_eq!(decode_char_literal("u'€'"), Some(0x20ac));
        assert_eq!(decode_char_literal("u'\\xffff'"), Some(0xffff));
        assert_eq!(decode_char_literal("u'😀'"), None);
        assert_eq!(decode_char_literal("u'\\x10000'"), None);
        assert_eq!(decode_char_literal("u'ab'"), None);
        assert_eq!(decode_char_literal("U'😀'"), Some(0x1f600));
        assert_eq!(decode_char_literal("U'ab'"), None);
        assert_eq!(decode_char_literal("L'ab'"), None);
        assert_eq!(decode_char_literal("'a\\z'"), None);
        assert_eq!(decode_char_literal("'\\x41\\z'"), None);
    }

    #[test]
    fn string_parser_stops_hex_at_first_non_hex_and_handles_octal() {
        assert_eq!(
            decode_string_literal("\"a\\n\\x21\"").as_deref(),
            Some("a\n!")
        );
        assert_eq!(decode_string_literal("\"\\x41Z\"").as_deref(), Some("AZ"));
        assert_eq!(decode_string_literal("\"\\x110000\""), None);
        assert_eq!(decode_string_literal("\"\\101\"").as_deref(), Some("A"));
        assert_eq!(decode_string_literal("\"\\12x\"").as_deref(), Some("\nx"));
        assert_eq!(decode_string_literal("\"\\x\""), None);
    }
}

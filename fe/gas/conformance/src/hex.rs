//! Lowercase hexadecimal codec for instruction-byte fixture rows.

use crate::alloc_prelude::*;
use crate::error::{ConformanceError, Result};

#[must_use]
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(nibble(byte >> 4));
        out.push(nibble(byte & 0x0f));
    }
    out
}

fn nibble(value: u8) -> char {
    match value {
        0..=9 => char::from(b'0' + value),
        _ => char::from(b'a' + (value - 10)),
    }
}

pub(crate) fn decode_hex(text: &str, line: usize) -> Result<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return Err(ConformanceError::OddHexLength { line });
    }

    let mut out = Vec::with_capacity(text.len() / 2);
    let mut high = None;
    for byte in text.bytes() {
        if let Some(hi) = high {
            out.push((from_hex_digit(hi, line)? << 4) | from_hex_digit(byte, line)?);
            high = None;
        } else {
            high = Some(byte);
        }
    }
    Ok(out)
}

fn from_hex_digit(byte: u8, line: usize) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ConformanceError::InvalidHexDigit {
            line,
            digit: char::from(byte),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_hex, encode_hex};
    use crate::ConformanceError;
    use crate::alloc_prelude::*;

    #[test]
    fn encode_hex_is_lowercase_without_separators() {
        assert_eq!(encode_hex(&[0x00, 0x0a, 0x10, 0xff]), "000a10ff");
        assert_eq!(encode_hex(&[]), "");
    }

    #[test]
    fn decode_hex_accepts_upper_and_lowercase() {
        assert_eq!(decode_hex("Aa10", 8).unwrap(), vec![0xaa, 0x10]);
        assert_eq!(decode_hex("", 8).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn decode_hex_rejects_odd_lengths() {
        assert_eq!(
            decode_hex("abc", 9),
            Err(ConformanceError::OddHexLength { line: 9 })
        );
    }

    #[test]
    fn decode_hex_rejects_invalid_digits() {
        assert_eq!(
            decode_hex("0g", 10),
            Err(ConformanceError::InvalidHexDigit {
                line: 10,
                digit: 'g',
            })
        );
        assert_eq!(
            decode_hex("g0", 11),
            Err(ConformanceError::InvalidHexDigit {
                line: 11,
                digit: 'g',
            })
        );
    }
}

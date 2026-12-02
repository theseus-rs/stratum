//! A tiny, dependency-free hex codec used to embed binary blobs in the text manifest.
//!
//! Bytes are encoded as lowercase, two characters per byte, with no separators. Decoding
//! accepts upper- or lowercase digits and rejects odd-length or non-hex input.

use crate::error::ErrorKind;
use alloc::string::String;
use alloc::vec::Vec;

/// Encodes `bytes` as a lowercase hex string (two characters per byte).
#[must_use]
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(nibble(byte >> 4));
        out.push(nibble(byte & 0x0F));
    }
    out
}

fn nibble(value: u8) -> char {
    match value {
        0..=9 => char::from(b'0' + value),
        _ => char::from(b'a' + (value - 10)),
    }
}

/// Decodes a hex string to bytes.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidHex`] if the input has an odd number of digits or contains a
/// character that is not a hexadecimal digit.
pub(crate) fn decode_hex(text: &str) -> Result<Vec<u8>, ErrorKind> {
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut bytes = text.bytes();
    while let Some(hi) = bytes.next() {
        let lo = bytes.next().ok_or(ErrorKind::InvalidHex)?;
        out.push((from_hex_digit(hi)? << 4) | from_hex_digit(lo)?);
    }
    Ok(out)
}

/// Decodes a hex string to bytes and interprets those bytes as UTF-8 text.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidHex`] for malformed hex and [`ErrorKind::InvalidUtf8`] if the
/// decoded bytes are not valid UTF-8.
pub(crate) fn decode_hex_str(text: &str) -> Result<String, ErrorKind> {
    let bytes = decode_hex(text)?;
    String::from_utf8(bytes).map_err(|_| ErrorKind::InvalidUtf8)
}

fn from_hex_digit(byte: u8) -> Result<u8, ErrorKind> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ErrorKind::InvalidHex),
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_hex, decode_hex_str, encode_hex};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;

    #[test]
    fn encode_covers_edge_bytes() {
        assert_eq!(encode_hex(&[0x00, 0xFF, 0x10, 0x0A]), "00ff100a");
        assert_eq!(encode_hex(&[]), "");
    }

    #[test]
    fn round_trips_through_decode() {
        let data = [0x00_u8, 0x01, 0x7F, 0x80, 0xFF, 0xAB];
        assert_eq!(decode_hex(&encode_hex(&data)).unwrap(), data);
    }

    #[test]
    fn decode_accepts_upper_and_lowercase() {
        assert_eq!(decode_hex("AaBbCc").unwrap(), [0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn decode_empty_is_empty() {
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn decode_rejects_odd_length() {
        assert_eq!(decode_hex("abc"), Err(ErrorKind::InvalidHex));
    }

    #[test]
    fn decode_rejects_non_hex_digit() {
        assert_eq!(decode_hex("zz"), Err(ErrorKind::InvalidHex));
    }

    #[test]
    fn decode_str_round_trips_text() {
        let encoded = encode_hex("héllo".as_bytes());
        assert_eq!(decode_hex_str(&encoded).unwrap(), "héllo");
    }

    #[test]
    fn decode_str_rejects_invalid_utf8() {
        assert_eq!(decode_hex_str("ff"), Err(ErrorKind::InvalidUtf8));
    }
}

//! Byte-exact comparison between expected and actual object output.
//!
//! Call [`compare_bytes`] to locate the first [`ByteMismatch`], [`render_mismatch`] or
//! [`render_mismatch_context`] to format it, or [`diff_report`] as a one-call convenience.

use alloc::format;
use alloc::string::String;

/// A description of the first position at which two byte streams differ.
///
/// When one stream is a prefix of the other, the differing side's byte is `None` and `offset`
/// equals the shorter stream's length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteMismatch {
    /// The byte offset of the first difference.
    pub offset: usize,
    /// The total length of the expected stream.
    pub expected_len: usize,
    /// The total length of the actual stream.
    pub actual_len: usize,
    /// The expected byte at `offset`, or `None` if the expected stream ended first.
    pub expected_byte: Option<u8>,
    /// The actual byte at `offset`, or `None` if the actual stream ended first.
    pub actual_byte: Option<u8>,
}

/// Compares two byte streams, returning the first mismatch or `None` if they are identical.
#[must_use]
pub fn compare_bytes(expected: &[u8], actual: &[u8]) -> Option<ByteMismatch> {
    let mut offset = 0;
    loop {
        match (expected.get(offset), actual.get(offset)) {
            (Some(e), Some(a)) if e == a => offset += 1,
            (None, None) => return None,
            (e, a) => {
                return Some(ByteMismatch {
                    offset,
                    expected_len: expected.len(),
                    actual_len: actual.len(),
                    expected_byte: e.copied(),
                    actual_byte: a.copied(),
                });
            }
        }
    }
}

/// Renders a [`ByteMismatch`] as a readable, single-line report.
#[must_use]
pub fn render_mismatch(mismatch: &ByteMismatch) -> String {
    format!(
        "byte mismatch at offset {}: expected {} (len {}), actual {} (len {})",
        mismatch.offset,
        describe_byte(mismatch.expected_byte),
        mismatch.expected_len,
        describe_byte(mismatch.actual_byte),
        mismatch.actual_len,
    )
}

/// Renders a [`ByteMismatch`] with hexdump context from both byte streams.
#[must_use]
pub fn render_mismatch_context(
    expected: &[u8],
    actual: &[u8],
    mismatch: &ByteMismatch,
    window: usize,
) -> String {
    let mut report = render_mismatch(mismatch);
    report.push('\n');
    report.push_str(&render_context_line(
        "expected",
        expected,
        mismatch.offset,
        window,
    ));
    report.push('\n');
    report.push_str(&render_context_line(
        "actual  ",
        actual,
        mismatch.offset,
        window,
    ));
    report
}

/// Returns a context-rich diff report, or `None` when the byte streams match.
#[must_use]
pub fn diff_report(expected: &[u8], actual: &[u8], window: usize) -> Option<String> {
    compare_bytes(expected, actual)
        .map(|mismatch| render_mismatch_context(expected, actual, &mismatch, window))
}

fn describe_byte(byte: Option<u8>) -> String {
    match byte {
        Some(value) => format!("0x{value:02x}"),
        None => String::from("<eof>"),
    }
}

fn render_context_line(label: &str, bytes: &[u8], offset: usize, window: usize) -> String {
    let (start, end) = context_bounds(bytes.len(), offset, window);
    let rendered_bytes = render_byte_span(bytes, start, end);
    let prefix = format!("{label} @0x{start:04x}: ");
    let marker_column = marker_column(start, end, offset);
    let mut line = format!("{prefix}{rendered_bytes}\n");
    push_spaces(&mut line, prefix.len().saturating_add(marker_column));
    let marker = format!("^^ offset 0x{offset:04x}");
    line.push_str(&marker);
    line
}

fn context_bounds(len: usize, offset: usize, window: usize) -> (usize, usize) {
    let start = offset.saturating_sub(window);
    let end = offset.saturating_add(window).saturating_add(1).min(len);
    (start.min(end), end)
}

fn render_byte_span(bytes: &[u8], start: usize, end: usize) -> String {
    let mut rendered = String::new();
    for byte in bytes.iter().skip(start).take(end.saturating_sub(start)) {
        if !rendered.is_empty() {
            rendered.push(' ');
        }
        let hex_byte = format!("{value:02x}", value = *byte);
        rendered.push_str(&hex_byte);
    }
    if rendered.is_empty() {
        String::from("<eof>")
    } else {
        rendered
    }
}

fn marker_column(start: usize, end: usize, offset: usize) -> usize {
    if offset < end {
        offset.saturating_sub(start).saturating_mul(3)
    } else {
        0
    }
}

fn push_spaces(out: &mut String, count: usize) {
    for _ in 0..count {
        out.push(' ');
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use super::{
        ByteMismatch, compare_bytes, diff_report, render_mismatch, render_mismatch_context,
    };

    #[test]
    fn equal_streams_have_no_mismatch() {
        assert_eq!(compare_bytes(&[1, 2, 3], &[1, 2, 3]), None);
        assert_eq!(compare_bytes(&[], &[]), None);
    }

    #[test]
    fn first_difference_is_reported() {
        assert_eq!(
            compare_bytes(&[1, 2, 3], &[1, 9, 3]),
            Some(ByteMismatch {
                offset: 1,
                expected_len: 3,
                actual_len: 3,
                expected_byte: Some(2),
                actual_byte: Some(9),
            })
        );
    }

    #[test]
    fn expected_shorter_reports_missing_expected_byte() {
        assert_eq!(
            compare_bytes(&[1, 2], &[1, 2, 3]),
            Some(ByteMismatch {
                offset: 2,
                expected_len: 2,
                actual_len: 3,
                expected_byte: None,
                actual_byte: Some(3),
            })
        );
    }

    #[test]
    fn actual_shorter_reports_missing_actual_byte() {
        assert_eq!(
            compare_bytes(&[1, 2, 3], &[1, 2]),
            Some(ByteMismatch {
                offset: 2,
                expected_len: 3,
                actual_len: 2,
                expected_byte: Some(3),
                actual_byte: None,
            })
        );
    }

    #[test]
    fn render_describes_bytes_and_eof() {
        let diff = ByteMismatch {
            offset: 1,
            expected_len: 3,
            actual_len: 3,
            expected_byte: Some(2),
            actual_byte: Some(9),
        };
        assert_eq!(
            render_mismatch(&diff),
            "byte mismatch at offset 1: expected 0x02 (len 3), actual 0x09 (len 3)"
        );
        let truncated = ByteMismatch {
            offset: 2,
            expected_len: 3,
            actual_len: 2,
            expected_byte: Some(3),
            actual_byte: None,
        };
        assert_eq!(
            render_mismatch(&truncated),
            "byte mismatch at offset 2: expected 0x03 (len 3), actual <eof> (len 2)"
        );
    }

    #[test]
    fn context_renders_middle_window() {
        let mismatch = ByteMismatch {
            offset: 2,
            expected_len: 5,
            actual_len: 5,
            expected_byte: Some(0x30),
            actual_byte: Some(0xff),
        };
        assert_eq!(
            render_mismatch_context(
                &[0x10, 0x20, 0x30, 0x40, 0x50],
                &[0x10, 0x20, 0xff, 0x40, 0x50],
                &mismatch,
                1
            ),
            concat!(
                "byte mismatch at offset 2: expected 0x30 (len 5), actual 0xff (len 5)\n",
                "expected @0x0001: 20 30 40\n",
                "                     ^^ offset 0x0002\n",
                "actual   @0x0001: 20 ff 40\n",
                "                     ^^ offset 0x0002",
            )
        );
    }

    #[test]
    fn context_renders_start_clamped_window() {
        let mismatch = ByteMismatch {
            offset: 0,
            expected_len: 3,
            actual_len: 3,
            expected_byte: Some(0x7f),
            actual_byte: Some(0x00),
        };
        assert_eq!(
            render_mismatch_context(&[0x7f, 0x45, 0x4c], &[0x00, 0x45, 0x4c], &mismatch, 2),
            concat!(
                "byte mismatch at offset 0: expected 0x7f (len 3), actual 0x00 (len 3)\n",
                "expected @0x0000: 7f 45 4c\n",
                "                  ^^ offset 0x0000\n",
                "actual   @0x0000: 00 45 4c\n",
                "                  ^^ offset 0x0000",
            )
        );
    }

    #[test]
    fn context_renders_eof_side() {
        let mismatch = ByteMismatch {
            offset: 2,
            expected_len: 2,
            actual_len: 3,
            expected_byte: None,
            actual_byte: Some(0x03),
        };
        assert_eq!(
            render_mismatch_context(&[0x01, 0x02], &[0x01, 0x02, 0x03], &mismatch, 0),
            concat!(
                "byte mismatch at offset 2: expected <eof> (len 2), actual 0x03 (len 3)\n",
                "expected @0x0002: <eof>\n",
                "                  ^^ offset 0x0002\n",
                "actual   @0x0002: 03\n",
                "                  ^^ offset 0x0002",
            )
        );
    }

    #[test]
    fn context_renders_zero_window() {
        let mismatch = ByteMismatch {
            offset: 1,
            expected_len: 3,
            actual_len: 3,
            expected_byte: Some(0x02),
            actual_byte: Some(0x09),
        };
        assert_eq!(
            render_mismatch_context(&[0x01, 0x02, 0x03], &[0x01, 0x09, 0x03], &mismatch, 0),
            concat!(
                "byte mismatch at offset 1: expected 0x02 (len 3), actual 0x09 (len 3)\n",
                "expected @0x0001: 02\n",
                "                  ^^ offset 0x0001\n",
                "actual   @0x0001: 09\n",
                "                  ^^ offset 0x0001",
            )
        );
    }

    #[test]
    fn diff_report_returns_none_for_equal_streams() {
        assert_eq!(diff_report(&[1, 2, 3], &[1, 2, 3], 2), None);
    }

    #[test]
    fn diff_report_returns_context_for_mismatch() {
        assert_eq!(
            diff_report(&[0xaa], &[0xbb], 1),
            Some(String::from(concat!(
                "byte mismatch at offset 0: expected 0xaa (len 1), actual 0xbb (len 1)\n",
                "expected @0x0000: aa\n",
                "                  ^^ offset 0x0000\n",
                "actual   @0x0000: bb\n",
                "                  ^^ offset 0x0000",
            )))
        );
    }
}

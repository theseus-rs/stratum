//! The manifest container plus its line-oriented text (de)serializer.
//!
//! # Format
//!
//! A manifest is a UTF-8 text document. Blank lines and lines beginning with `#` are ignored.
//! The document opens with two header fields and is followed by zero or more `[case]` blocks:
//!
//! ```text
//! # stratum gas golden manifest v1
//! binutils_version: <hex>
//! generated_by: <hex>
//!
//! [case]
//! name: <hex>
//! target: <hex>
//! flag: <hex>            # zero or more
//! kind: positive
//! source: <hex>
//! exit_code: 0
//! object: <hex>          # positive cases only
//!
//! [case]
//! name: <hex>
//! target: <hex>
//! kind: negative
//! source: <hex>
//! exit_code: 1
//! stderr_contains: <hex> # zero or more, negative cases only
//! ```
//!
//! Every textual value is hex-encoded so that arbitrary bytes (including newlines in `source`)
//! round-trip without escaping. `object` is hex-encoded binary; `exit_code` is plain decimal.

use crate::case::{CaseKind, Expectation, GoldenCase};
use crate::error::{Error, ErrorKind, Result};
use crate::hex::{decode_hex, decode_hex_str, encode_hex};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

/// A collection of golden cases plus the metadata describing how they were generated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// The exact `as --version` first line of the generating binutils.
    pub binutils_version: String,
    /// The exact oracle command used to generate the manifest.
    pub generated_by: String,
    /// The golden cases, in document order.
    pub cases: Vec<GoldenCase>,
}

/// Renders a [`Manifest`] to the line-oriented text format parsed by [`parse_manifest`].
#[must_use]
#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
pub fn render_manifest(manifest: &Manifest) -> String {
    let mut out = String::new();
    out.push_str("# stratum gas golden manifest v1\n");
    render_field(&mut out, "binutils_version", &manifest.binutils_version);
    render_field(&mut out, "generated_by", &manifest.generated_by);
    for case in &manifest.cases {
        out.push_str("\n[case]\n");
        render_field(&mut out, "name", &case.name);
        render_field(&mut out, "target", &case.target);
        for flag in &case.assembler_flags {
            render_field(&mut out, "flag", flag);
        }
        out.push_str(match case.kind {
            CaseKind::Positive => "kind: positive\n",
            CaseKind::Negative => "kind: negative\n",
        });
        render_field(&mut out, "source", &case.source);
        match &case.expected {
            Expectation::Positive { exit_code, object } => {
                let _ = writeln!(out, "exit_code: {exit_code}");
                let _ = writeln!(out, "object: {}", encode_hex(object));
            }
            Expectation::Negative {
                exit_code,
                stderr_contains,
            } => {
                let _ = writeln!(out, "exit_code: {exit_code}");
                for needle in stderr_contains {
                    render_field(&mut out, "stderr_contains", needle);
                }
            }
        }
    }
    out
}

#[expect(
    clippy::let_underscore_must_use,
    reason = "fmt::Write for String is infallible"
)]
fn render_field(out: &mut String, key: &str, value: &str) {
    let _ = writeln!(out, "{key}: {}", encode_hex(value.as_bytes()));
}

/// Parses a manifest from the text format produced by [`render_manifest`].
///
/// # Errors
///
/// Returns an [`Error`] (with the 1-based source line) for a malformed line, an unknown or
/// misplaced key, an invalid hex blob, a non-UTF-8 text field, an invalid `kind`/`exit_code`,
/// a missing required field, or a field that is invalid for the case kind.
pub fn parse_manifest(text: &str) -> Result<Manifest> {
    let mut binutils_version: Option<String> = None;
    let mut generated_by: Option<String> = None;
    let mut cases: Vec<GoldenCase> = Vec::new();
    let mut current: Option<CaseBuilder> = None;

    for (index, raw) in text.lines().enumerate() {
        let line_no = index + 1;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[case]" {
            if let Some(builder) = current.take() {
                cases.push(builder.finish()?);
            }
            current = Some(CaseBuilder::new(line_no));
            continue;
        }
        let (key, value) =
            split_kv(line).ok_or_else(|| Error::new(ErrorKind::MalformedLine, line_no))?;
        match current.as_mut() {
            Some(builder) => builder.apply(key, value, line_no)?,
            None => match key {
                "binutils_version" => binutils_version = Some(decode_text(value, line_no)?),
                "generated_by" => generated_by = Some(decode_text(value, line_no)?),
                _ => return Err(Error::new(ErrorKind::UnknownKey, line_no)),
            },
        }
    }
    if let Some(builder) = current.take() {
        cases.push(builder.finish()?);
    }

    Ok(Manifest {
        binutils_version: binutils_version
            .ok_or(Error::new(ErrorKind::MissingField("binutils_version"), 0))?,
        generated_by: generated_by.ok_or(Error::new(ErrorKind::MissingField("generated_by"), 0))?,
        cases,
    })
}

fn split_kv(line: &str) -> Option<(&str, &str)> {
    let (key, value) = line.split_once(':')?;
    Some((key.trim(), value.trim()))
}

fn decode_text(value: &str, line_no: usize) -> Result<String> {
    decode_hex_str(value).map_err(|kind| Error::new(kind, line_no))
}

fn decode_blob(value: &str, line_no: usize) -> Result<Vec<u8>> {
    decode_hex(value).map_err(|kind| Error::new(kind, line_no))
}

struct CaseBuilder {
    line: usize,
    name: Option<String>,
    target: Option<String>,
    flags: Vec<String>,
    kind: Option<CaseKind>,
    source: Option<String>,
    exit_code: Option<i32>,
    object: Option<Vec<u8>>,
    stderr_contains: Vec<String>,
}

impl CaseBuilder {
    fn new(line: usize) -> Self {
        Self {
            line,
            name: None,
            target: None,
            flags: Vec::new(),
            kind: None,
            source: None,
            exit_code: None,
            object: None,
            stderr_contains: Vec::new(),
        }
    }

    fn apply(&mut self, key: &str, value: &str, line_no: usize) -> Result<()> {
        match key {
            "name" => self.name = Some(decode_text(value, line_no)?),
            "target" => self.target = Some(decode_text(value, line_no)?),
            "flag" => self.flags.push(decode_text(value, line_no)?),
            "kind" => self.kind = Some(parse_kind(value, line_no)?),
            "source" => self.source = Some(decode_text(value, line_no)?),
            "exit_code" => self.exit_code = Some(parse_exit_code(value, line_no)?),
            "object" => self.object = Some(decode_blob(value, line_no)?),
            "stderr_contains" => self.stderr_contains.push(decode_text(value, line_no)?),
            _ => return Err(Error::new(ErrorKind::UnknownKey, line_no)),
        }
        Ok(())
    }

    fn finish(self) -> Result<GoldenCase> {
        let line = self.line;
        let name = self
            .name
            .ok_or_else(|| Error::new(ErrorKind::MissingField("name"), line))?;
        let target = self
            .target
            .ok_or_else(|| Error::new(ErrorKind::MissingField("target"), line))?;
        let kind = self
            .kind
            .ok_or_else(|| Error::new(ErrorKind::MissingField("kind"), line))?;
        let source = self
            .source
            .ok_or_else(|| Error::new(ErrorKind::MissingField("source"), line))?;
        let exit_code = self
            .exit_code
            .ok_or_else(|| Error::new(ErrorKind::MissingField("exit_code"), line))?;
        let expected = match kind {
            CaseKind::Positive => {
                if !self.stderr_contains.is_empty() {
                    return Err(Error::new(
                        ErrorKind::UnexpectedField("stderr_contains"),
                        line,
                    ));
                }
                let object = self
                    .object
                    .ok_or_else(|| Error::new(ErrorKind::MissingField("object"), line))?;
                Expectation::Positive { exit_code, object }
            }
            CaseKind::Negative => {
                if self.object.is_some() {
                    return Err(Error::new(ErrorKind::UnexpectedField("object"), line));
                }
                Expectation::Negative {
                    exit_code,
                    stderr_contains: self.stderr_contains,
                }
            }
        };
        Ok(GoldenCase {
            name,
            target,
            assembler_flags: self.flags,
            source,
            kind,
            expected,
        })
    }
}

fn parse_kind(value: &str, line_no: usize) -> Result<CaseKind> {
    match value {
        "positive" => Ok(CaseKind::Positive),
        "negative" => Ok(CaseKind::Negative),
        _ => Err(Error::new(ErrorKind::InvalidKind, line_no)),
    }
}

fn parse_exit_code(value: &str, line_no: usize) -> Result<i32> {
    value
        .parse::<i32>()
        .map_err(|_| Error::new(ErrorKind::InvalidExitCode, line_no))
}

#[cfg(test)]
mod tests {
    use super::{Manifest, parse_manifest, render_manifest};
    use crate::alloc_prelude::*;
    use crate::case::{CaseKind, Expectation, GoldenCase};
    use crate::error::ErrorKind;

    fn positive_case() -> GoldenCase {
        GoldenCase {
            name: String::from("nop"),
            target: String::from("x86_64-linux-gnu"),
            assembler_flags: vec![String::from("--64")],
            source: String::from(".text\n\tnop\n"),
            kind: CaseKind::Positive,
            expected: Expectation::Positive {
                exit_code: 0,
                object: vec![0x7F, 0x45, 0x4C, 0x46, 0x00, 0xFF],
            },
        }
    }

    fn negative_case() -> GoldenCase {
        GoldenCase {
            name: String::from("bad-directive"),
            target: String::from("x86_64-linux-gnu"),
            assembler_flags: Vec::new(),
            source: String::from(".bogus\n"),
            kind: CaseKind::Negative,
            expected: Expectation::Negative {
                exit_code: 1,
                stderr_contains: vec![String::from("Error:"), String::from("unknown pseudo-op")],
            },
        }
    }

    fn round_trip(manifest: &Manifest) {
        let rendered = render_manifest(manifest);
        let parsed = parse_manifest(&rendered).unwrap();
        assert_eq!(&parsed, manifest);
    }

    #[test]
    fn empty_manifest_round_trips() {
        round_trip(&Manifest {
            binutils_version: String::from("GNU assembler 2.47"),
            generated_by: String::from("scripts/gen-golden.sh"),
            cases: Vec::new(),
        });
    }

    #[test]
    fn multi_case_manifest_round_trips() {
        round_trip(&Manifest {
            binutils_version: String::from("GNU assembler 2.47"),
            generated_by: String::from("x86_64-linux-gnu-as --64"),
            cases: vec![positive_case(), negative_case()],
        });
    }

    #[test]
    fn rendered_output_is_human_inspectable() {
        let manifest = Manifest {
            binutils_version: String::from("v"),
            generated_by: String::from("g"),
            cases: vec![positive_case()],
        };
        let rendered = render_manifest(&manifest);
        assert!(rendered.starts_with("# stratum gas golden manifest v1\n"));
        assert!(rendered.contains("\n[case]\n"));
        assert!(rendered.contains("kind: positive\n"));
        assert!(rendered.contains("exit_code: 0\n"));
    }

    #[test]
    fn negative_exit_codes_round_trip() {
        round_trip(&Manifest {
            binutils_version: String::from("v"),
            generated_by: String::from("g"),
            cases: vec![GoldenCase {
                name: String::from("crash"),
                target: String::from("t"),
                assembler_flags: Vec::new(),
                source: String::from("x"),
                kind: CaseKind::Negative,
                expected: Expectation::Negative {
                    exit_code: -6,
                    stderr_contains: Vec::new(),
                },
            }],
        });
    }

    #[test]
    fn missing_header_fields_are_reported() {
        let err = parse_manifest("generated_by: 67\n").unwrap_err();
        assert_eq!(err.kind, ErrorKind::MissingField("binutils_version"));
        let err = parse_manifest("binutils_version: 76\n").unwrap_err();
        assert_eq!(err.kind, ErrorKind::MissingField("generated_by"));
    }

    #[test]
    fn malformed_line_is_reported_with_line_number() {
        let err = parse_manifest("binutils_version: 76\ngarbage\n").unwrap_err();
        assert_eq!(err.kind, ErrorKind::MalformedLine);
        assert_eq!(err.line, 2);
    }

    #[test]
    fn unknown_header_key_is_reported() {
        let err = parse_manifest("mystery: 00\n").unwrap_err();
        assert_eq!(err.kind, ErrorKind::UnknownKey);
    }

    #[test]
    fn unknown_case_key_is_reported() {
        let text = "binutils_version: 76\ngenerated_by: 67\n[case]\nmystery: 00\n";
        let err = parse_manifest(text).unwrap_err();
        assert_eq!(err.kind, ErrorKind::UnknownKey);
    }

    #[test]
    fn bad_hex_in_field_is_reported() {
        let text = "binutils_version: zz\n";
        let err = parse_manifest(text).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidHex);
    }

    #[test]
    fn bad_hex_in_object_is_reported() {
        let text = "binutils_version: 76\ngenerated_by: 67\n\
                    [case]\nname: 6e\ntarget: 74\nkind: positive\nsource: 78\n\
                    exit_code: 0\nobject: zz\n";
        let err = parse_manifest(text).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidHex);
    }

    #[test]
    fn invalid_kind_is_reported() {
        let text = "binutils_version: 76\ngenerated_by: 67\n[case]\nkind: sideways\n";
        let err = parse_manifest(text).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidKind);
    }

    #[test]
    fn invalid_exit_code_is_reported() {
        let text = "binutils_version: 76\ngenerated_by: 67\n[case]\nexit_code: huge\n";
        let err = parse_manifest(text).unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidExitCode);
    }

    #[test]
    fn truncated_case_missing_each_required_field() {
        let header = "binutils_version: 76\ngenerated_by: 67\n";
        let cases = [
            ("[case]\n", ErrorKind::MissingField("name")),
            ("[case]\nname: 6e\n", ErrorKind::MissingField("target")),
            (
                "[case]\nname: 6e\ntarget: 74\n",
                ErrorKind::MissingField("kind"),
            ),
            (
                "[case]\nname: 6e\ntarget: 74\nkind: positive\n",
                ErrorKind::MissingField("source"),
            ),
            (
                "[case]\nname: 6e\ntarget: 74\nkind: positive\nsource: 78\n",
                ErrorKind::MissingField("exit_code"),
            ),
            (
                "[case]\nname: 6e\ntarget: 74\nkind: positive\nsource: 78\nexit_code: 0\n",
                ErrorKind::MissingField("object"),
            ),
        ];
        for (body, expected) in cases {
            let err = parse_manifest(&format!("{header}{body}")).unwrap_err();
            assert_eq!(err.kind, expected);
        }
    }

    #[test]
    fn positive_case_rejects_stderr_contains() {
        let text = "binutils_version: 76\ngenerated_by: 67\n\
                    [case]\nname: 6e\ntarget: 74\nkind: positive\nsource: 78\n\
                    exit_code: 0\nstderr_contains: 41\n";
        let err = parse_manifest(text).unwrap_err();
        assert_eq!(err.kind, ErrorKind::UnexpectedField("stderr_contains"));
    }

    #[test]
    fn negative_case_rejects_object() {
        let text = "binutils_version: 76\ngenerated_by: 67\n\
                    [case]\nname: 6e\ntarget: 74\nkind: negative\nsource: 78\n\
                    exit_code: 1\nobject: 00\n";
        let err = parse_manifest(text).unwrap_err();
        assert_eq!(err.kind, ErrorKind::UnexpectedField("object"));
    }

    #[test]
    fn negative_case_without_needles_parses() {
        let text = "binutils_version: 76\ngenerated_by: 67\n\
                    [case]\nname: 6e\ntarget: 74\nkind: negative\nsource: 78\nexit_code: 1\n";
        let manifest = parse_manifest(text).unwrap();
        let case = manifest.cases.first().unwrap();
        assert_eq!(case.kind, CaseKind::Negative);
        assert_eq!(
            case.expected,
            Expectation::Negative {
                exit_code: 1,
                stderr_contains: Vec::new(),
            }
        );
    }
}

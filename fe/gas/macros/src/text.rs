//! Low-level text scanning shared by the macro engine.
//!
//! This module owns the routines that split source into logical statements and that pick apart
//! the leading label/mnemonic of a statement. It performs no source indexing: all slicing goes
//! through [`str::get`] and character iteration.

use alloc::string::String;
use alloc::vec::Vec;
use stratum_gas_lexer::{Syntax, logical_segments};

/// Returns `true` if `c` may begin a mnemonic or directive name.
#[must_use]
pub(crate) fn is_mnemonic_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '.'
}

/// Returns `true` if `c` may continue a mnemonic or directive name.
#[must_use]
pub(crate) fn is_mnemonic_continue(c: char) -> bool {
    is_mnemonic_start(c) || c.is_ascii_digit() || c == '$'
}

/// Returns `true` if `c` may begin a macro parameter name.
#[must_use]
pub(crate) fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

/// Returns `true` if `c` may continue a macro parameter name.
#[must_use]
pub(crate) fn is_ident_continue(c: char) -> bool {
    is_ident_start(c) || c.is_ascii_digit()
}

/// Returns the character at byte offset `i` in `s`, if any.
#[must_use]
pub(crate) fn char_at(s: &str, i: usize) -> Option<char> {
    s.get(i..).and_then(|rest| rest.chars().next())
}

/// Skips spaces and tabs (not newlines), returning the new byte offset.
#[must_use]
pub(crate) fn skip_blanks(s: &str, mut i: usize) -> usize {
    while let Some(c) = char_at(s, i) {
        if c == ' ' || c == '\t' || c == '\r' {
            i += c.len_utf8();
        } else {
            break;
        }
    }
    i
}

/// Returns the byte offset just past a macro parameter identifier starting at `i`, or `i` if no
/// identifier begins there.
#[must_use]
pub(crate) fn ident_end(s: &str, i: usize) -> usize {
    let Some(first) = char_at(s, i) else {
        return i;
    };
    if !is_ident_start(first) {
        return i;
    }
    let mut end = i + first.len_utf8();
    while let Some(c) = char_at(s, end) {
        if is_ident_continue(c) {
            end += c.len_utf8();
        } else {
            break;
        }
    }
    end
}

/// Returns the byte offset just past a mnemonic starting at `i`, or `i` if none begins there.
#[must_use]
fn mnemonic_end(s: &str, i: usize) -> usize {
    let Some(first) = char_at(s, i) else {
        return i;
    };
    if !is_mnemonic_start(first) {
        return i;
    }
    let mut end = i + first.len_utf8();
    while let Some(c) = char_at(s, end) {
        if is_mnemonic_continue(c) {
            end += c.len_utf8();
        } else {
            break;
        }
    }
    end
}

/// Splits `source` into logical statements.
///
/// A statement is terminated by a newline or an unquoted `;`. Statement terminators are not
/// included in the returned strings. String literals, `#`/`//` line comments, and `/* … */`
/// block comments are respected so that separators inside them do not split a statement.
#[must_use]
#[cfg(test)]
pub(crate) fn split_statements(source: &str) -> Vec<String> {
    split_statements_with_syntax(source, default_macro_syntax())
}

/// The historical macro-parser policy used by the backward-compatible entry points.
#[must_use]
pub(crate) const fn default_macro_syntax() -> Syntax {
    Syntax {
        slash_slash_comments: true,
        ..Syntax::gnu_default()
    }
}

/// Splits `source` using the target-specific comment and statement-separator policy.
#[must_use]
pub(crate) fn split_statements_with_syntax(source: &str, syntax: Syntax) -> Vec<String> {
    logical_segments(source, syntax)
        .map(|(segment, _, _)| String::from(without_statement_terminator(segment, syntax)))
        .collect()
}

fn without_statement_terminator(segment: &str, syntax: Syntax) -> &str {
    if let Some(body) = segment.strip_suffix('\n') {
        return body;
    }
    let Some((index, last)) = segment.char_indices().next_back() else {
        return segment;
    };
    if syntax.is_statement_separator(last) {
        segment.get(..index).unwrap_or("")
    } else {
        segment
    }
}

/// Removes a target line comment from directive/invocation operand text while respecting quotes.
#[must_use]
pub(crate) fn without_line_comment(text: &str, syntax: Syntax) -> &str {
    let mut quoted = false;
    let mut escaped = false;
    let mut index = 0;
    while let Some(ch) = char_at(text, index) {
        if quoted {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                quoted = false;
            }
            index += ch.len_utf8();
            continue;
        }
        if ch == '"' {
            quoted = true;
            index += ch.len_utf8();
            continue;
        }
        if ch == '\'' {
            index = gas_character_end(text, index);
            continue;
        }
        if syntax.comment_chars.contains(ch)
            || (syntax.slash_slash_comments && ch == '/' && char_at(text, index + 1) == Some('/'))
        {
            return text.get(..index).unwrap_or("");
        }
        index += ch.len_utf8();
    }
    text
}

/// Returns the byte offset after one GAS apostrophe character constant.
///
/// GAS accepts both `'x` and `'x'`. Escaped characters use the same octal/hex extent as the
/// lexer, and an escaped physical newline is part of the constant rather than a statement end.
pub(crate) fn gas_character_end(text: &str, start: usize) -> usize {
    let mut index = start.saturating_add(1);
    loop {
        let rest = text.get(index..).unwrap_or("");
        if rest.starts_with("\\\r\n") {
            index = index.saturating_add(3);
        } else if rest.starts_with("\\\n") {
            index = index.saturating_add(2);
        } else {
            break;
        }
    }

    let Some(ch) = char_at(text, index) else {
        return index;
    };
    if ch == '\\' {
        index = index.saturating_add(1);
        let Some(escape) = char_at(text, index) else {
            return index;
        };
        index = index.saturating_add(escape.len_utf8());
        if escape.is_digit(8) {
            for _ in 0..2 {
                let Some(digit) = char_at(text, index) else {
                    break;
                };
                if !digit.is_digit(8) {
                    break;
                }
                index = index.saturating_add(digit.len_utf8());
            }
        } else if matches!(escape, 'x' | 'X') {
            while let Some(digit) = char_at(text, index) {
                if !digit.is_ascii_hexdigit() {
                    break;
                }
                index = index.saturating_add(digit.len_utf8());
            }
        }
    } else {
        index = index.saturating_add(ch.len_utf8());
    }
    if char_at(text, index) == Some('\'') {
        index = index.saturating_add(1);
    }
    index
}

/// The leading structure of a statement: a label prefix, an optional mnemonic, and the rest.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Leading<'a> {
    /// Everything up to and including any leading `label:` markers.
    pub prefix: &'a str,
    /// The mnemonic or directive name, if the statement has one.
    pub mnemonic: Option<&'a str>,
    /// The remainder of the statement following the mnemonic.
    pub rest: &'a str,
}

/// Parses the leading label(s) and mnemonic of `stmt` using the historical macro syntax.
#[must_use]
#[cfg(test)]
pub(crate) fn split_leading(stmt: &str) -> Leading<'_> {
    split_leading_with_syntax(stmt, default_macro_syntax())
}

/// Parses the leading label(s) and mnemonic of `stmt` using `syntax`.
///
/// Complete block comments before a label or mnemonic are lexical trivia for recognition. They
/// remain part of [`Leading::prefix`], so consuming a macro directive or expanding an invocation
/// does not silently discard the original comment. Unterminated comments, quoted text, line
/// comments, and `/*` when block comments are disabled are not skipped.
#[must_use]
pub(crate) fn split_leading_with_syntax(stmt: &str, syntax: Syntax) -> Leading<'_> {
    let mut prefix_end = 0;
    loop {
        let Some((start, skipped_comment)) = skip_leading_block_comments(stmt, prefix_end, syntax)
        else {
            return Leading {
                prefix: stmt.get(..prefix_end).unwrap_or(""),
                mnemonic: None,
                rest: stmt.get(prefix_end..).unwrap_or(""),
            };
        };
        let recognized_prefix_end = if skipped_comment { start } else { prefix_end };
        let sym_end = mnemonic_end(stmt, start);
        if sym_end == start {
            return Leading {
                prefix: stmt.get(..recognized_prefix_end).unwrap_or(""),
                mnemonic: None,
                rest: stmt.get(recognized_prefix_end..).unwrap_or(""),
            };
        }
        let after = skip_blanks(stmt, sym_end);
        if char_at(stmt, after) == Some(':') {
            prefix_end = after + 1;
            continue;
        }
        return Leading {
            prefix: stmt.get(..recognized_prefix_end).unwrap_or(""),
            mnemonic: stmt.get(start..sym_end),
            rest: stmt.get(sym_end..).unwrap_or(""),
        };
    }
}

/// Skips blank-separated, complete block comments beginning at `start`.
///
/// The boolean reports whether at least one comment was skipped. `None` means a leading block
/// comment was unterminated, so no later text may be classified as a mnemonic.
fn skip_leading_block_comments(stmt: &str, start: usize, syntax: Syntax) -> Option<(usize, bool)> {
    let mut cursor = start;
    let mut skipped = false;
    loop {
        let candidate = skip_blanks(stmt, cursor);
        if !syntax.block_comments
            || !stmt
                .get(candidate..)
                .is_some_and(|rest| rest.starts_with("/*"))
        {
            return Some((candidate, skipped));
        }
        let body = stmt.get(candidate.saturating_add(2)..)?;
        let close = body.find("*/")?;
        cursor = candidate
            .checked_add(2)?
            .checked_add(close)?
            .checked_add(2)?;
        skipped = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alloc_prelude::*;

    #[test]
    fn classifier_predicates() {
        assert!(is_mnemonic_start('.'));
        assert!(is_mnemonic_start('_'));
        assert!(is_mnemonic_start('a'));
        assert!(!is_mnemonic_start('1'));
        assert!(is_mnemonic_continue('1'));
        assert!(is_mnemonic_continue('$'));
        assert!(!is_mnemonic_continue('-'));
        assert!(is_ident_start('a'));
        assert!(!is_ident_start('.'));
        assert!(is_ident_continue('9'));
        assert!(!is_ident_continue('$'));
    }

    #[test]
    fn char_at_and_skip_blanks() {
        assert_eq!(char_at("ab", 0), Some('a'));
        assert_eq!(char_at("ab", 5), None);
        assert_eq!(skip_blanks("  \tx", 0), 3);
        assert_eq!(skip_blanks("x", 0), 0);
    }

    #[test]
    fn ident_end_reads_names() {
        assert_eq!(ident_end("foo+", 0), 3);
        assert_eq!(ident_end("+foo", 0), 0);
        assert_eq!(ident_end("", 0), 0);
    }

    #[test]
    fn split_statements_on_newline_and_semicolon() {
        let stmts = split_statements("a\nb;c");
        assert_eq!(stmts, vec!["a".to_string(), "b".into(), "c".into()]);
    }

    #[test]
    fn split_statements_preserves_blank_lines() {
        let stmts = split_statements("a\n\nb");
        assert_eq!(stmts, vec!["a".to_string(), String::new(), "b".into()]);
    }

    #[test]
    fn split_statements_respects_strings_and_comments() {
        let stmts = split_statements("a \"x;y\" z\n# c;d\n/* p;q */ r");
        assert_eq!(
            stmts,
            vec![
                "a \"x;y\" z".to_string(),
                "# c;d".into(),
                "/* p;q */ r".into(),
            ]
        );
    }

    #[test]
    fn apostrophe_character_constants_hide_separators_and_comment_markers() {
        assert_eq!(
            split_statements(".byte ';\n.byte '#\n.byte ';'; .byte '#'"),
            [
                ".byte ';".to_string(),
                ".byte '#".into(),
                ".byte ';'".into(),
                " .byte '#'".into(),
            ]
        );
        assert_eq!(
            without_line_comment(" value='# # trailing", default_macro_syntax()),
            " value='# "
        );
    }

    #[test]
    fn apostrophe_character_constants_follow_gas_escape_extent() {
        assert_eq!(
            split_statements(".byte '\\073; .byte '\\x23; .byte 1"),
            [
                ".byte '\\073".to_string(),
                " .byte '\\x23".into(),
                " .byte 1".into(),
            ]
        );
        assert_eq!(gas_character_end("'é;", 0), "'é".len());
    }

    #[test]
    fn character_scanner_handles_continuations_and_truncated_escapes() {
        assert_eq!(without_statement_terminator("", default_macro_syntax()), "");
        for (text, expected) in [
            ("'\\\r\nx'", 6),
            ("'\\\nx'", 5),
            ("'", 1),
            ("'\\", 2),
            ("'\\1", 3),
            ("'\\18", 3),
            ("'\\123'", 6),
            ("'\\xg", 3),
            ("'\\x2f", 5),
            ("'\\x2f'", 6),
            ("'\\q'", 4),
            ("'a'", 3),
        ] {
            assert_eq!(gas_character_end(text, 0), expected, "text: {text:?}");
        }
    }

    #[test]
    fn split_statements_handles_escapes_and_slashes() {
        let stmts = split_statements("a \"x\\\"y\"\nb // c;d\n");
        assert_eq!(stmts, vec!["a \"x\\\"y\"".to_string(), "b // c;d".into()]);
    }

    #[test]
    fn target_syntax_distinguishes_arm_immediates_from_comments() {
        let syntax = Syntax {
            comment_chars: "@",
            line_comment_chars: "#",
            ..Syntax::gnu_default()
        };
        assert_eq!(
            split_statements_with_syntax("mov r0,#1; mov r1,#2 @ tail; ignored", syntax),
            ["mov r0,#1".to_string(), " mov r1,#2 @ tail; ignored".into()]
        );
        assert_eq!(without_line_comment(" value @ comment", syntax), " value ");
        assert_eq!(
            without_line_comment(" \"@ value\" @ comment", syntax),
            " \"@ value\" "
        );
        assert_eq!(
            without_line_comment(" \"escaped \\\" @ value\" @ comment", syntax),
            " \"escaped \\\" @ value\" "
        );

        let aarch64 = Syntax {
            comment_chars: "",
            line_comment_chars: "#",
            slash_slash_comments: true,
            ..Syntax::gnu_default()
        };
        assert_eq!(
            split_statements_with_syntax("nop; # comment ; .macro hidden\n", aarch64),
            ["nop".to_string(), " # comment ; .macro hidden".into()]
        );
    }

    #[test]
    fn split_statements_string_escape_at_eof() {
        let stmts = split_statements("\"ab\\");
        assert_eq!(stmts, vec!["\"ab\\".to_string()]);
    }

    #[test]
    fn split_leading_plain_mnemonic() {
        let lead = split_leading("  nop  x, y");
        assert_eq!(lead.prefix, "");
        assert_eq!(lead.mnemonic, Some("nop"));
        assert_eq!(lead.rest, "  x, y");
    }

    #[test]
    fn split_leading_with_label() {
        let lead = split_leading("foo: bar 1");
        assert_eq!(lead.prefix, "foo:");
        assert_eq!(lead.mnemonic, Some("bar"));
        assert_eq!(lead.rest, " 1");
    }

    #[test]
    fn split_leading_skips_complete_block_comments_without_discarding_them() {
        for (source, mnemonic) in [
            ("/* lead */ .macro m", ".macro"),
            ("/* first */ /* second */ .rept 1", ".rept"),
            ("/* first\nsecond */ .irp value,1", ".irp"),
            ("label: /* lead */ .irpc value,a", ".irpc"),
            ("/* lead */ label: .endm", ".endm"),
            ("/* lead */ nop", "nop"),
        ] {
            let lead = split_leading(source);
            assert!(lead.prefix.contains("/*"), "source: {source}");
            assert_eq!(lead.mnemonic, Some(mnemonic), "source: {source}");
        }
        let lead = split_leading("/* lead */ label: .endm");
        assert_eq!(lead.prefix, "/* lead */ label:");
        assert_eq!(lead.mnemonic, Some(".endm"));
    }

    #[test]
    fn split_leading_skips_only_lexical_block_comments() {
        for source in [
            "\"/* quoted */\" .macro m",
            "// /* line */ .macro m",
            "/* unterminated .macro m",
        ] {
            assert_eq!(split_leading(source).mnemonic, None, "source: {source}");
        }

        let disabled = Syntax {
            block_comments: false,
            ..default_macro_syntax()
        };
        assert_eq!(
            split_leading_with_syntax("/* ordinary */ .macro m", disabled).mnemonic,
            None
        );
    }

    #[test]
    fn split_leading_label_only() {
        let lead = split_leading("foo:");
        assert_eq!(lead.prefix, "foo:");
        assert_eq!(lead.mnemonic, None);
    }

    #[test]
    fn split_leading_empty_and_symbolless() {
        let lead = split_leading("   ");
        assert_eq!(lead.mnemonic, None);
        let lead = split_leading("1234");
        assert_eq!(lead.mnemonic, None);
        assert_eq!(lead.rest, "1234");
        assert_eq!(skip_blanks("\rfoo", 0), 1);
    }
}

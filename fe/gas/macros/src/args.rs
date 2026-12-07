//! Macro-invocation argument scanning.
//!
//! [`scan_with_syntax_budgeted_observing`] tokenizes an argument string into [`RawArg`] values,
//! honouring GAS quoting rules:
//! `"…"`, `(…)`, and `[…]` in ordinary mode, and `<…>`, the `!` escape, and `%expr` evaluation
//! in altmacro mode. Arguments are separated by commas or blanks, and an empty argument may be
//! produced by a leading or doubled comma.

use crate::error::{Error, ErrorKind, Result, expansion_limit_from_reserve};
#[cfg(test)]
use crate::text::default_macro_syntax;
use crate::text::{char_at, gas_character_end, ident_end, skip_blanks};
use alloc::borrow::Cow;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use stratum_diagnostics::FileId;
use stratum_gas_expr::{EvalWarning, eval_with_warnings, parse_one};
use stratum_gas_lexer::{Syntax, TokenKind, lex};

/// Work charged for retaining one argument entry independently of its source text.
///
/// Invocation text is charged separately by the engine. Charging the complete entry here keeps
/// comma-heavy input from amplifying a small source buffer into an unbounded `Vec<RawArg>`.
pub(crate) const RAW_ARG_STORAGE_WORK: usize = size_of::<RawArg>();

/// Replaces lexical block comments with equal-length ASCII whitespace.
///
/// Keeping the byte length unchanged is important for [`RawArg::offset`]: varargs are sliced from
/// the caller's original operand text after scanning. Quoted strings, GAS apostrophe character
/// constants, and text after a target line comment are left untouched.
pub(crate) fn block_comments_as_blanks(text: &str, syntax: Syntax) -> Result<Cow<'_, str>> {
    if !syntax.block_comments {
        return Ok(Cow::Borrowed(text));
    }

    let mut output = None;
    let mut copied_through = 0;
    let mut index = 0;
    let mut quoted = false;
    let mut escaped = false;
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
            break;
        }
        if ch != '/' || char_at(text, index + 1) != Some('*') {
            index += ch.len_utf8();
            continue;
        }

        let comment_start = index;
        index += 2;
        loop {
            let Some(comment_ch) = char_at(text, index) else {
                return Err(Error::new(ErrorKind::UnterminatedQuote));
            };
            index += comment_ch.len_utf8();
            if comment_ch == '*' && char_at(text, index) == Some('/') {
                index += 1;
                break;
            }
        }

        let out = if let Some(out) = output.as_mut() {
            out
        } else {
            let mut out = String::new();
            out.try_reserve_exact(text.len())
                .map_err(expansion_limit_from_reserve)?;
            output.insert(out)
        };
        out.push_str(text.get(copied_through..comment_start).unwrap_or(""));
        out.extend(core::iter::repeat_n(' ', index - comment_start));
        copied_through = index;
    }

    if let Some(mut output) = output {
        output.push_str(text.get(copied_through..).unwrap_or(""));
        debug_assert_eq!(output.len(), text.len());
        Ok(Cow::Owned(output))
    } else {
        Ok(Cow::Borrowed(text))
    }
}

/// One scanned macro argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RawArg {
    /// Byte offset in the source argument string where this argument began.
    pub offset: usize,
    /// The keyword name, if the argument was written `name=value`.
    pub key: Option<String>,
    /// The argument value, with quoting removed and `%expr` evaluated.
    pub value: String,
}

/// Scans `s` into a list of arguments.
///
/// # Errors
///
/// Returns [`ErrorKind::UnterminatedQuote`] for an unclosed quote and
/// [`ErrorKind::InvalidExpression`] for a `%expr` that does not evaluate.
#[cfg(test)]
pub(crate) fn scan(s: &str, altmacro: bool) -> Result<Vec<RawArg>> {
    scan_with_syntax(s, altmacro, default_macro_syntax())
}

/// Scans arguments using the target-specific comment policy in `syntax`.
#[cfg(test)]
pub(crate) fn scan_with_syntax(s: &str, altmacro: bool, syntax: Syntax) -> Result<Vec<RawArg>> {
    let mut work_remaining = usize::MAX;
    scan_with_syntax_budgeted(s, altmacro, syntax, &mut work_remaining, 0)
}

/// Scans arguments while incrementally charging retained entries and caller-defined work.
///
/// `extra_work_per_arg` accounts for work performed after scanning, such as a formal-parameter
/// lookup. The budget is debited before reserving or constructing each entry, and remains debited
/// if a later allocation or parse fails so repeatedly retrying malformed input cannot evade it.
#[cfg(test)]
pub(crate) fn scan_with_syntax_budgeted(
    s: &str,
    altmacro: bool,
    syntax: Syntax,
    work_remaining: &mut usize,
    extra_work_per_arg: usize,
) -> Result<Vec<RawArg>> {
    scan_with_syntax_budgeted_observing(
        s,
        altmacro,
        syntax,
        work_remaining,
        extra_work_per_arg,
        &no_symbols,
        &mut |_, _, _| {},
    )
}

/// Scans arguments while reporting recoverable `%expr` evaluator warnings.
pub(crate) fn scan_with_syntax_budgeted_observing(
    s: &str,
    altmacro: bool,
    syntax: Syntax,
    work_remaining: &mut usize,
    extra_work_per_arg: usize,
    resolve: &dyn Fn(&str) -> Option<i128>,
    warn: &mut dyn FnMut(EvalWarning, usize, usize),
) -> Result<Vec<RawArg>> {
    let normalized = block_comments_as_blanks(s, syntax)?;
    let s = normalized.as_ref();
    let mut args = Vec::new();
    let mut i = 0;
    loop {
        i = skip_blanks(s, i);
        let Some(c) = char_at(s, i) else {
            break;
        };
        if is_comment_start(s, i, syntax) {
            break;
        }
        reserve_argument(&mut args, work_remaining, extra_work_per_arg)?;
        if c == ',' {
            args.push(RawArg {
                offset: i,
                key: None,
                value: String::new(),
            });
            i += 1;
            continue;
        }
        let (arg, next) = read_one_arg(s, i, altmacro, syntax, resolve, warn)?;
        args.push(arg);
        i = skip_blanks(s, next);
        if char_at(s, i) == Some(',') {
            i += 1;
        }
    }
    Ok(args)
}

/// Charges and fallibly reserves storage before one argument is materialized.
fn reserve_argument(
    args: &mut Vec<RawArg>,
    work_remaining: &mut usize,
    extra_work_per_arg: usize,
) -> Result<()> {
    let work = RAW_ARG_STORAGE_WORK
        .checked_add(extra_work_per_arg)
        .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
    *work_remaining = work_remaining
        .checked_sub(work)
        .ok_or_else(|| Error::new(ErrorKind::ExpansionLimit))?;
    reserve_argument_entries(args, 1)
}

fn reserve_argument_entries(args: &mut Vec<RawArg>, additional: usize) -> Result<()> {
    args.try_reserve(additional)
        .map_err(expansion_limit_from_reserve)
}

/// Reads a single keyword-or-positional argument starting at `start`.
fn read_one_arg(
    s: &str,
    start: usize,
    altmacro: bool,
    syntax: Syntax,
    resolve: &dyn Fn(&str) -> Option<i128>,
    warn: &mut dyn FnMut(EvalWarning, usize, usize),
) -> Result<(RawArg, usize)> {
    let mut i = start;
    let mut key = None;
    if !altmacro {
        let id_end = ident_end(s, i);
        if id_end > i && char_at(s, id_end) == Some('=') {
            key = Some(s.get(i..id_end).unwrap_or("").to_string());
            i = id_end + 1;
        }
    }
    let (value, next, expression_start) = read_value(s, i, altmacro, syntax)?;
    let value = if let Some(expr_start) = expression_start {
        let evaluated = eval_expr_with_symbols(&value, syntax, resolve, &mut |kind| {
            warn(kind, expr_start, next);
        })?;
        format!("{evaluated}")
    } else {
        value
    };
    Ok((
        RawArg {
            offset: start,
            key,
            value,
        },
        next,
    ))
}

/// Reads an argument value, returning the value, the next index, and whether it is a `%expr`.
fn read_value(
    s: &str,
    mut i: usize,
    altmacro: bool,
    syntax: Syntax,
) -> Result<(String, usize, Option<usize>)> {
    let mut out = String::new();
    let expression_start = if altmacro && char_at(s, i) == Some('%') {
        i += 1;
        Some(i)
    } else {
        None
    };
    while let Some(c) = char_at(s, i) {
        if c == ',' || c.is_whitespace() {
            break;
        }
        if is_comment_start(s, i, syntax) {
            break;
        }
        if c == '"' {
            let (text, next) = read_dquote(s, i)?;
            out.push_str(&text);
            i = next;
        } else if altmacro && c == '<' {
            let (text, next) = read_angle(s, i)?;
            out.push_str(&text);
            i = next;
        } else if altmacro && c == '!' {
            match char_at(s, i + 1) {
                Some(n) => {
                    out.push(n);
                    i += 1 + n.len_utf8();
                }
                None => i += 1,
            }
        } else if !altmacro && (c == '(' || c == '[') {
            let (text, next) = read_bracket(s, i)?;
            out.push_str(&text);
            i = next;
        } else {
            out.push(c);
            i += c.len_utf8();
        }
    }
    Ok((out, i, expression_start))
}

fn is_comment_start(s: &str, index: usize, syntax: Syntax) -> bool {
    let ch = char_at(s, index).unwrap_or('\0');
    syntax.comment_chars.contains(ch)
        || (syntax.slash_slash_comments && ch == '/' && char_at(s, index + 1) == Some('/'))
}

/// Reads a `"…"` string starting at `start`, stripping the quotes and resolving `""` and `\"`.
fn read_dquote(src: &str, start: usize) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut pos = start + 1;
    loop {
        let Some(ch) = char_at(src, pos) else {
            return Err(Error::new(ErrorKind::UnterminatedQuote));
        };
        if ch == '\\' {
            let Some(nxt) = char_at(src, pos + 1) else {
                return Err(Error::new(ErrorKind::UnterminatedQuote));
            };
            if nxt == '"' {
                out.push('"');
            } else {
                out.push('\\');
                out.push(nxt);
            }
            pos += 1 + nxt.len_utf8();
        } else if ch == '"' {
            if char_at(src, pos + 1) == Some('"') {
                out.push('"');
                pos += 2;
            } else {
                return Ok((out, pos + 1));
            }
        } else {
            out.push(ch);
            pos += ch.len_utf8();
        }
    }
}

/// Reads a `(…)` or `[…]` group starting at `i`, keeping the delimiters in the value.
fn read_bracket(s: &str, i: usize) -> Result<(String, usize)> {
    let open = char_at(s, i).unwrap_or('(');
    let close = if open == '(' { ')' } else { ']' };
    let mut out = String::new();
    let mut depth = 0i32;
    let mut j = i;
    loop {
        let Some(c) = char_at(s, j) else {
            return Err(Error::new(ErrorKind::UnterminatedQuote));
        };
        out.push(c);
        j += c.len_utf8();
        if c == open {
            depth += 1;
        } else if c == close {
            depth -= 1;
            if depth == 0 {
                return Ok((out, j));
            }
        }
    }
}

/// Reads a `<…>` altmacro group starting at `start`, stripping delimiters and `!` escapes.
fn read_angle(src: &str, start: usize) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut depth = 1i32;
    let mut pos = start + 1;
    loop {
        let Some(ch) = char_at(src, pos) else {
            return Err(Error::new(ErrorKind::UnterminatedQuote));
        };
        if ch == '!' {
            let Some(nxt) = char_at(src, pos + 1) else {
                return Err(Error::new(ErrorKind::UnterminatedQuote));
            };
            out.push(nxt);
            pos += 1 + nxt.len_utf8();
        } else if ch == '<' {
            depth += 1;
            out.push(ch);
            pos += 1;
        } else if ch == '>' {
            depth -= 1;
            if depth == 0 {
                return Ok((out, pos + 1));
            }
            out.push(ch);
            pos += 1;
        } else {
            out.push(ch);
            pos += ch.len_utf8();
        }
    }
}

/// Resolves symbols for `%expr`/`.rept` evaluation: nothing is known, so every symbol is `None`.
#[inline(never)]
pub(crate) fn no_symbols(_name: &str) -> Option<i128> {
    None
}

/// Evaluates `text` as a constant GAS expression.
///
/// # Errors
///
/// Returns [`ErrorKind::InvalidExpression`] if `text` does not lex, parse, or fold to a constant.
#[cfg(test)]
pub(crate) fn eval_expr(text: &str) -> Result<i128> {
    eval_expr_with_syntax(text, default_macro_syntax(), &mut |_| {})
}

/// Evaluates a macro expression with the target's lexical policy.
#[cfg(test)]
pub(crate) fn eval_expr_with_syntax(
    text: &str,
    syntax: Syntax,
    warn: &mut dyn FnMut(EvalWarning),
) -> Result<i128> {
    eval_expr_with_symbols(text, syntax, &no_symbols, warn)
}

pub(crate) fn eval_expr_with_symbols(
    text: &str,
    syntax: Syntax,
    resolve: &dyn Fn(&str) -> Option<i128>,
    warn: &mut dyn FnMut(EvalWarning),
) -> Result<i128> {
    let file = FileId::from_raw(0);
    let tokens = lex(text, file, syntax).map_err(|_| Error::new(ErrorKind::InvalidExpression))?;
    let (expr, consumed) =
        parse_one(&tokens, text, file).map_err(|_| Error::new(ErrorKind::InvalidExpression))?;
    if tokens
        .get(consumed..)
        .is_none_or(|trailing| trailing.iter().all(is_expression_trivia))
    {
        eval_with_warnings(&expr, resolve, warn)
            .ok_or_else(|| Error::new(ErrorKind::InvalidExpression))
    } else {
        Err(Error::new(ErrorKind::InvalidExpression))
    }
}

fn is_expression_trivia(token: &stratum_gas_lexer::Token) -> bool {
    matches!(token.kind, TokenKind::Newline | TokenKind::Eof)
}

#[cfg(test)]
mod tests {
    use super::{
        RAW_ARG_STORAGE_WORK, RawArg, block_comments_as_blanks, eval_expr, eval_expr_with_syntax,
        read_angle, read_bracket, read_dquote, reserve_argument_entries, scan, scan_with_syntax,
        scan_with_syntax_budgeted, scan_with_syntax_budgeted_observing,
    };
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use stratum_gas_expr::EvalWarning;
    use stratum_gas_lexer::Syntax;

    fn val(args: &[RawArg], i: usize) -> &str {
        args.get(i).map_or("", |a| a.value.as_str())
    }

    fn key(args: &[RawArg], i: usize) -> Option<&str> {
        args.get(i).and_then(|a| a.key.as_deref())
    }

    #[test]
    fn scans_positional_and_keyword() {
        let args = scan("9, to=17", false).unwrap();
        assert_eq!(args.len(), 2);
        assert_eq!(key(&args, 0), None);
        assert_eq!(val(&args, 0), "9");
        assert_eq!(key(&args, 1), Some("to"));
        assert_eq!(val(&args, 1), "17");
    }

    #[test]
    fn scans_space_separated() {
        let args = scan("a b c", false).unwrap();
        let values: Vec<_> = args.iter().map(|a| a.value.clone()).collect();
        assert_eq!(values, vec!["a", "b", "c"]);
    }

    #[test]
    fn leading_and_doubled_comma_make_empty_args() {
        let args = scan(",b", false).unwrap();
        assert_eq!(args.len(), 2);
        assert_eq!(val(&args, 0), "");
        assert_eq!(val(&args, 1), "b");
        let args = scan("a,,b", false).unwrap();
        assert_eq!(args.len(), 3);
        assert_eq!(val(&args, 1), "");
    }

    #[test]
    fn trailing_comma_and_blank_input() {
        assert_eq!(scan("a,", false).unwrap().len(), 1);
        assert_eq!(scan("   ", false).unwrap(), []);
    }

    #[test]
    fn budgeted_scan_accepts_the_exact_entry_boundary() {
        const EXTRA_WORK: usize = 3;
        let mut remaining = (RAW_ARG_STORAGE_WORK + EXTRA_WORK) * 3;
        let args = scan_with_syntax_budgeted(
            "a,b,c",
            false,
            Syntax::gnu_default(),
            &mut remaining,
            EXTRA_WORK,
        )
        .unwrap();
        assert_eq!(args.len(), 3);
        assert_eq!(remaining, 0);
    }

    #[test]
    fn budgeted_scan_rejects_before_an_over_budget_entry() {
        const EXTRA_WORK: usize = 3;
        let entry_work = RAW_ARG_STORAGE_WORK + EXTRA_WORK;
        let mut remaining = entry_work * 3 - 1;
        let error = scan_with_syntax_budgeted(
            "a,b,c",
            false,
            Syntax::gnu_default(),
            &mut remaining,
            EXTRA_WORK,
        )
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
        assert_eq!(remaining, entry_work - 1);
    }

    #[test]
    fn raw_argument_reservation_failure_is_an_expansion_limit() {
        let mut args = Vec::new();
        let error = reserve_argument_entries(&mut args, usize::MAX).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ExpansionLimit);
        assert_eq!(args, []);
    }

    #[test]
    fn comment_terminates_scanning() {
        assert_eq!(scan("a # rest", false).unwrap().len(), 1);
        assert_eq!(scan("a // rest", false).unwrap().len(), 1);
    }

    #[test]
    fn comment_inside_value_terminates_value() {
        let args = scan("foo#bar", false).unwrap();
        assert_eq!(args.len(), 1);
        assert_eq!(val(&args, 0), "foo");
        let args = scan("foo//bar", false).unwrap();
        assert_eq!(val(&args, 0), "foo");
    }

    #[test]
    fn block_comments_are_whitespace_without_shifting_argument_offsets() {
        let source = "first/* one\nstill one */second, \"/* literal */\"";
        let args = scan(source, false).unwrap();
        assert_eq!(args.len(), 3);
        assert_eq!(val(&args, 0), "first");
        assert_eq!(val(&args, 1), "second");
        assert_eq!(val(&args, 2), "/* literal */");
        assert_eq!(args.get(1).map(|arg| arg.offset), source.find("second"));

        let normalized = block_comments_as_blanks(source, Syntax::gnu_default()).unwrap();
        assert_eq!(normalized.len(), source.len());
        assert!(normalized.contains("\"/* literal */\""));
        assert!(!normalized.contains("still one"));
    }

    #[test]
    fn block_comment_normalization_respects_escapes_and_character_constants() {
        let syntax = Syntax::gnu_default();
        let source = "\"escaped \\\" /* string text */\" 'x/* comment */tail";
        let normalized = block_comments_as_blanks(source, syntax).unwrap();
        assert!(normalized.starts_with("\"escaped \\\" /* string text */\" 'x"));
        assert!(normalized.ends_with("tail"));
        assert!(!normalized.contains("comment"));
        assert_eq!(normalized.len(), source.len());

        let error = block_comments_as_blanks("value /* unterminated", syntax).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnterminatedQuote);
    }

    #[test]
    fn disabled_block_comment_policy_preserves_slash_star_text() {
        let syntax = Syntax {
            block_comments: false,
            ..Syntax::gnu_default()
        };
        let args = scan_with_syntax("a/*not-comment*/b", false, syntax).unwrap();
        assert_eq!(val(&args, 0), "a/*not-comment*/b");
    }

    #[test]
    fn target_comment_policy_preserves_arm_immediates() {
        let arm = Syntax {
            comment_chars: "@",
            line_comment_chars: "#",
            ..Syntax::gnu_default()
        };
        let args = scan_with_syntax("#1, r0 @ comment", false, arm).unwrap();
        assert_eq!(val(&args, 0), "#1");
        assert_eq!(val(&args, 1), "r0");

        let aarch64 = Syntax {
            comment_chars: "",
            line_comment_chars: "#",
            slash_slash_comments: true,
            ..Syntax::gnu_default()
        };
        assert_eq!(
            eval_expr_with_syntax("3/0 // comment", aarch64, &mut |_| {}).unwrap(),
            3
        );
    }

    #[test]
    fn quoted_arguments_strip_and_group() {
        let args = scan("\"x, y\", (a b), [c d]", false).unwrap();
        assert_eq!(val(&args, 0), "x, y");
        assert_eq!(val(&args, 1), "(a b)");
        assert_eq!(val(&args, 2), "[c d]");
    }

    #[test]
    fn dquote_escapes_and_doubling() {
        assert_eq!(read_dquote("\"a\"\"b\"x", 0).unwrap().0, "a\"b");
        assert_eq!(read_dquote("\"a\\\"b\"", 0).unwrap().0, "a\"b");
        assert_eq!(read_dquote("\"a\\nb\"", 0).unwrap().0, "a\\nb");
    }

    #[test]
    fn dquote_unterminated() {
        assert_eq!(
            read_dquote("\"abc", 0).unwrap_err().kind(),
            ErrorKind::UnterminatedQuote
        );
        assert_eq!(
            read_dquote("\"abc\\", 0).unwrap_err().kind(),
            ErrorKind::UnterminatedQuote
        );
    }

    #[test]
    fn bracket_unterminated() {
        assert_eq!(
            read_bracket("(a b", 0).unwrap_err().kind(),
            ErrorKind::UnterminatedQuote
        );
        assert_eq!(read_bracket("(a(b)c)", 0).unwrap().0, "(a(b)c)");
    }

    #[test]
    fn altmacro_angle_escapes_and_nesting() {
        let args = scan("<4.3 !> 5.4!!>", true).unwrap();
        assert_eq!(val(&args, 0), "4.3 > 5.4!");
        assert_eq!(read_angle("<a<b>c>", 0).unwrap().0, "a<b>c");
    }

    #[test]
    fn altmacro_angle_unterminated() {
        assert_eq!(
            read_angle("<abc", 0).unwrap_err().kind(),
            ErrorKind::UnterminatedQuote
        );
        assert_eq!(
            read_angle("<ab!", 0).unwrap_err().kind(),
            ErrorKind::UnterminatedQuote
        );
    }

    #[test]
    fn altmacro_bang_escape_at_top_level() {
        let args = scan("a!,b", true).unwrap();
        assert_eq!(val(&args, 0), "a,b");
        let args = scan("a!", true).unwrap();
        assert_eq!(val(&args, 0), "a");
    }

    #[test]
    fn altmacro_percent_expression() {
        let args = scan("%1+2, %4*5", true).unwrap();
        assert_eq!(val(&args, 0), "3");
        assert_eq!(val(&args, 1), "20");
        assert_eq!(val(&scan("%7/0", true).unwrap(), 0), "7");
    }

    #[test]
    fn altmacro_percent_expression_reports_warning_and_gnu_value() {
        let mut work = usize::MAX;
        let mut warnings = Vec::new();
        let args = scan_with_syntax_budgeted_observing(
            "before, %7/0, after",
            true,
            Syntax::gnu_default(),
            &mut work,
            0,
            &super::no_symbols,
            &mut |kind, start, end| warnings.push((kind, start, end)),
        )
        .unwrap();
        assert_eq!(val(&args, 1), "7");
        assert_eq!(warnings, [(EvalWarning::DivideByZero, 9, 12)]);
    }

    #[test]
    fn altmacro_does_not_parse_keywords() {
        let args = scan("to=17", true).unwrap();
        assert_eq!(key(&args, 0), None);
        assert_eq!(val(&args, 0), "to=17");
    }

    #[test]
    fn eval_expr_ok_and_errors() {
        assert_eq!(eval_expr("1 + 2 * 3").unwrap(), 7);
        assert_eq!(
            eval_expr("").unwrap_err().kind(),
            ErrorKind::InvalidExpression
        );
        assert_eq!(
            eval_expr("undefined_symbol").unwrap_err().kind(),
            ErrorKind::InvalidExpression
        );
        assert_eq!(
            eval_expr("1 +").unwrap_err().kind(),
            ErrorKind::InvalidExpression
        );
        assert_eq!(
            eval_expr("\"unterminated").unwrap_err().kind(),
            ErrorKind::InvalidExpression
        );
        assert_eq!(
            eval_expr("1 junk").unwrap_err().kind(),
            ErrorKind::InvalidExpression
        );
        assert_eq!(eval_expr("1\n").unwrap(), 1);
    }

    #[test]
    fn expression_evaluation_reports_recoverable_warnings() {
        assert_eq!(eval_expr("5/0").unwrap(), 5);
        let mut warnings = Vec::new();
        let value = eval_expr_with_syntax("7/0", Syntax::gnu_default(), &mut |warning| {
            warnings.push(warning);
        })
        .unwrap();
        assert_eq!(value, 7);
        assert_eq!(warnings, [EvalWarning::DivideByZero]);

        let mut args = Vec::new();
        let mut work = usize::MAX;
        assert_eq!(
            super::reserve_argument(&mut args, &mut work, usize::MAX)
                .unwrap_err()
                .kind(),
            ErrorKind::ExpansionLimit
        );
    }

    #[test]
    fn block_comment_with_interior_star_is_skipped() {
        let args = scan("/* a * b */ 1, 2", false).unwrap();
        assert_eq!(val(&args, 0), "1");
        assert_eq!(val(&args, 1), "2");
    }
}

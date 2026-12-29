//! Token finalisation: converting preprocessing tokens into parser tokens.
//!
//! This is C translation phase 7's preamble: keywords are distinguished from identifiers,
//! numeric spellings are parsed into values, character constants are decoded, and adjacent
//! string literals are concatenated. Newline markers are dropped and a trailing
//! [`TokenKind::Eof`] is appended.

use crate::alloc_prelude::*;
use stratum_arena::Interner;
use stratum_c_ast::{
    CharEncoding as AstCharEncoding, StringEncoding as AstStringEncoding, char_literal_encoding,
    decode_char_literal, decode_string_literal_bytes, decode_string_literal_units,
    decode_string_literal_units_tagged, encode_bytes_hex, encode_tagged_units_hex,
    encode_units_hex, parse_float_literal, parse_integer, parse_integer_suffix,
    string_literal_encoding,
};
use stratum_c_lexer::{
    CharEncoding, Dialect, Keyword, PpToken, PpTokenKind, StringEncoding, Token, TokenKind,
};
use stratum_diagnostics::{Diagnostic, FileId, Label, Span};

/// The outcome of finalizing a preprocessing-token stream via [`finalize`] or
/// [`finalize_with_dialect`].
#[derive(Debug, Default)]
pub struct FinalizeResult {
    /// The finalized [`Token`]s, terminated by [`TokenKind::Eof`].
    pub tokens: Vec<Token>,
    /// [`Diagnostic`]s produced during finalization.
    pub diagnostics: Vec<Diagnostic>,
}

/// Finalizes preprocessing `tokens` under [`Dialect::DEFAULT`], interning any decoded string
/// contents into `interner`.
#[must_use]
pub fn finalize(tokens: &[PpToken], interner: &mut Interner) -> FinalizeResult {
    finalize_with_dialect(tokens, interner, Dialect::DEFAULT)
}

/// Finalizes preprocessing `tokens` using the keyword set from `dialect` ([`Dialect`]).
#[must_use]
pub fn finalize_with_dialect(
    tokens: &[PpToken],
    interner: &mut Interner,
    dialect: Dialect,
) -> FinalizeResult {
    let mut out = Vec::new();
    let mut diagnostics = Vec::new();
    let mut i = 0;
    while let Some(&token) = tokens.get(i) {
        match token.kind {
            PpTokenKind::Newline => {}
            PpTokenKind::Identifier(sym) => {
                out.push(finalize_identifier(sym, token, interner, dialect));
            }
            PpTokenKind::Number(sym) => {
                out.push(finalize_number(
                    sym,
                    token,
                    interner,
                    dialect,
                    &mut diagnostics,
                ));
            }
            PpTokenKind::CharConst(sym) => {
                out.push(finalize_char(
                    sym,
                    token,
                    interner,
                    dialect,
                    &mut diagnostics,
                ));
            }
            PpTokenKind::StringLit(_) => {
                let (tok, consumed) = finalize_strings(
                    tokens.get(i..).unwrap_or_default(),
                    interner,
                    dialect,
                    &mut diagnostics,
                );
                out.push(tok);
                i += consumed;
                continue;
            }
            PpTokenKind::Punct(p) => out.push(Token {
                kind: TokenKind::Punct(p),
                span: token.span,
            }),
            PpTokenKind::Other(_) => diagnostics.push(
                Diagnostic::error("stray token in program")
                    .with_label(Label::new(token.span, "unexpected character")),
            ),
        }
        i += 1;
    }
    out.push(Token {
        kind: TokenKind::Eof,
        span: eof_span(tokens),
    });
    FinalizeResult {
        tokens: out,
        diagnostics,
    }
}

fn eof_span(tokens: &[PpToken]) -> Span {
    tokens
        .last()
        .map_or_else(|| Span::point(FileId::from_raw(0), 0), |t| t.span)
}

fn finalize_identifier(
    sym: stratum_arena::Symbol,
    token: PpToken,
    interner: &Interner,
    dialect: Dialect,
) -> Token {
    let kind = Keyword::from_identifier_in(interner.resolve(sym).unwrap_or(""), dialect)
        .map_or(TokenKind::Identifier(sym), TokenKind::Keyword);
    Token {
        kind,
        span: token.span,
    }
}

fn finalize_number(
    sym: stratum_arena::Symbol,
    token: PpToken,
    interner: &mut Interner,
    dialect: Dialect,
    diagnostics: &mut Vec<Diagnostic>,
) -> Token {
    let text = interner.resolve(sym).unwrap_or("").to_string();
    let kind = if is_float_spelling(&text) {
        if let Some(info) = parse_float_literal(&text) {
            if info.is_hex && !dialect.supports(Dialect::C99) {
                diagnostics.push(
                    Diagnostic::error(format!(
                        "hexadecimal floating constant `{text}` requires c99 or later"
                    ))
                    .with_label(Label::new(token.span, "not allowed in this dialect")),
                );
            } else if info.suffix.is_decimal() && !dialect.supports(Dialect::C23) {
                diagnostics.push(
                    Diagnostic::error(format!(
                        "decimal floating constant `{text}` requires c23 or later"
                    ))
                    .with_label(Label::new(token.span, "not allowed in this dialect")),
                );
            }
            let float_sym = interner.intern(&text).unwrap_or_default();
            TokenKind::Float(float_sym)
        } else {
            diagnostics.push(
                Diagnostic::error(format!("invalid floating constant `{text}`"))
                    .with_label(Label::new(token.span, "not a valid floating constant")),
            );
            let zero_sym = interner.intern("0.0").unwrap_or_default();
            TokenKind::Float(zero_sym)
        }
    } else if let Some((value, unsigned)) = parse_integer(&text) {
        let digits = text.trim_end_matches(['u', 'U', 'l', 'L']);
        let suffix = text.get(digits.len()..).unwrap_or("");
        if parse_integer_suffix(suffix).is_some_and(|(_, long_count)| long_count >= 2)
            && !dialect.supports(Dialect::C99)
        {
            diagnostics.push(
                Diagnostic::error(format!(
                    "`long long` integer suffix in `{text}` requires c99 or later"
                ))
                .with_label(Label::new(token.span, "not allowed in this dialect")),
            );
        }
        TokenKind::Integer {
            value,
            unsigned,
            spelling: Some(sym),
        }
    } else {
        diagnostics.push(
            Diagnostic::error(format!("invalid integer constant `{text}`"))
                .with_label(Label::new(token.span, "not an integer")),
        );
        TokenKind::Integer {
            value: 0,
            unsigned: false,
            spelling: None,
        }
    };
    Token {
        kind,
        span: token.span,
    }
}

/// Returns `true` if a preprocessing number spells a floating-point constant.
fn is_float_spelling(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if let Some(hex) = lower.strip_prefix("0x") {
        // Hex floats require a binary exponent `p`.
        return hex.contains('p') || hex.contains('.');
    }
    lower.contains('.') || lower.contains('e')
}

const fn lexer_char_encoding(encoding: AstCharEncoding) -> CharEncoding {
    match encoding {
        AstCharEncoding::Narrow => CharEncoding::Narrow,
        AstCharEncoding::Utf8 => CharEncoding::Utf8,
        AstCharEncoding::Wide => CharEncoding::Wide,
        AstCharEncoding::Utf16 => CharEncoding::Utf16,
        AstCharEncoding::Utf32 => CharEncoding::Utf32,
    }
}

fn finalize_char(
    sym: stratum_arena::Symbol,
    token: PpToken,
    interner: &Interner,
    dialect: Dialect,
    diagnostics: &mut Vec<Diagnostic>,
) -> Token {
    let text = interner.resolve(sym).unwrap_or("");
    let ast_encoding = char_literal_encoding(text);
    match ast_encoding {
        AstCharEncoding::Utf8 if !dialect.supports(Dialect::C23) => {
            diagnostics.push(
                Diagnostic::error("UTF-8 character constant `u8'...'` requires c23 or later")
                    .with_label(Label::new(token.span, "not allowed in this dialect")),
            );
        }
        AstCharEncoding::Utf16 | AstCharEncoding::Utf32 if !dialect.supports(Dialect::C11) => {
            diagnostics.push(
                Diagnostic::error("Unicode character constant requires c11 or later")
                    .with_label(Label::new(token.span, "not allowed in this dialect")),
            );
        }
        _ => {}
    }
    let encoding = lexer_char_encoding(ast_encoding);
    let value = decode_char_literal(text).unwrap_or_else(|| {
        diagnostics.push(
            Diagnostic::error("invalid character constant")
                .with_label(Label::new(token.span, "here")),
        );
        0
    });
    Token {
        kind: TokenKind::Char { value, encoding },
        span: token.span,
    }
}

const fn lexer_string_encoding(encoding: AstStringEncoding) -> StringEncoding {
    match encoding {
        AstStringEncoding::Narrow => StringEncoding::Narrow,
        AstStringEncoding::Utf8 => StringEncoding::Utf8,
        AstStringEncoding::Wide => StringEncoding::Wide,
        AstStringEncoding::Utf16 => StringEncoding::Utf16,
        AstStringEncoding::Utf32 => StringEncoding::Utf32,
    }
}

/// Finalizes a run of adjacent string literals, concatenating their decoded contents and
/// preserving encoding prefixes and exact narrow-byte / wide-code-unit sequences.
fn finalize_strings(
    tokens: &[PpToken],
    interner: &mut Interner,
    dialect: Dialect,
    diagnostics: &mut Vec<Diagnostic>,
) -> (Token, usize) {
    let mut raw_tokens = Vec::new();
    let mut encoding = AstStringEncoding::Narrow;
    let mut span = tokens
        .first()
        .map_or_else(|| Span::point(FileId::from_raw(0), 0), |token| token.span);
    let mut consumed = 0;
    for (idx, token) in tokens.iter().enumerate() {
        let sym = match token.kind {
            PpTokenKind::Newline => continue,
            PpTokenKind::StringLit(sym) => sym,
            _ => break,
        };
        let raw = interner.resolve(sym).unwrap_or("").to_string();
        let tok_enc = string_literal_encoding(&raw);
        if matches!(
            tok_enc,
            AstStringEncoding::Utf8 | AstStringEncoding::Utf16 | AstStringEncoding::Utf32
        ) && !dialect.supports(Dialect::C11)
        {
            diagnostics.push(
                Diagnostic::error("Unicode string literal requires c11 or later")
                    .with_label(Label::new(token.span, "not allowed in this dialect")),
            );
        }
        if tok_enc != AstStringEncoding::Narrow {
            if encoding == AstStringEncoding::Narrow {
                encoding = tok_enc;
            } else if encoding != tok_enc {
                diagnostics.push(
                    Diagnostic::error(
                        "unsupported concatenation of string literals with differing encoding prefixes",
                    )
                    .with_label(Label::new(token.span, "conflicting prefix here")),
                );
            }
        }
        raw_tokens.push((raw, token.span));
        span = span.to(token.span);
        consumed = idx + 1;
    }
    let kind = match encoding {
        AstStringEncoding::Narrow | AstStringEncoding::Utf8 => {
            let mut raw_bytes = Vec::new();
            for (raw, tok_span) in &raw_tokens {
                if let Some(chunk) = decode_string_literal_bytes(raw) {
                    raw_bytes.extend_from_slice(&chunk);
                } else {
                    diagnostics.push(
                        Diagnostic::error("invalid escape sequence in string literal")
                            .with_label(Label::new(*tok_span, "here")),
                    );
                }
            }
            let contents = decode_bytes_to_text(&raw_bytes);
            let sym = interner.intern(&contents).unwrap_or_default();
            if encoding == AstStringEncoding::Narrow && raw_bytes.as_slice() == contents.as_bytes()
            {
                TokenKind::String(sym)
            } else {
                let hex_str = encode_bytes_hex(&raw_bytes);
                let hex = interner.intern(&hex_str).unwrap_or_default();
                TokenKind::ByteString {
                    encoding: lexer_string_encoding(encoding),
                    text: sym,
                    hex,
                }
            }
        }
        AstStringEncoding::Wide | AstStringEncoding::Utf16 | AstStringEncoding::Utf32 => {
            finalize_wide_string_token(&raw_tokens, encoding, interner, diagnostics)
        }
    };
    (Token { kind, span }, consumed)
}

fn decode_bytes_to_text(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for &b in chunk.invalid() {
            out.push(char::from(b));
        }
    }
    out
}

fn decode_units_to_text(units: &[u32], encoding: AstStringEncoding) -> String {
    let mut out = String::with_capacity(units.len());
    let mut idx = 0;
    while let Some(&u) = units.get(idx) {
        if encoding == AstStringEncoding::Utf16
            && (0xd800..=0xdbff).contains(&u)
            && let Some(&lo) = units.get(idx + 1)
            && (0xdc00..=0xdfff).contains(&lo)
        {
            let scalar = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
            out.push(char::from_u32(scalar).unwrap_or(char::REPLACEMENT_CHARACTER));
            idx += 2;
            continue;
        }
        out.push(char::from_u32(u).unwrap_or(char::REPLACEMENT_CHARACTER));
        idx += 1;
    }
    out
}

fn finalize_wide_string_token(
    raw_tokens: &[(String, Span)],
    encoding: AstStringEncoding,
    interner: &mut Interner,
    diagnostics: &mut Vec<Diagnostic>,
) -> TokenKind {
    let (contents, hex_str) = if encoding == AstStringEncoding::Wide {
        let mut units = Vec::new();
        for (raw, tok_span) in raw_tokens {
            if let Some(chunk) = decode_string_literal_units_tagged(raw, encoding) {
                units.extend_from_slice(&chunk);
            } else {
                diagnostics.push(
                    Diagnostic::error("invalid escape sequence in wide/Unicode string literal")
                        .with_label(Label::new(*tok_span, "here")),
                );
            }
        }
        let plain: Vec<u32> = units.iter().map(|&(u, _)| u).collect();
        (
            decode_units_to_text(&plain, encoding),
            encode_tagged_units_hex(&units),
        )
    } else {
        let mut units = Vec::new();
        for (raw, tok_span) in raw_tokens {
            if let Some(chunk) = decode_string_literal_units(raw, encoding) {
                units.extend_from_slice(&chunk);
            } else {
                diagnostics.push(
                    Diagnostic::error("invalid escape sequence in wide/Unicode string literal")
                        .with_label(Label::new(*tok_span, "here")),
                );
            }
        }
        (
            decode_units_to_text(&units, encoding),
            encode_units_hex(&units),
        )
    };
    let text = interner.intern(&contents).unwrap_or_default();
    let hex = interner.intern(&hex_str).unwrap_or_default();
    TokenKind::ByteString {
        encoding: lexer_string_encoding(encoding),
        text,
        hex,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        decode_char_literal, finalize, finalize_strings, finalize_with_dialect, parse_integer,
    };
    use crate::alloc_prelude::*;
    use stratum_arena::Interner;
    use stratum_c_ast::decode_string_literal;
    use stratum_c_lexer::{Dialect, PpToken, PpTokenKind, TokenKind, lex};
    use stratum_diagnostics::{FileId, Span};

    fn finalize_src(src: &str) -> (Vec<TokenKind>, Interner) {
        let mut interner = Interner::new();
        let lexed = lex(src, FileId::from_raw(0), &mut interner).unwrap();
        let result = finalize(&lexed.tokens, &mut interner);
        assert!(result.diagnostics.is_empty(), "unexpected diagnostics");
        (
            result.tokens.into_iter().map(|t| t.kind).collect(),
            interner,
        )
    }

    fn kind(kinds: &[TokenKind], index: usize) -> Option<TokenKind> {
        kinds.get(index).copied()
    }

    fn finalize_with_diagnostics(src: &str) -> super::FinalizeResult {
        let mut interner = Interner::new();
        let lexed = lex(src, FileId::from_raw(0), &mut interner).unwrap();
        finalize(&lexed.tokens, &mut interner)
    }

    #[test]
    fn keywords_are_classified() {
        let (kinds, _) = finalize_src("int while");
        assert!(matches!(kind(&kinds, 0), Some(TokenKind::Keyword(_))));
        assert!(matches!(kind(&kinds, 1), Some(TokenKind::Keyword(_))));
    }

    #[test]
    fn keyword_classification_respects_dialect() {
        let mut interner = Interner::new();
        let lexed = lex("inline _Generic true", FileId::from_raw(0), &mut interner).unwrap();
        let c89 = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C89);
        assert!(matches!(
            kind(&c89.tokens.iter().map(|t| t.kind).collect::<Vec<_>>(), 0),
            Some(TokenKind::Identifier(_))
        ));

        let c23 = finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
        assert!(matches!(
            c23.tokens.first().map(|t| t.kind),
            Some(TokenKind::Keyword(_))
        ));
        assert!(matches!(
            c23.tokens.get(1).map(|t| t.kind),
            Some(TokenKind::Keyword(_))
        ));
        assert!(matches!(
            c23.tokens.get(2).map(|t| t.kind),
            Some(TokenKind::Keyword(_))
        ));
    }

    #[test]
    fn integers_are_parsed() {
        let (kinds, interner) = finalize_src("42 0x10 075 7u");
        assert_eq!(
            kind(&kinds, 0),
            Some(TokenKind::Integer {
                value: 42,
                unsigned: false,
                spelling: interner.get("42"),
            })
        );
        assert_eq!(
            kind(&kinds, 1),
            Some(TokenKind::Integer {
                value: 16,
                unsigned: false,
                spelling: interner.get("0x10"),
            })
        );
        assert_eq!(
            kind(&kinds, 2),
            Some(TokenKind::Integer {
                value: 61,
                unsigned: false,
                spelling: interner.get("075"),
            })
        );
        assert_eq!(
            kind(&kinds, 3),
            Some(TokenKind::Integer {
                value: 7,
                unsigned: true,
                spelling: interner.get("7u"),
            })
        );
    }

    #[test]
    fn floats_are_detected() {
        let (kinds, _) = finalize_src("3.14 1e9 0x1p4");
        assert!(matches!(kind(&kinds, 0), Some(TokenKind::Float(_))));
        assert!(matches!(kind(&kinds, 1), Some(TokenKind::Float(_))));
        assert!(matches!(kind(&kinds, 2), Some(TokenKind::Float(_))));
    }

    #[test]
    fn char_constants_decode() {
        let (kinds, _) = finalize_src("'A' '\\n'");
        assert_eq!(
            kind(&kinds, 0),
            Some(TokenKind::Char {
                value: 65,
                encoding: super::CharEncoding::Narrow,
            })
        );
        assert_eq!(
            kind(&kinds, 1),
            Some(TokenKind::Char {
                value: 10,
                encoding: super::CharEncoding::Narrow,
            })
        );
    }

    #[test]
    fn adjacent_strings_concatenate() {
        let (kinds, interner) = finalize_src("\"ab\" \"cd\"");
        let expected = interner.get("abcd").unwrap();
        assert_eq!(kind(&kinds, 0), Some(TokenKind::String(expected)));
        assert_eq!(kind(&kinds, 1), Some(TokenKind::Eof));

        let (ml_kinds, ml_interner) = finalize_src("\"hello \"\n\"world\"\n\"!\"");
        let ml_expected = ml_interner.get("hello world!").unwrap();
        assert_eq!(kind(&ml_kinds, 0), Some(TokenKind::String(ml_expected)));
        assert_eq!(kind(&ml_kinds, 1), Some(TokenKind::Eof));
    }

    #[test]
    fn dialect_gates_integer_char_and_string_literals() {
        let check = |src: &str, dialect: Dialect| {
            let mut interner = Interner::new();
            let lexed = lex(src, FileId::from_raw(0), &mut interner).unwrap();
            !finalize_with_dialect(&lexed.tokens, &mut interner, dialect)
                .diagnostics
                .is_empty()
        };
        assert!(check("1LL", Dialect::C89));
        assert!(check("1ull", Dialect::C89));
        assert!(!check("1LL", Dialect::C99));
        assert!(!check("1L", Dialect::C89));

        assert!(check("u8'a'", Dialect::C17));
        assert!(check("u8'a'", Dialect::C11));
        assert!(!check("u8'a'", Dialect::C23));

        assert!(check("u'a'", Dialect::C99));
        assert!(check("U'a'", Dialect::C99));
        assert!(!check("u'a'", Dialect::C11));
        assert!(!check("U'a'", Dialect::C11));
        assert!(!check("L'a'", Dialect::C89));

        assert!(check("u8\"hi\"", Dialect::C99));
        assert!(check("u\"hi\"", Dialect::C99));
        assert!(check("U\"hi\"", Dialect::C99));
        assert!(!check("u8\"hi\"", Dialect::C11));
        assert!(!check("u\"hi\"", Dialect::C11));
        assert!(!check("U\"hi\"", Dialect::C11));
        assert!(!check("L\"hi\"", Dialect::C89));
    }

    #[test]
    fn invalid_tokens_and_literals_report_diagnostics() {
        let result = finalize_with_diagnostics("@ 09 '\\x'");
        assert_eq!(result.diagnostics.len(), 3);
        assert!(matches!(
            result.tokens.first().map(|token| token.kind),
            Some(TokenKind::Integer {
                value: 0,
                unsigned: false,
                spelling: None,
            })
        ));
    }

    #[test]
    fn integer_and_character_helpers_cover_edge_cases() {
        assert_eq!(parse_integer("0XfU"), Some((15, true)));
        assert_eq!(parse_integer("077"), Some((63, false)));
        assert_eq!(parse_integer("09"), None);
        assert_eq!(decode_char_literal("bad"), None);
        assert_eq!(decode_char_literal("''"), None);
        assert_eq!(decode_char_literal("'\\'"), None);
        assert_eq!(decode_char_literal("'\\t'"), Some(9));
        assert_eq!(decode_char_literal("'\\r'"), Some(13));
        assert_eq!(decode_char_literal("'\\0'"), Some(0));
        assert_eq!(decode_char_literal("'\\\\'"), Some(u32::from(b'\\')));
        assert_eq!(decode_char_literal("'\\''"), Some(u32::from(b'\'')));
        assert_eq!(decode_char_literal("'\\\"'"), Some(u32::from(b'"')));
        assert_eq!(decode_char_literal("'\\a'"), Some(7));
        assert_eq!(decode_char_literal("'\\b'"), Some(8));
        assert_eq!(decode_char_literal("'\\f'"), Some(12));
        assert_eq!(decode_char_literal("'\\v'"), Some(11));
        assert_eq!(decode_char_literal("'\\x41'"), Some(65));
        assert_eq!(decode_char_literal("'\\101'"), Some(65));
        assert_eq!(decode_char_literal("'\\z'"), None);
    }

    #[test]
    fn string_helpers_decode_escapes_and_empty_runs() {
        assert_eq!(decode_string_literal("plain").as_deref(), Some("plain"));
        assert_eq!(
            decode_string_literal("\"a\\n\\x21\"").as_deref(),
            Some("a\n!")
        );
        assert_eq!(decode_string_literal("\"\\x41Z\"").as_deref(), Some("AZ"));
        assert_eq!(decode_string_literal("\"\\101\"").as_deref(), Some("A"));

        let mut interner = Interner::new();
        let mut diagnostics = Vec::new();
        let (token, consumed) =
            finalize_strings(&[], &mut interner, Dialect::DEFAULT, &mut diagnostics);
        assert_eq!(consumed, 0);
        assert!(matches!(token.kind, TokenKind::String(_)));

        let sym = interner.intern("\"x\"").unwrap();
        let non_string = PpToken {
            kind: PpTokenKind::Other('@'),
            span: Span::point(FileId::from_raw(0), 0),
            leading_whitespace: false,
            at_bol: false,
        };
        let string = PpToken {
            kind: PpTokenKind::StringLit(sym),
            span: Span::point(FileId::from_raw(0), 1),
            leading_whitespace: false,
            at_bol: false,
        };
        let (_token, consumed) = finalize_strings(
            &[string, non_string],
            &mut interner,
            Dialect::DEFAULT,
            &mut diagnostics,
        );
        assert_eq!(consumed, 1);
    }

    #[test]
    fn narrow_and_utf8_string_invalid_escapes_emit_diagnostics_without_dropping_valid_bytes() {
        let mut interner = Interner::new();
        let lexed = lex("\"\\xFF\" \"\\x\"", FileId::from_raw(0), &mut interner).unwrap();
        let res = finalize(&lexed.tokens, &mut interner);
        assert!(
            !res.diagnostics.is_empty(),
            "expected diagnostic for invalid \\x escape in narrow string"
        );
        let expected_hex = interner.get("ff").unwrap();
        let expected_text = interner.get("\u{ff}").unwrap();
        assert_eq!(
            res.tokens.first().map(|t| t.kind),
            Some(TokenKind::ByteString {
                encoding: super::StringEncoding::Narrow,
                text: expected_text,
                hex: expected_hex,
            })
        );

        let u8_res = finalize_with_diagnostics("u8\"\\x\"");
        assert!(
            !u8_res.diagnostics.is_empty(),
            "expected diagnostic for invalid \\x escape in u8 string"
        );
    }

    #[test]
    fn utf8_octal_escapes_and_utf16_surrogate_escapes_preserve_text_and_units() {
        // Octal-encoded UTF-8 bytes decode to UTF-8 text rather than Latin-1 mojibake.
        let (kinds, interner) = finalize_src("\"caf\\303\\251\"");
        let expected = interner.get("café").unwrap();
        assert_eq!(kinds.first(), Some(&TokenKind::String(expected)));

        // Split UTF-16 surrogate escapes reassemble to the non-BMP scalar in `text` without
        // dropping adjacent characters, while preserving exact UTF-16 code units in `hex`.
        let (kinds, interner) = finalize_src("u\"a\\xd83d\" u\"\\xde00\" u\"b\"");
        assert_eq!(
            kinds.first(),
            Some(&TokenKind::ByteString {
                encoding: super::StringEncoding::Utf16,
                text: interner.get("a😀b").unwrap(),
                hex: interner.get("000000610000d83d0000de0000000062").unwrap(),
            })
        );

        // Lone UTF-16 surrogate escape uses U+FFFD in `text` without dropping `'a'` or `'z'`.
        let (kinds, interner) = finalize_src("u\"a\\xd800z\"");
        assert_eq!(
            kinds.first(),
            Some(&TokenKind::ByteString {
                encoding: super::StringEncoding::Utf16,
                text: interner.get("a\u{fffd}z").unwrap(),
                hex: interner.get("000000610000d8000000007a").unwrap(),
            })
        );
    }

    #[test]
    fn float_finalization_checks_dialects_and_malformed_spellings() {
        let run = |src: &str, dialect: Dialect| {
            let mut interner = Interner::new();
            let lexed = lex(src, FileId::from_raw(0), &mut interner).unwrap();
            let res = finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
            (res, interner)
        };

        let (hex_c89, _) = run("0x1p4", Dialect::C89);
        assert_eq!(hex_c89.diagnostics.len(), 1);

        let (dec_c17, _) = run("1.0df", Dialect::C17);
        assert_eq!(dec_c17.diagnostics.len(), 1);

        let (dec_c23, _) = run("1.0df", Dialect::C23);
        assert!(dec_c23.diagnostics.is_empty());

        let (bad_float, interner) = run("1.2.3", Dialect::C23);
        assert_eq!(bad_float.diagnostics.len(), 1);
        assert_eq!(
            bad_float.tokens.first().map(|t| t.kind),
            Some(TokenKind::Float(interner.get("0.0").unwrap()))
        );
    }

    #[test]
    fn string_finalization_handles_conflicting_prefixes_trailing_surrogates_and_wide_escapes() {
        let conflict = finalize_with_diagnostics("u8\"a\" L\"b\"");
        assert!(!conflict.diagnostics.is_empty());

        // Trailing high surrogate at end of UTF-16 string literal (`units.get(idx + 1)` is `None`).
        let (kinds, interner) = finalize_src("u\"\\xd800\"");
        assert_eq!(
            kinds.first(),
            Some(&TokenKind::ByteString {
                encoding: super::StringEncoding::Utf16,
                text: interner.get("\u{fffd}").unwrap(),
                hex: interner.get("0000d800").unwrap(),
            })
        );

        let bad_wide = finalize_with_diagnostics("L\"\\x\"");
        assert!(!bad_wide.diagnostics.is_empty());

        let bad_utf16 = finalize_with_diagnostics("u\"\\x10000\"");
        assert!(!bad_utf16.diagnostics.is_empty());

        let bad_utf32 = finalize_with_diagnostics("U\"\\z\"");
        assert!(!bad_utf32.diagnostics.is_empty());
    }
}

//! The streaming GAS scanner.
//!
//! Call [`lex`] or [`lex_with_token_limit`] for whole-source collection, instantiate [`Lexer`]
//! directly for zero-allocation streaming, or iterate with [`logical_segments`] when a stage
//! only needs quote- and comment-aware logical statement boundaries under a [`Syntax`] policy.

use crate::error::{Error, ErrorKind, Result};
use crate::syntax::Syntax;
use crate::token::{Token, TokenKind};
use crate::value::decode_local_label_number;
use alloc::vec::Vec;
use core::mem::size_of;
use stratum_diagnostics::{FileId, Span};

/// Default maximum number of retained tokens, including the final [`TokenKind::Eof`].
///
/// The limit is derived from a 16 MiB token-metadata budget. On the supported targets a [`Token`]
/// is 16 bytes, yielding 1,048,576 tokens. Directive IR and symbol bookkeeping amplify dense
/// token streams further, so this ceiling keeps measured pathological assembly near 100–150 MiB
/// total while remaining far above ordinary compiler output. The limit applies to token
/// cardinality, not source bytes, so large comments, strings, and symbol spellings remain
/// inexpensive.
pub const DEFAULT_TOKEN_LIMIT: usize = (16 * 1024 * 1024) / size_of::<Token>();

const INITIAL_TOKEN_CAPACITY: usize = 1_024;

/// Tokenizes `source` in its entirety, returning every token up to and including the final
/// [`TokenKind::Eof`].
///
/// # Errors
///
/// Returns the first [`Error`] encountered, for example an unterminated string or block
/// comment, a character that cannot begin a token, or a token stream that exceeds
/// [`DEFAULT_TOKEN_LIMIT`]. Allocation failure is reported as [`ErrorKind::ResourceLimit`]
/// instead of invoking the allocation-error handler.
pub fn lex(source: &str, file: FileId, syntax: Syntax) -> Result<Vec<Token>> {
    lex_with_token_limit(source, file, syntax, DEFAULT_TOKEN_LIMIT)
}

/// Tokenizes `source` while retaining at most `token_limit` tokens, including the final
/// [`TokenKind::Eof`].
///
/// This entry point lets a composed frontend share a smaller metadata budget across lexing and
/// later IR construction. Long low-token source is unaffected because the bound is cardinality
/// based. Vector growth is fallible and never deliberately reserves beyond `token_limit`.
///
/// # Errors
///
/// Returns [`ErrorKind::ResourceLimit`] at the first token beyond `token_limit`, or if backing
/// storage cannot be reserved. Ordinary lexical failures are returned unchanged.
pub fn lex_with_token_limit(
    source: &str,
    file: FileId,
    syntax: Syntax,
    token_limit: usize,
) -> Result<Vec<Token>> {
    let mut lexer = Lexer::new(source, file, syntax);
    let mut tokens = Vec::new();
    loop {
        let token = lexer.next_token()?;
        let is_eof = token.kind == TokenKind::Eof;
        retain_token(&mut tokens, token, token_limit)?;
        if is_eof {
            return Ok(tokens);
        }
    }
}

fn retain_token(tokens: &mut Vec<Token>, token: Token, token_limit: usize) -> Result<()> {
    if tokens.len() >= token_limit {
        return Err(Error::new(ErrorKind::ResourceLimit, token.span));
    }
    if tokens.len() == tokens.capacity() {
        let remaining = token_limit.saturating_sub(tokens.len());
        let growth = tokens.capacity().max(INITIAL_TOKEN_CAPACITY).min(remaining);
        try_reserve_tokens(tokens, growth, token.span)?;
    }
    tokens.push(token);
    Ok(())
}

fn try_reserve_tokens(tokens: &mut Vec<Token>, additional: usize, span: Span) -> Result<()> {
    match tokens.try_reserve_exact(additional) {
        Ok(()) => Ok(()),
        Err(_) => Err(Error::new(ErrorKind::ResourceLimit, span)),
    }
}

/// Returns the quote- and comment-aware logical statements in `source`.
///
/// Each returned slice includes its terminating physical newline or target statement separator.
/// Separators inside strings, character constants, and comments are data. Escaped physical
/// newlines are retained in the slice but do not end a statement, matching [`Lexer`].
#[must_use]
pub const fn logical_segments(source: &str, syntax: Syntax) -> LogicalSegments<'_> {
    LogicalSegments {
        source,
        syntax,
        cursor: 0,
    }
}

/// Iterator returned by [`logical_segments`].
#[derive(Clone, Debug)]
pub struct LogicalSegments<'a> {
    source: &'a str,
    syntax: Syntax,
    cursor: usize,
}

impl<'a> Iterator for LogicalSegments<'a> {
    type Item = (&'a str, usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        if self.cursor >= self.source.len() {
            return None;
        }
        let start = self.cursor;
        let mut index = start;
        let mut state = SegmentState::Normal;
        let mut at_line_start = true;
        while let Some(ch) = char_at(self.source, index) {
            match state {
                SegmentState::BlockComment => {
                    if ch == '*' && char_at(self.source, index.saturating_add(1)) == Some('/') {
                        index = index.saturating_add(2);
                        state = SegmentState::Normal;
                        continue;
                    }
                }
                SegmentState::String => {
                    if let Some(length) = line_continuation_at(self.source, index) {
                        index = index.saturating_add(length);
                        continue;
                    }
                    if ch == '\n' {
                        return self.finish(start, index.saturating_add(1));
                    }
                    if ch == '\\' {
                        if let Some(next) = char_at(self.source, index.saturating_add(1)) {
                            index = index.saturating_add(1).saturating_add(next.len_utf8());
                            continue;
                        }
                    } else if ch == '"' {
                        state = SegmentState::Normal;
                    }
                }
                SegmentState::LineComment => {
                    if let Some(length) = line_continuation_at(self.source, index) {
                        index = index.saturating_add(length);
                        continue;
                    }
                    if ch == '\n' {
                        return self.finish(start, index.saturating_add(1));
                    }
                }
                SegmentState::Normal => {
                    if let Some(length) = line_continuation_at(self.source, index) {
                        index = index.saturating_add(length);
                        continue;
                    }
                    if ch == '\n' || self.syntax.is_statement_separator(ch) {
                        return self.finish(start, index.saturating_add(ch.len_utf8()));
                    }
                    if ch == '"' {
                        state = SegmentState::String;
                        at_line_start = false;
                    } else if ch == '\'' {
                        index = character_end(self.source, index);
                        at_line_start = false;
                        continue;
                    } else if self.syntax.block_comments
                        && ch == '/'
                        && char_at(self.source, index.saturating_add(1)) == Some('*')
                    {
                        index = index.saturating_add(2);
                        state = SegmentState::BlockComment;
                        continue;
                    } else if (self.syntax.slash_slash_comments
                        && ch == '/'
                        && char_at(self.source, index.saturating_add(1)) == Some('/'))
                        || self.syntax.is_comment_char(ch, at_line_start)
                    {
                        state = SegmentState::LineComment;
                    } else if !ch.is_whitespace() {
                        at_line_start = false;
                    }
                }
            }
            index = index.saturating_add(ch.len_utf8());
        }
        self.finish(start, self.source.len())
    }
}

impl<'a> LogicalSegments<'a> {
    fn finish(&mut self, start: usize, end: usize) -> Option<(&'a str, usize, usize)> {
        self.cursor = end;
        Some((self.source.get(start..end)?, start, end))
    }
}

#[derive(Clone, Copy, Debug)]
enum SegmentState {
    Normal,
    String,
    LineComment,
    BlockComment,
}

fn char_at(source: &str, index: usize) -> Option<char> {
    source.get(index..)?.chars().next()
}

fn line_continuation_at(source: &str, index: usize) -> Option<usize> {
    let rest = source.get(index..)?;
    if rest.starts_with("\\\r\n") {
        Some(3)
    } else if rest.starts_with("\\\n") {
        Some(2)
    } else {
        None
    }
}

fn character_end(source: &str, start: usize) -> usize {
    let mut index = start.saturating_add(1);
    while let Some(length) = line_continuation_at(source, index) {
        index = index.saturating_add(length);
    }
    let Some(ch) = char_at(source, index) else {
        return index;
    };
    if ch == '\n' {
        return index;
    }
    if ch == '\\' {
        index = index.saturating_add(1);
        let Some(escape) = char_at(source, index) else {
            return index;
        };
        index = index.saturating_add(escape.len_utf8());
        if matches!(escape, '0'..='7') {
            for _ in 0..2 {
                let Some(digit) = char_at(source, index) else {
                    break;
                };
                if !matches!(digit, '0'..='7') {
                    break;
                }
                index = index.saturating_add(digit.len_utf8());
            }
        } else if matches!(escape, 'x' | 'X') {
            while let Some(digit) = char_at(source, index) {
                if !digit.is_ascii_hexdigit() {
                    break;
                }
                index = index.saturating_add(digit.len_utf8());
            }
        }
    } else {
        index = index.saturating_add(ch.len_utf8());
    }
    if char_at(source, index) == Some('\'') {
        index = index.saturating_add(1);
    }
    index
}

/// A streaming lexer over a single source file.
///
/// Call [`Lexer::next_token`] repeatedly; once the input is exhausted it yields
/// [`TokenKind::Eof`] indefinitely.
#[derive(Clone, Debug)]
pub struct Lexer<'a> {
    source: &'a str,
    file: FileId,
    syntax: Syntax,
    pos: u32,
    at_line_start: bool,
}

impl<'a> Lexer<'a> {
    /// Creates a lexer for `source`, tagging spans with `file` and scanning per `syntax`.
    #[must_use]
    pub const fn new(source: &'a str, file: FileId, syntax: Syntax) -> Self {
        Self {
            source,
            file,
            syntax,
            pos: 0,
            at_line_start: true,
        }
    }

    /// Returns the next token, skipping whitespace and comments.
    ///
    /// # Errors
    ///
    /// Returns an [`Error`] for an unterminated string or block comment, a malformed escape, or
    /// a character that cannot begin a token.
    pub fn next_token(&mut self) -> Result<Token> {
        let ch = loop {
            if self.skip_line_continuation() {
                continue;
            }
            let Some(ch) = self.first() else {
                return Ok(Token::new(TokenKind::Eof, Span::point(self.file, self.pos)));
            };
            if ch == '\n' || self.syntax.is_statement_separator(ch) {
                let start = self.pos;
                self.bump(ch);
                self.at_line_start = true;
                return Ok(Token::new(TokenKind::Newline, self.span(start)));
            }
            if is_horizontal_space(ch) {
                self.bump(ch);
                continue;
            }
            if self.syntax.block_comments && self.rest().starts_with("/*") {
                self.skip_block_comment()?;
                continue;
            }
            if self.syntax.slash_slash_comments && self.rest().starts_with("//") {
                self.skip_to_end_of_line();
                continue;
            }
            if self.syntax.is_comment_char(ch, self.at_line_start) {
                self.skip_to_end_of_line();
                continue;
            }
            break ch;
        };
        self.at_line_start = false;
        if ch.is_ascii_digit() {
            Ok(self.number())
        } else if self.syntax.is_symbol_start(ch) {
            Ok(self.symbol(ch))
        } else if ch == '"' {
            self.string()
        } else if ch == '\'' {
            self.character()
        } else {
            self.operator(ch)
        }
    }

    fn rest(&self) -> &'a str {
        self.source.get(self.pos as usize..).unwrap_or("")
    }

    fn first(&self) -> Option<char> {
        self.rest().chars().next()
    }

    fn bump(&mut self, ch: char) {
        self.advance(ch.len_utf8());
    }

    fn advance(&mut self, bytes: usize) {
        self.pos = self
            .pos
            .saturating_add(u32::try_from(bytes).unwrap_or(u32::MAX));
    }

    fn skip_line_continuation(&mut self) -> bool {
        let Some(len) = line_continuation_len(self.rest()) else {
            return false;
        };
        self.advance(len);
        true
    }

    fn span(&self, start: u32) -> Span {
        Span::new(self.file, start, self.pos)
    }

    fn error(&self, kind: ErrorKind, start: u32) -> Error {
        Error::new(kind, self.span(start))
    }

    fn skip_to_end_of_line(&mut self) {
        while let Some(ch) = self.first() {
            if self.skip_line_continuation() {
                continue;
            }
            if ch == '\n' {
                break;
            }
            self.bump(ch);
        }
    }

    fn skip_block_comment(&mut self) -> Result<()> {
        let start = self.pos;
        self.advance(2);
        loop {
            if self.rest().starts_with("*/") {
                self.advance(2);
                return Ok(());
            }
            match self.first() {
                Some(ch) => self.bump(ch),
                None => return Err(self.error(ErrorKind::UnterminatedBlockComment, start)),
            }
        }
    }

    fn symbol(&mut self, first: char) -> Token {
        let start = self.pos;
        self.bump(first);
        while let Some(ch) = self.first() {
            if self.syntax.is_symbol_continue(ch) {
                self.bump(ch);
            } else {
                break;
            }
        }
        Token::new(TokenKind::Symbol, self.span(start))
    }

    fn number(&mut self) -> Token {
        let start = self.pos;
        let (len, kind) = scan_number(self.rest(), self.syntax);
        self.advance(len);
        Token::new(kind, self.span(start))
    }

    fn string(&mut self) -> Result<Token> {
        let start = self.pos;
        self.bump('"');
        loop {
            if self.skip_line_continuation() {
                continue;
            }
            match self.first() {
                None | Some('\n') => {
                    return Err(self.error(ErrorKind::UnterminatedString, start));
                }
                Some('"') => {
                    self.bump('"');
                    return Ok(Token::new(TokenKind::String, self.span(start)));
                }
                Some('\\') => {
                    self.consume_escape(start, ErrorKind::UnterminatedString, true)?;
                }
                Some(ch) => self.bump(ch),
            }
        }
    }

    fn character(&mut self) -> Result<Token> {
        let start = self.pos;
        self.bump('\'');
        loop {
            if self.skip_line_continuation() {
                continue;
            }
            match self.first() {
                None | Some('\'') => return Err(self.error(ErrorKind::EmptyCharConstant, start)),
                Some('\\') => {
                    self.consume_escape(start, ErrorKind::InvalidEscape, false)?;
                    break;
                }
                Some(ch) => {
                    self.bump(ch);
                    break;
                }
            }
        }
        if self.first() == Some('\'') {
            self.bump('\'');
        }
        Ok(Token::new(TokenKind::Char, self.span(start)))
    }

    fn consume_escape(
        &mut self,
        start: u32,
        eof_kind: ErrorKind,
        empty_hex_is_zero: bool,
    ) -> Result<()> {
        self.bump('\\');
        let Some(ch) = self.first() else {
            return Err(self.error(eof_kind, start));
        };
        match ch {
            '0'..='9' => {
                self.consume_numeric_escape(ch);
                Ok(())
            }
            'x' | 'X' => {
                self.bump(ch);
                match self.consume_hex_escape(start) {
                    Ok(()) => Ok(()),
                    Err(_) if empty_hex_is_zero => Ok(()),
                    Err(error) => Err(error),
                }
            }
            _ => {
                self.bump(ch);
                Ok(())
            }
        }
    }

    fn consume_numeric_escape(&mut self, first: char) {
        self.bump(first);
        for _ in 0..2 {
            let Some(ch) = self.first() else {
                return;
            };
            if !ch.is_ascii_digit() {
                return;
            }
            self.bump(ch);
        }
    }

    fn consume_hex_escape(&mut self, start: u32) -> Result<()> {
        let mut seen = false;
        while let Some(ch) = self.first() {
            if ch.to_digit(16).is_none() {
                break;
            }
            seen = true;
            self.bump(ch);
        }
        if seen {
            Ok(())
        } else {
            Err(self.error(ErrorKind::InvalidEscape, start))
        }
    }

    fn operator(&mut self, ch: char) -> Result<Token> {
        let start = self.pos;
        if let Some(kind) = self.two_char_operator() {
            self.advance(2);
            return Ok(Token::new(kind, self.span(start)));
        }
        let kind = match ch {
            '+' => TokenKind::Plus,
            '-' => TokenKind::Minus,
            '*' => TokenKind::Star,
            '/' => TokenKind::Slash,
            '%' => TokenKind::Percent,
            '|' => TokenKind::Pipe,
            '&' => TokenKind::Amp,
            '^' => TokenKind::Caret,
            '~' => TokenKind::Tilde,
            '!' => TokenKind::Bang,
            '<' => TokenKind::Less,
            '>' => TokenKind::Greater,
            '=' => TokenKind::Equal,
            ',' => TokenKind::Comma,
            ':' => TokenKind::Colon,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '@' => TokenKind::At,
            '$' => TokenKind::Dollar,
            '#' => TokenKind::Hash,
            '\\' => TokenKind::Backslash,
            _ => return Err(self.error(ErrorKind::UnexpectedCharacter, start)),
        };
        self.bump(ch);
        Ok(Token::new(kind, self.span(start)))
    }

    fn two_char_operator(&self) -> Option<TokenKind> {
        let rest = self.rest();
        let kind = if rest.starts_with("<<") {
            TokenKind::ShiftLeft
        } else if rest.starts_with(">>") {
            TokenKind::ShiftRight
        } else if rest.starts_with("<=") {
            TokenKind::LessEqual
        } else if rest.starts_with(">=") {
            TokenKind::GreaterEqual
        } else if rest.starts_with("<>") {
            TokenKind::LessGreater
        } else if rest.starts_with("==") {
            TokenKind::EqualEqual
        } else if rest.starts_with("!=") {
            TokenKind::BangEqual
        } else if rest.starts_with("&&") {
            TokenKind::AmpAmp
        } else if rest.starts_with("||") {
            TokenKind::PipePipe
        } else {
            return None;
        };
        Some(kind)
    }
}

fn is_horizontal_space(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\r' | '\u{0B}' | '\u{0C}')
}

fn line_continuation_len(text: &str) -> Option<usize> {
    if text.starts_with("\\\n") {
        Some(2)
    } else if text.starts_with("\\\r\n") {
        Some(3)
    } else {
        None
    }
}

fn is_decimal(ch: char) -> bool {
    ch.is_ascii_digit()
}

fn is_hexadecimal(ch: char) -> bool {
    ch.is_ascii_hexdigit()
}

fn is_binary(ch: char) -> bool {
    ch == '0' || ch == '1'
}

fn take_while_len(text: &str, predicate: fn(char) -> bool) -> usize {
    let mut len: usize = 0;
    for ch in text.chars() {
        if predicate(ch) {
            len = len.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    len
}

fn scan_exponent(text: &str) -> usize {
    let Some(after_e) = text.strip_prefix(['e', 'E']) else {
        return 0;
    };
    let (sign_len, after_sign) = match after_e.strip_prefix(['+', '-']) {
        Some(rest) => (1, rest),
        None => (0, after_e),
    };
    let digits = take_while_len(after_sign, is_decimal);
    if digits == 0 {
        0
    } else {
        1usize.saturating_add(sign_len).saturating_add(digits)
    }
}

fn scan_float_body(body: &str) -> usize {
    let mut len = take_while_len(body, is_decimal);
    if let Some(after_dot) = body.get(len..).and_then(|rest| rest.strip_prefix('.')) {
        len = len
            .saturating_add(1)
            .saturating_add(take_while_len(after_dot, is_decimal));
    }
    let exponent = body.get(len..).map_or(0, scan_exponent);
    len.saturating_add(exponent)
}

fn strip_float_prefix(text: &str) -> Option<&str> {
    for prefix in ["0f", "0F", "0d", "0D", "0r", "0R"] {
        if let Some(body) = text.strip_prefix(prefix) {
            return Some(body);
        }
    }
    None
}

fn scan_number(text: &str, syntax: Syntax) -> (usize, TokenKind) {
    if let Some(body) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        let digits = take_while_len(body, is_hexadecimal);
        if digits > 0 {
            return (digits.saturating_add(2), TokenKind::Integer);
        }
    }
    if let Some(body) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
        let digits = take_while_len(body, is_binary);
        if digits > 0 {
            return (digits.saturating_add(2), TokenKind::Integer);
        }
    }
    if let Some(body) = strip_float_prefix(text)
        && (body.starts_with(is_decimal) || body.starts_with('.'))
    {
        return (scan_float_body(body).saturating_add(2), TokenKind::Float);
    }
    let integer = take_while_len(text, is_decimal);
    let after = text.get(integer..).unwrap_or("");
    if let Some(fraction) = after.strip_prefix('.')
        && fraction.starts_with(is_decimal)
    {
        let frac = take_while_len(fraction, is_decimal);
        let mut total = integer.saturating_add(1).saturating_add(frac);
        total = total.saturating_add(text.get(total..).map_or(0, scan_exponent));
        return (total, TokenKind::Float);
    }
    let mut marker = after.chars();
    if let Some(letter @ ('b' | 'f')) = marker.next() {
        let _ = letter;
        if decode_local_label_number(text.get(..integer).unwrap_or("")).is_ok()
            && !marker
                .next()
                .is_some_and(|ch| syntax.is_symbol_continue(ch))
        {
            return (integer.saturating_add(1), TokenKind::LocalLabelRef);
        }
    }
    (integer, TokenKind::Integer)
}

#[cfg(test)]
mod tests {
    use super::{
        DEFAULT_TOKEN_LIMIT, Lexer, lex, lex_with_token_limit, logical_segments, scan_number,
        try_reserve_tokens,
    };
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::syntax::Syntax;
    use crate::token::{Token, TokenKind};
    use core::mem::size_of;
    use stratum_diagnostics::{FileId, Span};

    fn kinds(source: &str) -> Vec<TokenKind> {
        let tokens = lex(source, FileId::from_raw(0), Syntax::gnu_default()).unwrap();
        tokens.iter().map(|token| token.kind).collect()
    }

    fn lexemes(source: &str) -> Vec<String> {
        let tokens = lex(source, FileId::from_raw(0), Syntax::gnu_default()).unwrap();
        tokens
            .iter()
            .filter(|token| token.kind != TokenKind::Eof)
            .map(|token| token.lexeme(source).to_string())
            .collect()
    }

    fn lexemes_with_syntax(source: &str, syntax: Syntax) -> Vec<String> {
        let tokens = lex(source, FileId::from_raw(0), syntax).unwrap();
        tokens
            .iter()
            .filter(|token| token.kind != TokenKind::Eof)
            .map(|token| token.lexeme(source).to_string())
            .collect()
    }

    #[test]
    fn empty_input_is_just_eof() {
        assert_eq!(kinds(""), vec![TokenKind::Eof]);
    }

    #[test]
    fn bounded_collection_counts_eof_at_the_exact_boundary() {
        let file = FileId::from_raw(0);
        let syntax = Syntax::gnu_default();
        let source = "a,b";
        let tokens = lex_with_token_limit(source, file, syntax, 4).unwrap();
        assert_eq!(
            tokens.iter().map(|token| token.kind).collect::<Vec<_>>(),
            [
                TokenKind::Symbol,
                TokenKind::Comma,
                TokenKind::Symbol,
                TokenKind::Eof,
            ]
        );

        let error = lex_with_token_limit(source, file, syntax, 3).unwrap_err();
        assert_eq!(error.kind, ErrorKind::ResourceLimit);
        assert_eq!(error.span, Span::point(file, 3));

        let error = lex_with_token_limit("", file, syntax, 0).unwrap_err();
        assert_eq!(error.kind, ErrorKind::ResourceLimit);
        assert_eq!(error.span, Span::point(file, 0));
    }

    #[test]
    fn default_limit_budgets_token_metadata_without_limiting_source_bytes() {
        let metadata_bytes = DEFAULT_TOKEN_LIMIT.checked_mul(size_of::<Token>()).unwrap();
        assert!(metadata_bytes >= 15 * 1024 * 1024);
        assert!(metadata_bytes <= 16 * 1024 * 1024);

        let source = "a".repeat(1024 * 1024);
        let tokens =
            lex_with_token_limit(&source, FileId::from_raw(0), Syntax::gnu_default(), 2).unwrap();
        assert_eq!(tokens.len(), 2);
        assert_eq!(
            tokens.first().map(|token| token.kind),
            Some(TokenKind::Symbol)
        );
        assert_eq!(tokens.get(1).map(|token| token.kind), Some(TokenKind::Eof));
    }

    #[test]
    fn failed_token_reservation_maps_to_resource_limit() {
        let file = FileId::from_raw(7);
        let span = Span::new(file, 4, 5);
        let mut tokens = Vec::<Token>::new();
        let error = try_reserve_tokens(&mut tokens, usize::MAX, span).unwrap_err();
        assert_eq!(error.kind, ErrorKind::ResourceLimit);
        assert_eq!(error.span, span);
        assert_eq!(tokens, []);
    }

    #[test]
    fn instruction_with_operands() {
        assert_eq!(
            kinds("movl $1, %eax\n"),
            vec![
                TokenKind::Symbol,
                TokenKind::Symbol,
                TokenKind::Comma,
                TokenKind::Percent,
                TokenKind::Symbol,
                TokenKind::Newline,
                TokenKind::Eof,
            ]
        );
        assert_eq!(
            lexemes("movl $1, %eax"),
            vec!["movl", "$1", ",", "%", "eax"]
        );
    }

    #[test]
    fn labels_and_directives() {
        assert_eq!(
            kinds(".globl main\nmain:\n"),
            vec![
                TokenKind::Symbol,
                TokenKind::Symbol,
                TokenKind::Newline,
                TokenKind::Symbol,
                TokenKind::Colon,
                TokenKind::Newline,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn statement_separator_acts_like_newline() {
        assert_eq!(
            kinds("nop ; nop"),
            vec![
                TokenKind::Symbol,
                TokenKind::Newline,
                TokenKind::Symbol,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn line_and_block_and_slash_comments() {
        assert_eq!(
            kinds("nop # trailing\n"),
            vec![TokenKind::Symbol, TokenKind::Newline, TokenKind::Eof]
        );
        assert_eq!(
            kinds("a /* mid */ b"),
            vec![TokenKind::Symbol, TokenKind::Symbol, TokenKind::Eof]
        );

        let hash_immediate = Syntax {
            comment_chars: "",
            line_comment_chars: "#",
            ..Syntax::gnu_default()
        };
        let tokens = lex("# comment\nmov #1", FileId::from_raw(0), hash_immediate).unwrap();
        assert_eq!(
            tokens.iter().map(|token| token.kind).collect::<Vec<_>>(),
            [
                TokenKind::Newline,
                TokenKind::Symbol,
                TokenKind::Hash,
                TokenKind::Integer,
                TokenKind::Eof,
            ]
        );

        let syntax = Syntax {
            slash_slash_comments: true,
            ..Syntax::gnu_default()
        };
        let tokens = lex("a // tail\nb", FileId::from_raw(0), syntax).unwrap();
        let observed: Vec<TokenKind> = tokens.iter().map(|token| token.kind).collect();
        assert_eq!(
            observed,
            vec![
                TokenKind::Symbol,
                TokenKind::Newline,
                TokenKind::Symbol,
                TokenKind::Eof
            ]
        );
    }

    #[test]
    fn line_continuations_are_spliced() {
        assert_eq!(lexemes("a\\\nb"), vec!["a", "b"]);
        assert_eq!(kinds("a\\\n"), vec![TokenKind::Symbol, TokenKind::Eof]);
        assert_eq!(
            kinds("a # one\\\nstill comment\nb"),
            vec![
                TokenKind::Symbol,
                TokenKind::Newline,
                TokenKind::Symbol,
                TokenKind::Eof
            ]
        );
        assert_eq!(
            lexemes("\"a\\\nb\" '\\\r\nZ'"),
            vec!["\"a\\\nb\"", "'\\\r\nZ'"]
        );
    }

    #[test]
    fn numbers_in_all_forms() {
        assert_eq!(kinds("0 42 0x1f 0b1010 0755"), {
            let mut expected = vec![TokenKind::Integer; 5];
            expected.push(TokenKind::Eof);
            expected
        });
        assert_eq!(
            kinds("1.5 3.14e-2 0f1.0"),
            vec![
                TokenKind::Float,
                TokenKind::Float,
                TokenKind::Float,
                TokenKind::Eof
            ]
        );
    }

    #[test]
    fn float_exponent_variants() {
        // An unsigned exponent is part of the float.
        assert_eq!(lexemes("1.5e3"), vec!["1.5e3"]);
        assert_eq!(kinds("1.5e3"), vec![TokenKind::Float, TokenKind::Eof]);
        // A trailing `e` with no digits is a separate symbol, not part of the float.
        assert_eq!(lexemes("1.0e"), vec!["1.0", "e"]);
        assert_eq!(
            kinds("1.0e"),
            vec![TokenKind::Float, TokenKind::Symbol, TokenKind::Eof]
        );
    }

    #[test]
    fn character_constant_with_escape() {
        assert_eq!(lexemes("'\\n'"), vec!["'\\n'"]);
        assert_eq!(kinds("'\\n'"), vec![TokenKind::Char, TokenKind::Eof]);
    }

    #[test]
    fn remaining_two_char_operators() {
        assert_eq!(
            kinds("a>>1 b<=2 c==3"),
            vec![
                TokenKind::Symbol,
                TokenKind::ShiftRight,
                TokenKind::Integer,
                TokenKind::Symbol,
                TokenKind::LessEqual,
                TokenKind::Integer,
                TokenKind::Symbol,
                TokenKind::EqualEqual,
                TokenKind::Integer,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn local_label_references_versus_symbols() {
        assert_eq!(
            lexemes("1f 2b 10f 2147483647b"),
            vec!["1f", "2b", "10f", "2147483647b"]
        );
        assert_eq!(
            kinds("1f 2b 10f 2147483647b"),
            vec![
                TokenKind::LocalLabelRef,
                TokenKind::LocalLabelRef,
                TokenKind::LocalLabelRef,
                TokenKind::LocalLabelRef,
                TokenKind::Eof
            ]
        );
        // A trailing name character means it is an ordinary number followed by a symbol.
        assert_eq!(lexemes("1bar"), vec!["1", "bar"]);
        assert_eq!(
            kinds("1bar"),
            vec![TokenKind::Integer, TokenKind::Symbol, TokenKind::Eof]
        );
        assert_eq!(
            lexemes("1ff 10ff 10f_ 10F 01b 2147483648f 0b,"),
            vec![
                "1",
                "ff",
                "10",
                "ff",
                "10",
                "f_",
                "10",
                "F",
                "01",
                "b",
                "2147483648",
                "f",
                "0b",
                ",",
            ]
        );
        assert_eq!(
            kinds("1ff 10ff 10f_ 10F 01b 2147483648f 0b,"),
            vec![
                TokenKind::Integer,
                TokenKind::Symbol,
                TokenKind::Integer,
                TokenKind::Symbol,
                TokenKind::Integer,
                TokenKind::Symbol,
                TokenKind::Integer,
                TokenKind::Symbol,
                TokenKind::Integer,
                TokenKind::Symbol,
                TokenKind::Integer,
                TokenKind::Symbol,
                TokenKind::LocalLabelRef,
                TokenKind::Comma,
                TokenKind::Eof
            ]
        );
    }

    #[test]
    fn strings_and_characters() {
        assert_eq!(lexemes("\"hi\\n\" 'A 'B'"), vec!["\"hi\\n\"", "'A", "'B'"]);
        assert_eq!(
            lexemes("'\\123' '\\x41' \"\\x4142\""),
            vec!["'\\123'", "'\\x41'", "\"\\x4142\""]
        );
        assert_eq!(
            kinds("\"hi\" 'A"),
            vec![TokenKind::String, TokenKind::Char, TokenKind::Eof]
        );
    }

    #[test]
    fn malformed_and_empty_character_edges_are_rejected() {
        assert!(lex("''", FileId::from_raw(0), Syntax::gnu_default()).is_err());
        assert_eq!(lexemes("'\\1 '\\18"), vec!["'\\1", "'\\18"]);
        assert_eq!(lexemes("'\\1"), vec!["'\\1"]);
        assert!(lex("'\\x'", FileId::from_raw(0), Syntax::gnu_default()).is_err());
        assert!(lex("'\\x", FileId::from_raw(0), Syntax::gnu_default()).is_err());
        assert!(lex("\"\\x\"", FileId::from_raw(0), Syntax::gnu_default()).is_ok());
    }

    #[test]
    fn syntax_controls_symbol_dollar_and_at_characters() {
        let syntax = Syntax {
            symbol_start_chars: "$@",
            symbol_continue_chars: "$@",
            ..Syntax::gnu_default()
        };
        assert_eq!(
            lexemes_with_syntax("$tmp foo@plt a$b", syntax),
            vec!["$tmp", "foo@plt", "a$b"]
        );
        assert_eq!(lexemes("1f$ 1f@"), vec!["1", "f$", "1f", "@"]);
        assert_eq!(
            lexemes_with_syntax("1f$ 1f@", syntax),
            vec!["1", "f$", "1", "f@"]
        );

        let continuation_only = Syntax {
            symbol_start_chars: "",
            symbol_continue_chars: "$",
            ..Syntax::gnu_default()
        };
        assert_eq!(
            lexemes_with_syntax("foo$bar $foo", continuation_only),
            vec!["foo$bar", "$", "foo"]
        );

        let mmix = Syntax {
            symbol_start_chars: "$:@",
            symbol_continue_chars: "$:",
            ..Syntax::gnu_default()
        };
        assert_eq!(
            lexemes_with_syntax(":global prefix:name label: @ foo@bar", mmix),
            vec![":global", "prefix:name", "label:", "@", "foo", "@bar"]
        );
    }

    #[test]
    fn operators_single_and_double() {
        assert_eq!(
            kinds("a+b<<2 >= 1 != 0 && 1 || 0 <> 2"),
            vec![
                TokenKind::Symbol,
                TokenKind::Plus,
                TokenKind::Symbol,
                TokenKind::ShiftLeft,
                TokenKind::Integer,
                TokenKind::GreaterEqual,
                TokenKind::Integer,
                TokenKind::BangEqual,
                TokenKind::Integer,
                TokenKind::AmpAmp,
                TokenKind::Integer,
                TokenKind::PipePipe,
                TokenKind::Integer,
                TokenKind::LessGreater,
                TokenKind::Integer,
                TokenKind::Eof,
            ]
        );
    }

    #[test]
    fn every_single_character_operator() {
        assert_eq!(
            kinds("- * / %^~! < > = : ( ) [ ] { } @ \\"),
            vec![
                TokenKind::Minus,
                TokenKind::Star,
                TokenKind::Slash,
                TokenKind::Percent,
                TokenKind::Caret,
                TokenKind::Tilde,
                TokenKind::Bang,
                TokenKind::Less,
                TokenKind::Greater,
                TokenKind::Equal,
                TokenKind::Colon,
                TokenKind::LParen,
                TokenKind::RParen,
                TokenKind::LBracket,
                TokenKind::RBracket,
                TokenKind::LBrace,
                TokenKind::RBrace,
                TokenKind::At,
                TokenKind::Backslash,
                TokenKind::Eof,
            ]
        );
        assert_eq!(
            kinds("a|b&c"),
            vec![
                TokenKind::Symbol,
                TokenKind::Pipe,
                TokenKind::Symbol,
                TokenKind::Amp,
                TokenKind::Symbol,
                TokenKind::Eof
            ]
        );
    }

    #[test]
    fn spans_are_byte_accurate() {
        let tokens = lex("ab cd", FileId::from_raw(0), Syntax::gnu_default()).unwrap();
        assert_eq!(tokens.first().map(|token| token.span.start()), Some(0));
        assert_eq!(tokens.first().map(|token| token.span.end()), Some(2));
        let second = tokens.get(1).copied().map(|token: Token| token.span);
        assert_eq!(second.map(Span::start), Some(3));
    }

    #[test]
    fn unicode_is_advanced_by_bytes() {
        let tokens = lex(
            "caf\u{e9}: \u{3bb}\n",
            FileId::from_raw(0),
            Syntax::gnu_default(),
        )
        .unwrap();
        assert_eq!(
            tokens.iter().map(|token| token.kind).collect::<Vec<_>>(),
            [
                TokenKind::Symbol,
                TokenKind::Colon,
                TokenKind::Symbol,
                TokenKind::Newline,
                TokenKind::Eof,
            ]
        );
        assert_eq!(tokens.first().unwrap().lexeme("café: λ\n"), "café");
        assert_eq!(tokens.get(2).unwrap().lexeme("café: λ\n"), "λ");
    }

    #[test]
    fn carriage_returns_are_whitespace() {
        assert_eq!(
            kinds("a\r\nb"),
            vec![
                TokenKind::Symbol,
                TokenKind::Newline,
                TokenKind::Symbol,
                TokenKind::Eof
            ]
        );
    }

    #[test]
    fn unterminated_string_is_rejected() {
        assert!(lex("\"oops", FileId::from_raw(0), Syntax::gnu_default()).is_err());
        assert!(lex("\"oops\n\"", FileId::from_raw(0), Syntax::gnu_default()).is_err());
        assert!(lex("\"trailing\\", FileId::from_raw(0), Syntax::gnu_default()).is_err());
    }

    #[test]
    fn unterminated_block_comment_is_rejected() {
        assert!(lex("a /* open", FileId::from_raw(0), Syntax::gnu_default()).is_err());
    }

    #[test]
    fn empty_and_dangling_character_constants() {
        assert!(lex("'", FileId::from_raw(0), Syntax::gnu_default()).is_err());
        assert!(lex("'\\", FileId::from_raw(0), Syntax::gnu_default()).is_err());
    }

    #[test]
    fn unexpected_character_is_reported() {
        assert!(lex("`", FileId::from_raw(0), Syntax::gnu_default()).is_err());
    }

    #[test]
    fn lexer_yields_eof_repeatedly() {
        let mut lexer = Lexer::new("", FileId::from_raw(0), Syntax::gnu_default());
        assert_eq!(
            lexer.next_token().map(|token| token.kind),
            Ok(TokenKind::Eof)
        );
        assert_eq!(
            lexer.next_token().map(|token| token.kind),
            Ok(TokenKind::Eof)
        );
    }

    #[test]
    fn logical_segments_share_lexer_boundaries() {
        let syntax = Syntax {
            comment_chars: "",
            line_comment_chars: "#",
            slash_slash_comments: true,
            ..Syntax::gnu_default()
        };
        let source = concat!(
            "one; # comment ; hidden\n",
            ".ascii \"two;still\"; // three;hidden\n",
            ".byte '; /* four;\ncontinued */; five\n",
        );
        let segments = logical_segments(source, syntax)
            .map(|(segment, start, end)| (segment.to_string(), start, end))
            .collect::<Vec<_>>();
        assert_eq!(
            segments
                .iter()
                .map(|segment| segment.0.as_str())
                .collect::<Vec<_>>(),
            [
                "one;",
                " # comment ; hidden\n",
                ".ascii \"two;still\";",
                " // three;hidden\n",
                ".byte '; /* four;\ncontinued */;",
                " five\n",
            ]
        );
        assert_eq!(segments.first().map(|segment| segment.1), Some(0));
        assert_eq!(segments.last().map(|segment| segment.2), Some(source.len()));
    }

    #[test]
    fn logical_segments_splice_physical_continuations() {
        let source = "name \\\r\nvalue; # continued \\\ncomment;next\n";
        let segments = logical_segments(source, Syntax::gnu_default())
            .map(|(segment, _, _)| segment)
            .collect::<Vec<_>>();
        assert_eq!(
            segments,
            ["name \\\r\nvalue;", " # continued \\\ncomment;next\n"]
        );
    }

    #[test]
    fn logical_segments_cover_string_and_character_edge_cases() {
        let syntax = Syntax::gnu_default();
        let string = ".ascii \"left\\\nright\\\"quoted\";next";
        assert_eq!(
            logical_segments(string, syntax)
                .map(|(segment, _, _)| segment)
                .collect::<Vec<_>>(),
            [".ascii \"left\\\nright\\\"quoted\";", "next"]
        );

        let unterminated = "\"left\nright";
        assert_eq!(
            logical_segments(unterminated, syntax)
                .map(|(segment, _, _)| segment)
                .collect::<Vec<_>>(),
            ["\"left\n", "right"]
        );
        assert_eq!(
            logical_segments("\"left\\", syntax)
                .map(|(segment, _, _)| segment)
                .collect::<Vec<_>>(),
            ["\"left\\"]
        );

        for source in [
            "'",
            "'\n",
            "'\\",
            "'\\1",
            "'\\18;",
            "'\\123'",
            "'\\x2f'",
            "'\\q'",
            "'\\\r\nx'",
        ] {
            let segments = logical_segments(source, syntax)
                .map(|(segment, _, _)| segment)
                .collect::<Vec<_>>();
            assert_ne!(segments, [] as [&str; 0]);
            assert_eq!(segments.concat(), source);
        }
    }

    #[test]
    fn scan_number_handles_degenerate_prefixes() {
        // "0x" with no hex digits falls back to integer 0 then a symbol.
        assert_eq!(
            scan_number("0xg", Syntax::gnu_default()),
            (1, TokenKind::Integer)
        );
        // "0b" not followed by a binary digit becomes a local-label reference.
        assert_eq!(
            scan_number("0b,", Syntax::gnu_default()),
            (2, TokenKind::LocalLabelRef)
        );
        // Bare exponent without a fractional part stays an integer.
        assert_eq!(
            scan_number("1e5", Syntax::gnu_default()),
            (1, TokenKind::Integer)
        );
        // Float prefix with no body is not a float.
        assert_eq!(
            scan_number("0f;", Syntax::gnu_default()),
            (2, TokenKind::LocalLabelRef)
        );
        // Float prefix without a fractional point still scans as a float.
        assert_eq!(
            scan_number("0f1e5", Syntax::gnu_default()),
            (5, TokenKind::Float)
        );
        assert_eq!(
            scan_number("0f42", Syntax::gnu_default()),
            (4, TokenKind::Float)
        );
        // Float prefix followed directly by a decimal point scans as a float.
        assert_eq!(
            scan_number("0f.5", Syntax::gnu_default()),
            (4, TokenKind::Float)
        );
        // Decimal integer followed by a dot without fractional digits stays an integer.
        assert_eq!(
            scan_number("1.foo", Syntax::gnu_default()),
            (1, TokenKind::Integer)
        );
    }

    #[test]
    fn block_comment_star_and_disabled_block_comments_and_unterminated_hex_char() {
        let syntax = Syntax::gnu_default();
        assert_eq!(
            logical_segments("/* a * b */ x", syntax)
                .map(|(segment, _, _)| segment)
                .collect::<Vec<_>>(),
            ["/* a * b */ x"]
        );
        assert_eq!(
            logical_segments("'\\xab", syntax)
                .map(|(segment, _, _)| segment)
                .collect::<Vec<_>>(),
            ["'\\xab"]
        );

        let no_block = Syntax {
            block_comments: false,
            ..Syntax::gnu_default()
        };
        assert_eq!(
            lexemes_with_syntax("a /* b", no_block),
            vec!["a", "/", "*", "b"]
        );
    }
}

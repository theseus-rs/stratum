//! The token vocabulary produced by the GAS lexer.

use stratum_diagnostics::Span;

/// The lexical class of a [`Token`].
///
/// Tokens are deliberately payload-free and [`Copy`]: the spelling of a symbol or literal is
/// recovered from the source text via the token's [`Span`], and numeric/string values are
/// decoded on demand by [`decode_integer`](crate::decode_integer),
/// [`decode_char`](crate::decode_char), and [`decode_string`](crate::decode_string).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenKind {
    /// A symbol or identifier, for example `main`, `.text`, `_start`, or `r0`.
    Symbol,
    /// An integer literal, for example `42`, `0x1f`, `0b1010`, or `0755`.
    Integer,
    /// A floating-point literal, for example `1.5`, `3.14e-2`, or `0f1.0`.
    Float,
    /// A `"..."` string literal (the span includes the surrounding quotes).
    String,
    /// A `'c` character constant (the span includes the leading quote).
    Char,
    /// A local-label reference such as `1f` (forward) or `123b` (backward).
    LocalLabelRef,
    /// `,`
    Comma,
    /// `:`
    Colon,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `*`
    Star,
    /// `/`
    Slash,
    /// `%`
    Percent,
    /// `<<`
    ShiftLeft,
    /// `>>`
    ShiftRight,
    /// `|`
    Pipe,
    /// `||`
    PipePipe,
    /// `&`
    Amp,
    /// `&&`
    AmpAmp,
    /// `^`
    Caret,
    /// `~`
    Tilde,
    /// `!`
    Bang,
    /// `<`
    Less,
    /// `<=`
    LessEqual,
    /// `<>` (GAS spelling of "not equal")
    LessGreater,
    /// `>`
    Greater,
    /// `>=`
    GreaterEqual,
    /// `=`
    Equal,
    /// `==`
    EqualEqual,
    /// `!=`
    BangEqual,
    /// `@`
    At,
    /// `$`
    Dollar,
    /// `#` (an immediate prefix on targets such as Arm and `AArch64`).
    Hash,
    /// `\`
    Backslash,
    /// The end of a logical line (a newline or a statement-separator character).
    Newline,
    /// The end of the input.
    Eof,
}

/// A single lexical token: its [`TokenKind`] and the source [`Span`] it covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Token {
    /// The lexical class of the token.
    pub kind: TokenKind,
    /// The half-open byte range the token covers in its source file.
    pub span: Span,
}

impl Token {
    /// Creates a token of `kind` covering `span`.
    #[must_use]
    pub const fn new(kind: TokenKind, span: Span) -> Self {
        Self { kind, span }
    }

    /// Returns the token's verbatim spelling from `source`.
    ///
    /// Returns an empty string if the span falls outside `source`, which cannot happen for
    /// tokens produced by [`Lexer`](crate::Lexer) against the same source.
    #[must_use]
    pub fn lexeme(self, source: &str) -> &str {
        let start = self.span.start() as usize;
        let end = self.span.end() as usize;
        source.get(start..end).unwrap_or("")
    }
}

#[cfg(test)]
mod tests {
    use super::{Token, TokenKind};
    use crate::alloc_prelude::*;
    use stratum_diagnostics::{FileId, Span};

    fn span(start: u32, end: u32) -> Span {
        Span::new(FileId::from_raw(0), start, end)
    }

    #[test]
    fn lexeme_reads_the_spanned_text() {
        let source = "movq %rax";
        let token = Token::new(TokenKind::Symbol, span(0, 4));
        assert_eq!(token.lexeme(source), "movq");
        assert_eq!(token.kind, TokenKind::Symbol);
    }

    #[test]
    fn lexeme_out_of_range_is_empty() {
        let token = Token::new(TokenKind::Eof, span(100, 200));
        assert_eq!(token.lexeme("short"), "");
    }

    #[test]
    fn tokens_compare_and_format() {
        let token = Token::new(TokenKind::Comma, span(1, 2));
        assert_eq!(token, Token::new(TokenKind::Comma, span(1, 2)));
        assert_ne!(token, Token::new(TokenKind::Colon, span(1, 2)));
        assert!(format!("{token:?}").contains("Comma"));
    }
}

//! Public API integration tests for `stratum_gas_lexer`.

use core::error::Error as _;
use stratum_diagnostics::{FileId, Span};
use stratum_gas_lexer::{Error, ErrorKind, Syntax, TokenKind, decode_char, decode_string, lex};

#[test]
fn public_lexer_error_syntax_float_and_escape_decoders() {
    let syntax = Syntax::default();
    let file = FileId::from_raw(0);

    let tokens = lex("0f1.5e+2 0f.5 1.foo", file, syntax).unwrap();
    assert_eq!(
        tokens.first().map(|token| token.kind),
        Some(TokenKind::Float)
    );
    assert_eq!(
        tokens.get(1).map(|token| token.kind),
        Some(TokenKind::Float)
    );
    assert_eq!(
        tokens.get(2).map(|token| token.kind),
        Some(TokenKind::Integer)
    );

    assert_eq!(
        decode_string("\"a\\\r\nb\\12\\x2a\""),
        Ok(b"ab\x0a*".to_vec())
    );
    assert_eq!(decode_char("'\\12'"), Ok(0o12));
    assert_eq!(decode_char("'\\x41'"), Ok(0x41));

    let err = Error::new(ErrorKind::InvalidEscape, Span::point(file, 0));
    assert_eq!(err.kind.message(), "invalid escape sequence");
    assert_eq!(err.to_string(), err.kind.to_string());
    assert!(err.source().is_some());
}

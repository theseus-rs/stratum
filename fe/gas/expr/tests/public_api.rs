//! Public API integration tests for `stratum_gas_expr`.

use core::error::Error as _;
use stratum_arena::Symbol;
use stratum_asm::AsmSectionId;
use stratum_diagnostics::{FileId, Span};
use stratum_gas_expr::{
    BinaryOp, Error, ErrorKind, EvalWarning, Expr, FoldValue, UnaryOp, contains_location, eval,
    eval_dot_relative, eval_with_location, eval_with_location_and_warnings, lower,
    lower_with_location, parse, try_eval_with_location, try_eval_with_location_and_warnings,
};
use stratum_gas_lexer::{Syntax, Token, TokenKind, lex};

#[test]
fn public_parser_ast_and_error_surface() {
    let file = FileId::from_raw(0);
    let span = Span::point(file, 0);
    let parse_text = |source: &str| {
        let tokens = lex(source, file, Syntax::gnu_default()).unwrap();
        parse(&tokens, source, file).unwrap()
    };

    let unary = Expr::unary(UnaryOp::Neg, Expr::Integer(4));
    assert!(!unary.has_unconsumed_bignum());
    let big = Expr::BigInteger(u128::MAX);
    assert!(big.has_unconsumed_bignum());
    let reloc = Expr::reloc(String::from("plt"), unary, span);
    assert!(!reloc.has_unconsumed_bignum());

    // Error display, message, source, unspanned.
    let err = Error::unspanned(ErrorKind::DifferentSections);
    assert_eq!(
        err.kind.message(),
        "operation combines symbols in different segments"
    );
    assert_eq!(err.to_string(), err.kind.to_string());
    assert!(err.source().is_some());

    // Empty token slice and trailing-token syntax error.
    assert_eq!(
        parse(&[], "", file).unwrap_err().kind,
        ErrorKind::ExpectedExpression
    );
    let plus_tokens = lex("+", file, Syntax::gnu_default()).unwrap();
    let plus_no_eof = plus_tokens.get(..1).unwrap();
    assert_eq!(
        parse(plus_no_eof, "+", file).unwrap_err().kind,
        ErrorKind::ExpectedExpression
    );

    // Relocation modifier parsing exercises `following`.
    let parsed_reloc = parse_text("foo@plt");
    assert!(matches!(parsed_reloc, Expr::Reloc { .. }));

    // Lexer-derived errors on integer and char tokens exercise `ErrorKind::from_lexer`.
    let bad_int = "09";
    let bad_int_tokens = lex(bad_int, file, Syntax::gnu_default()).unwrap();
    assert!(parse(&bad_int_tokens, bad_int, file).is_err());

    let bad_char = "'\\x";
    let bad_char_tokens = [Token::new(TokenKind::Char, Span::new(file, 0, 3))];
    assert!(parse(&bad_char_tokens, bad_char, file).is_err());

    // Exceeding WORK_LIMIT triggers ExpressionTooComplex via advance().
    let mut long = String::from("1");
    for _ in 0..2_100 {
        long.push_str("+1");
    }
    let long_tokens = lex(&long, file, Syntax::gnu_default()).unwrap();
    assert_eq!(
        parse(&long_tokens, &long, file).unwrap_err().kind,
        ErrorKind::ExpressionTooComplex
    );
}

#[test]
fn public_eval_location_and_lowering_surface() {
    let file = FileId::from_raw(0);
    let parse_text = |source: &str| {
        let tokens = lex(source, file, Syntax::gnu_default()).unwrap();
        parse(&tokens, source, file).unwrap()
    };
    let sec1 = AsmSectionId::from_raw(1);
    let sec2 = AsmSectionId::from_raw(2);
    let none_int = |_: &str| None;
    let resolve_fold = |name: &str| match name {
        "k" => Some(FoldValue::Absolute(5)),
        "s1" => Some(FoldValue::SectionRelative {
            section: sec1,
            offset: 10,
        }),
        "s2" => Some(FoldValue::SectionRelative {
            section: sec2,
            offset: 20,
        }),
        _ => None,
    };

    assert_eq!(EvalWarning::DivideByZero.message(), "division by zero");

    // eval() warning closure + shr closure + relocatable_form closures on both sides.
    assert_eq!(eval(&parse_text("1 / 0"), &none_int), Some(1));
    assert_eq!(eval(&parse_text("8 >> 1"), &none_int), Some(4));
    assert_eq!(eval(&parse_text("(u + 3) - (u + 1)"), &none_int), Some(2));

    // Location helpers.
    let dot_plus = parse_text(". + 4");
    assert!(contains_location(&dot_plus));
    assert_eq!(eval_dot_relative(&dot_plus, &none_int), Some(4));

    // eval_with_location / try_eval_with_location / *_and_warnings.
    assert_eq!(
        try_eval_with_location(&parse_text("1 / 0"), sec1, 0, &resolve_fold),
        Ok(Some(FoldValue::Absolute(1)))
    );
    assert_eq!(
        eval_with_location(&parse_text("-k"), sec1, 0, &resolve_fold),
        Some(FoldValue::Absolute(-5))
    );
    assert_eq!(
        eval_with_location(&parse_text(". + 4"), sec1, 16, &resolve_fold),
        Some(FoldValue::SectionRelative {
            section: sec1,
            offset: 20,
        })
    );
    assert_eq!(
        eval_with_location(&parse_text("4 + ."), sec1, 16, &resolve_fold),
        Some(FoldValue::SectionRelative {
            section: sec1,
            offset: 20,
        })
    );
    assert_eq!(
        eval_with_location(&parse_text(". - s1"), sec1, 16, &resolve_fold),
        Some(FoldValue::Absolute(6))
    );
    assert_eq!(
        try_eval_with_location(&parse_text("s1 - s2"), sec1, 0, &resolve_fold),
        Err(ErrorKind::DifferentSections)
    );
    assert_eq!(
        eval_with_location(&parse_text("(u + k) - (u + 1)"), sec1, 0, &resolve_fold),
        Some(FoldValue::Absolute(4))
    );
    assert_eq!(
        eval_with_location(&parse_text("1 && 2"), sec1, 0, &resolve_fold),
        Some(FoldValue::Absolute(1))
    );
    assert_eq!(
        eval_with_location(&parse_text("u"), sec1, 0, &resolve_fold),
        None
    );

    let mut warnings = Vec::new();
    assert_eq!(
        eval_with_location_and_warnings(
            &Expr::binary(BinaryOp::Add, Expr::BigInteger(u128::MAX), Expr::Integer(1)),
            sec1,
            0,
            &resolve_fold,
            &mut |w| warnings.push(w),
        ),
        Some(FoldValue::Absolute(1))
    );
    assert_eq!(warnings, [EvalWarning::LeftOperandIsBignum]);
    assert_eq!(
        try_eval_with_location_and_warnings(&parse_text("k"), sec1, 0, &resolve_fold, &mut |_| {},),
        Ok(Some(FoldValue::Absolute(5)))
    );

    // Lowering surface including location, unary, binary, fold_determined, and eval_binary_operand warning.
    let mut intern = |_name: &str| Symbol::default();
    assert!(lower(&parse_text("(1 / 0) + sym"), &mut intern).is_some());
    assert!(lower(&parse_text("1 && 2"), &mut intern).is_some());
    assert!(lower(&parse_text("-sym"), &mut intern).is_some());
    assert!(lower(&parse_text("+1"), &mut intern).is_some());
    assert!(lower_with_location(&parse_text(". + sym"), sec1, 8, &mut intern).is_some());
}

//! Parsing of statements.

use crate::alloc_prelude::*;
use crate::parser::{PResult, Parser};
use stratum_c_ast::{CNode, CNodeId, TypeSpecifier};
use stratum_c_lexer::{Dialect, Keyword, Punctuator, TokenKind};
use stratum_diagnostics::Span;

impl Parser<'_> {
    /// Parses a `{ ... }` compound statement, introducing a new scope.
    pub(crate) fn parse_compound_statement(&mut self) -> PResult<CNodeId> {
        let start = self.expect_punct(Punctuator::LBrace)?;
        let items = self.with_scope(|p| {
            let mut items = Vec::new();
            let mut seen_statement = false;
            while !p.is_punct(Punctuator::RBrace) && !p.at_eof() {
                let is_decl = p.at_declaration_start();
                if is_decl && seen_statement && !p.supports(Dialect::C99) {
                    p.error("declarations after statements require c99 or later");
                    p.synchronize();
                    continue;
                }
                match p.parse_block_item() {
                    Ok(id) => items.push(id),
                    Err(_) => p.synchronize(),
                }
                if !is_decl {
                    seen_statement = true;
                }
            }
            items
        });
        let end = self.expect_punct(Punctuator::RBrace)?;
        self.alloc_node(CNode::Compound(items), start.to(end))
    }

    fn parse_block_item(&mut self) -> PResult<CNodeId> {
        self.skip_attribute_specifiers()?;
        if let TokenKind::Keyword(kw) = self.peek_kind()
            && crate::decl::is_static_assert_keyword(kw)
        {
            return self.parse_static_assert();
        }
        if self.at_declaration_start() {
            self.parse_declaration()
        } else {
            self.parse_statement_inner(true)
        }
    }

    /// Parses a local declaration (reusing the external-declaration declarator machinery).
    fn parse_declaration(&mut self) -> PResult<CNodeId> {
        self.skip_attribute_specifiers()?;
        if let TokenKind::Keyword(kw) = self.peek_kind()
            && crate::decl::is_static_assert_keyword(kw)
        {
            return self.parse_static_assert();
        }
        let start = self.peek().span;
        let mut specifiers = self.parse_decl_specifiers()?;
        if self.is_punct(Punctuator::Semicolon) {
            if specifiers.type_specifiers.is_empty() {
                return Err(self.error("expected a type specifier in declaration"));
            }
            if !crate::decl::allows_declaratorless_declaration(&specifiers) {
                return Err(self.error_at(
                    start,
                    "declaration does not declare anything (expected a declarator, tag, or enumerator)",
                ));
            }
            let end = self.bump().span;
            return self.alloc_node(
                CNode::Declaration {
                    specifiers,
                    declarators: Vec::new(),
                },
                start.to(end),
            );
        }
        if self.supports(Dialect::C99) && specifiers.type_specifiers.is_empty() {
            return Err(self.error("expected a type specifier in declaration"));
        }
        if crate::decl::decl_specifiers_is_empty(&specifiers) {
            return Err(self.error("expected a declaration specifier"));
        }
        if specifiers.type_specifiers.is_empty() {
            specifiers.type_specifiers.push(TypeSpecifier::Int);
        }
        let first = self.parse_declarator(crate::decl::DeclaratorMode::Named)?;
        self.finish_declaration(specifiers, first, start)
    }

    /// Parses a statement outside a direct compound-statement `block-item` position.
    pub(crate) fn parse_statement(&mut self) -> PResult<CNodeId> {
        self.parse_statement_inner(false)
    }

    fn parse_statement_inner(&mut self, in_block_item: bool) -> PResult<CNodeId> {
        self.skip_attribute_specifiers()?;
        match self.peek_kind() {
            TokenKind::Punct(Punctuator::LBrace) => self.parse_compound_statement(),
            TokenKind::Keyword(Keyword::If) => self.parse_if(),
            TokenKind::Keyword(Keyword::While) => self.parse_while(),
            TokenKind::Keyword(Keyword::Do) => self.parse_do_while(),
            TokenKind::Keyword(Keyword::For) => self.parse_for(),
            TokenKind::Keyword(Keyword::Return) => self.parse_return(),
            TokenKind::Keyword(Keyword::Break) => self.parse_simple(CNode::Break),
            TokenKind::Keyword(Keyword::Continue) => self.parse_simple(CNode::Continue),
            TokenKind::Keyword(Keyword::Goto) => self.parse_goto(),
            TokenKind::Keyword(Keyword::Switch) => self.parse_switch(),
            TokenKind::Keyword(Keyword::Case) => self.parse_case(in_block_item),
            TokenKind::Keyword(Keyword::Default) => self.parse_default(in_block_item),
            TokenKind::Identifier(_)
                if self.peek2_kind() == TokenKind::Punct(Punctuator::Colon) =>
            {
                self.parse_label(in_block_item)
            }
            _ => self.parse_expr_statement(),
        }
    }

    /// Parses a substatement of a selection or iteration statement inside its own C99/C11 block
    /// scope (ISO C11 §6.8.4p3, §6.8.5p5).
    fn parse_substatement(&mut self) -> PResult<CNodeId> {
        self.with_scope(Self::parse_statement)
    }

    fn parse_if(&mut self) -> PResult<CNodeId> {
        let start = self.bump().span; // `if`
        self.with_scope(|p| {
            p.expect_punct(Punctuator::LParen)?;
            let cond = p.parse_expr()?;
            p.expect_punct(Punctuator::RParen)?;
            let then_branch = p.parse_substatement()?;
            let else_branch = if p.eat_keyword(Keyword::Else) {
                Some(p.parse_substatement()?)
            } else {
                None
            };
            let end = else_branch.unwrap_or(then_branch);
            let node = CNode::If {
                cond,
                then_branch,
                else_branch,
            };
            p.alloc_node(node, start.to(p.ast.span(end)))
        })
    }

    fn parse_while(&mut self) -> PResult<CNodeId> {
        let start = self.bump().span; // `while`
        self.with_scope(|p| {
            p.expect_punct(Punctuator::LParen)?;
            let cond = p.parse_expr()?;
            p.expect_punct(Punctuator::RParen)?;
            let body = p.parse_substatement()?;
            let span = start.to(p.ast.span(body));
            p.alloc_node(CNode::While { cond, body }, span)
        })
    }

    fn parse_do_while(&mut self) -> PResult<CNodeId> {
        let start = self.bump().span; // `do`
        self.with_scope(|p| {
            let body = p.parse_substatement()?;
            if !p.eat_keyword(Keyword::While) {
                return Err(p.error("expected `while` after `do` body"));
            }
            p.expect_punct(Punctuator::LParen)?;
            let cond = p.parse_expr()?;
            p.expect_punct(Punctuator::RParen)?;
            let end = p.expect_punct(Punctuator::Semicolon)?;
            p.alloc_node(CNode::DoWhile { body, cond }, start.to(end))
        })
    }

    fn parse_for(&mut self) -> PResult<CNodeId> {
        let start = self.bump().span; // `for`
        self.expect_punct(Punctuator::LParen)?;
        self.with_scope(|p| {
            let init = p.parse_for_init()?;
            let cond = p.parse_optional_expr(Punctuator::Semicolon)?;
            p.expect_punct(Punctuator::Semicolon)?;
            let step = p.parse_optional_expr(Punctuator::RParen)?;
            p.expect_punct(Punctuator::RParen)?;
            let body = p.parse_substatement()?;
            let span = start.to(p.ast.span(body));
            let node = CNode::For {
                init,
                cond,
                step,
                body,
            };
            p.alloc_node(node, span)
        })
    }

    fn parse_for_init(&mut self) -> PResult<Option<CNodeId>> {
        self.skip_attribute_specifiers()?;
        if self.eat_punct(Punctuator::Semicolon) {
            return Ok(None);
        }
        if self.at_declaration_start() {
            self.require(Dialect::C99, "declaration in `for` initializer")?;
            let start = self.peek().span;
            let specifiers = self.parse_decl_specifiers()?;
            if specifiers.type_specifiers.is_empty() {
                return Err(
                    self.error("expected a type specifier in `for` initializer declaration")
                );
            }
            let first = self.parse_declarator(crate::decl::DeclaratorMode::Named)?;
            return Ok(Some(self.finish_declaration(specifiers, first, start)?));
        }
        let expr = self.parse_expr()?;
        self.expect_punct(Punctuator::Semicolon)?;
        Ok(Some(expr))
    }

    fn parse_optional_expr(&mut self, terminator: Punctuator) -> PResult<Option<CNodeId>> {
        if self.is_punct(terminator) {
            return Ok(None);
        }
        Ok(Some(self.parse_expr()?))
    }

    fn parse_return(&mut self) -> PResult<CNodeId> {
        let start = self.bump().span; // `return`
        let value = if self.is_punct(Punctuator::Semicolon) {
            None
        } else {
            Some(self.parse_expr()?)
        };
        let end = self.expect_punct(Punctuator::Semicolon)?;
        self.alloc_node(CNode::Return(value), start.to(end))
    }

    fn parse_simple(&mut self, node: CNode) -> PResult<CNodeId> {
        let start = self.bump().span; // `break` / `continue`
        let end = self.expect_punct(Punctuator::Semicolon)?;
        self.alloc_node(node, start.to(end))
    }

    fn parse_goto(&mut self) -> PResult<CNodeId> {
        let start = self.bump().span; // `goto`
        let Some(label) = self.eat_identifier() else {
            return Err(self.error("expected a label after `goto`"));
        };
        let end = self.expect_punct(Punctuator::Semicolon)?;
        self.alloc_node(CNode::Goto(label), start.to(end))
    }

    fn parse_label(&mut self, in_block_item: bool) -> PResult<CNodeId> {
        let start = self.peek().span;
        let Some(name) = self.eat_identifier() else {
            return Err(self.error("expected a label name"));
        };
        self.expect_punct(Punctuator::Colon)?;
        let body = self.parse_label_body(start, in_block_item)?;
        self.alloc_label(name, body, start)
    }

    /// Parses the item following a `label:`, `case ...:`, or `default:` colon.
    ///
    /// Per ISO C23 §6.8.1–§6.8.2 (N2508), labeled declarations and free-standing labels
    /// immediately before `}` are permitted only as `block-item`s directly inside a compound
    /// statement (including chained labels inside one), not as substatements of `if`/`else`/
    /// `while`/`do`/`for`/`switch`.
    fn parse_label_body(&mut self, start: Span, in_block_item: bool) -> PResult<CNodeId> {
        if in_block_item && self.supports(Dialect::C23) {
            if self.at_declaration_start() {
                return self.parse_declaration();
            }
            if self.is_punct(Punctuator::RBrace) {
                return self.alloc_node(CNode::ExprStmt(None), start);
            }
        }
        self.parse_statement_inner(in_block_item)
    }

    fn alloc_label(
        &mut self,
        name: stratum_arena::Symbol,
        body: CNodeId,
        start: Span,
    ) -> PResult<CNodeId> {
        let span = start.to(self.ast.span(body));
        self.alloc_node(CNode::Label { name, body }, span)
    }

    fn parse_switch(&mut self) -> PResult<CNodeId> {
        let start = self.bump().span; // `switch`
        self.with_scope(|p| {
            p.expect_punct(Punctuator::LParen)?;
            let cond = p.parse_expr()?;
            p.expect_punct(Punctuator::RParen)?;
            let body = p.parse_substatement()?;
            let span = start.to(p.ast.span(body));
            p.alloc_node(CNode::Switch { cond, body }, span)
        })
    }

    fn parse_case(&mut self, in_block_item: bool) -> PResult<CNodeId> {
        let start = self.bump().span; // `case`
        let value = self.parse_conditional()?;
        self.expect_punct(Punctuator::Colon)?;
        let body = self.parse_label_body(start, in_block_item)?;
        let span = start.to(self.ast.span(body));
        self.alloc_node(CNode::Case { value, body }, span)
    }

    fn parse_default(&mut self, in_block_item: bool) -> PResult<CNodeId> {
        let start = self.bump().span; // `default`
        self.expect_punct(Punctuator::Colon)?;
        let body = self.parse_label_body(start, in_block_item)?;
        let span = start.to(self.ast.span(body));
        self.alloc_node(CNode::Default { body }, span)
    }

    fn parse_expr_statement(&mut self) -> PResult<CNodeId> {
        let start = self.peek().span;
        if self.is_punct(Punctuator::Semicolon) {
            let end = self.bump().span;
            return self.alloc_node(CNode::ExprStmt(None), start.to(end));
        }
        let expr = self.parse_expr()?;
        let end = self.expect_punct(Punctuator::Semicolon)?;
        self.alloc_node(CNode::ExprStmt(Some(expr)), start.to(end))
    }
}

#[cfg(test)]
mod tests {
    use crate::alloc_prelude::*;
    use crate::parser::Parser;
    use stratum_arena::Interner;
    use stratum_c_ast::{CAst, CNode};
    use stratum_c_lexer::{Dialect, Keyword, Punctuator, Token, TokenKind};
    use stratum_diagnostics::{FileId, Span};
    use stratum_utils::HashMap;

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    fn parser_with(tokens: &[Token]) -> Parser<'_> {
        Parser {
            tokens,
            pos: 0,
            ast: CAst::with_interner(Interner::new()),
            diagnostics: Vec::new(),
            names: vec![HashMap::default()],
            dialect: Dialect::DEFAULT,
        }
    }

    #[test]
    fn local_empty_declaration_is_preserved() {
        let mut interner = Interner::new();
        let tag = interner.intern("S").unwrap();
        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Struct),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(tag),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
            ast: CAst::with_interner(interner),
            diagnostics: Vec::new(),
            names: vec![HashMap::default()],
            dialect: Dialect::DEFAULT,
        };
        let id = parser.parse_declaration().ok().unwrap();
        assert_eq!(
            parser.ast.node(id),
            &CNode::Declaration {
                specifiers: stratum_c_ast::DeclSpecifiers {
                    type_specifiers: vec![stratum_c_ast::TypeSpecifier::Struct {
                        tag: Some(tag),
                        fields: None,
                    }],
                    ..stratum_c_ast::DeclSpecifiers::default()
                },
                declarators: Vec::new(),
            }
        );

        let bad_tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Int),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut bad_parser = parser_with(&bad_tokens);
        assert!(bad_parser.parse_declaration().is_err());
    }

    #[test]
    fn malformed_do_goto_and_label_paths_report_errors() {
        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Do),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens);
        assert!(parser.parse_statement().is_err());

        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Goto),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens);
        assert!(parser.parse_statement().is_err());

        let tokens = [Token {
            kind: TokenKind::Punct(Punctuator::Semicolon),
            span: span(),
        }];
        let mut parser = parser_with(&tokens);
        assert!(parser.parse_label(false).is_err());
    }

    #[test]
    fn label_with_empty_statement_body_parses_directly() {
        let tokens = [
            Token {
                kind: TokenKind::Identifier(stratum_arena::Symbol::default()),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Colon),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens);
        parser.parse_label(false).ok().unwrap();
    }

    #[test]
    fn declaration_entry_handles_static_assert_directly() {
        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::StaticAssert),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Integer {
                    value: 1,
                    unsigned: false,
                    spelling: None,
                },
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Comma),
                span: span(),
            },
            Token {
                kind: TokenKind::String(stratum_arena::Symbol::default()),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens);
        parser.dialect = Dialect::C11;
        parser.parse_declaration().ok().unwrap();
    }

    #[test]
    fn remaining_statement_edges_parse_directly() {
        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::LBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Int),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(stratum_arena::Symbol::default()),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBrace),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens);
        parser.dialect = Dialect::C89;
        let compound = parser.parse_compound_statement().ok().unwrap();
        assert!(matches!(parser.ast.node(compound), CNode::Compound(_)));
        assert!(!parser.diagnostics.is_empty());

        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::If),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Integer {
                    value: 1,
                    unsigned: false,
                    spelling: None,
                },
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Else),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens);
        parser.parse_statement().ok().unwrap();

        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Return),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens);
        parser.parse_statement().ok().unwrap();

        let tokens = [
            Token {
                kind: TokenKind::Identifier(stratum_arena::Symbol::default()),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Colon),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBrace),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens);
        parser.dialect = Dialect::C23;
        parser.parse_label(true).ok().unwrap();
        let mut non_block_parser = parser_with(&tokens);
        non_block_parser.dialect = Dialect::C23;
        assert!(non_block_parser.parse_label(false).is_err());
    }

    #[test]
    fn declaration_missing_specifiers_edges() {
        // Storage-class specifier with no type specifier before `;` in block scope.
        let static_only = [
            Token {
                kind: TokenKind::Keyword(Keyword::Static),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&static_only);
        assert!(parser.parse_declaration().is_err());

        // C89 `parse_declaration` called on a token with no declaration specifiers at all.
        let ident_only = [
            Token {
                kind: TokenKind::Identifier(stratum_arena::Symbol::default()),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&ident_only);
        parser.dialect = Dialect::C89;
        assert!(parser.parse_declaration().is_err());
    }
}

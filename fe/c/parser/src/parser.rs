//! The recursive-descent parser: cursor, scopes, and the top-level grammar.

use crate::alloc_prelude::*;
use stratum_utils::HashMap;

use stratum_arena::{Interner, Symbol};
use stratum_c_ast::{
    AlignmentSpecifier, CAst, CNode, CNodeId, DeclSpecifiers, Declarator, Derivation, Designator,
    InitDeclarator, InitItem, StorageClass, TypeName, TypeSpecifier, TypeofOperand,
};
use stratum_c_lexer::{Dialect, Keyword, Punctuator, Token, TokenKind};
use stratum_diagnostics::{Diagnostic, FileId, Label, Span};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NameClass {
    Typedef,
    Ordinary,
}

/// The result of parsing a translation unit via [`parse`] or [`parse_with_dialect`].
#[derive(Debug)]
pub struct ParseResult {
    /// The parsed [`CAst`] (its root is the translation unit, if parsing produced one).
    pub ast: CAst,
    /// [`Diagnostic`]s produced during parsing.
    pub diagnostics: Vec<Diagnostic>,
}

impl ParseResult {
    /// Returns `true` if any error-severity diagnostics were produced.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.diagnostics.is_empty()
    }
}

/// A marker indicating a diagnostic has been recorded and the caller should recover.
#[derive(Debug)]
pub(crate) struct ParseError;

pub(crate) type PResult<T> = Result<T, ParseError>;

/// Parses a finalized [`Token`] stream into a [`CAst`] using [`Dialect::DEFAULT`].
///
/// `interner` must be the [`Interner`] that produced the token symbols; it is moved into the
/// resulting [`CAst`] so symbols resolve consistently. Returns a [`ParseResult`] containing the
/// AST and any syntax diagnostics.
///
/// # Errors
///
/// Returns an [`Error`](crate::Error) if the parser cannot allocate the translation-unit root
/// in the AST.
///
/// # Examples
///
/// ```
/// use stratum_arena::Interner;
/// use stratum_c_lexer::lex;
/// use stratum_c_parser::{finalize, parse};
/// use stratum_diagnostics::SourceMap;
///
/// let src = "int add(int a, int b) { return a + b; }";
/// let mut map = SourceMap::new();
/// let file = map.add_root("add.c", src).unwrap();
/// let mut interner = Interner::new();
///
/// let lexed = lex(src, file, &mut interner).unwrap();
/// let finalized = finalize(&lexed.tokens, &mut interner);
/// let parsed = parse(&finalized.tokens, interner).unwrap();
/// assert!(!parsed.has_errors());
/// ```
pub fn parse(tokens: &[Token], interner: Interner) -> crate::Result<ParseResult> {
    parse_with_dialect(tokens, interner, Dialect::DEFAULT)
}

/// Parses a finalized [`Token`] stream into a [`CAst`] under an explicit ISO C [`Dialect`].
///
/// # Errors
///
/// Returns an [`Error`](crate::Error) if the parser cannot allocate the translation-unit root
/// in the AST.
pub fn parse_with_dialect(
    tokens: &[Token],
    interner: Interner,
    dialect: Dialect,
) -> crate::Result<ParseResult> {
    let mut parser = Parser::new_with_dialect(tokens, interner, dialect);
    parser.parse_translation_unit()?;
    Ok(ParseResult {
        ast: parser.ast,
        diagnostics: parser.diagnostics,
    })
}

pub(crate) struct Parser<'a> {
    pub(crate) tokens: &'a [Token],
    pub(crate) pos: usize,
    pub(crate) ast: CAst,
    pub(crate) diagnostics: Vec<Diagnostic>,
    pub(crate) names: Vec<HashMap<Symbol, NameClass>>,
    pub(crate) dialect: Dialect,
}

impl<'a> Parser<'a> {
    #[cfg(test)]
    fn new(tokens: &'a [Token], interner: Interner) -> Self {
        Self::new_with_dialect(tokens, interner, Dialect::DEFAULT)
    }

    fn new_with_dialect(tokens: &'a [Token], interner: Interner, dialect: Dialect) -> Self {
        Self {
            tokens,
            pos: 0,
            ast: CAst::with_interner(interner),
            diagnostics: Vec::new(),
            names: vec![HashMap::default()],
            dialect,
        }
    }

    // --- Token cursor ----------------------------------------------------------------------

    pub(crate) fn peek(&self) -> Token {
        self.token_at_or_eof(self.pos)
    }

    pub(crate) fn peek_kind(&self) -> TokenKind {
        self.peek().kind
    }

    pub(crate) fn peek2_kind(&self) -> TokenKind {
        self.token_at_or_eof(self.pos.saturating_add(1)).kind
    }

    pub(crate) fn kind_at(&self, pos: usize) -> TokenKind {
        self.token_at_or_eof(pos).kind
    }

    /// Scans past a single C23 `[[...]]` attribute specifier starting at `idx`, tracking balanced
    /// `(`, `[`, and `{` delimiters on a LIFO stack per ISO C23 §6.7.12.1. Returns `Ok(next_idx)`
    /// after the closing `]]` at empty stack, or `Err((err_idx, message))` on `Eof` or an
    /// unmatched/mismatched closing delimiter.
    fn scan_single_attribute_specifier(
        &self,
        mut idx: usize,
    ) -> Result<usize, (usize, &'static str)> {
        idx = idx.saturating_add(2); // opening `[[`
        let mut stack: Vec<Punctuator> = Vec::new();
        loop {
            let kind = self.tokens.get(idx).map_or(TokenKind::Eof, |t| t.kind);
            match kind {
                TokenKind::Eof => return Err((idx, "unterminated attribute specifier")),
                TokenKind::Punct(Punctuator::RBracket)
                    if stack.is_empty()
                        && self.tokens.get(idx.saturating_add(1)).map(|t| t.kind)
                            == Some(TokenKind::Punct(Punctuator::RBracket)) =>
                {
                    return Ok(idx.saturating_add(2));
                }
                TokenKind::Punct(Punctuator::LParen) => {
                    stack.push(Punctuator::RParen);
                    idx = idx.saturating_add(1);
                }
                TokenKind::Punct(Punctuator::LBracket) => {
                    stack.push(Punctuator::RBracket);
                    idx = idx.saturating_add(1);
                }
                TokenKind::Punct(Punctuator::LBrace) => {
                    stack.push(Punctuator::RBrace);
                    idx = idx.saturating_add(1);
                }
                TokenKind::Punct(
                    closing @ (Punctuator::RParen | Punctuator::RBracket | Punctuator::RBrace),
                ) => {
                    if stack.pop() != Some(closing) {
                        return Err((idx, "mismatched delimiter in attribute specifier"));
                    }
                    idx = idx.saturating_add(1);
                }
                _ => {
                    idx = idx.saturating_add(1);
                }
            }
        }
    }

    /// Returns the index of the first token at or after `pos` following any leading C23 `[[...]]`
    /// attribute specifiers, without consuming tokens.
    pub(crate) fn skip_attribute_specifiers_from(&self, mut idx: usize) -> usize {
        while self.tokens.get(idx).map(|t| t.kind) == Some(TokenKind::Punct(Punctuator::LBracket))
            && self.tokens.get(idx.saturating_add(1)).map(|t| t.kind)
                == Some(TokenKind::Punct(Punctuator::LBracket))
        {
            match self.scan_single_attribute_specifier(idx) {
                Ok(next) => idx = next,
                Err((err_idx, _)) => return err_idx,
            }
        }
        idx
    }

    fn token_at_or_eof(&self, pos: usize) -> Token {
        if let Some(token) = self.tokens.get(pos).copied() {
            return token;
        }
        if let Some(token) = self.tokens.last().copied() {
            return token;
        }
        Token {
            kind: TokenKind::Eof,
            span: Span::point(FileId::from_raw(0), 0),
        }
    }

    pub(crate) fn at_eof(&self) -> bool {
        matches!(self.peek_kind(), TokenKind::Eof)
    }

    pub(crate) fn bump(&mut self) -> Token {
        let token = self.peek();
        if self.pos.saturating_add(1) < self.tokens.len() {
            self.pos += 1;
        }
        token
    }

    pub(crate) fn is_punct(&self, punct: Punctuator) -> bool {
        self.peek_kind() == TokenKind::Punct(punct)
    }

    pub(crate) fn is_keyword(&self, keyword: Keyword) -> bool {
        self.peek_kind() == TokenKind::Keyword(keyword)
    }

    pub(crate) fn eat_punct(&mut self, punct: Punctuator) -> bool {
        if self.is_punct(punct) {
            self.bump();
            true
        } else {
            false
        }
    }

    pub(crate) fn eat_keyword(&mut self, keyword: Keyword) -> bool {
        if self.is_keyword(keyword) {
            self.bump();
            true
        } else {
            false
        }
    }

    pub(crate) fn expect_punct(&mut self, punct: Punctuator) -> PResult<Span> {
        if self.is_punct(punct) {
            Ok(self.bump().span)
        } else {
            Err(self.error(&format!("expected `{}`", punct.spelling())))
        }
    }

    pub(crate) fn is_attribute_start(&self) -> bool {
        self.is_punct(Punctuator::LBracket)
            && self.peek2_kind() == TokenKind::Punct(Punctuator::LBracket)
    }

    pub(crate) fn skip_attribute_specifiers(&mut self) -> PResult<()> {
        while self.is_attribute_start() {
            self.require(Dialect::C23, "attribute specifier")?;
            match self.scan_single_attribute_specifier(self.pos) {
                Ok(next) => {
                    self.pos = next.min(self.tokens.len().saturating_sub(1));
                }
                Err((err_idx, msg)) => {
                    self.pos = err_idx.min(self.tokens.len().saturating_sub(1));
                    return Err(self.error(msg));
                }
            }
        }
        Ok(())
    }

    // --- Diagnostics & recovery ------------------------------------------------------------

    pub(crate) fn alloc_node(&mut self, node: CNode, span: Span) -> PResult<CNodeId> {
        self.ast.alloc(node, span).map_or(Err(ParseError), Ok)
    }

    pub(crate) fn intern_ast(&mut self, text: &str) -> PResult<Symbol> {
        self.ast.intern(text).map_or(Err(ParseError), Ok)
    }

    pub(crate) fn error(&mut self, message: &str) -> ParseError {
        let span = self.peek().span;
        self.error_at(span, message)
    }

    pub(crate) fn error_at(&mut self, span: Span, message: &str) -> ParseError {
        self.diagnostics
            .push(Diagnostic::error(message.to_string()).with_label(Label::new(span, "here")));
        ParseError
    }

    pub(crate) fn supports(&self, dialect: Dialect) -> bool {
        self.dialect.supports(dialect)
    }

    pub(crate) fn require(&mut self, dialect: Dialect, feature: &str) -> PResult<()> {
        if self.supports(dialect) {
            Ok(())
        } else {
            Err(self.error(&format!(
                "{feature} requires {} or later",
                dialect.spelling()
            )))
        }
    }

    /// Skips tokens until just past the next `;` or balanced `}`, for panic-mode recovery.
    pub(crate) fn synchronize(&mut self) {
        while !self.at_eof() {
            if self.eat_punct(Punctuator::Semicolon) {
                return;
            }
            if self.is_punct(Punctuator::RBrace) {
                return;
            }
            self.bump();
        }
    }

    // --- Scopes & parser name classification -----------------------------------------------

    pub(crate) fn enter_scope(&mut self) {
        self.names.push(HashMap::default());
    }

    pub(crate) fn exit_scope(&mut self) {
        self.names.pop();
    }

    /// Executes `f` inside a fresh lexical scope that is guaranteed to be popped on both normal
    /// return (including `Err`) and unwind.
    pub(crate) fn with_scope<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        struct ScopeGuard<'a, 'b>(&'a mut Parser<'b>);
        impl Drop for ScopeGuard<'_, '_> {
            fn drop(&mut self) {
                self.0.exit_scope();
            }
        }
        self.enter_scope();
        let guard = ScopeGuard(self);
        f(guard.0)
    }

    pub(crate) fn add_typedef(&mut self, name: Symbol) {
        self.define_name(name, NameClass::Typedef);
    }

    pub(crate) fn add_ordinary_identifier(&mut self, name: Symbol) {
        self.define_name(name, NameClass::Ordinary);
    }

    fn define_name(&mut self, name: Symbol, class: NameClass) {
        if let Some(scope) = self.names.last_mut() {
            scope.insert(name, class);
        }
    }

    pub(crate) fn is_typedef_name(&self, name: Symbol) -> bool {
        self.names
            .iter()
            .rev()
            .find_map(|scope| scope.get(&name).copied())
            == Some(NameClass::Typedef)
    }

    // --- Top level -------------------------------------------------------------------------

    fn parse_translation_unit(&mut self) -> crate::Result<()> {
        let start = self.peek().span;
        let mut items = Vec::new();
        while !self.at_eof() {
            let before = self.pos;
            match self.parse_external_declaration() {
                Ok(id) => items.push(id),
                Err(ParseError) => self.synchronize(),
            }
            if self.pos == before {
                self.bump();
            }
        }
        let span = items
            .first()
            .map_or(start, |&id| start.to(self.ast.span(id)));
        let tu = self.ast.alloc(CNode::TranslationUnit(items), span)?;
        self.ast.set_root(tu);
        Ok(())
    }

    /// Parses one external declaration (a function definition or a declaration).
    fn parse_external_declaration(&mut self) -> PResult<CNodeId> {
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
            let node = CNode::Declaration {
                specifiers,
                declarators: Vec::new(),
            };
            return self.alloc_node(node, start.to(end));
        }

        if self.supports(Dialect::C99) && specifiers.type_specifiers.is_empty() {
            return Err(self.error("expected a type specifier in declaration"));
        }

        let declarator = self.parse_declarator(crate::decl::DeclaratorMode::Named)?;
        let is_func_declarator = matches!(
            declarator.derivations.first(),
            Some(Derivation::Function { .. })
        );

        if self.is_punct(Punctuator::LBrace) {
            if !is_func_declarator {
                return Err(
                    self.error("function definition requires a function declarator before `{`")
                );
            }
            if specifiers.type_specifiers.is_empty() {
                specifiers.type_specifiers.push(TypeSpecifier::Int);
            }
            return self.finish_function_def(specifiers, declarator, start);
        }
        // C99+ with empty `type_specifiers` already returned an error above, so empty
        // `specifiers` here only reaches C89 where only function declarators allow implicit `int`.
        if crate::decl::decl_specifiers_is_empty(&specifiers) && !is_func_declarator {
            return Err(self.error("expected a declaration specifier"));
        }
        if specifiers.type_specifiers.is_empty() {
            specifiers.type_specifiers.push(TypeSpecifier::Int);
        }
        self.finish_declaration(specifiers, declarator, start)
    }

    fn finish_function_def(
        &mut self,
        specifiers: DeclSpecifiers,
        declarator: Declarator,
        start: Span,
    ) -> PResult<CNodeId> {
        if let Some(name) = declarator.name {
            self.add_ordinary_identifier(name);
        }
        let body = self.with_scope(|p| {
            p.add_function_parameter_names(&declarator);
            p.parse_compound_statement()
        })?;
        let span = start.to(self.ast.span(body));
        let node = CNode::FunctionDef {
            specifiers,
            declarator,
            body,
        };
        self.alloc_node(node, span)
    }

    pub(crate) fn parse_static_assert(&mut self) -> PResult<CNodeId> {
        let kw = match self.peek_kind() {
            TokenKind::Keyword(kw) if crate::decl::is_static_assert_keyword(kw) => kw,
            _ => return Err(self.error("expected static assertion")),
        };
        let minimum = if kw == Keyword::C23StaticAssert {
            Dialect::C23
        } else {
            Dialect::C11
        };
        self.require(minimum, "static assertion")?;
        let start = self.bump().span;
        self.expect_punct(Punctuator::LParen)?;
        let cond = self.parse_conditional()?;
        let message = if self.eat_punct(Punctuator::Comma) {
            match self.bump().kind {
                TokenKind::String(sym) | TokenKind::ByteString { text: sym, .. } => Some(sym),
                _ => return Err(self.error("expected a string literal in static assertion")),
            }
        } else {
            if !self.supports(Dialect::C23) {
                return Err(self.error("message-less static assertion requires c23 or later"));
            }
            None
        };
        self.expect_punct(Punctuator::RParen)?;
        let end = self.expect_punct(Punctuator::Semicolon)?;
        self.alloc_node(CNode::StaticAssert { cond, message }, start.to(end))
    }

    pub(crate) fn finish_declaration(
        &mut self,
        specifiers: DeclSpecifiers,
        first: Declarator,
        start: Span,
    ) -> PResult<CNodeId> {
        let is_typedef = specifiers.storage.contains(&StorageClass::Typedef);
        let mut declarators = Vec::new();
        self.push_init_declarator(first, is_typedef, &mut declarators)?;
        loop {
            if !self.eat_punct(Punctuator::Comma) {
                break;
            }
            let declarator = self.parse_declarator(crate::decl::DeclaratorMode::Named)?;
            self.push_init_declarator(declarator, is_typedef, &mut declarators)?;
        }
        let end = self.expect_punct(Punctuator::Semicolon)?;
        let node = CNode::Declaration {
            specifiers,
            declarators,
        };
        self.alloc_node(node, start.to(end))
    }

    fn push_init_declarator(
        &mut self,
        declarator: Declarator,
        is_typedef: bool,
        out: &mut Vec<InitDeclarator>,
    ) -> PResult<()> {
        match declarator.name {
            Some(name) if is_typedef => self.add_typedef(name),
            Some(name) => self.add_ordinary_identifier(name),
            None => {}
        }
        let init = if self.eat_punct(Punctuator::Assign) {
            Some(self.parse_initializer()?)
        } else {
            None
        };
        out.push(InitDeclarator { declarator, init });
        Ok(())
    }

    fn add_function_parameter_names(&mut self, declarator: &Declarator) {
        let mut names = Vec::new();
        if let Some(Derivation::Function { params, .. }) = declarator.derivations.first() {
            for param in params {
                collect_decl_specifier_enumerators(&self.ast, &param.specifiers, &mut names);
                collect_declarator_enumerators(&self.ast, &param.declarator, &mut names);
                if let Some(name) = param.declarator.name {
                    names.push(name);
                }
            }
        }
        for name in names {
            self.add_ordinary_identifier(name);
        }
    }

    /// Parses an initializer: an assignment expression or a braced initializer list.
    fn parse_initializer(&mut self) -> PResult<CNodeId> {
        if self.is_punct(Punctuator::LBrace) {
            self.parse_brace_initializer()
        } else {
            self.parse_assignment()
        }
    }

    pub(crate) fn parse_brace_initializer(&mut self) -> PResult<CNodeId> {
        let start = self.expect_punct(Punctuator::LBrace)?;
        let mut items = Vec::new();
        if self.is_punct(Punctuator::RBrace) && !self.supports(Dialect::C23) {
            return Err(self.error("empty initializer requires c23 or later"));
        }
        while !self.is_punct(Punctuator::RBrace) && !self.at_eof() {
            items.push(self.parse_init_item()?);
            if !self.eat_punct(Punctuator::Comma) {
                break;
            }
        }
        let end = self.expect_punct(Punctuator::RBrace)?;
        self.alloc_node(CNode::InitList(items), start.to(end))
    }

    /// Parses one initializer-list entry: an optional designator list (terminated by `=`)
    /// followed by an initializer value.
    fn parse_init_item(&mut self) -> PResult<InitItem> {
        let designators = self.parse_designators()?;
        let value = self.parse_initializer()?;
        Ok(InitItem { designators, value })
    }

    /// Parses a (possibly empty) C99 designator list such as `.x[0].y =`.
    fn parse_designators(&mut self) -> PResult<Vec<Designator>> {
        let mut designators = Vec::new();
        loop {
            if self.eat_punct(Punctuator::Dot) {
                let Some(name) = self.eat_identifier() else {
                    return Err(self.error("expected a field name after `.` in designator"));
                };
                designators.push(Designator::Field(name));
            } else if self.is_punct(Punctuator::LBracket) {
                self.bump();
                let index = self.parse_conditional()?;
                self.expect_punct(Punctuator::RBracket)?;
                designators.push(Designator::Index(index));
            } else {
                break;
            }
        }
        if !designators.is_empty() {
            self.require(Dialect::C99, "designated initializer")?;
            self.expect_punct(Punctuator::Assign)?;
        }
        Ok(designators)
    }
}

/// Recursively collects enumeration constant names declared within `specifiers` so a function
/// definition's body scope re-registers enumerators introduced in its own parameter list
/// (ISO C11 §6.2.1p4 & §6.2.1p7) without descending into nested function prototype scopes.
fn collect_decl_specifier_enumerators(
    ast: &CAst,
    specifiers: &DeclSpecifiers,
    out: &mut Vec<Symbol>,
) {
    for spec in &specifiers.type_specifiers {
        match spec {
            TypeSpecifier::Enum {
                enumerators: Some(enumerators),
                ..
            } => {
                for enumerator in enumerators {
                    out.push(enumerator.name);
                    if let Some(value) = enumerator.value {
                        collect_expr_enumerators(ast, value, out);
                    }
                }
            }
            TypeSpecifier::Struct {
                fields: Some(fields),
                ..
            }
            | TypeSpecifier::Union {
                fields: Some(fields),
                ..
            } => {
                for field in fields {
                    if let Some(sa_id) = field.static_assert {
                        if let CNode::StaticAssert { cond, .. } = *ast.node(sa_id) {
                            collect_expr_enumerators(ast, cond, out);
                        }
                        continue;
                    }
                    if !field.continues_declaration {
                        collect_decl_specifier_enumerators(ast, &field.specifiers, out);
                    }
                    collect_declarator_enumerators(ast, &field.declarator, out);
                    if let Some(bit_width) = field.bit_width {
                        collect_expr_enumerators(ast, bit_width, out);
                    }
                }
            }
            TypeSpecifier::Atomic(type_name) => {
                collect_type_name_enumerators(ast, type_name, out);
            }
            TypeSpecifier::Typeof { operand, .. } => match operand {
                TypeofOperand::Type(type_name) => {
                    collect_type_name_enumerators(ast, type_name, out);
                }
                TypeofOperand::Expr(expr) => collect_expr_enumerators(ast, *expr, out),
            },
            TypeSpecifier::BitInt(expr) => collect_expr_enumerators(ast, *expr, out),
            _ => {}
        }
    }
    for align in &specifiers.alignments {
        match align {
            AlignmentSpecifier::Type(type_name) => {
                collect_type_name_enumerators(ast, type_name, out);
            }
            AlignmentSpecifier::Expr(expr) => collect_expr_enumerators(ast, *expr, out),
        }
    }
}

fn collect_type_name_enumerators(ast: &CAst, type_name: &TypeName, out: &mut Vec<Symbol>) {
    collect_decl_specifier_enumerators(ast, &type_name.specifiers, out);
    collect_declarator_enumerators(ast, &type_name.declarator, out);
}

fn collect_declarator_enumerators(ast: &CAst, declarator: &Declarator, out: &mut Vec<Symbol>) {
    for derivation in &declarator.derivations {
        if let Derivation::Array { size: Some(expr) } = derivation {
            collect_expr_enumerators(ast, *expr, out);
        }
        // Intentionally do not descend into nested `Derivation::Function` prototypes:
        // their parameter lists have separate prototype scopes ending at their `)`.
    }
}

fn collect_expr_enumerators(ast: &CAst, id: CNodeId, out: &mut Vec<Symbol>) {
    match ast.node(id) {
        CNode::Cast { type_name, expr } => {
            collect_type_name_enumerators(ast, type_name, out);
            collect_expr_enumerators(ast, *expr, out);
        }
        CNode::SizeofType(type_name) | CNode::AlignofType(type_name) => {
            collect_type_name_enumerators(ast, type_name, out);
        }
        CNode::CompoundLiteral { type_name, init } => {
            collect_type_name_enumerators(ast, type_name, out);
            collect_expr_enumerators(ast, *init, out);
        }
        CNode::GenericSelection {
            controlling,
            associations,
        } => {
            collect_expr_enumerators(ast, *controlling, out);
            for assoc in associations {
                if let Some(type_name) = &assoc.type_name {
                    collect_type_name_enumerators(ast, type_name, out);
                }
                collect_expr_enumerators(ast, assoc.expr, out);
            }
        }
        CNode::Unary { operand, .. }
        | CNode::Postfix { operand, .. }
        | CNode::SizeofExpr(operand)
        | CNode::AlignofExpr(operand)
        | CNode::Member { base: operand, .. } => {
            collect_expr_enumerators(ast, *operand, out);
        }
        CNode::Binary { lhs, rhs, .. }
        | CNode::Assign {
            target: lhs,
            value: rhs,
            ..
        }
        | CNode::Comma { lhs, rhs }
        | CNode::Index {
            base: lhs,
            index: rhs,
        } => {
            collect_expr_enumerators(ast, *lhs, out);
            collect_expr_enumerators(ast, *rhs, out);
        }
        CNode::Conditional {
            cond,
            then_expr,
            else_expr,
        } => {
            collect_expr_enumerators(ast, *cond, out);
            collect_expr_enumerators(ast, *then_expr, out);
            collect_expr_enumerators(ast, *else_expr, out);
        }
        CNode::Call { callee, args } => {
            collect_expr_enumerators(ast, *callee, out);
            for &arg in args {
                collect_expr_enumerators(ast, arg, out);
            }
        }
        CNode::InitList(items) => {
            for item in items {
                for designator in &item.designators {
                    if let Designator::Index(expr) = designator {
                        collect_expr_enumerators(ast, *expr, out);
                    }
                }
                collect_expr_enumerators(ast, item.value, out);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::Parser;
    use alloc::vec::Vec;
    use stratum_arena::{Interner, Symbol};
    use stratum_c_ast::Declarator;
    use stratum_c_lexer::{Dialect, Keyword, Punctuator, Token, TokenKind};
    use stratum_diagnostics::{FileId, Span};

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    #[test]
    fn public_parse_accepts_empty_token_stream() {
        let result = crate::parse(&[], Interner::new()).unwrap();
        assert!(!result.has_errors());
        assert!(result.ast.root().is_some());
    }

    #[test]
    fn field_designator_requires_a_name() {
        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::Dot),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Assign),
                span: span(),
            },
        ];
        let mut parser = Parser::new(&tokens, Interner::new());
        assert!(parser.parse_designators().is_err());
        assert!(!parser.diagnostics.is_empty());
    }

    #[test]
    fn static_assert_entry_rejects_wrong_token_when_called_directly() {
        let tokens = [Token {
            kind: TokenKind::Punct(Punctuator::Semicolon),
            span: span(),
        }];
        let mut parser = Parser::new(&tokens, Interner::new());
        assert!(parser.parse_static_assert().is_err());

        let kw_tokens = [Token {
            kind: TokenKind::Keyword(Keyword::Int),
            span: span(),
        }];
        let mut parser = Parser::new(&kw_tokens, Interner::new());
        assert!(parser.parse_static_assert().is_err());
    }

    #[test]
    fn add_typedef_is_noop_without_active_scope() {
        let mut parser = Parser::new(&[], Interner::new());
        parser.exit_scope();

        parser.add_typedef(Symbol::default());

        assert!(!parser.is_typedef_name(Symbol::default()));
    }

    #[test]
    fn ordinary_identifier_shadows_outer_typedef_lookup() {
        let mut parser = Parser::new(&[], Interner::new());
        let name = Symbol::default();

        parser.add_typedef(name);
        assert!(parser.is_typedef_name(name));
        parser.enter_scope();
        parser.add_ordinary_identifier(name);

        assert!(!parser.is_typedef_name(name));
    }

    #[test]
    fn unnamed_init_declarator_does_not_enter_scope() {
        let tokens = [Token {
            kind: TokenKind::Punct(Punctuator::Semicolon),
            span: span(),
        }];
        let mut parser = Parser::new(&tokens, Interner::new());
        let mut declarators = Vec::new();

        assert!(
            parser
                .push_init_declarator(Declarator::default(), false, &mut declarators)
                .is_ok()
        );

        assert_eq!(
            declarators,
            crate::alloc_prelude::vec![stratum_c_ast::InitDeclarator {
                declarator: Declarator::default(),
                init: None,
            }]
        );
    }

    #[test]
    fn token_lookup_past_non_empty_stream_returns_last_token() {
        let eof = Token {
            kind: TokenKind::Eof,
            span: Span::point(FileId::from_raw(0), 7),
        };
        let tokens = [eof];
        let parser = Parser::new(&tokens, Interner::new());

        assert_eq!(parser.token_at_or_eof(1).span, eof.span);
    }

    #[test]
    fn token_lookup_on_empty_stream_returns_synthetic_eof() {
        let parser = Parser::new(&[], Interner::new());
        let token = parser.token_at_or_eof(0);

        assert_eq!(token.kind, TokenKind::Eof);
        assert_eq!(token.span, Span::point(FileId::from_raw(0), 0));
    }

    #[test]
    fn recovery_edges_are_covered_directly() {
        let nested_attributes = [
            Token {
                kind: TokenKind::Punct(Punctuator::LBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Eof,
                span: span(),
            },
        ];
        let mut parser = Parser::new(&nested_attributes, Interner::new());
        parser.dialect = Dialect::C23;
        parser.skip_attribute_specifiers().ok().unwrap();

        let mut parser = Parser::new(&[], Interner::new());
        parser.dialect = Dialect::C89;
        assert!(parser.require(Dialect::C99, "future feature").is_err());

        let tokens = [Token {
            kind: TokenKind::Punct(Punctuator::Semicolon),
            span: span(),
        }];
        let mut parser = Parser::new(&tokens, Interner::new());
        parser.synchronize();
        assert_eq!(parser.pos, 0);

        let tokens = [Token {
            kind: TokenKind::Punct(Punctuator::RBrace),
            span: span(),
        }];
        let mut parser = Parser::new(&tokens, Interner::new());
        parser.synchronize();
        assert_eq!(parser.pos, 0);

        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::RBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Eof,
                span: span(),
            },
        ];
        let result = crate::parse(&tokens, Interner::new()).unwrap();
        assert!(result.has_errors());
    }

    #[test]
    fn dialect_error_edges_are_covered_directly() {
        let mut parser = Parser::new(&[], Interner::new());
        parser.dialect = Dialect::C89;
        assert!(parser.require(Dialect::C99, "future feature").is_err());

        let empty_initializer = [
            Token {
                kind: TokenKind::Punct(Punctuator::LBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBrace),
                span: span(),
            },
        ];
        let mut parser = Parser::new(&empty_initializer, Interner::new());
        parser.dialect = Dialect::C17;
        assert!(parser.parse_brace_initializer().is_err());
    }

    #[test]
    fn static_assert_error_edges_are_covered_directly() {
        let static_assert_without_message = [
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
                kind: TokenKind::Punct(Punctuator::RParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = Parser::new(&static_assert_without_message, Interner::new());
        parser.dialect = Dialect::C11;
        assert!(parser.parse_static_assert().is_err());

        let static_assert_with_bad_message = [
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
                kind: TokenKind::Keyword(Keyword::Int),
                span: span(),
            },
        ];
        let mut parser = Parser::new(&static_assert_with_bad_message, Interner::new());
        parser.dialect = Dialect::C11;
        assert!(parser.parse_static_assert().is_err());
    }

    #[test]
    fn finish_function_def_handles_nameless_declarator_and_unnamed_parameter() {
        use crate::alloc_prelude::vec;
        let body = [
            Token {
                kind: TokenKind::Punct(Punctuator::LBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBrace),
                span: span(),
            },
        ];
        let mut parser = Parser::new(&body, Interner::new());
        let declarator = Declarator {
            name: None,
            derivations: vec![stratum_c_ast::Derivation::Function {
                params: vec![stratum_c_ast::ParamDecl {
                    specifiers: stratum_c_ast::DeclSpecifiers::default(),
                    declarator: Declarator::default(),
                }],
                variadic: false,
                has_prototype: true,
            }],
        };
        assert!(
            parser
                .finish_function_def(stratum_c_ast::DeclSpecifiers::default(), declarator, span())
                .is_ok()
        );
    }

    fn parse_src(src: &str, dialect: Dialect) -> crate::ParseResult {
        let mut map = stratum_diagnostics::SourceMap::new();
        let file = map.add_root("test.c", src).unwrap();
        let mut interner = Interner::new();
        let lexed = stratum_c_lexer::lex(src, file, &mut interner).unwrap();
        let finalized = crate::finalize_with_dialect(&lexed.tokens, &mut interner, dialect);
        crate::parse_with_dialect(&finalized.tokens, interner, dialect).unwrap()
    }

    #[test]
    fn parameter_enumerators_shadow_outer_typedefs_in_function_body() {
        // R-2: parameter-declared enumerators shadow outer typedefs in the function body,
        // including inside structs/unions/_Atomic/typeof/array bounds, without leaking from
        // nested function prototype scopes.
        let res = parse_src(
            "typedef double T;
             int f(enum { T = 42 } x) { return (int)((T) - 1) + (int)sizeof(T); }
             int g(struct { enum { T = 7 } m; } s) { return (int)((T) - 1); }
             int h(int (*cb)(enum { T = 9 } y)) { T v = 1.5; return (int)v; }",
            Dialect::C23,
        );
        assert!(
            !res.has_errors(),
            "unexpected errors: {:?}",
            res.diagnostics
        );
        let dumped = stratum_c_ast::CAst::dump_root(&res.ast);
        // Inside `f`, `(T) - 1` must parse as Binary(Sub), NOT Cast(T, Unary(Neg, 1)),
        // and `sizeof(T)` must parse as SizeofExpr(Ident(T)) (`(sizeof T)`), NOT SizeofType.
        assert!(
            dumped.contains("(Sub T 1)"),
            "expected `(T) - 1` as `(Sub T 1)`:\n{dumped}"
        );
        assert!(
            dumped.contains("(sizeof T)"),
            "expected `sizeof(T)` as `(sizeof T)`:\n{dumped}"
        );
    }

    #[test]
    fn function_returning_fn_ptr_does_not_leak_return_prototype_params() {
        // R-11: return-type function prototype parameter names must not shadow typedefs in body.
        let res = parse_src(
            "typedef int T;
             int (*f(void))(int T) { T x = 1; return 0; }",
            Dialect::C11,
        );
        assert!(
            !res.has_errors(),
            "unexpected errors: {:?}",
            res.diagnostics
        );
    }

    #[test]
    fn enumerator_initializer_sees_outer_typedef_before_shadowing() {
        // R-12: an enumerator's own initializer still sees an outer typedef of the same name.
        let res = parse_src(
            "typedef int T;
             int main(void) {
                 enum { T = (T)42, U = T + 1 };
                 enum { V = (int)sizeof(int) };
                 return T + U + V;
             }
             typedef double D;
             int g(void) {
                 enum { D = (int)sizeof(D) };
                 return D;
             }",
            Dialect::C11,
        );
        assert!(
            !res.has_errors(),
            "unexpected errors: {:?}",
            res.diagnostics
        );
    }

    #[test]
    fn external_decl_rejects_non_function_braced_def_and_non_func_param_names() {
        let res = parse_src("int x { return 0; }", Dialect::C11);
        assert!(res.has_errors());

        let mut parser = Parser::new(&[], Interner::new());
        parser.add_function_parameter_names(&Declarator::default());
    }

    #[test]
    fn parameter_enumerator_collection_covers_all_specifier_and_expr_forms() {
        let src = "
            int f1(
                enum { E0 } a,
                struct {
                    _Static_assert(sizeof(enum { ESA = 1 }) > 0, \"ok\");
                    enum { EC = 1 } m1, m2;
                    int bf : sizeof(enum { EBF = 1 });
                } b,
                _Atomic(enum { EAT = 1 }) c,
                typeof(enum { ETT = 1 }) d,
                typeof((enum { ETE = 1 })0) e,
                _BitInt(sizeof(enum { EBI = 1 }) * 8) f,
                _Alignas(enum { EALT = 1 }) _Alignas(sizeof(enum { EALE = 1 })) int g,
                int arr[sizeof(enum { EARR = 1 })]
            ) {
                return E0 + ESA + EC + EBF + EAT + ETT + ETE + EBI + EALT + EALE + EARR;
            }
            int f2(
                int a[sizeof((struct { int f; }){ .f = sizeof(enum { EDF = 1 }) })],
                int b[sizeof((int[4]){ [sizeof(enum { EDI = 1 })] = 1 })],
                int c[_Generic(0, enum { EG1 = 1 }: 1, default: sizeof(enum { EG2 = 2 }))],
                int d[+sizeof(enum { EU = 1 })],
                int e[1 ? sizeof(enum { EQ1 = 1 }) : sizeof(enum { EQ2 = 2 })],
                int f[sizeof(fn_call(sizeof(enum { ECALL = 1 })))]
            ) {
                return EDF + EDI + EG1 + EG2 + EU + EQ1 + EQ2 + ECALL;
            }
        ";
        let res = parse_src(src, Dialect::C23);
        assert!(
            !res.has_errors(),
            "unexpected errors: {:?}",
            res.diagnostics
        );

        // Cover the defensive non-StaticAssert node fallback inside `field.static_assert`.
        let mut ast = stratum_c_ast::CAst::new();
        let non_sa = ast.alloc(stratum_c_ast::CNode::Nullptr, span()).unwrap();
        let specs = stratum_c_ast::DeclSpecifiers {
            type_specifiers: crate::alloc_prelude::vec![stratum_c_ast::TypeSpecifier::Struct {
                tag: None,
                fields: Some(crate::alloc_prelude::vec![stratum_c_ast::FieldDecl {
                    specifiers: stratum_c_ast::DeclSpecifiers::default(),
                    declarator: Declarator::default(),
                    bit_width: None,
                    continues_declaration: false,
                    static_assert: Some(non_sa),
                }]),
            }],
            ..stratum_c_ast::DeclSpecifiers::default()
        };
        let mut out = Vec::new();
        super::collect_decl_specifier_enumerators(&ast, &specs, &mut out);
        assert_eq!(out, Vec::new());
    }
}

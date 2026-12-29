//! Parsing of declaration specifiers, declarators, type names, and aggregates.

use crate::alloc_prelude::*;
use crate::parser::{PResult, Parser};
use stratum_c_ast::{
    AlignmentSpecifier, DeclSpecifiers, Declarator, Derivation, Enumerator, FieldDecl, ParamDecl,
    StorageClass, TypeName, TypeQualifier, TypeSpecifier, TypeofOperand,
};
use stratum_c_lexer::{Dialect, Keyword, Punctuator, TokenKind};

/// Controls whether a declarator requires, permits, or forbids a declarator identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeclaratorMode {
    /// A declarator name is required (object, function, typedef, or struct/union member).
    Named,
    /// A declarator name is optional (function parameter declarations).
    OptionalName,
    /// Only an abstract declarator is allowed (`type-name` positions per ISO C11/C23 §6.7.7).
    Abstract,
}

impl Parser<'_> {
    /// Returns `true` if the current token (ignoring any leading C23 `[[...]]` attribute
    /// specifiers) begins a declaration rather than a label or statement.
    pub(crate) fn at_declaration_start(&self) -> bool {
        let idx = self.skip_attribute_specifiers_from(self.pos);
        match self.kind_at(idx) {
            TokenKind::Keyword(kw) => is_specifier_keyword(kw) || is_static_assert_keyword(kw),
            TokenKind::Identifier(sym) => {
                self.is_typedef_name(sym)
                    && self.kind_at(idx.saturating_add(1)) != TokenKind::Punct(Punctuator::Colon)
            }
            _ => false,
        }
    }

    /// Parses a (possibly empty) sequence of declaration specifiers.
    pub(crate) fn parse_decl_specifiers(&mut self) -> PResult<DeclSpecifiers> {
        self.parse_decl_specifiers_inner(None)
    }

    /// Parses a non-empty `specifier-qualifier-list` (rejecting storage-class and function
    /// specifiers). When `require_type` is `true`, at least one type specifier must be present.
    fn parse_specifier_qualifier_list(
        &mut self,
        context: &str,
        require_type: bool,
    ) -> PResult<DeclSpecifiers> {
        let specs = self.parse_decl_specifiers_inner(Some(context))?;
        if decl_specifiers_is_empty(&specs) {
            return Err(self.error(&format!(
                "expected a type specifier or qualifier in {context}"
            )));
        }
        if require_type && specs.type_specifiers.is_empty() {
            return Err(self.error(&format!("expected a type specifier in {context}")));
        }
        Ok(specs)
    }

    fn parse_decl_specifiers_inner(
        &mut self,
        reject_storage_and_fn: Option<&str>,
    ) -> PResult<DeclSpecifiers> {
        let mut specs = DeclSpecifiers::default();
        let mut has_type = false;
        loop {
            self.skip_attribute_specifiers()?;
            match self.peek_kind() {
                TokenKind::Keyword(kw)
                    if self.absorb_keyword(
                        kw,
                        &mut specs,
                        &mut has_type,
                        reject_storage_and_fn,
                    )? => {}
                TokenKind::Identifier(sym) if !has_type && self.is_typedef_name(sym) => {
                    self.bump();
                    specs.type_specifiers.push(TypeSpecifier::TypedefName(sym));
                    has_type = true;
                }
                _ => break,
            }
        }
        Ok(specs)
    }

    /// Absorbs one specifier keyword; returns `false` if the keyword is not a specifier.
    fn absorb_keyword(
        &mut self,
        kw: Keyword,
        specs: &mut DeclSpecifiers,
        has_type: &mut bool,
        reject_storage_and_fn: Option<&str>,
    ) -> PResult<bool> {
        if let Some(storage) = storage_class(kw) {
            if let Some(context) = reject_storage_and_fn {
                return Err(self.error(&format!(
                    "storage-class specifier is not allowed in {context}"
                )));
            }
            self.require(storage_class_dialect(kw), "storage-class specifier")?;
            self.bump();
            specs.storage.push(storage);
        } else if kw == Keyword::Atomic && self.peek2_kind() == TokenKind::Punct(Punctuator::LParen)
        {
            self.require(Dialect::C11, "`_Atomic(type-name)`")?;
            let spec = self.parse_atomic_type_specifier()?;
            specs.type_specifiers.push(spec);
            *has_type = true;
        } else if let Some(qual) = type_qualifier(kw) {
            self.require(type_qualifier_dialect(kw), "type qualifier")?;
            self.bump();
            specs.qualifiers.push(qual);
        } else if kw == Keyword::Inline {
            if let Some(context) = reject_storage_and_fn {
                return Err(self.error(&format!(
                    "function specifier `inline` is not allowed in {context}"
                )));
            }
            self.require(Dialect::C99, "`inline`")?;
            self.bump();
            specs.inline = true;
        } else if kw == Keyword::Noreturn {
            if let Some(context) = reject_storage_and_fn {
                return Err(self.error(&format!(
                    "function specifier `_Noreturn` is not allowed in {context}"
                )));
            }
            self.require(Dialect::C11, "`_Noreturn`")?;
            self.bump();
            specs.noreturn = true;
        } else if is_alignas_keyword(kw) {
            let spec = self.parse_alignment_specifier()?;
            specs.alignments.push(spec);
        } else if let Some(spec) = simple_type_specifier(kw) {
            self.require(type_specifier_dialect(kw), "type specifier")?;
            self.bump();
            specs.type_specifiers.push(spec);
            *has_type = true;
        } else if kw == Keyword::BitInt {
            self.require(Dialect::C23, "`_BitInt`")?;
            let spec = self.parse_bit_int_specifier()?;
            specs.type_specifiers.push(spec);
            *has_type = true;
        } else if matches!(kw, Keyword::Typeof | Keyword::TypeofUnqual) {
            self.require(Dialect::C23, "`typeof`")?;
            let spec = self.parse_typeof_specifier()?;
            specs.type_specifiers.push(spec);
            *has_type = true;
        } else if matches!(kw, Keyword::Struct | Keyword::Union) {
            let spec = self.parse_struct_or_union(kw)?;
            specs.type_specifiers.push(spec);
            *has_type = true;
        } else if kw == Keyword::Enum {
            let spec = self.parse_enum()?;
            specs.type_specifiers.push(spec);
            *has_type = true;
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    fn parse_alignment_specifier(&mut self) -> PResult<AlignmentSpecifier> {
        self.require(Dialect::C11, "alignment specifier")?;
        self.bump(); // `_Alignas` / `alignas`
        self.expect_punct(Punctuator::LParen)?;
        if self.lparen_next_starts_type_name() {
            let spec = AlignmentSpecifier::Type(self.parse_type_name()?);
            self.expect_punct(Punctuator::RParen)?;
            return Ok(spec);
        }
        let spec = AlignmentSpecifier::Expr(self.parse_conditional()?);
        self.expect_punct(Punctuator::RParen)?;
        Ok(spec)
    }

    fn parse_atomic_type_specifier(&mut self) -> PResult<TypeSpecifier> {
        self.bump(); // `_Atomic`
        self.expect_punct(Punctuator::LParen)?;
        let type_name = self.parse_type_name()?;
        self.expect_punct(Punctuator::RParen)?;
        Ok(TypeSpecifier::Atomic(Box::new(type_name)))
    }

    fn parse_bit_int_specifier(&mut self) -> PResult<TypeSpecifier> {
        self.bump(); // `_BitInt`
        self.expect_punct(Punctuator::LParen)?;
        let width = self.parse_conditional()?;
        self.expect_punct(Punctuator::RParen)?;
        Ok(TypeSpecifier::BitInt(width))
    }

    fn parse_typeof_specifier(&mut self) -> PResult<TypeSpecifier> {
        let unqualified = self.peek_kind() == TokenKind::Keyword(Keyword::TypeofUnqual);
        self.bump(); // `typeof` / `typeof_unqual`
        self.expect_punct(Punctuator::LParen)?;
        if self.lparen_next_starts_type_name() {
            let operand = TypeofOperand::Type(Box::new(self.parse_type_name()?));
            self.expect_punct(Punctuator::RParen)?;
            return Ok(TypeSpecifier::Typeof {
                operand,
                unqualified,
            });
        }
        let operand = TypeofOperand::Expr(self.parse_expr()?);
        self.expect_punct(Punctuator::RParen)?;
        Ok(TypeSpecifier::Typeof {
            operand,
            unqualified,
        })
    }

    fn lparen_next_starts_type_name(&self) -> bool {
        match self.peek_kind() {
            TokenKind::Keyword(kw) => is_type_keyword(kw),
            TokenKind::Identifier(sym) => self.is_typedef_name(sym),
            _ => false,
        }
    }

    fn parse_struct_or_union(&mut self, kw: Keyword) -> PResult<TypeSpecifier> {
        self.bump(); // `struct` / `union`
        let tag = self.eat_identifier();
        let fields = if self.is_punct(Punctuator::LBrace) {
            Some(self.parse_field_list()?)
        } else {
            None
        };
        if tag.is_none() && fields.is_none() {
            return Err(self.error(if kw == Keyword::Struct {
                "expected tag name or `{` after `struct`"
            } else {
                "expected tag name or `{` after `union`"
            }));
        }
        Ok(if kw == Keyword::Struct {
            TypeSpecifier::Struct { tag, fields }
        } else {
            TypeSpecifier::Union { tag, fields }
        })
    }

    fn parse_field_list(&mut self) -> PResult<Vec<FieldDecl>> {
        self.expect_punct(Punctuator::LBrace)?;
        let mut fields = Vec::new();
        while !self.is_punct(Punctuator::RBrace) && !self.at_eof() {
            self.skip_attribute_specifiers()?;
            if let TokenKind::Keyword(kw) = self.peek_kind()
                && is_static_assert_keyword(kw)
            {
                let sa = self.parse_static_assert()?;
                fields.push(FieldDecl {
                    specifiers: DeclSpecifiers::default(),
                    declarator: Declarator::default(),
                    bit_width: None,
                    continues_declaration: false,
                    static_assert: Some(sa),
                });
                continue;
            }
            let mut specifiers = self.parse_specifier_qualifier_list(
                "struct or union member declaration",
                self.supports(Dialect::C99),
            )?;
            if self.eat_punct(Punctuator::Semicolon) {
                if !allows_declaratorless_member(&specifiers) {
                    return Err(
                        self.error("expected a member declarator in struct or union declaration")
                    );
                }
                fields.push(FieldDecl {
                    specifiers,
                    declarator: Declarator::default(),
                    bit_width: None,
                    continues_declaration: false,
                    static_assert: None,
                });
                continue;
            }
            if specifiers.type_specifiers.is_empty() {
                specifiers.type_specifiers.push(TypeSpecifier::Int);
            }
            let mut continues_declaration = false;
            loop {
                let declarator = if self.is_punct(Punctuator::Colon) {
                    Declarator::default()
                } else {
                    self.parse_declarator(DeclaratorMode::Named)?
                };
                let bit_width = if self.eat_punct(Punctuator::Colon) {
                    Some(self.parse_conditional()?)
                } else {
                    None
                };
                fields.push(FieldDecl {
                    specifiers: specifiers.clone(),
                    declarator,
                    bit_width,
                    continues_declaration,
                    static_assert: None,
                });
                if !self.eat_punct(Punctuator::Comma) {
                    break;
                }
                continues_declaration = true;
            }
            self.expect_punct(Punctuator::Semicolon)?;
        }
        self.expect_punct(Punctuator::RBrace)?;
        Ok(fields)
    }

    fn parse_enum(&mut self) -> PResult<TypeSpecifier> {
        self.bump(); // `enum`
        let tag = self.eat_identifier();
        let enumerators = if self.is_punct(Punctuator::LBrace) {
            Some(self.parse_enumerators()?)
        } else {
            None
        };
        if tag.is_none() && enumerators.is_none() {
            return Err(self.error("expected tag name or `{` after `enum`"));
        }
        Ok(TypeSpecifier::Enum { tag, enumerators })
    }

    fn parse_enumerators(&mut self) -> PResult<Vec<Enumerator>> {
        self.expect_punct(Punctuator::LBrace)?;
        let mut enumerators = Vec::new();
        while !self.is_punct(Punctuator::RBrace) && !self.at_eof() {
            let Some(name) = self.eat_identifier() else {
                return Err(self.error("expected an enumerator name"));
            };
            let value = if self.eat_punct(Punctuator::Assign) {
                Some(self.parse_conditional()?)
            } else {
                None
            };
            // Per ISO C11 §6.2.1p7, an enumeration constant's scope begins after its defining
            // enumerator (including any `= constant-expression` initializer).
            self.add_ordinary_identifier(name);
            enumerators.push(Enumerator { name, value });
            if !self.eat_punct(Punctuator::Comma) {
                break;
            }
            if self.is_punct(Punctuator::RBrace) && !self.supports(Dialect::C99) {
                return Err(self.error("trailing comma in enum requires c99 or later"));
            }
        }
        if enumerators.is_empty() {
            return Err(self.error("expected at least one enumerator in `enum` definition"));
        }
        self.expect_punct(Punctuator::RBrace)?;
        Ok(enumerators)
    }

    // --- Declarators -----------------------------------------------------------------------

    /// Parses a declarator under `mode` (`Named`, `OptionalName`, or strictly `Abstract`).
    pub(crate) fn parse_declarator(&mut self, mode: DeclaratorMode) -> PResult<Declarator> {
        let mut pointers = self.parse_pointers()?;
        pointers.reverse();
        let mut declarator = self.parse_direct_declarator(mode)?;
        declarator.derivations.extend(pointers);
        Ok(declarator)
    }

    /// Parses zero or more `*` pointer derivations with their qualifiers and optional C23
    /// attribute specifiers, in source order.
    fn parse_pointers(&mut self) -> PResult<Vec<Derivation>> {
        let mut pointers = Vec::new();
        self.skip_attribute_specifiers()?;
        while self.eat_punct(Punctuator::Star) {
            let mut qualifiers = Vec::new();
            loop {
                self.skip_attribute_specifiers()?;
                let TokenKind::Keyword(kw) = self.peek_kind() else {
                    break;
                };
                let Some(qual) = type_qualifier(kw) else {
                    break;
                };
                self.bump();
                qualifiers.push(qual);
            }
            pointers.push(Derivation::Pointer { qualifiers });
        }
        Ok(pointers)
    }

    fn parse_direct_declarator(&mut self, mode: DeclaratorMode) -> PResult<Declarator> {
        self.skip_attribute_specifiers()?;
        let mut declarator = Declarator::default();
        let mut inner = Vec::new();

        if self.is_punct(Punctuator::LParen) && self.paren_starts_declarator(mode) {
            self.bump();
            let nested = self.parse_declarator(mode)?;
            self.expect_punct(Punctuator::RParen)?;
            declarator.name = nested.name;
            inner = nested.derivations;
        } else if mode != DeclaratorMode::Abstract
            && let Some(name) = self.eat_identifier()
        {
            declarator.name = Some(name);
        } else if mode == DeclaratorMode::Named {
            return Err(self.error("expected a declarator"));
        }

        self.skip_attribute_specifiers()?;
        let suffixes = self.parse_declarator_suffixes()?;
        let mut derivations = inner;
        derivations.extend(suffixes);
        declarator.derivations = derivations;
        Ok(declarator)
    }

    /// Decides whether a `(` begins a parenthesized declarator rather than a function
    /// parameter list.
    fn paren_starts_declarator(&self, mode: DeclaratorMode) -> bool {
        match mode {
            DeclaratorMode::Named => {
                let idx = self.skip_attribute_specifiers_from(self.pos.saturating_add(1));
                matches!(
                    self.kind_at(idx),
                    TokenKind::Punct(
                        Punctuator::Star
                            | Punctuator::LParen
                            | Punctuator::LBracket
                            | Punctuator::RParen
                    ) | TokenKind::Identifier(_)
                )
            }
            DeclaratorMode::OptionalName | DeclaratorMode::Abstract => {
                let next_pos = self.pos.saturating_add(1);
                match self.kind_at(next_pos) {
                    TokenKind::Punct(Punctuator::Star | Punctuator::LParen) => true,
                    TokenKind::Punct(Punctuator::LBracket) => {
                        if self.kind_at(next_pos.saturating_add(1))
                            == TokenKind::Punct(Punctuator::LBracket)
                        {
                            let after = self.skip_attribute_specifiers_from(next_pos);
                            match self.kind_at(after) {
                                TokenKind::Punct(
                                    Punctuator::Star | Punctuator::LParen | Punctuator::LBracket,
                                ) => true,
                                TokenKind::Identifier(sym) => {
                                    mode == DeclaratorMode::OptionalName
                                        && !self.is_typedef_name(sym)
                                }
                                _ => false,
                            }
                        } else {
                            true
                        }
                    }
                    TokenKind::Identifier(sym) => {
                        mode == DeclaratorMode::OptionalName && !self.is_typedef_name(sym)
                    }
                    _ => false,
                }
            }
        }
    }

    fn parse_declarator_suffixes(&mut self) -> PResult<Vec<Derivation>> {
        let mut derivations = Vec::new();
        loop {
            self.skip_attribute_specifiers()?;
            if self.is_punct(Punctuator::LBracket) {
                derivations.push(self.parse_array_suffix()?);
            } else if self.is_punct(Punctuator::LParen) {
                derivations.push(self.parse_function_suffix()?);
            } else {
                break;
            }
        }
        Ok(derivations)
    }

    fn parse_array_suffix(&mut self) -> PResult<Derivation> {
        self.expect_punct(Punctuator::LBracket)?;
        let size = if self.is_punct(Punctuator::RBracket) {
            None
        } else {
            Some(self.parse_assignment()?)
        };
        self.expect_punct(Punctuator::RBracket)?;
        Ok(Derivation::Array { size })
    }

    fn parse_function_suffix(&mut self) -> PResult<Derivation> {
        self.expect_punct(Punctuator::LParen)?;
        let (params, variadic, has_prototype) = self.with_scope(Self::parse_parameter_list)?;
        self.expect_punct(Punctuator::RParen)?;
        Ok(Derivation::Function {
            params,
            variadic,
            has_prototype,
        })
    }

    fn parse_parameter_list(&mut self) -> PResult<(Vec<ParamDecl>, bool, bool)> {
        if self.is_punct(Punctuator::RParen) {
            // In C23, `()` denotes an empty prototype identical to `(void)`; in earlier
            // dialects it denotes an unspecified (non-prototype) parameter list.
            return Ok((Vec::new(), false, self.supports(Dialect::C23)));
        }
        // `(void)` denotes an explicitly empty prototype parameter list.
        if self.is_keyword(Keyword::Void)
            && self.peek2_kind() == TokenKind::Punct(Punctuator::RParen)
        {
            self.bump();
            return Ok((Vec::new(), false, true));
        }
        let mut params = Vec::new();
        let mut variadic = false;
        loop {
            if self.is_punct(Punctuator::Ellipsis) {
                if params.is_empty() && !self.supports(Dialect::C23) {
                    return Err(
                        self.error("ISO C requires a named parameter before `...` prior to c23")
                    );
                }
                self.bump();
                variadic = true;
                break;
            }
            let mut specifiers = self.parse_decl_specifiers()?;
            if decl_specifiers_is_empty(&specifiers) {
                return Err(self.error("expected a parameter declaration"));
            }
            if self.supports(Dialect::C99) && specifiers.type_specifiers.is_empty() {
                return Err(self.error("expected a type specifier in parameter declaration"));
            }
            if specifiers.type_specifiers.is_empty() {
                specifiers.type_specifiers.push(TypeSpecifier::Int);
            }
            let declarator = self.parse_declarator(DeclaratorMode::OptionalName)?;
            if let Some(name) = declarator.name {
                self.add_ordinary_identifier(name);
            }
            params.push(ParamDecl {
                specifiers,
                declarator,
            });
            if !self.eat_punct(Punctuator::Comma) {
                break;
            }
        }
        Ok((params, variadic, true))
    }

    /// Parses a type name (a strictly abstract declaration), used by casts, `sizeof`,
    /// `_Generic`, compound literals, `typeof`, `_Alignas`, and `_Atomic(...)`.
    pub(crate) fn parse_type_name(&mut self) -> PResult<TypeName> {
        let specifiers = self.parse_specifier_qualifier_list("type name", true)?;
        let declarator = self.parse_declarator(DeclaratorMode::Abstract)?;
        Ok(TypeName {
            specifiers,
            declarator,
        })
    }

    pub(crate) fn eat_identifier(&mut self) -> Option<stratum_arena::Symbol> {
        if let TokenKind::Identifier(sym) = self.peek_kind() {
            self.bump();
            Some(sym)
        } else {
            None
        }
    }
}

pub(crate) fn allows_declaratorless_declaration(specifiers: &DeclSpecifiers) -> bool {
    specifiers.type_specifiers.iter().any(|spec| match spec {
        TypeSpecifier::Struct { tag: Some(_), .. }
        | TypeSpecifier::Union { tag: Some(_), .. }
        | TypeSpecifier::Enum { tag: Some(_), .. }
        | TypeSpecifier::Enum {
            enumerators: Some(_),
            ..
        } => true,
        TypeSpecifier::Struct {
            tag: None,
            fields: Some(fields),
        }
        | TypeSpecifier::Union {
            tag: None,
            fields: Some(fields),
        } => fields
            .iter()
            .any(|field| allows_declaratorless_declaration(&field.specifiers)),
        // Inside `_Atomic(type-name);` and `typeof(type-name);`, a bare tag reference such as
        // `struct S` or `enum E` is NOT a §6.7.2.3p7 tag forward-declaration form; only an
        // inline tag or enumerator definition actually declares a new tag/enumerator (§6.7p2).
        TypeSpecifier::Atomic(type_name) => {
            specifiers_define_tag_or_enumerator(&type_name.specifiers)
        }
        TypeSpecifier::Typeof {
            operand: TypeofOperand::Type(type_name),
            ..
        } => specifiers_define_tag_or_enumerator(&type_name.specifiers),
        _ => false,
    })
}

fn specifiers_define_tag_or_enumerator(specifiers: &DeclSpecifiers) -> bool {
    specifiers.type_specifiers.iter().any(|spec| match spec {
        TypeSpecifier::Struct {
            tag: Some(_),
            fields: Some(_),
        }
        | TypeSpecifier::Union {
            tag: Some(_),
            fields: Some(_),
        }
        | TypeSpecifier::Enum {
            enumerators: Some(_),
            ..
        } => true,
        TypeSpecifier::Struct {
            tag: None,
            fields: Some(fields),
        }
        | TypeSpecifier::Union {
            tag: None,
            fields: Some(fields),
        } => fields
            .iter()
            .any(|field| specifiers_define_tag_or_enumerator(&field.specifiers)),
        TypeSpecifier::Atomic(type_name) => {
            specifiers_define_tag_or_enumerator(&type_name.specifiers)
        }
        TypeSpecifier::Typeof {
            operand: TypeofOperand::Type(type_name),
            ..
        } => specifiers_define_tag_or_enumerator(&type_name.specifiers),
        _ => false,
    })
}

fn allows_declaratorless_member(specifiers: &DeclSpecifiers) -> bool {
    specifiers.type_specifiers.iter().any(|spec| {
        matches!(
            spec,
            TypeSpecifier::Struct { tag: Some(_), .. }
                | TypeSpecifier::Struct {
                    tag: None,
                    fields: Some(_)
                }
                | TypeSpecifier::Union { tag: Some(_), .. }
                | TypeSpecifier::Union {
                    tag: None,
                    fields: Some(_)
                }
                | TypeSpecifier::Enum { tag: Some(_), .. }
                | TypeSpecifier::Enum {
                    tag: None,
                    enumerators: Some(_)
                }
        )
    })
}

fn storage_class(kw: Keyword) -> Option<StorageClass> {
    Some(match kw {
        Keyword::Typedef => StorageClass::Typedef,
        Keyword::Extern => StorageClass::Extern,
        Keyword::Static => StorageClass::Static,
        Keyword::Auto => StorageClass::Auto,
        Keyword::Register => StorageClass::Register,
        Keyword::ThreadLocal | Keyword::C23ThreadLocal => StorageClass::ThreadLocal,
        Keyword::Constexpr => StorageClass::Constexpr,
        _ => return None,
    })
}

fn storage_class_dialect(kw: Keyword) -> Dialect {
    match kw {
        Keyword::ThreadLocal => Dialect::C11,
        Keyword::C23ThreadLocal | Keyword::Constexpr => Dialect::C23,
        _ => Dialect::C89,
    }
}

fn type_qualifier(kw: Keyword) -> Option<TypeQualifier> {
    Some(match kw {
        Keyword::Const => TypeQualifier::Const,
        Keyword::Volatile => TypeQualifier::Volatile,
        Keyword::Restrict => TypeQualifier::Restrict,
        Keyword::Atomic => TypeQualifier::Atomic,
        _ => return None,
    })
}

fn type_qualifier_dialect(kw: Keyword) -> Dialect {
    match kw {
        Keyword::Restrict => Dialect::C99,
        Keyword::Atomic => Dialect::C11,
        _ => Dialect::C89,
    }
}

fn simple_type_specifier(kw: Keyword) -> Option<TypeSpecifier> {
    Some(match kw {
        Keyword::Void => TypeSpecifier::Void,
        Keyword::Char => TypeSpecifier::Char,
        Keyword::Short => TypeSpecifier::Short,
        Keyword::Int => TypeSpecifier::Int,
        Keyword::Long => TypeSpecifier::Long,
        Keyword::Float => TypeSpecifier::Float,
        Keyword::Double => TypeSpecifier::Double,
        Keyword::Signed => TypeSpecifier::Signed,
        Keyword::Unsigned => TypeSpecifier::Unsigned,
        Keyword::Bool | Keyword::C23Bool => TypeSpecifier::Bool,
        Keyword::Complex => TypeSpecifier::Complex,
        Keyword::Imaginary => TypeSpecifier::Imaginary,
        Keyword::Decimal32 => TypeSpecifier::Decimal32,
        Keyword::Decimal64 => TypeSpecifier::Decimal64,
        Keyword::Decimal128 => TypeSpecifier::Decimal128,
        _ => return None,
    })
}

fn type_specifier_dialect(kw: Keyword) -> Dialect {
    match kw {
        Keyword::Bool | Keyword::Complex | Keyword::Imaginary => Dialect::C99,
        Keyword::C23Bool | Keyword::Decimal32 | Keyword::Decimal64 | Keyword::Decimal128 => {
            Dialect::C23
        }
        _ => Dialect::C89,
    }
}

fn is_alignas_keyword(kw: Keyword) -> bool {
    matches!(kw, Keyword::Alignas | Keyword::C23Alignas)
}

pub(crate) fn is_static_assert_keyword(kw: Keyword) -> bool {
    matches!(kw, Keyword::StaticAssert | Keyword::C23StaticAssert)
}

pub(crate) fn is_alignof_keyword(kw: Keyword) -> bool {
    matches!(kw, Keyword::Alignof | Keyword::C23Alignof)
}

/// Returns `true` if `kw` can begin a type name.
pub(crate) fn is_type_keyword(kw: Keyword) -> bool {
    simple_type_specifier(kw).is_some()
        || matches!(
            kw,
            Keyword::Struct
                | Keyword::Union
                | Keyword::Enum
                | Keyword::Const
                | Keyword::Volatile
                | Keyword::Restrict
                | Keyword::Atomic
                | Keyword::BitInt
                | Keyword::Typeof
                | Keyword::TypeofUnqual
        )
}

/// Returns `true` if `specs` contains no storage-class, type, qualifier, alignment, or function
/// specifiers.
pub(crate) fn decl_specifiers_is_empty(specs: &DeclSpecifiers) -> bool {
    specs.storage.is_empty()
        && specs.qualifiers.is_empty()
        && specs.type_specifiers.is_empty()
        && specs.alignments.is_empty()
        && !specs.inline
        && !specs.noreturn
}

/// Returns `true` if `kw` can begin a declaration specifier.
fn is_specifier_keyword(kw: Keyword) -> bool {
    storage_class(kw).is_some()
        || type_qualifier(kw).is_some()
        || simple_type_specifier(kw).is_some()
        || matches!(
            kw,
            Keyword::Struct
                | Keyword::Union
                | Keyword::Enum
                | Keyword::Inline
                | Keyword::Noreturn
                | Keyword::Alignas
                | Keyword::C23Alignas
                | Keyword::BitInt
                | Keyword::Typeof
                | Keyword::TypeofUnqual
        )
}

#[cfg(test)]
mod tests {
    use super::{
        DeclaratorMode, is_alignas_keyword, is_alignof_keyword, is_specifier_keyword,
        is_static_assert_keyword, is_type_keyword, simple_type_specifier, storage_class,
        storage_class_dialect, type_qualifier, type_qualifier_dialect, type_specifier_dialect,
    };
    use crate::alloc_prelude::*;
    use crate::parser::Parser;
    use stratum_arena::Interner;
    use stratum_c_ast::{
        AlignmentSpecifier, CAst, DeclSpecifiers, Derivation, StorageClass, TypeQualifier,
        TypeSpecifier,
    };
    use stratum_c_lexer::{Dialect, Keyword, Punctuator, Token, TokenKind};
    use stratum_diagnostics::{FileId, Span};
    use stratum_utils::HashMap;

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    fn parser_with(tokens: &[Token], interner: Interner) -> Parser<'_> {
        Parser {
            tokens,
            pos: 0,
            ast: CAst::with_interner(interner),
            diagnostics: Vec::new(),
            names: vec![HashMap::default()],
            dialect: Dialect::DEFAULT,
        }
    }

    #[test]
    fn keyword_absorption_covers_inline_and_non_specifier() {
        let interner = Interner::new();
        let tokens = [Token {
            kind: TokenKind::Eof,
            span: span(),
        }];
        let mut parser = parser_with(&tokens, interner);
        let mut specs = DeclSpecifiers::default();
        let mut has_type = false;

        assert!(
            parser
                .absorb_keyword(Keyword::Inline, &mut specs, &mut has_type, None)
                .ok()
                .unwrap()
        );
        assert!(specs.inline);
        assert!(
            !parser
                .absorb_keyword(Keyword::Return, &mut specs, &mut has_type, None)
                .ok()
                .unwrap()
        );
    }

    #[test]
    fn enum_without_body_and_malformed_enumerator_paths_are_covered() {
        let mut interner = Interner::new();
        let tag = interner.intern("E").unwrap();
        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Enum),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(tag),
                span: span(),
            },
            Token {
                kind: TokenKind::Eof,
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, interner);
        parser.parse_enum().ok().unwrap();

        let interner = Interner::new();
        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Enum),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, interner);
        assert!(parser.parse_enum().is_err());
    }

    #[test]
    fn pointer_and_paren_disambiguation_edges_are_covered() {
        let interner = Interner::new();
        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::Star),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Inline),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, interner);
        assert_eq!(parser.parse_pointers().unwrap().len(), 1);

        let mut interner = Interner::new();
        let name = interner.intern("T").unwrap();
        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::LParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(name),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, interner);
        assert!(parser.paren_starts_declarator(DeclaratorMode::Named));
        assert!(parser.paren_starts_declarator(DeclaratorMode::OptionalName));
        assert!(!parser.paren_starts_declarator(DeclaratorMode::Abstract));
        parser.add_typedef(name);
        // When `Named` (e.g. `int (T) = 42;`), `(` can only begin a parenthesized declarator;
        // when `OptionalName` or `Abstract` (e.g. `void f(int (T));` / `sizeof(int (T))`),
        // a typedef name begins a parameter list per ISO C11 §6.7.6.3p11.
        assert!(parser.paren_starts_declarator(DeclaratorMode::Named));
        assert!(!parser.paren_starts_declarator(DeclaratorMode::OptionalName));
        assert!(!parser.paren_starts_declarator(DeclaratorMode::Abstract));

        let interner = Interner::new();
        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::LParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RParen),
                span: span(),
            },
        ];
        let parser = parser_with(&tokens, interner);
        assert!(parser.paren_starts_declarator(DeclaratorMode::Named));
        assert!(!parser.paren_starts_declarator(DeclaratorMode::OptionalName));
        assert!(!parser.paren_starts_declarator(DeclaratorMode::Abstract));

        let interner = Interner::new();
        let tokens = [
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
        ];
        let parser = parser_with(&tokens, interner);
        assert!(!parser.paren_starts_declarator(DeclaratorMode::Named));
    }

    #[test]
    fn complex_is_a_simple_type_specifier() {
        assert_eq!(
            simple_type_specifier(Keyword::Complex),
            Some(TypeSpecifier::Complex)
        );
    }

    #[test]
    fn declaration_helper_tables_cover_every_branch() {
        assert_eq!(storage_class(Keyword::Typedef), Some(StorageClass::Typedef));
        assert_eq!(storage_class(Keyword::Extern), Some(StorageClass::Extern));
        assert_eq!(storage_class(Keyword::Static), Some(StorageClass::Static));
        assert_eq!(storage_class(Keyword::Auto), Some(StorageClass::Auto));
        assert_eq!(
            storage_class(Keyword::Register),
            Some(StorageClass::Register)
        );
        assert_eq!(
            storage_class(Keyword::ThreadLocal),
            Some(StorageClass::ThreadLocal)
        );
        assert_eq!(
            storage_class(Keyword::C23ThreadLocal),
            Some(StorageClass::ThreadLocal)
        );
        assert_eq!(
            storage_class(Keyword::Constexpr),
            Some(StorageClass::Constexpr)
        );
        assert_eq!(storage_class(Keyword::Return), None);
        assert_eq!(storage_class_dialect(Keyword::ThreadLocal), Dialect::C11);
        assert_eq!(storage_class_dialect(Keyword::C23ThreadLocal), Dialect::C23);
        assert_eq!(storage_class_dialect(Keyword::Constexpr), Dialect::C23);
        assert_eq!(storage_class_dialect(Keyword::Static), Dialect::C89);

        assert_eq!(type_qualifier(Keyword::Const), Some(TypeQualifier::Const));
        assert_eq!(
            type_qualifier(Keyword::Volatile),
            Some(TypeQualifier::Volatile)
        );
        assert_eq!(
            type_qualifier(Keyword::Restrict),
            Some(TypeQualifier::Restrict)
        );
        assert_eq!(type_qualifier(Keyword::Atomic), Some(TypeQualifier::Atomic));
        assert_eq!(type_qualifier(Keyword::Int), None);
        assert_eq!(type_qualifier_dialect(Keyword::Restrict), Dialect::C99);
        assert_eq!(type_qualifier_dialect(Keyword::Atomic), Dialect::C11);
        assert_eq!(type_qualifier_dialect(Keyword::Const), Dialect::C89);

        for (kw, expected) in [
            (Keyword::Void, TypeSpecifier::Void),
            (Keyword::Char, TypeSpecifier::Char),
            (Keyword::Short, TypeSpecifier::Short),
            (Keyword::Int, TypeSpecifier::Int),
            (Keyword::Long, TypeSpecifier::Long),
            (Keyword::Float, TypeSpecifier::Float),
            (Keyword::Double, TypeSpecifier::Double),
            (Keyword::Signed, TypeSpecifier::Signed),
            (Keyword::Unsigned, TypeSpecifier::Unsigned),
            (Keyword::Bool, TypeSpecifier::Bool),
            (Keyword::C23Bool, TypeSpecifier::Bool),
            (Keyword::Complex, TypeSpecifier::Complex),
            (Keyword::Imaginary, TypeSpecifier::Imaginary),
            (Keyword::Decimal32, TypeSpecifier::Decimal32),
            (Keyword::Decimal64, TypeSpecifier::Decimal64),
            (Keyword::Decimal128, TypeSpecifier::Decimal128),
        ] {
            assert_eq!(simple_type_specifier(kw), Some(expected));
        }
        assert_eq!(simple_type_specifier(Keyword::Return), None);
        assert_eq!(type_specifier_dialect(Keyword::Bool), Dialect::C99);
        assert_eq!(type_specifier_dialect(Keyword::Complex), Dialect::C99);
        assert_eq!(type_specifier_dialect(Keyword::Imaginary), Dialect::C99);
        assert_eq!(type_specifier_dialect(Keyword::C23Bool), Dialect::C23);
        assert_eq!(type_specifier_dialect(Keyword::Decimal32), Dialect::C23);
        assert_eq!(type_specifier_dialect(Keyword::Int), Dialect::C89);

        assert!(is_alignas_keyword(Keyword::Alignas));
        assert!(is_alignas_keyword(Keyword::C23Alignas));
        assert!(is_static_assert_keyword(Keyword::StaticAssert));
        assert!(is_static_assert_keyword(Keyword::C23StaticAssert));
        assert!(is_alignof_keyword(Keyword::Alignof));
        assert!(is_alignof_keyword(Keyword::C23Alignof));
        assert!(is_type_keyword(Keyword::Int));
        assert!(is_type_keyword(Keyword::Struct));
        assert!(is_type_keyword(Keyword::Atomic));
        assert!(is_type_keyword(Keyword::TypeofUnqual));
        assert!(!is_type_keyword(Keyword::Return));
        assert!(is_specifier_keyword(Keyword::Typeof));
        assert!(!is_specifier_keyword(Keyword::Return));
    }

    #[test]
    fn atomic_alignas_expr_and_required_declarator_edges_parse() {
        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Atomic),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Int),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Eof,
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, Interner::new());
        parser.dialect = Dialect::C23;
        let specs = parser.parse_decl_specifiers().ok().unwrap();
        assert!(matches!(
            specs.type_specifiers.as_slice(),
            [TypeSpecifier::Atomic(_)]
        ));

        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Alignas),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Integer {
                    value: 16,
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
                kind: TokenKind::Eof,
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, Interner::new());
        parser.dialect = Dialect::C23;
        let specs = parser.parse_decl_specifiers().ok().unwrap();
        assert!(matches!(
            specs.alignments.as_slice(),
            [AlignmentSpecifier::Expr(_)]
        ));

        let tokens = [Token {
            kind: TokenKind::Eof,
            span: span(),
        }];
        let mut parser = parser_with(&tokens, Interner::new());
        assert!(parser.parse_declarator(DeclaratorMode::Named).is_err());
    }

    #[test]
    fn nested_declarator_derivations_are_innermost_first() {
        let mut interner = Interner::new();
        let name = interner.intern("x").unwrap();
        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::LParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Star),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(name),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RParen),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Integer {
                    value: 5,
                    unsigned: false,
                    spelling: None,
                },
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
        let mut parser = parser_with(&tokens, interner);
        let declarator = parser.parse_declarator(DeclaratorMode::Named).ok().unwrap();
        assert_eq!(declarator.name, Some(name));
        assert!(
            matches!(
                declarator.derivations.as_slice(),
                [Derivation::Pointer { .. }, Derivation::Array { .. }]
            ),
            "expected [Pointer, Array], got {:?}",
            declarator.derivations
        );
    }

    #[test]
    fn field_list_accepts_multiple_declarators() {
        let mut interner = Interner::new();
        let a = interner.intern("a").unwrap();
        let b = interner.intern("b").unwrap();
        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::LBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Int),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(a),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Comma),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(b),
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
        let mut parser = parser_with(&tokens, interner);
        let fields = parser.parse_field_list().ok().unwrap();
        assert_eq!(fields.len(), 2);
    }

    #[test]
    fn remaining_declarator_edges_are_covered_directly() {
        let mut interner = Interner::new();
        let a = interner.intern("A").unwrap();
        let tokens = [
            Token {
                kind: TokenKind::Keyword(Keyword::Enum),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(a),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Comma),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBrace),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, interner);
        parser.dialect = Dialect::C89;
        assert!(parser.parse_enum().is_err());

        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::Star),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Const),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Volatile),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Inline),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, Interner::new());
        let pointers = parser.parse_pointers().unwrap();
        assert_eq!(
            pointers,
            vec![Derivation::Pointer {
                qualifiers: vec![TypeQualifier::Const, TypeQualifier::Volatile],
            }]
        );

        let tokens = [
            Token {
                kind: TokenKind::Punct(Punctuator::LBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Integer {
                    value: 3,
                    unsigned: true,
                    spelling: None,
                },
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBracket),
                span: span(),
            },
        ];
        let mut parser = parser_with(&tokens, Interner::new());
        assert!(matches!(
            parser.parse_array_suffix().ok().unwrap(),
            Derivation::Array { size: Some(_) }
        ));
    }

    #[test]
    fn single_bracket_and_non_specifier_keyword_stop_decl_specifiers() {
        let single_bracket = [
            Token {
                kind: TokenKind::Punct(Punctuator::LBracket),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBracket),
                span: span(),
            },
        ];
        let parser = parser_with(&single_bracket, Interner::new());
        assert!(!parser.at_declaration_start());

        let non_spec_kw = [
            Token {
                kind: TokenKind::Keyword(Keyword::Int),
                span: span(),
            },
            Token {
                kind: TokenKind::Keyword(Keyword::Return),
                span: span(),
            },
        ];
        let mut parser = parser_with(&non_spec_kw, Interner::new());
        let specs = parser.parse_decl_specifiers().ok().unwrap();
        assert_eq!(specs.type_specifiers, vec![TypeSpecifier::Int]);
        assert_eq!(parser.peek_kind(), TokenKind::Keyword(Keyword::Return));
    }

    #[test]
    fn bare_tag_specifiers_and_empty_enums_are_rejected() {
        for kw in [Keyword::Struct, Keyword::Union] {
            let tokens = [
                Token {
                    kind: TokenKind::Keyword(kw),
                    span: span(),
                },
                Token {
                    kind: TokenKind::Punct(Punctuator::Star),
                    span: span(),
                },
                Token {
                    kind: TokenKind::Eof,
                    span: span(),
                },
            ];
            let mut parser = parser_with(&tokens, Interner::new());
            assert!(
                parser.parse_struct_or_union(kw).is_err(),
                "bare {kw:?} without tag or body must fail to parse"
            );
        }

        let bare_enum = [
            Token {
                kind: TokenKind::Keyword(Keyword::Enum),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::Semicolon),
                span: span(),
            },
        ];
        let mut parser = parser_with(&bare_enum, Interner::new());
        assert!(parser.parse_enum().is_err());

        let mut interner = Interner::new();
        let tag = interner.intern("E").unwrap();
        let empty_named_enum = [
            Token {
                kind: TokenKind::Keyword(Keyword::Enum),
                span: span(),
            },
            Token {
                kind: TokenKind::Identifier(tag),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBrace),
                span: span(),
            },
        ];
        let mut parser = parser_with(&empty_named_enum, interner);
        assert!(parser.parse_enum().is_err());

        let empty_anon_enum = [
            Token {
                kind: TokenKind::Keyword(Keyword::Enum),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::LBrace),
                span: span(),
            },
            Token {
                kind: TokenKind::Punct(Punctuator::RBrace),
                span: span(),
            },
        ];
        let mut parser = parser_with(&empty_anon_enum, Interner::new());
        assert!(parser.parse_enum().is_err());
    }

    #[test]
    fn specifier_qualifier_list_rejects_storage_and_function_specifiers() {
        for kw in [Keyword::Static, Keyword::Inline, Keyword::Noreturn] {
            let tokens = [
                Token {
                    kind: TokenKind::Keyword(kw),
                    span: span(),
                },
                Token {
                    kind: TokenKind::Keyword(Keyword::Int),
                    span: span(),
                },
                Token {
                    kind: TokenKind::Eof,
                    span: span(),
                },
            ];
            let mut parser = parser_with(&tokens, Interner::new());
            parser.dialect = Dialect::C23;
            assert!(
                parser
                    .parse_specifier_qualifier_list("type name", true)
                    .is_err()
            );
        }
        assert!(!super::decl_specifiers_is_empty(&DeclSpecifiers {
            inline: true,
            ..DeclSpecifiers::default()
        }));
    }

    #[test]
    fn paren_starts_declarator_handles_brackets_and_c23_attributes() {
        let tok = |kind| Token { kind, span: span() };
        let single_bracket = [
            tok(TokenKind::Punct(Punctuator::LParen)),
            tok(TokenKind::Punct(Punctuator::LBracket)),
            tok(TokenKind::Punct(Punctuator::RBracket)),
        ];
        let parser = parser_with(&single_bracket, Interner::new());
        assert!(parser.paren_starts_declarator(DeclaratorMode::OptionalName));
        assert!(parser.paren_starts_declarator(DeclaratorMode::Abstract));

        let mut interner = Interner::new();
        let attr = interner.intern("attr").unwrap();
        let x = interner.intern("x").unwrap();
        let attr_with = |tail| {
            [
                tok(TokenKind::Punct(Punctuator::LParen)),
                tok(TokenKind::Punct(Punctuator::LBracket)),
                tok(TokenKind::Punct(Punctuator::LBracket)),
                tok(TokenKind::Identifier(attr)),
                tok(TokenKind::Punct(Punctuator::RBracket)),
                tok(TokenKind::Punct(Punctuator::RBracket)),
                tok(tail),
            ]
        };

        let attr_star = attr_with(TokenKind::Punct(Punctuator::Star));
        assert!(
            parser_with(&attr_star, Interner::new())
                .paren_starts_declarator(DeclaratorMode::Abstract)
        );

        let attr_ident = attr_with(TokenKind::Identifier(x));
        let mut parser = parser_with(&attr_ident, interner);
        assert!(parser.paren_starts_declarator(DeclaratorMode::OptionalName));
        assert!(!parser.paren_starts_declarator(DeclaratorMode::Abstract));
        parser.add_typedef(x);
        assert!(!parser.paren_starts_declarator(DeclaratorMode::OptionalName));

        let attr_kw = attr_with(TokenKind::Keyword(Keyword::Int));
        assert!(
            !parser_with(&attr_kw, Interner::new())
                .paren_starts_declarator(DeclaratorMode::OptionalName)
        );
    }

    #[test]
    fn allows_declaratorless_declaration_checks_atomic_and_typeof_targets() {
        let parse_c23 = |src: &str| {
            let mut interner = Interner::new();
            let lexed = stratum_c_lexer::lex(src, FileId::from_raw(0), &mut interner).unwrap();
            let finalized =
                crate::finalize_with_dialect(&lexed.tokens, &mut interner, Dialect::C23);
            crate::parse_with_dialect(&finalized.tokens, interner, Dialect::C23).unwrap()
        };

        assert!(!parse_c23("_Atomic(struct S { int x; });").has_errors());
        assert!(parse_c23("_Atomic(struct S);").has_errors());
        assert!(!parse_c23("_Atomic(struct { struct Inner { int x; } m; });").has_errors());
        assert!(parse_c23("_Atomic(struct { int x; });").has_errors());
        assert!(!parse_c23("_Atomic(_Atomic(struct A { int x; }));").has_errors());
        assert!(!parse_c23("_Atomic(typeof(struct B { int x; }));").has_errors());
        assert!(!parse_c23("typeof(enum { E1 });").has_errors());
        assert!(parse_c23("typeof(struct Bare);").has_errors());
    }
}

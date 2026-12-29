//! The semantic-analysis pass: a scoped walk that collects symbols.

use crate::alloc_prelude::*;
use crate::symbol::{SymbolInfo, SymbolKind, SymbolTable};
use stratum_arena::Symbol;
use stratum_c_ast::{
    CAst, CNode, CNodeId, DeclSpecifiers, Declarator, Derivation, InitDeclarator, StorageClass,
    TypeSpecifier,
};
use stratum_diagnostics::{Diagnostic, FileId, Label, Span};

/// The result of analyzing a translation unit via [`analyze`].
#[derive(Debug)]
pub struct SemaResult {
    /// The populated [`SymbolTable`] (its global scope holds file-scope declarations).
    pub symbols: SymbolTable,
    /// [`Diagnostic`]s produced during analysis.
    pub diagnostics: Vec<Diagnostic>,
}

impl SemaResult {
    /// Returns `true` if any diagnostics were produced.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.diagnostics.is_empty()
    }
}

/// Analyzes `ast` ([`CAst`]), building a [`SymbolTable`] and reporting basic semantic errors
/// in the returned [`SemaResult`].
///
/// # Examples
///
/// ```
/// use stratum_arena::Interner;
/// use stratum_c_lexer::lex;
/// use stratum_c_parser::{finalize, parse};
/// use stratum_c_sema::analyze;
/// use stratum_diagnostics::SourceMap;
///
/// let src = "int x = 1;";
/// let mut map = SourceMap::new();
/// let file = map.add_root("t.c", src).unwrap();
/// let mut interner = Interner::new();
/// let lexed = lex(src, file, &mut interner).unwrap();
/// let finalized = finalize(&lexed.tokens, &mut interner);
/// let parsed = parse(&finalized.tokens, interner).unwrap();
///
/// let sema = analyze(&parsed.ast);
/// assert!(!sema.has_errors());
/// ```
#[must_use]
pub fn analyze(ast: &CAst) -> SemaResult {
    let mut analyzer = Analyzer {
        ast,
        symbols: SymbolTable::new(),
        func_typedefs: vec![Vec::new()],
        diagnostics: Vec::new(),
    };
    if let Some(root) = ast.root() {
        analyzer.walk(root);
    }
    SemaResult {
        symbols: analyzer.symbols,
        diagnostics: analyzer.diagnostics,
    }
}

struct Analyzer<'a> {
    ast: &'a CAst,
    symbols: SymbolTable,
    func_typedefs: Vec<Vec<(Symbol, bool)>>,
    diagnostics: Vec<Diagnostic>,
}

impl Analyzer<'_> {
    fn enter_scope(&mut self) {
        self.symbols.enter_scope();
        self.func_typedefs.push(Vec::new());
    }

    fn exit_scope(&mut self) {
        self.symbols.exit_scope();
        if self.func_typedefs.len() > 1 {
            self.func_typedefs.pop();
        }
    }

    fn record_func_typedef(&mut self, name: Symbol, is_func: bool) {
        if let Some(scope) = self.func_typedefs.last_mut() {
            if let Some((_, existing)) = scope.iter_mut().find(|(sym, _)| *sym == name) {
                *existing = is_func;
            } else {
                scope.push((name, is_func));
            }
        }
    }

    fn is_func_typedef(&self, name: Symbol) -> bool {
        self.func_typedefs
            .iter()
            .rev()
            .find_map(|scope| {
                scope
                    .iter()
                    .rev()
                    .find(|(sym, _)| *sym == name)
                    .map(|(_, flag)| *flag)
            })
            .unwrap_or(false)
    }

    fn walk(&mut self, id: CNodeId) {
        match self.ast.node(id) {
            CNode::TranslationUnit(items) => self.walk_all(items),
            CNode::FunctionDef {
                declarator, body, ..
            } => self.walk_function(declarator, *body),
            CNode::Declaration {
                specifiers,
                declarators,
            } => self.walk_declaration(specifiers, declarators),
            CNode::Compound(items) => {
                self.enter_scope();
                self.walk_all(items);
                self.exit_scope();
            }
            CNode::If {
                then_branch,
                else_branch,
                ..
            } => {
                self.enter_scope();
                self.enter_scope();
                self.walk(*then_branch);
                self.exit_scope();
                if let Some(branch) = else_branch {
                    self.enter_scope();
                    self.walk(*branch);
                    self.exit_scope();
                }
                self.exit_scope();
            }
            CNode::While { body, .. }
            | CNode::DoWhile { body, .. }
            | CNode::Switch { body, .. } => {
                self.enter_scope();
                self.enter_scope();
                self.walk(*body);
                self.exit_scope();
                self.exit_scope();
            }
            CNode::Label { body, .. } | CNode::Case { body, .. } | CNode::Default { body } => {
                self.walk(*body);
            }
            CNode::For { init, body, .. } => {
                self.enter_scope();
                if let Some(init) = init {
                    self.walk(*init);
                }
                self.enter_scope();
                self.walk(*body);
                self.exit_scope();
                self.exit_scope();
            }
            _ => {}
        }
    }

    fn walk_all(&mut self, items: &[CNodeId]) {
        for &item in items {
            self.walk(item);
        }
    }

    fn walk_function(&mut self, declarator: &Declarator, body: CNodeId) {
        if let Some(name) = declarator.name {
            self.declare(name, SymbolKind::Function, false, declarator);
        }
        self.enter_scope();
        self.declare_parameters(declarator);
        // Walk the body's items directly so parameters share the body's scope.
        if let CNode::Compound(items) = self.ast.node(body) {
            let items = items.clone();
            self.walk_all(&items);
        }
        self.exit_scope();
    }

    fn declare_parameters(&mut self, declarator: &Declarator) {
        let Some(Derivation::Function { params, .. }) = declarator.derivations.first() else {
            return;
        };
        for param in params {
            if let Some(name) = param.declarator.name {
                self.symbols.define(
                    name,
                    SymbolInfo {
                        kind: SymbolKind::Parameter,
                    },
                );
                self.record_func_typedef(name, false);
            }
        }
    }

    fn walk_declaration(&mut self, specifiers: &DeclSpecifiers, declarators: &[InitDeclarator]) {
        self.collect_enum_constants(specifiers);
        let kind = if specifiers.storage.contains(&StorageClass::Typedef) {
            SymbolKind::Typedef
        } else {
            SymbolKind::Variable
        };
        let spec_is_func_typedef = self.specifiers_is_func_typedef(specifiers);
        for init in declarators {
            if let Some(name) = init.declarator.name {
                self.declare(name, kind, spec_is_func_typedef, &init.declarator);
            }
        }
    }

    /// Records enumeration constants declared by an `enum { ... }` specifier.
    fn collect_enum_constants(&mut self, specifiers: &DeclSpecifiers) {
        for spec in &specifiers.type_specifiers {
            let TypeSpecifier::Enum {
                enumerators: Some(enumerators),
                ..
            } = spec
            else {
                continue;
            };
            let mut next = 0i64;
            for enumerator in enumerators {
                let value = enumerator
                    .value
                    .and_then(|v| self.const_int(v))
                    .unwrap_or(next);
                self.symbols.define(
                    enumerator.name,
                    SymbolInfo {
                        kind: SymbolKind::EnumConstant(value),
                    },
                );
                self.record_func_typedef(enumerator.name, false);
                next = value.wrapping_add(1);
            }
        }
    }

    /// Best-effort evaluation of a constant integer expression (literals only, for now).
    fn const_int(&self, id: CNodeId) -> Option<i64> {
        match self.ast.node(id) {
            CNode::IntLiteral(sym) | CNode::CharLiteral { value: sym, .. } => {
                let raw = self.ast.resolve(*sym).unwrap_or("0");
                stratum_c_ast::parse_integer(raw).and_then(|(v, _)| i64::try_from(v).ok())
            }
            _ => None,
        }
    }

    /// Determines whether the declarator declares a function (has a function derivation).
    fn is_function_declarator(declarator: &Declarator) -> bool {
        matches!(
            declarator.derivations.first(),
            Some(Derivation::Function { .. })
        )
    }

    /// Determines whether `specifiers.type_specifiers` references an in-scope function typedef.
    fn specifiers_is_func_typedef(&self, specifiers: &DeclSpecifiers) -> bool {
        specifiers.type_specifiers.iter().any(
            |spec| matches!(spec, TypeSpecifier::TypedefName(sym) if self.is_func_typedef(*sym)),
        )
    }

    fn declare(
        &mut self,
        name: Symbol,
        mut kind: SymbolKind,
        spec_is_func_typedef: bool,
        declarator: &Declarator,
    ) {
        let is_fn = Self::is_function_declarator(declarator)
            || (spec_is_func_typedef && declarator.derivations.is_empty());
        if kind == SymbolKind::Typedef {
            self.record_func_typedef(name, is_fn);
        } else {
            if kind == SymbolKind::Variable && is_fn {
                kind = SymbolKind::Function;
            }
            self.record_func_typedef(name, false);
        }
        let previous = self.symbols.define(name, SymbolInfo { kind });
        if let Some(previous) = previous {
            // Re-declaring a symbol with the same kind is allowed; conflicting kinds (e.g. typedef
            // vs variable) are not.
            if previous.kind != kind {
                let span = self.root_span();
                self.diagnostics.push(
                    Diagnostic::error(format!(
                        "`{}` redeclared as a different kind of symbol",
                        self.ast.resolve(name).unwrap_or("<invalid>")
                    ))
                    .with_label(Label::new(span, "redeclared here")),
                );
            }
        }
    }

    fn root_span(&self) -> Span {
        self.ast.root().map_or_else(
            || Span::point(FileId::from_raw(0), 0),
            |root| self.ast.span(root),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::Analyzer;
    use crate::alloc_prelude::*;
    use crate::symbol::SymbolTable;
    use stratum_c_ast::CAst;
    use stratum_diagnostics::FileId;

    #[test]
    fn root_span_falls_back_when_ast_has_no_root() {
        let ast = CAst::new();
        let analyzer = Analyzer {
            ast: &ast,
            symbols: SymbolTable::new(),
            func_typedefs: vec![Vec::new()],
            diagnostics: Vec::new(),
        };
        assert_eq!(analyzer.root_span().file(), FileId::from_raw(0));
    }

    #[test]
    fn declarator_without_function_derivation_has_no_parameters() {
        let ast = CAst::new();
        let mut analyzer = Analyzer {
            ast: &ast,
            symbols: SymbolTable::new(),
            func_typedefs: vec![Vec::new()],
            diagnostics: Vec::new(),
        };
        analyzer.declare_parameters(&stratum_c_ast::Declarator::default());
        analyzer.declare_parameters(&stratum_c_ast::Declarator {
            name: None,
            derivations: vec![stratum_c_ast::Derivation::Pointer {
                qualifiers: Vec::new(),
            }],
        });
        assert!(analyzer.symbols.globals().is_empty());
    }

    #[test]
    fn analyzes_empty_ast_and_optional_ast_branches() {
        use core::error::Error as _;
        use stratum_c_ast::{
            CNode, DeclSpecifiers, Declarator, Derivation, InitDeclarator, ParamDecl,
        };
        use stratum_diagnostics::Span;

        let empty = CAst::default();
        assert_eq!(empty.node_count(), 0);
        assert!(!super::analyze(&empty).has_errors());

        let arena_err = stratum_c_ast::Error::Arena(stratum_arena::Error::InternerFull);
        assert!(arena_err.source().is_some());
        assert!(
            stratum_c_ast::Error::InconsistentNodeStorage
                .source()
                .is_none()
        );

        let span = Span::point(FileId::from_raw(0), 0);
        let mut ast = CAst::new();
        let zero = ast.intern("0").unwrap();
        let cond = ast.alloc(CNode::IntLiteral(zero), span).unwrap();
        let empty_stmt = ast.alloc(CNode::ExprStmt(None), span).unwrap();
        let if_no_else = ast
            .alloc(
                CNode::If {
                    cond,
                    then_branch: empty_stmt,
                    else_branch: None,
                },
                span,
            )
            .unwrap();
        let for_no_init = ast
            .alloc(
                CNode::For {
                    init: None,
                    cond: None,
                    step: None,
                    body: empty_stmt,
                },
                span,
            )
            .unwrap();
        let compound = ast
            .alloc(CNode::Compound(vec![if_no_else, for_no_init]), span)
            .unwrap();
        let nameless_fn_compound = ast
            .alloc(
                CNode::FunctionDef {
                    specifiers: DeclSpecifiers::default(),
                    declarator: Declarator {
                        name: None,
                        derivations: vec![Derivation::Function {
                            params: vec![ParamDecl {
                                specifiers: DeclSpecifiers::default(),
                                declarator: Declarator::default(),
                            }],
                            variadic: false,
                            has_prototype: true,
                        }],
                    },
                    body: compound,
                },
                span,
            )
            .unwrap();
        let non_compound_fn = ast
            .alloc(
                CNode::FunctionDef {
                    specifiers: DeclSpecifiers::default(),
                    declarator: Declarator::default(),
                    body: empty_stmt,
                },
                span,
            )
            .unwrap();
        let nameless_decl = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers::default(),
                    declarators: vec![InitDeclarator {
                        declarator: Declarator::default(),
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        let root = ast
            .alloc(
                CNode::TranslationUnit(vec![nameless_fn_compound, non_compound_fn, nameless_decl]),
                span,
            )
            .unwrap();
        ast.set_root(root);

        let result = super::analyze(&ast);
        assert!(!result.has_errors());
        assert!(ast.node_count() > 0);
    }

    #[test]
    fn enum_enumerator_at_i64_max_wraps_without_overflow_panic() {
        use crate::symbol::SymbolKind;
        use stratum_c_ast::{CNode, DeclSpecifiers, Enumerator, TypeSpecifier};
        use stratum_diagnostics::Span;

        let mut ast = CAst::new();
        let span = Span::point(FileId::from_raw(0), 0);
        let max_sym = ast.intern("9223372036854775807").unwrap();
        let max_lit = ast.alloc(CNode::IntLiteral(max_sym), span).unwrap();
        let a_sym = ast.intern("A").unwrap();
        let b_sym = ast.intern("B").unwrap();
        let decl = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        type_specifiers: vec![TypeSpecifier::Enum {
                            tag: None,
                            enumerators: Some(vec![
                                Enumerator {
                                    name: a_sym,
                                    value: Some(max_lit),
                                },
                                Enumerator {
                                    name: b_sym,
                                    value: None,
                                },
                            ]),
                        }],
                        ..DeclSpecifiers::default()
                    },
                    declarators: Vec::new(),
                },
                span,
            )
            .unwrap();
        let root = ast.alloc(CNode::TranslationUnit(vec![decl]), span).unwrap();
        ast.set_root(root);

        let result = super::analyze(&ast);
        assert!(!result.has_errors());
        assert_eq!(
            result.symbols.lookup(a_sym).map(|s| s.kind),
            Some(SymbolKind::EnumConstant(i64::MAX))
        );
        assert_eq!(
            result.symbols.lookup(b_sym).map(|s| s.kind),
            Some(SymbolKind::EnumConstant(i64::MIN))
        );
    }

    #[test]
    fn function_returning_fn_ptr_does_not_leak_return_prototype_param_into_sema() {
        // R-11: `int (*f(void))(int x) { typedef int x; return 0; }` must not treat `x` from the
        // return type's prototype as a parameter of `f`.
        use stratum_c_ast::{
            CNode, DeclSpecifiers, Declarator, Derivation, InitDeclarator, ParamDecl, StorageClass,
            TypeSpecifier,
        };
        use stratum_diagnostics::Span;

        let mut ast = CAst::new();
        let span = Span::point(FileId::from_raw(0), 0);
        let f_sym = ast.intern("f").unwrap();
        let x_sym = ast.intern("x").unwrap();
        let int_specs = DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Int],
            ..DeclSpecifiers::default()
        };
        let td_decl = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: vec![StorageClass::Typedef],
                        type_specifiers: vec![TypeSpecifier::Int],
                        ..DeclSpecifiers::default()
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(x_sym),
                            derivations: Vec::new(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        let body = ast.alloc(CNode::Compound(vec![td_decl]), span).unwrap();
        let fn_def = ast
            .alloc(
                CNode::FunctionDef {
                    specifiers: int_specs.clone(),
                    declarator: Declarator {
                        name: Some(f_sym),
                        derivations: vec![
                            Derivation::Function {
                                params: Vec::new(),
                                variadic: false,
                                has_prototype: true,
                            },
                            Derivation::Pointer {
                                qualifiers: Vec::new(),
                            },
                            Derivation::Function {
                                params: vec![ParamDecl {
                                    specifiers: int_specs,
                                    declarator: Declarator {
                                        name: Some(x_sym),
                                        derivations: Vec::new(),
                                    },
                                }],
                                variadic: false,
                                has_prototype: true,
                            },
                        ],
                    },
                    body,
                },
                span,
            )
            .unwrap();
        let root = ast
            .alloc(CNode::TranslationUnit(vec![fn_def]), span)
            .unwrap();
        ast.set_root(root);

        let result = super::analyze(&ast);
        assert!(
            !result.has_errors(),
            "unexpected sema errors: {:?}",
            result.diagnostics
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs synthetic AST covering direct/chained function typedefs, pointer typedefs, and inner-scope shadowing"
    )]
    fn typedef_function_declarations_and_shadowing() {
        use crate::symbol::SymbolKind;
        use stratum_arena::Interner;
        use stratum_c_ast::{
            CNode, DeclSpecifiers, Declarator, Derivation, InitDeclarator, StorageClass,
            TypeSpecifier,
        };
        use stratum_diagnostics::Span;

        let span = Span::point(FileId::from_raw(0), 0);
        let mut ast = CAst::with_interner(Interner::new());
        let fn_td = ast.intern("F").unwrap();
        let chain_td = ast.intern("G").unwrap();
        let ptr_td = ast.intern("FP").unwrap();
        let foo_sym = ast.intern("foo").unwrap();
        let p_sym = ast.intern("p").unwrap();
        let x_sym = ast.intern("x").unwrap();

        let int_specs = DeclSpecifiers {
            storage: Vec::new(),
            qualifiers: Vec::new(),
            type_specifiers: vec![TypeSpecifier::Int],
            inline: false,
            noreturn: false,
            alignments: Vec::new(),
        };
        // typedef int F(int);
        let mut td_f_specs = int_specs.clone();
        td_f_specs.storage.push(StorageClass::Typedef);
        let td_f = ast
            .alloc(
                CNode::Declaration {
                    specifiers: td_f_specs,
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(fn_td),
                            derivations: vec![Derivation::Function {
                                params: Vec::new(),
                                variadic: false,
                                has_prototype: true,
                            }],
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        // typedef F G;
        let td_g = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: vec![StorageClass::Typedef],
                        qualifiers: Vec::new(),
                        type_specifiers: vec![TypeSpecifier::TypedefName(fn_td)],
                        inline: false,
                        noreturn: false,
                        alignments: Vec::new(),
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(chain_td),
                            derivations: Vec::new(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        // typedef F *FP;
        let td_fp = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: vec![StorageClass::Typedef],
                        qualifiers: Vec::new(),
                        type_specifiers: vec![TypeSpecifier::TypedefName(fn_td)],
                        inline: false,
                        noreturn: false,
                        alignments: Vec::new(),
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(ptr_td),
                            derivations: vec![Derivation::Pointer {
                                qualifiers: Vec::new(),
                            }],
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        // G foo;
        let decl_foo = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: Vec::new(),
                        qualifiers: Vec::new(),
                        type_specifiers: vec![TypeSpecifier::TypedefName(chain_td)],
                        inline: false,
                        noreturn: false,
                        alignments: Vec::new(),
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(foo_sym),
                            derivations: Vec::new(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        // FP p;
        let decl_p = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: Vec::new(),
                        qualifiers: Vec::new(),
                        type_specifiers: vec![TypeSpecifier::TypedefName(ptr_td)],
                        inline: false,
                        noreturn: false,
                        alignments: Vec::new(),
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(p_sym),
                            derivations: Vec::new(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        // int foo(void) { typedef int F; F x; }
        let inner_td_f = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: vec![StorageClass::Typedef],
                        qualifiers: Vec::new(),
                        type_specifiers: vec![TypeSpecifier::Int],
                        inline: false,
                        noreturn: false,
                        alignments: Vec::new(),
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(fn_td),
                            derivations: Vec::new(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        let inner_x = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: Vec::new(),
                        qualifiers: Vec::new(),
                        type_specifiers: vec![TypeSpecifier::TypedefName(fn_td)],
                        inline: false,
                        noreturn: false,
                        alignments: Vec::new(),
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(x_sym),
                            derivations: Vec::new(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        let body = ast
            .alloc(CNode::Compound(vec![inner_td_f, inner_x]), span)
            .unwrap();
        let def_foo = ast
            .alloc(
                CNode::FunctionDef {
                    specifiers: int_specs,
                    declarator: Declarator {
                        name: Some(foo_sym),
                        derivations: vec![Derivation::Function {
                            params: Vec::new(),
                            variadic: false,
                            has_prototype: true,
                        }],
                    },
                    body,
                },
                span,
            )
            .unwrap();
        let root = ast
            .alloc(
                CNode::TranslationUnit(vec![td_f, td_g, td_fp, decl_foo, decl_p, def_foo]),
                span,
            )
            .unwrap();
        ast.set_root(root);

        let result = super::analyze(&ast);
        assert!(
            !result.has_errors(),
            "R-5 typedef function declarations must not error: {:?}",
            result.diagnostics
        );
        assert_eq!(
            result.symbols.lookup(foo_sym).map(|s| s.kind),
            Some(SymbolKind::Function)
        );
        assert_eq!(
            result.symbols.lookup(p_sym).map(|s| s.kind),
            Some(SymbolKind::Variable)
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs synthetic AST testing C23 labeled declarations inside all selection/iteration substatements"
    )]
    fn selection_and_iteration_substatements_have_block_scopes() {
        use stratum_arena::Interner;
        use stratum_c_ast::{
            CNode, DeclSpecifiers, Declarator, Derivation, InitDeclarator, StorageClass,
            TypeSpecifier,
        };
        use stratum_diagnostics::Span;

        let mut ast = CAst::with_interner(Interner::new());
        let span = Span::new(FileId::from_raw(0), 0, 1);
        let main_sym = ast.intern("main").unwrap();
        let x_sym = ast.intern("x").unwrap();
        let l1 = ast.intern("L1").unwrap();
        let l2 = ast.intern("L2").unwrap();
        let l3 = ast.intern("L3").unwrap();
        let l4 = ast.intern("L4").unwrap();
        let l5 = ast.intern("L5").unwrap();
        let l6 = ast.intern("L6").unwrap();

        let int_specs = DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Int],
            ..DeclSpecifiers::default()
        };
        let typedef_int_specs = DeclSpecifiers {
            storage: vec![StorageClass::Typedef],
            type_specifiers: vec![TypeSpecifier::Int],
            ..DeclSpecifiers::default()
        };
        let mk_labeled_typedef = |ast: &mut CAst, lbl| {
            let td = ast
                .alloc(
                    CNode::Declaration {
                        specifiers: typedef_int_specs.clone(),
                        declarators: vec![InitDeclarator {
                            declarator: Declarator {
                                name: Some(x_sym),
                                derivations: Vec::new(),
                            },
                            init: None,
                        }],
                    },
                    span,
                )
                .unwrap();
            ast.alloc(
                CNode::Label {
                    name: lbl,
                    body: td,
                },
                span,
            )
            .unwrap()
        };

        let zero_sym = ast.intern("0").unwrap();
        let zero = ast.alloc(CNode::IntLiteral(zero_sym), span).unwrap();

        let if_then = mk_labeled_typedef(&mut ast, l1);
        let if_else = mk_labeled_typedef(&mut ast, l2);
        let if_stmt = ast
            .alloc(
                CNode::If {
                    cond: zero,
                    then_branch: if_then,
                    else_branch: Some(if_else),
                },
                span,
            )
            .unwrap();
        let while_body = mk_labeled_typedef(&mut ast, l3);
        let while_stmt = ast
            .alloc(
                CNode::While {
                    cond: zero,
                    body: while_body,
                },
                span,
            )
            .unwrap();
        let do_body = mk_labeled_typedef(&mut ast, l4);
        let do_stmt = ast
            .alloc(
                CNode::DoWhile {
                    body: do_body,
                    cond: zero,
                },
                span,
            )
            .unwrap();
        let sw_body = mk_labeled_typedef(&mut ast, l5);
        let sw_stmt = ast
            .alloc(
                CNode::Switch {
                    cond: zero,
                    body: sw_body,
                },
                span,
            )
            .unwrap();
        let for_init = ast
            .alloc(
                CNode::Declaration {
                    specifiers: int_specs.clone(),
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(x_sym),
                            derivations: Vec::new(),
                        },
                        init: Some(zero),
                    }],
                },
                span,
            )
            .unwrap();
        let for_body = mk_labeled_typedef(&mut ast, l6);
        let for_stmt = ast
            .alloc(
                CNode::For {
                    init: Some(for_init),
                    cond: None,
                    step: None,
                    body: for_body,
                },
                span,
            )
            .unwrap();
        let outer_x = ast
            .alloc(
                CNode::Declaration {
                    specifiers: int_specs.clone(),
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(x_sym),
                            derivations: Vec::new(),
                        },
                        init: Some(zero),
                    }],
                },
                span,
            )
            .unwrap();
        let body = ast
            .alloc(
                CNode::Compound(vec![
                    if_stmt, while_stmt, do_stmt, sw_stmt, for_stmt, outer_x,
                ]),
                span,
            )
            .unwrap();
        let def_main = ast
            .alloc(
                CNode::FunctionDef {
                    specifiers: int_specs,
                    declarator: Declarator {
                        name: Some(main_sym),
                        derivations: vec![Derivation::Function {
                            params: Vec::new(),
                            variadic: false,
                            has_prototype: true,
                        }],
                    },
                    body,
                },
                span,
            )
            .unwrap();
        let root = ast
            .alloc(CNode::TranslationUnit(vec![def_main]), span)
            .unwrap();
        ast.set_root(root);

        let result = super::analyze(&ast);
        assert!(
            !result.has_errors(),
            "R-5 C23 labeled declarations inside selection/iteration substatements must not error: {:?}",
            result.diagnostics
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs synthetic AST testing comma-separated declarators sharing a function typedef after shadowing"
    )]
    fn comma_declarators_preserve_specifier_func_typedef_after_shadowing() {
        use stratum_c_ast::{
            CAst, CNode, DeclSpecifiers, Declarator, Derivation, InitDeclarator, StorageClass,
            TypeSpecifier,
        };
        use stratum_diagnostics::{FileId, Span};

        let mut ast = CAst::new();
        let span = Span::point(FileId::from_raw(0), 0);
        let f_sym = ast.intern("F").unwrap();
        let g_sym = ast.intern("G").unwrap();
        let h_sym = ast.intern("h").unwrap();
        let fn1_sym = ast.intern("g1").unwrap();
        let fn2_sym = ast.intern("g2").unwrap();

        let int_specs = DeclSpecifiers {
            type_specifiers: vec![TypeSpecifier::Int],
            ..DeclSpecifiers::default()
        };
        let fn_deriv = vec![Derivation::Function {
            params: vec![stratum_c_ast::ParamDecl {
                specifiers: int_specs.clone(),
                declarator: Declarator::default(),
            }],
            variadic: false,
            has_prototype: true,
        }];
        let typedef_f = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: vec![StorageClass::Typedef],
                        type_specifiers: vec![TypeSpecifier::Int],
                        ..DeclSpecifiers::default()
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(f_sym),
                            derivations: fn_deriv.clone(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();

        // Case 1: `void g1(void) { F F, h; int h(int); }`
        let decl_fn_shadow = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        type_specifiers: vec![TypeSpecifier::TypedefName(f_sym)],
                        ..DeclSpecifiers::default()
                    },
                    declarators: vec![
                        InitDeclarator {
                            declarator: Declarator {
                                name: Some(f_sym),
                                derivations: Vec::new(),
                            },
                            init: None,
                        },
                        InitDeclarator {
                            declarator: Declarator {
                                name: Some(h_sym),
                                derivations: Vec::new(),
                            },
                            init: None,
                        },
                    ],
                },
                span,
            )
            .unwrap();
        let redecl_h_1 = ast
            .alloc(
                CNode::Declaration {
                    specifiers: int_specs.clone(),
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(h_sym),
                            derivations: fn_deriv.clone(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        let body1 = ast
            .alloc(CNode::Compound(vec![decl_fn_shadow, redecl_h_1]), span)
            .unwrap();
        let def_g1 = ast
            .alloc(
                CNode::FunctionDef {
                    specifiers: DeclSpecifiers {
                        type_specifiers: vec![TypeSpecifier::Void],
                        ..DeclSpecifiers::default()
                    },
                    declarator: Declarator {
                        name: Some(fn1_sym),
                        derivations: vec![Derivation::Function {
                            params: Vec::new(),
                            variadic: false,
                            has_prototype: true,
                        }],
                    },
                    body: body1,
                },
                span,
            )
            .unwrap();

        // Case 2: `void g2(void) { typedef F *F, G; G h; int h(int); }`
        let typedef_shadow = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        storage: vec![StorageClass::Typedef],
                        type_specifiers: vec![TypeSpecifier::TypedefName(f_sym)],
                        ..DeclSpecifiers::default()
                    },
                    declarators: vec![
                        InitDeclarator {
                            declarator: Declarator {
                                name: Some(f_sym),
                                derivations: vec![Derivation::Pointer {
                                    qualifiers: Vec::new(),
                                }],
                            },
                            init: None,
                        },
                        InitDeclarator {
                            declarator: Declarator {
                                name: Some(g_sym),
                                derivations: Vec::new(),
                            },
                            init: None,
                        },
                    ],
                },
                span,
            )
            .unwrap();
        let decl_alias_h = ast
            .alloc(
                CNode::Declaration {
                    specifiers: DeclSpecifiers {
                        type_specifiers: vec![TypeSpecifier::TypedefName(g_sym)],
                        ..DeclSpecifiers::default()
                    },
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(h_sym),
                            derivations: Vec::new(),
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        let redecl_h_2 = ast
            .alloc(
                CNode::Declaration {
                    specifiers: int_specs,
                    declarators: vec![InitDeclarator {
                        declarator: Declarator {
                            name: Some(h_sym),
                            derivations: fn_deriv,
                        },
                        init: None,
                    }],
                },
                span,
            )
            .unwrap();
        let body2 = ast
            .alloc(
                CNode::Compound(vec![typedef_shadow, decl_alias_h, redecl_h_2]),
                span,
            )
            .unwrap();
        let def_g2 = ast
            .alloc(
                CNode::FunctionDef {
                    specifiers: DeclSpecifiers {
                        type_specifiers: vec![TypeSpecifier::Void],
                        ..DeclSpecifiers::default()
                    },
                    declarator: Declarator {
                        name: Some(fn2_sym),
                        derivations: vec![Derivation::Function {
                            params: Vec::new(),
                            variadic: false,
                            has_prototype: true,
                        }],
                    },
                    body: body2,
                },
                span,
            )
            .unwrap();

        let root = ast
            .alloc(
                CNode::TranslationUnit(vec![typedef_f, def_g1, def_g2]),
                span,
            )
            .unwrap();
        ast.set_root(root);

        let result = super::analyze(&ast);
        assert!(
            !result.has_errors(),
            "comma-separated declarators sharing a function typedef must not misclassify later declarators: {:?}",
            result.diagnostics
        );
    }

    #[test]
    fn scope_guards_handle_global_and_empty_func_typedef_stacks() {
        let mut ast = CAst::new();
        let sym = ast.intern("F").unwrap();
        let mut analyzer = Analyzer {
            ast: &ast,
            symbols: SymbolTable::new(),
            func_typedefs: vec![Vec::new()],
            diagnostics: Vec::new(),
        };
        // Exiting at global scope keeps the single global frame intact.
        analyzer.exit_scope();
        assert_eq!(analyzer.func_typedefs.len(), 1);

        // Recording into an empty stack is a safe no-op.
        analyzer.func_typedefs.clear();
        analyzer.record_func_typedef(sym, true);
        assert!(!analyzer.is_func_typedef(sym));
    }
}

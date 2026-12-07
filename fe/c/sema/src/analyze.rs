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
    diagnostics: Vec<Diagnostic>,
}

impl Analyzer<'_> {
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
                self.symbols.enter_scope();
                self.walk_all(items);
                self.symbols.exit_scope();
            }
            CNode::If {
                then_branch,
                else_branch,
                ..
            } => {
                self.walk(*then_branch);
                if let Some(branch) = else_branch {
                    self.walk(*branch);
                }
            }
            CNode::While { body, .. }
            | CNode::DoWhile { body, .. }
            | CNode::Switch { body, .. }
            | CNode::Label { body, .. }
            | CNode::Case { body, .. }
            | CNode::Default { body } => self.walk(*body),
            CNode::For { init, body, .. } => {
                self.symbols.enter_scope();
                if let Some(init) = init {
                    self.walk(*init);
                }
                self.walk(*body);
                self.symbols.exit_scope();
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
            self.declare(name, SymbolKind::Function, declarator);
        }
        self.symbols.enter_scope();
        self.declare_parameters(declarator);
        // Walk the body's items directly so parameters share the body's scope.
        if let CNode::Compound(items) = self.ast.node(body) {
            let items = items.clone();
            self.walk_all(&items);
        }
        self.symbols.exit_scope();
    }

    fn declare_parameters(&mut self, declarator: &Declarator) {
        for derivation in &declarator.derivations {
            let Derivation::Function { params, .. } = derivation else {
                continue;
            };

            for param in params {
                if let Some(name) = param.declarator.name {
                    self.symbols.define(
                        name,
                        SymbolInfo {
                            kind: SymbolKind::Parameter,
                        },
                    );
                }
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
        for init in declarators {
            if let Some(name) = init.declarator.name {
                self.declare(name, kind, &init.declarator);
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
                next = value + 1;
            }
        }
    }

    /// Best-effort evaluation of a constant integer expression (literals only, for now).
    fn const_int(&self, id: CNodeId) -> Option<i64> {
        match self.ast.node(id) {
            CNode::IntLiteral(sym) | CNode::CharLiteral(sym) => {
                self.ast.resolve(*sym).unwrap_or("0").parse::<i64>().ok()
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

    fn declare(&mut self, name: Symbol, mut kind: SymbolKind, declarator: &Declarator) {
        if kind == SymbolKind::Variable && Self::is_function_declarator(declarator) {
            kind = SymbolKind::Function;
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
}

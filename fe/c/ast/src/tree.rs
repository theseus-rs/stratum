//! The C AST container: a node arena with parallel spans and an interner.

use crate::alloc_prelude::*;
use crate::literal::StringEncoding;
use crate::node::CNode;
use alloc::collections::BTreeMap;
use core::ops::Index;
use stratum_arena::{Arena, Id, Interner, Symbol};
use stratum_diagnostics::Span;

/// Identifies a [`CNode`] within a [`CAst`].
pub type CNodeId = Id<CNode>;

/// Owns every node, span, and interned string for one parsed translation unit.
///
/// Mirrors the data-oriented design of the HIR: nodes live in a flat arena and refer to
/// each other by [`CNodeId`], with source spans kept in a parallel vector.
///
/// # Examples
///
/// ```
/// use stratum_c_ast::{CAst, CNode};
/// use stratum_diagnostics::{SourceMap, Span};
///
/// let mut map = SourceMap::new();
/// let file = map.add_root("t.c", "42").unwrap();
/// let mut ast = CAst::new();
/// let sym = ast.intern("42").unwrap();
/// let lit = ast.alloc(CNode::IntLiteral(sym), Span::new(file, 0, 2)).unwrap();
/// assert_eq!(ast.node(lit), &CNode::IntLiteral(sym));
/// ```
#[derive(Debug)]
pub struct CAst {
    interner: Interner,
    nodes: Arena<CNode>,
    spans: Vec<Span>,
    root: Option<CNodeId>,
    string_literal_bytes: BTreeMap<u32, Vec<u8>>,
    string_literal_encodings: BTreeMap<u32, StringEncoding>,
    string_literal_units: BTreeMap<u32, Vec<u32>>,
    string_literal_unit_escapes: BTreeMap<u32, Vec<bool>>,
}

impl CAst {
    /// Creates an empty AST.
    #[must_use]
    pub fn new() -> Self {
        Self {
            interner: Interner::new(),
            nodes: Arena::new(),
            spans: Vec::new(),
            root: None,
            string_literal_bytes: BTreeMap::new(),
            string_literal_encodings: BTreeMap::new(),
            string_literal_units: BTreeMap::new(),
            string_literal_unit_escapes: BTreeMap::new(),
        }
    }

    /// Creates an empty AST that reuses an existing interner.
    ///
    /// This is used by the parser so that [`Symbol`]s carried by the token stream (which were
    /// interned earlier in the pipeline) resolve correctly against the AST's interner.
    #[must_use]
    pub fn with_interner(interner: Interner) -> Self {
        Self {
            interner,
            nodes: Arena::new(),
            spans: Vec::new(),
            root: None,
            string_literal_bytes: BTreeMap::new(),
            string_literal_encodings: BTreeMap::new(),
            string_literal_units: BTreeMap::new(),
            string_literal_unit_escapes: BTreeMap::new(),
        }
    }

    /// Interns `text` into this AST's [`Interner`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the interner reaches capacity.
    pub fn intern(&mut self, text: &str) -> crate::Result<Symbol> {
        Ok(self.interner.intern(text)?)
    }

    /// Resolves a [`Symbol`] to its string slice.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if `symbol` was not produced by this AST.
    pub fn resolve(&self, symbol: Symbol) -> crate::Result<&str> {
        Ok(self.interner.resolve(symbol)?)
    }

    /// Returns the interner backing this AST.
    #[must_use]
    pub fn interner(&self) -> &Interner {
        &self.interner
    }

    /// Allocates a [`CNode`] with its [`Span`] and returns its [`CNodeId`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the node arena reaches capacity.
    pub fn alloc(&mut self, node: CNode, span: Span) -> crate::Result<CNodeId> {
        let id = self.nodes.alloc(node)?;
        self.spans.push(span);
        Ok(id)
    }

    /// Returns the node for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this AST.
    #[must_use]
    pub fn node(&self, id: CNodeId) -> &CNode {
        self.nodes.index(id)
    }

    /// Returns the span for `id`.
    ///
    /// # Panics
    ///
    /// Panics if `id` does not belong to this AST.
    #[must_use]
    pub fn span(&self, id: CNodeId) -> Span {
        *self.spans.index(id.index())
    }

    /// Returns the number of nodes allocated.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Sets the root node (typically a [`CNode::TranslationUnit`]).
    pub fn set_root(&mut self, root: CNodeId) {
        self.root = Some(root);
    }

    /// Returns the root node id, if set.
    #[must_use]
    pub fn root(&self) -> Option<CNodeId> {
        self.root
    }

    /// Records the exact narrow-string byte sequence for a [`CNode::StringLiteral`] node when it
    /// differs from the UTF-8 encoding of its interned text (e.g. numeric escapes like `"\xff"`).
    pub fn set_string_literal_bytes(&mut self, id: CNodeId, bytes: Vec<u8>) {
        self.string_literal_bytes.insert(id.raw(), bytes);
    }

    /// Returns the exact narrow-string byte sequence recorded for `id`, if any.
    #[must_use]
    pub fn string_literal_bytes(&self, id: CNodeId) -> Option<&[u8]> {
        self.string_literal_bytes.get(&id.raw()).map(Vec::as_slice)
    }

    /// Records the encoding prefix for a [`CNode::StringLiteral`] node.
    pub fn set_string_literal_encoding(&mut self, id: CNodeId, encoding: StringEncoding) {
        if encoding == StringEncoding::Narrow {
            let _ = self.string_literal_encodings.remove(&id.raw());
        } else {
            self.string_literal_encodings.insert(id.raw(), encoding);
        }
    }

    /// Returns the encoding prefix recorded for `id` (defaulting to [`StringEncoding::Narrow`]).
    #[must_use]
    pub fn string_literal_encoding(&self, id: CNodeId) -> StringEncoding {
        self.string_literal_encodings
            .get(&id.raw())
            .copied()
            .unwrap_or(StringEncoding::Narrow)
    }

    /// Records the decoded code-unit sequence for a wide/UTF-16/UTF-32 [`CNode::StringLiteral`].
    pub fn set_string_literal_units(&mut self, id: CNodeId, units: Vec<u32>) {
        self.string_literal_units.insert(id.raw(), units);
    }

    /// Returns the decoded code-unit sequence recorded for `id`, if any.
    #[must_use]
    pub fn string_literal_units(&self, id: CNodeId) -> Option<&[u32]> {
        self.string_literal_units.get(&id.raw()).map(Vec::as_slice)
    }

    /// Records per-unit escape provenance (`true` for escape sequences, `false` for unescaped
    /// source characters) parallel to [`Self::string_literal_units`].
    pub fn set_string_literal_unit_escapes(&mut self, id: CNodeId, escapes: Vec<bool>) {
        self.string_literal_unit_escapes.insert(id.raw(), escapes);
    }

    /// Returns the per-unit escape provenance flags recorded for `id`, if any.
    #[must_use]
    pub fn string_literal_unit_escapes(&self, id: CNodeId) -> Option<&[bool]> {
        self.string_literal_unit_escapes
            .get(&id.raw())
            .map(Vec::as_slice)
    }
}

impl Default for CAst {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use crate::alloc_prelude::*;
    use crate::node::CNode;
    use crate::tree::CAst;
    use stratum_arena::Interner;
    use stratum_diagnostics::{SourceMap, Span};

    #[test]
    fn alloc_and_lookup() {
        let mut map = SourceMap::new();
        let file = map.add_root("t.c", "ab").unwrap();
        let s = Span::new(file, 0, 2);
        let mut ast = CAst::new();
        let sym = ast.intern("ab").unwrap();
        let id = ast.alloc(CNode::Ident(sym), s).unwrap();
        assert_eq!(ast.node(id), &CNode::Ident(sym));
        assert_eq!(ast.span(id), s);
        assert_eq!(ast.node_count(), 1);
    }

    #[test]
    fn root_round_trips() {
        let mut map = SourceMap::new();
        let file = map.add_root("t.c", "").unwrap();
        let mut ast = CAst::new();
        assert_eq!(ast.root(), None);
        let tu = ast
            .alloc(CNode::TranslationUnit(Vec::new()), Span::point(file, 0))
            .unwrap();
        ast.set_root(tu);
        assert_eq!(ast.root(), Some(tu));
    }

    #[test]
    fn interner_and_default_are_accessible() {
        let mut ast = CAst::default();
        let sym = ast.intern("name").unwrap();
        assert_eq!(ast.resolve(sym).unwrap(), "name");
        assert_eq!(ast.interner().resolve(sym).unwrap(), "name");
    }

    #[test]
    fn with_interner_reuses_existing_symbols() {
        let mut interner = Interner::new();
        let sym = interner.intern("existing").unwrap();
        let ast = CAst::with_interner(interner);
        assert_eq!(ast.resolve(sym).unwrap(), "existing");
        assert_eq!(ast.node_count(), 0);
        assert_eq!(ast.root(), None);
    }

    #[test]
    fn string_literal_metadata_round_trips() {
        use crate::literal::StringEncoding;

        let mut map = SourceMap::new();
        let file = map.add_root("t.c", "\"hi\"").unwrap();
        let span = Span::new(file, 0, 4);
        let mut ast = CAst::new();
        let sym = ast.intern("hi").unwrap();
        let id = ast.alloc(CNode::StringLiteral(sym), span).unwrap();

        assert_eq!(ast.string_literal_bytes(id), None);
        assert_eq!(ast.string_literal_encoding(id), StringEncoding::Narrow);
        assert_eq!(ast.string_literal_units(id), None);
        assert_eq!(ast.string_literal_unit_escapes(id), None);

        ast.set_string_literal_bytes(id, vec![b'h', 0xff]);
        assert_eq!(ast.string_literal_bytes(id), Some(&[b'h', 0xff][..]));

        ast.set_string_literal_encoding(id, StringEncoding::Wide);
        assert_eq!(ast.string_literal_encoding(id), StringEncoding::Wide);
        ast.set_string_literal_encoding(id, StringEncoding::Narrow);
        assert_eq!(ast.string_literal_encoding(id), StringEncoding::Narrow);

        ast.set_string_literal_units(id, vec![0x68, 0x69]);
        assert_eq!(ast.string_literal_units(id), Some(&[0x68, 0x69][..]));

        ast.set_string_literal_unit_escapes(id, vec![false, true]);
        assert_eq!(
            ast.string_literal_unit_escapes(id),
            Some(&[false, true][..])
        );
    }
}

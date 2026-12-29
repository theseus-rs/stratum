//! Raising of the shared HIR back into C source text.
//!
//! This is the reverse of [`lower`](crate::lower::lower): it walks a
//! [`HirContext`] and renders equivalent C source. Two design choices keep it correct
//! without a full pretty-printer:
//!
//! - **Full parenthesization.** Every compound expression is wrapped in parentheses.
//!   Parentheses carry no HIR identity, so re-parsing the emitted text yields the same tree.
//! - **Item-by-item emission.** Each HIR item is rendered independently, mirroring how
//!   lowering produced them (aggregate definitions are their own items, uses reference tags).
//!
//! The declarator algorithm in `Raiser::declare_inner` handles C's inside-out type syntax,
//! including pointer/array/function precedence and `const`/`volatile`/`restrict` placement.
//!
//! Unlike a best-effort pretty-printer, raising is **fallible**: an unresolved symbol or an
//! HIR node appearing in a position it cannot occupy yields an [`Error`]
//! rather than silently emitting invalid C.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use alloc::collections::{BTreeMap, BTreeSet};
use core::cell::RefCell;
use stratum_hir::{
    DeclFlags, Designator, Field, FloatRank, HirContext, HirInit, HirNode, HirNodeId, HirType,
    HirTypeId, IntRank, IntWidth, Qualifiers, RecordKind, StorageClass, TagKind,
};

/// Raises the whole [`HirNode::Module`] held in `hir` ([`HirContext`]) into a string of
/// equivalent C source text.
///
/// # Errors
///
/// Returns an [`Error`] if `hir` has no module root, if a symbol cannot be resolved, or if an
/// HIR node is encountered in a position it cannot legally occupy.
pub fn raise(hir: &HirContext) -> Result<String> {
    let Some(root) = hir.root() else {
        return Err(Error::UnexpectedHirNode("missing module root"));
    };
    let HirNode::Module(items) = hir.node(root) else {
        return Err(Error::UnexpectedHirNode("module root"));
    };
    let raiser = Raiser::new(hir, root);
    let rendered = raiser.render_items(items, true)?;
    Ok(rendered.join("\n"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ValueDeclSpec {
    Type(HirTypeId),
    FuncAlias {
        alias_node: HirNodeId,
        alias_name: stratum_arena::Symbol,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeclGroupKey {
    Typedef(HirTypeId),
    Value {
        flags: DeclFlags,
        spec: ValueDeclSpec,
    },
}

struct NonEmptyStack<T> {
    root: T,
    nested: Vec<T>,
}

impl<T> NonEmptyStack<T> {
    const fn new(root: T) -> Self {
        Self {
            root,
            nested: Vec::new(),
        }
    }

    fn push(&mut self, value: T) {
        self.nested.push(value);
    }

    fn pop(&mut self) {
        let _ = self.nested.pop();
    }

    fn current_mut(&mut self) -> &mut T {
        self.nested.last_mut().unwrap_or(&mut self.root)
    }

    fn iter_rev(&self) -> impl Iterator<Item = &T> {
        self.nested.iter().rev().chain(core::iter::once(&self.root))
    }
}

type AnonFieldTarget<'a> = (HirNodeId, RecordKind, &'a [Field]);

struct InlineDefFrame {
    by_tag: BTreeMap<(u8, u32), HirNodeId>,
    by_node: BTreeSet<u32>,
}

struct Raiser<'a> {
    hir: &'a HirContext,
    anon_fields: BTreeMap<(u32, usize), AnonFieldTarget<'a>>,
    omitted_records: BTreeSet<u32>,
    inline_anon_defs: BTreeSet<u32>,
    synth_anon_tags: BTreeMap<u32, String>,
    active_anon_defs: RefCell<NonEmptyStack<BTreeMap<u8, HirNodeId>>>,
    inline_defs: RefCell<Vec<InlineDefFrame>>,
}

const fn tag_kind_key(kind: TagKind) -> u8 {
    match kind {
        TagKind::Struct => 0,
        TagKind::Union => 1,
        TagKind::Enum => 2,
    }
}

const fn record_tag_kind_key(kind: RecordKind) -> u8 {
    match kind {
        RecordKind::Struct => tag_kind_key(TagKind::Struct),
        RecordKind::Union => tag_kind_key(TagKind::Union),
    }
}

impl<'a> Raiser<'a> {
    fn new(hir: &'a HirContext, root: HirNodeId) -> Self {
        let mut collector = AnonRecordCollector {
            hir,
            scopes: NonEmptyStack::new(BTreeMap::new()),
            anon_def_scopes: NonEmptyStack::new(BTreeMap::new()),
            total_uses: BTreeMap::new(),
            anon_uses: BTreeMap::new(),
            anon_fields: BTreeMap::new(),
            anon_def_uses: BTreeMap::new(),
            anon_def_order: Vec::new(),
        };
        collector.visit_node(root);
        let mut omitted_records: BTreeSet<u32> = collector
            .anon_uses
            .iter()
            .filter_map(|(&rec_raw, &anon_cnt)| {
                let total_cnt = collector.total_uses.get(&rec_raw).copied().unwrap_or(0);
                (anon_cnt == total_cnt).then_some(rec_raw)
            })
            .collect();
        let mut inline_anon_defs = BTreeSet::new();
        let mut synth_anon_tags = BTreeMap::new();
        let mut synth_counter: u32 = 0;
        for def_id in collector.anon_def_order {
            let def_raw = def_id.raw();
            let count = collector.anon_def_uses.get(&def_raw).copied().unwrap_or(0);
            let needs_unused_record_tag = count == 0
                && matches!(
                    hir.node(def_id),
                    HirNode::Record {
                        tag: None,
                        fields,
                        ..
                    } if !fields.is_empty() || !hir.record_non_member_decls(def_id).is_empty()
                );
            if count == 1 {
                omitted_records.insert(def_raw);
                inline_anon_defs.insert(def_raw);
            } else if count >= 2 || needs_unused_record_tag {
                let tag = loop {
                    let cand = format!("__stratum_anon_{synth_counter}");
                    synth_counter = synth_counter.wrapping_add(1);
                    if hir.interner().get(&cand).is_none() {
                        break cand;
                    }
                };
                synth_anon_tags.insert(def_raw, tag);
            }
        }
        Self {
            hir,
            anon_fields: collector.anon_fields,
            omitted_records,
            inline_anon_defs,
            synth_anon_tags,
            active_anon_defs: RefCell::new(NonEmptyStack::new(BTreeMap::new())),
            inline_defs: RefCell::new(Vec::new()),
        }
    }

    #[cfg(test)]
    fn bare(hir: &'a HirContext) -> Self {
        Self {
            hir,
            anon_fields: BTreeMap::new(),
            omitted_records: BTreeSet::new(),
            inline_anon_defs: BTreeSet::new(),
            synth_anon_tags: BTreeMap::new(),
            active_anon_defs: RefCell::new(NonEmptyStack::new(BTreeMap::new())),
            inline_defs: RefCell::new(Vec::new()),
        }
    }

    fn record_active_anon_def(&self, id: HirNodeId) {
        let key = match self.hir.node(id) {
            HirNode::Record {
                kind, tag: None, ..
            } => Some(record_tag_kind_key(*kind)),
            HirNode::Enumeration { tag: None, .. } => Some(tag_kind_key(TagKind::Enum)),
            _ => None,
        };
        if let Some(k) = key {
            self.active_anon_defs
                .borrow_mut()
                .current_mut()
                .insert(k, id);
        }
    }

    fn lookup_active_anon_def(&self, kind: TagKind) -> Option<HirNodeId> {
        let key = tag_kind_key(kind);
        self.active_anon_defs
            .borrow()
            .iter_rev()
            .find_map(|scope| scope.get(&key).copied())
    }

    fn push_inline_defs(&self, items: &[HirNodeId]) {
        let mut by_tag = BTreeMap::new();
        let mut by_node = BTreeSet::new();
        let mut non_member_pinned = BTreeSet::new();
        for &item in items {
            for &(_, nm_id) in self.hir.record_non_member_decls(item) {
                non_member_pinned.insert(nm_id.raw());
            }
        }
        for &item in items {
            by_node.insert(item.raw());
            if self.hir.has_inline_type_def_for_node(item)
                || non_member_pinned.contains(&item.raw())
            {
                continue;
            }
            match self.hir.node(item) {
                HirNode::Record {
                    kind,
                    tag: Some(sym),
                    ..
                } => {
                    let key = match kind {
                        RecordKind::Struct => tag_kind_key(TagKind::Struct),
                        RecordKind::Union => tag_kind_key(TagKind::Union),
                    };
                    by_tag.insert((key, sym.raw()), item);
                }
                HirNode::Enumeration { tag: Some(sym), .. } => {
                    by_tag.insert((tag_kind_key(TagKind::Enum), sym.raw()), item);
                }
                _ => {}
            }
        }
        self.inline_defs
            .borrow_mut()
            .push(InlineDefFrame { by_tag, by_node });
    }

    fn pop_inline_defs(&self) {
        let _ = self.inline_defs.borrow_mut().pop();
    }

    fn inline_def_tag_key(&self, node: HirNodeId) -> Option<(u8, u32)> {
        match self.hir.node(node) {
            HirNode::Record {
                kind,
                tag: Some(sym),
                ..
            } => {
                let k = match kind {
                    RecordKind::Struct => tag_kind_key(TagKind::Struct),
                    RecordKind::Union => tag_kind_key(TagKind::Union),
                };
                Some((k, sym.raw()))
            }
            HirNode::Enumeration { tag: Some(sym), .. } => {
                Some((tag_kind_key(TagKind::Enum), sym.raw()))
            }
            _ => None,
        }
    }

    fn take_inline_def(&self, kind: TagKind, sym_raw: u32) -> Option<HirNodeId> {
        let key = (tag_kind_key(kind), sym_raw);
        let mut stack = self.inline_defs.borrow_mut();
        for frame in stack.iter_mut().rev() {
            if let Some(node) = frame.by_tag.remove(&key) {
                frame.by_node.remove(&node.raw());
                return Some(node);
            }
        }
        None
    }

    fn take_inline_def_node(&self, node: HirNodeId) -> bool {
        let tag_key = self.inline_def_tag_key(node);
        let mut stack = self.inline_defs.borrow_mut();
        for frame in stack.iter_mut().rev() {
            if frame.by_node.remove(&node.raw()) {
                if let Some(key) = tag_key
                    && frame.by_tag.get(&key) == Some(&node)
                {
                    frame.by_tag.remove(&key);
                }
                return true;
            }
        }
        false
    }
    fn sym(&self, symbol: stratum_arena::Symbol) -> Result<String> {
        Ok(self.hir.resolve(symbol)?.to_string())
    }

    fn can_render_as_decl_specifier(&self, mut ty: HirTypeId) -> bool {
        loop {
            if self.hir.is_atomic_specifier_type(ty) {
                return true;
            }
            match *self.hir.ty(ty) {
                HirType::Qualified { inner, .. } => ty = inner,
                HirType::Pointer(_) | HirType::Array { .. } | HirType::Function { .. } => {
                    return false;
                }
                _ => return true,
            }
        }
    }

    fn find_decl_specifier_type(&self, mut ty: HirTypeId) -> Option<HirTypeId> {
        loop {
            if self.hir.is_decl_specifier_type(ty) {
                return self.can_render_as_decl_specifier(ty).then_some(ty);
            }
            match *self.hir.ty(ty) {
                HirType::Pointer(pointee) => ty = pointee,
                HirType::Array { element, .. } => ty = element,
                HirType::Function { ret, .. } => ty = ret,
                HirType::Qualified { inner, .. } => {
                    let mut next = inner;
                    while let HirType::Qualified { inner: deeper, .. } = *self.hir.ty(next) {
                        if self.hir.is_decl_specifier_type(next) {
                            return None;
                        }
                        next = deeper;
                    }
                    if let HirType::Pointer(pointee) = *self.hir.ty(next) {
                        ty = pointee;
                    } else {
                        return None;
                    }
                }
                _ => return None,
            }
        }
    }

    fn decl_group_key(&self, id: HirNodeId) -> Option<DeclGroupKey> {
        match self.hir.node(id) {
            HirNode::TypeAlias { ty, .. } => self
                .find_decl_specifier_type(*ty)
                .map(DeclGroupKey::Typedef),
            HirNode::Var { ty, flags, .. } => {
                self.find_decl_specifier_type(*ty)
                    .map(|base| DeclGroupKey::Value {
                        flags: *flags,
                        spec: ValueDeclSpec::Type(base),
                    })
            }
            HirNode::Function {
                body: None,
                flags,
                ret,
                ..
            } => {
                if let Some(spec_ty) = self.hir.func_decl_specifier_type(id)
                    && let Some(base) = self.find_decl_specifier_type(spec_ty)
                {
                    return Some(DeclGroupKey::Value {
                        flags: *flags,
                        spec: ValueDeclSpec::Type(base),
                    });
                }
                if let Some(alias_node) = self.hir.func_typedef_alias(id)
                    && let HirNode::TypeAlias {
                        name: alias_name, ..
                    } = self.hir.node(alias_node)
                {
                    return Some(DeclGroupKey::Value {
                        flags: *flags,
                        spec: ValueDeclSpec::FuncAlias {
                            alias_node,
                            alias_name: *alias_name,
                        },
                    });
                }
                self.find_decl_specifier_type(*ret)
                    .map(|base| DeclGroupKey::Value {
                        flags: *flags,
                        spec: ValueDeclSpec::Type(base),
                    })
            }
            _ => None,
        }
    }

    fn func_alias_matches_base_type(
        &self,
        alias_name: stratum_arena::Symbol,
        base_ty: HirTypeId,
    ) -> bool {
        matches!(*self.hir.ty(base_ty), HirType::Named(sym) if sym == alias_name)
    }

    fn merge_decl_group_key(
        &self,
        current: DeclGroupKey,
        next: DeclGroupKey,
    ) -> Option<DeclGroupKey> {
        if current == next {
            return Some(current);
        }
        match (current, next) {
            (
                DeclGroupKey::Value {
                    flags: fa,
                    spec: ValueDeclSpec::FuncAlias { alias_name, .. },
                },
                DeclGroupKey::Value {
                    flags: fb,
                    spec: ValueDeclSpec::Type(base_ty),
                },
            ) if fa == fb && self.func_alias_matches_base_type(alias_name, base_ty) => {
                Some(DeclGroupKey::Value {
                    flags: fa,
                    spec: ValueDeclSpec::Type(base_ty),
                })
            }
            (
                DeclGroupKey::Value {
                    flags: fa,
                    spec: ValueDeclSpec::Type(base_ty),
                },
                DeclGroupKey::Value {
                    flags: fb,
                    spec: ValueDeclSpec::FuncAlias { alias_name, .. },
                },
            ) if fa == fb && self.func_alias_matches_base_type(alias_name, base_ty) => {
                Some(current)
            }
            _ => None,
        }
    }

    fn peel_leading_label_node(&self, mut id: HirNodeId) -> HirNodeId {
        loop {
            match self.hir.node(id) {
                HirNode::Label { body, .. }
                | HirNode::Case { body, .. }
                | HirNode::Default { body } => id = *body,
                _ => return id,
            }
        }
    }

    fn render_leading_labels(&self, mut id: HirNodeId) -> Result<(String, HirNodeId)> {
        let mut prefix = String::new();
        loop {
            match self.hir.node(id) {
                HirNode::Label { name, body } => {
                    let name = self.sym(*name)?;
                    prefix.push_str(&name);
                    prefix.push_str(": ");
                    id = *body;
                }
                HirNode::Case { value, body } => {
                    let value = self.expr(*value)?;
                    prefix.push_str("case ");
                    prefix.push_str(&value);
                    prefix.push_str(": ");
                    id = *body;
                }
                HirNode::Default { body } => {
                    prefix.push_str("default: ");
                    id = *body;
                }
                _ => return Ok((prefix, id)),
            }
        }
    }

    fn specifier_spelling(&self, ty: HirTypeId) -> Result<String> {
        let mut cur = ty;
        let mut outer_quals = Qualifiers::default();
        while !self.hir.is_atomic_specifier_type(cur)
            && let HirType::Qualified { inner, qualifiers } = *self.hir.ty(cur)
        {
            outer_quals = merge_qualifiers(outer_quals, qualifiers);
            cur = inner;
        }
        if self.hir.is_atomic_specifier_type(cur)
            && let HirType::Qualified { inner, .. } = *self.hir.ty(cur)
        {
            let inner_rendered = self.declare(inner, String::new())?;
            let q = quals_str(outer_quals);
            return if q.is_empty() {
                Ok(format!("_Atomic({inner_rendered})"))
            } else {
                Ok(format!("{q} _Atomic({inner_rendered})"))
            };
        }
        self.declare(ty, String::new())
    }

    fn render_group_declarator(&self, id: HirNodeId, stop_at: Option<HirTypeId>) -> Result<String> {
        let decl_hoisted = self.hir.decl_hoisted(id);
        match self.hir.node(id) {
            HirNode::TypeAlias { name, ty } => {
                let name = self.sym(*name)?;
                if !decl_hoisted.is_empty() {
                    self.push_inline_defs(decl_hoisted);
                }
                let res = self.declare_inner(*ty, name, false, stop_at);
                if !decl_hoisted.is_empty() {
                    self.pop_inline_defs();
                }
                res
            }
            HirNode::Var { name, ty, init, .. } => {
                let name = self.sym(*name)?;
                if !decl_hoisted.is_empty() {
                    self.push_inline_defs(decl_hoisted);
                }
                let decl_res = self.declare_inner(*ty, name, false, stop_at);
                if !decl_hoisted.is_empty() {
                    self.pop_inline_defs();
                }
                let decl = decl_res?;
                match init {
                    Some(i) => {
                        let hoisted = self.hir.var_init_hoisted(id);
                        if !hoisted.is_empty() {
                            self.push_inline_defs(hoisted);
                        }
                        let init_res = self.init(i);
                        if !hoisted.is_empty() {
                            self.pop_inline_defs();
                        }
                        let init = init_res?;
                        Ok(format!("{decl} = {init}"))
                    }
                    None => Ok(decl),
                }
            }
            HirNode::Function {
                name,
                params,
                ret,
                variadic,
                body: None,
                ..
            } => {
                let name_str = self.sym(*name)?;
                if self.hir.func_typedef_alias(id).is_some() {
                    return Ok(name_str);
                }
                let params_str = self.function_params_str(id, params, *variadic)?;
                if !decl_hoisted.is_empty() {
                    self.push_inline_defs(decl_hoisted);
                }
                let res =
                    self.declare_inner(*ret, format!("{name_str}({params_str})"), false, stop_at);
                if !decl_hoisted.is_empty() {
                    self.pop_inline_defs();
                }
                res
            }
            _ => Err(Error::UnexpectedHirNode("declaration group declarator")),
        }
    }

    fn render_items(&self, nodes: &[HirNodeId], is_module: bool) -> Result<Vec<String>> {
        let mut rendered = Vec::with_capacity(nodes.len());
        let mut idx = 0;
        while let Some(&id) = nodes.get(idx) {
            self.record_active_anon_def(id);
            if self.omitted_records.contains(&id.raw()) {
                idx += 1;
                continue;
            }
            let first_decl = if is_module {
                id
            } else {
                self.peel_leading_label_node(id)
            };
            if let Some(mut group_key) = self.decl_group_key(first_decl) {
                let mut group_nodes = vec![first_decl];
                let mut scan = idx + 1;
                let mut group_end = idx + 1;
                while let Some(&next_id) = nodes.get(scan) {
                    if self.omitted_records.contains(&next_id.raw()) {
                        scan += 1;
                        continue;
                    }
                    if let Some(next_key) = self.decl_group_key(next_id)
                        && let Some(merged_key) = self.merge_decl_group_key(group_key, next_key)
                    {
                        group_key = merged_key;
                        group_nodes.push(next_id);
                        scan += 1;
                        group_end = scan;
                    } else {
                        break;
                    }
                }
                if group_nodes.len() >= 2 {
                    let label_prefix = if is_module {
                        String::new()
                    } else {
                        self.render_leading_labels(id)?.0
                    };
                    let (spec_prefix, stop_at) = match group_key {
                        DeclGroupKey::Typedef(base_ty) => {
                            let spec = self.specifier_spelling(base_ty)?;
                            (format!("typedef {spec}"), Some(base_ty))
                        }
                        DeclGroupKey::Value { flags, spec } => {
                            let prefix = flag_prefix(flags);
                            match spec {
                                ValueDeclSpec::Type(base_ty) => {
                                    let spec = self.specifier_spelling(base_ty)?;
                                    (format!("{prefix}{spec}"), Some(base_ty))
                                }
                                ValueDeclSpec::FuncAlias { alias_name, .. } => {
                                    let alias = self.sym(alias_name)?;
                                    (format!("{prefix}{alias}"), None)
                                }
                            }
                        }
                    };
                    let mut decls = Vec::with_capacity(group_nodes.len());
                    for decl_id in group_nodes {
                        decls.push(self.render_group_declarator(decl_id, stop_at)?);
                    }
                    rendered.push(format!("{label_prefix}{spec_prefix} {};", decls.join(", ")));
                    for &skipped in nodes.get(idx + 1..group_end).unwrap_or_default() {
                        self.record_active_anon_def(skipped);
                    }
                    idx = group_end;
                    continue;
                }
            }
            rendered.push(if is_module {
                self.item(id)?
            } else {
                self.stmt(id)?
            });
            idx += 1;
        }
        Ok(rendered)
    }

    // --- Items ---------------------------------------------------------------------------

    fn item(&self, id: HirNodeId) -> Result<String> {
        match self.hir.node(id) {
            HirNode::Function { .. } => self.function(id),
            HirNode::Var { .. } => self.var(id),
            HirNode::TypeAlias { name, ty } => {
                let name = self.sym(*name)?;
                let decl_hoisted = self.hir.decl_hoisted(id);
                if !decl_hoisted.is_empty() {
                    self.push_inline_defs(decl_hoisted);
                }
                let decl_res = self.declare(*ty, name);
                if !decl_hoisted.is_empty() {
                    self.pop_inline_defs();
                }
                let decl = decl_res?;
                Ok(format!("typedef {decl};"))
            }
            HirNode::Record { .. } => self.record(id),
            HirNode::ForwardRecord { kind, tag } => {
                let tag = self.sym(*tag)?;
                Ok(format!("{} {tag};", kind.spelling()))
            }
            HirNode::Enumeration { .. } => self.enumeration(id),
            HirNode::StaticAssert { cond, message } => {
                let cond = self.expr(*cond)?;
                let msg = match message {
                    Some(msg) => c_string_bytes(self.hir.resolve(*msg)?.as_bytes()),
                    None => "\"\"".to_string(),
                };
                Ok(format!("_Static_assert({cond}, {msg});"))
            }
            _ => Err(Error::UnexpectedHirNode("module item")),
        }
    }

    fn function(&self, id: HirNodeId) -> Result<String> {
        let HirNode::Function {
            name,
            params,
            ret,
            variadic,
            flags,
            body,
        } = self.hir.node(id)
        else {
            return Err(Error::UnexpectedHirNode("function"));
        };
        if body.is_none()
            && let Some(alias_node) = self.hir.func_typedef_alias(id)
            && let HirNode::TypeAlias {
                name: alias_name, ..
            } = self.hir.node(alias_node)
        {
            let alias = self.sym(*alias_name)?;
            let name = self.sym(*name)?;
            let prefix = flag_prefix(*flags);
            return Ok(format!("{prefix}{alias} {name};"));
        }
        let params = self.function_params_str(id, params, *variadic)?;
        let name = self.sym(*name)?;
        let decl_hoisted = self.hir.decl_hoisted(id);
        if !decl_hoisted.is_empty() {
            self.push_inline_defs(decl_hoisted);
        }
        let head_res = self.declare(*ret, format!("{name}({params})"));
        if !decl_hoisted.is_empty() {
            self.pop_inline_defs();
        }
        let head = head_res?;
        let prefix = flag_prefix(*flags);
        match body {
            Some(b) => {
                let body = self.stmt(*b)?;
                Ok(format!("{prefix}{head} {body}"))
            }
            None => Ok(format!("{prefix}{head};")),
        }
    }

    fn function_params_str(
        &self,
        id: HirNodeId,
        params: &[stratum_hir::Param],
        variadic: bool,
    ) -> Result<String> {
        let mut plist = Vec::with_capacity(params.len());
        for (idx, param) in params.iter().enumerate() {
            let hoisted = self.hir.func_param_hoisted(id, idx);
            if !hoisted.is_empty() {
                self.push_inline_defs(hoisted);
            }
            let name = match param.name {
                Some(n) => self.sym(n)?,
                None => String::new(),
            };
            let decl_res = self.declare(param.ty, name);
            if !hoisted.is_empty() {
                self.pop_inline_defs();
            }
            let decl = decl_res?;
            if self.hir.is_register_param(id, idx) {
                plist.push(format!("register {decl}"));
            } else {
                plist.push(decl);
            }
        }
        if variadic {
            plist.push("...".to_string());
        } else if plist.is_empty() && !self.hir.is_unprototyped_function(id) {
            plist.push("void".to_string());
        }
        Ok(plist.join(", "))
    }

    fn var(&self, id: HirNodeId) -> Result<String> {
        let HirNode::Var {
            name,
            ty,
            flags,
            init,
        } = self.hir.node(id)
        else {
            return Err(Error::UnexpectedHirNode("variable"));
        };
        let name = self.sym(*name)?;
        let decl_hoisted = self.hir.decl_hoisted(id);
        if !decl_hoisted.is_empty() {
            self.push_inline_defs(decl_hoisted);
        }
        let decl_res = self.declare(*ty, name);
        if !decl_hoisted.is_empty() {
            self.pop_inline_defs();
        }
        let decl = decl_res?;
        let prefix = flag_prefix(*flags);
        match init {
            Some(i) => {
                let hoisted = self.hir.var_init_hoisted(id);
                if !hoisted.is_empty() {
                    self.push_inline_defs(hoisted);
                }
                let init_res = self.init(i);
                if !hoisted.is_empty() {
                    self.pop_inline_defs();
                }
                let init = init_res?;
                Ok(format!("{prefix}{decl} = {init};"))
            }
            None => Ok(format!("{prefix}{decl};")),
        }
    }

    fn record(&self, id: HirNodeId) -> Result<String> {
        let HirNode::Record { kind, tag, fields } = self.hir.node(id) else {
            return Err(Error::UnexpectedHirNode("record"));
        };
        let tag = match tag {
            Some(t) => format!(" {}", self.sym(*t)?),
            None => self
                .synth_anon_tags
                .get(&id.raw())
                .map_or_else(String::new, |t| format!(" {t}")),
        };
        let mut visiting = BTreeSet::new();
        visiting.insert(id.raw());
        let body = self.record_fields(id, fields, &mut visiting)?;
        Ok(format!("{}{tag} {{ {body} }};", kind.spelling()))
    }

    fn record_fields(
        &self,
        rec_id: HirNodeId,
        fields: &[Field],
        visiting: &mut BTreeSet<u32>,
    ) -> Result<String> {
        let non_member_decls = self.hir.record_non_member_decls(rec_id);
        let mut nm_idx = 0;
        let mut fields_out = Vec::with_capacity(fields.len() + non_member_decls.len());
        for (idx, field) in fields.iter().enumerate() {
            while let Some(&(decl_pos, decl_id)) = non_member_decls.get(nm_idx) {
                if decl_pos > idx {
                    break;
                }
                nm_idx += 1;
                if self.take_inline_def_node(decl_id) {
                    fields_out.push(self.item(decl_id)?);
                }
            }
            if let Some(&(target_id, inner_kind, inner_fields)) =
                self.anon_fields.get(&(rec_id.raw(), idx))
                && visiting.insert(target_id.raw())
            {
                let _ = self.take_inline_def_node(target_id);
                let quals = unwrap_tag_type(self.hir, field.ty).map_or_default(|(_, _, q)| q);
                let inner_body = self.record_fields(target_id, inner_fields, visiting)?;
                visiting.remove(&target_id.raw());
                let q = quals_str(quals);
                let rendered = if q.is_empty() {
                    format!("{} {{ {inner_body} }};", inner_kind.spelling())
                } else {
                    format!("{q} {} {{ {inner_body} }};", inner_kind.spelling())
                };
                fields_out.push(rendered);
                continue;
            }
            let name = match field.name {
                Some(n) => self.sym(n)?,
                None => String::new(),
            };
            let decl = self.declare(field.ty, name)?;
            let rendered = match field.bit_width {
                Some(w) => {
                    let width = self.expr(w)?;
                    format!("{decl} : {width};")
                }
                None => format!("{decl};"),
            };
            fields_out.push(rendered);
        }
        while let Some(&(_, decl_id)) = non_member_decls.get(nm_idx) {
            nm_idx += 1;
            if self.take_inline_def_node(decl_id) {
                fields_out.push(self.item(decl_id)?);
            }
        }
        Ok(fields_out.join(" "))
    }

    fn enumeration(&self, id: HirNodeId) -> Result<String> {
        let HirNode::Enumeration { tag, variants } = self.hir.node(id) else {
            return Err(Error::UnexpectedHirNode("enumeration"));
        };
        let tag = match tag {
            Some(t) => format!(" {}", self.sym(*t)?),
            None => self
                .synth_anon_tags
                .get(&id.raw())
                .map_or_else(String::new, |t| format!(" {t}")),
        };
        let mut variants_out = Vec::with_capacity(variants.len());
        for variant in variants {
            let rendered = match variant.value {
                Some(value) => {
                    let name = self.sym(variant.name)?;
                    let value = self.expr(value)?;
                    format!("{name} = {value}")
                }
                None => self.sym(variant.name)?,
            };
            variants_out.push(rendered);
        }
        let body = variants_out.join(", ");
        Ok(format!("enum{tag} {{ {body} }};"))
    }

    // --- Types / declarators -------------------------------------------------------------

    /// Renders a declaration of type `ty` for the declarator fragment `inner`.
    fn declare(&self, ty: HirTypeId, inner: String) -> Result<String> {
        self.declare_inner(ty, inner, false, None)
    }

    fn declare_inner(
        &self,
        ty: HirTypeId,
        inner: String,
        from_pointer: bool,
        stop_at: Option<HirTypeId>,
    ) -> Result<String> {
        if stop_at == Some(ty) {
            return Ok(inner);
        }
        match self.hir.ty(ty) {
            HirType::Pointer(pointee) => {
                self.declare_inner(*pointee, format!("*{inner}"), true, stop_at)
            }
            HirType::Array { element, length } => {
                let inner = paren_if(from_pointer, inner);
                let len = match length {
                    Some(n) => n.to_string(),
                    None => match self.hir.array_length_expr(ty) {
                        Some(expr_id) => self.expr(expr_id)?,
                        None => String::new(),
                    },
                };
                self.declare_inner(*element, format!("{inner}[{len}]"), false, stop_at)
            }
            HirType::Function {
                params,
                ret,
                variadic,
            } => {
                let inner = paren_if(from_pointer, inner);
                let mut list = Vec::with_capacity(params.len());
                for (idx, param) in params.iter().enumerate() {
                    let hoisted = self.hir.func_type_param_hoisted(ty, idx);
                    if !hoisted.is_empty() {
                        self.push_inline_defs(hoisted);
                    }
                    let pname = match self.hir.func_type_param_name(ty, idx) {
                        Some(n) => self.sym(n)?,
                        None => String::new(),
                    };
                    let rendered_res = self.declare_inner(*param, pname, false, None);
                    if !hoisted.is_empty() {
                        self.pop_inline_defs();
                    }
                    let rendered = rendered_res?;
                    list.push(rendered.trim().to_string());
                }
                if *variadic {
                    list.push("...".to_string());
                } else if list.is_empty() && !self.hir.is_unprototyped_func_type(ty) {
                    list.push("void".to_string());
                }
                self.declare_inner(
                    *ret,
                    format!("{inner}({})", list.join(", ")),
                    false,
                    stop_at,
                )
            }
            HirType::Qualified {
                inner: qinner,
                qualifiers,
            } => self.declare_qualified(*qinner, *qualifiers, inner, from_pointer, stop_at),
            base => Ok(join(&self.base_spelling(ty, base)?, &inner)),
        }
    }

    fn declare_qualified(
        &self,
        mut inner_ty: HirTypeId,
        mut quals: Qualifiers,
        inner: String,
        from_pointer: bool,
        stop_at: Option<HirTypeId>,
    ) -> Result<String> {
        while stop_at != Some(inner_ty)
            && let HirType::Qualified {
                inner: next,
                qualifiers: next_quals,
            } = *self.hir.ty(inner_ty)
        {
            quals = merge_qualifiers(quals, next_quals);
            inner_ty = next;
        }
        if stop_at != Some(inner_ty)
            && let HirType::Pointer(pointee) = self.hir.ty(inner_ty)
        {
            // A qualifier on a pointer type: `*const inner`.
            return self.declare_inner(
                *pointee,
                format!("*{} {inner}", quals_str(quals)),
                true,
                stop_at,
            );
        }
        let rendered = self.declare_inner(inner_ty, inner, from_pointer, stop_at)?;
        Ok(format!("{} {rendered}", quals_str(quals)))
    }

    /// Returns the base (non-derived) type spelling for `base`.
    fn base_spelling(&self, ty: HirTypeId, base: &HirType) -> Result<String> {
        let spelling = match base {
            HirType::Void => "void".to_string(),
            HirType::Bool => "_Bool".to_string(),
            HirType::Float { bits } => {
                float_spelling_with_rank(*bits, self.hir.float_type_rank(ty)).to_string()
            }
            HirType::Int { signed, width } => int_spelling_with_rank(
                *signed,
                *width,
                self.hir.int_type_rank(ty),
                self.hir.int_width().unwrap_or(IntWidth::W32),
            ),
            HirType::Tag { kind, name } => match name {
                Some(n) => {
                    let inline_def = self
                        .hir
                        .inline_type_def(ty)
                        .filter(|&def_node| self.take_inline_def_node(def_node))
                        .or_else(|| self.take_inline_def(*kind, n.raw()));
                    if let Some(def_node) = inline_def {
                        match self.hir.node(def_node) {
                            HirNode::Record { .. } => {
                                let full = self.record(def_node)?;
                                full.strip_suffix(';').unwrap_or(&full).to_string()
                            }
                            HirNode::Enumeration { .. } => {
                                let full = self.enumeration(def_node)?;
                                full.strip_suffix(';').unwrap_or(&full).to_string()
                            }
                            _ => {
                                let name = self.sym(*n)?;
                                format!("{} {name}", kind.spelling())
                            }
                        }
                    } else {
                        let name = self.sym(*n)?;
                        format!("{} {name}", kind.spelling())
                    }
                }
                None => {
                    if let Some(def_node) = self.lookup_active_anon_def(*kind) {
                        if self.inline_anon_defs.contains(&def_node.raw()) {
                            let full = match kind {
                                TagKind::Struct | TagKind::Union => self.record(def_node)?,
                                TagKind::Enum => self.enumeration(def_node)?,
                            };
                            full.strip_suffix(';').unwrap_or(&full).to_string()
                        } else if let Some(tag_name) = self.synth_anon_tags.get(&def_node.raw()) {
                            format!("{} {tag_name}", kind.spelling())
                        } else {
                            kind.spelling().to_string()
                        }
                    } else {
                        kind.spelling().to_string()
                    }
                }
            },
            HirType::Named(n) => self.sym(*n)?,
            HirType::Pointer(_)
            | HirType::Array { .. }
            | HirType::Function { .. }
            | HirType::Qualified { .. } => return Err(Error::UnexpectedHirNode("base type")),
        };
        Ok(spelling)
    }

    // --- Statements ----------------------------------------------------------------------

    fn stmt(&self, id: HirNodeId) -> Result<String> {
        match self.hir.node(id) {
            HirNode::Block(stmts) => {
                self.active_anon_defs.borrow_mut().push(BTreeMap::new());
                let res = self
                    .render_items(stmts, false)
                    .map(|parts| format!("{{ {} }}", parts.join(" ")));
                self.active_anon_defs.borrow_mut().pop();
                res
            }
            HirNode::Conditional {
                cond,
                then_block,
                else_block,
            } => {
                let cond = self.expr(*cond)?;
                let then_block = self.stmt(*then_block)?;
                let base = format!("if ({cond}) {then_block}");
                match else_block {
                    Some(e) => {
                        let else_block = self.stmt(*e)?;
                        Ok(format!("{base} else {else_block}"))
                    }
                    None => Ok(base),
                }
            }
            HirNode::While { cond, body } => {
                let cond = self.expr(*cond)?;
                let body = self.stmt(*body)?;
                Ok(format!("while ({cond}) {body}"))
            }
            HirNode::DoWhile { body, cond } => {
                let body = self.stmt(*body)?;
                let cond = self.expr(*cond)?;
                Ok(format!("do {body} while ({cond});"))
            }
            HirNode::For {
                init,
                cond,
                step,
                body,
            } => self.for_stmt(*init, *cond, *step, *body),
            HirNode::Switch { scrutinee, body } => {
                let scrutinee = self.expr(*scrutinee)?;
                let body = self.stmt(*body)?;
                Ok(format!("switch ({scrutinee}) {body}"))
            }
            HirNode::Case { value, body } => {
                let value = self.expr(*value)?;
                let body = self.stmt(*body)?;
                Ok(format!("case {value}: {body}"))
            }
            HirNode::Default { body } => {
                let body = self.stmt(*body)?;
                Ok(format!("default: {body}"))
            }
            HirNode::Label { name, body } => {
                let name = self.sym(*name)?;
                let body = self.stmt(*body)?;
                Ok(format!("{name}: {body}"))
            }
            HirNode::Goto(name) => {
                let name = self.sym(*name)?;
                Ok(format!("goto {name};"))
            }
            HirNode::Break => Ok("break;".to_string()),
            HirNode::Continue => Ok("continue;".to_string()),
            HirNode::Return(None) => Ok("return;".to_string()),
            HirNode::Return(Some(e)) => {
                let value = self.expr(*e)?;
                Ok(format!("return {value};"))
            }
            HirNode::ExprStmt(None) => Ok(";".to_string()),
            HirNode::ExprStmt(Some(e)) => {
                let expr = self.expr(*e)?;
                Ok(format!("{expr};"))
            }
            HirNode::Var { .. } => self.var(id),
            HirNode::Function { .. }
            | HirNode::TypeAlias { .. }
            | HirNode::Record { .. }
            | HirNode::ForwardRecord { .. }
            | HirNode::Enumeration { .. }
            | HirNode::StaticAssert { .. } => self.item(id),
            _ => {
                let expr = self.expr(id)?;
                Ok(format!("{expr};"))
            }
        }
    }

    fn for_stmt(
        &self,
        init: Option<HirNodeId>,
        cond: Option<HirNodeId>,
        step: Option<HirNodeId>,
        body: HirNodeId,
    ) -> Result<String> {
        let cond = match cond {
            Some(c) => self.expr(c)?,
            None => String::new(),
        };
        let step = match step {
            Some(s) => self.expr(s)?,
            None => String::new(),
        };
        let body = self.stmt(body)?;
        if let Some(init_id) = init
            && let HirNode::Block(stmts) = self.hir.node(init_id)
        {
            self.active_anon_defs.borrow_mut().push(BTreeMap::new());
            let prefix_res = self.render_items(stmts, false);
            self.active_anon_defs.borrow_mut().pop();
            let prefix = prefix_res?.join(" ");
            return if prefix.is_empty() {
                Ok(format!("for (; {cond}; {step}) {body}"))
            } else {
                Ok(format!("{{ {prefix} for (; {cond}; {step}) {body} }}"))
            };
        }
        let init = match init {
            Some(i) if self.omitted_records.contains(&i.raw()) => ";".to_string(),
            Some(i) => self.stmt(i)?,
            None => ";".to_string(),
        };
        Ok(format!("for ({init} {cond}; {step}) {body}"))
    }

    // --- Expressions ---------------------------------------------------------------------

    fn expr(&self, id: HirNodeId) -> Result<String> {
        match self.hir.node(id) {
            HirNode::Name(s) | HirNode::FloatLiteral(s) => self.sym(*s),
            HirNode::IntLiteral(v) => Ok(render_int_literal(
                *v,
                self.hir.int_literal_type(id),
                self.hir.int_literal_rank(id),
                self.hir.int_width().unwrap_or(IntWidth::W32),
            )),
            HirNode::BoolLiteral(value) => Ok(if *value { "true" } else { "false" }.to_string()),
            HirNode::Nullptr => Ok("nullptr".to_string()),
            HirNode::StringLiteral(s) => self.raise_string_literal(id, *s),
            HirNode::CharLiteral { value, encoding } => {
                Ok(format!("{}'\\x{value:x}'", encoding.prefix()))
            }
            HirNode::Binary { op, lhs, rhs } => {
                let lhs = self.expr(*lhs)?;
                let rhs = self.expr(*rhs)?;
                Ok(format!("({lhs} {} {rhs})", op.symbol()))
            }
            HirNode::Unary { op, operand } => {
                let operand = self.expr(*operand)?;
                Ok(format!("({}{operand})", op.symbol()))
            }
            HirNode::Postfix { op, operand } => {
                let operand = self.expr(*operand)?;
                Ok(format!("({operand}{})", op.symbol()))
            }
            HirNode::Assign { op, target, value } => {
                let op = op.map_or("=".to_string(), |o| format!("{}=", o.symbol()));
                let target = self.expr(*target)?;
                let value = self.expr(*value)?;
                Ok(format!("({target} {op} {value})"))
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let cond = self.expr(*cond)?;
                let then_expr = self.expr(*then_expr)?;
                let else_expr = self.expr(*else_expr)?;
                Ok(format!("({cond} ? {then_expr} : {else_expr})"))
            }
            HirNode::Call { callee, args } => {
                let mut args_out = Vec::with_capacity(args.len());
                for arg in args {
                    args_out.push(self.expr(*arg)?);
                }
                let args = args_out.join(", ");
                let callee = self.expr(*callee)?;
                Ok(format!("{callee}({args})"))
            }
            HirNode::Member { base, field, arrow } => {
                let op = if *arrow { "->" } else { "." };
                let base = self.expr(*base)?;
                let field = self.sym(*field)?;
                Ok(format!("({base}{op}{field})"))
            }
            HirNode::Index { base, index } => {
                let base = self.expr(*base)?;
                let index = self.expr(*index)?;
                Ok(format!("({base}[{index}])"))
            }
            HirNode::Cast { ty, operand } => {
                let ty = self.declare(*ty, String::new())?;
                let operand = self.expr(*operand)?;
                Ok(format!("(({ty}){operand})"))
            }
            HirNode::Comma { lhs, rhs } => {
                let lhs = self.expr(*lhs)?;
                let rhs = self.expr(*rhs)?;
                Ok(format!("({lhs}, {rhs})"))
            }
            HirNode::SizeofExpr(e) => Ok(format!("(sizeof {})", self.expr(*e)?)),
            HirNode::SizeofType(ty) => {
                let ty = self.declare(*ty, String::new())?;
                Ok(format!("(sizeof({ty}))"))
            }
            HirNode::AlignofExpr(e) => Ok(format!("(alignof {})", self.expr(*e)?)),
            HirNode::AlignofType(ty) => {
                let ty = self.declare(*ty, String::new())?;
                Ok(format!("(alignof({ty}))"))
            }
            HirNode::GenericSelection {
                controlling,
                associations,
                ..
            } => self.generic_selection(*controlling, associations),
            HirNode::CompoundLiteral { ty, init } => {
                let ty = self.declare(*ty, String::new())?;
                let init = self.init(init)?;
                Ok(format!("(({ty}){init})"))
            }
            _ => Err(Error::UnexpectedHirNode("expression")),
        }
    }

    fn raise_string_literal(&self, id: HirNodeId, sym: stratum_arena::Symbol) -> Result<String> {
        let _ = self.sym(sym)?;
        let enc = self.hir.string_literal_encoding(id);
        Ok(match enc {
            stratum_hir::StringEncoding::Narrow | stratum_hir::StringEncoding::Utf8 => {
                let body = c_string_bytes(self.hir.resolve_string_literal_bytes(id, sym));
                format!("{}{body}", enc.prefix())
            }
            stratum_hir::StringEncoding::Wide => {
                if let Some(raw_units) = self.hir.string_literal_units(id) {
                    c_string_units(enc, raw_units, self.hir.string_literal_unit_escapes(id))
                } else {
                    let units: Vec<u32> = self.hir.resolve(sym)?.chars().map(u32::from).collect();
                    c_string_units(enc, &units, None)
                }
            }
            stratum_hir::StringEncoding::Utf16 | stratum_hir::StringEncoding::Utf32 => {
                let units = self.hir.resolve_string_literal_units(id, sym);
                c_string_units(enc, &units, None)
            }
        })
    }

    fn generic_selection(
        &self,
        controlling: HirNodeId,
        associations: &[stratum_hir::GenericAssociation],
    ) -> Result<String> {
        let controlling = self.expr(controlling)?;
        let mut parts = Vec::with_capacity(associations.len());
        for association in associations {
            let label = match association.ty {
                Some(ty) => self.declare(ty, String::new())?,
                None => "default".to_string(),
            };
            let expr = self.expr(association.expr)?;
            parts.push(format!("{label}: {expr}"));
        }
        Ok(format!("(_Generic({controlling}, {}))", parts.join(", ")))
    }

    // --- initializers --------------------------------------------------------------------

    fn init(&self, init: &HirInit) -> Result<String> {
        match init {
            HirInit::Expr(e) => self.expr(*e),
            HirInit::List(entries) => {
                let mut parts = Vec::with_capacity(entries.len());
                for entry in entries {
                    let mut designators = String::new();
                    for designator in &entry.designators {
                        designators.push_str(&self.designator(*designator)?);
                    }
                    let value = self.init(&entry.value)?;
                    if designators.is_empty() {
                        parts.push(value);
                    } else {
                        parts.push(format!("{designators} = {value}"));
                    }
                }
                let body = parts.join(", ");
                Ok(format!("{{ {body} }}"))
            }
        }
    }

    fn designator(&self, designator: Designator) -> Result<String> {
        match designator {
            Designator::Field(name) => {
                let name = self.sym(name)?;
                Ok(format!(".{name}"))
            }
            Designator::Index(idx) => {
                let idx = self.expr(idx)?;
                Ok(format!("[{idx}]"))
            }
        }
    }
}

/// Canonical C spelling for an integer of the given signedness, width, and optional rank.
fn int_spelling_with_rank(
    signed: bool,
    width: IntWidth,
    rank: Option<IntRank>,
    target_int_width: IntWidth,
) -> String {
    if let Some(rank) = rank {
        return match (signed, rank) {
            (_, IntRank::PlainChar) => "char".to_string(),
            (true, IntRank::Char) => "signed char".to_string(),
            (false, IntRank::Char) => "unsigned char".to_string(),
            (true, IntRank::Short) => "short".to_string(),
            (false, IntRank::Short) => "unsigned short".to_string(),
            (true, IntRank::Int) => "int".to_string(),
            (false, IntRank::Int) => "unsigned int".to_string(),
            (true, IntRank::Long) => "long".to_string(),
            (false, IntRank::Long) => "unsigned long".to_string(),
            (true, IntRank::LongLong) => "long long".to_string(),
            (false, IntRank::LongLong) => "unsigned long long".to_string(),
        };
    }
    int_spelling(signed, width, target_int_width)
}

/// Canonical target-neutral C spelling for an integer of the given signedness and width when no
/// source [`IntRank`] was recorded.
fn int_spelling(signed: bool, width: IntWidth, target_int_width: IntWidth) -> String {
    match (signed, width) {
        (true, IntWidth::W8) => "signed char".to_string(),
        (false, IntWidth::W8) => "unsigned char".to_string(),
        (true, IntWidth::W16) => "short".to_string(),
        (false, IntWidth::W16) => "unsigned short".to_string(),
        (true, IntWidth::W32) => {
            if target_int_width == IntWidth::W16 {
                "long".to_string()
            } else {
                "int".to_string()
            }
        }
        (false, IntWidth::W32) => {
            if target_int_width == IntWidth::W16 {
                "unsigned long".to_string()
            } else {
                "unsigned int".to_string()
            }
        }
        (true, IntWidth::W64) => "long long".to_string(),
        (false, IntWidth::W64) => "unsigned long long".to_string(),
    }
}

/// Renders an integer literal while preserving its recorded C signedness, width, and rank metadata.
fn render_int_literal(
    value: i128,
    ty: Option<(bool, IntWidth)>,
    rank: Option<IntRank>,
    target_int_width: IntWidth,
) -> String {
    let Some((signed, width)) = ty else {
        if value == i128::from(i64::MIN) {
            return "(-9223372036854775807LL - 1)".to_string();
        }
        if value < 0 {
            return format!("({value})");
        }
        if value > i128::from(i64::MAX) && value <= i128::from(u64::MAX) {
            return format!("{value}ULL");
        }
        return value.to_string();
    };
    if value == i128::from(i64::MIN) {
        if signed && (rank == Some(IntRank::LongLong) || (width == IntWidth::W64 && rank.is_none()))
        {
            return "(-9223372036854775807LL - 1)".to_string();
        }
        return format!(
            "(({})(-9223372036854775807LL - 1))",
            int_spelling_with_rank(signed, width, rank, target_int_width)
        );
    }
    if value >= 0 {
        match (signed, width, rank) {
            (true, _, Some(IntRank::LongLong)) | (true, IntWidth::W64, None) => {
                return format!("{value}LL");
            }
            (false, _, Some(IntRank::LongLong)) | (false, IntWidth::W64, None) => {
                return format!("{value}ULL");
            }
            (true, _, Some(IntRank::Long)) => return format!("{value}L"),
            (false, _, Some(IntRank::Long)) => return format!("{value}UL"),
            (true, IntWidth::W32, None) => {
                return if target_int_width == IntWidth::W16 {
                    format!("{value}L")
                } else {
                    value.to_string()
                };
            }
            (false, IntWidth::W32, None) => {
                return if target_int_width == IntWidth::W16 {
                    format!("{value}UL")
                } else {
                    format!("{value}U")
                };
            }
            (true, _, Some(IntRank::Int)) => return value.to_string(),
            (false, _, Some(IntRank::Int)) => return format!("{value}U"),
            _ => {}
        }
    }
    format!(
        "(({}){value})",
        int_spelling_with_rank(signed, width, rank, target_int_width)
    )
}

struct AnonRecordCollector<'a> {
    hir: &'a HirContext,
    scopes: NonEmptyStack<BTreeMap<(u8, u32), AnonFieldTarget<'a>>>,
    anon_def_scopes: NonEmptyStack<BTreeMap<u8, HirNodeId>>,
    total_uses: BTreeMap<u32, usize>,
    anon_uses: BTreeMap<u32, usize>,
    anon_fields: BTreeMap<(u32, usize), AnonFieldTarget<'a>>,
    anon_def_uses: BTreeMap<u32, usize>,
    anon_def_order: Vec<HirNodeId>,
}

impl<'a> AnonRecordCollector<'a> {
    const fn kind_key(kind: RecordKind) -> u8 {
        match kind {
            RecordKind::Struct => 0,
            RecordKind::Union => 1,
        }
    }

    fn lookup_record(
        &self,
        kind: RecordKind,
        sym: stratum_arena::Symbol,
    ) -> Option<AnonFieldTarget<'a>> {
        let key = (Self::kind_key(kind), sym.raw());
        self.scopes
            .iter_rev()
            .find_map(|scope| scope.get(&key).copied())
    }

    fn record_tag_use(&mut self, kind: TagKind, sym: stratum_arena::Symbol) {
        let rkind = match kind {
            TagKind::Struct => RecordKind::Struct,
            TagKind::Union => RecordKind::Union,
            TagKind::Enum => return,
        };
        if let Some((target_id, _, _)) = self.lookup_record(rkind, sym) {
            *self.total_uses.entry(target_id.raw()).or_default() += 1;
        }
    }

    fn visit_type(&mut self, ty: HirTypeId) {
        match self.hir.ty(ty) {
            HirType::Void
            | HirType::Bool
            | HirType::Int { .. }
            | HirType::Float { .. }
            | HirType::Named(_) => {}
            HirType::Tag { kind, name } => {
                if let Some(sym) = *name {
                    self.record_tag_use(*kind, sym);
                } else {
                    let key = tag_kind_key(*kind);
                    if let Some(def_id) = self
                        .anon_def_scopes
                        .iter_rev()
                        .find_map(|scope| scope.get(&key).copied())
                    {
                        *self.anon_def_uses.entry(def_id.raw()).or_default() += 1;
                    }
                }
            }
            HirType::Pointer(inner) | HirType::Qualified { inner, .. } => {
                self.visit_type(*inner);
            }
            HirType::Array { element, .. } => {
                self.visit_type(*element);
                if let Some(len_expr) = self.hir.array_length_expr(ty) {
                    self.visit_node(len_expr);
                }
            }
            HirType::Function { params, ret, .. } => {
                self.visit_type(*ret);
                self.scopes.push(BTreeMap::new());
                self.anon_def_scopes.push(BTreeMap::new());
                for (idx, &p) in params.iter().enumerate() {
                    for &hoisted in self.hir.func_type_param_hoisted(ty, idx) {
                        self.visit_node(hoisted);
                    }
                    self.visit_type(p);
                }
                self.scopes.pop();
                self.anon_def_scopes.pop();
            }
        }
    }

    fn visit_init(&mut self, init: &HirInit) {
        match init {
            HirInit::Expr(e) => self.visit_node(*e),
            HirInit::List(entries) => {
                for entry in entries {
                    for desig in &entry.designators {
                        if let Designator::Index(idx) = desig {
                            self.visit_node(*idx);
                        }
                    }
                    self.visit_init(&entry.value);
                }
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustive walk over HirNode variants to track anonymous record member uses"
    )]
    fn visit_node(&mut self, id: HirNodeId) {
        match self.hir.node(id) {
            HirNode::Module(items) => {
                for &item in items {
                    self.visit_node(item);
                }
            }
            HirNode::Block(stmts) => {
                self.scopes.push(BTreeMap::new());
                self.anon_def_scopes.push(BTreeMap::new());
                for &stmt in stmts {
                    self.visit_node(stmt);
                }
                self.scopes.pop();
                self.anon_def_scopes.pop();
            }
            HirNode::Function {
                params, ret, body, ..
            } => {
                if body.is_none() && self.hir.func_typedef_alias(id).is_some() {
                    return;
                }
                for &hoisted in self.hir.decl_hoisted(id) {
                    self.visit_node(hoisted);
                }
                self.visit_type(*ret);
                self.scopes.push(BTreeMap::new());
                self.anon_def_scopes.push(BTreeMap::new());
                for (idx, param) in params.iter().enumerate() {
                    for &hoisted in self.hir.func_param_hoisted(id, idx) {
                        self.visit_node(hoisted);
                    }
                    self.visit_type(param.ty);
                }
                if let Some(body) = *body {
                    if let HirNode::Block(stmts) = self.hir.node(body) {
                        for &stmt in stmts {
                            self.visit_node(stmt);
                        }
                    } else {
                        self.visit_node(body);
                    }
                }
                self.scopes.pop();
                self.anon_def_scopes.pop();
            }
            HirNode::Var { ty, init, .. } => {
                for &hoisted in self.hir.decl_hoisted(id) {
                    self.visit_node(hoisted);
                }
                self.visit_type(*ty);
                for &hoisted in self.hir.var_init_hoisted(id) {
                    self.visit_node(hoisted);
                }
                if let Some(init) = init {
                    self.visit_init(init);
                }
            }
            HirNode::TypeAlias { ty, .. } => {
                for &hoisted in self.hir.decl_hoisted(id) {
                    self.visit_node(hoisted);
                }
                self.visit_type(*ty);
            }
            HirNode::StaticAssert { cond, .. } => self.visit_node(*cond),
            HirNode::Record { kind, tag, fields } => {
                if let Some(sym) = *tag {
                    self.scopes
                        .current_mut()
                        .insert((Self::kind_key(*kind), sym.raw()), (id, *kind, fields));
                }
                for (idx, field) in fields.iter().enumerate() {
                    if field.name.is_none()
                        && field.bit_width.is_none()
                        && let Some((rkind, sym, _)) = unwrap_tag_type(self.hir, field.ty)
                        && let Some(target) = self.lookup_record(rkind, sym)
                        && target.0 != id
                    {
                        self.anon_fields.insert((id.raw(), idx), target);
                        *self.anon_uses.entry(target.0.raw()).or_default() += 1;
                    }
                    self.visit_type(field.ty);
                    if let Some(bw) = field.bit_width {
                        self.visit_node(bw);
                    }
                }
                if tag.is_none() {
                    self.anon_def_scopes
                        .current_mut()
                        .insert(record_tag_kind_key(*kind), id);
                    self.anon_def_order.push(id);
                }
            }
            HirNode::Enumeration { tag, variants } => {
                for variant in variants {
                    if let Some(val) = variant.value {
                        self.visit_node(val);
                    }
                }
                if tag.is_none() {
                    self.anon_def_scopes
                        .current_mut()
                        .insert(tag_kind_key(TagKind::Enum), id);
                    self.anon_def_order.push(id);
                }
            }
            HirNode::Conditional {
                cond,
                then_block,
                else_block,
            } => {
                self.visit_node(*cond);
                self.visit_node(*then_block);
                if let Some(e) = *else_block {
                    self.visit_node(e);
                }
            }
            HirNode::While { cond, body } | HirNode::DoWhile { body, cond } => {
                self.visit_node(*cond);
                self.visit_node(*body);
            }
            HirNode::For {
                init,
                cond,
                step,
                body,
            } => {
                self.scopes.push(BTreeMap::new());
                self.anon_def_scopes.push(BTreeMap::new());
                if let Some(i) = *init {
                    self.visit_node(i);
                }
                if let Some(c) = *cond {
                    self.visit_node(c);
                }
                if let Some(s) = *step {
                    self.visit_node(s);
                }
                self.visit_node(*body);
                self.scopes.pop();
                self.anon_def_scopes.pop();
            }
            HirNode::Switch { scrutinee, body } => {
                self.visit_node(*scrutinee);
                self.visit_node(*body);
            }
            HirNode::Case { value, body } => {
                self.visit_node(*value);
                self.visit_node(*body);
            }
            HirNode::Default { body } | HirNode::Label { body, .. } => {
                self.visit_node(*body);
            }
            HirNode::Return(e) | HirNode::ExprStmt(e) => {
                if let Some(e) = *e {
                    self.visit_node(e);
                }
            }
            HirNode::Assign { target, value, .. } => {
                self.visit_node(*target);
                self.visit_node(*value);
            }
            HirNode::Binary { lhs, rhs, .. } | HirNode::Comma { lhs, rhs } => {
                self.visit_node(*lhs);
                self.visit_node(*rhs);
            }
            HirNode::Unary { operand, .. }
            | HirNode::Postfix { operand, .. }
            | HirNode::Member { base: operand, .. }
            | HirNode::SizeofExpr(operand)
            | HirNode::AlignofExpr(operand) => {
                self.visit_node(*operand);
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                self.visit_node(*cond);
                self.visit_node(*then_expr);
                self.visit_node(*else_expr);
            }
            HirNode::Call { callee, args } => {
                self.visit_node(*callee);
                for &arg in args {
                    self.visit_node(arg);
                }
            }
            HirNode::Index { base, index } => {
                self.visit_node(*base);
                self.visit_node(*index);
            }
            HirNode::Cast { ty, operand } => {
                self.visit_type(*ty);
                self.visit_node(*operand);
            }
            HirNode::SizeofType(ty) | HirNode::AlignofType(ty) => {
                self.visit_type(*ty);
            }
            HirNode::GenericSelection {
                controlling,
                associations,
                ..
            } => {
                self.visit_node(*controlling);
                for assoc in associations {
                    if let Some(ty) = assoc.ty {
                        self.visit_type(ty);
                    }
                    self.visit_node(assoc.expr);
                }
            }
            HirNode::CompoundLiteral { ty, init } => {
                self.visit_type(*ty);
                self.visit_init(init);
            }
            HirNode::ForwardRecord { .. }
            | HirNode::Goto(_)
            | HirNode::Break
            | HirNode::Continue
            | HirNode::Name(_)
            | HirNode::IntLiteral(_)
            | HirNode::BoolLiteral(_)
            | HirNode::Nullptr
            | HirNode::FloatLiteral(_)
            | HirNode::StringLiteral(_)
            | HirNode::CharLiteral { .. } => {}
        }
    }
}

const fn merge_qualifiers(a: Qualifiers, b: Qualifiers) -> Qualifiers {
    Qualifiers {
        is_const: a.is_const | b.is_const,
        is_volatile: a.is_volatile | b.is_volatile,
        is_restrict: a.is_restrict | b.is_restrict,
        is_atomic: a.is_atomic | b.is_atomic,
    }
}

fn unwrap_tag_type(
    hir: &HirContext,
    mut ty: HirTypeId,
) -> Option<(RecordKind, stratum_arena::Symbol, Qualifiers)> {
    let mut quals = Qualifiers::default();
    while let HirType::Qualified { inner, qualifiers } = *hir.ty(ty) {
        quals = merge_qualifiers(quals, qualifiers);
        ty = inner;
    }
    match hir.ty(ty) {
        HirType::Tag {
            kind: TagKind::Struct,
            name: Some(sym),
        } => Some((RecordKind::Struct, *sym, quals)),
        HirType::Tag {
            kind: TagKind::Union,
            name: Some(sym),
        } => Some((RecordKind::Union, *sym, quals)),
        _ => None,
    }
}

/// Renders the storage-class / `inline` prefix (with a trailing space) for `flags`.
fn flag_prefix(flags: DeclFlags) -> String {
    let mut out = String::new();
    if let Some(storage) = flags.storage {
        out.push_str(storage.spelling());
        out.push(' ');
    }
    if flags.thread_local && flags.storage != Some(StorageClass::ThreadLocal) {
        out.push_str("_Thread_local ");
    }
    if flags.constexpr && flags.storage != Some(StorageClass::Constexpr) {
        out.push_str("constexpr ");
    }
    if flags.inline {
        out.push_str("inline ");
    }
    if flags.noreturn {
        out.push_str("_Noreturn ");
    }
    out
}

const fn float_spelling_with_rank(bits: u32, rank: Option<FloatRank>) -> &'static str {
    match rank {
        Some(FloatRank::Float) => "float",
        Some(FloatRank::Double) => "double",
        Some(FloatRank::LongDouble) => "long double",
        Some(FloatRank::Decimal32) => "_Decimal32",
        Some(FloatRank::Decimal64) => "_Decimal64",
        Some(FloatRank::Decimal128) => "_Decimal128",
        None => match bits {
            128 => "_Decimal128",
            64 => "double",
            _ => "float",
        },
    }
}

/// Joins the qualifier keywords present in `quals`, in canonical order.
fn quals_str(quals: Qualifiers) -> String {
    let mut parts = Vec::new();
    if quals.is_const {
        parts.push("const");
    }
    if quals.is_volatile {
        parts.push("volatile");
    }
    if quals.is_restrict {
        parts.push("restrict");
    }
    if quals.is_atomic {
        parts.push("_Atomic");
    }
    parts.join(" ")
}

/// Joins a base spelling and a declarator fragment, omitting the space when there is no name.
fn join(spec: &str, inner: &str) -> String {
    if inner.is_empty() {
        spec.to_string()
    } else {
        format!("{spec} {inner}")
    }
}

/// Wraps `inner` in parentheses when an array/function derivation sits inside a pointer.
fn paren_if(condition: bool, inner: String) -> String {
    if condition {
        format!("({inner})")
    } else {
        inner
    }
}

/// Renders a wide/Unicode code-unit sequence as a quoted, escaped C string literal prefixed with
/// `enc.prefix()`, isolating `\x` escapes across adjacent chunks to prevent hex-digit run-on.
///
/// Unescaped non-ASCII Unicode scalar values are emitted directly rather than as `\x...` escapes:
/// for `L"..."` this preserves `!is_escape` on 16-bit `wchar_t` targets (e.g. LLP64 UTF-16
/// surrogate pairs); for `u"..."` valid UTF-16 surrogate pairs are reassembled into unescaped
/// non-BMP characters so re-parsing preserves both decoded text and UTF-16 code units.
fn c_string_units(
    enc: stratum_hir::StringEncoding,
    units: &[u32],
    escapes: Option<&[bool]>,
) -> String {
    use core::fmt::Write as _;
    let prefix = enc.prefix();
    let reassemble_utf16 = enc == stratum_hir::StringEncoding::Utf16;
    let mut out = format!("{prefix}\"");
    let mut idx = 0;
    while let Some(&u) = units.get(idx) {
        let is_escape = escapes.and_then(|e| e.get(idx).copied()).unwrap_or(false);
        if reassemble_utf16
            && !is_escape
            && (0xd800..=0xdbff).contains(&u)
            && let Some(&lo) = units.get(idx + 1)
            && !escapes
                .and_then(|e| e.get(idx + 1).copied())
                .unwrap_or(false)
            && (0xdc00..=0xdfff).contains(&lo)
        {
            let cp = 0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00);
            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
            idx += 2;
            continue;
        }
        match u {
            0x5c => out.push_str("\\\\"),
            0x22 => out.push_str("\\\""),
            0x0a => out.push_str("\\n"),
            0x09 => out.push_str("\\t"),
            0x0d => out.push_str("\\r"),
            0x20..=0x7e => out.push(char::from_u32(u).unwrap_or('?')),
            _ if !is_escape && u >= 0x80 => {
                if let Some(ch) = char::from_u32(u) {
                    out.push(ch);
                } else {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "fmt::Write for String is infallible"
                    )]
                    let _ = write!(out, "\\x{u:x}\" {prefix}\"");
                }
            }
            _ => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write for String is infallible"
                )]
                let _ = write!(out, "\\x{u:x}\" {prefix}\"");
            }
        }
        idx += 1;
    }
    out.push('"');
    out
}

/// Renders a raw narrow/UTF-8 string byte sequence as a quoted, escaped C string literal that
/// re-lexes to the exact same bytes. Valid non-ASCII UTF-8 scalar characters are preserved
/// unescaped; ASCII control bytes and invalid UTF-8 bytes use 3-digit octal escapes to avoid
/// hex-digit run-on.
fn c_string_bytes(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut out = String::from("\"");
    for chunk in bytes.utf8_chunks() {
        for ch in chunk.valid().chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\t' => out.push_str("\\t"),
                '\r' => out.push_str("\\r"),
                '\0'..='\x1f' | '\x7f' => {
                    let b = ch as u32;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "fmt::Write for String is infallible"
                    )]
                    let _ = write!(out, "\\{b:03o}");
                }
                _ => out.push(ch),
            }
        }
        for &b in chunk.invalid() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(out, "\\{b:03o}");
        }
    }
    out.push('"');
    out
}

/// Renders `s` as a quoted, escaped C string literal that re-lexes to the exact UTF-8 bytes.
#[cfg(test)]
fn c_string(s: &str) -> String {
    c_string_bytes(s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::{Raiser, c_string, c_string_bytes, raise};
    use crate::alloc_prelude::*;
    use crate::error::Error;
    use stratum_arena::Symbol;
    use stratum_diagnostics::{FileId, Span};
    use stratum_hir::{
        BinaryOp, DeclFlags, Designator, EnumVariant, Field, HirContext, HirInit, HirNode,
        HirNodeId, HirType, HirTypeId, InitEntry, IntWidth, Param, PostfixOp, Qualifiers,
        RecordKind, StorageClass, TagKind, UnaryOp,
    };

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    fn int_ty(hir: &mut HirContext) -> HirTypeId {
        hir.alloc_type(HirType::Int {
            signed: true,
            width: IntWidth::W32,
        })
        .unwrap()
    }

    fn int_node(hir: &mut HirContext, value: i128) -> HirNodeId {
        hir.alloc(HirNode::IntLiteral(value), span()).unwrap()
    }

    fn name_node(hir: &mut HirContext, name: Symbol) -> HirNodeId {
        hir.alloc(HirNode::Name(name), span()).unwrap()
    }

    fn expr_stmt(hir: &mut HirContext, expr: HirNodeId) -> HirNodeId {
        hir.alloc(HirNode::ExprStmt(Some(expr)), span()).unwrap()
    }

    fn module(hir: &mut HirContext, items: Vec<HirNodeId>) {
        let root = hir.alloc(HirNode::Module(items), span()).unwrap();
        hir.set_root(root);
    }

    fn function_with_body(
        hir: &mut HirContext,
        name: Symbol,
        ret: HirTypeId,
        params: Vec<Param>,
        stmts: Vec<HirNodeId>,
    ) -> HirNodeId {
        let body = hir.alloc(HirNode::Block(stmts), span()).unwrap();
        hir.alloc(
            HirNode::Function {
                name,
                params,
                ret,
                variadic: false,
                flags: DeclFlags::default(),
                body: Some(body),
            },
            span(),
        )
        .unwrap()
    }

    #[test]
    fn private_item_helpers_reject_wrong_nodes() {
        let mut hir = HirContext::new();
        let lit = hir.alloc(HirNode::IntLiteral(1), span()).unwrap();
        let raiser = Raiser::bare(&hir);

        assert!(matches!(
            raiser.function(lit),
            Err(Error::UnexpectedHirNode("function"))
        ));
        assert!(matches!(
            raiser.var(lit),
            Err(Error::UnexpectedHirNode("variable"))
        ));
        assert!(matches!(
            raiser.record(lit),
            Err(Error::UnexpectedHirNode("record"))
        ));
        assert!(matches!(
            raiser.enumeration(lit),
            Err(Error::UnexpectedHirNode("enumeration"))
        ));
    }

    #[test]
    fn private_base_spelling_rejects_derived_types() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let raiser = Raiser::bare(&hir);

        assert!(matches!(
            raiser.base_spelling(
                int,
                &HirType::Qualified {
                    inner: int,
                    qualifiers: Qualifiers {
                        is_const: true,
                        is_volatile: false,
                        is_restrict: false,
                        is_atomic: false,
                    },
                },
            ),
            Err(Error::UnexpectedHirNode("base type"))
        ));
    }

    #[test]
    fn public_raise_rejects_malformed_roots_and_items() {
        let hir = HirContext::new();
        assert!(matches!(
            raise(&hir),
            Err(Error::UnexpectedHirNode("missing module root"))
        ));

        let mut hir = HirContext::new();
        let lit = hir.alloc(HirNode::IntLiteral(0), span()).unwrap();
        hir.set_root(lit);
        assert!(matches!(
            raise(&hir),
            Err(Error::UnexpectedHirNode("module root"))
        ));

        let mut hir = HirContext::new();
        let brk = hir.alloc(HirNode::Break, span()).unwrap();
        module(&mut hir, vec![brk]);
        assert!(matches!(
            raise(&hir),
            Err(Error::UnexpectedHirNode("module item"))
        ));
    }

    #[test]
    fn public_raise_rejects_statement_values_that_are_not_expressions() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let cont = hir.alloc(HirNode::Continue, span()).unwrap();
        let ret = hir.alloc(HirNode::Return(Some(cont)), span()).unwrap();
        let name = hir.intern("bad").unwrap();
        let function = function_with_body(&mut hir, name, int, Vec::new(), vec![ret]);
        module(&mut hir, vec![function]);

        assert!(matches!(
            raise(&hir),
            Err(Error::UnexpectedHirNode("expression"))
        ));
    }

    #[test]
    fn raises_anonymous_tags_and_variadic_function_types() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let anon_record = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: Vec::new(),
                },
                span(),
            )
            .unwrap();
        let variant = hir.intern("A").unwrap();
        let anon_enum = hir
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant {
                        name: variant,
                        value: None,
                    }],
                },
                span(),
            )
            .unwrap();
        let anon_union = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: None,
            })
            .unwrap();
        let union_name = hir.intern("u").unwrap();
        let union_var = hir
            .alloc(
                HirNode::Var {
                    name: union_name,
                    ty: anon_union,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        let variadic_fn = hir
            .alloc_type(HirType::Function {
                params: vec![int],
                ret: int,
                variadic: true,
            })
            .unwrap();
        let variadic_ptr = hir.alloc_type(HirType::Pointer(variadic_fn)).unwrap();
        let fp_name = hir.intern("fp").unwrap();
        let fp_var = hir
            .alloc(
                HirNode::Var {
                    name: fp_name,
                    ty: variadic_ptr,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        module(&mut hir, vec![anon_record, anon_enum, union_var, fp_var]);

        assert_eq!(
            raise(&hir).unwrap(),
            "struct {  };\nenum { A };\nunion u;\nint (*fp)(int, ...);"
        );
    }

    #[test]
    fn raises_rich_unit_type_surface() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let unsigned_short = hir
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W16,
            })
            .unwrap();
        let long = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W64,
            })
            .unwrap();
        let void_ty = hir.alloc_type(HirType::Void).unwrap();
        let bool_ty = hir.alloc_type(HirType::Bool).unwrap();
        let float_ty = hir.alloc_type(HirType::Float { bits: 32 }).unwrap();
        let double_ty = hir.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let alias = hir.intern("Alias").unwrap();
        let named_ty = hir.alloc_type(HirType::Named(alias)).unwrap();
        let tag = hir.intern("Tagged").unwrap();
        let tagged_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(tag),
            })
            .unwrap();
        let prototype = hir
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: int,
                variadic: false,
            })
            .unwrap();
        let prototype_ptr = hir.alloc_type(HirType::Pointer(prototype)).unwrap();

        let enum_tag = hir.intern("Mode").unwrap();
        let variant = hir.intern("On").unwrap();
        let one = int_node(&mut hir, 1);
        let enumeration = hir
            .alloc(
                HirNode::Enumeration {
                    tag: Some(enum_tag),
                    variants: vec![EnumVariant {
                        name: variant,
                        value: Some(one),
                    }],
                },
                span(),
            )
            .unwrap();
        let type_alias = hir
            .alloc(
                HirNode::TypeAlias {
                    name: alias,
                    ty: int,
                },
                span(),
            )
            .unwrap();

        let mut items = vec![type_alias, enumeration];
        for (name, ty) in [
            ("us", unsigned_short),
            ("l", long),
            ("v", void_ty),
            ("b", bool_ty),
            ("f", float_ty),
            ("d", double_ty),
            ("a", named_ty),
            ("tagged", tagged_ty),
            ("fp", prototype_ptr),
        ] {
            let name = hir.intern(name).unwrap();
            items.push(
                hir.alloc(
                    HirNode::Var {
                        name,
                        ty,
                        flags: DeclFlags::default(),
                        init: None,
                    },
                    span(),
                )
                .unwrap(),
            );
        }

        module(&mut hir, items);
        let raised = raise(&hir).unwrap();
        assert!(raised.contains("enum Mode { On = 1 };"));
        assert!(raised.contains("unsigned short us;"));
        assert!(raised.contains("long l;"));
        assert!(raised.contains("void v;"));
        assert!(raised.contains("_Bool b;"));
        assert!(raised.contains("float f;"));
        assert!(raised.contains("double d;"));
        assert!(raised.contains("Alias a;"));
        assert!(raised.contains("struct Tagged tagged;"));
        assert!(raised.contains("int (*fp)(void);"));
    }

    #[test]
    fn raises_rich_unit_control_flow_surface() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let func_name = hir.intern("run").unwrap();
        let one = int_node(&mut hir, 1);
        let zero = int_node(&mut hir, 0);
        let empty_stmt = hir.alloc(HirNode::ExprStmt(None), span()).unwrap();
        let then_block = hir.alloc(HirNode::Block(vec![empty_stmt]), span()).unwrap();
        let else_block = hir.alloc(HirNode::Block(Vec::new()), span()).unwrap();
        let conditional = hir
            .alloc(
                HirNode::Conditional {
                    cond: one,
                    then_block,
                    else_block: Some(else_block),
                },
                span(),
            )
            .unwrap();
        let no_else_block = hir.alloc(HirNode::Block(Vec::new()), span()).unwrap();
        let conditional_without_else = hir
            .alloc(
                HirNode::Conditional {
                    cond: zero,
                    then_block: no_else_block,
                    else_block: None,
                },
                span(),
            )
            .unwrap();
        let break_stmt = hir.alloc(HirNode::Break, span()).unwrap();
        let while_body = hir.alloc(HirNode::Block(vec![break_stmt]), span()).unwrap();
        let while_stmt = hir
            .alloc(
                HirNode::While {
                    cond: one,
                    body: while_body,
                },
                span(),
            )
            .unwrap();
        let continue_stmt = hir.alloc(HirNode::Continue, span()).unwrap();
        let do_body = hir
            .alloc(HirNode::Block(vec![continue_stmt]), span())
            .unwrap();
        let do_while = hir
            .alloc(
                HirNode::DoWhile {
                    body: do_body,
                    cond: zero,
                },
                span(),
            )
            .unwrap();
        let function = function_with_body(
            &mut hir,
            func_name,
            int,
            Vec::new(),
            vec![conditional, conditional_without_else, while_stmt, do_while],
        );
        module(&mut hir, vec![function]);
        let raised = raise(&hir).unwrap();
        assert!(raised.contains("if (1)"));
        assert!(raised.contains("if (0)"));
        assert!(raised.contains("while (1)"));
        assert!(raised.contains("do { continue; } while (0);"));
    }

    #[test]
    fn raises_rich_unit_switch_surface() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let func_name = hir.intern("run").unwrap();
        let one = int_node(&mut hir, 1);
        let case_break = hir.alloc(HirNode::Break, span()).unwrap();
        let case_stmt = hir
            .alloc(
                HirNode::Case {
                    value: one,
                    body: case_break,
                },
                span(),
            )
            .unwrap();
        let default_continue = hir.alloc(HirNode::Continue, span()).unwrap();
        let default_stmt = hir
            .alloc(
                HirNode::Default {
                    body: default_continue,
                },
                span(),
            )
            .unwrap();
        let switch_body = hir
            .alloc(HirNode::Block(vec![case_stmt, default_stmt]), span())
            .unwrap();
        let switch_stmt = hir
            .alloc(
                HirNode::Switch {
                    scrutinee: one,
                    body: switch_body,
                },
                span(),
            )
            .unwrap();
        let function = function_with_body(&mut hir, func_name, int, Vec::new(), vec![switch_stmt]);
        module(&mut hir, vec![function]);

        let raised = raise(&hir).unwrap();
        assert!(raised.contains("switch (1)"));
        assert!(raised.contains("case 1: break;"));
        assert!(raised.contains("default: continue;"));
    }

    #[test]
    fn raises_variadic_function_definition_unit_surface() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let func_name = hir.intern("run").unwrap();
        let param_name = hir.intern("n").unwrap();
        let body = hir.alloc(HirNode::Block(Vec::new()), span()).unwrap();
        let function = hir
            .alloc(
                HirNode::Function {
                    name: func_name,
                    params: vec![Param {
                        name: Some(param_name),
                        ty: int,
                    }],
                    ret: int,
                    variadic: true,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                span(),
            )
            .unwrap();
        module(&mut hir, vec![function]);

        assert!(raise(&hir).unwrap().contains("int run(int n, ...)"));
    }

    #[test]
    fn raises_rich_unit_label_goto_literal_and_return_surface() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let func_name = hir.intern("run").unwrap();
        let label_name = hir.intern("again").unwrap();
        let local_name = hir.intern("local").unwrap();
        let one = int_node(&mut hir, 1);
        let two = int_node(&mut hir, 2);
        let char_lit = hir
            .alloc(
                HirNode::CharLiteral {
                    value: 65,
                    encoding: stratum_hir::CharEncoding::Narrow,
                },
                span(),
            )
            .unwrap();
        let binary = hir
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: one,
                    rhs: two,
                },
                span(),
            )
            .unwrap();
        let local = hir
            .alloc(
                HirNode::Var {
                    name: local_name,
                    ty: int,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        let label = hir
            .alloc(
                HirNode::Label {
                    name: label_name,
                    body: local,
                },
                span(),
            )
            .unwrap();
        let goto = hir.alloc(HirNode::Goto(label_name), span()).unwrap();
        let char_stmt = expr_stmt(&mut hir, char_lit);
        let return_binary = hir.alloc(HirNode::Return(Some(binary)), span()).unwrap();
        let function = function_with_body(
            &mut hir,
            func_name,
            int,
            Vec::new(),
            vec![label, goto, char_stmt, return_binary],
        );
        module(&mut hir, vec![function]);

        let raised = raise(&hir).unwrap();
        assert!(raised.contains("again: int local;"));
        assert!(raised.contains("goto again;"));
        assert!(raised.contains("'\\x41';"));
        assert!(raised.contains("return (1 + 2);"));
    }

    #[test]
    fn raises_statement_fallbacks_in_functions() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let typedef_name = hir.intern("I").unwrap();
        let typedef = hir
            .alloc(
                HirNode::TypeAlias {
                    name: typedef_name,
                    ty: int,
                },
                span(),
            )
            .unwrap();
        let return_void = hir.alloc(HirNode::Return(None), span()).unwrap();
        let expr_stmt = hir.alloc(HirNode::IntLiteral(7), span()).unwrap();
        let block = hir
            .alloc(
                HirNode::Block(vec![return_void, typedef, expr_stmt]),
                span(),
            )
            .unwrap();
        let function_name = hir.intern("f").unwrap();
        let func = hir
            .alloc(
                HirNode::Function {
                    name: function_name,
                    params: Vec::new(),
                    ret: int,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(block),
                },
                span(),
            )
            .unwrap();
        module(&mut hir, vec![func]);

        assert_eq!(
            raise(&hir).unwrap(),
            "int f(void) { return; typedef int I; 7; }"
        );
    }

    #[test]
    fn raises_c_string_escapes() {
        let mut hir = HirContext::new();
        let char_ty = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W8,
            })
            .unwrap();
        let char_ptr = hir.alloc_type(HirType::Pointer(char_ty)).unwrap();
        let name = hir.intern("s").unwrap();
        let literal = hir.intern("\\\"\t\r\u{7}").unwrap();
        let literal = hir.alloc(HirNode::StringLiteral(literal), span()).unwrap();
        let var = hir
            .alloc(
                HirNode::Var {
                    name,
                    ty: char_ptr,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(literal)),
                },
                span(),
            )
            .unwrap();
        module(&mut hir, vec![var]);

        assert_eq!(
            raise(&hir).unwrap(),
            "signed char *s = \"\\\\\\\"\\t\\r\\007\";"
        );
    }

    #[test]
    fn c_string_escapes_every_special_character_class() {
        assert_eq!(
            c_string("\\\"\n\t\r\u{7}plain"),
            "\"\\\\\\\"\\n\\t\\r\\007plain\""
        );
        assert_eq!(c_string("café"), "\"café\"");
        assert_eq!(c_string("a😀b"), "\"a😀b\"");
        assert_eq!(c_string_bytes(&[0xff, 0x80, b'a']), "\"\\377\\200a\"");
    }

    #[test]
    fn raises_initializer_designators_and_array_declarators() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let int_array = hir
            .alloc_type(HirType::Array {
                element: int,
                length: Some(3),
            })
            .unwrap();
        let name_a = hir.intern("a").unwrap();
        let field_x = hir.intern("x").unwrap();
        let zero = int_node(&mut hir, 0);
        let one = int_node(&mut hir, 1);
        let two = int_node(&mut hir, 2);

        let array_var = hir
            .alloc(
                HirNode::Var {
                    name: name_a,
                    ty: int_array,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        thread_local: false,
                        constexpr: false,
                        inline: false,
                        noreturn: false,
                    },
                    init: Some(HirInit::List(vec![
                        InitEntry {
                            designators: vec![Designator::Index(zero)],
                            value: HirInit::Expr(one),
                        },
                        InitEntry {
                            designators: vec![Designator::Field(field_x)],
                            value: HirInit::Expr(two),
                        },
                    ])),
                },
                span(),
            )
            .unwrap();
        module(&mut hir, vec![array_var]);

        assert_eq!(
            raise(&hir).unwrap(),
            "static int a[3] = { [0] = 1, .x = 2 };"
        );
    }

    #[test]
    fn raises_call_assignment_and_conditional_surface() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let int_ptr = hir.alloc_type(HirType::Pointer(int)).unwrap();
        let name_g = hir.intern("g").unwrap();
        let name_p = hir.intern("p").unwrap();
        let field_x = hir.intern("x").unwrap();
        let one = int_node(&mut hir, 1);
        let two = int_node(&mut hir, 2);
        let name = name_node(&mut hir, name_g);
        let ptr_name = name_node(&mut hir, name_p);
        let member = hir
            .alloc(
                HirNode::Member {
                    base: ptr_name,
                    field: field_x,
                    arrow: false,
                },
                span(),
            )
            .unwrap();
        let index = hir
            .alloc(
                HirNode::Index {
                    base: name,
                    index: two,
                },
                span(),
            )
            .unwrap();
        let call = hir
            .alloc(
                HirNode::Call {
                    callee: name,
                    args: vec![member, index],
                },
                span(),
            )
            .unwrap();
        let assign = hir
            .alloc(
                HirNode::Assign {
                    op: Some(BinaryOp::Add),
                    target: name,
                    value: call,
                },
                span(),
            )
            .unwrap();
        let ternary = hir
            .alloc(
                HirNode::Ternary {
                    cond: name,
                    then_expr: one,
                    else_expr: two,
                },
                span(),
            )
            .unwrap();
        let assign_stmt = expr_stmt(&mut hir, assign);
        let ternary_stmt = expr_stmt(&mut hir, ternary);
        let function = function_with_body(
            &mut hir,
            name_g,
            int,
            vec![Param {
                name: Some(name_p),
                ty: int_ptr,
            }],
            vec![assign_stmt, ternary_stmt],
        );
        module(&mut hir, vec![function]);

        let raised = raise(&hir).unwrap();
        assert!(raised.contains("(g += g((p.x), (g[2])))"));
        assert!(raised.contains("(g ? 1 : 2)"));
    }

    #[test]
    fn raises_cast_sizeof_compound_and_comma_surface() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let int_ptr = hir.alloc_type(HirType::Pointer(int)).unwrap();
        let int_array = hir
            .alloc_type(HirType::Array {
                element: int,
                length: Some(3),
            })
            .unwrap();
        let name_g = hir.intern("g").unwrap();
        let zero = int_node(&mut hir, 0);
        let one = int_node(&mut hir, 1);
        let name = name_node(&mut hir, name_g);
        let unary = hir
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: name,
                },
                span(),
            )
            .unwrap();
        let postfix = hir
            .alloc(
                HirNode::Postfix {
                    op: PostfixOp::Dec,
                    operand: name,
                },
                span(),
            )
            .unwrap();
        let comma = hir
            .alloc(
                HirNode::Comma {
                    lhs: unary,
                    rhs: postfix,
                },
                span(),
            )
            .unwrap();
        let cast = hir
            .alloc(
                HirNode::Cast {
                    ty: int_ptr,
                    operand: zero,
                },
                span(),
            )
            .unwrap();
        let sizeof_expr = hir.alloc(HirNode::SizeofExpr(name), span()).unwrap();
        let sizeof_type = hir.alloc(HirNode::SizeofType(int_ptr), span()).unwrap();
        let compound = hir
            .alloc(
                HirNode::CompoundLiteral {
                    ty: int_array,
                    init: HirInit::List(vec![InitEntry {
                        designators: Vec::new(),
                        value: HirInit::Expr(one),
                    }]),
                },
                span(),
            )
            .unwrap();
        let cast_stmt = expr_stmt(&mut hir, cast);
        let sizeof_expr_stmt = expr_stmt(&mut hir, sizeof_expr);
        let sizeof_type_stmt = expr_stmt(&mut hir, sizeof_type);
        let compound_stmt = expr_stmt(&mut hir, compound);
        let return_stmt = hir.alloc(HirNode::Return(Some(comma)), span()).unwrap();
        let function = function_with_body(
            &mut hir,
            name_g,
            int,
            Vec::new(),
            vec![
                cast_stmt,
                sizeof_expr_stmt,
                sizeof_type_stmt,
                compound_stmt,
                return_stmt,
            ],
        );
        module(&mut hir, vec![function]);

        let raised = raise(&hir).unwrap();
        assert!(raised.contains("((int *)0)"));
        assert!(raised.contains("(sizeof g)"));
        assert!(raised.contains("(sizeof(int *))"));
        assert!(raised.contains("((int [3]){ 1 })"));
        assert!(raised.contains("return ((&g), (g--));"));
    }

    fn qualified_record_items(
        hir: &mut HirContext,
        int: HirTypeId,
        int_ptr: HirTypeId,
    ) -> Vec<HirNodeId> {
        let qualifiers = Qualifiers {
            is_const: true,
            is_volatile: true,
            is_restrict: true,
            is_atomic: true,
        };
        let qualified_int = hir
            .alloc_type(HirType::Qualified {
                inner: int,
                qualifiers,
            })
            .unwrap();
        let qualified_ptr = hir
            .alloc_type(HirType::Qualified {
                inner: int_ptr,
                qualifiers,
            })
            .unwrap();
        let tag_name = hir.intern("R").unwrap();
        let field_name = hir.intern("x").unwrap();
        let bit_width = int_node(hir, 1);
        let record = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(tag_name),
                    fields: vec![
                        Field {
                            name: Some(field_name),
                            ty: int,
                            bit_width: None,
                        },
                        Field {
                            name: None,
                            ty: int,
                            bit_width: Some(bit_width),
                        },
                    ],
                },
                span(),
            )
            .unwrap();
        let qualified_scalar_name = hir.intern("q").unwrap();
        let qualified_scalar_var = hir
            .alloc(
                HirNode::Var {
                    name: qualified_scalar_name,
                    ty: qualified_int,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        let qualified_pointer_name = hir.intern("qp").unwrap();
        let qualified_pointer_var = hir
            .alloc(
                HirNode::Var {
                    name: qualified_pointer_name,
                    ty: qualified_ptr,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        vec![record, qualified_scalar_var, qualified_pointer_var]
    }

    fn synthetic_for_loop_function(hir: &mut HirContext, int: HirTypeId) -> HirNodeId {
        let loop_name = hir.intern("i").unwrap();
        let loop_expr = name_node(hir, loop_name);
        let init_stmt = expr_stmt(hir, loop_expr);
        let step = hir
            .alloc(
                HirNode::Postfix {
                    op: PostfixOp::Inc,
                    operand: loop_expr,
                },
                span(),
            )
            .unwrap();
        let continue_stmt = hir.alloc(HirNode::Continue, span()).unwrap();
        let body = hir
            .alloc(HirNode::Block(vec![continue_stmt]), span())
            .unwrap();
        let populated_for = hir
            .alloc(
                HirNode::For {
                    init: Some(init_stmt),
                    cond: Some(loop_expr),
                    step: Some(step),
                    body,
                },
                span(),
            )
            .unwrap();
        let empty_body = hir.alloc(HirNode::Block(Vec::new()), span()).unwrap();
        let sparse_for = hir
            .alloc(
                HirNode::For {
                    init: None,
                    cond: None,
                    step: None,
                    body: empty_body,
                },
                span(),
            )
            .unwrap();
        function_with_body(
            hir,
            loop_name,
            int,
            Vec::new(),
            vec![populated_for, sparse_for],
        )
    }

    #[test]
    fn raises_qualified_records_and_for_loops() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let int_ptr = hir.alloc_type(HirType::Pointer(int)).unwrap();
        let mut items = qualified_record_items(&mut hir, int, int_ptr);
        let function = synthetic_for_loop_function(&mut hir, int);
        items.push(function);
        module(&mut hir, items);

        let raised = raise(&hir).unwrap();
        assert!(raised.contains("struct R { int x; int : 1; };"));
        assert!(raised.contains("const volatile restrict _Atomic int q;"));
        assert!(raised.contains("int *const volatile restrict _Atomic qp;"));
        assert!(raised.contains("for ("));
    }

    #[test]
    fn unnamed_parameters_raise_as_empty_declarators() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let name = hir.intern("f").unwrap();
        let func = hir
            .alloc(
                HirNode::Function {
                    name,
                    params: vec![Param {
                        name: None,
                        ty: int,
                    }],
                    ret: int,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                span(),
            )
            .unwrap();
        module(&mut hir, vec![func]);

        assert_eq!(raise(&hir).unwrap(), "int f(int);");
    }

    #[test]
    fn raises_false_bool_literal() {
        let mut hir = HirContext::new();
        let bool_ty = hir.alloc_type(HirType::Bool).unwrap();
        let name = hir.intern("flag").unwrap();
        let false_lit = hir.alloc(HirNode::BoolLiteral(false), span()).unwrap();
        let var = hir
            .alloc(
                HirNode::Var {
                    name,
                    ty: bool_ty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(false_lit)),
                },
                span(),
            )
            .unwrap();
        module(&mut hir, vec![var]);

        assert_eq!(raise(&hir).unwrap(), "_Bool flag = false;");
    }

    #[test]
    fn raises_integer_literals_preserving_recorded_type_metadata() {
        let mut hir = HirContext::new();
        let make = |hir: &mut HirContext, v: i128, ty: Option<(bool, IntWidth)>| {
            let n = hir.alloc(HirNode::IntLiteral(v), span()).unwrap();
            if let Some((s, w)) = ty {
                hir.set_int_literal_type(n, s, w);
            }
            n
        };
        let nodes = [
            (make(&mut hir, 7, None), "7"),
            (make(&mut hir, 7, Some((true, IntWidth::W32))), "7"),
            (make(&mut hir, 1, Some((false, IntWidth::W32))), "1U"),
            (make(&mut hir, 1, Some((true, IntWidth::W64))), "1LL"),
            (make(&mut hir, 1, Some((false, IntWidth::W64))), "1ULL"),
            (make(&mut hir, 5, Some((true, IntWidth::W16))), "((short)5)"),
            (
                make(&mut hir, 5, Some((false, IntWidth::W16))),
                "((unsigned short)5)",
            ),
            (
                make(&mut hir, -1, Some((false, IntWidth::W32))),
                "((unsigned int)-1)",
            ),
        ];
        let raiser = Raiser::bare(&hir);
        for (node, expected) in nodes {
            assert_eq!(raiser.expr(node).unwrap(), expected);
        }
    }

    #[test]
    fn decl_group_does_not_consume_trailing_omitted_anon_def() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let double_ty = hir.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let anon_s_ty1 = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();
        hir.mark_decl_specifier_type(anon_s_ty1);
        let anon_s_ty2 = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();

        let field_a = hir.intern("a").unwrap();
        let field_b = hir.intern("b").unwrap();
        let var_x = hir.intern("x").unwrap();
        let var_y = hir.intern("y").unwrap();
        let var_z = hir.intern("z").unwrap();

        let rec1 = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: vec![Field {
                        name: Some(field_a),
                        ty: int,
                        bit_width: None,
                    }],
                },
                span(),
            )
            .unwrap();
        let rec2 = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: vec![Field {
                        name: Some(field_b),
                        ty: double_ty,
                        bit_width: None,
                    }],
                },
                span(),
            )
            .unwrap();
        let x = hir
            .alloc(
                HirNode::Var {
                    name: var_x,
                    ty: anon_s_ty1,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        let y = hir
            .alloc(
                HirNode::Var {
                    name: var_y,
                    ty: anon_s_ty1,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        let z = hir
            .alloc(
                HirNode::Var {
                    name: var_z,
                    ty: anon_s_ty2,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();

        module(&mut hir, vec![rec1, x, y, rec2, z]);
        assert_eq!(
            raise(&hir).unwrap(),
            "struct __stratum_anon_0 { int a; };\n\
             struct __stratum_anon_0 x, y;\n\
             struct { double b; } z;"
        );
    }

    #[test]
    fn decl_group_defers_intervening_omitted_anon_def_until_after_group_renders() {
        let mut hir = HirContext::new();
        let int = int_ty(&mut hir);
        let double_ty = hir.alloc_type(HirType::Float { bits: 64 }).unwrap();
        let fn_ty = hir
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: int,
                variadic: false,
            })
            .unwrap();
        let fn_alias_name = hir.intern("Fn").unwrap();
        let f1_name = hir.intern("f1").unwrap();
        let f2_name = hir.intern("f2").unwrap();
        let z_name = hir.intern("z").unwrap();
        let b_name = hir.intern("b").unwrap();
        let alias = hir
            .alloc(
                HirNode::TypeAlias {
                    name: fn_alias_name,
                    ty: fn_ty,
                },
                span(),
            )
            .unwrap();
        let f1 = hir
            .alloc(
                HirNode::Function {
                    name: f1_name,
                    params: Vec::new(),
                    ret: int,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                span(),
            )
            .unwrap();
        hir.set_func_typedef_alias(f1, alias);
        let f2 = hir
            .alloc(
                HirNode::Function {
                    name: f2_name,
                    params: Vec::new(),
                    ret: int,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                span(),
            )
            .unwrap();
        hir.set_func_typedef_alias(f2, alias);
        let rec_mid = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: vec![Field {
                        name: Some(b_name),
                        ty: double_ty,
                        bit_width: None,
                    }],
                },
                span(),
            )
            .unwrap();
        let anon_s = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();
        let z = hir
            .alloc(
                HirNode::Var {
                    name: z_name,
                    ty: anon_s,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();

        module(&mut hir, vec![alias, f1, rec_mid, f2, z]);
        assert_eq!(
            raise(&hir).unwrap(),
            "typedef int Fn(void);\n\
             Fn f1, f2;\n\
             struct { double b; } z;"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "builds synthetic untyped negative-literal HIR expressions and verifies C round-trip parsing and HIR sema"
    )]
    fn review_batch8_round4_r8_negative_untyped_int_literals_parenthesized() {
        let mut hir = HirContext::new();
        let i32_ty = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let ptr_i32 = hir.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let f_sym = hir.intern("f").unwrap();
        let p_sym = hir.intern("p").unwrap();

        // Untyped negative literal under unary `-` must render `(-(-5))` instead of `(--5)`.
        let neg5 = hir.alloc(HirNode::IntLiteral(-5), span()).unwrap();
        let neg_neg5 = hir
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Neg,
                    operand: neg5,
                },
                span(),
            )
            .unwrap();

        // Untyped negative literal as subscript base must render `((-1)[p])` instead of `(-1[p])`.
        let neg1 = hir.alloc(HirNode::IntLiteral(-1), span()).unwrap();
        let p_ref = hir.alloc(HirNode::Name(p_sym), span()).unwrap();
        let idx_expr = hir
            .alloc(
                HirNode::Index {
                    base: neg1,
                    index: p_ref,
                },
                span(),
            )
            .unwrap();
        let sum = hir
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: neg_neg5,
                    rhs: idx_expr,
                },
                span(),
            )
            .unwrap();
        let ret = hir.alloc(HirNode::Return(Some(sum)), span()).unwrap();
        let body = hir.alloc(HirNode::Block(vec![ret]), span()).unwrap();
        let func = hir
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: vec![Param {
                        name: Some(p_sym),
                        ty: ptr_i32,
                    }],
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                span(),
            )
            .unwrap();
        module(&mut hir, vec![func]);

        let raised = raise(&hir).unwrap();
        assert!(
            raised.contains("(-(-5))"),
            "expected parenthesized negative literal under unary neg, got:\n{raised}"
        );
        assert!(
            !raised.contains("(--5)"),
            "expected no token-pasted decrement, got:\n{raised}"
        );
        assert!(
            raised.contains("((-1)[p])"),
            "expected parenthesized negative literal as subscript base, got:\n{raised}"
        );
        assert!(
            !raised.contains("(-1[p])"),
            "expected no unparenthesized subscript base, got:\n{raised}"
        );

        // Re-lex, re-parse, re-lower, and run HIR sema on the raised source to confirm valid C
        // without token-pasting (`--5`) or subscript precedence corruption (`-1[p]`).
        let mut map = stratum_diagnostics::SourceMap::new();
        let file = map.add_root("r8.c", &raised).unwrap();
        let mut interner = stratum_arena::Interner::new();
        let lexed = stratum_c_lexer::lex(&raised, file, &mut interner).unwrap();
        let fin = stratum_c_parser::finalize(&lexed.tokens, &mut interner);
        assert!(
            fin.diagnostics.is_empty(),
            "finalize errors on raised C:\n{raised}\n{:?}",
            fin.diagnostics
        );
        let parsed = stratum_c_parser::parse(&fin.tokens, interner).unwrap();
        assert!(
            parsed.diagnostics.is_empty(),
            "parse errors on raised C:\n{raised}\n{:?}",
            parsed.diagnostics
        );
        let lowered = crate::lower(&parsed.ast).unwrap();
        assert!(
            !lowered.has_errors(),
            "bridge errors on raised C:\n{raised}\n{:?}",
            lowered.diagnostics
        );
        let resolved = stratum_hir::resolve(&lowered.hir).unwrap();
        assert!(
            !resolved.has_errors(),
            "HIR sema errors on raised C:\n{raised}\n{:?}",
            resolved.diagnostics()
        );
        let dumped = lowered.hir.dump_root();
        assert!(
            dumped.contains(
                "          index\n            unary `-`\n              int 1\n            name `p`"
            ),
            "expected `(-1)[p]` subscript AST (not `-(1[p])`), got:\n{dumped}"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises internal raise helpers and hand-constructed HIR edge cases together"
    )]
    fn internal_raise_helpers_cover_inline_defs_specifiers_literals_and_strings() {
        use super::{c_string_units, int_spelling, render_int_literal};
        use stratum_hir::{IntRank, StringEncoding};

        // 1. `c_string_units` UTF-16 surrogate & escape edge cases.
        assert_eq!(
            c_string_units(
                StringEncoding::Utf16,
                &[0xd800, 0xdc00],
                Some(&[true, false])
            ),
            "u\"\\xd800\" u\"\\xdc00\" u\"\""
        );
        assert_eq!(
            c_string_units(StringEncoding::Utf16, &[0xd800], None),
            "u\"\\xd800\" u\"\""
        );
        assert_eq!(
            c_string_units(
                StringEncoding::Utf16,
                &[0xd800, 0xdc00],
                Some(&[false, true])
            ),
            "u\"\\xd800\" u\"\\xdc00\" u\"\""
        );
        assert_eq!(
            c_string_units(StringEncoding::Utf16, &[0xd800, 0x0041], None),
            "u\"\\xd800\" u\"A\""
        );
        assert_eq!(
            c_string_units(
                StringEncoding::Wide,
                &[0x5c, 0x22, 0x0a, 0x09, 0x0d, 0x01],
                None
            ),
            "L\"\\\\\\\"\\n\\t\\r\\x1\" L\"\""
        );

        // 2. `int_spelling` & `render_int_literal` edge cases (W16 target, i64::MIN, > i64::MAX).
        assert_eq!(
            int_spelling(false, IntWidth::W8, IntWidth::W32),
            "unsigned char"
        );
        assert_eq!(int_spelling(true, IntWidth::W32, IntWidth::W16), "long");
        assert_eq!(
            int_spelling(false, IntWidth::W32, IntWidth::W16),
            "unsigned long"
        );
        assert_eq!(
            int_spelling(false, IntWidth::W64, IntWidth::W32),
            "unsigned long long"
        );
        assert_eq!(
            render_int_literal(i128::from(i64::MIN), None, None, IntWidth::W32),
            "(-9223372036854775807LL - 1)"
        );
        assert_eq!(
            render_int_literal(i128::from(u64::MAX), None, None, IntWidth::W32),
            "18446744073709551615ULL"
        );
        assert_eq!(
            render_int_literal(i128::from(u64::MAX) + 1, None, None, IntWidth::W32),
            "18446744073709551616"
        );
        assert_eq!(
            render_int_literal(
                i128::from(i64::MIN),
                Some((true, IntWidth::W64)),
                Some(IntRank::LongLong),
                IntWidth::W32
            ),
            "(-9223372036854775807LL - 1)"
        );
        assert_eq!(
            render_int_literal(
                i128::from(i64::MIN),
                Some((true, IntWidth::W64)),
                None,
                IntWidth::W32
            ),
            "(-9223372036854775807LL - 1)"
        );
        assert_eq!(
            render_int_literal(
                i128::from(i64::MIN),
                Some((true, IntWidth::W32)),
                None,
                IntWidth::W32
            ),
            "((int)(-9223372036854775807LL - 1))"
        );
        assert_eq!(
            render_int_literal(
                i128::from(i64::MIN),
                Some((false, IntWidth::W64)),
                None,
                IntWidth::W32
            ),
            "((unsigned long long)(-9223372036854775807LL - 1))"
        );
        assert_eq!(
            render_int_literal(
                i128::from(i64::MIN),
                Some((true, IntWidth::W64)),
                Some(IntRank::Long),
                IntWidth::W32
            ),
            "((long)(-9223372036854775807LL - 1))"
        );
        assert_eq!(
            render_int_literal(5, Some((true, IntWidth::W32)), None, IntWidth::W16),
            "5L"
        );
        assert_eq!(
            render_int_literal(5, Some((false, IntWidth::W32)), None, IntWidth::W16),
            "5UL"
        );

        // 3. `push_inline_defs`, `take_inline_def`, `take_inline_def_node`,
        //    `can_render_as_decl_specifier`, `find_decl_specifier_type`, `specifier_spelling`,
        //    `render_group_declarator`, `declare_qualified` with `stop_at`, and `base_spelling`.
        let mut hir = HirContext::new();
        let s_sym = hir.intern("S").unwrap();
        let u_sym = hir.intern("U").unwrap();
        let e_sym = hir.intern("E").unwrap();
        let a_sym = hir.intern("A").unwrap();
        let int = int_ty(&mut hir);
        let ptr_int = hir.alloc_type(HirType::Pointer(int)).unwrap();
        hir.mark_decl_specifier_type(ptr_int);

        let qual_inner = hir
            .alloc_type(HirType::Qualified {
                inner: ptr_int,
                qualifiers: Qualifiers {
                    is_volatile: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();
        hir.mark_decl_specifier_type(qual_inner);
        let qual_outer = hir
            .alloc_type(HirType::Qualified {
                inner: qual_inner,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })
            .unwrap();

        let non_qual_atomic = hir.alloc_type(HirType::Void).unwrap();
        hir.mark_atomic_specifier_type(non_qual_atomic);

        let rec_s = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(s_sym),
                    fields: Vec::new(),
                },
                span(),
            )
            .unwrap();
        let rec_u = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: Some(u_sym),
                    fields: Vec::new(),
                },
                span(),
            )
            .unwrap();
        let enum_e = hir
            .alloc(
                HirNode::Enumeration {
                    tag: Some(e_sym),
                    variants: vec![EnumVariant {
                        name: a_sym,
                        value: None,
                    }],
                },
                span(),
            )
            .unwrap();
        let fwd_s = hir
            .alloc(
                HirNode::ForwardRecord {
                    kind: RecordKind::Struct,
                    tag: s_sym,
                },
                span(),
            )
            .unwrap();
        let brk = hir.alloc(HirNode::Break, span()).unwrap();
        let tag_s_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(s_sym),
            })
            .unwrap();
        hir.set_inline_type_def(tag_s_ty, fwd_s);

        let anon_rec = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: Vec::new(),
                },
                span(),
            )
            .unwrap();
        let anon_tag_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();

        let f_sym = hir.intern("f").unwrap();
        let fn_bad_spec = hir
            .alloc(
                HirNode::Function {
                    name: f_sym,
                    params: Vec::new(),
                    ret: int,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                span(),
            )
            .unwrap();
        hir.set_func_decl_specifier_type(fn_bad_spec, ptr_int);
        hir.set_func_typedef_alias(fn_bad_spec, brk);

        let unproto_fn_ty = hir
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: int,
                variadic: false,
            })
            .unwrap();
        hir.mark_unprototyped_func_type(unproto_fn_ty);

        let raiser = Raiser::bare(&hir);
        raiser.push_inline_defs(&[rec_s, rec_u, enum_e, fwd_s, brk]);
        raiser.push_inline_defs(&[]);
        assert!(raiser.take_inline_def_node(fwd_s));
        assert!(raiser.take_inline_def_node(brk));
        assert!(raiser.take_inline_def_node(rec_s));
        assert_eq!(
            raiser.take_inline_def(TagKind::Union, u_sym.raw()),
            Some(rec_u)
        );
        assert_eq!(
            raiser.take_inline_def(TagKind::Enum, e_sym.raw()),
            Some(enum_e)
        );
        raiser.pop_inline_defs();
        raiser.pop_inline_defs();

        assert!(!raiser.can_render_as_decl_specifier(ptr_int));
        assert_eq!(raiser.find_decl_specifier_type(qual_outer), None);
        assert!(raiser.decl_group_key(fn_bad_spec).is_none());
        assert_eq!(raiser.function(fn_bad_spec).unwrap(), "int f(void);");
        assert_eq!(raiser.specifier_spelling(non_qual_atomic).unwrap(), "void");
        assert!(matches!(
            raiser.render_group_declarator(brk, None),
            Err(Error::UnexpectedHirNode("declaration group declarator"))
        ));
        assert_eq!(
            raiser.declare(unproto_fn_ty, "fp".to_string()).unwrap(),
            "int fp()"
        );
        assert_eq!(
            raiser
                .declare_inner(qual_outer, "x".to_string(), false, Some(qual_inner))
                .unwrap(),
            "const x"
        );

        // Inline type def pointing to ForwardRecord falls back to `struct S`.
        raiser.push_inline_defs(&[fwd_s]);
        assert_eq!(raiser.declare(tag_s_ty, String::new()).unwrap(), "struct S");
        raiser.pop_inline_defs();

        // Active anon def that is neither inline nor synthesized falls back to `struct`.
        raiser.record_active_anon_def(anon_rec);
        assert_eq!(
            raiser.declare(anon_tag_ty, String::new()).unwrap(),
            "struct"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises hand-constructed HIR module raising paths in one test"
    )]
    fn hand_constructed_hir_covers_remaining_raise_paths() {
        use stratum_hir::StringEncoding;

        let mut hir = HirContext::new();
        let _collision = hir.intern("__stratum_anon_0").unwrap();
        let int = int_ty(&mut hir);
        let x_sym = hir.intern("x").unwrap();
        let t_sym = hir.intern("T").unwrap();
        let fn_sym = hir.intern("fn_item").unwrap();
        let fn_nonblock_sym = hir.intern("fn_ret").unwrap();
        let v_sym = hir.intern("v_item").unwrap();
        let missing_sym = hir.intern("Missing").unwrap();
        let self_sym = hir.intern("SelfRec").unwrap();
        let left_cyc_sym = hir.intern("CycA").unwrap();
        let right_cyc_sym = hir.intern("CycB").unwrap();
        let wide_sym = hir.intern("hi").unwrap();

        // Unused anonymous record with fields collides with `__stratum_anon_0` -> picks `_1`.
        let anon_unused = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: vec![Field {
                        name: Some(x_sym),
                        ty: int,
                        bit_width: None,
                    }],
                },
                span(),
            )
            .unwrap();

        // Single TypeAlias, Function, Var with `set_decl_hoisted` rendered via `item`/`function`/`var`.
        let h_sym = hir.intern("H").unwrap();
        let h_rec = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(h_sym),
                    fields: Vec::new(),
                },
                span(),
            )
            .unwrap();
        let alias = hir
            .alloc(
                HirNode::TypeAlias {
                    name: t_sym,
                    ty: int,
                },
                span(),
            )
            .unwrap();
        hir.set_decl_hoisted(alias, vec![h_rec]);
        let func_decl = hir
            .alloc(
                HirNode::Function {
                    name: fn_sym,
                    params: Vec::new(),
                    ret: int,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: None,
                },
                span(),
            )
            .unwrap();
        hir.set_decl_hoisted(func_decl, vec![h_rec]);
        let var_decl = hir
            .alloc(
                HirNode::Var {
                    name: v_sym,
                    ty: int,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        hir.set_decl_hoisted(var_decl, vec![h_rec]);

        // StaticAssert with `message: None`.
        let one = int_node(&mut hir, 1);
        let sa_none = hir
            .alloc(
                HirNode::StaticAssert {
                    cond: one,
                    message: None,
                },
                span(),
            )
            .unwrap();

        // Record with unnamed non-bitfield fields: `int`, missing struct, and self-reference.
        let missing_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(missing_sym),
            })
            .unwrap();
        let self_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(self_sym),
            })
            .unwrap();
        let self_rec = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(self_sym),
                    fields: vec![
                        Field {
                            name: None,
                            ty: int,
                            bit_width: None,
                        },
                        Field {
                            name: None,
                            ty: missing_ty,
                            bit_width: None,
                        },
                        Field {
                            name: None,
                            ty: self_ty,
                            bit_width: None,
                        },
                    ],
                },
                span(),
            )
            .unwrap();

        // Mutually referencing anonymous records `CycA` <-> `CycB` via repeated `cyc_left`
        // (exercises the `visiting` cycle guard in `record_fields`).
        let left_cyc_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(left_cyc_sym),
            })
            .unwrap();
        let right_cyc_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(right_cyc_sym),
            })
            .unwrap();
        let cyc_left = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(left_cyc_sym),
                    fields: vec![Field {
                        name: None,
                        ty: right_cyc_ty,
                        bit_width: None,
                    }],
                },
                span(),
            )
            .unwrap();
        let cyc_right = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(right_cyc_sym),
                    fields: vec![Field {
                        name: None,
                        ty: left_cyc_ty,
                        bit_width: None,
                    }],
                },
                span(),
            )
            .unwrap();

        let cyc_var = hir
            .alloc(
                HirNode::Var {
                    name: v_sym,
                    ty: left_cyc_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();

        // Function with non-Block body, plus block containing:
        // - For with empty Block init
        // - For with omitted Record init
        // - Wide StringLiteral without explicit `string_literal_units`
        let void = hir.alloc_type(HirType::Void).unwrap();
        let ret_none = hir.alloc(HirNode::Return(None), span()).unwrap();
        let fn_nonblock = hir
            .alloc(
                HirNode::Function {
                    name: fn_nonblock_sym,
                    params: Vec::new(),
                    ret: void,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(ret_none),
                },
                span(),
            )
            .unwrap();

        let empty_blk = hir.alloc(HirNode::Block(Vec::new()), span()).unwrap();
        let brk = hir.alloc(HirNode::Break, span()).unwrap();
        let for_empty_blk = hir
            .alloc(
                HirNode::For {
                    init: Some(empty_blk),
                    cond: None,
                    step: None,
                    body: brk,
                },
                span(),
            )
            .unwrap();

        let anon_for_rec = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: None,
                    fields: Vec::new(),
                },
                span(),
            )
            .unwrap();
        let anon_for_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: None,
            })
            .unwrap();
        let anon_for_var = hir
            .alloc(
                HirNode::Var {
                    name: x_sym,
                    ty: anon_for_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span(),
            )
            .unwrap();
        let for_omitted_init = hir
            .alloc(
                HirNode::For {
                    init: Some(anon_for_rec),
                    cond: None,
                    step: None,
                    body: anon_for_var,
                },
                span(),
            )
            .unwrap();

        let wide_str = hir.alloc(HirNode::StringLiteral(wide_sym), span()).unwrap();
        hir.set_string_literal_encoding(wide_str, StringEncoding::Wide);
        let wide_stmt = hir
            .alloc(HirNode::ExprStmt(Some(wide_str)), span())
            .unwrap();

        let fn_body = hir
            .alloc(
                HirNode::Block(vec![for_empty_blk, for_omitted_init, wide_stmt]),
                span(),
            )
            .unwrap();
        let fn_loops_sym = hir.intern("fn_loops").unwrap();
        let fn_loops = hir
            .alloc(
                HirNode::Function {
                    name: fn_loops_sym,
                    params: Vec::new(),
                    ret: void,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(fn_body),
                },
                span(),
            )
            .unwrap();

        module(
            &mut hir,
            vec![
                anon_unused,
                alias,
                func_decl,
                var_decl,
                sa_none,
                self_rec,
                cyc_left,
                cyc_right,
                cyc_left,
                cyc_var,
                fn_nonblock,
                fn_loops,
            ],
        );

        let raised = raise(&hir).unwrap();
        assert!(raised.contains("__stratum_anon_1"), "got:\n{raised}");
        assert!(
            raised.contains("_Static_assert(1, \"\");"),
            "got:\n{raised}"
        );
        assert!(raised.contains("L\"hi\";"), "got:\n{raised}");
        assert!(raised.contains("for (; ; ) break;"), "got:\n{raised}");
    }
}

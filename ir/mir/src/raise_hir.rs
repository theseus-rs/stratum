//! `MIR -> HIR` raising with structured CFG recovery and `Label`/`Goto` fallback.
//!
//! Strictly rejects MIR-only constructs that have no lossless representation in HIR
//! (exception unwinding terminators `Invoke`/`Resume`/`Throw`, SIMD vectors, dynamic stack
//! allocations, by-value array function parameters/returns, and non-C integer widths) with
//! [`Error::Unsupported`].

use crate::alloc_prelude::*;
use crate::cfg::CfgAnalysis;
use crate::debug::SourceTypeHint;
use crate::error::{Error, Result};
use crate::inst::{
    AtomicOrdering, BinOp, BlockTarget, Callee, CastOp, CmpOp, InstKind, Intrinsic, Terminator,
    UnOp,
};
use crate::layout::DataLayout;
use crate::model::{
    BlockId, FuncId, GlobalId, InlineHint, Linkage, MirModule, StackSlotId, ValueId,
};
use crate::types::{FloatKind, IntBits, MirType, MirTypeId};
use crate::value::ConstValue;
use core::ops::Index;
use stratum_arena::Symbol as HirSymbol;
use stratum_diagnostics::Span;
use stratum_hir::{
    BinaryOp as HirBinOp, DeclFlags, Field as HirField, HirContext, HirInit, HirNode, HirNodeId,
    HirType, HirTypeId, InitEntry, IntRank, IntWidth, Param, Qualifiers, RecordKind, StorageClass,
    TagKind, UnaryOp as HirUnOp,
};
use stratum_utils::{HashMap, HashSet};

/// Raises a [`MirModule`] back into a [`HirContext`].
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "convenience wrapper used by tests; bridge entry point passes optional DataLayout"
    )
)]
pub(crate) fn raise_mir_to_hir(mir: &MirModule) -> Result<HirContext> {
    raise_mir_to_hir_with_layout(mir, None)
}

/// Raises a [`MirModule`] back into a [`HirContext`], using `configured_layout` as a fallback
/// when `mir` is target-neutral (`mir.data_layout().is_none()`).
pub(crate) fn raise_mir_to_hir_with_layout(
    mir: &MirModule,
    configured_layout: Option<DataLayout>,
) -> Result<HirContext> {
    if let Some(dl) = configured_layout
        && !dl.is_valid()
    {
        return Err(Error::Verify("invalid module DataLayout".to_string()));
    }
    crate::verify::verify_module(mir)?;
    let effective_layout = mir.data_layout().or(configured_layout);
    check_hir_supported(mir, effective_layout)?;

    let mut raiser = MirRaiser {
        mir,
        data_layout: effective_layout,
        hir: HirContext::new(),
        record_tags: HashMap::default(),
        record_field_names: HashMap::default(),
        array_wrap_tags: HashMap::default(),
        emitted_tag_kinds: HashMap::default(),
        type_cache: HashMap::default(),
        tag_names: UniqueNames::new(),
        top_items: Vec::new(),
    };
    raiser.run()?;
    Ok(raiser.hir)
}

fn is_byte_aligned_type(
    mir: &MirModule,
    root: MirTypeId,
    memo: &mut HashMap<MirTypeId, bool>,
) -> bool {
    if let Some(&cached) = memo.get(&root) {
        return cached;
    }
    let mut stack: Vec<(MirTypeId, bool)> = vec![(root, false)];
    while let Some((ty, children_done)) = stack.pop() {
        if memo.contains_key(&ty) {
            continue;
        }
        if children_done {
            let val = match mir.ty(ty) {
                MirType::Int(IntBits::I1 | IntBits::I8) => true,
                MirType::Array { elem, .. } => *memo.get(elem).unwrap_or(&false),
                MirType::Struct { fields, .. } | MirType::Union { fields, .. } => fields
                    .iter()
                    .all(|f| f.bit_width.is_none() && *memo.get(&f.ty).unwrap_or(&false)),
                _ => false,
            };
            memo.insert(ty, val);
            continue;
        }
        match mir.ty(ty) {
            MirType::Int(IntBits::I1 | IntBits::I8) => {
                memo.insert(ty, true);
            }
            MirType::Array { elem, .. } => {
                if let Some(&val) = memo.get(elem) {
                    memo.insert(ty, val);
                } else {
                    stack.push((ty, true));
                    stack.push((*elem, false));
                }
            }
            MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                if fields.iter().any(|f| f.bit_width.is_some()) {
                    memo.insert(ty, false);
                } else {
                    stack.push((ty, true));
                    for f in fields {
                        if !memo.contains_key(&f.ty) {
                            stack.push((f.ty, false));
                        }
                    }
                }
            }
            _ => {
                memo.insert(ty, false);
            }
        }
    }
    *memo.get(&root).unwrap_or(&false)
}

fn object_align_is_lossless(
    mir: &MirModule,
    layout: Option<DataLayout>,
    ty: MirTypeId,
    align: u32,
    byte_aligned_memo: &mut HashMap<MirTypeId, bool>,
) -> bool {
    layout.map_or_else(
        || align == 1 && is_byte_aligned_type(mir, ty, byte_aligned_memo),
        |dl| u64::from(align) == dl.align_of(mir, ty),
    )
}

fn const_references_tls_global(mir: &MirModule, root: &ConstValue) -> bool {
    let mut stack: Vec<&ConstValue> = vec![root];
    while let Some(val) = stack.pop() {
        match val {
            ConstValue::GlobalAddr { global, .. } => {
                if mir.global(*global).thread_local {
                    return true;
                }
            }
            ConstValue::Aggregate { elements, .. } => {
                stack.extend(elements.iter());
            }
            ConstValue::Union { value, .. } => {
                stack.push(value);
            }
            _ => {}
        }
    }
    false
}

#[expect(
    clippy::too_many_lines,
    reason = "pre-validates all MIR module globals, types, functions, and instructions for lossless HIR raising"
)]
fn check_hir_supported(mir: &MirModule, layout: Option<DataLayout>) -> Result<()> {
    let mut byte_aligned_memo: HashMap<MirTypeId, bool> = HashMap::default();
    for (_, ty) in mir.types() {
        match ty {
            MirType::Vector { .. } => {
                return Err(Error::Unsupported(
                    "SIMD vector types have no representation in HIR".to_string(),
                ));
            }
            MirType::Int(bits) if !matches!(bits.bits(), 1 | 8 | 16 | 32 | 64) => {
                return Err(Error::Unsupported(format!(
                    "integer type `{bits}` has no exact HIR width (supported: i1, i8, i16, i32, i64)"
                )));
            }
            MirType::Struct { packed: true, .. } => {
                return Err(Error::Unsupported(
                    "packed struct types have no lossless representation in HIR".to_string(),
                ));
            }
            MirType::Func { params, ret, .. }
                if matches!(mir.ty(*ret), MirType::Array { .. })
                    || params
                        .iter()
                        .any(|&p| matches!(mir.ty(p), MirType::Array { .. })) =>
            {
                return Err(Error::Unsupported(
                    "by-value array function parameters/returns have no representation in HIR"
                        .to_string(),
                ));
            }
            _ => {}
        }
    }
    for (_, global) in mir.globals() {
        if matches!(global.linkage, Linkage::Weak | Linkage::Common) {
            return Err(Error::Unsupported(format!(
                "global linkage `{}` has no lossless representation in HIR",
                global.linkage.name()
            )));
        }
        if let Some(align) = global.align
            && !object_align_is_lossless(mir, layout, global.ty, align, &mut byte_aligned_memo)
        {
            return Err(Error::Unsupported(format!(
                "explicit global alignment `{align}` has no lossless representation in HIR"
            )));
        }
        if let Some(init) = &global.init
            && const_references_tls_global(mir, init)
        {
            return Err(Error::Unsupported(
                "global initializer referencing a `thread_local` global has no representation in HIR"
                    .to_string(),
            ));
        }
    }
    for (_, func) in mir.funcs() {
        if matches!(func.linkage, Linkage::Weak | Linkage::Common) {
            return Err(Error::Unsupported(format!(
                "function linkage `{}` has no lossless representation in HIR",
                func.linkage.name()
            )));
        }
        for (_, slot) in &func.slots {
            if let Some(align) = slot.align
                && !object_align_is_lossless(mir, layout, slot.ty, align, &mut byte_aligned_memo)
            {
                return Err(Error::Unsupported(format!(
                    "explicit stack-slot alignment `{align}` has no lossless representation in HIR"
                )));
            }
        }
        for (_, bb) in &func.blocks {
            for &iid in &bb.insts {
                if matches!(
                    func.inst(iid).kind,
                    InstKind::Binary {
                        op: BinOp::FRem,
                        ..
                    }
                ) {
                    return Err(Error::Unsupported(
                        "floating-point remainder (`frem`) has no representation in HIR"
                            .to_string(),
                    ));
                }
            }
            if let Some(
                Terminator::Invoke { .. } | Terminator::Resume { .. } | Terminator::Throw { .. },
            ) = &bb.terminator
            {
                return Err(Error::Unsupported(
                    "exception unwinding terminators have no representation in HIR".to_string(),
                ));
            }
        }
        if func.entry.is_some() {
            let cfg = CfgAnalysis::compute(func);
            let mut has_reachable_return_call = false;
            for &bid in &cfg.rpo {
                if matches!(
                    func.block(bid).terminator,
                    Some(Terminator::ReturnCall { .. })
                ) {
                    has_reachable_return_call = true;
                }
            }
            if has_reachable_return_call
                && !func.slots.is_empty()
                && !crate::opt_analysis::EscapeAnalysis::compute(func, mir)
                    .escaped
                    .is_empty()
            {
                return Err(Error::Unsupported(
                    "return_call with escaping stack slots has no lossless HIR representation"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

struct UniqueNames {
    used: HashSet<String>,
    counters: HashMap<String, u32>,
}

impl UniqueNames {
    fn new() -> Self {
        Self {
            used: HashSet::default(),
            counters: HashMap::default(),
        }
    }

    fn reserve(&mut self, name: String) {
        self.used.insert(name);
    }

    fn alloc(&mut self, base: String) -> String {
        if self.used.insert(base.clone()) {
            return base;
        }
        let counter = self.counters.entry(base.clone()).or_insert(1);
        loop {
            let candidate = format!("{base}_{}", *counter);
            *counter += 1;
            if self.used.insert(candidate.clone()) {
                return candidate;
            }
        }
    }
}

struct MirRaiser<'a> {
    mir: &'a MirModule,
    data_layout: Option<DataLayout>,
    hir: HirContext,
    record_tags: HashMap<MirTypeId, (TagKind, HirSymbol)>,
    record_field_names: HashMap<(MirTypeId, usize), HirSymbol>,
    array_wrap_tags: HashMap<MirTypeId, (HirSymbol, HirSymbol)>,
    emitted_tag_kinds: HashMap<String, TagKind>,
    type_cache: HashMap<MirTypeId, HirTypeId>,
    tag_names: UniqueNames,
    top_items: Vec<HirNodeId>,
}

impl MirRaiser<'_> {
    fn target_int_width(&self) -> IntWidth {
        match self.data_layout {
            Some(dl) if dl.pointer_bytes <= 2 => IntWidth::W16,
            _ => IntWidth::W32,
        }
    }

    fn int_rank_for_width(&self, width: IntWidth) -> IntRank {
        match width {
            IntWidth::W8 => IntRank::Char,
            IntWidth::W16 => {
                if self.target_int_width() == IntWidth::W16 {
                    IntRank::Int
                } else {
                    IntRank::Short
                }
            }
            IntWidth::W32 => {
                if self.target_int_width() == IntWidth::W16 {
                    IntRank::Long
                } else {
                    IntRank::Int
                }
            }
            IntWidth::W64 => IntRank::LongLong,
        }
    }

    fn alloc_int_type(&mut self, signed: bool, width: IntWidth) -> Result<HirTypeId> {
        let id = self.hir.alloc_type(HirType::Int { signed, width })?;
        self.hir
            .set_int_type_rank(id, self.int_rank_for_width(width));
        Ok(id)
    }

    fn run(&mut self) -> Result<()> {
        if let Some(dl) = self.data_layout {
            let int_w = self.target_int_width();
            let ptr_w = match dl.pointer_bytes {
                1 => IntWidth::W8,
                2 => IntWidth::W16,
                4 => IntWidth::W32,
                _ => IntWidth::W64,
            };
            self.hir.set_int_width(int_w);
            self.hir.set_pointer_width(ptr_w);
        }
        // 1. Emit record definitions for every Struct/Union type in the module, plus wrapper
        // structs for any Array types held in SSA values (so value assignment is valid C/HIR).
        let type_ids: Vec<MirTypeId> = self.mir.types().map(|(id, _)| id).collect();
        let mut ssa_array_tys: HashSet<MirTypeId> = HashSet::default();
        for (_, func) in self.mir.funcs() {
            if func.entry.is_none() {
                continue;
            }
            let cfg = CfgAnalysis::compute(func);
            for &bid in &cfg.rpo {
                let bb = func.block(bid);
                for &pval in &bb.params {
                    let vty = func.value_ty(pval);
                    if matches!(self.mir.ty(vty), MirType::Array { .. }) {
                        ssa_array_tys.insert(vty);
                    }
                }
                for &iid in &bb.insts {
                    if let Some(res) = func.inst(iid).result {
                        let vty = func.value_ty(res);
                        if matches!(self.mir.ty(vty), MirType::Array { .. }) {
                            ssa_array_tys.insert(vty);
                        }
                    }
                }
            }
        }
        let mut visited_types: HashSet<MirTypeId> = HashSet::default();
        for tid in type_ids {
            self.ensure_type_defs_emitted(tid, &ssa_array_tys, &mut visited_types)?;
        }

        // 2. Reject declaration-only internal globals, then emit forward declarations for globals
        // and functions.
        let gids: Vec<GlobalId> = self.mir.globals().map(|(id, _)| id).collect();
        let fids: Vec<FuncId> = self.mir.funcs().map(|(id, _)| id).collect();
        for &gid in &gids {
            let global = self.mir.global(gid);
            if global.linkage == Linkage::Internal && global.init.is_none() {
                let gname = self.mir.resolve(global.name)?;
                return Err(Error::Unsupported(format!(
                    "cannot raise declaration-only internal global `{gname}` to HIR"
                )));
            }
        }
        if gids.len() > 1 {
            for &gid in &gids {
                self.emit_global_decl(gid)?;
            }
        }
        // Emit forward prototypes for ALL module functions so global function-pointer initializers
        // and forward calls always resolve.
        for &fid in &fids {
            self.emit_function_decl(fid)?;
        }

        // 3. Emit global definitions (skipping declaration-only globals already emitted above).
        for &gid in &gids {
            if gids.len() <= 1 || self.mir.global(gid).init.is_some() {
                self.emit_global(gid)?;
            }
        }

        // 4. Emit function definitions.
        for fid in fids {
            if let Some(entry) = self.mir.func(fid).entry {
                self.emit_function_def(fid, entry)?;
            }
        }

        let span = crate::model::synthetic_span();
        let items = core::mem::take(&mut self.top_items);
        let root = self.hir.alloc(HirNode::Module(items), span)?;
        self.hir.set_root(root);
        Ok(())
    }

    fn ensure_type_defs_emitted(
        &mut self,
        root_tid: MirTypeId,
        ssa_array_tys: &HashSet<MirTypeId>,
        visited_types: &mut HashSet<MirTypeId>,
    ) -> Result<()> {
        if visited_types.contains(&root_tid) {
            return Ok(());
        }
        let mut stack: Vec<(MirTypeId, bool)> = vec![(root_tid, false)];
        while let Some((tid, children_done)) = stack.pop() {
            if visited_types.contains(&tid) {
                continue;
            }
            if children_done {
                visited_types.insert(tid);
                match self.mir.ty(tid).clone() {
                    MirType::Struct { name, fields, .. } => {
                        if !self.record_tags.contains_key(&tid) {
                            self.emit_record_def(tid, RecordKind::Struct, name, &fields)?;
                        }
                    }
                    MirType::Union { name, fields } => {
                        if !self.record_tags.contains_key(&tid) {
                            self.emit_record_def(tid, RecordKind::Union, name, &fields)?;
                        }
                    }
                    MirType::Array { .. }
                        if ssa_array_tys.contains(&tid)
                            && !self.array_wrap_tags.contains_key(&tid) =>
                    {
                        self.emit_array_wrapper_def(tid)?;
                    }
                    _ => {}
                }
                continue;
            }
            match self.mir.ty(tid) {
                MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                    if self.record_tags.contains_key(&tid) {
                        visited_types.insert(tid);
                        continue;
                    }
                    stack.push((tid, true));
                    for f in fields.iter().rev() {
                        if !visited_types.contains(&f.ty) {
                            stack.push((f.ty, false));
                        }
                    }
                }
                MirType::Array { elem, .. } => {
                    stack.push((tid, true));
                    if !visited_types.contains(elem) {
                        stack.push((*elem, false));
                    }
                }
                _ => {
                    visited_types.insert(tid);
                }
            }
        }
        Ok(())
    }

    fn emit_record_def(
        &mut self,
        tid: MirTypeId,
        kind: RecordKind,
        name: Option<stratum_arena::Symbol>,
        fields: &[crate::types::StructField],
    ) -> Result<()> {
        let base = match name {
            Some(sym) => self.mir.resolve(sym)?.to_string(),
            None => format!("__mir_rec_{}", tid.raw()),
        };
        let unique_tag = self.tag_names.alloc(base);
        let tag_sym = self.hir.intern(&unique_tag)?;
        let tag_kind = match kind {
            RecordKind::Struct => TagKind::Struct,
            RecordKind::Union => TagKind::Union,
        };
        self.record_tags.insert(tid, (tag_kind, tag_sym));
        self.emitted_tag_kinds.insert(unique_tag, tag_kind);

        let span = crate::model::synthetic_span();
        let mut hir_fields = Vec::with_capacity(fields.len());
        let mut field_names = UniqueNames::new();
        for (idx, field) in fields.iter().enumerate() {
            let is_unnamed_bf = field.bit_width.is_some() && field.name.is_none();
            let name = if is_unnamed_bf {
                None
            } else {
                let fname_base = match field.name {
                    Some(sym) => self.mir.resolve(sym)?.to_string(),
                    None => format!("f{idx}"),
                };
                let fname_str = field_names.alloc(fname_base);
                let fname = self.hir.intern(&fname_str)?;
                self.record_field_names.insert((tid, idx), fname);
                Some(fname)
            };
            // MIR bit-field extractions zero-extend stored bits; raise integer bit-fields as
            // unsigned so re-lowering preserves zero-extension rather than sign-extending.
            let bf_hint = if let (Some(_), &MirType::Int(bits)) =
                (field.bit_width, self.mir.ty(field.ty))
                && bits != IntBits::I1
            {
                Some(SourceTypeHint::UnsignedInt(bits.bits()))
            } else {
                None
            };
            let fty = self.raise_type(field.ty, bf_hint.as_ref())?;
            let bit_width = match field.bit_width {
                Some(bw) => Some(self.hir.alloc(HirNode::IntLiteral(i128::from(bw)), span)?),
                None => None,
            };
            hir_fields.push(HirField {
                name,
                ty: fty,
                bit_width,
            });
        }
        let rec_node = self.hir.alloc(
            HirNode::Record {
                kind,
                tag: Some(tag_sym),
                fields: hir_fields,
            },
            span,
        )?;
        self.top_items.push(rec_node);
        Ok(())
    }

    fn emit_array_wrapper_def(&mut self, tid: MirTypeId) -> Result<()> {
        let tag_str = self.tag_names.alloc(format!("__mir_arr_{}", tid.raw()));
        let tag_sym = self.hir.intern(&tag_str)?;
        let data_sym = self.hir.intern("data")?;
        self.array_wrap_tags.insert(tid, (tag_sym, data_sym));
        self.emitted_tag_kinds.insert(tag_str, TagKind::Struct);

        let arr_hty = self.raise_type(tid, None)?;
        let span = crate::model::synthetic_span();
        let rec_node = self.hir.alloc(
            HirNode::Record {
                kind: RecordKind::Struct,
                tag: Some(tag_sym),
                fields: vec![HirField {
                    name: Some(data_sym),
                    ty: arr_hty,
                    bit_width: None,
                }],
            },
            span,
        )?;
        self.top_items.push(rec_node);
        Ok(())
    }

    fn emit_global_decl(&mut self, gid: GlobalId) -> Result<()> {
        let global = self.mir.global(gid);
        let gname = self.hir.intern(self.mir.resolve(global.name)?)?;
        let hint = self.mir.debug().global_hint(gid);
        let mut ty = self.raise_type(global.ty, hint)?;
        if global.is_const {
            ty = self.hir.alloc_type(HirType::Qualified {
                inner: ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })?;
        }
        let storage = if global.linkage == Linkage::Internal {
            Some(StorageClass::Static)
        } else {
            Some(StorageClass::Extern)
        };
        let node = self.hir.alloc(
            HirNode::Var {
                name: gname,
                ty,
                flags: DeclFlags {
                    storage,
                    thread_local: global.thread_local,
                    constexpr: false,
                    inline: false,
                    noreturn: false,
                },
                init: None,
            },
            global.span,
        )?;
        self.top_items.push(node);
        Ok(())
    }

    fn emit_global(&mut self, gid: GlobalId) -> Result<()> {
        let global = self.mir.global(gid);
        let gname = self.hir.intern(self.mir.resolve(global.name)?)?;
        let hint = self.mir.debug().global_hint(gid);
        let mut ty = self.raise_type(global.ty, hint)?;
        if global.is_const {
            ty = self.hir.alloc_type(HirType::Qualified {
                inner: ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    ..Qualifiers::default()
                },
            })?;
        }
        let storage = if global.linkage == Linkage::Internal {
            Some(StorageClass::Static)
        } else if global.init.is_none() {
            Some(StorageClass::Extern)
        } else if global.thread_local {
            Some(StorageClass::ThreadLocal)
        } else {
            None
        };
        let init = match &global.init {
            Some(c) => Some(self.raise_const_init(c, global.span)?),
            None => None,
        };
        let node = self.hir.alloc(
            HirNode::Var {
                name: gname,
                ty,
                flags: DeclFlags {
                    storage,
                    thread_local: global.thread_local,
                    constexpr: false,
                    inline: false,
                    noreturn: false,
                },
                init,
            },
            global.span,
        )?;
        self.top_items.push(node);
        Ok(())
    }

    fn emit_function_decl(&mut self, fid: FuncId) -> Result<()> {
        let func = self.mir.func(fid);
        let (params, ret, variadic) = self.raise_func_signature(fid, true)?;
        let name = self.hir.intern(self.mir.resolve(func.name)?)?;
        let flags = flags_from_mir_func(func.linkage, func.attrs);
        let node = self.hir.alloc(
            HirNode::Function {
                name,
                params,
                ret,
                variadic,
                flags,
                body: None,
            },
            func.span,
        )?;
        self.top_items.push(node);
        Ok(())
    }

    fn emit_function_def(&mut self, fid: FuncId, entry: BlockId) -> Result<()> {
        let func = self.mir.func(fid);
        let (params, ret, variadic) = self.raise_func_signature(fid, false)?;
        let name = self.hir.intern(self.mir.resolve(func.name)?)?;
        let flags = flags_from_mir_func(func.linkage, func.attrs);
        let span = func.span;

        let mut fn_raiser = FnRaiser::new(self, fid, entry, &params)?;
        let body = fn_raiser.raise_body(entry)?;
        let node = self.hir.alloc(
            HirNode::Function {
                name,
                params,
                ret,
                variadic,
                flags,
                body: Some(body),
            },
            span,
        )?;
        self.top_items.push(node);
        Ok(())
    }

    fn raise_func_signature(
        &mut self,
        fid: FuncId,
        as_decl: bool,
    ) -> Result<(Vec<Param>, HirTypeId, bool)> {
        let func = self.mir.func(fid);
        let (_, mret, variadic) = self.mir.func_sig_info(func.sig);
        let mparams = self.mir.func_sig_params(func.sig);
        let param_hints = self.mir.debug().func_param_hints(fid);
        let mut param_names = UniqueNames::new();
        if !as_decl {
            for (_, g) in self.mir.globals() {
                param_names.reserve(self.mir.resolve(g.name)?.to_string());
            }
            for (_, f) in self.mir.funcs() {
                param_names.reserve(self.mir.resolve(f.name)?.to_string());
            }
        }
        let mut hir_params = Vec::with_capacity(mparams.len());
        for (idx, &pty) in mparams.iter().enumerate() {
            let hint = param_hints.and_then(|hs| hs.get(idx).and_then(Option::as_ref));
            let hty = self.raise_type(pty, hint)?;
            let pname = if as_decl {
                None
            } else {
                let unique = param_names.alloc(format!("__arg_{idx}"));
                Some(self.hir.intern(&unique)?)
            };
            hir_params.push(Param {
                name: pname,
                ty: hty,
            });
        }
        let ret_hint = self.mir.debug().func_ret_hint(fid);
        let ret_hty = self.raise_type(mret, ret_hint)?;
        Ok((hir_params, ret_hty, variadic))
    }

    fn raise_ssa_value_type(&mut self, ty: MirTypeId) -> Result<HirTypeId> {
        if let Some(&(tag, _)) = self.array_wrap_tags.get(&ty) {
            return Ok(self.hir.alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(tag),
            })?);
        }
        self.raise_type(ty, None)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iterative MIR-to-HIR type conversion avoids call-stack overflow on deep type chains"
    )]
    fn raise_type(
        &mut self,
        root_ty: MirTypeId,
        root_hint: Option<&SourceTypeHint>,
    ) -> Result<HirTypeId> {
        enum Work<'a> {
            Enter(MirTypeId, Option<&'a SourceTypeHint>),
            FinishArray {
                ty: MirTypeId,
                len: u64,
                cache: bool,
            },
            FinishFunc {
                ty: MirTypeId,
                param_count: usize,
                variadic: bool,
                cache: bool,
            },
        }

        let mut work: Vec<Work<'_>> = vec![Work::Enter(root_ty, root_hint)];
        let mut results: Vec<HirTypeId> = Vec::new();
        while let Some(item) = work.pop() {
            match item {
                Work::Enter(ty, hint) => {
                    if hint.is_none()
                        && let Some(&cached) = self.type_cache.get(&ty)
                    {
                        results.push(cached);
                        continue;
                    }
                    let hty = match self.mir.ty(ty) {
                        MirType::Void | MirType::Vector { .. } => {
                            self.hir.alloc_type(HirType::Void)?
                        }
                        MirType::Int(bits) => {
                            if *bits == IntBits::I1 {
                                self.hir.alloc_type(HirType::Bool)?
                            } else {
                                let signed = !matches!(hint, Some(SourceTypeHint::UnsignedInt(_)));
                                let width = hir_width_from_bits(*bits);
                                self.alloc_int_type(signed, width)?
                            }
                        }
                        MirType::Float(kind) => {
                            self.hir.alloc_type(HirType::Float { bits: kind.bits() })?
                        }
                        MirType::Ptr => {
                            let pointee = if let Some(SourceTypeHint::Pointer(inner)) = hint
                                && let Some(resolved_inner) = self.raise_hint_type(inner)?
                            {
                                resolved_inner
                            } else {
                                self.hir.alloc_type(HirType::Void)?
                            };
                            self.hir.alloc_type(HirType::Pointer(pointee))?
                        }
                        MirType::Struct { .. } | MirType::Union { .. } => {
                            let &(kind, name) = self.record_tags.index(&ty);
                            self.hir.alloc_type(HirType::Tag {
                                kind,
                                name: Some(name),
                            })?
                        }
                        MirType::Array { elem, len } => {
                            let elem_hint = match hint {
                                Some(SourceTypeHint::Array { element, .. }) => {
                                    Some(element.as_ref())
                                }
                                _ => None,
                            };
                            work.push(Work::FinishArray {
                                ty,
                                len: *len,
                                cache: hint.is_none(),
                            });
                            work.push(Work::Enter(*elem, elem_hint));
                            continue;
                        }
                        MirType::Func {
                            params,
                            ret,
                            variadic,
                        } => {
                            work.push(Work::FinishFunc {
                                ty,
                                param_count: params.len(),
                                variadic: *variadic,
                                cache: hint.is_none(),
                            });
                            work.push(Work::Enter(*ret, None));
                            for &p in params.iter().rev() {
                                work.push(Work::Enter(p, None));
                            }
                            continue;
                        }
                    };
                    if hint.is_none() {
                        self.type_cache.insert(ty, hty);
                    }
                    results.push(hty);
                }
                Work::FinishArray { ty, len, cache } => {
                    let element = results.pop().ok_or_else(|| {
                        Error::Bridge("missing raised element type for array".to_string())
                    })?;
                    let hty = self.hir.alloc_type(HirType::Array {
                        element,
                        length: Some(len),
                    })?;
                    if cache {
                        self.type_cache.insert(ty, hty);
                    }
                    results.push(hty);
                }
                Work::FinishFunc {
                    ty,
                    param_count,
                    variadic,
                    cache,
                } => {
                    let hret = results.pop().ok_or_else(|| {
                        Error::Bridge("missing raised return type for function".to_string())
                    })?;
                    let split = results.len().checked_sub(param_count).ok_or_else(|| {
                        Error::Bridge("missing raised parameter types for function".to_string())
                    })?;
                    let hparams = results.split_off(split);
                    let hty = self.hir.alloc_type(HirType::Function {
                        params: hparams,
                        ret: hret,
                        variadic,
                    })?;
                    if cache {
                        self.type_cache.insert(ty, hty);
                    }
                    results.push(hty);
                }
            }
        }
        results
            .pop()
            .ok_or_else(|| Error::Bridge("missing raised type result".to_string()))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iterative debug type-hint conversion avoids call-stack overflow on deep hints"
    )]
    fn raise_hint_type(&mut self, root_hint: &SourceTypeHint) -> Result<Option<HirTypeId>> {
        enum Work<'a> {
            Enter(&'a SourceTypeHint),
            FinishPointer,
            FinishArray(Option<u64>),
            FinishFunc { param_count: usize, variadic: bool },
        }

        let mut work: Vec<Work<'_>> = vec![Work::Enter(root_hint)];
        let mut results: Vec<Option<HirTypeId>> = Vec::new();
        while let Some(item) = work.pop() {
            match item {
                Work::Enter(hint) => match hint {
                    SourceTypeHint::Void => {
                        results.push(Some(self.hir.alloc_type(HirType::Void)?));
                    }
                    SourceTypeHint::Bool => {
                        results.push(Some(self.hir.alloc_type(HirType::Bool)?));
                    }
                    SourceTypeHint::SignedInt(w) => {
                        results.push(Some(self.alloc_int_type(true, width_from_u8(*w))?));
                    }
                    SourceTypeHint::UnsignedInt(w) => {
                        results.push(Some(self.alloc_int_type(false, width_from_u8(*w))?));
                    }
                    SourceTypeHint::Float(bits) => {
                        results.push(Some(self.hir.alloc_type(HirType::Float { bits: *bits })?));
                    }
                    SourceTypeHint::Struct(name) => {
                        results.push(self.raise_hint_tag(TagKind::Struct, *name)?);
                    }
                    SourceTypeHint::Union(name) => {
                        results.push(self.raise_hint_tag(TagKind::Union, *name)?);
                    }
                    SourceTypeHint::Enum(name) => {
                        results.push(self.raise_hint_tag(TagKind::Enum, *name)?);
                    }
                    SourceTypeHint::Pointer(inner) => {
                        work.push(Work::FinishPointer);
                        work.push(Work::Enter(inner));
                    }
                    SourceTypeHint::Array { element, length } => {
                        if hint_is_complete_object_type(element) {
                            work.push(Work::FinishArray(*length));
                            work.push(Work::Enter(element));
                        } else {
                            results.push(None);
                        }
                    }
                    SourceTypeHint::Func {
                        params,
                        ret,
                        variadic,
                    } => {
                        let invalid_ret = matches!(
                            ret.as_ref(),
                            SourceTypeHint::Array { .. } | SourceTypeHint::Func { .. }
                        );
                        let invalid_param = params.iter().any(|p| {
                            matches!(p, SourceTypeHint::Void) && (*variadic || params.len() > 1)
                        });
                        if invalid_ret || invalid_param {
                            results.push(None);
                        } else {
                            work.push(Work::FinishFunc {
                                param_count: params.len(),
                                variadic: *variadic,
                            });
                            work.push(Work::Enter(ret));
                            for p in params.iter().rev() {
                                work.push(Work::Enter(p));
                            }
                        }
                    }
                },
                Work::FinishPointer => {
                    let inner = results.pop().ok_or_else(|| {
                        Error::Bridge("missing raised pointer hint pointee".to_string())
                    })?;
                    let p = match inner {
                        Some(t) => t,
                        None => self.hir.alloc_type(HirType::Void)?,
                    };
                    results.push(Some(self.hir.alloc_type(HirType::Pointer(p))?));
                }
                Work::FinishArray(length) => {
                    let elem = results.pop().ok_or_else(|| {
                        Error::Bridge("missing raised array hint element".to_string())
                    })?;
                    let out = match elem {
                        Some(e) => {
                            Some(self.hir.alloc_type(HirType::Array { element: e, length })?)
                        }
                        None => None,
                    };
                    results.push(out);
                }
                Work::FinishFunc {
                    param_count,
                    variadic,
                } => {
                    let hret = results.pop().ok_or_else(|| {
                        Error::Bridge("missing raised function hint return type".to_string())
                    })?;
                    let split = results.len().checked_sub(param_count).ok_or_else(|| {
                        Error::Bridge("missing raised function hint parameter types".to_string())
                    })?;
                    let raw_params = results.split_off(split);
                    let mut hparams = Vec::with_capacity(param_count);
                    let mut all_ok = hret.is_some();
                    for p in raw_params {
                        if let Some(pt) = p {
                            hparams.push(pt);
                        } else {
                            all_ok = false;
                        }
                    }
                    let out = if all_ok && let Some(hr) = hret {
                        Some(self.hir.alloc_type(HirType::Function {
                            params: hparams,
                            ret: hr,
                            variadic,
                        })?)
                    } else {
                        None
                    };
                    results.push(out);
                }
            }
        }
        results
            .pop()
            .ok_or_else(|| Error::Bridge("missing raised hint type result".to_string()))
    }

    fn raise_hint_tag(
        &mut self,
        kind: TagKind,
        sym: Option<stratum_arena::Symbol>,
    ) -> Result<Option<HirTypeId>> {
        let Some(s) = sym else {
            return Ok(None);
        };
        let name_str = self.mir.resolve(s)?;
        if self.emitted_tag_kinds.get(name_str) != Some(&kind) {
            return Ok(None);
        }
        let hsym = self.hir.intern(name_str)?;
        Ok(Some(self.hir.alloc_type(HirType::Tag {
            kind,
            name: Some(hsym),
        })?))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iterative MIR-to-HIR constant initializer lowering avoids call-stack overflow on deep aggregates"
    )]
    fn raise_const_init(&mut self, root_val: &ConstValue, span: Span) -> Result<HirInit> {
        enum Work<'a> {
            Enter(&'a ConstValue),
            FinishSingleField(HirSymbol),
            FinishStruct(Vec<HirSymbol>),
            FinishArray(usize),
        }

        let mut work: Vec<Work<'_>> = vec![Work::Enter(root_val)];
        let mut results: Vec<HirInit> = Vec::new();
        while let Some(item) = work.pop() {
            match item {
                Work::Enter(val) => match val {
                    ConstValue::Union { ty, field, value } => {
                        let &fname =
                            self.record_field_names.get(&(*ty, *field)).ok_or_else(|| {
                                Error::Unsupported(
                                    "unnamed bit-field union initializer cannot be raised losslessly"
                                        .to_string(),
                                )
                            })?;
                        work.push(Work::FinishSingleField(fname));
                        work.push(Work::Enter(value));
                    }
                    ConstValue::Aggregate { ty, elements } => {
                        if matches!(self.mir.ty(*ty), MirType::Union { .. }) {
                            let first = elements.index(0);
                            let &fname = self
                                .record_field_names
                                .get(&(*ty, 0))
                                .ok_or_else(|| {
                                    Error::Unsupported(
                                        "unnamed bit-field union initializer cannot be raised losslessly"
                                            .to_string(),
                                    )
                                })?;
                            work.push(Work::FinishSingleField(fname));
                            work.push(Work::Enter(first));
                        } else if let MirType::Struct { fields, .. } = self.mir.ty(*ty) {
                            let mut fnames = Vec::with_capacity(elements.len());
                            let mut child_vals = Vec::with_capacity(elements.len());
                            for (idx, (elem, field)) in
                                elements.iter().zip(fields.iter()).enumerate()
                            {
                                if field.bit_width.is_some() && field.name.is_none() {
                                    if !matches!(
                                        elem,
                                        ConstValue::Zero(_) | ConstValue::Int { value: 0, .. }
                                    ) {
                                        return Err(Error::Unsupported(
                                            "non-zero unnamed bit-field struct initializer cannot be raised losslessly"
                                                .to_string(),
                                        ));
                                    }
                                    continue;
                                }
                                fnames.push(*self.record_field_names.index(&(*ty, idx)));
                                child_vals.push(elem);
                            }
                            work.push(Work::FinishStruct(fnames));
                            for elem in child_vals.into_iter().rev() {
                                work.push(Work::Enter(elem));
                            }
                        } else {
                            work.push(Work::FinishArray(elements.len()));
                            for elem in elements.iter().rev() {
                                work.push(Work::Enter(elem));
                            }
                        }
                    }
                    ConstValue::Bytes(bytes) => {
                        if let Some(prefix) = bytes.strip_suffix(&[0])
                            && let Ok(text) = core::str::from_utf8(prefix)
                        {
                            let sym = self.hir.intern(text)?;
                            let node = self.hir.alloc(HirNode::StringLiteral(sym), span)?;
                            results.push(HirInit::Expr(node));
                        } else {
                            let mut entries = Vec::with_capacity(bytes.len());
                            for &b in bytes {
                                let node =
                                    self.hir.alloc(HirNode::IntLiteral(i128::from(b)), span)?;
                                entries.push(InitEntry {
                                    designators: Vec::new(),
                                    value: HirInit::Expr(node),
                                });
                            }
                            results.push(HirInit::List(entries));
                        }
                    }
                    ConstValue::Undef(_) => {
                        return Err(Error::Unsupported(
                            "undef constant initializer cannot be raised losslessly to HIR"
                                .to_string(),
                        ));
                    }
                    ConstValue::Zero(ty) => {
                        let init = if matches!(
                            self.mir.ty(*ty),
                            MirType::Array { .. } | MirType::Struct { .. } | MirType::Union { .. }
                        ) {
                            self.raise_zero_aggregate_init(*ty, span)?
                        } else {
                            HirInit::Expr(self.raise_const_expr(val, None, span)?)
                        };
                        results.push(init);
                    }
                    _ => {
                        results.push(HirInit::Expr(self.raise_const_expr(val, None, span)?));
                    }
                },
                Work::FinishSingleField(fname) => {
                    let value = results.pop().ok_or_else(|| {
                        Error::Bridge("missing raised union field initializer".to_string())
                    })?;
                    results.push(HirInit::List(vec![InitEntry {
                        designators: vec![stratum_hir::Designator::Field(fname)],
                        value,
                    }]));
                }
                Work::FinishStruct(fnames) => {
                    let split = results.len().checked_sub(fnames.len()).ok_or_else(|| {
                        Error::Bridge("missing raised struct field initializers".to_string())
                    })?;
                    let child_inits = results.split_off(split);
                    let entries = fnames
                        .into_iter()
                        .zip(child_inits)
                        .map(|(fname, value)| InitEntry {
                            designators: vec![stratum_hir::Designator::Field(fname)],
                            value,
                        })
                        .collect();
                    results.push(HirInit::List(entries));
                }
                Work::FinishArray(count) => {
                    let split = results.len().checked_sub(count).ok_or_else(|| {
                        Error::Bridge("missing raised array element initializers".to_string())
                    })?;
                    let child_inits = results.split_off(split);
                    let entries = child_inits
                        .into_iter()
                        .map(|value| InitEntry {
                            designators: Vec::new(),
                            value,
                        })
                        .collect();
                    results.push(HirInit::List(entries));
                }
            }
        }
        results
            .pop()
            .ok_or_else(|| Error::Bridge("missing raised constant initializer".to_string()))
    }

    fn raise_zero_aggregate_init(&mut self, ty: MirTypeId, span: Span) -> Result<HirInit> {
        if type_starts_with_zero_array(self.mir, ty) {
            return Ok(HirInit::List(Vec::new()));
        }
        let zero = self.hir.alloc(HirNode::IntLiteral(0), span)?;
        Ok(HirInit::List(vec![InitEntry {
            designators: Vec::new(),
            value: HirInit::Expr(zero),
        }]))
    }

    fn raise_float_inf(
        &mut self,
        kind: FloatKind,
        negative: bool,
        span: Span,
    ) -> Result<HirNodeId> {
        let (num_str, den_str) = match kind {
            FloatKind::F32 => ("1.0f", "0.0f"),
            FloatKind::F64 => ("1.0", "0.0"),
            FloatKind::F128 => ("1.0L", "0.0L"),
        };
        let num_sym = self.hir.intern(num_str)?;
        let den_sym = self.hir.intern(den_str)?;
        let one = self.hir.alloc(HirNode::FloatLiteral(num_sym), span)?;
        let lhs = if negative {
            self.hir.alloc(
                HirNode::Unary {
                    op: HirUnOp::Neg,
                    operand: one,
                },
                span,
            )?
        } else {
            one
        };
        let rhs = self.hir.alloc(HirNode::FloatLiteral(den_sym), span)?;
        Ok(self.hir.alloc(
            HirNode::Binary {
                op: HirBinOp::Div,
                lhs,
                rhs,
            },
            span,
        )?)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "raises every MIR ConstValue variant into an equivalent HIR expression"
    )]
    fn raise_const_expr(
        &mut self,
        val: &ConstValue,
        ssa_ty: Option<MirTypeId>,
        span: Span,
    ) -> Result<HirNodeId> {
        match val {
            ConstValue::Int { bits, value } => {
                if *bits == IntBits::I1 {
                    Ok(self.hir.alloc(HirNode::BoolLiteral(*value != 0), span)?)
                } else {
                    let sext = bits.sext(*value);
                    let node = self.hir.alloc(HirNode::IntLiteral(sext), span)?;
                    if *bits == IntBits::I64 {
                        self.hir.set_int_literal_type(node, true, IntWidth::W64);
                        self.hir.set_int_literal_rank(node, IntRank::LongLong);
                    } else if *bits == IntBits::I32 && self.target_int_width() == IntWidth::W16 {
                        self.hir.set_int_literal_type(node, true, IntWidth::W32);
                        self.hir.set_int_literal_rank(node, IntRank::Long);
                    }
                    Ok(node)
                }
            }
            ConstValue::Float32(bits) => {
                let v = f32::from_bits(*bits);
                if v.is_nan() {
                    return Err(Error::Unsupported(
                        "f32 NaN constant cannot be raised losslessly to HIR".to_string(),
                    ));
                }
                if v.is_infinite() {
                    return self.raise_float_inf(FloatKind::F32, v.is_sign_negative(), span);
                }
                let s = format_lossless_f32(v);
                let sym = self.hir.intern(&s)?;
                Ok(self.hir.alloc(HirNode::FloatLiteral(sym), span)?)
            }
            ConstValue::Float64(bits) => {
                let v = f64::from_bits(*bits);
                if v.is_nan() {
                    return Err(Error::Unsupported(
                        "f64 NaN constant cannot be raised losslessly to HIR".to_string(),
                    ));
                }
                if v.is_infinite() {
                    return self.raise_float_inf(FloatKind::F64, v.is_sign_negative(), span);
                }
                let s = format_lossless_f64(v);
                let sym = self.hir.intern(&s)?;
                Ok(self.hir.alloc(HirNode::FloatLiteral(sym), span)?)
            }
            ConstValue::Float128(bits) => {
                let f64_val = crate::lower_hir::f128_bits_to_f64(*bits);
                if f64_val.is_nan() || crate::lower_hir::f64_to_f128_bits(f64_val) != *bits {
                    return Err(Error::Unsupported(
                        "f128 constant cannot be raised losslessly to HIR".to_string(),
                    ));
                }
                if f64_val.is_infinite() {
                    return self.raise_float_inf(FloatKind::F128, f64_val.is_sign_negative(), span);
                }
                let s = format_lossless_f64(f64_val);
                let sym = self.hir.intern(&s)?;
                Ok(self.hir.alloc(HirNode::FloatLiteral(sym), span)?)
            }
            ConstValue::NullPtr => Ok(self.hir.alloc(HirNode::Nullptr, span)?),
            ConstValue::Undef(_) => Err(Error::Unsupported(
                "undef constant cannot be raised losslessly to HIR".to_string(),
            )),
            ConstValue::Zero(ty) => match self.mir.ty(*ty) {
                MirType::Ptr => Ok(self.hir.alloc(HirNode::Nullptr, span)?),
                MirType::Int(IntBits::I1) => {
                    Ok(self.hir.alloc(HirNode::BoolLiteral(false), span)?)
                }
                MirType::Float(FloatKind::F32) => {
                    let sym = self.hir.intern("0.0f")?;
                    Ok(self.hir.alloc(HirNode::FloatLiteral(sym), span)?)
                }
                MirType::Float(_) => {
                    let sym = self.hir.intern("0.0")?;
                    Ok(self.hir.alloc(HirNode::FloatLiteral(sym), span)?)
                }
                MirType::Array { .. } => {
                    let hty = self.raise_ssa_value_type(*ty)?;
                    let init = if type_starts_with_zero_array(self.mir, *ty) {
                        HirInit::List(Vec::new())
                    } else {
                        let inner = self.raise_zero_aggregate_init(*ty, span)?;
                        HirInit::List(vec![InitEntry {
                            designators: Vec::new(),
                            value: inner,
                        }])
                    };
                    Ok(self
                        .hir
                        .alloc(HirNode::CompoundLiteral { ty: hty, init }, span)?)
                }
                MirType::Struct { .. } | MirType::Union { .. } => {
                    let hty = self.raise_type(*ty, None)?;
                    let init = self.raise_zero_aggregate_init(*ty, span)?;
                    Ok(self
                        .hir
                        .alloc(HirNode::CompoundLiteral { ty: hty, init }, span)?)
                }
                _ => Ok(self.hir.alloc(HirNode::IntLiteral(0), span)?),
            },
            ConstValue::FuncAddr(fid) => {
                let name = self
                    .hir
                    .intern(self.mir.resolve(self.mir.func(*fid).name)?)?;
                let n = self.hir.alloc(HirNode::Name(name), span)?;
                Ok(self.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::AddressOf,
                        operand: n,
                    },
                    span,
                )?)
            }
            ConstValue::GlobalAddr { global, offset } => {
                let name = self
                    .hir
                    .intern(self.mir.resolve(self.mir.global(*global).name)?)?;
                let n = self.hir.alloc(HirNode::Name(name), span)?;
                let addr = self.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::AddressOf,
                        operand: n,
                    },
                    span,
                )?;
                if *offset == 0 {
                    Ok(addr)
                } else {
                    let i8_ty = self.alloc_int_type(true, IntWidth::W8)?;
                    let ptr_i8 = self.hir.alloc_type(HirType::Pointer(i8_ty))?;
                    let cast = self.hir.alloc(
                        HirNode::Cast {
                            ty: ptr_i8,
                            operand: addr,
                        },
                        span,
                    )?;
                    let off = self
                        .hir
                        .alloc(HirNode::IntLiteral(i128::from(*offset)), span)?;
                    Ok(self.hir.alloc(
                        HirNode::Binary {
                            op: HirBinOp::Add,
                            lhs: cast,
                            rhs: off,
                        },
                        span,
                    )?)
                }
            }
            ConstValue::Aggregate { ty, .. } | ConstValue::Union { ty, .. } => {
                let inner_init = self.raise_const_init(val, span)?;
                if matches!(self.mir.ty(*ty), MirType::Array { .. }) {
                    let hty = self.raise_ssa_value_type(*ty)?;
                    return Ok(self.hir.alloc(
                        HirNode::CompoundLiteral {
                            ty: hty,
                            init: HirInit::List(vec![InitEntry {
                                designators: Vec::new(),
                                value: inner_init,
                            }]),
                        },
                        span,
                    )?);
                }
                let hty = self.raise_type(*ty, None)?;
                Ok(self.hir.alloc(
                    HirNode::CompoundLiteral {
                        ty: hty,
                        init: inner_init,
                    },
                    span,
                )?)
            }
            ConstValue::Bytes(_) => {
                let arr_ty = ssa_ty.unwrap_or(MirTypeId::from_raw(0));
                let hty = self.raise_ssa_value_type(arr_ty)?;
                let inner = self.raise_const_init(val, span)?;
                Ok(self.hir.alloc(
                    HirNode::CompoundLiteral {
                        ty: hty,
                        init: HirInit::List(vec![InitEntry {
                            designators: Vec::new(),
                            value: inner,
                        }]),
                    },
                    span,
                )?)
            }
        }
    }
}

const MAX_STRUCTURED_CFG_DEPTH: usize = 64;

enum RegionContinuation {
    WhileBody {
        bid: BlockId,
        span: Span,
        exit_bb: BlockId,
    },
    BranchThen {
        bid: BlockId,
        span: Span,
        cond_expr: HirNodeId,
        block_stmts: Vec<HirNodeId>,
        else_target: BlockTarget,
        join: Option<BlockId>,
    },
    BranchElse {
        bid: BlockId,
        span: Span,
        cond_expr: HirNodeId,
        block_stmts: Vec<HirNodeId>,
        then_stmts: Vec<HirNodeId>,
        join: Option<BlockId>,
    },
}

struct RegionFrame {
    current: Option<BlockId>,
    stop_at: Option<BlockId>,
    active_loop: Option<(BlockId, BlockId)>,
    out: Vec<HirNodeId>,
    pending: Option<RegionContinuation>,
}

struct FnRaiser<'a, 'b> {
    parent: &'a mut MirRaiser<'b>,
    fid: FuncId,
    cfg: CfgAnalysis,
    loop_headers: HashMap<BlockId, crate::cfg::NaturalLoop>,
    always_label: HashSet<BlockId>,
    slot_names: HashMap<StackSlotId, HirSymbol>,
    val_names: HashMap<ValueId, HirSymbol>,
    block_labels: HashMap<BlockId, HirSymbol>,
    local_names: UniqueNames,
    emitted: HashSet<BlockId>,
}

impl<'a, 'b> FnRaiser<'a, 'b> {
    fn new(
        parent: &'a mut MirRaiser<'b>,
        fid: FuncId,
        entry: BlockId,
        params: &[Param],
    ) -> Result<Self> {
        let func = parent.mir.func(fid);
        let cfg = CfgAnalysis::compute(func);
        let mut loop_headers = HashMap::default();
        for l in cfg.natural_loops(func) {
            loop_headers.insert(l.header, l);
        }

        // Precompute every block that may receive a backward or multi-edge goto so no `goto`
        // ever references a missing label.
        let mut always_label = HashSet::default();
        if !cfg.preds.get(&entry).is_none_or(Vec::is_empty) {
            always_label.insert(entry);
        }
        for &bid in &cfg.rpo {
            if cfg.preds.get(&bid).is_some_and(|p| p.len() > 1) {
                always_label.insert(bid);
            }
            let term = func
                .block(bid)
                .terminator
                .as_ref()
                .unwrap_or(&Terminator::Unreachable);
            if matches!(term, Terminator::Switch { .. }) {
                term.for_each_target(|t| {
                    always_label.insert(t.block);
                });
            }
            let mut seen_succ = HashSet::default();
            term.for_each_target(|t| {
                if !seen_succ.insert(t.block) || cfg.dominates(t.block, bid) {
                    always_label.insert(t.block);
                }
            });
        }

        // Reserve all module global names, function names, and parameter names so local SSA vars
        // and stack slots never shadow module-level symbols.
        let mut local_names = UniqueNames::new();
        for (_, g) in parent.mir.globals() {
            local_names.reserve(parent.mir.resolve(g.name)?.to_string());
        }
        for (_, f) in parent.mir.funcs() {
            local_names.reserve(parent.mir.resolve(f.name)?.to_string());
        }
        for n in params.iter().filter_map(|p| p.name) {
            local_names.reserve(parent.hir.resolve(n)?.to_string());
        }

        let mut slot_names = HashMap::default();
        for (sid, slot) in &func.slots {
            let preferred = parent
                .mir
                .debug()
                .var_for_slot(fid, sid)
                .and_then(|v| parent.mir.resolve(v.name).ok())
                .or_else(|| slot.name.and_then(|s| parent.mir.resolve(s).ok()))
                .map_or_else(|| format!("__slot_{}", sid.raw()), ToString::to_string);
            let unique = local_names.alloc(preferred);
            slot_names.insert(sid, parent.hir.intern(&unique)?);
        }

        let mut val_names = HashMap::default();
        let entry_params = &func.block(entry).params;
        for (&vid, pname) in entry_params
            .iter()
            .zip(params.iter().filter_map(|p| p.name))
        {
            val_names.insert(vid, pname);
        }
        for &bid in &cfg.rpo {
            let bb = func.block(bid);
            for &vid in &bb.params {
                if !val_names.contains_key(&vid) {
                    let unique = local_names.alloc(format!("__v{}", vid.raw()));
                    val_names.insert(vid, parent.hir.intern(&unique)?);
                }
            }
            for &iid in &bb.insts {
                if let Some(vid) = func.inst(iid).result
                    && !val_names.contains_key(&vid)
                {
                    let unique = local_names.alloc(format!("__v{}", vid.raw()));
                    val_names.insert(vid, parent.hir.intern(&unique)?);
                }
            }
        }

        let mut block_labels = HashMap::default();
        for (bid, _) in &func.blocks {
            let lbl = parent.hir.intern(&format!("__bb_{}", bid.raw()))?;
            block_labels.insert(bid, lbl);
        }

        Ok(Self {
            parent,
            fid,
            cfg,
            loop_headers,
            always_label,
            slot_names,
            val_names,
            block_labels,
            local_names,
            emitted: HashSet::default(),
        })
    }

    fn raise_body(&mut self, entry: BlockId) -> Result<HirNodeId> {
        let span = self.parent.mir.func(self.fid).span;
        let mut stmts = Vec::new();

        // 1. Declare HIR local variables for stack slots and non-entry SSA values.
        let slots: Vec<(StackSlotId, MirTypeId, Span)> = self
            .parent
            .mir
            .func(self.fid)
            .slots
            .iter()
            .map(|(id, s)| (id, s.ty, s.span))
            .collect();
        for (sid, mty, sspan) in slots {
            let hint = self
                .parent
                .mir
                .debug()
                .var_for_slot(self.fid, sid)
                .and_then(|v| v.type_hint.clone());
            let hty = self.parent.raise_type(mty, hint.as_ref())?;
            let name = *self.slot_names.index(&sid);
            let decl = self.parent.hir.alloc(
                HirNode::Var {
                    name,
                    ty: hty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                sspan,
            )?;
            stmts.push(decl);
        }

        let entry_params: HashSet<ValueId> = self
            .parent
            .mir
            .func(self.fid)
            .block(entry)
            .params
            .iter()
            .copied()
            .collect();
        let mut seen_vals: HashSet<ValueId> = entry_params;
        let mut vals: Vec<(ValueId, MirTypeId)> = Vec::new();
        {
            let func = self.parent.mir.func(self.fid);
            for &bid in &self.cfg.rpo {
                let bb = func.block(bid);
                for &vid in &bb.params {
                    if seen_vals.insert(vid) {
                        vals.push((vid, func.value_ty(vid)));
                    }
                }
                for &iid in &bb.insts {
                    if let Some(vid) = func.inst(iid).result
                        && seen_vals.insert(vid)
                    {
                        vals.push((vid, func.value_ty(vid)));
                    }
                }
            }
        }
        for (vid, mty) in vals {
            let hty = self.parent.raise_ssa_value_type(mty)?;
            let name = *self.val_names.index(&vid);
            let decl = self.parent.hir.alloc(
                HirNode::Var {
                    name,
                    ty: hty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                span,
            )?;
            stmts.push(decl);
        }

        // 2. Emit structured CFG starting at entry block, then any remaining reachable blocks.
        self.emit_region(entry, None, None, &mut stmts)?;
        let rpo = self.cfg.rpo.clone();
        for bid in rpo {
            if !self.emitted.contains(&bid) {
                self.emit_region(bid, None, None, &mut stmts)?;
            }
        }

        Ok(self.parent.hir.alloc(HirNode::Block(stmts), span)?)
    }

    /// Iteratively emits structured HIR control flow (`while`, `if`/`else`, `switch`) with
    /// `Label`/`Goto` fallback when encountering irreducible blocks, shared blocks, or nesting
    /// beyond [`MAX_STRUCTURED_CFG_DEPTH`].
    #[expect(
        clippy::too_many_lines,
        reason = "structured CFG recovery matches while-loops, if-else diamonds, switches, and goto fallback cohesively on an explicit heap frame stack"
    )]
    fn emit_region(
        &mut self,
        start: BlockId,
        stop_at: Option<BlockId>,
        active_loop: Option<(BlockId, BlockId)>,
        out: &mut Vec<HirNodeId>,
    ) -> Result<()> {
        let mut frames = vec![RegionFrame {
            current: Some(start),
            stop_at,
            active_loop,
            out: core::mem::take(out),
            pending: None,
        }];

        while let Some((next_bid, stop_at, active_loop)) = frames
            .last_mut()
            .map(|frame| (frame.current.take(), frame.stop_at, frame.active_loop))
        {
            let Some(bid) = next_bid else {
                let Some(finished) = frames.pop() else {
                    break;
                };
                let Some(parent) = frames.last_mut() else {
                    *out = finished.out;
                    break;
                };
                let Some(cont) = parent.pending.take() else {
                    parent.out.extend(finished.out);
                    continue;
                };
                match cont {
                    RegionContinuation::WhileBody { bid, span, exit_bb } => {
                        let true_lit = self.parent.hir.alloc(HirNode::BoolLiteral(true), span)?;
                        let body_blk = self.parent.hir.alloc(HirNode::Block(finished.out), span)?;
                        let while_node = self.parent.hir.alloc(
                            HirNode::While {
                                cond: true_lit,
                                body: body_blk,
                            },
                            span,
                        )?;
                        self.push_labeled_if_needed(bid, while_node, span, &mut parent.out)?;

                        if parent
                            .active_loop
                            .is_some_and(|(outer_hdr, _)| exit_bb == outer_hdr)
                        {
                            parent
                                .out
                                .push(self.parent.hir.alloc(HirNode::Continue, span)?);
                            parent.current = None;
                        } else if Some(exit_bb) == parent.stop_at {
                            parent.current = None;
                        } else if !self.emitted.contains(&exit_bb)
                            && self.cfg.preds.get(&exit_bb).is_some_and(|ps| {
                                ps.iter()
                                    .all(|p| self.loop_headers.index(&bid).body.contains(p))
                            })
                        {
                            parent.current = Some(exit_bb);
                        } else {
                            self.emit_goto(exit_bb, &mut parent.out)?;
                            parent.current = None;
                        }
                    }
                    RegionContinuation::BranchThen {
                        bid,
                        span,
                        cond_expr,
                        block_stmts,
                        else_target,
                        join,
                    } => {
                        let then_stmts = finished.out;
                        let mut else_stmts = Vec::new();
                        self.emit_edge_args(&else_target, span, &mut else_stmts)?;
                        let parent_stop = parent.stop_at;
                        let parent_loop = parent.active_loop;
                        let arm_join = join.or(parent_stop);
                        let parent_depth = frames.len().saturating_sub(1);
                        if self.try_inline_branch_arm(
                            else_target.block,
                            arm_join,
                            parent_loop,
                            parent_depth,
                            &mut else_stmts,
                        )? {
                            if let Some(p) = frames.last_mut() {
                                p.pending = Some(RegionContinuation::BranchElse {
                                    bid,
                                    span,
                                    cond_expr,
                                    block_stmts,
                                    then_stmts,
                                    join,
                                });
                            }
                            frames.push(RegionFrame {
                                current: Some(else_target.block),
                                stop_at: arm_join,
                                active_loop: parent_loop,
                                out: else_stmts,
                                pending: None,
                            });
                        } else if let Some(p) = frames.last_mut() {
                            self.finish_branch_node(
                                bid,
                                span,
                                cond_expr,
                                block_stmts,
                                then_stmts,
                                else_stmts,
                                join,
                                p,
                            )?;
                        }
                    }
                    RegionContinuation::BranchElse {
                        bid,
                        span,
                        cond_expr,
                        block_stmts,
                        then_stmts,
                        join,
                    } => {
                        let else_stmts = finished.out;
                        self.finish_branch_node(
                            bid,
                            span,
                            cond_expr,
                            block_stmts,
                            then_stmts,
                            else_stmts,
                            join,
                            parent,
                        )?;
                    }
                }
                continue;
            };

            let depth = frames.len().saturating_sub(1);
            if Some(bid) == stop_at {
                continue;
            }
            if !self.emitted.insert(bid) {
                if let Some(frame) = frames.last_mut() {
                    self.emit_goto(bid, &mut frame.out)?;
                }
                continue;
            }

            let span = self.parent.mir.func(self.fid).block(bid).span;
            if depth < MAX_STRUCTURED_CFG_DEPTH
                && self.is_reducible_while_header(bid)
                && let Some((cond_val, body_target, exit_target, swap_cond)) =
                    self.match_while_header(bid)
            {
                let mut loop_body = Vec::new();
                self.emit_block_insts(bid, &mut loop_body)?;
                let mut cond_expr = self.val_ref(cond_val, span)?;
                if !swap_cond {
                    cond_expr = self.parent.hir.alloc(
                        HirNode::Unary {
                            op: HirUnOp::Not,
                            operand: cond_expr,
                        },
                        span,
                    )?;
                }
                let mut exit_stmts = Vec::new();
                self.emit_edge_args(&exit_target, span, &mut exit_stmts)?;
                exit_stmts.push(self.parent.hir.alloc(HirNode::Break, span)?);
                let exit_blk = self.parent.hir.alloc(HirNode::Block(exit_stmts), span)?;
                let exit_if = self.parent.hir.alloc(
                    HirNode::Conditional {
                        cond: cond_expr,
                        then_block: exit_blk,
                        else_block: None,
                    },
                    span,
                )?;
                loop_body.push(exit_if);
                self.emit_edge_args(&body_target, span, &mut loop_body)?;
                if let Some(frame) = frames.last_mut() {
                    frame.pending = Some(RegionContinuation::WhileBody {
                        bid,
                        span,
                        exit_bb: exit_target.block,
                    });
                }
                frames.push(RegionFrame {
                    current: Some(body_target.block),
                    stop_at: Some(bid),
                    active_loop: Some((bid, exit_target.block)),
                    out: loop_body,
                    pending: None,
                });
                continue;
            }

            let mut block_stmts = Vec::new();
            self.emit_block_insts(bid, &mut block_stmts)?;
            let term = self
                .parent
                .mir
                .func(self.fid)
                .block(bid)
                .terminator
                .clone()
                .unwrap_or(Terminator::Unreachable);
            let mut next_block = None;

            match term {
                Terminator::Jump(target) => {
                    self.emit_edge_args(&target, span, &mut block_stmts)?;
                    if active_loop.is_some_and(|(hdr, _)| target.block == hdr) {
                        block_stmts.push(self.parent.hir.alloc(HirNode::Continue, span)?);
                    } else if Some(target.block) != stop_at {
                        if !self.emitted.contains(&target.block)
                            && self
                                .cfg
                                .preds
                                .get(&target.block)
                                .is_some_and(|p| p.len() == 1)
                        {
                            next_block = Some(target.block);
                        } else {
                            self.emit_goto(target.block, &mut block_stmts)?;
                        }
                    }
                }
                Terminator::Branch {
                    cond,
                    then_target,
                    else_target,
                } => {
                    let join = self.find_diamond_join(bid, then_target.block, else_target.block);
                    let cond_expr = self.val_ref(cond, span)?;
                    let mut then_stmts = Vec::new();
                    self.emit_edge_args(&then_target, span, &mut then_stmts)?;
                    let arm_join = join.or(stop_at);
                    if self.try_inline_branch_arm(
                        then_target.block,
                        arm_join,
                        active_loop,
                        depth,
                        &mut then_stmts,
                    )? {
                        if let Some(frame) = frames.last_mut() {
                            frame.pending = Some(RegionContinuation::BranchThen {
                                bid,
                                span,
                                cond_expr,
                                block_stmts,
                                else_target,
                                join,
                            });
                        }
                        frames.push(RegionFrame {
                            current: Some(then_target.block),
                            stop_at: arm_join,
                            active_loop,
                            out: then_stmts,
                            pending: None,
                        });
                        continue;
                    }
                    let mut else_stmts = Vec::new();
                    self.emit_edge_args(&else_target, span, &mut else_stmts)?;
                    if self.try_inline_branch_arm(
                        else_target.block,
                        arm_join,
                        active_loop,
                        depth,
                        &mut else_stmts,
                    )? {
                        if let Some(frame) = frames.last_mut() {
                            frame.pending = Some(RegionContinuation::BranchElse {
                                bid,
                                span,
                                cond_expr,
                                block_stmts,
                                then_stmts,
                                join,
                            });
                        }
                        frames.push(RegionFrame {
                            current: Some(else_target.block),
                            stop_at: arm_join,
                            active_loop,
                            out: else_stmts,
                            pending: None,
                        });
                        continue;
                    }
                    if let Some(frame) = frames.last_mut() {
                        self.finish_branch_node(
                            bid,
                            span,
                            cond_expr,
                            block_stmts,
                            then_stmts,
                            else_stmts,
                            join,
                            frame,
                        )?;
                    }
                    continue;
                }
                Terminator::Switch {
                    scrutinee,
                    default,
                    cases,
                } => {
                    let scrut_mty = self.parent.mir.func(self.fid).value_ty(scrutinee);
                    let raw_scrut = self.val_ref(scrutinee, span)?;
                    // Cast scrutinee to unsigned so narrow integers (`i8`/`i16`) zero-extend
                    // during HIR switch promotion, matching MIR's unsigned case keys.
                    let scrut = self.cast_int_sign(raw_scrut, scrut_mty, false, span)?;
                    let scrut_is_64 = matches!(
                        self.parent.mir.ty(scrut_mty),
                        MirType::Int(bits) if bits.bits() > 32
                    );
                    let mut sw_items = Vec::new();
                    for (key, target) in &cases {
                        let key_expr = self.parent.hir.alloc(
                            HirNode::IntLiteral(
                                #[expect(
                                    clippy::cast_possible_wrap,
                                    reason = "switch case keys use two's-complement representation"
                                )]
                                (*key as i128),
                            ),
                            span,
                        )?;
                        if scrut_is_64 {
                            self.parent
                                .hir
                                .set_int_literal_type(key_expr, false, IntWidth::W64);
                            self.parent
                                .hir
                                .set_int_literal_rank(key_expr, IntRank::LongLong);
                        } else {
                            let rank = self.parent.int_rank_for_width(IntWidth::W32);
                            self.parent
                                .hir
                                .set_int_literal_type(key_expr, false, IntWidth::W32);
                            self.parent.hir.set_int_literal_rank(key_expr, rank);
                        }
                        let mut arm = Vec::new();
                        self.emit_edge_args(target, span, &mut arm)?;
                        self.emit_goto(target.block, &mut arm)?;
                        let arm_blk = self.parent.hir.alloc(HirNode::Block(arm), span)?;
                        sw_items.push(self.parent.hir.alloc(
                            HirNode::Case {
                                value: key_expr,
                                body: arm_blk,
                            },
                            span,
                        )?);
                    }
                    let mut def_arm = Vec::new();
                    self.emit_edge_args(&default, span, &mut def_arm)?;
                    self.emit_goto(default.block, &mut def_arm)?;
                    let def_blk = self.parent.hir.alloc(HirNode::Block(def_arm), span)?;
                    sw_items.push(
                        self.parent
                            .hir
                            .alloc(HirNode::Default { body: def_blk }, span)?,
                    );
                    let sw_body = self.parent.hir.alloc(HirNode::Block(sw_items), span)?;
                    let sw = self.parent.hir.alloc(
                        HirNode::Switch {
                            scrutinee: scrut,
                            body: sw_body,
                        },
                        span,
                    )?;
                    block_stmts.push(sw);
                }
                Terminator::Return(val) => {
                    let expr = match val {
                        Some(v) => Some(self.val_ref(v, span)?),
                        None => None,
                    };
                    block_stmts.push(self.parent.hir.alloc(HirNode::Return(expr), span)?);
                }
                Terminator::ReturnCall { callee, args } => {
                    let call_expr = self.raise_call_expr(callee, &args, span)?;
                    self.parent.hir.mark_tail_call(call_expr);
                    let is_void = matches!(
                        self.parent.mir.ty(self.callee_ret_ty(callee)),
                        MirType::Void
                    );
                    if is_void {
                        block_stmts.push(
                            self.parent
                                .hir
                                .alloc(HirNode::ExprStmt(Some(call_expr)), span)?,
                        );
                        block_stmts.push(self.parent.hir.alloc(HirNode::Return(None), span)?);
                    } else {
                        block_stmts.push(
                            self.parent
                                .hir
                                .alloc(HirNode::Return(Some(call_expr)), span)?,
                        );
                    }
                }
                Terminator::Trap { .. }
                | Terminator::Unreachable
                | Terminator::Invoke { .. }
                | Terminator::Resume { .. }
                | Terminator::Throw { .. } => {
                    return Err(Error::Unsupported(
                        "reachable trap/unreachable terminator has no lossless HIR representation"
                            .to_string(),
                    ));
                }
            }

            let stmt_block = if block_stmts.len() == 1 {
                *block_stmts.index(0)
            } else {
                self.parent.hir.alloc(HirNode::Block(block_stmts), span)?
            };
            if let Some(frame) = frames.last_mut() {
                self.push_labeled_if_needed(bid, stmt_block, span, &mut frame.out)?;
                frame.current = next_block;
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "assembles a Conditional HIR node from raised branch arms and schedules its join block"
    )]
    fn finish_branch_node(
        &mut self,
        bid: BlockId,
        span: Span,
        cond_expr: HirNodeId,
        mut block_stmts: Vec<HirNodeId>,
        then_stmts: Vec<HirNodeId>,
        else_stmts: Vec<HirNodeId>,
        join: Option<BlockId>,
        frame: &mut RegionFrame,
    ) -> Result<()> {
        let then_blk = self.parent.hir.alloc(HirNode::Block(then_stmts), span)?;
        let else_blk = if else_stmts.is_empty() {
            None
        } else {
            Some(self.parent.hir.alloc(HirNode::Block(else_stmts), span)?)
        };
        let if_node = self.parent.hir.alloc(
            HirNode::Conditional {
                cond: cond_expr,
                then_block: then_blk,
                else_block: else_blk,
            },
            span,
        )?;
        block_stmts.push(if_node);
        let mut next_block = None;
        if let Some(j) = join
            && Some(j) != frame.stop_at
        {
            if self.emitted.contains(&j) {
                self.emit_goto(j, &mut block_stmts)?;
            } else {
                next_block = Some(j);
            }
        }
        let stmt_block = if block_stmts.len() == 1 {
            *block_stmts.index(0)
        } else {
            self.parent.hir.alloc(HirNode::Block(block_stmts), span)?
        };
        self.push_labeled_if_needed(bid, stmt_block, span, &mut frame.out)?;
        frame.current = next_block;
        Ok(())
    }

    /// Handles a branch arm directly (`break`, `continue`, fallthrough to `join`, or `goto`),
    /// returning `Ok(false)`. Returns `Ok(true)` when the caller should push a nested
    /// [`RegionFrame`] starting at `target`.
    fn try_inline_branch_arm(
        &mut self,
        target: BlockId,
        join: Option<BlockId>,
        active_loop: Option<(BlockId, BlockId)>,
        depth: usize,
        arm_out: &mut Vec<HirNodeId>,
    ) -> Result<bool> {
        if let Some((hdr, exit)) = active_loop {
            let span = self.parent.mir.func(self.fid).block(target).span;
            if target == exit {
                arm_out.push(self.parent.hir.alloc(HirNode::Break, span)?);
                return Ok(false);
            }
            if target == hdr {
                arm_out.push(self.parent.hir.alloc(HirNode::Continue, span)?);
                return Ok(false);
            }
        }
        if Some(target) == join {
            return Ok(false);
        }
        if depth < MAX_STRUCTURED_CFG_DEPTH
            && !self.emitted.contains(&target)
            && self.cfg.preds.get(&target).is_some_and(|p| p.len() == 1)
        {
            Ok(true)
        } else {
            self.emit_goto(target, arm_out)?;
            Ok(false)
        }
    }

    fn is_reducible_while_header(&self, bid: BlockId) -> bool {
        self.loop_headers
            .get(&bid)
            .is_some_and(|lp| lp.exits.len() == 1)
    }

    fn match_while_header(
        &self,
        bid: BlockId,
    ) -> Option<(ValueId, BlockTarget, BlockTarget, bool)> {
        let lp = self.loop_headers.index(&bid);
        let Some(Terminator::Branch {
            cond,
            then_target,
            else_target,
        }) = self
            .parent
            .mir
            .func(self.fid)
            .block(bid)
            .terminator
            .as_ref()
        else {
            return None;
        };
        let then_in = lp.body.contains(&then_target.block);
        let else_in = lp.body.contains(&else_target.block);
        match (then_in, else_in) {
            (true, false) => Some((*cond, then_target.clone(), else_target.clone(), false)),
            (false, true) => Some((*cond, else_target.clone(), then_target.clone(), true)),
            _ => None,
        }
    }

    fn find_diamond_join(
        &self,
        bid: BlockId,
        then_bb: BlockId,
        else_bb: BlockId,
    ) -> Option<BlockId> {
        if then_bb == else_bb {
            return None;
        }
        let valid_join = |join: BlockId| -> bool {
            !self.emitted.contains(&join) && self.cfg.strictly_dominates(bid, join)
        };
        let func = self.parent.mir.func(self.fid);
        let then_succs = func
            .block(then_bb)
            .terminator
            .as_ref()
            .map_or_else(Vec::new, Terminator::successors);
        if then_succs.as_slice() == [else_bb] && valid_join(else_bb) {
            return Some(else_bb);
        }
        let else_succs = func
            .block(else_bb)
            .terminator
            .as_ref()
            .map_or_else(Vec::new, Terminator::successors);
        if else_succs.as_slice() == [then_bb] && valid_join(then_bb) {
            return Some(then_bb);
        }
        if then_succs.len() == 1
            && else_succs.len() == 1
            && then_succs.first() == else_succs.first()
        {
            let join = *then_succs.index(0);
            if valid_join(join) {
                return Some(join);
            }
        }
        None
    }

    fn emit_goto(&mut self, target: BlockId, out: &mut Vec<HirNodeId>) -> Result<()> {
        self.always_label.insert(target);
        let lbl = *self.block_labels.index(&target);
        let span = self.parent.mir.func(self.fid).block(target).span;
        out.push(self.parent.hir.alloc(HirNode::Goto(lbl), span)?);
        Ok(())
    }

    fn push_labeled_if_needed(
        &mut self,
        bid: BlockId,
        stmt: HirNodeId,
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> Result<()> {
        if self.always_label.contains(&bid) {
            let lbl = *self.block_labels.index(&bid);
            let labeled = self.parent.hir.alloc(
                HirNode::Label {
                    name: lbl,
                    body: stmt,
                },
                span,
            )?;
            out.push(labeled);
        } else {
            out.push(stmt);
        }
        Ok(())
    }

    fn emit_edge_args(
        &mut self,
        target: &BlockTarget,
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> Result<()> {
        if target.args.is_empty() {
            return Ok(());
        }
        let dest_params = self
            .parent
            .mir
            .func(self.fid)
            .block(target.block)
            .params
            .clone();
        if target.args.len() == 1 {
            let param_vid = *dest_params.index(0);
            let arg_vid = *target.args.index(0);
            if param_vid != arg_vid {
                let lhs = self.val_ref(param_vid, span)?;
                let rhs = self.val_ref(arg_vid, span)?;
                let assign = self.parent.hir.alloc(
                    HirNode::Assign {
                        op: None,
                        target: lhs,
                        value: rhs,
                    },
                    span,
                )?;
                out.push(
                    self.parent
                        .hir
                        .alloc(HirNode::ExprStmt(Some(assign)), span)?,
                );
            }
            return Ok(());
        }

        // Parallel-copy safe lowering: snapshot all source values into fresh temporaries first so
        // cyclic swaps such as `jump bb(b, a)` never clobber an operand before it is read.
        let mut tmps: Vec<(ValueId, HirSymbol)> = Vec::with_capacity(target.args.len());
        for (&param_vid, &arg_vid) in dest_params.iter().zip(target.args.iter()) {
            let mty = self.parent.mir.func(self.fid).value_ty(param_vid);
            let hty = self.parent.raise_ssa_value_type(mty)?;
            let tmp_str = self.local_names.alloc("__edge_tmp".to_string());
            let tmp_sym = self.parent.hir.intern(&tmp_str)?;
            let rhs = self.val_ref(arg_vid, span)?;
            let decl = self.parent.hir.alloc(
                HirNode::Var {
                    name: tmp_sym,
                    ty: hty,
                    flags: DeclFlags::default(),
                    init: Some(HirInit::Expr(rhs)),
                },
                span,
            )?;
            out.push(decl);
            tmps.push((param_vid, tmp_sym));
        }
        for (param_vid, tmp_sym) in tmps {
            let lhs = self.val_ref(param_vid, span)?;
            let rhs = self.parent.hir.alloc(HirNode::Name(tmp_sym), span)?;
            let assign = self.parent.hir.alloc(
                HirNode::Assign {
                    op: None,
                    target: lhs,
                    value: rhs,
                },
                span,
            )?;
            out.push(
                self.parent
                    .hir
                    .alloc(HirNode::ExprStmt(Some(assign)), span)?,
            );
        }
        Ok(())
    }

    fn emit_block_insts(&mut self, bid: BlockId, out: &mut Vec<HirNodeId>) -> Result<()> {
        let len = self.parent.mir.func(self.fid).block(bid).insts.len();
        for idx in 0..len {
            let iid = *self.parent.mir.func(self.fid).block(bid).insts.index(idx);
            let inst = self.parent.mir.func(self.fid).inst(iid).clone();
            self.raise_inst(&inst.kind, inst.result, inst.span, out)?;
        }
        Ok(())
    }

    fn assign_val(
        &mut self,
        res: ValueId,
        expr: HirNodeId,
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> Result<()> {
        let lhs = self.val_ref(res, span)?;
        let assign = self.parent.hir.alloc(
            HirNode::Assign {
                op: None,
                target: lhs,
                value: expr,
            },
            span,
        )?;
        out.push(
            self.parent
                .hir
                .alloc(HirNode::ExprStmt(Some(assign)), span)?,
        );
        Ok(())
    }

    fn val_ref(&mut self, vid: ValueId, span: Span) -> Result<HirNodeId> {
        let sym = *self.val_names.index(&vid);
        Ok(self.parent.hir.alloc(HirNode::Name(sym), span)?)
    }

    fn cast_int_sign(
        &mut self,
        expr: HirNodeId,
        mty: MirTypeId,
        signed: bool,
        span: Span,
    ) -> Result<HirNodeId> {
        if let MirType::Int(bits) = *self.parent.mir.ty(mty) {
            if bits == IntBits::I1 {
                if signed {
                    let neg_one = self.parent.hir.alloc(HirNode::IntLiteral(-1), span)?;
                    let zero = self.parent.hir.alloc(HirNode::IntLiteral(0), span)?;
                    return Ok(self.parent.hir.alloc(
                        HirNode::Ternary {
                            cond: expr,
                            then_expr: neg_one,
                            else_expr: zero,
                        },
                        span,
                    )?);
                }
                return Ok(expr);
            }
            let ty = self
                .parent
                .alloc_int_type(signed, hir_width_from_bits(bits))?;
            return Ok(self
                .parent
                .hir
                .alloc(HirNode::Cast { ty, operand: expr }, span)?);
        }
        Ok(expr)
    }

    fn cast_int_unsigned_wrapping(
        &mut self,
        expr: HirNodeId,
        mty: MirTypeId,
        span: Span,
    ) -> Result<HirNodeId> {
        if let MirType::Int(bits) = *self.parent.mir.ty(mty)
            && bits != IntBits::I1
        {
            let w = hir_width_from_bits(bits);
            let int_w = self.parent.target_int_width();
            let wrap_w = if w.bits() < int_w.bits() { int_w } else { w };
            let ty = self.parent.alloc_int_type(false, wrap_w)?;
            return Ok(self
                .parent
                .hir
                .alloc(HirNode::Cast { ty, operand: expr }, span)?);
        }
        Ok(expr)
    }

    fn raise_signed_int_const(
        &mut self,
        bits: IntBits,
        value: u128,
        mty: MirTypeId,
        span: Span,
    ) -> Result<HirNodeId> {
        let lit =
            self.parent
                .raise_const_expr(&ConstValue::Int { bits, value }, Some(mty), span)?;
        self.cast_int_sign(lit, mty, true, span)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "instruction raising maps every HIR-compatible MIR instruction variant"
    )]
    fn raise_inst(
        &mut self,
        kind: &InstKind,
        result: Option<ValueId>,
        span: Span,
        out: &mut Vec<HirNodeId>,
    ) -> Result<()> {
        let res_id = result.unwrap_or(ValueId::from_raw(0));
        match kind {
            InstKind::Const(c) => {
                let ssa_ty = result.map(|r| self.parent.mir.func(self.fid).value_ty(r));
                let e = self.parent.raise_const_expr(c, ssa_ty, span)?;
                self.assign_val(res_id, e, span, out)?;
            }
            InstKind::Copy(v) => {
                let e = self.val_ref(*v, span)?;
                self.assign_val(res_id, e, span, out)?;
            }
            InstKind::Binary { op, lhs, rhs } => {
                let mty = self.parent.mir.func(self.fid).value_ty(*lhs);
                let mut l = self.val_ref(*lhs, span)?;
                let mut r = self.val_ref(*rhs, span)?;
                if *self.parent.mir.ty(mty) == MirType::Int(IntBits::I1) {
                    let expr = match op {
                        BinOp::Shl | BinOp::LShr | BinOp::AShr => l,
                        _ => {
                            let hop = match op {
                                BinOp::Mul | BinOp::And => HirBinOp::BitAnd,
                                BinOp::Or => HirBinOp::BitOr,
                                BinOp::SDiv | BinOp::UDiv => HirBinOp::Div,
                                BinOp::SRem | BinOp::URem => HirBinOp::Rem,
                                _ => HirBinOp::BitXor,
                            };
                            self.parent.hir.alloc(
                                HirNode::Binary {
                                    op: hop,
                                    lhs: l,
                                    rhs: r,
                                },
                                span,
                            )?
                        }
                    };
                    self.assign_val(res_id, expr, span, out)?;
                    return Ok(());
                }
                if matches!(op, BinOp::Add | BinOp::Sub | BinOp::Mul) {
                    l = self.cast_int_unsigned_wrapping(l, mty, span)?;
                    r = self.cast_int_unsigned_wrapping(r, mty, span)?;
                } else if *op == BinOp::Shl {
                    l = self.cast_int_unsigned_wrapping(l, mty, span)?;
                } else if matches!(op, BinOp::UDiv | BinOp::URem | BinOp::LShr) {
                    l = self.cast_int_sign(l, mty, false, span)?;
                    r = self.cast_int_sign(r, mty, false, span)?;
                } else if matches!(op, BinOp::SDiv | BinOp::SRem | BinOp::AShr) {
                    l = self.cast_int_sign(l, mty, true, span)?;
                    r = self.cast_int_sign(r, mty, true, span)?;
                }
                if matches!(op, BinOp::SDiv | BinOp::SRem)
                    && let MirType::Int(ibits) = *self.parent.mir.ty(mty)
                    && u32::from(ibits.bits()) >= self.parent.target_int_width().bits()
                {
                    let min_bits = 1_u128 << (ibits.bits() - 1);
                    let min_lit = self.raise_signed_int_const(ibits, min_bits, mty, span)?;
                    let neg_one = self.raise_signed_int_const(ibits, ibits.mask(), mty, span)?;
                    let l_is_min = self.parent.hir.alloc(
                        HirNode::Binary {
                            op: HirBinOp::Eq,
                            lhs: l,
                            rhs: min_lit,
                        },
                        span,
                    )?;
                    let r_is_neg_one = self.parent.hir.alloc(
                        HirNode::Binary {
                            op: HirBinOp::Eq,
                            lhs: r,
                            rhs: neg_one,
                        },
                        span,
                    )?;
                    let is_overflow = self.parent.hir.alloc(
                        HirNode::Binary {
                            op: HirBinOp::LogicalAnd,
                            lhs: l_is_min,
                            rhs: r_is_neg_one,
                        },
                        span,
                    )?;
                    let overflow_val = if *op == BinOp::SDiv {
                        self.raise_signed_int_const(ibits, min_bits, mty, span)?
                    } else {
                        self.raise_signed_int_const(ibits, 0, mty, span)?
                    };
                    let l2 = self.val_ref(*lhs, span)?;
                    let l2 = self.cast_int_sign(l2, mty, true, span)?;
                    let r2 = self.val_ref(*rhs, span)?;
                    let r2 = self.cast_int_sign(r2, mty, true, span)?;
                    let normal = self.parent.hir.alloc(
                        HirNode::Binary {
                            op: if *op == BinOp::SDiv {
                                HirBinOp::Div
                            } else {
                                HirBinOp::Rem
                            },
                            lhs: l2,
                            rhs: r2,
                        },
                        span,
                    )?;
                    let guarded = self.parent.hir.alloc(
                        HirNode::Ternary {
                            cond: is_overflow,
                            then_expr: overflow_val,
                            else_expr: normal,
                        },
                        span,
                    )?;
                    self.assign_val(res_id, guarded, span, out)?;
                    return Ok(());
                }
                if let (BinOp::Shl | BinOp::LShr | BinOp::AShr, &MirType::Int(ibits)) =
                    (op, self.parent.mir.ty(mty))
                {
                    let mask = self
                        .parent
                        .hir
                        .alloc(HirNode::IntLiteral(i128::from(ibits.bits() - 1)), span)?;
                    r = self.parent.hir.alloc(
                        HirNode::Binary {
                            op: HirBinOp::BitAnd,
                            lhs: r,
                            rhs: mask,
                        },
                        span,
                    )?;
                }
                let hop = match op {
                    BinOp::Add | BinOp::FAdd => HirBinOp::Add,
                    BinOp::Sub | BinOp::FSub => HirBinOp::Sub,
                    BinOp::Mul | BinOp::FMul => HirBinOp::Mul,
                    BinOp::SDiv | BinOp::UDiv | BinOp::FDiv => HirBinOp::Div,
                    BinOp::SRem | BinOp::URem => HirBinOp::Rem,
                    BinOp::FRem => {
                        return Err(Error::Unsupported(
                            "floating-point remainder (`frem`) has no representation in HIR"
                                .to_string(),
                        ));
                    }
                    BinOp::And => HirBinOp::BitAnd,
                    BinOp::Or => HirBinOp::BitOr,
                    BinOp::Xor => HirBinOp::BitXor,
                    BinOp::Shl => HirBinOp::Shl,
                    BinOp::LShr | BinOp::AShr => HirBinOp::Shr,
                };
                let expr = self.parent.hir.alloc(
                    HirNode::Binary {
                        op: hop,
                        lhs: l,
                        rhs: r,
                    },
                    span,
                )?;
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::Unary { op, operand } => {
                let mty = self.parent.mir.func(self.fid).value_ty(*operand);
                let mut o = self.val_ref(*operand, span)?;
                if *self.parent.mir.ty(mty) == MirType::Int(IntBits::I1) {
                    let expr = match op {
                        UnOp::Neg | UnOp::FNeg => o,
                        UnOp::Not => self.parent.hir.alloc(
                            HirNode::Unary {
                                op: HirUnOp::Not,
                                operand: o,
                            },
                            span,
                        )?,
                    };
                    self.assign_val(res_id, expr, span, out)?;
                    return Ok(());
                }
                if *op == UnOp::Neg {
                    o = self.cast_int_unsigned_wrapping(o, mty, span)?;
                }
                let hop = match op {
                    UnOp::Neg | UnOp::FNeg => HirUnOp::Neg,
                    UnOp::Not => HirUnOp::BitNot,
                };
                let expr = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: hop,
                        operand: o,
                    },
                    span,
                )?;
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::Cmp { op, lhs, rhs } => {
                let mty = self.parent.mir.func(self.fid).value_ty(*lhs);
                let mut l = self.val_ref(*lhs, span)?;
                let mut r = self.val_ref(*rhs, span)?;
                if matches!(self.parent.mir.ty(mty), MirType::Ptr) {
                    if matches!(
                        op,
                        CmpOp::Eq
                            | CmpOp::Ne
                            | CmpOp::ULt
                            | CmpOp::ULe
                            | CmpOp::UGt
                            | CmpOp::UGe
                            | CmpOp::SLt
                            | CmpOp::SLe
                            | CmpOp::SGt
                            | CmpOp::SGe
                    ) {
                        let void_ty = self.parent.hir.alloc_type(HirType::Void)?;
                        let void_ptr = self.parent.hir.alloc_type(HirType::Pointer(void_ty))?;
                        l = self.parent.hir.alloc(
                            HirNode::Cast {
                                ty: void_ptr,
                                operand: l,
                            },
                            span,
                        )?;
                        r = self.parent.hir.alloc(
                            HirNode::Cast {
                                ty: void_ptr,
                                operand: r,
                            },
                            span,
                        )?;
                    }
                } else if matches!(
                    op,
                    CmpOp::Eq | CmpOp::Ne | CmpOp::ULt | CmpOp::ULe | CmpOp::UGt | CmpOp::UGe
                ) {
                    l = self.cast_int_sign(l, mty, false, span)?;
                    r = self.cast_int_sign(r, mty, false, span)?;
                } else if matches!(op, CmpOp::SLt | CmpOp::SLe | CmpOp::SGt | CmpOp::SGe) {
                    l = self.cast_int_sign(l, mty, true, span)?;
                    r = self.cast_int_sign(r, mty, true, span)?;
                }
                let expr = self.raise_cmp_expr(*op, l, r, span)?;
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::Select {
                cond,
                then_val,
                else_val,
            } => {
                let c = self.val_ref(*cond, span)?;
                let mut t = self.val_ref(*then_val, span)?;
                let mut e = self.val_ref(*else_val, span)?;
                let val_mty = self.parent.mir.func(self.fid).value_ty(*then_val);
                if matches!(self.parent.mir.ty(val_mty), MirType::Ptr) {
                    let void_ty = self.parent.hir.alloc_type(HirType::Void)?;
                    let void_ptr = self.parent.hir.alloc_type(HirType::Pointer(void_ty))?;
                    t = self.parent.hir.alloc(
                        HirNode::Cast {
                            ty: void_ptr,
                            operand: t,
                        },
                        span,
                    )?;
                    e = self.parent.hir.alloc(
                        HirNode::Cast {
                            ty: void_ptr,
                            operand: e,
                        },
                        span,
                    )?;
                }
                let expr = self.parent.hir.alloc(
                    HirNode::Ternary {
                        cond: c,
                        then_expr: t,
                        else_expr: e,
                    },
                    span,
                )?;
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::Cast { op, val, to } => {
                let expr = self.raise_cast_expr(*op, *val, *to, span)?;
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::SizeOf { ty, result_ty } => {
                let expr = self.raise_sizeof_or_alignof(*ty, *result_ty, true, span)?;
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::AlignOf { ty, result_ty } => {
                let expr = self.raise_sizeof_or_alignof(*ty, *result_ty, false, span)?;
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::StackAddr(slot) => {
                let sname = *self.slot_names.index(slot);
                let n = self.parent.hir.alloc(HirNode::Name(sname), span)?;
                let addr = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::AddressOf,
                        operand: n,
                    },
                    span,
                )?;
                self.assign_val(res_id, addr, span, out)?;
            }
            InstKind::GlobalAddr(gid) => {
                let gname = self
                    .parent
                    .hir
                    .intern(self.parent.mir.resolve(self.parent.mir.global(*gid).name)?)?;
                let n = self.parent.hir.alloc(HirNode::Name(gname), span)?;
                let addr = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::AddressOf,
                        operand: n,
                    },
                    span,
                )?;
                self.assign_val(res_id, addr, span, out)?;
            }
            InstKind::FuncAddr(fid) => {
                let fname = self
                    .parent
                    .hir
                    .intern(self.parent.mir.resolve(self.parent.mir.func(*fid).name)?)?;
                let n = self.parent.hir.alloc(HirNode::Name(fname), span)?;
                let addr = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::AddressOf,
                        operand: n,
                    },
                    span,
                )?;
                self.assign_val(res_id, addr, span, out)?;
            }
            InstKind::FieldAddr {
                base,
                record_ty,
                field,
            } => {
                let is_bitfield = self
                    .parent
                    .mir
                    .ty(*record_ty)
                    .record_fields()
                    .get(*field)
                    .is_some_and(|f| f.bit_width.is_some());
                let expr = if is_bitfield {
                    // C forbids taking `&s->bf` on a bit-field; compute the backing byte address
                    // from the active layout rather than silently assuming LP64.
                    let layout = self.parent.data_layout.ok_or_else(|| {
                        Error::Unsupported(
                            "bit-field field_addr requires an explicit target data layout to raise to HIR"
                                .to_string(),
                        )
                    })?;
                    let off = layout
                        .field_offset(self.parent.mir, *record_ty, *field)
                        .ok_or_else(|| {
                            Error::Unsupported(
                                "bit-field offset overflow cannot be raised to HIR".to_string(),
                            )
                        })?;
                    let i8_ty = self.parent.alloc_int_type(true, IntWidth::W8)?;
                    let ptr_i8 = self.parent.hir.alloc_type(HirType::Pointer(i8_ty))?;
                    let b = self.val_ref(*base, span)?;
                    let cast = self.parent.hir.alloc(
                        HirNode::Cast {
                            ty: ptr_i8,
                            operand: b,
                        },
                        span,
                    )?;
                    let off_lit = self
                        .parent
                        .hir
                        .alloc(HirNode::IntLiteral(i128::from(off)), span)?;
                    self.parent.hir.alloc(
                        HirNode::Binary {
                            op: HirBinOp::Add,
                            lhs: cast,
                            rhs: off_lit,
                        },
                        span,
                    )?
                } else {
                    let rec_hty = self.parent.raise_type(*record_ty, None)?;
                    let ptr_rec = self.parent.hir.alloc_type(HirType::Pointer(rec_hty))?;
                    let b = self.val_ref(*base, span)?;
                    let cast = self.parent.hir.alloc(
                        HirNode::Cast {
                            ty: ptr_rec,
                            operand: b,
                        },
                        span,
                    )?;
                    let fname = *self.parent.record_field_names.index(&(*record_ty, *field));
                    let mem = self.parent.hir.alloc(
                        HirNode::Member {
                            base: cast,
                            field: fname,
                            arrow: true,
                        },
                        span,
                    )?;
                    self.parent.hir.alloc(
                        HirNode::Unary {
                            op: HirUnOp::AddressOf,
                            operand: mem,
                        },
                        span,
                    )?
                };
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::ElemAddr {
                base,
                elem_ty,
                index,
            } => {
                let elem_hty = self.parent.raise_type(*elem_ty, None)?;
                let ptr_elem = self.parent.hir.alloc_type(HirType::Pointer(elem_hty))?;
                let b = self.val_ref(*base, span)?;
                let cast = self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: ptr_elem,
                        operand: b,
                    },
                    span,
                )?;
                let idx_mty = self.parent.mir.func(self.fid).value_ty(*index);
                let raw_idx = self.val_ref(*index, span)?;
                let idx = self.cast_int_sign(raw_idx, idx_mty, true, span)?;
                let elem = self.parent.hir.alloc(
                    HirNode::Index {
                        base: cast,
                        index: idx,
                    },
                    span,
                )?;
                let addr = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::AddressOf,
                        operand: elem,
                    },
                    span,
                )?;
                self.assign_val(res_id, addr, span, out)?;
            }
            InstKind::Load { ptr, ty, flags } => {
                if flags.align.is_some_and(|a| a > 1) {
                    return Err(Error::Unsupported(
                        "explicit load alignment check has no lossless HIR representation"
                            .to_string(),
                    ));
                }
                let mut val_hty = self.parent.raise_ssa_value_type(*ty)?;
                if flags.volatile {
                    val_hty = self.parent.hir.alloc_type(HirType::Qualified {
                        inner: val_hty,
                        qualifiers: Qualifiers {
                            is_volatile: true,
                            ..Qualifiers::default()
                        },
                    })?;
                }
                let ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(val_hty))?;
                let p = self.val_ref(*ptr, span)?;
                let cast = self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: ptr_ty,
                        operand: p,
                    },
                    span,
                )?;
                let deref = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::Deref,
                        operand: cast,
                    },
                    span,
                )?;
                self.assign_val(res_id, deref, span, out)?;
            }
            InstKind::AtomicLoad { ptr, ty, ordering } => {
                if *ordering != AtomicOrdering::SeqCst {
                    return Err(Error::Unsupported(
                        "non-seq_cst atomic load has no lossless HIR representation".to_string(),
                    ));
                }
                let base_hty = self.parent.raise_ssa_value_type(*ty)?;
                let val_hty = self.parent.hir.alloc_type(HirType::Qualified {
                    inner: base_hty,
                    qualifiers: Qualifiers {
                        is_atomic: true,
                        ..Qualifiers::default()
                    },
                })?;
                let ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(val_hty))?;
                let p = self.val_ref(*ptr, span)?;
                let cast = self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: ptr_ty,
                        operand: p,
                    },
                    span,
                )?;
                let deref = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::Deref,
                        operand: cast,
                    },
                    span,
                )?;
                self.assign_val(res_id, deref, span, out)?;
            }
            InstKind::Store { ptr, val, flags } => {
                if flags.align.is_some_and(|a| a > 1) {
                    return Err(Error::Unsupported(
                        "explicit store alignment check has no lossless HIR representation"
                            .to_string(),
                    ));
                }
                let vty = self.parent.mir.func(self.fid).value_ty(*val);
                let mut val_hty = self.parent.raise_ssa_value_type(vty)?;
                if flags.volatile {
                    val_hty = self.parent.hir.alloc_type(HirType::Qualified {
                        inner: val_hty,
                        qualifiers: Qualifiers {
                            is_volatile: true,
                            ..Qualifiers::default()
                        },
                    })?;
                }
                let ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(val_hty))?;
                let p = self.val_ref(*ptr, span)?;
                let cast = self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: ptr_ty,
                        operand: p,
                    },
                    span,
                )?;
                let deref = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::Deref,
                        operand: cast,
                    },
                    span,
                )?;
                let v = self.val_ref(*val, span)?;
                let assign = self.parent.hir.alloc(
                    HirNode::Assign {
                        op: None,
                        target: deref,
                        value: v,
                    },
                    span,
                )?;
                out.push(
                    self.parent
                        .hir
                        .alloc(HirNode::ExprStmt(Some(assign)), span)?,
                );
            }
            InstKind::AtomicStore { ptr, val, ordering } => {
                if *ordering != AtomicOrdering::SeqCst {
                    return Err(Error::Unsupported(
                        "non-seq_cst atomic store has no lossless HIR representation".to_string(),
                    ));
                }
                let vty = self.parent.mir.func(self.fid).value_ty(*val);
                let base_hty = self.parent.raise_ssa_value_type(vty)?;
                let val_hty = self.parent.hir.alloc_type(HirType::Qualified {
                    inner: base_hty,
                    qualifiers: Qualifiers {
                        is_atomic: true,
                        ..Qualifiers::default()
                    },
                })?;
                let ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(val_hty))?;
                let p = self.val_ref(*ptr, span)?;
                let cast = self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: ptr_ty,
                        operand: p,
                    },
                    span,
                )?;
                let deref = self.parent.hir.alloc(
                    HirNode::Unary {
                        op: HirUnOp::Deref,
                        operand: cast,
                    },
                    span,
                )?;
                let v = self.val_ref(*val, span)?;
                let assign = self.parent.hir.alloc(
                    HirNode::Assign {
                        op: None,
                        target: deref,
                        value: v,
                    },
                    span,
                )?;
                out.push(
                    self.parent
                        .hir
                        .alloc(HirNode::ExprStmt(Some(assign)), span)?,
                );
            }
            InstKind::ExtractValue { agg, index } => {
                let aty = self.parent.mir.func(self.fid).value_ty(*agg);
                let res_ty = self.parent.mir.func(self.fid).value_ty(res_id);
                let a = self.val_ref(*agg, span)?;
                let mut expr = self.raise_agg_access(aty, a, *index, span)?;
                if matches!(self.parent.mir.ty(res_ty), MirType::Array { .. }) {
                    expr = self.wrap_array_lvalue(res_ty, expr, span)?;
                }
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::InsertValue { agg, val, index } => {
                let a = self.val_ref(*agg, span)?;
                self.assign_val(res_id, a, span, out)?;
                let aty = self.parent.mir.func(self.fid).value_ty(*agg);
                let vty = self.parent.mir.func(self.fid).value_ty(*val);
                let r = self.val_ref(res_id, span)?;
                let v = self.val_ref(*val, span)?;
                let mut target = self.raise_agg_access(aty, r, *index, span)?;
                if matches!(self.parent.mir.ty(vty), MirType::Array { .. }) {
                    target = self.wrap_array_lvalue(vty, target, span)?;
                }
                let assign = self.parent.hir.alloc(
                    HirNode::Assign {
                        op: None,
                        target,
                        value: v,
                    },
                    span,
                )?;
                out.push(
                    self.parent
                        .hir
                        .alloc(HirNode::ExprStmt(Some(assign)), span)?,
                );
            }
            InstKind::Call { callee, args, .. } => {
                let expr = self.raise_call_expr(*callee, args, span)?;
                if let Some(res) = result {
                    self.assign_val(res, expr, span, out)?;
                } else {
                    out.push(self.parent.hir.alloc(HirNode::ExprStmt(Some(expr)), span)?);
                }
            }
            InstKind::CallIntrinsic {
                intrinsic:
                    Intrinsic::BitFieldLoad {
                        record_ty,
                        field,
                        volatile,
                    },
                args,
            } => {
                let base_val = *args.first().ok_or_else(|| {
                    Error::Unsupported("bitfield.load missing base pointer".to_string())
                })?;
                let fname = *self
                    .parent
                    .record_field_names
                    .get(&(*record_ty, *field))
                    .ok_or_else(|| {
                        Error::Unsupported(
                            "cannot raise unnamed bit-field load losslessly to HIR".to_string(),
                        )
                    })?;
                let mut rec_hty = self.parent.raise_type(*record_ty, None)?;
                if *volatile {
                    rec_hty = self.parent.hir.alloc_type(HirType::Qualified {
                        inner: rec_hty,
                        qualifiers: Qualifiers {
                            is_volatile: true,
                            ..Qualifiers::default()
                        },
                    })?;
                }
                let ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(rec_hty))?;
                let p = self.val_ref(base_val, span)?;
                let cast = self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: ptr_ty,
                        operand: p,
                    },
                    span,
                )?;
                let member = self.parent.hir.alloc(
                    HirNode::Member {
                        base: cast,
                        field: fname,
                        arrow: true,
                    },
                    span,
                )?;
                let res_ty = self.parent.mir.func(self.fid).value_ty(res_id);
                let expr = self.truncate_if_i1(member, res_ty, span)?;
                self.assign_val(res_id, expr, span, out)?;
            }
            InstKind::CallIntrinsic {
                intrinsic:
                    Intrinsic::BitFieldStore {
                        record_ty,
                        field,
                        volatile,
                    },
                args,
            } => {
                let base_val = *args.first().ok_or_else(|| {
                    Error::Unsupported("bitfield.store missing base pointer".to_string())
                })?;
                let store_val = *args.get(1).ok_or_else(|| {
                    Error::Unsupported("bitfield.store missing value operand".to_string())
                })?;
                let fname = *self
                    .parent
                    .record_field_names
                    .get(&(*record_ty, *field))
                    .ok_or_else(|| {
                        Error::Unsupported(
                            "cannot raise unnamed bit-field store losslessly to HIR".to_string(),
                        )
                    })?;
                let mut rec_hty = self.parent.raise_type(*record_ty, None)?;
                if *volatile {
                    rec_hty = self.parent.hir.alloc_type(HirType::Qualified {
                        inner: rec_hty,
                        qualifiers: Qualifiers {
                            is_volatile: true,
                            ..Qualifiers::default()
                        },
                    })?;
                }
                let ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(rec_hty))?;
                let p = self.val_ref(base_val, span)?;
                let cast = self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: ptr_ty,
                        operand: p,
                    },
                    span,
                )?;
                let target = self.parent.hir.alloc(
                    HirNode::Member {
                        base: cast,
                        field: fname,
                        arrow: true,
                    },
                    span,
                )?;
                let v = self.val_ref(store_val, span)?;
                let assign = self.parent.hir.alloc(
                    HirNode::Assign {
                        op: None,
                        target,
                        value: v,
                    },
                    span,
                )?;
                out.push(
                    self.parent
                        .hir
                        .alloc(HirNode::ExprStmt(Some(assign)), span)?,
                );
            }
            InstKind::AtomicRmw { .. }
            | InstKind::AtomicCmpXchg { .. }
            | InstKind::Fence { .. }
            | InstKind::CallIntrinsic { .. }
            | InstKind::Alloca { .. }
            | InstKind::StackSave
            | InstKind::StackRestore(_)
            | InstKind::VecSplat { .. }
            | InstKind::VecExtract { .. }
            | InstKind::VecInsert { .. }
            | InstKind::VecShuffle { .. } => {
                return Err(Error::Unsupported(
                    "MIR instruction has no lossless HIR representation".to_string(),
                ));
            }
        }
        Ok(())
    }

    fn wrap_array_lvalue(
        &mut self,
        arr_ty: MirTypeId,
        arr_lval: HirNodeId,
        span: Span,
    ) -> Result<HirNodeId> {
        let wrap_hty = self.parent.raise_ssa_value_type(arr_ty)?;
        let wrap_ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(wrap_hty))?;
        let addr = self.parent.hir.alloc(
            HirNode::Unary {
                op: HirUnOp::AddressOf,
                operand: arr_lval,
            },
            span,
        )?;
        let cast = self.parent.hir.alloc(
            HirNode::Cast {
                ty: wrap_ptr_ty,
                operand: addr,
            },
            span,
        )?;
        Ok(self.parent.hir.alloc(
            HirNode::Unary {
                op: HirUnOp::Deref,
                operand: cast,
            },
            span,
        )?)
    }

    fn raise_agg_access(
        &mut self,
        agg_ty: MirTypeId,
        base: HirNodeId,
        index: usize,
        span: Span,
    ) -> Result<HirNodeId> {
        match self.parent.mir.ty(agg_ty) {
            MirType::Struct { .. } | MirType::Union { .. } => {
                let &fname = self
                    .parent
                    .record_field_names
                    .get(&(agg_ty, index))
                    .ok_or_else(|| {
                        Error::Unsupported(
                            "direct access to unnamed bit-field has no lossless HIR representation"
                                .to_string(),
                        )
                    })?;
                Ok(self.parent.hir.alloc(
                    HirNode::Member {
                        base,
                        field: fname,
                        arrow: false,
                    },
                    span,
                )?)
            }
            _ => {
                let &(_, data_field) = self.parent.array_wrap_tags.index(&agg_ty);
                let arr_expr = self.parent.hir.alloc(
                    HirNode::Member {
                        base,
                        field: data_field,
                        arrow: false,
                    },
                    span,
                )?;
                let idx = self
                    .parent
                    .hir
                    .alloc(HirNode::IntLiteral(index as i128), span)?;
                Ok(self.parent.hir.alloc(
                    HirNode::Index {
                        base: arr_expr,
                        index: idx,
                    },
                    span,
                )?)
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "covers ordered, unordered, and integer comparison operators"
    )]
    fn raise_cmp_expr(
        &mut self,
        op: CmpOp,
        l: HirNodeId,
        r: HirNodeId,
        span: Span,
    ) -> Result<HirNodeId> {
        match op {
            CmpOp::FOrd => {
                let eq_l = self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::Eq,
                        lhs: l,
                        rhs: l,
                    },
                    span,
                )?;
                let eq_r = self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::Eq,
                        lhs: r,
                        rhs: r,
                    },
                    span,
                )?;
                Ok(self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::LogicalAnd,
                        lhs: eq_l,
                        rhs: eq_r,
                    },
                    span,
                )?)
            }
            CmpOp::FUno => {
                let ne_l = self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::Ne,
                        lhs: l,
                        rhs: l,
                    },
                    span,
                )?;
                let ne_r = self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::Ne,
                        lhs: r,
                        rhs: r,
                    },
                    span,
                )?;
                Ok(self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::LogicalOr,
                        lhs: ne_l,
                        rhs: ne_r,
                    },
                    span,
                )?)
            }
            CmpOp::FONe => {
                // Ordered not-equal: `l == l && r == r && l != r`.
                let ord = self.raise_cmp_expr(CmpOp::FOrd, l, r, span)?;
                let ne = self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::Ne,
                        lhs: l,
                        rhs: r,
                    },
                    span,
                )?;
                Ok(self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::LogicalAnd,
                        lhs: ord,
                        rhs: ne,
                    },
                    span,
                )?)
            }
            CmpOp::FUEq | CmpOp::FULt | CmpOp::FULe | CmpOp::FUGt | CmpOp::FUGe => {
                let uno = self.raise_cmp_expr(CmpOp::FUno, l, r, span)?;
                let hop = match op {
                    CmpOp::FUEq => HirBinOp::Eq,
                    CmpOp::FULt => HirBinOp::Lt,
                    CmpOp::FULe => HirBinOp::Le,
                    CmpOp::FUGt => HirBinOp::Gt,
                    _ => HirBinOp::Ge,
                };
                let cmp = self.parent.hir.alloc(
                    HirNode::Binary {
                        op: hop,
                        lhs: l,
                        rhs: r,
                    },
                    span,
                )?;
                Ok(self.parent.hir.alloc(
                    HirNode::Binary {
                        op: HirBinOp::LogicalOr,
                        lhs: uno,
                        rhs: cmp,
                    },
                    span,
                )?)
            }
            _ => {
                let hop = match op {
                    CmpOp::Eq | CmpOp::FOEq => HirBinOp::Eq,
                    CmpOp::Ne | CmpOp::FUNe => HirBinOp::Ne,
                    CmpOp::SLt | CmpOp::ULt | CmpOp::FOLt => HirBinOp::Lt,
                    CmpOp::SLe | CmpOp::ULe | CmpOp::FOLe => HirBinOp::Le,
                    CmpOp::SGt | CmpOp::UGt | CmpOp::FOGt => HirBinOp::Gt,
                    _ => HirBinOp::Ge,
                };
                Ok(self.parent.hir.alloc(
                    HirNode::Binary {
                        op: hop,
                        lhs: l,
                        rhs: r,
                    },
                    span,
                )?)
            }
        }
    }

    fn raise_sizeof_or_alignof(
        &mut self,
        ty: MirTypeId,
        result_ty: MirTypeId,
        is_sizeof: bool,
        span: Span,
    ) -> Result<HirNodeId> {
        let hty = self.parent.raise_type(ty, None)?;
        let result_bits = self.parent.mir.ty(result_ty).int_bits();
        if let Some(dl) = self.parent.data_layout {
            let size_t_bits = u32::from(dl.pointer_bytes) * 8;
            let size_t_max = if size_t_bits >= 64 {
                u64::MAX
            } else {
                (1_u64 << size_t_bits) - 1
            };
            let exact = if is_sizeof {
                dl.checked_size_of(self.parent.mir, ty).ok_or_else(|| {
                    Error::Unsupported(
                        "sizeof type size overflow cannot be raised losslessly to HIR".to_string(),
                    )
                })?
            } else {
                dl.align_of(self.parent.mir, ty)
            };
            if u32::from(result_bits.bits()) > size_t_bits && exact > size_t_max {
                let node = self
                    .parent
                    .hir
                    .alloc(HirNode::IntLiteral(i128::from(exact)), span)?;
                self.parent
                    .hir
                    .set_int_literal_type(node, false, IntWidth::W64);
                self.parent
                    .hir
                    .set_int_literal_rank(node, IntRank::LongLong);
                return self.truncate_if_i1(node, result_ty, span);
            }
        } else if result_bits.bits() > 8 {
            let wc = DataLayout::worst_case_upper_bound();
            let fits_min_size_t = if is_sizeof {
                wc.checked_size_of(self.parent.mir, ty)
                    .is_some_and(|sz| sz <= 255)
            } else {
                wc.align_of(self.parent.mir, ty) <= 255
            };
            if !fits_min_size_t {
                return Err(Error::Unsupported(
                    "sizeof/alignof wider than target size_t requires an explicit DataLayout to raise losslessly"
                        .to_string(),
                ));
            }
        }
        let raw = self.parent.hir.alloc(
            if is_sizeof {
                HirNode::SizeofType(hty)
            } else {
                HirNode::AlignofType(hty)
            },
            span,
        )?;
        self.truncate_if_i1(raw, result_ty, span)
    }

    fn truncate_if_i1(
        &mut self,
        expr: HirNodeId,
        result_ty: MirTypeId,
        span: Span,
    ) -> Result<HirNodeId> {
        if *self.parent.mir.ty(result_ty) != MirType::Int(IntBits::I1) {
            return Ok(expr);
        }
        let one = self.parent.hir.alloc(HirNode::IntLiteral(1), span)?;
        let zero = self.parent.hir.alloc(HirNode::IntLiteral(0), span)?;
        let masked = self.parent.hir.alloc(
            HirNode::Binary {
                op: HirBinOp::BitAnd,
                lhs: expr,
                rhs: one,
            },
            span,
        )?;
        Ok(self.parent.hir.alloc(
            HirNode::Binary {
                op: HirBinOp::Ne,
                lhs: masked,
                rhs: zero,
            },
            span,
        )?)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles all MIR cast operators including bitcast and i1 sign/truncation semantics"
    )]
    fn raise_cast_expr(
        &mut self,
        op: CastOp,
        val: ValueId,
        to: MirTypeId,
        span: Span,
    ) -> Result<HirNodeId> {
        let src_mty = self.parent.mir.func(self.fid).value_ty(val);
        let v = self.val_ref(val, span)?;
        if op == CastOp::BitCast {
            // Exact bit-pattern reinterpretation via pointer punning: `*(to *)(&val)`.
            let hty = self.parent.raise_type(to, None)?;
            let ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(hty))?;
            let addr = self.parent.hir.alloc(
                HirNode::Unary {
                    op: HirUnOp::AddressOf,
                    operand: v,
                },
                span,
            )?;
            let cast_ptr = self.parent.hir.alloc(
                HirNode::Cast {
                    ty: ptr_ty,
                    operand: addr,
                },
                span,
            )?;
            return Ok(self.parent.hir.alloc(
                HirNode::Unary {
                    op: HirUnOp::Deref,
                    operand: cast_ptr,
                },
                span,
            )?);
        }
        if op == CastOp::SExt && *self.parent.mir.ty(src_mty) == MirType::Int(IntBits::I1) {
            // `sext i1` maps `true -> -1`, `false -> 0` (unlike C `(int)true == 1`).
            let hty = self.parent.raise_type(to, None)?;
            let neg1 = self.parent.hir.alloc(HirNode::IntLiteral(-1), span)?;
            let zero = self.parent.hir.alloc(HirNode::IntLiteral(0), span)?;
            let c_neg1 = self.parent.hir.alloc(
                HirNode::Cast {
                    ty: hty,
                    operand: neg1,
                },
                span,
            )?;
            let c_zero = self.parent.hir.alloc(
                HirNode::Cast {
                    ty: hty,
                    operand: zero,
                },
                span,
            )?;
            return Ok(self.parent.hir.alloc(
                HirNode::Ternary {
                    cond: v,
                    then_expr: c_neg1,
                    else_expr: c_zero,
                },
                span,
            )?);
        }
        if matches!(op, CastOp::Trunc | CastOp::PtrToInt)
            && *self.parent.mir.ty(to) == MirType::Int(IntBits::I1)
        {
            // MIR `trunc`/`ptrtoint` to `i1` tests bit 0 (`(x & 1) != 0`), not C `(bool)x` (`x != 0`).
            let int_v = if op == CastOp::PtrToInt {
                let u64_ty = self.parent.alloc_int_type(false, IntWidth::W64)?;
                self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: u64_ty,
                        operand: v,
                    },
                    span,
                )?
            } else {
                v
            };
            let one = self.parent.hir.alloc(HirNode::IntLiteral(1), span)?;
            let zero = self.parent.hir.alloc(HirNode::IntLiteral(0), span)?;
            let masked = self.parent.hir.alloc(
                HirNode::Binary {
                    op: HirBinOp::BitAnd,
                    lhs: int_v,
                    rhs: one,
                },
                span,
            )?;
            return Ok(self.parent.hir.alloc(
                HirNode::Binary {
                    op: HirBinOp::Ne,
                    lhs: masked,
                    rhs: zero,
                },
                span,
            )?);
        }
        if matches!(op, CastOp::FpToUi | CastOp::FpToSi)
            && *self.parent.mir.ty(to) == MirType::Int(IntBits::I1)
        {
            // MIR saturating float-to-i1 truncates toward zero into `[0, 1]` (unsigned) or
            // `[-1, 0]` (signed, with bit pattern `1` representing `-1`), and yields `0` for NaN.
            let MirType::Float(kind) = *self.parent.mir.ty(src_mty) else {
                return Err(Error::Unsupported(
                    "fptoui/fptosi to i1 requires a scalar floating-point source type".to_string(),
                ));
            };
            let (cmp_op, lit) = if op == CastOp::FpToUi {
                let lit = match kind {
                    FloatKind::F32 => "1.0f",
                    FloatKind::F64 | FloatKind::F128 => "1.0",
                };
                (HirBinOp::Ge, lit)
            } else {
                let lit = match kind {
                    FloatKind::F32 => "-1.0f",
                    FloatKind::F64 | FloatKind::F128 => "-1.0",
                };
                (HirBinOp::Le, lit)
            };
            let sym = self.parent.hir.intern(lit)?;
            let thresh = self.parent.hir.alloc(HirNode::FloatLiteral(sym), span)?;
            let thresh = if kind == FloatKind::F128 {
                // Cast `1.0` / `-1.0` to the raised 128-bit float type so both direct HIR
                // (`long double`) and raised C23 (`_Decimal128`) avoid mixing binary and decimal
                // floating-point operands (ISO C23 §6.3.1.8p1).
                let f128_ty = self.parent.raise_type(src_mty, None)?;
                self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: f128_ty,
                        operand: thresh,
                    },
                    span,
                )?
            } else {
                thresh
            };
            return Ok(self.parent.hir.alloc(
                HirNode::Binary {
                    op: cmp_op,
                    lhs: v,
                    rhs: thresh,
                },
                span,
            )?);
        }
        let v = if matches!(op, CastOp::ZExt | CastOp::UiToFp | CastOp::IntToPtr) {
            self.cast_int_sign(v, src_mty, false, span)?
        } else if matches!(op, CastOp::SExt | CastOp::SiToFp) {
            self.cast_int_sign(v, src_mty, true, span)?
        } else {
            v
        };
        let target_hint = matches!(op, CastOp::FpToUi)
            .then(|| SourceTypeHint::UnsignedInt(self.parent.mir.ty(to).int_bits().bits()));
        let hty = self.parent.raise_type(to, target_hint.as_ref())?;
        Ok(self.parent.hir.alloc(
            HirNode::Cast {
                ty: hty,
                operand: v,
            },
            span,
        )?)
    }

    fn raise_call_expr(
        &mut self,
        callee: Callee,
        args: &[ValueId],
        span: Span,
    ) -> Result<HirNodeId> {
        let callee_expr = match callee {
            Callee::Direct(fid) => {
                let fname = self
                    .parent
                    .hir
                    .intern(self.parent.mir.resolve(self.parent.mir.func(fid).name)?)?;
                self.parent.hir.alloc(HirNode::Name(fname), span)?
            }
            Callee::Indirect { ptr, sig } => {
                let fn_hty = self.parent.raise_type(sig, None)?;
                let fn_ptr_ty = self.parent.hir.alloc_type(HirType::Pointer(fn_hty))?;
                let p = self.val_ref(ptr, span)?;
                self.parent.hir.alloc(
                    HirNode::Cast {
                        ty: fn_ptr_ty,
                        operand: p,
                    },
                    span,
                )?
            }
        };
        let sig = match callee {
            Callee::Direct(fid) => self.parent.mir.func(fid).sig,
            Callee::Indirect { sig, .. } => sig,
        };
        let fixed_count = self.parent.mir.func_sig_params(sig).len();
        let (_, _, variadic) = self.parent.mir.func_sig_info(sig);
        if variadic {
            let int_bits: u8 = if self
                .parent
                .data_layout
                .is_some_and(|l| l.pointer_bytes <= 2)
            {
                16
            } else {
                32
            };
            for &a in args.iter().skip(fixed_count) {
                let aty = self.parent.mir.func(self.fid).value_ty(a);
                let promoted_on_relower = match *self.parent.mir.ty(aty) {
                    MirType::Int(bits) => bits.bits() < int_bits,
                    MirType::Float(FloatKind::F32) | MirType::Array { .. } => true,
                    _ => false,
                };
                if promoted_on_relower {
                    return Err(Error::Unsupported(
                        "variadic argument type would be altered by C default argument promotions on re-lowering"
                            .to_string(),
                    ));
                }
            }
        }
        let mut hargs = Vec::with_capacity(args.len());
        for &a in args {
            hargs.push(self.val_ref(a, span)?);
        }
        Ok(self.parent.hir.alloc(
            HirNode::Call {
                callee: callee_expr,
                args: hargs,
            },
            span,
        )?)
    }

    fn callee_ret_ty(&self, callee: Callee) -> MirTypeId {
        let sig = match callee {
            Callee::Direct(fid) => self.parent.mir.func(fid).sig,
            Callee::Indirect { sig, .. } => sig,
        };
        self.parent.mir.func_sig_info(sig).1
    }
}

fn hint_is_complete_object_type(mut hint: &SourceTypeHint) -> bool {
    loop {
        match hint {
            SourceTypeHint::Void | SourceTypeHint::Func { .. } => return false,
            SourceTypeHint::Array { element, length } => {
                if length.is_none() {
                    return false;
                }
                hint = element;
            }
            SourceTypeHint::Bool
            | SourceTypeHint::SignedInt(_)
            | SourceTypeHint::UnsignedInt(_)
            | SourceTypeHint::Float(_)
            | SourceTypeHint::Pointer(_)
            | SourceTypeHint::Struct(_)
            | SourceTypeHint::Union(_)
            | SourceTypeHint::Enum(_) => return true,
        }
    }
}

fn type_starts_with_zero_array(mir: &MirModule, mut ty: MirTypeId) -> bool {
    loop {
        match mir.ty(ty) {
            MirType::Array { len: 0, .. } => return true,
            MirType::Array { elem, .. } => ty = *elem,
            MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                let Some(first) = fields
                    .iter()
                    .find(|f| f.name.is_some() || f.bit_width.is_none())
                else {
                    return true;
                };
                ty = first.ty;
            }
            _ => return false,
        }
    }
}

const fn hir_width_from_bits(bits: IntBits) -> IntWidth {
    match bits.bits() {
        1..=8 => IntWidth::W8,
        9..=16 => IntWidth::W16,
        17..=32 => IntWidth::W32,
        _ => IntWidth::W64,
    }
}

const fn width_from_u8(bits: u8) -> IntWidth {
    match bits {
        0..=8 => IntWidth::W8,
        9..=16 => IntWidth::W16,
        17..=32 => IntWidth::W32,
        _ => IntWidth::W64,
    }
}

fn format_lossless_f32(v: f32) -> String {
    let raw = format!("{v}");
    if v.is_finite() && !raw.contains('.') {
        format!("{raw}.0f")
    } else {
        format!("{raw}f")
    }
}

fn format_lossless_f64(v: f64) -> String {
    let raw = format!("{v}");
    if v.is_finite() && !raw.contains('.') {
        format!("{raw}.0")
    } else {
        raw
    }
}

const fn flags_from_mir_func(linkage: Linkage, attrs: crate::model::FuncAttrs) -> DeclFlags {
    DeclFlags {
        storage: match linkage {
            Linkage::Internal => Some(StorageClass::Static),
            _ => None,
        },
        thread_local: false,
        constexpr: false,
        inline: !matches!(attrs.inline, InlineHint::Default | InlineHint::Never),
        noreturn: attrs.noreturn,
    }
}

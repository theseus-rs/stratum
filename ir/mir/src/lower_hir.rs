//! `HIR -> MIR` lowering consuming [`stratum_hir::ResolvedHir`].

use crate::alloc_prelude::*;
use crate::bridge::LowerOptions;
use crate::builder::FuncBuilder;
use crate::debug::{DebugLocation, DebugScope, DebugVar, ScopeId, SourceTypeHint};
use crate::error::{Error, Result};
use crate::inst::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CmpOp, InstKind, Intrinsic,
    MemFlags, Terminator, UnOp,
};
use crate::model::{
    BlockId, FuncAttrs, FuncId, GlobalId, GlobalVar, InlineHint, Linkage, MirFunction, MirModule,
    StackSlotId, ValueId,
};
use crate::types::{FloatKind, IntBits, MirType, MirTypeId, StructField};
use crate::value::ConstValue;
use core::ops::{Index, IndexMut};
use stratum_arena::Symbol as HirSymbol;
use stratum_diagnostics::Span;
use stratum_hir::{
    BinaryOp, CharEncoding, DeclFlags, Designator, HirContext, HirInit, HirNode, HirNodeId,
    HirSymbolId, HirSymbolKind, HirType, HirTypeId, IntWidth, PostfixOp, Qualifiers, RecordDefId,
    RecordKind, ResolvedHir, ResolvedType, ResolvedTypeId, StorageClass, StringEncoding, UnaryOp,
};
use stratum_utils::{HashMap, HashSet};

/// Maximum cumulative `ConstValue` elements materialized across static array initializers.
const MAX_CONST_ARRAY_ELEMENTS: usize = 1_048_576;
/// Maximum cumulative byte count materialized across static string-array initializers.
const MAX_CONST_ARRAY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum per-element stores unrolled for a local string-into-array initializer.
const MAX_LOCAL_STRING_ELEMENT_STORES: usize = 65_536;

/// Lowers `hir` into a [`MirModule`] by first running [`stratum_hir::resolve_with_layout`].
pub(crate) fn lower_hir_to_mir(hir: &HirContext, options: LowerOptions) -> Result<MirModule> {
    if let Some(dl) = options.data_layout
        && !dl.is_valid()
    {
        return Err(Error::Verify("invalid module DataLayout".to_string()));
    }
    let resolve_layout = options.data_layout.map(|dl| dl.hir_resolve_layout_for(hir));
    let resolved = stratum_hir::resolve_with_layout(hir, resolve_layout)?;
    lower_resolved_hir_to_mir(hir, &resolved, options)
}

/// Lowers `hir` using a precomputed [`ResolvedHir`] into a [`MirModule`].
pub(crate) fn lower_resolved_hir_to_mir(
    hir: &HirContext,
    resolved: &ResolvedHir,
    options: LowerOptions,
) -> Result<MirModule> {
    if let Some(dl) = options.data_layout
        && !dl.is_valid()
    {
        return Err(Error::Verify("invalid module DataLayout".to_string()));
    }
    if resolved.has_errors() {
        let first = resolved
            .diagnostics()
            .iter()
            .find(|d| d.severity() == stratum_diagnostics::Severity::Error)
            .map_or(
                "HIR semantic error",
                stratum_diagnostics::Diagnostic::message,
            );
        return Err(Error::Bridge(format!(
            "cannot lower HIR with semantic errors: {first}"
        )));
    }
    let expected_layout = options.data_layout.map(|dl| dl.hir_resolve_layout_for(hir));
    if resolved.layout() != expected_layout {
        return Err(Error::Bridge(
            "ResolvedHir target layout does not match LowerOptions::data_layout".to_string(),
        ));
    }
    let expected_int_width =
        expected_layout.map_or_else(|| hir.int_width().unwrap_or(IntWidth::W32), |l| l.int_width);
    let expected_wchar_width = hir
        .wchar_type()
        .map_or(expected_int_width, |(_, width, _)| width);
    if resolved.int_width() != expected_int_width
        || resolved.wchar_width() != expected_wchar_width
        || resolved.plain_char_signed() != hir.plain_char_signed()
        || resolved.utf8_string_unsigned() != hir.utf8_string_unsigned()
    {
        return Err(Error::Bridge(
            "ResolvedHir integer/character ABI does not match HirContext".to_string(),
        ));
    }
    let mut external_names: HashSet<String> = HashSet::default();
    for (_, sym) in resolved.symbols() {
        let is_external = match sym.kind {
            HirSymbolKind::GlobalVar { flags, .. } => {
                flags.storage != Some(StorageClass::Static) && !flags.is_constexpr()
            }
            HirSymbolKind::Function { flags, .. } => flags.storage != Some(StorageClass::Static),
            _ => false,
        };
        if is_external && let Ok(text) = hir.resolve(sym.name) {
            external_names.insert(text.to_string());
        }
    }
    let mut lowerer = HirLowerer {
        hir,
        resolved,
        module: match options.data_layout {
            Some(layout) => MirModule::with_data_layout(layout),
            None => MirModule::new(),
        },
        options,
        type_cache: HashMap::default(),
        record_cache: HashMap::default(),
        func_map: HashMap::default(),
        global_map: HashMap::default(),
        external_names,
        constexpr_values: HashMap::default(),
        string_globals: HashMap::default(),
        string_global_counter: 0,
        compound_literal_globals: HashMap::default(),
        compound_literal_counter: 0,
        static_local_counter: 0,
        internal_sym_counter: 0,
        materialized_const_elements: 0,
        materialized_const_bytes: 0,
    };
    lowerer.run()?;
    crate::verify::verify_module(&lowerer.module)?;
    Ok(lowerer.module)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum StringGlobalKey {
    Bytes(Vec<u8>),
    Units(IntBits, Vec<u32>),
}

struct HirLowerer<'a> {
    hir: &'a HirContext,
    resolved: &'a ResolvedHir,
    module: MirModule,
    options: LowerOptions,
    type_cache: HashMap<ResolvedTypeId, MirTypeId>,
    record_cache: HashMap<RecordDefId, MirTypeId>,
    func_map: HashMap<HirSymbolId, FuncId>,
    global_map: HashMap<HirSymbolId, GlobalId>,
    external_names: HashSet<String>,
    constexpr_values: HashMap<HirSymbolId, ConstValue>,
    string_globals: HashMap<StringGlobalKey, GlobalId>,
    string_global_counter: u32,
    compound_literal_globals: HashMap<HirNodeId, GlobalId>,
    compound_literal_counter: u32,
    static_local_counter: u32,
    internal_sym_counter: u32,
    materialized_const_elements: usize,
    materialized_const_bytes: usize,
}

impl HirLowerer<'_> {
    fn run(&mut self) -> Result<()> {
        let Some(root) = self.hir.root() else {
            return Ok(());
        };
        let items: Vec<HirNodeId> = match self.hir.node(root) {
            HirNode::Module(items) => items.clone(),
            _ => vec![root],
        };

        // Pass 1: pre-register module-level globals and functions so forward calls/refs resolve.
        for &item in &items {
            match self.hir.node(item) {
                HirNode::Function { name, flags, .. } => {
                    let sym_id = bridge_req(
                        self.resolved.resolution(item),
                        "missing function resolution",
                    )?;
                    self.ensure_func_declared(sym_id, *name, *flags, self.hir.span(item))?;
                }
                HirNode::Var { name, flags, .. } => {
                    let sym_id =
                        bridge_req(self.resolved.resolution(item), "missing global resolution")?;
                    self.ensure_global_declared(sym_id, *name, *flags, self.hir.span(item))?;
                }
                _ => {}
            }
        }

        // Pass 2a: populate all module-level global initializers (and tentative defaults) before
        // lowering function bodies so forward-declared globals have `init` populated.
        for &item in &items {
            if let HirNode::Var { init, flags, .. } = self.hir.node(item) {
                let sym_id =
                    bridge_req(self.resolved.resolution(item), "missing global resolution")?;
                let gid = *bridge_req(self.global_map.get(&sym_id), "missing pre-declared global")?;
                let rty = self.resolved.symbol(sym_id).ty;
                let mty = self.module.global(gid).ty;
                if let Some(init_tree) = init {
                    let cval = self.lower_const_init(init_tree, rty, mty)?;
                    if flags.is_constexpr() {
                        self.constexpr_values.insert(sym_id, cval.clone());
                    }
                    self.module.global_mut(gid).init = Some(cval);
                } else if flags.storage != Some(StorageClass::Extern)
                    && self.module.global(gid).init.is_none()
                {
                    self.module.global_mut(gid).init = Some(ConstValue::Zero(mty));
                }
            }
        }

        // Pass 2b: lower all module-level function bodies.
        for &item in &items {
            if let HirNode::Function {
                params,
                body: Some(body_id),
                ..
            } = self.hir.node(item)
            {
                let sym_id = bridge_req(
                    self.resolved.resolution(item),
                    "missing function resolution",
                )?;
                let fid = *bridge_req(self.func_map.get(&sym_id), "missing pre-declared function")?;
                let raw_param_tys: Vec<HirTypeId> = params.iter().map(|p| p.ty).collect();
                let fn_span = self.hir.span(item);
                let mut fn_lower = FnLowerer::new(self, fid, sym_id, item, fn_span)?;
                fn_lower.lower_body(&raw_param_tys, *body_id)?;
            }
        }
        Ok(())
    }

    fn eval_index_designator(&mut self, designators: &[Designator]) -> Result<Option<u64>> {
        let Some(Designator::Index(idx_node)) = designators.first() else {
            return Ok(None);
        };
        let val = self
            .eval_const_i128(*idx_node)
            .ok_or_else(|| Error::Unsupported("unresolved array designator index".to_string()))?;
        let idx = u64::try_from(val).map_err(|_| {
            Error::Unsupported("negative or out-of-range array designator index".to_string())
        })?;
        Ok(Some(idx))
    }

    fn ensure_func_declared(
        &mut self,
        sym_id: HirSymbolId,
        name: HirSymbol,
        flags: DeclFlags,
        span: Span,
    ) -> Result<FuncId> {
        if let Some(&fid) = self.func_map.get(&sym_id) {
            let f = self.module.func_mut(fid);
            apply_decl_flags_to_func(flags, &mut f.attrs);
            return Ok(fid);
        }
        let rsym = self.resolved.symbol(sym_id);
        let is_defined = matches!(rsym.kind, HirSymbolKind::Function { defined: true, .. });
        let sig = if is_defined
            && let ResolvedType::Function {
                params,
                ret,
                variadic,
                has_prototype: false,
            } = self.resolved.ty(self.resolved.unqualified(rsym.ty))
        {
            let mut mparams = Vec::with_capacity(params.len());
            for &p in params {
                mparams.push(self.lower_type(p)?);
            }
            let mret = self.lower_type(*ret)?;
            self.module.intern_type(MirType::Func {
                params: mparams,
                ret: mret,
                variadic: *variadic,
            })?
        } else {
            self.lower_type(rsym.ty)?
        };
        let fname = self.hir.resolve(name).unwrap_or("<invalid>");
        let linkage = linkage_from_flags(flags);
        let mname = self.intern_module_symbol_name(fname, linkage)?;
        let mut func = MirFunction::new(mname, sig, linkage, span);
        apply_decl_flags_to_func(flags, &mut func.attrs);
        let fid = self.module.add_func(func)?;
        self.func_map.insert(sym_id, fid);

        let (params, ret, _) = resolved_func_sig(self.resolved, rsym.ty);
        let params: Vec<ResolvedTypeId> = params.to_vec();
        let mut param_hints = Vec::with_capacity(params.len());
        for p in params {
            param_hints.push(Some(self.source_type_hint(p)?));
        }
        self.module
            .debug_mut()
            .set_func_param_hints(fid, param_hints);
        let ret_hint = self.source_type_hint(ret)?;
        self.module.debug_mut().set_func_ret_hint(fid, ret_hint);
        Ok(fid)
    }

    fn ensure_global_declared(
        &mut self,
        sym_id: HirSymbolId,
        name: HirSymbol,
        flags: DeclFlags,
        span: Span,
    ) -> Result<GlobalId> {
        if let Some(&gid) = self.global_map.get(&sym_id) {
            if flags.is_thread_local() {
                self.module.global_mut(gid).thread_local = true;
            }
            return Ok(gid);
        }
        let rsym = self.resolved.symbol(sym_id);
        let unqual = self.resolved.unqualified(rsym.ty);
        if matches!(self.resolved.ty(unqual), ResolvedType::Void) {
            return Err(Error::Unsupported(
                "global variable with incomplete `void` type cannot be lowered to MIR".to_string(),
            ));
        }
        let ty = if flags.storage == Some(StorageClass::Extern)
            && let ResolvedType::Array {
                element,
                length: None,
            } = *self.resolved.ty(unqual)
        {
            let elem = self.lower_type(element)?;
            self.module.intern_type(MirType::Array { elem, len: 0 })?
        } else {
            self.lower_type(rsym.ty)?
        };
        let quals = self.resolved.effective_qualifiers(rsym.ty);
        let gname = self.hir.resolve(name).unwrap_or("<invalid>");
        let linkage = linkage_from_flags(flags);
        let mname = self.intern_module_symbol_name(gname, linkage)?;
        let gv = GlobalVar {
            name: mname,
            ty,
            linkage,
            is_const: quals.is_const || flags.is_constexpr(),
            thread_local: flags.is_thread_local(),
            align: None,
            init: None,
            span,
        };
        let gid = self.module.add_global(gv)?;
        self.global_map.insert(sym_id, gid);
        let hint = self.source_type_hint(rsym.ty)?;
        self.module.debug_mut().set_global_hint(gid, hint);
        Ok(gid)
    }

    fn lower_type(&mut self, rty: ResolvedTypeId) -> Result<MirTypeId> {
        let unqual = self.resolved.unqualified(rty);
        if let Some(&cached) = self.type_cache.get(&unqual) {
            return Ok(cached);
        }
        let mty = match self.resolved.ty(unqual) {
            ResolvedType::Void | ResolvedType::Error | ResolvedType::Qualified { .. } => {
                self.module.ty_void()?
            }
            ResolvedType::Bool => self.module.ty_i1()?,
            ResolvedType::Int { width, .. } => self.module.ty_int(int_bits_from_width(*width))?,
            ResolvedType::Float { bits } => {
                let kind = match bits {
                    32 => FloatKind::F32,
                    128 => FloatKind::F128,
                    _ => FloatKind::F64,
                };
                self.module.ty_float(kind)?
            }
            ResolvedType::Pointer(_) => self.module.ty_ptr()?,
            ResolvedType::Array { element, length } => {
                let len = length.ok_or_else(|| {
                    Error::Unsupported("array with unresolved storage size".to_string())
                })?;
                let elem = self.lower_type(*element)?;
                self.module.intern_type(MirType::Array { elem, len })?
            }
            ResolvedType::Function {
                params,
                ret,
                variadic,
                has_prototype,
            } => {
                let mut mparams = Vec::with_capacity(params.len());
                for &p in params {
                    mparams.push(self.lower_type(p)?);
                }
                let mret = self.lower_type(*ret)?;
                let func_ty = MirType::Func {
                    params: mparams,
                    ret: mret,
                    variadic: *variadic || !*has_prototype,
                };
                self.module.intern_type(func_ty)?
            }
            ResolvedType::Record(rec_id) => self.lower_record_type(*rec_id)?,
            ResolvedType::Enum(eid) => {
                if !self.resolved.enum_def(*eid).complete {
                    return Err(Error::Unsupported(
                        "incomplete enum type cannot be lowered to MIR".to_string(),
                    ));
                }
                let (_, width) = self.resolved.enum_underlying(*eid);
                self.module.ty_int(int_bits_from_width(width))?
            }
        };
        self.type_cache.insert(unqual, mty);
        Ok(mty)
    }

    fn c_int_bits(&self) -> IntBits {
        int_bits_from_width(self.resolved.int_width())
    }

    fn c_int_mir_type(&mut self) -> Result<MirTypeId> {
        self.module.ty_int(self.c_int_bits())
    }

    fn lower_record_type(&mut self, rec_id: RecordDefId) -> Result<MirTypeId> {
        if let Some(&cached) = self.record_cache.get(&rec_id) {
            return Ok(cached);
        }
        let rec = self.resolved.record(rec_id);
        if !rec.complete {
            return Err(Error::Unsupported(
                "incomplete record type cannot be lowered to MIR".to_string(),
            ));
        }
        let name = match rec.tag {
            Some(sym) => Some(self.module.intern(self.hir.resolve(sym).unwrap_or(""))?),
            None => None,
        };
        let mut fields = Vec::with_capacity(rec.fields.len());
        for (idx, field) in rec.fields.iter().enumerate() {
            let fname = match field.name {
                Some(sym) => Some(self.module.intern(self.hir.resolve(sym).unwrap_or(""))?),
                None => None,
            };
            let fty = if rec.kind == RecordKind::Struct
                && idx > 0
                && idx + 1 == rec.fields.len()
                && let ResolvedType::Array {
                    element,
                    length: None,
                } = *self.resolved.ty(self.resolved.unqualified(field.ty))
            {
                let elem = self.lower_type(element)?;
                self.module.intern_type(MirType::Array { elem, len: 0 })?
            } else {
                self.lower_type(field.ty)?
            };
            fields.push(StructField {
                name: fname,
                ty: fty,
                bit_width: field.bit_width,
            });
        }
        let mir_ty = match rec.kind {
            RecordKind::Struct => MirType::Struct {
                name,
                fields,
                packed: false,
            },
            RecordKind::Union => MirType::Union { name, fields },
        };
        let tid = self.module.intern_type(mir_ty)?;
        self.record_cache.insert(rec_id, tid);
        Ok(tid)
    }

    fn source_type_hint(&mut self, rty: ResolvedTypeId) -> Result<SourceTypeHint> {
        let unqual = self.resolved.unqualified(rty);
        Ok(match self.resolved.ty(unqual) {
            ResolvedType::Void | ResolvedType::Error | ResolvedType::Qualified { .. } => {
                SourceTypeHint::Void
            }
            ResolvedType::Bool => SourceTypeHint::Bool,
            ResolvedType::Int { signed, width } => {
                let bits = u8::try_from(width.bits()).unwrap_or(32);
                if *signed {
                    SourceTypeHint::SignedInt(bits)
                } else {
                    SourceTypeHint::UnsignedInt(bits)
                }
            }
            ResolvedType::Float { bits } => SourceTypeHint::Float(*bits),
            ResolvedType::Pointer(inner) => {
                SourceTypeHint::Pointer(Box::new(self.source_type_hint(*inner)?))
            }
            ResolvedType::Array { element, length } => SourceTypeHint::Array {
                element: Box::new(self.source_type_hint(*element)?),
                length: *length,
            },
            ResolvedType::Record(rec_id) => {
                let rec = self.resolved.record(*rec_id);
                let name = match rec.tag {
                    Some(sym) => Some(self.module.intern(self.hir.resolve(sym).unwrap_or(""))?),
                    None => None,
                };
                match rec.kind {
                    RecordKind::Struct => SourceTypeHint::Struct(name),
                    RecordKind::Union => SourceTypeHint::Union(name),
                }
            }
            ResolvedType::Enum(eid) => {
                let edef = self.resolved.enum_def(*eid);
                let name = match edef.tag {
                    Some(sym) => Some(self.module.intern(self.hir.resolve(sym).unwrap_or(""))?),
                    None => None,
                };
                SourceTypeHint::Enum(name)
            }
            ResolvedType::Function {
                params,
                ret,
                variadic,
                ..
            } => {
                let mut ph = Vec::with_capacity(params.len());
                for &p in params {
                    ph.push(self.source_type_hint(p)?);
                }
                let rh = Box::new(self.source_type_hint(*ret)?);
                SourceTypeHint::Func {
                    params: ph,
                    ret: rh,
                    variadic: *variadic,
                }
            }
        })
    }

    fn string_elem_bits(&self, node_id: HirNodeId) -> IntBits {
        match self.hir.string_literal_encoding(node_id) {
            StringEncoding::Narrow | StringEncoding::Utf8 => IntBits::I8,
            StringEncoding::Utf16 => IntBits::I16,
            StringEncoding::Utf32 => IntBits::I32,
            StringEncoding::Wide => self.hir.wchar_type().map_or_else(
                || self.c_int_bits(),
                |(_, width, _)| int_bits_from_width(width),
            ),
        }
    }

    fn intern_module_symbol_name(
        &mut self,
        raw: &str,
        linkage: Linkage,
    ) -> Result<stratum_arena::Symbol> {
        let collides = self.module.find_global(raw).is_some()
            || self.module.find_func(raw).is_some()
            || (linkage == Linkage::Internal && self.external_names.contains(raw));
        if linkage == Linkage::Internal && collides {
            let (sym, next) = self.alloc_unique_global_name(
                &format!("__internal_{raw}_"),
                self.internal_sym_counter,
            )?;
            self.internal_sym_counter = next;
            Ok(sym)
        } else {
            self.module.intern(raw)
        }
    }

    fn alloc_unique_global_name(
        &mut self,
        prefix: &str,
        start: u32,
    ) -> Result<(stratum_arena::Symbol, u32)> {
        let mut idx = start;
        loop {
            let candidate = format!("{prefix}{idx}");
            idx = idx.wrapping_add(1);
            if self.module.find_global(&candidate).is_none()
                && self.module.find_func(&candidate).is_none()
                && !self.external_names.contains(&candidate)
            {
                let sym = self.module.intern(&candidate)?;
                return Ok((sym, idx));
            }
        }
    }

    fn intern_string_global(
        &mut self,
        node_id: HirNodeId,
        sym: HirSymbol,
        span: Span,
    ) -> Result<GlobalId> {
        let encoding = self.hir.string_literal_encoding(node_id);
        match encoding {
            StringEncoding::Narrow | StringEncoding::Utf8 => {
                let mut bytes = self.hir.resolve_string_literal_bytes(node_id, sym).to_vec();
                bytes.push(0);
                let key = StringGlobalKey::Bytes(bytes.clone());
                if let Some(&gid) = self.string_globals.get(&key) {
                    return Ok(gid);
                }
                let i8_ty = self.module.ty_int(IntBits::I8)?;
                let len = u64::try_from(bytes.len()).unwrap_or(0);
                let arr_ty = self
                    .module
                    .intern_type(MirType::Array { elem: i8_ty, len })?;
                let (name, next) =
                    self.alloc_unique_global_name("__str_", self.string_global_counter)?;
                self.string_global_counter = next;
                let gid = self.module.add_global(GlobalVar {
                    name,
                    ty: arr_ty,
                    linkage: Linkage::Internal,
                    is_const: true,
                    thread_local: false,
                    align: None,
                    init: Some(ConstValue::Bytes(bytes)),
                    span,
                })?;
                self.string_globals.insert(key, gid);
                Ok(gid)
            }
            StringEncoding::Wide | StringEncoding::Utf16 | StringEncoding::Utf32 => {
                let elem_bits = self.string_elem_bits(node_id);
                let mut units = self.hir.resolve_string_literal_units_with_wchar_width(
                    node_id,
                    sym,
                    self.resolved.wchar_width(),
                );
                units.push(0);
                let key = StringGlobalKey::Units(elem_bits, units.clone());
                if let Some(&gid) = self.string_globals.get(&key) {
                    return Ok(gid);
                }
                let elem_ty = self.module.ty_int(elem_bits)?;
                let len = u64::try_from(units.len()).unwrap_or(0);
                let arr_ty = self
                    .module
                    .intern_type(MirType::Array { elem: elem_ty, len })?;
                let elements: Vec<ConstValue> = units
                    .iter()
                    .map(|&u| ConstValue::int(elem_bits, u128::from(u)))
                    .collect();
                let (name, next) =
                    self.alloc_unique_global_name("__str_", self.string_global_counter)?;
                self.string_global_counter = next;
                let gid = self.module.add_global(GlobalVar {
                    name,
                    ty: arr_ty,
                    linkage: Linkage::Internal,
                    is_const: true,
                    thread_local: false,
                    align: None,
                    init: Some(ConstValue::Aggregate {
                        ty: arr_ty,
                        elements,
                    }),
                    span,
                })?;
                self.string_globals.insert(key, gid);
                Ok(gid)
            }
        }
    }

    fn intern_compound_literal_global(
        &mut self,
        id: HirNodeId,
        init: &HirInit,
    ) -> Result<GlobalId> {
        if let Some(&gid) = self.compound_literal_globals.get(&id) {
            return Ok(gid);
        }
        let rty = bridge_req(
            self.resolved.node_type(id),
            "missing resolved type for compound literal",
        )?;
        let mty = self.lower_type(rty)?;
        let span = self.hir.span(id);
        let is_const = self.resolved.effective_qualifiers(rty).is_const;
        let (name, next) = self.alloc_unique_global_name("__cl_", self.compound_literal_counter)?;
        self.compound_literal_counter = next;
        let gid = self.module.add_global(GlobalVar {
            name,
            ty: mty,
            linkage: Linkage::Internal,
            is_const,
            thread_local: false,
            align: None,
            init: None,
            span,
        })?;
        self.compound_literal_globals.insert(id, gid);
        let hint = self.source_type_hint(rty)?;
        self.module.debug_mut().set_global_hint(gid, hint);
        let cinit = self.lower_const_init(init, rty, mty)?;
        self.module.global_mut(gid).init = Some(cinit);
        Ok(gid)
    }

    fn is_signed_resolved(&self, rty: ResolvedTypeId) -> bool {
        match *self.resolved.ty(self.resolved.unqualified(rty)) {
            ResolvedType::Int { signed, .. } => signed,
            ResolvedType::Enum(eid) => self.resolved.enum_underlying(eid).0,
            _ => false,
        }
    }

    #[expect(
        clippy::cast_precision_loss,
        reason = "C constant integer-to-float conversion intentionally rounds to IEEE-754 float"
    )]
    fn convert_const_scalar(
        &self,
        cval: &ConstValue,
        src_rty: ResolvedTypeId,
        dst_kind: &MirType,
        dst_mty: MirTypeId,
    ) -> Result<ConstValue> {
        match *cval {
            ConstValue::Int { bits, value } => {
                if self.is_signed_resolved(src_rty) {
                    Ok(const_from_i128(bits.sext(value), dst_kind, dst_mty))
                } else {
                    let u = bits.trunc(value);
                    Ok(match dst_kind {
                        MirType::Int(IntBits::I1) => ConstValue::bool(u != 0),
                        MirType::Int(dst) => ConstValue::int(*dst, u),
                        MirType::Float(FloatKind::F32) => ConstValue::f32(u as f32),
                        MirType::Float(FloatKind::F64) => ConstValue::f64(u as f64),
                        MirType::Float(FloatKind::F128) => {
                            ConstValue::Float128(crate::const_eval::u128_to_f128_bits(u))
                        }
                        _ => {
                            return Err(Error::Unsupported(
                                "unsupported static compound literal conversion".to_string(),
                            ));
                        }
                    })
                }
            }
            ConstValue::Float32(bits) => Ok(const_from_f64(
                f64::from(f32::from_bits(bits)),
                dst_kind,
                dst_mty,
            )),
            ConstValue::Float64(bits) => {
                Ok(const_from_f64(f64::from_bits(bits), dst_kind, dst_mty))
            }
            ConstValue::Float128(bits) => Ok(const_from_f128_bits(bits, dst_kind, dst_mty)),
            ConstValue::NullPtr => match dst_kind {
                MirType::Int(IntBits::I1) => Ok(ConstValue::bool(false)),
                MirType::Int(dst) => Ok(ConstValue::int(*dst, 0)),
                MirType::Ptr => Ok(ConstValue::NullPtr),
                _ => Err(Error::Unsupported(
                    "unsupported static compound literal conversion".to_string(),
                )),
            },
            _ if *dst_kind == MirType::Int(IntBits::I1)
                && self.is_known_nonnull_const_addr(cval) =>
            {
                Ok(ConstValue::bool(true))
            }
            ConstValue::Zero(_) => Ok(match dst_kind {
                MirType::Int(IntBits::I1) => ConstValue::bool(false),
                MirType::Int(dst) => ConstValue::int(*dst, 0),
                MirType::Float(FloatKind::F32) => ConstValue::Float32(0),
                MirType::Float(FloatKind::F64) => ConstValue::Float64(0),
                MirType::Float(FloatKind::F128) => ConstValue::Float128(0),
                MirType::Ptr => ConstValue::NullPtr,
                _ => ConstValue::Zero(dst_mty),
            }),
            _ => Err(Error::Unsupported(
                "unsupported static compound literal conversion".to_string(),
            )),
        }
    }

    fn lower_const_init(
        &mut self,
        init: &HirInit,
        rty: ResolvedTypeId,
        mty: MirTypeId,
    ) -> Result<ConstValue> {
        let mut tracker = AggregateInitTracker::default();
        let mut path = Vec::new();
        self.lower_const_init_tracked(init, rty, mty, &mut tracker, &mut path)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "lowers string, scalar, and tracked aggregate constant initializers"
    )]
    fn lower_const_init_tracked(
        &mut self,
        init: &HirInit,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        tracker: &mut AggregateInitTracker,
        path: &mut Vec<u64>,
    ) -> Result<ConstValue> {
        let unqual = self.resolved.unqualified(rty);
        if let Some((str_node, sym, length)) =
            unwrap_char_array_string(self.hir, self.resolved, init, unqual)
        {
            tracker.clear_subtree(path);
            let mir_len = mir_array_len(&self.module, mty);
            ensure_not_fam_init(length, mir_len, true)?;
            return match self.hir.string_literal_encoding(str_node) {
                StringEncoding::Narrow | StringEncoding::Utf8 => {
                    let mut bytes = self
                        .hir
                        .resolve_string_literal_bytes(str_node, sym)
                        .to_vec();
                    bytes.push(0);
                    let target_len = mir_len.or(length).unwrap_or(bytes.len() as u64);
                    let rem = MAX_CONST_ARRAY_BYTES.saturating_sub(self.materialized_const_bytes);
                    if target_len <= rem as u64 {
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "target_len <= rem <= MAX_CONST_ARRAY_BYTES fits in usize"
                        )]
                        let target_usize = target_len as usize;
                        self.materialized_const_bytes += target_usize;
                        bytes.resize(target_usize, 0);
                        Ok(ConstValue::Bytes(bytes))
                    } else if bytes.iter().all(|&b| b == 0) {
                        Ok(ConstValue::Zero(mty))
                    } else {
                        Err(Error::Unsupported(
                            "static string array initializer exceeds materialization limit"
                                .to_string(),
                        ))
                    }
                }
                StringEncoding::Wide | StringEncoding::Utf16 | StringEncoding::Utf32 => {
                    let elem_bits = self.string_elem_bits(str_node);
                    let mut units = self.hir.resolve_string_literal_units_with_wchar_width(
                        str_node,
                        sym,
                        self.resolved.wchar_width(),
                    );
                    units.push(0);
                    let target_len = mir_len.or(length).unwrap_or(units.len() as u64);
                    let rem =
                        MAX_CONST_ARRAY_ELEMENTS.saturating_sub(self.materialized_const_elements);
                    if target_len <= rem as u64 {
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "target_len <= rem <= MAX_CONST_ARRAY_ELEMENTS fits in usize"
                        )]
                        let target_usize = target_len as usize;
                        self.materialized_const_elements += target_usize;
                        units.resize(target_usize, 0);
                        let elements = units
                            .into_iter()
                            .map(|u| ConstValue::int(elem_bits, u128::from(u)))
                            .collect();
                        Ok(ConstValue::Aggregate { ty: mty, elements })
                    } else if units.iter().all(|&u| u == 0) {
                        Ok(ConstValue::Zero(mty))
                    } else {
                        Err(Error::Unsupported(
                            "static wide string array initializer exceeds materialization limit"
                                .to_string(),
                        ))
                    }
                }
            };
        }
        match (init, self.resolved.ty(unqual).clone()) {
            (HirInit::Expr(_), ResolvedType::Array { .. }) => Err(Error::Unsupported(
                "unsupported static array initializer".to_string(),
            )),
            (HirInit::Expr(expr), _) => {
                tracker.clear_subtree(path);
                self.eval_const_expr(*expr, mty)
            }
            (HirInit::List(entries), ResolvedType::Array { .. } | ResolvedType::Record(_)) => {
                tracker.clear_subtree(path);
                let mut pos = 0_usize;
                self.lower_const_aggregate(
                    entries,
                    &mut pos,
                    unqual,
                    mty,
                    None,
                    LeadDesig::None,
                    true,
                    tracker,
                    path,
                )
            }
            (HirInit::List(entries), _) => {
                if let Some(first) = entries.first() {
                    self.lower_const_init_tracked(&first.value, unqual, mty, tracker, path)
                } else {
                    tracker.clear_subtree(path);
                    Ok(ConstValue::Zero(mty))
                }
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors lower_const_aggregate state for zero-only or non-initable array lowering without materializing elements"
    )]
    fn lower_const_array_without_materializing(
        &mut self,
        entries: &[stratum_hir::InitEntry],
        pos: &mut usize,
        element: ResolvedTypeId,
        elem_mty: MirTypeId,
        mty: MirTypeId,
        max_len: u64,
        mut lead: LeadDesig<'_>,
        is_root: bool,
        require_all_zero: bool,
        tracker: &mut AggregateInitTracker,
        path: &mut Vec<u64>,
    ) -> Result<ConstValue> {
        let mut cursor = 0_u64;
        while *pos < entries.len() {
            let entry = entries.index(*pos);
            let cur_desigs: &[Designator] = match lead {
                LeadDesig::Remaining(d) => d,
                LeadDesig::Consumed => &[],
                LeadDesig::None => {
                    if !is_root && !entry.designators.is_empty() {
                        break;
                    }
                    &entry.designators
                }
            };
            let had_lead = !matches!(lead, LeadDesig::None);
            lead = LeadDesig::None;
            let rest: &[Designator] = if cur_desigs.is_empty() {
                &[]
            } else {
                let Some(idx) = self.eval_index_designator(cur_desigs)? else {
                    *pos += 1;
                    continue;
                };
                cursor = idx;
                cur_desigs.index(1..)
            };
            if cursor >= max_len {
                if !cur_desigs.is_empty() || is_root {
                    *pos += 1;
                    continue;
                }
                break;
            }
            if rest.is_empty()
                && cur_desigs.is_empty()
                && is_zero_init_brace_elided(self.hir, self.resolved, element, &entry.value)
            {
                if had_lead {
                    lead = LeadDesig::Consumed;
                }
                cursor = max_len;
                continue;
            }
            path.push(cursor);
            let before = *pos;
            let cval_res = if !rest.is_empty() {
                tracker.mark_descendant(path);
                self.lower_const_aggregate(
                    entries,
                    pos,
                    element,
                    elem_mty,
                    None,
                    LeadDesig::Remaining(rest),
                    false,
                    tracker,
                    path,
                )
            } else if is_braceless_subaggregate(self.hir, self.resolved, element, &entry.value) {
                tracker.clear_subtree(path);
                let r = if is_zero_init_brace_elided(self.hir, self.resolved, element, &entry.value)
                {
                    Ok(ConstValue::Zero(elem_mty))
                } else {
                    let sub_lead = if !cur_desigs.is_empty() || had_lead {
                        LeadDesig::Consumed
                    } else {
                        LeadDesig::None
                    };
                    self.lower_const_aggregate(
                        entries, pos, element, elem_mty, None, sub_lead, false, tracker, path,
                    )
                };
                tracker.mark_whole(path);
                r
            } else {
                let r =
                    self.lower_const_init_tracked(&entry.value, element, elem_mty, tracker, path);
                tracker.mark_whole(path);
                *pos += 1;
                r
            };
            let _ = path.pop();
            let cval = cval_res?;
            if require_all_zero && !is_const_all_zero(&cval) {
                return Err(Error::Unsupported(
                    "static array initializer exceeds materialization limit".to_string(),
                ));
            }
            if *pos == before {
                *pos += 1;
            }
            cursor = cursor.saturating_add(1);
        }
        Ok(ConstValue::Zero(mty))
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "handles arrays, structs, unions, unnamed bit-fields, multi-level designators, and brace elision"
    )]
    fn lower_const_aggregate(
        &mut self,
        entries: &[stratum_hir::InitEntry],
        pos: &mut usize,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        existing: Option<ConstValue>,
        mut lead: LeadDesig<'_>,
        is_root: bool,
        tracker: &mut AggregateInitTracker,
        path: &mut Vec<u64>,
    ) -> Result<ConstValue> {
        let unqual = self.resolved.unqualified(rty);
        match self.resolved.ty(unqual).clone() {
            ResolvedType::Array { element, length } => {
                let elem_mty = self.lower_type(element)?;
                let mir_len = mir_array_len(&self.module, mty);
                ensure_not_fam_init(length, mir_len, *pos < entries.len())?;
                let max_len = mir_len.or(length).unwrap_or(entries.len() as u64);
                if type_has_no_initable_members(self.resolved, element) {
                    return self.lower_const_array_without_materializing(
                        entries, pos, element, elem_mty, mty, max_len, lead, is_root, false,
                        tracker, path,
                    );
                }
                if *pos >= entries.len()
                    || (!is_root
                        && matches!(lead, LeadDesig::None)
                        && !entries.index(*pos).designators.is_empty())
                {
                    return Ok(existing.unwrap_or(ConstValue::Zero(mty)));
                }
                let mut existing = existing;
                let mut elements = if let Some(ConstValue::Aggregate { elements, .. }) =
                    existing.as_mut()
                {
                    core::mem::take(elements)
                } else {
                    let budget_fit = usize::try_from(max_len).ok().and_then(|len| {
                        self.materialized_const_elements
                            .checked_add(len)
                            .filter(|&next| next <= MAX_CONST_ARRAY_ELEMENTS)
                            .map(|next| (len, next))
                    });
                    let Some((len, next_total)) = budget_fit else {
                        if matches!(existing, None | Some(ConstValue::Zero(_))) {
                            return self.lower_const_array_without_materializing(
                                entries, pos, element, elem_mty, mty, max_len, lead, is_root, true,
                                tracker, path,
                            );
                        }
                        return Err(Error::Unsupported(
                            "static array initializer exceeds materialization limit".to_string(),
                        ));
                    };
                    self.materialized_const_elements = next_total;
                    match existing.as_mut() {
                        Some(ConstValue::Bytes(bytes)) => {
                            let mut elems: Vec<ConstValue> = core::mem::take(bytes)
                                .into_iter()
                                .map(|b| ConstValue::int(IntBits::I8, u128::from(b)))
                                .collect();
                            elems.resize(len, ConstValue::Zero(elem_mty));
                            elems
                        }
                        _ => vec![ConstValue::Zero(elem_mty); len],
                    }
                };
                let mut cursor = 0_usize;
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let cur_desigs: &[Designator] = match lead {
                        LeadDesig::Remaining(d) => d,
                        LeadDesig::Consumed => &[],
                        LeadDesig::None => {
                            if !is_root && !entry.designators.is_empty() {
                                break;
                            }
                            &entry.designators
                        }
                    };
                    let had_lead = !matches!(lead, LeadDesig::None);
                    lead = LeadDesig::None;
                    let rest: &[Designator] = if cur_desigs.is_empty() {
                        &[]
                    } else {
                        let Some(idx) = self.eval_index_designator(cur_desigs)? else {
                            *pos += 1;
                            continue;
                        };
                        if idx >= elements.len() as u64 {
                            *pos += 1;
                            continue;
                        }
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "idx < elements.len() fits in usize"
                        )]
                        {
                            cursor = idx as usize;
                        }
                        cur_desigs.index(1..)
                    };
                    if cursor >= elements.len() {
                        if is_root {
                            *pos += 1;
                            continue;
                        }
                        break;
                    }
                    if rest.is_empty()
                        && cur_desigs.is_empty()
                        && is_zero_init_brace_elided(self.hir, self.resolved, element, &entry.value)
                    {
                        if had_lead {
                            lead = LeadDesig::Consumed;
                        }
                        cursor = elements.len();
                        continue;
                    }
                    path.push(cursor as u64);
                    let before = *pos;
                    let cval_res = if !rest.is_empty() {
                        tracker.mark_descendant(path);
                        let prev = elements.index(cursor).clone();
                        self.lower_const_aggregate(
                            entries,
                            pos,
                            element,
                            elem_mty,
                            Some(prev),
                            LeadDesig::Remaining(rest),
                            false,
                            tracker,
                            path,
                        )
                    } else if is_braceless_subaggregate(
                        self.hir,
                        self.resolved,
                        element,
                        &entry.value,
                    ) {
                        tracker.clear_subtree(path);
                        let r = if is_zero_init_brace_elided(
                            self.hir,
                            self.resolved,
                            element,
                            &entry.value,
                        ) {
                            Ok(ConstValue::Zero(elem_mty))
                        } else {
                            let sub_lead = if !cur_desigs.is_empty() || had_lead {
                                LeadDesig::Consumed
                            } else {
                                LeadDesig::None
                            };
                            self.lower_const_aggregate(
                                entries, pos, element, elem_mty, None, sub_lead, false, tracker,
                                path,
                            )
                        };
                        tracker.mark_whole(path);
                        r
                    } else {
                        let r = self.lower_const_init_tracked(
                            &entry.value,
                            element,
                            elem_mty,
                            tracker,
                            path,
                        );
                        tracker.mark_whole(path);
                        *pos += 1;
                        r
                    };
                    let _ = path.pop();
                    let cval = cval_res?;
                    if *pos == before {
                        *pos += 1;
                    }
                    *elements.index_mut(cursor) = cval;
                    cursor += 1;
                }
                Ok(ConstValue::Aggregate { ty: mty, elements })
            }
            ResolvedType::Record(rec_id) => {
                let rec = self.resolved.record(rec_id);
                let fields = rec.fields.clone();
                if rec.kind == RecordKind::Union {
                    if fields.is_empty() {
                        if is_root {
                            *pos = entries.len();
                        } else if !matches!(lead, LeadDesig::None) && *pos < entries.len() {
                            *pos += 1;
                        }
                        return Ok(ConstValue::Zero(mty));
                    }
                    let mut existing = existing;
                    let mut active: Option<(usize, ConstValue)> = match existing.as_mut() {
                        Some(ConstValue::Union { field, value, .. }) => Some((
                            *field,
                            core::mem::replace(value.as_mut(), ConstValue::NullPtr),
                        )),
                        _ => None,
                    };
                    while *pos < entries.len() {
                        let entry = entries.index(*pos);
                        let cur_desigs: &[Designator] = match lead {
                            LeadDesig::Remaining(d) => d,
                            LeadDesig::Consumed => &[],
                            LeadDesig::None => {
                                if !is_root && !entry.designators.is_empty() {
                                    break;
                                }
                                &entry.designators
                            }
                        };
                        let had_lead = !matches!(lead, LeadDesig::None);
                        lead = LeadDesig::None;
                        let prev_union_field =
                            tracker.active_union_field.get(path.as_slice()).copied();
                        let (target_idx, rest): (usize, &[Designator]) = if cur_desigs.is_empty() {
                            if prev_union_field.is_some() {
                                if is_root {
                                    *pos += 1;
                                    continue;
                                }
                                break;
                            }
                            let Some(idx) = first_named_union_field(self.resolved, &fields) else {
                                if is_root {
                                    *pos += 1;
                                    continue;
                                }
                                if had_lead {
                                    *pos += 1;
                                }
                                break;
                            };
                            (idx, &[])
                        } else {
                            let Some((idx, nested)) =
                                find_field_designator_step(self.resolved, rec_id, cur_desigs)
                            else {
                                *pos += 1;
                                continue;
                            };
                            let rest = if nested {
                                cur_desigs
                            } else {
                                cur_desigs.index(1..)
                            };
                            (idx, rest)
                        };
                        let prev_whole = tracker.is_touched_whole(path);
                        // Preserve-sibling model (ISO C11/C17 §6.7.9p19 + WG14 DR 413 / Clang
                        // 20/21): after a whole-object union/aggregate expression initializer
                        // (`prev_whole && prev_union_field.is_none()`), a nested subobject
                        // designator (`!rest.is_empty()`) preserves sibling fields when targeting
                        // the same active union member, treats an all-zero prior union as a
                        // zero-initialized target member (byte-identical to runtime), and rejects
                        // non-zero cross-member byte punning with `Error::Unsupported` so static/
                        // constexpr lowering never silently diverges from runtime memory bytes.
                        let switching_member =
                            prev_union_field.is_some_and(|prev| prev != target_idx);
                        let replacing_whole =
                            (prev_union_field.is_some() || prev_whole) && rest.is_empty();
                        if !switching_member
                            && !replacing_whole
                            && prev_whole
                            && prev_union_field.is_none()
                            && let Some((prev_idx, prev_val)) = active.as_ref()
                            && *prev_idx != target_idx
                        {
                            if is_const_all_zero(prev_val) {
                                active = None;
                                tracker.clear_subtree(path);
                            } else {
                                return Err(Error::Unsupported(
                                    "cross-member union subobject override after constant union expression is not supported"
                                        .to_string(),
                                ));
                            }
                        }
                        if switching_member || replacing_whole {
                            active = None;
                            tracker.clear_subtree(path);
                        }
                        tracker.active_union_field.insert(path.clone(), target_idx);
                        let f = fields.index(target_idx);
                        let fmty = self.lower_type(f.ty)?;
                        let prev_val = active.take().map(|(_, val)| val);
                        path.push(target_idx as u64);
                        let before = *pos;
                        let updated_res = if !rest.is_empty() {
                            tracker.mark_descendant(path);
                            self.lower_const_aggregate(
                                entries,
                                pos,
                                f.ty,
                                fmty,
                                prev_val,
                                LeadDesig::Remaining(rest),
                                false,
                                tracker,
                                path,
                            )
                        } else if is_braceless_subaggregate(
                            self.hir,
                            self.resolved,
                            f.ty,
                            &entry.value,
                        ) {
                            let r = if is_zero_init_brace_elided(
                                self.hir,
                                self.resolved,
                                f.ty,
                                &entry.value,
                            ) {
                                Ok(ConstValue::Zero(fmty))
                            } else {
                                let sub_lead = if !cur_desigs.is_empty() || had_lead {
                                    LeadDesig::Consumed
                                } else {
                                    LeadDesig::None
                                };
                                self.lower_const_aggregate(
                                    entries, pos, f.ty, fmty, None, sub_lead, false, tracker, path,
                                )
                            };
                            tracker.mark_whole(path);
                            r
                        } else {
                            let r = self.lower_const_init_tracked(
                                &entry.value,
                                f.ty,
                                fmty,
                                tracker,
                                path,
                            );
                            tracker.mark_whole(path);
                            *pos += 1;
                            r
                        };
                        let _ = path.pop();
                        let updated = updated_res?;
                        if *pos == before {
                            if !cur_desigs.is_empty() || is_root {
                                *pos += 1;
                            } else if had_lead {
                                lead = LeadDesig::Consumed;
                            }
                        }
                        active = Some((target_idx, updated));
                        if !is_root {
                            break;
                        }
                    }
                    return Ok(match active {
                        Some((field, val)) => ConstValue::Union {
                            ty: mty,
                            field,
                            value: Box::new(val),
                        },
                        None => ConstValue::Zero(mty),
                    });
                }

                let mir_fields = self.module.ty(mty).struct_fields().to_vec();
                let mut existing = existing;
                let mut elements =
                    if let Some(ConstValue::Aggregate { elements, .. }) = existing.as_mut() {
                        core::mem::take(elements)
                    } else {
                        mir_fields.iter().map(|f| ConstValue::Zero(f.ty)).collect()
                    };
                let mut cursor = 0_usize;
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let cur_desigs: &[Designator] = match lead {
                        LeadDesig::Remaining(d) => d,
                        LeadDesig::Consumed => &[],
                        LeadDesig::None => {
                            if !is_root && !entry.designators.is_empty() {
                                break;
                            }
                            &entry.designators
                        }
                    };
                    let had_lead = !matches!(lead, LeadDesig::None);
                    lead = LeadDesig::None;
                    let rest: &[Designator] = if cur_desigs.is_empty() {
                        // Skip unnamed bit-fields and empty anonymous records during positional
                        // initialization.
                        while cursor < fields.len()
                            && !field_is_initable(self.resolved, fields.index(cursor))
                        {
                            cursor += 1;
                        }
                        &[]
                    } else {
                        let Some((idx, nested)) =
                            find_field_designator_step(self.resolved, rec_id, cur_desigs)
                        else {
                            *pos += 1;
                            continue;
                        };
                        cursor = idx;
                        if nested {
                            cur_desigs
                        } else {
                            cur_desigs.index(1..)
                        }
                    };
                    let Some(field) = fields.get(cursor) else {
                        if is_root {
                            *pos += 1;
                            continue;
                        }
                        break;
                    };
                    let fmty = mir_fields.index(cursor).ty;
                    path.push(cursor as u64);
                    let before = *pos;
                    let cval_res = if !rest.is_empty() {
                        tracker.mark_descendant(path);
                        let prev = elements.index(cursor).clone();
                        self.lower_const_aggregate(
                            entries,
                            pos,
                            field.ty,
                            fmty,
                            Some(prev),
                            LeadDesig::Remaining(rest),
                            false,
                            tracker,
                            path,
                        )
                    } else if is_braceless_subaggregate(
                        self.hir,
                        self.resolved,
                        field.ty,
                        &entry.value,
                    ) {
                        tracker.clear_subtree(path);
                        let r = if is_zero_init_brace_elided(
                            self.hir,
                            self.resolved,
                            field.ty,
                            &entry.value,
                        ) {
                            Ok(ConstValue::Zero(fmty))
                        } else {
                            let sub_lead = if !cur_desigs.is_empty() || had_lead {
                                LeadDesig::Consumed
                            } else {
                                LeadDesig::None
                            };
                            self.lower_const_aggregate(
                                entries, pos, field.ty, fmty, None, sub_lead, false, tracker, path,
                            )
                        };
                        tracker.mark_whole(path);
                        r
                    } else {
                        let r = self.lower_const_init_tracked(
                            &entry.value,
                            field.ty,
                            fmty,
                            tracker,
                            path,
                        );
                        tracker.mark_whole(path);
                        *pos += 1;
                        r
                    };
                    let _ = path.pop();
                    let cval = cval_res?;
                    if *pos == before {
                        if !cur_desigs.is_empty() {
                            *pos += 1;
                        } else if had_lead {
                            lead = LeadDesig::Consumed;
                        }
                    }
                    *elements.index_mut(cursor) = cval;
                    cursor += 1;
                }
                Ok(ConstValue::Aggregate { ty: mty, elements })
            }
            _ => Err(Error::Bridge(
                "excess initializer designators on scalar object".to_string(),
            )),
        }
    }

    fn unwrap_generic_expr(&self, id: HirNodeId) -> HirNodeId {
        unwrap_generic_node(self.hir, self.resolved, id)
    }

    fn eval_char_literal(&self, c: u32, encoding: CharEncoding) -> i128 {
        match encoding {
            CharEncoding::Narrow => {
                if c <= 0xff && self.resolved.plain_char_signed() {
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_possible_wrap,
                        reason = "ordinary narrow character constants convert through signed plain char"
                    )]
                    let signed = (c as u8) as i8;
                    i128::from(signed)
                } else {
                    apply_int_cast(i128::from(c), self.resolved.int_width(), true)
                }
            }
            CharEncoding::Utf8 => i128::from(c & 0xff),
            CharEncoding::Utf16 => i128::from(c & 0xffff),
            CharEncoding::Utf32 => i128::from(c),
            CharEncoding::Wide => {
                let (signed, width, _) = self.hir.wchar_type().unwrap_or_else(|| {
                    (true, self.resolved.int_width(), stratum_hir::IntRank::Int)
                });
                apply_int_cast(i128::from(c), width, signed)
            }
        }
    }

    fn peel_array_element(&self, mut rty: ResolvedTypeId) -> ResolvedTypeId {
        loop {
            let unqual = self.resolved.unqualified(rty);
            if let ResolvedType::Array { element, .. } = *self.resolved.ty(unqual) {
                rty = element;
            } else {
                return rty;
            }
        }
    }

    fn node_float_bits(&self, id: HirNodeId) -> Option<u32> {
        let rty = self.resolved.node_type(id)?;
        match *self.resolved.ty(self.resolved.unqualified(rty)) {
            ResolvedType::Float { bits } => Some(bits),
            _ => None,
        }
    }

    fn resolved_type_is_vla(&self, mut rty: ResolvedTypeId) -> bool {
        loop {
            match *self.resolved.ty(self.resolved.unqualified(rty)) {
                ResolvedType::Array { length: None, .. } => return true,
                ResolvedType::Array { element, .. } => rty = element,
                _ => return false,
            }
        }
    }

    fn vla_array_shape(&mut self, mut rty: ResolvedTypeId) -> Result<Option<VlaShape>> {
        let mut dim_const_lens = Vec::new();
        while let ResolvedType::Array { element, length } =
            *self.resolved.ty(self.resolved.unqualified(rty))
        {
            if !self.resolved_type_is_vla(rty) {
                break;
            }
            dim_const_lens.push(length);
            rty = element;
        }
        let leaf_mty = self.lower_type(rty)?;
        let inner_vm = self.vm_inner_vla_shape(rty)?.map(Box::new);
        Ok(Some(VlaShape {
            leaf_mty,
            dim_const_lens,
            inner_vm,
        }))
    }

    /// Returns the innermost VLA array type nested inside a variably modified
    /// pointer/array/function chain (e.g. `int (*)[n]`, `int (**)[n]`, `int (*[2])[n]`,
    /// `int (*(*)(void))[n]`), or `None` if `rty` is directly a VLA or does not contain a pointer
    /// to a VLA.
    fn vm_inner_vla_type(&self, mut rty: ResolvedTypeId) -> Option<ResolvedTypeId> {
        if self.resolved_type_is_vla(rty) {
            return None;
        }
        loop {
            match *self.resolved.ty(self.resolved.unqualified(rty)) {
                ResolvedType::Pointer(pointee) => {
                    if self.resolved_type_is_vla(pointee) {
                        return Some(pointee);
                    }
                    rty = pointee;
                }
                ResolvedType::Array {
                    element,
                    length: Some(_),
                } => {
                    rty = element;
                }
                ResolvedType::Function { ret, .. } => {
                    rty = ret;
                }
                _ => return None,
            }
        }
    }

    fn vm_inner_vla_shape(&mut self, rty: ResolvedTypeId) -> Result<Option<VlaShape>> {
        if let Some(vla_ty) = self.vm_inner_vla_type(rty) {
            self.vla_array_shape(vla_ty)
        } else {
            Ok(None)
        }
    }

    fn const_val_matches_type(&self, cval: &ConstValue, target_ty: MirTypeId) -> bool {
        match (cval, self.module.ty(target_ty)) {
            (ConstValue::Int { bits, .. }, MirType::Int(tb)) => bits == tb,
            (ConstValue::Float32(_), MirType::Float(FloatKind::F32))
            | (ConstValue::Float64(_), MirType::Float(FloatKind::F64))
            | (ConstValue::Float128(_), MirType::Float(FloatKind::F128))
            | (
                ConstValue::NullPtr | ConstValue::GlobalAddr { .. } | ConstValue::FuncAddr(_),
                MirType::Ptr,
            ) => true,
            (
                ConstValue::Zero(ty)
                | ConstValue::Undef(ty)
                | ConstValue::Aggregate { ty, .. }
                | ConstValue::Union { ty, .. },
                _,
            ) => *ty == target_ty,
            _ => false,
        }
    }

    fn eval_const_expr(&mut self, id: HirNodeId, target_ty: MirTypeId) -> Result<ConstValue> {
        let orig_id = id;
        let id = self.unwrap_generic_expr(id);
        let mty_kind = self.module.ty(target_ty).clone();
        if mty_kind == MirType::Ptr {
            if let Some(addr) = self.eval_const_addr(id)? {
                return Ok(addr);
            }
            if self.eval_const_i128(orig_id) == Some(0) {
                return Ok(ConstValue::NullPtr);
            }
            return Err(Error::Unsupported(
                "unsupported static pointer initializer".to_string(),
            ));
        }
        if mty_kind == MirType::Int(IntBits::I1)
            && let Some(truthy) = self.eval_const_truthy(orig_id)
        {
            return Ok(ConstValue::bool(truthy));
        }
        if let HirNode::Ternary {
            cond,
            then_expr,
            else_expr,
        } = *self.hir.node(id)
            && !self.module.ty(target_ty).is_scalar()
            && let Some(take_then) = self.eval_const_truthy(cond)
        {
            let branch = if take_then { then_expr } else { else_expr };
            return self.eval_const_expr(branch, target_ty);
        }
        if let HirNode::CompoundLiteral { init, .. } = self.hir.node(id) {
            let init = init.clone();
            let literal_rty = bridge_req(
                self.resolved.node_type(id),
                "missing resolved type for compound literal",
            )?;
            let literal_mir_ty = self.lower_type(literal_rty)?;
            let cval = self.lower_const_init(&init, literal_rty, literal_mir_ty)?;
            if literal_mir_ty == target_ty {
                return Ok(cval);
            }
            return self.convert_const_scalar(&cval, literal_rty, &mty_kind, target_ty);
        }
        if let HirNode::Name(_) = self.hir.node(id)
            && let Some(sym_id) = self.resolved.resolution(id)
            && let Some(cval) = self.constexpr_values.get(&sym_id).cloned()
            && self.const_val_matches_type(&cval, target_ty)
        {
            return Ok(cval);
        }
        if let Some(v) = self.eval_const_i128(orig_id) {
            return Ok(const_from_i128(v, &mty_kind, target_ty));
        }
        if (self.node_float_bits(id) == Some(128) || mty_kind == MirType::Float(FloatKind::F128))
            && let Some(bits) = self.eval_const_f128(id)?
        {
            return Ok(const_from_f128_bits(bits, &mty_kind, target_ty));
        }
        if let Some(f) = self.eval_const_f64(id)? {
            return Ok(const_from_f64(f, &mty_kind, target_ty));
        }
        Err(Error::Unsupported(
            "unsupported static initializer expression".to_string(),
        ))
    }

    const fn int_width_to_mir_bits(width: IntWidth) -> IntBits {
        match width {
            IntWidth::W8 => IntBits::I8,
            IntWidth::W16 => IntBits::I16,
            IntWidth::W32 => IntBits::I32,
            IntWidth::W64 => IntBits::I64,
        }
    }

    fn ptr_int_bits(&self) -> IntBits {
        self.options.data_layout.map_or_else(
            || Self::int_width_to_mir_bits(self.hir.pointer_width().unwrap_or(IntWidth::W64)),
            crate::layout::DataLayout::pointer_int_bits,
        )
    }

    #[expect(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "target integer and pointer widths are at most 64 bits so sign-extended offset fits in i64"
    )]
    const fn wrap_signed_offset(offset: i128, bits: IntBits) -> i64 {
        bits.sext(offset as u128) as i64
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates all static C11/C23 address constant forms including casts, ternaries, deref array decay, constexpr pointers, and pointer arithmetic"
    )]
    fn eval_const_addr(&mut self, id: HirNodeId) -> Result<Option<ConstValue>> {
        let id = self.unwrap_generic_expr(id);
        let span = self.hir.span(id);
        match self.hir.node(id) {
            HirNode::Nullptr => Ok(Some(ConstValue::NullPtr)),
            HirNode::StringLiteral(sym) => {
                let gid = self.intern_string_global(id, *sym, span)?;
                Ok(Some(ConstValue::GlobalAddr {
                    global: gid,
                    offset: 0,
                }))
            }
            HirNode::Name(_) => {
                let sym_id = bridge_req(self.resolved.resolution(id), "unresolved name")?;
                if let Some(&fid) = self.func_map.get(&sym_id) {
                    return Ok(Some(ConstValue::FuncAddr(fid)));
                }
                if let Some(&gid) = self.global_map.get(&sym_id)
                    && matches!(
                        self.resolved
                            .ty(self.resolved.unqualified(self.resolved.symbol(sym_id).ty)),
                        ResolvedType::Array { .. }
                    )
                {
                    return Ok(Some(ConstValue::GlobalAddr {
                        global: gid,
                        offset: 0,
                    }));
                }
                if let Some(cval) = self.constexpr_values.get(&sym_id) {
                    match cval {
                        ConstValue::NullPtr
                        | ConstValue::GlobalAddr { .. }
                        | ConstValue::FuncAddr(_) => return Ok(Some(cval.clone())),
                        ConstValue::Zero(zty) if *self.module.ty(*zty) == MirType::Ptr => {
                            return Ok(Some(ConstValue::NullPtr));
                        }
                        _ => {}
                    }
                }
                Ok(None)
            }
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand,
            } => self.eval_const_lvalue_addr(*operand),
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => {
                if self.resolved.node_type(id).is_some_and(|t| {
                    matches!(
                        self.resolved.ty(self.resolved.unqualified(t)),
                        ResolvedType::Array { .. } | ResolvedType::Function { .. }
                    )
                }) {
                    self.eval_const_addr(*operand)
                } else {
                    Ok(None)
                }
            }
            HirNode::Member { .. } | HirNode::Index { .. } => {
                if self.resolved.node_type(id).is_some_and(|t| {
                    matches!(
                        self.resolved.ty(self.resolved.unqualified(t)),
                        ResolvedType::Array { .. }
                    )
                }) {
                    self.eval_const_lvalue_addr(id)
                } else {
                    Ok(None)
                }
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let Some(take_then) = self.eval_const_truthy(*cond) else {
                    return Ok(None);
                };
                let branch = if take_then { *then_expr } else { *else_expr };
                if let Some(addr) = self.eval_const_addr(branch)? {
                    Ok(Some(addr))
                } else if self.eval_const_i128(branch) == Some(0) {
                    Ok(Some(ConstValue::NullPtr))
                } else {
                    Ok(None)
                }
            }
            HirNode::Cast { operand, .. } => {
                let target_rty = self
                    .resolved
                    .node_type(id)
                    .map(|t| self.resolved.unqualified(t));
                let ptr_bits = self.ptr_int_bits();
                let target_bits = target_rty.and_then(|t| match *self.resolved.ty(t) {
                    ResolvedType::Pointer(_) => Some((true, ptr_bits)),
                    ResolvedType::Int { width, .. }
                        if width.bits() >= u32::from(ptr_bits.bits()) =>
                    {
                        Some((false, Self::int_width_to_mir_bits(width)))
                    }
                    _ => None,
                });
                if let Some((is_ptr_target, dst_bits)) = target_bits {
                    if let Some(addr) = self.eval_const_addr(*operand)? {
                        let src_int_bits = self.resolved.node_type(*operand).and_then(|t| {
                            match *self.resolved.ty(self.resolved.unqualified(t)) {
                                ResolvedType::Int { width, .. } => {
                                    Some(Self::int_width_to_mir_bits(width))
                                }
                                _ => None,
                            }
                        });
                        let addr = match (addr, src_int_bits) {
                            (ConstValue::GlobalAddr { global, offset }, Some(src_bits))
                                if is_ptr_target || dst_bits <= src_bits =>
                            {
                                ConstValue::GlobalAddr {
                                    global,
                                    offset: Self::wrap_signed_offset(i128::from(offset), dst_bits),
                                }
                            }
                            (addr, _) => addr,
                        };
                        Ok(Some(addr))
                    } else if is_ptr_target && self.eval_const_i128(*operand) == Some(0) {
                        Ok(Some(ConstValue::NullPtr))
                    } else {
                        Ok(None)
                    }
                } else {
                    Ok(None)
                }
            }
            HirNode::Binary {
                op: op @ (BinaryOp::Add | BinaryOp::Sub),
                lhs,
                rhs,
            } => {
                let (base_node, addr, idx_node, sign) =
                    if let Some(a) = self.eval_const_addr(*lhs)? {
                        (
                            *lhs,
                            a,
                            *rhs,
                            if *op == BinaryOp::Add { 1_i128 } else { -1 },
                        )
                    } else if *op == BinaryOp::Add
                        && let Some(a) = self.eval_const_addr(*rhs)?
                    {
                        (*rhs, a, *lhs, 1_i128)
                    } else {
                        return Ok(None);
                    };
                let ConstValue::GlobalAddr { global, offset } = addr else {
                    return Ok(None);
                };
                let Some(idx) = self.eval_const_i128(idx_node) else {
                    return Ok(None);
                };
                let base_is_int = self.resolved.node_type(base_node).is_some_and(|t| {
                    matches!(
                        self.resolved.ty(self.resolved.unqualified(t)),
                        ResolvedType::Int { .. }
                    )
                });
                let res_int_bits = self.resolved.node_type(id).and_then(|t| {
                    match *self.resolved.ty(self.resolved.unqualified(t)) {
                        ResolvedType::Int { width, .. } => Some(Self::int_width_to_mir_bits(width)),
                        _ => None,
                    }
                });
                if !base_is_int && res_int_bits.is_some() {
                    return Ok(None);
                }
                let delta = if idx == 0 {
                    0_i128
                } else {
                    let stride = self.const_ptr_elem_stride(base_node)?;
                    sign.wrapping_mul(idx.wrapping_mul(i128::from(stride)))
                };
                let new_off = i128::from(offset).wrapping_add(delta);
                if base_is_int && let Some(int_bits) = res_int_bits {
                    Ok(Some(ConstValue::GlobalAddr {
                        global,
                        offset: Self::wrap_signed_offset(new_off, int_bits),
                    }))
                } else {
                    Ok(i64::try_from(new_off)
                        .ok()
                        .map(|o| ConstValue::GlobalAddr { global, offset: o }))
                }
            }
            HirNode::CompoundLiteral { init, .. } => {
                let Some(cl_rty) = self.resolved.node_type(id) else {
                    return Ok(None);
                };
                match self.resolved.ty(self.resolved.unqualified(cl_rty)) {
                    ResolvedType::Array { .. } => {
                        let init = init.clone();
                        let gid = self.intern_compound_literal_global(id, &init)?;
                        Ok(Some(ConstValue::GlobalAddr {
                            global: gid,
                            offset: 0,
                        }))
                    }
                    ResolvedType::Pointer(_) => {
                        let init = init.clone();
                        let ptr_mty = self.module.ty_ptr()?;
                        let cval = self.lower_const_init(&init, cl_rty, ptr_mty)?;
                        if matches!(cval, ConstValue::Zero(_)) {
                            Ok(Some(ConstValue::NullPtr))
                        } else {
                            Ok(Some(cval))
                        }
                    }
                    _ => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates static lvalue addresses across names, string/compound literals, derefs, members, and indices"
    )]
    fn eval_const_lvalue_addr(&mut self, id: HirNodeId) -> Result<Option<ConstValue>> {
        let id = self.unwrap_generic_expr(id);
        match self.hir.node(id) {
            HirNode::Name(_) => {
                let sym_id = bridge_req(self.resolved.resolution(id), "unresolved name")?;
                if let Some(&gid) = self.global_map.get(&sym_id) {
                    return Ok(Some(ConstValue::GlobalAddr {
                        global: gid,
                        offset: 0,
                    }));
                }
                if let Some(&fid) = self.func_map.get(&sym_id) {
                    return Ok(Some(ConstValue::FuncAddr(fid)));
                }
                Ok(None)
            }
            HirNode::StringLiteral(sym) => {
                let gid = self.intern_string_global(id, *sym, self.hir.span(id))?;
                Ok(Some(ConstValue::GlobalAddr {
                    global: gid,
                    offset: 0,
                }))
            }
            HirNode::CompoundLiteral { init, .. } => {
                let init = init.clone();
                let gid = self.intern_compound_literal_global(id, &init)?;
                Ok(Some(ConstValue::GlobalAddr {
                    global: gid,
                    offset: 0,
                }))
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.eval_const_addr(*operand),
            HirNode::Member { base, arrow, .. } => {
                let base_addr = if *arrow {
                    self.eval_const_addr(*base)?
                } else {
                    self.eval_const_lvalue_addr(*base)?
                };
                let Some(ConstValue::GlobalAddr { global, offset }) = base_addr else {
                    return Ok(None);
                };
                let steps: Vec<(RecordDefId, usize)> =
                    if let Some(path) = self.resolved.member_field_path(id) {
                        path.to_vec()
                    } else {
                        vec![bridge_req(
                            self.resolved.member_field(id),
                            "unresolved member",
                        )?]
                    };
                let mut total_off = i128::from(offset);
                for (rec_id, field_idx) in steps {
                    let foff = if field_idx == 0
                        || self.resolved.record(rec_id).kind == RecordKind::Union
                    {
                        0
                    } else {
                        let layout = self.options.data_layout.ok_or_else(|| {
                            Error::Unsupported(
                                "static member address initializer requires an explicit target data layout"
                                    .to_string(),
                            )
                        })?;
                        let rec_mty = self.lower_record_type(rec_id)?;
                        layout
                            .field_offset(&self.module, rec_mty, field_idx)
                            .ok_or_else(|| {
                                Error::Bridge(
                                    "field offset overflow in static member address initializer"
                                        .to_string(),
                                )
                            })?
                    };
                    total_off = total_off.wrapping_add(i128::from(foff));
                }
                Ok(i64::try_from(total_off)
                    .ok()
                    .map(|o| ConstValue::GlobalAddr { global, offset: o }))
            }
            HirNode::Index { base, index } => {
                let base_is_ptr_or_arr = self.resolved.node_type(*base).is_some_and(|t| {
                    matches!(
                        self.resolved.ty(self.resolved.unqualified(t)),
                        ResolvedType::Pointer(_) | ResolvedType::Array { .. }
                    )
                });
                let (ptr_node, idx_node) = if base_is_ptr_or_arr {
                    (*base, *index)
                } else {
                    (*index, *base)
                };
                let Some(ConstValue::GlobalAddr { global, offset }) =
                    self.eval_const_addr(ptr_node)?
                else {
                    return Ok(None);
                };
                let Some(idx) = self.eval_const_i128(idx_node) else {
                    return Ok(None);
                };
                let delta = if idx == 0 {
                    0_i128
                } else {
                    let stride = self.const_ptr_elem_stride(ptr_node)?;
                    idx.wrapping_mul(i128::from(stride))
                };
                let new_off = i128::from(offset).wrapping_add(delta);
                Ok(i64::try_from(new_off)
                    .ok()
                    .map(|o| ConstValue::GlobalAddr { global, offset: o }))
            }
            _ => Ok(None),
        }
    }

    fn ensure_complete_pointee_mir_type(&mut self, elem_rty: ResolvedTypeId) -> Result<MirTypeId> {
        let unqual = self.resolved.unqualified(elem_rty);
        match self.resolved.ty(unqual) {
            ResolvedType::Void | ResolvedType::Function { .. } | ResolvedType::Error => {
                return Err(Error::Bridge(
                    "pointer arithmetic requires pointer to complete object type".to_string(),
                ));
            }
            ResolvedType::Record(rec_id) if !self.resolved.record(*rec_id).complete => {
                return Err(Error::Bridge(
                    "pointer arithmetic on pointer to incomplete record type".to_string(),
                ));
            }
            _ => {}
        }
        let mir_ty = self.lower_type(elem_rty)?;
        if !self.module.ty(mir_ty).is_value_type() {
            return Err(Error::Bridge(
                "pointer arithmetic requires pointer to value type".to_string(),
            ));
        }
        Ok(mir_ty)
    }

    fn const_ptr_elem_stride(&mut self, ptr_node: HirNodeId) -> Result<u64> {
        let rty = bridge_req(self.resolved.node_type(ptr_node), "unresolved ptr type")?;
        let (ResolvedType::Pointer(elem_resolved)
        | ResolvedType::Array {
            element: elem_resolved,
            ..
        }) = *self.resolved.ty(self.resolved.unqualified(rty))
        else {
            return Ok(1);
        };
        let elem_mty = self.ensure_complete_pointee_mir_type(elem_resolved)?;
        if matches!(
            *self.module.ty(elem_mty),
            MirType::Int(IntBits::I1 | IntBits::I8)
        ) {
            return Ok(1);
        }
        let layout = self.options.data_layout.ok_or_else(|| {
            Error::Unsupported(
                "static pointer offset initializer requires an explicit target data layout"
                    .to_string(),
            )
        })?;
        layout
            .checked_size_of(&self.module, elem_mty)
            .ok_or_else(|| {
                Error::Bridge("pointee type size overflow in static pointer arithmetic".to_string())
            })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates all integer, comparison, boolean, sizeof/alignof, generic, and cast static constant expressions"
    )]
    fn eval_const_i128(&mut self, id: HirNodeId) -> Option<i128> {
        let is_float = |node: HirNodeId| {
            self.resolved
                .node_type(node)
                .is_some_and(|t| self.resolved.is_float(t))
        };
        if !is_float(id)
            && let Some(v) = self.resolved.const_value(id)
        {
            return Some(v);
        }
        let id = self.unwrap_generic_expr(id);
        if is_float(id) {
            return None;
        }
        if let Some(v) = self.resolved.const_value(id) {
            return Some(v);
        }
        match self.hir.node(id) {
            HirNode::IntLiteral(v) => Some(*v),
            HirNode::CharLiteral { value, encoding } => {
                Some(self.eval_char_literal(*value, *encoding))
            }
            HirNode::BoolLiteral(b) => Some(i128::from(*b)),
            HirNode::Name(_) => {
                let sym = self.resolved.resolution(id)?;
                match self.resolved.symbol(sym).kind {
                    HirSymbolKind::EnumConst { value, .. } => Some(value),
                    _ => self.resolved.constexpr_value(sym).or_else(|| {
                        match self.constexpr_values.get(&sym) {
                            Some(ConstValue::Int { bits, value }) => {
                                let rty = self.resolved.unqualified(self.resolved.symbol(sym).ty);
                                let is_signed = matches!(
                                    *self.resolved.ty(rty),
                                    ResolvedType::Int { signed: true, .. }
                                );
                                Some(if is_signed {
                                    bits.sext(*value)
                                } else {
                                    bits.trunc(*value).cast_signed()
                                })
                            }
                            Some(ConstValue::NullPtr) => Some(0),
                            Some(ConstValue::Zero(zty))
                                if matches!(
                                    self.module.ty(*zty),
                                    MirType::Int(_) | MirType::Ptr
                                ) =>
                            {
                                Some(0)
                            }
                            _ => None,
                        }
                    }),
                }
            }
            HirNode::SizeofType(_) => {
                let layout = self.options.data_layout?;
                let rty = self.resolved.target_type(id)?;
                let mty = self.lower_type(rty).ok()?;
                let sz = layout.checked_size_of(&self.module, mty)?;
                Some(self.cast_const_to_node_type(id, i128::from(sz)))
            }
            HirNode::SizeofExpr(expr) => {
                let layout = self.options.data_layout?;
                let rty = self.resolved.node_type(*expr)?;
                let mty = self.lower_type(rty).ok()?;
                let sz = layout.checked_size_of(&self.module, mty)?;
                Some(self.cast_const_to_node_type(id, i128::from(sz)))
            }
            HirNode::AlignofType(_) => {
                let layout = self.options.data_layout?;
                let rty = self.peel_array_element(self.resolved.target_type(id)?);
                let mty = self.lower_type(rty).ok()?;
                let align = layout.align_of(&self.module, mty);
                Some(self.cast_const_to_node_type(id, i128::from(align)))
            }
            HirNode::AlignofExpr(expr) => {
                let layout = self.options.data_layout?;
                let rty = self.peel_array_element(self.resolved.node_type(*expr)?);
                let mty = self.lower_type(rty).ok()?;
                let align = layout.align_of(&self.module, mty);
                Some(self.cast_const_to_node_type(id, i128::from(align)))
            }
            HirNode::Unary { op, operand } => {
                if *op == UnaryOp::Not {
                    let b = self.eval_const_truthy(*operand)?;
                    return Some(self.cast_const_to_node_type(id, i128::from(!b)));
                }
                let v = self.eval_const_i128(*operand)?;
                let raw = match op {
                    UnaryOp::Plus => v,
                    UnaryOp::Neg => v.wrapping_neg(),
                    UnaryOp::BitNot => !v,
                    _ => return None,
                };
                Some(self.cast_const_to_node_type(id, raw))
            }
            HirNode::Binary { op, lhs, rhs } => self.eval_const_i128_binary(id, *op, *lhs, *rhs),
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let take_then = self.eval_const_truthy(*cond)?;
                let raw = if take_then {
                    self.eval_const_i128(*then_expr)?
                } else {
                    self.eval_const_i128(*else_expr)?
                };
                Some(self.cast_const_to_node_type(id, raw))
            }
            HirNode::Cast { operand, .. } => {
                let dst = self.resolved.target_type(id)?;
                let dst_unqual = self.resolved.unqualified(dst);
                if *self.resolved.ty(dst_unqual) == ResolvedType::Bool
                    && self.is_const_ptr_expr(*operand)
                {
                    return self.eval_const_truthy(*operand).map(i128::from);
                }
                if self.node_float_bits(*operand) == Some(128) {
                    let bits = self.eval_const_f128(*operand).ok().flatten()?;
                    if *self.resolved.ty(dst_unqual) == ResolvedType::Bool {
                        return Some(i128::from((bits & !(1_u128 << 127)) != 0));
                    }
                    let raw = match *self.resolved.ty(dst_unqual) {
                        ResolvedType::Int { signed: false, .. } => {
                            crate::const_eval::f128_to_unsigned_bits(bits, IntBits::I64)
                                .cast_signed()
                        }
                        _ => crate::const_eval::f128_to_signed_bits(bits, IntBits::I128)
                            .cast_signed(),
                    };
                    return Some(apply_resolved_int_cast(self.resolved, raw, dst));
                }
                if self
                    .resolved
                    .node_type(*operand)
                    .is_some_and(|t| self.resolved.is_float(t))
                {
                    let fv = self.eval_const_f64(*operand).ok().flatten()?;
                    if *self.resolved.ty(dst_unqual) == ResolvedType::Bool {
                        return Some(i128::from(fv != 0.0));
                    }
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "C constant cast from floating-point to integer truncates toward zero"
                    )]
                    let raw = fv as i128;
                    return Some(apply_resolved_int_cast(self.resolved, raw, dst));
                }
                if self.resolved.is_integer(dst_unqual)
                    && self.is_const_ptr_expr(*operand)
                    && self.eval_const_addr(*operand).ok().flatten() == Some(ConstValue::NullPtr)
                {
                    return Some(apply_resolved_int_cast(self.resolved, 0, dst));
                }
                let raw = self.eval_const_i128(*operand)?;
                if matches!(*self.resolved.ty(dst_unqual), ResolvedType::Pointer(_)) {
                    if let Some(layout) = self.options.data_layout {
                        let ptr_bits = layout.pointer_int_bits();
                        #[expect(
                            clippy::cast_sign_loss,
                            reason = "two's-complement truncation to target pointer width"
                        )]
                        let masked = ptr_bits.trunc(raw as u128);
                        return i128::try_from(masked).ok();
                    }
                    return (raw == 0).then_some(0);
                }
                Some(apply_resolved_int_cast(self.resolved, raw, dst))
            }
            HirNode::CompoundLiteral { init, .. } => {
                let init = init.clone();
                let dst = self.resolved.node_type(id)?;
                let dst_unqual = self.resolved.unqualified(dst);
                match unwrap_const_scalar_init(&init) {
                    ConstScalarInit::Empty => Some(0),
                    ConstScalarInit::Expr(expr) => {
                        if *self.resolved.ty(dst_unqual) == ResolvedType::Bool {
                            return self.eval_const_truthy(expr).map(i128::from);
                        }
                        if self.node_float_bits(expr) == Some(128) {
                            let bits = self.eval_const_f128(expr).ok().flatten()?;
                            let raw = match *self.resolved.ty(dst_unqual) {
                                ResolvedType::Int { signed: false, .. } => {
                                    crate::const_eval::f128_to_unsigned_bits(bits, IntBits::I64)
                                        .cast_signed()
                                }
                                _ => crate::const_eval::f128_to_signed_bits(bits, IntBits::I128)
                                    .cast_signed(),
                            };
                            return Some(apply_resolved_int_cast(self.resolved, raw, dst));
                        }
                        if self
                            .resolved
                            .node_type(expr)
                            .is_some_and(|t| self.resolved.is_float(t))
                        {
                            let fv = self.eval_const_f64(expr).ok().flatten()?;
                            #[expect(
                                clippy::cast_possible_truncation,
                                reason = "C constant compound literal float-to-integer conversion truncates toward zero"
                            )]
                            let raw = fv as i128;
                            return Some(apply_resolved_int_cast(self.resolved, raw, dst));
                        }
                        let raw = self.eval_const_i128(expr)?;
                        Some(apply_resolved_int_cast(self.resolved, raw, dst))
                    }
                    ConstScalarInit::NonScalar => None,
                }
            }
            _ => None,
        }
    }

    fn is_const_ptr_expr(&self, id: HirNodeId) -> bool {
        let id = self.unwrap_generic_expr(id);
        matches!(self.hir.node(id), HirNode::Nullptr)
            || self.resolved.node_type(id).is_some_and(|t| {
                matches!(
                    self.resolved.ty(self.resolved.unqualified(t)),
                    ResolvedType::Pointer(_)
                        | ResolvedType::Array { .. }
                        | ResolvedType::Function { .. }
                )
            })
    }

    fn eval_const_ptr_operand(&mut self, id: HirNodeId) -> Option<ConstValue> {
        if let Some(addr) = self.eval_const_addr(id).ok().flatten() {
            return Some(addr);
        }
        if self.eval_const_i128(id) == Some(0) {
            return Some(ConstValue::NullPtr);
        }
        None
    }

    fn is_known_nonnull_const_addr(&self, val: &ConstValue) -> bool {
        match val {
            ConstValue::FuncAddr(_) => true,
            ConstValue::GlobalAddr { global, offset } => {
                if *offset < 0 {
                    return false;
                }
                let gty = self.module.global(*global).ty;
                if matches!(self.module.ty(gty), MirType::Array { len: 0, .. }) {
                    return true;
                }
                if let Some(dl) = self.options.data_layout {
                    dl.checked_size_of(&self.module, gty)
                        .is_some_and(|sz| u64::try_from(*offset).is_ok_and(|o| o <= sz))
                } else {
                    true
                }
            }
            _ => false,
        }
    }

    fn eval_const_truthy(&mut self, id: HirNodeId) -> Option<bool> {
        let orig_id = id;
        let id = self.unwrap_generic_expr(id);
        if matches!(self.hir.node(id), HirNode::Nullptr) {
            return Some(false);
        }
        if self.node_float_bits(id) == Some(128) {
            self.eval_const_f128(id)
                .ok()
                .flatten()
                .map(|bits| (bits & !(1_u128 << 127)) != 0)
        } else if self
            .resolved
            .node_type(id)
            .is_some_and(|t| self.resolved.is_float(t))
        {
            self.eval_const_f64(id).ok().flatten().map(|v| v != 0.0)
        } else if self.is_const_ptr_expr(id) {
            if let Some(addr) = self.eval_const_addr(id).ok().flatten() {
                match addr {
                    ConstValue::NullPtr => Some(false),
                    addr if self.is_known_nonnull_const_addr(&addr) => Some(true),
                    _ => None,
                }
            } else {
                self.eval_const_i128(orig_id).map(|v| v != 0)
            }
        } else {
            self.eval_const_i128(orig_id).map(|v| v != 0)
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles logical short-circuiting, float/pointer equality, and integer binary constant folding"
    )]
    fn eval_const_i128_binary(
        &mut self,
        id: HirNodeId,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
    ) -> Option<i128> {
        let eval_op = match op {
            BinaryOp::LogicalAnd => {
                let res = if self.eval_const_truthy(lhs)? {
                    i128::from(self.eval_const_truthy(rhs)?)
                } else {
                    0
                };
                return Some(self.cast_const_to_node_type(id, res));
            }
            BinaryOp::LogicalOr => {
                let res = if self.eval_const_truthy(lhs)? {
                    1
                } else {
                    i128::from(self.eval_const_truthy(rhs)?)
                };
                return Some(self.cast_const_to_node_type(id, res));
            }
            BinaryOp::Eq
            | BinaryOp::Ne
            | BinaryOp::Lt
            | BinaryOp::Le
            | BinaryOp::Gt
            | BinaryOp::Ge => {
                if self.is_const_ptr_expr(lhs) || self.is_const_ptr_expr(rhs) {
                    let a = self.eval_const_ptr_operand(lhs)?;
                    let b = self.eval_const_ptr_operand(rhs)?;
                    let res = match op {
                        BinaryOp::Eq | BinaryOp::Ne => {
                            let eq = match (&a, &b) {
                                (ConstValue::NullPtr, ConstValue::NullPtr) => true,
                                (ConstValue::NullPtr, other) | (other, ConstValue::NullPtr)
                                    if self.is_known_nonnull_const_addr(other) =>
                                {
                                    false
                                }
                                (ConstValue::FuncAddr(f1), ConstValue::FuncAddr(f2))
                                    if f1 == f2 =>
                                {
                                    true
                                }
                                (
                                    ConstValue::GlobalAddr {
                                        global: g1,
                                        offset: o1,
                                    },
                                    ConstValue::GlobalAddr {
                                        global: g2,
                                        offset: o2,
                                    },
                                ) if g1 == g2 => o1 == o2,
                                _ => return None,
                            };
                            if op == BinaryOp::Eq { eq } else { !eq }
                        }
                        _ => {
                            let (
                                ConstValue::GlobalAddr {
                                    global: g1,
                                    offset: o1,
                                },
                                ConstValue::GlobalAddr {
                                    global: g2,
                                    offset: o2,
                                },
                            ) = (&a, &b)
                            else {
                                return None;
                            };
                            if g1 != g2 {
                                return None;
                            }
                            match op {
                                BinaryOp::Lt => o1 < o2,
                                BinaryOp::Le => o1 <= o2,
                                BinaryOp::Gt => o1 > o2,
                                _ => o1 >= o2,
                            }
                        }
                    };
                    return Some(self.cast_const_to_node_type(id, i128::from(res)));
                }
                let float_bits = |node: HirNodeId| self.node_float_bits(node);
                if let Some(cmp_bits) = float_bits(lhs).into_iter().chain(float_bits(rhs)).max() {
                    if cmp_bits == 128 {
                        let a = self.eval_const_f128(lhs).ok().flatten()?;
                        let b = self.eval_const_f128(rhs).ok().flatten()?;
                        let mir_cmp = map_cmp_op_flags(op, true, false);
                        let i1_ty = self.module.ty_i1().ok()?;
                        let cmp = eval_outcome_bool(&crate::const_eval::eval_cmp(
                            &self.module,
                            mir_cmp,
                            &ConstValue::Float128(a),
                            &ConstValue::Float128(b),
                            i1_ty,
                        ))?;
                        return Some(self.cast_const_to_node_type(id, i128::from(cmp)));
                    }
                    let a = self
                        .eval_const_float_operand(lhs, cmp_bits)
                        .ok()
                        .flatten()?;
                    let b = self
                        .eval_const_float_operand(rhs, cmp_bits)
                        .ok()
                        .flatten()?;
                    #[expect(
                        clippy::float_cmp,
                        reason = "C floating-point constant comparisons follow exact IEEE-754 semantics"
                    )]
                    let cmp = match op {
                        BinaryOp::Eq => a == b,
                        BinaryOp::Ne => a != b,
                        BinaryOp::Lt => a < b,
                        BinaryOp::Le => a <= b,
                        BinaryOp::Gt => a > b,
                        _ => a >= b,
                    };
                    return Some(self.cast_const_to_node_type(id, i128::from(cmp)));
                }
                match op {
                    BinaryOp::Eq => ConstBinOp::Eq,
                    BinaryOp::Ne => ConstBinOp::Ne,
                    BinaryOp::Lt => ConstBinOp::Lt,
                    BinaryOp::Le => ConstBinOp::Le,
                    BinaryOp::Gt => ConstBinOp::Gt,
                    _ => ConstBinOp::Ge,
                }
            }
            BinaryOp::Add => ConstBinOp::Add,
            BinaryOp::Sub => ConstBinOp::Sub,
            BinaryOp::Mul => ConstBinOp::Mul,
            BinaryOp::Div => ConstBinOp::Div,
            BinaryOp::Rem => ConstBinOp::Rem,
            BinaryOp::BitAnd => ConstBinOp::BitAnd,
            BinaryOp::BitOr => ConstBinOp::BitOr,
            BinaryOp::BitXor => ConstBinOp::BitXor,
            BinaryOp::Shl => ConstBinOp::Shl,
            BinaryOp::Shr => ConstBinOp::Shr,
        };
        let a = self.eval_const_i128(lhs)?;
        let b = self.eval_const_i128(rhs)?;
        let op_spec = self.const_binary_operand_spec(op, lhs, rhs);
        let ca = op_spec.map_or(a, |(w, s)| apply_int_cast(a, w, s));
        let cb = if matches!(op, BinaryOp::Shl | BinaryOp::Shr) {
            b
        } else {
            op_spec.map_or(b, |(w, s)| apply_int_cast(b, w, s))
        };
        let unsigned = op_spec.is_some_and(|(_, s)| !s);
        let op_bits = op_spec.map_or(128, |(w, _)| w.bits());
        let res = eval_i128_binop(eval_op, ca, cb, unsigned, op_bits)?;
        Some(self.cast_const_to_node_type(id, res))
    }

    fn cast_const_to_node_type(&self, id: HirNodeId, v: i128) -> i128 {
        self.resolved
            .node_type(id)
            .map_or(v, |t| apply_resolved_int_cast(self.resolved, v, t))
    }

    fn promoted_int_spec(&self, expr: Option<HirNodeId>, rty: ResolvedTypeId) -> (IntWidth, bool) {
        let int_width = self.resolved.int_width();
        let int_bits = int_width.bits();
        let u = self.resolved.unqualified(rty);
        let spec = match *self.resolved.ty(u) {
            ResolvedType::Int { signed, width } => Some((signed, width)),
            ResolvedType::Enum(eid) => Some(self.resolved.enum_underlying(eid)),
            _ => None,
        };
        if let Some(bw) = expr.and_then(|e| self.resolved.expr_bit_width(self.hir, e)) {
            return match spec {
                Some((signed, width)) => {
                    if bw < int_bits || (signed && bw == int_bits) {
                        (int_width, true)
                    } else if !signed && bw == int_bits {
                        (int_width, false)
                    } else {
                        (width, signed)
                    }
                }
                None => (int_width, true),
            };
        }
        match spec {
            Some((signed, width)) if width.bits() >= int_width.bits() => (width, signed),
            _ => (int_width, true),
        }
    }

    fn const_binary_operand_spec(
        &self,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
    ) -> Option<(IntWidth, bool)> {
        let lt = self.resolved.node_type(lhs)?;
        let (lw, ls) = self.promoted_int_spec(Some(lhs), lt);
        if matches!(op, BinaryOp::Shl | BinaryOp::Shr) {
            return Some((lw, ls));
        }
        let rt = self.resolved.node_type(rhs)?;
        let (rw, rs) = self.promoted_int_spec(Some(rhs), rt);
        Some(match lw.bits().cmp(&rw.bits()) {
            core::cmp::Ordering::Greater => (lw, ls),
            core::cmp::Ordering::Less => (rw, rs),
            core::cmp::Ordering::Equal => (lw, ls && rs),
        })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "evaluates C floating-point constant literals, arithmetic, ternaries, and casts at source precision"
    )]
    fn eval_const_f64(&mut self, id: HirNodeId) -> Result<Option<f64>> {
        let id = self.unwrap_generic_expr(id);
        let node_rty = self
            .resolved
            .node_type(id)
            .map(|t| self.resolved.unqualified(t));
        let float_bits = node_rty.and_then(|t| match *self.resolved.ty(t) {
            ResolvedType::Float { bits } => Some(bits),
            _ => None,
        });
        let Some(fbits) = float_bits else {
            #[expect(
                clippy::cast_precision_loss,
                reason = "C constant float conversion from integer constant expression"
            )]
            return Ok(self.eval_const_i128(id).map(|v| v as f64));
        };
        if fbits == 128 {
            return Ok(self.eval_const_f128(id)?.map(f128_bits_to_f64));
        }
        let round_prec = |v: f64| -> f64 {
            if fbits == 32 {
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "C single-precision float expression rounds to f32 before widening"
                )]
                let f = v as f32;
                f64::from(f)
            } else {
                v
            }
        };
        match self.hir.node(id) {
            HirNode::FloatLiteral(sym) => {
                let raw = self.hir.resolve(*sym).unwrap_or("");
                if fbits == 32 {
                    Ok(Some(f64::from(parse_c_float_f32(raw)?)))
                } else {
                    Ok(Some(parse_c_float_f64(raw)?))
                }
            }
            HirNode::Name(_) => {
                let Some(sym_id) = self.resolved.resolution(id) else {
                    return Ok(None);
                };
                match self.constexpr_values.get(&sym_id) {
                    Some(ConstValue::Float32(bits)) => {
                        Ok(Some(round_prec(f64::from(f32::from_bits(*bits)))))
                    }
                    Some(ConstValue::Float64(bits)) => Ok(Some(round_prec(f64::from_bits(*bits)))),
                    Some(ConstValue::Float128(bits)) => {
                        Ok(Some(round_prec(f128_bits_to_f64(*bits))))
                    }
                    Some(ConstValue::Zero(_)) => Ok(Some(0.0)),
                    _ => Ok(None),
                }
            }
            HirNode::Unary {
                op: UnaryOp::Neg,
                operand,
            } => Ok(self.eval_const_f64(*operand)?.map(|v| round_prec(-v))),
            HirNode::Unary {
                op: UnaryOp::Plus,
                operand,
            } => Ok(self.eval_const_f64(*operand)?.map(round_prec)),
            HirNode::Binary { op, lhs, rhs } => {
                let Some(a) = self.eval_const_float_operand(*lhs, fbits)? else {
                    return Ok(None);
                };
                let Some(b) = self.eval_const_float_operand(*rhs, fbits)? else {
                    return Ok(None);
                };
                if fbits == 32 {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "operands already rounded to exact f32 values; compute natively in f32 to avoid double rounding"
                    )]
                    let (fa, fb) = (a as f32, b as f32);
                    let res = match op {
                        BinaryOp::Add => fa + fb,
                        BinaryOp::Sub => fa - fb,
                        BinaryOp::Mul => fa * fb,
                        BinaryOp::Div => fa / fb,
                        _ => return Ok(None),
                    };
                    return Ok(Some(f64::from(res)));
                }
                let res = match op {
                    BinaryOp::Add => a + b,
                    BinaryOp::Sub => a - b,
                    BinaryOp::Mul => a * b,
                    BinaryOp::Div => a / b,
                    _ => return Ok(None),
                };
                Ok(Some(res))
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let Some(take_then) = self.eval_const_truthy(*cond) else {
                    return Ok(None);
                };
                let branch = if take_then { *then_expr } else { *else_expr };
                self.eval_const_float_operand(branch, fbits)
            }
            HirNode::Cast { operand, .. } => {
                if self.node_float_bits(*operand) == Some(128) {
                    return Ok(self.eval_const_f128(*operand)?.map(|bits| {
                        if fbits == 32 {
                            f64::from(crate::const_eval::f128_bits_to_f32(bits))
                        } else {
                            f128_bits_to_f64(bits)
                        }
                    }));
                }
                if self
                    .resolved
                    .node_type(*operand)
                    .is_some_and(|t| self.resolved.is_float(t))
                {
                    return Ok(self.eval_const_f64(*operand)?.map(round_prec));
                }
                let Some(iv) = self.eval_const_i128(*operand) else {
                    return Ok(None);
                };
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "C constant cast from integer to floating-point"
                )]
                let val = if fbits == 32 {
                    f64::from(iv as f32)
                } else {
                    iv as f64
                };
                Ok(Some(val))
            }
            HirNode::CompoundLiteral { init, .. } => {
                let init = init.clone();
                match unwrap_const_scalar_init(&init) {
                    ConstScalarInit::Empty => Ok(Some(0.0)),
                    ConstScalarInit::Expr(expr) => self.eval_const_float_operand(expr, fbits),
                    ConstScalarInit::NonScalar => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    fn eval_const_f128(&mut self, id: HirNodeId) -> Result<Option<u128>> {
        let id = self.unwrap_generic_expr(id);
        let node_rty = self
            .resolved
            .node_type(id)
            .map(|t| self.resolved.unqualified(t));
        let float_bits = node_rty.and_then(|t| match *self.resolved.ty(t) {
            ResolvedType::Float { bits } => Some(bits),
            _ => None,
        });
        let Some(fbits) = float_bits else {
            return Ok(self
                .eval_const_i128(id)
                .map(crate::const_eval::i128_to_f128_bits));
        };
        if fbits != 128 {
            return Ok(self.eval_const_f64(id)?.map(f64_to_f128_bits));
        }
        match self.hir.node(id) {
            HirNode::FloatLiteral(sym) => {
                let raw = self.hir.resolve(*sym).unwrap_or("");
                Ok(Some(parse_c_float_f128(raw)?))
            }
            HirNode::Name(_) => {
                let Some(sym_id) = self.resolved.resolution(id) else {
                    return Ok(None);
                };
                match self.constexpr_values.get(&sym_id) {
                    Some(ConstValue::Float128(bits)) => Ok(Some(*bits)),
                    Some(ConstValue::Float64(bits)) => {
                        Ok(Some(f64_to_f128_bits(f64::from_bits(*bits))))
                    }
                    Some(ConstValue::Float32(bits)) => {
                        Ok(Some(f64_to_f128_bits(f64::from(f32::from_bits(*bits)))))
                    }
                    Some(ConstValue::Zero(_)) => Ok(Some(0)),
                    _ => Ok(None),
                }
            }
            HirNode::Unary {
                op: UnaryOp::Neg,
                operand,
            } => Ok(self.eval_const_f128(*operand)?.map(|b| b ^ (1_u128 << 127))),
            HirNode::Unary {
                op: UnaryOp::Plus,
                operand,
            }
            | HirNode::Cast { operand, .. } => self.eval_const_f128(*operand),
            HirNode::Binary { op, lhs, rhs } => {
                let Some(a) = self.eval_const_f128(*lhs)? else {
                    return Ok(None);
                };
                let Some(b) = self.eval_const_f128(*rhs)? else {
                    return Ok(None);
                };
                let mir_op = match op {
                    BinaryOp::Add => BinOp::FAdd,
                    BinaryOp::Sub => BinOp::FSub,
                    BinaryOp::Mul => BinOp::FMul,
                    BinaryOp::Div => BinOp::FDiv,
                    _ => return Ok(None),
                };
                Ok(eval_outcome_f128(&crate::const_eval::eval_binary(
                    &self.module,
                    mir_op,
                    &ConstValue::Float128(a),
                    &ConstValue::Float128(b),
                )))
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let Some(take_then) = self.eval_const_truthy(*cond) else {
                    return Ok(None);
                };
                let branch = if take_then { *then_expr } else { *else_expr };
                self.eval_const_f128(branch)
            }
            HirNode::CompoundLiteral { init, .. } => {
                let init = init.clone();
                match unwrap_const_scalar_init(&init) {
                    ConstScalarInit::Empty => Ok(Some(0)),
                    ConstScalarInit::Expr(expr) => self.eval_const_f128(expr),
                    ConstScalarInit::NonScalar => Ok(None),
                }
            }
            _ => Ok(None),
        }
    }

    fn eval_const_float_operand(&mut self, id: HirNodeId, target_bits: u32) -> Result<Option<f64>> {
        let id = self.unwrap_generic_expr(id);
        if self.node_float_bits(id) == Some(128) {
            return Ok(self.eval_const_f128(id)?.map(|bits| {
                if target_bits == 32 {
                    f64::from(crate::const_eval::f128_bits_to_f32(bits))
                } else {
                    f128_bits_to_f64(bits)
                }
            }));
        }
        if self
            .resolved
            .node_type(id)
            .is_some_and(|t| self.resolved.is_float(t))
        {
            return Ok(self.eval_const_f64(id)?.map(|v| {
                if target_bits == 32 {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "C usual arithmetic conversion rounds operand to f32"
                    )]
                    let f = v as f32;
                    f64::from(f)
                } else {
                    v
                }
            }));
        }
        let Some(iv) = self.eval_const_i128(id) else {
            return Ok(None);
        };
        #[expect(
            clippy::cast_precision_loss,
            reason = "C usual arithmetic conversion converts integer constant operand to float precision"
        )]
        Ok(Some(if target_bits == 32 {
            f64::from(iv as f32)
        } else {
            iv as f64
        }))
    }
}

#[derive(Debug, Clone, Copy)]
enum LeadDesig<'a> {
    None,
    Consumed,
    Remaining(&'a [Designator]),
}

/// Tracks subobject initialization history across recursive visits of one aggregate initializer list
/// so revisiting a nested subobject via a replacement designator resets it properly.
#[derive(Debug, Default)]
struct AggregateInitTracker {
    touched_any: HashSet<Vec<u64>>,
    touched_whole: HashSet<Vec<u64>>,
    active_union_field: HashMap<Vec<u64>, usize>,
    needs_rezero_roots: HashSet<Vec<u64>>,
    prezeroed_unions: HashSet<Vec<u64>>,
}

impl AggregateInitTracker {
    fn is_touched(&self, path: &[u64]) -> bool {
        self.is_touched_within(path, 0)
    }

    fn is_touched_within(&self, path: &[u64], root_len: usize) -> bool {
        if self.touched_any.contains(path) {
            return true;
        }
        for len in (root_len + 1)..path.len() {
            if self.touched_whole.contains(path.index(..len)) {
                return true;
            }
        }
        false
    }

    fn is_touched_whole(&self, path: &[u64]) -> bool {
        self.is_touched_whole_within(path, 0)
    }

    fn is_touched_whole_within(&self, path: &[u64], root_len: usize) -> bool {
        for len in (root_len + 1)..=path.len() {
            if self.touched_whole.contains(path.index(..len)) {
                return true;
            }
        }
        false
    }

    fn mark_descendant(&mut self, path: &[u64]) {
        for len in 1..=path.len() {
            self.touched_any.insert(path.index(..len).to_vec());
        }
    }

    fn mark_whole(&mut self, path: &[u64]) {
        self.mark_descendant(path);
        self.touched_whole.insert(path.to_vec());
        self.needs_rezero_roots.retain(|p| !p.starts_with(path));
    }

    fn mark_needs_rezero(&mut self, path: &[u64]) {
        self.needs_rezero_roots.insert(path.to_vec());
    }

    fn has_rezero_in_subtree(&self, path: &[u64]) -> bool {
        self.needs_rezero_roots.iter().any(|p| p.starts_with(path))
    }

    fn mark_prezeroed_union(&mut self, path: &[u64]) {
        self.prezeroed_unions.insert(path.to_vec());
    }

    fn clear_rezero_subtree(&mut self, prefix: &[u64]) {
        self.needs_rezero_roots.retain(|p| !p.starts_with(prefix));
    }

    fn clear_subtree(&mut self, prefix: &[u64]) {
        self.touched_any.retain(|p| !p.starts_with(prefix));
        self.touched_whole.retain(|p| !p.starts_with(prefix));
        self.active_union_field
            .retain(|p, _| !p.starts_with(prefix));
        self.needs_rezero_roots.retain(|p| !p.starts_with(prefix));
        self.prezeroed_unions.retain(|p| !p.starts_with(prefix));
    }
}

enum ConstScalarInit {
    Empty,
    Expr(HirNodeId),
    NonScalar,
}

fn unwrap_const_scalar_init(mut init: &HirInit) -> ConstScalarInit {
    loop {
        match init {
            HirInit::Expr(e) => return ConstScalarInit::Expr(*e),
            HirInit::List(entries) => {
                if entries.is_empty() {
                    return ConstScalarInit::Empty;
                }
                if entries.len() == 1 && entries.index(0).designators.is_empty() {
                    init = &entries.index(0).value;
                } else {
                    return ConstScalarInit::NonScalar;
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct VlaShape {
    leaf_mty: MirTypeId,
    /// Per-dimension compile-time constant length (`Some(n)`) or runtime/unsized bound (`None`).
    dim_const_lens: Vec<Option<u64>>,
    inner_vm: Option<Box<Self>>,
}

impl VlaShape {
    fn total_dims(&self) -> usize {
        self.dim_const_lens.len() + self.inner_vm.as_ref().map_or(0, |inner| inner.total_dims())
    }

    fn vm_depth(&self) -> usize {
        1 + self.inner_vm.as_ref().map_or(0, |inner| inner.vm_depth())
    }

    fn flatten_const_lens(&self, out: &mut Vec<Option<u64>>) {
        out.extend_from_slice(&self.dim_const_lens);
        if let Some(inner) = &self.inner_vm {
            inner.flatten_const_lens(out);
        }
    }

    fn build_vla_dims(&self, dims: &[Option<ValueId>]) -> VlaDims {
        let (head, tail) = dims.split_at(self.dim_const_lens.len());
        let inner_vm = self
            .inner_vm
            .as_ref()
            .map(|inner| Box::new(inner.build_vla_dims(tail)));
        VlaDims {
            leaf_mty: self.leaf_mty,
            dims: head.to_vec(),
            inner_vm,
        }
    }
}

enum VmOuter {
    Pointer(ResolvedTypeId),
    FixedArray(ResolvedTypeId),
    Function(ResolvedTypeId),
}

#[derive(Debug, Clone)]
struct VlaDims {
    leaf_mty: MirTypeId,
    /// Runtime dimension bounds in `i64`. `None` explicitly marks an unsized dimension (such as
    /// `int (*)[][n]`) or an unavailable composite bound from an unevaluated ternary arm so it can
    /// never silently masquerade as `1`.
    dims: Vec<Option<ValueId>>,
    /// When the leaf element type is itself variably modified (e.g. `int (*[m])[n]` or
    /// `int (*(*)[m])[n]`), carries the nested inner VLA dimensions.
    inner_vm: Option<Box<Self>>,
}

impl VlaDims {
    fn vm_depth(&self) -> usize {
        1 + self.inner_vm.as_ref().map_or(0, |inner| inner.vm_depth())
    }

    fn step_outer_dim(&self) -> Option<Self> {
        if self.dims.len() > 1 {
            Some(Self {
                leaf_mty: self.leaf_mty,
                dims: self.dims.index(1..).to_vec(),
                inner_vm: self.inner_vm.clone(),
            })
        } else {
            self.inner_vm.as_deref().cloned()
        }
    }

    fn push_dims_matching(&self, shape: &VlaShape, out: &mut Vec<Option<ValueId>>) -> bool {
        let target_depth = shape.vm_depth();
        let mut cur = self;
        let mut cur_depth = cur.vm_depth();
        while let Some(inner) = cur.inner_vm.as_deref() {
            if cur_depth <= target_depth {
                break;
            }
            cur = inner;
            cur_depth -= 1;
        }
        cur.push_dims_matching_exact_depth(shape, out)
    }

    fn push_dims_matching_exact_depth(
        &self,
        shape: &VlaShape,
        out: &mut Vec<Option<ValueId>>,
    ) -> bool {
        if self.dims.len() < shape.dim_const_lens.len() {
            return false;
        }
        out.extend(self.dims.iter().take(shape.dim_const_lens.len()).copied());
        match (&shape.inner_vm, &self.inner_vm) {
            (Some(inner_shape), Some(inner_dims)) => {
                inner_dims.push_dims_matching_exact_depth(inner_shape, out)
            }
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    fn merge_known(&self, other: &Self) -> Self {
        let len = self.dims.len().max(other.dims.len());
        let mut dims = Vec::with_capacity(len);
        for i in 0..len {
            let a = self.dims.get(i).copied().flatten();
            let b = other.dims.get(i).copied().flatten();
            dims.push(a.or(b));
        }
        let inner_vm = match (&self.inner_vm, &other.inner_vm) {
            (Some(a), Some(b)) => Some(Box::new(a.merge_known(b))),
            (Some(a), None) => Some(a.clone()),
            (None, Some(b)) => Some(b.clone()),
            (None, None) => None,
        };
        Self {
            leaf_mty: self.leaf_mty,
            dims,
            inner_vm,
        }
    }
}

fn body_has_goto_or_switch(hir: &HirContext, body_id: HirNodeId) -> bool {
    let mut stack = vec![body_id];
    while let Some(nid) = stack.pop() {
        match hir.node(nid) {
            HirNode::Goto(_) | HirNode::Switch { .. } => return true,
            HirNode::Block(items) => stack.extend(items.iter().copied()),
            HirNode::Conditional {
                then_block,
                else_block,
                ..
            } => {
                stack.push(*then_block);
                if let Some(eb) = else_block {
                    stack.push(*eb);
                }
            }
            HirNode::While { body, .. }
            | HirNode::DoWhile { body, .. }
            | HirNode::Label { body, .. }
            | HirNode::Case { body, .. }
            | HirNode::Default { body } => stack.push(*body),
            HirNode::For { init, body, .. } => {
                if let Some(i) = init {
                    stack.push(*i);
                }
                stack.push(*body);
            }
            _ => {}
        }
    }
    false
}

#[derive(Debug, Clone)]
enum VarStorage {
    Slot(StackSlotId),
    Global(GlobalId),
    DynamicArray { ptr: ValueId, vla: VlaDims },
}

#[derive(Debug, Clone, Copy)]
struct LValue {
    addr: ValueId,
    rty: ResolvedTypeId,
    quals: Qualifiers,
    bitfield: Option<(MirTypeId, usize, u32)>, // (record_mty, field_idx, bit_width)
}

#[derive(Debug, Clone)]
struct SwitchContext {
    bits: IntBits,
    case_blocks: HashMap<u128, BlockId>,
    default_block: Option<BlockId>,
}

/// Maximum materialized aggregate elements for an inline entry-block `InstKind::Const` store
/// before spilling a block-scope `constexpr` local's initializer into an internal constant global
/// copied with `memcpy`. Keeps typical `constexpr` locals (including large string arrays such as
/// `constexpr char buf[70000] = "..."`) directly representable in MIR/HIR raising while preventing
/// multi-megabyte `constexpr` arrays from exceeding interpreter `InterpValue` element budgets.
const MAX_INLINE_CONSTEXPR_STORE_ELEMENTS: usize = 262_144;

struct EntryConstexprInit {
    slot: StackSlotId,
    raw_name: String,
    mty: MirTypeId,
    cval: ConstValue,
    span: Span,
}

struct FnLowerer<'a, 'b> {
    parent: &'a mut HirLowerer<'b>,
    fid: FuncId,
    fn_node: HirNodeId,
    ret_rty: ResolvedTypeId,
    ret_mty: MirTypeId,
    entry_block: BlockId,
    current_block: BlockId,
    span: Span,
    locals: HashMap<HirSymbolId, VarStorage>,
    param_symbols: HashSet<HirSymbolId>,
    def_init_locals: HashSet<HirSymbolId>,
    entry_constexpr_inits: Vec<EntryConstexprInit>,
    fn_has_goto_or_switch: bool,
    labels: HashMap<HirSymbol, BlockId>,
    break_targets: Vec<(BlockId, usize)>,
    continue_targets: Vec<(BlockId, usize)>,
    switch_stack: Vec<SwitchContext>,
    scope_stack: Vec<ScopeId>,
    vla_watermarks: Vec<ValueId>,
    label_vla_scopes: HashMap<HirSymbol, Vec<ValueId>>,
    pending_goto_restores: Vec<(HirSymbol, BlockId, Vec<ValueId>, Span)>,
    vla_typedefs: HashMap<HirSymbolId, VlaDims>,
    vla_ptr_typedefs: HashMap<HirSymbolId, VlaDims>,
    vla_ptr_bounds: HashMap<HirSymbolId, VlaDims>,
    expr_vla_ptr_bounds: HashMap<HirNodeId, VlaDims>,
}

impl<'a, 'b> FnLowerer<'a, 'b> {
    fn new(
        parent: &'a mut HirLowerer<'b>,
        fid: FuncId,
        sym_id: HirSymbolId,
        fn_node: HirNodeId,
        span: Span,
    ) -> Result<Self> {
        let (_, resolved_ret, _) =
            resolved_func_sig(parent.resolved, parent.resolved.symbol(sym_id).ty);
        let lowered_ret = parent.lower_type(resolved_ret)?;
        let entry = FuncBuilder::new(&mut parent.module, fid)?.current_block();
        let root_scope = parent
            .module
            .debug_mut()
            .add_scope(DebugScope { parent: None, span })?;
        Ok(Self {
            parent,
            fid,
            fn_node,
            ret_rty: resolved_ret,
            ret_mty: lowered_ret,
            entry_block: entry,
            current_block: entry,
            span,
            locals: HashMap::default(),
            param_symbols: HashSet::default(),
            def_init_locals: HashSet::default(),
            entry_constexpr_inits: Vec::new(),
            fn_has_goto_or_switch: false,
            labels: HashMap::default(),
            break_targets: Vec::new(),
            continue_targets: Vec::new(),
            switch_stack: Vec::new(),
            scope_stack: vec![root_scope],
            vla_watermarks: Vec::new(),
            label_vla_scopes: HashMap::default(),
            pending_goto_restores: Vec::new(),
            vla_typedefs: HashMap::default(),
            vla_ptr_typedefs: HashMap::default(),
            vla_ptr_bounds: HashMap::default(),
            expr_vla_ptr_bounds: HashMap::default(),
        })
    }

    fn push_vla_watermark(&mut self) -> Result<()> {
        let ptr_ty = self.parent.module.ty_ptr()?;
        let tok = {
            let mut b = self.builder()?;
            b.emit_val(InstKind::StackSave, ptr_ty)?
        };
        self.vla_watermarks.push(tok);
        Ok(())
    }

    fn emit_vla_restore_to(&mut self, target_depth: usize) -> Result<()> {
        if let Some(&tok) = self.vla_watermarks.get(target_depth) {
            let mut b = self.builder()?;
            b.emit_void(InstKind::StackRestore(tok))?;
        }
        Ok(())
    }

    fn pop_vla_scope(&mut self, saved_depth: usize) -> Result<()> {
        if self.vla_watermarks.len() > saved_depth {
            let tok = *self.vla_watermarks.index(saved_depth);
            self.vla_watermarks.truncate(saved_depth);
            if !self.is_terminated() {
                let mut b = self.builder()?;
                b.emit_void(InstKind::StackRestore(tok))?;
            }
        }
        Ok(())
    }

    fn patch_pending_goto_restores(&mut self) -> Result<()> {
        let pending = core::mem::take(&mut self.pending_goto_restores);
        for (label_sym, goto_bb, from_watermarks, span) in pending {
            let target_watermarks = self.label_vla_scopes.index(&label_sym);
            let common = from_watermarks
                .iter()
                .zip(target_watermarks.iter())
                .take_while(|(a, b)| a == b)
                .count();
            if let Some(&tok) = from_watermarks.get(common) {
                let func = self.parent.module.func_mut(self.fid);
                let iid = func.insts.alloc(crate::model::InstData {
                    kind: InstKind::StackRestore(tok),
                    result: None,
                    span,
                })?;
                func.block_mut(goto_bb).insts.push(iid);
            }
        }
        Ok(())
    }

    fn builder(&mut self) -> Result<FuncBuilder<'_>> {
        let mut b = FuncBuilder::new(&mut self.parent.module, self.fid)?;
        b.switch_to(self.current_block);
        b.set_span(self.span);
        Ok(b)
    }

    fn is_terminated(&self) -> bool {
        self.parent
            .module
            .func(self.fid)
            .block(self.current_block)
            .terminator
            .is_some()
    }

    fn create_block(&mut self, name: Option<&str>) -> Result<BlockId> {
        let mut b = self.builder()?;
        b.create_block(name)
    }

    fn switch_to(&mut self, bb: BlockId) {
        self.current_block = bb;
    }

    fn jump_if_open(&mut self, target: BlockId, args: Vec<ValueId>) -> Result<()> {
        if !self.is_terminated() {
            let mut b = self.builder()?;
            b.jump(target, args)?;
        }
        Ok(())
    }

    fn ensure_open_block(&mut self) -> Result<()> {
        if self.is_terminated() {
            let dead = self.create_block(Some("dead"))?;
            self.switch_to(dead);
        }
        Ok(())
    }

    fn expr_refs_prototype_param(&self, root: HirNodeId) -> bool {
        let mut stack = vec![root];
        while let Some(nid) = stack.pop() {
            match self.parent.hir.node(nid) {
                HirNode::Name(_) => {
                    if let Some(sym_id) = self.parent.resolved.resolution(nid) {
                        match self.parent.resolved.symbol(sym_id).kind {
                            HirSymbolKind::PrototypeParam { .. } => return true,
                            HirSymbolKind::Param { func, .. } if func != self.fn_node => {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
                HirNode::Binary { lhs, rhs, .. }
                | HirNode::Comma { lhs, rhs }
                | HirNode::Assign {
                    target: lhs,
                    value: rhs,
                    ..
                }
                | HirNode::Index {
                    base: lhs,
                    index: rhs,
                } => {
                    stack.push(*lhs);
                    stack.push(*rhs);
                }
                HirNode::Unary { operand, .. }
                | HirNode::Postfix { operand, .. }
                | HirNode::Cast { operand, .. }
                | HirNode::Member { base: operand, .. }
                | HirNode::SizeofExpr(operand)
                | HirNode::AlignofExpr(operand) => {
                    stack.push(*operand);
                }
                HirNode::SizeofType(ty) => {
                    let mut cur = *ty;
                    loop {
                        match *self.parent.hir.ty(cur) {
                            HirType::Qualified { inner, .. } | HirType::Pointer(inner) => {
                                cur = inner;
                            }
                            HirType::Array { element, .. } => {
                                if let Some(len_expr) = self.parent.hir.array_length_expr(cur) {
                                    stack.push(len_expr);
                                }
                                cur = element;
                            }
                            _ => break,
                        }
                    }
                }
                HirNode::Ternary {
                    cond,
                    then_expr,
                    else_expr,
                } => {
                    stack.push(*cond);
                    stack.push(*then_expr);
                    stack.push(*else_expr);
                }
                HirNode::Call { callee, args } => {
                    stack.push(*callee);
                    stack.extend(args.iter().copied());
                }
                HirNode::GenericSelection {
                    controlling,
                    associations,
                    selected,
                } => {
                    let chosen = self.parent.resolved.generic_selection(nid).or(*selected);
                    if let Some(idx) = chosen
                        && let Some(assoc) = associations.get(idx)
                    {
                        stack.push(assoc.expr);
                    } else {
                        stack.push(*controlling);
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn lower_vla_type_bounds(&mut self, mut hty: HirTypeId) -> Result<()> {
        loop {
            match self.parent.hir.ty(hty).clone() {
                HirType::Qualified { inner, .. } | HirType::Pointer(inner) => hty = inner,
                HirType::Array { element, length } => {
                    let is_static = length.is_some()
                        || self
                            .parent
                            .resolved
                            .resolved_hir_type(hty)
                            .is_some_and(|r| {
                                matches!(
                                    self.parent.resolved.ty(self.parent.resolved.unqualified(r)),
                                    ResolvedType::Array {
                                        length: Some(_),
                                        ..
                                    }
                                )
                            });
                    if !is_static
                        && let Some(len_expr) = self.parent.hir.array_length_expr(hty)
                        && !self.expr_refs_prototype_param(len_expr)
                    {
                        self.ensure_open_block()?;
                        let _ = self.lower_rvalue(len_expr)?;
                    }
                    hty = element;
                }
                HirType::Function { params, ret, .. } => {
                    for param in params {
                        self.lower_vla_type_bounds(param)?;
                    }
                    hty = ret;
                }
                _ => break,
            }
        }
        Ok(())
    }

    fn strip_hir_qualifiers(&self, mut hty: HirTypeId) -> HirTypeId {
        while let HirType::Qualified { inner, .. } = *self.parent.hir.ty(hty) {
            hty = inner;
        }
        hty
    }

    fn lower_local_type_alias(&mut self, id: HirNodeId, ty: HirTypeId) -> Result<()> {
        let Some(sym_id) = self.parent.resolved.resolution(id) else {
            return Ok(());
        };
        let rty = self.parent.resolved.symbol(sym_id).ty;
        if let Some(vla) = self.lower_vla_array_dims(Some(id), ty, rty)? {
            self.vla_typedefs.insert(sym_id, vla);
            return Ok(());
        }
        if let Some(ptr_vla) = self.lower_ptr_to_vla_type_bounds(id, ty, rty)? {
            self.vla_ptr_typedefs.insert(sym_id, ptr_vla);
            return Ok(());
        }
        self.lower_vla_type_bounds(ty)
    }

    fn emit_vla_dims_product(&mut self, dims: &[Option<ValueId>]) -> Result<ValueId> {
        let Some((&first, rest)) = dims.split_first() else {
            let mut b = self.builder()?;
            return b.const_int(IntBits::I64, 1);
        };
        let Some(mut acc) = first else {
            return Err(Error::Unsupported(
                "VLA dimension bound depends on an unsized or unevaluated expression".to_string(),
            ));
        };
        for &d in rest {
            let Some(d) = d else {
                return Err(Error::Unsupported(
                    "VLA dimension bound depends on an unsized or unevaluated expression"
                        .to_string(),
                ));
            };
            let mut b = self.builder()?;
            acc = b.binary(BinOp::Mul, acc, d)?;
        }
        Ok(acc)
    }

    fn emit_vla_byte_size(&mut self, vla: &VlaDims, result_mty: MirTypeId) -> Result<ValueId> {
        let count = self.emit_vla_dims_product(&vla.dims)?;
        let count_mty = self.coerce_mir_raw(count, true, result_mty, false)?;
        let mut b = self.builder()?;
        let elem_sz = b.emit_val(
            InstKind::SizeOf {
                ty: vla.leaf_mty,
                result_ty: result_mty,
            },
            result_mty,
        )?;
        b.binary(BinOp::Mul, count_mty, elem_sz)
    }

    fn resolve_type_alias_for_node(
        &self,
        node_id: Option<HirNodeId>,
        stripped_hty: HirTypeId,
    ) -> Option<HirSymbolId> {
        node_id
            .and_then(|nid| {
                self.parent
                    .resolved
                    .node_type_alias_resolution_for(nid, stripped_hty)
            })
            .or_else(|| self.parent.resolved.type_alias_resolution(stripped_hty))
    }

    fn lower_vla_array_dims(
        &mut self,
        node_id: Option<HirNodeId>,
        raw_hir_ty: HirTypeId,
        rty: ResolvedTypeId,
    ) -> Result<Option<VlaDims>> {
        let ResolvedType::Array { element, length } = *self
            .parent
            .resolved
            .ty(self.parent.resolved.unqualified(rty))
        else {
            return Ok(None);
        };
        if !self.parent.resolved_type_is_vla(rty) {
            return Ok(None);
        }
        let inner_hty = self.strip_hir_qualifiers(raw_hir_ty);
        if let Some(alias_sym) = self.resolve_type_alias_for_node(node_id, inner_hty)
            && let Some(info) = self.vla_typedefs.get(&alias_sym).cloned()
        {
            return Ok(Some(info));
        }
        let HirType::Array {
            element: elem_hty, ..
        } = *self.parent.hir.ty(inner_hty)
        else {
            return Ok(None);
        };
        self.ensure_open_block()?;
        let dim_val = if let Some(n) = length {
            let mut b = self.builder()?;
            b.const_int(IntBits::I64, u128::from(n))?
        } else if let Some(len_expr) = self.parent.hir.array_length_expr(inner_hty) {
            let (len_val, len_rty) = self.lower_rvalue(len_expr)?;
            self.convert_to_index_i64(len_val, len_rty)?
        } else if self.parent.resolved_type_is_vla(element) {
            let Some(mut inner_dims) = self.lower_vla_array_dims(node_id, elem_hty, element)?
            else {
                return Ok(None);
            };
            inner_dims.dims.insert(0, None);
            return Ok(Some(inner_dims));
        } else if self.parent.vm_inner_vla_type(element).is_some() {
            let Some(inner_vm) =
                self.lower_ptr_to_vla_type_bounds_inner(node_id, elem_hty, element)?
            else {
                return Ok(None);
            };
            let leaf_mty = self.parent.lower_type(element)?;
            return Ok(Some(VlaDims {
                leaf_mty,
                dims: vec![None],
                inner_vm: Some(Box::new(inner_vm)),
            }));
        } else {
            return Ok(None);
        };
        if self.parent.resolved_type_is_vla(element) {
            let Some(mut inner_dims) = self.lower_vla_array_dims(node_id, elem_hty, element)?
            else {
                return Ok(None);
            };
            inner_dims.dims.insert(0, Some(dim_val));
            Ok(Some(inner_dims))
        } else {
            let inner_vm = self
                .lower_ptr_to_vla_type_bounds_inner(node_id, elem_hty, element)?
                .map(Box::new);
            if inner_vm.is_none() {
                self.lower_vla_type_bounds(elem_hty)?;
            }
            let leaf_mty = self.parent.lower_type(element)?;
            Ok(Some(VlaDims {
                leaf_mty,
                dims: vec![Some(dim_val)],
                inner_vm,
            }))
        }
    }

    fn lower_ptr_to_vla_type_bounds(
        &mut self,
        node_id: HirNodeId,
        raw_hir_ty: HirTypeId,
        rty: ResolvedTypeId,
    ) -> Result<Option<VlaDims>> {
        self.lower_ptr_to_vla_type_bounds_inner(Some(node_id), raw_hir_ty, rty)
    }

    fn lower_ptr_to_vla_type_bounds_inner(
        &mut self,
        node_id: Option<HirNodeId>,
        raw_hir_ty: HirTypeId,
        rty: ResolvedTypeId,
    ) -> Result<Option<VlaDims>> {
        let resolved = self.parent.resolved;
        let outer = match *resolved.ty(resolved.unqualified(rty)) {
            ResolvedType::Pointer(pointee) => VmOuter::Pointer(pointee),
            ResolvedType::Array {
                element,
                length: Some(_),
            } => VmOuter::FixedArray(element),
            ResolvedType::Function { ret, .. } => VmOuter::Function(ret),
            _ => return Ok(None),
        };
        if self.parent.vm_inner_vla_type(rty).is_none() {
            return Ok(None);
        }
        let stripped = self.strip_hir_qualifiers(raw_hir_ty);
        if let Some(alias_sym) = self.resolve_type_alias_for_node(node_id, stripped)
            && let Some(info) = self.vla_ptr_typedefs.get(&alias_sym).cloned()
        {
            return Ok(Some(info));
        }
        match outer {
            VmOuter::Pointer(pointee) => {
                let inner_pointee = match *self.parent.hir.ty(stripped) {
                    HirType::Pointer(inner) => self.strip_hir_qualifiers(inner),
                    HirType::Array { element: inner, .. } => {
                        let is_static_outer =
                            resolved.resolved_hir_type(stripped).is_some_and(|r| {
                                matches!(
                                    resolved.ty(resolved.unqualified(r)),
                                    ResolvedType::Array {
                                        length: Some(_),
                                        ..
                                    }
                                )
                            });
                        if !is_static_outer
                            && let Some(outer_len_expr) =
                                self.parent.hir.array_length_expr(stripped)
                        {
                            self.ensure_open_block()?;
                            let _ = self.lower_rvalue(outer_len_expr)?;
                        }
                        self.strip_hir_qualifiers(inner)
                    }
                    HirType::Function { .. }
                        if matches!(
                            resolved.ty(resolved.unqualified(pointee)),
                            ResolvedType::Function { .. }
                        ) =>
                    {
                        return self.lower_ptr_to_vla_type_bounds_inner(node_id, stripped, pointee);
                    }
                    _ => return Ok(None),
                };
                if self.parent.resolved_type_is_vla(pointee) {
                    if let Some(alias_sym) =
                        self.resolve_type_alias_for_node(node_id, inner_pointee)
                        && let Some(info) = self.vla_typedefs.get(&alias_sym).cloned()
                    {
                        return Ok(Some(info));
                    }
                    return self.lower_vla_array_dims(node_id, inner_pointee, pointee);
                }
                self.lower_ptr_to_vla_type_bounds_inner(node_id, inner_pointee, pointee)
            }
            VmOuter::FixedArray(element) => {
                let HirType::Array {
                    element: elem_hty, ..
                } = *self.parent.hir.ty(stripped)
                else {
                    return Ok(None);
                };
                self.lower_ptr_to_vla_type_bounds_inner(node_id, elem_hty, element)
            }
            VmOuter::Function(ret) => {
                let HirType::Function {
                    params,
                    ret: ret_hty,
                    ..
                } = self.parent.hir.ty(stripped).clone()
                else {
                    return Ok(None);
                };
                let ret_bounds = self.lower_ptr_to_vla_type_bounds_inner(node_id, ret_hty, ret)?;
                if ret_bounds.is_some() {
                    for param in params {
                        self.lower_vla_type_bounds(param)?;
                    }
                }
                Ok(ret_bounds)
            }
        }
    }

    /// Returns `true` iff `expr` actually carries runtime VLA bounds (as opposed to a plain
    /// incomplete array pointer `T (*)[]` or non-VLA pointer such as `0` / `(void *)0`).
    fn expr_has_runtime_vla_bounds(&self, expr: HirNodeId) -> bool {
        let expr = self.parent.unwrap_generic_expr(expr);
        if !self.expr_is_vla_ptr_type(expr) {
            return false;
        }
        if self.expr_vla_ptr_bounds.contains_key(&expr) {
            return true;
        }
        match self.parent.hir.node(expr) {
            HirNode::Name(_) => self.parent.resolved.resolution(expr).is_some_and(|sym_id| {
                self.vla_ptr_bounds.contains_key(&sym_id)
                    || matches!(
                        self.locals.get(&sym_id),
                        Some(VarStorage::DynamicArray { .. })
                    )
                    || self
                        .parent
                        .resolved
                        .symbol_has_unresolved_array_bound(sym_id)
            }),
            HirNode::Cast { ty, .. } | HirNode::CompoundLiteral { ty, .. } => {
                self.hir_type_has_vla_bound(Some(expr), *ty)
            }
            HirNode::Comma { rhs, .. } => self.expr_has_runtime_vla_bounds(*rhs),
            HirNode::Assign { target, .. } => self.expr_has_runtime_vla_bounds(*target),
            HirNode::Binary {
                op: BinaryOp::Add | BinaryOp::Sub,
                lhs,
                rhs,
            } => {
                let ptr_node = self.add_sub_ptr_operand(*lhs, *rhs);
                self.expr_has_runtime_vla_bounds(ptr_node)
            }
            HirNode::Unary {
                op: UnaryOp::PreInc | UnaryOp::PreDec | UnaryOp::Deref,
                operand,
            }
            | HirNode::Postfix { operand, .. } => self.expr_has_runtime_vla_bounds(*operand),
            HirNode::Index { base, index } => {
                let ptr_node = self.index_ptr_operand(*base, *index);
                self.expr_has_runtime_vla_bounds(ptr_node)
            }
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand,
            } => {
                let operand = self.parent.unwrap_generic_expr(*operand);
                if self
                    .parent
                    .resolved
                    .node_type(operand)
                    .is_some_and(|t| self.parent.resolved_type_is_vla(t))
                {
                    match self.parent.hir.node(operand) {
                        HirNode::Name(_) => {
                            self.parent.resolved.resolution(operand).is_some_and(|sym| {
                                matches!(
                                    self.locals.get(&sym),
                                    Some(VarStorage::DynamicArray { .. })
                                )
                            })
                        }
                        HirNode::Unary {
                            op: UnaryOp::Deref,
                            operand: ptr_node,
                        } => self.expr_has_runtime_vla_bounds(*ptr_node),
                        HirNode::Index { base, index } => {
                            let ptr_node = self.index_ptr_operand(*base, *index);
                            self.expr_has_runtime_vla_bounds(ptr_node)
                        }
                        HirNode::CompoundLiteral { ty, .. } => {
                            self.hir_type_has_vla_bound(Some(operand), *ty)
                        }
                        _ => false,
                    }
                } else {
                    self.expr_has_runtime_vla_bounds(operand)
                }
            }
            HirNode::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                self.expr_has_runtime_vla_bounds(*then_expr)
                    || self.expr_has_runtime_vla_bounds(*else_expr)
            }
            HirNode::Call { callee, .. } => self.expr_has_runtime_vla_bounds(*callee),
            _ => false,
        }
    }

    fn is_pure_trap_free_vla_name(&self, expr: HirNodeId) -> bool {
        let Some(sym_id) = self.parent.resolved.resolution(expr) else {
            return false;
        };
        let sym = self.parent.resolved.symbol(sym_id);
        if matches!(sym.kind, HirSymbolKind::EnumConst { .. }) {
            return true;
        }
        let quals = self.parent.resolved.qualifiers(sym.ty);
        if quals.is_volatile || quals.is_atomic || !self.parent.resolved.is_integer(sym.ty) {
            return false;
        }
        if (self.param_symbols.contains(&sym_id) || self.def_init_locals.contains(&sym_id))
            && matches!(self.locals.get(&sym_id), Some(VarStorage::Slot(_)))
        {
            return true;
        }
        if let Some(gid) = match self.locals.get(&sym_id) {
            Some(VarStorage::Global(gid)) => Some(*gid),
            None => self.parent.global_map.get(&sym_id).copied(),
            _ => None,
        } {
            return self.parent.module.global(gid).init.is_some();
        }
        false
    }

    /// Returns `true` iff `expr` is strictly side-effect-free, trap-free, and unconditionally
    /// initialized (constants, non-VLA `sizeof`/`alignof`, non-volatile/non-atomic scalar
    /// function parameters, definitely-initialized locals, defined globals, and wrapping pure
    /// integer operations over them), so evaluating it to recover a composite VLA dimension from
    /// an untaken ternary branch cannot execute side effects or traps.
    fn is_pure_trap_free_vla_dim_expr(&self, expr: HirNodeId, depth: usize) -> bool {
        if depth > 64 {
            return false;
        }
        let expr = self.parent.unwrap_generic_expr(expr);
        match self.parent.hir.node(expr) {
            HirNode::IntLiteral(_)
            | HirNode::BoolLiteral(_)
            | HirNode::CharLiteral { .. }
            | HirNode::AlignofType(_) => true,
            HirNode::SizeofType(_) => self
                .parent
                .resolved
                .target_type(expr)
                .is_some_and(|t| !self.parent.resolved_type_is_vla(t)),
            HirNode::SizeofExpr(op) => self
                .parent
                .resolved
                .node_type(*op)
                .is_some_and(|t| !self.parent.resolved_type_is_vla(t)),
            HirNode::Name(_) => self.is_pure_trap_free_vla_name(expr),
            HirNode::Unary {
                op: UnaryOp::Plus | UnaryOp::Neg | UnaryOp::Not | UnaryOp::BitNot,
                operand,
            } => {
                self.parent
                    .resolved
                    .node_type(*operand)
                    .is_some_and(|t| self.parent.resolved.is_integer(t))
                    && self.is_pure_trap_free_vla_dim_expr(*operand, depth + 1)
            }
            HirNode::Binary {
                op:
                    BinaryOp::Add
                    | BinaryOp::Sub
                    | BinaryOp::Mul
                    | BinaryOp::BitAnd
                    | BinaryOp::BitOr
                    | BinaryOp::BitXor
                    | BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Le
                    | BinaryOp::Gt
                    | BinaryOp::Ge,
                lhs,
                rhs,
            } => {
                self.parent
                    .resolved
                    .node_type(*lhs)
                    .is_some_and(|t| self.parent.resolved.is_integer(t))
                    && self
                        .parent
                        .resolved
                        .node_type(*rhs)
                        .is_some_and(|t| self.parent.resolved.is_integer(t))
                    && self.is_pure_trap_free_vla_dim_expr(*lhs, depth + 1)
                    && self.is_pure_trap_free_vla_dim_expr(*rhs, depth + 1)
            }
            HirNode::Cast { operand, .. } => {
                let dst_int = self
                    .parent
                    .resolved
                    .target_type(expr)
                    .is_some_and(|t| self.parent.resolved.is_integer(t));
                let src_int = self
                    .parent
                    .resolved
                    .node_type(*operand)
                    .is_some_and(|t| self.parent.resolved.is_integer(t));
                dst_int && src_int && self.is_pure_trap_free_vla_dim_expr(*operand, depth + 1)
            }
            _ => false,
        }
    }

    fn hir_type_vla_bounds_are_pure(&self, node_id: Option<HirNodeId>, raw_ty: HirTypeId) -> bool {
        self.hir_type_vla_bounds_are_pure_inner(node_id, raw_ty, 0, false)
    }

    fn hir_type_vla_bounds_are_pure_inner(
        &self,
        node_id: Option<HirNodeId>,
        mut raw_ty: HirTypeId,
        mut visited: usize,
        in_func_param: bool,
    ) -> bool {
        while visited < 64 {
            visited += 1;
            let stripped = self.strip_hir_qualifiers(raw_ty);
            if !in_func_param
                && let Some(alias_sym) = self.resolve_type_alias_for_node(node_id, stripped)
                && (self.vla_ptr_typedefs.contains_key(&alias_sym)
                    || self.vla_typedefs.contains_key(&alias_sym))
            {
                return true;
            }
            match self.parent.hir.ty(stripped) {
                HirType::Pointer(inner) => raw_ty = *inner,
                HirType::Array { element, .. } => {
                    if let Some(len_expr) = self.parent.hir.array_length_expr(stripped) {
                        let is_static = self
                            .parent
                            .resolved
                            .resolved_hir_type(stripped)
                            .is_some_and(|r| {
                                matches!(
                                    self.parent.resolved.ty(self.parent.resolved.unqualified(r)),
                                    ResolvedType::Array {
                                        length: Some(_),
                                        ..
                                    }
                                )
                            });
                        let skip_proto = in_func_param && self.expr_refs_prototype_param(len_expr);
                        if !is_static
                            && !skip_proto
                            && !self.is_pure_trap_free_vla_dim_expr(len_expr, 0)
                        {
                            return false;
                        }
                    }
                    raw_ty = *element;
                }
                HirType::Function { params, ret, .. } => {
                    for &param in params {
                        if !self.hir_type_vla_bounds_are_pure_inner(node_id, param, visited, true) {
                            return false;
                        }
                    }
                    raw_ty = *ret;
                }
                _ => return true,
            }
        }
        false
    }

    fn hir_type_has_vla_bound(&self, node_id: Option<HirNodeId>, mut raw_ty: HirTypeId) -> bool {
        let mut visited = 0_usize;
        while visited < 64 {
            visited += 1;
            let stripped = self.strip_hir_qualifiers(raw_ty);
            if let Some(alias_sym) = self.resolve_type_alias_for_node(node_id, stripped)
                && (self.vla_ptr_typedefs.contains_key(&alias_sym)
                    || self.vla_typedefs.contains_key(&alias_sym))
            {
                return true;
            }
            match *self.parent.hir.ty(stripped) {
                HirType::Pointer(inner) => raw_ty = inner,
                HirType::Array { element, .. } => {
                    if self.parent.hir.array_length_expr(stripped).is_some()
                        && self
                            .parent
                            .resolved
                            .resolved_hir_type(stripped)
                            .is_none_or(|r| {
                                !matches!(
                                    self.parent.resolved.ty(self.parent.resolved.unqualified(r)),
                                    ResolvedType::Array {
                                        length: Some(_),
                                        ..
                                    }
                                )
                            })
                    {
                        return true;
                    }
                    raw_ty = element;
                }
                HirType::Function { ret, .. } => raw_ty = ret,
                _ => return false,
            }
        }
        false
    }

    fn expr_is_vla_ptr_type(&self, expr: HirNodeId) -> bool {
        let expr = self.parent.unwrap_generic_expr(expr);
        self.parent.resolved.node_type(expr).is_some_and(|t| {
            if self.parent.vm_inner_vla_type(t).is_some() {
                return true;
            }
            match *self.parent.resolved.ty(self.parent.resolved.unqualified(t)) {
                ResolvedType::Array { element, .. } => {
                    self.parent.resolved_type_is_vla(element)
                        || self.parent.vm_inner_vla_type(element).is_some()
                }
                _ => false,
            }
        })
    }

    fn lookup_vla_array_dims_impl(
        &self,
        expr: HirNodeId,
        allow_expr_cache: bool,
    ) -> Option<VlaDims> {
        let expr = self.parent.unwrap_generic_expr(expr);
        match self.parent.hir.node(expr) {
            HirNode::Name(_) => {
                let sym_id = self.parent.resolved.resolution(expr)?;
                if let Some(VarStorage::DynamicArray { vla, .. }) = self.locals.get(&sym_id) {
                    return Some(vla.clone());
                }
                None
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.lookup_vla_ptr_dims_impl(*operand, allow_expr_cache),
            HirNode::Index { base, index } => {
                let base_is_int = self
                    .parent
                    .resolved
                    .node_type(*base)
                    .is_some_and(|t| self.parent.resolved.is_integer(t));
                let ptr_node = if base_is_int { *index } else { *base };
                self.lookup_vla_ptr_dims_impl(ptr_node, allow_expr_cache)
            }
            _ => None,
        }
    }

    fn index_ptr_operand(&self, base: HirNodeId, index: HirNodeId) -> HirNodeId {
        let base_is_int = self
            .parent
            .resolved
            .node_type(base)
            .is_some_and(|t| self.parent.resolved.is_integer(t));
        if base_is_int { index } else { base }
    }

    fn add_sub_ptr_operand(&self, lhs: HirNodeId, rhs: HirNodeId) -> HirNodeId {
        let lhs_is_ptr = self.parent.resolved.node_type(lhs).is_some_and(|t| {
            matches!(
                self.parent.resolved.ty(self.parent.resolved.unqualified(t)),
                ResolvedType::Pointer(_) | ResolvedType::Array { .. }
            )
        });
        if lhs_is_ptr { lhs } else { rhs }
    }

    fn lookup_vla_ptr_dims(&self, expr: HirNodeId) -> Option<VlaDims> {
        self.lookup_vla_ptr_dims_impl(expr, true)
    }

    fn lookup_vla_ptr_dims_dominating(&self, expr: HirNodeId) -> Option<VlaDims> {
        self.lookup_vla_ptr_dims_impl(expr, false)
    }

    fn lookup_vla_ptr_dims_impl(&self, expr: HirNodeId, allow_expr_cache: bool) -> Option<VlaDims> {
        let expr = self.parent.unwrap_generic_expr(expr);
        if allow_expr_cache && let Some(vla) = self.expr_vla_ptr_bounds.get(&expr) {
            return Some(vla.clone());
        }
        match self.parent.hir.node(expr) {
            HirNode::Name(_) => {
                let sym_id = self.parent.resolved.resolution(expr)?;
                if let Some(VarStorage::DynamicArray { vla, .. }) = self.locals.get(&sym_id) {
                    return vla.step_outer_dim();
                }
                self.vla_ptr_bounds.get(&sym_id).cloned()
            }
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand,
            } => {
                if self
                    .parent
                    .resolved
                    .node_type(*operand)
                    .is_some_and(|t| self.parent.resolved_type_is_vla(t))
                {
                    self.lookup_vla_array_dims_impl(*operand, allow_expr_cache)
                } else {
                    self.lookup_vla_ptr_dims_impl(*operand, allow_expr_cache)
                }
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.lookup_vla_ptr_deref_or_index(expr, *operand, allow_expr_cache),
            HirNode::Index { base, index } => {
                let ptr_node = self.index_ptr_operand(*base, *index);
                self.lookup_vla_ptr_deref_or_index(expr, ptr_node, allow_expr_cache)
            }
            HirNode::Binary {
                op: BinaryOp::Add | BinaryOp::Sub,
                lhs,
                rhs,
            } => {
                let ptr_node = self.add_sub_ptr_operand(*lhs, *rhs);
                self.lookup_vla_ptr_dims_impl(ptr_node, allow_expr_cache)
            }
            HirNode::Comma { rhs, .. } => self.lookup_vla_ptr_dims_impl(*rhs, allow_expr_cache),
            HirNode::Assign { target, .. } => {
                self.lookup_vla_ptr_dims_impl(*target, allow_expr_cache)
            }
            HirNode::Unary {
                op: UnaryOp::PreInc | UnaryOp::PreDec,
                operand,
            }
            | HirNode::Postfix { operand, .. } => {
                self.lookup_vla_ptr_dims_impl(*operand, allow_expr_cache)
            }
            HirNode::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                let then_has_vla = self.expr_has_runtime_vla_bounds(*then_expr);
                let else_has_vla = self.expr_has_runtime_vla_bounds(*else_expr);
                if then_has_vla && !else_has_vla {
                    self.lookup_vla_ptr_dims_impl(*then_expr, allow_expr_cache)
                } else if !then_has_vla && else_has_vla {
                    self.lookup_vla_ptr_dims_impl(*else_expr, allow_expr_cache)
                } else {
                    None
                }
            }
            HirNode::Call { callee, .. } => {
                self.lookup_vla_ptr_dims_impl(*callee, allow_expr_cache)
            }
            _ => None,
        }
    }

    fn lookup_vla_ptr_deref_or_index(
        &self,
        expr: HirNodeId,
        ptr_node: HirNodeId,
        allow_expr_cache: bool,
    ) -> Option<VlaDims> {
        let expr_rty = self.parent.resolved.node_type(expr)?;
        if self.parent.resolved_type_is_vla(expr_rty) {
            self.lookup_vla_ptr_dims_impl(ptr_node, allow_expr_cache)?
                .step_outer_dim()
        } else if self.parent.vm_inner_vla_type(expr_rty).is_some() {
            self.lookup_vla_ptr_dims_impl(ptr_node, allow_expr_cache)
        } else {
            None
        }
    }

    fn lower_pure_vla_cast_type_only_deref_or_index(
        &mut self,
        expr: HirNodeId,
        ptr_node: HirNodeId,
    ) -> Result<Option<VlaDims>> {
        let Some(expr_rty) = self.parent.resolved.node_type(expr) else {
            return Ok(None);
        };
        if self.parent.resolved_type_is_vla(expr_rty) {
            Ok(self
                .lower_pure_vla_cast_type_only(ptr_node)?
                .and_then(|inner| inner.step_outer_dim()))
        } else if self.parent.vm_inner_vla_type(expr_rty).is_some() {
            self.lower_pure_vla_cast_type_only(ptr_node)
        } else {
            Ok(None)
        }
    }

    /// Recovers VLA pointer bounds from an untaken ternary branch ONLY if its dimension
    /// expressions are already dominating SSA values or strictly pure, side-effect-free,
    /// trap-free, and unconditionally initialized. Returns `Ok(None)` without emitting any
    /// instructions if evaluating the type bounds could observe side effects or trap.
    #[expect(
        clippy::too_many_lines,
        reason = "dispatches across pure pointer-to-VLA HIR expression forms to recover dominating/pure bounds"
    )]
    fn lower_pure_vla_cast_type_only(&mut self, expr: HirNodeId) -> Result<Option<VlaDims>> {
        let expr = self.parent.unwrap_generic_expr(expr);
        match self.parent.hir.node(expr) {
            HirNode::Cast { ty, .. } | HirNode::CompoundLiteral { ty, .. } => {
                let raw_ty = *ty;
                if !self.hir_type_vla_bounds_are_pure(Some(expr), raw_ty) {
                    return Ok(None);
                }
                let Some(rty) = self
                    .parent
                    .resolved
                    .target_type(expr)
                    .or_else(|| self.parent.resolved.node_type(expr))
                else {
                    return Ok(None);
                };
                self.lower_ptr_to_vla_type_bounds(expr, raw_ty, rty)
            }
            HirNode::Comma { rhs, .. } => self.lower_pure_vla_cast_type_only(*rhs),
            HirNode::Binary {
                op: BinaryOp::Add | BinaryOp::Sub,
                lhs,
                rhs,
            } => {
                let ptr_node = self.add_sub_ptr_operand(*lhs, *rhs);
                self.lower_pure_vla_cast_type_only(ptr_node)
            }
            HirNode::Assign { target, .. } => self.lower_pure_vla_cast_type_only(*target),
            HirNode::Unary {
                op: UnaryOp::PreInc | UnaryOp::PreDec,
                operand,
            }
            | HirNode::Postfix { operand, .. } => self.lower_pure_vla_cast_type_only(*operand),
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand,
            } => {
                let operand = *operand;
                if self
                    .parent
                    .resolved
                    .node_type(operand)
                    .is_some_and(|t| self.parent.resolved_type_is_vla(t))
                {
                    if let Some(vla) = self.lookup_vla_array_dims_impl(operand, false) {
                        return Ok(Some(vla));
                    }
                    let inner = self.parent.unwrap_generic_expr(operand);
                    match self.parent.hir.node(inner) {
                        HirNode::Unary {
                            op: UnaryOp::Deref,
                            operand: ptr_node,
                        } => self.lower_pure_vla_cast_type_only(*ptr_node),
                        HirNode::Index { base, index } => {
                            let ptr_node = self.index_ptr_operand(*base, *index);
                            self.lower_pure_vla_cast_type_only(ptr_node)
                        }
                        _ => Ok(None),
                    }
                } else {
                    self.lower_pure_vla_cast_type_only(operand)
                }
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.lower_pure_vla_cast_type_only_deref_or_index(expr, *operand),
            HirNode::Index { base, index } => {
                let ptr_node = self.index_ptr_operand(*base, *index);
                self.lower_pure_vla_cast_type_only_deref_or_index(expr, ptr_node)
            }
            HirNode::Ternary {
                then_expr,
                else_expr,
                ..
            } => {
                let (then_expr, else_expr) = (*then_expr, *else_expr);
                let then_has_vla = self.expr_has_runtime_vla_bounds(then_expr);
                let else_has_vla = self.expr_has_runtime_vla_bounds(else_expr);
                match (then_has_vla, else_has_vla) {
                    (true, false) => self.lower_pure_vla_cast_type_only(then_expr),
                    (false, true) => self.lower_pure_vla_cast_type_only(else_expr),
                    (true, true) => match (
                        self.lower_pure_vla_cast_type_only(then_expr)?,
                        self.lower_pure_vla_cast_type_only(else_expr)?,
                    ) {
                        (Some(a), Some(b))
                            if a.vm_depth() == b.vm_depth() && a.leaf_mty == b.leaf_mty =>
                        {
                            Ok(Some(a.merge_known(&b)))
                        }
                        (Some(a), _) => Ok(Some(a)),
                        (None, Some(b)) => Ok(Some(b)),
                        (None, None) => Ok(None),
                    },
                    (false, false) => Ok(None),
                }
            }
            HirNode::Name(_) => Ok(self.lookup_vla_ptr_dims_dominating(expr)),
            HirNode::Call { callee, .. } => self.lower_pure_vla_cast_type_only(*callee),
            _ => Ok(None),
        }
    }

    fn lower_vla_expr_size(&mut self, expr: HirNodeId) -> Result<Option<VlaDims>> {
        let expr = self.parent.unwrap_generic_expr(expr);
        match self.parent.hir.node(expr) {
            HirNode::Name(_) => {
                let Some(sym_id) = self.parent.resolved.resolution(expr) else {
                    return Ok(None);
                };
                if let Some(VarStorage::DynamicArray { vla, .. }) = self.locals.get(&sym_id) {
                    return Ok(Some(vla.clone()));
                }
                Ok(None)
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => self.lower_vla_ptr_expr_size(*operand),
            HirNode::Index { base, index } => {
                let base_is_int = self
                    .parent
                    .resolved
                    .node_type(*base)
                    .is_some_and(|t| self.parent.resolved.is_integer(t));
                let (ptr_node, idx_node) = if base_is_int {
                    (*index, *base)
                } else {
                    (*base, *index)
                };
                let _ = self.lower_rvalue(idx_node)?;
                self.lower_vla_ptr_expr_size(ptr_node)
            }
            _ => Ok(None),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles pointer-to-VLA expressions across identifiers, address-of, commas, casts, pointer arithmetic, ternaries, and side effects"
    )]
    fn lower_vla_ptr_expr_size(&mut self, expr: HirNodeId) -> Result<Option<VlaDims>> {
        let expr = self.parent.unwrap_generic_expr(expr);
        match self.parent.hir.node(expr) {
            HirNode::Unary {
                op: UnaryOp::AddressOf,
                operand,
            } => {
                if self
                    .parent
                    .resolved
                    .node_type(*operand)
                    .is_some_and(|t| self.parent.resolved_type_is_vla(t))
                {
                    self.lower_vla_expr_size(*operand)
                } else {
                    self.lower_vla_ptr_expr_size(*operand)
                }
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => {
                let operand = *operand;
                let Some(expr_rty) = self.parent.resolved.node_type(expr) else {
                    return Ok(None);
                };
                if self.parent.resolved_type_is_vla(expr_rty) {
                    Ok(self
                        .lower_vla_ptr_expr_size(operand)?
                        .and_then(|inner| inner.step_outer_dim()))
                } else if self.parent.vm_inner_vla_type(expr_rty).is_some() {
                    self.lower_vla_ptr_expr_size(operand)
                } else {
                    Ok(None)
                }
            }
            HirNode::Index { base, index } => {
                let base_is_int = self
                    .parent
                    .resolved
                    .node_type(*base)
                    .is_some_and(|t| self.parent.resolved.is_integer(t));
                let (ptr_node, idx_node) = if base_is_int {
                    (*index, *base)
                } else {
                    (*base, *index)
                };
                let Some(expr_rty) = self.parent.resolved.node_type(expr) else {
                    return Ok(None);
                };
                if self.parent.resolved_type_is_vla(expr_rty) {
                    Ok(self
                        .lower_vla_expr_size(expr)?
                        .and_then(|inner| inner.step_outer_dim()))
                } else if self.parent.vm_inner_vla_type(expr_rty).is_some() {
                    let _ = self.lower_rvalue(idx_node)?;
                    self.lower_vla_ptr_expr_size(ptr_node)
                } else {
                    Ok(None)
                }
            }
            HirNode::Comma { lhs, rhs } => {
                let _ = self.lower_rvalue(*lhs)?;
                self.lower_vla_ptr_expr_size(*rhs)
            }
            HirNode::Name(_) => {
                let Some(sym_id) = self.parent.resolved.resolution(expr) else {
                    return Ok(None);
                };
                if let Some(VarStorage::DynamicArray { vla, .. }) = self.locals.get(&sym_id) {
                    return Ok(vla.step_outer_dim());
                }
                if let Some(vla) = self.vla_ptr_bounds.get(&sym_id) {
                    return Ok(Some(vla.clone()));
                }
                Ok(None)
            }
            HirNode::Cast { ty, operand } => {
                let raw_ty = *ty;
                let _ = self.lower_rvalue(*operand)?;
                let Some(rty) = self.parent.resolved.target_type(expr) else {
                    return Ok(None);
                };
                self.lower_ptr_to_vla_type_bounds(expr, raw_ty, rty)
            }
            HirNode::CompoundLiteral { .. } => {
                let _ = self.lower_lvalue(expr)?;
                Ok(self.expr_vla_ptr_bounds.get(&expr).cloned())
            }
            HirNode::Binary {
                op: BinaryOp::Add | BinaryOp::Sub,
                lhs,
                rhs,
            } => {
                let lhs_is_ptr = self.parent.resolved.node_type(*lhs).is_some_and(|t| {
                    matches!(
                        self.parent.resolved.ty(self.parent.resolved.unqualified(t)),
                        ResolvedType::Pointer(_) | ResolvedType::Array { .. }
                    )
                });
                let (ptr_node, idx_node) = if lhs_is_ptr {
                    (*lhs, *rhs)
                } else {
                    (*rhs, *lhs)
                };
                let _ = self.lower_rvalue(idx_node)?;
                self.lower_vla_ptr_expr_size(ptr_node)
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                let (cond, then_expr, else_expr) = (*cond, *then_expr, *else_expr);
                let then_has_vla = self.expr_has_runtime_vla_bounds(then_expr);
                let else_has_vla = self.expr_has_runtime_vla_bounds(else_expr);
                if !then_has_vla && !else_has_vla {
                    return Ok(None);
                }
                let cond_i1 = self.lower_cond(cond)?;
                let Some(rty) = self.parent.resolved.node_type(expr) else {
                    return Ok(None);
                };
                let Some(shape) = self.parent.vm_inner_vla_shape(rty)? else {
                    return Ok(None);
                };
                let then_bb = self.create_block(Some("vla_tern.then"))?;
                let else_bb = self.create_block(Some("vla_tern.else"))?;
                let merge_bb = self.create_block(Some("vla_tern.merge"))?;
                let dom_then_dims = Self::flatten_vla_dims_matching(
                    then_has_vla
                        .then(|| self.lookup_vla_ptr_dims_dominating(then_expr))
                        .flatten()
                        .as_ref(),
                    &shape,
                );
                let dom_else_dims = Self::flatten_vla_dims_matching(
                    else_has_vla
                        .then(|| self.lookup_vla_ptr_dims_dominating(else_expr))
                        .flatten()
                        .as_ref(),
                    &shape,
                );
                {
                    let mut b = self.builder()?;
                    b.branch(
                        cond_i1,
                        BlockTarget::new(then_bb),
                        BlockTarget::new(else_bb),
                    )?;
                }
                self.switch_to(then_bb);
                let tvla = if then_has_vla {
                    self.lower_vla_ptr_expr_size(then_expr)?
                } else {
                    let _ = self.lower_rvalue(then_expr)?;
                    None
                };
                let then_end = (self.current_block, tvla);

                self.switch_to(else_bb);
                let evla = if else_has_vla {
                    self.lower_vla_ptr_expr_size(else_expr)?
                } else {
                    let _ = self.lower_rvalue(else_expr)?;
                    None
                };
                let else_end = (self.current_block, evla);

                let mut t_args = Vec::new();
                let mut e_args = Vec::new();
                let merged = self.merge_ternary_vla_arms(
                    &shape,
                    merge_bb,
                    then_expr,
                    else_expr,
                    &dom_then_dims,
                    &dom_else_dims,
                    &then_end,
                    &else_end,
                    &mut t_args,
                    &mut e_args,
                )?;
                self.switch_to(then_end.0);
                self.jump_if_open(merge_bb, t_args)?;
                self.switch_to(else_end.0);
                self.jump_if_open(merge_bb, e_args)?;
                self.switch_to(merge_bb);
                Ok(Some(merged))
            }
            HirNode::Assign { target, .. } => {
                let target = *target;
                let _ = self.lower_rvalue(expr)?;
                Ok(self.lookup_vla_ptr_dims(target))
            }
            HirNode::Unary {
                op: UnaryOp::PreInc | UnaryOp::PreDec,
                operand,
            }
            | HirNode::Postfix { operand, .. } => {
                let operand = *operand;
                let _ = self.lower_rvalue(expr)?;
                Ok(self.lookup_vla_ptr_dims(operand))
            }
            HirNode::Call { callee, .. } => {
                let callee = *callee;
                let _ = self.lower_rvalue(expr)?;
                Ok(self.lookup_vla_ptr_dims(callee))
            }
            _ => Ok(None),
        }
    }

    fn lower_body(&mut self, raw_param_tys: &[HirTypeId], body_id: HirNodeId) -> Result<()> {
        self.fn_has_goto_or_switch = body_has_goto_or_switch(self.parent.hir, body_id);
        let entry_params = self
            .parent
            .module
            .func(self.fid)
            .block(self.current_block)
            .params
            .clone();
        for (idx, &raw_pty) in raw_param_tys.iter().enumerate() {
            let mut param_vla_ptr = None;
            let p_rty = self
                .parent
                .resolved
                .param_symbol(self.fn_node, idx)
                .map(|psym_id| self.parent.resolved.symbol(psym_id).ty);
            if let Some(prty) = p_rty
                && let Some(info) =
                    self.lower_ptr_to_vla_type_bounds(self.fn_node, raw_pty, prty)?
            {
                param_vla_ptr = Some(info);
            } else {
                self.lower_vla_type_bounds(raw_pty)?;
            }
            if let Some(&pval) = entry_params.get(idx)
                && let Some(psym_id) = self.parent.resolved.param_symbol(self.fn_node, idx)
            {
                if let Some(info) = param_vla_ptr {
                    self.vla_ptr_bounds.insert(psym_id, info);
                }
                let psym = *self.parent.resolved.symbol(psym_id);
                let pname = self
                    .parent
                    .hir
                    .resolve(psym.name)
                    .unwrap_or("arg")
                    .to_string();
                let mty = self.parent.lower_type(psym.ty)?;
                let slot = {
                    let mut b = self.builder()?;
                    let slot = b.add_slot(Some(&pname), mty, None)?;
                    let addr = b.stack_addr(slot)?;
                    b.store(addr, pval, MemFlags::default())?;
                    slot
                };
                self.register_debug_local(&pname, psym.ty, psym.span, slot)?;
                self.locals.insert(psym_id, VarStorage::Slot(slot));
                self.param_symbols.insert(psym_id);
            }
        }

        let param_init_end = self
            .parent
            .module
            .func(self.fid)
            .block(self.entry_block)
            .insts
            .len();

        self.lower_stmt(body_id)?;
        self.emit_entry_constexpr_inits(param_init_end)?;
        self.patch_pending_goto_restores()?;

        // Ensure the final block is terminated cleanly.
        if !self.is_terminated() {
            let is_void = matches!(self.parent.module.ty(self.ret_mty), MirType::Void);
            let is_main = self
                .parent
                .module
                .resolve(self.parent.module.func(self.fid).name)
                .ok()
                == Some("main");
            let ret_mty = self.ret_mty;
            let mut b = self.builder()?;
            if is_void {
                b.ret(None)?;
            } else if is_main {
                let z = b.const_val(ConstValue::Zero(ret_mty))?;
                b.ret(Some(z))?;
            } else {
                let u = b.const_val(ConstValue::Undef(ret_mty))?;
                b.ret(Some(u))?;
            }
        }
        Ok(())
    }

    fn register_debug_local(
        &mut self,
        name: &str,
        rty: ResolvedTypeId,
        span: Span,
        slot: StackSlotId,
    ) -> Result<()> {
        let sym = self.parent.module.intern(name)?;
        let hint = self.parent.source_type_hint(rty)?;
        let scope = self.scope_stack.last().copied();
        let fid = self.fid;
        let var_id = self.parent.module.debug_mut().add_var(DebugVar {
            name: sym,
            func: fid,
            scope,
            span,
            type_hint: Some(hint),
        })?;
        self.parent
            .module
            .debug_mut()
            .bind(var_id, DebugLocation::Slot(slot));
        Ok(())
    }

    fn get_or_create_label(&mut self, name: HirSymbol) -> Result<BlockId> {
        if let Some(&bb) = self.labels.get(&name) {
            return Ok(bb);
        }
        let label_str = self.parent.hir.resolve(name).unwrap_or("lbl").to_string();
        let bb = self.create_block(Some(&label_str))?;
        self.labels.insert(name, bb);
        Ok(bb)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatches all HIR block-item, label, declaration, and statement forms"
    )]
    fn lower_stmt(&mut self, id: HirNodeId) -> Result<()> {
        self.span = self.parent.hir.span(id);
        match self.parent.hir.node(id) {
            HirNode::Block(stmts) => {
                let stmts = stmts.clone();
                let parent_scope = self.scope_stack.last().copied();
                let scope_id = self.parent.module.debug_mut().add_scope(DebugScope {
                    parent: parent_scope,
                    span: self.span,
                })?;
                self.scope_stack.push(scope_id);
                let saved_depth = self.vla_watermarks.len();
                let mut idx = 0_usize;
                while idx < stmts.len() {
                    let stmt = *stmts.index(idx);
                    if self.parent.resolved.is_void(self.ret_rty)
                        && let HirNode::ExprStmt(Some(call_id)) = self.parent.hir.node(stmt)
                        && self.parent.hir.is_tail_call(*call_id)
                        && let Some(&next) = stmts.get(idx + 1)
                        && matches!(self.parent.hir.node(next), HirNode::Return(None))
                        && let HirNode::Call { callee, args } = self.parent.hir.node(*call_id)
                    {
                        let callee = *callee;
                        let args = args.clone();
                        self.ensure_open_block()?;
                        if self.try_lower_tail_call(callee, &args)? {
                            idx += 2;
                            continue;
                        }
                    }
                    self.lower_stmt(stmt)?;
                    idx += 1;
                }
                self.pop_vla_scope(saved_depth)?;
                let _ = self.scope_stack.pop();
            }
            HirNode::Var {
                name,
                ty,
                flags,
                init,
            } => {
                let name = *name;
                let raw_hir_ty = *ty;
                let flags = *flags;
                let init = init.clone();
                self.lower_local_var(id, name, raw_hir_ty, flags, init.as_ref())?;
            }
            HirNode::Function {
                name, flags, body, ..
            } => {
                if body.is_some() {
                    return Err(Error::Unsupported(
                        "nested function definition is not supported".to_string(),
                    ));
                }
                let sym_id = bridge_req(
                    self.parent.resolved.resolution(id),
                    "unresolved block-scope function",
                )?;
                let _ = self
                    .parent
                    .ensure_func_declared(sym_id, *name, *flags, self.span)?;
            }
            HirNode::TypeAlias { ty, .. } => {
                let ty = *ty;
                self.lower_local_type_alias(id, ty)?;
            }
            HirNode::Record { .. }
            | HirNode::ForwardRecord { .. }
            | HirNode::Enumeration { .. }
            | HirNode::StaticAssert { .. }
            | HirNode::ExprStmt(None) => {}
            HirNode::Case { value, body } => {
                let val_opt = self.parent.eval_const_i128(*value);
                let raw_val = bridge_req(val_opt, "case expression must be constant")?;
                let tgt_opt = self.switch_stack.last().and_then(|sw| {
                    #[expect(
                        clippy::cast_sign_loss,
                        reason = "switch case lookup uses promoted bit-width normalized key"
                    )]
                    let key = sw.bits.trunc(raw_val as u128);
                    sw.case_blocks.get(&key).copied()
                });
                let target = bridge_req(tgt_opt, "case label outside switch")?;
                self.jump_if_open(target, Vec::new())?;
                self.switch_to(target);
                self.lower_stmt(*body)?;
            }
            HirNode::Default { body } => {
                let tgt_opt = self.switch_stack.last().and_then(|sw| sw.default_block);
                let target = bridge_req(tgt_opt, "default label outside switch")?;
                self.jump_if_open(target, Vec::new())?;
                self.switch_to(target);
                self.lower_stmt(*body)?;
            }
            HirNode::Label { name, body } => {
                let target = self.get_or_create_label(*name)?;
                self.label_vla_scopes
                    .insert(*name, self.vla_watermarks.clone());
                self.jump_if_open(target, Vec::new())?;
                self.switch_to(target);
                self.lower_stmt(*body)?;
            }
            _ => {
                self.ensure_open_block()?;
                self.lower_exec_stmt(id)?;
            }
        }
        Ok(())
    }

    fn lower_exec_stmt(&mut self, id: HirNodeId) -> Result<()> {
        match self.parent.hir.node(id) {
            HirNode::ExprStmt(Some(expr)) => {
                let _ = self.lower_rvalue(*expr)?;
            }
            HirNode::Conditional {
                cond,
                then_block,
                else_block,
            } => {
                self.lower_conditional(*cond, *then_block, *else_block)?;
            }
            HirNode::While { cond, body } => {
                self.lower_while(*cond, *body)?;
            }
            HirNode::DoWhile { body, cond } => {
                self.lower_dowhile(*body, *cond)?;
            }
            HirNode::For {
                init,
                cond,
                step,
                body,
            } => {
                self.lower_for(*init, *cond, *step, *body)?;
            }
            HirNode::Switch { scrutinee, body } => {
                self.lower_switch(*scrutinee, *body)?;
            }
            HirNode::Goto(name) => {
                let target = self.get_or_create_label(*name)?;
                if let Some(target_watermarks) = self.label_vla_scopes.get(name).cloned() {
                    let common = self
                        .vla_watermarks
                        .iter()
                        .zip(target_watermarks.iter())
                        .take_while(|(a, b)| a == b)
                        .count();
                    self.emit_vla_restore_to(common)?;
                } else if !self.vla_watermarks.is_empty() {
                    self.pending_goto_restores.push((
                        *name,
                        self.current_block,
                        self.vla_watermarks.clone(),
                        self.span,
                    ));
                }
                let mut b = self.builder()?;
                b.jump(target, Vec::new())?;
            }
            HirNode::Break => {
                let (target, depth) = bridge_req(
                    self.break_targets.last().copied(),
                    "break outside loop or switch",
                )?;
                self.emit_vla_restore_to(depth)?;
                let mut b = self.builder()?;
                b.jump(target, Vec::new())?;
            }
            HirNode::Continue => {
                let (target, depth) = bridge_req(
                    self.continue_targets.last().copied(),
                    "continue outside loop",
                )?;
                self.emit_vla_restore_to(depth)?;
                let mut b = self.builder()?;
                b.jump(target, Vec::new())?;
            }
            HirNode::Return(expr) => {
                if let Some(expr) = expr {
                    let expr = *expr;
                    if self.parent.hir.is_tail_call(expr)
                        && let HirNode::Call { callee, args } = self.parent.hir.node(expr)
                    {
                        let callee = *callee;
                        let args = args.clone();
                        if self.try_lower_tail_call(callee, &args)? {
                            return Ok(());
                        }
                    }
                    let (val, rty) = self.lower_rvalue(expr)?;
                    let coerced = self.coerce(val, rty, self.ret_rty)?;
                    let mut b = self.builder()?;
                    b.ret(Some(coerced))?;
                } else {
                    let mut b = self.builder()?;
                    b.ret(None)?;
                }
            }
            _ => {
                let _ = self.lower_rvalue(id)?;
            }
        }
        Ok(())
    }

    fn lower_local_var(
        &mut self,
        id: HirNodeId,
        name: HirSymbol,
        raw_hir_ty: HirTypeId,
        flags: DeclFlags,
        init: Option<&HirInit>,
    ) -> Result<()> {
        let sym_id = bridge_req(
            self.parent.resolved.resolution(id),
            "missing local var resolution",
        )?;
        let rty = self.parent.resolved.symbol(sym_id).ty;
        let raw_name = self.parent.hir.resolve(name).unwrap_or("v").to_string();

        if flags.storage == Some(StorageClass::Extern) {
            let gid = self
                .parent
                .ensure_global_declared(sym_id, name, flags, self.span)?;
            self.locals.insert(sym_id, VarStorage::Global(gid));
            return Ok(());
        }

        if flags.storage != Some(StorageClass::Static) && self.parent.resolved_type_is_vla(rty) {
            if init.is_some() {
                return Err(Error::Unsupported(
                    "initializer for variable-length array".to_string(),
                ));
            }
            self.ensure_open_block()?;
            self.push_vla_watermark()?;
            if let Some(vla) = self.lower_vla_array_dims(Some(id), raw_hir_ty, rty)? {
                let total_count = self.emit_vla_dims_product(&vla.dims)?;
                let ptr_ty = self.parent.module.ty_ptr()?;
                let ptr = {
                    let mut b = self.builder()?;
                    b.emit_val(
                        InstKind::Alloca {
                            ty: vla.leaf_mty,
                            count: total_count,
                            align: None,
                        },
                        ptr_ty,
                    )?
                };
                self.locals
                    .insert(sym_id, VarStorage::DynamicArray { ptr, vla });
                return Ok(());
            }
        }

        let mty = self.parent.lower_type(rty)?;

        // Evaluate variably modified type bounds (e.g. `int (*p)[n++]` or `static int (*p)[n++]`)
        // when execution reaches the declaration, independently of storage duration.
        if let Some(ptr_vla_info) = self.lower_ptr_to_vla_type_bounds(id, raw_hir_ty, rty)? {
            self.vla_ptr_bounds.insert(sym_id, ptr_vla_info);
        } else {
            self.lower_vla_type_bounds(raw_hir_ty)?;
        }

        if flags.storage == Some(StorageClass::Static) {
            return self.lower_static_local_var(sym_id, &raw_name, rty, mty, flags, init);
        }

        let slot = {
            let mut b = self.builder()?;
            b.add_slot(Some(&raw_name), mty, None)?
        };
        self.register_debug_local(&raw_name, rty, self.span, slot)?;
        self.locals.insert(sym_id, VarStorage::Slot(slot));
        if flags.is_constexpr()
            && let Some(init_tree) = init
        {
            let cval = self.parent.lower_const_init(init_tree, rty, mty)?;
            self.parent.constexpr_values.insert(sym_id, cval.clone());
            self.entry_constexpr_inits.push(EntryConstexprInit {
                slot,
                raw_name,
                mty,
                cval,
                span: self.span,
            });
            if self.parent.resolved.is_integer(rty) {
                self.def_init_locals.insert(sym_id);
            }
            return Ok(());
        }
        if let Some(init) = init {
            self.ensure_open_block()?;
            let addr = {
                let mut b = self.builder()?;
                b.stack_addr(slot)?
            };
            let quals = self.parent.resolved.effective_qualifiers(rty);
            self.lower_init_into(addr, rty, mty, init, quals)?;
            if !self.fn_has_goto_or_switch
                && !quals.is_volatile
                && !quals.is_atomic
                && self.parent.resolved.is_integer(rty)
            {
                self.def_init_locals.insert(sym_id);
            }
        }
        Ok(())
    }

    fn emit_entry_constexpr_inits(&mut self, insert_at: usize) -> Result<()> {
        if self.entry_constexpr_inits.is_empty() {
            return Ok(());
        }
        let inits = core::mem::take(&mut self.entry_constexpr_inits);
        let saved_block = self.current_block;
        let saved_span = self.span;
        self.current_block = self.entry_block;
        let old_len = self
            .parent
            .module
            .func(self.fid)
            .block(self.entry_block)
            .insts
            .len();

        let res: Result<()> = (|| {
            for init in inits {
                self.span = init.span;
                if const_value_needs_global_memcpy(&self.parent.module, init.mty, &init.cval) {
                    let fn_name = self
                        .parent
                        .module
                        .resolve(self.parent.module.func(self.fid).name)
                        .unwrap_or("fn")
                        .to_string();
                    let (mangled, next) = self.parent.alloc_unique_global_name(
                        &format!("__constexpr_{fn_name}_{}_", init.raw_name),
                        self.parent.static_local_counter,
                    )?;
                    self.parent.static_local_counter = next;
                    let gid = self.parent.module.add_global(GlobalVar {
                        name: mangled,
                        ty: init.mty,
                        linkage: Linkage::Internal,
                        is_const: true,
                        thread_local: false,
                        align: None,
                        init: Some(init.cval),
                        span: init.span,
                    })?;
                    let i64_ty = self.parent.module.ty_int(IntBits::I64)?;
                    let mut b = self.builder()?;
                    let dst = b.stack_addr(init.slot)?;
                    let src = b.global_addr(gid)?;
                    let sz = b.emit_val(
                        InstKind::SizeOf {
                            ty: init.mty,
                            result_ty: i64_ty,
                        },
                        i64_ty,
                    )?;
                    b.emit_void(InstKind::CallIntrinsic {
                        intrinsic: Intrinsic::MemCopy { volatile: false },
                        args: vec![dst, src, sz],
                    })?;
                } else {
                    let mut b = self.builder()?;
                    let addr = b.stack_addr(init.slot)?;
                    let val = b.const_val(init.cval)?;
                    b.store(
                        addr,
                        val,
                        MemFlags {
                            volatile: false,
                            align: None,
                        },
                    )?;
                }
            }
            Ok(())
        })();

        self.current_block = saved_block;
        self.span = saved_span;
        res?;

        let entry_insts = &mut self
            .parent
            .module
            .func_mut(self.fid)
            .block_mut(self.entry_block)
            .insts;
        let new_count = entry_insts.len().saturating_sub(old_len);
        if insert_at < old_len {
            entry_insts.index_mut(insert_at..).rotate_right(new_count);
        }
        Ok(())
    }

    fn lower_static_local_var(
        &mut self,
        sym_id: HirSymbolId,
        raw_name: &str,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        flags: DeclFlags,
        init: Option<&HirInit>,
    ) -> Result<()> {
        let fn_name = self
            .parent
            .module
            .resolve(self.parent.module.func(self.fid).name)
            .unwrap_or("fn")
            .to_string();
        let (mangled, next) = self.parent.alloc_unique_global_name(
            &format!("__static_{fn_name}_{raw_name}_"),
            self.parent.static_local_counter,
        )?;
        self.parent.static_local_counter = next;
        let quals = self.parent.resolved.effective_qualifiers(rty);
        let gv = GlobalVar {
            name: mangled,
            ty: mty,
            linkage: Linkage::Internal,
            is_const: quals.is_const || flags.is_constexpr(),
            thread_local: flags.is_thread_local(),
            align: None,
            init: None,
            span: self.span,
        };
        let gid = self.parent.module.add_global(gv)?;
        self.parent.global_map.insert(sym_id, gid);
        self.locals.insert(sym_id, VarStorage::Global(gid));
        let hint = self.parent.source_type_hint(rty)?;
        self.parent.module.debug_mut().set_global_hint(gid, hint);
        let cinit = match init {
            Some(i) => self.parent.lower_const_init(i, rty, mty)?,
            None => ConstValue::Zero(mty),
        };
        if flags.is_constexpr() {
            self.parent.constexpr_values.insert(sym_id, cinit.clone());
        }
        self.parent.module.global_mut(gid).init = Some(cinit);
        Ok(())
    }

    fn lower_init_into(
        &mut self,
        addr: ValueId,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        init: &HirInit,
        inherited_quals: Qualifiers,
    ) -> Result<()> {
        let mut tracker = AggregateInitTracker::default();
        let mut path = Vec::new();
        self.lower_init_into_tracked(
            addr,
            rty,
            mty,
            init,
            true,
            inherited_quals,
            &mut tracker,
            &mut path,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "threaded aggregate initializer tracking preserves nested union active-member state"
    )]
    fn lower_init_into_tracked(
        &mut self,
        addr: ValueId,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        init: &HirInit,
        zero_first: bool,
        inherited_quals: Qualifiers,
        tracker: &mut AggregateInitTracker,
        path: &mut Vec<u64>,
    ) -> Result<()> {
        let quals = merge_qualifiers(
            inherited_quals,
            self.parent.resolved.effective_qualifiers(rty),
        );
        let unqual = self.parent.resolved.unqualified(rty);
        let is_volatile = quals.is_volatile || type_contains_volatile(self.parent.resolved, rty);
        let mem_flags = MemFlags {
            volatile: is_volatile,
            align: None,
        };
        let zero_flags = mem_flags;
        if let Some((str_node, sym, length)) =
            unwrap_char_array_string(self.parent.hir, self.parent.resolved, init, unqual)
        {
            tracker.clear_subtree(path);
            return self.store_string_into_array(addr, mty, length, str_node, sym, mem_flags);
        }
        match (init, self.parent.resolved.ty(unqual).clone()) {
            (HirInit::Expr(expr), _) => {
                let (val, src_rty) = self.lower_rvalue(*expr)?;
                let coerced = self.coerce(val, src_rty, unqual)?;
                tracker.clear_subtree(path);
                let mut b = self.builder()?;
                if quals.is_atomic && b.module().ty(mty).is_scalar() {
                    b.atomic_store(addr, coerced, AtomicOrdering::SeqCst)
                } else {
                    b.store(addr, coerced, mem_flags)
                }
            }
            (HirInit::List(entries), ResolvedType::Array { .. } | ResolvedType::Record(_)) => {
                let prezeroed = if is_volatile {
                    tracker.clear_subtree(path);
                    false
                } else {
                    if zero_first {
                        let mut b = self.builder()?;
                        let z = b.const_val(ConstValue::Zero(mty))?;
                        b.store(addr, z, zero_flags)?;
                        tracker.clear_subtree(path);
                    }
                    true
                };
                let mut pos = 0_usize;
                self.lower_init_aggregate_into(
                    addr,
                    unqual,
                    mty,
                    entries,
                    &mut pos,
                    quals,
                    LeadDesig::None,
                    true,
                    prezeroed,
                    tracker,
                    path,
                )?;
                if is_volatile {
                    let root_len = path.len();
                    let mut budget = MAX_LOCAL_STRING_ELEMENT_STORES;
                    self.zero_untouched_subobjects(
                        addr,
                        unqual,
                        mty,
                        quals,
                        tracker,
                        path,
                        root_len,
                        &mut budget,
                    )?;
                    tracker.clear_rezero_subtree(path);
                }
                Ok(())
            }
            (HirInit::List(entries), _) => {
                if let Some(first) = entries.first() {
                    self.lower_init_into_tracked(
                        addr,
                        unqual,
                        mty,
                        &first.value,
                        zero_first,
                        quals,
                        tracker,
                        path,
                    )
                } else {
                    let mut b = self.builder()?;
                    let z = b.const_val(ConstValue::Zero(mty))?;
                    if quals.is_atomic {
                        b.atomic_store(addr, z, AtomicOrdering::SeqCst)
                    } else {
                        b.store(addr, z, mem_flags)
                    }
                }
            }
        }
    }

    fn store_string_into_array(
        &mut self,
        addr: ValueId,
        mty: MirTypeId,
        length: Option<u64>,
        str_node: HirNodeId,
        sym: HirSymbol,
        flags: MemFlags,
    ) -> Result<()> {
        let mir_len = mir_array_len(&self.parent.module, mty);
        ensure_not_fam_init(length, mir_len, true)?;
        let elem_bits = self.parent.string_elem_bits(str_node);
        let units: Vec<u32> = match self.parent.hir.string_literal_encoding(str_node) {
            StringEncoding::Narrow | StringEncoding::Utf8 => self
                .parent
                .hir
                .resolve_string_literal_bytes(str_node, sym)
                .iter()
                .map(|&b| u32::from(b))
                .collect(),
            StringEncoding::Wide | StringEncoding::Utf16 | StringEncoding::Utf32 => self
                .parent
                .hir
                .resolve_string_literal_units_with_wchar_width(
                    str_node,
                    sym,
                    self.parent.resolved.wchar_width(),
                ),
        };
        let target_len_u64 = mir_len.or(length).unwrap_or((units.len() + 1) as u64);
        let elem_ty = self.parent.module.ty_int(elem_bits)?;
        let mut b = self.builder()?;
        if !flags.volatile && target_len_u64 > units.len() as u64 {
            let z = b.const_val(ConstValue::Zero(mty))?;
            b.store(addr, z, flags)?;
            for (idx, &unit_val) in units.iter().enumerate() {
                if unit_val != 0 {
                    let idx_v = b.const_int(IntBits::I64, idx as u128)?;
                    let elem_ptr = b.elem_addr(addr, elem_ty, idx_v)?;
                    let ch_v = b.const_int(elem_bits, u128::from(unit_val))?;
                    b.store(elem_ptr, ch_v, flags)?;
                }
            }
        } else {
            if target_len_u64 > MAX_LOCAL_STRING_ELEMENT_STORES as u64 {
                return Err(Error::Unsupported(
                    "unrolled string array initializer exceeds element store limit".to_string(),
                ));
            }
            #[expect(
                clippy::cast_possible_truncation,
                reason = "target_len_u64 <= MAX_LOCAL_STRING_ELEMENT_STORES fits in usize"
            )]
            let target_len = target_len_u64 as usize;
            for idx in 0..target_len {
                let unit_val = units.get(idx).copied().unwrap_or(0);
                let idx_v = b.const_int(IntBits::I64, idx as u128)?;
                let elem_ptr = b.elem_addr(addr, elem_ty, idx_v)?;
                let ch_v = b.const_int(elem_bits, u128::from(unit_val))?;
                b.store(elem_ptr, ch_v, flags)?;
            }
        }
        Ok(())
    }

    fn eval_discarded_init_side_effects(&mut self, init: &HirInit) -> Result<()> {
        let mut stack = vec![init];
        while let Some(cur) = stack.pop() {
            match cur {
                HirInit::Expr(expr) => {
                    let _ = self.lower_rvalue(*expr)?;
                }
                HirInit::List(entries) => {
                    for entry in entries.iter().rev() {
                        stack.push(&entry.value);
                    }
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "handles local aggregate initialization with multi-level designators, unnamed bit-fields, and brace elision"
    )]
    fn lower_init_aggregate_into(
        &mut self,
        addr: ValueId,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        entries: &[stratum_hir::InitEntry],
        pos: &mut usize,
        inherited_quals: Qualifiers,
        mut lead: LeadDesig<'_>,
        is_root: bool,
        parent_prezeroed: bool,
        tracker: &mut AggregateInitTracker,
        path: &mut Vec<u64>,
    ) -> Result<()> {
        let quals = merge_qualifiers(
            inherited_quals,
            self.parent.resolved.effective_qualifiers(rty),
        );
        let unqual = self.parent.resolved.unqualified(rty);
        match self.parent.resolved.ty(unqual).clone() {
            ResolvedType::Array { element, length } => {
                let elem_mty = self.parent.lower_type(element)?;
                let mir_len = mir_array_len(&self.parent.module, mty);
                ensure_not_fam_init(length, mir_len, *pos < entries.len())?;
                let max_len = mir_len.or(length).unwrap_or(u64::MAX);
                let mut cursor = 0_u64;
                let elem_is_volatile =
                    quals.is_volatile || type_contains_volatile(self.parent.resolved, element);
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let cur_desigs: &[Designator] = match lead {
                        LeadDesig::Remaining(d) => d,
                        LeadDesig::Consumed => &[],
                        LeadDesig::None => {
                            if !is_root && !entry.designators.is_empty() {
                                break;
                            }
                            &entry.designators
                        }
                    };
                    let had_lead = !matches!(lead, LeadDesig::None);
                    lead = LeadDesig::None;
                    let rest: &[Designator] = if cur_desigs.is_empty() {
                        &[]
                    } else {
                        let Some(idx) = self.parent.eval_index_designator(cur_desigs)? else {
                            *pos += 1;
                            continue;
                        };
                        cursor = idx;
                        cur_desigs.index(1..)
                    };
                    if cursor >= max_len {
                        if !cur_desigs.is_empty() || is_root {
                            self.eval_discarded_init_side_effects(&entry.value)?;
                            *pos += 1;
                            continue;
                        }
                        break;
                    }
                    if rest.is_empty()
                        && cur_desigs.is_empty()
                        && is_zero_init_brace_elided(
                            self.parent.hir,
                            self.parent.resolved,
                            element,
                            &entry.value,
                        )
                    {
                        if had_lead {
                            lead = LeadDesig::Consumed;
                        }
                        cursor = max_len;
                        continue;
                    }
                    let elem_ptr = {
                        let mut b = self.builder()?;
                        let idx_v = b.const_int(IntBits::I64, u128::from(cursor))?;
                        b.elem_addr(addr, elem_mty, idx_v)?
                    };
                    path.push(cursor);
                    let already_touched = tracker.is_touched(path);
                    let before = *pos;
                    let elem_res = if !rest.is_empty() {
                        tracker.mark_descendant(path);
                        self.lower_init_aggregate_into(
                            elem_ptr,
                            element,
                            elem_mty,
                            entries,
                            pos,
                            quals,
                            LeadDesig::Remaining(rest),
                            false,
                            parent_prezeroed,
                            tracker,
                            path,
                        )
                    } else if is_braceless_subaggregate(
                        self.parent.hir,
                        self.parent.resolved,
                        element,
                        &entry.value,
                    ) {
                        let elem_prezeroed = if elem_is_volatile {
                            if already_touched {
                                tracker.clear_subtree(path);
                            }
                            false
                        } else {
                            if !parent_prezeroed || already_touched {
                                let mut b = self.builder()?;
                                let z = b.const_val(ConstValue::Zero(elem_mty))?;
                                b.store(
                                    elem_ptr,
                                    z,
                                    MemFlags {
                                        volatile: false,
                                        align: None,
                                    },
                                )?;
                                tracker.clear_subtree(path);
                            }
                            true
                        };
                        let mut r = if is_zero_init_brace_elided(
                            self.parent.hir,
                            self.parent.resolved,
                            element,
                            &entry.value,
                        ) {
                            Ok(())
                        } else {
                            let sub_lead = if !cur_desigs.is_empty() || had_lead {
                                LeadDesig::Consumed
                            } else {
                                LeadDesig::None
                            };
                            self.lower_init_aggregate_into(
                                elem_ptr,
                                element,
                                elem_mty,
                                entries,
                                pos,
                                quals,
                                sub_lead,
                                false,
                                elem_prezeroed,
                                tracker,
                                path,
                            )
                        };
                        if r.is_ok() && elem_is_volatile {
                            let root_len = path.len();
                            let mut budget = MAX_LOCAL_STRING_ELEMENT_STORES;
                            r = self.zero_untouched_subobjects(
                                elem_ptr,
                                element,
                                elem_mty,
                                quals,
                                tracker,
                                path,
                                root_len,
                                &mut budget,
                            );
                        }
                        tracker.mark_whole(path);
                        r
                    } else {
                        let reset_sub = (!parent_prezeroed || already_touched)
                            && matches!(entry.value, HirInit::List(_));
                        let r = self.lower_init_into_tracked(
                            elem_ptr,
                            element,
                            elem_mty,
                            &entry.value,
                            reset_sub,
                            quals,
                            tracker,
                            path,
                        );
                        tracker.mark_whole(path);
                        *pos += 1;
                        r
                    };
                    let _ = path.pop();
                    elem_res?;
                    if *pos == before {
                        *pos += 1;
                    }
                    cursor += 1;
                }
            }
            ResolvedType::Record(rec_id) => {
                let rec = self.parent.resolved.record(rec_id);
                let is_union = rec.kind == RecordKind::Union;
                let fields = rec.fields.clone();
                let mut cursor = 0_usize;
                let mem_flags = MemFlags {
                    volatile: quals.is_volatile
                        || type_contains_volatile(self.parent.resolved, rty),
                    align: None,
                };
                while *pos < entries.len() {
                    let entry = entries.index(*pos);
                    let cur_desigs: &[Designator] = match lead {
                        LeadDesig::Remaining(d) => d,
                        LeadDesig::Consumed => &[],
                        LeadDesig::None => {
                            if !is_root && !entry.designators.is_empty() {
                                break;
                            }
                            &entry.designators
                        }
                    };
                    let had_lead = !matches!(lead, LeadDesig::None);
                    lead = LeadDesig::None;
                    let prev_union_field = if is_union {
                        tracker.active_union_field.get(path.as_slice()).copied()
                    } else {
                        None
                    };
                    let rest: &[Designator] = if cur_desigs.is_empty() {
                        if is_union {
                            if prev_union_field.is_some() {
                                if is_root {
                                    self.eval_discarded_init_side_effects(&entry.value)?;
                                    *pos += 1;
                                    continue;
                                }
                                break;
                            }
                            let Some(idx) = first_named_union_field(self.parent.resolved, &fields)
                            else {
                                if is_root {
                                    self.eval_discarded_init_side_effects(&entry.value)?;
                                    *pos += 1;
                                    continue;
                                }
                                if had_lead {
                                    *pos += 1;
                                }
                                break;
                            };
                            cursor = idx;
                        } else {
                            while cursor < fields.len()
                                && !field_is_initable(self.parent.resolved, fields.index(cursor))
                            {
                                cursor += 1;
                            }
                        }
                        &[]
                    } else {
                        let Some((idx, nested)) =
                            find_field_designator_step(self.parent.resolved, rec_id, cur_desigs)
                        else {
                            *pos += 1;
                            continue;
                        };
                        cursor = idx;
                        if nested {
                            cur_desigs
                        } else {
                            cur_desigs.index(1..)
                        }
                    };
                    let Some(field) = fields.get(cursor) else {
                        if is_root {
                            self.eval_discarded_init_side_effects(&entry.value)?;
                            *pos += 1;
                            continue;
                        }
                        break;
                    };
                    let fmty = self.parent.module.ty(mty).record_fields().index(cursor).ty;
                    let field_quals = merge_qualifiers(
                        quals,
                        self.parent.resolved.effective_qualifiers(field.ty),
                    );
                    let mut union_reset_zeroed = false;
                    if is_union {
                        let prev_whole = tracker.is_touched_whole(path);
                        // Preserve-sibling model (ISO C11/C17 §6.7.9p19 + WG14 DR 413 / Clang
                        // 20/21): after a whole-object union/aggregate expression initializer
                        // (`prev_whole && prev_union_field.is_none()`), a nested subobject
                        // designator (`!rest.is_empty()`) overwrites only the designated subobject
                        // without zero-filling the enclosing union, preserving sibling fields on
                        // same-member init and prior raw bytes on cross-member init. Whole-member
                        // replacement (`rest.is_empty()`) still resets the union via
                        // `replacing_whole`, braced member switches reset via `switching_member`,
                        // and first entry into an unprezeroed union (e.g. via nested designator
                        // inside a volatile-containing outer aggregate) initializes its storage
                        // via `first_unprezeroed`.
                        let switching_member = prev_union_field.is_some_and(|prev| prev != cursor);
                        let replacing_whole =
                            (prev_union_field.is_some() || prev_whole) && rest.is_empty();
                        let first_unprezeroed =
                            !parent_prezeroed && prev_union_field.is_none() && !prev_whole;
                        let field_is_volatile = field_quals.is_volatile
                            || type_contains_volatile(self.parent.resolved, field.ty);
                        if switching_member || replacing_whole || first_unprezeroed {
                            if !mem_flags.volatile
                                || !field_is_volatile
                                || field.bit_width.is_some()
                            {
                                // Non-volatile union, non-volatile active member of a volatile-
                                // containing union, or bit-field active member (whose read-modify-
                                // write preserves untouched bits): zero the full union storage
                                // non-volatilely before initializing the active member so tail
                                // bytes, padding, and unused bit-field bits start zeroed without
                                // issuing volatile accesses to inactive volatile members.
                                let mut b = self.builder()?;
                                let z = b.const_val(ConstValue::Zero(mty))?;
                                b.store(
                                    addr,
                                    z,
                                    MemFlags {
                                        volatile: false,
                                        align: None,
                                    },
                                )?;
                                tracker.clear_subtree(path);
                                tracker.mark_prezeroed_union(path);
                                union_reset_zeroed = true;
                            } else if switching_member || replacing_whole {
                                // Active member itself contains volatile subobject(s) and is not a
                                // bit-field: avoid a whole-union zero store (which would double-
                                // write the active volatile subobject), and let post-init zeroing
                                // fill untouched active subfields, internal padding, and tail
                                // bytes.
                                tracker.clear_subtree(path);
                                tracker.mark_needs_rezero(path);
                            }
                        }
                        tracker.active_union_field.insert(path.clone(), cursor);
                    }
                    path.push(cursor as u64);
                    let already_touched = !is_union && tracker.is_touched(path);
                    let before = *pos;
                    let field_res = if !rest.is_empty() {
                        tracker.mark_descendant(path);
                        let fptr = {
                            let mut b = self.builder()?;
                            b.field_addr(addr, mty, cursor)?
                        };
                        self.lower_init_aggregate_into(
                            fptr,
                            field.ty,
                            fmty,
                            entries,
                            pos,
                            quals,
                            LeadDesig::Remaining(rest),
                            false,
                            parent_prezeroed || union_reset_zeroed,
                            tracker,
                            path,
                        )
                    } else if field.bit_width.is_some() {
                        tracker.mark_whole(path);
                        let coerced = if let Some(expr) = unwrap_scalar_init_expr(&entry.value) {
                            let (v, srty) = self.lower_rvalue(expr)?;
                            self.coerce(v, srty, field.ty)?
                        } else {
                            let mut b = self.builder()?;
                            b.const_val(ConstValue::Zero(fmty))?
                        };
                        let r = self.store_bitfield(
                            addr,
                            mty,
                            cursor,
                            coerced,
                            field.ty,
                            MemFlags {
                                volatile: field_quals.is_volatile,
                                align: None,
                            },
                        );
                        *pos += 1;
                        r
                    } else {
                        let fptr = {
                            let mut b = self.builder()?;
                            b.field_addr(addr, mty, cursor)?
                        };
                        if is_braceless_subaggregate(
                            self.parent.hir,
                            self.parent.resolved,
                            field.ty,
                            &entry.value,
                        ) {
                            let field_is_volatile = field_quals.is_volatile
                                || type_contains_volatile(self.parent.resolved, field.ty);
                            let field_prezeroed = if field_is_volatile {
                                if already_touched {
                                    tracker.clear_subtree(path);
                                }
                                false
                            } else {
                                if !union_reset_zeroed && (!parent_prezeroed || already_touched) {
                                    let mut b = self.builder()?;
                                    let z = b.const_val(ConstValue::Zero(fmty))?;
                                    b.store(
                                        fptr,
                                        z,
                                        MemFlags {
                                            volatile: false,
                                            align: None,
                                        },
                                    )?;
                                    tracker.clear_subtree(path);
                                }
                                true
                            };
                            let mut r = if is_zero_init_brace_elided(
                                self.parent.hir,
                                self.parent.resolved,
                                field.ty,
                                &entry.value,
                            ) {
                                Ok(())
                            } else {
                                let sub_lead = if !cur_desigs.is_empty() || had_lead {
                                    LeadDesig::Consumed
                                } else {
                                    LeadDesig::None
                                };
                                self.lower_init_aggregate_into(
                                    fptr,
                                    field.ty,
                                    fmty,
                                    entries,
                                    pos,
                                    quals,
                                    sub_lead,
                                    false,
                                    field_prezeroed,
                                    tracker,
                                    path,
                                )
                            };
                            if r.is_ok() && field_is_volatile {
                                let root_len = path.len();
                                let mut budget = MAX_LOCAL_STRING_ELEMENT_STORES;
                                r = self.zero_untouched_subobjects(
                                    fptr,
                                    field.ty,
                                    fmty,
                                    quals,
                                    tracker,
                                    path,
                                    root_len,
                                    &mut budget,
                                );
                            }
                            tracker.mark_whole(path);
                            r
                        } else {
                            let reset_sub = !union_reset_zeroed
                                && (!parent_prezeroed || already_touched)
                                && matches!(entry.value, HirInit::List(_));
                            let r = self.lower_init_into_tracked(
                                fptr,
                                field.ty,
                                fmty,
                                &entry.value,
                                reset_sub,
                                quals,
                                tracker,
                                path,
                            );
                            tracker.mark_whole(path);
                            *pos += 1;
                            r
                        }
                    };
                    let _ = path.pop();
                    field_res?;
                    if *pos == before {
                        if !cur_desigs.is_empty() || (is_union && is_root) {
                            *pos += 1;
                        } else if had_lead {
                            lead = LeadDesig::Consumed;
                        }
                    }
                    if is_union && !is_root {
                        break;
                    }
                    cursor += 1;
                }
            }
            _ => {
                return Err(Error::Bridge(
                    "excess initializer designators on scalar object".to_string(),
                ));
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "recursively zero-initializes untouched subobjects of volatile-containing aggregates with exact per-member volatility"
    )]
    fn zero_untouched_subobjects(
        &mut self,
        addr: ValueId,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        inherited_quals: Qualifiers,
        tracker: &AggregateInitTracker,
        path: &mut Vec<u64>,
        mut root_len: usize,
        budget: &mut usize,
    ) -> Result<()> {
        if tracker.needs_rezero_roots.contains(path.as_slice()) {
            root_len = path.len();
        }
        let whole = tracker.is_touched_whole_within(path, root_len);
        let has_rezero = tracker.has_rezero_in_subtree(path);
        if whole && !has_rezero {
            return Ok(());
        }
        let quals = merge_qualifiers(
            inherited_quals,
            self.parent.resolved.effective_qualifiers(rty),
        );
        let unqual = self.parent.resolved.unqualified(rty);
        let sub_is_volatile =
            quals.is_volatile || type_contains_volatile(self.parent.resolved, rty);
        let touched = whole || tracker.is_touched_within(path, root_len);
        if !touched && !sub_is_volatile {
            if *budget == 0 {
                return Err(Error::Unsupported(
                    "unrolled volatile aggregate initializer exceeds element store limit"
                        .to_string(),
                ));
            }
            *budget -= 1;
            let mut b = self.builder()?;
            let z = b.const_val(ConstValue::Zero(mty))?;
            return if quals.is_atomic && b.module().ty(mty).is_scalar() {
                b.atomic_store(addr, z, AtomicOrdering::SeqCst)
            } else {
                b.store(
                    addr,
                    z,
                    MemFlags {
                        volatile: false,
                        align: None,
                    },
                )
            };
        }
        match self.parent.resolved.ty(unqual).clone() {
            ResolvedType::Array { element, length } => {
                if type_has_no_initable_members(self.parent.resolved, element) {
                    return Ok(());
                }
                let elem_mty = self.parent.lower_type(element)?;
                let mir_len = mir_array_len(&self.parent.module, mty);
                let len = mir_len.or(length).unwrap_or(0);
                if !touched && len > *budget as u64 {
                    return Err(Error::Unsupported(
                        "unrolled volatile aggregate initializer exceeds element store limit"
                            .to_string(),
                    ));
                }
                for idx in 0..len {
                    path.push(idx);
                    let child_skip = if whole {
                        !tracker.has_rezero_in_subtree(path)
                    } else {
                        tracker.is_touched_whole_within(path, root_len)
                            && !tracker.has_rezero_in_subtree(path)
                    };
                    if child_skip {
                        let _ = path.pop();
                        continue;
                    }
                    let elem_ptr = {
                        let mut b = self.builder()?;
                        let idx_v = b.const_int(IntBits::I64, u128::from(idx))?;
                        b.elem_addr(addr, elem_mty, idx_v)?
                    };
                    let res = self.zero_untouched_subobjects(
                        elem_ptr, element, elem_mty, quals, tracker, path, root_len, budget,
                    );
                    let _ = path.pop();
                    res?;
                }
                Ok(())
            }
            ResolvedType::Record(rec_id) => {
                let rec = self.parent.resolved.record(rec_id);
                let is_union = rec.kind == RecordKind::Union;
                let fields = rec.fields.clone();
                if is_union {
                    let target_idx =
                        if let Some(&active) = tracker.active_union_field.get(path.as_slice()) {
                            Some(active)
                        } else {
                            first_named_union_field(self.parent.resolved, &fields)
                        };
                    let union_prezeroed = tracker.prezeroed_unions.contains(path.as_slice());
                    let Some(idx) = target_idx else {
                        if !whole && !union_prezeroed {
                            if *budget == 0 {
                                return Err(Error::Unsupported(
                                    "unrolled volatile aggregate initializer exceeds element store limit"
                                        .to_string(),
                                ));
                            }
                            *budget -= 1;
                            let mut b = self.builder()?;
                            let z = b.const_val(ConstValue::Zero(mty))?;
                            b.store(
                                addr,
                                z,
                                MemFlags {
                                    volatile: false,
                                    align: None,
                                },
                            )?;
                        }
                        return Ok(());
                    };
                    let Some(field) = fields.get(idx) else {
                        return Ok(());
                    };
                    let field_quals = merge_qualifiers(
                        quals,
                        self.parent.resolved.effective_qualifiers(field.ty),
                    );
                    let field_is_volatile = field_quals.is_volatile
                        || type_contains_volatile(self.parent.resolved, field.ty);
                    if union_prezeroed && !field_is_volatile {
                        return Ok(());
                    }
                    if !whole
                        && !union_prezeroed
                        && !touched
                        && (!field_is_volatile || field.bit_width.is_some())
                    {
                        if *budget == 0 {
                            return Err(Error::Unsupported(
                                "unrolled volatile aggregate initializer exceeds element store limit"
                                    .to_string(),
                            ));
                        }
                        *budget -= 1;
                        let mut b = self.builder()?;
                        let z = b.const_val(ConstValue::Zero(mty))?;
                        b.store(
                            addr,
                            z,
                            MemFlags {
                                volatile: false,
                                align: None,
                            },
                        )?;
                        if !field_is_volatile {
                            return Ok(());
                        }
                    }
                    self.zero_untouched_record_field(
                        addr, mty, idx, field, quals, tracker, path, root_len, budget,
                    )?;
                    if !whole && !union_prezeroed && field.bit_width.is_none() {
                        let fmty = self.parent.module.ty(mty).record_fields().index(idx).ty;
                        if let Some(dl) = self.parent.options.data_layout {
                            let fptr = {
                                let mut b = self.builder()?;
                                b.field_addr(addr, mty, idx)?
                            };
                            self.zero_aggregate_padding_bytes(fptr, field.ty, fmty, dl, budget)?;
                        }
                        self.zero_union_tail_bytes(addr, mty, fmty, budget)?;
                    }
                    return Ok(());
                }
                for (idx, field) in fields.iter().enumerate() {
                    if !field_is_initable(self.parent.resolved, field) {
                        continue;
                    }
                    path.push(idx as u64);
                    let child_skip = if whole {
                        !tracker.has_rezero_in_subtree(path)
                    } else {
                        tracker.is_touched_whole_within(path, root_len)
                            && !tracker.has_rezero_in_subtree(path)
                    };
                    let _ = path.pop();
                    if child_skip {
                        continue;
                    }
                    self.zero_untouched_record_field(
                        addr, mty, idx, field, quals, tracker, path, root_len, budget,
                    )?;
                }
                Ok(())
            }
            _ => {
                if whole {
                    return Ok(());
                }
                if *budget == 0 {
                    return Err(Error::Unsupported(
                        "unrolled volatile aggregate initializer exceeds element store limit"
                            .to_string(),
                    ));
                }
                *budget -= 1;
                let mut b = self.builder()?;
                let z = b.const_val(ConstValue::Zero(mty))?;
                if quals.is_atomic {
                    b.atomic_store(addr, z, AtomicOrdering::SeqCst)
                } else {
                    b.store(
                        addr,
                        z,
                        MemFlags {
                            volatile: quals.is_volatile,
                            align: None,
                        },
                    )
                }
            }
        }
    }

    fn emit_byte_range_zero(
        &mut self,
        base: ValueId,
        offset: u64,
        len: u64,
        budget: &mut usize,
    ) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        if *budget == 0 {
            return Err(Error::Unsupported(
                "unrolled volatile aggregate initializer exceeds element store limit".to_string(),
            ));
        }
        *budget -= 1;
        let i8_ty = self.parent.module.ty_int(IntBits::I8)?;
        let mut b = self.builder()?;
        let dst = if offset == 0 {
            base
        } else {
            let off_v = b.const_int(IntBits::I64, u128::from(offset))?;
            b.elem_addr(base, i8_ty, off_v)?
        };
        let zero_byte = b.const_int(IntBits::I8, 0)?;
        let len_v = b.const_int(IntBits::I64, u128::from(len))?;
        let _ = b.call_intrinsic(
            Intrinsic::MemSet { volatile: false },
            vec![dst, zero_byte, len_v],
            None,
        )?;
        Ok(())
    }

    fn zero_union_tail_bytes(
        &mut self,
        addr: ValueId,
        union_mty: MirTypeId,
        field_mty: MirTypeId,
        budget: &mut usize,
    ) -> Result<()> {
        if let Some(dl) = self.parent.options.data_layout {
            let Some(union_sz) = dl.checked_size_of(&self.parent.module, union_mty) else {
                return Err(Error::Unsupported(
                    "union size exceeds target layout limit during initialization".to_string(),
                ));
            };
            let field_sz = dl.size_of(&self.parent.module, field_mty);
            if union_sz <= field_sz {
                return Ok(());
            }
            return self.emit_byte_range_zero(addr, field_sz, union_sz - field_sz, budget);
        }
        let all_same_ty = self
            .parent
            .module
            .ty(union_mty)
            .record_fields()
            .iter()
            .all(|f| f.bit_width.is_none() && f.ty == field_mty);
        if all_same_ty {
            return Ok(());
        }
        if *budget == 0 {
            return Err(Error::Unsupported(
                "unrolled volatile aggregate initializer exceeds element store limit".to_string(),
            ));
        }
        *budget -= 1;
        let i8_ty = self.parent.module.ty_int(IntBits::I8)?;
        let i64_ty = self.parent.module.ty_int(IntBits::I64)?;
        let mut b = self.builder()?;
        let union_sz = b.emit_val(
            InstKind::SizeOf {
                ty: union_mty,
                result_ty: i64_ty,
            },
            i64_ty,
        )?;
        let field_sz = b.emit_val(
            InstKind::SizeOf {
                ty: field_mty,
                result_ty: i64_ty,
            },
            i64_ty,
        )?;
        let tail_len = b.binary(BinOp::Sub, union_sz, field_sz)?;
        let tail_ptr = b.elem_addr(addr, i8_ty, field_sz)?;
        let zero_byte = b.const_int(IntBits::I8, 0)?;
        let _ = b.call_intrinsic(
            Intrinsic::MemSet { volatile: false },
            vec![tail_ptr, zero_byte, tail_len],
            None,
        )?;
        Ok(())
    }

    fn type_may_have_internal_padding(
        &mut self,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        dl: crate::layout::DataLayout,
    ) -> bool {
        let unqual = self.parent.resolved.unqualified(rty);
        match self.parent.resolved.ty(unqual).clone() {
            ResolvedType::Array { element, .. } => self
                .parent
                .lower_type(element)
                .is_ok_and(|elem_mty| self.type_may_have_internal_padding(element, elem_mty, dl)),
            ResolvedType::Record(rec_id) => {
                let rec = self.parent.resolved.record(rec_id);
                if rec.kind == RecordKind::Union {
                    return false;
                }
                let fields = rec.fields.clone();
                let Some(rec_sz) = dl.checked_size_of(&self.parent.module, mty) else {
                    return false;
                };
                let mir_fields = self.parent.module.ty(mty).record_fields().to_vec();
                let mut cursor = 0_u64;
                for (idx, mir_f) in mir_fields.iter().enumerate() {
                    if let Some((byte_start, byte_end)) =
                        struct_field_byte_span(dl, &self.parent.module, mty, idx, mir_f)
                    {
                        if byte_start > cursor {
                            return true;
                        }
                        cursor = cursor.max(byte_end);
                    }
                }
                if rec_sz > cursor {
                    return true;
                }
                for (idx, field) in fields.iter().enumerate() {
                    if field.bit_width.is_some() {
                        continue;
                    }
                    let fmty = mir_fields.index(idx).ty;
                    if self.type_may_have_internal_padding(field.ty, fmty, dl) {
                        return true;
                    }
                }
                false
            }
            _ => false,
        }
    }

    fn zero_aggregate_padding_bytes(
        &mut self,
        addr: ValueId,
        rty: ResolvedTypeId,
        mty: MirTypeId,
        dl: crate::layout::DataLayout,
        budget: &mut usize,
    ) -> Result<()> {
        let unqual = self.parent.resolved.unqualified(rty);
        match self.parent.resolved.ty(unqual).clone() {
            ResolvedType::Array { element, length } => {
                let elem_mty = self.parent.lower_type(element)?;
                let mir_len = mir_array_len(&self.parent.module, mty);
                let len = mir_len.or(length).unwrap_or(0);
                if len == 0 || !self.type_may_have_internal_padding(element, elem_mty, dl) {
                    return Ok(());
                }
                if len > *budget as u64 {
                    return Err(Error::Unsupported(
                        "unrolled volatile aggregate initializer exceeds element store limit"
                            .to_string(),
                    ));
                }
                for idx in 0..len {
                    let elem_ptr = {
                        let mut b = self.builder()?;
                        let idx_v = b.const_int(IntBits::I64, u128::from(idx))?;
                        b.elem_addr(addr, elem_mty, idx_v)?
                    };
                    self.zero_aggregate_padding_bytes(elem_ptr, element, elem_mty, dl, budget)?;
                }
                Ok(())
            }
            ResolvedType::Record(rec_id) => {
                let rec = self.parent.resolved.record(rec_id);
                if rec.kind == RecordKind::Union {
                    return Ok(());
                }
                let fields = rec.fields.clone();
                let Some(rec_sz) = dl.checked_size_of(&self.parent.module, mty) else {
                    return Ok(());
                };
                let mir_fields = self.parent.module.ty(mty).record_fields().to_vec();
                let mut occupied: Vec<(u64, u64)> = Vec::new();
                for (idx, mir_f) in mir_fields.iter().enumerate() {
                    if let Some((byte_start, byte_end)) =
                        struct_field_byte_span(dl, &self.parent.module, mty, idx, mir_f)
                        && byte_end > byte_start
                    {
                        occupied.push((byte_start, byte_end));
                    }
                }
                occupied.sort_unstable();
                let mut cursor = 0_u64;
                for (start, end) in occupied {
                    if start > cursor {
                        self.emit_byte_range_zero(addr, cursor, start - cursor, budget)?;
                    }
                    cursor = cursor.max(end);
                }
                if rec_sz > cursor {
                    self.emit_byte_range_zero(addr, cursor, rec_sz - cursor, budget)?;
                }
                for (idx, field) in fields.iter().enumerate() {
                    if field.bit_width.is_some() {
                        continue;
                    }
                    let fmty = mir_fields.index(idx).ty;
                    if !self.type_may_have_internal_padding(field.ty, fmty, dl) {
                        continue;
                    }
                    let fptr = {
                        let mut b = self.builder()?;
                        b.field_addr(addr, mty, idx)?
                    };
                    self.zero_aggregate_padding_bytes(fptr, field.ty, fmty, dl, budget)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "helper for zero-initializing one untouched record field or bit-field with exact effective volatility"
    )]
    fn zero_untouched_record_field(
        &mut self,
        addr: ValueId,
        rec_mty: MirTypeId,
        idx: usize,
        field: &stratum_hir::ResolvedField,
        parent_quals: Qualifiers,
        tracker: &AggregateInitTracker,
        path: &mut Vec<u64>,
        root_len: usize,
        budget: &mut usize,
    ) -> Result<()> {
        let fmty = self.parent.module.ty(rec_mty).record_fields().index(idx).ty;
        path.push(idx as u64);
        let res = if field.bit_width.is_some() {
            if tracker.is_touched_whole_within(path, root_len) {
                Ok(())
            } else if *budget == 0 {
                Err(Error::Unsupported(
                    "unrolled volatile aggregate initializer exceeds element store limit"
                        .to_string(),
                ))
            } else {
                *budget -= 1;
                let field_quals = merge_qualifiers(
                    parent_quals,
                    self.parent.resolved.effective_qualifiers(field.ty),
                );
                let z = {
                    let mut b = self.builder()?;
                    b.const_val(ConstValue::Zero(fmty))?
                };
                self.store_bitfield(
                    addr,
                    rec_mty,
                    idx,
                    z,
                    field.ty,
                    MemFlags {
                        volatile: field_quals.is_volatile,
                        align: None,
                    },
                )
            }
        } else {
            let fptr = {
                let mut b = self.builder()?;
                b.field_addr(addr, rec_mty, idx)?
            };
            self.zero_untouched_subobjects(
                fptr,
                field.ty,
                fmty,
                parent_quals,
                tracker,
                path,
                root_len,
                budget,
            )
        };
        let _ = path.pop();
        res
    }

    fn lower_conditional(
        &mut self,
        cond: HirNodeId,
        then_block: HirNodeId,
        else_block: Option<HirNodeId>,
    ) -> Result<()> {
        let cond_i1 = self.lower_cond(cond)?;
        let then_bb = self.create_block(Some("if.then"))?;
        let after_bb = self.create_block(Some("if.end"))?;
        let saved_depth = self.vla_watermarks.len();
        if let Some(else_node) = else_block {
            let else_bb = self.create_block(Some("if.else"))?;
            {
                let mut b = self.builder()?;
                b.branch(
                    cond_i1,
                    BlockTarget::new(then_bb),
                    BlockTarget::new(else_bb),
                )?;
            }
            self.switch_to(then_bb);
            self.lower_stmt(then_block)?;
            self.pop_vla_scope(saved_depth)?;
            self.jump_if_open(after_bb, Vec::new())?;

            self.switch_to(else_bb);
            self.lower_stmt(else_node)?;
        } else {
            {
                let mut b = self.builder()?;
                b.branch(
                    cond_i1,
                    BlockTarget::new(then_bb),
                    BlockTarget::new(after_bb),
                )?;
            }
            self.switch_to(then_bb);
            self.lower_stmt(then_block)?;
        }
        self.pop_vla_scope(saved_depth)?;
        self.jump_if_open(after_bb, Vec::new())?;
        self.switch_to(after_bb);
        Ok(())
    }

    fn lower_while(&mut self, cond: HirNodeId, body: HirNodeId) -> Result<()> {
        let cond_bb = self.create_block(Some("while.cond"))?;
        let body_bb = self.create_block(Some("while.body"))?;
        let exit_bb = self.create_block(Some("while.exit"))?;
        {
            let mut b = self.builder()?;
            b.jump(cond_bb, Vec::new())?;
        }
        self.switch_to(cond_bb);
        let cond_i1 = self.lower_cond(cond)?;
        {
            let mut b = self.builder()?;
            b.branch(
                cond_i1,
                BlockTarget::new(body_bb),
                BlockTarget::new(exit_bb),
            )?;
        }
        let loop_depth = self.vla_watermarks.len();
        self.break_targets.push((exit_bb, loop_depth));
        self.continue_targets.push((cond_bb, loop_depth));
        self.switch_to(body_bb);
        self.lower_stmt(body)?;
        self.pop_vla_scope(loop_depth)?;
        self.jump_if_open(cond_bb, Vec::new())?;
        let _ = self.break_targets.pop();
        let _ = self.continue_targets.pop();
        self.switch_to(exit_bb);
        Ok(())
    }

    fn lower_dowhile(&mut self, body: HirNodeId, cond: HirNodeId) -> Result<()> {
        let body_bb = self.create_block(Some("do.body"))?;
        let cond_bb = self.create_block(Some("do.cond"))?;
        let exit_bb = self.create_block(Some("do.exit"))?;
        {
            let mut b = self.builder()?;
            b.jump(body_bb, Vec::new())?;
        }
        let loop_depth = self.vla_watermarks.len();
        self.break_targets.push((exit_bb, loop_depth));
        self.continue_targets.push((cond_bb, loop_depth));
        self.switch_to(body_bb);
        self.lower_stmt(body)?;
        self.pop_vla_scope(loop_depth)?;
        self.jump_if_open(cond_bb, Vec::new())?;
        let _ = self.break_targets.pop();
        let _ = self.continue_targets.pop();

        self.switch_to(cond_bb);
        let cond_i1 = self.lower_cond(cond)?;
        {
            let mut b = self.builder()?;
            b.branch(
                cond_i1,
                BlockTarget::new(body_bb),
                BlockTarget::new(exit_bb),
            )?;
        }
        self.switch_to(exit_bb);
        Ok(())
    }

    fn lower_stmt_in_current_scope(&mut self, id: HirNodeId) -> Result<()> {
        if let HirNode::Block(stmts) = self.parent.hir.node(id) {
            for stmt in stmts.clone() {
                self.lower_stmt(stmt)?;
            }
            Ok(())
        } else {
            self.lower_stmt(id)
        }
    }

    fn lower_for(
        &mut self,
        init: Option<HirNodeId>,
        cond: Option<HirNodeId>,
        step: Option<HirNodeId>,
        body: HirNodeId,
    ) -> Result<()> {
        let outer_depth = self.vla_watermarks.len();
        if let Some(init) = init {
            self.lower_stmt_in_current_scope(init)?;
        }
        let cond_bb = self.create_block(Some("for.cond"))?;
        let body_bb = self.create_block(Some("for.body"))?;
        let step_bb = self.create_block(Some("for.step"))?;
        let exit_bb = self.create_block(Some("for.exit"))?;
        self.jump_if_open(cond_bb, Vec::new())?;

        self.switch_to(cond_bb);
        if let Some(cond) = cond {
            let cond_i1 = self.lower_cond(cond)?;
            let mut b = self.builder()?;
            b.branch(
                cond_i1,
                BlockTarget::new(body_bb),
                BlockTarget::new(exit_bb),
            )?;
        } else {
            let mut b = self.builder()?;
            b.jump(body_bb, Vec::new())?;
        }

        let cont_depth = self.vla_watermarks.len();
        self.break_targets.push((exit_bb, outer_depth));
        self.continue_targets.push((step_bb, cont_depth));
        self.switch_to(body_bb);
        self.lower_stmt(body)?;
        self.pop_vla_scope(cont_depth)?;
        self.jump_if_open(step_bb, Vec::new())?;
        let _ = self.break_targets.pop();
        let _ = self.continue_targets.pop();

        self.switch_to(step_bb);
        if let Some(step) = step {
            let _ = self.lower_rvalue(step)?;
        }
        self.jump_if_open(cond_bb, Vec::new())?;

        self.switch_to(exit_bb);
        self.pop_vla_scope(outer_depth)?;
        Ok(())
    }

    fn lower_switch(&mut self, scrutinee: HirNodeId, body: HirNodeId) -> Result<()> {
        let (raw_scrut_val, resolved_scrut) = self.lower_rvalue(scrutinee)?;
        let raw_scrut_mty = self.parent.module.func(self.fid).value_ty(raw_scrut_val);
        let MirType::Int(_) = *self.parent.module.ty(raw_scrut_mty) else {
            return Err(Error::Bridge(format!(
                "switch scrutinee has non-integer type {:?}",
                self.parent.resolved.ty(resolved_scrut)
            )));
        };
        // C11 §6.8.4.2p5: perform integer promotions on the controlling expression.
        let (prom_mty, prom_signed, _) =
            self.promoted_int_mir_type_for_expr(Some(scrutinee), resolved_scrut)?;
        let scrut_val = self.coerce_to_mir(raw_scrut_val, resolved_scrut, prom_mty, prom_signed)?;
        let bits = self.parent.module.ty(prom_mty).int_bits();

        let mut case_keys = Vec::new();
        let mut has_default = false;
        self.collect_switch_labels(body, &mut case_keys, &mut has_default)?;

        let exit_bb = self.create_block(Some("sw.exit"))?;
        let mut case_blocks = HashMap::default();
        let mut cases = Vec::with_capacity(case_keys.len());
        for key in case_keys {
            #[expect(
                clippy::cast_sign_loss,
                reason = "switch case keys use two's-complement bit representation masked to promoted scrutinee width"
            )]
            let masked = bits.trunc(key as u128);
            let bb = self.create_block(Some("sw.case"))?;
            case_blocks.insert(masked, bb);
            cases.push((masked, BlockTarget::new(bb)));
        }
        let default_bb = if has_default {
            Some(self.create_block(Some("sw.default"))?)
        } else {
            None
        };
        let default_target = BlockTarget::new(default_bb.unwrap_or(exit_bb));

        {
            let mut b = self.builder()?;
            b.terminate(Terminator::Switch {
                scrutinee: scrut_val,
                default: default_target,
                cases,
            })?;
        }

        // Start lowering switch body in an unreachable preamble block; case/default labels jump cleanly.
        let preamble_bb = self.create_block(Some("sw.body"))?;
        self.switch_to(preamble_bb);
        let switch_depth = self.vla_watermarks.len();
        self.break_targets.push((exit_bb, switch_depth));
        self.switch_stack.push(SwitchContext {
            bits,
            case_blocks,
            default_block: default_bb,
        });
        self.lower_stmt(body)?;
        self.pop_vla_scope(switch_depth)?;
        self.jump_if_open(exit_bb, Vec::new())?;
        let _ = self.switch_stack.pop();
        let _ = self.break_targets.pop();
        self.switch_to(exit_bb);
        Ok(())
    }

    fn collect_switch_labels(
        &mut self,
        id: HirNodeId,
        case_keys: &mut Vec<i128>,
        has_default: &mut bool,
    ) -> Result<()> {
        match self.parent.hir.node(id) {
            HirNode::Case { value, body } => {
                let value = *value;
                let body = *body;
                let k = bridge_req(
                    self.parent.eval_const_i128(value),
                    "non-constant case label in switch",
                )?;
                case_keys.push(k);
                self.collect_switch_labels(body, case_keys, has_default)?;
            }
            HirNode::Default { body } => {
                *has_default = true;
                self.collect_switch_labels(*body, case_keys, has_default)?;
            }
            HirNode::Block(stmts) => {
                for stmt in stmts.clone() {
                    self.collect_switch_labels(stmt, case_keys, has_default)?;
                }
            }
            HirNode::Conditional {
                then_block,
                else_block,
                ..
            } => {
                let then_b = *then_block;
                let else_b = *else_block;
                self.collect_switch_labels(then_b, case_keys, has_default)?;
                if let Some(eb) = else_b {
                    self.collect_switch_labels(eb, case_keys, has_default)?;
                }
            }
            HirNode::While { body, .. }
            | HirNode::DoWhile { body, .. }
            | HirNode::For { body, .. }
            | HirNode::Label { body, .. } => {
                self.collect_switch_labels(*body, case_keys, has_default)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn lower_cond(&mut self, expr: HirNodeId) -> Result<ValueId> {
        let (val, rty) = self.lower_rvalue(expr)?;
        self.convert_to_bool(val, rty)
    }

    fn convert_to_bool(&mut self, val: ValueId, rty: ResolvedTypeId) -> Result<ValueId> {
        let mty = self.parent.module.func(self.fid).value_ty(val);
        match *self.parent.module.ty(mty) {
            MirType::Int(IntBits::I1) => Ok(val),
            MirType::Int(bits) => {
                let mut b = self.builder()?;
                let z = b.const_int(bits, 0)?;
                b.cmp(CmpOp::Ne, val, z)
            }
            MirType::Float(kind) => {
                let zero = match kind {
                    FloatKind::F32 => ConstValue::Float32(0),
                    FloatKind::F64 => ConstValue::Float64(0),
                    FloatKind::F128 => ConstValue::Float128(0),
                };
                let mut b = self.builder()?;
                let z = b.const_val(zero)?;
                b.cmp(CmpOp::FUNe, val, z)
            }
            MirType::Ptr => {
                let mut b = self.builder()?;
                let null = b.const_val(ConstValue::NullPtr)?;
                b.cmp(CmpOp::Ne, val, null)
            }
            _ => Err(Error::Bridge(format!(
                "cannot convert type {:?} to boolean condition",
                self.parent.resolved.ty(rty)
            ))),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "lvalue lowering handles identifiers, derefs, subscripts, members, compound literals, and temporaries"
    )]
    fn lower_lvalue(&mut self, id: HirNodeId) -> Result<LValue> {
        self.span = self.parent.hir.span(id);
        let rty = bridge_req(
            self.parent.resolved.node_type(id),
            "missing resolved type for lvalue",
        )?;
        let quals = self.parent.resolved.qualifiers(rty);
        match self.parent.hir.node(id) {
            HirNode::Name(_) => {
                let sym_id = bridge_req(
                    self.parent.resolved.resolution(id),
                    "unresolved lvalue identifier",
                )?;
                let addr = if let Some(storage) = self.locals.get(&sym_id).cloned() {
                    let mut b = self.builder()?;
                    match storage {
                        VarStorage::Slot(slot) => b.stack_addr(slot)?,
                        VarStorage::Global(gid) => b.global_addr(gid)?,
                        VarStorage::DynamicArray { ptr, .. } => ptr,
                    }
                } else if let Some(&gid) = self.parent.global_map.get(&sym_id) {
                    let mut b = self.builder()?;
                    b.global_addr(gid)?
                } else if let Some(&fid) = self.parent.func_map.get(&sym_id) {
                    let mut b = self.builder()?;
                    b.func_addr(fid)?
                } else {
                    return Err(Error::Bridge(
                        "lvalue symbol has no MIR storage".to_string(),
                    ));
                };
                Ok(LValue {
                    addr,
                    rty,
                    quals,
                    bitfield: None,
                })
            }
            HirNode::Unary {
                op: UnaryOp::Deref,
                operand,
            } => {
                let (ptr, _) = self.lower_rvalue(*operand)?;
                Ok(LValue {
                    addr: ptr,
                    rty,
                    quals,
                    bitfield: None,
                })
            }
            HirNode::Index { base, index } => {
                let base_rty = bridge_req(
                    self.parent.resolved.node_type(*base),
                    "missing index base type",
                )?;
                let (ptr_node, idx_node) = if matches!(
                    self.parent
                        .resolved
                        .ty(self.parent.resolved.unqualified(base_rty)),
                    ResolvedType::Pointer(_) | ResolvedType::Array { .. }
                ) {
                    (*base, *index)
                } else {
                    (*index, *base)
                };
                let (ptr_val, _) = self.lower_rvalue(ptr_node)?;
                let (idx_val, idx_rty) = self.lower_rvalue(idx_node)?;
                let idx_64 = self.convert_to_index_i64(idx_val, idx_rty)?;
                let addr = if self.parent.resolved_type_is_vla(rty) {
                    let vla = bridge_req(
                        self.lookup_vla_ptr_dims(ptr_node),
                        "missing VLA bounds for pointer indexing",
                    )?;
                    let stride = self.emit_vla_dims_product(&vla.dims)?;
                    let mut b = self.builder()?;
                    let scaled = b.binary(BinOp::Mul, idx_64, stride)?;
                    b.elem_addr(ptr_val, vla.leaf_mty, scaled)?
                } else {
                    let elem_mty = self.parent.lower_type(rty)?;
                    let mut b = self.builder()?;
                    b.elem_addr(ptr_val, elem_mty, idx_64)?
                };
                Ok(LValue {
                    addr,
                    rty,
                    quals,
                    bitfield: None,
                })
            }
            HirNode::Member { base, arrow, .. } => {
                let mut ptr = if *arrow {
                    self.lower_rvalue(*base)?.0
                } else {
                    self.lower_lvalue(*base)?.addr
                };
                let steps: Vec<(RecordDefId, usize)> =
                    if let Some(path) = self.parent.resolved.member_field_path(id) {
                        path.to_vec()
                    } else {
                        vec![bridge_req(
                            self.parent.resolved.member_field(id),
                            "unresolved member field",
                        )?]
                    };
                for &(rec_id, field_idx) in steps.index(..steps.len() - 1) {
                    let rec_mty = self.parent.lower_record_type(rec_id)?;
                    let mut b = self.builder()?;
                    ptr = b.field_addr(ptr, rec_mty, field_idx)?;
                }
                let &(rec_id, field_idx) = steps.index(steps.len() - 1);
                let rec_mty = self.parent.lower_record_type(rec_id)?;
                let field_bw = self
                    .parent
                    .resolved
                    .record(rec_id)
                    .fields
                    .index(field_idx)
                    .bit_width;
                if let Some(bw) = field_bw {
                    Ok(LValue {
                        addr: ptr,
                        rty,
                        quals,
                        bitfield: Some((rec_mty, field_idx, bw)),
                    })
                } else {
                    let addr = {
                        let mut b = self.builder()?;
                        b.field_addr(ptr, rec_mty, field_idx)?
                    };
                    Ok(LValue {
                        addr,
                        rty,
                        quals,
                        bitfield: None,
                    })
                }
            }
            HirNode::CompoundLiteral { ty, init } => {
                let raw_ty = *ty;
                let init = init.clone();
                if let Some(vla) = self.lower_ptr_to_vla_type_bounds(id, raw_ty, rty)? {
                    self.expr_vla_ptr_bounds.insert(id, vla);
                } else {
                    self.lower_vla_type_bounds(raw_ty)?;
                }
                let mty = self.parent.lower_type(rty)?;
                let addr = {
                    let mut b = self.builder()?;
                    let slot = b.add_slot(Some("compound"), mty, None)?;
                    b.stack_addr(slot)?
                };
                let init_quals =
                    merge_qualifiers(quals, self.parent.resolved.effective_qualifiers(rty));
                self.lower_init_into(addr, rty, mty, &init, init_quals)?;
                Ok(LValue {
                    addr,
                    rty,
                    quals,
                    bitfield: None,
                })
            }
            HirNode::StringLiteral(sym) => {
                let gid = self.parent.intern_string_global(id, *sym, self.span)?;
                let addr = {
                    let mut b = self.builder()?;
                    b.global_addr(gid)?
                };
                Ok(LValue {
                    addr,
                    rty,
                    quals,
                    bitfield: None,
                })
            }
            HirNode::GenericSelection { associations, .. } => {
                let idx = bridge_req(
                    self.parent.resolved.generic_selection(id),
                    "unresolved generic selection",
                )?;
                let chosen = associations.index(idx).expr;
                self.lower_lvalue(chosen)
            }
            _ => {
                // Materialize an rvalue aggregate into a temporary stack slot when taking member.
                let (val, vrty) = self.lower_rvalue(id)?;
                let mty = self.parent.lower_type(vrty)?;
                let addr = {
                    let mut b = self.builder()?;
                    let slot = b.add_slot(Some("tmp"), mty, None)?;
                    let p = b.stack_addr(slot)?;
                    b.store(p, val, MemFlags::default())?;
                    p
                };
                Ok(LValue {
                    addr,
                    rty: vrty,
                    quals,
                    bitfield: None,
                })
            }
        }
    }

    fn load_lvalue(&mut self, lv: LValue) -> Result<ValueId> {
        let unqual = self.parent.resolved.unqualified(lv.rty);
        if matches!(
            self.parent.resolved.ty(unqual),
            ResolvedType::Array { .. } | ResolvedType::Function { .. }
        ) {
            return Ok(lv.addr);
        }
        if let Some((rec_mty, field_idx, bw)) = lv.bitfield {
            return self.load_bitfield(
                lv.addr,
                rec_mty,
                field_idx,
                bw,
                lv.rty,
                MemFlags {
                    volatile: lv.quals.is_volatile,
                    align: None,
                },
            );
        }
        let mty = self.parent.lower_type(unqual)?;
        let is_volatile =
            lv.quals.is_volatile || type_contains_volatile(self.parent.resolved, lv.rty);
        let mut b = self.builder()?;
        if lv.quals.is_atomic {
            if b.module().ty(mty).is_scalar() {
                b.atomic_load(lv.addr, mty, AtomicOrdering::SeqCst)
            } else {
                Err(Error::Unsupported(
                    "atomic load of non-scalar aggregate type is not supported in MIR".to_string(),
                ))
            }
        } else {
            b.load(
                lv.addr,
                mty,
                MemFlags {
                    volatile: is_volatile,
                    align: None,
                },
            )
        }
    }

    fn store_lvalue(&mut self, lv: LValue, val: ValueId) -> Result<()> {
        if let Some((rec_mty, field_idx, _)) = lv.bitfield {
            return self.store_bitfield(
                lv.addr,
                rec_mty,
                field_idx,
                val,
                lv.rty,
                MemFlags {
                    volatile: lv.quals.is_volatile,
                    align: None,
                },
            );
        }
        let val_ty = self.parent.module.func(self.fid).value_ty(val);
        let is_volatile =
            lv.quals.is_volatile || type_contains_volatile(self.parent.resolved, lv.rty);
        let mut b = self.builder()?;
        if lv.quals.is_atomic {
            if b.module().ty(val_ty).is_scalar() {
                b.atomic_store(lv.addr, val, AtomicOrdering::SeqCst)
            } else {
                Err(Error::Unsupported(
                    "atomic store of non-scalar aggregate type is not supported in MIR".to_string(),
                ))
            }
        } else {
            b.store(
                lv.addr,
                val,
                MemFlags {
                    volatile: is_volatile,
                    align: None,
                },
            )
        }
    }

    fn load_bitfield(
        &mut self,
        base_ptr: ValueId,
        rec_mty: MirTypeId,
        field_idx: usize,
        bw: u32,
        resolved_field: ResolvedTypeId,
        flags: MemFlags,
    ) -> Result<ValueId> {
        let lowered_field = self.parent.lower_type(resolved_field)?;
        let MirType::Int(field_bits) = *self.parent.module.ty(lowered_field) else {
            return Err(Error::Bridge(
                "bit-field must have integer type".to_string(),
            ));
        };
        let signed = self.is_signed_type(resolved_field);
        let raw = {
            let mut b = self.builder()?;
            b.emit_val(
                InstKind::CallIntrinsic {
                    intrinsic: Intrinsic::BitFieldLoad {
                        record_ty: rec_mty,
                        field: field_idx,
                        volatile: flags.volatile,
                    },
                    args: vec![base_ptr],
                },
                lowered_field,
            )?
        };
        if signed {
            self.mask_or_sext_bits(raw, field_bits, bw, true)
        } else {
            Ok(raw)
        }
    }

    fn store_bitfield(
        &mut self,
        base_ptr: ValueId,
        rec_mty: MirTypeId,
        field_idx: usize,
        val: ValueId,
        resolved_field: ResolvedTypeId,
        flags: MemFlags,
    ) -> Result<()> {
        let lowered_field = self.parent.lower_type(resolved_field)?;
        let MirType::Int(_) = *self.parent.module.ty(lowered_field) else {
            return Err(Error::Bridge(
                "bit-field must have integer type".to_string(),
            ));
        };
        let mut b = self.builder()?;
        b.emit_void(InstKind::CallIntrinsic {
            intrinsic: Intrinsic::BitFieldStore {
                record_ty: rec_mty,
                field: field_idx,
                volatile: flags.volatile,
            },
            args: vec![base_ptr, val],
        })
    }

    fn mask_or_sext_bits(
        &mut self,
        val: ValueId,
        bits: IntBits,
        bw: u32,
        signed: bool,
    ) -> Result<ValueId> {
        let total = u32::from(bits.bits());
        if bw >= total {
            return Ok(val);
        }
        let mut b = self.builder()?;
        if signed {
            let left_amt = u128::from(total - bw);
            let lsh = b.const_int(bits, left_amt)?;
            let up = b.binary(BinOp::Shl, val, lsh)?;
            b.binary(BinOp::AShr, up, lsh)
        } else {
            let mask_val = (1_u128 << bw) - 1;
            let mask = b.const_int(bits, mask_val)?;
            b.binary(BinOp::And, val, mask)
        }
    }

    fn truncate_to_bitfield(
        &mut self,
        val: ValueId,
        bw: u32,
        rty: ResolvedTypeId,
    ) -> Result<ValueId> {
        let mty = self.parent.module.func(self.fid).value_ty(val);
        let MirType::Int(bits) = *self.parent.module.ty(mty) else {
            return Ok(val);
        };
        self.mask_or_sext_bits(val, bits, bw, self.is_signed_type(rty))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "rvalue expression lowering dispatches every HIR expression variant cleanly"
    )]
    fn lower_rvalue(&mut self, id: HirNodeId) -> Result<(ValueId, ResolvedTypeId)> {
        self.span = self.parent.hir.span(id);
        let rty = bridge_req(
            self.parent.resolved.node_type(id),
            "missing resolved type for expression",
        )?;
        match self.parent.hir.node(id) {
            HirNode::IntLiteral(v) => {
                let mty = self.parent.lower_type(rty)?;
                let c = const_from_i128(*v, self.parent.module.ty(mty), mty);
                let mut b = self.builder()?;
                Ok((b.const_val(c)?, rty))
            }
            HirNode::BoolLiteral(v) => {
                let mut b = self.builder()?;
                Ok((b.const_val(ConstValue::bool(*v))?, rty))
            }
            HirNode::CharLiteral { value, encoding } => {
                let mty = self.parent.lower_type(rty)?;
                let bits = self.parent.module.ty(mty).int_bits();
                let val = self.parent.eval_char_literal(*value, *encoding);
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "character constant encodes as two's-complement bit pattern in its C type width"
                )]
                let raw = val as u128;
                let mut b = self.builder()?;
                Ok((b.const_int(bits, raw)?, rty))
            }
            HirNode::Nullptr => {
                let mut b = self.builder()?;
                Ok((b.const_val(ConstValue::NullPtr)?, rty))
            }
            HirNode::FloatLiteral(sym) => {
                let mty = self.parent.lower_type(rty)?;
                let text = self.parent.hir.resolve(*sym).unwrap_or("");
                let c = parse_float_const(text, self.parent.module.ty(mty))?;
                let mut b = self.builder()?;
                Ok((b.const_val(c)?, rty))
            }
            HirNode::StringLiteral(sym) => {
                let gid = self.parent.intern_string_global(id, *sym, self.span)?;
                let mut b = self.builder()?;
                Ok((b.global_addr(gid)?, rty))
            }
            HirNode::Name(_) => {
                let sym_id = bridge_req(
                    self.parent.resolved.resolution(id),
                    "unresolved name expression",
                )?;
                if let HirSymbolKind::EnumConst { value, .. } =
                    self.parent.resolved.symbol(sym_id).kind
                {
                    let mty = self.parent.lower_type(rty)?;
                    let c = const_from_i128(value, self.parent.module.ty(mty), mty);
                    let mut b = self.builder()?;
                    return Ok((b.const_val(c)?, rty));
                }
                let lv = self.lower_lvalue(id)?;
                let val = self.load_lvalue(lv)?;
                Ok((val, rty))
            }
            HirNode::Member { .. } | HirNode::Index { .. } | HirNode::CompoundLiteral { .. } => {
                let lv = self.lower_lvalue(id)?;
                let val = self.load_lvalue(lv)?;
                Ok((val, rty))
            }
            HirNode::Unary { op, operand } => self.lower_unary(*op, *operand, rty),
            HirNode::Postfix { op, operand } => self.lower_postfix(*op, *operand, rty),
            HirNode::Binary { op, lhs, rhs } => self.lower_binary(*op, *lhs, *rhs, rty),
            HirNode::Assign { op, target, value } => self.lower_assign(*op, *target, *value, rty),
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => self.lower_ternary(id, *cond, *then_expr, *else_expr, rty),
            HirNode::Comma { lhs, rhs } => {
                let _ = self.lower_rvalue(*lhs)?;
                let (v, _) = self.lower_rvalue(*rhs)?;
                Ok((v, rty))
            }
            HirNode::Cast { ty, operand } => {
                let raw_ty = *ty;
                let (v, src_rty) = self.lower_rvalue(*operand)?;
                if let Some(vla) = self.lower_ptr_to_vla_type_bounds(id, raw_ty, rty)? {
                    self.expr_vla_ptr_bounds.insert(id, vla);
                } else {
                    self.lower_vla_type_bounds(raw_ty)?;
                }
                if self.parent.resolved.is_void(rty) {
                    let mut b = self.builder()?;
                    let z = b.const_int(IntBits::I32, 0)?;
                    return Ok((z, rty));
                }
                let coerced = self.coerce(v, src_rty, rty)?;
                Ok((coerced, rty))
            }
            HirNode::SizeofType(raw_hty) => {
                let mty = self.parent.lower_type(rty)?;
                let resolved_ty = bridge_req(
                    self.parent.resolved.target_type(id),
                    "unresolved sizeof type",
                )?;
                if let Some(vla) = self.lower_vla_array_dims(Some(id), *raw_hty, resolved_ty)? {
                    let bytes = self.emit_vla_byte_size(&vla, mty)?;
                    return Ok((bytes, rty));
                }
                let mir_ty = self.parent.lower_type(resolved_ty)?;
                let mut b = self.builder()?;
                let v = b.emit_val(
                    InstKind::SizeOf {
                        ty: mir_ty,
                        result_ty: mty,
                    },
                    mty,
                )?;
                Ok((v, rty))
            }
            HirNode::SizeofExpr(operand) => {
                let mty = self.parent.lower_type(rty)?;
                let resolved_ty = bridge_req(
                    self.parent.resolved.node_type(*operand),
                    "unresolved sizeof expr type",
                )?;
                if self.parent.resolved_type_is_vla(resolved_ty)
                    && let Some(vla) = self.lower_vla_expr_size(*operand)?
                {
                    let bytes = self.emit_vla_byte_size(&vla, mty)?;
                    return Ok((bytes, rty));
                }
                let mir_ty = self.parent.lower_type(resolved_ty)?;
                let mut b = self.builder()?;
                let v = b.emit_val(
                    InstKind::SizeOf {
                        ty: mir_ty,
                        result_ty: mty,
                    },
                    mty,
                )?;
                Ok((v, rty))
            }
            HirNode::AlignofType(_) => {
                let mty = self.parent.lower_type(rty)?;
                let resolved_ty = self.parent.peel_array_element(bridge_req(
                    self.parent.resolved.target_type(id),
                    "unresolved alignof type",
                )?);
                let mir_ty = self.parent.lower_type(resolved_ty)?;
                let mut b = self.builder()?;
                let v = b.emit_val(
                    InstKind::AlignOf {
                        ty: mir_ty,
                        result_ty: mty,
                    },
                    mty,
                )?;
                Ok((v, rty))
            }
            HirNode::AlignofExpr(operand) => {
                let mty = self.parent.lower_type(rty)?;
                let resolved_ty = self.parent.peel_array_element(bridge_req(
                    self.parent.resolved.node_type(*operand),
                    "unresolved alignof expr type",
                )?);
                let mir_ty = self.parent.lower_type(resolved_ty)?;
                let mut b = self.builder()?;
                let v = b.emit_val(
                    InstKind::AlignOf {
                        ty: mir_ty,
                        result_ty: mty,
                    },
                    mty,
                )?;
                Ok((v, rty))
            }
            HirNode::GenericSelection { associations, .. } => {
                let idx = bridge_req(
                    self.parent.resolved.generic_selection(id),
                    "unresolved _Generic selection",
                )?;
                let selected_expr = associations.index(idx).expr;
                self.lower_rvalue(selected_expr)
            }
            HirNode::Call { callee, args } => {
                let callee = *callee;
                let args = args.clone();
                self.lower_call(callee, &args, rty)
            }
            _ => Err(Error::Bridge(
                "unexpected non-expression HIR node in rvalue position".to_string(),
            )),
        }
    }

    fn lower_unary(
        &mut self,
        op: UnaryOp,
        operand: HirNodeId,
        rty: ResolvedTypeId,
    ) -> Result<(ValueId, ResolvedTypeId)> {
        match op {
            UnaryOp::AddressOf => {
                let lv = self.lower_lvalue(operand)?;
                Ok((lv.addr, rty))
            }
            UnaryOp::Deref => {
                let lv = self.lower_lvalue_from_deref(operand, rty)?;
                let val = self.load_lvalue(lv)?;
                Ok((val, rty))
            }
            UnaryOp::Plus => {
                let (v, srty) = self.lower_rvalue(operand)?;
                let coerced = self.coerce(v, srty, rty)?;
                Ok((coerced, rty))
            }
            UnaryOp::Neg => {
                let (v, srty) = self.lower_rvalue(operand)?;
                let coerced = self.coerce(v, srty, rty)?;
                let unop = if self.parent.resolved.is_float(rty) {
                    UnOp::FNeg
                } else {
                    UnOp::Neg
                };
                let mut b = self.builder()?;
                Ok((b.unary(unop, coerced)?, rty))
            }
            UnaryOp::BitNot => {
                let (v, srty) = self.lower_rvalue(operand)?;
                let coerced = self.coerce(v, srty, rty)?;
                let mut b = self.builder()?;
                Ok((b.unary(UnOp::Not, coerced)?, rty))
            }
            UnaryOp::Not => {
                let bval = self.lower_cond(operand)?;
                let int_ty = self.parent.c_int_mir_type()?;
                let mut b = self.builder()?;
                let one = b.const_int(IntBits::I1, 1)?;
                let inv = b.binary(BinOp::Xor, bval, one)?;
                let ext = b.cast(CastOp::ZExt, inv, int_ty)?;
                Ok((ext, rty))
            }
            UnaryOp::PreInc | UnaryOp::PreDec => {
                let lv = self.lower_lvalue(operand)?;
                let delta = if op == UnaryOp::PreInc { 1 } else { -1 };
                if lv.quals.is_atomic && lv.bitfield.is_none() {
                    let (_, new_val) = self.lower_atomic_step(operand, lv, delta)?;
                    return Ok((new_val, rty));
                }
                let old = self.load_lvalue(lv)?;
                let new_val = self.step_value(operand, old, lv.rty, delta)?;
                let final_val = if let Some((_, _, bw)) = lv.bitfield {
                    self.truncate_to_bitfield(new_val, bw, lv.rty)?
                } else {
                    new_val
                };
                self.store_lvalue(lv, final_val)?;
                Ok((final_val, rty))
            }
        }
    }

    fn lower_lvalue_from_deref(
        &mut self,
        operand: HirNodeId,
        result_rty: ResolvedTypeId,
    ) -> Result<LValue> {
        let (ptr, _) = self.lower_rvalue(operand)?;
        Ok(LValue {
            addr: ptr,
            rty: result_rty,
            quals: self.parent.resolved.qualifiers(result_rty),
            bitfield: None,
        })
    }

    fn lower_postfix(
        &mut self,
        op: PostfixOp,
        operand: HirNodeId,
        rty: ResolvedTypeId,
    ) -> Result<(ValueId, ResolvedTypeId)> {
        let lv = self.lower_lvalue(operand)?;
        let delta = if op == PostfixOp::Inc { 1 } else { -1 };
        if lv.quals.is_atomic && lv.bitfield.is_none() {
            let (old, _) = self.lower_atomic_step(operand, lv, delta)?;
            return Ok((old, rty));
        }
        let old = self.load_lvalue(lv)?;
        let new_val = self.step_value(operand, old, lv.rty, delta)?;
        self.store_lvalue(lv, new_val)?;
        Ok((old, rty))
    }

    fn lower_atomic_step(
        &mut self,
        lv_node: HirNodeId,
        lv: LValue,
        delta: i64,
    ) -> Result<(ValueId, ValueId)> {
        let mty = self.parent.lower_type(lv.rty)?;
        if let MirType::Int(bits) = *self.parent.module.ty(mty)
            && bits != IntBits::I1
        {
            let mut b = self.builder()?;
            #[expect(
                clippy::cast_sign_loss,
                reason = "signed step delta represented in two's-complement bits"
            )]
            let d = b.const_int(bits, delta as u128)?;
            let old = b.atomic_rmw(AtomicRmwOp::Add, lv.addr, d, AtomicOrdering::SeqCst)?;
            let new_val = b.binary(BinOp::Add, old, d)?;
            return Ok((old, new_val));
        }
        self.lower_atomic_cas_loop(lv, |this, cur| this.step_value(lv_node, cur, lv.rty, delta))
    }

    fn lower_atomic_cas_loop(
        &mut self,
        lv: LValue,
        mut compute_next: impl FnMut(&mut Self, ValueId) -> Result<ValueId>,
    ) -> Result<(ValueId, ValueId)> {
        let mty = self.parent.lower_type(lv.rty)?;
        let init_val = {
            let mut b = self.builder()?;
            b.atomic_load(lv.addr, mty, AtomicOrdering::SeqCst)?
        };
        let loop_bb = self.create_block(Some("atomic.cas"))?;
        let done_bb = self.create_block(Some("atomic.done"))?;
        let cur_val = self
            .parent
            .module
            .func_mut(self.fid)
            .add_block_param(loop_bb, mty)?;
        let done_old = self
            .parent
            .module
            .func_mut(self.fid)
            .add_block_param(done_bb, mty)?;
        let done_new = self
            .parent
            .module
            .func_mut(self.fid)
            .add_block_param(done_bb, mty)?;
        self.jump_if_open(loop_bb, vec![init_val])?;
        self.switch_to(loop_bb);
        let next_val = compute_next(self, cur_val)?;
        let i1_ty = self.parent.module.ty_i1()?;
        {
            let mut b = self.builder()?;
            let pair = b.atomic_cmpxchg(
                lv.addr,
                cur_val,
                next_val,
                AtomicOrdering::SeqCst,
                AtomicOrdering::SeqCst,
                false,
            )?;
            let old = b.emit_val(
                InstKind::ExtractValue {
                    agg: pair,
                    index: 0,
                },
                mty,
            )?;
            let ok = b.emit_val(
                InstKind::ExtractValue {
                    agg: pair,
                    index: 1,
                },
                i1_ty,
            )?;
            b.branch(
                ok,
                BlockTarget::with_args(done_bb, vec![old, next_val]),
                BlockTarget::with_args(loop_bb, vec![old]),
            )?;
        }
        self.switch_to(done_bb);
        Ok((done_old, done_new))
    }

    fn step_value(
        &mut self,
        lv_node: HirNodeId,
        val: ValueId,
        rty: ResolvedTypeId,
        delta: i64,
    ) -> Result<ValueId> {
        let unqual = self.parent.resolved.unqualified(rty);
        if let ResolvedType::Pointer(elem) = *self.parent.resolved.ty(unqual) {
            if self.parent.resolved_type_is_vla(elem) {
                let vla = bridge_req(
                    self.lookup_vla_ptr_dims(lv_node),
                    "missing VLA bounds for pointer increment/decrement",
                )?;
                let stride = self.emit_vla_dims_product(&vla.dims)?;
                let mut b = self.builder()?;
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "signed pointer offset represented in two's-complement i64"
                )]
                let d = b.const_int(IntBits::I64, delta as u128)?;
                let scaled = b.binary(BinOp::Mul, d, stride)?;
                return b.elem_addr(val, vla.leaf_mty, scaled);
            }
            let elem_mty = self.parent.lower_type(elem)?;
            let mut b = self.builder()?;
            #[expect(
                clippy::cast_sign_loss,
                reason = "signed pointer offset represented in two's-complement i64"
            )]
            let idx = b.const_int(IntBits::I64, delta as u128)?;
            return b.elem_addr(val, elem_mty, idx);
        }
        let mty = self.parent.module.func(self.fid).value_ty(val);
        match *self.parent.module.ty(mty) {
            MirType::Int(IntBits::I1) => {
                // C11 §6.5.3.1: `_Bool` `++b` yields `1` (`true`); `--b` toggles `b ^ 1`.
                let mut b = self.builder()?;
                let one = b.const_int(IntBits::I1, 1)?;
                if delta >= 0 {
                    Ok(one)
                } else {
                    b.binary(BinOp::Xor, val, one)
                }
            }
            MirType::Int(bits) => {
                let mut b = self.builder()?;
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "signed step delta represented in two's-complement bits"
                )]
                let d = b.const_int(bits, delta as u128)?;
                b.binary(BinOp::Add, val, d)
            }
            MirType::Float(kind) => {
                let one = match kind {
                    FloatKind::F32 => ConstValue::f32(1.0),
                    FloatKind::F64 => ConstValue::f64(1.0),
                    FloatKind::F128 => {
                        ConstValue::Float128(0x3fff_0000_0000_0000_0000_0000_0000_0000)
                    }
                };
                let mut b = self.builder()?;
                let c = b.const_val(one)?;
                let op = if delta >= 0 { BinOp::FAdd } else { BinOp::FSub };
                b.binary(op, val, c)
            }
            _ => Err(Error::Bridge(
                "cannot increment/decrement non-scalar value".to_string(),
            )),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "binary expression lowering handles short-circuit, pointer arithmetic, comparisons, and scalar ops together"
    )]
    fn lower_binary(
        &mut self,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
        rty: ResolvedTypeId,
    ) -> Result<(ValueId, ResolvedTypeId)> {
        if matches!(op, BinaryOp::LogicalAnd | BinaryOp::LogicalOr) {
            return self.lower_short_circuit(op, lhs, rhs, rty);
        }
        let (lval, left_ty) = self.lower_rvalue(lhs)?;
        let (rval, right_ty) = self.lower_rvalue(rhs)?;
        let lu = self.parent.resolved.unqualified(left_ty);
        let ru = self.parent.resolved.unqualified(right_ty);

        // Pointer arithmetic (`ptr + int`, `int + ptr`, `ptr - int`, `ptr - ptr`).
        if op == BinaryOp::Add {
            if let Some(elem_rty) = self.pointee_type(lu) {
                let idx = self.convert_to_index_i64(rval, right_ty)?;
                if self.parent.resolved_type_is_vla(elem_rty) {
                    let vla = bridge_req(
                        self.lookup_vla_ptr_dims(lhs),
                        "missing VLA bounds for pointer addition",
                    )?;
                    let stride = self.emit_vla_dims_product(&vla.dims)?;
                    let mut b = self.builder()?;
                    let scaled = b.binary(BinOp::Mul, idx, stride)?;
                    return Ok((b.elem_addr(lval, vla.leaf_mty, scaled)?, rty));
                }
                let elem_mty = self.parent.ensure_complete_pointee_mir_type(elem_rty)?;
                let mut b = self.builder()?;
                return Ok((b.elem_addr(lval, elem_mty, idx)?, rty));
            }
            if let Some(elem_rty) = self.pointee_type(ru) {
                let idx = self.convert_to_index_i64(lval, left_ty)?;
                if self.parent.resolved_type_is_vla(elem_rty) {
                    let vla = bridge_req(
                        self.lookup_vla_ptr_dims(rhs),
                        "missing VLA bounds for pointer addition",
                    )?;
                    let stride = self.emit_vla_dims_product(&vla.dims)?;
                    let mut b = self.builder()?;
                    let scaled = b.binary(BinOp::Mul, idx, stride)?;
                    return Ok((b.elem_addr(rval, vla.leaf_mty, scaled)?, rty));
                }
                let elem_mty = self.parent.ensure_complete_pointee_mir_type(elem_rty)?;
                let mut b = self.builder()?;
                return Ok((b.elem_addr(rval, elem_mty, idx)?, rty));
            }
        }
        if op == BinaryOp::Sub
            && let Some(elem_rty) = self.pointee_type(lu)
        {
            if let Some(rhs_elem_rty) = self.pointee_type(ru) {
                let diff_mty = self.parent.lower_type(rty)?;
                let diff_bits = self.parent.module.ty(diff_mty).int_bits();
                let calc_mty = if diff_bits.bits() < 64 {
                    self.parent.module.ty_int(IntBits::I64)?
                } else {
                    diff_mty
                };
                let calc_bits = self.parent.module.ty(calc_mty).int_bits();
                if self.parent.resolved_type_is_vla(elem_rty)
                    || self.parent.resolved_type_is_vla(rhs_elem_rty)
                {
                    let vla_opt = self
                        .lookup_vla_ptr_dims(lhs)
                        .or_else(|| self.lookup_vla_ptr_dims(rhs));
                    let vla = bridge_req(vla_opt, "missing VLA bounds for pointer subtraction")?;
                    if mir_type_is_zero_sized(&self.parent.module, vla.leaf_mty) {
                        let mut b = self.builder()?;
                        return Ok((b.const_int(diff_bits, 0)?, rty));
                    }
                    let elem_sz = self.emit_vla_byte_size(&vla, calc_mty)?;
                    let mut b = self.builder()?;
                    let li = b.cast(CastOp::PtrToInt, lval, calc_mty)?;
                    let ri = b.cast(CastOp::PtrToInt, rval, calc_mty)?;
                    let diff = b.binary(BinOp::Sub, li, ri)?;
                    // Guard equal-pointer differences (such as `NULL - NULL` when a composite VLA
                    // bound is `0`) from dividing `0 / 0`.
                    let zero = b.const_int(calc_bits, 0)?;
                    let one = b.const_int(calc_bits, 1)?;
                    let is_zero_diff = b.cmp(CmpOp::Eq, diff, zero)?;
                    let safe_denom = b.select(is_zero_diff, one, elem_sz)?;
                    let q = b.binary(BinOp::SDiv, diff, safe_denom)?;
                    let res = if calc_mty == diff_mty {
                        q
                    } else {
                        b.cast(CastOp::Trunc, q, diff_mty)?
                    };
                    return Ok((res, rty));
                }
                let elem_mty = self.parent.ensure_complete_pointee_mir_type(elem_rty)?;
                let _ = self.parent.ensure_complete_pointee_mir_type(rhs_elem_rty)?;
                if mir_type_is_zero_sized(&self.parent.module, elem_mty) {
                    let mut b = self.builder()?;
                    return Ok((b.const_int(diff_bits, 0)?, rty));
                }
                let mut b = self.builder()?;
                let li = b.cast(CastOp::PtrToInt, lval, calc_mty)?;
                let ri = b.cast(CastOp::PtrToInt, rval, calc_mty)?;
                let diff = b.binary(BinOp::Sub, li, ri)?;
                let elem_sz = b.emit_val(
                    InstKind::SizeOf {
                        ty: elem_mty,
                        result_ty: calc_mty,
                    },
                    calc_mty,
                )?;
                let zero = b.const_int(calc_bits, 0)?;
                let one = b.const_int(calc_bits, 1)?;
                let is_zero_diff = b.cmp(CmpOp::Eq, diff, zero)?;
                let safe_denom = b.select(is_zero_diff, one, elem_sz)?;
                let q = b.binary(BinOp::SDiv, diff, safe_denom)?;
                let res = if calc_mty == diff_mty {
                    q
                } else {
                    b.cast(CastOp::Trunc, q, diff_mty)?
                };
                return Ok((res, rty));
            }
            let idx = self.convert_to_index_i64(rval, right_ty)?;
            if self.parent.resolved_type_is_vla(elem_rty) {
                let vla = bridge_req(
                    self.lookup_vla_ptr_dims(lhs),
                    "missing VLA bounds for pointer subtraction",
                )?;
                let stride = self.emit_vla_dims_product(&vla.dims)?;
                let mut b = self.builder()?;
                let neg_idx = b.unary(UnOp::Neg, idx)?;
                let scaled = b.binary(BinOp::Mul, neg_idx, stride)?;
                return Ok((b.elem_addr(lval, vla.leaf_mty, scaled)?, rty));
            }
            let elem_mty = self.parent.ensure_complete_pointee_mir_type(elem_rty)?;
            let mut b = self.builder()?;
            let neg_idx = b.unary(UnOp::Neg, idx)?;
            return Ok((b.elem_addr(lval, elem_mty, neg_idx)?, rty));
        }

        // Comparisons produce C `int` (0 or 1).
        if matches!(
            op,
            BinaryOp::Eq | BinaryOp::Ne | BinaryOp::Lt | BinaryOp::Le | BinaryOp::Gt | BinaryOp::Ge
        ) {
            let (common_mty, common_signed, common_float) =
                self.common_arith_mir_type_for_exprs(Some(lhs), left_ty, Some(rhs), right_ty)?;
            let lc = self.coerce_to_mir(lval, left_ty, common_mty, common_signed)?;
            let rc = self.coerce_to_mir(rval, right_ty, common_mty, common_signed)?;
            let cmp_op = map_cmp_op_flags(op, common_float, common_signed);
            let int_ty = self.parent.c_int_mir_type()?;
            let mut b = self.builder()?;
            let bit = b.cmp(cmp_op, lc, rc)?;
            let ext = b.cast(CastOp::ZExt, bit, int_ty)?;
            return Ok((ext, rty));
        }

        let lc = self.coerce(lval, left_ty, rty)?;
        let rc = self.coerce(rval, right_ty, rty)?;
        let is_float = self.parent.resolved.is_float(rty);
        let is_signed = self.is_signed_type(rty);
        let binop = match op {
            BinaryOp::Sub => {
                if is_float {
                    BinOp::FSub
                } else {
                    BinOp::Sub
                }
            }
            BinaryOp::Mul => {
                if is_float {
                    BinOp::FMul
                } else {
                    BinOp::Mul
                }
            }
            BinaryOp::Div => {
                if is_float {
                    BinOp::FDiv
                } else if is_signed {
                    BinOp::SDiv
                } else {
                    BinOp::UDiv
                }
            }
            BinaryOp::Rem => {
                if is_float {
                    BinOp::FRem
                } else if is_signed {
                    BinOp::SRem
                } else {
                    BinOp::URem
                }
            }
            BinaryOp::BitAnd => BinOp::And,
            BinaryOp::BitOr => BinOp::Or,
            BinaryOp::BitXor => BinOp::Xor,
            BinaryOp::Shl => BinOp::Shl,
            BinaryOp::Shr => {
                if is_signed {
                    BinOp::AShr
                } else {
                    BinOp::LShr
                }
            }
            _ => {
                if is_float {
                    BinOp::FAdd
                } else {
                    BinOp::Add
                }
            }
        };
        let mut b = self.builder()?;
        Ok((b.binary(binop, lc, rc)?, rty))
    }

    fn lower_short_circuit(
        &mut self,
        op: BinaryOp,
        lhs: HirNodeId,
        rhs: HirNodeId,
        rty: ResolvedTypeId,
    ) -> Result<(ValueId, ResolvedTypeId)> {
        let lhs_b = self.lower_cond(lhs)?;
        let rhs_bb = self.create_block(Some("sc.rhs"))?;
        let merge_bb = self.create_block(Some("sc.merge"))?;
        let i1_ty = self.parent.module.ty_i1()?;
        let merge_val = self
            .parent
            .module
            .func_mut(self.fid)
            .add_block_param(merge_bb, i1_ty)?;
        {
            let mut b = self.builder()?;
            if op == BinaryOp::LogicalAnd {
                let f = b.const_int(IntBits::I1, 0)?;
                b.branch(
                    lhs_b,
                    BlockTarget::new(rhs_bb),
                    BlockTarget::with_args(merge_bb, vec![f]),
                )?;
            } else {
                let t = b.const_int(IntBits::I1, 1)?;
                b.branch(
                    lhs_b,
                    BlockTarget::with_args(merge_bb, vec![t]),
                    BlockTarget::new(rhs_bb),
                )?;
            }
        }
        self.switch_to(rhs_bb);
        let rhs_b = self.lower_cond(rhs)?;
        self.jump_if_open(merge_bb, vec![rhs_b])?;
        self.switch_to(merge_bb);
        let int_ty = self.parent.c_int_mir_type()?;
        let mut b = self.builder()?;
        let ext = b.cast(CastOp::ZExt, merge_val, int_ty)?;
        Ok((ext, rty))
    }

    fn lower_assign(
        &mut self,
        op: Option<BinaryOp>,
        target: HirNodeId,
        value: HirNodeId,
        rty: ResolvedTypeId,
    ) -> Result<(ValueId, ResolvedTypeId)> {
        let lv = self.lower_lvalue(target)?;
        let (rhs_val, rhs_rty) = self.lower_rvalue(value)?;
        if let Some(bop) = op {
            if lv.quals.is_atomic && lv.bitfield.is_none() {
                let res =
                    self.lower_atomic_compound_assign(target, lv, bop, value, rhs_val, rhs_rty)?;
                return Ok((res, rty));
            }
            let old = self.load_lvalue(lv)?;
            let computed = self.apply_compound_op(
                Some(target),
                lv.rty,
                old,
                bop,
                Some(value),
                rhs_val,
                rhs_rty,
            )?;
            let stored = if let Some((_, _, bw)) = lv.bitfield {
                self.truncate_to_bitfield(computed, bw, lv.rty)?
            } else {
                computed
            };
            self.store_lvalue(lv, stored)?;
            return Ok((stored, rty));
        }
        let coerced = self.coerce(rhs_val, rhs_rty, lv.rty)?;
        let stored = if let Some((_, _, bw)) = lv.bitfield {
            self.truncate_to_bitfield(coerced, bw, lv.rty)?
        } else {
            coerced
        };
        self.store_lvalue(lv, stored)?;
        Ok((stored, rty))
    }

    fn lower_atomic_compound_assign(
        &mut self,
        lv_node: HirNodeId,
        lv: LValue,
        bop: BinaryOp,
        rhs_node: HirNodeId,
        rhs_val: ValueId,
        rhs_rty: ResolvedTypeId,
    ) -> Result<ValueId> {
        let lv_mty = self.parent.lower_type(lv.rty)?;
        let min_int_bits = self.parent.c_int_bits().bits();
        let rmw_op = match bop {
            BinaryOp::Add => Some((AtomicRmwOp::Add, BinOp::Add)),
            BinaryOp::Sub => Some((AtomicRmwOp::Sub, BinOp::Sub)),
            BinaryOp::BitAnd => Some((AtomicRmwOp::And, BinOp::And)),
            BinaryOp::BitOr => Some((AtomicRmwOp::Or, BinOp::Or)),
            BinaryOp::BitXor => Some((AtomicRmwOp::Xor, BinOp::Xor)),
            _ => None,
        };
        if let (Some((aop, mir_bop)), &MirType::Int(bits)) = (rmw_op, self.parent.module.ty(lv_mty))
            && bits.bits() >= min_int_bits
            && !self.parent.resolved.is_float(rhs_rty)
        {
            let rhs_coerced = self.coerce(rhs_val, rhs_rty, lv.rty)?;
            let mut b = self.builder()?;
            let old = b.atomic_rmw(aop, lv.addr, rhs_coerced, AtomicOrdering::SeqCst)?;
            return b.binary(mir_bop, old, rhs_coerced);
        }
        let (_, new_val) = self.lower_atomic_cas_loop(lv, |this, cur| {
            this.apply_compound_op(
                Some(lv_node),
                lv.rty,
                cur,
                bop,
                Some(rhs_node),
                rhs_val,
                rhs_rty,
            )
        })?;
        Ok(new_val)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "compound assignment needs optional lhs/rhs HIR nodes for bit-field promotion rules"
    )]
    fn apply_compound_op(
        &mut self,
        lv_node: Option<HirNodeId>,
        lv_rty: ResolvedTypeId,
        old: ValueId,
        bop: BinaryOp,
        rhs_node: Option<HirNodeId>,
        rhs_val: ValueId,
        rhs_rty: ResolvedTypeId,
    ) -> Result<ValueId> {
        let lu = self.parent.resolved.unqualified(lv_rty);
        if let Some(elem_rty) = self.pointee_type(lu) {
            if !matches!(bop, BinaryOp::Add | BinaryOp::Sub) {
                return Err(Error::Bridge(format!(
                    "unsupported pointer compound assignment operator `{}`",
                    bop.symbol()
                )));
            }
            let idx = self.convert_to_index_i64(rhs_val, rhs_rty)?;
            if self.parent.resolved_type_is_vla(elem_rty) {
                let vla_opt = lv_node.and_then(|n| self.lookup_vla_ptr_dims(n));
                let vla = bridge_req(
                    vla_opt,
                    "missing VLA bounds for pointer compound assignment",
                )?;
                let stride = self.emit_vla_dims_product(&vla.dims)?;
                let mut b = self.builder()?;
                let adj = if bop == BinaryOp::Sub {
                    b.unary(UnOp::Neg, idx)?
                } else {
                    idx
                };
                let scaled = b.binary(BinOp::Mul, adj, stride)?;
                return b.elem_addr(old, vla.leaf_mty, scaled);
            }
            let elem_mty = self.parent.ensure_complete_pointee_mir_type(elem_rty)?;
            let mut b = self.builder()?;
            let adj = if bop == BinaryOp::Sub {
                b.unary(UnOp::Neg, idx)?
            } else {
                idx
            };
            return b.elem_addr(old, elem_mty, adj);
        }
        // C11 §6.5.7p3: shift compound assignments promote the LHS independently of RHS's type.
        let (calc_mty, is_signed, is_float) = if matches!(bop, BinaryOp::Shl | BinaryOp::Shr) {
            self.promoted_int_mir_type_for_expr(lv_node, lv_rty)?
        } else {
            self.common_arith_mir_type_for_exprs(lv_node, lv_rty, rhs_node, rhs_rty)?
        };
        let lc = self.coerce_to_mir(old, lv_rty, calc_mty, is_signed)?;
        let rc = self.coerce_to_mir(rhs_val, rhs_rty, calc_mty, is_signed)?;
        let mir_op = mir_compound_binop(bop, is_float, is_signed)?;
        let res = {
            let mut b = self.builder()?;
            b.binary(mir_op, lc, rc)?
        };
        self.coerce_from_mir(res, is_signed, lv_rty)
    }

    fn flatten_vla_dims_matching(vla: Option<&VlaDims>, shape: &VlaShape) -> Vec<Option<ValueId>> {
        let total = shape.total_dims();
        let mut out = Vec::with_capacity(total);
        if let Some(v) = vla
            && v.push_dims_matching(shape, &mut out)
        {
            out
        } else {
            vec![None; total]
        }
    }

    fn fill_ternary_arm_vla_dims(
        &mut self,
        shape: &VlaShape,
        const_lens: &[Option<u64>],
        own_vla: Option<&VlaDims>,
        dom_peer_dims: &[Option<ValueId>],
        peer_expr: HirNodeId,
    ) -> Result<Vec<Option<ValueId>>> {
        let total = const_lens.len();
        let own_dims = Self::flatten_vla_dims_matching(own_vla, shape);
        let mut resolved: Vec<Option<ValueId>> = Vec::with_capacity(total);
        let mut needs_pure_peer = false;
        for i in 0..total {
            if let Some(c) = *const_lens.index(i) {
                let mut b = self.builder()?;
                resolved.push(Some(b.const_int(IntBits::I64, u128::from(c))?));
            } else if let Some(v) = *own_dims.index(i) {
                resolved.push(Some(v));
            } else if let Some(v) = *dom_peer_dims.index(i) {
                resolved.push(Some(v));
            } else {
                resolved.push(None);
                needs_pure_peer = true;
            }
        }
        if needs_pure_peer && let Some(pure_peer) = self.lower_pure_vla_cast_type_only(peer_expr)? {
            let pure_dims = Self::flatten_vla_dims_matching(Some(&pure_peer), shape);
            for i in 0..total {
                if resolved.index(i).is_none()
                    && let Some(v) = *pure_dims.index(i)
                {
                    *resolved.index_mut(i) = Some(v);
                }
            }
        }
        Ok(resolved)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "reconciles composite VLA dimensions across both ternary arms and the merge block"
    )]
    fn merge_ternary_vla_arms(
        &mut self,
        shape: &VlaShape,
        merge_bb: BlockId,
        then_expr: HirNodeId,
        else_expr: HirNodeId,
        dom_then_dims: &[Option<ValueId>],
        dom_else_dims: &[Option<ValueId>],
        then_end: &(BlockId, Option<VlaDims>),
        else_end: &(BlockId, Option<VlaDims>),
        t_args: &mut Vec<ValueId>,
        e_args: &mut Vec<ValueId>,
    ) -> Result<VlaDims> {
        let total_dims = shape.total_dims();
        let mut const_lens = Vec::with_capacity(total_dims);
        shape.flatten_const_lens(&mut const_lens);

        self.switch_to(then_end.0);
        let then_resolved = self.fill_ternary_arm_vla_dims(
            shape,
            &const_lens,
            then_end.1.as_ref(),
            dom_else_dims,
            else_expr,
        )?;
        self.switch_to(else_end.0);
        let else_resolved = self.fill_ternary_arm_vla_dims(
            shape,
            &const_lens,
            else_end.1.as_ref(),
            dom_then_dims,
            then_expr,
        )?;

        let i64_ty = self.parent.module.ty_int(IntBits::I64)?;
        let mut merged_dims: Vec<Option<ValueId>> = Vec::with_capacity(total_dims);
        for i in 0..total_dims {
            if let (Some(tv), Some(ev)) = (*then_resolved.index(i), *else_resolved.index(i)) {
                let p = self
                    .parent
                    .module
                    .func_mut(self.fid)
                    .add_block_param(merge_bb, i64_ty)?;
                t_args.push(tv);
                e_args.push(ev);
                merged_dims.push(Some(p));
            } else {
                merged_dims.push(None);
            }
        }
        Ok(shape.build_vla_dims(&merged_dims))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "lowers ternary branches with optional merged VLA pointee dimension block parameters"
    )]
    fn lower_ternary(
        &mut self,
        id: HirNodeId,
        cond: HirNodeId,
        then_expr: HirNodeId,
        else_expr: HirNodeId,
        rty: ResolvedTypeId,
    ) -> Result<(ValueId, ResolvedTypeId)> {
        let cond_i1 = self.lower_cond(cond)?;
        let then_bb = self.create_block(Some("tern.then"))?;
        let else_bb = self.create_block(Some("tern.else"))?;
        let merge_bb = self.create_block(Some("tern.merge"))?;
        let is_void = self.parent.resolved.is_void(rty);
        let merge_param = if is_void {
            None
        } else {
            let mty = self.parent.lower_type(rty)?;
            Some(
                self.parent
                    .module
                    .func_mut(self.fid)
                    .add_block_param(merge_bb, mty)?,
            )
        };
        let then_has_vla = self.expr_has_runtime_vla_bounds(then_expr);
        let else_has_vla = self.expr_has_runtime_vla_bounds(else_expr);
        let vla_pointee_shape = if then_has_vla || else_has_vla {
            self.parent.vm_inner_vla_shape(rty)?
        } else {
            None
        };
        let dom_then_dims = vla_pointee_shape.as_ref().map_or_default(|shape| {
            Self::flatten_vla_dims_matching(
                then_has_vla
                    .then(|| self.lookup_vla_ptr_dims_dominating(then_expr))
                    .flatten()
                    .as_ref(),
                shape,
            )
        });
        let dom_else_dims = vla_pointee_shape.as_ref().map_or_default(|shape| {
            Self::flatten_vla_dims_matching(
                else_has_vla
                    .then(|| self.lookup_vla_ptr_dims_dominating(else_expr))
                    .flatten()
                    .as_ref(),
                shape,
            )
        });
        {
            let mut b = self.builder()?;
            b.branch(
                cond_i1,
                BlockTarget::new(then_bb),
                BlockTarget::new(else_bb),
            )?;
        }

        self.switch_to(then_bb);
        let (tv, trty) = self.lower_rvalue(then_expr)?;
        let mut t_args = if is_void {
            Vec::new()
        } else {
            vec![self.coerce(tv, trty, rty)?]
        };
        let then_end = (
            self.current_block,
            then_has_vla
                .then(|| self.lookup_vla_ptr_dims(then_expr))
                .flatten(),
        );

        self.switch_to(else_bb);
        let (ev, erty) = self.lower_rvalue(else_expr)?;
        let mut e_args = if is_void {
            Vec::new()
        } else {
            vec![self.coerce(ev, erty, rty)?]
        };
        let else_end = (
            self.current_block,
            else_has_vla
                .then(|| self.lookup_vla_ptr_dims(else_expr))
                .flatten(),
        );

        let merged_vla = if let Some(shape) = &vla_pointee_shape {
            Some(self.merge_ternary_vla_arms(
                shape,
                merge_bb,
                then_expr,
                else_expr,
                &dom_then_dims,
                &dom_else_dims,
                &then_end,
                &else_end,
                &mut t_args,
                &mut e_args,
            )?)
        } else {
            None
        };
        self.switch_to(then_end.0);
        self.jump_if_open(merge_bb, t_args)?;
        self.switch_to(else_end.0);
        self.jump_if_open(merge_bb, e_args)?;

        self.switch_to(merge_bb);
        if let Some(merged) = merged_vla {
            self.expr_vla_ptr_bounds.insert(id, merged);
        }
        if let Some(p) = merge_param {
            Ok((p, rty))
        } else {
            let mut b = self.builder()?;
            Ok((b.const_int(IntBits::I32, 0)?, rty))
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "resolves direct/indirect/unprototyped callees and coerces/promotes arguments cleanly"
    )]
    fn lower_call_parts(
        &mut self,
        callee_node: HirNodeId,
        arg_nodes: &[HirNodeId],
    ) -> Result<(Callee, Vec<ValueId>, MirTypeId)> {
        let callee_rty = bridge_req(
            self.parent.resolved.node_type(callee_node),
            "missing callee type",
        )?;
        let unqual = self.parent.resolved.unqualified(callee_rty);
        let fn_rty = match self.parent.resolved.ty(unqual) {
            ResolvedType::Pointer(inner) => self.parent.resolved.unqualified(*inner),
            _ => unqual,
        };
        let (param_slice, fn_ret_rty, _) = resolved_func_sig(self.parent.resolved, fn_rty);
        let param_rtys = param_slice.to_vec();
        let unprototyped = matches!(
            self.parent.resolved.ty(fn_rty),
            ResolvedType::Function {
                has_prototype: false,
                ..
            }
        );

        // Check for direct call to a known module function.
        let direct_fid = if let HirNode::Name(_) = self.parent.hir.node(callee_node) {
            self.parent
                .resolved
                .resolution(callee_node)
                .and_then(|sid| self.parent.func_map.get(&sid).copied())
        } else {
            None
        };
        let indirect_ptr = if direct_fid.is_none() {
            Some(self.lower_rvalue(callee_node)?.0)
        } else {
            None
        };

        let mut args = Vec::with_capacity(arg_nodes.len());
        for (idx, &arg_node) in arg_nodes.iter().enumerate() {
            let (val, arg_rty) = self.lower_rvalue(arg_node)?;
            let coerced = if let Some(&param_rty) = param_rtys.get(idx) {
                self.coerce(val, arg_rty, param_rty)?
            } else {
                self.promote_variadic_arg(arg_node, val, arg_rty)?
            };
            args.push(coerced);
        }

        let mret = self.parent.lower_type(fn_ret_rty)?;
        let callee = if let Some(fid) = direct_fid {
            if unprototyped {
                let target_sig = self.parent.module.func(fid).sig;
                let (fixed_count, target_ret, target_variadic) =
                    self.parent.module.func_sig_info(target_sig);
                let target_params = self.parent.module.func_sig_params(target_sig);
                let count_ok = if target_variadic {
                    args.len() >= fixed_count
                } else {
                    args.len() == fixed_count
                };
                let types_ok = count_ok
                    && target_ret == mret
                    && target_params.iter().enumerate().all(|(i, &pty)| {
                        args.get(i)
                            .is_some_and(|&a| self.parent.module.func(self.fid).value_ty(a) == pty)
                    });
                if types_ok {
                    Callee::Direct(fid)
                } else {
                    let ptr = {
                        let mut b = self.builder()?;
                        b.func_addr(fid)?
                    };
                    let arg_mtys: Vec<MirTypeId> = args
                        .iter()
                        .map(|&a| self.parent.module.func(self.fid).value_ty(a))
                        .collect();
                    let sig = self.parent.module.intern_type(MirType::Func {
                        params: arg_mtys,
                        ret: mret,
                        variadic: false,
                    })?;
                    Callee::Indirect { ptr, sig }
                }
            } else {
                Callee::Direct(fid)
            }
        } else {
            let ptr = bridge_req(indirect_ptr, "missing indirect callee pointer")?;
            let sig = if unprototyped {
                // Pre-C23 unprototyped function pointers call non-variadic targets using the
                // default-promoted argument types rather than a variadic MIR signature.
                let arg_mtys: Vec<MirTypeId> = args
                    .iter()
                    .map(|&a| self.parent.module.func(self.fid).value_ty(a))
                    .collect();
                self.parent.module.intern_type(MirType::Func {
                    params: arg_mtys,
                    ret: mret,
                    variadic: false,
                })?
            } else {
                self.parent.lower_type(fn_rty)?
            };
            Callee::Indirect { ptr, sig }
        };
        let actual_ret = match callee {
            Callee::Direct(fid) => {
                let (_, ret, _) = self
                    .parent
                    .module
                    .func_sig_info(self.parent.module.func(fid).sig);
                ret
            }
            Callee::Indirect { sig, .. } => {
                let (_, ret, _) = self.parent.module.func_sig_info(sig);
                ret
            }
        };
        Ok((callee, args, actual_ret))
    }

    fn try_lower_tail_call(
        &mut self,
        callee_node: HirNodeId,
        arg_nodes: &[HirNodeId],
    ) -> Result<bool> {
        let (_, cur_ret, _) = self
            .parent
            .module
            .func_sig_info(self.parent.module.func(self.fid).sig);
        let direct_fid = if let HirNode::Name(_) = self.parent.hir.node(callee_node) {
            self.parent
                .resolved
                .resolution(callee_node)
                .and_then(|sid| self.parent.func_map.get(&sid).copied())
        } else {
            None
        };
        let expected_ret = if let Some(fid) = direct_fid {
            self.parent
                .module
                .func_sig_info(self.parent.module.func(fid).sig)
                .1
        } else {
            let callee_rty = bridge_req(
                self.parent.resolved.node_type(callee_node),
                "missing callee type",
            )?;
            let unqual = self.parent.resolved.unqualified(callee_rty);
            let fn_rty = match self.parent.resolved.ty(unqual) {
                ResolvedType::Pointer(inner) => self.parent.resolved.unqualified(*inner),
                _ => unqual,
            };
            let (_, fn_ret_rty, _) = resolved_func_sig(self.parent.resolved, fn_rty);
            self.parent.lower_type(fn_ret_rty)?
        };
        if expected_ret != cur_ret {
            return Ok(false);
        }
        let (callee, args, _) = self.lower_call_parts(callee_node, arg_nodes)?;
        let mut b = self.builder()?;
        b.terminate(Terminator::ReturnCall { callee, args })?;
        Ok(true)
    }

    fn lower_call(
        &mut self,
        callee_node: HirNodeId,
        arg_nodes: &[HirNodeId],
        ret_rty: ResolvedTypeId,
    ) -> Result<(ValueId, ResolvedTypeId)> {
        let (callee, args, _) = self.lower_call_parts(callee_node, arg_nodes)?;
        let call_res = {
            let mut b = self.builder()?;
            b.call(callee, args, false)?
        };
        if let Some(val) = call_res {
            Ok((val, ret_rty))
        } else {
            let mut b = self.builder()?;
            Ok((b.const_int(IntBits::I32, 0)?, ret_rty))
        }
    }

    fn promote_variadic_arg(
        &mut self,
        arg_node: HirNodeId,
        val: ValueId,
        arg_rty: ResolvedTypeId,
    ) -> Result<ValueId> {
        let mty = self.parent.module.func(self.fid).value_ty(val);
        match *self.parent.module.ty(mty) {
            MirType::Int(_) => {
                let (prom_mty, prom_signed, _) =
                    self.promoted_int_mir_type_for_expr(Some(arg_node), arg_rty)?;
                self.coerce_to_mir(val, arg_rty, prom_mty, prom_signed)
            }
            MirType::Float(FloatKind::F32) => {
                let f64_ty = self.parent.module.ty_float(FloatKind::F64)?;
                let mut b = self.builder()?;
                b.cast(CastOp::FpExt, val, f64_ty)
            }
            _ => Ok(val),
        }
    }

    fn coerce(
        &mut self,
        val: ValueId,
        resolved_from: ResolvedTypeId,
        resolved_to: ResolvedTypeId,
    ) -> Result<ValueId> {
        let lowered_to = self.parent.lower_type(resolved_to)?;
        let from_signed = self.is_signed_type(resolved_from);
        let to_signed = self.is_signed_type(resolved_to);
        self.coerce_mir_raw(val, from_signed, lowered_to, to_signed)
    }

    fn convert_to_index_i64(&mut self, val: ValueId, rty: ResolvedTypeId) -> Result<ValueId> {
        let mty = self.parent.module.func(self.fid).value_ty(val);
        let i64_ty = self.parent.module.ty_i64()?;
        if mty == i64_ty {
            return Ok(val);
        }
        let op = if self.is_signed_type(rty) {
            CastOp::SExt
        } else {
            CastOp::ZExt
        };
        let mut b = self.builder()?;
        b.cast(op, val, i64_ty)
    }

    fn pointee_type(&self, rty: ResolvedTypeId) -> Option<ResolvedTypeId> {
        match self
            .parent
            .resolved
            .ty(self.parent.resolved.unqualified(rty))
        {
            ResolvedType::Pointer(inner) | ResolvedType::Array { element: inner, .. } => {
                Some(*inner)
            }
            _ => None,
        }
    }

    fn is_signed_type(&self, rty: ResolvedTypeId) -> bool {
        match *self
            .parent
            .resolved
            .ty(self.parent.resolved.unqualified(rty))
        {
            ResolvedType::Int { signed, .. } => signed,
            ResolvedType::Enum(eid) => self.parent.resolved.enum_underlying(eid).0,
            _ => false,
        }
    }

    fn coerce_to_mir(
        &mut self,
        val: ValueId,
        resolved_from: ResolvedTypeId,
        lowered_to: MirTypeId,
        to_signed: bool,
    ) -> Result<ValueId> {
        let from_signed = self.is_signed_type(resolved_from);
        self.coerce_mir_raw(val, from_signed, lowered_to, to_signed)
    }

    fn coerce_from_mir(
        &mut self,
        val: ValueId,
        from_signed: bool,
        resolved_to: ResolvedTypeId,
    ) -> Result<ValueId> {
        let lowered_to = self.parent.lower_type(resolved_to)?;
        let to_signed = self.is_signed_type(resolved_to);
        self.coerce_mir_raw(val, from_signed, lowered_to, to_signed)
    }

    fn coerce_mir_raw(
        &mut self,
        val: ValueId,
        from_signed: bool,
        lowered_to: MirTypeId,
        to_signed: bool,
    ) -> Result<ValueId> {
        let lowered_from = self.parent.module.func(self.fid).value_ty(val);
        if lowered_from == lowered_to {
            return Ok(val);
        }
        let from_kind = self.parent.module.ty(lowered_from).clone();
        let to_kind = self.parent.module.ty(lowered_to).clone();
        match (&from_kind, &to_kind) {
            (_, MirType::Int(IntBits::I1)) => {
                let mut b = self.builder()?;
                match *b.module().ty(lowered_from) {
                    MirType::Int(bits) => {
                        let z = b.const_int(bits, 0)?;
                        b.cmp(CmpOp::Ne, val, z)
                    }
                    MirType::Float(kind) => {
                        let zero = match kind {
                            FloatKind::F32 => ConstValue::Float32(0),
                            FloatKind::F64 => ConstValue::Float64(0),
                            FloatKind::F128 => ConstValue::Float128(0),
                        };
                        let z = b.const_val(zero)?;
                        b.cmp(CmpOp::FUNe, val, z)
                    }
                    MirType::Ptr => {
                        let null = b.const_val(ConstValue::NullPtr)?;
                        b.cmp(CmpOp::Ne, val, null)
                    }
                    _ => Err(Error::Bridge(
                        "cannot convert non-scalar MIR value to `i1`".to_string(),
                    )),
                }
            }
            (MirType::Int(a), MirType::Int(b)) => {
                let op = if b.bits() < a.bits() {
                    CastOp::Trunc
                } else if from_signed {
                    CastOp::SExt
                } else {
                    CastOp::ZExt
                };
                let mut bld = self.builder()?;
                bld.cast(op, val, lowered_to)
            }
            (MirType::Float(a), MirType::Float(b)) => {
                let op = if b.bits() < a.bits() {
                    CastOp::FpTrunc
                } else {
                    CastOp::FpExt
                };
                let mut bld = self.builder()?;
                bld.cast(op, val, lowered_to)
            }
            (MirType::Int(_), MirType::Float(_)) => {
                let op = if from_signed {
                    CastOp::SiToFp
                } else {
                    CastOp::UiToFp
                };
                let mut bld = self.builder()?;
                bld.cast(op, val, lowered_to)
            }
            (MirType::Float(_), MirType::Int(_)) => {
                let op = if to_signed {
                    CastOp::FpToSi
                } else {
                    CastOp::FpToUi
                };
                let mut bld = self.builder()?;
                bld.cast(op, val, lowered_to)
            }
            (MirType::Ptr, MirType::Int(_)) => {
                let mut bld = self.builder()?;
                bld.cast(CastOp::PtrToInt, val, lowered_to)
            }
            (MirType::Int(src_bits), MirType::Ptr) => {
                let ptr_bits = self
                    .parent
                    .options
                    .data_layout
                    .map_or(IntBits::I64, crate::layout::DataLayout::pointer_int_bits);
                let val = if from_signed && src_bits.bits() < ptr_bits.bits() {
                    let ptr_int_ty = self.parent.module.ty_int(ptr_bits)?;
                    let mut bld = self.builder()?;
                    bld.cast(CastOp::SExt, val, ptr_int_ty)?
                } else {
                    val
                };
                let mut bld = self.builder()?;
                bld.cast(CastOp::IntToPtr, val, lowered_to)
            }
            _ => Err(Error::Bridge(format!(
                "cannot coerce incompatible MIR types `{from_kind:?}` to `{to_kind:?}`"
            ))),
        }
    }

    fn promoted_int_mir_type_for_expr(
        &mut self,
        expr: Option<HirNodeId>,
        rty: ResolvedTypeId,
    ) -> Result<(MirTypeId, bool, bool)> {
        let (w, signed) = self.parent.promoted_int_spec(expr, rty);
        Ok((
            self.parent.module.ty_int(int_bits_from_width(w))?,
            signed,
            false,
        ))
    }

    fn common_arith_mir_type_for_exprs(
        &mut self,
        lhs_expr: Option<HirNodeId>,
        lhs: ResolvedTypeId,
        rhs_expr: Option<HirNodeId>,
        rhs: ResolvedTypeId,
    ) -> Result<(MirTypeId, bool, bool)> {
        let lu = self.parent.resolved.unqualified(lhs);
        let ru = self.parent.resolved.unqualified(rhs);
        let is_ptr_like = |r: ResolvedTypeId| {
            matches!(
                self.parent.resolved.ty(r),
                ResolvedType::Pointer(_)
                    | ResolvedType::Array { .. }
                    | ResolvedType::Function { .. }
            )
        };
        if is_ptr_like(lu) || is_ptr_like(ru) {
            return Ok((self.parent.module.ty_ptr()?, false, false));
        }
        match (self.parent.resolved.ty(lu), self.parent.resolved.ty(ru)) {
            (ResolvedType::Float { bits: a }, ResolvedType::Float { bits: b }) => {
                let pick = if a >= b { lu } else { ru };
                Ok((self.parent.lower_type(pick)?, true, true))
            }
            (ResolvedType::Float { .. }, _) => Ok((self.parent.lower_type(lu)?, true, true)),
            (_, ResolvedType::Float { .. }) => Ok((self.parent.lower_type(ru)?, true, true)),
            _ => {
                let (lm, ls, _) = self.promoted_int_mir_type_for_expr(lhs_expr, lu)?;
                let (rm, rs, _) = self.promoted_int_mir_type_for_expr(rhs_expr, ru)?;
                let lw = self.parent.module.ty(lm).int_bits().bits();
                let rw = self.parent.module.ty(rm).int_bits().bits();
                match lw.cmp(&rw) {
                    core::cmp::Ordering::Greater => Ok((lm, ls, false)),
                    core::cmp::Ordering::Less => Ok((rm, rs, false)),
                    core::cmp::Ordering::Equal => Ok((lm, ls && rs, false)),
                }
            }
        }
    }
}

fn map_cmp_op_flags(op: BinaryOp, is_float: bool, is_signed: bool) -> CmpOp {
    match op {
        BinaryOp::Ne => {
            if is_float {
                CmpOp::FUNe
            } else {
                CmpOp::Ne
            }
        }
        BinaryOp::Lt => {
            if is_float {
                CmpOp::FOLt
            } else if is_signed {
                CmpOp::SLt
            } else {
                CmpOp::ULt
            }
        }
        BinaryOp::Le => {
            if is_float {
                CmpOp::FOLe
            } else if is_signed {
                CmpOp::SLe
            } else {
                CmpOp::ULe
            }
        }
        BinaryOp::Gt => {
            if is_float {
                CmpOp::FOGt
            } else if is_signed {
                CmpOp::SGt
            } else {
                CmpOp::UGt
            }
        }
        BinaryOp::Ge => {
            if is_float {
                CmpOp::FOGe
            } else if is_signed {
                CmpOp::SGe
            } else {
                CmpOp::UGe
            }
        }
        _ => {
            if is_float {
                CmpOp::FOEq
            } else {
                CmpOp::Eq
            }
        }
    }
}

fn string_matches_array_elem(
    hir: &HirContext,
    resolved: &ResolvedHir,
    str_node: HirNodeId,
    element: ResolvedTypeId,
) -> bool {
    let (expected_signed, expected_width) = match hir.string_literal_encoding(str_node) {
        StringEncoding::Narrow | StringEncoding::Utf8 => (None, IntWidth::W8),
        StringEncoding::Utf16 => (Some(false), IntWidth::W16),
        StringEncoding::Utf32 => (Some(false), IntWidth::W32),
        StringEncoding::Wide => hir.wchar_type().map_or_else(
            || (Some(true), resolved.int_width()),
            |(s, w, _)| (Some(s), w),
        ),
    };
    matches!(
        resolved.ty(resolved.unqualified(element)),
        ResolvedType::Int { signed, width }
            if *width == expected_width
                && expected_signed.is_none_or(|exp_s| *signed == exp_s)
    )
}

fn unwrap_generic_node(hir: &HirContext, resolved: &ResolvedHir, mut id: HirNodeId) -> HirNodeId {
    while let HirNode::GenericSelection { associations, .. } = hir.node(id) {
        let Some(idx) = resolved.generic_selection(id) else {
            break;
        };
        let Some(assoc) = associations.get(idx) else {
            break;
        };
        id = assoc.expr;
    }
    id
}

fn unwrap_char_array_string(
    hir: &HirContext,
    resolved: &ResolvedHir,
    init: &HirInit,
    array_rty: ResolvedTypeId,
) -> Option<(HirNodeId, HirSymbol, Option<u64>)> {
    let ResolvedType::Array { element, length } = *resolved.ty(array_rty) else {
        return None;
    };
    let expr = match init {
        HirInit::Expr(e) => *e,
        HirInit::List(entries) if entries.len() == 1 && entries.index(0).designators.is_empty() => {
            match entries.index(0).value {
                HirInit::Expr(e) => e,
                HirInit::List(_) => return None,
            }
        }
        HirInit::List(_) => return None,
    };
    let expr = unwrap_generic_node(hir, resolved, expr);
    match hir.node(expr) {
        HirNode::StringLiteral(sym) if string_matches_array_elem(hir, resolved, expr, element) => {
            Some((expr, *sym, length))
        }
        _ => None,
    }
}

fn is_braceless_subaggregate(
    hir: &HirContext,
    resolved: &ResolvedHir,
    target_rty: ResolvedTypeId,
    val: &HirInit,
) -> bool {
    let HirInit::Expr(e) = val else {
        return false;
    };
    let u = resolved.unqualified(target_rty);
    match resolved.ty(u) {
        ResolvedType::Array { element, .. } => {
            // A string literal initializes a matching character array directly, not via brace elision.
            let e = unwrap_generic_node(hir, resolved, *e);
            !(matches!(hir.node(e), HirNode::StringLiteral(_))
                && string_matches_array_elem(hir, resolved, e, *element))
        }
        ResolvedType::Record(_) => {
            // Only elide braces when the expression does not already have the same record type.
            let expr_rty = resolved.node_type(*e).map(|t| resolved.unqualified(t));
            expr_rty != Some(u)
        }
        _ => false,
    }
}

fn is_zero_init_brace_elided(
    hir: &HirContext,
    resolved: &ResolvedHir,
    target_rty: ResolvedTypeId,
    val: &HirInit,
) -> bool {
    let HirInit::Expr(expr) = val else {
        return false;
    };
    let mut visiting = HashSet::default();
    let mut memo = HashMap::default();
    is_zero_init_brace_elided_inner(hir, resolved, target_rty, *expr, &mut visiting, &mut memo)
}

fn is_zero_init_brace_elided_inner(
    hir: &HirContext,
    resolved: &ResolvedHir,
    target_rty: ResolvedTypeId,
    expr: HirNodeId,
    visiting: &mut HashSet<RecordDefId>,
    memo: &mut HashMap<RecordDefId, bool>,
) -> bool {
    let u = resolved.unqualified(target_rty);
    match *resolved.ty(u) {
        ResolvedType::Array { element, length } => {
            let e = unwrap_generic_node(hir, resolved, expr);
            if matches!(hir.node(e), HirNode::StringLiteral(_))
                && string_matches_array_elem(hir, resolved, e, element)
            {
                return false;
            }
            if length == Some(0) {
                return true;
            }
            is_zero_init_brace_elided_inner(hir, resolved, element, expr, visiting, memo)
        }
        ResolvedType::Record(rec_id) => {
            if let Some(&cached) = memo.get(&rec_id) {
                return cached;
            }
            let expr_rty = resolved.node_type(expr).map(|t| resolved.unqualified(t));
            if expr_rty == Some(u) {
                memo.insert(rec_id, false);
                return false;
            }
            let rec = resolved.record(rec_id);
            if !rec.complete || !visiting.insert(rec_id) {
                return false;
            }
            let res = match rec.kind {
                RecordKind::Struct => {
                    let mut all_zero = true;
                    for f in &rec.fields {
                        if !field_is_initable(resolved, f) {
                            continue;
                        }
                        if !is_zero_init_brace_elided_inner(
                            hir, resolved, f.ty, expr, visiting, memo,
                        ) {
                            all_zero = false;
                            break;
                        }
                    }
                    all_zero
                }
                RecordKind::Union => match first_named_union_field(resolved, &rec.fields) {
                    None => true,
                    Some(idx) => is_zero_init_brace_elided_inner(
                        hir,
                        resolved,
                        rec.fields.index(idx).ty,
                        expr,
                        visiting,
                        memo,
                    ),
                },
            };
            let _ = visiting.remove(&rec_id);
            memo.insert(rec_id, res);
            res
        }
        _ => false,
    }
}

fn type_has_no_initable_members(resolved: &ResolvedHir, target_rty: ResolvedTypeId) -> bool {
    let mut visiting = HashSet::default();
    let mut memo = HashMap::default();
    type_has_no_initable_members_inner(resolved, target_rty, &mut visiting, &mut memo)
}

fn type_has_no_initable_members_inner(
    resolved: &ResolvedHir,
    target_rty: ResolvedTypeId,
    visiting: &mut HashSet<RecordDefId>,
    memo: &mut HashMap<RecordDefId, bool>,
) -> bool {
    let u = resolved.unqualified(target_rty);
    match *resolved.ty(u) {
        ResolvedType::Array { element, length } => {
            length == Some(0)
                || type_has_no_initable_members_inner(resolved, element, visiting, memo)
        }
        ResolvedType::Record(rec_id) => {
            if let Some(&cached) = memo.get(&rec_id) {
                return cached;
            }
            let rec = resolved.record(rec_id);
            if !rec.complete || !visiting.insert(rec_id) {
                return false;
            }
            let mut all_empty = true;
            for f in &rec.fields {
                if !field_is_initable(resolved, f) {
                    continue;
                }
                if !type_has_no_initable_members_inner(resolved, f.ty, visiting, memo) {
                    all_empty = false;
                    break;
                }
            }
            let _ = visiting.remove(&rec_id);
            memo.insert(rec_id, all_empty);
            all_empty
        }
        _ => false,
    }
}

fn unwrap_scalar_init_expr(init: &HirInit) -> Option<HirNodeId> {
    match init {
        HirInit::Expr(e) => Some(*e),
        HirInit::List(entries) => entries
            .first()
            .and_then(|e| unwrap_scalar_init_expr(&e.value)),
    }
}

#[expect(
    clippy::cast_sign_loss,
    reason = "two's-complement truncation and sign-extension for C constant integer casts"
)]
fn apply_int_cast(raw: i128, width: IntWidth, signed: bool) -> i128 {
    let bits = int_bits_from_width(width);
    let masked = bits.trunc(raw as u128);
    if signed {
        bits.sext(masked)
    } else {
        i128::try_from(masked).unwrap_or(raw)
    }
}

fn apply_resolved_int_cast(resolved: &ResolvedHir, raw: i128, dst: ResolvedTypeId) -> i128 {
    match *resolved.ty(resolved.unqualified(dst)) {
        ResolvedType::Bool => i128::from(raw != 0),
        ResolvedType::Enum(eid) => {
            let (signed, width) = resolved.enum_underlying(eid);
            apply_int_cast(raw, width, signed)
        }
        ResolvedType::Int { signed, width } => apply_int_cast(raw, width, signed),
        _ => raw,
    }
}

pub(crate) fn bridge_req<T>(opt: Option<T>, msg: &str) -> Result<T> {
    opt.ok_or_else(|| Error::Bridge(msg.to_string()))
}

pub(crate) fn resolved_func_sig(
    resolved: &ResolvedHir,
    rty: ResolvedTypeId,
) -> (&[ResolvedTypeId], ResolvedTypeId, bool) {
    let unqual = resolved.unqualified(rty);
    match resolved.ty(unqual) {
        ResolvedType::Function {
            params,
            ret,
            variadic,
            ..
        } => (params.as_slice(), *ret, *variadic),
        _ => (&[], unqual, false),
    }
}

fn find_field_designator_step(
    resolved: &ResolvedHir,
    rec_id: RecordDefId,
    designators: &[Designator],
) -> Option<(usize, bool)> {
    let Designator::Field(fname) = designators.first()? else {
        return None;
    };
    let mut visited = HashSet::default();
    find_named_field_step(resolved, rec_id, *fname, &mut visited)
}

fn find_named_field_step(
    resolved: &ResolvedHir,
    rec_id: RecordDefId,
    fname: HirSymbol,
    visited: &mut HashSet<RecordDefId>,
) -> Option<(usize, bool)> {
    if !visited.insert(rec_id) {
        return None;
    }
    let fields = &resolved.record(rec_id).fields;
    if let Some(idx) = fields.iter().position(|f| f.name == Some(fname)) {
        return Some((idx, false));
    }
    for (idx, field) in fields.iter().enumerate() {
        if field.name.is_none()
            && field.bit_width.is_none()
            && let ResolvedType::Record(sub_rec_id) = *resolved.ty(resolved.unqualified(field.ty))
            && find_named_field_step(resolved, sub_rec_id, fname, visited).is_some()
        {
            return Some((idx, true));
        }
    }
    None
}

fn field_is_initable(resolved: &ResolvedHir, field: &stratum_hir::ResolvedField) -> bool {
    let mut visited = HashSet::default();
    field_is_initable_inner(resolved, field, &mut visited)
}

fn field_is_initable_inner(
    resolved: &ResolvedHir,
    field: &stratum_hir::ResolvedField,
    visited: &mut HashSet<RecordDefId>,
) -> bool {
    if field.name.is_some() {
        return true;
    }
    if field.bit_width.is_some() {
        return false;
    }
    if let ResolvedType::Record(sub_id) = *resolved.ty(resolved.unqualified(field.ty)) {
        let rec = resolved.record(sub_id);
        if !rec.complete || !visited.insert(sub_id) {
            return false;
        }
        return rec
            .fields
            .iter()
            .any(|f| field_is_initable_inner(resolved, f, visited));
    }
    false
}

fn mir_compound_binop(bop: BinaryOp, is_float: bool, is_signed: bool) -> Result<BinOp> {
    match bop {
        BinaryOp::Add => Ok(if is_float { BinOp::FAdd } else { BinOp::Add }),
        BinaryOp::Sub => Ok(if is_float { BinOp::FSub } else { BinOp::Sub }),
        BinaryOp::Mul => Ok(if is_float { BinOp::FMul } else { BinOp::Mul }),
        BinaryOp::Div => Ok(if is_float {
            BinOp::FDiv
        } else if is_signed {
            BinOp::SDiv
        } else {
            BinOp::UDiv
        }),
        BinaryOp::Rem => Ok(if is_signed { BinOp::SRem } else { BinOp::URem }),
        BinaryOp::BitAnd => Ok(BinOp::And),
        BinaryOp::BitOr => Ok(BinOp::Or),
        BinaryOp::BitXor => Ok(BinOp::Xor),
        BinaryOp::Shl => Ok(BinOp::Shl),
        BinaryOp::Shr => Ok(if is_signed { BinOp::AShr } else { BinOp::LShr }),
        BinaryOp::Eq
        | BinaryOp::Ne
        | BinaryOp::Lt
        | BinaryOp::Le
        | BinaryOp::Gt
        | BinaryOp::Ge
        | BinaryOp::LogicalAnd
        | BinaryOp::LogicalOr => Err(Error::Bridge(format!(
            "unsupported compound assignment operator `{}`",
            bop.symbol()
        ))),
    }
}

fn first_named_union_field(
    resolved: &ResolvedHir,
    fields: &[stratum_hir::ResolvedField],
) -> Option<usize> {
    fields.iter().position(|f| field_is_initable(resolved, f))
}

const fn int_bits_from_width(w: IntWidth) -> IntBits {
    match w {
        IntWidth::W8 => IntBits::I8,
        IntWidth::W16 => IntBits::I16,
        IntWidth::W32 => IntBits::I32,
        IntWidth::W64 => IntBits::I64,
    }
}

const fn linkage_from_flags(flags: DeclFlags) -> Linkage {
    if matches!(flags.storage, Some(StorageClass::Static)) || flags.is_constexpr() {
        Linkage::Internal
    } else {
        Linkage::External
    }
}

const fn apply_decl_flags_to_func(flags: DeclFlags, attrs: &mut FuncAttrs) {
    if flags.inline {
        attrs.inline = InlineHint::Hint;
    }
    if flags.noreturn {
        attrs.noreturn = true;
    }
}

const fn merge_qualifiers(a: Qualifiers, b: Qualifiers) -> Qualifiers {
    Qualifiers {
        is_const: a.is_const || b.is_const,
        is_volatile: a.is_volatile || b.is_volatile,
        is_restrict: a.is_restrict || b.is_restrict,
        is_atomic: a.is_atomic || b.is_atomic,
    }
}

fn parse_float_const(text: &str, ty: &MirType) -> Result<ConstValue> {
    match ty {
        MirType::Float(FloatKind::F32) => Ok(ConstValue::f32(parse_c_float_f32(text)?)),
        MirType::Float(FloatKind::F128) => Ok(ConstValue::Float128(parse_c_float_f128(text)?)),
        _ => Ok(ConstValue::f64(parse_c_float_f64(text)?)),
    }
}

fn parse_c_float_f128(text: &str) -> Result<u128> {
    stratum_hir::float_lit::parse_c_float_f128_bits(text)
        .ok_or_else(|| Error::Bridge(format!("invalid floating-point literal `{text}`")))
}

fn parse_c_float_f64(text: &str) -> Result<f64> {
    stratum_hir::float_lit::parse_c_float_f64(text)
        .ok_or_else(|| Error::Bridge(format!("invalid floating-point literal `{text}`")))
}

fn parse_c_float_f32(text: &str) -> Result<f32> {
    stratum_hir::float_lit::parse_c_float_f32(text)
        .ok_or_else(|| Error::Bridge(format!("invalid floating-point literal `{text}`")))
}

/// Returns `true` if `ty` has size 0 under every valid target [`crate::layout::DataLayout`].
fn mir_type_is_zero_sized(module: &MirModule, ty: MirTypeId) -> bool {
    fn walk(module: &MirModule, ty: MirTypeId, memo: &mut HashMap<MirTypeId, bool>) -> bool {
        if let Some(&cached) = memo.get(&ty) {
            return cached;
        }
        let res = match module.ty(ty) {
            MirType::Void | MirType::Func { .. } => true,
            MirType::Ptr | MirType::Int(_) | MirType::Float(_) => false,
            MirType::Vector { elem, lanes } => *lanes == 0 || walk(module, *elem, memo),
            MirType::Array { elem, len } => *len == 0 || walk(module, *elem, memo),
            MirType::Struct { fields, .. } => {
                let mut all_zero = true;
                for f in fields {
                    let zero = match f.bit_width {
                        Some(0) => true,
                        Some(_) => false,
                        None => walk(module, f.ty, memo),
                    };
                    if !zero {
                        all_zero = false;
                        break;
                    }
                }
                all_zero
            }
            MirType::Union { fields, .. } => {
                let mut all_zero = true;
                for f in fields {
                    let zero = match (f.name, f.bit_width) {
                        (None, Some(0)) => true,
                        (None, Some(_)) => false,
                        _ => walk(module, f.ty, memo),
                    };
                    if !zero {
                        all_zero = false;
                        break;
                    }
                }
                all_zero
            }
        };
        memo.insert(ty, res);
        res
    }
    walk(module, ty, &mut HashMap::default())
}

fn mir_array_len(module: &MirModule, mty: MirTypeId) -> Option<u64> {
    match *module.ty(mty) {
        MirType::Array { len, .. } => Some(len),
        _ => None,
    }
}

fn ensure_not_fam_init(length: Option<u64>, mir_len: Option<u64>, non_empty: bool) -> Result<()> {
    if length.is_none() && mir_len == Some(0) && non_empty {
        return Err(Error::Unsupported(
            "non-empty initializer for flexible array member".to_string(),
        ));
    }
    Ok(())
}

fn eval_outcome_bool(outcome: &crate::const_eval::EvalOutcome) -> Option<bool> {
    match outcome {
        crate::const_eval::EvalOutcome::Value(ConstValue::Int { value, .. }) => Some(*value != 0),
        _ => None,
    }
}

fn eval_outcome_f128(outcome: &crate::const_eval::EvalOutcome) -> Option<u128> {
    match outcome {
        crate::const_eval::EvalOutcome::Value(ConstValue::Float128(res)) => Some(*res),
        _ => None,
    }
}

fn struct_field_byte_span(
    dl: crate::layout::DataLayout,
    module: &MirModule,
    mty: MirTypeId,
    idx: usize,
    mir_f: &StructField,
) -> Option<(u64, u64)> {
    if mir_f.bit_width.is_some() {
        let bf = dl.bitfield_layout(module, mty, idx)?;
        if bf.bit_width == 0 {
            return None;
        }
        let byte_start = bf.unit_offset + u64::from(bf.bit_offset / 8);
        let byte_end = bf.unit_offset + u64::from((bf.bit_offset + bf.bit_width).div_ceil(8));
        Some((byte_start, byte_end))
    } else {
        let off = dl.field_offset(module, mty, idx)?;
        let fsz = dl.checked_size_of(module, mir_f.ty)?;
        Some((off, off.saturating_add(fsz)))
    }
}

#[expect(
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    reason = "constant conversion intentionally projects integers to MIR scalar representations"
)]
fn const_from_i128(v: i128, ty: &MirType, mty: MirTypeId) -> ConstValue {
    match ty {
        MirType::Int(IntBits::I1) => ConstValue::bool(v != 0),
        MirType::Int(bits) => ConstValue::int(*bits, v as u128),
        MirType::Float(FloatKind::F32) => ConstValue::f32(v as f32),
        MirType::Float(FloatKind::F64) => ConstValue::f64(v as f64),
        MirType::Float(FloatKind::F128) => {
            ConstValue::Float128(crate::const_eval::i128_to_f128_bits(v))
        }
        _ => ConstValue::Zero(mty),
    }
}

fn const_from_f128_bits(bits: u128, ty: &MirType, mty: MirTypeId) -> ConstValue {
    match ty {
        MirType::Float(FloatKind::F32) => {
            ConstValue::f32(crate::const_eval::f128_bits_to_f32(bits))
        }
        MirType::Float(FloatKind::F64) => ConstValue::f64(f128_bits_to_f64(bits)),
        MirType::Float(FloatKind::F128) => ConstValue::Float128(bits),
        MirType::Int(IntBits::I1) => ConstValue::bool((bits & !(1_u128 << 127)) != 0),
        MirType::Int(dst) => {
            let raw = crate::const_eval::f128_to_signed_bits(bits, IntBits::I128);
            ConstValue::int(*dst, raw)
        }
        _ => ConstValue::Zero(mty),
    }
}

fn type_contains_volatile(resolved: &ResolvedHir, ty: ResolvedTypeId) -> bool {
    fn walk(
        resolved: &ResolvedHir,
        ty: ResolvedTypeId,
        visited: &mut HashSet<RecordDefId>,
    ) -> bool {
        if resolved.effective_qualifiers(ty).is_volatile {
            return true;
        }
        let unqual = resolved.unqualified(ty);
        match resolved.ty(unqual) {
            ResolvedType::Array { element, .. } => walk(resolved, *element, visited),
            ResolvedType::Record(rec_id) => {
                if !visited.insert(*rec_id) {
                    return false;
                }
                resolved
                    .record(*rec_id)
                    .fields
                    .iter()
                    .any(|f| walk(resolved, f.ty, visited))
            }
            _ => false,
        }
    }
    walk(resolved, ty, &mut HashSet::default())
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "constant float conversion truncates to target scalar representation"
)]
fn const_from_f64(v: f64, ty: &MirType, mty: MirTypeId) -> ConstValue {
    match ty {
        MirType::Float(FloatKind::F32) => ConstValue::f32(v as f32),
        MirType::Float(FloatKind::F64) => ConstValue::f64(v),
        MirType::Float(FloatKind::F128) => ConstValue::Float128(f64_to_f128_bits(v)),
        MirType::Int(IntBits::I1) => ConstValue::bool(v != 0.0),
        MirType::Int(bits) => ConstValue::int(*bits, (v as i128) as u128),
        _ => ConstValue::Zero(mty),
    }
}

/// Converts a finite/zero/NaN/infinite `f64` into its exact IEEE-754 binary128 bit pattern.
#[must_use]
#[expect(
    clippy::cast_possible_truncation,
    reason = "f64 mantissa fits in 52 bits so casting frac to u64 is lossless"
)]
pub(crate) fn f64_to_f128_bits(v: f64) -> u128 {
    let bits = v.to_bits();
    let sign = u128::from((bits >> 63) & 1) << 127;
    let exp = (bits >> 52) & 0x7ff;
    let frac = u128::from(bits & 0x000f_ffff_ffff_ffff);
    if exp == 0 {
        if frac == 0 {
            return sign;
        }
        // Normalize subnormal f64 into normal f128 (shift leading 1 to bit 52).
        let shift = (frac as u64).leading_zeros() - 11;
        let norm_frac = (frac << shift) & 0x000f_ffff_ffff_ffff;
        let new_exp = 16383_u128 - 1022 - u128::from(shift);
        return sign | (new_exp << 112) | (norm_frac << 60);
    }
    if exp == 0x7ff {
        if frac == 0 {
            return sign | (0x7fff_u128 << 112);
        }
        return sign | (0x7fff_u128 << 112) | (1_u128 << 111) | (frac << 60);
    }
    let new_exp = u128::from(exp) + (16383 - 1023);
    sign | (new_exp << 112) | (frac << 60)
}

/// Converts an IEEE-754 binary128 bit pattern down to `f64` using round-to-nearest-even.
#[must_use]
#[expect(
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    reason = "IEEE-754 bit-level narrowing checks exponent range before shifts and masking"
)]
pub(crate) fn f128_bits_to_f64(bits: u128) -> f64 {
    let sign = ((bits >> 127) as u64) << 63;
    let exp = ((bits >> 112) & 0x7fff) as i32;
    let frac = bits & ((1_u128 << 112) - 1);
    if exp == 0 {
        return f64::from_bits(sign);
    }
    if exp == 0x7fff {
        if frac == 0 {
            return f64::from_bits(sign | (0x7ff_u64 << 52));
        }
        let f64_frac = ((frac >> 60) as u64) | (1_u64 << 51);
        return f64::from_bits(sign | (0x7ff_u64 << 52) | f64_frac);
    }
    let unbiased = exp - 16383;
    let f64_exp = unbiased + 1023;
    if f64_exp >= 0x7ff {
        return f64::from_bits(sign | (0x7ff_u64 << 52));
    }
    if f64_exp <= 0 {
        if f64_exp < -52 {
            return f64::from_bits(sign);
        }
        let sig = (1_u128 << 112) | frac;
        let rshift = (61 - f64_exp) as u32;
        let q = (sig >> rshift) as u64;
        let rem = sig & ((1_u128 << rshift) - 1);
        let half = 1_u128 << (rshift - 1);
        let round_up = rem > half || (rem == half && (q & 1) != 0);
        return f64::from_bits(sign | (q + u64::from(round_up)));
    }
    let q = (frac >> 60) as u64;
    let rem = frac & ((1_u128 << 60) - 1);
    let half = 1_u128 << 59;
    let round_up = rem > half || (rem == half && (q & 1) != 0);
    let base = ((f64_exp as u64) << 52) | q;
    f64::from_bits(sign | (base + u64::from(round_up)))
}

#[derive(Debug, Clone, Copy)]
enum ConstBinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    BitAnd,
    BitOr,
    BitXor,
    Shl,
    Shr,
}

#[expect(
    clippy::cast_sign_loss,
    reason = "unsigned C constant arithmetic operates on two's-complement bit patterns"
)]
fn eval_i128_binop(op: ConstBinOp, a: i128, b: i128, unsigned: bool, op_bits: u32) -> Option<i128> {
    let min_val = if op_bits >= 128 {
        i128::MIN
    } else {
        -(1_i128 << op_bits.saturating_sub(1))
    };
    match op {
        ConstBinOp::Add => Some(a.wrapping_add(b)),
        ConstBinOp::Sub => Some(a.wrapping_sub(b)),
        ConstBinOp::Mul => Some(a.wrapping_mul(b)),
        ConstBinOp::Div => {
            if b == 0 {
                None
            } else if unsigned {
                Some(((a as u128).wrapping_div(b as u128)).cast_signed())
            } else if b == -1 && a == min_val {
                None
            } else {
                Some(a.wrapping_div(b))
            }
        }
        ConstBinOp::Rem => {
            if b == 0 {
                None
            } else if unsigned {
                Some(((a as u128).wrapping_rem(b as u128)).cast_signed())
            } else if b == -1 && a == min_val {
                None
            } else {
                Some(a.wrapping_rem(b))
            }
        }
        ConstBinOp::Eq => Some(i128::from(a == b)),
        ConstBinOp::Ne => Some(i128::from(a != b)),
        ConstBinOp::Lt => Some(i128::from(if unsigned {
            (a as u128) < (b as u128)
        } else {
            a < b
        })),
        ConstBinOp::Le => Some(i128::from(if unsigned {
            (a as u128) <= (b as u128)
        } else {
            a <= b
        })),
        ConstBinOp::Gt => Some(i128::from(if unsigned {
            (a as u128) > (b as u128)
        } else {
            a > b
        })),
        ConstBinOp::Ge => Some(i128::from(if unsigned {
            (a as u128) >= (b as u128)
        } else {
            a >= b
        })),
        ConstBinOp::BitAnd => Some(a & b),
        ConstBinOp::BitOr => Some(a | b),
        ConstBinOp::BitXor => Some(a ^ b),
        ConstBinOp::Shl => {
            let s = u32::try_from(b).ok()?;
            if s >= op_bits {
                return None;
            }
            Some(a.wrapping_shl(s))
        }
        ConstBinOp::Shr => {
            let s = u32::try_from(b).ok()?;
            if s >= op_bits {
                return None;
            }
            Some(if unsigned {
                ((a as u128).wrapping_shr(s)).cast_signed()
            } else {
                a.wrapping_shr(s)
            })
        }
    }
}

/// Returns `true` iff `cv` is bit-identical to `ConstValue::Zero` for its type (no `-0.0`,
/// `Undef`, or symbol addresses).
fn is_const_all_zero(cv: &ConstValue) -> bool {
    let mut stack = vec![cv];
    while let Some(cur) = stack.pop() {
        match cur {
            ConstValue::Int { value, .. } => {
                if *value != 0 {
                    return false;
                }
            }
            ConstValue::Float32(bits) => {
                if *bits != 0 {
                    return false;
                }
            }
            ConstValue::Float64(bits) => {
                if *bits != 0 {
                    return false;
                }
            }
            ConstValue::Float128(bits) => {
                if *bits != 0 {
                    return false;
                }
            }
            ConstValue::NullPtr | ConstValue::Zero(_) => {}
            ConstValue::Undef(_) | ConstValue::FuncAddr(_) | ConstValue::GlobalAddr { .. } => {
                return false;
            }
            ConstValue::Bytes(bytes) => {
                if bytes.iter().any(|&b| b != 0) {
                    return false;
                }
            }
            ConstValue::Aggregate { elements, .. } => {
                for elem in elements {
                    stack.push(elem);
                }
            }
            ConstValue::Union { value, .. } => {
                stack.push(value);
            }
        }
    }
    true
}

fn mir_type_element_count_exceeds(module: &MirModule, root_ty: MirTypeId, limit: usize) -> bool {
    let mut stack: Vec<(MirTypeId, usize)> = vec![(root_ty, 1)];
    let mut total = 0_usize;
    while let Some((ty, mult)) = stack.pop() {
        total = total.saturating_add(mult);
        if total > limit {
            return true;
        }
        match module.ty(ty) {
            MirType::Array { elem, len } => {
                if *len > limit as u64 {
                    return true;
                }
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "*len <= limit fits in usize"
                )]
                let count = *len as usize;
                if count > 0 {
                    let next = mult.saturating_mul(count);
                    if next > limit {
                        return true;
                    }
                    stack.push((*elem, next));
                }
            }
            MirType::Vector { elem, lanes } => {
                let count = usize::from(*lanes);
                if count > 0 {
                    let next = mult.saturating_mul(count);
                    if next > limit {
                        return true;
                    }
                    stack.push((*elem, next));
                }
            }
            MirType::Struct { fields, .. } if !fields.iter().any(|f| f.bit_width.is_some()) => {
                for field in fields {
                    stack.push((field.ty, mult));
                }
            }
            _ => {}
        }
    }
    false
}

fn const_value_needs_global_memcpy(module: &MirModule, mty: MirTypeId, val: &ConstValue) -> bool {
    if module.ty(mty).is_scalar() {
        return false;
    }
    let mut stack: Vec<&ConstValue> = vec![val];
    let mut total = 0_usize;
    while let Some(cur) = stack.pop() {
        total = total.saturating_add(1);
        if total > MAX_INLINE_CONSTEXPR_STORE_ELEMENTS {
            return true;
        }
        match cur {
            ConstValue::Bytes(bytes) => {
                total = total.saturating_add(bytes.len());
                if total > MAX_INLINE_CONSTEXPR_STORE_ELEMENTS {
                    return true;
                }
            }
            ConstValue::Zero(ty) | ConstValue::Undef(ty) => {
                if mir_type_element_count_exceeds(
                    module,
                    *ty,
                    MAX_INLINE_CONSTEXPR_STORE_ELEMENTS.saturating_sub(total),
                ) {
                    return true;
                }
            }
            ConstValue::Aggregate { elements, .. } => {
                for elem in elements {
                    stack.push(elem);
                }
            }
            ConstValue::Union { value, .. } => {
                stack.push(value);
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
#[expect(
    clippy::similar_names,
    reason = "MIR/HIR type pairings like rty/mty are standard in compiler lowering tests"
)]
mod tests {
    use super::*;
    use crate::const_eval::EvalOutcome;
    use crate::layout::DataLayout;
    use stratum_arena::Interner;
    use stratum_diagnostics::SourceMap;
    use stratum_hir::{Field, GenericAssociation, InitEntry, ResolvedField, resolve_with_layout};

    fn parse_c_hir(src: &str) -> HirContext {
        let mut sm = SourceMap::new();
        let file = sm.add_root("unit.c", src).unwrap();
        let mut interner = Interner::new();
        let lexed = stratum_c_lexer::lex(src, file, &mut interner).unwrap();
        let finalized = stratum_c_parser::finalize(&lexed.tokens, &mut interner);
        let parsed = stratum_c_parser::parse(&finalized.tokens, interner).unwrap();
        stratum_c_bridge::lower(&parsed.ast).unwrap().hir
    }

    fn parse_and_resolve(src: &str, dl: Option<DataLayout>) -> (HirContext, ResolvedHir) {
        let hir = parse_c_hir(src);
        let rl = dl.map(|d| d.hir_resolve_layout_for(&hir));
        let resolved = resolve_with_layout(&hir, rl).unwrap();
        (hir, resolved)
    }

    fn make_lowerer<'a>(
        hir: &'a HirContext,
        resolved: &'a ResolvedHir,
        dl: Option<DataLayout>,
    ) -> HirLowerer<'a> {
        let options = LowerOptions { data_layout: dl };
        HirLowerer {
            hir,
            resolved,
            module: match dl {
                Some(layout) => MirModule::with_data_layout(layout),
                None => MirModule::new(),
            },
            options,
            type_cache: HashMap::default(),
            record_cache: HashMap::default(),
            func_map: HashMap::default(),
            global_map: HashMap::default(),
            external_names: HashSet::default(),
            constexpr_values: HashMap::default(),
            string_globals: HashMap::default(),
            string_global_counter: 0,
            compound_literal_globals: HashMap::default(),
            compound_literal_counter: 0,
            static_local_counter: 0,
            internal_sym_counter: 0,
            materialized_const_elements: 0,
            materialized_const_bytes: 0,
        }
    }

    fn sym_named(hir: &HirContext, resolved: &ResolvedHir, name: &str) -> HirSymbolId {
        resolved
            .symbols()
            .find(|(_, s)| hir.resolve(s.name).ok() == Some(name))
            .unwrap()
            .0
    }

    fn record_tagged(hir: &HirContext, resolved: &ResolvedHir, tag: &str) -> RecordDefId {
        let mut idx = 0_u32;
        loop {
            let rid = RecordDefId::from_raw(idx);
            let rec = resolved.record(rid);
            if rec.tag.and_then(|s| hir.resolve(s).ok()) == Some(tag) {
                return rid;
            }
            idx += 1;
        }
    }

    fn node_matching(
        hir: &HirContext,
        mut pred: impl FnMut(HirNodeId, &HirNode) -> bool,
    ) -> HirNodeId {
        let mut idx = 0_u32;
        loop {
            let nid = HirNodeId::from_raw(idx);
            if pred(nid, hir.node(nid)) {
                return nid;
            }
            idx += 1;
        }
    }

    fn var_init_expr(hir: &HirContext, vname: &str) -> HirNodeId {
        let mut idx = 0_u32;
        loop {
            let nid = HirNodeId::from_raw(idx);
            if let HirNode::Var {
                name,
                init: Some(HirInit::Expr(e)),
                ..
            } = hir.node(nid)
                && hir.resolve(*name).ok() == Some(vname)
            {
                return *e;
            }
            idx += 1;
        }
    }

    fn rty_matching(
        resolved: &ResolvedHir,
        mut pred: impl FnMut(&ResolvedType) -> bool,
    ) -> ResolvedTypeId {
        let mut idx = 0_u32;
        loop {
            let tid = ResolvedTypeId::from_raw(idx);
            if pred(resolved.ty(tid)) {
                return tid;
            }
            idx += 1;
        }
    }

    fn peel_elem_or_self(resolved: &ResolvedHir, rty: ResolvedTypeId) -> ResolvedTypeId {
        match *resolved.ty(resolved.unqualified(rty)) {
            ResolvedType::Array { element, .. } | ResolvedType::Pointer(element) => element,
            _ => rty,
        }
    }

    fn cast_operand_or_self(hir: &HirContext, nid: HirNodeId) -> HirNodeId {
        match hir.node(nid) {
            HirNode::Cast { operand, .. } => *operand,
            _ => nid,
        }
    }

    fn collect_module_items(hir: &HirContext, nid: HirNodeId) -> Vec<HirNodeId> {
        match hir.node(nid) {
            HirNode::Module(items) => items.clone(),
            _ => Vec::new(),
        }
    }

    fn register_module_decls(lowerer: &mut HirLowerer<'_>, sp: Span) {
        let items = collect_module_items(lowerer.hir, lowerer.hir.root().unwrap());
        for item in items {
            match lowerer.hir.node(item) {
                HirNode::Function { name, flags, .. } => {
                    let sym = lowerer.resolved.resolution(item).unwrap();
                    let _ = lowerer
                        .ensure_func_declared(sym, *name, *flags, sp)
                        .unwrap();
                }
                HirNode::Var { name, flags, .. } => {
                    let sym = lowerer.resolved.resolution(item).unwrap();
                    let _ = lowerer
                        .ensure_global_declared(sym, *name, *flags, sp)
                        .unwrap();
                }
                _ => {}
            }
        }
    }

    fn make_hir_sparse(len: u32, entries: &[(HirNodeId, HirNode)], sp: Span) -> HirContext {
        let mut h = HirContext::new();
        for idx in 0..len {
            let nid = HirNodeId::from_raw(idx);
            let node = entries
                .iter()
                .find(|(id, _)| *id == nid)
                .map_or(HirNode::IntLiteral(0), |(_, n)| n.clone());
            let _ = h.alloc(node, sp).unwrap();
        }
        h
    }

    fn make_fn_lowerer<'a, 'b>(
        lowerer: &'a mut HirLowerer<'b>,
        fn_sym: HirSymbolId,
        fn_node: HirNodeId,
    ) -> FnLowerer<'a, 'b> {
        let fid = *lowerer.func_map.get(&fn_sym).unwrap();
        let span = lowerer.hir.span(fn_node);
        FnLowerer::new(lowerer, fid, fn_sym, fn_node, span).unwrap()
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises standalone MIR/const/float/binop helper edge cases in one cohesive unit test"
    )]
    fn unit_standalone_helpers_part1() {
        let dl = DataLayout::lp64();
        let mut module = MirModule::with_data_layout(dl);
        let void_ty = module.ty_void().unwrap();
        let i1_ty = module.ty_i1().unwrap();
        let i32_ty = module.ty_i32().unwrap();
        let ptr_ty = module.ty_ptr().unwrap();
        let fn_ty = module
            .intern_type(MirType::Func {
                params: Vec::new(),
                ret: void_ty,
                variadic: false,
            })
            .unwrap();
        let vec0_ty = module
            .intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 0,
            })
            .unwrap();
        let vec_void_ty = module
            .intern_type(MirType::Vector {
                elem: void_ty,
                lanes: 4,
            })
            .unwrap();
        let vec4_ty = module
            .intern_type(MirType::Vector {
                elem: i32_ty,
                lanes: 4,
            })
            .unwrap();
        let arr_big_ty = module
            .intern_type(MirType::Array {
                elem: i32_ty,
                len: 100,
            })
            .unwrap();
        let arr_4_ty = module
            .intern_type(MirType::Array {
                elem: i32_ty,
                len: 4,
            })
            .unwrap();
        let arr_4x4_ty = module
            .intern_type(MirType::Array {
                elem: arr_4_ty,
                len: 4,
            })
            .unwrap();
        let arr_ovf_inner = module
            .intern_type(MirType::Array {
                elem: i32_ty,
                len: u64::MAX,
            })
            .unwrap();
        let arr_ovf_ty = module
            .intern_type(MirType::Array {
                elem: arr_ovf_inner,
                len: u64::MAX,
            })
            .unwrap();
        let bf_struct = module
            .intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i32_ty,
                        bit_width: Some(0),
                    },
                    StructField {
                        name: None,
                        ty: arr_ovf_ty,
                        bit_width: None,
                    },
                ],
                packed: false,
            })
            .unwrap();

        assert_eq!(mir_array_len(&module, i32_ty), None);
        assert!(ensure_not_fam_init(None, Some(0), true).is_err());
        assert!(ensure_not_fam_init(None, Some(0), false).is_ok());
        assert!(ensure_not_fam_init(None, Some(1), true).is_ok());
        assert!(ensure_not_fam_init(Some(0), Some(0), true).is_ok());

        assert_eq!(eval_outcome_bool(&EvalOutcome::NonConstant), None);
        assert_eq!(
            eval_outcome_bool(&EvalOutcome::Value(ConstValue::bool(true))),
            Some(true)
        );
        assert_eq!(eval_outcome_f128(&EvalOutcome::NonConstant), None);
        assert_eq!(
            eval_outcome_f128(&EvalOutcome::Value(ConstValue::Float128(7))),
            Some(7)
        );

        let bf0 = StructField {
            name: None,
            ty: i32_ty,
            bit_width: Some(0),
        };
        let bf_reg = StructField {
            name: None,
            ty: arr_ovf_ty,
            bit_width: None,
        };
        assert_eq!(
            struct_field_byte_span(dl, &module, bf_struct, 99, &bf0),
            None
        );
        assert_eq!(
            struct_field_byte_span(dl, &module, bf_struct, 0, &bf0),
            None
        );
        assert_eq!(
            struct_field_byte_span(dl, &module, bf_struct, 99, &bf_reg),
            None
        );
        assert_eq!(
            struct_field_byte_span(dl, &module, bf_struct, 1, &bf_reg),
            None
        );

        assert!(mir_type_is_zero_sized(&module, void_ty));
        assert!(mir_type_is_zero_sized(&module, fn_ty));
        assert!(mir_type_is_zero_sized(&module, vec0_ty));
        assert!(mir_type_is_zero_sized(&module, vec_void_ty));
        assert!(!mir_type_is_zero_sized(&module, vec4_ty));

        assert!(mir_type_element_count_exceeds(&module, arr_big_ty, 10));
        assert!(mir_type_element_count_exceeds(&module, arr_4x4_ty, 10));
        assert!(!mir_type_element_count_exceeds(&module, vec0_ty, 10));
        assert!(!mir_type_element_count_exceeds(&module, vec4_ty, 10));
        assert!(mir_type_element_count_exceeds(&module, vec4_ty, 2));

        assert_eq!(
            const_from_i128(1, &MirType::Int(IntBits::I1), i1_ty),
            ConstValue::bool(true)
        );
        assert_eq!(
            const_from_i128(1, &MirType::Ptr, ptr_ty),
            ConstValue::Zero(ptr_ty)
        );
        assert_eq!(
            const_from_f128_bits(f64_to_f128_bits(1.0), &MirType::Int(IntBits::I1), i1_ty),
            ConstValue::bool(true)
        );
        assert_eq!(
            const_from_f128_bits(0, &MirType::Ptr, ptr_ty),
            ConstValue::Zero(ptr_ty)
        );
        assert_eq!(
            const_from_f64(1.0, &MirType::Int(IntBits::I1), i1_ty),
            ConstValue::bool(true)
        );
        assert_eq!(
            const_from_f64(1.0, &MirType::Ptr, ptr_ty),
            ConstValue::Zero(ptr_ty)
        );

        assert!(parse_c_float_f128("not_a_float").is_err());
        assert!(parse_c_float_f64("not_a_float").is_err());
        assert!(parse_c_float_f32("not_a_float").is_err());
        assert!(mir_compound_binop(BinaryOp::LogicalOr, false, true).is_err());
        assert!(mir_compound_binop(BinaryOp::Eq, false, true).is_err());

        assert_eq!(
            eval_i128_binop(ConstBinOp::Div, i128::MIN, -1, false, 128),
            None
        );
        assert_eq!(
            eval_i128_binop(ConstBinOp::Rem, i128::MIN, -1, false, 128),
            None
        );
        assert_eq!(eval_i128_binop(ConstBinOp::Div, 5, 0, false, 32), None);
        assert_eq!(eval_i128_binop(ConstBinOp::Rem, 5, 0, false, 32), None);
        assert_eq!(eval_i128_binop(ConstBinOp::Div, -128, -1, false, 8), None);
        assert_eq!(eval_i128_binop(ConstBinOp::Div, -5, -1, false, 8), Some(5));
        assert_eq!(eval_i128_binop(ConstBinOp::Rem, -128, -1, false, 8), None);
        assert_eq!(eval_i128_binop(ConstBinOp::Rem, -5, -1, false, 8), Some(0));
        assert_eq!(eval_i128_binop(ConstBinOp::Shl, 1, 32, false, 32), None);
        assert_eq!(eval_i128_binop(ConstBinOp::Shr, 1, 32, false, 32), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises VLA shape helpers, string matching, brace-elision cycle guards, and generic unwrapping"
    )]
    fn unit_standalone_helpers_part2() {
        let dl = DataLayout::lp64();
        let mut module = MirModule::with_data_layout(dl);
        let i32_ty = module.ty_i32().unwrap();

        let inner_shape = VlaShape {
            leaf_mty: i32_ty,
            dim_const_lens: vec![None],
            inner_vm: None,
        };
        let outer_shape = VlaShape {
            leaf_mty: i32_ty,
            dim_const_lens: vec![None, None],
            inner_vm: Some(Box::new(inner_shape)),
        };
        let v_short = VlaDims {
            leaf_mty: i32_ty,
            dims: vec![None],
            inner_vm: None,
        };
        let v_two_no_inner = VlaDims {
            leaf_mty: i32_ty,
            dims: vec![None, None],
            inner_vm: None,
        };
        let v_nested = VlaDims {
            leaf_mty: i32_ty,
            dims: vec![None],
            inner_vm: Some(Box::new(v_short.clone())),
        };
        let mut out = Vec::new();
        assert!(!v_short.push_dims_matching_exact_depth(&outer_shape, &mut out));
        assert!(!v_two_no_inner.push_dims_matching_exact_depth(&outer_shape, &mut out));
        let m1 = v_nested.merge_known(&v_short);
        assert!(m1.inner_vm.is_some());
        let m2 = v_short.merge_known(&v_nested);
        assert!(m2.inner_vm.is_some());
        assert_eq!(
            FnLowerer::flatten_vla_dims_matching(Some(&v_short), &outer_shape),
            vec![None, None, None]
        );

        let (hir, resolved) = parse_and_resolve(
            "
            struct Inc;
            struct Comp { int a; };
            short g_s16 = 0;
            int g_i32 = 0;
            double g_f64 = 0.0;
            int g_gen = _Generic(1, int: 42, default: 0);
            const char *g_str = \"ab\";
            const unsigned short *g_u16 = u\"ab\";
            ",
            Some(dl),
        );
        let inc_rec = record_tagged(&hir, &resolved, "Inc");
        let comp_rec = record_tagged(&hir, &resolved, "Comp");
        let (bad_hir, bad_res) = {
            let mut h = HirContext::new();
            let sp = hir.span(HirNodeId::from_raw(0));
            let tag = h.intern("BadUnnamed").unwrap();
            let ity = h
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let rec_n = h
                .alloc(
                    HirNode::Record {
                        kind: RecordKind::Struct,
                        tag: Some(tag),
                        fields: vec![Field {
                            name: None,
                            ty: ity,
                            bit_width: None,
                        }],
                    },
                    sp,
                )
                .unwrap();
            let m = h.alloc(HirNode::Module(vec![rec_n]), sp).unwrap();
            h.set_root(m);
            let r = resolve_with_layout(&h, None).unwrap();
            (h, r)
        };
        let bad_rec = record_tagged(&bad_hir, &bad_res, "BadUnnamed");
        let inc_rty = rty_matching(&resolved, |t| *t == ResolvedType::Record(inc_rec));
        let comp_rty = rty_matching(&resolved, |t| *t == ResolvedType::Record(comp_rec));
        let s16_rty = resolved.symbol(sym_named(&hir, &resolved, "g_s16")).ty;
        let i32_rty = resolved.symbol(sym_named(&hir, &resolved, "g_i32")).ty;
        let f64_rty = resolved.symbol(sym_named(&hir, &resolved, "g_f64")).ty;

        let zero_node = node_matching(&hir, |_, n| matches!(n, HirNode::IntLiteral(0)));
        assert_eq!(collect_module_items(&hir, zero_node), Vec::new());
        assert_eq!(peel_elem_or_self(&resolved, i32_rty), i32_rty);
        assert_eq!(cast_operand_or_self(&hir, zero_node), zero_node);

        let str_narrow = node_matching(&hir, |id, n| {
            matches!(n, HirNode::StringLiteral(_))
                && hir.string_literal_encoding(id) == StringEncoding::Narrow
        });
        let str_u16 = node_matching(&hir, |id, n| {
            matches!(n, HirNode::StringLiteral(_))
                && hir.string_literal_encoding(id) == StringEncoding::Utf16
        });

        assert!(!string_matches_array_elem(
            &hir, &resolved, str_narrow, i32_rty
        ));
        assert!(!string_matches_array_elem(
            &hir, &resolved, str_u16, s16_rty
        ));

        let init_two = HirInit::List(vec![
            InitEntry {
                designators: Vec::new(),
                value: HirInit::Expr(zero_node),
            },
            InitEntry {
                designators: Vec::new(),
                value: HirInit::Expr(zero_node),
            },
        ]);
        let init_desig = HirInit::List(vec![InitEntry {
            designators: vec![Designator::Index(zero_node)],
            value: HirInit::Expr(zero_node),
        }]);
        assert!(matches!(
            unwrap_const_scalar_init(&init_two),
            ConstScalarInit::NonScalar
        ));
        assert!(matches!(
            unwrap_const_scalar_init(&init_desig),
            ConstScalarInit::NonScalar
        ));

        let mut vis = HashSet::default();
        let mut memo = HashMap::default();
        assert!(!is_zero_init_brace_elided_inner(
            &hir, &resolved, inc_rty, zero_node, &mut vis, &mut memo
        ));
        vis.insert(comp_rec);
        assert!(!is_zero_init_brace_elided_inner(
            &hir, &resolved, comp_rty, zero_node, &mut vis, &mut memo
        ));

        let mut vis2 = HashSet::default();
        let mut memo2 = HashMap::default();
        assert!(!type_has_no_initable_members_inner(
            &resolved, inc_rty, &mut vis2, &mut memo2
        ));
        vis2.insert(comp_rec);
        assert!(!type_has_no_initable_members_inner(
            &resolved, comp_rty, &mut vis2, &mut memo2
        ));

        let f_inc = ResolvedField {
            name: None,
            ty: inc_rty,
            bit_width: None,
        };
        let f_nonrec = ResolvedField {
            name: None,
            ty: i32_rty,
            bit_width: None,
        };
        assert!(!field_is_initable_inner(
            &resolved,
            &f_inc,
            &mut HashSet::default()
        ));
        assert!(!field_is_initable_inner(
            &resolved,
            &f_nonrec,
            &mut HashSet::default()
        ));

        assert_eq!(apply_resolved_int_cast(&resolved, 123, f64_rty), 123);
        assert_eq!(
            find_field_designator_step(&resolved, comp_rec, &[Designator::Index(zero_node)]),
            None
        );
        let query_sym = bad_res.record(bad_rec).tag.unwrap();
        assert_eq!(
            find_named_field_step(&bad_res, bad_rec, query_sym, &mut HashSet::default()),
            None
        );

        let gen_id = node_matching(&hir, |_, n| matches!(n, HirNode::GenericSelection { .. }));
        let sp = hir.span(zero_node);
        let mut fake_hir2 = make_hir_sparse(
            gen_id.raw() + 1,
            &[(
                gen_id,
                HirNode::GenericSelection {
                    controlling: HirNodeId::from_raw(0),
                    associations: Vec::new(),
                    selected: None,
                },
            )],
            sp,
        );
        assert_eq!(unwrap_generic_node(&fake_hir2, &resolved, gen_id), gen_id);
        let unres_gen = fake_hir2
            .alloc(
                HirNode::GenericSelection {
                    controlling: HirNodeId::from_raw(0),
                    associations: Vec::new(),
                    selected: None,
                },
                sp,
            )
            .unwrap();
        assert_eq!(
            unwrap_generic_node(&fake_hir2, &resolved, unres_gen),
            unres_gen
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises HirLowerer designator, symbol collision, scalar conversion, and pointee checks"
    )]
    fn unit_hir_lowerer_designators_types_and_scalars() {
        let dl = DataLayout::lp64();
        let (mut hir, resolved) = parse_and_resolve(
            "
            struct Inc;
            struct Pair { int a; int b; };
            extern int uarr[];
            int g_i = 1;
            unsigned int g_u = 2u;
            int g_arr[2] = { 1, 2 };
            void g_fn(void) {}
            ",
            Some(dl),
        );
        let sp = hir.span(HirNodeId::from_raw(0));
        let neg_node = hir.alloc(HirNode::IntLiteral(-1), sp).unwrap();
        let non_const_node = hir.alloc(HirNode::Nullptr, sp).unwrap();
        let str_sym = hir.intern("x").unwrap();

        let mut lowerer = make_lowerer(&hir, &resolved, Some(dl));
        assert_eq!(
            lowerer
                .eval_index_designator(&[Designator::Field(str_sym)])
                .unwrap(),
            None
        );
        assert!(
            lowerer
                .eval_index_designator(&[Designator::Index(non_const_node)])
                .is_err()
        );
        assert!(
            lowerer
                .eval_index_designator(&[Designator::Index(neg_node)])
                .is_err()
        );

        let uarr_rty = resolved.symbol(sym_named(&hir, &resolved, "uarr")).ty;
        assert!(lowerer.lower_type(uarr_rty).is_err());

        let i32_ty = lowerer.module.ty_i32().unwrap();
        let i1_ty = lowerer.module.ty_i1().unwrap();
        let f64_ty = lowerer.module.ty_float(FloatKind::F64).unwrap();
        let ptr_ty = lowerer.module.ty_ptr().unwrap();
        let void_ty = lowerer.module.ty_void().unwrap();
        let struct_ty = lowerer
            .module
            .intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: i32_ty,
                    bit_width: None,
                }],
                packed: false,
            })
            .unwrap();

        let dup_g = lowerer.module.intern("dup_g").unwrap();
        let gid = lowerer
            .module
            .add_global(GlobalVar {
                name: dup_g,
                ty: i32_ty,
                linkage: Linkage::External,
                is_const: false,
                thread_local: false,
                align: None,
                init: None,
                span: sp,
            })
            .unwrap();
        let dup_f = lowerer.module.intern("dup_f").unwrap();
        let fn_sig = lowerer
            .module
            .intern_type(MirType::Func {
                params: Vec::new(),
                ret: void_ty,
                variadic: false,
            })
            .unwrap();
        let _ = lowerer
            .module
            .add_func(MirFunction::new(dup_f, fn_sig, Linkage::External, sp))
            .unwrap();
        assert_ne!(
            lowerer
                .intern_module_symbol_name("dup_g", Linkage::Internal)
                .unwrap(),
            dup_g
        );
        assert_ne!(
            lowerer
                .intern_module_symbol_name("dup_f", Linkage::Internal)
                .unwrap(),
            dup_f
        );

        let u_rty = resolved.symbol(sym_named(&hir, &resolved, "g_u")).ty;
        let arr_rty = resolved.symbol(sym_named(&hir, &resolved, "g_arr")).ty;
        let arr_mty = lowerer.lower_type(arr_rty).unwrap();
        let u_val = ConstValue::int(IntBits::I32, 3);
        assert_eq!(
            lowerer
                .convert_const_scalar(&u_val, u_rty, &MirType::Int(IntBits::I1), i1_ty)
                .unwrap(),
            ConstValue::bool(true)
        );
        assert!(
            lowerer
                .convert_const_scalar(&u_val, u_rty, &MirType::Ptr, ptr_ty)
                .is_err()
        );
        assert_eq!(
            lowerer
                .convert_const_scalar(
                    &ConstValue::NullPtr,
                    u_rty,
                    &MirType::Int(IntBits::I1),
                    i1_ty
                )
                .unwrap(),
            ConstValue::bool(false)
        );
        assert_eq!(
            lowerer
                .convert_const_scalar(&ConstValue::NullPtr, u_rty, &MirType::Ptr, ptr_ty)
                .unwrap(),
            ConstValue::NullPtr
        );
        assert!(
            lowerer
                .convert_const_scalar(
                    &ConstValue::NullPtr,
                    u_rty,
                    &MirType::Float(FloatKind::F64),
                    f64_ty
                )
                .is_err()
        );
        let ga_ok = ConstValue::GlobalAddr {
            global: gid,
            offset: 0,
        };
        let ga_neg = ConstValue::GlobalAddr {
            global: gid,
            offset: -4,
        };
        assert_eq!(
            lowerer
                .convert_const_scalar(&ga_ok, u_rty, &MirType::Int(IntBits::I1), i1_ty)
                .unwrap(),
            ConstValue::bool(true)
        );
        assert!(
            lowerer
                .convert_const_scalar(&ga_neg, u_rty, &MirType::Int(IntBits::I1), i1_ty)
                .is_err()
        );
        assert_eq!(
            lowerer
                .convert_const_scalar(
                    &ConstValue::Zero(i32_ty),
                    u_rty,
                    &MirType::Int(IntBits::I1),
                    i1_ty
                )
                .unwrap(),
            ConstValue::bool(false)
        );
        assert_eq!(
            lowerer
                .convert_const_scalar(&ConstValue::Zero(i32_ty), u_rty, &MirType::Ptr, ptr_ty)
                .unwrap(),
            ConstValue::NullPtr
        );
        assert_eq!(
            lowerer
                .convert_const_scalar(
                    &ConstValue::Zero(struct_ty),
                    u_rty,
                    &MirType::Struct {
                        name: None,
                        fields: Vec::new(),
                        packed: false,
                    },
                    struct_ty
                )
                .unwrap(),
            ConstValue::Zero(struct_ty)
        );
        assert!(
            lowerer
                .convert_const_scalar(&ConstValue::Undef(i32_ty), u_rty, &MirType::Ptr, ptr_ty)
                .is_err()
        );

        assert!(
            lowerer
                .lower_const_init(&HirInit::Expr(neg_node), arr_rty, arr_mty)
                .is_err()
        );

        let void_rty = rty_matching(&resolved, |t| *t == ResolvedType::Void);
        let inc_rec = record_tagged(&hir, &resolved, "Inc");
        let inc_rty = rty_matching(&resolved, |t| *t == ResolvedType::Record(inc_rec));
        assert!(lowerer.ensure_complete_pointee_mir_type(void_rty).is_err());
        assert!(lowerer.ensure_complete_pointee_mir_type(inc_rty).is_err());
        lowerer
            .type_cache
            .insert(resolved.unqualified(u_rty), void_ty);
        assert!(lowerer.ensure_complete_pointee_mir_type(u_rty).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises every defensive aggregate designator, brace-elision, and non-root union path"
    )]
    fn unit_hir_lowerer_const_aggregates() {
        let dl = DataLayout::lp64();
        let (mut hir, resolved) = parse_and_resolve(
            "
            struct Pair { int a; int b; };
            union U_ZA { int z[0]; int x; };
            union U_Empty {};
            union U_Unn { int : 4; };
            union U_Wrap { union U_ZA u; int k; };
            struct S_Wrap { union U_ZA u; int x; };
            typedef int z0_t[0];
            z0_t g_arr_z0[2];
            struct Pair g_arr_pair[2];
            union U_ZA g_arr_uza[2];
            union U_Empty g_eu;
            union U_Unn g_uu;
            union U_Wrap g_uw;
            struct S_Wrap g_sw;
            int g_i;
            ",
            Some(dl),
        );
        let sp = hir.span(HirNodeId::from_raw(0));
        let zero_n = hir.alloc(HirNode::IntLiteral(0), sp).unwrap();
        let five_n = hir.alloc(HirNode::IntLiteral(5), sp).unwrap();
        let bad_sym = hir.intern("nonexistent_field").unwrap();
        let u_sym = hir.intern("u").unwrap();

        let arr_z0_rty = resolved.symbol(sym_named(&hir, &resolved, "g_arr_z0")).ty;
        let arr_pair_rty = resolved.symbol(sym_named(&hir, &resolved, "g_arr_pair")).ty;
        let arr_uza_rty = resolved.symbol(sym_named(&hir, &resolved, "g_arr_uza")).ty;
        let eu_rty = resolved.symbol(sym_named(&hir, &resolved, "g_eu")).ty;
        let uu_rty = resolved.symbol(sym_named(&hir, &resolved, "g_uu")).ty;
        let uw_rty = resolved.symbol(sym_named(&hir, &resolved, "g_uw")).ty;
        let sw_rty = resolved.symbol(sym_named(&hir, &resolved, "g_sw")).ty;
        let i_rty = resolved.symbol(sym_named(&hir, &resolved, "g_i")).ty;

        let mut lowerer = make_lowerer(&hir, &resolved, Some(dl));
        let arr_z0_mty = lowerer.lower_type(arr_z0_rty).unwrap();
        let arr_pair_mty = lowerer.lower_type(arr_pair_rty).unwrap();
        let arr_uza_mty = lowerer.lower_type(arr_uza_rty).unwrap();
        let eu_mty = lowerer.lower_type(eu_rty).unwrap();
        let uu_mty = lowerer.lower_type(uu_rty).unwrap();
        let uw_mty = lowerer.lower_type(uw_rty).unwrap();
        let sw_mty = lowerer.lower_type(sw_rty).unwrap();
        let i_mty = lowerer.lower_type(i_rty).unwrap();
        let z0_elem_rty = peel_elem_or_self(&resolved, arr_z0_rty);
        let z0_elem_mty = lowerer.lower_type(z0_elem_rty).unwrap();
        let pair_elem_rty = peel_elem_or_self(&resolved, arr_pair_rty);
        let pair_elem_mty = lowerer.lower_type(pair_elem_rty).unwrap();
        let uza_elem_rty = peel_elem_or_self(&resolved, arr_uza_rty);
        let uza_elem_mty = lowerer.lower_type(uza_elem_rty).unwrap();

        let mut tr = AggregateInitTracker::default();
        let mut path = Vec::new();
        let entries_nomat = vec![
            InitEntry {
                designators: vec![Designator::Field(bad_sym)],
                value: HirInit::Expr(zero_n),
            },
            InitEntry {
                designators: vec![Designator::Index(five_n)],
                value: HirInit::Expr(zero_n),
            },
            InitEntry {
                designators: vec![Designator::Index(zero_n)],
                value: HirInit::Expr(zero_n),
            },
        ];
        let e_zero = vec![InitEntry {
            designators: Vec::new(),
            value: HirInit::Expr(zero_n),
        }];
        let e_five = vec![InitEntry {
            designators: Vec::new(),
            value: HirInit::Expr(five_n),
        }];
        let e_desig_start = vec![InitEntry {
            designators: vec![Designator::Field(bad_sym)],
            value: HirInit::Expr(zero_n),
        }];
        let e_u_desigs = vec![
            InitEntry {
                designators: vec![Designator::Field(bad_sym)],
                value: HirInit::Expr(zero_n),
            },
            InitEntry {
                designators: vec![Designator::Field(u_sym)],
                value: HirInit::Expr(zero_n),
            },
        ];

        // 1. lower_const_array_without_materializing
        let mut pos = 0;
        let _ = lowerer
            .lower_const_array_without_materializing(
                &entries_nomat,
                &mut pos,
                uza_elem_rty,
                uza_elem_mty,
                arr_uza_mty,
                2,
                LeadDesig::None,
                true,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();
        let mut pos = 0;
        let _ = lowerer
            .lower_const_array_without_materializing(
                &e_zero,
                &mut pos,
                uza_elem_rty,
                uza_elem_mty,
                arr_uza_mty,
                2,
                LeadDesig::Consumed,
                false,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();
        // L987: braceless non-zero Pair with LeadDesig::Consumed
        let mut pos = 0;
        let _ = lowerer
            .lower_const_array_without_materializing(
                &e_five,
                &mut pos,
                pair_elem_rty,
                pair_elem_mty,
                arr_pair_mty,
                2,
                LeadDesig::Consumed,
                false,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();
        // L1013-1017: z0_t element consumes 0 entries (*pos == before) with had_lead true & false
        let mut pos = 0;
        let _ = lowerer
            .lower_const_array_without_materializing(
                &e_five,
                &mut pos,
                z0_elem_rty,
                z0_elem_mty,
                arr_z0_mty,
                2,
                LeadDesig::Consumed,
                false,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();
        let mut pos = 0;
        let _ = lowerer
            .lower_const_array_without_materializing(
                &e_five,
                &mut pos,
                z0_elem_rty,
                z0_elem_mty,
                arr_z0_mty,
                2,
                LeadDesig::None,
                false,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();

        // 2. lower_const_aggregate array paths (including *pos == before on z0_t)
        for (rty, mty, entries, lead, is_root) in [
            (
                arr_uza_rty,
                arr_uza_mty,
                &e_desig_start,
                LeadDesig::None,
                false,
            ),
            (
                arr_uza_rty,
                arr_uza_mty,
                &entries_nomat,
                LeadDesig::None,
                true,
            ),
            (
                arr_uza_rty,
                arr_uza_mty,
                &e_zero,
                LeadDesig::Consumed,
                false,
            ),
            (arr_z0_rty, arr_z0_mty, &e_five, LeadDesig::Consumed, false),
            (arr_z0_rty, arr_z0_mty, &e_five, LeadDesig::None, false),
        ] {
            let mut pos = 0;
            let _ = lowerer
                .lower_const_aggregate(
                    entries, &mut pos, rty, mty, None, lead, is_root, &mut tr, &mut path,
                )
                .unwrap();
        }
        // Also test materialized lower_const_aggregate on a small struct-of-empty array with *pos == before
        let mut pos = 0;
        let _ = lowerer
            .lower_const_aggregate(
                &e_five,
                &mut pos,
                arr_uza_rty,
                arr_uza_mty,
                None,
                LeadDesig::Consumed,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();
        // Force materialized array with U_Empty elements for L1207-1211:
        let (hir_me, res_me) = parse_and_resolve(
            "union U_Unn { int : 4; }; struct S_Hold { union U_Unn u; int x; }; struct S_Hold arr_h[2]; union U_Unn arr_u[2];",
            Some(dl),
        );
        let mut l_me = make_lowerer(&hir_me, &res_me, Some(dl));
        let arr_u_rty = res_me.symbol(sym_named(&hir_me, &res_me, "arr_u")).ty;
        let arr_u_mty = l_me.lower_type(arr_u_rty).unwrap();
        let arr_h_rty = res_me.symbol(sym_named(&hir_me, &res_me, "arr_h")).ty;
        let arr_h_mty = l_me.lower_type(arr_h_rty).unwrap();
        let _ = (arr_u_mty, arr_h_rty, arr_h_mty);

        // Materialized array of U_ZA with *pos == before when cur_desigs.is_empty() & had_lead true/false:
        let mut pos = 0;
        let _ = lowerer
            .lower_const_aggregate(
                &[InitEntry {
                    designators: Vec::new(),
                    value: HirInit::Expr(five_n),
                }],
                &mut pos,
                arr_uza_rty,
                arr_uza_mty,
                None,
                LeadDesig::None,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();

        // 3. Empty union (L1225), non-root union, unnamed-only union, union U_ZA root/non-root, struct, scalar
        let empty_slice: &[InitEntry] = &[];
        for (entries, lead) in [
            (e_zero.as_slice(), LeadDesig::Consumed),
            (e_zero.as_slice(), LeadDesig::None),
            (empty_slice, LeadDesig::Consumed),
        ] {
            let mut pos = 0;
            let _ = lowerer
                .lower_const_aggregate(
                    entries, &mut pos, eu_rty, eu_mty, None, lead, false, &mut tr, &mut path,
                )
                .unwrap();
        }
        let mut pos = 0;
        let _ = lowerer
            .lower_const_aggregate(
                &e_desig_start,
                &mut pos,
                uw_rty,
                uw_mty,
                None,
                LeadDesig::None,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();
        tr.active_union_field.insert(path.clone(), 0);
        let mut pos = 0;
        let _ = lowerer
            .lower_const_aggregate(
                &e_zero,
                &mut pos,
                uw_rty,
                uw_mty,
                None,
                LeadDesig::None,
                false,
                &mut tr,
                &mut path,
            )
            .unwrap();
        tr.clear_subtree(&path);
        for lead in [LeadDesig::Consumed, LeadDesig::None] {
            let mut pos = 0;
            let _ = lowerer
                .lower_const_aggregate(
                    &e_zero, &mut pos, uu_rty, uu_mty, None, lead, false, &mut tr, &mut path,
                )
                .unwrap();
        }
        for (entries, lead, is_root) in [
            (&e_u_desigs, LeadDesig::None, true),
            (&e_zero, LeadDesig::None, true),
            (&e_zero, LeadDesig::Consumed, false),
            (&e_zero, LeadDesig::None, false),
        ] {
            tr.clear_subtree(&path);
            let mut pos = 0;
            let _ = lowerer
                .lower_const_aggregate(
                    entries, &mut pos, uw_rty, uw_mty, None, lead, is_root, &mut tr, &mut path,
                )
                .unwrap();
        }
        let mut pos = 0;
        let _ = lowerer
            .lower_const_aggregate(
                &e_u_desigs,
                &mut pos,
                sw_rty,
                sw_mty,
                None,
                LeadDesig::None,
                true,
                &mut tr,
                &mut path,
            )
            .unwrap();
        let mut pos = 0;
        assert!(
            lowerer
                .lower_const_aggregate(
                    &e_zero,
                    &mut pos,
                    i_rty,
                    i_mty,
                    None,
                    LeadDesig::None,
                    true,
                    &mut tr,
                    &mut path,
                )
                .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all defensive const-eval fallback and error paths across addr, i128, f64, and f128"
    )]
    fn unit_hir_lowerer_const_eval() {
        let dl = DataLayout::lp64();
        let (mut hir, resolved) = parse_and_resolve(
            "
            struct S { int x; };
            int g1 = 1;
            int g2 = 2;
            int g_arr[4];
            struct S g_s = { 1 };
            void fn1(void) {}
            void fn2(void) {}
            int test_exprs(int dyn_i, float dyn_f, double dyn_d, _Decimal128 dyn_q, struct S dyn_s) {
                int *p_deref_nonarr = &g1;
                int v_deref = *p_deref_nonarr;
                int v_mem = g_s.x;
                int v_idx = g_arr[0];
                int *p_tern_dyn = dyn_i ? &g1 : &g2;
                int *p_tern_int = 1 ? (int *)1 : &g1;
                char c_narrow = (char)(unsigned long)&g1;
                float f_cast_p = (float)dyn_i;
                long p_sub_null = &g_arr[2] - (int *)0;
                int *p_int_add_null = (unsigned long)&g_arr[0] + (int *)0;
                int *p_dyn_add = g_arr + dyn_i;
                int cl_int = (int){ 5 };
                int *p_mem_dyn = &dyn_s.x;
                int *p_idx_dyn = &g_arr[dyn_i];
                int *p_idx_null = &((int *)0)[1];
                int *p_neg_off = &g_arr[0] - 1;
                int *p_null = (int *)0;
                _Bool b_fn_eq = (fn1 == fn2);
                _Bool b_g_eq = (&g1 == &g2);
                _Bool b_null_lt = ((int *)0 < &g1);
                _Bool b_g_lt = (&g1 < &g2);
                float f32_dyn_l = dyn_f + 1.0f;
                float f32_dyn_r = 1.0f + dyn_f;
                double f64_dyn_l = dyn_d + 1.0;
                double f64_dyn_r = 1.0 + dyn_d;
                double f64_tern = dyn_i ? 1.0 : 2.0;
                double f64_cast = (double)dyn_i;
                _Decimal128 q_dyn_l = dyn_q + 1.0dl;
                _Decimal128 q_dyn_r = 1.0dl + dyn_q;
                _Decimal128 q_tern = dyn_i ? 1.0dl : 2.0dl;
                struct S s_tern = dyn_i ? g_s : g_s;
                int ptr_nz = (int)(int *)1;
                return v_deref + v_mem + v_idx + c_narrow + (int)f_cast_p + (int)p_sub_null
                    + cl_int + b_fn_eq + b_g_eq + b_null_lt + b_g_lt
                    + (int)f32_dyn_l + (int)f32_dyn_r + (int)f64_dyn_l + (int)f64_dyn_r
                    + (int)f64_tern + (int)f64_cast + (int)q_dyn_l + (int)q_dyn_r + (int)q_tern
                    + s_tern.x + ptr_nz
                    + (p_tern_dyn != 0) + (p_tern_int != 0) + (p_int_add_null != 0)
                    + (p_dyn_add != 0) + (p_mem_dyn != 0) + (p_idx_dyn != 0) + (p_idx_null != 0)
                    + (p_neg_off != 0) + (p_null != 0);
            }
            ",
            Some(dl),
        );
        let sp = hir.span(HirNodeId::from_raw(0));
        let raw_int1 = hir.alloc(HirNode::IntLiteral(1), sp).unwrap();
        let unres_sym = hir.intern("unres").unwrap();
        let unres_name = hir.alloc(HirNode::Name(unres_sym), sp).unwrap();
        let unres_cl = hir
            .alloc(
                HirNode::CompoundLiteral {
                    ty: HirTypeId::from_raw(0),
                    init: HirInit::List(vec![
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(raw_int1),
                        },
                        InitEntry {
                            designators: Vec::new(),
                            value: HirInit::Expr(raw_int1),
                        },
                    ]),
                },
                sp,
            )
            .unwrap();
        let str_sym = hir.intern("s").unwrap();
        let str_node = hir.alloc(HirNode::StringLiteral(str_sym), sp).unwrap();
        let addr_of_int = hir
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: raw_int1,
                },
                sp,
            )
            .unwrap();
        let fn1_name = node_matching(
            &hir,
            |_, n| matches!(n, HirNode::Name(s) if hir.resolve(*s).ok() == Some("fn1")),
        );
        let fn1_plus_1 = hir
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: fn1_name,
                    rhs: raw_int1,
                },
                sp,
            )
            .unwrap();

        let mut lowerer = make_lowerer(&hir, &resolved, Some(dl));
        register_module_decls(&mut lowerer, sp);

        let ptr_ty = lowerer.module.ty_ptr().unwrap();
        let i1_ty = lowerer.module.ty_i1().unwrap();
        let i32_ty = lowerer.module.ty_i32().unwrap();
        let f128_ty = lowerer.module.ty_float(FloatKind::F128).unwrap();
        let s_rty = resolved.symbol(sym_named(&hir, &resolved, "g_s")).ty;
        let s_mty = lowerer.lower_type(s_rty).unwrap();

        assert!(lowerer.eval_const_expr(raw_int1, ptr_ty).is_err());
        assert!(lowerer.eval_const_expr(unres_name, i1_ty).is_err());
        assert!(
            lowerer
                .eval_const_expr(var_init_expr(&hir, "s_tern"), s_mty)
                .is_err()
        );
        assert!(lowerer.eval_const_expr(unres_name, i32_ty).is_err());
        assert!(lowerer.eval_const_expr(unres_name, f128_ty).is_err());

        let g1_sym = sym_named(&hir, &resolved, "g1");
        let g1_name = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(g1_sym)
        });
        lowerer
            .constexpr_values
            .insert(g1_sym, ConstValue::Zero(i32_ty));
        assert_eq!(lowerer.eval_const_addr(g1_name).unwrap(), None);
        lowerer.constexpr_values.remove(&g1_sym);

        for vn in [
            "v_deref",
            "v_mem",
            "v_idx",
            "p_tern_dyn",
            "p_tern_int",
            "c_narrow",
            "f_cast_p",
            "p_dyn_add",
            "p_sub_null",
            "cl_int",
            "p_mem_dyn",
            "p_idx_dyn",
            "p_idx_null",
        ] {
            assert_eq!(
                lowerer.eval_const_addr(var_init_expr(&hir, vn)).unwrap(),
                None
            );
        }
        assert_eq!(lowerer.eval_const_addr(fn1_plus_1).unwrap(), None);
        assert!(
            lowerer
                .eval_const_addr(var_init_expr(&hir, "p_int_add_null"))
                .unwrap()
                .is_some()
        );
        assert_eq!(lowerer.eval_const_addr(unres_cl).unwrap(), None);
        assert_eq!(lowerer.eval_const_addr(raw_int1).unwrap(), None);

        let dyn_i_sym = sym_named(&hir, &resolved, "dyn_i");
        let dyn_i_name = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(dyn_i_sym)
        });
        assert_eq!(lowerer.eval_const_lvalue_addr(dyn_i_name).unwrap(), None);
        assert_eq!(lowerer.eval_const_lvalue_addr(raw_int1).unwrap(), None);

        let struct_sym = sym_named(&hir, &resolved, "g_s");
        let struct_name = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(struct_sym)
        });
        lowerer
            .constexpr_values
            .insert(dyn_i_sym, ConstValue::int(IntBits::I32, 0xffff_ffff));
        assert_eq!(lowerer.eval_const_i128(dyn_i_name), Some(-1));
        lowerer
            .constexpr_values
            .insert(struct_sym, ConstValue::int(IntBits::I32, 5));
        assert_eq!(lowerer.eval_const_i128(struct_name), Some(5));
        lowerer
            .constexpr_values
            .insert(dyn_i_sym, ConstValue::Zero(i32_ty));
        assert_eq!(lowerer.eval_const_i128(dyn_i_name), Some(0));
        lowerer
            .constexpr_values
            .insert(dyn_i_sym, ConstValue::f64(1.0));
        assert_eq!(lowerer.eval_const_i128(dyn_i_name), None);
        lowerer.constexpr_values.remove(&dyn_i_sym);
        lowerer.constexpr_values.remove(&struct_sym);

        assert_eq!(lowerer.eval_const_i128(addr_of_int), None);
        assert_eq!(lowerer.eval_const_i128(unres_cl), None);
        assert_eq!(lowerer.eval_const_i128(str_node), None);

        assert_eq!(lowerer.eval_const_ptr_operand(raw_int1), None);
        assert!(!lowerer.is_known_nonnull_const_addr(&ConstValue::NullPtr));
        let p_neg_off = var_init_expr(&hir, "p_neg_off");
        let p_null = var_init_expr(&hir, "p_null");
        assert_eq!(lowerer.eval_const_truthy(p_neg_off), None);
        assert_eq!(
            lowerer.eval_const_truthy(var_init_expr(&hir, "p_tern_int")),
            Some(true)
        );
        let ptr_nz_cast = cast_operand_or_self(&hir, var_init_expr(&hir, "ptr_nz"));
        assert_eq!(lowerer.eval_const_truthy(ptr_nz_cast), Some(true));
        // Direct calls to eval_const_i128_binary for both OR-pattern arms of L2504
        assert_eq!(
            lowerer.eval_const_i128_binary(raw_int1, BinaryOp::Eq, p_neg_off, p_null),
            None
        );
        assert_eq!(
            lowerer.eval_const_i128_binary(raw_int1, BinaryOp::Eq, p_null, p_neg_off),
            None
        );

        for vn in ["b_fn_eq", "b_g_eq", "b_null_lt", "b_g_lt"] {
            assert_eq!(lowerer.eval_const_i128(var_init_expr(&hir, vn)), None);
        }

        assert_eq!(lowerer.eval_const_f64(raw_int1).unwrap(), Some(1.0));
        let q_sym = sym_named(&hir, &resolved, "dyn_q");
        let q_name = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(q_sym)
        });
        let d_sym = sym_named(&hir, &resolved, "dyn_d");
        let d_name = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(d_sym)
        });
        assert_eq!(lowerer.eval_const_f64(q_name).unwrap(), None);
        lowerer
            .constexpr_values
            .insert(d_sym, ConstValue::Float128(f64_to_f128_bits(2.0)));
        assert_eq!(lowerer.eval_const_f64(d_name).unwrap(), Some(2.0));
        lowerer
            .constexpr_values
            .insert(d_sym, ConstValue::int(IntBits::I32, 1));
        assert_eq!(lowerer.eval_const_f64(d_name).unwrap(), None);
        lowerer.constexpr_values.remove(&d_sym);

        for vn in [
            "f32_dyn_l",
            "f32_dyn_r",
            "f64_dyn_l",
            "f64_dyn_r",
            "f64_tern",
            "f64_cast",
        ] {
            assert_eq!(
                lowerer.eval_const_f64(var_init_expr(&hir, vn)).unwrap(),
                None
            );
        }
        assert_eq!(
            lowerer.eval_const_float_operand(dyn_i_name, 64).unwrap(),
            None
        );

        lowerer.constexpr_values.insert(q_sym, ConstValue::f64(3.0));
        assert!(lowerer.eval_const_f128(q_name).unwrap().is_some());
        lowerer.constexpr_values.insert(q_sym, ConstValue::f32(3.0));
        assert!(lowerer.eval_const_f128(q_name).unwrap().is_some());
        lowerer
            .constexpr_values
            .insert(q_sym, ConstValue::int(IntBits::I32, 1));
        assert_eq!(lowerer.eval_const_f128(q_name).unwrap(), None);
        lowerer.constexpr_values.remove(&q_sym);

        for vn in ["q_dyn_l", "q_dyn_r", "q_tern"] {
            assert_eq!(
                lowerer.eval_const_f128(var_init_expr(&hir, vn)).unwrap(),
                None
            );
        }

        // target-neutral data_layout: None Cast to pointer (L2351, L2359-2360)
        let (hir_tn, res_tn) =
            parse_and_resolve("int a = (int)(int *)0; int b = (int)(int *)1;", None);
        let mut l_tn = make_lowerer(&hir_tn, &res_tn, None);
        let cast_to_ptr0 = cast_operand_or_self(&hir_tn, var_init_expr(&hir_tn, "a"));
        let cast_to_ptr1 = cast_operand_or_self(&hir_tn, var_init_expr(&hir_tn, "b"));
        assert_eq!(l_tn.eval_const_i128(cast_to_ptr0), Some(0));
        assert_eq!(l_tn.eval_const_i128(cast_to_ptr1), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises defensive f64/f128 and generic constant evaluation fallbacks"
    )]
    fn unit_hir_lowerer_float_and_generic_fallbacks() {
        let dl = DataLayout::lp64();
        let (hir, resolved) = parse_and_resolve(
            "
            enum { E_VAL = 1 + 2 };
            void f_gen(int x) {
                int y = _Generic(1, int: x, default: 0);
                float fa = 1.0f + 2.0f;
                double da = 1.0 + 2.0;
                _Decimal128 qa = 1.0dl + 2.0dl;
                double d_cl = (double){ 1.0, 2.0 };
                _Decimal128 q_cl = (_Decimal128){ 1.0dl, 2.0dl };
                int i_cl = (int){ 1, 2 };
                (void)y; (void)fa; (void)da; (void)qa; (void)d_cl; (void)q_cl; (void)i_cl;
            }
            ",
            Some(dl),
        );
        let sp = hir.span(HirNodeId::from_raw(0));
        let gen_id = var_init_expr(&hir, "y");
        let e_const_id = node_matching(&hir, |id, n| {
            matches!(
                n,
                HirNode::Binary {
                    op: BinaryOp::Add,
                    ..
                }
            ) && resolved.const_value(id) == Some(3)
        });
        let fa_id = var_init_expr(&hir, "fa");
        let da_id = var_init_expr(&hir, "da");
        let qa_id = var_init_expr(&hir, "qa");
        let d_cl_id = var_init_expr(&hir, "d_cl");
        let q_cl_id = var_init_expr(&hir, "q_cl");
        let i_cl_id = var_init_expr(&hir, "i_cl");

        let mut l0 = make_lowerer(&hir, &resolved, Some(dl));
        assert_eq!(l0.eval_const_f64(d_cl_id).unwrap(), None);
        assert_eq!(l0.eval_const_f128(q_cl_id).unwrap(), None);
        assert_eq!(l0.eval_const_i128(i_cl_id), None);

        // Sparse HIR reusing exact resolved node types/selections for defensive arms:
        // 1. L2183-2184: GenericSelection with outer const_value == None and inner const_value == Some(3)
        // 2. L2769, L2778, L2896: BinaryOp::Rem on float/double/f128 with valid float node_type
        // 3. L2728-2729, L2860-2861: Name with resolution == None and valid float/f128 node_type
        // 4. L2832, L2924: Nullptr node with valid float/f128 node_type
        #[expect(
            clippy::cast_possible_truncation,
            reason = "test HIR context has far fewer than u32::MAX nodes"
        )]
        let max_id = hir.node_count() as u32 + 2;
        let zero_slot = HirNodeId::from_raw(max_id - 1);
        let h_bin = make_hir_sparse(
            max_id,
            &[
                (
                    gen_id,
                    HirNode::GenericSelection {
                        controlling: zero_slot,
                        associations: vec![GenericAssociation {
                            ty: None,
                            expr: e_const_id,
                        }],
                        selected: Some(0),
                    },
                ),
                (
                    fa_id,
                    HirNode::Binary {
                        op: BinaryOp::Rem,
                        lhs: zero_slot,
                        rhs: zero_slot,
                    },
                ),
                (
                    da_id,
                    HirNode::Binary {
                        op: BinaryOp::Rem,
                        lhs: zero_slot,
                        rhs: zero_slot,
                    },
                ),
                (
                    qa_id,
                    HirNode::Binary {
                        op: BinaryOp::Rem,
                        lhs: zero_slot,
                        rhs: zero_slot,
                    },
                ),
            ],
            sp,
        );
        let mut l_bin = make_lowerer(&h_bin, &resolved, Some(dl));
        assert_eq!(l_bin.eval_const_i128(gen_id), Some(3));
        assert_eq!(l_bin.eval_const_f64(fa_id).unwrap(), None);
        assert_eq!(l_bin.eval_const_f64(da_id).unwrap(), None);
        assert_eq!(l_bin.eval_const_f128(qa_id).unwrap(), None);

        let mut h_name = make_hir_sparse(max_id, &[], sp);
        let s_un = h_name.intern("un").unwrap();
        let h_name = make_hir_sparse(
            max_id,
            &[
                (da_id, HirNode::Name(s_un)),
                (qa_id, HirNode::Name(s_un)),
                (fa_id, HirNode::Nullptr),
            ],
            sp,
        );
        let mut l_name = make_lowerer(&h_name, &resolved, Some(dl));
        assert_eq!(l_name.eval_const_f64(da_id).unwrap(), None);
        assert_eq!(l_name.eval_const_f128(qa_id).unwrap(), None);
        assert_eq!(l_name.eval_const_f64(fa_id).unwrap(), None);

        let h_other = make_hir_sparse(max_id, &[(qa_id, HirNode::Nullptr)], sp);
        let mut l_other = make_lowerer(&h_other, &resolved, Some(dl));
        assert_eq!(l_other.eval_const_f128(qa_id).unwrap(), None);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises defensive FnLowerer VLA, statement, expression, bitfield, switch, and padding guards"
    )]
    fn unit_fn_lowerer_vla_and_errors() {
        let dl = DataLayout::lp64();
        let (mut hir, resolved) = parse_and_resolve(
            "
            struct Pair { int a; int b; };
            void other_fn(int other_p) { (void)other_p; }
            void driver(int n, int m, int c, float fv, struct Pair sv, void *vp) {
                int vla_arr[n];
                int vla_2d[4][n];
                int fixed_arr[4];
                int (*p_unsized_vla)[][n] = 0;
                int (*(*p_unsized_vm)[])[n] = 0;
                int (*arr_of_vla_ptr[2])[n];
                int (*(*fn_ret_vla)(void))[n] = 0;
                int (*vla_p)[n] = (int (*)[n])vp;
                double (*vla_p_d)[n] = (double (*)[n])vp;
                int (*(*vla_p_2)[n])[m] = (int (*(*)[n])[m])vp;
                void *t_void_vla = c ? (int (*)[n])vp : vp;
                int *non_vla_p = (int *)vp;
                int d1 = *non_vla_p;
                int d2 = non_vla_p[0];
                int *t_novla = c ? non_vla_p : non_vla_p;
                float cast_f = (float)n;
                float flit = 1.5f;
                int *addr_nonvla = &c;
                int (*addr_vla_cl)[n] = &(int[n]){};
                unsigned long sz_vla = sizeof(vla_arr);
                (void)vla_2d; (void)fixed_arr; (void)p_unsized_vla; (void)p_unsized_vm;
                (void)arr_of_vla_ptr; (void)fn_ret_vla; (void)vla_p; (void)vla_p_d; (void)vla_p_2;
                (void)t_void_vla; (void)d1; (void)d2; (void)t_novla; (void)cast_f; (void)flit;
                (void)addr_nonvla; (void)addr_vla_cl; (void)sz_vla; (void)fv;
            }
            ",
            Some(dl),
        );

        let sp = hir.span(HirNodeId::from_raw(0));
        let res_int0 = node_matching(&hir, |id, n| {
            matches!(n, HirNode::IntLiteral(0)) && resolved.node_type(id).is_some()
        });
        let unres_x_sym = hir.intern("unres_x").unwrap();
        let unres_name = hir.alloc(HirNode::Name(unres_x_sym), sp).unwrap();
        let d1_sym = hir.intern("d1").unwrap();
        let raw_int0 = hir.alloc(HirNode::IntLiteral(0), sp).unwrap();
        let unres_gen_none = hir
            .alloc(
                HirNode::GenericSelection {
                    controlling: raw_int0,
                    associations: Vec::new(),
                    selected: None,
                },
                sp,
            )
            .unwrap();
        let unres_gen_oob = hir
            .alloc(
                HirNode::GenericSelection {
                    controlling: raw_int0,
                    associations: Vec::new(),
                    selected: Some(9),
                },
                sp,
            )
            .unwrap();
        let unres_deref = hir
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Deref,
                    operand: raw_int0,
                },
                sp,
            )
            .unwrap();
        let unres_idx = hir
            .alloc(
                HirNode::Index {
                    base: raw_int0,
                    index: raw_int0,
                },
                sp,
            )
            .unwrap();
        let unres_cast = hir
            .alloc(
                HirNode::Cast {
                    ty: HirTypeId::from_raw(0),
                    operand: res_int0,
                },
                sp,
            )
            .unwrap();
        let addr_of_lit = hir
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::AddressOf,
                    operand: raw_int0,
                },
                sp,
            )
            .unwrap();
        let nested_sym = hir.intern("nested").unwrap();
        let nested_fn = hir
            .alloc(
                HirNode::Function {
                    name: nested_sym,
                    params: Vec::new(),
                    ret: HirTypeId::from_raw(0),
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(raw_int0),
                },
                sp,
            )
            .unwrap();
        let void_hir_ty = hir.alloc_type(HirType::Void).unwrap();
        let arr_void_unsized_hty = hir
            .alloc_type(HirType::Array {
                element: void_hir_ty,
                length: None,
            })
            .unwrap();
        let arr_void_4_hty = hir
            .alloc_type(HirType::Array {
                element: void_hir_ty,
                length: Some(4),
            })
            .unwrap();
        let vla_p_cast = var_init_expr(&hir, "vla_p");
        let vla_p_d_cast = var_init_expr(&hir, "vla_p_d");
        let vla_p_2_cast = var_init_expr(&hir, "vla_p_2");
        let unres_tern_vla = hir
            .alloc(
                HirNode::Ternary {
                    cond: res_int0,
                    then_expr: vla_p_cast,
                    else_expr: res_int0,
                },
                sp,
            )
            .unwrap();
        let tern_diff_leaf = hir
            .alloc(
                HirNode::Ternary {
                    cond: res_int0,
                    then_expr: vla_p_cast,
                    else_expr: vla_p_d_cast,
                },
                sp,
            )
            .unwrap();
        let tern_diff_depth = hir
            .alloc(
                HirNode::Ternary {
                    cond: res_int0,
                    then_expr: vla_p_2_cast,
                    else_expr: vla_p_cast,
                },
                sp,
            )
            .unwrap();

        let other_p_sym = sym_named(&hir, &resolved, "other_p");
        let other_p_name = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(other_p_sym)
        });
        let driver_sym = sym_named(&hir, &resolved, "driver");
        let driver_node = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Function { .. }) && resolved.resolution(id) == Some(driver_sym)
        });
        let var_node_of = |vname: &str| -> HirNodeId {
            node_matching(
                &hir,
                |_, n| matches!(n, HirNode::Var { name, .. } if hir.resolve(*name).ok() == Some(vname)),
            )
        };

        let mut lowerer = make_lowerer(&hir, &resolved, Some(dl));
        register_module_decls(&mut lowerer, sp);

        let i32_ty = lowerer.module.ty_i32().unwrap();
        let f32_ty = lowerer.module.ty_float(FloatKind::F32).unwrap();
        let sv_rty = resolved.symbol(sym_named(&hir, &resolved, "sv")).ty;
        let sv_mty = lowerer.lower_type(sv_rty).unwrap();
        let fv_rty = resolved.symbol(sym_named(&hir, &resolved, "fv")).ty;
        let n_sym = sym_named(&hir, &resolved, "n");
        let m_sym = sym_named(&hir, &resolved, "m");
        let c_sym = sym_named(&hir, &resolved, "c");
        let vp_sym = sym_named(&hir, &resolved, "vp");
        let n_rty = resolved.symbol(n_sym).ty;
        let vla_arr_sym = sym_named(&hir, &resolved, "vla_arr");
        let vla_arr_rty = resolved.symbol(vla_arr_sym).ty;
        let vla_2d_rty = resolved.symbol(sym_named(&hir, &resolved, "vla_2d")).ty;
        let fixed_arr_rty = resolved.symbol(sym_named(&hir, &resolved, "fixed_arr")).ty;
        let unsized_vla_rty = peel_elem_or_self(
            &resolved,
            resolved
                .symbol(sym_named(&hir, &resolved, "p_unsized_vla"))
                .ty,
        );
        let unsized_vm_rty = peel_elem_or_self(
            &resolved,
            resolved
                .symbol(sym_named(&hir, &resolved, "p_unsized_vm"))
                .ty,
        );
        let arr_of_vla_ptr_rty = resolved
            .symbol(sym_named(&hir, &resolved, "arr_of_vla_ptr"))
            .ty;
        let fn_ret_vla_rty = peel_elem_or_self(
            &resolved,
            resolved.symbol(sym_named(&hir, &resolved, "fn_ret_vla")).ty,
        );
        let non_vla_p_rty = resolved.symbol(sym_named(&hir, &resolved, "non_vla_p")).ty;

        let mut fl = make_fn_lowerer(&mut lowerer, driver_sym, driver_node);
        // Bind n, m, c, vp slots so pure VLA dim lowering succeeds for ternary depth/leaf mismatch tests
        for (sym, ty) in [
            (n_sym, i32_ty),
            (m_sym, i32_ty),
            (c_sym, i32_ty),
            (vp_sym, fl.parent.module.ty_ptr().unwrap()),
        ] {
            let slot = fl.builder().unwrap().add_slot(None, ty, None).unwrap();
            fl.locals.insert(sym, VarStorage::Slot(slot));
            fl.param_symbols.insert(sym);
        }

        // expr_refs_prototype_param
        assert!(!fl.expr_refs_prototype_param(unres_name));
        assert!(fl.expr_refs_prototype_param(other_p_name));
        assert!(!fl.expr_refs_prototype_param(unres_gen_none));
        assert!(!fl.expr_refs_prototype_param(unres_gen_oob));

        // lower_local_type_alias & emit_vla_dims_product(&[])
        fl.lower_local_type_alias(raw_int0, void_hir_ty).unwrap();
        let _ = fl.emit_vla_dims_product(&[]).unwrap();

        // lower_vla_array_dims & lower_ptr_to_vla_type_bounds_inner (all L3655-3700 & L3802-3827!)
        assert!(
            fl.lower_vla_array_dims(None, void_hir_ty, n_rty)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_vla_array_dims(None, void_hir_ty, fixed_arr_rty)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_vla_array_dims(None, arr_void_unsized_hty, unsized_vla_rty)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_vla_array_dims(None, arr_void_unsized_hty, unsized_vm_rty)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_vla_array_dims(None, arr_void_4_hty, vla_2d_rty)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_ptr_to_vla_type_bounds_inner(None, void_hir_ty, arr_of_vla_ptr_rty)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_ptr_to_vla_type_bounds_inner(None, void_hir_ty, fn_ret_vla_rty)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_ptr_to_vla_type_bounds_inner(None, void_hir_ty, vla_arr_rty)
                .unwrap()
                .is_none()
        );

        // expr_has_runtime_vla_bounds
        let _ = fl.expr_has_runtime_vla_bounds(var_init_expr(&hir, "addr_vla_cl"));
        assert!(!fl.expr_has_runtime_vla_bounds(addr_of_lit));
        assert!(!fl.expr_has_runtime_vla_bounds(raw_int0));

        // is_pure_trap_free_vla_name & dim_expr
        assert!(!fl.is_pure_trap_free_vla_name(unres_name));
        let fv_sym = sym_named(&hir, &resolved, "fv");
        let fv_name = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(fv_sym)
        });
        assert!(!fl.is_pure_trap_free_vla_name(fv_name));
        assert!(!fl.is_pure_trap_free_vla_dim_expr(var_init_expr(&hir, "cast_f"), 0));

        // lookup/lower_pure/lower_vla_expr_size/lower_vla_ptr_expr_size
        assert!(fl.lookup_vla_array_dims_impl(fv_name, false).is_none());
        assert!(fl.lookup_vla_array_dims_impl(raw_int0, false).is_none());
        assert!(
            fl.lookup_vla_ptr_dims_impl(var_init_expr(&hir, "t_novla"), false)
                .is_none()
        );
        assert!(
            fl.lookup_vla_ptr_deref_or_index(var_init_expr(&hir, "d1"), fv_name, false)
                .is_none()
        );
        assert!(
            fl.lower_pure_vla_cast_type_only_deref_or_index(unres_deref, raw_int0)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_pure_vla_cast_type_only_deref_or_index(var_init_expr(&hir, "d1"), fv_name)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_pure_vla_cast_type_only(unres_cast)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_pure_vla_cast_type_only(var_init_expr(&hir, "addr_nonvla"))
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_pure_vla_cast_type_only(var_init_expr(&hir, "t_novla"))
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_pure_vla_cast_type_only(tern_diff_leaf)
                .unwrap()
                .is_some()
        );
        assert!(
            fl.lower_pure_vla_cast_type_only(tern_diff_depth)
                .unwrap()
                .is_some()
        );

        assert!(fl.lower_vla_expr_size(unres_name).unwrap().is_none());
        assert!(fl.lower_vla_expr_size(fv_name).unwrap().is_none());
        assert!(fl.lower_vla_expr_size(raw_int0).unwrap().is_none());
        assert!(fl.lower_vla_ptr_expr_size(unres_deref).unwrap().is_none());
        assert!(
            fl.lower_vla_ptr_expr_size(var_init_expr(&hir, "d1"))
                .unwrap()
                .is_none()
        );
        assert!(fl.lower_vla_ptr_expr_size(unres_idx).unwrap().is_none());
        assert!(
            fl.lower_vla_ptr_expr_size(var_init_expr(&hir, "d2"))
                .unwrap()
                .is_none()
        );
        assert!(fl.lower_vla_ptr_expr_size(unres_name).unwrap().is_none());
        assert!(fl.lower_vla_ptr_expr_size(fv_name).unwrap().is_none());
        assert!(fl.lower_vla_ptr_expr_size(unres_cast).unwrap().is_none());
        assert!(
            fl.lower_vla_ptr_expr_size(var_init_expr(&hir, "t_novla"))
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_vla_ptr_expr_size(unres_tern_vla)
                .unwrap()
                .is_none()
        );
        assert!(
            fl.lower_vla_ptr_expr_size(var_init_expr(&hir, "t_void_vla"))
                .unwrap()
                .is_none()
        );
        assert!(fl.lower_vla_ptr_expr_size(raw_int0).unwrap().is_none());

        // lower_rvalue SizeofExpr on VLA where lower_vla_expr_size returns None (L7368)
        let sz_vla_res = fl.lower_rvalue(var_init_expr(&hir, "sz_vla"));
        assert!(sz_vla_res.is_err());

        // lower_stmt nested function & lower_local_var VLA init / None / constexpr no init
        assert!(fl.lower_stmt(nested_fn).is_err());
        let vla_node = var_node_of("vla_arr");
        assert!(
            fl.lower_local_var(
                vla_node,
                resolved.symbol(vla_arr_sym).name,
                void_hir_ty,
                DeclFlags::default(),
                Some(&HirInit::Expr(raw_int0)),
            )
            .is_err()
        );
        assert!(
            fl.lower_local_var(
                vla_node,
                resolved.symbol(vla_arr_sym).name,
                void_hir_ty,
                DeclFlags::default(),
                None,
            )
            .is_err()
        );
        let c_var_node = var_node_of("d1");
        let ce_flags = DeclFlags {
            constexpr: true,
            ..DeclFlags::default()
        };
        fl.lower_local_var(c_var_node, d1_sym, void_hir_ty, ce_flags, None)
            .unwrap();

        // lower_switch (float literal!), convert_to_bool, lower_lvalue, bitfield, step_value, FRem, apply_compound_op, coerce_mir_raw, emit_byte_range_zero(0)
        let f_val = fl
            .builder()
            .unwrap()
            .const_val(ConstValue::f32(1.5))
            .unwrap();
        let s_val = fl
            .builder()
            .unwrap()
            .const_val(ConstValue::Zero(sv_mty))
            .unwrap();
        let p_val = fl
            .builder()
            .unwrap()
            .const_val(ConstValue::NullPtr)
            .unwrap();
        let i_val = fl.builder().unwrap().const_int(IntBits::I32, 1).unwrap();

        assert!(
            fl.lower_switch(var_init_expr(&hir, "flit"), res_int0)
                .is_err()
        );
        assert!(fl.convert_to_bool(s_val, sv_rty).is_err());
        assert!(fl.lower_lvalue(fv_name).is_err());
        assert!(
            fl.load_bitfield(p_val, sv_mty, 0, 3, fv_rty, MemFlags::default())
                .is_err()
        );
        assert!(
            fl.store_bitfield(p_val, sv_mty, 0, f_val, fv_rty, MemFlags::default())
                .is_err()
        );
        assert_eq!(fl.truncate_to_bitfield(f_val, 3, fv_rty).unwrap(), f_val);
        assert!(fl.step_value(raw_int0, s_val, sv_rty, 1).is_err());
        assert!(
            fl.apply_compound_op(
                None,
                non_vla_p_rty,
                p_val,
                BinaryOp::Mul,
                None,
                i_val,
                n_rty,
            )
            .is_err()
        );
        let i1_ty_fl = fl.parent.module.ty_i1().unwrap();
        assert!(fl.coerce_mir_raw(s_val, true, i1_ty_fl, true).is_err());
        assert!(fl.coerce_mir_raw(s_val, true, i32_ty, true).is_err());

        let f_slot = fl
            .builder()
            .unwrap()
            .add_slot(Some("fv"), f32_ty, None)
            .unwrap();
        fl.locals.insert(fv_sym, VarStorage::Slot(f_slot));
        let _ = fl
            .lower_binary(BinaryOp::Rem, fv_name, fv_name, fv_rty)
            .unwrap();

        let mut budget = 10_usize;
        fl.emit_byte_range_zero(p_val, 0, 0, &mut budget).unwrap();

        let arr_ovf_inner = fl
            .parent
            .module
            .intern_type(MirType::Array {
                elem: i32_ty,
                len: u64::MAX,
            })
            .unwrap();
        let arr_ovf = fl
            .parent
            .module
            .intern_type(MirType::Array {
                elem: arr_ovf_inner,
                len: u64::MAX,
            })
            .unwrap();
        let ovf_struct = fl
            .parent
            .module
            .intern_type(MirType::Struct {
                name: None,
                fields: vec![StructField {
                    name: None,
                    ty: arr_ovf,
                    bit_width: None,
                }],
                packed: false,
            })
            .unwrap();
        assert!(!fl.type_may_have_internal_padding(sv_rty, ovf_struct, dl));
        fl.zero_aggregate_padding_bytes(p_val, sv_rty, ovf_struct, dl, &mut budget)
            .unwrap();

        // Sparse HIR for expr_has_runtime_vla_bounds L3906, L3921 & lower_pure_vla_cast_type_only L4388
        let vla_arr_ref = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(vla_arr_sym)
        });
        #[expect(
            clippy::cast_possible_truncation,
            reason = "test HIR context has far fewer than u32::MAX nodes"
        )]
        let max_nid = hir.node_count() as u32 + 1;
        let fake_addr = HirNodeId::from_raw(max_nid - 1);
        let h_sparse = make_hir_sparse(
            max_nid,
            &[
                (
                    vla_p_cast,
                    HirNode::Unary {
                        op: UnaryOp::AddressOf,
                        operand: vla_arr_ref,
                    },
                ),
                (vla_arr_ref, HirNode::Nullptr),
                (fake_addr, HirNode::Nullptr),
            ],
            sp,
        );
        let mut l_sp = make_lowerer(&h_sparse, &resolved, Some(dl));
        let drv_sym_n = hir.resolve(resolved.symbol(driver_sym).name).unwrap();
        let drv_void = l_sp.module.ty_void().unwrap();
        let drv_sig = l_sp
            .module
            .intern_type(MirType::Func {
                params: Vec::new(),
                ret: drv_void,
                variadic: false,
            })
            .unwrap();
        let drv_mname = l_sp.module.intern(drv_sym_n).unwrap();
        let drv_fid = l_sp
            .module
            .add_func(MirFunction::new(drv_mname, drv_sig, Linkage::External, sp))
            .unwrap();
        l_sp.func_map.insert(driver_sym, drv_fid);
        let mut fl_sp = make_fn_lowerer(&mut l_sp, driver_sym, driver_node);
        assert!(!fl_sp.expr_has_runtime_vla_bounds(vla_p_cast));
        assert!(
            fl_sp
                .lower_pure_vla_cast_type_only(vla_p_cast)
                .unwrap()
                .is_none()
        );

        let h_sparse2 = make_hir_sparse(max_nid, &[(vla_p_cast, HirNode::Nullptr)], sp);
        let mut l_sp2 = make_lowerer(&h_sparse2, &resolved, Some(dl));
        let drv_void2 = l_sp2.module.ty_void().unwrap();
        let drv_sig2 = l_sp2
            .module
            .intern_type(MirType::Func {
                params: Vec::new(),
                ret: drv_void2,
                variadic: false,
            })
            .unwrap();
        let drv_mname2 = l_sp2.module.intern(drv_sym_n).unwrap();
        let drv_fid2 = l_sp2
            .module
            .add_func(MirFunction::new(
                drv_mname2,
                drv_sig2,
                Linkage::External,
                sp,
            ))
            .unwrap();
        l_sp2.func_map.insert(driver_sym, drv_fid2);
        let fl_sp2 = make_fn_lowerer(&mut l_sp2, driver_sym, driver_node);
        assert!(!fl_sp2.expr_has_runtime_vla_bounds(vla_p_cast));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises defensive FnLowerer aggregate init, zero_untouched_subobjects, and unprototyped call paths"
    )]
    fn unit_fn_lowerer_aggregates_and_calls() {
        let dl = DataLayout::lp64();
        let mut hir = parse_c_hir(
            "
            union U_ZA { int z[0]; int x; };
            union U_Empty {};
            union U_Unn { int : 4; };
            union U_Wrap { union U_ZA u; int k; };
            struct S_Wrap { union U_ZA u; int x; };
            typedef int z0_t[0];
            void void_target(void) {}
            int real_fn();
            void caller(void) {
                z0_t arr_z0[2];
                union U_ZA arr[2];
                union U_Empty eu;
                union U_Unn uu;
                union U_Wrap uw;
                struct S_Wrap sw;
                int sc = 0;
                int sc5 = 5;
                (void)arr_z0; (void)arr; (void)eu; (void)uu; (void)uw; (void)sw; (void)sc; (void)sc5;
                (void)real_fn();
            }
            ",
        );
        let real_fn_decl = node_matching(
            &hir,
            |_, n| matches!(n, HirNode::Function { name, .. } if hir.resolve(*name).ok() == Some("real_fn")),
        );
        hir.mark_unprototyped_function(real_fn_decl);
        let resolved = resolve_with_layout(&hir, Some(dl.hir_resolve_layout_for(&hir))).unwrap();

        let sp = hir.span(HirNodeId::from_raw(0));
        let zero_n = node_matching(&hir, |id, n| {
            matches!(n, HirNode::IntLiteral(0)) && resolved.node_type(id).is_some()
        });
        let five_n = node_matching(&hir, |id, n| {
            matches!(n, HirNode::IntLiteral(5)) && resolved.node_type(id).is_some()
        });
        let bad_sym = hir.intern("bad_f").unwrap();
        let u_sym = hir.intern("u").unwrap();

        let caller_sym = sym_named(&hir, &resolved, "caller");
        let caller_node = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Function { .. }) && resolved.resolution(id) == Some(caller_sym)
        });
        let real_fn_sym = sym_named(&hir, &resolved, "real_fn");
        let real_fn_name = node_matching(&hir, |id, n| {
            matches!(n, HirNode::Name(_)) && resolved.resolution(id) == Some(real_fn_sym)
        });
        let arr_z0_rty = resolved.symbol(sym_named(&hir, &resolved, "arr_z0")).ty;
        let arr_rty = resolved.symbol(sym_named(&hir, &resolved, "arr")).ty;
        let eu_rty = resolved.symbol(sym_named(&hir, &resolved, "eu")).ty;
        let uu_rty = resolved.symbol(sym_named(&hir, &resolved, "uu")).ty;
        let uw_rty = resolved.symbol(sym_named(&hir, &resolved, "uw")).ty;
        let sw_rty = resolved.symbol(sym_named(&hir, &resolved, "sw")).ty;
        let sc_rty = resolved.symbol(sym_named(&hir, &resolved, "sc")).ty;

        let mut lowerer = make_lowerer(&hir, &resolved, Some(dl));
        register_module_decls(&mut lowerer, sp);
        let arr_z0_mty = lowerer.lower_type(arr_z0_rty).unwrap();
        let arr_mty = lowerer.lower_type(arr_rty).unwrap();
        let eu_mty = lowerer.lower_type(eu_rty).unwrap();
        let uu_mty = lowerer.lower_type(uu_rty).unwrap();
        let uw_mty = lowerer.lower_type(uw_rty).unwrap();
        let sw_mty = lowerer.lower_type(sw_rty).unwrap();
        let sc_mty = lowerer.lower_type(sc_rty).unwrap();

        let void_target_sym = sym_named(&hir, &resolved, "void_target");
        let void_target_fid = *lowerer.func_map.get(&void_target_sym).unwrap();
        lowerer.func_map.insert(real_fn_sym, void_target_fid);
        let mut fl = make_fn_lowerer(&mut lowerer, caller_sym, caller_node);
        let addr = fl
            .builder()
            .unwrap()
            .const_val(ConstValue::NullPtr)
            .unwrap();
        let q = Qualifiers::default();
        let q_vol = Qualifiers {
            is_volatile: true,
            ..Qualifiers::default()
        };
        let mut tr = AggregateInitTracker::default();
        let mut path = Vec::new();

        let e_arr = vec![
            InitEntry {
                designators: vec![Designator::Field(bad_sym)],
                value: HirInit::Expr(zero_n),
            },
            InitEntry {
                designators: vec![Designator::Index(five_n)],
                value: HirInit::Expr(zero_n),
            },
            InitEntry {
                designators: vec![Designator::Index(zero_n)],
                value: HirInit::Expr(zero_n),
            },
        ];
        let e_zero = vec![InitEntry {
            designators: Vec::new(),
            value: HirInit::Expr(zero_n),
        }];
        let e_five = vec![InitEntry {
            designators: Vec::new(),
            value: HirInit::Expr(five_n),
        }];
        let e_u = vec![
            InitEntry {
                designators: vec![Designator::Field(bad_sym)],
                value: HirInit::Expr(zero_n),
            },
            InitEntry {
                designators: vec![Designator::Field(u_sym)],
                value: HirInit::Expr(zero_n),
            },
        ];

        for (rty, mty, entries, lead, is_root) in [
            (arr_rty, arr_mty, &e_arr, LeadDesig::None, true),
            (arr_rty, arr_mty, &e_zero, LeadDesig::Consumed, false),
            (arr_z0_rty, arr_z0_mty, &e_five, LeadDesig::Consumed, false),
            (arr_z0_rty, arr_z0_mty, &e_five, LeadDesig::None, false),
        ] {
            let mut pos = 0;
            fl.lower_init_aggregate_into(
                addr, rty, mty, entries, &mut pos, q, lead, is_root, true, &mut tr, &mut path,
            )
            .unwrap();
        }

        tr.active_union_field.insert(path.clone(), 0);
        let mut pos = 0;
        fl.lower_init_aggregate_into(
            addr,
            uw_rty,
            uw_mty,
            &e_zero,
            &mut pos,
            q,
            LeadDesig::None,
            false,
            true,
            &mut tr,
            &mut path,
        )
        .unwrap();
        tr.clear_subtree(&path);

        for lead in [LeadDesig::Consumed, LeadDesig::None] {
            let mut pos = 0;
            fl.lower_init_aggregate_into(
                addr, uu_rty, uu_mty, &e_zero, &mut pos, q, lead, false, true, &mut tr, &mut path,
            )
            .unwrap();
        }

        for (entries, lead, is_root) in [
            (&e_u, LeadDesig::None, true),
            (&e_zero, LeadDesig::None, true),
            (&e_zero, LeadDesig::Consumed, false),
            (&e_zero, LeadDesig::None, false),
        ] {
            tr.clear_subtree(&path);
            let mut pos = 0;
            fl.lower_init_aggregate_into(
                addr, uw_rty, uw_mty, entries, &mut pos, q, lead, is_root, true, &mut tr, &mut path,
            )
            .unwrap();
        }
        let mut pos = 0;
        fl.lower_init_aggregate_into(
            addr,
            sw_rty,
            sw_mty,
            &e_u,
            &mut pos,
            q,
            LeadDesig::None,
            true,
            true,
            &mut tr,
            &mut path,
        )
        .unwrap();
        let mut pos = 0;
        assert!(
            fl.lower_init_aggregate_into(
                addr,
                sc_rty,
                sc_mty,
                &e_zero,
                &mut pos,
                q,
                LeadDesig::None,
                true,
                true,
                &mut tr,
                &mut path,
            )
            .is_err()
        );

        // zero_untouched_subobjects: non-empty path=[0] with root_len=0 makes is_touched_whole_within(&[0], 0) == true!
        let mut budget = 16_usize;
        let mut sub_path = vec![0_u64];
        tr.clear_subtree(&[]);
        tr.mark_whole(&[0]);
        tr.mark_needs_rezero(&[0, 0]);
        fl.zero_untouched_subobjects(
            addr,
            eu_rty,
            eu_mty,
            q_vol,
            &tr,
            &mut sub_path,
            0,
            &mut budget,
        )
        .unwrap();
        tr.clear_subtree(&[]);
        tr.mark_prezeroed_union(&[0]);
        fl.zero_untouched_subobjects(
            addr,
            eu_rty,
            eu_mty,
            q_vol,
            &tr,
            &mut sub_path,
            0,
            &mut budget,
        )
        .unwrap();
        tr.clear_subtree(&[]);
        tr.active_union_field.insert(vec![0], 99);
        fl.zero_untouched_subobjects(
            addr,
            uw_rty,
            uw_mty,
            q_vol,
            &tr,
            &mut sub_path,
            0,
            &mut budget,
        )
        .unwrap();
        tr.clear_subtree(&[]);
        tr.active_union_field.insert(vec![0], 0);
        tr.mark_whole(&[0]);
        tr.mark_needs_rezero(&[0, 0]);
        fl.zero_untouched_subobjects(
            addr,
            uw_rty,
            uw_mty,
            q_vol,
            &tr,
            &mut sub_path,
            0,
            &mut budget,
        )
        .unwrap();
        tr.clear_subtree(&[]);
        tr.mark_whole(&[0]);
        tr.mark_needs_rezero(&[0, 0]);
        fl.zero_untouched_subobjects(
            addr,
            sc_rty,
            sc_mty,
            q_vol,
            &tr,
            &mut sub_path,
            0,
            &mut budget,
        )
        .unwrap();

        // lower_call_parts: unprototyped direct call with mismatched target_ret != mret (L8404)
        let (callee, _, _) = fl.lower_call_parts(real_fn_name, &[]).unwrap();
        assert!(matches!(callee, Callee::Indirect { .. }));
    }
}

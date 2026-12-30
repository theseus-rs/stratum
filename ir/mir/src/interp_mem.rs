//! Provenance-tracked memory model and runtime value representation for the MIR interpreter.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::layout::{BitFieldLayout, DataLayout, Endian, LayoutSizeMemo, checked_align_up};
use crate::model::{FuncId, GlobalId, MirModule};
use crate::types::{FloatKind, IntBits, MirType, MirTypeId};
use crate::value::ConstValue;
use alloc::collections::BTreeMap;
#[cfg(not(target_has_atomic = "ptr"))]
use alloc::rc::Rc as Arc;
#[cfg(target_has_atomic = "ptr")]
use alloc::sync::Arc;
use core::fmt;
use core::ops::{Index, IndexMut};
use stratum_utils::{HashMap, HashSet};

/// Identifier for a provenance-tracked memory allocation inside [`InterpMemory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AllocId(pub u32);

/// Per-byte pointer provenance tag stored alongside bytes in [`InterpMemory`] and
/// [`InterpValue::Raw`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ByteProv {
    /// Byte belongs to a pointer referencing [`AllocId`].
    Alloc(AllocId),
    /// Byte belongs to a function pointer referencing [`FuncId`].
    Func(FuncId),
}

/// Runtime pointer value combining optional allocation provenance and byte offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PointerVal {
    /// Owning allocation, or `None` for null / integer-cast raw addresses.
    pub alloc: Option<AllocId>,
    /// Byte offset from the allocation base (or raw address when `alloc` is `None`).
    pub offset: i64,
}

impl PointerVal {
    /// Returns the null pointer (`alloc = None, offset = 0`).
    #[must_use]
    pub const fn null() -> Self {
        Self {
            alloc: None,
            offset: 0,
        }
    }

    /// Constructs a pointer pointing `offset` bytes from `alloc`.
    #[must_use]
    pub const fn from_alloc(alloc: AllocId, offset: i64) -> Self {
        Self {
            alloc: Some(alloc),
            offset,
        }
    }

    /// Constructs an unbacked raw address pointer (from `inttoptr` outside live allocations).
    #[must_use]
    pub const fn raw_addr(addr: i64) -> Self {
        Self {
            alloc: None,
            offset: addr,
        }
    }

    /// Returns a pointer displaced by `delta` bytes while preserving provenance.
    #[must_use]
    pub const fn wrapping_byte_add(self, delta: i64) -> Self {
        Self {
            alloc: self.alloc,
            offset: self.offset.wrapping_add(delta),
        }
    }
}

/// Runtime value produced and consumed by [`MirInterpreter`](crate::MirInterpreter).
#[derive(Debug)]
pub enum InterpValue {
    /// Unit / void result.
    Void,
    /// Masked signless integer of `bits` (`1..=128`).
    Int {
        /// Bit width.
        bits: IntBits,
        /// Masked unsigned bit pattern.
        value: u128,
    },
    /// Exact IEEE-754 `f32` bit pattern.
    Float32(u32),
    /// Exact IEEE-754 `f64` bit pattern.
    Float64(u64),
    /// Exact IEEE-754 `f128` bit pattern.
    Float128(u128),
    /// Provenance-tracked data pointer.
    Ptr(PointerVal),
    /// Pointer to a module function.
    FuncPtr(FuncId),
    /// Structured aggregate (`Array`, `Struct`) or SIMD `Vector`.
    Aggregate {
        /// Type of the aggregate or vector.
        ty: MirTypeId,
        /// Element/field/lane values.
        elements: Vec<Self>,
    },
    /// Raw byte representation for whole-union or bit-field struct values, preserving
    /// per-bit initialization masks and pointer provenance.
    Raw {
        /// Aggregate type.
        ty: MirTypeId,
        /// Raw byte image in target layout order.
        bytes: Vec<u8>,
        /// Per-byte initialization bitmasks (bit `b` set iff bit `b` of the corresponding byte is
        /// initialized; `0xff` = all bits initialized, `0x00` = uninitialized).
        init: Vec<u8>,
        /// Per-byte pointer provenance tags.
        prov: Vec<Option<ByteProv>>,
    },
    /// Uninitialized / undefined runtime value of type `MirTypeId`.
    Undef(MirTypeId),
}

impl InterpValue {
    /// Constructs a masked integer runtime value.
    #[must_use]
    pub const fn int(bits: IntBits, value: u128) -> Self {
        Self::Int {
            bits,
            value: bits.trunc(value),
        }
    }

    /// Constructs an `i1` boolean runtime value.
    #[must_use]
    pub const fn bool(value: bool) -> Self {
        Self::Int {
            bits: IntBits::I1,
            value: if value { 1 } else { 0 },
        }
    }

    /// Constructs an `i32` runtime value from a signed Rust `i32`.
    #[must_use]
    #[expect(
        clippy::cast_sign_loss,
        reason = "two's-complement bit representation of signed i32"
    )]
    pub const fn i32(value: i32) -> Self {
        Self::int(IntBits::I32, (value as u32) as u128)
    }

    /// Constructs an `i64` runtime value from a signed Rust `i64`.
    #[must_use]
    #[expect(
        clippy::cast_sign_loss,
        reason = "two's-complement bit representation of signed i64"
    )]
    pub const fn i64(value: i64) -> Self {
        Self::int(IntBits::I64, (value as u64) as u128)
    }

    /// Constructs an initialized, provenance-free [`InterpValue::Raw`] value.
    #[must_use]
    pub fn raw_bytes(ty: MirTypeId, bytes: Vec<u8>) -> Self {
        let len = bytes.len();
        Self::Raw {
            ty,
            bytes,
            init: vec![INIT_ALL; len],
            prov: vec![None; len],
        }
    }

    /// Extracts the masked integer bits and value if this is an `Int`.
    #[must_use]
    pub const fn as_int(&self) -> Option<(IntBits, u128)> {
        match self {
            Self::Int { bits, value } => Some((*bits, *value)),
            _ => None,
        }
    }

    /// Extracts the signed integer value (sign-extended from its bit width) if this is an `Int`.
    #[must_use]
    pub const fn as_signed_int(&self) -> Option<i128> {
        match self {
            Self::Int { bits, value } => Some(bits.sext(*value)),
            _ => None,
        }
    }

    /// Constructs a deterministic zero value of `ty` using default host memory and aggregate
    /// element limits.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `ty` overflows host sizes or exceeds the host memory or
    /// aggregate element budget.
    pub fn zero_for_type(module: &MirModule, layout: DataLayout, ty: MirTypeId) -> Result<Self> {
        Self::zero_for_type_with_limits(
            module,
            layout,
            ty,
            DEFAULT_MAX_MEMORY_BYTES,
            DEFAULT_MAX_AGGREGATE_ELEMENTS,
        )
    }

    pub(crate) fn zero_for_type_with_limits(
        module: &MirModule,
        layout: DataLayout,
        ty: MirTypeId,
        max_memory_bytes: usize,
        max_aggregate_elements: usize,
    ) -> Result<Self> {
        if !layout.is_valid() {
            return Err(Error::Interp(format!(
                "invalid data layout: pointer_bytes={}, pointer_align={}, max_int_align={}, f128_align={}",
                layout.pointer_bytes, layout.pointer_align, layout.max_int_align, layout.f128_align
            )));
        }
        let mut size_memo = LayoutSizeMemo::default();
        let mut elem_memo: HashMap<MirTypeId, (usize, usize)> = HashMap::default();
        let mut acyclic_memo: HashSet<MirTypeId> = HashSet::default();
        let _ = check_materialized_elements_and_bytes_with_memo(
            module,
            layout,
            ty,
            max_aggregate_elements,
            max_memory_bytes,
            &mut elem_memo,
            &mut size_memo,
            &mut acyclic_memo,
        )?;
        if !module.ty(ty).is_scalar() {
            let _ = checked_layout_size_with_memo(layout, module, ty, &mut size_memo)?;
        }
        let mut remaining_bytes = max_memory_bytes;
        let mut remaining_elements = max_aggregate_elements;
        Self::zero_for_type_inner(
            module,
            layout,
            ty,
            &mut remaining_bytes,
            &mut remaining_elements,
            &mut size_memo,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iteratively materializes zero values for every MIR type variant while enforcing cumulative byte and element budgets"
    )]
    fn zero_for_type_inner(
        module: &MirModule,
        layout: DataLayout,
        root_ty: MirTypeId,
        remaining_bytes: &mut usize,
        remaining_elements: &mut usize,
        size_memo: &mut LayoutSizeMemo,
    ) -> Result<Self> {
        enum ZeroFrame<'a> {
            Repeat {
                ty: MirTypeId,
                count: usize,
                before_bytes: usize,
                before_elems: usize,
            },
            Struct {
                ty: MirTypeId,
                fields: &'a [crate::types::StructField],
                next_idx: usize,
                elements: Vec<InterpValue>,
            },
        }

        let mut stack: Vec<ZeroFrame<'_>> = Vec::new();
        let mut cur_ty = root_ty;

        'outer: loop {
            charge_elements(remaining_elements, 1)?;
            let mut produced: Option<Self> = None;
            match module.ty(cur_ty) {
                MirType::Void | MirType::Func { .. } => {
                    produced = Some(Self::Void);
                }
                MirType::Ptr => {
                    produced = Some(Self::Ptr(PointerVal::null()));
                }
                MirType::Int(bits) => {
                    produced = Some(Self::int(*bits, 0));
                }
                MirType::Float(FloatKind::F32) => {
                    produced = Some(Self::Float32(0));
                }
                MirType::Float(FloatKind::F64) => {
                    produced = Some(Self::Float64(0));
                }
                MirType::Float(FloatKind::F128) => {
                    produced = Some(Self::Float128(0));
                }
                MirType::Vector { elem, lanes } => {
                    if !module.get_ty(*elem).is_some_and(MirType::is_scalar) {
                        return Err(Error::Interp(
                            "vector constant element must be a scalar type".to_string(),
                        ));
                    }
                    let count = usize::from(*lanes);
                    if count == 0 {
                        produced = Some(Self::Aggregate {
                            ty: cur_ty,
                            elements: Vec::new(),
                        });
                    } else {
                        charge_elem_slots(remaining_bytes, count)?;
                        stack.push(ZeroFrame::Repeat {
                            ty: cur_ty,
                            count,
                            before_bytes: *remaining_bytes,
                            before_elems: *remaining_elements,
                        });
                        cur_ty = *elem;
                    }
                }
                MirType::Array { elem, len } => {
                    if *len == 0 {
                        produced = Some(Self::Aggregate {
                            ty: cur_ty,
                            elements: Vec::new(),
                        });
                    } else {
                        let count = try_u64_to_usize(*len, "array element count overflow")?;
                        charge_elem_slots(remaining_bytes, count)?;
                        stack.push(ZeroFrame::Repeat {
                            ty: cur_ty,
                            count,
                            before_bytes: *remaining_bytes,
                            before_elems: *remaining_elements,
                        });
                        cur_ty = *elem;
                    }
                }
                MirType::Struct { fields, .. } => {
                    if fields.iter().any(|f| f.bit_width.is_some()) {
                        let sz = checked_layout_size_with_memo(layout, module, cur_ty, size_memo)?;
                        charge_bytes(remaining_bytes, sz)?;
                        let bytes = vec![0_u8; sz];
                        let mut init = vec![INIT_NONE; sz];
                        fill_zero_init_mask(layout, module, cur_ty, &mut init, size_memo)?;
                        produced = Some(Self::Raw {
                            ty: cur_ty,
                            bytes,
                            init,
                            prov: vec![None; sz],
                        });
                    } else if fields.is_empty() {
                        produced = Some(Self::Aggregate {
                            ty: cur_ty,
                            elements: Vec::new(),
                        });
                    } else {
                        charge_elem_slots(remaining_bytes, fields.len())?;
                        let first_ty = fields.index(0).ty;
                        stack.push(ZeroFrame::Struct {
                            ty: cur_ty,
                            fields,
                            next_idx: 1,
                            elements: Vec::with_capacity(fields.len()),
                        });
                        cur_ty = first_ty;
                    }
                }
                MirType::Union { .. } => {
                    let sz = checked_layout_size_with_memo(layout, module, cur_ty, size_memo)?;
                    charge_bytes(remaining_bytes, sz)?;
                    produced = Some(Self::raw_bytes(cur_ty, vec![0; sz]));
                }
            }

            let Some(mut val) = produced else {
                continue;
            };

            while let Some(frame) = stack.pop() {
                match frame {
                    ZeroFrame::Repeat {
                        ty,
                        count,
                        before_bytes,
                        before_elems,
                    } => {
                        let per_elem_bytes = before_bytes - *remaining_bytes;
                        let per_elem_count = before_elems - *remaining_elements;
                        if count > 1 {
                            if per_elem_bytes > 0 {
                                let extra_bytes = per_elem_bytes.saturating_mul(count - 1);
                                charge_bytes(remaining_bytes, extra_bytes)?;
                            }
                            let extra_elems = per_elem_count.saturating_mul(count - 1);
                            charge_elements(remaining_elements, extra_elems)?;
                        }
                        val = Self::Aggregate {
                            ty,
                            elements: vec![val; count],
                        };
                    }
                    ZeroFrame::Struct {
                        ty,
                        fields,
                        next_idx,
                        mut elements,
                    } => {
                        elements.push(val);
                        if let Some(next_field) = fields.get(next_idx) {
                            cur_ty = next_field.ty;
                            stack.push(ZeroFrame::Struct {
                                ty,
                                fields,
                                next_idx: next_idx + 1,
                                elements,
                            });
                            continue 'outer;
                        }
                        val = Self::Aggregate { ty, elements };
                    }
                }
            }
            return Ok(val);
        }
    }

    /// Converts a scalar or vector [`InterpValue`] into a [`ConstValue`] for constant evaluation.
    #[must_use]
    pub fn to_const_value(&self) -> Option<ConstValue> {
        struct Frame<'a> {
            ty: MirTypeId,
            elements: &'a [InterpValue],
            next_idx: usize,
            out: Vec<ConstValue>,
        }

        let mut stack: Vec<Frame<'_>> = Vec::new();
        let mut cur = self;
        'outer: loop {
            let mut val: ConstValue = match cur {
                Self::Int { bits, value } => ConstValue::Int {
                    bits: *bits,
                    value: *value,
                },
                Self::Float32(b) => ConstValue::Float32(*b),
                Self::Float64(b) => ConstValue::Float64(*b),
                Self::Float128(b) => ConstValue::Float128(*b),
                Self::Aggregate { ty, elements } => {
                    if let Some(first) = elements.first() {
                        stack.push(Frame {
                            ty: *ty,
                            elements,
                            next_idx: 1,
                            out: Vec::with_capacity(elements.len()),
                        });
                        cur = first;
                        continue;
                    }
                    ConstValue::Aggregate {
                        ty: *ty,
                        elements: Vec::new(),
                    }
                }
                _ => return None,
            };

            while let Some(mut frame) = stack.pop() {
                frame.out.push(val);
                if let Some(next) = frame.elements.get(frame.next_idx) {
                    frame.next_idx += 1;
                    stack.push(frame);
                    cur = next;
                    continue 'outer;
                }
                val = ConstValue::Aggregate {
                    ty: frame.ty,
                    elements: frame.out,
                };
            }
            return Some(val);
        }
    }

    /// Materializes a [`ConstValue`] into an [`InterpValue`] using `mem` for global addresses.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if a referenced global has no backing allocation or host memory
    /// / aggregate budgets are exceeded.
    pub fn from_const_value(
        module: &MirModule,
        mem: &InterpMemory,
        cv: &ConstValue,
    ) -> Result<Self> {
        mem.ensure_valid_layout()?;
        let mut remaining_bytes = mem.remaining_value_bytes();
        let mut remaining_elements = mem.max_aggregate_elements();
        Self::from_const_value_with_budget(
            module,
            mem,
            cv,
            &mut remaining_bytes,
            &mut remaining_elements,
        )
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iteratively materializes all ConstValue forms while enforcing cumulative host byte and element budgets"
    )]
    fn from_const_value_with_budget(
        module: &MirModule,
        mem: &InterpMemory,
        root_cv: &ConstValue,
        remaining_bytes: &mut usize,
        remaining_elements: &mut usize,
    ) -> Result<Self> {
        enum AggregateElemExpect<'a> {
            Uniform(MirTypeId),
            Struct(&'a [crate::types::StructField]),
        }

        enum FromConstFrame<'a> {
            Union {
                ty: MirTypeId,
                field: usize,
                outer_remaining_bytes: usize,
            },
            BitfieldStruct {
                ty: MirTypeId,
                fields: &'a [crate::types::StructField],
                elements: &'a [ConstValue],
                cur_idx: usize,
                outer_remaining_bytes: usize,
                bytes: Vec<u8>,
                init: Vec<u8>,
                prov: Vec<Option<ByteProv>>,
                sl: crate::layout::StructLayout,
            },
            Aggregate {
                ty: MirTypeId,
                expect: AggregateElemExpect<'a>,
                elements: &'a [ConstValue],
                next_idx: usize,
                out: Vec<InterpValue>,
            },
        }

        let mut stack: Vec<FromConstFrame<'_>> = Vec::new();
        let mut size_memo = LayoutSizeMemo::default();
        let mut elem_memo: HashMap<MirTypeId, (usize, usize)> = HashMap::default();
        let mut acyclic_memo: HashSet<MirTypeId> = HashSet::default();
        let mut cur_cv = root_cv;

        'outer: loop {
            let mut produced: Option<Self> = None;
            match cur_cv {
                ConstValue::Int { bits, value } => {
                    charge_elements(remaining_elements, 1)?;
                    produced = Some(Self::int(*bits, *value));
                }
                ConstValue::Float32(b) => {
                    charge_elements(remaining_elements, 1)?;
                    produced = Some(Self::Float32(*b));
                }
                ConstValue::Float64(b) => {
                    charge_elements(remaining_elements, 1)?;
                    produced = Some(Self::Float64(*b));
                }
                ConstValue::Float128(b) => {
                    charge_elements(remaining_elements, 1)?;
                    produced = Some(Self::Float128(*b));
                }
                ConstValue::NullPtr => {
                    charge_elements(remaining_elements, 1)?;
                    produced = Some(Self::Ptr(PointerVal::null()));
                }
                ConstValue::Zero(ty) => {
                    let ty_data = module.get_ty(*ty).ok_or_else(|| {
                        Error::Interp("constant zero type out of bounds".to_string())
                    })?;
                    let _ = check_materialized_elements_and_bytes_with_memo(
                        module,
                        mem.layout(),
                        *ty,
                        *remaining_elements,
                        *remaining_bytes,
                        &mut elem_memo,
                        &mut size_memo,
                        &mut acyclic_memo,
                    )?;
                    if !ty_data.is_scalar() {
                        let _ = checked_layout_size_with_memo(
                            mem.layout(),
                            module,
                            *ty,
                            &mut size_memo,
                        )?;
                    }
                    produced = Some(Self::zero_for_type_inner(
                        module,
                        mem.layout(),
                        *ty,
                        remaining_bytes,
                        remaining_elements,
                        &mut size_memo,
                    )?);
                }
                ConstValue::Undef(ty) => {
                    let Some(ty_data) = module.get_ty(*ty) else {
                        return Err(Error::Interp(
                            "constant undef type out of bounds".to_string(),
                        ));
                    };
                    if let MirType::Vector { elem, .. } = ty_data
                        && !module.get_ty(*elem).is_some_and(MirType::is_scalar)
                    {
                        return Err(Error::Interp(
                            "vector constant element must be a scalar type".to_string(),
                        ));
                    }
                    charge_elements(remaining_elements, 1)?;
                    produced = Some(Self::Undef(*ty));
                }
                ConstValue::FuncAddr(fid) => {
                    if module.get_func(*fid).is_none() {
                        return Err(Error::Interp(
                            "constant func_addr function out of bounds".to_string(),
                        ));
                    }
                    charge_elements(remaining_elements, 1)?;
                    produced = Some(Self::FuncPtr(*fid));
                }
                ConstValue::GlobalAddr { global, offset } => {
                    let aid = mem.global_alloc(*global)?;
                    charge_elements(remaining_elements, 1)?;
                    #[expect(
                        clippy::cast_sign_loss,
                        reason = "two's-complement byte offset wrapping at target pointer width"
                    )]
                    let ptr = mem.offset_ptr(
                        PointerVal::from_alloc(aid, 0),
                        Some(i128::from(*offset)),
                        *offset as u64,
                    );
                    produced = Some(Self::Ptr(ptr));
                }
                ConstValue::Union { ty, field, value } => {
                    let ty_data = module.get_ty(*ty).ok_or_else(|| {
                        Error::Interp("union constant type out of bounds".to_string())
                    })?;
                    let MirType::Union { fields, .. } = ty_data else {
                        return Err(Error::Interp(
                            "union constant must have union type".to_string(),
                        ));
                    };
                    let Some(fspec) = fields.get(*field) else {
                        return Err(Error::Interp(format!(
                            "union constant field index {} out of bounds (union has {} fields)",
                            *field,
                            fields.len()
                        )));
                    };
                    if fspec.bit_width == Some(0) {
                        return Err(Error::Interp(
                            "union constant cannot initialize zero-width bit-field".to_string(),
                        ));
                    }
                    if !const_value_matches_type_shallow(module, value, fspec.ty) {
                        return Err(Error::Interp(
                            "union constant member type mismatch".to_string(),
                        ));
                    }
                    let _ = check_materialized_elements_and_bytes_with_memo(
                        module,
                        mem.layout(),
                        *ty,
                        *remaining_elements,
                        usize::MAX,
                        &mut elem_memo,
                        &mut size_memo,
                        &mut acyclic_memo,
                    )?;
                    charge_elements(remaining_elements, 1)?;
                    let sz =
                        checked_layout_size_with_memo(mem.layout(), module, *ty, &mut size_memo)?;
                    charge_bytes(remaining_bytes, sz)?;
                    let outer_remaining_bytes = *remaining_bytes;
                    stack.push(FromConstFrame::Union {
                        ty: *ty,
                        field: *field,
                        outer_remaining_bytes,
                    });
                    cur_cv = value;
                }
                ConstValue::Aggregate { ty, elements } => {
                    let ty_data = module.get_ty(*ty).ok_or_else(|| {
                        Error::Interp("aggregate constant type out of bounds".to_string())
                    })?;
                    let _ = check_materialized_elements_and_bytes_with_memo(
                        module,
                        mem.layout(),
                        *ty,
                        *remaining_elements,
                        usize::MAX,
                        &mut elem_memo,
                        &mut size_memo,
                        &mut acyclic_memo,
                    )?;
                    let total_sz =
                        checked_layout_size_with_memo(mem.layout(), module, *ty, &mut size_memo)?;
                    match ty_data {
                        MirType::Union { fields, .. } => {
                            if elements.len() > 1 {
                                return Err(Error::Interp(format!(
                                    "union aggregate constant must have at most 1 element, got {}",
                                    elements.len()
                                )));
                            }
                            charge_elements(remaining_elements, 1)?;
                            charge_bytes(remaining_bytes, total_sz)?;
                            if let Some(first_cv) = elements.first() {
                                let Some(first_field) = fields.first() else {
                                    return Err(Error::Interp(
                                        "union aggregate constant on empty union".to_string(),
                                    ));
                                };
                                if first_field.bit_width == Some(0) {
                                    return Err(Error::Interp(
                                        "union constant cannot initialize zero-width bit-field"
                                            .to_string(),
                                    ));
                                }
                                if !const_value_matches_type_shallow(
                                    module,
                                    first_cv,
                                    first_field.ty,
                                ) {
                                    return Err(Error::Interp(
                                        "union aggregate constant value must match field 0"
                                            .to_string(),
                                    ));
                                }
                                let outer_remaining_bytes = *remaining_bytes;
                                stack.push(FromConstFrame::Union {
                                    ty: *ty,
                                    field: 0,
                                    outer_remaining_bytes,
                                });
                                cur_cv = first_cv;
                            } else {
                                produced = Some(Self::raw_bytes(*ty, vec![0; total_sz]));
                            }
                        }
                        MirType::Struct { fields, packed, .. }
                            if fields.iter().any(|f| f.bit_width.is_some()) =>
                        {
                            if elements.len() != fields.len() {
                                return Err(Error::Interp(format!(
                                    "struct constant element count mismatch: expected {}, got {}",
                                    fields.len(),
                                    elements.len()
                                )));
                            }
                            charge_elements(remaining_elements, 1)?;
                            charge_bytes(remaining_bytes, total_sz)?;
                            let bytes = vec![0_u8; total_sz];
                            let init = vec![INIT_NONE; total_sz];
                            let prov = vec![None; total_sz];
                            let sl = mem.layout().struct_layout_with_memo(
                                module,
                                fields,
                                *packed,
                                &mut size_memo,
                            );
                            let first_cv = elements.index(0);
                            let outer_remaining_bytes = *remaining_bytes;
                            stack.push(FromConstFrame::BitfieldStruct {
                                ty: *ty,
                                fields,
                                elements,
                                cur_idx: 0,
                                outer_remaining_bytes,
                                bytes,
                                init,
                                prov,
                                sl,
                            });
                            cur_cv = first_cv;
                        }
                        MirType::Struct { fields, .. } => {
                            if elements.len() != fields.len() {
                                return Err(Error::Interp(format!(
                                    "struct constant element count mismatch: expected {}, got {}",
                                    fields.len(),
                                    elements.len()
                                )));
                            }
                            charge_elements(remaining_elements, 1)?;
                            charge_elem_slots(remaining_bytes, elements.len())?;
                            if let Some(first_cv) = elements.first() {
                                stack.push(FromConstFrame::Aggregate {
                                    ty: *ty,
                                    expect: AggregateElemExpect::Struct(fields),
                                    elements,
                                    next_idx: 1,
                                    out: Vec::with_capacity(elements.len()),
                                });
                                cur_cv = first_cv;
                            } else {
                                produced = Some(Self::Aggregate {
                                    ty: *ty,
                                    elements: Vec::new(),
                                });
                            }
                        }
                        MirType::Array { elem, len } => {
                            if u64::try_from(elements.len()).ok() != Some(*len) {
                                return Err(Error::Interp(format!(
                                    "array constant length mismatch: expected {}, got {}",
                                    *len,
                                    elements.len()
                                )));
                            }
                            charge_elements(remaining_elements, 1)?;
                            charge_elem_slots(remaining_bytes, elements.len())?;
                            if let Some(first_cv) = elements.first() {
                                stack.push(FromConstFrame::Aggregate {
                                    ty: *ty,
                                    expect: AggregateElemExpect::Uniform(*elem),
                                    elements,
                                    next_idx: 1,
                                    out: Vec::with_capacity(elements.len()),
                                });
                                cur_cv = first_cv;
                            } else {
                                produced = Some(Self::Aggregate {
                                    ty: *ty,
                                    elements: Vec::new(),
                                });
                            }
                        }
                        MirType::Vector { elem, lanes } => {
                            if !module.get_ty(*elem).is_some_and(MirType::is_scalar) {
                                return Err(Error::Interp(
                                    "vector constant element must be a scalar type".to_string(),
                                ));
                            }
                            if elements.len() != usize::from(*lanes) {
                                return Err(Error::Interp(format!(
                                    "vector constant lane count mismatch: expected {}, got {}",
                                    *lanes,
                                    elements.len()
                                )));
                            }
                            charge_elements(remaining_elements, 1)?;
                            charge_elem_slots(remaining_bytes, elements.len())?;
                            if let Some(first_cv) = elements.first() {
                                stack.push(FromConstFrame::Aggregate {
                                    ty: *ty,
                                    expect: AggregateElemExpect::Uniform(*elem),
                                    elements,
                                    next_idx: 1,
                                    out: Vec::with_capacity(elements.len()),
                                });
                                cur_cv = first_cv;
                            } else {
                                produced = Some(Self::Aggregate {
                                    ty: *ty,
                                    elements: Vec::new(),
                                });
                            }
                        }
                        _ => {
                            return Err(Error::Interp(
                                "aggregate constant must have array, vector, struct, or union type"
                                    .to_string(),
                            ));
                        }
                    }
                }
                ConstValue::Bytes(bytes) => {
                    charge_elements(remaining_elements, 1)?;
                    charge_elements(remaining_elements, bytes.len())?;
                    charge_elem_slots(remaining_bytes, bytes.len())?;
                    let elements = bytes
                        .iter()
                        .map(|&b| Self::int(IntBits::I8, u128::from(b)))
                        .collect();
                    let ty = find_byte_array_type(module, bytes.len())?;
                    produced = Some(Self::Aggregate { ty, elements });
                }
            }

            let Some(mut val) = produced else {
                continue;
            };

            while let Some(frame) = stack.pop() {
                match frame {
                    FromConstFrame::Union {
                        ty,
                        field,
                        outer_remaining_bytes,
                    } => {
                        *remaining_bytes = outer_remaining_bytes;
                        val = Self::materialize_union_member_with_memo(
                            module,
                            mem,
                            ty,
                            field,
                            &val,
                            &mut size_memo,
                        )?;
                    }
                    FromConstFrame::BitfieldStruct {
                        ty,
                        fields,
                        elements,
                        cur_idx,
                        outer_remaining_bytes,
                        mut bytes,
                        mut init,
                        mut prov,
                        sl,
                    } => {
                        let expected_ty = fields.index(cur_idx).ty;
                        if !interp_value_matches_type_shallow(module, &val, expected_ty) {
                            return Err(Error::Interp(
                                "struct constant field type mismatch".to_string(),
                            ));
                        }
                        let sz = bytes.len();
                        if let Some(bf) = *sl.bitfields.index(cur_idx) {
                            mem.write_bitfield_into(bf, &val, &mut bytes, &mut init, &mut prov)?;
                        } else {
                            let fsz =
                                mem.value_byte_size_with_memo(module, &val, &mut size_memo)?;
                            let (off, end) =
                                struct_field_byte_range(0, *sl.offsets.index(cur_idx), fsz, sz)?;
                            mem.encode_value_into_with_memo(
                                module,
                                &val,
                                bytes.index_mut(off..end),
                                init.index_mut(off..end),
                                prov.index_mut(off..end),
                                &mut size_memo,
                            )?;
                        }
                        let next_idx = cur_idx + 1;
                        if let Some(next_cv) = elements.get(next_idx) {
                            *remaining_bytes = outer_remaining_bytes;
                            cur_cv = next_cv;
                            stack.push(FromConstFrame::BitfieldStruct {
                                ty,
                                fields,
                                elements,
                                cur_idx: next_idx,
                                outer_remaining_bytes,
                                bytes,
                                init,
                                prov,
                                sl,
                            });
                            continue 'outer;
                        }
                        *remaining_bytes = outer_remaining_bytes;
                        val = Self::Raw {
                            ty,
                            bytes,
                            init,
                            prov,
                        };
                    }
                    FromConstFrame::Aggregate {
                        ty,
                        expect,
                        elements,
                        next_idx,
                        mut out,
                    } => {
                        let cur_idx = next_idx - 1;
                        let expected_ty = match expect {
                            AggregateElemExpect::Struct(fields) => fields.index(cur_idx).ty,
                            AggregateElemExpect::Uniform(elem) => elem,
                        };
                        if !interp_value_matches_type_shallow(module, &val, expected_ty) {
                            return Err(Error::Interp(
                                "aggregate constant element type mismatch".to_string(),
                            ));
                        }
                        out.push(val);
                        if let Some(next_cv) = elements.get(next_idx) {
                            cur_cv = next_cv;
                            stack.push(FromConstFrame::Aggregate {
                                ty,
                                expect,
                                elements,
                                next_idx: next_idx + 1,
                                out,
                            });
                            continue 'outer;
                        }
                        val = Self::Aggregate { ty, elements: out };
                    }
                }
            }
            return Ok(val);
        }
    }

    fn materialize_union_member_with_memo(
        module: &MirModule,
        mem: &InterpMemory,
        ty: MirTypeId,
        field: usize,
        val: &Self,
        size_memo: &mut LayoutSizeMemo,
    ) -> Result<Self> {
        let sz = checked_layout_size_with_memo(mem.layout(), module, ty, size_memo)?;
        mem.check_value_bytes_budget(sz)?;
        let mut bytes = vec![0_u8; sz];
        let mut init = vec![INIT_ALL; sz];
        let mut prov = vec![None; sz];
        if let Some(bf) = mem
            .layout()
            .bitfield_layout_with_memo(module, ty, field, size_memo)
        {
            mem.write_bitfield_into(bf, val, &mut bytes, &mut init, &mut prov)?;
        } else {
            let fsz = mem.value_byte_size_with_memo(module, val, size_memo)?;
            check_union_member_fits(fsz, sz)?;
            mem.encode_value_into_with_memo(
                module,
                val,
                bytes.index_mut(0..fsz),
                init.index_mut(0..fsz),
                prov.index_mut(0..fsz),
                size_memo,
            )?;
        }
        Ok(Self::Raw {
            ty,
            bytes,
            init,
            prov,
        })
    }
}

pub(crate) const INIT_NONE: u8 = 0x00;
pub(crate) const INIT_ALL: u8 = 0xff;
pub(crate) const DEFAULT_MAX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const DEFAULT_MAX_AGGREGATE_ELEMENTS: usize = 1_048_576;
/// Host byte size of one element slot stored inside an [`InterpValue::Aggregate`] vector.
pub(crate) const INTERP_VALUE_ELEM_BYTES: usize = size_of::<InterpValue>();

/// Converts `u64` to `usize` losslessly on 64-bit hosts, trapping on narrower hosts on overflow.
#[cfg(target_pointer_width = "64")]
#[expect(
    clippy::cast_possible_truncation,
    clippy::unnecessary_wraps,
    reason = "usize is 64 bits wide on 64-bit targets; Result signature matches narrower hosts"
)]
pub(crate) const fn try_u64_to_usize(v: u64, _msg: &str) -> Result<usize> {
    Ok(v as usize)
}

#[cfg(not(target_pointer_width = "64"))]
pub(crate) fn try_u64_to_usize(v: u64, msg: &str) -> Result<usize> {
    usize::try_from(v).map_err(|_| Error::Interp(msg.to_string()))
}

/// Converts `usize` to `u64` losslessly on <=64-bit hosts, trapping on wider hosts on overflow.
#[cfg(any(
    target_pointer_width = "16",
    target_pointer_width = "32",
    target_pointer_width = "64"
))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "usize fits in u64 on <=64-bit targets; Result signature matches wider hosts"
)]
pub(crate) const fn try_usize_to_u64(v: usize, _msg: &str) -> Result<u64> {
    Ok(v as u64)
}

#[cfg(not(any(
    target_pointer_width = "16",
    target_pointer_width = "32",
    target_pointer_width = "64"
)))]
pub(crate) fn try_usize_to_u64(v: usize, msg: &str) -> Result<u64> {
    u64::try_from(v).map_err(|_| Error::Interp(msg.to_string()))
}

pub(crate) fn elem_byte_range(
    base: usize,
    idx: usize,
    stride: usize,
    elem_sz: usize,
    total_end: usize,
    kind: &str,
) -> Result<(usize, usize)> {
    let off = idx
        .checked_mul(stride)
        .ok_or_else(|| Error::Interp(format!("{kind} element offset overflow")))?;
    let start = base
        .checked_add(off)
        .ok_or_else(|| Error::Interp(format!("{kind} element offset overflow")))?;
    let end = start
        .checked_add(elem_sz)
        .filter(|&e| e <= total_end)
        .ok_or_else(|| Error::Interp(format!("{kind} element range out of bounds")))?;
    Ok((start, end))
}

pub(crate) fn struct_field_byte_range(
    base: usize,
    raw_off: Option<u64>,
    field_sz: usize,
    total_end: usize,
) -> Result<(usize, usize)> {
    let raw = raw_off.ok_or_else(|| Error::Interp("struct field offset overflow".to_string()))?;
    let off = try_u64_to_usize(raw, "struct field offset overflow")?;
    let start = base
        .checked_add(off)
        .ok_or_else(|| Error::Interp("struct field offset overflow".to_string()))?;
    let end = start
        .checked_add(field_sz)
        .filter(|&e| e <= total_end)
        .ok_or_else(|| Error::Interp("struct field range out of bounds".to_string()))?;
    Ok((start, end))
}

fn check_union_member_fits(member_sz: usize, union_sz: usize) -> Result<()> {
    if member_sz > union_sz {
        return Err(Error::Interp(
            "union member exceeds union byte size".to_string(),
        ));
    }
    Ok(())
}

fn next_alloc_id(len: usize) -> Result<AllocId> {
    Ok(AllocId(u32::try_from(len).map_err(|_| {
        Error::Interp("allocation table exhausted".to_string())
    })?))
}

fn mark_bitfield_init_bits(endian: Endian, bf: BitFieldLayout, init: &mut [u8]) -> Result<()> {
    if bf.bit_width == 0 {
        return Ok(());
    }
    let (off, end) = InterpMemory::validate_bitfield_layout(bf, init.len())?;
    let len = end - off;
    let init_slice = init.index_mut(off..end);
    for k in 0..bf.bit_width {
        let p = try_u64_to_usize(
            u64::from(bf.bit_offset) + u64::from(k),
            "bit-field bit offset overflow",
        )?;
        let byte_idx = match endian {
            Endian::Little => p / 8,
            Endian::Big => (len - 1) - (p / 8),
        };
        let bit_mask = 1_u8 << (p % 8);
        *init_slice.index_mut(byte_idx) |= bit_mask;
    }
    Ok(())
}

/// Populates `init` with the initialization bitmask for `ConstValue::Zero(root_ty)`:
/// - Scalar and union bytes are marked [`INIT_ALL`].
/// - Struct (plain and bit-field), array, and vector padding bytes/bits are marked [`INIT_NONE`],
///   with only active fields, elements, lanes, and non-zero-width bit-field bits marked
///   initialized.
#[expect(
    clippy::too_many_lines,
    reason = "iteratively populates zero-initialization bitmasks for every MIR type variant"
)]
fn fill_zero_init_mask(
    layout: DataLayout,
    module: &MirModule,
    root_ty: MirTypeId,
    init: &mut [u8],
    size_memo: &mut LayoutSizeMemo,
) -> Result<()> {
    enum ZeroMaskFrame {
        Fill {
            ty: MirTypeId,
            start: usize,
            end: usize,
        },
        TileArray {
            start: usize,
            esz: usize,
            len: usize,
        },
    }

    let mut stack = vec![ZeroMaskFrame::Fill {
        ty: root_ty,
        start: 0,
        end: init.len(),
    }];
    while let Some(frame) = stack.pop() {
        match frame {
            ZeroMaskFrame::TileArray { start, esz, len } => {
                // Every MIR type's ABI size under a valid `DataLayout` is a multiple of its
                // alignment, so element stride equals element size (`total == len * esz` was
                // already bounds-checked before pushing `TileArray`).
                let total = len * esz;
                let first = init.index(start..start + esz);
                if first.iter().all(|&m| m == INIT_ALL) {
                    init.index_mut(start..start + total).fill(INIT_ALL);
                } else {
                    let mut filled = esz;
                    while filled < total {
                        let chunk = filled.min(total - filled);
                        init.copy_within(start..start + chunk, start + filled);
                        filled += chunk;
                    }
                }
            }
            ZeroMaskFrame::Fill { ty, start, end } => {
                let cur_init = init.index_mut(start..end);
                let cur_len = cur_init.len();
                let ty_data = module
                    .get_ty(ty)
                    .ok_or_else(|| Error::Interp("zero constant type out of bounds".to_string()))?;
                match ty_data {
                    MirType::Void | MirType::Func { .. } => {}
                    MirType::Int(_) | MirType::Float(_) | MirType::Ptr | MirType::Union { .. } => {
                        cur_init.fill(INIT_ALL);
                    }
                    MirType::Vector { elem, lanes } => {
                        cur_init.fill(INIT_NONE);
                        let stride =
                            checked_layout_size_with_memo(layout, module, *elem, size_memo)?;
                        let active = usize::from(*lanes).checked_mul(stride).ok_or_else(|| {
                            Error::Interp("vector byte size overflow".to_string())
                        })?;
                        if active > cur_len {
                            return Err(Error::Interp(
                                "vector element range out of bounds".to_string(),
                            ));
                        }
                        cur_init.index_mut(0..active).fill(INIT_ALL);
                    }
                    MirType::Array { elem, len } => {
                        cur_init.fill(INIT_NONE);
                        let count = try_u64_to_usize(*len, "array element count overflow")?;
                        if count == 0 {
                            continue;
                        }
                        let esz = checked_layout_size_with_memo(layout, module, *elem, size_memo)?;
                        if esz == 0 {
                            continue;
                        }
                        let _ = elem_byte_range(start, count - 1, esz, esz, end, "array")?;
                        if count > 1 {
                            stack.push(ZeroMaskFrame::TileArray {
                                start,
                                esz,
                                len: count,
                            });
                        }
                        stack.push(ZeroMaskFrame::Fill {
                            ty: *elem,
                            start,
                            end: start + esz,
                        });
                    }
                    MirType::Struct { fields, packed, .. } => {
                        cur_init.fill(INIT_NONE);
                        let sl = layout.struct_layout_with_memo(module, fields, *packed, size_memo);
                        let mut children = Vec::new();
                        for (idx, field) in fields.iter().enumerate() {
                            if let Some(bf) = *sl.bitfields.index(idx) {
                                mark_bitfield_init_bits(layout.endian, bf, cur_init)?;
                            } else {
                                let fsz = checked_layout_size_with_memo(
                                    layout, module, field.ty, size_memo,
                                )?;
                                let (sub_start, sub_end) = struct_field_byte_range(
                                    start,
                                    *sl.offsets.index(idx),
                                    fsz,
                                    end,
                                )?;
                                children.push(ZeroMaskFrame::Fill {
                                    ty: field.ty,
                                    start: sub_start,
                                    end: sub_end,
                                });
                            }
                        }
                        for child in children.into_iter().rev() {
                            stack.push(child);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn charge_bytes(remaining_bytes: &mut usize, n: usize) -> Result<()> {
    *remaining_bytes = remaining_bytes.checked_sub(n).ok_or_else(|| {
        Error::Interp(format!(
            "host memory budget exceeded ({n} bytes > {} bytes remaining)",
            *remaining_bytes
        ))
    })?;
    Ok(())
}

fn charge_elem_slots(remaining_bytes: &mut usize, count: usize) -> Result<()> {
    let bytes = count
        .checked_mul(INTERP_VALUE_ELEM_BYTES)
        .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
    charge_bytes(remaining_bytes, bytes)
}

fn charge_elements(remaining_elements: &mut usize, n: usize) -> Result<()> {
    *remaining_elements = remaining_elements
        .checked_sub(n)
        .ok_or_else(|| Error::Interp("aggregate element budget exceeded".to_string()))?;
    Ok(())
}

pub(crate) fn checked_layout_size(
    layout: DataLayout,
    module: &MirModule,
    ty: MirTypeId,
) -> Result<usize> {
    layout
        .checked_size_of(module, ty)
        .and_then(|s| usize::try_from(s).ok())
        .ok_or_else(|| Error::Interp("type size overflow".to_string()))
}

pub(crate) fn checked_layout_size_with_memo(
    layout: DataLayout,
    module: &MirModule,
    ty: MirTypeId,
    memo: &mut LayoutSizeMemo,
) -> Result<usize> {
    layout
        .checked_size_of_with_memo(module, ty, memo)
        .and_then(|s| usize::try_from(s).ok())
        .ok_or_else(|| Error::Interp("type size overflow".to_string()))
}

pub(crate) fn checked_layout_stride(
    layout: DataLayout,
    module: &MirModule,
    ty: MirTypeId,
) -> Result<usize> {
    let mut memo = LayoutSizeMemo::default();
    checked_layout_stride_with_memo(layout, module, ty, &mut memo)
}

pub(crate) fn checked_layout_stride_with_memo(
    layout: DataLayout,
    module: &MirModule,
    ty: MirTypeId,
    memo: &mut LayoutSizeMemo,
) -> Result<usize> {
    layout
        .checked_stride_of_with_memo(module, ty, memo)
        .and_then(|s| usize::try_from(s).ok())
        .ok_or_else(|| Error::Interp("type stride overflow".to_string()))
}

/// Single-pass `O(T)` iterative 3-color DFS verifying that every type in `module` is in-bounds
/// and has no cyclic aggregate containment.
pub(crate) fn check_all_types_acyclic(module: &MirModule) -> Result<()> {
    let type_count = module.types().count();
    let mut color = vec![0_u8; type_count];
    let mut stack: Vec<(MirTypeId, usize)> = Vec::new();
    for (start_tid, _) in module.types() {
        let start_idx = start_tid.index();
        if *color.index(start_idx) != 0 {
            continue;
        }
        *color.index_mut(start_idx) = 1;
        stack.push((start_tid, 0));
        while let Some((tid, child_idx)) = stack.last_mut() {
            let cur_tid = *tid;
            let ty_data = module.ty(cur_tid);
            let next_child: Option<MirTypeId> = match ty_data {
                MirType::Void | MirType::Int(_) | MirType::Float(_) | MirType::Ptr => None,
                MirType::Func { params, ret, .. } => {
                    for &p in params {
                        if module.get_ty(p).is_none() {
                            return Err(Error::Interp(
                                "function param type out of bounds".to_string(),
                            ));
                        }
                    }
                    if module.get_ty(*ret).is_none() {
                        return Err(Error::Interp(
                            "function return type out of bounds".to_string(),
                        ));
                    }
                    None
                }
                MirType::Vector { elem, .. } | MirType::Array { elem, .. } => {
                    if *child_idx == 0 {
                        *child_idx = 1;
                        Some(*elem)
                    } else {
                        None
                    }
                }
                MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                    if let Some(f) = fields.get(*child_idx) {
                        *child_idx += 1;
                        Some(f.ty)
                    } else {
                        None
                    }
                }
            };
            if let Some(child) = next_child {
                if module.get_ty(child).is_none() {
                    return Err(Error::Interp("type id out of bounds".to_string()));
                }
                let cidx = child.index();
                match *color.index(cidx) {
                    0 => {
                        *color.index_mut(cidx) = 1;
                        stack.push((child, 0));
                    }
                    1 => return Err(Error::Interp("cyclic aggregate type".to_string())),
                    _ => {}
                }
            } else {
                *color.index_mut(cur_tid.index()) = 2;
                let _ = stack.pop();
            }
        }
    }
    Ok(())
}

pub(crate) fn check_type_acyclic(module: &MirModule, ty: MirTypeId) -> Result<()> {
    let mut verified_acyclic = HashSet::default();
    check_type_acyclic_with_memo(module, ty, &mut verified_acyclic)
}

fn check_type_acyclic_with_memo(
    module: &MirModule,
    ty: MirTypeId,
    verified_acyclic: &mut HashSet<MirTypeId>,
) -> Result<()> {
    if verified_acyclic.contains(&ty) {
        return Ok(());
    }
    let mut visiting: HashSet<MirTypeId> = HashSet::default();
    if module.get_ty(ty).is_none() {
        return Err(Error::Interp("type id out of bounds".to_string()));
    }
    visiting.insert(ty);
    let mut stack: Vec<(MirTypeId, usize)> = vec![(ty, 0)];
    while let Some((tid, child_idx)) = stack.last_mut() {
        let cur_tid = *tid;
        let ty_data = module.ty(cur_tid);
        let next_child: Option<MirTypeId> = match ty_data {
            MirType::Void | MirType::Int(_) | MirType::Float(_) | MirType::Ptr => None,
            MirType::Func { params, ret, .. } => {
                for &p in params {
                    if module.get_ty(p).is_none() {
                        return Err(Error::Interp(
                            "function param type out of bounds".to_string(),
                        ));
                    }
                }
                if module.get_ty(*ret).is_none() {
                    return Err(Error::Interp(
                        "function return type out of bounds".to_string(),
                    ));
                }
                None
            }
            MirType::Vector { elem, .. } | MirType::Array { elem, .. } => {
                if *child_idx == 0 {
                    *child_idx = 1;
                    Some(*elem)
                } else {
                    None
                }
            }
            MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                if let Some(f) = fields.get(*child_idx) {
                    *child_idx += 1;
                    Some(f.ty)
                } else {
                    None
                }
            }
        };
        if let Some(child) = next_child {
            if verified_acyclic.contains(&child) {
                continue;
            }
            if module.get_ty(child).is_none() {
                return Err(Error::Interp("type id out of bounds".to_string()));
            }
            if !visiting.insert(child) {
                return Err(Error::Interp("cyclic aggregate type".to_string()));
            }
            stack.push((child, 0));
        } else {
            let _ = visiting.remove(&cur_tid);
            verified_acyclic.insert(cur_tid);
            let _ = stack.pop();
        }
    }
    Ok(())
}

pub(crate) fn check_materialized_elements_and_bytes(
    module: &MirModule,
    layout: DataLayout,
    root_ty: MirTypeId,
    elem_limit: usize,
    byte_limit: usize,
) -> Result<(usize, usize)> {
    let mut elem_memo = HashMap::default();
    let mut size_memo = LayoutSizeMemo::default();
    let mut acyclic_memo = HashSet::default();
    check_materialized_elements_and_bytes_with_memo(
        module,
        layout,
        root_ty,
        elem_limit,
        byte_limit,
        &mut elem_memo,
        &mut size_memo,
        &mut acyclic_memo,
    )
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "iterative post-order DFS bounding materialized aggregate element counts and exact host heap bytes while sharing layout/element memos"
)]
fn check_materialized_elements_and_bytes_with_memo(
    module: &MirModule,
    layout: DataLayout,
    root_ty: MirTypeId,
    elem_limit: usize,
    byte_limit: usize,
    memo: &mut HashMap<MirTypeId, (usize, usize)>,
    size_memo: &mut LayoutSizeMemo,
    acyclic_memo: &mut HashSet<MirTypeId>,
) -> Result<(usize, usize)> {
    enum ElemFrame<'a> {
        Repeat {
            ty: MirTypeId,
            count: usize,
        },
        Struct {
            ty: MirTypeId,
            fields: &'a [crate::types::StructField],
            next_idx: usize,
            total_elems: usize,
            total_bytes: usize,
        },
    }

    let mut visiting: HashSet<MirTypeId> = HashSet::default();
    let mut stack: Vec<ElemFrame<'_>> = Vec::new();
    let mut cur_ty = root_ty;

    loop {
        let produced = if let Some(&(elems, bytes)) = memo.get(&cur_ty) {
            if elems > elem_limit {
                return Err(Error::Interp(
                    "aggregate element budget exceeded".to_string(),
                ));
            }
            if bytes > byte_limit {
                return Err(Error::Interp(format!(
                    "host memory budget exceeded ({bytes} bytes > {byte_limit} bytes remaining)"
                )));
            }
            Some((elems, bytes))
        } else {
            let ty_data = module
                .get_ty(cur_ty)
                .ok_or_else(|| Error::Interp("type id out of bounds".to_string()))?;
            if !visiting.insert(cur_ty) {
                return Err(Error::Interp("cyclic aggregate type".to_string()));
            }
            match ty_data {
                MirType::Void
                | MirType::Int(_)
                | MirType::Float(_)
                | MirType::Ptr
                | MirType::Func { .. } => {
                    if 1 > elem_limit {
                        return Err(Error::Interp(
                            "aggregate element budget exceeded".to_string(),
                        ));
                    }
                    let _ = visiting.remove(&cur_ty);
                    memo.insert(cur_ty, (1, 0));
                    Some((1, 0))
                }
                MirType::Union { .. } => {
                    check_type_acyclic_with_memo(module, cur_ty, acyclic_memo)?;
                    if 1 > elem_limit {
                        return Err(Error::Interp(
                            "aggregate element budget exceeded".to_string(),
                        ));
                    }
                    let sz = checked_layout_size_with_memo(layout, module, cur_ty, size_memo)?;
                    if sz > byte_limit {
                        return Err(Error::Interp(format!(
                            "host memory budget exceeded ({sz} bytes > {byte_limit} bytes remaining)"
                        )));
                    }
                    let _ = visiting.remove(&cur_ty);
                    memo.insert(cur_ty, (1, sz));
                    Some((1, sz))
                }
                MirType::Vector { elem, lanes } => {
                    let n = usize::from(*lanes);
                    if n == 0 {
                        check_type_acyclic_with_memo(module, *elem, acyclic_memo)?;
                        if 1 > elem_limit {
                            return Err(Error::Interp(
                                "aggregate element budget exceeded".to_string(),
                            ));
                        }
                        let _ = visiting.remove(&cur_ty);
                        memo.insert(cur_ty, (1, 0));
                        Some((1, 0))
                    } else {
                        if n > elem_limit {
                            return Err(Error::Interp(
                                "aggregate element budget exceeded".to_string(),
                            ));
                        }
                        let slot_bytes = n * INTERP_VALUE_ELEM_BYTES;
                        if slot_bytes > byte_limit {
                            return Err(Error::Interp(format!(
                                "host memory budget exceeded ({slot_bytes} bytes > {byte_limit} bytes remaining)"
                            )));
                        }
                        stack.push(ElemFrame::Repeat {
                            ty: cur_ty,
                            count: n,
                        });
                        cur_ty = *elem;
                        None
                    }
                }
                MirType::Array { elem, len } => {
                    if *len == 0 {
                        check_type_acyclic_with_memo(module, *elem, acyclic_memo)?;
                        if 1 > elem_limit {
                            return Err(Error::Interp(
                                "aggregate element budget exceeded".to_string(),
                            ));
                        }
                        let _ = visiting.remove(&cur_ty);
                        memo.insert(cur_ty, (1, 0));
                        Some((1, 0))
                    } else {
                        let n = try_u64_to_usize(*len, "aggregate element budget exceeded")?;
                        if n > elem_limit {
                            return Err(Error::Interp(
                                "aggregate element budget exceeded".to_string(),
                            ));
                        }
                        let slot_bytes =
                            n.checked_mul(INTERP_VALUE_ELEM_BYTES).ok_or_else(|| {
                                Error::Interp("host memory budget exceeded".to_string())
                            })?;
                        if slot_bytes > byte_limit {
                            return Err(Error::Interp(format!(
                                "host memory budget exceeded ({slot_bytes} bytes > {byte_limit} bytes remaining)"
                            )));
                        }
                        stack.push(ElemFrame::Repeat {
                            ty: cur_ty,
                            count: n,
                        });
                        cur_ty = *elem;
                        None
                    }
                }
                MirType::Struct { fields, .. } => {
                    if fields.iter().any(|f| f.bit_width.is_some()) {
                        check_type_acyclic_with_memo(module, cur_ty, acyclic_memo)?;
                        if 1 > elem_limit {
                            return Err(Error::Interp(
                                "aggregate element budget exceeded".to_string(),
                            ));
                        }
                        let sz = checked_layout_size_with_memo(layout, module, cur_ty, size_memo)?;
                        if sz > byte_limit {
                            return Err(Error::Interp(format!(
                                "host memory budget exceeded ({sz} bytes > {byte_limit} bytes remaining)"
                            )));
                        }
                        let _ = visiting.remove(&cur_ty);
                        memo.insert(cur_ty, (1, sz));
                        Some((1, sz))
                    } else if fields.is_empty() {
                        if 1 > elem_limit {
                            return Err(Error::Interp(
                                "aggregate element budget exceeded".to_string(),
                            ));
                        }
                        let _ = visiting.remove(&cur_ty);
                        memo.insert(cur_ty, (1, 0));
                        Some((1, 0))
                    } else {
                        let slot_bytes = fields.len().saturating_mul(INTERP_VALUE_ELEM_BYTES);
                        if slot_bytes > byte_limit {
                            return Err(Error::Interp(format!(
                                "host memory budget exceeded ({slot_bytes} bytes > {byte_limit} bytes remaining)"
                            )));
                        }
                        let first_ty = fields.index(0).ty;
                        stack.push(ElemFrame::Struct {
                            ty: cur_ty,
                            fields,
                            next_idx: 1,
                            total_elems: 1,
                            total_bytes: slot_bytes,
                        });
                        cur_ty = first_ty;
                        None
                    }
                }
            }
        };

        let Some(mut cur_res) = produced else {
            continue;
        };

        let mut need_next = false;
        while let Some(frame) = stack.pop() {
            match frame {
                ElemFrame::Repeat { ty, count: n } => {
                    let (c_elems, c_bytes) = cur_res;
                    let total_elems = n
                        .checked_mul(c_elems)
                        .and_then(|t| t.checked_add(1))
                        .ok_or_else(|| {
                            Error::Interp("aggregate element budget exceeded".to_string())
                        })?;
                    if total_elems > elem_limit {
                        return Err(Error::Interp(
                            "aggregate element budget exceeded".to_string(),
                        ));
                    }
                    let per_slot = INTERP_VALUE_ELEM_BYTES
                        .checked_add(c_bytes)
                        .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
                    let total_bytes = n
                        .checked_mul(per_slot)
                        .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
                    if total_bytes > byte_limit {
                        return Err(Error::Interp(format!(
                            "host memory budget exceeded ({total_bytes} bytes > {byte_limit} bytes remaining)"
                        )));
                    }
                    let _ = visiting.remove(&ty);
                    memo.insert(ty, (total_elems, total_bytes));
                    cur_res = (total_elems, total_bytes);
                }
                ElemFrame::Struct {
                    ty,
                    fields,
                    next_idx,
                    total_elems,
                    total_bytes,
                } => {
                    let (f_elems, f_bytes) = cur_res;
                    let new_elems = total_elems.saturating_add(f_elems);
                    if new_elems > elem_limit {
                        return Err(Error::Interp(
                            "aggregate element budget exceeded".to_string(),
                        ));
                    }
                    let new_bytes = total_bytes
                        .checked_add(f_bytes)
                        .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()))?;
                    if new_bytes > byte_limit {
                        return Err(Error::Interp(format!(
                            "host memory budget exceeded ({new_bytes} bytes > {byte_limit} bytes remaining)"
                        )));
                    }
                    if let Some(next_field) = fields.get(next_idx) {
                        cur_ty = next_field.ty;
                        stack.push(ElemFrame::Struct {
                            ty,
                            fields,
                            next_idx: next_idx + 1,
                            total_elems: new_elems,
                            total_bytes: new_bytes,
                        });
                        need_next = true;
                        break;
                    }
                    let _ = visiting.remove(&ty);
                    memo.insert(ty, (new_elems, new_bytes));
                    cur_res = (new_elems, new_bytes);
                }
            }
        }
        if !need_next {
            return Ok(cur_res);
        }
    }
}

fn interp_value_matches_type_shallow(
    module: &MirModule,
    val: &InterpValue,
    expected: MirTypeId,
) -> bool {
    let Some(expected_ty) = module.get_ty(expected) else {
        return false;
    };
    if let InterpValue::Undef(t) = val {
        return *t == expected;
    }
    match expected_ty {
        MirType::Void | MirType::Func { .. } => matches!(val, InterpValue::Void),
        MirType::Int(bits) => {
            matches!(val, InterpValue::Int { bits: ab, value } if ab == bits && *value == bits.trunc(*value))
        }
        MirType::Float(FloatKind::F32) => matches!(val, InterpValue::Float32(_)),
        MirType::Float(FloatKind::F64) => matches!(val, InterpValue::Float64(_)),
        MirType::Float(FloatKind::F128) => matches!(val, InterpValue::Float128(_)),
        MirType::Ptr => matches!(val, InterpValue::Ptr(_) | InterpValue::FuncPtr(_)),
        MirType::Array { len, .. } => matches!(
            val,
            InterpValue::Aggregate { ty, elements }
                if *ty == expected && u64::try_from(elements.len()).ok() == Some(*len)
        ),
        MirType::Vector { elem, lanes } => {
            module.get_ty(*elem).is_some_and(MirType::is_scalar)
                && matches!(
                    val,
                    InterpValue::Aggregate { ty, elements }
                        if *ty == expected && elements.len() == usize::from(*lanes)
                )
        }
        MirType::Struct { fields, .. } => {
            if fields.iter().any(|f| f.bit_width.is_some()) {
                matches!(val, InterpValue::Raw { ty, .. } if *ty == expected)
            } else {
                matches!(
                    val,
                    InterpValue::Aggregate { ty, elements }
                        if *ty == expected && elements.len() == fields.len()
                )
            }
        }
        MirType::Union { .. } => matches!(val, InterpValue::Raw { ty, .. } if *ty == expected),
    }
}

fn const_value_matches_type_shallow(
    module: &MirModule,
    val: &ConstValue,
    expected: MirTypeId,
) -> bool {
    let Some(expected_ty) = module.get_ty(expected) else {
        return false;
    };
    match val {
        ConstValue::Zero(ty)
        | ConstValue::Undef(ty)
        | ConstValue::Aggregate { ty, .. }
        | ConstValue::Union { ty, .. } => *ty == expected,
        ConstValue::Int { bits, value } => {
            *expected_ty == MirType::Int(*bits) && *value == bits.trunc(*value)
        }
        ConstValue::Float32(_) => *expected_ty == MirType::Float(FloatKind::F32),
        ConstValue::Float64(_) => *expected_ty == MirType::Float(FloatKind::F64),
        ConstValue::Float128(_) => *expected_ty == MirType::Float(FloatKind::F128),
        ConstValue::NullPtr => *expected_ty == MirType::Ptr,
        ConstValue::FuncAddr(fid) => {
            *expected_ty == MirType::Ptr && module.get_func(*fid).is_some()
        }
        ConstValue::GlobalAddr { global, .. } => {
            *expected_ty == MirType::Ptr && module.get_global(*global).is_some()
        }
        ConstValue::Bytes(bytes) => matches!(
            expected_ty,
            MirType::Array { elem, len }
                if module.get_ty(*elem) == Some(&MirType::Int(IntBits::I8))
                    && u64::try_from(bytes.len()).ok() == Some(*len)
        ),
    }
}

fn find_byte_array_type(module: &MirModule, len: usize) -> Result<MirTypeId> {
    let want = try_usize_to_u64(len, "byte array length overflow")?;
    for (tid, ty) in module.types() {
        if let MirType::Array { elem, len: alen } = ty
            && *alen == want
            && module.get_ty(*elem) == Some(&MirType::Int(IntBits::I8))
        {
            return Ok(tid);
        }
    }
    Err(Error::Interp(format!(
        "missing `[i8; {len}]` type in MIR module for byte constant"
    )))
}

impl Drop for InterpValue {
    fn drop(&mut self) {
        let mut stack: Vec<Self> = Vec::new();
        if let Self::Aggregate { elements, .. } = self {
            stack.extend(core::mem::take(elements));
        }
        while let Some(mut node) = stack.pop() {
            if let Self::Aggregate { elements, .. } = &mut node {
                stack.extend(core::mem::take(elements));
            }
        }
    }
}

impl Clone for InterpValue {
    fn clone(&self) -> Self {
        struct Frame<'a> {
            ty: MirTypeId,
            elements: &'a [InterpValue],
            next_idx: usize,
            out: Vec<InterpValue>,
        }
        match self {
            Self::Void => return Self::Void,
            Self::Int { bits, value } => {
                return Self::Int {
                    bits: *bits,
                    value: *value,
                };
            }
            Self::Float32(b) => return Self::Float32(*b),
            Self::Float64(b) => return Self::Float64(*b),
            Self::Float128(b) => return Self::Float128(*b),
            Self::Ptr(p) => return Self::Ptr(*p),
            Self::FuncPtr(fid) => return Self::FuncPtr(*fid),
            Self::Raw {
                ty,
                bytes,
                init,
                prov,
            } => {
                return Self::Raw {
                    ty: *ty,
                    bytes: bytes.clone(),
                    init: init.clone(),
                    prov: prov.clone(),
                };
            }
            Self::Undef(ty) => return Self::Undef(*ty),
            Self::Aggregate { .. } => {}
        }
        let mut stack: Vec<Frame<'_>> = Vec::new();
        let mut cur = self;
        'outer: loop {
            let mut val = match cur {
                Self::Void => Self::Void,
                Self::Int { bits, value } => Self::Int {
                    bits: *bits,
                    value: *value,
                },
                Self::Float32(b) => Self::Float32(*b),
                Self::Float64(b) => Self::Float64(*b),
                Self::Float128(b) => Self::Float128(*b),
                Self::Ptr(p) => Self::Ptr(*p),
                Self::FuncPtr(fid) => Self::FuncPtr(*fid),
                Self::Raw {
                    ty,
                    bytes,
                    init,
                    prov,
                } => Self::Raw {
                    ty: *ty,
                    bytes: bytes.clone(),
                    init: init.clone(),
                    prov: prov.clone(),
                },
                Self::Undef(ty) => Self::Undef(*ty),
                Self::Aggregate { ty, elements } => {
                    if let Some(first) = elements.first() {
                        stack.push(Frame {
                            ty: *ty,
                            elements,
                            next_idx: 1,
                            out: Vec::with_capacity(elements.len()),
                        });
                        cur = first;
                        continue;
                    }
                    Self::Aggregate {
                        ty: *ty,
                        elements: Vec::new(),
                    }
                }
            };
            while let Some(mut frame) = stack.pop() {
                frame.out.push(val);
                if let Some(next) = frame.elements.get(frame.next_idx) {
                    frame.next_idx += 1;
                    stack.push(frame);
                    cur = next;
                    continue 'outer;
                }
                val = Self::Aggregate {
                    ty: frame.ty,
                    elements: frame.out,
                };
            }
            return val;
        }
    }
}

impl PartialEq for InterpValue {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (Self::Void, Self::Void) => {}
                (
                    Self::Int {
                        bits: ba,
                        value: va,
                    },
                    Self::Int {
                        bits: bb,
                        value: vb,
                    },
                ) if ba == bb && va == vb => {}
                (Self::Float32(x), Self::Float32(y)) if x == y => {}
                (Self::Float64(x), Self::Float64(y)) if x == y => {}
                (Self::Float128(x), Self::Float128(y)) if x == y => {}
                (Self::Ptr(x), Self::Ptr(y)) if x == y => {}
                (Self::FuncPtr(x), Self::FuncPtr(y)) if x == y => {}
                (Self::Undef(x), Self::Undef(y)) if x == y => {}
                (
                    Self::Raw {
                        ty: ta,
                        bytes: ba,
                        init: ia,
                        prov: pa,
                    },
                    Self::Raw {
                        ty: tb,
                        bytes: bb,
                        init: ib,
                        prov: pb,
                    },
                ) if ta == tb && ba == bb && ia == ib && pa == pb => {}
                (
                    Self::Aggregate {
                        ty: ta,
                        elements: ea,
                    },
                    Self::Aggregate {
                        ty: tb,
                        elements: eb,
                    },
                ) if ta == tb && ea.len() == eb.len() => {
                    for (x, y) in ea.iter().zip(eb.iter()).rev() {
                        stack.push((x, y));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

impl Eq for InterpValue {}

impl fmt::Display for InterpValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        enum Disp<'a> {
            Val(&'a InterpValue),
            Str(&'static str),
        }
        let mut stack = vec![Disp::Val(self)];
        while let Some(item) = stack.pop() {
            match item {
                Disp::Str(s) => f.write_str(s)?,
                Disp::Val(v) => match v {
                    Self::Void => f.write_str("void")?,
                    Self::Int { bits, value } => {
                        write!(f, "i{} {}", bits.bits(), bits.sext(*value))?;
                    }
                    Self::Float32(b) => write!(f, "f32 {}", f32::from_bits(*b))?,
                    Self::Float64(b) => write!(f, "f64 {}", f64::from_bits(*b))?,
                    Self::Float128(b) => write!(f, "f128 0x{b:032x}")?,
                    Self::Ptr(p) => match p.alloc {
                        Some(id) => write!(f, "ptr(alloc#{}+{})", id.0, p.offset)?,
                        None => write!(f, "ptr(0x{:x})", p.offset)?,
                    },
                    Self::FuncPtr(fid) => write!(f, "fn#{}", fid.raw())?,
                    Self::Aggregate { elements, .. } => {
                        f.write_str("{")?;
                        stack.push(Disp::Str("}"));
                        for (idx, elem) in elements.iter().enumerate().rev() {
                            stack.push(Disp::Val(elem));
                            if idx > 0 {
                                stack.push(Disp::Str(", "));
                            }
                        }
                    }
                    Self::Raw { bytes, .. } => write!(f, "raw[{} bytes]", bytes.len())?,
                    Self::Undef(_) => f.write_str("undef")?,
                },
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct Allocation {
    bytes: Vec<u8>,
    init: Vec<u8>,
    prov: Vec<Option<ByteProv>>,
    mutable: bool,
    live: bool,
    exposed: bool,
    base_addr: u64,
    reserved_end: u64,
}

pub(crate) const ALLOC_META_BYTES: usize = size_of::<Allocation>();

pub(crate) const MAX_ACTIVE_VA_LISTS: usize = 4096;

/// Reference-counted runtime value paired with its tracked host byte footprint so SSA copies,
/// call/jump transfers, and `va_start`/`va_copy`/`va_arg` share large `Raw` and `Aggregate`
/// buffers in O(1) without deep cloning while enforcing cumulative host memory budgets.
#[derive(Debug, Clone)]
pub(crate) struct TrackedValue {
    inner: Arc<(InterpValue, usize)>,
}

impl TrackedValue {
    pub(crate) fn void() -> Self {
        Self {
            inner: Arc::new((InterpValue::Void, 0)),
        }
    }

    pub(crate) fn value(&self) -> &InterpValue {
        &self.inner.0
    }

    pub(crate) fn mem_bytes(&self) -> usize {
        self.inner.1
    }
}

/// Immutable shared variadic argument list owned jointly by a frame and its active `va_list`s.
#[derive(Debug)]
pub(crate) struct SharedVaArgs(Vec<TrackedValue>);

impl SharedVaArgs {
    pub(crate) fn new(args: Vec<TrackedValue>) -> Arc<Self> {
        Arc::new(Self(args))
    }

    pub(crate) fn get(&self, idx: usize) -> Option<&TrackedValue> {
        self.0.get(idx)
    }
}

/// Computes the tracked logical heap-byte footprint of a materialized [`InterpValue`].
///
/// Top-level scalar values do not allocate heap storage and contribute `0` bytes; `Raw` values
/// contribute `bytes.len()`, and every `Aggregate` contributes `elements.len() *
/// size_of::<InterpValue>()` for its host element vector plus the cumulative heap footprint of
/// nested `Raw` buffers and child `Aggregate` vectors.
pub(crate) fn interp_value_mem_bytes(val: &InterpValue) -> usize {
    match val {
        InterpValue::Raw { bytes, .. } => bytes.len(),
        InterpValue::Aggregate { elements, .. } => {
            let mut total = elements.len().saturating_mul(INTERP_VALUE_ELEM_BYTES);
            let mut stack: Vec<&InterpValue> = Vec::with_capacity(elements.len());
            for elem in elements {
                stack.push(elem);
            }
            while let Some(cur) = stack.pop() {
                match cur {
                    InterpValue::Raw { bytes, .. } => {
                        total = total.saturating_add(bytes.len());
                    }
                    InterpValue::Aggregate {
                        elements: inner, ..
                    } => {
                        total = total
                            .saturating_add(inner.len().saturating_mul(INTERP_VALUE_ELEM_BYTES));
                        for elem in inner {
                            stack.push(elem);
                        }
                    }
                    _ => {}
                }
            }
            total
        }
        _ => 0,
    }
}

#[derive(Debug, Clone)]
struct VaListState {
    args: Arc<SharedVaArgs>,
    cursor: usize,
    active: bool,
    owner_frame: Option<u64>,
}

/// Returns `lcm(align, pow2_floor)` when `pow2_floor` is a non-zero power of two, or `None` on
/// `u64` overflow, ensuring the resulting alignment satisfies both `align` and `pow2_floor`.
const fn checked_lcm_pow2(align: u64, pow2_floor: u64) -> Option<u64> {
    let a = if align == 0 { 1 } else { align };
    let floor = if pow2_floor == 0 { 1 } else { pow2_floor };
    let a_twos = a.trailing_zeros();
    let f_twos = floor.trailing_zeros();
    let common_twos = if a_twos < f_twos { a_twos } else { f_twos };
    let reduced_floor = floor >> common_twos;
    a.checked_mul(reduced_floor)
}

/// Returns `(data_base, func_base, align_floor, gap, data_limit, func_limit)` scaled to the
/// target layout's `pointer_bytes` so virtual addresses never truncate on 8/16/32-bit profiles.
pub(crate) const fn addr_space_params(pointer_bytes: u8) -> (u64, u64, u64, u64, u64, u64) {
    match pointer_bytes {
        1 => (0x10, 0x80, 1, 1, 0x6f, 0xff),
        2 => (0x0100, 0x8000, 2, 2, 0x6fff, 0xffff),
        4 => (0x0001_0000, 0x8000_0000, 16, 16, 0x6fff_ffff, 0xffff_ffff),
        _ => (
            0x0001_0000,
            0x8000_0000_0000_0000,
            16,
            16,
            0x6fff_ffff_ffff_ffff,
            u64::MAX,
        ),
    }
}

/// Returns the inclusive `(base, limit)` range for opaque `stack_save` tokens scaled to
/// `pointer_bytes`, disjoint from both data and function virtual address ranges.
pub(crate) const fn stack_token_range(pointer_bytes: u8) -> (u64, u64) {
    match pointer_bytes {
        1 => (0x70, 0x7f),
        2 => (0x7000, 0x7fff),
        4 => (0x7000_0000, 0x7fff_ffff),
        _ => (0x7000_0000_0000_0000, 0x7fff_ffff_ffff_ffff),
    }
}

/// Provenance-tracked linear byte memory for [`MirInterpreter`](crate::MirInterpreter).
#[derive(Debug, Clone)]
pub struct InterpMemory {
    layout: DataLayout,
    trap_on_uninit_read: bool,
    max_memory_bytes: usize,
    max_aggregate_elements: usize,
    live_bytes: usize,
    alloc_meta_bytes: usize,
    live_value_bytes: usize,
    allocs: Vec<Allocation>,
    next_addr: u64,
    free_ranges: Vec<(u64, u64)>,
    live_addrs: BTreeMap<u64, AllocId>,
    global_allocs: HashMap<GlobalId, AllocId>,
    unresolved_globals: HashMap<AllocId, String>,
    func_addrs: HashMap<FuncId, u64>,
    addr_to_func: HashMap<u64, FuncId>,
    exposed_funcs: HashSet<FuncId>,
    va_lists: HashMap<u64, VaListState>,
    next_va_handle: u64,
}

impl InterpMemory {
    /// Creates an empty interpreter memory configured with `layout` and default host limits.
    #[must_use]
    pub fn new(layout: DataLayout, trap_on_uninit_read: bool) -> Self {
        Self::with_limits(
            layout,
            trap_on_uninit_read,
            DEFAULT_MAX_MEMORY_BYTES,
            DEFAULT_MAX_AGGREGATE_ELEMENTS,
        )
    }

    /// Creates an empty interpreter memory with explicit host memory and aggregate element budgets.
    #[must_use]
    pub fn with_limits(
        layout: DataLayout,
        trap_on_uninit_read: bool,
        max_memory_bytes: usize,
        max_aggregate_elements: usize,
    ) -> Self {
        let (data_base, _, _, _, _, _) = addr_space_params(layout.pointer_bytes);
        Self {
            layout,
            trap_on_uninit_read,
            max_memory_bytes,
            max_aggregate_elements,
            live_bytes: 0,
            alloc_meta_bytes: 0,
            live_value_bytes: 0,
            allocs: Vec::new(),
            next_addr: data_base,
            free_ranges: Vec::new(),
            live_addrs: BTreeMap::new(),
            global_allocs: HashMap::default(),
            unresolved_globals: HashMap::default(),
            func_addrs: HashMap::default(),
            addr_to_func: HashMap::default(),
            exposed_funcs: HashSet::default(),
            va_lists: HashMap::default(),
            next_va_handle: 1,
        }
    }

    pub(crate) fn ensure_valid_layout(&self) -> Result<()> {
        if !self.layout.is_valid() {
            return Err(Error::Interp(format!(
                "invalid data layout: pointer_bytes={}, pointer_align={}, max_int_align={}, f128_align={}",
                self.layout.pointer_bytes,
                self.layout.pointer_align,
                self.layout.max_int_align,
                self.layout.f128_align,
            )));
        }
        Ok(())
    }

    /// Returns the active [`DataLayout`].
    #[must_use]
    pub const fn layout(&self) -> DataLayout {
        self.layout
    }

    /// Returns whether uninitialized scalar reads trap.
    #[must_use]
    pub const fn trap_on_uninit_read(&self) -> bool {
        self.trap_on_uninit_read
    }

    /// Returns the maximum host byte memory budget.
    #[must_use]
    pub const fn max_memory_bytes(&self) -> usize {
        self.max_memory_bytes
    }

    /// Returns the maximum materialized aggregate element budget.
    #[must_use]
    pub const fn max_aggregate_elements(&self) -> usize {
        self.max_aggregate_elements
    }

    /// Returns the currently live allocated byte count.
    #[must_use]
    pub const fn live_bytes(&self) -> usize {
        self.live_bytes
    }

    pub(crate) fn check_alloc_budget(&self, size: usize) -> Result<()> {
        match self.live_bytes.checked_add(size) {
            Some(total) if total <= self.max_memory_bytes => {}
            _ => {
                return Err(Error::Interp(format!(
                    "host memory budget exceeded ({size} bytes requested, {} / {} bytes live)",
                    self.live_bytes, self.max_memory_bytes
                )));
            }
        }
        match self.alloc_meta_bytes.checked_add(ALLOC_META_BYTES) {
            Some(total) if total <= self.max_memory_bytes => Ok(()),
            _ => Err(Error::Interp(format!(
                "host memory budget exceeded ({ALLOC_META_BYTES} allocation metadata bytes requested, {} / {} metadata bytes used)",
                self.alloc_meta_bytes, self.max_memory_bytes
            ))),
        }
    }

    pub(crate) const fn remaining_value_bytes(&self) -> usize {
        self.max_memory_bytes.saturating_sub(self.live_value_bytes)
    }

    pub(crate) fn check_value_bytes_budget(&self, size: usize) -> Result<()> {
        match self.live_value_bytes.checked_add(size) {
            Some(total) if total <= self.max_memory_bytes => Ok(()),
            _ => Err(Error::Interp(format!(
                "host memory budget exceeded ({size} bytes requested, {} / {} value bytes live)",
                self.live_value_bytes, self.max_memory_bytes
            ))),
        }
    }

    pub(crate) fn track_value(&mut self, val: InterpValue) -> Result<TrackedValue> {
        let bytes = interp_value_mem_bytes(&val);
        self.check_value_bytes_budget(bytes)?;
        self.live_value_bytes = self.live_value_bytes.saturating_add(bytes);
        Ok(TrackedValue {
            inner: Arc::new((val, bytes)),
        })
    }

    pub(crate) fn track_cloned_value(&mut self, val: &InterpValue) -> Result<TrackedValue> {
        let bytes = interp_value_mem_bytes(val);
        self.check_value_bytes_budget(bytes)?;
        self.live_value_bytes = self.live_value_bytes.saturating_add(bytes);
        Ok(TrackedValue {
            inner: Arc::new((val.clone(), bytes)),
        })
    }

    pub(crate) fn release_value(&mut self, tv: TrackedValue) {
        if let Some((_, bytes)) = Arc::into_inner(tv.inner) {
            self.live_value_bytes = self.live_value_bytes.saturating_sub(bytes);
        }
    }

    pub(crate) fn release_va_args(&mut self, args: Arc<SharedVaArgs>) {
        if let Some(SharedVaArgs(vec)) = Arc::into_inner(args) {
            for tv in vec {
                self.release_value(tv);
            }
        }
    }

    pub(crate) fn release_value_and_extract(&mut self, tv: TrackedValue) -> InterpValue {
        match Arc::try_unwrap(tv.inner) {
            Ok((val, bytes)) => {
                self.live_value_bytes = self.live_value_bytes.saturating_sub(bytes);
                val
            }
            Err(arc) => arc.0.clone(),
        }
    }

    /// Extracts owned [`InterpValue`]s from `tracked` while enforcing [`Self::max_memory_bytes`]
    /// on the cumulative bytes that must be deep-cloned (moving out uniquely-owned entries without
    /// cloning). On error, every entry in `tracked` is cleanly released.
    pub(crate) fn extract_tracked_vec_with_budget(
        &mut self,
        tracked: Vec<TrackedValue>,
    ) -> Result<Vec<InterpValue>> {
        let mut counts: HashMap<*const (InterpValue, usize), (usize, usize, usize)> =
            HashMap::default();
        for tv in &tracked {
            let key = Arc::as_ptr(&tv.inner);
            let strong = Arc::strong_count(&tv.inner);
            let bytes = tv.mem_bytes();
            let entry = counts.entry(key).or_insert((0, strong, bytes));
            entry.0 += 1;
        }
        let mut remaining = self.remaining_value_bytes();
        for &(in_vec, strong, bytes) in counts.values() {
            if bytes == 0 {
                continue;
            }
            let clones_needed = if in_vec == strong {
                in_vec.saturating_sub(1)
            } else {
                in_vec
            };
            let extra = clones_needed
                .checked_mul(bytes)
                .ok_or_else(|| Error::Interp("host memory budget exceeded".to_string()));
            let extra = match extra {
                Ok(n) => n,
                Err(err) => {
                    for tv in tracked {
                        self.release_value(tv);
                    }
                    return Err(err);
                }
            };
            if let Err(err) = charge_bytes(&mut remaining, extra) {
                for tv in tracked {
                    self.release_value(tv);
                }
                return Err(err);
            }
        }
        let mut out = Vec::with_capacity(tracked.len());
        for tv in tracked {
            out.push(self.release_value_and_extract(tv));
        }
        Ok(out)
    }

    pub(crate) fn check_materialized_value_budget(
        &self,
        module: &MirModule,
        ty: MirTypeId,
    ) -> Result<()> {
        let (_, bytes) = check_materialized_elements_and_bytes(
            module,
            self.layout,
            ty,
            self.max_aggregate_elements,
            self.remaining_value_bytes(),
        )?;
        if !module.ty(ty).is_scalar() {
            let _ = self.checked_type_size(module, ty)?;
            self.check_value_bytes_budget(bytes)?;
        }
        Ok(())
    }

    pub(crate) fn checked_type_size(&self, module: &MirModule, ty: MirTypeId) -> Result<usize> {
        checked_layout_size(self.layout, module, ty)
    }

    pub(crate) fn checked_type_stride(&self, module: &MirModule, ty: MirTypeId) -> Result<usize> {
        checked_layout_stride(self.layout, module, ty)
    }

    /// Allocates a new byte buffer of `size` bytes with alignment `align`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if the host memory budget or target virtual address space is
    /// exhausted, or if the requested alignment cannot be satisfied within the data address space.
    pub fn alloc(
        &mut self,
        size: usize,
        align: u64,
        mutable: bool,
        zero_init: bool,
    ) -> Result<AllocId> {
        self.checked_alloc(size, align, mutable, zero_init)
    }

    /// Allocates a new byte buffer, trapping if the allocation exceeds the host memory budget or
    /// the target virtual address space.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if the host memory budget or target virtual address space is
    /// exhausted, or if the requested alignment cannot be satisfied within the data address space.
    pub fn checked_alloc(
        &mut self,
        size: usize,
        align: u64,
        mutable: bool,
        zero_init: bool,
    ) -> Result<AllocId> {
        self.ensure_valid_layout()?;
        let id = next_alloc_id(self.allocs.len())?;
        self.check_alloc_budget(size)?;
        let (base_addr, reserved_end) = self.reserve_addr_range(size, align)?;
        Ok(self.push_allocation(id, size, mutable, zero_init, base_addr, reserved_end))
    }

    fn push_allocation(
        &mut self,
        id: AllocId,
        size: usize,
        mutable: bool,
        zero_init: bool,
        base_addr: u64,
        reserved_end: u64,
    ) -> AllocId {
        self.live_bytes = self.live_bytes.saturating_add(size);
        self.alloc_meta_bytes = self.alloc_meta_bytes.saturating_add(ALLOC_META_BYTES);
        self.allocs.push(Allocation {
            bytes: vec![0_u8; size],
            init: vec![if zero_init { INIT_ALL } else { INIT_NONE }; size],
            prov: vec![None; size],
            mutable,
            live: true,
            exposed: false,
            base_addr,
            reserved_end,
        });
        self.live_addrs.insert(base_addr, id);
        id
    }

    fn reserve_addr_range(&mut self, size: usize, align: u64) -> Result<(u64, u64)> {
        let (_, _, align_floor, gap, data_limit, _) = addr_space_params(self.layout.pointer_bytes);
        let eff_align = checked_lcm_pow2(align.max(1), align_floor).ok_or_else(|| {
            Error::Interp("virtual address space exhausted for target pointer width".to_string())
        })?;
        let sz = try_usize_to_u64(size, "allocation size overflows address space")?;
        let span = sz.max(1);
        let step = span
            .checked_add(gap)
            .and_then(|v| checked_align_up(v, align_floor))
            .ok_or_else(|| Error::Interp("allocation size overflows address space".to_string()))?;
        let region_end_limit = data_limit.saturating_add(1);

        for idx in 0..self.free_ranges.len() {
            let (r_start, r_end) = *self.free_ranges.index(idx);
            let Some(cand_base) = checked_align_up(r_start, eff_align) else {
                continue;
            };
            let Some(cand_end) = cand_base.checked_add(step) else {
                continue;
            };
            if cand_end <= r_end {
                let _ = self.free_ranges.remove(idx);
                let mut insert_at = idx;
                if r_start < cand_base {
                    self.free_ranges.insert(insert_at, (r_start, cand_base));
                    insert_at += 1;
                }
                if cand_end < r_end {
                    self.free_ranges.insert(insert_at, (cand_end, r_end));
                }
                return Ok((cand_base, cand_end));
            }
        }

        let base_addr = checked_align_up(self.next_addr, eff_align).ok_or_else(|| {
            Error::Interp("virtual address space exhausted for target pointer width".to_string())
        })?;
        let end_addr = base_addr
            .checked_add(sz)
            .ok_or_else(|| Error::Interp("allocation size overflows address space".to_string()))?;
        if end_addr > data_limit {
            return Err(Error::Interp(
                "virtual address space exhausted for target pointer width".to_string(),
            ));
        }
        let min_end = base_addr + span;
        let reserved_end = base_addr
            .checked_add(span)
            .and_then(|v| v.checked_add(gap))
            .and_then(|v| checked_align_up(v, align_floor))
            .filter(|&end| end <= region_end_limit)
            .unwrap_or(min_end);
        if self.next_addr < base_addr {
            self.release_addr_range(self.next_addr, base_addr);
        }
        self.next_addr = reserved_end;
        Ok((base_addr, reserved_end))
    }

    fn release_addr_range(&mut self, start: u64, end: u64) {
        let pos = self.free_ranges.partition_point(|&(s, _)| s < start);
        let merge_prev = pos > 0 && self.free_ranges.index(pos - 1).1 == start;
        let merge_next = pos < self.free_ranges.len() && end == self.free_ranges.index(pos).0;
        match (merge_prev, merge_next) {
            (true, true) => {
                let next_end = self.free_ranges.remove(pos).1;
                self.free_ranges.index_mut(pos - 1).1 = next_end;
            }
            (true, false) => {
                self.free_ranges.index_mut(pos - 1).1 = end;
            }
            (false, true) => {
                self.free_ranges.index_mut(pos).0 = start;
            }
            (false, false) => {
                self.free_ranges.insert(pos, (start, end));
            }
        }
        while let Some(&(s, e)) = self.free_ranges.last()
            && e == self.next_addr
        {
            let _ = self.free_ranges.pop();
            self.next_addr = s;
        }
    }

    /// Marks `id` as freed, releases its backing byte/metadata storage, and reclaims its virtual
    /// address range while keeping `id` permanently dead for dangling-pointer checks.
    pub fn free(&mut self, id: AllocId) {
        let Some(alloc) = self.allocs.get_mut(id.0 as usize) else {
            return;
        };
        if !alloc.live {
            return;
        }
        let base_addr = alloc.base_addr;
        let reserved_end = alloc.reserved_end;
        let freed_bytes = alloc.bytes.len();
        alloc.live = false;
        alloc.bytes = Vec::new();
        alloc.init = Vec::new();
        alloc.prov = Vec::new();
        self.live_bytes = self.live_bytes.saturating_sub(freed_bytes);
        let _ = self.live_addrs.remove(&base_addr);
        let _ = self.unresolved_globals.remove(&id);
        self.release_addr_range(base_addr, reserved_end);
    }

    /// Registers deterministic virtual addresses for all module functions and allocates + initializes
    /// all module global variables.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if any global exceeds the address space or cannot be serialized.
    pub fn init_module(&mut self, module: &MirModule) -> Result<()> {
        self.ensure_valid_layout()?;
        let (_, func_base, align_floor, _, _, func_limit) =
            addr_space_params(self.layout.pointer_bytes);
        for (fid, _) in module.funcs() {
            let step = u64::from(fid.raw())
                .saturating_add(1)
                .saturating_mul(align_floor);
            let addr = func_base.saturating_add(step);
            if addr > func_limit {
                return Err(Error::Interp(
                    "function address table exceeds target pointer width".to_string(),
                ));
            }
            self.func_addrs.insert(fid, addr);
            self.addr_to_func.insert(addr, fid);
        }

        // Pass 1: allocate every global so cross-referencing GlobalAddr initializers resolve.
        // External declarations (`init == None`) get an address placeholder marked unresolved so
        // memory accesses trap unless the host explicitly supplies a binding.
        let globals: Vec<(GlobalId, MirTypeId, Option<u32>, bool, bool, String)> = module
            .globals()
            .map(|(gid, g)| {
                (
                    gid,
                    g.ty,
                    g.align,
                    g.is_const,
                    g.init.is_some(),
                    module.resolve(g.name).unwrap_or("<invalid>").to_string(),
                )
            })
            .collect();
        for (gid, ty, align, _, has_init, name) in &globals {
            let gty = module
                .get_ty(*ty)
                .ok_or_else(|| Error::Interp(format!("global `{name}` type id out of bounds")))?;
            if !gty.is_value_type() {
                return Err(Error::Interp(format!(
                    "global `{name}` cannot have void or function type"
                )));
            }
            if let Some(a) = *align
                && !a.is_power_of_two()
            {
                return Err(Error::Interp(format!(
                    "global `{name}` alignment {a} must be a non-zero power of two"
                )));
            }
            check_type_acyclic(module, *ty)?;
            let sz = self
                .layout
                .checked_size_of(module, *ty)
                .and_then(|s| usize::try_from(s).ok())
                .ok_or_else(|| Error::Interp("global size overflow".to_string()))?;
            let al = align
                .map_or_else(|| self.layout.align_of(module, *ty), u64::from)
                .max(1);
            // Start all globals zeroed with `INIT_NONE` so `encode_const_into` marks only
            // initialized value/union bytes `INIT_ALL` and leaves struct/array/vector padding
            // uninitialized, matching `InstKind::Const` and `store_value`.
            let aid = self.checked_alloc(sz, al, true, false)?;
            self.global_allocs.insert(*gid, aid);
            if !*has_init {
                self.unresolved_globals.insert(aid, name.clone());
            }
        }

        // Pass 2: materialize global initializers directly into the pre-allocated buffers and lock
        // `const` globals without building intermediate `InterpValue::Aggregate` element trees.
        for &(gid, ty, _, is_const, _, _) in &globals {
            let aid = *self.global_allocs.index(&gid);
            if let Some(init) = &module.global(gid).init {
                let mut bytes = core::mem::take(&mut self.allocs.index_mut(aid.0 as usize).bytes);
                let mut init_mask =
                    core::mem::take(&mut self.allocs.index_mut(aid.0 as usize).init);
                let mut prov = core::mem::take(&mut self.allocs.index_mut(aid.0 as usize).prov);
                let res = self.encode_const_into(
                    module,
                    init,
                    ty,
                    &mut bytes,
                    &mut init_mask,
                    &mut prov,
                    true,
                );
                let alloc = self.allocs.index_mut(aid.0 as usize);
                alloc.bytes = bytes;
                alloc.init = init_mask;
                alloc.prov = prov;
                res?;
            }
            if is_const {
                self.allocs.index_mut(aid.0 as usize).mutable = false;
            }
        }
        Ok(())
    }

    /// Supplies a host definition for an external (declaration-only) global `gid`, clearing its
    /// unresolved state so subsequent loads and stores succeed.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `gid` is unallocated, `val` does not match the global's MIR
    /// type, or storing the value fails.
    pub fn bind_global(
        &mut self,
        module: &MirModule,
        gid: GlobalId,
        val: &InterpValue,
    ) -> Result<()> {
        self.ensure_valid_layout()?;
        let g = module
            .get_global(gid)
            .ok_or_else(|| Error::Interp(format!("global id #{:?} out of bounds", gid.raw())))?;
        if !crate::interp::interp_value_matches_type(module, self.layout, val, g.ty) {
            let name = module.resolve(g.name).unwrap_or("<invalid>");
            return Err(Error::Interp(format!(
                "host binding value type mismatch for global `{name}`"
            )));
        }
        let aid = self.global_alloc(gid)?;
        let prev_unresolved = self.unresolved_globals.remove(&aid);
        let prev_mutable = self.allocs.index(aid.0 as usize).mutable;
        self.allocs.index_mut(aid.0 as usize).mutable = true;
        let res = self.store_value(module, PointerVal::from_alloc(aid, 0), val);
        if res.is_ok() {
            self.allocs.index_mut(aid.0 as usize).mutable =
                if g.is_const { false } else { prev_mutable };
        } else {
            self.allocs.index_mut(aid.0 as usize).mutable = prev_mutable;
            if let Some(name) = prev_unresolved {
                self.unresolved_globals.insert(aid, name);
            }
        }
        res
    }

    /// Looks up the [`AllocId`] backing module global `gid`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `gid` has not been allocated.
    pub fn global_alloc(&self, gid: GlobalId) -> Result<AllocId> {
        self.global_allocs
            .get(&gid)
            .copied()
            .ok_or_else(|| Error::Interp(format!("unallocated global #{:?}", gid.raw())))
    }

    /// Returns the deterministic virtual address assigned to `fid`.
    #[must_use]
    pub fn func_to_addr(&self, fid: FuncId) -> u64 {
        let (_, func_base, align_floor, _, _, _) = addr_space_params(self.layout.pointer_bytes);
        self.func_addrs
            .get(&fid)
            .copied()
            .unwrap_or_else(|| func_base + (u64::from(fid.raw()) + 1) * align_floor)
    }

    /// Marks the allocation referenced by `ptr` as exposed (`ptrtoint`), allowing subsequent
    /// `inttoptr` (`addr_to_ptr`) to recover its provenance while it remains live.
    pub fn expose_ptr(&mut self, ptr: PointerVal) {
        if let Some(aid) = ptr.alloc
            && let Some(alloc) = self.allocs.get_mut(aid.0 as usize)
        {
            alloc.exposed = true;
        }
    }

    /// Advances `ptr` by a byte delta while enforcing target-pointer-width signed-offset
    /// provenance consistency with memory encoding.
    ///
    /// If `exact_delta` or `ptr.offset + exact_delta` overflows the signed range of
    /// `self.layout.pointer_int_bits()`, allocation provenance is stripped and a raw pointer
    /// carrying the wrapped target-width virtual address is returned.
    #[must_use]
    #[expect(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        clippy::cast_possible_wrap,
        reason = "two's-complement pointer arithmetic masked to target pointer width (at most 64 bits)"
    )]
    pub(crate) fn offset_ptr(
        &self,
        ptr: PointerVal,
        exact_delta: Option<i128>,
        wrapped_delta: u64,
    ) -> PointerVal {
        let ptr_bits = self.layout.pointer_int_bits();
        if let Some(aid) = ptr.alloc
            && self.allocs.get(aid.0 as usize).is_some()
            && let Some(delta) = exact_delta
            && let Some(new_off) = i128::from(ptr.offset).checked_add(delta)
            && ptr_bits.sext(new_off as u128) == new_off
        {
            return PointerVal::from_alloc(aid, new_off as i64);
        }
        let base_addr = self.ptr_to_addr(ptr);
        let wrapped_addr = ptr_bits.trunc(u128::from(base_addr.wrapping_add(wrapped_delta))) as u64;
        PointerVal::raw_addr(wrapped_addr as i64)
    }

    /// Converts a [`PointerVal`] into its deterministic virtual integer address (`ptrtoint`),
    /// normalized to the target layout's pointer width.
    #[must_use]
    #[expect(
        clippy::cast_sign_loss,
        clippy::cast_possible_truncation,
        reason = "two's-complement virtual address arithmetic truncated to target pointer width (at most 64 bits)"
    )]
    pub fn ptr_to_addr(&self, ptr: PointerVal) -> u64 {
        let raw = match ptr.alloc {
            Some(aid) => self
                .allocs
                .get(aid.0 as usize)
                .map_or(0, |a| a.base_addr.wrapping_add(ptr.offset as u64)),
            None => ptr.offset as u64,
        };
        self.layout.pointer_int_bits().trunc(u128::from(raw)) as u64
    }

    /// Recovers a provenance-tracked [`PointerVal`] from an exposed virtual address (`inttoptr`)
    /// in `O(log N)` time.
    #[must_use]
    #[expect(
        clippy::cast_possible_wrap,
        reason = "address offset fits in signed i64 within deterministic virtual address space"
    )]
    pub fn addr_to_ptr(&self, addr: u64) -> PointerVal {
        if addr == 0 {
            return PointerVal::null();
        }
        if let Some((&base, &aid)) = self.live_addrs.range(..=addr).next_back() {
            let alloc = self.allocs.index(aid.0 as usize);
            if alloc.exposed {
                let end = base.saturating_add(alloc.bytes.len() as u64);
                if addr <= end {
                    return PointerVal::from_alloc(aid, (addr - base) as i64);
                }
            }
        }
        PointerVal::raw_addr(addr as i64)
    }

    /// Marks function `fid` as exposed (`ptrtoint`), allowing subsequent `inttoptr` on its exact
    /// virtual address to recover [`InterpValue::FuncPtr`].
    pub fn expose_func(&mut self, fid: FuncId) {
        self.exposed_funcs.insert(fid);
    }

    /// Recovers an exposed [`FuncId`] if `addr` exactly matches an exposed module function.
    #[must_use]
    pub fn addr_to_exposed_func(&self, addr: u64) -> Option<FuncId> {
        self.addr_to_func
            .get(&addr)
            .copied()
            .filter(|fid| self.exposed_funcs.contains(fid))
    }

    /// Resolves a function pointer runtime value into a [`FuncId`].
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `val` does not carry valid function pointer provenance.
    pub fn resolve_func_ptr(&self, val: &InterpValue) -> Result<FuncId> {
        match val {
            InterpValue::FuncPtr(fid) => Ok(*fid),
            _ => Err(Error::Interp(
                "indirect call target is not a valid function pointer".to_string(),
            )),
        }
    }

    /// Verifies that `ptr` is valid and writable for `len` bytes without mutating memory.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `ptr` is null, freed, read-only, or out of bounds.
    pub fn check_writable(&self, ptr: PointerVal, len: usize) -> Result<()> {
        let _ = self.validate_range_indices(ptr, len, true)?;
        Ok(())
    }

    /// Returns whether all `len` bytes starting at `ptr` are marked fully initialized.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `ptr` is null, dangling, or out of bounds.
    pub fn is_range_initialized(&self, ptr: PointerVal, len: usize) -> Result<bool> {
        let (alloc, start, end) = self.validate_range(ptr, len, false)?;
        Ok(alloc.init.index(start..end).iter().all(|&m| m == INIT_ALL))
    }

    /// Reads `len` raw bytes and their per-byte initialization flags starting at `ptr`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `ptr` is null, freed, or out of bounds.
    pub fn read_raw(&self, ptr: PointerVal, len: usize) -> Result<(Vec<u8>, Vec<bool>)> {
        let (alloc, start, end) = self.validate_range(ptr, len, false)?;
        let bytes = alloc.bytes.index(start..end).to_vec();
        let init = alloc
            .init
            .index(start..end)
            .iter()
            .map(|&m| m == INIT_ALL)
            .collect();
        Ok((bytes, init))
    }

    /// Writes `bytes` and matching `init` flags starting at `ptr` (clearing provenance on those
    /// bytes).
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `ptr` is null, freed, read-only, or out of bounds.
    pub fn write_raw(&mut self, ptr: PointerVal, bytes: &[u8], init: &[bool]) -> Result<()> {
        if bytes.len() != init.len() {
            return Err(Error::Interp(
                "write_raw bytes and init slice lengths must match".to_string(),
            ));
        }
        let (aid, start, end) = self.validate_range_indices(ptr, bytes.len(), true)?;
        let alloc = self.allocs.index_mut(aid.0 as usize);
        alloc.bytes.index_mut(start..end).copy_from_slice(bytes);
        for (dst, &flag) in alloc.init.index_mut(start..end).iter_mut().zip(init.iter()) {
            *dst = if flag { INIT_ALL } else { INIT_NONE };
        }
        alloc.prov.index_mut(start..end).fill(None);
        Ok(())
    }

    /// Copies `len` bytes (including initialization flags and per-byte provenance) from `src` to
    /// `dst` (for `memcpy` / `memmove`).
    ///
    /// When `allow_overlap` is `false`, overlapping source and destination ranges in the same
    /// allocation trap.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] on null/dangling/out-of-bounds/read-only/overlapping violations.
    pub fn copy_bytes(
        &mut self,
        dst: PointerVal,
        src: PointerVal,
        len: usize,
        allow_overlap: bool,
    ) -> Result<()> {
        let (src_aid, s_start, s_end) = self.validate_range_indices(src, len, false)?;
        let (dst_aid, d_start, d_end) = self.validate_range_indices(dst, len, true)?;
        if len == 0 {
            return Ok(());
        }
        if !allow_overlap && src_aid == dst_aid && d_start < s_end && s_start < d_end {
            return Err(Error::Interp(
                "memcpy source and destination ranges overlap".to_string(),
            ));
        }
        let s_idx = src_aid.0 as usize;
        let d_idx = dst_aid.0 as usize;
        if s_idx == d_idx {
            let alloc = self.allocs.index_mut(s_idx);
            alloc.bytes.copy_within(s_start..s_end, d_start);
            alloc.init.copy_within(s_start..s_end, d_start);
            alloc.prov.copy_within(s_start..s_end, d_start);
        } else {
            let (src_alloc, dst_alloc) = if s_idx < d_idx {
                let (left, right) = self.allocs.split_at_mut(d_idx);
                (left.index(s_idx), right.index_mut(0))
            } else {
                let (left, right) = self.allocs.split_at_mut(s_idx);
                (right.index(0), left.index_mut(d_idx))
            };
            dst_alloc
                .bytes
                .index_mut(d_start..d_end)
                .copy_from_slice(src_alloc.bytes.index(s_start..s_end));
            dst_alloc
                .init
                .index_mut(d_start..d_end)
                .copy_from_slice(src_alloc.init.index(s_start..s_end));
            dst_alloc
                .prov
                .index_mut(d_start..d_end)
                .copy_from_slice(src_alloc.prov.index(s_start..s_end));
        }
        Ok(())
    }

    /// Fills `len` bytes starting at `dst` with `byte`, marks them initialized, and clears pointer
    /// provenance (`memset`).
    ///
    /// # Errors
    /// Returns [`Error::Interp`] on null/dangling/out-of-bounds/read-only violations.
    pub fn memset(&mut self, dst: PointerVal, byte: u8, len: usize) -> Result<()> {
        let (aid, start, end) = self.validate_range_indices(dst, len, true)?;
        let alloc = self.allocs.index_mut(aid.0 as usize);
        alloc.bytes.index_mut(start..end).fill(byte);
        alloc.init.index_mut(start..end).fill(INIT_ALL);
        alloc.prov.index_mut(start..end).fill(None);
        Ok(())
    }

    fn read_scalar_bytes_into(&self, ptr: PointerVal, out: &mut [u8]) -> Result<()> {
        let (alloc, start, end) = self.validate_range(ptr, out.len(), false)?;
        if self.trap_on_uninit_read && !alloc.init.index(start..end).iter().all(|&m| m == INIT_ALL)
        {
            return Err(Error::Interp("read of uninitialized memory".to_string()));
        }
        out.copy_from_slice(alloc.bytes.index(start..end));
        Ok(())
    }

    /// Exposes backing allocations and functions referenced by `provs` so pointer-to-integer
    /// punning (`memcpy`, unions, bit-fields) behaves consistently with `ptrtoint`.
    pub(crate) fn expose_byte_provs(&mut self, provs: &[ByteProv]) {
        for &p in provs {
            match p {
                ByteProv::Alloc(aid) => {
                    if let Some(alloc) = self.allocs.get_mut(aid.0 as usize) {
                        alloc.exposed = true;
                    }
                }
                ByteProv::Func(fid) => {
                    self.exposed_funcs.insert(fid);
                }
            }
        }
    }

    fn collect_exposed_provs(prov: &[Option<ByteProv>], exposed: &mut Vec<ByteProv>) {
        for p in prov.iter().flatten() {
            if exposed.last() != Some(p) {
                exposed.push(*p);
            }
        }
    }

    /// Loads a typed MIR value from `ptr` according to [`Self::layout`], exposing any pointer
    /// provenance decoded into non-pointer scalar values.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] on invalid pointer, out-of-bounds access, or uninitialized read
    /// when `trap_on_uninit_read` is enabled.
    pub fn load_value(
        &mut self,
        module: &MirModule,
        ptr: PointerVal,
        ty: MirTypeId,
    ) -> Result<InterpValue> {
        self.ensure_valid_layout()?;
        let sz = self
            .layout
            .checked_size_of(module, ty)
            .and_then(|s| usize::try_from(s).ok())
            .ok_or_else(|| Error::Interp("type size overflow during load".to_string()))?;
        let (alloc, start, end) = self.validate_range(ptr, sz, false)?;
        self.check_materialized_value_budget(module, ty)?;
        let mut exposed = Vec::new();
        let val = self.decode_value_from(
            module,
            ty,
            alloc.bytes.index(start..end),
            alloc.init.index(start..end),
            alloc.prov.index(start..end),
            &mut exposed,
        )?;
        self.expose_byte_provs(&exposed);
        Ok(val)
    }

    /// Decodes a typed MIR value from raw `(bytes, init, prov)` slices, recording any backing
    /// provenance discovered while decoding non-pointer scalars into `exposed`.
    ///
    /// When `trap_on_uninit_read` is enabled, uninitialized top-level scalars trap immediately,
    /// while uninitialized scalar fields/elements inside an aggregate (`Struct`, `Array`,
    /// `Vector`) decode to [`InterpValue::Undef`] so partial-aggregate copies, returns, and
    /// `Raw` aggregate extractions preserve per-field initialization state.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] on uninitialized top-level scalar reads when
    /// `trap_on_uninit_read` is set, or if materializing the decoded value exceeds the host memory
    /// budget.
    #[expect(
        clippy::too_many_lines,
        reason = "iteratively decodes all MIR scalar, pointer, and aggregate types from raw byte slices"
    )]
    pub(crate) fn decode_value_from(
        &self,
        module: &MirModule,
        root_ty: MirTypeId,
        bytes: &[u8],
        init: &[u8],
        prov: &[Option<ByteProv>],
        exposed: &mut Vec<ByteProv>,
    ) -> Result<InterpValue> {
        enum DecodeFrame<'a> {
            Vector {
                ty: MirTypeId,
                elem: MirTypeId,
                lanes: usize,
                stride: usize,
                base_off: usize,
                total_end: usize,
                next_idx: usize,
                elements: Vec<InterpValue>,
            },
            Array {
                ty: MirTypeId,
                elem: MirTypeId,
                count: usize,
                esz: usize,
                stride: usize,
                base_off: usize,
                total_end: usize,
                next_idx: usize,
                elements: Vec<InterpValue>,
            },
            Struct {
                ty: MirTypeId,
                fields: &'a [crate::types::StructField],
                offsets: Vec<Option<u64>>,
                base_off: usize,
                total_end: usize,
                next_idx: usize,
                elements: Vec<InterpValue>,
            },
        }

        let mut remaining_bytes = self.remaining_value_bytes();
        let mut size_memo = LayoutSizeMemo::default();
        let mut stack: Vec<DecodeFrame<'_>> = Vec::new();
        let mut cur_ty = root_ty;
        let mut cur_start = 0_usize;
        let mut cur_end = bytes.len();

        'outer: loop {
            let cur_bytes = bytes.index(cur_start..cur_end);
            let cur_init = init.index(cur_start..cur_end);
            let cur_prov = prov.index(cur_start..cur_end);
            let mut produced: Option<InterpValue> = None;

            match module.ty(cur_ty) {
                MirType::Void | MirType::Func { .. } => {
                    produced = Some(InterpValue::Void);
                }
                MirType::Int(bits) => {
                    if self.trap_on_uninit_read && !cur_init.iter().all(|&m| m == INIT_ALL) {
                        if stack.is_empty() {
                            return Err(Error::Interp("read of uninitialized memory".to_string()));
                        }
                        produced = Some(InterpValue::Undef(cur_ty));
                    } else {
                        Self::collect_exposed_provs(cur_prov, exposed);
                        produced = Some(InterpValue::int(*bits, self.decode_u128(cur_bytes)));
                    }
                }
                MirType::Float(kind) => {
                    if self.trap_on_uninit_read && !cur_init.iter().all(|&m| m == INIT_ALL) {
                        if stack.is_empty() {
                            return Err(Error::Interp("read of uninitialized memory".to_string()));
                        }
                        produced = Some(InterpValue::Undef(cur_ty));
                    } else {
                        Self::collect_exposed_provs(cur_prov, exposed);
                        let raw = self.decode_u128(cur_bytes);
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "decoded IEEE-754 bit pattern matches exact float width"
                        )]
                        let v = match kind {
                            FloatKind::F32 => InterpValue::Float32(raw as u32),
                            FloatKind::F64 => InterpValue::Float64(raw as u64),
                            FloatKind::F128 => InterpValue::Float128(raw),
                        };
                        produced = Some(v);
                    }
                }
                MirType::Ptr => {
                    if self.trap_on_uninit_read && !cur_init.iter().all(|&m| m == INIT_ALL) {
                        if stack.is_empty() {
                            return Err(Error::Interp("read of uninitialized memory".to_string()));
                        }
                        produced = Some(InterpValue::Undef(cur_ty));
                    } else {
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "pointer virtual address fits in 64 bits"
                        )]
                        let addr = self.decode_u128(cur_bytes) as u64;
                        let first = cur_prov.first().copied().flatten();
                        let uniform = first.filter(|&p| cur_prov.iter().all(|&x| x == Some(p)));
                        let v = match uniform {
                            Some(ByteProv::Alloc(aid))
                                if self.allocs.get(aid.0 as usize).is_some() =>
                            {
                                let base = self.allocs.index(aid.0 as usize).base_addr;
                                let ptr_bits = self.layout.pointer_int_bits();
                                #[expect(
                                    clippy::cast_possible_truncation,
                                    reason = "signed two's-complement byte offset fits in i64"
                                )]
                                let offset =
                                    ptr_bits.sext(u128::from(addr.wrapping_sub(base))) as i64;
                                InterpValue::Ptr(PointerVal::from_alloc(aid, offset))
                            }
                            Some(ByteProv::Func(fid))
                                if self.func_addrs.get(&fid) == Some(&addr) =>
                            {
                                InterpValue::FuncPtr(fid)
                            }
                            None if cur_prov.iter().all(Option::is_none) => {
                                if let Some(fid) = self.addr_to_exposed_func(addr) {
                                    InterpValue::FuncPtr(fid)
                                } else {
                                    InterpValue::Ptr(self.addr_to_ptr(addr))
                                }
                            }
                            _ => {
                                if addr == 0 {
                                    InterpValue::Ptr(PointerVal::null())
                                } else {
                                    #[expect(
                                        clippy::cast_possible_wrap,
                                        reason = "raw virtual address stored in signed i64 offset"
                                    )]
                                    InterpValue::Ptr(PointerVal::raw_addr(addr as i64))
                                }
                            }
                        };
                        produced = Some(v);
                    }
                }
                MirType::Vector { elem, lanes } => {
                    let stride =
                        checked_layout_size_with_memo(self.layout, module, *elem, &mut size_memo)?;
                    let lane_count = usize::from(*lanes);
                    if lane_count == 0 {
                        produced = Some(InterpValue::Aggregate {
                            ty: cur_ty,
                            elements: Vec::new(),
                        });
                    } else {
                        let (_, elem_end) =
                            elem_byte_range(cur_start, 0, stride, stride, cur_end, "vector")?;
                        charge_elem_slots(&mut remaining_bytes, lane_count)?;
                        stack.push(DecodeFrame::Vector {
                            ty: cur_ty,
                            elem: *elem,
                            lanes: lane_count,
                            stride,
                            base_off: cur_start,
                            total_end: cur_end,
                            next_idx: 1,
                            elements: Vec::with_capacity(lane_count),
                        });
                        cur_ty = *elem;
                        cur_end = elem_end;
                    }
                }
                MirType::Array { elem, len } => {
                    let count = try_u64_to_usize(*len, "array element count overflow")?;
                    if count == 0 {
                        produced = Some(InterpValue::Aggregate {
                            ty: cur_ty,
                            elements: Vec::new(),
                        });
                    } else {
                        let esz = checked_layout_size_with_memo(
                            self.layout,
                            module,
                            *elem,
                            &mut size_memo,
                        )?;
                        let stride = checked_layout_stride_with_memo(
                            self.layout,
                            module,
                            *elem,
                            &mut size_memo,
                        )?;
                        let (_, elem_end) =
                            elem_byte_range(cur_start, 0, stride, esz, cur_end, "array")?;
                        charge_elem_slots(&mut remaining_bytes, count)?;
                        stack.push(DecodeFrame::Array {
                            ty: cur_ty,
                            elem: *elem,
                            count,
                            esz,
                            stride,
                            base_off: cur_start,
                            total_end: cur_end,
                            next_idx: 1,
                            elements: Vec::with_capacity(count),
                        });
                        cur_ty = *elem;
                        cur_end = elem_end;
                    }
                }
                MirType::Struct { fields, packed, .. } => {
                    if fields.iter().any(|f| f.bit_width.is_some()) {
                        charge_bytes(&mut remaining_bytes, cur_bytes.len())?;
                        produced = Some(InterpValue::Raw {
                            ty: cur_ty,
                            bytes: cur_bytes.to_vec(),
                            init: cur_init.to_vec(),
                            prov: cur_prov.to_vec(),
                        });
                    } else if fields.is_empty() {
                        produced = Some(InterpValue::Aggregate {
                            ty: cur_ty,
                            elements: Vec::new(),
                        });
                    } else {
                        let sl = self.layout.struct_layout_with_memo(
                            module,
                            fields,
                            *packed,
                            &mut size_memo,
                        );
                        let first_ty = fields.index(0).ty;
                        let fsz = checked_layout_size_with_memo(
                            self.layout,
                            module,
                            first_ty,
                            &mut size_memo,
                        )?;
                        let (fstart, fend) =
                            struct_field_byte_range(cur_start, *sl.offsets.index(0), fsz, cur_end)?;
                        charge_elem_slots(&mut remaining_bytes, fields.len())?;
                        stack.push(DecodeFrame::Struct {
                            ty: cur_ty,
                            fields,
                            offsets: sl.offsets,
                            base_off: cur_start,
                            total_end: cur_end,
                            next_idx: 1,
                            elements: Vec::with_capacity(fields.len()),
                        });
                        cur_ty = first_ty;
                        cur_start = fstart;
                        cur_end = fend;
                    }
                }
                MirType::Union { .. } => {
                    charge_bytes(&mut remaining_bytes, cur_bytes.len())?;
                    produced = Some(InterpValue::Raw {
                        ty: cur_ty,
                        bytes: cur_bytes.to_vec(),
                        init: cur_init.to_vec(),
                        prov: cur_prov.to_vec(),
                    });
                }
            }

            let Some(mut val) = produced else {
                continue;
            };

            while let Some(frame) = stack.pop() {
                match frame {
                    DecodeFrame::Vector {
                        ty,
                        elem,
                        lanes,
                        stride,
                        base_off,
                        total_end,
                        next_idx,
                        mut elements,
                    } => {
                        elements.push(val);
                        if next_idx < lanes {
                            let (start, end) = elem_byte_range(
                                base_off, next_idx, stride, stride, total_end, "vector",
                            )?;
                            cur_ty = elem;
                            cur_start = start;
                            cur_end = end;
                            stack.push(DecodeFrame::Vector {
                                ty,
                                elem,
                                lanes,
                                stride,
                                base_off,
                                total_end,
                                next_idx: next_idx + 1,
                                elements,
                            });
                            continue 'outer;
                        }
                        val = InterpValue::Aggregate { ty, elements };
                    }
                    DecodeFrame::Array {
                        ty,
                        elem,
                        count,
                        esz,
                        stride,
                        base_off,
                        total_end,
                        next_idx,
                        mut elements,
                    } => {
                        elements.push(val);
                        if next_idx < count {
                            let (start, end) = elem_byte_range(
                                base_off, next_idx, stride, esz, total_end, "array",
                            )?;
                            cur_ty = elem;
                            cur_start = start;
                            cur_end = end;
                            stack.push(DecodeFrame::Array {
                                ty,
                                elem,
                                count,
                                esz,
                                stride,
                                base_off,
                                total_end,
                                next_idx: next_idx + 1,
                                elements,
                            });
                            continue 'outer;
                        }
                        val = InterpValue::Aggregate { ty, elements };
                    }
                    DecodeFrame::Struct {
                        ty,
                        fields,
                        offsets,
                        base_off,
                        total_end,
                        next_idx,
                        mut elements,
                    } => {
                        elements.push(val);
                        if let Some(field) = fields.get(next_idx) {
                            let fsz = checked_layout_size_with_memo(
                                self.layout,
                                module,
                                field.ty,
                                &mut size_memo,
                            )?;
                            let (start, end) = struct_field_byte_range(
                                base_off,
                                *offsets.index(next_idx),
                                fsz,
                                total_end,
                            )?;
                            cur_ty = field.ty;
                            cur_start = start;
                            cur_end = end;
                            stack.push(DecodeFrame::Struct {
                                ty,
                                fields,
                                offsets,
                                base_off,
                                total_end,
                                next_idx: next_idx + 1,
                                elements,
                            });
                            continue 'outer;
                        }
                        val = InterpValue::Aggregate { ty, elements };
                    }
                }
            }
            return Ok(val);
        }
    }

    /// Computes the target-layout byte size of a runtime [`InterpValue`].
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if an aggregate/undef value's type size overflows `u64` or `usize`.
    pub(crate) fn value_byte_size(&self, module: &MirModule, val: &InterpValue) -> Result<usize> {
        let mut size_memo = LayoutSizeMemo::default();
        self.value_byte_size_with_memo(module, val, &mut size_memo)
    }

    pub(crate) fn value_byte_size_with_memo(
        &self,
        module: &MirModule,
        val: &InterpValue,
        size_memo: &mut LayoutSizeMemo,
    ) -> Result<usize> {
        Ok(match val {
            InterpValue::Void => 0,
            InterpValue::Int { bits, .. } => int_storage_bytes(*bits),
            InterpValue::Float32(_) => 4,
            InterpValue::Float64(_) => 8,
            InterpValue::Float128(_) => 16,
            InterpValue::Ptr(_) | InterpValue::FuncPtr(_) => usize::from(self.layout.pointer_bytes),
            InterpValue::Raw { bytes, .. } => bytes.len(),
            InterpValue::Undef(ty) | InterpValue::Aggregate { ty, .. } => {
                checked_layout_size_with_memo(self.layout, module, *ty, size_memo)?
            }
        })
    }

    /// Stores `val` into `ptr` according to [`Self::layout`].
    ///
    /// # Errors
    /// Returns [`Error::Interp`] on invalid pointer, read-only memory, type size overflow, or
    /// out-of-bounds access.
    pub fn store_value(
        &mut self,
        module: &MirModule,
        ptr: PointerVal,
        val: &InterpValue,
    ) -> Result<()> {
        self.ensure_valid_layout()?;
        let sz = self.value_byte_size(module, val)?;
        let (aid, start, end) = self.validate_range_indices(ptr, sz, true)?;
        // Materialize scalar/pointer/aggregate writes without borrowing `self.allocs` twice.
        // Start from fresh uninitialized, provenance-free buffers so whole-value stores never
        // retain stale destination bytes, init masks, or pointer provenance in padding bytes.
        let mut bytes = vec![0_u8; sz];
        let mut init = vec![INIT_NONE; sz];
        let mut prov = vec![None; sz];
        self.encode_value_into(module, val, &mut bytes, &mut init, &mut prov)?;
        let alloc = self.allocs.index_mut(aid.0 as usize);
        alloc.bytes.index_mut(start..end).copy_from_slice(&bytes);
        alloc.init.index_mut(start..end).copy_from_slice(&init);
        alloc.prov.index_mut(start..end).copy_from_slice(&prov);
        Ok(())
    }

    /// Encodes `val` into target-sized `(bytes, init, prov)` slices.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if an aggregate value has a non-aggregate type.
    pub(crate) fn encode_value_into(
        &self,
        module: &MirModule,
        root_val: &InterpValue,
        bytes: &mut [u8],
        init: &mut [u8],
        prov: &mut [Option<ByteProv>],
    ) -> Result<()> {
        let mut size_memo = LayoutSizeMemo::default();
        self.encode_value_into_with_memo(module, root_val, bytes, init, prov, &mut size_memo)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iteratively encodes all MIR scalar, pointer, raw, and aggregate values into byte slices"
    )]
    pub(crate) fn encode_value_into_with_memo(
        &self,
        module: &MirModule,
        root_val: &InterpValue,
        bytes: &mut [u8],
        init: &mut [u8],
        prov: &mut [Option<ByteProv>],
        size_memo: &mut LayoutSizeMemo,
    ) -> Result<()> {
        let mut stack: Vec<(&InterpValue, usize, usize)> = vec![(root_val, 0, bytes.len())];
        while let Some((val, start, end)) = stack.pop() {
            let cur_bytes = bytes.index_mut(start..end);
            let cur_init = init.index_mut(start..end);
            let cur_prov = prov.index_mut(start..end);
            match val {
                InterpValue::Void => {
                    if !cur_bytes.is_empty() {
                        return Err(Error::Interp("void value byte size mismatch".to_string()));
                    }
                }
                InterpValue::Int { bits, value } => {
                    let expected = int_storage_bytes(*bits);
                    if cur_bytes.len() != expected {
                        return Err(Error::Interp(format!(
                            "integer value byte size mismatch: expected {expected}, got {}",
                            cur_bytes.len()
                        )));
                    }
                    self.encode_u128_into(*value, cur_bytes)?;
                    cur_init.fill(INIT_ALL);
                    cur_prov.fill(None);
                }
                InterpValue::Float32(b) => {
                    if cur_bytes.len() != 4 {
                        return Err(Error::Interp(format!(
                            "f32 value byte size mismatch: expected 4, got {}",
                            cur_bytes.len()
                        )));
                    }
                    self.encode_u128_into(u128::from(*b), cur_bytes)?;
                    cur_init.fill(INIT_ALL);
                    cur_prov.fill(None);
                }
                InterpValue::Float64(b) => {
                    if cur_bytes.len() != 8 {
                        return Err(Error::Interp(format!(
                            "f64 value byte size mismatch: expected 8, got {}",
                            cur_bytes.len()
                        )));
                    }
                    self.encode_u128_into(u128::from(*b), cur_bytes)?;
                    cur_init.fill(INIT_ALL);
                    cur_prov.fill(None);
                }
                InterpValue::Float128(b) => {
                    if cur_bytes.len() != 16 {
                        return Err(Error::Interp(format!(
                            "f128 value byte size mismatch: expected 16, got {}",
                            cur_bytes.len()
                        )));
                    }
                    self.encode_u128_into(*b, cur_bytes)?;
                    cur_init.fill(INIT_ALL);
                    cur_prov.fill(None);
                }
                InterpValue::Ptr(p) => {
                    let expected = usize::from(self.layout.pointer_bytes);
                    if cur_bytes.len() != expected {
                        return Err(Error::Interp(format!(
                            "pointer value byte size mismatch: expected {expected}, got {}",
                            cur_bytes.len()
                        )));
                    }
                    let addr = self.ptr_to_addr(*p);
                    self.encode_u128_into(u128::from(addr), cur_bytes)?;
                    cur_init.fill(INIT_ALL);
                    let ptr_bits = self.layout.pointer_int_bits();
                    let valid_prov = p.alloc.filter(|&aid| {
                        self.allocs.get(aid.0 as usize).is_some_and(|a| {
                            ptr_bits.sext(u128::from(addr.wrapping_sub(a.base_addr)))
                                == i128::from(p.offset)
                        })
                    });
                    cur_prov.fill(valid_prov.map(ByteProv::Alloc));
                }
                InterpValue::FuncPtr(fid) => {
                    let expected = usize::from(self.layout.pointer_bytes);
                    if cur_bytes.len() != expected {
                        return Err(Error::Interp(format!(
                            "function pointer value byte size mismatch: expected {expected}, got {}",
                            cur_bytes.len()
                        )));
                    }
                    let addr = self.func_to_addr(*fid);
                    self.encode_u128_into(u128::from(addr), cur_bytes)?;
                    cur_init.fill(INIT_ALL);
                    cur_prov.fill(Some(ByteProv::Func(*fid)));
                }
                InterpValue::Raw {
                    bytes: rb,
                    init: ri,
                    prov: rp,
                    ..
                } => {
                    if rb.len() != cur_bytes.len()
                        || ri.len() != cur_init.len()
                        || rp.len() != cur_prov.len()
                    {
                        return Err(Error::Interp(
                            "raw value slice lengths do not match target byte size".to_string(),
                        ));
                    }
                    cur_bytes.copy_from_slice(rb);
                    cur_init.copy_from_slice(ri);
                    cur_prov.copy_from_slice(rp);
                }
                InterpValue::Undef(_) => {
                    cur_bytes.fill(0);
                    cur_init.fill(INIT_NONE);
                    cur_prov.fill(None);
                }
                InterpValue::Aggregate { ty, elements } => {
                    let ty_data = module.get_ty(*ty).ok_or_else(|| {
                        Error::Interp("aggregate value type out of bounds".to_string())
                    })?;
                    let cur_len = cur_bytes.len();
                    match ty_data {
                        MirType::Vector { elem, lanes } => {
                            if elements.len() != usize::from(*lanes) {
                                return Err(Error::Interp(format!(
                                    "vector aggregate lane count mismatch: expected {}, got {}",
                                    lanes,
                                    elements.len()
                                )));
                            }
                            cur_bytes.fill(0);
                            cur_init.fill(INIT_NONE);
                            cur_prov.fill(None);
                            let stride = checked_layout_size_with_memo(
                                self.layout,
                                module,
                                *elem,
                                size_memo,
                            )?;
                            let mut children = Vec::with_capacity(elements.len());
                            for (idx, item) in elements.iter().enumerate() {
                                let item_sz =
                                    self.value_byte_size_with_memo(module, item, size_memo)?;
                                if item_sz != stride {
                                    return Err(Error::Interp(format!(
                                        "vector element byte size mismatch: expected {stride}, got {item_sz}"
                                    )));
                                }
                                let (sub_start, sub_end) =
                                    elem_byte_range(start, idx, stride, stride, end, "vector")?;
                                children.push((item, sub_start, sub_end));
                            }
                            for entry in children.into_iter().rev() {
                                stack.push(entry);
                            }
                        }
                        MirType::Array { elem, len } => {
                            if u64::try_from(elements.len()).ok() != Some(*len) {
                                return Err(Error::Interp(format!(
                                    "array aggregate element count mismatch: expected {}, got {}",
                                    len,
                                    elements.len()
                                )));
                            }
                            cur_bytes.fill(0);
                            cur_init.fill(INIT_NONE);
                            cur_prov.fill(None);
                            let esz = checked_layout_size_with_memo(
                                self.layout,
                                module,
                                *elem,
                                size_memo,
                            )?;
                            let stride = checked_layout_stride_with_memo(
                                self.layout,
                                module,
                                *elem,
                                size_memo,
                            )?;
                            let mut children = Vec::with_capacity(elements.len());
                            for (idx, item) in elements.iter().enumerate() {
                                let item_sz =
                                    self.value_byte_size_with_memo(module, item, size_memo)?;
                                if item_sz != esz {
                                    return Err(Error::Interp(format!(
                                        "array element byte size mismatch: expected {esz}, got {item_sz}"
                                    )));
                                }
                                let (sub_start, sub_end) =
                                    elem_byte_range(start, idx, stride, esz, end, "array")?;
                                children.push((item, sub_start, sub_end));
                            }
                            for entry in children.into_iter().rev() {
                                stack.push(entry);
                            }
                        }
                        MirType::Struct { fields, packed, .. } => {
                            if elements.len() != fields.len() {
                                return Err(Error::Interp(format!(
                                    "struct aggregate element count mismatch: expected {}, got {}",
                                    fields.len(),
                                    elements.len()
                                )));
                            }
                            cur_bytes.fill(0);
                            cur_init.fill(INIT_NONE);
                            cur_prov.fill(None);
                            let sl = self
                                .layout
                                .struct_layout_with_memo(module, fields, *packed, size_memo);
                            let mut children = Vec::new();
                            for (idx, item) in elements.iter().enumerate() {
                                if let Some(bf) = *sl.bitfields.index(idx) {
                                    self.write_bitfield_into(
                                        bf, item, cur_bytes, cur_init, cur_prov,
                                    )?;
                                } else {
                                    let fsz =
                                        self.value_byte_size_with_memo(module, item, size_memo)?;
                                    let (sub_start, sub_end) = struct_field_byte_range(
                                        start,
                                        *sl.offsets.index(idx),
                                        fsz,
                                        end,
                                    )?;
                                    children.push((item, sub_start, sub_end));
                                }
                            }
                            for entry in children.into_iter().rev() {
                                stack.push(entry);
                            }
                        }
                        MirType::Union { .. } => {
                            cur_bytes.fill(0);
                            cur_init.fill(INIT_ALL);
                            cur_prov.fill(None);
                            if let Some(first) = elements.first() {
                                if let Some(bf) = self
                                    .layout
                                    .bitfield_layout_with_memo(module, *ty, 0, size_memo)
                                {
                                    self.write_bitfield_into(
                                        bf, first, cur_bytes, cur_init, cur_prov,
                                    )?;
                                } else {
                                    let fsz =
                                        self.value_byte_size_with_memo(module, first, size_memo)?;
                                    check_union_member_fits(fsz, cur_len)?;
                                    stack.push((first, start, start + fsz));
                                }
                            }
                        }
                        _ => {
                            return Err(Error::Interp(
                                "cannot store aggregate of non-aggregate type".to_string(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Encodes a [`ConstValue`] directly into pre-allocated `(bytes, init, prov)` slices without
    /// materializing intermediate [`InterpValue::Aggregate`] element trees.
    #[expect(
        clippy::too_many_lines,
        reason = "iteratively validates and encodes all ConstValue forms directly into flat byte slices for global initialization"
    )]
    #[expect(
        clippy::too_many_arguments,
        reason = "takes module, root constant + expected type, and target byte/init/provenance slices"
    )]
    fn encode_const_into(
        &self,
        module: &MirModule,
        root_cv: &ConstValue,
        root_expected_ty: MirTypeId,
        bytes: &mut [u8],
        init: &mut [u8],
        prov: &mut [Option<ByteProv>],
        root_already_zero_uninit: bool,
    ) -> Result<()> {
        let mut size_memo = LayoutSizeMemo::default();
        let mut stack: Vec<(&ConstValue, MirTypeId, usize, usize, bool)> = vec![(
            root_cv,
            root_expected_ty,
            0,
            bytes.len(),
            root_already_zero_uninit,
        )];
        while let Some((cv, expected_ty, start, end, already_zero_uninit)) = stack.pop() {
            if !const_value_matches_type_shallow(module, cv, expected_ty) {
                return Err(Error::Interp(
                    "constant initializer does not match expected type".to_string(),
                ));
            }
            let cur_bytes = bytes.index_mut(start..end);
            let cur_init = init.index_mut(start..end);
            let cur_prov = prov.index_mut(start..end);
            let cur_len = cur_bytes.len();
            match cv {
                ConstValue::Int { bits, value } => {
                    self.encode_value_into(
                        module,
                        &InterpValue::int(*bits, *value),
                        cur_bytes,
                        cur_init,
                        cur_prov,
                    )?;
                }
                ConstValue::Float32(b) => {
                    self.encode_value_into(
                        module,
                        &InterpValue::Float32(*b),
                        cur_bytes,
                        cur_init,
                        cur_prov,
                    )?;
                }
                ConstValue::Float64(b) => {
                    self.encode_value_into(
                        module,
                        &InterpValue::Float64(*b),
                        cur_bytes,
                        cur_init,
                        cur_prov,
                    )?;
                }
                ConstValue::Float128(b) => {
                    self.encode_value_into(
                        module,
                        &InterpValue::Float128(*b),
                        cur_bytes,
                        cur_init,
                        cur_prov,
                    )?;
                }
                ConstValue::NullPtr => {
                    self.encode_value_into(
                        module,
                        &InterpValue::Ptr(PointerVal::null()),
                        cur_bytes,
                        cur_init,
                        cur_prov,
                    )?;
                }
                ConstValue::FuncAddr(fid) => {
                    self.encode_value_into(
                        module,
                        &InterpValue::FuncPtr(*fid),
                        cur_bytes,
                        cur_init,
                        cur_prov,
                    )?;
                }
                ConstValue::GlobalAddr { global, offset } => {
                    let aid = self.global_alloc(*global)?;
                    #[expect(
                        clippy::cast_sign_loss,
                        reason = "two's-complement byte offset wrapping at target pointer width"
                    )]
                    let ptr = self.offset_ptr(
                        PointerVal::from_alloc(aid, 0),
                        Some(i128::from(*offset)),
                        *offset as u64,
                    );
                    self.encode_value_into(
                        module,
                        &InterpValue::Ptr(ptr),
                        cur_bytes,
                        cur_init,
                        cur_prov,
                    )?;
                }
                ConstValue::Zero(ty) => {
                    let sz =
                        checked_layout_size_with_memo(self.layout, module, *ty, &mut size_memo)?;
                    if sz != cur_len {
                        return Err(Error::Interp(format!(
                            "zero constant byte size mismatch: expected {sz}, got {cur_len}"
                        )));
                    }
                    if !already_zero_uninit {
                        cur_bytes.fill(0);
                        cur_prov.fill(None);
                    }
                    fill_zero_init_mask(self.layout, module, *ty, cur_init, &mut size_memo)?;
                }
                ConstValue::Undef(ty) => {
                    let sz =
                        checked_layout_size_with_memo(self.layout, module, *ty, &mut size_memo)?;
                    if sz != cur_len {
                        return Err(Error::Interp(format!(
                            "undef constant byte size mismatch: expected {sz}, got {cur_len}"
                        )));
                    }
                    if !already_zero_uninit {
                        cur_bytes.fill(0);
                        cur_init.fill(INIT_NONE);
                        cur_prov.fill(None);
                    }
                }
                ConstValue::Bytes(raw) => {
                    if raw.len() != cur_len {
                        return Err(Error::Interp(format!(
                            "bytes constant length {} does not match target byte size {cur_len}",
                            raw.len(),
                        )));
                    }
                    let len = raw.len();
                    cur_bytes.index_mut(0..len).copy_from_slice(raw);
                    cur_init.index_mut(0..len).fill(INIT_ALL);
                    cur_prov.index_mut(0..len).fill(None);
                }
                ConstValue::Union { ty, field, value } => {
                    let MirType::Union { fields, .. } = module.ty(*ty) else {
                        return Err(Error::Interp(
                            "union constant must have union type".to_string(),
                        ));
                    };
                    let Some(fspec) = fields.get(*field) else {
                        return Err(Error::Interp(format!(
                            "union constant field index {} out of bounds (union has {} fields)",
                            *field,
                            fields.len()
                        )));
                    };
                    if fspec.bit_width == Some(0) {
                        return Err(Error::Interp(
                            "union constant cannot initialize zero-width bit-field".to_string(),
                        ));
                    }
                    if !const_value_matches_type_shallow(module, value, fspec.ty) {
                        return Err(Error::Interp(
                            "union constant member type mismatch".to_string(),
                        ));
                    }
                    let sz =
                        checked_layout_size_with_memo(self.layout, module, *ty, &mut size_memo)?;
                    if sz != cur_len {
                        return Err(Error::Interp(format!(
                            "union constant byte size mismatch: expected {sz}, got {cur_len}"
                        )));
                    }
                    if !already_zero_uninit {
                        cur_bytes.fill(0);
                        cur_prov.fill(None);
                    }
                    cur_init.fill(INIT_ALL);
                    if let Some(bf) =
                        self.layout
                            .bitfield_layout_with_memo(module, *ty, *field, &mut size_memo)
                    {
                        let val = Self::const_to_bitfield_value(module, value)?;
                        self.write_bitfield_into(bf, &val, cur_bytes, cur_init, cur_prov)?;
                    } else {
                        let member_ty = fspec.ty;
                        let fsz = checked_layout_size_with_memo(
                            self.layout,
                            module,
                            member_ty,
                            &mut size_memo,
                        )?;
                        check_union_member_fits(fsz, cur_len)?;
                        // Pass `already_zero_uninit = false` because `cur_init` was filled with
                        // `INIT_ALL` above; a padded struct/array/vector or `undef` member must
                        // reset its own padding/undef bytes back to `INIT_NONE`.
                        stack.push((value, member_ty, start, start + fsz, false));
                    }
                }
                ConstValue::Aggregate { ty, elements } => {
                    let ty_data = module.ty(*ty);
                    let sz =
                        checked_layout_size_with_memo(self.layout, module, *ty, &mut size_memo)?;
                    if sz != cur_len {
                        return Err(Error::Interp(format!(
                            "aggregate constant byte size mismatch: expected {sz}, got {cur_len}"
                        )));
                    }
                    match ty_data {
                        MirType::Vector { elem, lanes } => {
                            if !module.get_ty(*elem).is_some_and(MirType::is_scalar) {
                                return Err(Error::Interp(
                                    "vector constant element type must be scalar".to_string(),
                                ));
                            }
                            if elements.len() != usize::from(*lanes) {
                                return Err(Error::Interp(format!(
                                    "vector constant lane count mismatch: expected {}, got {}",
                                    *lanes,
                                    elements.len()
                                )));
                            }
                            if !already_zero_uninit {
                                cur_bytes.fill(0);
                                cur_init.fill(INIT_NONE);
                                cur_prov.fill(None);
                            }
                            let stride = checked_layout_size_with_memo(
                                self.layout,
                                module,
                                *elem,
                                &mut size_memo,
                            )?;
                            let mut children = Vec::with_capacity(elements.len());
                            for (idx, item) in elements.iter().enumerate() {
                                let (sub_start, sub_end) =
                                    elem_byte_range(start, idx, stride, stride, end, "vector")?;
                                children.push((item, *elem, sub_start, sub_end, true));
                            }
                            for entry in children.into_iter().rev() {
                                stack.push(entry);
                            }
                        }
                        MirType::Array { elem, len } => {
                            if u64::try_from(elements.len()).ok() != Some(*len) {
                                return Err(Error::Interp(format!(
                                    "array constant length mismatch: expected {}, got {}",
                                    *len,
                                    elements.len()
                                )));
                            }
                            let esz = checked_layout_size_with_memo(
                                self.layout,
                                module,
                                *elem,
                                &mut size_memo,
                            )?;
                            let stride = checked_layout_stride_with_memo(
                                self.layout,
                                module,
                                *elem,
                                &mut size_memo,
                            )?;
                            if !already_zero_uninit {
                                cur_bytes.fill(0);
                                cur_init.fill(INIT_NONE);
                                cur_prov.fill(None);
                            }
                            let mut children = Vec::with_capacity(elements.len());
                            for (idx, item) in elements.iter().enumerate() {
                                let (sub_start, sub_end) =
                                    elem_byte_range(start, idx, stride, esz, end, "array")?;
                                children.push((item, *elem, sub_start, sub_end, true));
                            }
                            for entry in children.into_iter().rev() {
                                stack.push(entry);
                            }
                        }
                        MirType::Struct { fields, packed, .. } => {
                            if elements.len() != fields.len() {
                                return Err(Error::Interp(format!(
                                    "struct constant element count mismatch: expected {}, got {}",
                                    fields.len(),
                                    elements.len()
                                )));
                            }
                            if !already_zero_uninit {
                                cur_bytes.fill(0);
                                cur_init.fill(INIT_NONE);
                                cur_prov.fill(None);
                            }
                            let sl = self.layout.struct_layout_with_memo(
                                module,
                                fields,
                                *packed,
                                &mut size_memo,
                            );
                            let mut children = Vec::new();
                            for (idx, item) in elements.iter().enumerate() {
                                let fty = fields.index(idx).ty;
                                if let Some(bf) = *sl.bitfields.index(idx) {
                                    if !const_value_matches_type_shallow(module, item, fty) {
                                        return Err(Error::Interp(
                                            "struct bit-field constant type mismatch".to_string(),
                                        ));
                                    }
                                    let val = Self::const_to_bitfield_value(module, item)?;
                                    self.write_bitfield_into(
                                        bf, &val, cur_bytes, cur_init, cur_prov,
                                    )?;
                                } else {
                                    let fsz = checked_layout_size_with_memo(
                                        self.layout,
                                        module,
                                        fty,
                                        &mut size_memo,
                                    )?;
                                    let (sub_start, sub_end) = struct_field_byte_range(
                                        start,
                                        *sl.offsets.index(idx),
                                        fsz,
                                        end,
                                    )?;
                                    children.push((item, fty, sub_start, sub_end, true));
                                }
                            }
                            for entry in children.into_iter().rev() {
                                stack.push(entry);
                            }
                        }
                        MirType::Union { fields, .. } => {
                            if elements.len() > 1 {
                                return Err(Error::Interp(format!(
                                    "union aggregate constant must have at most 1 element, got {}",
                                    elements.len()
                                )));
                            }
                            if !already_zero_uninit {
                                cur_bytes.fill(0);
                                cur_prov.fill(None);
                            }
                            cur_init.fill(INIT_ALL);
                            if let Some(first_cv) = elements.first() {
                                let Some(first_field) = fields.first() else {
                                    return Err(Error::Interp(
                                        "union aggregate constant on empty union".to_string(),
                                    ));
                                };
                                if first_field.bit_width == Some(0) {
                                    return Err(Error::Interp(
                                        "union constant cannot initialize zero-width bit-field"
                                            .to_string(),
                                    ));
                                }
                                if !const_value_matches_type_shallow(
                                    module,
                                    first_cv,
                                    first_field.ty,
                                ) {
                                    return Err(Error::Interp(
                                        "union aggregate constant value must match field 0"
                                            .to_string(),
                                    ));
                                }
                                if let Some(bf) = self.layout.bitfield_layout_with_memo(
                                    module,
                                    *ty,
                                    0,
                                    &mut size_memo,
                                ) {
                                    let val = Self::const_to_bitfield_value(module, first_cv)?;
                                    self.write_bitfield_into(
                                        bf, &val, cur_bytes, cur_init, cur_prov,
                                    )?;
                                } else {
                                    let fsz = checked_layout_size_with_memo(
                                        self.layout,
                                        module,
                                        first_field.ty,
                                        &mut size_memo,
                                    )?;
                                    check_union_member_fits(fsz, cur_len)?;
                                    // Pass `already_zero_uninit = false` because `cur_init` was
                                    // filled with `INIT_ALL` above.
                                    stack.push((
                                        first_cv,
                                        first_field.ty,
                                        start,
                                        start + fsz,
                                        false,
                                    ));
                                }
                            }
                        }
                        _ => {
                            return Err(Error::Interp(
                                "aggregate constant must have array, vector, struct, or union type"
                                    .to_string(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn const_to_bitfield_value(module: &MirModule, cv: &ConstValue) -> Result<InterpValue> {
        match cv {
            ConstValue::Int { bits, value } => Ok(InterpValue::int(*bits, *value)),
            ConstValue::Zero(ty) => match module.get_ty(*ty) {
                Some(MirType::Int(bits)) => Ok(InterpValue::int(*bits, 0)),
                _ => Err(Error::Interp(
                    "bit-field zero constant must have integer type".to_string(),
                )),
            },
            ConstValue::Undef(ty) => Ok(InterpValue::Undef(*ty)),
            _ => Err(Error::Interp(
                "bit-field value must be an integer".to_string(),
            )),
        }
    }

    /// Reads a bit-field directly from memory at record pointer `base_ptr`, validating only the
    /// storage unit byte range, checking initialization only on the exact bits of `bf`, and
    /// exposing any pointer provenance carried by those storage-unit bytes.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] on invalid/out-of-bounds pointer or uninitialized bit-field read
    /// when `trap_on_uninit_read` is enabled.
    pub(crate) fn load_bitfield(
        &mut self,
        base_ptr: PointerVal,
        bf: BitFieldLayout,
        field_bits: IntBits,
    ) -> Result<InterpValue> {
        let unit_ptr = self.offset_ptr(base_ptr, Some(i128::from(bf.unit_offset)), bf.unit_offset);
        if bf.bit_width == 0 {
            let _ = self.validate_range_indices(unit_ptr, 0, false)?;
            return Ok(InterpValue::int(field_bits, 0));
        }
        let len = try_u64_to_usize(bf.unit_bytes, "bit-field unit size overflow")?;
        let (alloc, start, end) = self.validate_range(unit_ptr, len, false)?;
        let rel_bf = BitFieldLayout {
            unit_offset: 0,
            ..bf
        };
        let mut exposed = Vec::new();
        let val = self.read_bitfield_from_with_prov(
            rel_bf,
            field_bits,
            alloc.bytes.index(start..end),
            alloc.init.index(start..end),
            alloc.prov.index(start..end),
            &mut exposed,
        )?;
        self.expose_byte_provs(&exposed);
        Ok(val)
    }

    /// Writes a bit-field directly into memory at record pointer `base_ptr`, updating only the
    /// exact bits belonging to `bf` while preserving sibling bit-field values and init bits.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] on invalid/out-of-bounds/read-only pointer or non-integer value.
    pub(crate) fn store_bitfield(
        &mut self,
        base_ptr: PointerVal,
        bf: BitFieldLayout,
        val: &InterpValue,
    ) -> Result<()> {
        let unit_ptr = self.offset_ptr(base_ptr, Some(i128::from(bf.unit_offset)), bf.unit_offset);
        if bf.bit_width == 0 {
            if !matches!(val, InterpValue::Int { .. } | InterpValue::Undef(_)) {
                return Err(Error::Interp(
                    "bit-field value must be an integer".to_string(),
                ));
            }
            let _ = self.validate_range_indices(unit_ptr, 0, true)?;
            return Ok(());
        }
        let len = try_u64_to_usize(bf.unit_bytes, "bit-field unit size overflow")?;
        let (aid, start, end) = self.validate_range_indices(unit_ptr, len, true)?;
        let mut bytes = self
            .allocs
            .index(aid.0 as usize)
            .bytes
            .index(start..end)
            .to_vec();
        let mut init = self
            .allocs
            .index(aid.0 as usize)
            .init
            .index(start..end)
            .to_vec();
        let mut prov = self
            .allocs
            .index(aid.0 as usize)
            .prov
            .index(start..end)
            .to_vec();
        let rel_bf = BitFieldLayout {
            unit_offset: 0,
            ..bf
        };
        self.write_bitfield_into(rel_bf, val, &mut bytes, &mut init, &mut prov)?;
        let alloc = self.allocs.index_mut(aid.0 as usize);
        alloc.bytes.index_mut(start..end).copy_from_slice(&bytes);
        alloc.init.index_mut(start..end).copy_from_slice(&init);
        alloc.prov.index_mut(start..end).copy_from_slice(&prov);
        Ok(())
    }

    fn validate_bitfield_layout(bf: BitFieldLayout, bytes_len: usize) -> Result<(usize, usize)> {
        if bf.bit_width > 128 {
            return Err(Error::Interp(format!(
                "bit-field width {} exceeds maximum 128 bits",
                bf.bit_width
            )));
        }
        let unit_bits = bf
            .unit_bytes
            .checked_mul(8)
            .ok_or_else(|| Error::Interp("bit-field unit bit size overflow".to_string()))?;
        let bit_end = u64::from(bf.bit_offset) + u64::from(bf.bit_width);
        if bit_end > unit_bits {
            return Err(Error::Interp(format!(
                "bit-field range {}..{bit_end} exceeds storage unit width {unit_bits} bits",
                bf.bit_offset
            )));
        }
        let off = try_u64_to_usize(bf.unit_offset, "bit-field unit offset overflow")?;
        let len = try_u64_to_usize(bf.unit_bytes, "bit-field unit size overflow")?;
        let end = off
            .checked_add(len)
            .filter(|&e| e <= bytes_len)
            .ok_or_else(|| Error::Interp("bit-field range out of bounds".to_string()))?;
        Ok((off, end))
    }

    /// Reads a bit-field value out of raw `(bytes, init)` slices, checking only the exact bits
    /// occupied by `bf`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if any bit of `bf` is uninitialized and `trap_on_uninit_read` is
    /// set, or if `bf` has out-of-range bit offsets/width.
    #[cfg_attr(
        not(test),
        expect(
            dead_code,
            reason = "test-facing convenience wrapper over read_bitfield_from_with_prov"
        )
    )]
    pub(crate) fn read_bitfield_from(
        &self,
        bf: BitFieldLayout,
        field_bits: IntBits,
        bytes: &[u8],
        init: &[u8],
    ) -> Result<InterpValue> {
        let mut exposed = Vec::new();
        self.read_bitfield_from_with_prov(bf, field_bits, bytes, init, &[], &mut exposed)
    }

    /// Reads a bit-field value out of raw `(bytes, init, prov)` slices, checking only the exact
    /// bits occupied by `bf` and recording any backing provenance on touched bytes into `exposed`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if any bit of `bf` is uninitialized and `trap_on_uninit_read` is
    /// set, or if `bf` has out-of-range bit offsets/width.
    pub(crate) fn read_bitfield_from_with_prov(
        &self,
        bf: BitFieldLayout,
        field_bits: IntBits,
        bytes: &[u8],
        init: &[u8],
        prov: &[Option<ByteProv>],
        exposed: &mut Vec<ByteProv>,
    ) -> Result<InterpValue> {
        if bf.bit_width == 0 {
            return Ok(InterpValue::int(field_bits, 0));
        }
        let (off, end) = Self::validate_bitfield_layout(bf, bytes.len().min(init.len()))?;
        let len = end - off;
        let slice = bytes.index(off..end);
        let init_slice = init.index(off..end);
        let mut extracted = 0_u128;
        for k in 0..bf.bit_width {
            let p = try_u64_to_usize(
                u64::from(bf.bit_offset) + u64::from(k),
                "bit-field bit offset overflow",
            )?;
            let byte_idx = match self.layout.endian {
                Endian::Little => p / 8,
                Endian::Big => (len - 1) - (p / 8),
            };
            let bit_pos = p % 8;
            let bit_mask = 1_u8 << bit_pos;
            if self.trap_on_uninit_read && (*init_slice.index(byte_idx) & bit_mask) == 0 {
                return Err(Error::Interp("read of uninitialized memory".to_string()));
            }
            if let Some(Some(bp)) = prov.get(off + byte_idx)
                && exposed.last() != Some(bp)
            {
                exposed.push(*bp);
            }
            let bit = (slice.index(byte_idx) >> bit_pos) & 1;
            extracted |= u128::from(bit) << k;
        }
        Ok(InterpValue::int(field_bits, extracted))
    }

    /// Writes a bit-field value into raw `(bytes, init, prov)` slices using read-modify-write,
    /// updating only the exact bits belonging to `bf`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `val` is not an integer or undef value, or if `bf` has
    /// out-of-range bit offsets/width.
    pub(crate) fn write_bitfield_into(
        &self,
        bf: BitFieldLayout,
        val: &InterpValue,
        bytes: &mut [u8],
        init: &mut [u8],
        prov: &mut [Option<ByteProv>],
    ) -> Result<()> {
        if bf.bit_width == 0 {
            return Ok(());
        }
        let (raw_val, is_undef) = match val {
            InterpValue::Int { value, .. } => (*value, false),
            InterpValue::Undef(_) => (0, true),
            _ => {
                return Err(Error::Interp(
                    "bit-field value must be an integer".to_string(),
                ));
            }
        };
        let min_len = bytes.len().min(init.len()).min(prov.len());
        let (off, end) = Self::validate_bitfield_layout(bf, min_len)?;
        let len = end - off;
        let slice = bytes.index_mut(off..end);
        let init_slice = init.index_mut(off..end);
        for k in 0..bf.bit_width {
            let p = try_u64_to_usize(
                u64::from(bf.bit_offset) + u64::from(k),
                "bit-field bit offset overflow",
            )?;
            let byte_idx = match self.layout.endian {
                Endian::Little => p / 8,
                Endian::Big => (len - 1) - (p / 8),
            };
            let bit_mask = 1_u8 << (p % 8);
            if ((raw_val >> k) & 1) != 0 {
                *slice.index_mut(byte_idx) |= bit_mask;
            } else {
                *slice.index_mut(byte_idx) &= !bit_mask;
            }
            if is_undef {
                *init_slice.index_mut(byte_idx) &= !bit_mask;
            } else {
                *init_slice.index_mut(byte_idx) |= bit_mask;
            }
        }
        prov.index_mut(off..end).fill(None);
        Ok(())
    }

    fn alloc_va_handle(&mut self, state: VaListState) -> Result<u64> {
        if self.va_lists.len() >= MAX_ACTIVE_VA_LISTS {
            self.release_va_args(state.args);
            return Err(Error::Interp(format!(
                "active va_list limit ({MAX_ACTIVE_VA_LISTS}) exceeded"
            )));
        }
        // Keep `va_list` handles strictly inside the reserved low virtual address region
        // `1..=(data_base - 1)` so they never overlap data allocations, `stack_save` tokens,
        // or function virtual addresses.
        let (data_base, _, _, _, _, _) = addr_space_params(self.layout.pointer_bytes);
        let max_handle = data_base.saturating_sub(1);
        if (self.va_lists.len() as u64) >= max_handle {
            self.release_va_args(state.args);
            return Err(Error::Interp(
                "va_list handle space exhausted for target pointer width".to_string(),
            ));
        }
        loop {
            let candidate = self.next_va_handle;
            self.next_va_handle = if candidate >= max_handle {
                1
            } else {
                candidate + 1
            };
            if !self.va_lists.contains_key(&candidate) {
                self.va_lists.insert(candidate, state);
                return Ok(candidate);
            }
        }
    }

    /// Initializes a `va_list` handle stored at `ap_ptr` with `args` and returns its handle so the
    /// owning frame can deactivate it upon return or unwind.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if handle space or host memory budget is exhausted, or writing
    /// the `va_list` handle to `ap_ptr` fails.
    pub fn va_start(
        &mut self,
        module: &MirModule,
        ap_ptr: PointerVal,
        args: Vec<InterpValue>,
    ) -> Result<u64> {
        self.ensure_valid_layout()?;
        let mut tracked = Vec::with_capacity(args.len());
        for val in args {
            match self.track_value(val) {
                Ok(tv) => tracked.push(tv),
                Err(err) => {
                    for tv in tracked {
                        self.release_value(tv);
                    }
                    return Err(err);
                }
            }
        }
        self.va_start_shared(module, ap_ptr, SharedVaArgs::new(tracked), None)
    }

    pub(crate) fn va_start_shared(
        &mut self,
        module: &MirModule,
        ap_ptr: PointerVal,
        args: Arc<SharedVaArgs>,
        owner_frame: Option<u64>,
    ) -> Result<u64> {
        self.ensure_valid_layout()?;
        let handle = self.alloc_va_handle(VaListState {
            args,
            cursor: 0,
            active: true,
            owner_frame,
        })?;
        let ptr_bits = self.layout.pointer_int_bits();
        if let Err(err) = self.store_value(
            module,
            ap_ptr,
            &InterpValue::int(ptr_bits, u128::from(handle)),
        ) {
            self.deactivate_va_list(handle);
            return Err(err);
        }
        Ok(handle)
    }

    /// Reads the next variadic argument from the `va_list` stored at `ap_ptr`.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if the `va_list` is invalid, ended, exhausted, or cloning the
    /// argument would exceed `max_memory_bytes`.
    pub fn va_arg(&mut self, module: &MirModule, ap_ptr: PointerVal) -> Result<InterpValue> {
        let handle = self.read_va_handle(module, ap_ptr)?;
        let bytes = {
            let state = self
                .va_lists
                .get(&handle)
                .filter(|s| s.active)
                .ok_or_else(|| {
                    Error::Interp("va_arg called on inactive or invalid va_list".to_string())
                })?;
            let tv = state.args.get(state.cursor).ok_or_else(|| {
                Error::Interp("va_arg read past end of variadic arguments".to_string())
            })?;
            tv.mem_bytes()
        };
        self.check_value_bytes_budget(bytes)?;
        let tv = self.va_arg_shared(module, ap_ptr)?;
        Ok(tv.value().clone())
    }

    pub(crate) fn va_arg_shared(
        &mut self,
        module: &MirModule,
        ap_ptr: PointerVal,
    ) -> Result<TrackedValue> {
        let handle = self.read_va_handle(module, ap_ptr)?;
        let state = self
            .va_lists
            .get_mut(&handle)
            .filter(|s| s.active)
            .ok_or_else(|| {
                Error::Interp("va_arg called on inactive or invalid va_list".to_string())
            })?;
        let val = state.args.get(state.cursor).cloned().ok_or_else(|| {
            Error::Interp("va_arg read past end of variadic arguments".to_string())
        })?;
        state.cursor += 1;
        Ok(val)
    }

    /// Copies a `va_list` state from `src_ap` into `dst_ap` and returns the new handle.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `src_ap` is invalid/inactive, handle space is exhausted, or
    /// writing `dst_ap` fails.
    pub fn va_copy(
        &mut self,
        module: &MirModule,
        dst_ap: PointerVal,
        src_ap: PointerVal,
    ) -> Result<u64> {
        self.va_copy_owned(module, dst_ap, src_ap, None)
    }

    pub(crate) fn va_copy_owned(
        &mut self,
        module: &MirModule,
        dst_ap: PointerVal,
        src_ap: PointerVal,
        owner_frame: Option<u64>,
    ) -> Result<u64> {
        let src_handle = self.read_va_handle(module, src_ap)?;
        let mut cloned = self
            .va_lists
            .get(&src_handle)
            .filter(|s| s.active)
            .cloned()
            .ok_or_else(|| {
                Error::Interp("va_copy called on inactive or invalid va_list".to_string())
            })?;
        cloned.owner_frame = owner_frame;
        let dst_handle = self.alloc_va_handle(cloned)?;
        let ptr_bits = self.layout.pointer_int_bits();
        if let Err(err) = self.store_value(
            module,
            dst_ap,
            &InterpValue::int(ptr_bits, u128::from(dst_handle)),
        ) {
            self.deactivate_va_list(dst_handle);
            return Err(err);
        }
        Ok(dst_handle)
    }

    /// Closes the `va_list` stored at `ap_ptr`, clears the in-memory handle, and returns the
    /// closed handle so the owning frame can drop its record.
    ///
    /// # Errors
    /// Returns [`Error::Interp`] if `ap_ptr` does not hold an active handle or is not writable.
    pub fn va_end(&mut self, module: &MirModule, ap_ptr: PointerVal) -> Result<u64> {
        self.va_end_owned(module, ap_ptr, None)
    }

    pub(crate) fn va_end_owned(
        &mut self,
        module: &MirModule,
        ap_ptr: PointerVal,
        expected_owner: Option<u64>,
    ) -> Result<u64> {
        let handle = self.read_va_handle(module, ap_ptr)?;
        let state = self
            .va_lists
            .get(&handle)
            .filter(|s| s.active)
            .ok_or_else(|| {
                Error::Interp("va_end called on already-ended or invalid va_list".to_string())
            })?;
        if let Some(expected) = expected_owner
            && state.owner_frame != Some(expected)
        {
            return Err(Error::Interp(
                "va_end must be called in the same stack frame as va_start/va_copy".to_string(),
            ));
        }
        let ptr_bits = self.layout.pointer_int_bits();
        self.store_value(module, ap_ptr, &InterpValue::int(ptr_bits, 0))?;
        self.deactivate_va_list(handle);
        Ok(handle)
    }

    /// Removes `handle` when its owning frame exits or on rollback.
    pub(crate) fn deactivate_va_list(&mut self, handle: u64) {
        if let Some(state) = self.va_lists.remove(&handle) {
            self.release_va_args(state.args);
        }
    }

    /// Removes `handle` only if it is still owned by `owner_frame`.
    pub(crate) fn deactivate_va_list_owned(&mut self, handle: u64, owner_frame: u64) {
        if self
            .va_lists
            .get(&handle)
            .is_some_and(|s| s.owner_frame == Some(owner_frame))
        {
            self.deactivate_va_list(handle);
        }
    }

    fn read_va_handle(&self, _module: &MirModule, ap_ptr: PointerVal) -> Result<u64> {
        self.ensure_valid_layout()?;
        let nbytes = usize::from(self.layout.pointer_bytes);
        let mut buf = [0_u8; 8];
        self.read_scalar_bytes_into(ap_ptr, buf.index_mut(0..nbytes))?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "pointer_bytes is at most 8 so decoded handle fits in u64"
        )]
        let handle = self.decode_u128(buf.index(0..nbytes)) as u64;
        if handle == 0 {
            return Err(Error::Interp("invalid va_list handle".to_string()));
        }
        Ok(handle)
    }

    fn validate_range(
        &self,
        ptr: PointerVal,
        len: usize,
        write: bool,
    ) -> Result<(&Allocation, usize, usize)> {
        let (aid, start, end) = self.validate_range_indices(ptr, len, write)?;
        Ok((self.allocs.index(aid.0 as usize), start, end))
    }

    fn validate_range_indices(
        &self,
        ptr: PointerVal,
        len: usize,
        write: bool,
    ) -> Result<(AllocId, usize, usize)> {
        let Some(aid) = ptr.alloc else {
            return Err(Error::Interp(if ptr.offset == 0 {
                "null pointer dereference".to_string()
            } else {
                format!(
                    "dereference of dangling/unbacked address 0x{:x}",
                    ptr.offset
                )
            }));
        };
        let alloc = self
            .allocs
            .get(aid.0 as usize)
            .ok_or_else(|| Error::Interp("invalid allocation id".to_string()))?;
        if !alloc.live {
            return Err(Error::Interp(
                "use-after-free / dangling stack pointer dereference".to_string(),
            ));
        }
        if let Some(name) = self.unresolved_globals.get(&aid) {
            return Err(Error::Interp(format!(
                "access to unresolved external global `{name}`"
            )));
        }
        if write && !alloc.mutable {
            return Err(Error::Interp(
                "write to read-only / constant memory".to_string(),
            ));
        }
        let start = usize::try_from(ptr.offset)
            .map_err(|_| Error::Interp("negative pointer offset dereference".to_string()))?;
        let end = start
            .checked_add(len)
            .ok_or_else(|| Error::Interp("pointer offset overflow".to_string()))?;
        if end > alloc.bytes.len() {
            return Err(Error::Interp(format!(
                "out-of-bounds memory access: range {start}..{end} exceeds allocation size {}",
                alloc.bytes.len()
            )));
        }
        Ok((aid, start, end))
    }

    fn encode_u128_into(&self, val: u128, out: &mut [u8]) -> Result<()> {
        let le = val.to_le_bytes();
        let nbytes = out.len();
        if nbytes > le.len() {
            return Err(Error::Interp(format!(
                "scalar encoding size {nbytes} exceeds 16 bytes"
            )));
        }
        match self.layout.endian {
            Endian::Little => {
                for (i, dst) in out.iter_mut().enumerate() {
                    *dst = *le.index(i);
                }
            }
            Endian::Big => {
                for (i, dst) in out.iter_mut().enumerate() {
                    *dst = *le.index(nbytes - 1 - i);
                }
            }
        }
        Ok(())
    }

    fn decode_u128(&self, bytes: &[u8]) -> u128 {
        let mut le = [0_u8; 16];
        let n = bytes.len().min(16);
        match self.layout.endian {
            Endian::Little => {
                for (i, dst) in le.iter_mut().take(n).enumerate() {
                    *dst = *bytes.index(i);
                }
            }
            Endian::Big => {
                for (i, dst) in le.iter_mut().take(n).enumerate() {
                    *dst = *bytes.index(n - 1 - i);
                }
            }
        }
        u128::from_le_bytes(le)
    }
}

const fn int_storage_bytes(bits: IntBits) -> usize {
    let raw = bits.byte_size();
    if raw <= 1 {
        1
    } else if raw <= 2 {
        2
    } else if raw <= 4 {
        4
    } else if raw <= 8 {
        8
    } else {
        16
    }
}

#[cfg(test)]
mod cov_tests {
    use super::*;
    use crate::model::{Linkage, MirFunction, synthetic_span};
    use crate::types::StructField;

    #[test]
    #[expect(
        clippy::too_many_lines,
        clippy::panic_in_result_fn,
        reason = "exercises internal helper bounds, overflow, and edge cases in one concise unit test"
    )]
    fn cov_internal_helpers_and_overflows() -> Result<()> {
        let layout = DataLayout::lp64();
        let mut m = MirModule::new();
        let void_ty = m.ty_void()?;
        let i8_ty = m.ty_int(IntBits::I8)?;
        let i32_ty = m.ty_i32()?;
        let f32_ty = m.ty_float(FloatKind::F32)?;
        let f128_ty = m.ty_float(FloatKind::F128)?;
        let ptr_ty = m.ty_ptr()?;
        let bad_ty = MirTypeId::from_raw(9999);
        let bad_fid = FuncId::from_raw(9999);

        // 1. elem_byte_range & struct_field_byte_range & next_alloc_id & check_union_member_fits
        assert!(elem_byte_range(0, usize::MAX, 2, 1, 100, "array").is_err());
        assert!(elem_byte_range(usize::MAX, 1, 1, 1, usize::MAX, "array").is_err());
        assert!(elem_byte_range(0, 1, 4, 4, 6, "array").is_err());
        assert!(struct_field_byte_range(0, None, 4, 16).is_err());
        assert!(struct_field_byte_range(usize::MAX, Some(1), 4, usize::MAX).is_err());
        assert!(struct_field_byte_range(0, Some(8), 4, 10).is_err());
        #[cfg(target_pointer_width = "64")]
        assert!(next_alloc_id((u32::MAX as usize) + 1).is_err());
        assert!(check_union_member_fits(8, 4).is_err());

        // 2. charge_elem_slots, charge_elements, checked_layout_size, checked_lcm_pow2
        let mut rem = usize::MAX;
        assert!(charge_elem_slots(&mut rem, usize::MAX).is_err());
        let mut rem_elems = 0_usize;
        assert!(charge_elements(&mut rem_elems, 1).is_err());
        assert_eq!(checked_lcm_pow2(0, 0), Some(1));

        let half_max_arr = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: u64::MAX / 2,
        })?;
        let half_plus_one_arr = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: u64::MAX / 2 + 1,
        })?;
        let max_arr = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: u64::MAX,
        })?;
        let ovf_arr = m.intern_type(MirType::Array {
            elem: max_arr,
            len: 2,
        })?;
        assert!(checked_layout_size(layout, &m, ovf_arr).is_err());

        // 3. fill_zero_init_mask error paths
        let vec_ovf = m.intern_type(MirType::Vector {
            elem: half_max_arr,
            lanes: 4,
        })?;
        let vec2_i32 = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 2,
        })?;
        let arr2_i32 = m.intern_type(MirType::Array {
            elem: i32_ty,
            len: 2,
        })?;
        let mut memo = LayoutSizeMemo::default();
        assert!(checked_layout_size_with_memo(layout, &m, ovf_arr, &mut memo).is_err());
        let mut small_init = vec![0_u8; 4];
        assert!(fill_zero_init_mask(layout, &m, bad_ty, &mut small_init, &mut memo).is_err());
        assert!(fill_zero_init_mask(layout, &m, vec_ovf, &mut small_init, &mut memo).is_err());
        assert!(fill_zero_init_mask(layout, &m, vec2_i32, &mut small_init, &mut memo).is_err());
        assert!(fill_zero_init_mask(layout, &m, arr2_i32, &mut small_init, &mut memo).is_err());

        // 4. check_type_acyclic: bad root, Func valid/bad param/bad ret, bad child, cycle, diamond
        assert!(check_type_acyclic(&m, bad_ty).is_err());
        let fn_ok = m.intern_type(MirType::Func {
            params: vec![i32_ty],
            ret: void_ty,
            variadic: false,
        })?;
        let fn_bad_p = m.intern_type(MirType::Func {
            params: vec![bad_ty],
            ret: void_ty,
            variadic: false,
        })?;
        let fn_bad_r = m.intern_type(MirType::Func {
            params: Vec::new(),
            ret: bad_ty,
            variadic: false,
        })?;
        let arr_bad_c = m.intern_type(MirType::Array {
            elem: bad_ty,
            len: 1,
        })?;
        let diamond = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: arr2_i32,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: arr2_i32,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
        check_type_acyclic(&m, fn_ok)?;
        assert!(check_type_acyclic(&m, fn_bad_p).is_err());
        assert!(check_type_acyclic(&m, fn_bad_r).is_err());
        assert!(check_type_acyclic(&m, arr_bad_c).is_err());
        check_type_acyclic(&m, diamond)?;
        {
            let mut cm = MirModule::new();
            let t0 = cm.intern_type(MirType::Array {
                elem: MirTypeId::from_raw(1),
                len: 1,
            })?;
            let _t1 = cm.intern_type(MirType::Array { elem: t0, len: 1 })?;
            assert!(check_type_acyclic(&cm, t0).is_err());
        }

        // 5. check_materialized_elements_and_bytes_with_memo edge cases & overflows
        let union_i32 = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
        })?;
        let vec0_i32 = m.intern_type(MirType::Vector {
            elem: i32_ty,
            lanes: 0,
        })?;
        let arr0_i32 = m.intern_type(MirType::Array {
            elem: i32_ty,
            len: 0,
        })?;
        let bf_st = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: Some(4),
            }],
            packed: false,
        })?;
        let empty_st = m.intern_type(MirType::Struct {
            name: None,
            fields: Vec::new(),
            packed: false,
        })?;
        let mut em = HashMap::default();
        let mut sm = LayoutSizeMemo::default();
        let mut am = HashSet::default();
        // Cache arr2_i32 (3 elems), then query with elem_limit = 2 -> memo hit elems > elem_limit
        let _ = check_materialized_elements_and_bytes_with_memo(
            &m,
            layout,
            arr2_i32,
            10,
            usize::MAX,
            &mut em,
            &mut sm,
            &mut am,
        )?;
        assert!(
            check_materialized_elements_and_bytes_with_memo(
                &m,
                layout,
                arr2_i32,
                2,
                usize::MAX,
                &mut em,
                &mut sm,
                &mut am,
            )
            .is_err()
        );
        // Out-of-bounds type and elem_limit == 0 across all leaf/empty variants
        assert!(check_materialized_elements_and_bytes(&m, layout, bad_ty, 10, usize::MAX).is_err());
        for tid in [i32_ty, union_i32, vec0_i32, arr0_i32, bf_st, empty_st] {
            assert!(check_materialized_elements_and_bytes(&m, layout, tid, 0, usize::MAX).is_err());
        }
        // Array slot_bytes overflow
        assert!(
            check_materialized_elements_and_bytes(&m, layout, max_arr, usize::MAX, usize::MAX)
                .is_err()
        );
        // Repeat total_elems overflow: [[i8; 1 << 33]; 1 << 33]
        let big_inner = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 1_u64 << 33,
        })?;
        let big_outer = m.intern_type(MirType::Array {
            elem: big_inner,
            len: 1_u64 << 33,
        })?;
        assert!(
            check_materialized_elements_and_bytes(&m, layout, big_outer, usize::MAX, usize::MAX)
                .is_err()
        );
        // Repeat per_slot overflow: [union(u64::MAX); 2]
        let u_max = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: max_arr,
                bit_width: None,
            }],
        })?;
        let arr_umax = m.intern_type(MirType::Array {
            elem: u_max,
            len: 2,
        })?;
        assert!(
            check_materialized_elements_and_bytes(&m, layout, arr_umax, usize::MAX, usize::MAX)
                .is_err()
        );
        // Repeat total_bytes overflow: [union(u64::MAX / 2); 4]
        let u_half = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: half_max_arr,
                bit_width: None,
            }],
        })?;
        let arr_uhalf = m.intern_type(MirType::Array {
            elem: u_half,
            len: 4,
        })?;
        assert!(
            check_materialized_elements_and_bytes(&m, layout, arr_uhalf, usize::MAX, usize::MAX)
                .is_err()
        );
        // Struct total_bytes overflow: { union(u64::MAX / 2 + 1), union(u64::MAX / 2 + 1) }
        let u_half_p1 = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: half_plus_one_arr,
                bit_width: None,
            }],
        })?;
        let st_ovf = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![
                StructField {
                    name: None,
                    ty: u_half_p1,
                    bit_width: None,
                },
                StructField {
                    name: None,
                    ty: u_half_p1,
                    bit_width: None,
                },
            ],
            packed: false,
        })?;
        assert!(
            check_materialized_elements_and_bytes(&m, layout, st_ovf, usize::MAX, usize::MAX)
                .is_err()
        );

        // 6. interp_value_matches_type_shallow & const_value_matches_type_shallow
        let vec_ns = m.intern_type(MirType::Vector {
            elem: empty_st,
            lanes: 2,
        })?;
        let plain_st = m.intern_type(MirType::Struct {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i32_ty,
                bit_width: None,
            }],
            packed: false,
        })?;
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Void,
            bad_ty
        ));
        assert!(interp_value_matches_type_shallow(
            &m,
            &InterpValue::Void,
            void_ty
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Int {
                bits: IntBits::I8,
                value: 0x1ff,
            },
            i8_ty
        ));
        assert!(interp_value_matches_type_shallow(
            &m,
            &InterpValue::Float128(0),
            f128_ty
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Aggregate {
                ty: vec2_i32,
                elements: vec![InterpValue::i32(0), InterpValue::i32(0)],
            },
            arr2_i32
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Aggregate {
                ty: arr2_i32,
                elements: vec![InterpValue::i32(0)],
            },
            arr2_i32
        ));
        assert!(interp_value_matches_type_shallow(
            &m,
            &InterpValue::Aggregate {
                ty: vec2_i32,
                elements: vec![InterpValue::i32(0), InterpValue::i32(0)],
            },
            vec2_i32
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Aggregate {
                ty: vec_ns,
                elements: vec![InterpValue::Void, InterpValue::Void],
            },
            vec_ns
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Aggregate {
                ty: arr2_i32,
                elements: vec![InterpValue::i32(0), InterpValue::i32(0)],
            },
            vec2_i32
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Aggregate {
                ty: vec2_i32,
                elements: vec![InterpValue::i32(0)],
            },
            vec2_i32
        ));
        assert!(interp_value_matches_type_shallow(
            &m,
            &InterpValue::raw_bytes(bf_st, vec![0; 4]),
            bf_st
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::raw_bytes(union_i32, vec![0; 4]),
            bf_st
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Aggregate {
                ty: arr2_i32,
                elements: vec![InterpValue::i32(0)],
            },
            plain_st
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::Aggregate {
                ty: plain_st,
                elements: Vec::new(),
            },
            plain_st
        ));
        assert!(!interp_value_matches_type_shallow(
            &m,
            &InterpValue::raw_bytes(bf_st, vec![0; 4]),
            union_i32
        ));

        assert!(!const_value_matches_type_shallow(
            &m,
            &ConstValue::NullPtr,
            bad_ty
        ));
        assert!(!const_value_matches_type_shallow(
            &m,
            &ConstValue::FuncAddr(bad_fid),
            i32_ty
        ));
        assert!(!const_value_matches_type_shallow(
            &m,
            &ConstValue::Bytes(vec![1, 2]),
            arr2_i32
        ));

        // 7. release_value_and_extract (strong_count > 1), extract_tracked_vec_with_budget,
        //    reserve_addr_range, offset_ptr, expose_byte_provs
        let mut mem = InterpMemory::new(layout, false);
        let tv = mem.track_value(InterpValue::raw_bytes(union_i32, vec![1, 2, 3, 4]))?;
        let tv2 = tv.clone();
        let extracted = mem.release_value_and_extract(tv2);
        assert_eq!(
            extracted,
            InterpValue::raw_bytes(union_i32, vec![1, 2, 3, 4])
        );
        // in_vec != strong (tv is still held externally)
        let got = mem.extract_tracked_vec_with_budget(vec![tv.clone()])?;
        assert_eq!(got.len(), 1);
        mem.release_value(tv);
        // clones_needed.checked_mul(bytes) overflow
        let huge_tv = TrackedValue {
            inner: Arc::new((InterpValue::Void, usize::MAX / 2 + 1)),
        };
        assert!(
            mem.extract_tracked_vec_with_budget(vec![huge_tv.clone(), huge_tv.clone(), huge_tv])
                .is_err()
        );

        assert!(mem.reserve_addr_range(usize::MAX, 1).is_err());
        mem.free_ranges.push((u64::MAX - 1, u64::MAX));
        mem.free_ranges.push((u64::MAX - 16, u64::MAX));
        let _ = mem.reserve_addr_range(32, 16)?;
        mem.free_ranges.clear();
        mem.next_addr = u64::MAX - 1;
        assert!(mem.reserve_addr_range(16, 16).is_err());
        mem.next_addr = 0x10000;
        assert!(mem.reserve_addr_range(usize::MAX - 0x100, 1).is_err());

        let aid = mem.alloc(8, 8, true, true)?;
        let valid_p = PointerVal::from_alloc(aid, 0);
        assert!(
            mem.offset_ptr(PointerVal::from_alloc(AllocId(9999), 0), Some(1), 1)
                .alloc
                .is_none()
        );
        assert!(mem.offset_ptr(valid_p, None, 1).alloc.is_none());
        assert!(
            mem.offset_ptr(PointerVal::from_alloc(aid, i64::MAX), Some(i128::MAX), 1)
                .alloc
                .is_none()
        );
        mem.expose_byte_provs(&[ByteProv::Alloc(AllocId(9999))]);

        // 8. encode_value_into & encode_const_into size mismatches, const_to_bitfield_value
        let mut b1 = [0_u8; 1];
        let mut i1 = [0_u8; 1];
        let mut p1 = [None; 1];
        let fn_name = m.intern("dummy")?;
        let fid0 = m.add_func(MirFunction::new(
            fn_name,
            fn_ok,
            Linkage::External,
            synthetic_span(),
        ))?;
        assert!(
            mem.encode_value_into(&m, &InterpValue::Void, &mut b1, &mut i1, &mut p1)
                .is_err()
        );
        assert!(
            mem.encode_value_into(&m, &InterpValue::i32(0), &mut b1, &mut i1, &mut p1)
                .is_err()
        );
        assert!(
            mem.encode_value_into(&m, &InterpValue::Float32(0), &mut b1, &mut i1, &mut p1)
                .is_err()
        );
        assert!(
            mem.encode_value_into(&m, &InterpValue::Float64(0), &mut b1, &mut i1, &mut p1)
                .is_err()
        );
        assert!(
            mem.encode_value_into(&m, &InterpValue::Float128(0), &mut b1, &mut i1, &mut p1)
                .is_err()
        );
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::Ptr(PointerVal::null()),
                &mut b1,
                &mut i1,
                &mut p1
            )
            .is_err()
        );
        assert!(
            mem.encode_value_into(&m, &InterpValue::FuncPtr(fid0), &mut b1, &mut i1, &mut p1)
                .is_err()
        );
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::raw_bytes(union_i32, vec![0; 4]),
                &mut b1,
                &mut i1,
                &mut p1
            )
            .is_err()
        );
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::Raw {
                    ty: union_i32,
                    bytes: vec![0; 1],
                    init: vec![0; 1],
                    prov: vec![None; 2],
                },
                &mut b1,
                &mut i1,
                &mut p1
            )
            .is_err()
        );
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::Aggregate {
                    ty: bad_ty,
                    elements: Vec::new(),
                },
                &mut b1,
                &mut i1,
                &mut p1
            )
            .is_err()
        );
        let mut b8 = [0_u8; 8];
        let mut i8m = [0_u8; 8];
        let mut p8 = [None; 8];
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::Aggregate {
                    ty: vec2_i32,
                    elements: vec![InterpValue::i32(0)],
                },
                &mut b8,
                &mut i8m,
                &mut p8
            )
            .is_err()
        );
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::Aggregate {
                    ty: vec2_i32,
                    elements: vec![InterpValue::i64(0), InterpValue::i64(0)],
                },
                &mut b8,
                &mut i8m,
                &mut p8
            )
            .is_err()
        );
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::Aggregate {
                    ty: arr2_i32,
                    elements: vec![InterpValue::i32(0)],
                },
                &mut b8,
                &mut i8m,
                &mut p8
            )
            .is_err()
        );
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::Aggregate {
                    ty: arr2_i32,
                    elements: vec![InterpValue::i64(0), InterpValue::i64(0)],
                },
                &mut b8,
                &mut i8m,
                &mut p8
            )
            .is_err()
        );
        let u_i8 = m.intern_type(MirType::Union {
            name: None,
            fields: vec![StructField {
                name: None,
                ty: i8_ty,
                bit_width: None,
            }],
        })?;
        assert!(
            mem.encode_value_into(
                &m,
                &InterpValue::Aggregate {
                    ty: u_i8,
                    elements: vec![InterpValue::i64(0)],
                },
                &mut b1,
                &mut i1,
                &mut p1
            )
            .is_err()
        );

        // encode_const_into buffer length mismatches
        let arr2_i8 = m.intern_type(MirType::Array {
            elem: i8_ty,
            len: 2,
        })?;
        assert!(
            mem.encode_const_into(
                &m,
                &ConstValue::Zero(i32_ty),
                i32_ty,
                &mut b1,
                &mut i1,
                &mut p1,
                false
            )
            .is_err()
        );
        assert!(
            mem.encode_const_into(
                &m,
                &ConstValue::Undef(i32_ty),
                i32_ty,
                &mut b1,
                &mut i1,
                &mut p1,
                false
            )
            .is_err()
        );
        assert!(
            mem.encode_const_into(
                &m,
                &ConstValue::Bytes(vec![1, 2]),
                arr2_i8,
                &mut b1,
                &mut i1,
                &mut p1,
                false
            )
            .is_err()
        );
        assert!(
            mem.encode_const_into(
                &m,
                &ConstValue::Union {
                    ty: union_i32,
                    field: 0,
                    value: Box::new(ConstValue::int(IntBits::I32, 0)),
                },
                union_i32,
                &mut b1,
                &mut i1,
                &mut p1,
                false
            )
            .is_err()
        );
        assert!(
            mem.encode_const_into(
                &m,
                &ConstValue::Aggregate {
                    ty: plain_st,
                    elements: vec![ConstValue::int(IntBits::I32, 0)],
                },
                plain_st,
                &mut b1,
                &mut i1,
                &mut p1,
                false
            )
            .is_err()
        );
        assert!(InterpMemory::const_to_bitfield_value(&m, &ConstValue::Zero(f32_ty)).is_err());
        assert!(InterpMemory::const_to_bitfield_value(&m, &ConstValue::Float32(0)).is_err());

        // 9. load_bitfield / store_bitfield (bit_width == 0), validate_bitfield_layout,
        //    deactivate_va_list*, encode_u128_into
        let zbf = BitFieldLayout {
            unit_offset: 0,
            unit_bytes: 0,
            bit_offset: 0,
            bit_width: 0,
        };
        assert_eq!(
            mem.load_bitfield(valid_p, zbf, IntBits::I32)?,
            InterpValue::i32(0)
        );
        assert!(
            mem.store_bitfield(valid_p, zbf, &InterpValue::Float32(0))
                .is_err()
        );
        mem.store_bitfield(valid_p, zbf, &InterpValue::i32(0))?;
        assert!(
            InterpMemory::validate_bitfield_layout(
                BitFieldLayout {
                    unit_offset: 0,
                    unit_bytes: u64::MAX,
                    bit_offset: 0,
                    bit_width: 1,
                },
                8
            )
            .is_err()
        );
        assert!(
            InterpMemory::validate_bitfield_layout(
                BitFieldLayout {
                    unit_offset: 8,
                    unit_bytes: 4,
                    bit_offset: 0,
                    bit_width: 1,
                },
                8
            )
            .is_err()
        );

        let h = mem.va_start_shared(&m, valid_p, SharedVaArgs::new(Vec::new()), Some(1))?;
        mem.deactivate_va_list(9999);
        mem.deactivate_va_list_owned(h, 2);
        mem.deactivate_va_list_owned(h, 1);
        let mut b17 = [0_u8; 17];
        assert!(mem.encode_u128_into(0, &mut b17).is_err());
        let _ = ptr_ty;
        Ok(())
    }
}

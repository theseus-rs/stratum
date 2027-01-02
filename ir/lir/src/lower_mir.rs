//! Lowering from target-neutral [`MirModule`] into layout- and ABI-committed [`LirModule`].

use crate::alloc_prelude::*;
use crate::debug::{LirDebugLocation, LirDebugScope, LirDebugVar, LirScopeId};
use crate::error::{Error, Result};
use crate::frame::{FrameSlot, FrameSlotId, FrameSlotRole};
use crate::inst::{
    AddrMode, CallArg, CallRet, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp,
    IntWidth, LirCallee, LirDataItem, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, LirType,
    MemSize, VReg,
};
use crate::lower_helpers::{HelperKind, materialize_needed_helpers};
use crate::lower_mir_ext::{ExcStateGlobal, ValRepr, maybe_synthesize_exc_state, va_arg_stride};
use crate::model::{
    FuncRetSpec, LirBlockId, LirFuncId, LirFunction, LirGlobal, LirGlobalId, LirModule, LirSection,
};
use crate::target::{AbiLocation, LirTarget, RegRole};
use stratum_diagnostics::Span;
use stratum_mir::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockId, BlockTarget, Callee, CastOp, CmpOp, ConstValue,
    DataLayout, Endian, FloatKind, FuncId, GlobalId, InstKind, IntBits, Intrinsic, MirFunction,
    MirModule, MirType, MirTypeId, StackSlotId, Terminator, UnOp, ValueId,
};
use stratum_utils::HashMap;

/// Lowers a verified [`MirModule`] to a [`LirStage::Virtual`](crate::LirStage::Virtual)
/// [`LirModule`] for `target`.
#[expect(
    clippy::indexing_slicing,
    reason = "every MIR global and function id is pre-registered in global_map/func_map during pass 1"
)]
pub(crate) fn lower_mir_to_lir(mir: &MirModule, target: LirTarget) -> Result<LirModule> {
    stratum_mir::verify_module(mir)?;

    let dl = target.data_layout();
    if let Some(mir_dl) = mir.data_layout()
        && (mir_dl.endian != dl.endian || mir_dl.pointer_bytes != dl.pointer_bytes)
    {
        return Err(Error::Bridge(format!(
            "MIR DataLayout ({}, {}-byte ptr) is incompatible with LIR target {target}",
            mir_dl.endian.name(),
            mir_dl.pointer_bytes
        )));
    }

    let mut lir = LirModule::new(target);

    // Pass 1: register globals and functions so addresses and relocations resolve cleanly.
    let mut global_map: HashMap<GlobalId, LirGlobalId> = HashMap::default();
    for (gid, gvar) in mir.globals() {
        let name = lir.intern(mir.resolve(gvar.name)?)?;
        let size = dl.size_of(mir, gvar.ty);
        let nat_align = u32::try_from(dl.align_of(mir, gvar.ty)).unwrap_or(1);
        let align = gvar.align.map_or(nat_align, |a| a.max(nat_align)).max(1);
        let section = classify_global_section(gvar);
        let lg = LirGlobal {
            name,
            linkage: gvar.linkage,
            section,
            size,
            align,
            items: None,
            span: gvar.span,
        };
        let lid = lir.add_global(lg)?;
        global_map.insert(gid, lid);
    }

    let mut func_map: HashMap<FuncId, LirFuncId> = HashMap::default();
    let mut func_sret: HashMap<FuncId, bool> = HashMap::default();
    let mut func_va_pack: HashMap<FuncId, bool> = HashMap::default();
    for (fid, mfunc) in mir.funcs() {
        let name = lir.intern(mir.resolve(mfunc.name)?)?;
        let lfid = lir.add_func(LirFunction::new(name, mfunc.linkage, mfunc.span))?;
        func_map.insert(fid, lfid);
        let (_, ret_ty, variadic) = mir_func_sig(mir, mfunc.sig);
        func_sret.insert(fid, is_slot_value_type(mir.ty(ret_ty)));
        func_va_pack.insert(fid, variadic && mfunc.entry.is_some());
    }
    let has_defined_variadic = func_va_pack.values().any(|&v| v);

    // Pass 2: flatten global initializers to byte/zero/reloc data items.
    for (gid, gvar) in mir.globals() {
        let Some(init) = &gvar.init else {
            continue;
        };
        let lid = global_map[&gid];
        let mut items = Vec::new();
        flatten_const(mir, dl, init, &global_map, &func_map, &mut items)?;
        let coalesced = coalesce_data_items(items);
        let all_zero = coalesced
            .iter()
            .all(|it| matches!(it, LirDataItem::Zero(_)));
        let g = lir.global_mut(lid);
        if all_zero && !gvar.is_const {
            g.section = if gvar.thread_local {
                LirSection::TBss
            } else {
                LirSection::Bss
            };
        }
        g.items = Some(coalesced);
    }

    // Pass 2b: synthesize on-demand internal helper functions and unwinding state (after user
    // functions/globals so user ID numbering stays unchanged).
    let helper_map = materialize_needed_helpers(mir, &mut lir)?;
    let exc_state = maybe_synthesize_exc_state(mir, &mut lir)?;

    // Pass 3: lower function signatures and bodies, recording slot/val maps for debug info.
    let mut func_slot_maps: HashMap<FuncId, HashMap<StackSlotId, FrameSlotId>> = HashMap::default();
    let mut func_scalar_maps: HashMap<FuncId, HashMap<ValueId, VReg>> = HashMap::default();
    let mut func_agg_maps: HashMap<FuncId, HashMap<ValueId, (FrameSlotId, MirTypeId)>> =
        HashMap::default();

    for (fid, mfunc) in mir.funcs() {
        let lfid = func_map[&fid];
        let (slot_map, scalar_map, agg_map) = lower_function(
            mir,
            &mut lir,
            dl,
            mfunc,
            lfid,
            &global_map,
            &func_map,
            &func_sret,
            &func_va_pack,
            has_defined_variadic,
            &helper_map,
            exc_state,
        )?;
        func_slot_maps.insert(fid, slot_map);
        func_scalar_maps.insert(fid, scalar_map);
        func_agg_maps.insert(fid, agg_map);
    }

    // Pass 4: translate MIR debug scopes, variables, and bindings.
    lower_debug(
        mir,
        &mut lir,
        &func_map,
        &func_slot_maps,
        &func_scalar_maps,
        &func_agg_maps,
    )?;

    crate::verify::verify_module(&lir)?;
    Ok(lir)
}

fn classify_global_section(gvar: &stratum_mir::GlobalVar) -> LirSection {
    if gvar.thread_local {
        if matches!(
            gvar.init,
            None | Some(ConstValue::Zero(_) | ConstValue::Undef(_))
        ) {
            LirSection::TBss
        } else {
            LirSection::TData
        }
    } else if gvar.is_const {
        LirSection::RoData
    } else if matches!(gvar.init, Some(ConstValue::Zero(_) | ConstValue::Undef(_))) {
        LirSection::Bss
    } else {
        LirSection::Data
    }
}

pub(crate) fn mir_func_sig(mir: &MirModule, sig: MirTypeId) -> (&[MirTypeId], MirTypeId, bool) {
    match mir.ty(sig) {
        MirType::Func {
            params,
            ret,
            variadic,
        } => (params.as_slice(), *ret, *variadic),
        _ => (&[], sig, false),
    }
}

pub(crate) const fn is_slot_value_type(ty: &MirType) -> bool {
    matches!(
        ty,
        MirType::Array { .. }
            | MirType::Struct { .. }
            | MirType::Union { .. }
            | MirType::Vector { .. }
            | MirType::Float(FloatKind::F128)
    ) || matches!(ty, MirType::Int(bits) if bits.bits() > 64)
}

pub(crate) fn legalize_int_bits(bits: IntBits) -> Result<IntWidth> {
    match bits.bits() {
        1..=8 => Ok(IntWidth::I8),
        9..=16 => Ok(IntWidth::I16),
        17..=32 => Ok(IntWidth::I32),
        33..=64 => Ok(IntWidth::I64),
        _ => Err(Error::Unsupported("integers wider than 64 bits")),
    }
}

pub(crate) fn legalize_scalar_type(mir: &MirModule, ty: MirTypeId) -> Result<LirType> {
    match mir.ty(ty) {
        MirType::Int(bits) if bits.bits() <= 64 => Ok(legalize_int_bits(*bits)?.to_lir_type()),
        MirType::Float(FloatKind::F32) => Ok(LirType::F32),
        MirType::Float(FloatKind::F64) => Ok(LirType::F64),
        MirType::Int(_)
        | MirType::Float(FloatKind::F128)
        | MirType::Vector { .. }
        | MirType::Ptr
        | MirType::Array { .. }
        | MirType::Struct { .. }
        | MirType::Union { .. }
        | MirType::Void
        | MirType::Func { .. } => Ok(LirType::Ptr),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "exhaustively flattens all MIR constant value variants to target-layout bytes and relocations"
)]
fn flatten_const(
    mir: &MirModule,
    dl: DataLayout,
    cv: &ConstValue,
    global_map: &HashMap<GlobalId, LirGlobalId>,
    func_map: &HashMap<FuncId, LirFuncId>,
    out: &mut Vec<LirDataItem>,
) -> Result<()> {
    match cv {
        ConstValue::Int { bits, value } => {
            let masked = bits.trunc(*value);
            if bits.bits() > 64 {
                let b = if dl.endian == Endian::Big {
                    masked.to_be_bytes()
                } else {
                    masked.to_le_bytes()
                };
                out.push(LirDataItem::Bytes(b.to_vec()));
            } else {
                let width = legalize_int_bits(*bits)?;
                let val = u64::try_from(masked).unwrap_or(0);
                let len = usize::from(width.bytes());
                if dl.endian == Endian::Big {
                    let bytes = val.to_be_bytes();
                    out.push(LirDataItem::Bytes(
                        bytes.get(8 - len..).unwrap_or(&[]).to_vec(),
                    ));
                } else {
                    let bytes = val.to_le_bytes();
                    out.push(LirDataItem::Bytes(bytes.get(..len).unwrap_or(&[]).to_vec()));
                }
            }
        }
        ConstValue::Float32(bits) => {
            let b = if dl.endian == Endian::Big {
                bits.to_be_bytes()
            } else {
                bits.to_le_bytes()
            };
            out.push(LirDataItem::Bytes(b.to_vec()));
        }
        ConstValue::Float64(bits) => {
            let b = if dl.endian == Endian::Big {
                bits.to_be_bytes()
            } else {
                bits.to_le_bytes()
            };
            out.push(LirDataItem::Bytes(b.to_vec()));
        }
        ConstValue::Float128(bits) => {
            let b = if dl.endian == Endian::Big {
                bits.to_be_bytes()
            } else {
                bits.to_le_bytes()
            };
            out.push(LirDataItem::Bytes(b.to_vec()));
        }
        ConstValue::NullPtr => {
            out.push(LirDataItem::Zero(u64::from(dl.pointer_bytes)));
        }
        ConstValue::Zero(ty) | ConstValue::Undef(ty) => {
            out.push(LirDataItem::Zero(dl.size_of(mir, *ty)));
        }
        ConstValue::FuncAddr(fid) => {
            out.push(LirDataItem::Reloc {
                target: LirSymbolRef::Func(func_map[fid]),
                addend: 0,
                width: dl.pointer_bytes,
            });
        }
        ConstValue::GlobalAddr { global, offset } => {
            out.push(LirDataItem::Reloc {
                target: LirSymbolRef::Global(global_map[global]),
                addend: *offset,
                width: dl.pointer_bytes,
            });
        }
        ConstValue::Bytes(bytes) => {
            out.push(LirDataItem::Bytes(bytes.clone()));
        }
        ConstValue::Union { ty, field, value } => {
            flatten_union_field(mir, dl, *ty, *field, value, global_map, func_map, out)?;
        }
        ConstValue::Aggregate { ty, elements } => match mir.ty(*ty) {
            MirType::Array { .. } => {
                for el in elements {
                    flatten_const(mir, dl, el, global_map, func_map, out)?;
                }
            }
            MirType::Union { .. } => {
                for el in elements {
                    flatten_union_field(mir, dl, *ty, 0, el, global_map, func_map, out)?;
                }
            }
            MirType::Struct { fields, .. } => {
                let total_sz = dl.size_of(mir, *ty);
                let has_bf = fields.iter().any(|f| f.bit_width.is_some());
                if has_bf {
                    let buf_len = usize::try_from(total_sz).unwrap_or(0);
                    let mut buf = vec![0_u8; buf_len];
                    let mut relocs: Vec<(usize, usize, LirDataItem)> = Vec::new();
                    #[expect(
                        clippy::indexing_slicing,
                        reason = "verified struct field offsets and sizes stay within `total_sz`"
                    )]
                    for (idx, el) in elements.iter().enumerate() {
                        if let Some(bf) = dl.bitfield_layout(mir, *ty, idx) {
                            write_bitfield_bytes(&mut buf, bf, const_to_u64(el), dl.endian);
                        } else {
                            let off = dl.field_offset(mir, *ty, idx).unwrap_or(0);
                            let mut field_items = Vec::new();
                            flatten_const(mir, dl, el, global_map, func_map, &mut field_items)?;
                            let mut cursor = usize::try_from(off).unwrap_or(0);
                            for item in field_items {
                                match item {
                                    LirDataItem::Bytes(b) => {
                                        buf[cursor..cursor + b.len()].copy_from_slice(&b);
                                        cursor += b.len();
                                    }
                                    LirDataItem::Zero(z) => {
                                        cursor += usize::try_from(z).unwrap_or(0);
                                    }
                                    rel @ LirDataItem::Reloc { width, .. } => {
                                        let w = usize::from(width);
                                        buf[cursor..cursor + w].fill(0);
                                        relocs.push((cursor, w, rel));
                                        cursor += w;
                                    }
                                }
                            }
                        }
                    }
                    if relocs.is_empty() {
                        out.push(LirDataItem::Bytes(buf));
                    } else {
                        relocs.sort_by_key(|&(off, _, _)| off);
                        let mut pos = 0_usize;
                        for (off, w, rel) in relocs {
                            if off > pos {
                                out.push(LirDataItem::Bytes(
                                    buf.get(pos..off).unwrap_or(&[]).to_vec(),
                                ));
                            }
                            out.push(rel);
                            pos = off + w;
                        }
                        if pos < buf.len() {
                            out.push(LirDataItem::Bytes(buf.get(pos..).unwrap_or(&[]).to_vec()));
                        }
                    }
                } else {
                    let mut cursor = 0_u64;
                    for (idx, el) in elements.iter().enumerate() {
                        let off = dl.field_offset(mir, *ty, idx).unwrap_or(cursor);
                        if off > cursor {
                            out.push(LirDataItem::Zero(off - cursor));
                            cursor = off;
                        }
                        let start = out.len();
                        flatten_const(mir, dl, el, global_map, func_map, out)?;
                        let emitted: u64 = out
                            .get(start..)
                            .unwrap_or(&[])
                            .iter()
                            .map(LirDataItem::byte_len)
                            .sum();
                        cursor += emitted;
                    }
                    if cursor < total_sz {
                        out.push(LirDataItem::Zero(total_sz - cursor));
                    }
                }
            }
            MirType::Vector { .. } => {
                let start = out.len();
                for el in elements {
                    flatten_const(mir, dl, el, global_map, func_map, out)?;
                }
                let emitted: u64 = out
                    .get(start..)
                    .unwrap_or(&[])
                    .iter()
                    .map(LirDataItem::byte_len)
                    .sum();
                let total = dl.size_of(mir, *ty);
                if emitted < total {
                    out.push(LirDataItem::Zero(total - emitted));
                }
            }
            _ => {}
        },
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "flattens a single union field (including bit-field union members) into target data items"
)]
fn flatten_union_field(
    mir: &MirModule,
    dl: DataLayout,
    ty: MirTypeId,
    field: usize,
    value: &ConstValue,
    global_map: &HashMap<GlobalId, LirGlobalId>,
    func_map: &HashMap<FuncId, LirFuncId>,
    out: &mut Vec<LirDataItem>,
) -> Result<()> {
    let union_sz = dl.size_of(mir, ty);
    if let Some(bf) = dl.bitfield_layout(mir, ty, field) {
        let mut buf = vec![0_u8; usize::try_from(union_sz).unwrap_or(0)];
        write_bitfield_bytes(&mut buf, bf, const_to_u64(value), dl.endian);
        out.push(LirDataItem::Bytes(buf));
        return Ok(());
    }
    let start_idx = out.len();
    flatten_const(mir, dl, value, global_map, func_map, out)?;
    let emitted: u64 = out
        .get(start_idx..)
        .unwrap_or(&[])
        .iter()
        .map(LirDataItem::byte_len)
        .sum();
    if emitted < union_sz {
        out.push(LirDataItem::Zero(union_sz - emitted));
    }
    Ok(())
}

fn const_to_u64(cv: &ConstValue) -> u64 {
    match cv {
        ConstValue::Int { bits, value } => u64::try_from(bits.trunc(*value)).unwrap_or(0),
        _ => 0,
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "verified bitfield unit_offset..unit_offset+unit_bytes lies within struct buffer"
)]
fn write_bitfield_bytes(buf: &mut [u8], bf: stratum_mir::BitFieldLayout, val: u64, endian: Endian) {
    if bf.bit_width == 0 {
        return;
    }
    let off = usize::try_from(bf.unit_offset).unwrap_or(0);
    let len = usize::try_from(bf.unit_bytes).unwrap_or(0).min(8);
    let mut unit = 0_u64;
    for i in 0..len {
        let shift = if endian == Endian::Big {
            (len - 1 - i) * 8
        } else {
            i * 8
        };
        unit |= u64::from(buf[off + i]) << shift;
    }
    let mask = if bf.bit_width >= 64 {
        u64::MAX
    } else {
        (1_u64 << bf.bit_width) - 1
    };
    let shifted_mask = mask << bf.bit_offset;
    unit = (unit & !shifted_mask) | ((val & mask) << bf.bit_offset);
    for i in 0..len {
        let shift = if endian == Endian::Big {
            (len - 1 - i) * 8
        } else {
            i * 8
        };
        buf[off + i] = ((unit >> shift) & 0xff) as u8;
    }
}

fn coalesce_data_items(items: Vec<LirDataItem>) -> Vec<LirDataItem> {
    let mut out: Vec<LirDataItem> = Vec::new();
    for item in items {
        match item {
            LirDataItem::Zero(0) => {}
            LirDataItem::Bytes(b) => {
                if b.iter().all(|&x| x == 0) {
                    let n = u64::try_from(b.len()).unwrap_or(0);
                    if n > 0 {
                        if let Some(LirDataItem::Zero(prev)) = out.last_mut() {
                            *prev += n;
                        } else {
                            out.push(LirDataItem::Zero(n));
                        }
                    }
                } else if let Some(LirDataItem::Bytes(prev)) = out.last_mut() {
                    prev.extend_from_slice(&b);
                } else {
                    out.push(LirDataItem::Bytes(b));
                }
            }
            LirDataItem::Zero(n) => {
                if let Some(LirDataItem::Zero(prev)) = out.last_mut() {
                    *prev += n;
                } else {
                    out.push(LirDataItem::Zero(n));
                }
            }
            reloc @ LirDataItem::Reloc { .. } => out.push(reloc),
        }
    }
    out
}

type LoweredFnMaps = (
    HashMap<StackSlotId, FrameSlotId>,
    HashMap<ValueId, VReg>,
    HashMap<ValueId, (FrameSlotId, MirTypeId)>,
);

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "function lowering coordinates ABI parameters, stack slots, blocks, instructions, and edge parallel copies; every MIR block id is pre-registered in block_map"
)]
fn lower_function(
    mir: &MirModule,
    lir: &mut LirModule,
    dl: DataLayout,
    mfunc: &MirFunction,
    lfid: LirFuncId,
    global_map: &HashMap<GlobalId, LirGlobalId>,
    func_map: &HashMap<FuncId, LirFuncId>,
    func_sret: &HashMap<FuncId, bool>,
    func_va_pack: &HashMap<FuncId, bool>,
    has_defined_variadic: bool,
    helper_map: &HashMap<HelperKind, LirFuncId>,
    exc_state: Option<ExcStateGlobal>,
) -> Result<LoweredFnMaps> {
    let target = lir.target();
    let (sig_params, ret_ty, variadic) = mir_func_sig(mir, mfunc.sig);
    let has_sret = is_slot_value_type(mir.ty(ret_ty));
    let has_va_pack = variadic && mfunc.entry.is_some();

    // Determine ABI classes for incoming params (prepend hidden sret pointer when returning a
    // slot-backed value; append hidden va_pack pointer for defined variadic functions).
    let mut param_types: Vec<LirType> = Vec::new();
    if has_sret {
        param_types.push(LirType::Ptr);
    }
    for &pty in sig_params {
        param_types.push(legalize_scalar_type(mir, pty)?);
    }
    if has_va_pack {
        param_types.push(LirType::Ptr);
    }
    let param_locs = target.assign_typed_arg_locations(&param_types);

    let mut returns = Vec::new();
    if !has_sret && !matches!(mir.ty(ret_ty), MirType::Void) {
        let lret = legalize_scalar_type(mir, ret_ty)?;
        returns.push(FuncRetSpec {
            ty: lret,
            loc: target.assign_ret_location(lret.reg_class()),
        });
    }

    lir.func_mut(lfid).variadic = variadic;
    lir.func_mut(lfid).returns = returns;

    let mut sret_vreg: Option<VReg> = None;
    let mut va_pack_vreg: Option<VReg> = None;
    let mut param_vregs: Vec<VReg> = Vec::with_capacity(param_types.len());
    for (idx, (&lty, &loc)) in param_types.iter().zip(param_locs.iter()).enumerate() {
        let role = match loc {
            AbiLocation::Reg(phys) => RegRole::Fixed(phys),
            AbiLocation::Stack(_) => RegRole::Arg(u8::try_from(idx).unwrap_or(u8::MAX)),
        };
        let v = lir.func_mut(lfid).add_vreg(lty, role)?;
        lir.func_mut(lfid).params.push(CallArg { vreg: v, loc });
        param_vregs.push(v);
    }
    if has_sret {
        sret_vreg = param_vregs.first().copied();
    }
    if has_va_pack {
        va_pack_vreg = param_vregs.last().copied();
    }

    let mut slot_map: HashMap<StackSlotId, FrameSlotId> = HashMap::default();
    let mut scalar_map: HashMap<ValueId, VReg> = HashMap::default();
    let mut agg_map: HashMap<ValueId, (FrameSlotId, MirTypeId)> = HashMap::default();

    let Some(mir_entry) = mfunc.entry else {
        return Ok((slot_map, scalar_map, agg_map));
    };

    // Lower MIR stack slots into committed frame slots.
    for (sid, mslot) in &mfunc.slots {
        let sz = dl.size_of(mir, mslot.ty).max(1);
        let sz32 = u32::try_from(sz).unwrap_or(u32::MAX);
        let nat_align = u32::try_from(dl.align_of(mir, mslot.ty)).unwrap_or(1);
        let align = mslot.align.map_or(nat_align, |a| a.max(nat_align)).max(1);
        let name = match mslot.name {
            Some(sym) => Some(lir.intern(mir.resolve(sym)?)?),
            None => None,
        };
        let fsid = lir.func_mut(lfid).frame.add_slot(FrameSlot {
            name,
            size: sz32,
            align,
            fp_offset: None,
            role: FrameSlotRole::Local,
            span: mslot.span,
        })?;
        slot_map.insert(sid, fsid);
    }

    // Create LIR blocks in MIR block order (ensuring mir_entry is bb0).
    let mut ordered_blocks: Vec<BlockId> = Vec::with_capacity(mfunc.blocks.len());
    ordered_blocks.push(mir_entry);
    for (bid, _) in &mfunc.blocks {
        if bid != mir_entry {
            ordered_blocks.push(bid);
        }
    }

    let mut block_map: HashMap<BlockId, LirBlockId> = HashMap::default();
    for &bid in &ordered_blocks {
        let mbb = mfunc.block(bid);
        let bname = match mbb.name {
            Some(sym) => Some(lir.intern(mir.resolve(sym)?)?),
            None => None,
        };
        let lir_bb = lir.func_mut(lfid).add_block(bname, mbb.span)?;
        if bid == mir_entry {
            lir.func_mut(lfid).entry = Some(lir_bb);
        }
        block_map.insert(bid, lir_bb);
    }

    // Bind entry block parameters to incoming ABI parameter vregs (copying aggregate params
    // into local slots on entry), and pre-allocate vregs/slots for non-entry block parameters.
    let entry_lbb = block_map[&mir_entry];
    let param_offset = usize::from(has_sret);
    let mut entry_param_copies: Vec<(FrameSlotId, VReg, u64, Span)> = Vec::new();
    for (idx, &val_id) in mfunc.block(mir_entry).params.iter().enumerate() {
        let mty = mfunc.value_ty(val_id);
        let incoming = param_vregs[param_offset + idx];
        if is_slot_value_type(mir.ty(mty)) {
            let slot = alloc_temp_agg_slot(mir, dl, lir.func_mut(lfid), mty, mfunc.span)?;
            let sz = dl.size_of(mir, mty);
            entry_param_copies.push((slot, incoming, sz, mfunc.span));
            agg_map.insert(val_id, (slot, mty));
        } else {
            // Move incoming fixed-role parameter into a general vreg on entry so the entry
            // parameter register is freed immediately for allocation across calls/blocks.
            let lty = lir.func(lfid).vreg(incoming).ty;
            let gen_v = lir.func_mut(lfid).add_vreg(lty, RegRole::General)?;
            let _ = lir.func_mut(lfid).append_inst(
                entry_lbb,
                LirInstKind::Move {
                    dst: gen_v,
                    src: incoming,
                },
                mfunc.span,
            )?;
            scalar_map.insert(val_id, gen_v);
        }
    }
    for (slot, src_ptr, sz, span) in entry_param_copies {
        emit_slot_copy_from_ptr(
            lir.func_mut(lfid),
            entry_lbb,
            slot,
            src_ptr,
            sz,
            target,
            span,
        )?;
    }

    // Also preserve hidden sret and va_pack pointers into general vregs if present.
    let sret_saved = if let Some(sv) = sret_vreg {
        let gen_sret = lir
            .func_mut(lfid)
            .add_vreg(LirType::Ptr, RegRole::General)?;
        let _ = lir.func_mut(lfid).append_inst(
            entry_lbb,
            LirInstKind::Move {
                dst: gen_sret,
                src: sv,
            },
            mfunc.span,
        )?;
        Some(gen_sret)
    } else {
        None
    };
    let va_pack_saved = if let Some(vp) = va_pack_vreg {
        let gen_vp = lir
            .func_mut(lfid)
            .add_vreg(LirType::Ptr, RegRole::General)?;
        let _ = lir.func_mut(lfid).append_inst(
            entry_lbb,
            LirInstKind::Move {
                dst: gen_vp,
                src: vp,
            },
            mfunc.span,
        )?;
        Some(gen_vp)
    } else {
        None
    };

    for &bid in &ordered_blocks {
        if bid == mir_entry {
            continue;
        }
        for &val_id in &mfunc.block(bid).params {
            let mty = mfunc.value_ty(val_id);
            if is_slot_value_type(mir.ty(mty)) {
                let slot =
                    alloc_temp_agg_slot(mir, dl, lir.func_mut(lfid), mty, mfunc.block(bid).span)?;
                agg_map.insert(val_id, (slot, mty));
            } else {
                let lty = legalize_scalar_type(mir, mty)?;
                let v = lir.func_mut(lfid).add_vreg(lty, RegRole::General)?;
                scalar_map.insert(val_id, v);
            }
        }
    }

    // Pre-allocate destination vregs/slots for every instruction result so forward references in
    // non-RPO block orders always resolve.
    for &bid in &ordered_blocks {
        for &iid in &mfunc.block(bid).insts {
            let inst = mfunc.inst(iid);
            let Some(res_id) = inst.result else {
                continue;
            };
            let mty = mfunc.value_ty(res_id);
            if is_slot_value_type(mir.ty(mty)) {
                let slot = alloc_temp_agg_slot(mir, dl, lir.func_mut(lfid), mty, inst.span)?;
                agg_map.insert(res_id, (slot, mty));
            } else {
                let lty = legalize_scalar_type(mir, mty)?;
                let v = lir.func_mut(lfid).add_vreg(lty, RegRole::General)?;
                scalar_map.insert(res_id, v);
            }
        }
    }

    // Lower instructions and terminators block by block.
    let mut ctx = FnLowerCtx {
        mir,
        dl,
        target,
        mfunc,
        lfunc: lir.func_mut(lfid),
        global_map,
        func_map,
        func_sret,
        func_va_pack,
        has_defined_variadic,
        helper_map,
        exc_state,
        slot_map: &slot_map,
        scalar_map: &scalar_map,
        agg_map: &agg_map,
        block_map: &block_map,
        sret_ptr: sret_saved,
        va_pack_ptr: va_pack_saved,
    };

    for &bid in &ordered_blocks {
        let mut cur_bb = block_map[&bid];
        let mbb = mfunc.block(bid);
        for &iid in &mbb.insts {
            cur_bb = ctx.lower_inst(cur_bb, iid)?;
        }
        for term in mbb.terminator.as_slice() {
            ctx.lower_term(cur_bb, term, mbb.span)?;
        }
    }

    Ok((slot_map, scalar_map, agg_map))
}

pub(crate) fn alloc_temp_agg_slot(
    mir: &MirModule,
    dl: DataLayout,
    lfunc: &mut LirFunction,
    mty: MirTypeId,
    span: Span,
) -> Result<FrameSlotId> {
    let sz = u32::try_from(dl.size_of(mir, mty).max(1)).unwrap_or(u32::MAX);
    let align = u32::try_from(dl.align_of(mir, mty)).unwrap_or(1).max(1);
    lfunc.frame.add_slot(FrameSlot {
        name: None,
        size: sz,
        align,
        fp_offset: None,
        role: FrameSlotRole::Local,
        span,
    })
}

pub(crate) fn emit_slot_copy_from_ptr(
    lfunc: &mut LirFunction,
    bb: LirBlockId,
    dst_slot: FrameSlotId,
    src_ptr: VReg,
    size: u64,
    target: LirTarget,
    span: Span,
) -> Result<()> {
    let dst_ptr = lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
    let len_v = lfunc.add_vreg(target.ptr_int_width().to_lir_type(), RegRole::General)?;
    let _ = lfunc.append_inst(
        bb,
        LirInstKind::FrameAddr {
            dst: dst_ptr,
            slot: dst_slot,
        },
        span,
    )?;
    let _ = lfunc.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: len_v,
            value: size,
        },
        span,
    )?;
    let _ = lfunc.append_inst(
        bb,
        LirInstKind::MemCopy {
            dst: dst_ptr,
            src: src_ptr,
            len: len_v,
            volatile: false,
        },
        span,
    )?;
    Ok(())
}

pub(crate) fn emit_slot_copy_to_slot(
    lfunc: &mut LirFunction,
    bb: LirBlockId,
    dst_slot: FrameSlotId,
    src_slot: FrameSlotId,
    size: u64,
    target: LirTarget,
    span: Span,
) -> Result<()> {
    let dst_ptr = lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
    let src_ptr = lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
    let len_v = lfunc.add_vreg(target.ptr_int_width().to_lir_type(), RegRole::General)?;
    let _ = lfunc.append_inst(
        bb,
        LirInstKind::FrameAddr {
            dst: dst_ptr,
            slot: dst_slot,
        },
        span,
    )?;
    let _ = lfunc.append_inst(
        bb,
        LirInstKind::FrameAddr {
            dst: src_ptr,
            slot: src_slot,
        },
        span,
    )?;
    let _ = lfunc.append_inst(
        bb,
        LirInstKind::ConstInt {
            dst: len_v,
            value: size,
        },
        span,
    )?;
    let _ = lfunc.append_inst(
        bb,
        LirInstKind::MemCopy {
            dst: dst_ptr,
            src: src_ptr,
            len: len_v,
            volatile: false,
        },
        span,
    )?;
    Ok(())
}

pub(crate) struct FnLowerCtx<'a> {
    pub(crate) mir: &'a MirModule,
    pub(crate) dl: DataLayout,
    pub(crate) target: LirTarget,
    pub(crate) mfunc: &'a MirFunction,
    pub(crate) lfunc: &'a mut LirFunction,
    pub(crate) global_map: &'a HashMap<GlobalId, LirGlobalId>,
    pub(crate) func_map: &'a HashMap<FuncId, LirFuncId>,
    pub(crate) func_sret: &'a HashMap<FuncId, bool>,
    pub(crate) func_va_pack: &'a HashMap<FuncId, bool>,
    pub(crate) has_defined_variadic: bool,
    pub(crate) helper_map: &'a HashMap<HelperKind, LirFuncId>,
    pub(crate) exc_state: Option<ExcStateGlobal>,
    pub(crate) slot_map: &'a HashMap<StackSlotId, FrameSlotId>,
    pub(crate) scalar_map: &'a HashMap<ValueId, VReg>,
    pub(crate) agg_map: &'a HashMap<ValueId, (FrameSlotId, MirTypeId)>,
    pub(crate) block_map: &'a HashMap<BlockId, LirBlockId>,
    pub(crate) sret_ptr: Option<VReg>,
    pub(crate) va_pack_ptr: Option<VReg>,
}

impl FnLowerCtx<'_> {
    pub(crate) fn scalar(&self, vid: ValueId) -> VReg {
        self.scalar_map[&vid]
    }

    pub(crate) fn agg(&self, vid: ValueId) -> (FrameSlotId, MirTypeId) {
        self.agg_map[&vid]
    }

    pub(crate) fn emit(&mut self, bb: LirBlockId, kind: LirInstKind, span: Span) -> Result<()> {
        let _ = self.lfunc.append_inst(bb, kind, span)?;
        Ok(())
    }

    pub(crate) fn emit_helper_call(
        &mut self,
        bb: LirBlockId,
        kind: HelperKind,
        arg_vregs: &[VReg],
        ret_dst: Option<VReg>,
        span: Span,
    ) -> Result<()> {
        let helper_fid = self.helper_map[&kind];
        let arg_types: Vec<LirType> = arg_vregs.iter().map(|&v| self.lfunc.vreg(v).ty).collect();
        let arg_locs = self.target.assign_typed_arg_locations(&arg_types);
        let mut max_out = self.target.call_shadow_bytes();
        for (&loc, &ty) in arg_locs.iter().zip(&arg_types) {
            if let AbiLocation::Stack(off) = loc {
                let (sz, _) = self.target.stack_arg_layout(ty);
                let end = u32::try_from(off)
                    .unwrap_or(0)
                    .saturating_add(u32::try_from(sz).unwrap_or(0));
                max_out = max_out.max(end);
            }
        }
        if max_out > self.lfunc.frame.outgoing_arg_size {
            self.lfunc.frame.outgoing_arg_size = max_out;
        }
        self.lfunc.frame.has_calls = true;
        let call_args: Vec<CallArg> = arg_vregs
            .iter()
            .copied()
            .zip(arg_locs)
            .map(|(vreg, loc)| CallArg { vreg, loc })
            .collect();
        let mut call_rets = Vec::new();
        if let Some(dst) = ret_dst {
            let loc = self.target.assign_ret_location(self.lfunc.vreg(dst).class);
            call_rets.push(CallRet { vreg: dst, loc });
        }
        let clobbers = self.target.caller_saved_clobbers();
        self.emit(
            bb,
            LirInstKind::Call {
                callee: LirCallee::Direct(helper_fid),
                args: call_args,
                rets: call_rets,
                clobbers,
            },
            span,
        )
    }

    pub(crate) fn const_int(
        &mut self,
        bb: LirBlockId,
        ty: LirType,
        value: u64,
        span: Span,
    ) -> Result<VReg> {
        let v = self.lfunc.add_vreg(ty, RegRole::General)?;
        self.emit(bb, LirInstKind::ConstInt { dst: v, value }, span)?;
        Ok(v)
    }

    /// Returns `Some((orig_bits, width))` when `mty` is a sub-width integer type whose bit width
    /// is strictly narrower than its legalized machine integer width.
    fn subwidth_int_spec(&self, mty: MirTypeId) -> Result<Option<(u8, IntWidth)>> {
        if let MirType::Int(bits) = self.mir.ty(mty)
            && bits.bits() <= 64
        {
            let width = legalize_int_bits(*bits)?;
            if bits.bits() < width.bits() {
                return Ok(Some((bits.bits(), width)));
            }
        }
        Ok(None)
    }

    /// Masks `dst` in-place down to its original MIR bit width when `mty` is a sub-width integer.
    pub(crate) fn mask_subwidth_in_place(
        &mut self,
        bb: LirBlockId,
        dst: VReg,
        mty: MirTypeId,
        span: Span,
    ) -> Result<()> {
        if let Some((orig_bits, width)) = self.subwidth_int_spec(mty)? {
            let masked = self.mask_subwidth(bb, dst, orig_bits, width, span)?;
            self.emit(bb, LirInstKind::Move { dst, src: masked }, span)?;
        }
        Ok(())
    }

    /// Masks `vreg` down to `orig_bits` when `orig_bits` is narrower than its machine `width`.
    pub(crate) fn mask_subwidth(
        &mut self,
        bb: LirBlockId,
        vreg: VReg,
        orig_bits: u8,
        width: IntWidth,
        span: Span,
    ) -> Result<VReg> {
        if orig_bits >= width.bits() {
            return Ok(vreg);
        }
        let mask = (1_u64 << orig_bits) - 1;
        let mv = self.const_int(bb, width.to_lir_type(), mask, span)?;
        let out = self.lfunc.add_vreg(width.to_lir_type(), RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width,
                dst: out,
                lhs: vreg,
                rhs: mv,
            },
            span,
        )?;
        Ok(out)
    }

    /// Sign-extends `vreg` from `orig_bits` up to machine `width` using shifts.
    pub(crate) fn sext_subwidth(
        &mut self,
        bb: LirBlockId,
        vreg: VReg,
        orig_bits: u8,
        width: IntWidth,
        span: Span,
    ) -> Result<VReg> {
        if orig_bits >= width.bits() {
            return Ok(vreg);
        }
        let shift = u64::from(width.bits() - orig_bits);
        let shv = self.const_int(bb, width.to_lir_type(), shift, span)?;
        let tmp = self.lfunc.add_vreg(width.to_lir_type(), RegRole::General)?;
        let out = self.lfunc.add_vreg(width.to_lir_type(), RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Shl,
                width,
                dst: tmp,
                lhs: vreg,
                rhs: shv,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::AShr,
                width,
                dst: out,
                lhs: tmp,
                rhs: shv,
            },
            span,
        )?;
        Ok(out)
    }

    /// Converts an arbitrary integer register to the target's pointer-width integer type
    /// (`I8` / `I16` / `I32` / `I64`), extending or truncating as needed.
    pub(crate) fn convert_to_ptr_int(
        &mut self,
        bb: LirBlockId,
        v: VReg,
        signed: bool,
        span: Span,
    ) -> Result<VReg> {
        let ptr_w = self.target.ptr_int_width();
        let ptr_ty = ptr_w.to_lir_type();
        let ty = self.lfunc.vreg(v).ty;
        if ty == ptr_ty {
            return Ok(v);
        }
        let from = ty.as_int_width().unwrap_or(ptr_w);
        let dst = self.lfunc.add_vreg(ptr_ty, RegRole::General)?;
        if from.bits() < ptr_w.bits() {
            self.emit(
                bb,
                LirInstKind::IntExtend {
                    signed,
                    from,
                    to: ptr_w,
                    dst,
                    src: v,
                },
                span,
            )?;
        } else {
            self.emit(
                bb,
                LirInstKind::IntTrunc {
                    from,
                    to: ptr_w,
                    dst,
                    src: v,
                },
                span,
            )?;
        }
        Ok(dst)
    }

    /// Converts an arbitrary integer register to `to` (sign-extending or zero-extending).
    fn extend_to_width(
        &mut self,
        bb: LirBlockId,
        v: VReg,
        to: IntWidth,
        signed: bool,
        span: Span,
    ) -> Result<VReg> {
        let to_ty = to.to_lir_type();
        let ty = self.lfunc.vreg(v).ty;
        if ty == to_ty {
            return Ok(v);
        }
        let from = ty.as_int_width().unwrap_or(IntWidth::I8);
        let dst = self.lfunc.add_vreg(to_ty, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntExtend {
                signed,
                from,
                to,
                dst,
                src: v,
            },
            span,
        )?;
        Ok(dst)
    }

    /// Converts an arbitrary integer register to `I64` (sign-extending or zero-extending).
    pub(crate) fn extend_to_i64(
        &mut self,
        bb: LirBlockId,
        v: VReg,
        signed: bool,
        span: Span,
    ) -> Result<VReg> {
        self.extend_to_width(bb, v, IntWidth::I64, signed, span)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "flattens constant bytes, zero fills, and relocations directly into frame slot stores"
    )]
    fn materialize_const_to_slot(
        &mut self,
        bb: LirBlockId,
        slot: FrameSlotId,
        cv: &ConstValue,
        ty: MirTypeId,
        span: Span,
    ) -> Result<()> {
        let mut items = Vec::new();
        flatten_const(
            self.mir,
            self.dl,
            cv,
            self.global_map,
            self.func_map,
            &mut items,
        )?;
        let base_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::FrameAddr {
                dst: base_ptr,
                slot,
            },
            span,
        )?;
        let total = self.dl.size_of(self.mir, ty);
        let zero_b = self.const_int(bb, LirType::I8, 0, span)?;
        let total_v = self.const_int(bb, self.target.ptr_int_width().to_lir_type(), total, span)?;
        self.emit(
            bb,
            LirInstKind::MemSet {
                dst: base_ptr,
                byte: zero_b,
                len: total_v,
                volatile: false,
            },
            span,
        )?;

        let mut offset = 0_i32;
        for item in coalesce_data_items(items) {
            match item {
                LirDataItem::Zero(n) => {
                    offset += i32::try_from(n).unwrap_or(0);
                }
                LirDataItem::Bytes(bytes) => {
                    let max_chunk = usize::from(self.dl.pointer_bytes).min(8);
                    let mut idx = 0_usize;
                    while idx < bytes.len() {
                        let avail = (bytes.len() - idx).min(max_chunk);
                        let (chunk, ty, size) = if avail >= 8 {
                            (8_u8, LirType::I64, MemSize::B8)
                        } else if avail >= 4 {
                            (4, LirType::I32, MemSize::B4)
                        } else if avail >= 2 {
                            (2, LirType::I16, MemSize::B2)
                        } else {
                            (1, LirType::I8, MemSize::B1)
                        };
                        let n = usize::from(chunk);
                        let chunk_bytes = bytes.get(idx..idx + n).unwrap_or(&[]);
                        let mut raw = 0_u64;
                        if self.dl.endian == Endian::Big {
                            for &b in chunk_bytes {
                                raw = (raw << 8) | u64::from(b);
                            }
                        } else {
                            for &b in chunk_bytes.iter().rev() {
                                raw = (raw << 8) | u64::from(b);
                            }
                        }
                        let v = self.const_int(bb, ty, raw, span)?;
                        self.emit(
                            bb,
                            LirInstKind::Store {
                                addr: AddrMode::FrameOffset { slot, offset },
                                val: v,
                                size,
                                volatile: false,
                            },
                            span,
                        )?;
                        idx += n;
                        offset += i32::from(chunk);
                    }
                }
                LirDataItem::Reloc { target, addend, .. } => {
                    let sym_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                    match target {
                        LirSymbolRef::Global(gid) => {
                            self.emit(
                                bb,
                                LirInstKind::GlobalAddr {
                                    dst: sym_ptr,
                                    global: gid,
                                },
                                span,
                            )?;
                        }
                        LirSymbolRef::Func(fid) => {
                            self.emit(
                                bb,
                                LirInstKind::FuncAddr {
                                    dst: sym_ptr,
                                    func: fid,
                                },
                                span,
                            )?;
                        }
                    }
                    let final_ptr = if addend != 0 {
                        let p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                        self.emit(
                            bb,
                            LirInstKind::PtrAddImm {
                                dst: p,
                                base: sym_ptr,
                                offset: addend,
                            },
                            span,
                        )?;
                        p
                    } else {
                        sym_ptr
                    };
                    self.emit(
                        bb,
                        LirInstKind::Store {
                            addr: AddrMode::FrameOffset { slot, offset },
                            val: final_ptr,
                            size: self.target.ptr_mem_size(),
                            volatile: false,
                        },
                        span,
                    )?;
                    offset += i32::from(self.dl.pointer_bytes);
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all MIR instructions to layout-committed LIR"
    )]
    fn lower_inst(&mut self, bb: LirBlockId, iid: stratum_mir::InstId) -> Result<LirBlockId> {
        let inst = self.mfunc.inst(iid);
        let span = inst.span;
        let res_id = inst.result;

        match &inst.kind {
            InstKind::Const(cv) => {
                for &rid in res_id.as_slice() {
                    if let Some(&(slot, ty)) = self.agg_map.get(&rid) {
                        self.materialize_const_to_slot(bb, slot, cv, ty, span)?;
                    } else {
                        let dst = self.scalar(rid);
                        match cv {
                            ConstValue::Int { bits, value } => {
                                let v = u64::try_from(bits.trunc(*value)).unwrap_or(0);
                                self.emit(bb, LirInstKind::ConstInt { dst, value: v }, span)?;
                            }
                            ConstValue::Float32(bits) => {
                                self.emit(
                                    bb,
                                    LirInstKind::ConstFloat32 { dst, bits: *bits },
                                    span,
                                )?;
                            }
                            ConstValue::Float64(bits) => {
                                self.emit(
                                    bb,
                                    LirInstKind::ConstFloat64 { dst, bits: *bits },
                                    span,
                                )?;
                            }
                            ConstValue::NullPtr => {
                                self.emit(bb, LirInstKind::ConstInt { dst, value: 0 }, span)?;
                            }
                            ConstValue::FuncAddr(fid) => {
                                self.emit(
                                    bb,
                                    LirInstKind::FuncAddr {
                                        dst,
                                        func: self.func_map[fid],
                                    },
                                    span,
                                )?;
                            }
                            ConstValue::GlobalAddr { global, offset } => {
                                let gid = self.global_map[global];
                                if *offset == 0 {
                                    self.emit(
                                        bb,
                                        LirInstKind::GlobalAddr { dst, global: gid },
                                        span,
                                    )?;
                                } else {
                                    let base =
                                        self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                                    self.emit(
                                        bb,
                                        LirInstKind::GlobalAddr {
                                            dst: base,
                                            global: gid,
                                        },
                                        span,
                                    )?;
                                    self.emit(
                                        bb,
                                        LirInstKind::PtrAddImm {
                                            dst,
                                            base,
                                            offset: *offset,
                                        },
                                        span,
                                    )?;
                                }
                            }
                            ConstValue::Zero(_)
                            | ConstValue::Undef(_)
                            | ConstValue::Float128(_)
                            | ConstValue::Aggregate { .. }
                            | ConstValue::Union { .. }
                            | ConstValue::Bytes(_) => match self.lfunc.vreg(dst).ty {
                                LirType::F32 => {
                                    self.emit(
                                        bb,
                                        LirInstKind::ConstFloat32 { dst, bits: 0 },
                                        span,
                                    )?;
                                }
                                LirType::F64 => {
                                    self.emit(
                                        bb,
                                        LirInstKind::ConstFloat64 { dst, bits: 0 },
                                        span,
                                    )?;
                                }
                                _ => {
                                    self.emit(bb, LirInstKind::ConstInt { dst, value: 0 }, span)?;
                                }
                            },
                        }
                    }
                }
            }

            InstKind::Copy(src_id) => {
                for &rid in res_id.as_slice() {
                    if let Some(&(dslot, ty)) = self.agg_map.get(&rid) {
                        let (sslot, _) = self.agg(*src_id);
                        let sz = self.dl.size_of(self.mir, ty);
                        emit_slot_copy_to_slot(
                            self.lfunc,
                            bb,
                            dslot,
                            sslot,
                            sz,
                            self.target,
                            span,
                        )?;
                    } else {
                        let dst = self.scalar(rid);
                        let src = self.scalar(*src_id);
                        self.emit(bb, LirInstKind::Move { dst, src }, span)?;
                    }
                }
            }

            InstKind::Binary { op, lhs, rhs } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let res_ty = self.mfunc.value_ty(res_id);
                match *self.mir.ty(res_ty) {
                    MirType::Vector { elem, lanes } => {
                        let (dst_slot, _) = self.agg(res_id);
                        let (lhs_slot, _) = self.agg(*lhs);
                        let (rhs_slot, _) = self.agg(*rhs);
                        self.lower_vec_binary(
                            bb, *op, elem, lanes, dst_slot, lhs_slot, rhs_slot, span,
                        )?;
                    }
                    MirType::Int(bits) if bits.bits() > 64 => {
                        let (dst_slot, _) = self.agg(res_id);
                        let (lhs_slot, _) = self.agg(*lhs);
                        let (rhs_slot, _) = self.agg(*rhs);
                        self.lower_wide_int_binary(
                            bb, *op, bits, dst_slot, lhs_slot, rhs_slot, span,
                        )?;
                    }
                    MirType::Float(FloatKind::F128) => {
                        let (dst_slot, _) = self.agg(res_id);
                        let (lhs_slot, _) = self.agg(*lhs);
                        let (rhs_slot, _) = self.agg(*rhs);
                        self.lower_f128_binary(bb, *op, dst_slot, lhs_slot, rhs_slot, span)?;
                    }
                    _ => {
                        let dst = self.scalar(res_id);
                        let lv = self.scalar(*lhs);
                        let rv = self.scalar(*rhs);
                        self.lower_scalar_binary(bb, *op, res_ty, dst, lv, rv, span)?;
                    }
                }
            }

            InstKind::Unary { op, operand } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let res_ty = self.mfunc.value_ty(res_id);
                match *self.mir.ty(res_ty) {
                    MirType::Vector { elem, lanes } => {
                        let (dst_slot, _) = self.agg(res_id);
                        let (src_slot, _) = self.agg(*operand);
                        self.lower_vec_unary(bb, *op, elem, lanes, dst_slot, src_slot, span)?;
                    }
                    MirType::Int(bits) if bits.bits() > 64 => {
                        let (dst_slot, _) = self.agg(res_id);
                        let (src_slot, _) = self.agg(*operand);
                        self.lower_wide_int_unary(bb, *op, bits, dst_slot, src_slot, span)?;
                    }
                    MirType::Float(FloatKind::F128) => {
                        let (dst_slot, _) = self.agg(res_id);
                        let (src_slot, _) = self.agg(*operand);
                        self.lower_f128_neg(bb, dst_slot, src_slot, span)?;
                    }
                    _ => {
                        let dst = self.scalar(res_id);
                        let src = self.scalar(*operand);
                        self.lower_scalar_unary(bb, *op, res_ty, dst, src, span)?;
                    }
                }
            }

            InstKind::Cmp { op, lhs, rhs } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let op_ty_id = self.mfunc.value_ty(*lhs);
                let res_ty_id = self.mfunc.value_ty(res_id);
                match *self.mir.ty(op_ty_id) {
                    MirType::Vector { elem, lanes } => {
                        let (dst_slot, _) = self.agg(res_id);
                        let (lhs_slot, _) = self.agg(*lhs);
                        let (rhs_slot, _) = self.agg(*rhs);
                        let dst_elem = match *self.mir.ty(res_ty_id) {
                            MirType::Vector { elem: de, .. } => de,
                            _ => res_ty_id,
                        };
                        self.lower_vec_cmp(
                            bb, *op, elem, lanes, dst_slot, dst_elem, lhs_slot, rhs_slot, span,
                        )?;
                    }
                    MirType::Int(bits) if bits.bits() > 64 => {
                        let dst = self.scalar(res_id);
                        let (lhs_slot, _) = self.agg(*lhs);
                        let (rhs_slot, _) = self.agg(*rhs);
                        self.lower_wide_int_cmp(bb, *op, bits, dst, lhs_slot, rhs_slot, span)?;
                    }
                    MirType::Float(FloatKind::F128) => {
                        let dst = self.scalar(res_id);
                        let (lhs_slot, _) = self.agg(*lhs);
                        let (rhs_slot, _) = self.agg(*rhs);
                        self.lower_f128_cmp(bb, *op, dst, lhs_slot, rhs_slot, span)?;
                    }
                    _ => {
                        let dst = self.scalar(res_id);
                        let lv = self.scalar(*lhs);
                        let rv = self.scalar(*rhs);
                        self.lower_scalar_cmp(bb, *op, op_ty_id, dst, lv, rv, span)?;
                    }
                }
            }

            InstKind::Select {
                cond,
                then_val,
                else_val,
            } => {
                if let Some(&(cond_slot, cond_ty)) = self.agg_map.get(cond) {
                    if let MirType::Vector {
                        elem: cond_elem, ..
                    } = *self.mir.ty(cond_ty)
                    {
                        for &rid in res_id.as_slice() {
                            let (dst_slot, res_ty) = self.agg(rid);
                            let (then_slot, _) = self.agg(*then_val);
                            let (else_slot, _) = self.agg(*else_val);
                            if let MirType::Vector { elem, lanes } = *self.mir.ty(res_ty) {
                                self.lower_vec_select(
                                    bb, cond_slot, cond_elem, then_slot, else_slot, dst_slot, elem,
                                    lanes, span,
                                )?;
                            }
                        }
                    }
                } else {
                    let cond_v = self.scalar(*cond);
                    for &rid in res_id.as_slice() {
                        if let Some(&(dslot, ty)) = self.agg_map.get(&rid) {
                            let (tslot, _) = self.agg(*then_val);
                            let (eslot, _) = self.agg(*else_val);
                            let tp = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                            let ep = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                            let sp = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                            self.emit(
                                bb,
                                LirInstKind::FrameAddr {
                                    dst: tp,
                                    slot: tslot,
                                },
                                span,
                            )?;
                            self.emit(
                                bb,
                                LirInstKind::FrameAddr {
                                    dst: ep,
                                    slot: eslot,
                                },
                                span,
                            )?;
                            self.emit(
                                bb,
                                LirInstKind::Select {
                                    dst: sp,
                                    cond: cond_v,
                                    then_val: tp,
                                    else_val: ep,
                                },
                                span,
                            )?;
                            let sz = self.dl.size_of(self.mir, ty);
                            emit_slot_copy_from_ptr(
                                self.lfunc,
                                bb,
                                dslot,
                                sp,
                                sz,
                                self.target,
                                span,
                            )?;
                        } else {
                            let dst = self.scalar(rid);
                            let tv = self.scalar(*then_val);
                            let ev = self.scalar(*else_val);
                            self.emit(
                                bb,
                                LirInstKind::Select {
                                    dst,
                                    cond: cond_v,
                                    then_val: tv,
                                    else_val: ev,
                                },
                                span,
                            )?;
                        }
                    }
                }
            }

            InstKind::Cast { op, val, to } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let from_ty = self.mfunc.value_ty(*val);
                let src_repr = self.val_repr(*val);
                let dst_repr = self.val_repr(res_id);
                if *op != CastOp::BitCast
                    && let (
                        &MirType::Vector {
                            elem: fe,
                            lanes: fl,
                        },
                        &MirType::Vector { elem: te, .. },
                    ) = (self.mir.ty(from_ty), self.mir.ty(*to))
                    && let (ValRepr::Slot(fs), ValRepr::Slot(ds)) = (src_repr, dst_repr)
                {
                    self.lower_vec_cast(bb, *op, fs, fe, ds, te, fl, span)?;
                } else if matches!(src_repr, ValRepr::Slot(_))
                    || matches!(dst_repr, ValRepr::Slot(_))
                {
                    self.lower_ext_cast(bb, *op, src_repr, from_ty, dst_repr, *to, span)?;
                } else if let (ValRepr::Scalar(src), ValRepr::Scalar(dst)) = (src_repr, dst_repr) {
                    self.lower_cast(bb, *op, src, from_ty, dst, *to, span)?;
                }
            }

            InstKind::SizeOf { ty, result_ty } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let bits = int_bits_of_mir(self.mir, *result_ty);
                let sz = self.dl.size_of(self.mir, *ty);
                if let Some(&(dslot, _)) = self.agg_map.get(&res_id) {
                    let lo = self.const_int(bb, LirType::I64, sz, span)?;
                    let hi = self.const_int(bb, LirType::I64, 0, span)?;
                    self.store_i128_slot(bb, dslot, lo, hi, span)?;
                } else {
                    let dst = self.scalar(res_id);
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "result_ty is legalized to <= 64 bits before instruction lowering"
                    )]
                    let value = bits.trunc(u128::from(sz)) as u64;
                    self.emit(bb, LirInstKind::ConstInt { dst, value }, span)?;
                }
            }

            InstKind::AlignOf { ty, result_ty } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let bits = int_bits_of_mir(self.mir, *result_ty);
                let align = self.dl.align_of(self.mir, *ty);
                if let Some(&(dslot, _)) = self.agg_map.get(&res_id) {
                    let lo = self.const_int(bb, LirType::I64, align, span)?;
                    let hi = self.const_int(bb, LirType::I64, 0, span)?;
                    self.store_i128_slot(bb, dslot, lo, hi, span)?;
                } else {
                    let dst = self.scalar(res_id);
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "result_ty is legalized to <= 64 bits before instruction lowering"
                    )]
                    let value = bits.trunc(u128::from(align)) as u64;
                    self.emit(bb, LirInstKind::ConstInt { dst, value }, span)?;
                }
            }

            InstKind::StackAddr(sid) => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let dst = self.scalar(res_id);
                let slot = self.slot_map[sid];
                self.emit(bb, LirInstKind::FrameAddr { dst, slot }, span)?;
            }

            InstKind::GlobalAddr(gid) => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let dst = self.scalar(res_id);
                let global = self.global_map[gid];
                self.emit(bb, LirInstKind::GlobalAddr { dst, global }, span)?;
            }

            InstKind::FuncAddr(fid) => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let dst = self.scalar(res_id);
                let func = self.func_map[fid];
                self.emit(bb, LirInstKind::FuncAddr { dst, func }, span)?;
            }

            InstKind::Alloca { ty, count, align } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let dst = self.scalar(res_id);
                let cnt_v = if let Some(&(cslot, _)) = self.agg_map.get(count) {
                    self.load_i128_slot(bb, cslot, span)?.0
                } else {
                    self.scalar(*count)
                };
                let ptr_w = self.target.ptr_int_width();
                let ptr_ty = ptr_w.to_lir_type();
                let cnt_p = self.convert_to_ptr_int(bb, cnt_v, false, span)?;
                let elem_sz = self.dl.size_of(self.mir, *ty);
                let elem_align = self.dl.align_of(self.mir, *ty);
                let stride = stratum_mir::align_up(elem_sz, elem_align).max(1);
                let stride_v = self.const_int(bb, ptr_ty, stride, span)?;
                let bytes_v = self.lfunc.add_vreg(ptr_ty, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::Mul,
                        width: ptr_w,
                        dst: bytes_v,
                        lhs: cnt_p,
                        rhs: stride_v,
                    },
                    span,
                )?;
                let req_align = align
                    .unwrap_or(1)
                    .max(u32::try_from(elem_align).unwrap_or(1))
                    .max(1);
                self.lfunc.frame.has_dynamic_alloca = true;
                self.emit(
                    bb,
                    LirInstKind::DynAlloca {
                        dst,
                        bytes: bytes_v,
                        align: req_align,
                    },
                    span,
                )?;
            }

            InstKind::StackSave => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let dst = self.scalar(res_id);
                self.emit(bb, LirInstKind::StackSave { dst }, span)?;
            }

            InstKind::StackRestore(ptr_id) => {
                let ptr = self.scalar(*ptr_id);
                self.emit(bb, LirInstKind::StackRestore { ptr }, span)?;
            }

            InstKind::FieldAddr {
                base,
                record_ty,
                field,
            } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let dst = self.scalar(res_id);
                let base_v = self.scalar(*base);
                let off = self
                    .dl
                    .field_offset(self.mir, *record_ty, *field)
                    .unwrap_or(0);
                let off_i64 = i64::try_from(off).unwrap_or(0);
                self.emit(
                    bb,
                    LirInstKind::PtrAddImm {
                        dst,
                        base: base_v,
                        offset: off_i64,
                    },
                    span,
                )?;
            }

            InstKind::ElemAddr {
                base,
                elem_ty,
                index,
            } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let dst = self.scalar(res_id);
                let base_v = self.scalar(*base);
                let ptr_w = self.target.ptr_int_width();
                let ptr_ty = ptr_w.to_lir_type();
                let idx_p = if let Some(&(islot, _)) = self.agg_map.get(index) {
                    let (lo, _) = self.load_i128_slot(bb, islot, span)?;
                    self.convert_to_ptr_int(bb, lo, true, span)?
                } else {
                    let idx_v = self.scalar(*index);
                    let idx_bits = int_bits_of_mir(self.mir, self.mfunc.value_ty(*index));
                    let idx_w = legalize_int_bits(idx_bits)?;
                    let idx_sext = self.sext_subwidth(bb, idx_v, idx_bits.bits(), idx_w, span)?;
                    self.convert_to_ptr_int(bb, idx_sext, true, span)?
                };
                let elem_sz = self.dl.size_of(self.mir, *elem_ty);
                let elem_align = self.dl.align_of(self.mir, *elem_ty);
                let stride = stratum_mir::align_up(elem_sz, elem_align);
                let stride_v = self.const_int(bb, ptr_ty, stride, span)?;
                let byte_off = self.lfunc.add_vreg(ptr_ty, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::Mul,
                        width: ptr_w,
                        dst: byte_off,
                        lhs: idx_p,
                        rhs: stride_v,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::PtrAdd {
                        dst,
                        base: base_v,
                        offset: byte_off,
                    },
                    span,
                )?;
            }

            InstKind::Load { ptr, ty, flags } => {
                let ptr_v = self.scalar(*ptr);
                for &rid in res_id.as_slice() {
                    if let Some(&(slot, agg_ty)) = self.agg_map.get(&rid) {
                        let sz = self.dl.size_of(self.mir, agg_ty);
                        let dst_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                        let len_v = self.const_int(
                            bb,
                            self.target.ptr_int_width().to_lir_type(),
                            sz,
                            span,
                        )?;
                        self.emit(bb, LirInstKind::FrameAddr { dst: dst_ptr, slot }, span)?;
                        self.emit(
                            bb,
                            LirInstKind::MemCopy {
                                dst: dst_ptr,
                                src: ptr_v,
                                len: len_v,
                                volatile: flags.volatile,
                            },
                            span,
                        )?;
                    } else {
                        let dst = self.scalar(rid);
                        let lty = self.lfunc.vreg(dst).ty;
                        self.emit(
                            bb,
                            LirInstKind::Load {
                                dst,
                                addr: AddrMode::BaseOffset {
                                    base: ptr_v,
                                    offset: 0,
                                },
                                size: lty.mem_size_for(self.target),
                                volatile: flags.volatile,
                            },
                            span,
                        )?;
                        self.mask_subwidth_in_place(bb, dst, *ty, span)?;
                    }
                }
            }

            InstKind::Store { ptr, val, flags } => {
                let ptr_v = self.scalar(*ptr);
                if let Some(&(slot, agg_ty)) = self.agg_map.get(val) {
                    let sz = self.dl.size_of(self.mir, agg_ty);
                    let src_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                    let len_v =
                        self.const_int(bb, self.target.ptr_int_width().to_lir_type(), sz, span)?;
                    self.emit(bb, LirInstKind::FrameAddr { dst: src_ptr, slot }, span)?;
                    self.emit(
                        bb,
                        LirInstKind::MemCopy {
                            dst: ptr_v,
                            src: src_ptr,
                            len: len_v,
                            volatile: flags.volatile,
                        },
                        span,
                    )?;
                } else {
                    let v = self.scalar(*val);
                    let lty = self.lfunc.vreg(v).ty;
                    self.emit(
                        bb,
                        LirInstKind::Store {
                            addr: AddrMode::BaseOffset {
                                base: ptr_v,
                                offset: 0,
                            },
                            val: v,
                            size: lty.mem_size_for(self.target),
                            volatile: flags.volatile,
                        },
                        span,
                    )?;
                }
            }

            InstKind::AtomicLoad { ptr, ty, ordering } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let ptr_v = self.scalar(*ptr);
                if let Some(&(dst_slot, _)) = self.agg_map.get(&res_id) {
                    self.lower_wide_atomic_load(bb, ptr_v, dst_slot, *ty, *ordering, span)?;
                } else {
                    let dst = self.scalar(res_id);
                    let size = self.lfunc.vreg(dst).ty.mem_size_for(self.target);
                    self.emit(
                        bb,
                        LirInstKind::AtomicLoad {
                            dst,
                            ptr: ptr_v,
                            size,
                            ordering: *ordering,
                        },
                        span,
                    )?;
                    self.mask_subwidth_in_place(bb, dst, *ty, span)?;
                }
            }

            InstKind::AtomicStore { ptr, val, ordering } => {
                let ptr_v = self.scalar(*ptr);
                if let Some(&(val_slot, _)) = self.agg_map.get(val) {
                    self.lower_wide_atomic_store(bb, ptr_v, val_slot, *ordering, span)?;
                } else {
                    let val_v = self.scalar(*val);
                    let size = self.lfunc.vreg(val_v).ty.mem_size_for(self.target);
                    self.emit(
                        bb,
                        LirInstKind::AtomicStore {
                            ptr: ptr_v,
                            val: val_v,
                            size,
                            ordering: *ordering,
                        },
                        span,
                    )?;
                }
            }

            InstKind::AtomicRmw {
                op,
                ptr,
                val,
                ordering,
            } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let ptr_v = self.scalar(*ptr);
                let vty = self.mfunc.value_ty(*val);
                if let (Some(&(dst_slot, _)), Some(&(val_slot, _))) =
                    (self.agg_map.get(&res_id), self.agg_map.get(val))
                {
                    self.lower_wide_atomic_rmw(
                        bb, *op, ptr_v, val_slot, dst_slot, vty, *ordering, span,
                    )?;
                } else {
                    let dst = self.scalar(res_id);
                    let val_v = self.scalar(*val);
                    if let Some((orig_bits, width)) = self.subwidth_int_spec(vty)? {
                        return self.lower_subwidth_atomic_rmw(
                            bb, *op, dst, ptr_v, val_v, orig_bits, width, *ordering, span,
                        );
                    }
                    let size = self.lfunc.vreg(dst).ty.mem_size_for(self.target);
                    self.emit(
                        bb,
                        LirInstKind::AtomicRmw {
                            op: *op,
                            dst,
                            ptr: ptr_v,
                            val: val_v,
                            size,
                            ordering: *ordering,
                        },
                        span,
                    )?;
                }
            }

            InstKind::AtomicCmpXchg {
                ptr,
                expected,
                desired,
                success,
                failure,
                ..
            } => {
                let res_id = inst.result.unwrap_or(ValueId::from_raw(0));
                let (res_slot, res_ty) = self.agg(res_id);
                let ptr_v = self.scalar(*ptr);
                let vty = self.mfunc.value_ty(*expected);
                if let (Some(&(exp_slot, _)), Some(&(des_slot, _))) =
                    (self.agg_map.get(expected), self.agg_map.get(desired))
                {
                    self.lower_wide_atomic_cmpxchg(
                        bb, ptr_v, exp_slot, des_slot, res_slot, res_ty, vty, *success, span,
                    )?;
                } else {
                    let exp_v = self.scalar(*expected);
                    let des_v = self.scalar(*desired);
                    let val_ty = self.lfunc.vreg(exp_v).ty;
                    let val_sz = val_ty.mem_size_for(self.target);
                    let ok_off =
                        i32::try_from(self.dl.field_offset(self.mir, res_ty, 1).unwrap_or(0))
                            .unwrap_or(0);
                    if let Some((orig_bits, width)) = self.subwidth_int_spec(vty)? {
                        return self.lower_subwidth_atomic_cmpxchg(
                            bb, res_slot, ok_off, ptr_v, exp_v, des_v, orig_bits, width, *success,
                            *failure, span,
                        );
                    }
                    let old_dst = self.lfunc.add_vreg(val_ty, RegRole::General)?;
                    let ok_dst = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::AtomicCmpXchg {
                            old_dst,
                            ok_dst,
                            ptr: ptr_v,
                            expected: exp_v,
                            desired: des_v,
                            size: val_sz,
                            success: *success,
                            failure: *failure,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::Store {
                            addr: AddrMode::FrameOffset {
                                slot: res_slot,
                                offset: 0,
                            },
                            val: old_dst,
                            size: val_sz,
                            volatile: false,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::Store {
                            addr: AddrMode::FrameOffset {
                                slot: res_slot,
                                offset: ok_off,
                            },
                            val: ok_dst,
                            size: MemSize::B1,
                            volatile: false,
                        },
                        span,
                    )?;
                }
            }

            InstKind::Fence { ordering } => {
                self.emit(
                    bb,
                    LirInstKind::Fence {
                        ordering: *ordering,
                    },
                    span,
                )?;
            }

            InstKind::ExtractValue { agg, index } => {
                let (agg_slot, agg_ty) = self.agg(*agg);
                if let Some(bf) = self.dl.bitfield_layout(self.mir, agg_ty, *index) {
                    let dst = self.scalar(res_id.unwrap_or(ValueId::from_raw(0)));
                    let base_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::FrameAddr {
                            dst: base_ptr,
                            slot: agg_slot,
                        },
                        span,
                    )?;
                    self.emit_bitfield_load(bb, base_ptr, bf, dst, false, span)?;
                } else {
                    let off = self.agg_elem_offset(agg_ty, *index);
                    for &rid in res_id.as_slice() {
                        if let Some(&(dst_slot, sub_ty)) = self.agg_map.get(&rid) {
                            let base = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                            let src = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                            self.emit(
                                bb,
                                LirInstKind::FrameAddr {
                                    dst: base,
                                    slot: agg_slot,
                                },
                                span,
                            )?;
                            self.emit(
                                bb,
                                LirInstKind::PtrAddImm {
                                    dst: src,
                                    base,
                                    offset: i64::from(off),
                                },
                                span,
                            )?;
                            let sz = self.dl.size_of(self.mir, sub_ty);
                            emit_slot_copy_from_ptr(
                                self.lfunc,
                                bb,
                                dst_slot,
                                src,
                                sz,
                                self.target,
                                span,
                            )?;
                        } else {
                            let dst = self.scalar(rid);
                            let size = self.lfunc.vreg(dst).ty.mem_size_for(self.target);
                            self.emit(
                                bb,
                                LirInstKind::Load {
                                    dst,
                                    addr: AddrMode::FrameOffset {
                                        slot: agg_slot,
                                        offset: off,
                                    },
                                    size,
                                    volatile: false,
                                },
                                span,
                            )?;
                            self.mask_subwidth_in_place(bb, dst, self.mfunc.value_ty(rid), span)?;
                        }
                    }
                }
            }

            InstKind::InsertValue { agg, val, index } => {
                let (src_slot, agg_ty) = self.agg(*agg);
                let (dst_slot, _) = self.agg(res_id.unwrap_or(ValueId::from_raw(0)));
                let sz = self.dl.size_of(self.mir, agg_ty);
                emit_slot_copy_to_slot(self.lfunc, bb, dst_slot, src_slot, sz, self.target, span)?;
                if let Some(bf) = self.dl.bitfield_layout(self.mir, agg_ty, *index) {
                    let val_v = self.scalar(*val);
                    let base_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::FrameAddr {
                            dst: base_ptr,
                            slot: dst_slot,
                        },
                        span,
                    )?;
                    self.emit_bitfield_store(bb, base_ptr, bf, val_v, false, span)?;
                } else {
                    let off = self.agg_elem_offset(agg_ty, *index);
                    if let Some(&(sub_slot, sub_ty)) = self.agg_map.get(val) {
                        let base = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                        let dst_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                        let src_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                        let len_v = self.const_int(
                            bb,
                            self.target.ptr_int_width().to_lir_type(),
                            self.dl.size_of(self.mir, sub_ty),
                            span,
                        )?;
                        self.emit(
                            bb,
                            LirInstKind::FrameAddr {
                                dst: base,
                                slot: dst_slot,
                            },
                            span,
                        )?;
                        self.emit(
                            bb,
                            LirInstKind::PtrAddImm {
                                dst: dst_p,
                                base,
                                offset: i64::from(off),
                            },
                            span,
                        )?;
                        self.emit(
                            bb,
                            LirInstKind::FrameAddr {
                                dst: src_p,
                                slot: sub_slot,
                            },
                            span,
                        )?;
                        self.emit(
                            bb,
                            LirInstKind::MemCopy {
                                dst: dst_p,
                                src: src_p,
                                len: len_v,
                                volatile: false,
                            },
                            span,
                        )?;
                    } else {
                        let v = self.scalar(*val);
                        let size = self.lfunc.vreg(v).ty.mem_size_for(self.target);
                        self.emit(
                            bb,
                            LirInstKind::Store {
                                addr: AddrMode::FrameOffset {
                                    slot: dst_slot,
                                    offset: off,
                                },
                                val: v,
                                size,
                                volatile: false,
                            },
                            span,
                        )?;
                    }
                }
            }

            InstKind::VecSplat { val, lanes } => {
                let (dst_slot, _) = self.agg(res_id.unwrap_or(ValueId::from_raw(0)));
                self.lower_vec_splat(bb, *val, *lanes, dst_slot, span)?;
            }
            InstKind::VecExtract { vec, lane } => {
                return self.lower_vec_extract(
                    bb,
                    *vec,
                    *lane,
                    res_id.unwrap_or(ValueId::from_raw(0)),
                    span,
                );
            }
            InstKind::VecInsert { vec, val, lane } => {
                return self.lower_vec_insert(
                    bb,
                    *vec,
                    *val,
                    *lane,
                    res_id.unwrap_or(ValueId::from_raw(0)),
                    span,
                );
            }
            InstKind::VecShuffle { lhs, rhs, mask } => {
                let (dst_slot, _) = self.agg(res_id.unwrap_or(ValueId::from_raw(0)));
                self.lower_vec_shuffle(bb, *lhs, *rhs, mask, dst_slot, span)?;
            }

            InstKind::Call { callee, args, .. } => {
                self.lower_call(bb, *callee, args, res_id, false, span)?;
                return self.emit_call_unwind_check(bb, span);
            }

            InstKind::CallIntrinsic { intrinsic, args } => {
                self.lower_intrinsic(bb, *intrinsic, args, res_id, span)?;
            }
        }
        Ok(bb)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors MIR binary instruction operands (block, op, type, dst, lhs, rhs, span)"
    )]
    pub(crate) fn lower_scalar_binary(
        &mut self,
        bb: LirBlockId,
        op: BinOp,
        ty: MirTypeId,
        dst: VReg,
        lv: VReg,
        rv: VReg,
        span: Span,
    ) -> Result<()> {
        let mty = self.mir.ty(ty);
        if let MirType::Int(bits) = mty {
            let width = legalize_int_bits(*bits)?;
            let ibin = map_int_bin(op);
            let is_signed_op = matches!(op, BinOp::SDiv | BinOp::SRem | BinOp::AShr);
            let adj_l = if is_signed_op {
                self.sext_subwidth(bb, lv, bits.bits(), width, span)?
            } else {
                self.mask_subwidth(bb, lv, bits.bits(), width, span)?
            };
            let adj_r = if matches!(op, BinOp::SDiv | BinOp::SRem) {
                self.sext_subwidth(bb, rv, bits.bits(), width, span)?
            } else if matches!(op, BinOp::Shl | BinOp::LShr | BinOp::AShr)
                && bits.bits() < width.bits()
            {
                let shift_in = self.mask_subwidth(bb, rv, bits.bits(), width, span)?;
                let mod_v =
                    self.const_int(bb, width.to_lir_type(), u64::from(bits.bits()), span)?;
                let r_masked = self.lfunc.add_vreg(width.to_lir_type(), RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::URem,
                        width,
                        dst: r_masked,
                        lhs: shift_in,
                        rhs: mod_v,
                    },
                    span,
                )?;
                r_masked
            } else {
                self.mask_subwidth(bb, rv, bits.bits(), width, span)?
            };
            let raw_dst = if bits.bits() < width.bits() {
                self.lfunc.add_vreg(width.to_lir_type(), RegRole::General)?
            } else {
                dst
            };
            self.emit(
                bb,
                LirInstKind::IntBin {
                    op: ibin,
                    width,
                    dst: raw_dst,
                    lhs: adj_l,
                    rhs: adj_r,
                },
                span,
            )?;
            if bits.bits() < width.bits() {
                let masked = self.mask_subwidth(bb, raw_dst, bits.bits(), width, span)?;
                self.emit(bb, LirInstKind::Move { dst, src: masked }, span)?;
            }
        } else {
            let kind = match mty {
                MirType::Float(FloatKind::F32) => LirFloatKind::F32,
                _ => LirFloatKind::F64,
            };
            if op == BinOp::FRem {
                let hk = if kind == LirFloatKind::F32 {
                    HelperKind::FRemF32
                } else {
                    HelperKind::FRemF64
                };
                self.emit_helper_call(bb, hk, &[lv, rv], Some(dst), span)?;
            } else {
                let fop = match op {
                    BinOp::FAdd => FloatBinOp::FAdd,
                    BinOp::FSub => FloatBinOp::FSub,
                    BinOp::FMul => FloatBinOp::FMul,
                    _ => FloatBinOp::FDiv,
                };
                self.emit(
                    bb,
                    LirInstKind::FloatBin {
                        op: fop,
                        kind,
                        dst,
                        lhs: lv,
                        rhs: rv,
                    },
                    span,
                )?;
            }
        }
        Ok(())
    }

    pub(crate) fn lower_scalar_unary(
        &mut self,
        bb: LirBlockId,
        op: UnOp,
        ty: MirTypeId,
        dst: VReg,
        src: VReg,
        span: Span,
    ) -> Result<()> {
        let mty = self.mir.ty(ty);
        match (op, mty) {
            (UnOp::Neg | UnOp::Not, MirType::Int(bits)) => {
                let width = legalize_int_bits(*bits)?;
                let iop = if op == UnOp::Neg {
                    IntUnOp::Neg
                } else {
                    IntUnOp::Not
                };
                let raw_dst = if bits.bits() < width.bits() {
                    self.lfunc.add_vreg(width.to_lir_type(), RegRole::General)?
                } else {
                    dst
                };
                self.emit(
                    bb,
                    LirInstKind::IntUnary {
                        op: iop,
                        width,
                        dst: raw_dst,
                        src,
                    },
                    span,
                )?;
                if bits.bits() < width.bits() {
                    let masked = self.mask_subwidth(bb, raw_dst, bits.bits(), width, span)?;
                    self.emit(bb, LirInstKind::Move { dst, src: masked }, span)?;
                }
            }
            (_, MirType::Float(FloatKind::F32)) => {
                self.emit(
                    bb,
                    LirInstKind::FloatUnary {
                        op: FloatUnOp::FNeg,
                        kind: LirFloatKind::F32,
                        dst,
                        src,
                    },
                    span,
                )?;
            }
            _ => {
                self.emit(
                    bb,
                    LirInstKind::FloatUnary {
                        op: FloatUnOp::FNeg,
                        kind: LirFloatKind::F64,
                        dst,
                        src,
                    },
                    span,
                )?;
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mirrors MIR comparison operands (block, op, type, dst, lhs, rhs, span)"
    )]
    pub(crate) fn lower_scalar_cmp(
        &mut self,
        bb: LirBlockId,
        op: CmpOp,
        op_ty_id: MirTypeId,
        dst: VReg,
        lv: VReg,
        rv: VReg,
        span: Span,
    ) -> Result<()> {
        let op_ty = self.mir.ty(op_ty_id);
        match op_ty {
            MirType::Int(bits) => {
                let width = legalize_int_bits(*bits)?;
                let pred = map_int_pred(op);
                let signed = matches!(
                    pred,
                    IntPred::SLt | IntPred::SLe | IntPred::SGt | IntPred::SGe
                );
                let adj_l = if signed {
                    self.sext_subwidth(bb, lv, bits.bits(), width, span)?
                } else {
                    self.mask_subwidth(bb, lv, bits.bits(), width, span)?
                };
                let adj_r = if signed {
                    self.sext_subwidth(bb, rv, bits.bits(), width, span)?
                } else {
                    self.mask_subwidth(bb, rv, bits.bits(), width, span)?
                };
                self.emit(
                    bb,
                    LirInstKind::IntCmp {
                        pred,
                        width,
                        dst,
                        lhs: adj_l,
                        rhs: adj_r,
                    },
                    span,
                )?;
            }
            MirType::Ptr => {
                let pred = map_int_pred(op);
                self.emit(
                    bb,
                    LirInstKind::IntCmp {
                        pred,
                        width: self.target.ptr_int_width(),
                        dst,
                        lhs: lv,
                        rhs: rv,
                    },
                    span,
                )?;
            }
            _ => {
                let kind = match op_ty {
                    MirType::Float(FloatKind::F32) => LirFloatKind::F32,
                    _ => LirFloatKind::F64,
                };
                let pred = map_float_pred(op);
                self.emit(
                    bb,
                    LirInstKind::FloatCmp {
                        pred,
                        kind,
                        dst,
                        lhs: lv,
                        rhs: rv,
                    },
                    span,
                )?;
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "expands sub-width atomic_rmw across all 11 AtomicRmwOp variants into an exact-width CAS loop"
    )]
    fn lower_subwidth_atomic_rmw(
        &mut self,
        bb: LirBlockId,
        op: AtomicRmwOp,
        dst: VReg,
        ptr: VReg,
        val: VReg,
        orig_bits: u8,
        width: IntWidth,
        ordering: AtomicOrdering,
        span: Span,
    ) -> Result<LirBlockId> {
        let ty = width.to_lir_type();
        let size = ty.mem_size();
        let val_masked = self.mask_subwidth(bb, val, orig_bits, width, span)?;
        let cur_raw = self.lfunc.add_vreg(ty, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::AtomicLoad {
                dst: cur_raw,
                ptr,
                size,
                ordering: AtomicOrdering::Relaxed,
            },
            span,
        )?;
        let loop_bb = self.lfunc.add_block(None, span)?;
        let done_bb = self.lfunc.add_block(None, span)?;
        self.lfunc.set_terminator(bb, LirTerm::Jump(loop_bb));

        let old_masked = self.mask_subwidth(loop_bb, cur_raw, orig_bits, width, span)?;
        let next_val = match op {
            AtomicRmwOp::Xchg => val_masked,
            AtomicRmwOp::Add | AtomicRmwOp::Sub => {
                let bin_op = if op == AtomicRmwOp::Add {
                    IntBinOp::Add
                } else {
                    IntBinOp::Sub
                };
                let raw = self.lfunc.add_vreg(ty, RegRole::General)?;
                self.emit(
                    loop_bb,
                    LirInstKind::IntBin {
                        op: bin_op,
                        width,
                        dst: raw,
                        lhs: old_masked,
                        rhs: val_masked,
                    },
                    span,
                )?;
                self.mask_subwidth(loop_bb, raw, orig_bits, width, span)?
            }
            AtomicRmwOp::And | AtomicRmwOp::Or | AtomicRmwOp::Xor => {
                let bin_op = match op {
                    AtomicRmwOp::And => IntBinOp::And,
                    AtomicRmwOp::Or => IntBinOp::Or,
                    _ => IntBinOp::Xor,
                };
                let out = self.lfunc.add_vreg(ty, RegRole::General)?;
                self.emit(
                    loop_bb,
                    LirInstKind::IntBin {
                        op: bin_op,
                        width,
                        dst: out,
                        lhs: old_masked,
                        rhs: val_masked,
                    },
                    span,
                )?;
                out
            }
            AtomicRmwOp::Nand => {
                let anded = self.lfunc.add_vreg(ty, RegRole::General)?;
                let inverted = self.lfunc.add_vreg(ty, RegRole::General)?;
                self.emit(
                    loop_bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::And,
                        width,
                        dst: anded,
                        lhs: old_masked,
                        rhs: val_masked,
                    },
                    span,
                )?;
                self.emit(
                    loop_bb,
                    LirInstKind::IntUnary {
                        op: IntUnOp::Not,
                        width,
                        dst: inverted,
                        src: anded,
                    },
                    span,
                )?;
                self.mask_subwidth(loop_bb, inverted, orig_bits, width, span)?
            }
            AtomicRmwOp::SMax | AtomicRmwOp::SMin | AtomicRmwOp::UMax | AtomicRmwOp::UMin => {
                let signed = matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin);
                let pred = match op {
                    AtomicRmwOp::SMax => IntPred::SGe,
                    AtomicRmwOp::SMin => IntPred::SLe,
                    AtomicRmwOp::UMax => IntPred::UGe,
                    _ => IntPred::ULe,
                };
                let (cmp_lhs, cmp_rhs) = if signed {
                    (
                        self.sext_subwidth(loop_bb, old_masked, orig_bits, width, span)?,
                        self.sext_subwidth(loop_bb, val_masked, orig_bits, width, span)?,
                    )
                } else {
                    (old_masked, val_masked)
                };
                let take_old = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                let out = self.lfunc.add_vreg(ty, RegRole::General)?;
                self.emit(
                    loop_bb,
                    LirInstKind::IntCmp {
                        pred,
                        width,
                        dst: take_old,
                        lhs: cmp_lhs,
                        rhs: cmp_rhs,
                    },
                    span,
                )?;
                self.emit(
                    loop_bb,
                    LirInstKind::Select {
                        dst: out,
                        cond: take_old,
                        then_val: old_masked,
                        else_val: val_masked,
                    },
                    span,
                )?;
                out
            }
        };

        let cas_old = self.lfunc.add_vreg(ty, RegRole::General)?;
        let cas_ok = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        self.emit(
            loop_bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: cas_old,
                ok_dst: cas_ok,
                ptr,
                expected: cur_raw,
                desired: next_val,
                size,
                success: ordering,
                failure: AtomicOrdering::Relaxed,
            },
            span,
        )?;
        self.emit(
            loop_bb,
            LirInstKind::Move {
                dst: cur_raw,
                src: cas_old,
            },
            span,
        )?;
        self.lfunc.set_terminator(
            loop_bb,
            LirTerm::CondBranch {
                cond: cas_ok,
                then_bb: done_bb,
                else_bb: loop_bb,
            },
        );
        self.emit(
            done_bb,
            LirInstKind::Move {
                dst,
                src: old_masked,
            },
            span,
        )?;
        Ok(done_bb)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "expands sub-width atomic_cmpxchg into an exact-width CAS loop"
    )]
    fn lower_subwidth_atomic_cmpxchg(
        &mut self,
        bb: LirBlockId,
        res_slot: FrameSlotId,
        ok_off: i32,
        ptr: VReg,
        expected: VReg,
        desired: VReg,
        orig_bits: u8,
        width: IntWidth,
        success: AtomicOrdering,
        failure: AtomicOrdering,
        span: Span,
    ) -> Result<LirBlockId> {
        let ty = width.to_lir_type();
        let size = ty.mem_size();
        let exp_masked = self.mask_subwidth(bb, expected, orig_bits, width, span)?;
        let des_masked = self.mask_subwidth(bb, desired, orig_bits, width, span)?;
        let cur_raw = self.lfunc.add_vreg(ty, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::AtomicLoad {
                dst: cur_raw,
                ptr,
                size,
                ordering: failure,
            },
            span,
        )?;

        let loop_bb = self.lfunc.add_block(None, span)?;
        let try_cas_bb = self.lfunc.add_block(None, span)?;
        let done_bb = self.lfunc.add_block(None, span)?;
        self.lfunc.set_terminator(bb, LirTerm::Jump(loop_bb));

        let old_masked = self.mask_subwidth(loop_bb, cur_raw, orig_bits, width, span)?;
        let eq = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        self.emit(
            loop_bb,
            LirInstKind::IntCmp {
                pred: IntPred::Eq,
                width,
                dst: eq,
                lhs: old_masked,
                rhs: exp_masked,
            },
            span,
        )?;
        self.lfunc.set_terminator(
            loop_bb,
            LirTerm::CondBranch {
                cond: eq,
                then_bb: try_cas_bb,
                else_bb: done_bb,
            },
        );

        let cas_old = self.lfunc.add_vreg(ty, RegRole::General)?;
        let cas_ok = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        self.emit(
            try_cas_bb,
            LirInstKind::AtomicCmpXchg {
                old_dst: cas_old,
                ok_dst: cas_ok,
                ptr,
                expected: cur_raw,
                desired: des_masked,
                size,
                success,
                failure,
            },
            span,
        )?;
        self.emit(
            try_cas_bb,
            LirInstKind::Move {
                dst: cur_raw,
                src: cas_old,
            },
            span,
        )?;
        self.lfunc.set_terminator(
            try_cas_bb,
            LirTerm::CondBranch {
                cond: cas_ok,
                then_bb: done_bb,
                else_bb: loop_bb,
            },
        );

        self.emit(
            done_bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: res_slot,
                    offset: 0,
                },
                val: old_masked,
                size,
                volatile: false,
            },
            span,
        )?;
        self.emit(
            done_bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: res_slot,
                    offset: ok_off,
                },
                val: eq,
                size: MemSize::B1,
                volatile: false,
            },
            span,
        )?;
        Ok(done_bb)
    }

    fn agg_elem_offset(&self, agg_ty: MirTypeId, index: usize) -> i32 {
        let off = match self.mir.ty(agg_ty) {
            MirType::Array { elem, .. } => {
                let sz = self.dl.size_of(self.mir, *elem);
                let align = self.dl.align_of(self.mir, *elem);
                stratum_mir::align_up(sz, align) * (index as u64)
            }
            _ => self.dl.field_offset(self.mir, agg_ty, index).unwrap_or(0),
        };
        i32::try_from(off).unwrap_or(0)
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "cast lowering exhaustively handles every MIR CastOp variant"
    )]
    pub(crate) fn lower_cast(
        &mut self,
        bb: LirBlockId,
        op: CastOp,
        src: VReg,
        from_ty: MirTypeId,
        dst: VReg,
        to_ty: MirTypeId,
        span: Span,
    ) -> Result<()> {
        match op {
            CastOp::Trunc => {
                let (fb, tb) = (
                    int_bits_of_mir(self.mir, from_ty),
                    int_bits_of_mir(self.mir, to_ty),
                );
                let fw = legalize_int_bits(fb)?;
                let tw = legalize_int_bits(tb)?;
                let narrowed = if fw > tw {
                    let tmp = self.lfunc.add_vreg(tw.to_lir_type(), RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::IntTrunc {
                            from: fw,
                            to: tw,
                            dst: tmp,
                            src,
                        },
                        span,
                    )?;
                    tmp
                } else {
                    src
                };
                let masked = self.mask_subwidth(bb, narrowed, tb.bits(), tw, span)?;
                self.emit(bb, LirInstKind::Move { dst, src: masked }, span)?;
            }
            CastOp::ZExt | CastOp::SExt => {
                let (fb, tb) = (
                    int_bits_of_mir(self.mir, from_ty),
                    int_bits_of_mir(self.mir, to_ty),
                );
                let fw = legalize_int_bits(fb)?;
                let tw = legalize_int_bits(tb)?;
                let signed = op == CastOp::SExt;
                let adj = if signed {
                    self.sext_subwidth(bb, src, fb.bits(), fw, span)?
                } else {
                    self.mask_subwidth(bb, src, fb.bits(), fw, span)?
                };
                let extended = if tw > fw {
                    let tmp = self.lfunc.add_vreg(tw.to_lir_type(), RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::IntExtend {
                            signed,
                            from: fw,
                            to: tw,
                            dst: tmp,
                            src: adj,
                        },
                        span,
                    )?;
                    tmp
                } else {
                    adj
                };
                let final_v = self.mask_subwidth(bb, extended, tb.bits(), tw, span)?;
                self.emit(bb, LirInstKind::Move { dst, src: final_v }, span)?;
            }
            CastOp::FpTrunc | CastOp::FpExt => {
                let from = self
                    .lfunc
                    .vreg(src)
                    .ty
                    .as_float_kind()
                    .unwrap_or(LirFloatKind::F64);
                let to = self
                    .lfunc
                    .vreg(dst)
                    .ty
                    .as_float_kind()
                    .unwrap_or(LirFloatKind::F64);
                self.emit(bb, LirInstKind::FloatCast { from, to, dst, src }, span)?;
            }
            CastOp::SiToFp | CastOp::UiToFp => {
                let fb = int_bits_of_mir(self.mir, from_ty);
                let fw = legalize_int_bits(fb)?;
                let signed = op == CastOp::SiToFp;
                let adj = if signed {
                    self.sext_subwidth(bb, src, fb.bits(), fw, span)?
                } else {
                    self.mask_subwidth(bb, src, fb.bits(), fw, span)?
                };
                let to = self
                    .lfunc
                    .vreg(dst)
                    .ty
                    .as_float_kind()
                    .unwrap_or(LirFloatKind::F64);
                self.emit(
                    bb,
                    LirInstKind::IntToFloat {
                        signed,
                        from: fw,
                        to,
                        dst,
                        src: adj,
                    },
                    span,
                )?;
            }
            CastOp::FpToSi | CastOp::FpToUi => {
                let tb = int_bits_of_mir(self.mir, to_ty);
                let tw = legalize_int_bits(tb)?;
                let from = self
                    .lfunc
                    .vreg(src)
                    .ty
                    .as_float_kind()
                    .unwrap_or(LirFloatKind::F64);
                let signed = op == CastOp::FpToSi;
                let raw = if tb.bits() < tw.bits() {
                    self.lfunc.add_vreg(tw.to_lir_type(), RegRole::General)?
                } else {
                    dst
                };
                self.emit(
                    bb,
                    LirInstKind::FloatToInt {
                        signed,
                        from,
                        to: tw,
                        dst: raw,
                        src,
                    },
                    span,
                )?;
                if tb.bits() < tw.bits() {
                    let masked = self.mask_subwidth(bb, raw, tb.bits(), tw, span)?;
                    self.emit(bb, LirInstKind::Move { dst, src: masked }, span)?;
                }
            }
            CastOp::PtrToInt => {
                let tb = int_bits_of_mir(self.mir, to_ty);
                let tw = legalize_int_bits(tb)?;
                let pw = self.target.ptr_int_width();
                let as_pint = self.lfunc.add_vreg(pw.to_lir_type(), RegRole::General)?;
                self.emit(bb, LirInstKind::BitCast { dst: as_pint, src }, span)?;
                let converted = match tw.cmp(&pw) {
                    core::cmp::Ordering::Equal => as_pint,
                    core::cmp::Ordering::Less => {
                        let narrowed = self.lfunc.add_vreg(tw.to_lir_type(), RegRole::General)?;
                        self.emit(
                            bb,
                            LirInstKind::IntTrunc {
                                from: pw,
                                to: tw,
                                dst: narrowed,
                                src: as_pint,
                            },
                            span,
                        )?;
                        narrowed
                    }
                    core::cmp::Ordering::Greater => {
                        let widened = self.lfunc.add_vreg(tw.to_lir_type(), RegRole::General)?;
                        self.emit(
                            bb,
                            LirInstKind::IntExtend {
                                signed: false,
                                from: pw,
                                to: tw,
                                dst: widened,
                                src: as_pint,
                            },
                            span,
                        )?;
                        widened
                    }
                };
                let masked = self.mask_subwidth(bb, converted, tb.bits(), tw, span)?;
                self.emit(bb, LirInstKind::Move { dst, src: masked }, span)?;
            }
            CastOp::IntToPtr => {
                let fw = self
                    .lfunc
                    .vreg(src)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I64);
                let pw = self.target.ptr_int_width();
                let pint_v = match fw.cmp(&pw) {
                    core::cmp::Ordering::Equal => src,
                    core::cmp::Ordering::Less => {
                        let widened = self.lfunc.add_vreg(pw.to_lir_type(), RegRole::General)?;
                        self.emit(
                            bb,
                            LirInstKind::IntExtend {
                                signed: false,
                                from: fw,
                                to: pw,
                                dst: widened,
                                src,
                            },
                            span,
                        )?;
                        widened
                    }
                    core::cmp::Ordering::Greater => {
                        let narrowed = self.lfunc.add_vreg(pw.to_lir_type(), RegRole::General)?;
                        self.emit(
                            bb,
                            LirInstKind::IntTrunc {
                                from: fw,
                                to: pw,
                                dst: narrowed,
                                src,
                            },
                            span,
                        )?;
                        narrowed
                    }
                };
                self.emit(bb, LirInstKind::BitCast { dst, src: pint_v }, span)?;
            }
            CastOp::BitCast => {
                if self.lfunc.vreg(src).ty == self.lfunc.vreg(dst).ty {
                    self.emit(bb, LirInstKind::Move { dst, src }, span)?;
                } else {
                    self.emit(bb, LirInstKind::BitCast { dst, src }, span)?;
                }
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        clippy::indexing_slicing,
        reason = "handles all built-in MIR intrinsics; verified MIR guarantees argument counts and operand types"
    )]
    fn lower_intrinsic(
        &mut self,
        bb: LirBlockId,
        intrinsic: Intrinsic,
        args: &[ValueId],
        res_id: Option<ValueId>,
        span: Span,
    ) -> Result<()> {
        let rid = res_id.unwrap_or(ValueId::from_raw(0));
        match intrinsic {
            Intrinsic::MemCopy { volatile } | Intrinsic::MemMove { volatile } => {
                let dst = self.scalar(args[0]);
                let src = self.scalar(args[1]);
                let len_raw = self.scalar(args[2]);
                let len = self.convert_to_ptr_int(bb, len_raw, false, span)?;
                let kind = if matches!(intrinsic, Intrinsic::MemCopy { .. }) {
                    LirInstKind::MemCopy {
                        dst,
                        src,
                        len,
                        volatile,
                    }
                } else {
                    LirInstKind::MemMove {
                        dst,
                        src,
                        len,
                        volatile,
                    }
                };
                self.emit(bb, kind, span)?;
            }
            Intrinsic::MemSet { volatile } => {
                let dst = self.scalar(args[0]);
                let byte = self.scalar(args[1]);
                let len_raw = self.scalar(args[2]);
                let len = self.convert_to_ptr_int(bb, len_raw, false, span)?;
                self.emit(
                    bb,
                    LirInstKind::MemSet {
                        dst,
                        byte,
                        len,
                        volatile,
                    },
                    span,
                )?;
            }
            Intrinsic::BitFieldLoad {
                record_ty,
                field,
                volatile,
            } => {
                let base_ptr = self.scalar(args[0]);
                let dst = self.scalar(rid);
                for bf in self
                    .dl
                    .bitfield_layout(self.mir, record_ty, field)
                    .as_slice()
                {
                    self.emit_bitfield_load(bb, base_ptr, *bf, dst, volatile, span)?;
                }
            }
            Intrinsic::BitFieldStore {
                record_ty,
                field,
                volatile,
            } => {
                let base_ptr = self.scalar(args[0]);
                let val = self.scalar(args[1]);
                for bf in self
                    .dl
                    .bitfield_layout(self.mir, record_ty, field)
                    .as_slice()
                {
                    self.emit_bitfield_store(bb, base_ptr, *bf, val, volatile, span)?;
                }
            }
            Intrinsic::Clz
            | Intrinsic::Ctz
            | Intrinsic::Popcnt
            | Intrinsic::Bswap
            | Intrinsic::BitReverse
            | Intrinsic::Rotl
            | Intrinsic::Rotr
            | Intrinsic::FAbs
            | Intrinsic::FSqrt
            | Intrinsic::FMin
            | Intrinsic::FMax
            | Intrinsic::Fma
            | Intrinsic::FFloor
            | Intrinsic::FCeil
            | Intrinsic::FTrunc
            | Intrinsic::FRound => {
                let first_ty = self.mfunc.value_ty(args[0]);
                match *self.mir.ty(first_ty) {
                    MirType::Vector { .. } => {
                        let (dst_slot, vec_ty) = self.agg(rid);
                        self.lower_vec_intrinsic(bb, intrinsic, args, dst_slot, vec_ty, span)?;
                    }
                    MirType::Int(bits) if bits.bits() > 64 => {
                        let arg_reprs: Vec<ValRepr> =
                            args.iter().map(|&a| self.val_repr(a)).collect();
                        let dst_repr = self.val_repr(rid);
                        let rty = self.mfunc.value_ty(rid);
                        self.lower_wide_int_intrinsic(
                            bb,
                            intrinsic,
                            bits.bits(),
                            &arg_reprs,
                            dst_repr,
                            rty,
                            span,
                        )?;
                    }
                    MirType::Float(FloatKind::F128) => {
                        let arg_reprs: Vec<ValRepr> =
                            args.iter().map(|&a| self.val_repr(a)).collect();
                        let (dst_slot, _) = self.agg(rid);
                        self.lower_f128_intrinsic(bb, intrinsic, &arg_reprs, dst_slot, span)?;
                    }
                    _ => {
                        let dst = self.scalar(rid);
                        let sargs: Vec<VReg> = args.iter().map(|&a| self.scalar(a)).collect();
                        self.lower_scalar_math_intrinsic(
                            bb, intrinsic, first_ty, &sargs, dst, span,
                        )?;
                    }
                }
            }
            Intrinsic::SAddOverflow
            | Intrinsic::UAddOverflow
            | Intrinsic::SSubOverflow
            | Intrinsic::USubOverflow
            | Intrinsic::SMulOverflow
            | Intrinsic::UMulOverflow => {
                let (res_slot, res_ty) = self.agg(rid);
                let orig_bits = int_bits_of_mir(self.mir, self.mfunc.value_ty(args[0])).bits();
                if orig_bits > 64 {
                    let arg_reprs: Vec<ValRepr> = args.iter().map(|&a| self.val_repr(a)).collect();
                    self.lower_wide_int_intrinsic(
                        bb,
                        intrinsic,
                        orig_bits,
                        &arg_reprs,
                        ValRepr::Slot(res_slot),
                        res_ty,
                        span,
                    )?;
                } else {
                    let lhs = self.scalar(args[0]);
                    let rhs = self.scalar(args[1]);
                    self.lower_overflow_intrinsic(
                        bb, intrinsic, orig_bits, lhs, rhs, res_slot, res_ty, span,
                    )?;
                }
            }
            Intrinsic::VaStart | Intrinsic::VaArg { .. } | Intrinsic::VaEnd | Intrinsic::VaCopy => {
                self.lower_va_intrinsic(bb, intrinsic, args, res_id, span)?;
            }
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        clippy::indexing_slicing,
        reason = "handles all scalar bit-manipulation and float math intrinsics for <=64-bit ints and f32/f64"
    )]
    pub(crate) fn lower_scalar_math_intrinsic(
        &mut self,
        bb: LirBlockId,
        intrinsic: Intrinsic,
        operand_ty: MirTypeId,
        args: &[VReg],
        dst: VReg,
        span: Span,
    ) -> Result<()> {
        match intrinsic {
            Intrinsic::Clz
            | Intrinsic::Ctz
            | Intrinsic::Popcnt
            | Intrinsic::Bswap
            | Intrinsic::BitReverse => {
                let src = args[0];
                let ty = self.lfunc.vreg(dst).ty;
                let width = ty.as_int_width().unwrap_or(IntWidth::I64);
                let orig_bits = int_bits_of_mir(self.mir, operand_ty).bits();
                let op = match intrinsic {
                    Intrinsic::Clz => IntUnOp::Clz,
                    Intrinsic::Ctz => IntUnOp::Ctz,
                    Intrinsic::Popcnt => IntUnOp::Popcnt,
                    Intrinsic::Bswap => IntUnOp::Bswap,
                    _ => IntUnOp::BitReverse,
                };
                if orig_bits < width.bits() {
                    let extra = u64::from(width.bits() - orig_bits);
                    match intrinsic {
                        Intrinsic::Popcnt => {
                            let clean = self.mask_subwidth(bb, src, orig_bits, width, span)?;
                            self.emit(
                                bb,
                                LirInstKind::IntUnary {
                                    op,
                                    width,
                                    dst,
                                    src: clean,
                                },
                                span,
                            )?;
                        }
                        Intrinsic::Clz => {
                            let clean = self.mask_subwidth(bb, src, orig_bits, width, span)?;
                            let raw = self.lfunc.add_vreg(ty, RegRole::General)?;
                            let bias = self.const_int(bb, ty, extra, span)?;
                            self.emit(
                                bb,
                                LirInstKind::IntUnary {
                                    op,
                                    width,
                                    dst: raw,
                                    src: clean,
                                },
                                span,
                            )?;
                            self.emit(
                                bb,
                                LirInstKind::IntBin {
                                    op: IntBinOp::Sub,
                                    width,
                                    dst,
                                    lhs: raw,
                                    rhs: bias,
                                },
                                span,
                            )?;
                        }
                        Intrinsic::Ctz => {
                            let clean = self.mask_subwidth(bb, src, orig_bits, width, span)?;
                            let sentinel = self.const_int(bb, ty, 1_u64 << orig_bits, span)?;
                            let guarded = self.lfunc.add_vreg(ty, RegRole::General)?;
                            self.emit(
                                bb,
                                LirInstKind::IntBin {
                                    op: IntBinOp::Or,
                                    width,
                                    dst: guarded,
                                    lhs: clean,
                                    rhs: sentinel,
                                },
                                span,
                            )?;
                            self.emit(
                                bb,
                                LirInstKind::IntUnary {
                                    op,
                                    width,
                                    dst,
                                    src: guarded,
                                },
                                span,
                            )?;
                        }
                        _ => {
                            let rev = self.lfunc.add_vreg(ty, RegRole::General)?;
                            let sh = self.const_int(bb, ty, extra, span)?;
                            self.emit(
                                bb,
                                LirInstKind::IntUnary {
                                    op,
                                    width,
                                    dst: rev,
                                    src,
                                },
                                span,
                            )?;
                            self.emit(
                                bb,
                                LirInstKind::IntBin {
                                    op: IntBinOp::LShr,
                                    width,
                                    dst,
                                    lhs: rev,
                                    rhs: sh,
                                },
                                span,
                            )?;
                        }
                    }
                } else {
                    self.emit(
                        bb,
                        LirInstKind::IntUnary {
                            op,
                            width,
                            dst,
                            src,
                        },
                        span,
                    )?;
                }
            }
            Intrinsic::Rotl | Intrinsic::Rotr => {
                let x = args[0];
                let r = args[1];
                let ty = self.lfunc.vreg(dst).ty;
                let width = ty.as_int_width().unwrap_or(IntWidth::I64);
                let orig_bits = int_bits_of_mir(self.mir, operand_ty).bits();
                let (op1, op2) = if matches!(intrinsic, Intrinsic::Rotl) {
                    (IntBinOp::Shl, IntBinOp::LShr)
                } else {
                    (IntBinOp::LShr, IntBinOp::Shl)
                };
                if orig_bits < width.bits() {
                    let clean_x = self.mask_subwidth(bb, x, orig_bits, width, span)?;
                    let clean_r = self.mask_subwidth(bb, r, orig_bits, width, span)?;
                    let bits_c = self.const_int(bb, ty, u64::from(orig_bits), span)?;
                    let amt = self.lfunc.add_vreg(ty, RegRole::General)?;
                    let inv = self.lfunc.add_vreg(ty, RegRole::General)?;
                    let p1 = self.lfunc.add_vreg(ty, RegRole::General)?;
                    let p2 = self.lfunc.add_vreg(ty, RegRole::General)?;
                    let comb = self.lfunc.add_vreg(ty, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::URem,
                            width,
                            dst: amt,
                            lhs: clean_r,
                            rhs: bits_c,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::Sub,
                            width,
                            dst: inv,
                            lhs: bits_c,
                            rhs: amt,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: op1,
                            width,
                            dst: p1,
                            lhs: clean_x,
                            rhs: amt,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: op2,
                            width,
                            dst: p2,
                            lhs: clean_x,
                            rhs: inv,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::Or,
                            width,
                            dst: comb,
                            lhs: p1,
                            rhs: p2,
                        },
                        span,
                    )?;
                    let masked = self.mask_subwidth(bb, comb, orig_bits, width, span)?;
                    self.emit(bb, LirInstKind::Move { dst, src: masked }, span)?;
                } else {
                    let bits_c = self.const_int(bb, ty, u64::from(width.bits()), span)?;
                    let mask_c = self.const_int(bb, ty, u64::from(width.bits() - 1), span)?;
                    let amt = self.lfunc.add_vreg(ty, RegRole::General)?;
                    let inv = self.lfunc.add_vreg(ty, RegRole::General)?;
                    let inv_m = self.lfunc.add_vreg(ty, RegRole::General)?;
                    let p1 = self.lfunc.add_vreg(ty, RegRole::General)?;
                    let p2 = self.lfunc.add_vreg(ty, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::And,
                            width,
                            dst: amt,
                            lhs: r,
                            rhs: mask_c,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::Sub,
                            width,
                            dst: inv,
                            lhs: bits_c,
                            rhs: amt,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::And,
                            width,
                            dst: inv_m,
                            lhs: inv,
                            rhs: mask_c,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: op1,
                            width,
                            dst: p1,
                            lhs: x,
                            rhs: amt,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: op2,
                            width,
                            dst: p2,
                            lhs: x,
                            rhs: inv_m,
                        },
                        span,
                    )?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::Or,
                            width,
                            dst,
                            lhs: p1,
                            rhs: p2,
                        },
                        span,
                    )?;
                }
            }
            Intrinsic::FAbs | Intrinsic::FSqrt => {
                let src = args[0];
                let kind = self
                    .lfunc
                    .vreg(dst)
                    .ty
                    .as_float_kind()
                    .unwrap_or(LirFloatKind::F64);
                let op = if matches!(intrinsic, Intrinsic::FAbs) {
                    FloatUnOp::FAbs
                } else {
                    FloatUnOp::FSqrt
                };
                self.emit(bb, LirInstKind::FloatUnary { op, kind, dst, src }, span)?;
            }
            Intrinsic::FMin | Intrinsic::FMax => {
                let lhs = args[0];
                let rhs = args[1];
                let kind = self
                    .lfunc
                    .vreg(dst)
                    .ty
                    .as_float_kind()
                    .unwrap_or(LirFloatKind::F64);
                let op = if matches!(intrinsic, Intrinsic::FMin) {
                    FloatBinOp::FMin
                } else {
                    FloatBinOp::FMax
                };
                self.emit(
                    bb,
                    LirInstKind::FloatBin {
                        op,
                        kind,
                        dst,
                        lhs,
                        rhs,
                    },
                    span,
                )?;
            }
            Intrinsic::Fma
            | Intrinsic::FFloor
            | Intrinsic::FCeil
            | Intrinsic::FTrunc
            | Intrinsic::FRound => {
                let kind = self
                    .lfunc
                    .vreg(dst)
                    .ty
                    .as_float_kind()
                    .unwrap_or(LirFloatKind::F64);
                let is_f32 = kind == LirFloatKind::F32;
                let hk = match intrinsic {
                    Intrinsic::Fma => {
                        if is_f32 {
                            HelperKind::FmaF32
                        } else {
                            HelperKind::FmaF64
                        }
                    }
                    Intrinsic::FFloor => {
                        if is_f32 {
                            HelperKind::FFloorF32
                        } else {
                            HelperKind::FFloorF64
                        }
                    }
                    Intrinsic::FCeil => {
                        if is_f32 {
                            HelperKind::FCeilF32
                        } else {
                            HelperKind::FCeilF64
                        }
                    }
                    Intrinsic::FTrunc => {
                        if is_f32 {
                            HelperKind::FTruncF32
                        } else {
                            HelperKind::FTruncF64
                        }
                    }
                    _ => {
                        if is_f32 {
                            HelperKind::FRoundF32
                        } else {
                            HelperKind::FRoundF64
                        }
                    }
                };
                if matches!(intrinsic, Intrinsic::Fma) {
                    self.emit_helper_call(bb, hk, &[args[0], args[1], args[2]], Some(dst), span)?;
                } else {
                    self.emit_helper_call(bb, hk, &[args[0]], Some(dst), span)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "overflow lowering expands all signed/unsigned add/sub/mul overflow intrinsics"
    )]
    fn lower_overflow_intrinsic(
        &mut self,
        bb: LirBlockId,
        intrinsic: Intrinsic,
        orig_bits: u8,
        lhs: VReg,
        rhs: VReg,
        res_slot: FrameSlotId,
        res_ty: MirTypeId,
        span: Span,
    ) -> Result<()> {
        let ty = self.lfunc.vreg(lhs).ty;
        let width = ty.as_int_width().unwrap_or(IntWidth::I64);
        let is_subwidth = orig_bits < width.bits();
        let is_signed = matches!(
            intrinsic,
            Intrinsic::SAddOverflow | Intrinsic::SSubOverflow | Intrinsic::SMulOverflow
        );
        let al = if is_signed {
            self.sext_subwidth(bb, lhs, orig_bits, width, span)?
        } else {
            self.mask_subwidth(bb, lhs, orig_bits, width, span)?
        };
        let ar = if is_signed {
            self.sext_subwidth(bb, rhs, orig_bits, width, span)?
        } else {
            self.mask_subwidth(bb, rhs, orig_bits, width, span)?
        };
        let raw_res = self.lfunc.add_vreg(ty, RegRole::General)?;
        let ovf = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        let bin_op = match intrinsic {
            Intrinsic::SAddOverflow | Intrinsic::UAddOverflow => IntBinOp::Add,
            Intrinsic::SSubOverflow | Intrinsic::USubOverflow => IntBinOp::Sub,
            _ => IntBinOp::Mul,
        };
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: bin_op,
                width,
                dst: raw_res,
                lhs: al,
                rhs: ar,
            },
            span,
        )?;
        let val_res = self.mask_subwidth(bb, raw_res, orig_bits, width, span)?;
        match intrinsic {
            Intrinsic::UAddOverflow => {
                if is_subwidth {
                    // `al, ar < 2^orig_bits <= 2^(width-1)` so `al + ar` never wraps in `width` bits.
                    self.emit(
                        bb,
                        LirInstKind::IntCmp {
                            pred: IntPred::Ne,
                            width,
                            dst: ovf,
                            lhs: raw_res,
                            rhs: val_res,
                        },
                        span,
                    )?;
                } else {
                    self.emit(
                        bb,
                        LirInstKind::IntCmp {
                            pred: IntPred::ULt,
                            width,
                            dst: ovf,
                            lhs: val_res,
                            rhs: al,
                        },
                        span,
                    )?;
                }
            }
            Intrinsic::USubOverflow => {
                self.emit(
                    bb,
                    LirInstKind::IntCmp {
                        pred: IntPred::ULt,
                        width,
                        dst: ovf,
                        lhs: al,
                        rhs: ar,
                    },
                    span,
                )?;
            }
            Intrinsic::SAddOverflow | Intrinsic::SSubOverflow if is_subwidth => {
                // `al, ar` are sign-extended from `orig_bits < width.bits()`, so `al ± ar`
                // fits in signed `width` bits without wrapping; overflow occurs iff re-sign-extending
                // the wrapped `orig_bits` result differs from `raw_res`.
                let reext = self.sext_subwidth(bb, val_res, orig_bits, width, span)?;
                self.emit(
                    bb,
                    LirInstKind::IntCmp {
                        pred: IntPred::Ne,
                        width,
                        dst: ovf,
                        lhs: reext,
                        rhs: raw_res,
                    },
                    span,
                )?;
            }
            Intrinsic::SAddOverflow => {
                // Overflow iff ((res ^ lhs) & (res ^ rhs)) < 0
                let x1 = self.lfunc.add_vreg(ty, RegRole::General)?;
                let x2 = self.lfunc.add_vreg(ty, RegRole::General)?;
                let both = self.lfunc.add_vreg(ty, RegRole::General)?;
                let zero = self.const_int(bb, ty, 0, span)?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::Xor,
                        width,
                        dst: x1,
                        lhs: val_res,
                        rhs: al,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::Xor,
                        width,
                        dst: x2,
                        lhs: val_res,
                        rhs: ar,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::And,
                        width,
                        dst: both,
                        lhs: x1,
                        rhs: x2,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::IntCmp {
                        pred: IntPred::SLt,
                        width,
                        dst: ovf,
                        lhs: both,
                        rhs: zero,
                    },
                    span,
                )?;
            }
            Intrinsic::SSubOverflow => {
                // Overflow iff ((lhs ^ rhs) & (lhs ^ res)) < 0
                let x1 = self.lfunc.add_vreg(ty, RegRole::General)?;
                let x2 = self.lfunc.add_vreg(ty, RegRole::General)?;
                let both = self.lfunc.add_vreg(ty, RegRole::General)?;
                let zero = self.const_int(bb, ty, 0, span)?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::Xor,
                        width,
                        dst: x1,
                        lhs: al,
                        rhs: ar,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::Xor,
                        width,
                        dst: x2,
                        lhs: al,
                        rhs: val_res,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::And,
                        width,
                        dst: both,
                        lhs: x1,
                        rhs: x2,
                    },
                    span,
                )?;
                self.emit(
                    bb,
                    LirInstKind::IntCmp {
                        pred: IntPred::SLt,
                        width,
                        dst: ovf,
                        lhs: both,
                        rhs: zero,
                    },
                    span,
                )?;
            }
            _ => {
                if width == IntWidth::I64 {
                    self.emit_subwidth_i64_mul_overflow(
                        bb, al, ar, raw_res, val_res, orig_bits, is_signed, ovf, span,
                    )?;
                } else {
                    let l64 = self.extend_to_i64(bb, al, is_signed, span)?;
                    let r64 = self.extend_to_i64(bb, ar, is_signed, span)?;
                    let wide = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
                    self.emit(
                        bb,
                        LirInstKind::IntBin {
                            op: IntBinOp::Mul,
                            width: IntWidth::I64,
                            dst: wide,
                            lhs: l64,
                            rhs: r64,
                        },
                        span,
                    )?;
                    let val_for_ext = if is_signed {
                        self.sext_subwidth(bb, val_res, orig_bits, width, span)?
                    } else {
                        val_res
                    };
                    let reext = self.extend_to_i64(bb, val_for_ext, is_signed, span)?;
                    self.emit(
                        bb,
                        LirInstKind::IntCmp {
                            pred: IntPred::Ne,
                            width: IntWidth::I64,
                            dst: ovf,
                            lhs: wide,
                            rhs: reext,
                        },
                        span,
                    )?;
                }
            }
        }
        let ok_off =
            i32::try_from(self.dl.field_offset(self.mir, res_ty, 1).unwrap_or(0)).unwrap_or(0);
        self.emit(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: res_slot,
                    offset: 0,
                },
                val: val_res,
                size: ty.mem_size(),
                volatile: false,
            },
            span,
        )?;
        self.emit(
            bb,
            LirInstKind::Store {
                addr: AddrMode::FrameOffset {
                    slot: res_slot,
                    offset: ok_off,
                },
                val: ovf,
                size: MemSize::B1,
                volatile: false,
            },
            span,
        )?;
        Ok(())
    }

    /// Emits an exact 128-bit high-half overflow check for `33..=63`-bit signed or unsigned
    /// multiply-with-overflow intrinsics legalized to `IntWidth::I64`.
    #[expect(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        reason = "exact 32x32-split 128-bit product check for 33..=63-bit multiply overflow"
    )]
    fn emit_subwidth_i64_mul_overflow(
        &mut self,
        bb: LirBlockId,
        al: VReg,
        ar: VReg,
        raw_res: VReg,
        val_res: VReg,
        orig_bits: u8,
        is_signed: bool,
        ovf: VReg,
        span: Span,
    ) -> Result<()> {
        let mask32 = self.const_int(bb, LirType::I64, 0xffff_ffff, span)?;
        let sh32 = self.const_int(bb, LirType::I64, 32, span)?;
        let a_lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let a_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let b_lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let b_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p0 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p1 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p2 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p3 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p0_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p1_lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p1_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p2_lo = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let p2_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let mid0 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let mid = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let mid_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let hi0 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let hi1 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
        let u_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;

        for (op, dst, lhs, rhs) in [
            (IntBinOp::And, a_lo, al, mask32),
            (IntBinOp::LShr, a_hi, al, sh32),
            (IntBinOp::And, b_lo, ar, mask32),
            (IntBinOp::LShr, b_hi, ar, sh32),
            (IntBinOp::Mul, p0, a_lo, b_lo),
            (IntBinOp::Mul, p1, a_lo, b_hi),
            (IntBinOp::Mul, p2, a_hi, b_lo),
            (IntBinOp::Mul, p3, a_hi, b_hi),
            (IntBinOp::LShr, p0_hi, p0, sh32),
            (IntBinOp::And, p1_lo, p1, mask32),
            (IntBinOp::LShr, p1_hi, p1, sh32),
            (IntBinOp::And, p2_lo, p2, mask32),
            (IntBinOp::LShr, p2_hi, p2, sh32),
            (IntBinOp::Add, mid0, p0_hi, p1_lo),
            (IntBinOp::Add, mid, mid0, p2_lo),
            (IntBinOp::LShr, mid_hi, mid, sh32),
            (IntBinOp::Add, hi0, p3, p1_hi),
            (IntBinOp::Add, hi1, hi0, p2_hi),
            (IntBinOp::Add, u_hi, hi1, mid_hi),
        ] {
            self.emit(
                bb,
                LirInstKind::IntBin {
                    op,
                    width: IntWidth::I64,
                    dst,
                    lhs,
                    rhs,
                },
                span,
            )?;
        }

        let lo_bad = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        let hi_bad = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
        if is_signed {
            let sh63 = self.const_int(bb, LirType::I64, 63, span)?;
            let a_neg = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            let b_neg = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            let corr_a = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            let corr_b = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            let s_hi0 = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            let s_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            let reext = self.sext_subwidth(bb, val_res, orig_bits, IntWidth::I64, span)?;
            let exp_hi = self.lfunc.add_vreg(LirType::I64, RegRole::General)?;
            for (op, dst, lhs, rhs) in [
                (IntBinOp::AShr, a_neg, al, sh63),
                (IntBinOp::AShr, b_neg, ar, sh63),
                (IntBinOp::And, corr_a, a_neg, ar),
                (IntBinOp::And, corr_b, b_neg, al),
                (IntBinOp::Sub, s_hi0, u_hi, corr_a),
                (IntBinOp::Sub, s_hi, s_hi0, corr_b),
                (IntBinOp::AShr, exp_hi, reext, sh63),
            ] {
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op,
                        width: IntWidth::I64,
                        dst,
                        lhs,
                        rhs,
                    },
                    span,
                )?;
            }
            self.emit(
                bb,
                LirInstKind::IntCmp {
                    pred: IntPred::Ne,
                    width: IntWidth::I64,
                    dst: lo_bad,
                    lhs: raw_res,
                    rhs: reext,
                },
                span,
            )?;
            self.emit(
                bb,
                LirInstKind::IntCmp {
                    pred: IntPred::Ne,
                    width: IntWidth::I64,
                    dst: hi_bad,
                    lhs: s_hi,
                    rhs: exp_hi,
                },
                span,
            )?;
        } else {
            let zero = self.const_int(bb, LirType::I64, 0, span)?;
            self.emit(
                bb,
                LirInstKind::IntCmp {
                    pred: IntPred::Ne,
                    width: IntWidth::I64,
                    dst: lo_bad,
                    lhs: raw_res,
                    rhs: val_res,
                },
                span,
            )?;
            self.emit(
                bb,
                LirInstKind::IntCmp {
                    pred: IntPred::Ne,
                    width: IntWidth::I64,
                    dst: hi_bad,
                    lhs: u_hi,
                    rhs: zero,
                },
                span,
            )?;
        }
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Or,
                width: IntWidth::I8,
                dst: ovf,
                lhs: lo_bad,
                rhs: hi_bad,
            },
            span,
        )?;
        Ok(())
    }

    fn emit_bitfield_read_unit(
        &mut self,
        bb: LirBlockId,
        base_ptr: VReg,
        bf: stratum_mir::BitFieldLayout,
        work_w: IntWidth,
        volatile: bool,
        span: Span,
    ) -> Result<VReg> {
        let unit_bytes = usize::try_from(bf.unit_bytes).unwrap_or(0).min(8);
        let base_off = i32::try_from(bf.unit_offset).unwrap_or(0);
        let work_ty = work_w.to_lir_type();
        let mut acc = self.const_int(bb, work_ty, 0, span)?;
        for i in 0..unit_bytes {
            let byte_idx = if self.dl.endian == Endian::Big {
                unit_bytes - 1 - i
            } else {
                i
            };
            let b = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::Load {
                    dst: b,
                    addr: AddrMode::BaseOffset {
                        base: base_ptr,
                        offset: base_off + i32::try_from(byte_idx).unwrap_or(0),
                    },
                    size: MemSize::B1,
                    volatile,
                },
                span,
            )?;
            let bw = self.extend_to_width(bb, b, work_w, false, span)?;
            let shifted = if i == 0 {
                bw
            } else {
                let sh = self.const_int(bb, work_ty, (i as u64) * 8, span)?;
                let tmp = self.lfunc.add_vreg(work_ty, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::Shl,
                        width: work_w,
                        dst: tmp,
                        lhs: bw,
                        rhs: sh,
                    },
                    span,
                )?;
                tmp
            };
            let next = self.lfunc.add_vreg(work_ty, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Or,
                    width: work_w,
                    dst: next,
                    lhs: acc,
                    rhs: shifted,
                },
                span,
            )?;
            acc = next;
        }
        Ok(acc)
    }

    fn emit_bitfield_load(
        &mut self,
        bb: LirBlockId,
        base_ptr: VReg,
        bf: stratum_mir::BitFieldLayout,
        dst: VReg,
        volatile: bool,
        span: Span,
    ) -> Result<()> {
        let unit_bytes = usize::try_from(bf.unit_bytes).unwrap_or(0).min(8);
        let dst_w = self
            .lfunc
            .vreg(dst)
            .ty
            .as_int_width()
            .unwrap_or(IntWidth::I64);
        let work_w = bitfield_unit_width(unit_bytes).max(dst_w);
        let work_ty = work_w.to_lir_type();
        let work_bits = u32::from(work_w.bits());
        let acc = self.emit_bitfield_read_unit(bb, base_ptr, bf, work_w, volatile, span)?;
        let shifted = if bf.bit_offset == 0 {
            acc
        } else {
            let sh = self.const_int(bb, work_ty, u64::from(bf.bit_offset), span)?;
            let tmp = self.lfunc.add_vreg(work_ty, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::LShr,
                    width: work_w,
                    dst: tmp,
                    lhs: acc,
                    rhs: sh,
                },
                span,
            )?;
            tmp
        };
        let mask_val = if bf.bit_width >= work_bits {
            work_w.mask()
        } else {
            (1_u64 << bf.bit_width) - 1
        };
        let mask_v = self.const_int(bb, work_ty, mask_val, span)?;
        let extracted = self.lfunc.add_vreg(work_ty, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: work_w,
                dst: extracted,
                lhs: shifted,
                rhs: mask_v,
            },
            span,
        )?;
        if dst_w == work_w {
            self.emit(
                bb,
                LirInstKind::Move {
                    dst,
                    src: extracted,
                },
                span,
            )?;
        } else {
            self.emit(
                bb,
                LirInstKind::IntTrunc {
                    from: work_w,
                    to: dst_w,
                    dst,
                    src: extracted,
                },
                span,
            )?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "emits byte-wise bit-field read-modify-write insertion"
    )]
    fn emit_bitfield_store(
        &mut self,
        bb: LirBlockId,
        base_ptr: VReg,
        bf: stratum_mir::BitFieldLayout,
        val: VReg,
        volatile: bool,
        span: Span,
    ) -> Result<()> {
        let unit_bytes = usize::try_from(bf.unit_bytes).unwrap_or(0).min(8);
        let base_off = i32::try_from(bf.unit_offset).unwrap_or(0);
        let val_w = self
            .lfunc
            .vreg(val)
            .ty
            .as_int_width()
            .unwrap_or(IntWidth::I64);
        let work_w = bitfield_unit_width(unit_bytes).max(val_w);
        let work_ty = work_w.to_lir_type();
        let work_bits = u32::from(work_w.bits());
        let acc = self.emit_bitfield_read_unit(bb, base_ptr, bf, work_w, volatile, span)?;
        let val_ext = self.extend_to_width(bb, val, work_w, false, span)?;
        let mask_val = if bf.bit_width >= work_bits {
            work_w.mask()
        } else {
            (1_u64 << bf.bit_width) - 1
        };
        let mask_v = self.const_int(bb, work_ty, mask_val, span)?;
        let clear_mask = self.const_int(
            bb,
            work_ty,
            work_w.trunc(!(mask_val << bf.bit_offset)),
            span,
        )?;
        let cleared = self.lfunc.add_vreg(work_ty, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: work_w,
                dst: cleared,
                lhs: acc,
                rhs: clear_mask,
            },
            span,
        )?;
        let masked_val = self.lfunc.add_vreg(work_ty, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::And,
                width: work_w,
                dst: masked_val,
                lhs: val_ext,
                rhs: mask_v,
            },
            span,
        )?;
        let ins_val = if bf.bit_offset == 0 {
            masked_val
        } else {
            let sh = self.const_int(bb, work_ty, u64::from(bf.bit_offset), span)?;
            let tmp = self.lfunc.add_vreg(work_ty, RegRole::General)?;
            self.emit(
                bb,
                LirInstKind::IntBin {
                    op: IntBinOp::Shl,
                    width: work_w,
                    dst: tmp,
                    lhs: masked_val,
                    rhs: sh,
                },
                span,
            )?;
            tmp
        };
        let updated = self.lfunc.add_vreg(work_ty, RegRole::General)?;
        self.emit(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Or,
                width: work_w,
                dst: updated,
                lhs: cleared,
                rhs: ins_val,
            },
            span,
        )?;
        for i in 0..unit_bytes {
            let byte_idx = if self.dl.endian == Endian::Big {
                unit_bytes - 1 - i
            } else {
                i
            };
            let shifted = if i == 0 {
                updated
            } else {
                let sh = self.const_int(bb, work_ty, (i as u64) * 8, span)?;
                let tmp = self.lfunc.add_vreg(work_ty, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::IntBin {
                        op: IntBinOp::LShr,
                        width: work_w,
                        dst: tmp,
                        lhs: updated,
                        rhs: sh,
                    },
                    span,
                )?;
                tmp
            };
            let byte_v = if work_w == IntWidth::I8 {
                shifted
            } else {
                let b = self.lfunc.add_vreg(LirType::I8, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::IntTrunc {
                        from: work_w,
                        to: IntWidth::I8,
                        dst: b,
                        src: shifted,
                    },
                    span,
                )?;
                b
            };
            self.emit(
                bb,
                LirInstKind::Store {
                    addr: AddrMode::BaseOffset {
                        base: base_ptr,
                        offset: base_off + i32::try_from(byte_idx).unwrap_or(0),
                    },
                    val: byte_v,
                    size: MemSize::B1,
                    volatile,
                },
                span,
            )?;
        }
        Ok(())
    }

    fn lower_call(
        &mut self,
        bb: LirBlockId,
        callee: Callee,
        args: &[ValueId],
        res_id: Option<ValueId>,
        is_tail: bool,
        span: Span,
    ) -> Result<()> {
        let ret_dest = res_id.map(|rid| self.val_repr(rid));
        self.lower_call_with_ret(bb, callee, args, ret_dest, is_tail, span)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles direct/indirect calls, sret, slot-backed args, portable va_pack buffers, and tail-call lowering"
    )]
    pub(crate) fn lower_call_with_ret(
        &mut self,
        bb: LirBlockId,
        callee: Callee,
        args: &[ValueId],
        ret_dest: Option<ValRepr>,
        is_tail: bool,
        span: Span,
    ) -> Result<()> {
        let (lcallee, callee_sret, fixed_param_count, uses_va_pack) = match callee {
            Callee::Direct(fid) => {
                let (params, _, _) = mir_func_sig(self.mir, self.mir.func(fid).sig);
                (
                    LirCallee::Direct(self.func_map[&fid]),
                    self.func_sret[&fid],
                    params.len(),
                    self.func_va_pack[&fid],
                )
            }
            Callee::Indirect { ptr, sig } => {
                let pv = self.scalar(ptr);
                let (params, ret_ty, variadic) = mir_func_sig(self.mir, sig);
                (
                    LirCallee::Indirect(pv),
                    is_slot_value_type(self.mir.ty(ret_ty)),
                    params.len(),
                    variadic && self.has_defined_variadic,
                )
            }
        };

        let mut uses_local_temp = false;
        let mut arg_vregs: Vec<VReg> = Vec::with_capacity(args.len() + 2);
        if callee_sret {
            let sret_addr = if is_tail {
                self.sret_ptr.unwrap_or(VReg::from_raw(0))
            } else if let Some(ValRepr::Slot(slot)) = ret_dest {
                let p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                self.emit(bb, LirInstKind::FrameAddr { dst: p, slot }, span)?;
                p
            } else {
                let tmp = self.alloc_raw_slot(16, 16, span)?;
                let p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                self.emit(bb, LirInstKind::FrameAddr { dst: p, slot: tmp }, span)?;
                p
            };
            arg_vregs.push(sret_addr);
        }

        let fixed_end = if uses_va_pack {
            fixed_param_count.min(args.len())
        } else {
            args.len()
        };
        for &arg_id in args.get(..fixed_end).unwrap_or(&[]) {
            if let Some(&(slot, ty)) = self.agg_map.get(&arg_id) {
                let tmp = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, ty, span)?;
                let sz = self.dl.size_of(self.mir, ty);
                emit_slot_copy_to_slot(self.lfunc, bb, tmp, slot, sz, self.target, span)?;
                let p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                self.emit(bb, LirInstKind::FrameAddr { dst: p, slot: tmp }, span)?;
                arg_vregs.push(p);
                uses_local_temp = true;
            } else {
                arg_vregs.push(self.scalar(arg_id));
            }
        }

        if uses_va_pack {
            let trailing = args.get(fixed_end..).unwrap_or(&[]);
            if trailing.is_empty() {
                let null_p = self.const_int(bb, LirType::Ptr, 0, span)?;
                arg_vregs.push(null_p);
            } else {
                let mut total = 0_u64;
                let mut offsets: Vec<(ValueId, u64, MirTypeId)> =
                    Vec::with_capacity(trailing.len());
                for &aid in trailing {
                    let aty = self.mfunc.value_ty(aid);
                    offsets.push((aid, total, aty));
                    total += va_arg_stride(self.dl, self.mir, aty);
                }
                let pack_slot =
                    self.alloc_raw_slot(u32::try_from(total).unwrap_or(u32::MAX), 16, span)?;
                let pack_ptr = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                self.emit(
                    bb,
                    LirInstKind::FrameAddr {
                        dst: pack_ptr,
                        slot: pack_slot,
                    },
                    span,
                )?;
                for (aid, off, aty) in offsets {
                    let off_i32 = i32::try_from(off).unwrap_or(0);
                    if let Some(&(src_slot, _)) = self.agg_map.get(&aid) {
                        let dst_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                        let src_p = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                        let sz = self.dl.size_of(self.mir, aty);
                        let len_v = self.const_int(
                            bb,
                            self.target.ptr_int_width().to_lir_type(),
                            sz,
                            span,
                        )?;
                        self.emit(
                            bb,
                            LirInstKind::PtrAddImm {
                                dst: dst_p,
                                base: pack_ptr,
                                offset: i64::from(off_i32),
                            },
                            span,
                        )?;
                        self.emit(
                            bb,
                            LirInstKind::FrameAddr {
                                dst: src_p,
                                slot: src_slot,
                            },
                            span,
                        )?;
                        self.emit(
                            bb,
                            LirInstKind::MemCopy {
                                dst: dst_p,
                                src: src_p,
                                len: len_v,
                                volatile: false,
                            },
                            span,
                        )?;
                    } else {
                        let v = self.scalar(aid);
                        let size = self.lfunc.vreg(v).ty.mem_size_for(self.target);
                        self.emit(
                            bb,
                            LirInstKind::Store {
                                addr: AddrMode::FrameOffset {
                                    slot: pack_slot,
                                    offset: off_i32,
                                },
                                val: v,
                                size,
                                volatile: false,
                            },
                            span,
                        )?;
                    }
                }
                arg_vregs.push(pack_ptr);
                uses_local_temp = true;
            }
        }

        let arg_types: Vec<LirType> = arg_vregs.iter().map(|&v| self.lfunc.vreg(v).ty).collect();
        let arg_locs = self.target.assign_typed_arg_locations(&arg_types);

        // Track maximum outgoing stack arg area needed by this function's frame.
        let mut max_out = self.target.call_shadow_bytes();
        for (&loc, &ty) in arg_locs.iter().zip(&arg_types) {
            if let AbiLocation::Stack(off) = loc {
                let (sz, _) = self.target.stack_arg_layout(ty);
                let end = u32::try_from(off)
                    .unwrap_or(0)
                    .saturating_add(u32::try_from(sz).unwrap_or(0));
                max_out = max_out.max(end);
            }
        }
        if max_out > self.lfunc.frame.outgoing_arg_size {
            self.lfunc.frame.outgoing_arg_size = max_out;
        }

        let call_args: Vec<CallArg> = arg_vregs
            .into_iter()
            .zip(arg_locs)
            .map(|(vreg, loc)| CallArg { vreg, loc })
            .collect();

        if is_tail && !uses_local_temp {
            self.lfunc.set_terminator(
                bb,
                LirTerm::TailCall {
                    callee: lcallee,
                    args: call_args,
                },
            );
            return Ok(());
        }

        self.lfunc.frame.has_calls = true;
        let mut call_rets = Vec::new();
        if is_tail {
            // Tail call references a caller-local temporary frame slot (e.g., by-value aggregate
            // or va_pack argument): keep the caller frame alive by lowering as Call + Return.
            for ret_spec in self.lfunc.returns.clone() {
                let dst = self.lfunc.add_vreg(ret_spec.ty, RegRole::General)?;
                call_rets.push(CallRet {
                    vreg: dst,
                    loc: ret_spec.loc,
                });
            }
        } else if !callee_sret && let Some(ValRepr::Scalar(dst)) = ret_dest {
            let loc = self.target.assign_ret_location(self.lfunc.vreg(dst).class);
            call_rets.push(CallRet { vreg: dst, loc });
        }
        let clobbers = self.target.caller_saved_clobbers();
        self.emit(
            bb,
            LirInstKind::Call {
                callee: lcallee,
                args: call_args,
                rets: call_rets.clone(),
                clobbers,
            },
            span,
        )?;
        if is_tail {
            self.lfunc.set_terminator(bb, LirTerm::Return(call_rets));
        }
        Ok(())
    }

    fn emit_edge_copies(&mut self, bb: LirBlockId, target: &BlockTarget, span: Span) -> Result<()> {
        self.emit_edge_copies_with_prefix(bb, target, &[], span)
    }

    pub(crate) fn emit_edge_copies_with_prefix(
        &mut self,
        bb: LirBlockId,
        target: &BlockTarget,
        prefix: &[ValRepr],
        span: Span,
    ) -> Result<()> {
        let dest_params = &self.mfunc.block(target.block).params;
        let mut pairs: Vec<(VReg, VReg)> = Vec::new();
        let mut agg_copies: Vec<(FrameSlotId, FrameSlotId, MirTypeId)> = Vec::new();
        let mut arg_reprs: Vec<ValRepr> = Vec::with_capacity(prefix.len() + target.args.len());
        arg_reprs.extend_from_slice(prefix);
        for &arg_val in &target.args {
            arg_reprs.push(self.val_repr(arg_val));
        }
        for (&param_val, src_repr) in dest_params.iter().zip(arg_reprs) {
            if let Some(&(dslot, ty)) = self.agg_map.get(&param_val) {
                if let ValRepr::Slot(sslot) = src_repr
                    && dslot != sslot
                {
                    agg_copies.push((dslot, sslot, ty));
                }
            } else if let ValRepr::Scalar(s) = src_repr {
                let d = self.scalar(param_val);
                if d != s {
                    pairs.push((d, s));
                }
            }
        }
        if !pairs.is_empty() {
            self.emit(bb, LirInstKind::ParallelCopy(pairs), span)?;
        }
        // Resolve aggregate slot copies with parallel-copy semantics so swapped or cyclically
        // permuted aggregate block parameters never clobber an unread source slot.
        while !agg_copies.is_empty() {
            if let Some(pos) = agg_copies
                .iter()
                .position(|&(d, _, _)| !agg_copies.iter().any(|&(_, s, _)| s == d))
            {
                let (dslot, sslot, ty) = agg_copies.swap_remove(pos);
                let sz = self.dl.size_of(self.mir, ty);
                emit_slot_copy_to_slot(self.lfunc, bb, dslot, sslot, sz, self.target, span)?;
            } else {
                #[expect(
                    clippy::indexing_slicing,
                    reason = "`agg_copies` is non-empty inside the surrounding while loop"
                )]
                let (cycle_d, _, ty) = agg_copies[0];
                let scratch = alloc_temp_agg_slot(self.mir, self.dl, self.lfunc, ty, span)?;
                let sz = self.dl.size_of(self.mir, ty);
                emit_slot_copy_to_slot(self.lfunc, bb, scratch, cycle_d, sz, self.target, span)?;
                for (_, sslot, _) in &mut agg_copies {
                    if *sslot == cycle_d {
                        *sslot = scratch;
                    }
                }
            }
        }
        Ok(())
    }

    pub(crate) fn lower_edge_target(
        &mut self,
        target: &BlockTarget,
        span: Span,
    ) -> Result<LirBlockId> {
        let dest = self.block_map[&target.block];
        if target.args.is_empty() {
            return Ok(dest);
        }
        let tramp = self.lfunc.add_block(None, span)?;
        self.emit_edge_copies(tramp, target, span)?;
        self.lfunc.set_terminator(tramp, LirTerm::Jump(dest));
        Ok(tramp)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "dispatches all MIR control-flow terminators including Switch, Invoke, Throw, and Resume"
    )]
    fn lower_term(&mut self, bb: LirBlockId, term: &Terminator, span: Span) -> Result<()> {
        match term {
            Terminator::Jump(target) => {
                self.emit_edge_copies(bb, target, span)?;
                let dest = self.block_map[&target.block];
                self.lfunc.set_terminator(bb, LirTerm::Jump(dest));
            }
            Terminator::Branch {
                cond,
                then_target,
                else_target,
            } => {
                let cond_v = self.scalar(*cond);
                let then_bb = self.lower_edge_target(then_target, span)?;
                let else_bb = self.lower_edge_target(else_target, span)?;
                self.lfunc.set_terminator(
                    bb,
                    LirTerm::CondBranch {
                        cond: cond_v,
                        then_bb,
                        else_bb,
                    },
                );
            }
            Terminator::Switch {
                scrutinee,
                default,
                cases,
            } => {
                if let Some(&(scrut_slot, scrut_ty)) = self.agg_map.get(scrutinee) {
                    let bits = int_bits_of_mir(self.mir, scrut_ty);
                    self.lower_wide_switch(bb, scrut_slot, bits, default, cases, span)?;
                } else {
                    let scrut_v = self.scalar(*scrutinee);
                    let default_bb = self.lower_edge_target(default, span)?;
                    let mut lcases = Vec::with_capacity(cases.len());
                    for (key, target) in cases {
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::cast_possible_wrap,
                            reason = "verified switch keys fit within <= 64-bit scrutinee width and preserve bit pattern as i64"
                        )]
                        let key_i64 = (*key as u64) as i64;
                        let target_bb = self.lower_edge_target(target, span)?;
                        lcases.push((key_i64, target_bb));
                    }
                    self.lfunc.set_terminator(
                        bb,
                        LirTerm::SwitchTable {
                            scrutinee: scrut_v,
                            default_bb,
                            cases: lcases,
                        },
                    );
                }
            }
            Terminator::Return(val_opt) => {
                let mut rets = Vec::new();
                if let Some(val_id) = val_opt {
                    if let Some(&(slot, ty)) = self.agg_map.get(val_id) {
                        let sret = self.sret_ptr.unwrap_or(VReg::from_raw(0));
                        let src = self.lfunc.add_vreg(LirType::Ptr, RegRole::General)?;
                        let sz = self.dl.size_of(self.mir, ty);
                        let len_v = self.const_int(
                            bb,
                            self.target.ptr_int_width().to_lir_type(),
                            sz,
                            span,
                        )?;
                        self.emit(bb, LirInstKind::FrameAddr { dst: src, slot }, span)?;
                        self.emit(
                            bb,
                            LirInstKind::MemCopy {
                                dst: sret,
                                src,
                                len: len_v,
                                volatile: false,
                            },
                            span,
                        )?;
                    } else {
                        let v = self.scalar(*val_id);
                        let loc = self.target.assign_ret_location(self.lfunc.vreg(v).class);
                        rets.push(CallRet { vreg: v, loc });
                    }
                }
                self.lfunc.set_terminator(bb, LirTerm::Return(rets));
            }
            Terminator::ReturnCall { callee, args } => {
                self.lower_call(bb, *callee, args, None, true, span)?;
            }
            Terminator::Invoke {
                callee,
                args,
                normal,
                unwind,
            } => {
                self.lower_invoke(bb, *callee, args, normal, unwind, span)?;
            }
            Terminator::Resume {
                exception,
                selector,
            }
            | Terminator::Throw {
                exception,
                selector,
            } => {
                self.lower_throw_or_resume(bb, *exception, *selector, span)?;
            }
            Terminator::Trap { code } => {
                self.lfunc.set_terminator(bb, LirTerm::Trap(*code));
            }
            Terminator::Unreachable => {
                self.lfunc.set_terminator(bb, LirTerm::Unreachable);
            }
        }
        Ok(())
    }
}

pub(crate) fn int_bits_of_mir(mir: &MirModule, ty: MirTypeId) -> IntBits {
    match mir.ty(ty) {
        MirType::Int(bits) if *bits != IntBits::I64 => *bits,
        _ => IntBits::I64,
    }
}

const fn map_int_bin(op: BinOp) -> IntBinOp {
    match op {
        BinOp::Sub => IntBinOp::Sub,
        BinOp::Mul => IntBinOp::Mul,
        BinOp::SDiv => IntBinOp::SDiv,
        BinOp::UDiv => IntBinOp::UDiv,
        BinOp::SRem => IntBinOp::SRem,
        BinOp::URem => IntBinOp::URem,
        BinOp::And => IntBinOp::And,
        BinOp::Or => IntBinOp::Or,
        BinOp::Xor => IntBinOp::Xor,
        BinOp::Shl => IntBinOp::Shl,
        BinOp::LShr => IntBinOp::LShr,
        BinOp::AShr => IntBinOp::AShr,
        _ => IntBinOp::Add,
    }
}

const fn map_int_pred(op: CmpOp) -> IntPred {
    match op {
        CmpOp::Ne => IntPred::Ne,
        CmpOp::SLt => IntPred::SLt,
        CmpOp::SLe => IntPred::SLe,
        CmpOp::SGt => IntPred::SGt,
        CmpOp::SGe => IntPred::SGe,
        CmpOp::ULt => IntPred::ULt,
        CmpOp::ULe => IntPred::ULe,
        CmpOp::UGt => IntPred::UGt,
        CmpOp::UGe => IntPred::UGe,
        _ => IntPred::Eq,
    }
}

const fn map_float_pred(op: CmpOp) -> FloatPred {
    match op {
        CmpOp::FONe => FloatPred::ONe,
        CmpOp::FOLt => FloatPred::OLt,
        CmpOp::FOLe => FloatPred::OLe,
        CmpOp::FOGt => FloatPred::OGt,
        CmpOp::FOGe => FloatPred::OGe,
        CmpOp::FUEq => FloatPred::UEq,
        CmpOp::FUNe => FloatPred::UNe,
        CmpOp::FULt => FloatPred::ULt,
        CmpOp::FULe => FloatPred::ULe,
        CmpOp::FUGt => FloatPred::UGt,
        CmpOp::FUGe => FloatPred::UGe,
        CmpOp::FOrd => FloatPred::Ord,
        CmpOp::FUno => FloatPred::Uno,
        _ => FloatPred::OEq,
    }
}

/// Returns the minimal machine-legal [`IntWidth`] wide enough to hold a `unit_bytes`-byte
/// bit-field storage unit.
const fn bitfield_unit_width(unit_bytes: usize) -> IntWidth {
    match unit_bytes {
        0..=1 => IntWidth::I8,
        2 => IntWidth::I16,
        3..=4 => IntWidth::I32,
        _ => IntWidth::I64,
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "verified MIR debug metadata references valid functions, variables, slots, and values"
)]
fn lower_debug(
    mir: &MirModule,
    lir: &mut LirModule,
    func_map: &HashMap<FuncId, LirFuncId>,
    slot_maps: &HashMap<FuncId, HashMap<StackSlotId, FrameSlotId>>,
    scalar_maps: &HashMap<FuncId, HashMap<ValueId, VReg>>,
    agg_maps: &HashMap<FuncId, HashMap<ValueId, (FrameSlotId, MirTypeId)>>,
) -> Result<()> {
    let mdbg = mir.debug();
    let mut scope_map: HashMap<stratum_mir::ScopeId, LirScopeId> = HashMap::default();
    for (sid, mscope) in mdbg.scopes() {
        let parent = mscope.parent.and_then(|p| scope_map.get(&p).copied());
        let lsid = lir.debug_mut().add_scope(LirDebugScope {
            parent,
            span: mscope.span,
        })?;
        scope_map.insert(sid, lsid);
    }

    let mut var_map: HashMap<stratum_mir::DebugVarId, crate::debug::LirDebugVarId> =
        HashMap::default();
    for (vid, mvar) in mdbg.vars() {
        let lfunc = func_map[&mvar.func];
        let name = lir.intern(mir.resolve(mvar.name)?)?;
        let scope = mvar.scope.and_then(|s| scope_map.get(&s).copied());
        let lvid = lir.debug_mut().add_var(LirDebugVar {
            name,
            func: lfunc,
            scope,
            span: mvar.span,
        })?;
        var_map.insert(vid, lvid);
    }

    for binding in mdbg.bindings() {
        let lvar = var_map[&binding.var];
        for mvar in mdbg.var(binding.var).as_slice() {
            match binding.location {
                stratum_mir::DebugLocation::Slot(sid) => {
                    let fslot = slot_maps[&mvar.func][&sid];
                    lir.debug_mut()
                        .bind(lvar, LirDebugLocation::FrameSlot(fslot));
                }
                stratum_mir::DebugLocation::Value(vid) => {
                    if let Some(&v) = scalar_maps[&mvar.func].get(&vid) {
                        lir.debug_mut().bind(lvar, LirDebugLocation::VReg(v));
                    } else {
                        let (slot, _) = agg_maps[&mvar.func][&vid];
                        lir.debug_mut()
                            .bind(lvar, LirDebugLocation::FrameSlot(slot));
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{lower_mir_to_lir, mir_func_sig};
    use crate::alloc_prelude::*;
    use crate::interp::{LirInterpResult, LirVal, interpret};
    use crate::target::LirTarget;
    use stratum_diagnostics::{FileId, Span};
    use stratum_mir::{
        CastOp, ConstValue, InstKind, IntBits, InterpConfig, InterpValue, Linkage, MemFlags,
        MirFunction, MirModule, MirType, StackSlot, Terminator,
    };

    #[test]
    fn non_matching_type_helpers_fall_back_safely() {
        let mut mir = MirModule::new();
        let void_ty = mir.ty_void().unwrap_or(stratum_arena::Id::from_raw(0));
        let (params, ret, variadic) = mir_func_sig(&mir, void_ty);
        assert_eq!(params.len(), 0);
        assert_eq!(ret, void_ty);
        assert!(!variadic);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs end-to-end MIR module and verifies MirInterpreter vs LirInterpreter parity for sub-width ElemAddr indices"
    )]
    fn elem_addr_sign_extends_subwidth_negative_indices_matching_mir_interp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        for target in [LirTarget::X86_64SysV, LirTarget::X86Linux] {
            for idx_bits in [IntBits::new(5).unwrap(), IntBits::new(40).unwrap()] {
                let dl = target.data_layout();
                let mut mir = MirModule::with_data_layout(dl);
                let i32_ty = mir.ty_int(IntBits::I32).unwrap();
                let idx_ty = mir.ty_int(idx_bits).unwrap();
                let ptr_ty = mir.ty_ptr().unwrap();
                let arr_ty = mir
                    .intern_type(MirType::Array {
                        elem: i32_ty,
                        len: 4,
                    })
                    .unwrap();
                let sig = mir
                    .intern_type(MirType::Func {
                        params: vec![],
                        ret: i32_ty,
                        variadic: false,
                    })
                    .unwrap();
                let fname = mir.intern("main").unwrap();
                let mut f = MirFunction::new(fname, sig, Linkage::External, sp);
                let slot = f
                    .add_slot(StackSlot {
                        ty: arr_ty,
                        align: Some(4),
                        name: None,
                        span: sp,
                    })
                    .unwrap();
                let bb = f.add_block(None, sp).unwrap();
                f.entry = Some(bb);

                let (_, base_opt) = f
                    .append_inst(bb, InstKind::StackAddr(slot), Some(ptr_ty), sp)
                    .unwrap();
                let base = base_opt.unwrap();

                // Store [100, 200, 300, 400] into arr[0..4].
                for (i, val) in [100_u128, 200, 300, 400].into_iter().enumerate() {
                    let (_, iv) = f
                        .append_inst(
                            bb,
                            InstKind::Const(ConstValue::int(IntBits::I32, i as u128)),
                            Some(i32_ty),
                            sp,
                        )
                        .unwrap();
                    let (_, ep) = f
                        .append_inst(
                            bb,
                            InstKind::ElemAddr {
                                base,
                                elem_ty: i32_ty,
                                index: iv.unwrap(),
                            },
                            Some(ptr_ty),
                            sp,
                        )
                        .unwrap();
                    let (_, cv) = f
                        .append_inst(
                            bb,
                            InstKind::Const(ConstValue::int(IntBits::I32, val)),
                            Some(i32_ty),
                            sp,
                        )
                        .unwrap();
                    let _ = f
                        .append_inst(
                            bb,
                            InstKind::Store {
                                ptr: ep.unwrap(),
                                val: cv.unwrap(),
                                flags: MemFlags::default(),
                            },
                            None,
                            sp,
                        )
                        .unwrap();
                }

                // Point to arr[2] and step backwards by -1 using sub-width integer `idx_bits`.
                let (_, two) = f
                    .append_inst(
                        bb,
                        InstKind::Const(ConstValue::int(IntBits::I32, 2)),
                        Some(i32_ty),
                        sp,
                    )
                    .unwrap();
                let (_, p2) = f
                    .append_inst(
                        bb,
                        InstKind::ElemAddr {
                            base,
                            elem_ty: i32_ty,
                            index: two.unwrap(),
                        },
                        Some(ptr_ty),
                        sp,
                    )
                    .unwrap();
                let neg_one_bits = idx_bits.trunc(u128::MAX);
                let (_, neg1) = f
                    .append_inst(
                        bb,
                        InstKind::Const(ConstValue::int(idx_bits, neg_one_bits)),
                        Some(idx_ty),
                        sp,
                    )
                    .unwrap();
                let (_, p1) = f
                    .append_inst(
                        bb,
                        InstKind::ElemAddr {
                            base: p2.unwrap(),
                            elem_ty: i32_ty,
                            index: neg1.unwrap(),
                        },
                        Some(ptr_ty),
                        sp,
                    )
                    .unwrap();
                let (_, loaded) = f
                    .append_inst(
                        bb,
                        InstKind::Load {
                            ptr: p1.unwrap(),
                            ty: i32_ty,
                            flags: MemFlags::default(),
                        },
                        Some(i32_ty),
                        sp,
                    )
                    .unwrap();
                f.set_terminator(bb, Terminator::Return(loaded));
                let fid = mir.add_func(f).unwrap();

                let mut mir_interp = stratum_mir::MirInterpreter::new(
                    &mir,
                    InterpConfig {
                        layout: dl,
                        ..InterpConfig::default()
                    },
                )
                .unwrap();
                let mir_res = mir_interp.call(fid, &[]).unwrap().value;
                assert_eq!(mir_res, InterpValue::int(IntBits::I32, 200));

                let lir = lower_mir_to_lir(&mir, target).unwrap();
                let lir_res = interpret(&lir, "main", &[]).unwrap();
                assert_eq!(lir_res, LirInterpResult::Return(vec![LirVal::I32(200)]));
            }
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "constructs end-to-end MIR module and verifies MirInterpreter vs LirInterpreter parity for sub-width SizeOf/AlignOf"
    )]
    fn sizeof_and_alignof_truncate_to_subwidth_result_type_matching_mir_interp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::X86_64SysV;
        let dl = target.data_layout();
        let mut mir = MirModule::with_data_layout(dl);
        let bits3_ty = mir.ty_int(IntBits::new(3).unwrap()).unwrap();
        let bits5_ty = mir.ty_int(IntBits::new(5).unwrap()).unwrap();
        let i32_ty = mir.ty_int(IntBits::I32).unwrap();
        let i64_ty = mir.ty_int(IntBits::I64).unwrap();
        let arr10_ty = mir
            .intern_type(MirType::Array {
                elem: i32_ty,
                len: 10,
            })
            .unwrap();
        let sig = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let fname = mir.intern("main").unwrap();
        let mut f = MirFunction::new(fname, sig, Linkage::External, sp);
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);

        // sizeof([10 x i32]) == 40; truncated to i5 => 40 & 31 == 8.
        let (_, sz_i5) = f
            .append_inst(
                bb,
                InstKind::SizeOf {
                    ty: arr10_ty,
                    result_ty: bits5_ty,
                },
                Some(bits5_ty),
                sp,
            )
            .unwrap();
        // alignof(i64) == 8; truncated to i3 => 8 & 7 == 0.
        let (_, al_i3) = f
            .append_inst(
                bb,
                InstKind::AlignOf {
                    ty: i64_ty,
                    result_ty: bits3_ty,
                },
                Some(bits3_ty),
                sp,
            )
            .unwrap();
        let (_, sz_zext) = f
            .append_inst(
                bb,
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: sz_i5.unwrap(),
                    to: i32_ty,
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();
        let (_, al_zext) = f
            .append_inst(
                bb,
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: al_i3.unwrap(),
                    to: i32_ty,
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();
        let (_, sum) = f
            .append_inst(
                bb,
                InstKind::Binary {
                    op: stratum_mir::BinOp::Add,
                    lhs: sz_zext.unwrap(),
                    rhs: al_zext.unwrap(),
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();
        f.set_terminator(bb, Terminator::Return(sum));
        let fid = mir.add_func(f).unwrap();

        let mut mir_interp = stratum_mir::MirInterpreter::new(
            &mir,
            InterpConfig {
                layout: dl,
                ..InterpConfig::default()
            },
        )
        .unwrap();
        let mir_res = mir_interp.call(fid, &[]).unwrap().value;
        assert_eq!(mir_res, InterpValue::int(IntBits::I32, 8));

        let lir = lower_mir_to_lir(&mir, target).unwrap();
        // Also assert the lowered ConstInt immediates themselves are masked (8 and 0, not 40 and 8).
        let lir_fid = lir.find_func("main").unwrap();
        let consts: Vec<u64> = lir
            .func(lir_fid)
            .blocks
            .iter()
            .flat_map(|(_, b)| b.insts.iter())
            .filter_map(|&iid| match lir.func(lir_fid).inst(iid).kind {
                crate::inst::LirInstKind::ConstInt { value, .. } => Some(value),
                _ => None,
            })
            .collect();
        assert!(
            consts.contains(&8),
            "expected truncated sizeof 8 in {consts:?}"
        );
        assert!(
            consts.contains(&0),
            "expected truncated alignof 0 in {consts:?}"
        );
        assert!(
            !consts.contains(&40),
            "unmasked sizeof 40 leaked: {consts:?}"
        );

        let lir_res = interpret(&lir, "main", &[]).unwrap();
        assert_eq!(lir_res, LirInterpResult::Return(vec![LirVal::I32(8)]));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential test verifying ExtractValue sub-width masking on unions and memory-loaded structs against MirInterpreter"
    )]
    fn extract_value_masks_subwidth_union_and_struct_fields_matching_mir_interp() {
        use stratum_mir::{BlockTarget, StructField};

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::X86_64SysV;
        let dl = target.data_layout();
        let mut mir = MirModule::with_data_layout(dl);
        let i1_ty = mir.ty_i1().unwrap();
        let i5_ty = mir.ty_int(IntBits::new(5).unwrap()).unwrap();
        let i8_ty = mir.ty_int(IntBits::I8).unwrap();
        let i32_ty = mir.ty_int(IntBits::I32).unwrap();
        let ptr_ty = mir.ty_ptr().unwrap();
        let union_i1 = mir
            .intern_type(MirType::Union {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i8_ty,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: i1_ty,
                        bit_width: None,
                    },
                ],
            })
            .unwrap();
        let union_i5 = mir
            .intern_type(MirType::Union {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i8_ty,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: i5_ty,
                        bit_width: None,
                    },
                ],
            })
            .unwrap();
        let struct_sub = mir
            .intern_type(MirType::Struct {
                name: None,
                fields: vec![
                    StructField {
                        name: None,
                        ty: i1_ty,
                        bit_width: None,
                    },
                    StructField {
                        name: None,
                        ty: i5_ty,
                        bit_width: None,
                    },
                ],
                packed: false,
            })
            .unwrap();
        let arr2_i8 = mir
            .intern_type(MirType::Array {
                elem: i8_ty,
                len: 2,
            })
            .unwrap();
        let sig = mir
            .intern_type(MirType::Func {
                params: vec![],
                ret: i32_ty,
                variadic: false,
            })
            .unwrap();
        let fname = mir.intern("main").unwrap();
        let mut f = MirFunction::new(fname, sig, Linkage::External, sp);
        let raw_slot = f
            .add_slot(StackSlot {
                ty: arr2_i8,
                align: Some(1),
                name: None,
                span: sp,
            })
            .unwrap();
        let bb0 = f.add_block(None, sp).unwrap();
        let bb_then = f.add_block(None, sp).unwrap();
        let bb_else = f.add_block(None, sp).unwrap();
        f.entry = Some(bb0);

        // Union { i8, i1 }: insert i8 0x02, extract i1 -> must mask to 0 (branch to bb_else).
        let (_, u1_zero) = f
            .append_inst(
                bb0,
                InstKind::Const(ConstValue::Zero(union_i1)),
                Some(union_i1),
                sp,
            )
            .unwrap();
        let (_, c02) = f
            .append_inst(
                bb0,
                InstKind::Const(ConstValue::int(IntBits::I8, 0x02)),
                Some(i8_ty),
                sp,
            )
            .unwrap();
        let (_, u1_set) = f
            .append_inst(
                bb0,
                InstKind::InsertValue {
                    agg: u1_zero.unwrap(),
                    val: c02.unwrap(),
                    index: 0,
                },
                Some(union_i1),
                sp,
            )
            .unwrap();
        let (_, b_i1) = f
            .append_inst(
                bb0,
                InstKind::ExtractValue {
                    agg: u1_set.unwrap(),
                    index: 1,
                },
                Some(i1_ty),
                sp,
            )
            .unwrap();
        f.set_terminator(
            bb0,
            Terminator::Branch {
                cond: b_i1.unwrap(),
                then_target: BlockTarget::new(bb_then),
                else_target: BlockTarget::new(bb_else),
            },
        );

        let (_, bad_ret) = f
            .append_inst(
                bb_then,
                InstKind::Const(ConstValue::int(IntBits::I32, 999)),
                Some(i32_ty),
                sp,
            )
            .unwrap();
        f.set_terminator(bb_then, Terminator::Return(bad_ret));

        // Union { i8, i5 }: insert i8 0xE5, extract i5 -> must mask to 0x05.
        let (_, u5_zero) = f
            .append_inst(
                bb_else,
                InstKind::Const(ConstValue::Zero(union_i5)),
                Some(union_i5),
                sp,
            )
            .unwrap();
        let (_, ce5) = f
            .append_inst(
                bb_else,
                InstKind::Const(ConstValue::int(IntBits::I8, 0xE5)),
                Some(i8_ty),
                sp,
            )
            .unwrap();
        let (_, u5_set) = f
            .append_inst(
                bb_else,
                InstKind::InsertValue {
                    agg: u5_zero.unwrap(),
                    val: ce5.unwrap(),
                    index: 0,
                },
                Some(union_i5),
                sp,
            )
            .unwrap();
        let (_, v_i5) = f
            .append_inst(
                bb_else,
                InstKind::ExtractValue {
                    agg: u5_set.unwrap(),
                    index: 1,
                },
                Some(i5_ty),
                sp,
            )
            .unwrap();
        let (_, v_i5_32) = f
            .append_inst(
                bb_else,
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: v_i5.unwrap(),
                    to: i32_ty,
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();

        // Struct { i1, i5 } loaded from memory containing dirty bytes [0xFE, 0xC7].
        let (_, p0) = f
            .append_inst(bb_else, InstKind::StackAddr(raw_slot), Some(ptr_ty), sp)
            .unwrap();
        let (_, cfe) = f
            .append_inst(
                bb_else,
                InstKind::Const(ConstValue::int(IntBits::I8, 0xFE)),
                Some(i8_ty),
                sp,
            )
            .unwrap();
        let (_, cc7) = f
            .append_inst(
                bb_else,
                InstKind::Const(ConstValue::int(IntBits::I8, 0xC7)),
                Some(i8_ty),
                sp,
            )
            .unwrap();
        let (_, idx1) = f
            .append_inst(
                bb_else,
                InstKind::Const(ConstValue::int(IntBits::I32, 1)),
                Some(i32_ty),
                sp,
            )
            .unwrap();
        let (_, p1) = f
            .append_inst(
                bb_else,
                InstKind::ElemAddr {
                    base: p0.unwrap(),
                    elem_ty: i8_ty,
                    index: idx1.unwrap(),
                },
                Some(ptr_ty),
                sp,
            )
            .unwrap();
        let _ = f
            .append_inst(
                bb_else,
                InstKind::Store {
                    ptr: p0.unwrap(),
                    val: cfe.unwrap(),
                    flags: MemFlags::default(),
                },
                None,
                sp,
            )
            .unwrap();
        let _ = f
            .append_inst(
                bb_else,
                InstKind::Store {
                    ptr: p1.unwrap(),
                    val: cc7.unwrap(),
                    flags: MemFlags::default(),
                },
                None,
                sp,
            )
            .unwrap();
        let (_, loaded_st) = f
            .append_inst(
                bb_else,
                InstKind::Load {
                    ptr: p0.unwrap(),
                    ty: struct_sub,
                    flags: MemFlags::default(),
                },
                Some(struct_sub),
                sp,
            )
            .unwrap();
        let (_, st_f0) = f
            .append_inst(
                bb_else,
                InstKind::ExtractValue {
                    agg: loaded_st.unwrap(),
                    index: 0,
                },
                Some(i1_ty),
                sp,
            )
            .unwrap();
        let (_, st_f1) = f
            .append_inst(
                bb_else,
                InstKind::ExtractValue {
                    agg: loaded_st.unwrap(),
                    index: 1,
                },
                Some(i5_ty),
                sp,
            )
            .unwrap();
        let (_, f0_32) = f
            .append_inst(
                bb_else,
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: st_f0.unwrap(),
                    to: i32_ty,
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();
        let (_, f1_32) = f
            .append_inst(
                bb_else,
                InstKind::Cast {
                    op: CastOp::ZExt,
                    val: st_f1.unwrap(),
                    to: i32_ty,
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();
        let (_, c100) = f
            .append_inst(
                bb_else,
                InstKind::Const(ConstValue::int(IntBits::I32, 100)),
                Some(i32_ty),
                sp,
            )
            .unwrap();
        let (_, f0_scaled) = f
            .append_inst(
                bb_else,
                InstKind::Binary {
                    op: stratum_mir::BinOp::Mul,
                    lhs: f0_32.unwrap(),
                    rhs: c100.unwrap(),
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();
        let (_, s1) = f
            .append_inst(
                bb_else,
                InstKind::Binary {
                    op: stratum_mir::BinOp::Add,
                    lhs: v_i5_32.unwrap(),
                    rhs: f1_32.unwrap(),
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();
        let (_, total) = f
            .append_inst(
                bb_else,
                InstKind::Binary {
                    op: stratum_mir::BinOp::Add,
                    lhs: s1.unwrap(),
                    rhs: f0_scaled.unwrap(),
                },
                Some(i32_ty),
                sp,
            )
            .unwrap();
        f.set_terminator(bb_else, Terminator::Return(total));
        let fid = mir.add_func(f).unwrap();

        let mut mir_interp = stratum_mir::MirInterpreter::new(
            &mir,
            InterpConfig {
                layout: dl,
                ..InterpConfig::default()
            },
        )
        .unwrap();
        let mir_res = mir_interp.call(fid, &[]).unwrap().value;
        // 0xE5 & 31 == 5; 0xC7 & 31 == 7; 0xFE & 1 == 0 => 5 + 7 + 0 == 12.
        assert_eq!(mir_res, InterpValue::int(IntBits::I32, 12));

        let mut lir = lower_mir_to_lir(&mir, target).unwrap();
        assert_eq!(
            interpret(&lir, "main", &[]).unwrap(),
            LirInterpResult::Return(vec![LirVal::I32(12)])
        );
        crate::regalloc::compile_lir(&mut lir).unwrap();
        assert_eq!(
            interpret(&lir, "main", &[]).unwrap(),
            LirInterpResult::Return(vec![LirVal::I32(12)])
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "differential test covering sub-width AtomicLoad, all 11 AtomicRmw ops, and AtomicCmpXchg against MirInterpreter"
    )]
    fn subwidth_atomics_match_mir_interp_across_load_rmw_and_cmpxchg() {
        use stratum_mir::{AtomicOrdering, AtomicRmwOp, StructField};

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::X86_64SysV;
        let dl = target.data_layout();

        // 1. AtomicLoad on sub-width i1 (0x02 -> 0), i5 (0xE5 -> 5), and i12 (0xF321 -> 0x321).
        {
            let mut mir = MirModule::with_data_layout(dl);
            let bool_ty = mir.ty_i1().unwrap();
            let bits5_ty = mir.ty_int(IntBits::new(5).unwrap()).unwrap();
            let byte_ty = mir.ty_int(IntBits::I8).unwrap();
            let bits12_ty = mir.ty_int(IntBits::new(12).unwrap()).unwrap();
            let half_ty = mir.ty_int(IntBits::I16).unwrap();
            let i32_ty = mir.ty_int(IntBits::I32).unwrap();
            let ptr_ty = mir.ty_ptr().unwrap();
            let sig = mir
                .intern_type(MirType::Func {
                    params: vec![],
                    ret: i32_ty,
                    variadic: false,
                })
                .unwrap();
            let fname = mir.intern("main").unwrap();
            let mut f = MirFunction::new(fname, sig, Linkage::External, sp);
            let s1 = f
                .add_slot(StackSlot {
                    ty: byte_ty,
                    align: Some(1),
                    name: None,
                    span: sp,
                })
                .unwrap();
            let s5 = f
                .add_slot(StackSlot {
                    ty: byte_ty,
                    align: Some(1),
                    name: None,
                    span: sp,
                })
                .unwrap();
            let s12 = f
                .add_slot(StackSlot {
                    ty: half_ty,
                    align: Some(2),
                    name: None,
                    span: sp,
                })
                .unwrap();
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);

            let (_, p1) = f
                .append_inst(bb, InstKind::StackAddr(s1), Some(ptr_ty), sp)
                .unwrap();
            let (_, p5) = f
                .append_inst(bb, InstKind::StackAddr(s5), Some(ptr_ty), sp)
                .unwrap();
            let (_, p12) = f
                .append_inst(bb, InstKind::StackAddr(s12), Some(ptr_ty), sp)
                .unwrap();
            let (_, raw_bool) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I8, 0x02)),
                    Some(byte_ty),
                    sp,
                )
                .unwrap();
            let (_, raw_five) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I8, 0xE5)),
                    Some(byte_ty),
                    sp,
                )
                .unwrap();
            let (_, raw_twelve) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I16, 0xF321)),
                    Some(half_ty),
                    sp,
                )
                .unwrap();
            for (ptr, val) in [
                (p1.unwrap(), raw_bool.unwrap()),
                (p5.unwrap(), raw_five.unwrap()),
                (p12.unwrap(), raw_twelve.unwrap()),
            ] {
                let _ = f
                    .append_inst(
                        bb,
                        InstKind::Store {
                            ptr,
                            val,
                            flags: MemFlags::default(),
                        },
                        None,
                        sp,
                    )
                    .unwrap();
            }
            let (_, a1) = f
                .append_inst(
                    bb,
                    InstKind::AtomicLoad {
                        ptr: p1.unwrap(),
                        ty: bool_ty,
                        ordering: AtomicOrdering::SeqCst,
                    },
                    Some(bool_ty),
                    sp,
                )
                .unwrap();
            let (_, a5) = f
                .append_inst(
                    bb,
                    InstKind::AtomicLoad {
                        ptr: p5.unwrap(),
                        ty: bits5_ty,
                        ordering: AtomicOrdering::Acquire,
                    },
                    Some(bits5_ty),
                    sp,
                )
                .unwrap();
            let (_, a12) = f
                .append_inst(
                    bb,
                    InstKind::AtomicLoad {
                        ptr: p12.unwrap(),
                        ty: bits12_ty,
                        ordering: AtomicOrdering::Relaxed,
                    },
                    Some(bits12_ty),
                    sp,
                )
                .unwrap();
            let (_, z1) = f
                .append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: a1.unwrap(),
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, z5) = f
                .append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: a5.unwrap(),
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, z12) = f
                .append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: a12.unwrap(),
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, c1000) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I32, 0x1000)),
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, hi) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Mul,
                        lhs: z1.unwrap(),
                        rhs: c1000.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, s) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Add,
                        lhs: hi.unwrap(),
                        rhs: z5.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, out) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Add,
                        lhs: s.unwrap(),
                        rhs: z12.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            f.set_terminator(bb, Terminator::Return(out));
            let fid = mir.add_func(f).unwrap();

            let mut mir_interp = stratum_mir::MirInterpreter::new(
                &mir,
                InterpConfig {
                    layout: dl,
                    ..InterpConfig::default()
                },
            )
            .unwrap();
            let mir_res = mir_interp.call(fid, &[]).unwrap().value;
            assert_eq!(mir_res, InterpValue::int(IntBits::I32, 0x326));

            let mut lir = lower_mir_to_lir(&mir, target).unwrap();
            assert_eq!(
                interpret(&lir, "main", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::I32(0x326)])
            );
            crate::regalloc::compile_lir(&mut lir).unwrap();
            assert_eq!(
                interpret(&lir, "main", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::I32(0x326)])
            );
        }

        // 2. AtomicRmw on sub-width i5 across ALL 11 ops with dirty upper bits, wrap-around,
        //    5-bit signed comparison, and NAND upper-bit masking.
        //    Packed expected value is `(old_i5 << 8) | final_mem_byte`.
        let rmw_cases: &[(AtomicRmwOp, u128, u128, u32)] = &[
            (AtomicRmwOp::Xchg, 0xE5, 0x13, 0x0513),
            (AtomicRmwOp::Add, 0xFF, 0x03, 0x1F02),
            (AtomicRmwOp::Sub, 0xE1, 0x03, 0x011E),
            (AtomicRmwOp::And, 0xFD, 0x07, 0x1D05),
            (AtomicRmwOp::Nand, 0xE5, 0x03, 0x051E),
            (AtomicRmwOp::Or, 0xE5, 0x0A, 0x050F),
            (AtomicRmwOp::Xor, 0xE5, 0x1F, 0x051A),
            // i5 signed: 0x1F == -1, 0x00 == 0 => SMax(-1, 0) == 0; SMin(-1, 0) == -1 (0x1F).
            (AtomicRmwOp::SMax, 0x1F, 0x00, 0x1F00),
            (AtomicRmwOp::SMin, 0x00, 0x1F, 0x001F),
            // i5 unsigned: 0x1F == 31, 0x00 == 0 => UMax(31, 0) == 31; UMin(31, 0) == 0.
            (AtomicRmwOp::UMax, 0xFF, 0x00, 0x1F1F),
            (AtomicRmwOp::UMin, 0xFF, 0x00, 0x1F00),
        ];
        for &(op, init_byte, rhs_val, expected_packed) in rmw_cases {
            let mut mir = MirModule::with_data_layout(dl);
            let i5_ty = mir.ty_int(IntBits::new(5).unwrap()).unwrap();
            let i8_ty = mir.ty_int(IntBits::I8).unwrap();
            let i32_ty = mir.ty_int(IntBits::I32).unwrap();
            let ptr_ty = mir.ty_ptr().unwrap();
            let sig = mir
                .intern_type(MirType::Func {
                    params: vec![],
                    ret: i32_ty,
                    variadic: false,
                })
                .unwrap();
            let fname = mir.intern("main").unwrap();
            let mut f = MirFunction::new(fname, sig, Linkage::External, sp);
            let slot = f
                .add_slot(StackSlot {
                    ty: i8_ty,
                    align: Some(1),
                    name: None,
                    span: sp,
                })
                .unwrap();
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);

            let (_, p) = f
                .append_inst(bb, InstKind::StackAddr(slot), Some(ptr_ty), sp)
                .unwrap();
            let (_, init_v) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I8, init_byte)),
                    Some(i8_ty),
                    sp,
                )
                .unwrap();
            let _ = f
                .append_inst(
                    bb,
                    InstKind::Store {
                        ptr: p.unwrap(),
                        val: init_v.unwrap(),
                        flags: MemFlags::default(),
                    },
                    None,
                    sp,
                )
                .unwrap();
            let (_, rhs_v) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::new(5).unwrap(), rhs_val)),
                    Some(i5_ty),
                    sp,
                )
                .unwrap();
            let (_, old_v) = f
                .append_inst(
                    bb,
                    InstKind::AtomicRmw {
                        op,
                        ptr: p.unwrap(),
                        val: rhs_v.unwrap(),
                        ordering: AtomicOrdering::AcqRel,
                    },
                    Some(i5_ty),
                    sp,
                )
                .unwrap();
            let (_, mem_raw) = f
                .append_inst(
                    bb,
                    InstKind::Load {
                        ptr: p.unwrap(),
                        ty: i8_ty,
                        flags: MemFlags::default(),
                    },
                    Some(i8_ty),
                    sp,
                )
                .unwrap();
            let (_, old32) = f
                .append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: old_v.unwrap(),
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, mem32) = f
                .append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: mem_raw.unwrap(),
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, sh8) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I32, 8)),
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, shifted) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Shl,
                        lhs: old32.unwrap(),
                        rhs: sh8.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, packed) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Or,
                        lhs: shifted.unwrap(),
                        rhs: mem32.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            f.set_terminator(bb, Terminator::Return(packed));
            let fid = mir.add_func(f).unwrap();

            let mut mir_interp = stratum_mir::MirInterpreter::new(
                &mir,
                InterpConfig {
                    layout: dl,
                    ..InterpConfig::default()
                },
            )
            .unwrap();
            let mir_res = mir_interp.call(fid, &[]).unwrap().value;
            assert_eq!(
                mir_res,
                InterpValue::int(IntBits::I32, u128::from(expected_packed)),
                "MirInterpreter mismatch for {op:?}"
            );

            let mut lir = lower_mir_to_lir(&mir, target).unwrap();
            assert_eq!(
                interpret(&lir, "main", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::I32(expected_packed)]),
                "Virtual LirInterpreter mismatch for {op:?}"
            );
            crate::regalloc::compile_lir(&mut lir).unwrap();
            assert_eq!(
                interpret(&lir, "main", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::I32(expected_packed)]),
                "Framed LirInterpreter mismatch for {op:?}"
            );
            let raised = crate::raise_mir::raise_lir_to_mir(&lir).unwrap();
            let mut raised_interp = stratum_mir::MirInterpreter::new(
                &raised,
                InterpConfig {
                    layout: dl,
                    ..InterpConfig::default()
                },
            )
            .unwrap();
            let raised_res = raised_interp.call_by_name("main", &[]).unwrap().value;
            assert_eq!(
                raised_res,
                InterpValue::int(IntBits::I32, u128::from(expected_packed)),
                "Raised MIR mismatch for {op:?}"
            );
        }

        // 3. AtomicCmpXchg on sub-width i1 and i5 (dirty upper bits in memory, both hit and miss).
        let cas_cases: &[(IntBits, u128, u128, u128, u32)] = &[
            // i1: mem=0x02 (logical 0), exp=0, des=1 -> old=0, ok=1, mem'=0x01
            (IntBits::I1, 0x02, 0, 1, (1 << 16) | 0x01),
            // i1: mem=0x03 (logical 1), exp=0, des=1 -> old=1, ok=0, mem'=0x03
            (IntBits::I1, 0x03, 0, 1, (1 << 8) | 0x03),
            // i5: mem=0xE5 (logical 5), exp=5, des=0x1B -> old=5, ok=1, mem'=0x1B
            (
                IntBits::new(5).unwrap(),
                0xE5,
                5,
                0x1B,
                (1 << 16) | (5 << 8) | 0x1B,
            ),
            // i5: mem=0xE5 (logical 5), exp=6, des=0x1B -> old=5, ok=0, mem'=0xE5
            (IntBits::new(5).unwrap(), 0xE5, 6, 0x1B, (5 << 8) | 0xE5),
        ];
        for &(bits, init_byte, exp_val, des_val, expected_packed) in cas_cases {
            let mut mir = MirModule::with_data_layout(dl);
            let i1_ty = mir.ty_i1().unwrap();
            let sub_ty = mir.ty_int(bits).unwrap();
            let i8_ty = mir.ty_int(IntBits::I8).unwrap();
            let i32_ty = mir.ty_int(IntBits::I32).unwrap();
            let ptr_ty = mir.ty_ptr().unwrap();
            let pair_ty = mir
                .intern_type(MirType::Struct {
                    name: None,
                    fields: vec![
                        StructField {
                            name: None,
                            ty: sub_ty,
                            bit_width: None,
                        },
                        StructField {
                            name: None,
                            ty: i1_ty,
                            bit_width: None,
                        },
                    ],
                    packed: false,
                })
                .unwrap();
            let sig = mir
                .intern_type(MirType::Func {
                    params: vec![],
                    ret: i32_ty,
                    variadic: false,
                })
                .unwrap();
            let fname = mir.intern("main").unwrap();
            let mut f = MirFunction::new(fname, sig, Linkage::External, sp);
            let slot = f
                .add_slot(StackSlot {
                    ty: i8_ty,
                    align: Some(1),
                    name: None,
                    span: sp,
                })
                .unwrap();
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);

            let (_, p) = f
                .append_inst(bb, InstKind::StackAddr(slot), Some(ptr_ty), sp)
                .unwrap();
            let (_, init_v) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I8, init_byte)),
                    Some(i8_ty),
                    sp,
                )
                .unwrap();
            let _ = f
                .append_inst(
                    bb,
                    InstKind::Store {
                        ptr: p.unwrap(),
                        val: init_v.unwrap(),
                        flags: MemFlags::default(),
                    },
                    None,
                    sp,
                )
                .unwrap();
            let (_, exp_v) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(bits, exp_val)),
                    Some(sub_ty),
                    sp,
                )
                .unwrap();
            let (_, des_v) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(bits, des_val)),
                    Some(sub_ty),
                    sp,
                )
                .unwrap();
            let (_, pair) = f
                .append_inst(
                    bb,
                    InstKind::AtomicCmpXchg {
                        ptr: p.unwrap(),
                        expected: exp_v.unwrap(),
                        desired: des_v.unwrap(),
                        success: AtomicOrdering::SeqCst,
                        failure: AtomicOrdering::Acquire,
                        weak: false,
                    },
                    Some(pair_ty),
                    sp,
                )
                .unwrap();
            let (_, old_v) = f
                .append_inst(
                    bb,
                    InstKind::ExtractValue {
                        agg: pair.unwrap(),
                        index: 0,
                    },
                    Some(sub_ty),
                    sp,
                )
                .unwrap();
            let (_, ok_v) = f
                .append_inst(
                    bb,
                    InstKind::ExtractValue {
                        agg: pair.unwrap(),
                        index: 1,
                    },
                    Some(i1_ty),
                    sp,
                )
                .unwrap();
            let (_, mem_raw) = f
                .append_inst(
                    bb,
                    InstKind::Load {
                        ptr: p.unwrap(),
                        ty: i8_ty,
                        flags: MemFlags::default(),
                    },
                    Some(i8_ty),
                    sp,
                )
                .unwrap();
            let (_, old32) = f
                .append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: old_v.unwrap(),
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, ok32) = f
                .append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: ok_v.unwrap(),
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, mem32) = f
                .append_inst(
                    bb,
                    InstKind::Cast {
                        op: CastOp::ZExt,
                        val: mem_raw.unwrap(),
                        to: i32_ty,
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, sh16) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I32, 16)),
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, sh8) = f
                .append_inst(
                    bb,
                    InstKind::Const(ConstValue::int(IntBits::I32, 8)),
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, ok_hi) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Shl,
                        lhs: ok32.unwrap(),
                        rhs: sh16.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, old_mid) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Shl,
                        lhs: old32.unwrap(),
                        rhs: sh8.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, p1) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Or,
                        lhs: ok_hi.unwrap(),
                        rhs: old_mid.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            let (_, packed) = f
                .append_inst(
                    bb,
                    InstKind::Binary {
                        op: stratum_mir::BinOp::Or,
                        lhs: p1.unwrap(),
                        rhs: mem32.unwrap(),
                    },
                    Some(i32_ty),
                    sp,
                )
                .unwrap();
            f.set_terminator(bb, Terminator::Return(packed));
            let fid = mir.add_func(f).unwrap();

            let mut mir_interp = stratum_mir::MirInterpreter::new(
                &mir,
                InterpConfig {
                    layout: dl,
                    ..InterpConfig::default()
                },
            )
            .unwrap();
            let mir_res = mir_interp.call(fid, &[]).unwrap().value;
            assert_eq!(
                mir_res,
                InterpValue::int(IntBits::I32, u128::from(expected_packed))
            );

            let mut lir = lower_mir_to_lir(&mir, target).unwrap();
            assert_eq!(
                interpret(&lir, "main", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::I32(expected_packed)])
            );
            crate::regalloc::compile_lir(&mut lir).unwrap();
            assert_eq!(
                interpret(&lir, "main", &[]).unwrap(),
                LirInterpResult::Return(vec![LirVal::I32(expected_packed)])
            );
        }
    }
}

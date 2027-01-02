//! On-demand target-portable internal helper functions synthesized during MIR → LIR lowering.
//!
//! Each helper is materialized at most once per [`LirModule`] with [`Linkage::Internal`] only
//! when a lowered MIR function actually requires it. Every helper uses standard scalar LIR
//! instructions so it executes identically under [`crate::LirInterpreter`] and compiles cleanly
//! across all 83 target ISA families without external `libm` or `compiler-rt` dependencies.

#![expect(
    clippy::similar_names,
    reason = "IEEE-754 mantissa, exponent, sign, and multi-limb register temporaries intentionally use parallel mathematical suffixes"
)]

use crate::alloc_prelude::*;
use crate::error::Result;
use crate::inst::{
    AddrMode, CallArg, CallRet, FloatBinOp, FloatPred, IntBinOp, IntPred, IntWidth, LirFloatKind,
    LirInstKind, LirTerm, LirType, MemSize, VReg,
};
use crate::model::{FuncRetSpec, LirBlockId, LirFuncId, LirFunction, LirModule};
use crate::target::{AbiLocation, RegRole};
use stratum_diagnostics::Span;
use stratum_mir::Linkage;
use stratum_utils::HashMap;

/// Identifies a lazily synthesized module-internal helper function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum HelperKind {
    /// IEEE-754 `f32` truncation toward zero.
    FTruncF32,
    /// IEEE-754 `f64` truncation toward zero.
    FTruncF64,
    /// IEEE-754 `f32` floor.
    FFloorF32,
    /// IEEE-754 `f64` floor.
    FFloorF64,
    /// IEEE-754 `f32` ceiling.
    FCeilF32,
    /// IEEE-754 `f64` ceiling.
    FCeilF64,
    /// IEEE-754 `f32` round (ties away from zero).
    FRoundF32,
    /// IEEE-754 `f64` round (ties away from zero).
    FRoundF64,
    /// IEEE-754 `f32` remainder (`a % b` / `fmodf`).
    FRemF32,
    /// IEEE-754 `f64` remainder (`a % b` / `fmod`).
    FRemF64,
    /// Single-rounded IEEE-754 `f32` fused multiply-add.
    FmaF32,
    /// Single-rounded IEEE-754 `f64` fused multiply-add.
    FmaF64,
    /// 128-bit unsigned division and remainder.
    UDivRemI128,
    /// Exact `u128 -> f32` conversion.
    U128ToF32,
    /// Exact `u128 -> f64` conversion.
    U128ToF64,
    /// Saturating `f64 -> u128` conversion.
    F64ToU128,
    /// Saturating `f64 -> i128` conversion.
    F64ToI128,
    /// Binary128 addition.
    F128Add,
    /// Binary128 multiplication.
    F128Mul,
    /// Binary128 division.
    F128Div,
    /// Binary128 remainder.
    F128Rem,
    /// Binary128 square root.
    F128Sqrt,
    /// Binary128 truncation toward zero.
    F128Trunc,
    /// Binary128 comparison (`0=Eq, 1=Lt, 2=Gt, 3=Uno`).
    F128Cmp,
    /// Binary128 fused multiply-add.
    F128Fma,
    /// Binary128 to `f32` conversion.
    F128ToF32,
    /// Binary128 to `f64` conversion.
    F128ToF64,
    /// `f64` to binary128 conversion.
    F64ToF128,
    /// `u128` to binary128 conversion.
    U128ToF128,
    /// Binary128 to `u128` conversion.
    F128ToU128,
    /// Binary128 to `i128` conversion.
    F128ToI128,
}

impl HelperKind {
    const fn base_name(self) -> &'static str {
        match self {
            Self::FTruncF32 => "__stratum_rt_ftrunc_f32",
            Self::FTruncF64 => "__stratum_rt_ftrunc_f64",
            Self::FFloorF32 => "__stratum_rt_ffloor_f32",
            Self::FFloorF64 => "__stratum_rt_ffloor_f64",
            Self::FCeilF32 => "__stratum_rt_fceil_f32",
            Self::FCeilF64 => "__stratum_rt_fceil_f64",
            Self::FRoundF32 => "__stratum_rt_fround_f32",
            Self::FRoundF64 => "__stratum_rt_fround_f64",
            Self::FRemF32 => "__stratum_rt_frem_f32",
            Self::FRemF64 => "__stratum_rt_frem_f64",
            Self::FmaF32 => "__stratum_rt_fma_f32",
            Self::FmaF64 => "__stratum_rt_fma_f64",
            Self::UDivRemI128 => "__stratum_rt_udivrem_i128",
            Self::U128ToF32 => "__stratum_rt_u128_to_f32",
            Self::U128ToF64 => "__stratum_rt_u128_to_f64",
            Self::F64ToU128 => "__stratum_rt_f64_to_u128",
            Self::F64ToI128 => "__stratum_rt_f64_to_i128",
            Self::F128Add => "__stratum_rt_f128_add",
            Self::F128Mul => "__stratum_rt_f128_mul",
            Self::F128Div => "__stratum_rt_f128_div",
            Self::F128Rem => "__stratum_rt_f128_rem",
            Self::F128Sqrt => "__stratum_rt_f128_sqrt",
            Self::F128Trunc => "__stratum_rt_f128_trunc",
            Self::F128Cmp => "__stratum_rt_f128_cmp",
            Self::F128Fma => "__stratum_rt_f128_fma",
            Self::F128ToF32 => "__stratum_rt_f128_to_f32",
            Self::F128ToF64 => "__stratum_rt_f128_to_f64",
            Self::F64ToF128 => "__stratum_rt_f64_to_f128",
            Self::U128ToF128 => "__stratum_rt_u128_to_f128",
            Self::F128ToU128 => "__stratum_rt_f128_to_u128",
            Self::F128ToI128 => "__stratum_rt_f128_to_i128",
        }
    }
}

/// Cache of lazily synthesized module-internal helper functions.
#[derive(Debug, Default)]
pub(crate) struct LowerHelperCache {
    funcs: HashMap<HelperKind, LirFuncId>,
}

impl LowerHelperCache {
    /// Returns the cached [`LirFuncId`] for `kind`, synthesizing it into `lir` on first use.
    pub(crate) fn ensure(
        &mut self,
        lir: &mut LirModule,
        kind: HelperKind,
        span: Span,
    ) -> Result<LirFuncId> {
        if let Some(&fid) = self.funcs.get(&kind) {
            return Ok(fid);
        }
        let name = alloc_unique_func_name(lir, kind.base_name());
        let fid = match kind {
            HelperKind::FTruncF32 => build_ftrunc(lir, &name, LirFloatKind::F32, span)?,
            HelperKind::FTruncF64 => build_ftrunc(lir, &name, LirFloatKind::F64, span)?,
            HelperKind::FFloorF32 => build_ffloor_ceil(lir, &name, LirFloatKind::F32, true, span)?,
            HelperKind::FFloorF64 => build_ffloor_ceil(lir, &name, LirFloatKind::F64, true, span)?,
            HelperKind::FCeilF32 => build_ffloor_ceil(lir, &name, LirFloatKind::F32, false, span)?,
            HelperKind::FCeilF64 => build_ffloor_ceil(lir, &name, LirFloatKind::F64, false, span)?,
            HelperKind::FRoundF32 => build_fround(lir, &name, LirFloatKind::F32, span)?,
            HelperKind::FRoundF64 => build_fround(lir, &name, LirFloatKind::F64, span)?,
            HelperKind::FRemF32 => build_frem(lir, &name, LirFloatKind::F32, span)?,
            HelperKind::FRemF64 => build_frem(lir, &name, LirFloatKind::F64, span)?,
            HelperKind::FmaF32 => build_fma_f32(lir, &name, span)?,
            HelperKind::FmaF64 => build_fma_f64(lir, &name, span)?,
            HelperKind::UDivRemI128 => crate::lower_wide::build_udivrem_i128(lir, &name, span)?,
            HelperKind::U128ToF32 => {
                crate::lower_wide::build_u128_to_float(lir, &name, true, span)?
            }
            HelperKind::U128ToF64 => {
                crate::lower_wide::build_u128_to_float(lir, &name, false, span)?
            }
            HelperKind::F64ToU128 => {
                crate::lower_wide::build_f64_to_int128(lir, &name, false, span)?
            }
            HelperKind::F64ToI128 => {
                crate::lower_wide::build_f64_to_int128(lir, &name, true, span)?
            }
            HelperKind::F128Add => crate::lower_wide::build_f128_add(lir, &name, span)?,
            HelperKind::F128Mul => crate::lower_wide::build_f128_mul(lir, &name, span)?,
            HelperKind::F128Div => crate::lower_wide::build_f128_div(lir, &name, span)?,
            HelperKind::F128Rem => crate::lower_wide::build_f128_rem(lir, &name, span)?,
            HelperKind::F128Sqrt => crate::lower_wide::build_f128_sqrt(lir, &name, span)?,
            HelperKind::F128Trunc => crate::lower_wide::build_f128_trunc(lir, &name, span)?,
            HelperKind::F128Cmp => crate::lower_wide::build_f128_cmp(lir, &name, span)?,
            HelperKind::F128Fma => crate::lower_wide::build_f128_fma(lir, &name, span)?,
            HelperKind::F128ToF32 => {
                crate::lower_wide::build_f128_to_float(lir, &name, true, span)?
            }
            HelperKind::F128ToF64 => {
                crate::lower_wide::build_f128_to_float(lir, &name, false, span)?
            }
            HelperKind::F64ToF128 => crate::lower_wide::build_f64_to_f128(lir, &name, span)?,
            HelperKind::U128ToF128 => crate::lower_wide::build_u128_to_f128(lir, &name, span)?,
            HelperKind::F128ToU128 => {
                crate::lower_wide::build_f128_to_int128(lir, &name, false, span)?
            }
            HelperKind::F128ToI128 => {
                crate::lower_wide::build_f128_to_int128(lir, &name, true, span)?
            }
        };
        self.funcs.insert(kind, fid);
        Ok(fid)
    }

    /// Consumes this cache and returns its mapping from [`HelperKind`] to [`LirFuncId`].
    pub(crate) fn into_map(self) -> HashMap<HelperKind, LirFuncId> {
        self.funcs
    }
}

/// Scans `mir` and synthesizes only the module-internal helper functions actually required by
/// its instructions and terminators.
#[expect(
    clippy::too_many_lines,
    reason = "exhaustively identifies on-demand software-lowered MIR operators, casts, and intrinsics"
)]
pub(crate) fn materialize_needed_helpers(
    mir: &stratum_mir::MirModule,
    lir: &mut LirModule,
) -> Result<HashMap<HelperKind, LirFuncId>> {
    use stratum_mir::{BinOp, CastOp, FloatKind, InstKind, Intrinsic, MirType};
    let mut cache = LowerHelperCache::default();
    let sp = crate::model::synthetic_span();
    let scalar_of = |ty: stratum_mir::MirTypeId| match mir.ty(ty) {
        MirType::Vector { elem, .. } => mir.ty(*elem),
        other => other,
    };
    for (_, mfunc) in mir.funcs() {
        for (_, mbb) in &mfunc.blocks {
            for &iid in &mbb.insts {
                let inst = mfunc.inst(iid);
                match &inst.kind {
                    InstKind::Binary { op, lhs, .. } => {
                        let ty = scalar_of(mfunc.value_ty(*lhs));
                        match (op, ty) {
                            (BinOp::FRem, MirType::Float(FloatKind::F32)) => {
                                let _ = cache.ensure(lir, HelperKind::FRemF32, sp)?;
                            }
                            (BinOp::FRem, MirType::Float(FloatKind::F64)) => {
                                let _ = cache.ensure(lir, HelperKind::FRemF64, sp)?;
                            }
                            (BinOp::FAdd | BinOp::FSub, MirType::Float(FloatKind::F128)) => {
                                let _ = cache.ensure(lir, HelperKind::F128Add, sp)?;
                            }
                            (BinOp::FMul, MirType::Float(FloatKind::F128)) => {
                                let _ = cache.ensure(lir, HelperKind::F128Mul, sp)?;
                            }
                            (BinOp::FDiv, MirType::Float(FloatKind::F128)) => {
                                let _ = cache.ensure(lir, HelperKind::F128Div, sp)?;
                            }
                            (BinOp::FRem, MirType::Float(FloatKind::F128)) => {
                                let _ = cache.ensure(lir, HelperKind::F128Rem, sp)?;
                            }
                            (
                                BinOp::UDiv | BinOp::URem | BinOp::SDiv | BinOp::SRem,
                                MirType::Int(bits),
                            ) if bits.bits() > 64 => {
                                let _ = cache.ensure(lir, HelperKind::UDivRemI128, sp)?;
                            }
                            (BinOp::Shl | BinOp::LShr | BinOp::AShr, MirType::Int(bits))
                                if bits.bits() > 64 && bits.bits() < 128 =>
                            {
                                let _ = cache.ensure(lir, HelperKind::UDivRemI128, sp)?;
                            }
                            _ => {}
                        }
                    }
                    InstKind::Cmp { lhs, .. } => {
                        if matches!(
                            scalar_of(mfunc.value_ty(*lhs)),
                            MirType::Float(FloatKind::F128)
                        ) {
                            let _ = cache.ensure(lir, HelperKind::F128Cmp, sp)?;
                        }
                    }
                    InstKind::Cast { op, val, to } => {
                        let fty = scalar_of(mfunc.value_ty(*val));
                        let tty = scalar_of(*to);
                        match (op, fty, tty) {
                            (
                                CastOp::SiToFp | CastOp::UiToFp,
                                MirType::Int(bits),
                                MirType::Float(fk),
                            ) if bits.bits() > 64 || *fk == FloatKind::F128 => {
                                let hk = match fk {
                                    FloatKind::F32 => HelperKind::U128ToF32,
                                    FloatKind::F64 => HelperKind::U128ToF64,
                                    FloatKind::F128 => HelperKind::U128ToF128,
                                };
                                let _ = cache.ensure(lir, hk, sp)?;
                            }
                            (
                                CastOp::FpToSi,
                                MirType::Float(FloatKind::F32 | FloatKind::F64),
                                MirType::Int(bits),
                            ) if bits.bits() > 64 => {
                                let _ = cache.ensure(lir, HelperKind::F64ToI128, sp)?;
                            }
                            (
                                CastOp::FpToUi,
                                MirType::Float(FloatKind::F32 | FloatKind::F64),
                                MirType::Int(bits),
                            ) if bits.bits() > 64 => {
                                let _ = cache.ensure(lir, HelperKind::F64ToU128, sp)?;
                            }
                            (CastOp::FpToSi, MirType::Float(FloatKind::F128), MirType::Int(_)) => {
                                let _ = cache.ensure(lir, HelperKind::F128ToI128, sp)?;
                            }
                            (CastOp::FpToUi, MirType::Float(FloatKind::F128), MirType::Int(_)) => {
                                let _ = cache.ensure(lir, HelperKind::F128ToU128, sp)?;
                            }
                            (
                                CastOp::FpTrunc,
                                MirType::Float(FloatKind::F128),
                                MirType::Float(FloatKind::F32),
                            ) => {
                                let _ = cache.ensure(lir, HelperKind::F128ToF32, sp)?;
                            }
                            (
                                CastOp::FpTrunc,
                                MirType::Float(FloatKind::F128),
                                MirType::Float(FloatKind::F64),
                            ) => {
                                let _ = cache.ensure(lir, HelperKind::F128ToF64, sp)?;
                            }
                            (
                                CastOp::FpExt,
                                MirType::Float(FloatKind::F32 | FloatKind::F64),
                                MirType::Float(FloatKind::F128),
                            ) => {
                                let _ = cache.ensure(lir, HelperKind::F64ToF128, sp)?;
                            }
                            _ => {}
                        }
                    }
                    InstKind::CallIntrinsic { intrinsic, args } => {
                        let first_ty = args.first().map(|&v| scalar_of(mfunc.value_ty(v)));
                        match (intrinsic, first_ty) {
                            (Intrinsic::FTrunc, Some(MirType::Float(FloatKind::F32))) => {
                                let _ = cache.ensure(lir, HelperKind::FTruncF32, sp)?;
                            }
                            (Intrinsic::FTrunc, Some(MirType::Float(FloatKind::F64))) => {
                                let _ = cache.ensure(lir, HelperKind::FTruncF64, sp)?;
                            }
                            (Intrinsic::FFloor, Some(MirType::Float(FloatKind::F32))) => {
                                let _ = cache.ensure(lir, HelperKind::FFloorF32, sp)?;
                            }
                            (Intrinsic::FFloor, Some(MirType::Float(FloatKind::F64))) => {
                                let _ = cache.ensure(lir, HelperKind::FFloorF64, sp)?;
                            }
                            (Intrinsic::FCeil, Some(MirType::Float(FloatKind::F32))) => {
                                let _ = cache.ensure(lir, HelperKind::FCeilF32, sp)?;
                            }
                            (Intrinsic::FCeil, Some(MirType::Float(FloatKind::F64))) => {
                                let _ = cache.ensure(lir, HelperKind::FCeilF64, sp)?;
                            }
                            (Intrinsic::FRound, Some(MirType::Float(FloatKind::F32))) => {
                                let _ = cache.ensure(lir, HelperKind::FRoundF32, sp)?;
                            }
                            (Intrinsic::FRound, Some(MirType::Float(FloatKind::F64))) => {
                                let _ = cache.ensure(lir, HelperKind::FRoundF64, sp)?;
                            }
                            (Intrinsic::Fma, Some(MirType::Float(FloatKind::F32))) => {
                                let _ = cache.ensure(lir, HelperKind::FmaF32, sp)?;
                            }
                            (Intrinsic::Fma, Some(MirType::Float(FloatKind::F64))) => {
                                let _ = cache.ensure(lir, HelperKind::FmaF64, sp)?;
                            }
                            (Intrinsic::FSqrt, Some(MirType::Float(FloatKind::F128))) => {
                                let _ = cache.ensure(lir, HelperKind::F128Sqrt, sp)?;
                            }
                            (Intrinsic::FTrunc, Some(MirType::Float(FloatKind::F128))) => {
                                let _ = cache.ensure(lir, HelperKind::F128Trunc, sp)?;
                            }
                            (
                                Intrinsic::FFloor | Intrinsic::FCeil | Intrinsic::FRound,
                                Some(MirType::Float(FloatKind::F128)),
                            ) => {
                                let _ = cache.ensure(lir, HelperKind::F128Trunc, sp)?;
                                let _ = cache.ensure(lir, HelperKind::F128Cmp, sp)?;
                                let _ = cache.ensure(lir, HelperKind::F128Add, sp)?;
                            }
                            (
                                Intrinsic::FMin | Intrinsic::FMax,
                                Some(MirType::Float(FloatKind::F128)),
                            ) => {
                                let _ = cache.ensure(lir, HelperKind::F128Cmp, sp)?;
                            }
                            (Intrinsic::Fma, Some(MirType::Float(FloatKind::F128))) => {
                                let _ = cache.ensure(lir, HelperKind::F128Fma, sp)?;
                            }
                            (Intrinsic::Rotl | Intrinsic::Rotr, Some(MirType::Int(bits)))
                                if bits.bits() > 64 && bits.bits() < 128 =>
                            {
                                let _ = cache.ensure(lir, HelperKind::UDivRemI128, sp)?;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(cache.into_map())
}

/// Allocates a function name in `lir` that does not collide with any existing function.
pub(crate) fn alloc_unique_func_name(lir: &LirModule, base: &str) -> String {
    if lir.find_func(base).is_none() {
        return base.to_string();
    }
    let mut idx = 1_u32;
    loop {
        let candidate = format!("{base}_{idx}");
        if lir.find_func(&candidate).is_none() {
            return candidate;
        }
        idx = idx.saturating_add(1);
    }
}

/// Allocates a global name in `lir` that does not collide with any existing global.
pub(crate) fn alloc_unique_global_name(lir: &LirModule, base: &str) -> String {
    if lir.find_global(base).is_none() {
        return base.to_string();
    }
    let mut idx = 1_u32;
    loop {
        let candidate = format!("{base}_{idx}");
        if lir.find_global(&candidate).is_none() {
            return candidate;
        }
        idx = idx.saturating_add(1);
    }
}

/// Ergonomic builder for synthesizing verified `Virtual` LIR helper functions.
pub(crate) struct LirFnBuilder<'a> {
    pub(crate) func: &'a mut LirFunction,
    pub(crate) bb: LirBlockId,
    pub(crate) ret_loc: Option<AbiLocation>,
    pub(crate) span: Span,
}

impl<'a> LirFnBuilder<'a> {
    /// Creates a new internal helper function in `lir`, binds ABI parameters into general vregs,
    /// and returns `(fid, entry_general_param_vregs)`.
    pub(crate) fn start_helper(
        lir: &mut LirModule,
        name: &str,
        param_types: &[LirType],
        ret_ty: Option<LirType>,
        span: Span,
    ) -> Result<(LirFuncId, Vec<VReg>, Option<AbiLocation>)> {
        let target = lir.target();
        let sym = lir.intern(name)?;
        let mut func = LirFunction::new(sym, Linkage::Internal, span);
        let param_locs = target.assign_typed_arg_locations(param_types);
        let ret_loc = ret_ty.map(|rt| {
            let loc = target.assign_ret_location(rt.reg_class());
            func.returns.push(FuncRetSpec { ty: rt, loc });
            loc
        });
        let entry = func.add_block(None, span)?;
        func.entry = Some(entry);

        let mut gen_params = Vec::with_capacity(param_types.len());
        for (idx, (&lty, &loc)) in param_types.iter().zip(param_locs.iter()).enumerate() {
            let role = match loc {
                AbiLocation::Reg(phys) => RegRole::Fixed(phys),
                AbiLocation::Stack(_) => RegRole::Arg(u8::try_from(idx).unwrap_or(u8::MAX)),
            };
            let pv = func.add_vreg(lty, role)?;
            func.params.push(CallArg { vreg: pv, loc });
            let gv = func.add_vreg(lty, RegRole::General)?;
            let _ = func.append_inst(entry, LirInstKind::Move { dst: gv, src: pv }, span)?;
            gen_params.push(gv);
        }
        let fid = lir.add_func(func)?;
        Ok((fid, gen_params, ret_loc))
    }

    pub(crate) fn new(
        func: &'a mut LirFunction,
        bb: LirBlockId,
        ret_loc: Option<AbiLocation>,
        span: Span,
    ) -> Self {
        Self {
            func,
            bb,
            ret_loc,
            span,
        }
    }

    pub(crate) fn vreg(&mut self, ty: LirType) -> Result<VReg> {
        self.func.add_vreg(ty, RegRole::General)
    }

    pub(crate) fn emit(&mut self, kind: LirInstKind) -> Result<()> {
        let _ = self.func.append_inst(self.bb, kind, self.span)?;
        Ok(())
    }

    pub(crate) fn new_block(&mut self) -> Result<LirBlockId> {
        self.func.add_block(None, self.span)
    }

    pub(crate) fn switch_to(&mut self, bb: LirBlockId) {
        self.bb = bb;
    }

    pub(crate) fn c_int(&mut self, w: IntWidth, value: u64) -> Result<VReg> {
        let dst = self.vreg(w.to_lir_type())?;
        self.emit(LirInstKind::ConstInt {
            dst,
            value: w.trunc(value),
        })?;
        Ok(dst)
    }

    pub(crate) fn c8(&mut self, value: u8) -> Result<VReg> {
        self.c_int(IntWidth::I8, u64::from(value))
    }

    pub(crate) fn c32(&mut self, value: u32) -> Result<VReg> {
        self.c_int(IntWidth::I32, u64::from(value))
    }

    pub(crate) fn c64(&mut self, value: u64) -> Result<VReg> {
        self.c_int(IntWidth::I64, value)
    }

    pub(crate) fn cf32(&mut self, bits: u32) -> Result<VReg> {
        let dst = self.vreg(LirType::F32)?;
        self.emit(LirInstKind::ConstFloat32 { dst, bits })?;
        Ok(dst)
    }

    pub(crate) fn cf64(&mut self, bits: u64) -> Result<VReg> {
        let dst = self.vreg(LirType::F64)?;
        self.emit(LirInstKind::ConstFloat64 { dst, bits })?;
        Ok(dst)
    }

    pub(crate) fn mov(&mut self, dst: VReg, src: VReg) -> Result<()> {
        self.emit(LirInstKind::Move { dst, src })
    }

    pub(crate) fn bitcast(&mut self, dst_ty: LirType, src: VReg) -> Result<VReg> {
        let dst = self.vreg(dst_ty)?;
        self.emit(LirInstKind::BitCast { dst, src })?;
        Ok(dst)
    }

    pub(crate) fn ibin(&mut self, op: IntBinOp, w: IntWidth, lhs: VReg, rhs: VReg) -> Result<VReg> {
        let dst = self.vreg(w.to_lir_type())?;
        self.emit(LirInstKind::IntBin {
            op,
            width: w,
            dst,
            lhs,
            rhs,
        })?;
        Ok(dst)
    }

    pub(crate) fn iun(&mut self, op: crate::inst::IntUnOp, w: IntWidth, src: VReg) -> Result<VReg> {
        let dst = self.vreg(w.to_lir_type())?;
        self.emit(LirInstKind::IntUnary {
            op,
            width: w,
            dst,
            src,
        })?;
        Ok(dst)
    }

    pub(crate) fn icmp(
        &mut self,
        pred: IntPred,
        w: IntWidth,
        lhs: VReg,
        rhs: VReg,
    ) -> Result<VReg> {
        let dst = self.vreg(LirType::I8)?;
        self.emit(LirInstKind::IntCmp {
            pred,
            width: w,
            dst,
            lhs,
            rhs,
        })?;
        Ok(dst)
    }

    pub(crate) fn fbin(
        &mut self,
        op: FloatBinOp,
        kind: LirFloatKind,
        lhs: VReg,
        rhs: VReg,
    ) -> Result<VReg> {
        let dst = self.vreg(kind.to_lir_type())?;
        self.emit(LirInstKind::FloatBin {
            op,
            kind,
            dst,
            lhs,
            rhs,
        })?;
        Ok(dst)
    }

    pub(crate) fn fcmp(
        &mut self,
        pred: FloatPred,
        kind: LirFloatKind,
        lhs: VReg,
        rhs: VReg,
    ) -> Result<VReg> {
        let dst = self.vreg(LirType::I8)?;
        self.emit(LirInstKind::FloatCmp {
            pred,
            kind,
            dst,
            lhs,
            rhs,
        })?;
        Ok(dst)
    }

    pub(crate) fn sel(&mut self, cond: VReg, then_val: VReg, else_val: VReg) -> Result<VReg> {
        let ty = self.func.vreg(then_val).ty;
        let dst = self.vreg(ty)?;
        self.emit(LirInstKind::Select {
            dst,
            cond,
            then_val,
            else_val,
        })?;
        Ok(dst)
    }

    pub(crate) fn zext(&mut self, from: IntWidth, to: IntWidth, src: VReg) -> Result<VReg> {
        if from == to {
            return Ok(src);
        }
        let dst = self.vreg(to.to_lir_type())?;
        self.emit(LirInstKind::IntExtend {
            signed: false,
            from,
            to,
            dst,
            src,
        })?;
        Ok(dst)
    }

    pub(crate) fn trunc(&mut self, from: IntWidth, to: IntWidth, src: VReg) -> Result<VReg> {
        if from == to {
            return Ok(src);
        }
        let dst = self.vreg(to.to_lir_type())?;
        self.emit(LirInstKind::IntTrunc { from, to, dst, src })?;
        Ok(dst)
    }

    pub(crate) fn store(&mut self, addr: AddrMode, val: VReg, size: MemSize) -> Result<()> {
        self.emit(LirInstKind::Store {
            addr,
            val,
            size,
            volatile: false,
        })
    }

    pub(crate) fn jump(&mut self, target: LirBlockId) {
        self.func.set_terminator(self.bb, LirTerm::Jump(target));
    }

    pub(crate) fn br(&mut self, cond: VReg, then_bb: LirBlockId, else_bb: LirBlockId) {
        self.func.set_terminator(
            self.bb,
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            },
        );
    }

    pub(crate) fn ret_val(&mut self, val: VReg) {
        let mut rets = Vec::new();
        if let Some(loc) = self.ret_loc {
            rets.push(CallRet { vreg: val, loc });
        }
        self.func.set_terminator(self.bb, LirTerm::Return(rets));
    }

    pub(crate) fn ret_void(&mut self) {
        self.func
            .set_terminator(self.bb, LirTerm::Return(Vec::new()));
    }

    pub(crate) fn trap(&mut self, code: u32) {
        self.func.set_terminator(self.bb, LirTerm::Trap(code));
    }
}

/// Emits branchless IEEE-754 truncation toward zero (`ftrunc`) for `f32` or `f64`.
fn emit_ftrunc_inline(b: &mut LirFnBuilder<'_>, x: VReg, kind: LirFloatKind) -> Result<VReg> {
    let (iw, sign_mask, frac_bits, bias, max_int_exp) = match kind {
        LirFloatKind::F32 => (IntWidth::I32, 0x8000_0000_u64, 23_u64, 127_u64, 150_u64),
        LirFloatKind::F64 => (
            IntWidth::I64,
            0x8000_0000_0000_0000_u64,
            52_u64,
            1023_u64,
            1075_u64,
        ),
    };
    let exp_mask = if kind == LirFloatKind::F32 {
        0xff_u64
    } else {
        0x7ff_u64
    };
    let bits = b.bitcast(iw.to_lir_type(), x)?;
    let c_sign = b.c_int(iw, sign_mask)?;
    let c_fb = b.c_int(iw, frac_bits)?;
    let c_emask = b.c_int(iw, exp_mask)?;
    let c_bias = b.c_int(iw, bias)?;
    let c_max_int = b.c_int(iw, max_int_exp)?;
    let c_zero = b.c_int(iw, 0)?;
    let c_one = b.c_int(iw, 1)?;

    let sign = b.ibin(IntBinOp::And, iw, bits, c_sign)?;
    let exp_shifted = b.ibin(IntBinOp::LShr, iw, bits, c_fb)?;
    let exp = b.ibin(IntBinOp::And, iw, exp_shifted, c_emask)?;

    let lt_one = b.icmp(IntPred::ULt, iw, exp, c_bias)?;
    let ge_int = b.icmp(IntPred::UGe, iw, exp, c_max_int)?;
    let in_frac_raw = b.ibin(IntBinOp::Or, IntWidth::I8, lt_one, ge_int)?;
    let raw_shift = b.ibin(IntBinOp::Sub, iw, c_max_int, exp)?;
    let safe_shift = b.sel(in_frac_raw, c_zero, raw_shift)?;
    let pow2 = b.ibin(IntBinOp::Shl, iw, c_one, safe_shift)?;
    let frac_mask = b.ibin(IntBinOp::Sub, iw, pow2, c_one)?;
    let keep_mask = b.iun(crate::inst::IntUnOp::Not, iw, frac_mask)?;
    let masked = b.ibin(IntBinOp::And, iw, bits, keep_mask)?;

    let mid = b.sel(ge_int, bits, masked)?;
    let out_bits = b.sel(lt_one, sign, mid)?;
    b.bitcast(kind.to_lir_type(), out_bits)
}

fn build_ftrunc(
    lir: &mut LirModule,
    name: &str,
    kind: LirFloatKind,
    span: Span,
) -> Result<LirFuncId> {
    let fty = kind.to_lir_type();
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(lir, name, &[fty], Some(fty), span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let x = *params.first().unwrap_or(&VReg::from_raw(0));
    let res = emit_ftrunc_inline(&mut b, x, kind)?;
    b.ret_val(res);
    Ok(fid)
}

fn build_ffloor_ceil(
    lir: &mut LirModule,
    name: &str,
    kind: LirFloatKind,
    is_floor: bool,
    span: Span,
) -> Result<LirFuncId> {
    let fty = kind.to_lir_type();
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(lir, name, &[fty], Some(fty), span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let x = *params.first().unwrap_or(&VReg::from_raw(0));
    let t = emit_ftrunc_inline(&mut b, x, kind)?;
    let one = match kind {
        LirFloatKind::F32 => b.cf32(1.0_f32.to_bits())?,
        LirFloatKind::F64 => b.cf64(1.0_f64.to_bits())?,
    };
    let (pred, adj_op) = if is_floor {
        (FloatPred::OLt, FloatBinOp::FSub)
    } else {
        (FloatPred::OGt, FloatBinOp::FAdd)
    };
    let need_adj = b.fcmp(pred, kind, x, t)?;
    let adj = b.fbin(adj_op, kind, t, one)?;
    let res = b.sel(need_adj, adj, t)?;
    b.ret_val(res);
    Ok(fid)
}

fn build_fround(
    lir: &mut LirModule,
    name: &str,
    kind: LirFloatKind,
    span: Span,
) -> Result<LirFuncId> {
    let fty = kind.to_lir_type();
    let (iw, sign_mask, one_val, half_val) = match kind {
        LirFloatKind::F32 => (
            IntWidth::I32,
            0x8000_0000_u64,
            u64::from(1.0_f32.to_bits()),
            u64::from(0.5_f32.to_bits()),
        ),
        LirFloatKind::F64 => (
            IntWidth::I64,
            0x8000_0000_0000_0000_u64,
            1.0_f64.to_bits(),
            0.5_f64.to_bits(),
        ),
    };
    let (fid, params, ret_loc) = LirFnBuilder::start_helper(lir, name, &[fty], Some(fty), span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let x = *params.first().unwrap_or(&VReg::from_raw(0));

    let bits = b.bitcast(iw.to_lir_type(), x)?;
    let c_sign = b.c_int(iw, sign_mask)?;
    let c_abs_mask = b.c_int(iw, iw.trunc(!sign_mask))?;
    let sign_bit = b.ibin(IntBinOp::And, iw, bits, c_sign)?;
    let abs_bits = b.ibin(IntBinOp::And, iw, bits, c_abs_mask)?;
    let abs_f = b.bitcast(fty, abs_bits)?;
    let t = emit_ftrunc_inline(&mut b, abs_f, kind)?;
    let frac = b.fbin(FloatBinOp::FSub, kind, abs_f, t)?;
    let half = match kind {
        LirFloatKind::F32 =>
        {
            #[expect(clippy::cast_possible_truncation, reason = "f32 bits fit in u32")]
            b.cf32(half_val as u32)?
        }
        LirFloatKind::F64 => b.cf64(half_val)?,
    };
    let one = match kind {
        LirFloatKind::F32 =>
        {
            #[expect(clippy::cast_possible_truncation, reason = "f32 bits fit in u32")]
            b.cf32(one_val as u32)?
        }
        LirFloatKind::F64 => b.cf64(one_val)?,
    };
    let ge_half = b.fcmp(FloatPred::OGe, kind, frac, half)?;
    let t_plus_one = b.fbin(FloatBinOp::FAdd, kind, t, one)?;
    let rounded = b.sel(ge_half, t_plus_one, t)?;
    let rounded_bits = b.bitcast(iw.to_lir_type(), rounded)?;
    let signed_bits = b.ibin(IntBinOp::Or, iw, rounded_bits, sign_bit)?;
    let signed_f = b.bitcast(fty, signed_bits)?;
    let is_nan = b.fcmp(FloatPred::Uno, kind, x, x)?;
    let res = b.sel(is_nan, x, signed_f)?;
    b.ret_val(res);
    Ok(fid)
}

/// Builds an exact IEEE-754 remainder helper (`a % b` / `fmod`) using only `I32`/`F32` (for
/// `F32`) or `I64`/`F64` (for `F64`).
#[expect(
    clippy::too_many_lines,
    reason = "complete bit-exact IEEE-754 binary remainder reduction handling NaN, Inf, zero, and subnormals"
)]
fn build_frem(
    lir: &mut LirModule,
    name: &str,
    kind: LirFloatKind,
    span: Span,
) -> Result<LirFuncId> {
    let fty = kind.to_lir_type();
    let (iw, sign_mask, exp_mask, frac_bits, frac_mask, imp_bit, bias, lead_adj, qnan_bits) =
        match kind {
            LirFloatKind::F32 => (
                IntWidth::I32,
                0x8000_0000_u64,
                0xff_u64,
                23_u64,
                0x007f_ffff_u64,
                1_u64 << 23,
                127_u64,
                8_u64,
                0x7fc0_0000_u64,
            ),
            LirFloatKind::F64 => (
                IntWidth::I64,
                0x8000_0000_0000_0000_u64,
                0x7ff_u64,
                52_u64,
                (1_u64 << 52) - 1,
                1_u64 << 52,
                1023_u64,
                11_u64,
                0x7ff8_0000_0000_0000_u64,
            ),
        };
    let ity = iw.to_lir_type();
    let (fid, params, ret_loc) =
        LirFnBuilder::start_helper(lir, name, &[fty, fty], Some(fty), span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a = *params.first().unwrap_or(&VReg::from_raw(0));
    let bv = *params.get(1).unwrap_or(&VReg::from_raw(0));

    let ab = b.bitcast(ity, a)?;
    let bb_bits = b.bitcast(ity, bv)?;
    let c_sign = b.c_int(iw, sign_mask)?;
    let c_fb = b.c_int(iw, frac_bits)?;
    let c_emask = b.c_int(iw, exp_mask)?;
    let c_fmask = b.c_int(iw, frac_mask)?;
    let c_imp = b.c_int(iw, imp_bit)?;
    let c_zero = b.c_int(iw, 0)?;
    let c_one = b.c_int(iw, 1)?;
    let c_bias = b.c_int(iw, bias)?;
    let c_lead = b.c_int(iw, lead_adj)?;

    let sa = b.ibin(IntBinOp::And, iw, ab, c_sign)?;
    let ea_s = b.ibin(IntBinOp::LShr, iw, ab, c_fb)?;
    let ea_raw = b.ibin(IntBinOp::And, iw, ea_s, c_emask)?;
    let fa = b.ibin(IntBinOp::And, iw, ab, c_fmask)?;

    let eb_s = b.ibin(IntBinOp::LShr, iw, bb_bits, c_fb)?;
    let eb_raw = b.ibin(IntBinOp::And, iw, eb_s, c_emask)?;
    let fb = b.ibin(IntBinOp::And, iw, bb_bits, c_fmask)?;

    let a_max = b.icmp(IntPred::Eq, iw, ea_raw, c_emask)?;
    let b_max = b.icmp(IntPred::Eq, iw, eb_raw, c_emask)?;
    let fa_zero = b.icmp(IntPred::Eq, iw, fa, c_zero)?;
    let fb_zero = b.icmp(IntPred::Eq, iw, fb, c_zero)?;
    let fb_nz = b.icmp(IntPred::Ne, iw, fb, c_zero)?;
    let ea_zero = b.icmp(IntPred::Eq, iw, ea_raw, c_zero)?;
    let eb_zero = b.icmp(IntPred::Eq, iw, eb_raw, c_zero)?;

    let b_nan = b.ibin(IntBinOp::And, IntWidth::I8, b_max, fb_nz)?;
    let b_is_zero = b.ibin(IntBinOp::And, IntWidth::I8, eb_zero, fb_zero)?;
    let nan_cond1 = b.ibin(IntBinOp::Or, IntWidth::I8, a_max, b_nan)?;
    let ret_nan = b.ibin(IntBinOp::Or, IntWidth::I8, nan_cond1, b_is_zero)?;

    let bb_nan = b.new_block()?;
    let bb_chk_a = b.new_block()?;
    let bb_ret_a = b.new_block()?;
    let bb_decomp = b.new_block()?;
    let bb_loop = b.new_block()?;
    let bb_loop_body = b.new_block()?;
    let bb_after_loop = b.new_block()?;
    let bb_ret_zero = b.new_block()?;
    let bb_pack = b.new_block()?;

    b.br(ret_nan, bb_nan, bb_chk_a);

    // Return QNaN (preserving a/b NaN payload when present).
    b.switch_to(bb_nan);
    let qnan_c = b.c_int(iw, qnan_bits)?;
    let a_quiet = b.ibin(IntBinOp::Or, iw, ab, qnan_c)?;
    let b_quiet = b.ibin(IntBinOp::Or, iw, bb_bits, qnan_c)?;
    let fa_nz = b.icmp(IntPred::Ne, iw, fa, c_zero)?;
    let a_nan = b.ibin(IntBinOp::And, IntWidth::I8, a_max, fa_nz)?;
    let nan_b_or_q = b.sel(b_nan, b_quiet, qnan_c)?;
    let nan_bits = b.sel(a_nan, a_quiet, nan_b_or_q)?;
    let nan_f = b.bitcast(fty, nan_bits)?;
    b.ret_val(nan_f);

    // If a == 0 or b == Inf -> return a unchanged.
    b.switch_to(bb_chk_a);
    let a_is_zero = b.ibin(IntBinOp::And, IntWidth::I8, ea_zero, fa_zero)?;
    let b_is_inf = b.ibin(IntBinOp::And, IntWidth::I8, b_max, fb_zero)?;
    let ret_a_early = b.ibin(IntBinOp::Or, IntWidth::I8, a_is_zero, b_is_inf)?;
    b.br(ret_a_early, bb_ret_a, bb_decomp);

    b.switch_to(bb_ret_a);
    b.ret_val(a);

    // Decompose finite non-zero |a| and |b| into signed unbiased exponents and normalized sigs.
    b.switch_to(bb_decomp);
    let c_min_exp = b.c_int(iw, iw.trunc(1_u64.wrapping_sub(bias)))?;

    let fa_clz = b.iun(crate::inst::IntUnOp::Clz, iw, fa)?;
    let fa_sh_raw = b.ibin(IntBinOp::Sub, iw, fa_clz, c_lead)?;
    let fa_sh = b.sel(ea_zero, fa_sh_raw, c_zero)?;
    let ma_sub = b.ibin(IntBinOp::Shl, iw, fa, fa_sh)?;
    let ma_norm = b.ibin(IntBinOp::Or, iw, fa, c_imp)?;
    let ma = b.sel(ea_zero, ma_sub, ma_norm)?;
    let ea_sub = b.ibin(IntBinOp::Sub, iw, c_min_exp, fa_sh)?;
    let ea_norm = b.ibin(IntBinOp::Sub, iw, ea_raw, c_bias)?;
    let ea = b.sel(ea_zero, ea_sub, ea_norm)?;

    let fb_clz = b.iun(crate::inst::IntUnOp::Clz, iw, fb)?;
    let fb_sh_raw = b.ibin(IntBinOp::Sub, iw, fb_clz, c_lead)?;
    let fb_sh = b.sel(eb_zero, fb_sh_raw, c_zero)?;
    let mb_sub = b.ibin(IntBinOp::Shl, iw, fb, fb_sh)?;
    let mb_norm = b.ibin(IntBinOp::Or, iw, fb, c_imp)?;
    let mb = b.sel(eb_zero, mb_sub, mb_norm)?;
    let eb_sub = b.ibin(IntBinOp::Sub, iw, c_min_exp, fb_sh)?;
    let eb_norm = b.ibin(IntBinOp::Sub, iw, eb_raw, c_bias)?;
    let eb = b.sel(eb_zero, eb_sub, eb_norm)?;

    // If |a| < |b|, return a.
    let ea_lt_eb = b.icmp(IntPred::SLt, iw, ea, eb)?;
    let ea_eq_eb = b.icmp(IntPred::Eq, iw, ea, eb)?;
    let ma_lt_mb = b.icmp(IntPred::ULt, iw, ma, mb)?;
    let tie_lt = b.ibin(IntBinOp::And, IntWidth::I8, ea_eq_eb, ma_lt_mb)?;
    let a_lt_b = b.ibin(IntBinOp::Or, IntWidth::I8, ea_lt_eb, tie_lt)?;

    let rem_var = b.vreg(ity)?;
    let cnt_var = b.vreg(ity)?;
    b.mov(rem_var, ma)?;
    let diff = b.ibin(IntBinOp::Sub, iw, ea, eb)?;
    b.mov(cnt_var, diff)?;
    b.br(a_lt_b, bb_ret_a, bb_loop);

    // Loop while cnt > 0: if rem >= mb { rem -= mb }; rem <<= 1; cnt -= 1;
    b.switch_to(bb_loop);
    let has_more = b.icmp(IntPred::SGt, iw, cnt_var, c_zero)?;
    b.br(has_more, bb_loop_body, bb_after_loop);

    b.switch_to(bb_loop_body);
    let ge_mb = b.icmp(IntPred::UGe, iw, rem_var, mb)?;
    let sub_mb = b.ibin(IntBinOp::Sub, iw, rem_var, mb)?;
    let reduced = b.sel(ge_mb, sub_mb, rem_var)?;
    let shifted = b.ibin(IntBinOp::Shl, iw, reduced, c_one)?;
    let next_cnt = b.ibin(IntBinOp::Sub, iw, cnt_var, c_one)?;
    b.mov(rem_var, shifted)?;
    b.mov(cnt_var, next_cnt)?;
    b.jump(bb_loop);

    // Final subtraction step.
    b.switch_to(bb_after_loop);
    let ge_final = b.icmp(IntPred::UGe, iw, rem_var, mb)?;
    let sub_final = b.ibin(IntBinOp::Sub, iw, rem_var, mb)?;
    let rem_final = b.sel(ge_final, sub_final, rem_var)?;
    let is_zero_rem = b.icmp(IntPred::Eq, iw, rem_final, c_zero)?;
    b.br(is_zero_rem, bb_ret_zero, bb_pack);

    b.switch_to(bb_ret_zero);
    let zero_f = b.bitcast(fty, sa)?;
    b.ret_val(zero_f);

    // Normalize non-zero `rem_final` and pack normal or subnormal IEEE-754 result.
    b.switch_to(bb_pack);
    let r_clz = b.iun(crate::inst::IntUnOp::Clz, iw, rem_final)?;
    let lz = b.ibin(IntBinOp::Sub, iw, r_clz, c_lead)?;
    let sig = b.ibin(IntBinOp::Shl, iw, rem_final, lz)?;
    let unbiased = b.ibin(IntBinOp::Sub, iw, eb, lz)?;
    let biased = b.ibin(IntBinOp::Add, iw, unbiased, c_bias)?;
    let is_norm = b.icmp(IntPred::SGt, iw, biased, c_zero)?;

    let exp_field = b.ibin(IntBinOp::Shl, iw, biased, c_fb)?;
    let frac_field = b.ibin(IntBinOp::And, iw, sig, c_fmask)?;
    let norm_body = b.ibin(IntBinOp::Or, iw, exp_field, frac_field)?;

    let rshift_raw = b.ibin(IntBinOp::Sub, iw, c_one, biased)?;
    let max_sub_sh = b.c_int(iw, frac_bits + 1)?;
    let too_small = b.icmp(IntPred::UGt, iw, rshift_raw, max_sub_sh)?;
    let bad_sub = b.ibin(IntBinOp::Or, IntWidth::I8, is_norm, too_small)?;
    let safe_rsh = b.sel(bad_sub, c_zero, rshift_raw)?;
    let sub_shifted = b.ibin(IntBinOp::LShr, iw, sig, safe_rsh)?;
    let sub_body = b.sel(too_small, c_zero, sub_shifted)?;

    let body = b.sel(is_norm, norm_body, sub_body)?;
    let packed = b.ibin(IntBinOp::Or, iw, sa, body)?;
    let res_f = b.bitcast(fty, packed)?;
    b.ret_val(res_f);
    Ok(fid)
}

/// Pair arithmetic helper for 2-limb unsigned integers `(hi, lo)` of limb width `w` (`I32` for
/// 64-bit `fma_f32`, `I64` for 128-bit `fma_f64` / `i128` / `f128`).
pub(crate) fn pair_add(
    b: &mut LirFnBuilder<'_>,
    w: IntWidth,
    a_hi: VReg,
    a_lo: VReg,
    b_hi: VReg,
    b_lo: VReg,
) -> Result<(VReg, VReg)> {
    let lo = b.ibin(IntBinOp::Add, w, a_lo, b_lo)?;
    let carry_b = b.icmp(IntPred::ULt, w, lo, a_lo)?;
    let carry = b.zext(IntWidth::I8, w, carry_b)?;
    let hi0 = b.ibin(IntBinOp::Add, w, a_hi, b_hi)?;
    let hi = b.ibin(IntBinOp::Add, w, hi0, carry)?;
    Ok((hi, lo))
}

/// Pair subtraction `(a_hi, a_lo) - (b_hi, b_lo)`.
pub(crate) fn pair_sub(
    b: &mut LirFnBuilder<'_>,
    w: IntWidth,
    a_hi: VReg,
    a_lo: VReg,
    b_hi: VReg,
    b_lo: VReg,
) -> Result<(VReg, VReg)> {
    let borrow_b = b.icmp(IntPred::ULt, w, a_lo, b_lo)?;
    let borrow = b.zext(IntWidth::I8, w, borrow_b)?;
    let lo = b.ibin(IntBinOp::Sub, w, a_lo, b_lo)?;
    let hi0 = b.ibin(IntBinOp::Sub, w, a_hi, b_hi)?;
    let hi = b.ibin(IntBinOp::Sub, w, hi0, borrow)?;
    Ok((hi, lo))
}

/// Pair unsigned greater-than `(a_hi, a_lo) > (b_hi, b_lo)`.
pub(crate) fn pair_ugt(
    b: &mut LirFnBuilder<'_>,
    w: IntWidth,
    a_hi: VReg,
    a_lo: VReg,
    b_hi: VReg,
    b_lo: VReg,
) -> Result<VReg> {
    let hi_gt = b.icmp(IntPred::UGt, w, a_hi, b_hi)?;
    let hi_eq = b.icmp(IntPred::Eq, w, a_hi, b_hi)?;
    let lo_gt = b.icmp(IntPred::UGt, w, a_lo, b_lo)?;
    let tie = b.ibin(IntBinOp::And, IntWidth::I8, hi_eq, lo_gt)?;
    b.ibin(IntBinOp::Or, IntWidth::I8, hi_gt, tie)
}

/// Pair logical left shift by `0 <= sh < 2 * w.bits()` (returns 0 if `sh >= 2 * w.bits()`).
pub(crate) fn pair_shl(
    b: &mut LirFnBuilder<'_>,
    w: IntWidth,
    hi: VReg,
    lo: VReg,
    sh: VReg,
) -> Result<(VReg, VReg)> {
    let bits = u64::from(w.bits());
    let c_zero = b.c_int(w, 0)?;
    let c_bits = b.c_int(w, bits)?;
    let c_2bits = b.c_int(w, bits * 2)?;

    let is_zero = b.icmp(IntPred::Eq, w, sh, c_zero)?;
    let ge_bits = b.icmp(IntPred::UGe, w, sh, c_bits)?;
    let ge_2bits = b.icmp(IntPred::UGe, w, sh, c_2bits)?;

    // Case 1: 1 <= sh < bits
    let small_bad = b.ibin(IntBinOp::Or, IntWidth::I8, is_zero, ge_bits)?;
    let s1 = b.sel(small_bad, c_zero, sh)?;
    let inv1 = b.ibin(IntBinOp::Sub, w, c_bits, s1)?;
    let inv1_safe = b.sel(small_bad, c_zero, inv1)?;
    let lo_s1 = b.ibin(IntBinOp::Shl, w, lo, s1)?;
    let hi_l1 = b.ibin(IntBinOp::Shl, w, hi, s1)?;
    let lo_r1 = b.ibin(IntBinOp::LShr, w, lo, inv1_safe)?;
    let hi_s1 = b.ibin(IntBinOp::Or, w, hi_l1, lo_r1)?;

    // Case 2: bits <= sh < 2*bits
    let s2_raw = b.ibin(IntBinOp::Sub, w, sh, c_bits)?;
    let not_big = b.icmp(IntPred::ULt, w, sh, c_bits)?;
    let big_bad = b.ibin(IntBinOp::Or, IntWidth::I8, not_big, ge_2bits)?;
    let s2 = b.sel(big_bad, c_zero, s2_raw)?;
    let hi_s2 = b.ibin(IntBinOp::Shl, w, lo, s2)?;

    let hi_lt2 = b.sel(ge_bits, hi_s2, hi_s1)?;
    let lo_lt2 = b.sel(ge_bits, c_zero, lo_s1)?;
    let hi_nz = b.sel(ge_2bits, c_zero, hi_lt2)?;
    let lo_nz = b.sel(ge_2bits, c_zero, lo_lt2)?;
    let out_hi = b.sel(is_zero, hi, hi_nz)?;
    let out_lo = b.sel(is_zero, lo, lo_nz)?;
    Ok((out_hi, out_lo))
}

/// Pair logical right shift by `sh` with sticky bit OR'd into bit 0 of `lo`.
pub(crate) fn pair_shr_sticky(
    b: &mut LirFnBuilder<'_>,
    w: IntWidth,
    hi: VReg,
    lo: VReg,
    sh: VReg,
) -> Result<(VReg, VReg)> {
    let bits = u64::from(w.bits());
    let c_zero = b.c_int(w, 0)?;
    let c_one = b.c_int(w, 1)?;
    let c_bits = b.c_int(w, bits)?;
    let c_2bits = b.c_int(w, bits * 2)?;

    let is_zero = b.icmp(IntPred::Eq, w, sh, c_zero)?;
    let ge_bits = b.icmp(IntPred::UGe, w, sh, c_bits)?;
    let ge_2bits = b.icmp(IntPred::UGe, w, sh, c_2bits)?;

    // Case 1: 1 <= sh < bits
    let small_bad = b.ibin(IntBinOp::Or, IntWidth::I8, is_zero, ge_bits)?;
    let s1 = b.sel(small_bad, c_zero, sh)?;
    let inv1 = b.ibin(IntBinOp::Sub, w, c_bits, s1)?;
    let inv1_safe = b.sel(small_bad, c_zero, inv1)?;
    let hi_s1 = b.ibin(IntBinOp::LShr, w, hi, s1)?;
    let lo_r1 = b.ibin(IntBinOp::LShr, w, lo, s1)?;
    let hi_l1 = b.ibin(IntBinOp::Shl, w, hi, inv1_safe)?;
    let lo_base1 = b.ibin(IntBinOp::Or, w, lo_r1, hi_l1)?;
    let lost1 = b.ibin(IntBinOp::Shl, w, lo, inv1_safe)?;
    let st1_b = b.icmp(IntPred::Ne, w, lost1, c_zero)?;
    let st1 = b.zext(IntWidth::I8, w, st1_b)?;
    let lo_s1 = b.ibin(IntBinOp::Or, w, lo_base1, st1)?;

    // Case 2: bits <= sh < 2*bits
    let s2_raw = b.ibin(IntBinOp::Sub, w, sh, c_bits)?;
    let lt_bits = b.icmp(IntPred::ULt, w, sh, c_bits)?;
    let big_bad = b.ibin(IntBinOp::Or, IntWidth::I8, lt_bits, ge_2bits)?;
    let s2 = b.sel(big_bad, c_zero, s2_raw)?;
    let is_exact_bits = b.icmp(IntPred::Eq, w, s2, c_zero)?;
    let lo_r2 = b.ibin(IntBinOp::LShr, w, hi, s2)?;
    let inv2_raw = b.ibin(IntBinOp::Sub, w, c_bits, s2)?;
    let inv2_bad = b.ibin(IntBinOp::Or, IntWidth::I8, big_bad, is_exact_bits)?;
    let inv2 = b.sel(inv2_bad, c_zero, inv2_raw)?;
    let lost_hi2_raw = b.ibin(IntBinOp::Shl, w, hi, inv2)?;
    let lost_hi2 = b.sel(is_exact_bits, c_zero, lost_hi2_raw)?;
    let lost2 = b.ibin(IntBinOp::Or, w, lost_hi2, lo)?;
    let st2_b = b.icmp(IntPred::Ne, w, lost2, c_zero)?;
    let st2 = b.zext(IntWidth::I8, w, st2_b)?;
    let lo_s2 = b.ibin(IntBinOp::Or, w, lo_r2, st2)?;

    // Case 3: sh >= 2*bits -> sticky = (hi | lo) != 0
    let any_nz = b.ibin(IntBinOp::Or, w, hi, lo)?;
    let any_b = b.icmp(IntPred::Ne, w, any_nz, c_zero)?;
    let st3 = b.sel(any_b, c_one, c_zero)?;

    let hi_lt2 = b.sel(ge_bits, c_zero, hi_s1)?;
    let lo_lt2 = b.sel(ge_bits, lo_s2, lo_s1)?;
    let hi_nz = b.sel(ge_2bits, c_zero, hi_lt2)?;
    let lo_nz = b.sel(ge_2bits, st3, lo_lt2)?;
    let out_hi = b.sel(is_zero, hi, hi_nz)?;
    let out_lo = b.sel(is_zero, lo, lo_nz)?;
    Ok((out_hi, out_lo))
}

/// Pair logical right shift by `sh` returning `(quot_hi, quot_lo, round_bit: I8, sticky_bit: I8)`
/// for IEEE-754 round-to-nearest-even (`sh >= 1`).
fn pair_shr_round_sticky(
    b: &mut LirFnBuilder<'_>,
    w: IntWidth,
    hi: VReg,
    lo: VReg,
    sh: VReg,
) -> Result<(VReg, VReg, VReg, VReg)> {
    let bits = u64::from(w.bits());
    let c_zero = b.c_int(w, 0)?;
    let c_one = b.c_int(w, 1)?;
    let c_bits = b.c_int(w, bits)?;
    let c_2bits = b.c_int(w, bits * 2)?;

    // Shift by sh - 1 with sticky so bit 0 of shifted value is the round bit (Wait: sticky
    // would pollute round bit if OR'd into bit 0! Instead compute quot = val >> sh,
    // round = (val >> (sh - 1)) & 1, sticky = (val << (2*bits - (sh - 1))) != 0!).
    let ge_bits = b.icmp(IntPred::UGe, w, sh, c_bits)?;
    let ge_2bits = b.icmp(IntPred::UGe, w, sh, c_2bits)?;

    // Plain logical right shift by `sh` -> `(q_hi, q_lo)`
    let (q_hi, q_lo) = pair_lshr(b, w, hi, lo, sh)?;

    // Round bit = bit `(sh - 1)` of `(hi, lo)`
    let sh_m1 = b.ibin(IntBinOp::Sub, w, sh, c_one)?;
    let (_, r_lo) = pair_lshr(b, w, hi, lo, sh_m1)?;
    let r_bit_w = b.ibin(IntBinOp::And, w, r_lo, c_one)?;
    let round_b = b.icmp(IntPred::Ne, w, r_bit_w, c_zero)?;

    // Sticky bit = any bit strictly below `sh - 1` is non-zero.
    // Equivalent to `(hi, lo) << (2*bits - (sh - 1)) != 0` when `sh - 1 > 0` and `< 2*bits`.
    let has_below = b.icmp(IntPred::UGt, w, sh, c_one)?;
    let lsh_raw = b.ibin(IntBinOp::Sub, w, c_2bits, sh_m1)?;
    let lsh_bad = b.icmp(IntPred::UGe, w, sh_m1, c_2bits)?;
    let lsh_zero = b.icmp(IntPred::Eq, w, sh_m1, c_zero)?;
    let skip_lsh = b.ibin(IntBinOp::Or, IntWidth::I8, lsh_bad, lsh_zero)?;
    let lsh_safe = b.sel(skip_lsh, c_zero, lsh_raw)?;
    let (st_hi, st_lo) = pair_shl(b, w, hi, lo, lsh_safe)?;
    let st_or = b.ibin(IntBinOp::Or, w, st_hi, st_lo)?;
    let st_in_range = b.icmp(IntPred::Ne, w, st_or, c_zero)?;
    let any_nz_or = b.ibin(IntBinOp::Or, w, hi, lo)?;
    let any_nz = b.icmp(IntPred::Ne, w, any_nz_or, c_zero)?;
    let st_raw = b.sel(lsh_bad, any_nz, st_in_range)?;
    let c8_zero = b.c8(0)?;
    let sticky_b = b.sel(has_below, st_raw, c8_zero)?;
    let _ = (ge_bits, ge_2bits);
    Ok((q_hi, q_lo, round_b, sticky_b))
}

/// Plain unsigned logical right shift of `(hi, lo)` by `sh`.
pub(crate) fn pair_lshr(
    b: &mut LirFnBuilder<'_>,
    w: IntWidth,
    hi: VReg,
    lo: VReg,
    sh: VReg,
) -> Result<(VReg, VReg)> {
    let bits = u64::from(w.bits());
    let c_zero = b.c_int(w, 0)?;
    let c_bits = b.c_int(w, bits)?;
    let c_2bits = b.c_int(w, bits * 2)?;

    let is_zero = b.icmp(IntPred::Eq, w, sh, c_zero)?;
    let ge_bits = b.icmp(IntPred::UGe, w, sh, c_bits)?;
    let ge_2bits = b.icmp(IntPred::UGe, w, sh, c_2bits)?;

    let small_bad = b.ibin(IntBinOp::Or, IntWidth::I8, is_zero, ge_bits)?;
    let s1 = b.sel(small_bad, c_zero, sh)?;
    let inv1 = b.ibin(IntBinOp::Sub, w, c_bits, s1)?;
    let inv1_safe = b.sel(small_bad, c_zero, inv1)?;
    let hi_s1 = b.ibin(IntBinOp::LShr, w, hi, s1)?;
    let lo_r1 = b.ibin(IntBinOp::LShr, w, lo, s1)?;
    let hi_l1 = b.ibin(IntBinOp::Shl, w, hi, inv1_safe)?;
    let lo_s1 = b.ibin(IntBinOp::Or, w, lo_r1, hi_l1)?;

    let s2_raw = b.ibin(IntBinOp::Sub, w, sh, c_bits)?;
    let lt_bits = b.icmp(IntPred::ULt, w, sh, c_bits)?;
    let big_bad = b.ibin(IntBinOp::Or, IntWidth::I8, lt_bits, ge_2bits)?;
    let s2 = b.sel(big_bad, c_zero, s2_raw)?;
    let lo_s2 = b.ibin(IntBinOp::LShr, w, hi, s2)?;

    let hi_lt2 = b.sel(ge_bits, c_zero, hi_s1)?;
    let lo_lt2 = b.sel(ge_bits, lo_s2, lo_s1)?;
    let hi_nz = b.sel(ge_2bits, c_zero, hi_lt2)?;
    let lo_nz = b.sel(ge_2bits, c_zero, lo_lt2)?;
    let out_hi = b.sel(is_zero, hi, hi_nz)?;
    let out_lo = b.sel(is_zero, lo, lo_nz)?;
    Ok((out_hi, out_lo))
}

/// Exact widening multiply `a * b -> (hi, lo)` where `a, b` are `w`-bit unsigned integers,
/// split into two `w/2`-bit halves so no intermediate overflows `w` bits.
pub(crate) fn mul_wide(
    b: &mut LirFnBuilder<'_>,
    w: IntWidth,
    a: VReg,
    bv: VReg,
) -> Result<(VReg, VReg)> {
    let half = u64::from(w.bits() / 2);
    let mask = (1_u64 << half) - 1;
    let c_half = b.c_int(w, half)?;
    let c_mask = b.c_int(w, mask)?;

    let a_lo = b.ibin(IntBinOp::And, w, a, c_mask)?;
    let a_hi = b.ibin(IntBinOp::LShr, w, a, c_half)?;
    let b_lo = b.ibin(IntBinOp::And, w, bv, c_mask)?;
    let b_hi = b.ibin(IntBinOp::LShr, w, bv, c_half)?;

    let p0 = b.ibin(IntBinOp::Mul, w, a_lo, b_lo)?;
    let p1 = b.ibin(IntBinOp::Mul, w, a_lo, b_hi)?;
    let p2 = b.ibin(IntBinOp::Mul, w, a_hi, b_lo)?;
    let p3 = b.ibin(IntBinOp::Mul, w, a_hi, b_hi)?;

    let p0_lo = b.ibin(IntBinOp::And, w, p0, c_mask)?;
    let p0_hi = b.ibin(IntBinOp::LShr, w, p0, c_half)?;
    let p1_lo = b.ibin(IntBinOp::And, w, p1, c_mask)?;
    let p1_hi = b.ibin(IntBinOp::LShr, w, p1, c_half)?;
    let p2_lo = b.ibin(IntBinOp::And, w, p2, c_mask)?;
    let p2_hi = b.ibin(IntBinOp::LShr, w, p2, c_half)?;

    let mid0 = b.ibin(IntBinOp::Add, w, p0_hi, p1_lo)?;
    let mid = b.ibin(IntBinOp::Add, w, mid0, p2_lo)?;
    let mid_lo = b.ibin(IntBinOp::Shl, w, mid, c_half)?;
    let lo = b.ibin(IntBinOp::Or, w, p0_lo, mid_lo)?;
    let mid_hi = b.ibin(IntBinOp::LShr, w, mid, c_half)?;

    let hi0 = b.ibin(IntBinOp::Add, w, p3, p1_hi)?;
    let hi1 = b.ibin(IntBinOp::Add, w, hi0, p2_hi)?;
    let hi = b.ibin(IntBinOp::Add, w, hi1, mid_hi)?;
    Ok((hi, lo))
}

/// Shared exact single-rounded IEEE-754 FMA builder parameterized by format:
/// - `F32` uses `I32` limbs (`24`-bit significand, 64-bit pair accumulator, works on 32- & 64-bit targets)
/// - `F64` uses `I64` limbs (`53`-bit significand, 128-bit pair accumulator)
#[expect(
    clippy::too_many_lines,
    reason = "single-rounded IEEE-754 FMA handles special cases, alignment, cancellation, normal/subnormal rounding, and overflow"
)]
fn build_fma_core(
    lir: &mut LirModule,
    name: &str,
    kind: LirFloatKind,
    span: Span,
) -> Result<LirFuncId> {
    let fty = kind.to_lir_type();
    let (
        iw,
        sign_shift,
        exp_mask,
        frac_bits,
        frac_mask,
        imp_bit,
        bias,
        lead_adj,
        prec,
        prod_scale_sh,
        add_scale_sh,
        scale_exp_bias,
    ) = match kind {
        LirFloatKind::F32 => (
            IntWidth::I32,
            31_u64,
            0xff_u64,
            23_u64,
            0x007f_ffff_u64,
            1_u64 << 23,
            127_u64,
            8_u64,
            24_u64,
            2_u64,
            25_u64,
            48_u64,
        ),
        LirFloatKind::F64 => (
            IntWidth::I64,
            63_u64,
            0x7ff_u64,
            52_u64,
            (1_u64 << 52) - 1,
            1_u64 << 52,
            1023_u64,
            11_u64,
            53_u64,
            2_u64,
            54_u64,
            106_u64,
        ),
    };
    let ity = iw.to_lir_type();
    let limb_bits = u64::from(iw.bits());

    let (fid, params, ret_loc) =
        LirFnBuilder::start_helper(lir, name, &[fty, fty, fty], Some(fty), span)?;
    let func = lir.func_mut(fid);
    let entry = func.entry.unwrap_or(LirBlockId::from_raw(0));
    let mut b = LirFnBuilder::new(func, entry, ret_loc, span);
    let a = *params.first().unwrap_or(&VReg::from_raw(0));
    let bv = *params.get(1).unwrap_or(&VReg::from_raw(0));
    let c = *params.get(2).unwrap_or(&VReg::from_raw(0));

    let ab = b.bitcast(ity, a)?;
    let bb_bits = b.bitcast(ity, bv)?;
    let cb = b.bitcast(ity, c)?;

    let c_zero = b.c_int(iw, 0)?;
    let c_one = b.c_int(iw, 1)?;
    let c_fb = b.c_int(iw, frac_bits)?;
    let c_emask = b.c_int(iw, exp_mask)?;
    let c_fmask = b.c_int(iw, frac_mask)?;
    let c_imp = b.c_int(iw, imp_bit)?;
    let c_bias = b.c_int(iw, bias)?;
    let c_lead = b.c_int(iw, lead_adj)?;
    let c_sign_sh = b.c_int(iw, sign_shift)?;
    let c_min_exp = b.c_int(iw, iw.trunc(1_u64.wrapping_sub(bias)))?;

    let ea_raw = {
        let s = b.ibin(IntBinOp::LShr, iw, ab, c_fb)?;
        b.ibin(IntBinOp::And, iw, s, c_emask)?
    };
    let eb_raw = {
        let s = b.ibin(IntBinOp::LShr, iw, bb_bits, c_fb)?;
        b.ibin(IntBinOp::And, iw, s, c_emask)?
    };
    let ec_raw = {
        let s = b.ibin(IntBinOp::LShr, iw, cb, c_fb)?;
        b.ibin(IntBinOp::And, iw, s, c_emask)?
    };
    let fa = b.ibin(IntBinOp::And, iw, ab, c_fmask)?;
    let fb = b.ibin(IntBinOp::And, iw, bb_bits, c_fmask)?;
    let fc = b.ibin(IntBinOp::And, iw, cb, c_fmask)?;

    let a_fin = b.icmp(IntPred::Ne, iw, ea_raw, c_emask)?;
    let b_fin = b.icmp(IntPred::Ne, iw, eb_raw, c_emask)?;
    let c_fin = b.icmp(IntPred::Ne, iw, ec_raw, c_emask)?;
    let ab_fin = b.ibin(IntBinOp::And, IntWidth::I8, a_fin, b_fin)?;

    let ea_z = b.icmp(IntPred::Eq, iw, ea_raw, c_zero)?;
    let eb_z = b.icmp(IntPred::Eq, iw, eb_raw, c_zero)?;
    let ec_z = b.icmp(IntPred::Eq, iw, ec_raw, c_zero)?;
    let fa_z = b.icmp(IntPred::Eq, iw, fa, c_zero)?;
    let fb_z = b.icmp(IntPred::Eq, iw, fb, c_zero)?;
    let fc_z = b.icmp(IntPred::Eq, iw, fc, c_zero)?;

    let a_is_z = b.ibin(IntBinOp::And, IntWidth::I8, ea_z, fa_z)?;
    let b_is_z = b.ibin(IntBinOp::And, IntWidth::I8, eb_z, fb_z)?;
    let c_is_z = b.ibin(IntBinOp::And, IntWidth::I8, ec_z, fc_z)?;

    let c_max = b.icmp(IntPred::Eq, iw, ec_raw, c_emask)?;
    let c_is_inf = b.ibin(IntBinOp::And, IntWidth::I8, c_max, fc_z)?;
    let ret_c_inf = b.ibin(IntBinOp::And, IntWidth::I8, ab_fin, c_is_inf)?;

    let bb_ret_c = b.new_block()?;
    let bb_chk_cz = b.new_block()?;
    let bb_ret_mul = b.new_block()?;
    let bb_chk_fb = b.new_block()?;
    let bb_fallback = b.new_block()?;
    let bb_main = b.new_block()?;
    let bb_ret_pzero = b.new_block()?;
    let bb_norm = b.new_block()?;

    b.br(ret_c_inf, bb_ret_c, bb_chk_cz);

    b.switch_to(bb_ret_c);
    b.ret_val(c);

    // If a, b finite non-zero and c == 0 -> return a * b (handles exact product sign & overflow).
    b.switch_to(bb_chk_cz);
    let c8_zero = b.c8(0)?;
    let a_nz = b.icmp(IntPred::Eq, IntWidth::I8, a_is_z, c8_zero)?;
    let b_nz = b.icmp(IntPred::Eq, IntWidth::I8, b_is_z, c8_zero)?;
    let ab_nz = b.ibin(IntBinOp::And, IntWidth::I8, a_nz, b_nz)?;
    let ab_fin_nz = b.ibin(IntBinOp::And, IntWidth::I8, ab_fin, ab_nz)?;
    let ret_mul = b.ibin(IntBinOp::And, IntWidth::I8, ab_fin_nz, c_is_z)?;
    b.br(ret_mul, bb_ret_mul, bb_chk_fb);

    b.switch_to(bb_ret_mul);
    let prod_f = b.fbin(FloatBinOp::FMul, kind, a, bv)?;
    b.ret_val(prod_f);

    // If any operand is non-finite or zero -> fallback `a * b + c`.
    b.switch_to(bb_chk_fb);
    let all_fin = b.ibin(IntBinOp::And, IntWidth::I8, ab_fin, c_fin)?;
    let c_nz = b.icmp(IntPred::Eq, IntWidth::I8, c_is_z, c8_zero)?;
    let all_nz = b.ibin(IntBinOp::And, IntWidth::I8, ab_nz, c_nz)?;
    let fast_exact = b.ibin(IntBinOp::And, IntWidth::I8, all_fin, all_nz)?;
    b.br(fast_exact, bb_main, bb_fallback);

    b.switch_to(bb_fallback);
    let ab_f = b.fbin(FloatBinOp::FMul, kind, a, bv)?;
    let fb_res = b.fbin(FloatBinOp::FAdd, kind, ab_f, c)?;
    b.ret_val(fb_res);

    // Main exact path: finite non-zero a, b, c.
    b.switch_to(bb_main);
    let sa = b.ibin(IntBinOp::LShr, iw, ab, c_sign_sh)?;
    let sb = b.ibin(IntBinOp::LShr, iw, bb_bits, c_sign_sh)?;
    let sc = b.ibin(IntBinOp::LShr, iw, cb, c_sign_sh)?;
    let prod_sign = b.ibin(IntBinOp::Xor, iw, sa, sb)?;

    let decomp =
        |b: &mut LirFnBuilder<'_>, e_raw: VReg, e_z: VReg, frac: VReg| -> Result<(VReg, VReg)> {
            let clz = b.iun(crate::inst::IntUnOp::Clz, iw, frac)?;
            let sh_raw = b.ibin(IntBinOp::Sub, iw, clz, c_lead)?;
            let sh = b.sel(e_z, sh_raw, c_zero)?;
            let sig_sub = b.ibin(IntBinOp::Shl, iw, frac, sh)?;
            let sig_norm = b.ibin(IntBinOp::Or, iw, frac, c_imp)?;
            let sig = b.sel(e_z, sig_sub, sig_norm)?;
            let exp_sub = b.ibin(IntBinOp::Sub, iw, c_min_exp, sh)?;
            let exp_norm = b.ibin(IntBinOp::Sub, iw, e_raw, c_bias)?;
            let exp = b.sel(e_z, exp_sub, exp_norm)?;
            Ok((exp, sig))
        };

    let (ea, sig_a) = decomp(&mut b, ea_raw, ea_z, fa)?;
    let (eb, sig_b) = decomp(&mut b, eb_raw, eb_z, fb)?;
    let (ec, sig_c) = decomp(&mut b, ec_raw, ec_z, fc)?;

    let prod_exp = b.ibin(IntBinOp::Add, iw, ea, eb)?;
    let (raw_p_hi, raw_p_lo) = mul_wide(&mut b, iw, sig_a, sig_b)?;
    let c_pscale = b.c_int(iw, prod_scale_sh)?;
    let (prod_hi, prod_lo) = pair_shl(&mut b, iw, raw_p_hi, raw_p_lo, c_pscale)?;

    let c_ascale = b.c_int(iw, add_scale_sh)?;
    let (add_hi, add_lo) = pair_shl(&mut b, iw, c_zero, sig_c, c_ascale)?;

    // Align smaller exponent to larger exponent with sticky bit.
    let prod_ge = b.icmp(IntPred::SGe, iw, prod_exp, ec)?;
    let diff_pc = b.ibin(IntBinOp::Sub, iw, prod_exp, ec)?;
    let diff_cp = b.ibin(IntBinOp::Sub, iw, ec, prod_exp)?;
    let sh_add = b.sel(prod_ge, diff_pc, c_zero)?;
    let sh_prod = b.sel(prod_ge, c_zero, diff_cp)?;

    let (add_al_hi, add_al_lo) = pair_shr_sticky(&mut b, iw, add_hi, add_lo, sh_add)?;
    let (prod_al_hi, prod_al_lo) = pair_shr_sticky(&mut b, iw, prod_hi, prod_lo, sh_prod)?;
    let base_exp = b.sel(prod_ge, prod_exp, ec)?;
    let pa_hi = b.sel(prod_ge, prod_hi, prod_al_hi)?;
    let pa_lo = b.sel(prod_ge, prod_lo, prod_al_lo)?;
    let ca_hi = b.sel(prod_ge, add_al_hi, add_hi)?;
    let ca_lo = b.sel(prod_ge, add_al_lo, add_lo)?;

    // Combine magnitudes according to sign.
    let same_sign = b.icmp(IntPred::Eq, iw, prod_sign, sc)?;
    let (sum_hi, sum_lo) = pair_add(&mut b, iw, pa_hi, pa_lo, ca_hi, ca_lo)?;
    let pa_gt_ca = pair_ugt(&mut b, iw, pa_hi, pa_lo, ca_hi, ca_lo)?;
    let ca_gt_pa = pair_ugt(&mut b, iw, ca_hi, ca_lo, pa_hi, pa_lo)?;
    let (d1_hi, d1_lo) = pair_sub(&mut b, iw, pa_hi, pa_lo, ca_hi, ca_lo)?;
    let (d2_hi, d2_lo) = pair_sub(&mut b, iw, ca_hi, ca_lo, pa_hi, pa_lo)?;
    let diff_hi = b.sel(pa_gt_ca, d1_hi, d2_hi)?;
    let diff_lo = b.sel(pa_gt_ca, d1_lo, d2_lo)?;
    let diff_sign = b.sel(pa_gt_ca, prod_sign, sc)?;

    let exact_cancel = {
        let not_same = b.icmp(IntPred::Ne, iw, prod_sign, sc)?;
        let neither_gt = {
            let any_gt = b.ibin(IntBinOp::Or, IntWidth::I8, pa_gt_ca, ca_gt_pa)?;
            b.icmp(IntPred::Eq, IntWidth::I8, any_gt, c8_zero)?
        };
        b.ibin(IntBinOp::And, IntWidth::I8, not_same, neither_gt)?
    };

    let mag_hi = b.sel(same_sign, sum_hi, diff_hi)?;
    let mag_lo = b.sel(same_sign, sum_lo, diff_lo)?;
    let out_sign = b.sel(same_sign, prod_sign, diff_sign)?;
    b.br(exact_cancel, bb_ret_pzero, bb_norm);

    b.switch_to(bb_ret_pzero);
    let pzero = b.bitcast(fty, c_zero)?;
    b.ret_val(pzero);

    // Normalize non-zero `(mag_hi, mag_lo)` and round-to-nearest-even.
    b.switch_to(bb_norm);
    let sign_bit = b.ibin(IntBinOp::Shl, iw, out_sign, c_sign_sh)?;
    let hi_nz = b.icmp(IntPred::Ne, iw, mag_hi, c_zero)?;
    let clz_hi = b.iun(crate::inst::IntUnOp::Clz, iw, mag_hi)?;
    let clz_lo = b.iun(crate::inst::IntUnOp::Clz, iw, mag_lo)?;
    let c_top_hi = b.c_int(iw, limb_bits * 2 - 1)?;
    let c_top_lo = b.c_int(iw, limb_bits - 1)?;
    let top_if_hi = b.ibin(IntBinOp::Sub, iw, c_top_hi, clz_hi)?;
    let top_if_lo = b.ibin(IntBinOp::Sub, iw, c_top_lo, clz_lo)?;
    let top_bit = b.sel(hi_nz, top_if_hi, top_if_lo)?;

    let c_sxb = b.c_int(iw, scale_exp_bias)?;
    let unbiased0 = b.ibin(IntBinOp::Sub, iw, base_exp, c_sxb)?;
    let unbiased = b.ibin(IntBinOp::Add, iw, unbiased0, top_bit)?;
    let biased = b.ibin(IntBinOp::Add, iw, unbiased, c_bias)?;

    let is_ovf = b.icmp(IntPred::SGe, iw, biased, c_emask)?;
    let is_sub = b.icmp(IntPred::SLe, iw, biased, c_zero)?;
    let c_pm1 = b.c_int(iw, prec - 1)?;
    let norm_pos = b.ibin(IntBinOp::Sub, iw, top_bit, c_pm1)?;
    let sub_extra = b.ibin(IntBinOp::Sub, iw, c_one, biased)?;
    let sub_pos = b.ibin(IntBinOp::Add, iw, norm_pos, sub_extra)?;
    let target_pos = b.sel(is_sub, sub_pos, norm_pos)?;

    let top_plus_1 = b.ibin(IntBinOp::Add, iw, top_bit, c_one)?;
    let underflow_zero = {
        let too_big = b.icmp(IntPred::SGt, iw, target_pos, top_plus_1)?;
        b.ibin(IntBinOp::And, IntWidth::I8, is_sub, too_big)?
    };

    // Branchless shift left (target_pos <= 0) or shift right + round-to-nearest-even (target_pos > 0).
    let pos_le_zero = b.icmp(IntPred::SLe, iw, target_pos, c_zero)?;
    let lsh_raw = b.ibin(IntBinOp::Sub, iw, c_zero, target_pos)?;
    let lsh_safe = b.sel(pos_le_zero, lsh_raw, c_zero)?;
    let (_, lsh_lo) = pair_shl(&mut b, iw, mag_hi, mag_lo, lsh_safe)?;

    let rsh_safe = b.sel(pos_le_zero, c_one, target_pos)?;
    let (_, q_lo, round_b, sticky_b) = pair_shr_round_sticky(&mut b, iw, mag_hi, mag_lo, rsh_safe)?;
    let q_odd_w = b.ibin(IntBinOp::And, iw, q_lo, c_one)?;
    let q_odd = b.icmp(IntPred::Ne, iw, q_odd_w, c_zero)?;
    let tie_or_sticky = b.ibin(IntBinOp::Or, IntWidth::I8, sticky_b, q_odd)?;
    let inc_b = b.ibin(IntBinOp::And, IntWidth::I8, round_b, tie_or_sticky)?;
    let inc_w = b.zext(IntWidth::I8, iw, inc_b)?;
    let rsh_rounded = b.ibin(IntBinOp::Add, iw, q_lo, inc_w)?;

    let rounded_sig = b.sel(pos_le_zero, lsh_lo, rsh_rounded)?;

    // Assemble normal result (handling mantissa carry into exponent and overflow to Inf).
    let c_prec = b.c_int(iw, prec)?;
    let carry = b.ibin(IntBinOp::LShr, iw, rounded_sig, c_prec)?;
    let final_exp = b.ibin(IntBinOp::Add, iw, biased, carry)?;
    let exp_ovf = b.icmp(IntPred::SGe, iw, final_exp, c_emask)?;
    let exp_sh = b.ibin(IntBinOp::Shl, iw, final_exp, c_fb)?;
    let frac_out = b.ibin(IntBinOp::And, iw, rounded_sig, c_fmask)?;
    let norm_bits0 = b.ibin(IntBinOp::Or, iw, exp_sh, frac_out)?;
    let norm_bits = b.ibin(IntBinOp::Or, iw, sign_bit, norm_bits0)?;

    let inf_exp = b.ibin(IntBinOp::Shl, iw, c_emask, c_fb)?;
    let inf_bits = b.ibin(IntBinOp::Or, iw, sign_bit, inf_exp)?;
    let norm_or_inf = b.sel(exp_ovf, inf_bits, norm_bits)?;

    // Assemble subnormal result (note: if rounding carries from subnormal to min normal,
    // `rounded_sig == 1 << (prec - 1)` which naturally sets exponent = 1 with frac = 0!).
    let sub_bits0 = b.ibin(IntBinOp::Or, iw, sign_bit, rounded_sig)?;
    let sub_bits = b.sel(underflow_zero, sign_bit, sub_bits0)?;

    let finite_or_sub = b.sel(is_sub, sub_bits, norm_or_inf)?;
    let final_bits = b.sel(is_ovf, inf_bits, finite_or_sub)?;
    let res_f = b.bitcast(fty, final_bits)?;
    b.ret_val(res_f);
    Ok(fid)
}

fn build_fma_f32(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    build_fma_core(lir, name, LirFloatKind::F32, span)
}

fn build_fma_f64(lir: &mut LirModule, name: &str, span: Span) -> Result<LirFuncId> {
    build_fma_core(lir, name, LirFloatKind::F64, span)
}

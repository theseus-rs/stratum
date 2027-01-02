//! Shared generic instruction-selection engine for all 78 non-dedicated ISA families
//! (9 major RISC/CISC architectures, 16 native Rust emulator ISAs, and 53 catalog ISAs).
//!
//! Each target implements the compact [`TargetEmitter`] trait emitting real hardware bytes for
//! its ISA. All LIR control flow, ABI parameter/return/callee-save lowering, frame addressing,
//! software multiply/divide/bit-ops (when not hardware-native), comparisons, `Select`,
//! `SwitchTable`, atomics, and floating-point lowering are implemented once here.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFunc, LocalLabelFixup};
use crate::error::{Error, Result};
use crate::frame::{FrameSlotId, align_up_u32};
use crate::inst::{
    AddrMode, Allocation, CallArg, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp,
    IntWidth, LirCallee, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, MemSize, VReg,
};
use crate::isel::common::{emit_parallel_reg_moves, validate_native_widths};
use crate::model::{LirBlockId, LirFuncId, LirFunction, LirModule};
use crate::target::{AbiLocation, LirTarget, PhysReg, RegClass};
use stratum_diagnostics::Span;
use stratum_mir::AtomicRmwOp;
use stratum_oir::RelocKind;
use stratum_utils::HashMap;

/// Core integer ALU operations supported directly by every [`TargetEmitter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CoreAluOp {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Shl,
    LShr,
    AShr,
}

/// Optional hardware multiply/divide/remainder operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MulDivOp {
    Mul,
    SDiv,
    UDiv,
    SRem,
    URem,
}

/// Minimal 3-predicate comparison basis from which all 10 [`IntPred`] values are derived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmpKind {
    /// `lhs == rhs ? 1 : 0`
    Eq,
    /// `(signed)lhs < (signed)rhs ? 1 : 0`
    Slt,
    /// `(unsigned)lhs < (unsigned)rhs ? 1 : 0`
    Ult,
}

/// Target-specific hardware instruction emitter consumed by [`emit_generic_function`].
pub(crate) trait TargetEmitter {
    /// Native register / word size in bytes (`1`, `2`, `4`, or `8`).
    fn word_bytes(&self) -> u32;
    /// Bytes reserved at top of stack frame below FP (for saved FP / return address).
    fn fp_header_bytes(&self) -> u32;
    /// Byte offset from `FP` to the caller's first outgoing stack argument (`AbiLocation::Stack(0)`).
    fn incoming_stack_arg_offset(&self) -> i32 {
        0
    }
    /// Whether this target stores callee-saved registers in the frame header.
    /// (`false` for eBPF where the VM call stack automatically preserves `r6..r9`.)
    fn saves_callee_regs(&self) -> bool {
        true
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span);
    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span);
    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span);
    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span);

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span);
    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span);
    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    );

    fn emit_load(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    );
    fn emit_store(
        &mut self,
        code: &mut CodeEmitter,
        src: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    );

    fn emit_alu(
        &mut self,
        code: &mut CodeEmitter,
        op: CoreAluOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    );

    /// Emits hardware multiply/divide/remainder if supported, returning `true`.
    /// Returns `false` to let [`GenericIsel`] synthesize an inline software loop.
    fn emit_mul_div(
        &mut self,
        code: &mut CodeEmitter,
        op: MulDivOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) -> bool;

    fn emit_cmp(
        &mut self,
        code: &mut CodeEmitter,
        pred: CmpKind,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    );

    /// Emits an unconditional jump placeholder; returns `(inst_idx, inst_offset)`.
    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64);
    /// Emits a branch-if-`cond != 0` placeholder; returns `(inst_idx, inst_offset)`.
    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64);
    /// Patches an instruction emitted by `emit_jump` (`is_cond == false`) or `emit_branch_nz`.
    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        is_cond: bool,
    ) -> Result<()>;

    /// If this emitter patches intra-function branches with absolute addresses rather than
    /// PC-relative displacements, returns `(field_offset, width_bytes, reloc_kind)` so
    /// [`GenericIsel`] attaches a function-local label relocation to every branch target.
    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        None
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span);
    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()>;

    /// Optional hardware FPR load (`[base + off] -> fpr`) for targets with hardware FPU ABIs.
    /// Returns `false` on soft-float targets.
    fn emit_load_hw_fpr(
        &mut self,
        _code: &mut CodeEmitter,
        _fpr: u8,
        _base: u8,
        _offset: i32,
        _size: MemSize,
        _span: Span,
    ) -> bool {
        false
    }

    /// Optional hardware FPR store (`fpr -> [base + off]`) for targets with hardware FPU ABIs.
    /// Returns `false` on soft-float targets.
    fn emit_store_hw_fpr(
        &mut self,
        _code: &mut CodeEmitter,
        _fpr: u8,
        _base: u8,
        _offset: i32,
        _size: MemSize,
        _span: Span,
    ) -> bool {
        false
    }
}

#[derive(Debug, Clone, Copy)]
struct PendingBranch {
    inst_idx: usize,
    inst_offset: u64,
    target_bb: LirBlockId,
    is_cond: bool,
}

const SCRATCH_SLOTS_INT: u32 = 6;
const SCRATCH_SLOTS_FP: u32 = 14;

/// IEEE-754 binary floating-point format parameters for software float lowering.
#[derive(Debug, Clone, Copy)]
struct SoftFloatFmt {
    bits: u32,
    exp_bits: u32,
    frac_bits: u32,
    bias: u32,
    half_bits: u32,
}

impl SoftFloatFmt {
    const F32: Self = Self {
        bits: 32,
        exp_bits: 8,
        frac_bits: 23,
        bias: 127,
        half_bits: 12,
    };

    const F64: Self = Self {
        bits: 64,
        exp_bits: 11,
        frac_bits: 52,
        bias: 1023,
        half_bits: 27,
    };

    const fn from_kind(kind: LirFloatKind) -> Self {
        match kind {
            LirFloatKind::F32 => Self::F32,
            LirFloatKind::F64 => Self::F64,
        }
    }

    const fn sign_shift(self) -> u64 {
        (self.bits - 1) as u64
    }

    const fn sign_mask(self) -> u64 {
        1_u64 << (self.bits - 1)
    }

    const fn abs_mask(self) -> u64 {
        self.sign_mask() - 1
    }

    const fn exp_mask(self) -> u64 {
        (1_u64 << self.exp_bits) - 1
    }

    const fn frac_mask(self) -> u64 {
        (1_u64 << self.frac_bits) - 1
    }

    const fn implicit_bit(self) -> u64 {
        1_u64 << self.frac_bits
    }

    const fn inf_bits(self) -> u64 {
        self.exp_mask() << self.frac_bits
    }

    const fn qnan_bits(self) -> u64 {
        self.inf_bits() | (1_u64 << (self.frac_bits - 1))
    }
}

fn func_uses_floats(func: &LirFunction) -> bool {
    func.insts.iter().any(|(_, inst)| {
        matches!(
            inst.kind,
            LirInstKind::FloatBin { .. }
                | LirInstKind::FloatUnary { .. }
                | LirInstKind::FloatCmp { .. }
                | LirInstKind::FloatCast { .. }
                | LirInstKind::IntToFloat { .. }
                | LirInstKind::FloatToInt { .. }
        )
    })
}

/// Lowers one framed [`LirFunction`] through `emitter` into [`EmittedFunc`].
pub(crate) fn emit_generic_function<E: TargetEmitter>(
    module: &LirModule,
    func: &LirFunction,
    emitter: E,
) -> Result<EmittedFunc> {
    let mut isel = GenericIsel::new(module.target(), func, emitter);
    isel.emit_all()?;
    isel.finish()
}

struct GenericIsel<'a, E: TargetEmitter> {
    target: LirTarget,
    func: &'a LirFunction,
    emitter: E,
    code: CodeEmitter,
    word_bytes: u32,
    word_mem: MemSize,
    fp_reg: u8,
    sp_reg: u8,
    s0: u8,
    s1: u8,
    header_bytes: u32,
    scratch_base: u32,
    alloc_size: u32,
    fpr_slots: HashMap<u8, i32>,
    block_offs: HashMap<LirBlockId, u64>,
    patches: Vec<PendingBranch>,
    local_branch_targets: Vec<(usize, u64)>,
}

impl<'a, E: TargetEmitter> GenericIsel<'a, E> {
    fn new(target: LirTarget, func: &'a LirFunction, emitter: E) -> Self {
        let word_bytes = emitter.word_bytes();
        let word_mem = match word_bytes {
            1 => MemSize::B1,
            2 => MemSize::B2,
            4 => MemSize::B4,
            _ => MemSize::B8,
        };
        let header_bytes = emitter.fp_header_bytes();
        let saved_count = if emitter.saves_callee_regs() {
            u32::try_from(func.frame.saved_regs.len()).unwrap_or(0)
        } else {
            0
        };
        let saved_bytes = saved_count * word_bytes;

        // Collect all FPR physical registers referenced by this function so integer-only
        // targets never reserve unnecessary stack bytes for unused FPR slots.
        let mut fpr_indices: Vec<u8> = Vec::new();
        for (_, vd) in &func.vregs {
            if let Some(Allocation::Reg(PhysReg {
                class: RegClass::Fpr,
                index,
            })) = vd.assigned
                && !fpr_indices.contains(&index)
            {
                fpr_indices.push(index);
            }
        }
        fpr_indices.sort_unstable();
        let scratch_slots = if func_uses_floats(func) {
            SCRATCH_SLOTS_FP
        } else {
            SCRATCH_SLOTS_INT
        };
        let scratch_base = header_bytes
            .saturating_add(func.frame.total_size)
            .saturating_add(saved_bytes);
        let fpr_base_raw = scratch_base.saturating_add(scratch_slots * word_bytes);
        let fpr_slot_bytes = word_bytes.max(8);
        let fpr_base = if fpr_indices.is_empty() {
            fpr_base_raw
        } else {
            align_up_u32(fpr_base_raw, fpr_slot_bytes).unwrap_or(fpr_base_raw)
        };
        let mut fpr_slots = HashMap::default();
        for (i, idx) in fpr_indices.iter().enumerate() {
            let off = fpr_base + (u32::try_from(i).unwrap_or(0) + 1) * fpr_slot_bytes;
            fpr_slots.insert(*idx, -i32::try_from(off).unwrap_or(0));
        }
        let fpr_bytes = u32::try_from(fpr_indices.len()).unwrap_or(0) * fpr_slot_bytes;

        let raw = fpr_base
            .saturating_add(fpr_bytes)
            .saturating_add(func.frame.outgoing_arg_size);
        let align = target.stack_align().max(1);
        let alloc_size = align_up_u32(raw, align).unwrap_or(raw);
        let scratch = target.scratch_regs(RegClass::Gpr);

        Self {
            target,
            func,
            emitter,
            code: CodeEmitter::new(),
            word_bytes,
            word_mem,
            fp_reg: target.frame_ptr_reg().index,
            sp_reg: target.stack_ptr_reg().index,
            s0: scratch[0].index,
            s1: scratch[1].index,
            header_bytes,
            scratch_base,
            alloc_size,
            fpr_slots,
            block_offs: HashMap::default(),
            patches: Vec::new(),
            local_branch_targets: Vec::new(),
        }
    }

    const fn native_bits(&self) -> u32 {
        self.word_bytes * 8
    }

    const fn width_bits(w: IntWidth) -> u32 {
        w.bits() as u32
    }

    fn slot_fp_off(&self, slot: FrameSlotId) -> i32 {
        self.func.frame.slot(slot).fp_offset.unwrap_or(0)
            - i32::try_from(self.header_bytes).unwrap_or(0)
    }

    fn saved_reg_fp_off(&self, idx: usize) -> i32 {
        let base = self.header_bytes.saturating_add(self.func.frame.total_size);
        let off = base + (u32::try_from(idx).unwrap_or(0) + 1) * self.word_bytes;
        -i32::try_from(off).unwrap_or(0)
    }

    fn scratch_fp_off(&self, slot: u32) -> i32 {
        let off = self.scratch_base + (slot + 1) * self.word_bytes;
        -i32::try_from(off).unwrap_or(0)
    }

    /// Returns the FP-relative transfer slot for moving float bits between hardware FPRs and GPRs.
    ///
    /// Invariant: [`GenericIsel::emit_all`] runs `validate_native_widths(func, nb, nb)` and
    /// `require_framed` runs `verify_module`, so every live float has `sz.bytes() <= word_bytes`
    /// (`F32` on 32-bit targets, `F32`/`F64` on 64-bit targets). Because `header_bytes`,
    /// `func.frame.total_size` (aligned to `stack_align >= word_bytes`), and `saved_bytes` are
    /// multiples of `word_bytes`, `scratch_fp_off(0) = -(scratch_base + word_bytes)` is
    /// `word_bytes`-aligned and lies strictly below `[fp - scratch_base .. fp]`.
    fn fp_transfer_off(&self) -> i32 {
        self.scratch_fp_off(0)
    }

    /// Loads a native-width float (`sz.bytes() <= word_bytes`) from `tmp_off` into `vreg`.
    fn load_from_fp_transfer(&mut self, vreg: VReg, tmp_off: i32, sz: MemSize, span: Span) {
        self.emitter
            .emit_load(&mut self.code, self.s0, self.fp_reg, tmp_off, sz, span);
        self.store_vreg_from(vreg, self.s0, span);
    }

    /// Stores a native-width float (`sz.bytes() <= word_bytes`) from `vreg` into `tmp_off`.
    fn store_to_fp_transfer(&mut self, vreg: VReg, tmp_off: i32, sz: MemSize, span: Span) {
        let s = self.load_vreg(vreg, self.s0, span);
        self.emitter
            .emit_store(&mut self.code, s, self.fp_reg, tmp_off, sz, span);
    }

    fn load_scratch(&mut self, slot: u32, dst: u8, span: Span) {
        let off = self.scratch_fp_off(slot);
        self.emitter
            .emit_load(&mut self.code, dst, self.fp_reg, off, self.word_mem, span);
    }

    fn store_scratch(&mut self, slot: u32, src: u8, span: Span) {
        let off = self.scratch_fp_off(slot);
        self.emitter
            .emit_store(&mut self.code, src, self.fp_reg, off, self.word_mem, span);
    }

    /// Loads `v` into `dst_reg` (or returns its direct GPR if `prefer_direct` and `v` lives in a GPR).
    fn load_vreg(&mut self, v: VReg, scratch: u8, span: Span) -> u8 {
        let mut out = scratch;
        for &alloc in self.func.vreg(v).assigned.as_slice() {
            match alloc {
                Allocation::Reg(PhysReg {
                    class: RegClass::Gpr,
                    index,
                }) => out = index,
                Allocation::Reg(PhysReg {
                    class: RegClass::Fpr,
                    index,
                }) => {
                    let off = self.fpr_slots.get(&index).copied().unwrap_or(0);
                    self.emitter.emit_load(
                        &mut self.code,
                        scratch,
                        self.fp_reg,
                        off,
                        self.word_mem,
                        span,
                    );
                }
                Allocation::Stack(slot) => {
                    let off = self.slot_fp_off(slot);
                    let sz = self.func.vreg(v).ty.mem_size_for(self.target);
                    self.emitter
                        .emit_load(&mut self.code, scratch, self.fp_reg, off, sz, span);
                }
            }
        }
        out
    }

    /// Loads `v` explicitly into `dst_reg` (guaranteed to write `dst_reg`).
    fn load_vreg_into(&mut self, v: VReg, dst_reg: u8, span: Span) {
        let r = self.load_vreg(v, dst_reg, span);
        if r != dst_reg {
            self.emitter.emit_mov_reg(&mut self.code, dst_reg, r, span);
        }
    }

    fn vreg_dst_gpr(&self, v: VReg, fallback: u8) -> u8 {
        match self.func.vreg(v).assigned {
            Some(Allocation::Reg(PhysReg {
                class: RegClass::Gpr,
                index,
            })) => index,
            _ => fallback,
        }
    }

    fn store_vreg_from(&mut self, v: VReg, src_reg: u8, span: Span) {
        for &alloc in self.func.vreg(v).assigned.as_slice() {
            match alloc {
                Allocation::Reg(PhysReg {
                    class: RegClass::Gpr,
                    index,
                }) => {
                    if index != src_reg {
                        self.emitter
                            .emit_mov_reg(&mut self.code, index, src_reg, span);
                    }
                }
                Allocation::Reg(PhysReg {
                    class: RegClass::Fpr,
                    index,
                }) => {
                    let off = self.fpr_slots.get(&index).copied().unwrap_or(0);
                    self.emitter.emit_store(
                        &mut self.code,
                        src_reg,
                        self.fp_reg,
                        off,
                        self.word_mem,
                        span,
                    );
                }
                Allocation::Stack(slot) => {
                    let off = self.slot_fp_off(slot);
                    let sz = self.func.vreg(v).ty.mem_size_for(self.target);
                    self.emitter
                        .emit_store(&mut self.code, src_reg, self.fp_reg, off, sz, span);
                }
            }
        }
    }

    /// Materializes `addr` into `(base_reg, offset)` ready for `emit_load`/`emit_store`.
    fn resolve_addr(&mut self, addr: AddrMode, scratch: u8, span: Span) -> (u8, i32) {
        match addr {
            AddrMode::FrameOffset { slot, offset } => {
                (self.fp_reg, self.slot_fp_off(slot).wrapping_add(offset))
            }
            AddrMode::BaseOffset { base, offset } => {
                let b = self.load_vreg(base, scratch, span);
                (b, offset)
            }
            AddrMode::GlobalOffset { global, offset } => {
                self.emitter.emit_sym_addr(
                    &mut self.code,
                    scratch,
                    LirSymbolRef::Global(global),
                    i64::from(offset),
                    span,
                );
                (scratch, 0)
            }
        }
    }

    fn mask_shift_count(&mut self, wbits: u32, span: Span) {
        self.store_scratch(0, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s0, u64::from(wbits - 1), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s1,
            self.s0,
            span,
        );
        self.load_scratch(0, self.s0, span);
    }

    fn emit_zext_in_place(&mut self, reg: u8, from_bits: u32, span: Span) {
        let nb = self.native_bits();
        if from_bits < nb {
            let mask = (1_u64 << from_bits) - 1;
            let tmp = if reg == self.s1 { self.s0 } else { self.s1 };
            self.emitter.emit_mov_imm(&mut self.code, tmp, mask, span);
            self.emitter
                .emit_alu(&mut self.code, CoreAluOp::And, reg, reg, tmp, span);
        }
    }

    fn emit_sext_in_place(&mut self, reg: u8, from_bits: u32, span: Span) {
        let nb = self.native_bits();
        if from_bits < nb {
            let sh = u64::from(nb - from_bits);
            let tmp = if reg == self.s1 { self.s0 } else { self.s1 };
            self.emitter.emit_mov_imm(&mut self.code, tmp, sh, span);
            self.emitter
                .emit_alu(&mut self.code, CoreAluOp::Shl, reg, reg, tmp, span);
            self.emitter
                .emit_alu(&mut self.code, CoreAluOp::AShr, reg, reg, tmp, span);
        }
    }

    fn emit_epilogue_and_ret(&mut self, span: Span) {
        if self.emitter.saves_callee_regs() {
            let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
            for (idx, reg) in saved.into_iter().enumerate() {
                let off = self.saved_reg_fp_off(idx);
                self.emitter.emit_load(
                    &mut self.code,
                    reg.index,
                    self.fp_reg,
                    off,
                    self.word_mem,
                    span,
                );
            }
        }
        self.emitter
            .emit_epilogue_ret(&mut self.code, self.alloc_size, span);
    }

    #[expect(
        clippy::indexing_slicing,
        clippy::too_many_lines,
        reason = "emits prologue, ABI parameter materialization, blocks, branch patching, and local branch relocations in sequence"
    )]
    fn emit_all(&mut self) -> Result<()> {
        let nb = self.native_bits();
        validate_native_widths(self.func, nb, if nb >= 32 { nb } else { 0 })?;
        let span = self.func.span;
        self.emitter
            .emit_prologue(&mut self.code, self.alloc_size, span);

        if self.emitter.saves_callee_regs() {
            let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
            for (idx, reg) in saved.into_iter().enumerate() {
                let off = self.saved_reg_fp_off(idx);
                self.emitter.emit_store(
                    &mut self.code,
                    reg.index,
                    self.fp_reg,
                    off,
                    self.word_mem,
                    span,
                );
            }
        }

        // Materialize incoming parameters into their allocated vreg locations:
        // 1) Spilled/FPR-slot GPR params first (so GPR moves never clobber unread arg regs),
        // 2) GPR-to-GPR params via cycle-safe parallel-move ordering,
        // 3) Incoming FPR register params (using exact `sz` scratch width for big-endian F32),
        // 4) Incoming stack params (after all ABI argument registers have been consumed).
        let params: Vec<CallArg> = self.func.params.clone();
        let mut gpr_param_moves: Vec<(u8, u8)> = Vec::new();
        for p in &params {
            if let AbiLocation::Reg(src_reg) = p.loc
                && src_reg.class == RegClass::Gpr
            {
                if let Some(Allocation::Reg(PhysReg {
                    class: RegClass::Gpr,
                    index: dst_idx,
                })) = self.func.vreg(p.vreg).assigned
                {
                    gpr_param_moves.push((dst_idx, src_reg.index));
                } else {
                    self.store_vreg_from(p.vreg, src_reg.index, span);
                }
            }
        }
        emit_parallel_reg_moves(gpr_param_moves, self.s0, |d, s| {
            self.emitter.emit_mov_reg(&mut self.code, d, s, span);
        });
        for p in &params {
            if let AbiLocation::Reg(src_reg) = p.loc
                && src_reg.class == RegClass::Fpr
            {
                let sz = self.func.vreg(p.vreg).ty.mem_size_for(self.target);
                let tmp_off = self.fp_transfer_off();
                if self.emitter.emit_store_hw_fpr(
                    &mut self.code,
                    src_reg.index,
                    self.fp_reg,
                    tmp_off,
                    sz,
                    span,
                ) {
                    self.load_from_fp_transfer(p.vreg, tmp_off, sz, span);
                } else {
                    return Err(Error::Codegen(format!(
                        "{} soft-float ABI does not support FPR register parameters",
                        self.target.name()
                    )));
                }
            }
        }
        for p in params {
            if let AbiLocation::Stack(caller_off) = p.loc {
                let sz = self.func.vreg(p.vreg).ty.mem_size_for(self.target);
                let fp_off = self
                    .emitter
                    .incoming_stack_arg_offset()
                    .wrapping_add(caller_off);
                self.emitter
                    .emit_load(&mut self.code, self.s0, self.fp_reg, fp_off, sz, span);
                self.store_vreg_from(p.vreg, self.s0, span);
            }
        }

        let mut order = Vec::with_capacity(self.func.blocks.len());
        for &entry in self.func.entry.as_slice() {
            order.push(entry);
        }
        for (bid, _) in &self.func.blocks {
            if Some(bid) != self.func.entry {
                order.push(bid);
            }
        }

        for (pos, &bid) in order.iter().enumerate() {
            self.block_offs.insert(bid, self.code.byte_offset);
            let next_bb = order.get(pos + 1).copied();
            let insts = self.func.block(bid).insts.clone();
            for iid in insts {
                let inst = self.func.inst(iid);
                let ispan = inst.span;
                let kind = inst.kind.clone();
                self.emit_inst(&kind, ispan)?;
            }
            for term in self.func.block(bid).terminator.clone().as_slice() {
                self.emit_term(term, next_bb, span)?;
            }
        }

        let patches = core::mem::take(&mut self.patches);
        for p in patches {
            let target_off = self.block_offs[&p.target_bb];
            self.patch_local((p.inst_idx, p.inst_offset), target_off, p.is_cond);
        }

        if let Some((rel_off, rel_width, rel_kind)) = self.emitter.abs_branch_reloc() {
            let mut off_to_inst: HashMap<u64, usize> = HashMap::default();
            let mut cursor = 0_u64;
            for (idx, inst) in self.code.insts.iter().enumerate() {
                off_to_inst.entry(cursor).or_insert(idx);
                cursor += u64::try_from(inst.bytes.len()).unwrap_or(0);
            }
            let mut target_labels: HashMap<usize, u32> = HashMap::default();
            let targets = core::mem::take(&mut self.local_branch_targets);
            for (branch_idx, target_off) in targets {
                let target_inst_idx = off_to_inst[&target_off];
                let lbl_id = *target_labels.entry(target_inst_idx).or_insert_with(|| {
                    let id = self.code.alloc_local_label();
                    self.code.attach_local_label(target_inst_idx, id);
                    id
                });
                self.code.add_local_fixup(
                    branch_idx,
                    LocalLabelFixup {
                        offset: rel_off,
                        width: rel_width,
                        label_id: lbl_id,
                        kind: rel_kind,
                        addend: 0,
                        pc_relative: Some(false),
                    },
                );
            }
        }

        Ok(())
    }

    fn finish(self) -> Result<EmittedFunc> {
        self.code.finish_checked()
    }

    fn emit_cmp_pred(&mut self, pred: IntPred, dst: u8, lhs: u8, rhs: u8, span: Span) {
        let (kind, a, b, invert) = match pred {
            IntPred::Eq => (CmpKind::Eq, lhs, rhs, false),
            IntPred::Ne => (CmpKind::Eq, lhs, rhs, true),
            IntPred::SLt => (CmpKind::Slt, lhs, rhs, false),
            IntPred::SGt => (CmpKind::Slt, rhs, lhs, false),
            IntPred::SGe => (CmpKind::Slt, lhs, rhs, true),
            IntPred::SLe => (CmpKind::Slt, rhs, lhs, true),
            IntPred::ULt => (CmpKind::Ult, lhs, rhs, false),
            IntPred::UGt => (CmpKind::Ult, rhs, lhs, false),
            IntPred::UGe => (CmpKind::Ult, lhs, rhs, true),
            IntPred::ULe => (CmpKind::Ult, rhs, lhs, true),
        };
        self.emitter.emit_cmp(&mut self.code, kind, dst, a, b, span);
        if invert {
            self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
            self.emitter
                .emit_alu(&mut self.code, CoreAluOp::Xor, dst, dst, self.s1, span);
        }
    }

    /// Inline shift-add multiply using scratch frame slots 0..2 and scratch regs `s0`/`s1`.
    fn emit_soft_mul(&mut self, dst: u8, lhs: u8, rhs: u8, span: Span) {
        self.store_scratch(0, lhs, span); // a
        self.store_scratch(1, rhs, span); // b
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.store_scratch(2, self.s0, span); // acc = 0

        let loop_off = self.code.byte_offset;
        self.load_scratch(1, self.s0, span);
        let (br_body_idx, br_body_off) = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let (jmp_done_idx, jmp_done_off) = self.emitter.emit_jump(&mut self.code, span);

        let body_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        let (br_add_idx, br_add_off) = self.emitter.emit_branch_nz(&mut self.code, self.s1, span);
        let (jmp_skip_idx, jmp_skip_off) = self.emitter.emit_jump(&mut self.code, span);

        let add_off = self.code.byte_offset;
        self.load_scratch(2, self.s0, span);
        self.load_scratch(0, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(2, self.s0, span);

        let skip_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.load_scratch(0, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(0, self.s0, span);
        self.load_scratch(1, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(1, self.s0, span);
        let (jmp_loop_idx, jmp_loop_off) = self.emitter.emit_jump(&mut self.code, span);

        let done_off = self.code.byte_offset;
        self.load_scratch(2, dst, span);

        self.patch_local((br_body_idx, br_body_off), body_off, true);
        self.patch_local((jmp_done_idx, jmp_done_off), done_off, false);
        self.patch_local((br_add_idx, br_add_off), add_off, true);
        self.patch_local((jmp_skip_idx, jmp_skip_off), skip_off, false);
        self.patch_local((jmp_loop_idx, jmp_loop_off), loop_off, false);
    }

    /// Inline restoring binary long division (`UDiv` / `URem`) using scratch slots 0..4.
    #[expect(
        clippy::too_many_lines,
        reason = "inline restoring binary long-division loop"
    )]
    fn emit_soft_udiv_urem(&mut self, dst: u8, lhs: u8, rhs: u8, want_rem: bool, span: Span) {
        let bits = self.native_bits();
        self.store_scratch(0, lhs, span); // num
        self.store_scratch(1, rhs, span); // den
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.store_scratch(2, self.s0, span); // quot = 0
        self.store_scratch(3, self.s0, span); // rem = 0

        self.load_scratch(1, self.s0, span);
        let (br_nz_idx, br_nz_off) = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let (jmp_done_idx, jmp_done_off) = self.emitter.emit_jump(&mut self.code, span);

        let nz_off = self.code.byte_offset;
        self.emitter
            .emit_mov_imm(&mut self.code, self.s0, u64::from(bits), span);
        self.store_scratch(4, self.s0, span); // cnt = bits

        let loop_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.load_scratch(3, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(3, self.s0, span);

        self.load_scratch(0, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(bits - 1), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(3, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s1,
            self.s1,
            self.s0,
            span,
        );
        self.store_scratch(3, self.s1, span);

        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.load_scratch(0, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(0, self.s0, span);

        self.load_scratch(2, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(2, self.s0, span);

        self.load_scratch(3, self.s0, span);
        self.load_scratch(1, self.s1, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let (br_skip_idx, br_skip_off) = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        self.load_scratch(3, self.s0, span);
        self.load_scratch(1, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(3, self.s0, span);

        self.load_scratch(2, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(2, self.s0, span);

        let skip_off = self.code.byte_offset;
        self.load_scratch(4, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(4, self.s0, span);
        let (br_loop_idx, br_loop_off) = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        let done_off = self.code.byte_offset;
        self.load_scratch(if want_rem { 3 } else { 2 }, dst, span);

        self.patch_local((br_nz_idx, br_nz_off), nz_off, true);
        self.patch_local((jmp_done_idx, jmp_done_off), done_off, false);
        self.patch_local((br_skip_idx, br_skip_off), skip_off, true);
        self.patch_local((br_loop_idx, br_loop_off), loop_off, true);
    }

    /// Signed division / remainder synthesized via `abs` + `emit_soft_udiv_urem` + conditional negate.
    fn emit_soft_sdiv_srem(&mut self, dst: u8, lhs: u8, rhs: u8, want_rem: bool, span: Span) {
        let shift = u64::from(self.native_bits() - 1);
        // Save lhs -> slot 0, rhs -> slot 1, compute result sign -> slot 5.
        self.store_scratch(0, lhs, span);
        self.store_scratch(1, rhs, span);

        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, shift, span);
        self.load_scratch(0, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(5, self.s0, span); // sign = sign(lhs)

        if !want_rem {
            self.load_scratch(1, self.s0, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::LShr,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.load_scratch(5, self.s1, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Xor,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(5, self.s0, span); // sign = sign(lhs) ^ sign(rhs)
        }

        // Replace slot 0 with |lhs| and slot 1 with |rhs|.
        for slot in [0_u32, 1_u32] {
            self.load_scratch(slot, self.s0, span);
            self.emitter
                .emit_mov_imm(&mut self.code, self.s1, shift, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::AShr,
                self.s1,
                self.s0,
                self.s1,
                span,
            ); // mask = 0 or -1
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Xor,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Sub,
                self.s0,
                self.s0,
                self.s1,
                span,
            ); // (x ^ mask) - mask == |x|
            self.store_scratch(slot, self.s0, span);
        }

        self.load_scratch(0, self.s0, span);
        self.load_scratch(1, self.s1, span);
        self.emit_soft_udiv_urem(self.s0, self.s0, self.s1, want_rem, span);

        // Negate result in scratch slot `res_slot` if sign slot 5 is non-zero, then load into
        // `dst` so `dst == self.s0` (spilled destinations) is never clobbered by the sign test.
        let res_slot = if want_rem { 3 } else { 2 };
        self.load_scratch(5, self.s0, span);
        let (br_neg_idx, br_neg_off) = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let (jmp_done_idx, jmp_done_off) = self.emitter.emit_jump(&mut self.code, span);

        let neg_off = self.code.byte_offset;
        self.load_scratch(res_slot, self.s1, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(res_slot, self.s0, span);

        let done_off = self.code.byte_offset;
        self.load_scratch(res_slot, dst, span);
        self.patch_local((br_neg_idx, br_neg_off), neg_off, true);
        self.patch_local((jmp_done_idx, jmp_done_off), done_off, false);
    }

    fn emit_mul_div_op(&mut self, op: MulDivOp, dst: u8, lhs: u8, rhs: u8, span: Span) {
        if !self
            .emitter
            .emit_mul_div(&mut self.code, op, dst, lhs, rhs, span)
        {
            match op {
                MulDivOp::Mul => self.emit_soft_mul(dst, lhs, rhs, span),
                MulDivOp::UDiv => self.emit_soft_udiv_urem(dst, lhs, rhs, false, span),
                MulDivOp::URem => self.emit_soft_udiv_urem(dst, lhs, rhs, true, span),
                MulDivOp::SDiv => self.emit_soft_sdiv_srem(dst, lhs, rhs, false, span),
                MulDivOp::SRem => self.emit_soft_sdiv_srem(dst, lhs, rhs, true, span),
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "single exhaustive LIR instruction dispatcher shared by all 78 generic ISA targets"
    )]
    fn emit_inst(&mut self, kind: &LirInstKind, span: Span) -> Result<()> {
        match kind {
            LirInstKind::ConstInt { dst, value } => {
                let w = self
                    .func
                    .vreg(*dst)
                    .ty
                    .as_int_width_for(self.target)
                    .unwrap_or(IntWidth::I64);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter
                    .emit_mov_imm(&mut self.code, d, w.trunc(*value), span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::ConstFloat32 { dst, bits } => {
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter
                    .emit_mov_imm(&mut self.code, d, u64::from(*bits), span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::ConstFloat64 { dst, bits } => {
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter.emit_mov_imm(&mut self.code, d, *bits, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::Move { dst, src } | LirInstKind::BitCast { dst, src } => {
                let s = self.load_vreg(*src, self.s0, span);
                self.store_vreg_from(*dst, s, span);
            }
            LirInstKind::FloatCast { from, to, dst, src } => {
                self.load_vreg_into(*src, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emit_soft_fcast(*from, *to, d, self.s0, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::IntToFloat {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                self.load_vreg_into(*src, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emit_soft_itof(*signed, *from, SoftFloatFmt::from_kind(*to), d, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::FloatToInt {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                self.load_vreg_into(*src, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emit_soft_ftoi(
                    *signed,
                    SoftFloatFmt::from_kind(*from),
                    *to,
                    d,
                    self.s0,
                    span,
                );
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::ParallelCopy(_) => {
                return Err(Error::Codegen(
                    "unlowered parallel_copy in generic isel".to_string(),
                ));
            }
            LirInstKind::FrameAddr { dst, slot } => {
                let d = self.vreg_dst_gpr(*dst, self.s0);
                let fp_off = self.slot_fp_off(*slot);
                self.emitter.emit_mov_imm(
                    &mut self.code,
                    self.s1,
                    i64::from(fp_off).cast_unsigned(),
                    span,
                );
                self.emitter.emit_alu(
                    &mut self.code,
                    CoreAluOp::Add,
                    d,
                    self.fp_reg,
                    self.s1,
                    span,
                );
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::GlobalAddr { dst, global } => {
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter.emit_sym_addr(
                    &mut self.code,
                    d,
                    LirSymbolRef::Global(*global),
                    0,
                    span,
                );
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::FuncAddr { dst, func } => {
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter
                    .emit_sym_addr(&mut self.code, d, LirSymbolRef::Func(*func), 0, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::PtrAdd { dst, base, offset } => {
                self.load_vreg_into(*base, self.s0, span);
                self.load_vreg_into(*offset, self.s1, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter
                    .emit_alu(&mut self.code, CoreAluOp::Add, d, self.s0, self.s1, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::PtrAddImm { dst, base, offset } => {
                self.load_vreg_into(*base, self.s0, span);
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "two's-complement pointer byte offset"
                )]
                self.emitter
                    .emit_mov_imm(&mut self.code, self.s1, *offset as u64, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter
                    .emit_alu(&mut self.code, CoreAluOp::Add, d, self.s0, self.s1, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::MemCopy { dst, src, len, .. } => {
                self.emit_memcopy_loop(*dst, *src, *len, false, span);
            }
            LirInstKind::MemMove { dst, src, len, .. } => {
                self.emit_memcopy_loop(*dst, *src, *len, true, span);
            }
            LirInstKind::MemSet { dst, byte, len, .. } => {
                self.load_vreg_into(*dst, self.s0, span);
                self.store_scratch(0, self.s0, span);
                self.load_vreg_into(*byte, self.s0, span);
                self.store_scratch(1, self.s0, span);
                self.load_vreg_into(*len, self.s0, span);
                self.store_scratch(2, self.s0, span);
                let loop_off = self.code.byte_offset;
                self.load_scratch(2, self.s0, span);
                let (br_go, br_go_off) = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                let (jmp_end, jmp_end_off) = self.emitter.emit_jump(&mut self.code, span);
                let go_off = self.code.byte_offset;
                self.load_scratch(0, self.s0, span);
                self.load_scratch(1, self.s1, span);
                self.emitter
                    .emit_store(&mut self.code, self.s1, self.s0, 0, MemSize::B1, span);
                self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
                self.emitter.emit_alu(
                    &mut self.code,
                    CoreAluOp::Add,
                    self.s0,
                    self.s0,
                    self.s1,
                    span,
                );
                self.store_scratch(0, self.s0, span);
                self.load_scratch(2, self.s0, span);
                self.emitter.emit_alu(
                    &mut self.code,
                    CoreAluOp::Sub,
                    self.s0,
                    self.s0,
                    self.s1,
                    span,
                );
                self.store_scratch(2, self.s0, span);
                let (jmp_back, jmp_back_off) = self.emitter.emit_jump(&mut self.code, span);
                let end_off = self.code.byte_offset;
                self.patch_local((br_go, br_go_off), go_off, true);
                self.patch_local((jmp_end, jmp_end_off), end_off, false);
                self.patch_local((jmp_back, jmp_back_off), loop_off, false);
            }
            LirInstKind::DynAlloca { dst, bytes, align } => {
                let stack_align = self.target.stack_align().max(1);
                let eff_align = (*align).max(stack_align);
                let align_mask = !u64::from(eff_align - 1);
                self.load_vreg_into(*bytes, self.s0, span);
                self.emitter.emit_alu(
                    &mut self.code,
                    CoreAluOp::Sub,
                    self.sp_reg,
                    self.sp_reg,
                    self.s0,
                    span,
                );
                self.emitter
                    .emit_mov_imm(&mut self.code, self.s1, align_mask, span);
                self.emitter.emit_alu(
                    &mut self.code,
                    CoreAluOp::And,
                    self.sp_reg,
                    self.sp_reg,
                    self.s1,
                    span,
                );
                self.store_vreg_from(*dst, self.sp_reg, span);
                // Keep aligned outgoing call-argument space below the dynamic allocation.
                let outgoing = align_up_u32(self.func.frame.outgoing_arg_size, stack_align)
                    .unwrap_or(self.func.frame.outgoing_arg_size);
                if outgoing > 0 {
                    self.emitter
                        .emit_mov_imm(&mut self.code, self.s1, u64::from(outgoing), span);
                    self.emitter.emit_alu(
                        &mut self.code,
                        CoreAluOp::Sub,
                        self.sp_reg,
                        self.sp_reg,
                        self.s1,
                        span,
                    );
                }
            }
            LirInstKind::StackSave { dst } => {
                self.store_vreg_from(*dst, self.sp_reg, span);
            }
            LirInstKind::StackRestore { ptr } => {
                self.load_vreg_into(*ptr, self.sp_reg, span);
            }
            LirInstKind::Load {
                dst, addr, size, ..
            } => {
                let (base, off) = self.resolve_addr(*addr, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter
                    .emit_load(&mut self.code, d, base, off, *size, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::Store {
                val, addr, size, ..
            } => {
                let (base, off) = self.resolve_addr(*addr, self.s0, span);
                let v = self.load_vreg(*val, self.s1, span);
                self.emitter
                    .emit_store(&mut self.code, v, base, off, *size, span);
            }
            LirInstKind::IntBin {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                self.load_vreg_into(*lhs, self.s0, span);
                self.load_vreg_into(*rhs, self.s1, span);
                let wbits = Self::width_bits(*width);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                match op {
                    IntBinOp::Add => self.emitter.emit_alu(
                        &mut self.code,
                        CoreAluOp::Add,
                        d,
                        self.s0,
                        self.s1,
                        span,
                    ),
                    IntBinOp::Sub => self.emitter.emit_alu(
                        &mut self.code,
                        CoreAluOp::Sub,
                        d,
                        self.s0,
                        self.s1,
                        span,
                    ),
                    IntBinOp::And => self.emitter.emit_alu(
                        &mut self.code,
                        CoreAluOp::And,
                        d,
                        self.s0,
                        self.s1,
                        span,
                    ),
                    IntBinOp::Or => self.emitter.emit_alu(
                        &mut self.code,
                        CoreAluOp::Or,
                        d,
                        self.s0,
                        self.s1,
                        span,
                    ),
                    IntBinOp::Xor => self.emitter.emit_alu(
                        &mut self.code,
                        CoreAluOp::Xor,
                        d,
                        self.s0,
                        self.s1,
                        span,
                    ),
                    IntBinOp::Shl => {
                        self.mask_shift_count(wbits, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Shl,
                            d,
                            self.s0,
                            self.s1,
                            span,
                        );
                    }
                    IntBinOp::LShr => {
                        self.store_scratch(0, self.s1, span);
                        self.emit_zext_in_place(self.s0, wbits, span);
                        self.load_scratch(0, self.s1, span);
                        self.mask_shift_count(wbits, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::LShr,
                            d,
                            self.s0,
                            self.s1,
                            span,
                        );
                    }
                    IntBinOp::AShr => {
                        self.store_scratch(0, self.s1, span);
                        self.emit_sext_in_place(self.s0, wbits, span);
                        self.load_scratch(0, self.s1, span);
                        self.mask_shift_count(wbits, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::AShr,
                            d,
                            self.s0,
                            self.s1,
                            span,
                        );
                    }
                    IntBinOp::Mul => self.emit_mul_div_op(MulDivOp::Mul, d, self.s0, self.s1, span),
                    IntBinOp::UDiv => {
                        self.store_scratch(0, self.s1, span);
                        self.emit_zext_in_place(self.s0, wbits, span);
                        self.load_scratch(0, self.s1, span);
                        self.store_scratch(0, self.s0, span);
                        self.emit_zext_in_place(self.s1, wbits, span);
                        self.load_scratch(0, self.s0, span);
                        self.emit_mul_div_op(MulDivOp::UDiv, d, self.s0, self.s1, span);
                    }
                    IntBinOp::URem => {
                        self.store_scratch(0, self.s1, span);
                        self.emit_zext_in_place(self.s0, wbits, span);
                        self.load_scratch(0, self.s1, span);
                        self.store_scratch(0, self.s0, span);
                        self.emit_zext_in_place(self.s1, wbits, span);
                        self.load_scratch(0, self.s0, span);
                        self.emit_mul_div_op(MulDivOp::URem, d, self.s0, self.s1, span);
                    }
                    IntBinOp::SDiv => {
                        self.store_scratch(0, self.s1, span);
                        self.emit_sext_in_place(self.s0, wbits, span);
                        self.load_scratch(0, self.s1, span);
                        self.store_scratch(0, self.s0, span);
                        self.emit_sext_in_place(self.s1, wbits, span);
                        self.load_scratch(0, self.s0, span);
                        self.emit_mul_div_op(MulDivOp::SDiv, d, self.s0, self.s1, span);
                    }
                    IntBinOp::SRem => {
                        self.store_scratch(0, self.s1, span);
                        self.emit_sext_in_place(self.s0, wbits, span);
                        self.load_scratch(0, self.s1, span);
                        self.store_scratch(0, self.s0, span);
                        self.emit_sext_in_place(self.s1, wbits, span);
                        self.load_scratch(0, self.s0, span);
                        self.emit_mul_div_op(MulDivOp::SRem, d, self.s0, self.s1, span);
                    }
                }
                self.emit_zext_in_place(d, wbits, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::IntUnary {
                op,
                width,
                dst,
                src,
            } => {
                self.load_vreg_into(*src, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                let wbits = Self::width_bits(*width);
                match op {
                    IntUnOp::Neg => {
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Sub,
                            d,
                            self.s1,
                            self.s0,
                            span,
                        );
                        self.emit_zext_in_place(d, wbits, span);
                    }
                    IntUnOp::Not => {
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, u64::MAX, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Xor,
                            d,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.emit_zext_in_place(d, wbits, span);
                    }
                    IntUnOp::Popcnt => {
                        // Simple bit-count loop over wbits using scratch slots 0..1.
                        self.emit_zext_in_place(self.s0, wbits, span);
                        self.store_scratch(0, self.s0, span);
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
                        self.store_scratch(1, self.s1, span);
                        let loop_off = self.code.byte_offset;
                        self.load_scratch(0, self.s0, span);
                        let (br_go, br_go_off) =
                            self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                        let (jmp_end, jmp_end_off) = self.emitter.emit_jump(&mut self.code, span);
                        let go_off = self.code.byte_offset;
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::And,
                            self.s1,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.load_scratch(1, self.s0, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Add,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(1, self.s0, span);
                        self.load_scratch(0, self.s0, span);
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::LShr,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(0, self.s0, span);
                        let (jmp_back, jmp_back_off) = self.emitter.emit_jump(&mut self.code, span);
                        let end_off = self.code.byte_offset;
                        self.load_scratch(1, d, span);
                        self.patch_local((br_go, br_go_off), go_off, true);
                        self.patch_local((jmp_end, jmp_end_off), end_off, false);
                        self.patch_local((jmp_back, jmp_back_off), loop_off, false);
                    }
                    IntUnOp::Clz => {
                        // slot 0 = zext(x), slot 1 = wbits; while slot 0 != 0 { slot 0 >>= 1; slot 1 -= 1 }
                        self.emit_zext_in_place(self.s0, wbits, span);
                        self.store_scratch(0, self.s0, span);
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, u64::from(wbits), span);
                        self.store_scratch(1, self.s1, span);
                        let loop_off = self.code.byte_offset;
                        self.load_scratch(0, self.s0, span);
                        let br_go = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                        let jmp_end = self.emitter.emit_jump(&mut self.code, span);
                        let go_off = self.code.byte_offset;
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::LShr,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(0, self.s0, span);
                        self.load_scratch(1, self.s0, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Sub,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(1, self.s0, span);
                        let jmp_back = self.emitter.emit_jump(&mut self.code, span);
                        let end_off = self.code.byte_offset;
                        self.load_scratch(1, d, span);
                        self.patch_local(br_go, go_off, true);
                        self.patch_local(jmp_end, end_off, false);
                        self.patch_local(jmp_back, loop_off, false);
                    }
                    IntUnOp::Ctz => {
                        // slot 0 = zext(x), slot 1 = wbits; if slot 0 != 0 { slot 1 = 0; while (slot 0 & 1) == 0 { slot 0 >>= 1; slot 1 += 1 } }
                        self.emit_zext_in_place(self.s0, wbits, span);
                        self.store_scratch(0, self.s0, span);
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, u64::from(wbits), span);
                        self.store_scratch(1, self.s1, span);
                        let br_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                        let jmp_zero = self.emitter.emit_jump(&mut self.code, span);
                        let nz_off = self.code.byte_offset;
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
                        self.store_scratch(1, self.s1, span);
                        let loop_off = self.code.byte_offset;
                        self.load_scratch(0, self.s0, span);
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::And,
                            self.s1,
                            self.s0,
                            self.s1,
                            span,
                        );
                        let br_done = self.emitter.emit_branch_nz(&mut self.code, self.s1, span);
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::LShr,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(0, self.s0, span);
                        self.load_scratch(1, self.s0, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Add,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(1, self.s0, span);
                        let jmp_back = self.emitter.emit_jump(&mut self.code, span);
                        let end_off = self.code.byte_offset;
                        self.load_scratch(1, d, span);
                        self.patch_local(br_nz, nz_off, true);
                        self.patch_local(jmp_zero, end_off, false);
                        self.patch_local(br_done, end_off, true);
                        self.patch_local(jmp_back, loop_off, false);
                    }
                    IntUnOp::Bswap | IntUnOp::BitReverse => {
                        // Loop reversing either bytes (shift=8, mask=0xff, iters=wbits/8)
                        // or bits (shift=1, mask=1, iters=wbits).
                        let (step_bits, step_mask, iters) = if matches!(op, IntUnOp::Bswap) {
                            (8_u64, 0xff_u64, u64::from(wbits / 8))
                        } else {
                            (1_u64, 1_u64, u64::from(wbits))
                        };
                        self.emit_zext_in_place(self.s0, wbits, span);
                        self.store_scratch(0, self.s0, span); // val
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
                        self.store_scratch(1, self.s1, span); // res
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, iters, span);
                        self.store_scratch(2, self.s1, span); // cnt
                        let loop_off = self.code.byte_offset;
                        self.load_scratch(2, self.s0, span);
                        let br_go = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                        let jmp_end = self.emitter.emit_jump(&mut self.code, span);
                        let go_off = self.code.byte_offset;
                        self.load_scratch(1, self.s0, span);
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, step_bits, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Shl,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(1, self.s0, span);
                        self.load_scratch(0, self.s0, span);
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, step_mask, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::And,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.load_scratch(1, self.s1, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Or,
                            self.s1,
                            self.s1,
                            self.s0,
                            span,
                        );
                        self.store_scratch(1, self.s1, span);
                        self.load_scratch(0, self.s0, span);
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, step_bits, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::LShr,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(0, self.s0, span);
                        self.load_scratch(2, self.s0, span);
                        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Sub,
                            self.s0,
                            self.s0,
                            self.s1,
                            span,
                        );
                        self.store_scratch(2, self.s0, span);
                        let jmp_back = self.emitter.emit_jump(&mut self.code, span);
                        let end_off = self.code.byte_offset;
                        self.load_scratch(1, d, span);
                        self.patch_local(br_go, go_off, true);
                        self.patch_local(jmp_end, end_off, false);
                        self.patch_local(jmp_back, loop_off, false);
                    }
                }
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::IntExtend {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let src_bits = Self::width_bits(*from);
                let dst_bits = Self::width_bits(*to);
                self.load_vreg_into(*src, self.s0, span);
                if *signed {
                    self.emit_sext_in_place(self.s0, src_bits, span);
                    self.emit_zext_in_place(self.s0, dst_bits, span);
                } else {
                    self.emit_zext_in_place(self.s0, src_bits, span);
                }
                self.store_vreg_from(*dst, self.s0, span);
            }
            LirInstKind::IntTrunc { to, dst, src, .. } => {
                let dst_bits = Self::width_bits(*to);
                self.load_vreg_into(*src, self.s0, span);
                self.emit_zext_in_place(self.s0, dst_bits, span);
                self.store_vreg_from(*dst, self.s0, span);
            }
            LirInstKind::IntCmp {
                pred,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let wbits = Self::width_bits(*width);
                let signed = matches!(
                    pred,
                    IntPred::SLt | IntPred::SLe | IntPred::SGt | IntPred::SGe
                );
                self.load_vreg_into(*lhs, self.s0, span);
                if signed {
                    self.emit_sext_in_place(self.s0, wbits, span);
                } else {
                    self.emit_zext_in_place(self.s0, wbits, span);
                }
                self.store_scratch(0, self.s0, span);
                self.load_vreg_into(*rhs, self.s1, span);
                if signed {
                    self.emit_sext_in_place(self.s1, wbits, span);
                } else {
                    self.emit_zext_in_place(self.s1, wbits, span);
                }
                self.load_scratch(0, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emit_cmp_pred(*pred, d, self.s0, self.s1, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::FloatBin {
                op,
                kind,
                dst,
                lhs,
                rhs,
            } => {
                let fmt = SoftFloatFmt::from_kind(*kind);
                self.load_vreg_into(*lhs, self.s0, span);
                self.store_scratch(3, self.s0, span);
                self.load_vreg_into(*rhs, self.s0, span);
                self.store_scratch(4, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                match op {
                    FloatBinOp::FAdd => self.emit_soft_fadd(fmt, false, d, span),
                    FloatBinOp::FSub => self.emit_soft_fadd(fmt, true, d, span),
                    FloatBinOp::FMul => self.emit_soft_fmul(fmt, d, span),
                    FloatBinOp::FDiv => self.emit_soft_fdiv(fmt, d, span),
                    FloatBinOp::FMin => self.emit_soft_fminmax(fmt, false, d, span),
                    FloatBinOp::FMax => self.emit_soft_fminmax(fmt, true, d, span),
                }
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::FloatUnary { op, kind, dst, src } => {
                let fmt = SoftFloatFmt::from_kind(*kind);
                self.load_vreg_into(*src, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                match op {
                    FloatUnOp::FNeg => {
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, fmt.sign_mask(), span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Xor,
                            d,
                            self.s0,
                            self.s1,
                            span,
                        );
                    }
                    FloatUnOp::FAbs => {
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::And,
                            d,
                            self.s0,
                            self.s1,
                            span,
                        );
                    }
                    FloatUnOp::FSqrt => {
                        self.store_scratch(3, self.s0, span);
                        self.emit_soft_fsqrt(fmt, d, span);
                    }
                }
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::FloatCmp {
                pred,
                kind,
                dst,
                lhs,
                rhs,
            } => {
                let fmt = SoftFloatFmt::from_kind(*kind);
                self.load_vreg_into(*lhs, self.s0, span);
                self.store_scratch(3, self.s0, span);
                self.load_vreg_into(*rhs, self.s0, span);
                self.store_scratch(4, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emit_soft_fcmp(fmt, *pred, d, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::Select {
                dst,
                cond,
                then_val,
                else_val,
            } => {
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.load_vreg_into(*cond, self.s0, span);
                self.emit_zext_in_place(self.s0, 8, span);
                let (br_true, br_true_off) =
                    self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                self.load_vreg_into(*else_val, d, span);
                let (jmp_done, jmp_done_off) = self.emitter.emit_jump(&mut self.code, span);
                let true_off = self.code.byte_offset;
                self.load_vreg_into(*then_val, d, span);
                let done_off = self.code.byte_offset;
                self.patch_local((br_true, br_true_off), true_off, true);
                self.patch_local((jmp_done, jmp_done_off), done_off, false);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::AtomicLoad { dst, ptr, size, .. } => {
                let p = self.load_vreg(*ptr, self.s0, span);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter.emit_load(&mut self.code, d, p, 0, *size, span);
                self.store_vreg_from(*dst, d, span);
            }
            LirInstKind::AtomicStore { ptr, val, size, .. } => {
                let p = self.load_vreg(*ptr, self.s0, span);
                let v = self.load_vreg(*val, self.s1, span);
                self.emitter
                    .emit_store(&mut self.code, v, p, 0, *size, span);
            }
            LirInstKind::AtomicRmw {
                op,
                dst,
                ptr,
                val,
                size,
                ..
            } => {
                self.load_vreg_into(*ptr, self.s0, span);
                self.store_scratch(0, self.s0, span);
                self.emitter
                    .emit_load(&mut self.code, self.s1, self.s0, 0, *size, span);
                self.store_scratch(1, self.s1, span); // old value
                self.load_vreg_into(*val, self.s0, span);
                self.store_scratch(2, self.s0, span); // new operand
                match op {
                    AtomicRmwOp::Xchg => {
                        self.emitter
                            .emit_mov_reg(&mut self.code, self.s1, self.s0, span);
                    }
                    AtomicRmwOp::Add
                    | AtomicRmwOp::Sub
                    | AtomicRmwOp::And
                    | AtomicRmwOp::Or
                    | AtomicRmwOp::Xor => {
                        let aop = match op {
                            AtomicRmwOp::Add => CoreAluOp::Add,
                            AtomicRmwOp::Sub => CoreAluOp::Sub,
                            AtomicRmwOp::And => CoreAluOp::And,
                            AtomicRmwOp::Or => CoreAluOp::Or,
                            _ => CoreAluOp::Xor,
                        };
                        self.emitter
                            .emit_alu(&mut self.code, aop, self.s1, self.s1, self.s0, span);
                    }
                    AtomicRmwOp::Nand => {
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::And,
                            self.s1,
                            self.s1,
                            self.s0,
                            span,
                        );
                        self.emitter
                            .emit_mov_imm(&mut self.code, self.s0, u64::MAX, span);
                        self.emitter.emit_alu(
                            &mut self.code,
                            CoreAluOp::Xor,
                            self.s1,
                            self.s1,
                            self.s0,
                            span,
                        );
                    }
                    AtomicRmwOp::SMax
                    | AtomicRmwOp::SMin
                    | AtomicRmwOp::UMax
                    | AtomicRmwOp::UMin => {
                        let signed = matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin);
                        let sbits = u32::from(size.bytes()) * 8;
                        // Extend old (slot 1) -> slot 3, extend val (slot 2) -> s1.
                        self.load_scratch(1, self.s0, span);
                        if signed {
                            self.emit_sext_in_place(self.s0, sbits, span);
                        } else {
                            self.emit_zext_in_place(self.s0, sbits, span);
                        }
                        self.store_scratch(3, self.s0, span);
                        self.load_scratch(2, self.s1, span);
                        if signed {
                            self.emit_sext_in_place(self.s1, sbits, span);
                        } else {
                            self.emit_zext_in_place(self.s1, sbits, span);
                        }
                        self.load_scratch(3, self.s0, span);
                        let pred = match op {
                            AtomicRmwOp::SMax => IntPred::SLt, // old <s val => pick val
                            AtomicRmwOp::SMin => IntPred::SGt, // old >s val => pick val
                            AtomicRmwOp::UMax => IntPred::ULt, // old <u val => pick val
                            _ => IntPred::UGt,                 // old >u val => pick val
                        };
                        self.emit_cmp_pred(pred, self.s0, self.s0, self.s1, span);
                        let br_val = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                        self.load_scratch(1, self.s1, span); // keep old
                        let jmp_done = self.emitter.emit_jump(&mut self.code, span);
                        let val_off = self.code.byte_offset;
                        self.load_scratch(2, self.s1, span); // pick val
                        let done_off = self.code.byte_offset;
                        self.patch_local(br_val, val_off, true);
                        self.patch_local(jmp_done, done_off, false);
                    }
                }
                self.load_scratch(0, self.s0, span);
                self.emitter
                    .emit_store(&mut self.code, self.s1, self.s0, 0, *size, span);
                self.load_scratch(1, self.s0, span);
                self.store_vreg_from(*dst, self.s0, span);
            }
            LirInstKind::AtomicCmpXchg {
                old_dst,
                ok_dst,
                ptr,
                expected,
                desired,
                size,
                ..
            } => {
                self.load_vreg_into(*ptr, self.s0, span);
                self.store_scratch(0, self.s0, span);
                self.emitter
                    .emit_load(&mut self.code, self.s0, self.s0, 0, *size, span);
                self.store_scratch(1, self.s0, span); // old
                self.load_vreg_into(*expected, self.s1, span);
                self.emit_zext_in_place(self.s1, u32::from(size.bytes()) * 8, span);
                self.load_scratch(1, self.s0, span);
                self.emitter
                    .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
                self.store_scratch(2, self.s0, span); // ok
                let (br_store, br_store_off) =
                    self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                let (jmp_done, jmp_done_off) = self.emitter.emit_jump(&mut self.code, span);
                let store_off = self.code.byte_offset;
                self.load_scratch(0, self.s0, span);
                self.load_vreg_into(*desired, self.s1, span);
                self.emitter
                    .emit_store(&mut self.code, self.s1, self.s0, 0, *size, span);
                let done_off = self.code.byte_offset;
                self.patch_local((br_store, br_store_off), store_off, true);
                self.patch_local((jmp_done, jmp_done_off), done_off, false);
                self.load_scratch(1, self.s0, span);
                self.store_vreg_from(*old_dst, self.s0, span);
                self.load_scratch(2, self.s0, span);
                self.store_vreg_from(*ok_dst, self.s0, span);
            }
            LirInstKind::Fence { .. } => {
                self.emitter.emit_nop(&mut self.code, span);
            }
            LirInstKind::Call {
                callee, args, rets, ..
            } => {
                if let LirCallee::Indirect(p) = callee {
                    let s = self.load_vreg(*p, self.s0, span);
                    self.store_scratch(SCRATCH_SLOTS_INT - 1, s, span);
                }
                self.emit_call_args(args, span);
                match callee {
                    LirCallee::Direct(fid) => {
                        self.emitter.emit_call_direct(&mut self.code, *fid, span);
                    }
                    LirCallee::Indirect(_) => {
                        self.load_scratch(SCRATCH_SLOTS_INT - 1, self.s0, span);
                        self.emitter
                            .emit_call_indirect(&mut self.code, self.s0, span)?;
                    }
                }
                self.code.record_call_site();
                #[expect(
                    clippy::indexing_slicing,
                    reason = "every LirTarget defines at least one GPR return register"
                )]
                let primary_gpr_ret = self.target.gpr_ret_regs()[0];
                let mut primary_gpr_ret_used = rets
                    .iter()
                    .any(|r| r.loc == AbiLocation::Reg(primary_gpr_ret));
                let mut gpr_ret_moves: Vec<(u8, u8)> = Vec::new();
                for r in rets {
                    for &ret_reg in r.loc.reg_opt().as_slice() {
                        if ret_reg.class == RegClass::Gpr {
                            if let Some(Allocation::Reg(PhysReg {
                                class: RegClass::Gpr,
                                index: dst_idx,
                            })) = self.func.vreg(r.vreg).assigned
                            {
                                gpr_ret_moves.push((dst_idx, ret_reg.index));
                            } else {
                                self.store_vreg_from(r.vreg, ret_reg.index, span);
                            }
                        } else {
                            let sz = self.func.vreg(r.vreg).ty.mem_size_for(self.target);
                            let tmp_off = self.fp_transfer_off();
                            if self.emitter.emit_store_hw_fpr(
                                &mut self.code,
                                ret_reg.index,
                                self.fp_reg,
                                tmp_off,
                                sz,
                                span,
                            ) {
                                self.load_from_fp_transfer(r.vreg, tmp_off, sz, span);
                            } else {
                                if primary_gpr_ret_used {
                                    return Err(Error::Codegen(format!(
                                        "{} soft-float ABI cannot return multiple values via primary GPR return register",
                                        self.target.name()
                                    )));
                                }
                                primary_gpr_ret_used = true;
                                self.store_vreg_from(r.vreg, primary_gpr_ret.index, span);
                            }
                        }
                    }
                }
                emit_parallel_reg_moves(gpr_ret_moves, self.s0, |d, s| {
                    self.emitter.emit_mov_reg(&mut self.code, d, s, span);
                });
            }
            LirInstKind::Spill { slot, src } => {
                let off = self.slot_fp_off(*slot);
                let sz = self.func.vreg(*src).ty.mem_size_for(self.target);
                let s = self.load_vreg(*src, self.s0, span);
                self.emitter
                    .emit_store(&mut self.code, s, self.fp_reg, off, sz, span);
            }
            LirInstKind::Reload { dst, slot } => {
                let off = self.slot_fp_off(*slot);
                let sz = self.func.vreg(*dst).ty.mem_size_for(self.target);
                let d = self.vreg_dst_gpr(*dst, self.s0);
                self.emitter
                    .emit_load(&mut self.code, d, self.fp_reg, off, sz, span);
                self.store_vreg_from(*dst, d, span);
            }
        }
        Ok(())
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "local branch index was just pushed"
    )]
    fn patch_local(&mut self, br: (usize, u64), target_off: u64, is_cond: bool) {
        if let Err(err) =
            self.emitter
                .patch_branch(&mut self.code.insts[br.0].bytes, br.1, target_off, is_cond)
        {
            self.code.record_error(err);
        }
        if self.emitter.abs_branch_reloc().is_some() {
            self.local_branch_targets.push((br.0, target_off));
        }
    }

    /// Emits forward `MemCopy` or overlap-safe forward/backward `MemMove` byte copy loop.
    fn emit_memcopy_loop(
        &mut self,
        dst: VReg,
        src: VReg,
        len: VReg,
        allow_overlap: bool,
        span: Span,
    ) {
        // Scratch slots 0..2: dst_p, src_p, cnt.
        self.load_vreg_into(dst, self.s0, span);
        self.store_scratch(0, self.s0, span);
        self.load_vreg_into(src, self.s0, span);
        self.store_scratch(1, self.s0, span);
        self.load_vreg_into(len, self.s0, span);
        self.store_scratch(2, self.s0, span);

        if allow_overlap {
            // If dst >u src (i.e. src <u dst), copy backwards from end to avoid overlap corruption.
            self.load_scratch(1, self.s0, span); // src
            self.load_scratch(0, self.s1, span); // dst
            self.emitter.emit_cmp(
                &mut self.code,
                CmpKind::Ult,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            let br_bwd = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
            let jmp_fwd = self.emitter.emit_jump(&mut self.code, span);

            let bwd_off = self.code.byte_offset;
            // Advance dst_p and src_p by cnt, then copy backwards pre-decrementing each pointer.
            self.load_scratch(2, self.s1, span);
            self.load_scratch(0, self.s0, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Add,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(0, self.s0, span);
            self.load_scratch(1, self.s0, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Add,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(1, self.s0, span);

            let bwd_loop = self.code.byte_offset;
            self.load_scratch(2, self.s0, span);
            let br_bgo = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
            let jmp_bend = self.emitter.emit_jump(&mut self.code, span);
            let bgo_off = self.code.byte_offset;
            self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
            self.load_scratch(0, self.s0, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Sub,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(0, self.s0, span);
            self.load_scratch(1, self.s0, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Sub,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(1, self.s0, span);
            self.emitter
                .emit_load(&mut self.code, self.s1, self.s0, 0, MemSize::B1, span);
            self.load_scratch(0, self.s0, span);
            self.emitter
                .emit_store(&mut self.code, self.s1, self.s0, 0, MemSize::B1, span);
            self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
            self.load_scratch(2, self.s0, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Sub,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(2, self.s0, span);
            let jmp_bback = self.emitter.emit_jump(&mut self.code, span);

            let fwd_off = self.code.byte_offset;
            self.emit_fwd_copy_loop(span);
            let done_off = self.code.byte_offset;

            self.patch_local(br_bwd, bwd_off, true);
            self.patch_local(jmp_fwd, fwd_off, false);
            self.patch_local(br_bgo, bgo_off, true);
            self.patch_local(jmp_bend, done_off, false);
            self.patch_local(jmp_bback, bwd_loop, false);
        } else {
            self.emit_fwd_copy_loop(span);
        }
    }

    fn emit_fwd_copy_loop(&mut self, span: Span) {
        let loop_off = self.code.byte_offset;
        self.load_scratch(2, self.s0, span);
        let br_go = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_end = self.emitter.emit_jump(&mut self.code, span);
        let go_off = self.code.byte_offset;
        self.load_scratch(1, self.s0, span);
        self.emitter
            .emit_load(&mut self.code, self.s1, self.s0, 0, MemSize::B1, span);
        self.load_scratch(0, self.s0, span);
        self.emitter
            .emit_store(&mut self.code, self.s1, self.s0, 0, MemSize::B1, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(0, self.s0, span);
        self.load_scratch(1, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(1, self.s0, span);
        self.load_scratch(2, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(2, self.s0, span);
        let jmp_back = self.emitter.emit_jump(&mut self.code, span);
        let end_off = self.code.byte_offset;
        self.patch_local(br_go, go_off, true);
        self.patch_local(jmp_end, end_off, false);
        self.patch_local(jmp_back, loop_off, false);
    }

    // ── IEEE-754 Software Floating-Point Lowering (F32 & F64) ───────────────────

    /// Converts IEEE-754 bits in `src_slot` into a monotonic signed integer ordering key
    /// (`-0.0` and `+0.0` both map to `0`) stored into `dst_slot`.
    fn emit_soft_float_ord_key(
        &mut self,
        fmt: SoftFloatFmt,
        src_slot: u32,
        dst_slot: u32,
        span: Span,
    ) {
        self.load_scratch(src_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(dst_slot, self.s0, span);
        // Check sign bit; if set, negate key (`0 - abs`).
        self.load_scratch(src_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.sign_shift(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_neg = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_done = self.emitter.emit_jump(&mut self.code, span);
        let neg_off = self.code.byte_offset;
        self.load_scratch(dst_slot, self.s1, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(dst_slot, self.s0, span);
        let done_off = self.code.byte_offset;
        self.patch_local(br_neg, neg_off, true);
        self.patch_local(jmp_done, done_off, false);
    }

    /// Computes `is_nan(slot)` (`(x & abs_mask) >u inf_bits`) into `self.s0` (`0` or `1`).
    fn emit_soft_is_nan(&mut self, fmt: SoftFloatFmt, slot: u32, span: Span) {
        self.load_scratch(slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s1,
            self.s0,
            span,
        );
    }

    /// Lowers all 14 IEEE-754 `FloatPred` comparisons on inputs in slots `3` (`lhs`) and `4` (`rhs`).
    fn emit_soft_fcmp(&mut self, fmt: SoftFloatFmt, pred: FloatPred, dst: u8, span: Span) {
        // slot 5 = uno = is_nan(a) | is_nan(b)
        self.emit_soft_is_nan(fmt, 3, span);
        self.store_scratch(5, self.s0, span);
        self.emit_soft_is_nan(fmt, 4, span);
        self.load_scratch(5, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(5, self.s0, span);

        if matches!(pred, FloatPred::Ord | FloatPred::Uno) {
            if matches!(pred, FloatPred::Ord) {
                self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
                self.emitter
                    .emit_alu(&mut self.code, CoreAluOp::Xor, dst, self.s0, self.s1, span);
            } else if dst != self.s0 {
                self.emitter
                    .emit_mov_reg(&mut self.code, dst, self.s0, span);
            }
            return;
        }

        // Convert both operands to monotonic signed keys (slots 6 and 7).
        self.emit_soft_float_ord_key(fmt, 3, 6, span);
        self.emit_soft_float_ord_key(fmt, 4, 7, span);
        self.load_scratch(6, self.s0, span);
        self.load_scratch(7, self.s1, span);
        let (int_pred, unordered) = match pred {
            FloatPred::OEq => (IntPred::Eq, false),
            FloatPred::ONe => (IntPred::Ne, false),
            FloatPred::OLt => (IntPred::SLt, false),
            FloatPred::OLe => (IntPred::SLe, false),
            FloatPred::OGt => (IntPred::SGt, false),
            FloatPred::OGe => (IntPred::SGe, false),
            FloatPred::UEq => (IntPred::Eq, true),
            FloatPred::UNe => (IntPred::Ne, true),
            FloatPred::ULt => (IntPred::SLt, true),
            FloatPred::ULe => (IntPred::SLe, true),
            FloatPred::UGt => (IntPred::SGt, true),
            _ => (IntPred::SGe, true),
        };
        if fmt.bits < self.native_bits() {
            self.store_scratch(7, self.s1, span);
            self.emit_sext_in_place(self.s0, fmt.bits, span);
            self.store_scratch(6, self.s0, span);
            self.load_scratch(7, self.s1, span);
            self.emit_sext_in_place(self.s1, fmt.bits, span);
            self.load_scratch(6, self.s0, span);
        }
        self.emit_cmp_pred(int_pred, self.s0, self.s0, self.s1, span);
        self.load_scratch(5, self.s1, span); // uno
        if unordered {
            self.emitter
                .emit_alu(&mut self.code, CoreAluOp::Or, dst, self.s0, self.s1, span);
        } else {
            self.store_scratch(6, self.s0, span);
            self.emitter.emit_mov_imm(&mut self.code, self.s0, 1, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Xor,
                self.s1,
                self.s1,
                self.s0,
                span,
            ); // ord = !uno
            self.load_scratch(6, self.s0, span);
            self.emitter
                .emit_alu(&mut self.code, CoreAluOp::And, dst, self.s0, self.s1, span);
        }
    }

    /// Lowers `FMin` / `FMax` on inputs in slots `3` and `4`.
    fn emit_soft_fminmax(&mut self, fmt: SoftFloatFmt, is_max: bool, dst: u8, span: Span) {
        // If a is NaN -> b; if b is NaN -> a; else compare monotonic keys.
        self.emit_soft_is_nan(fmt, 3, span);
        let br_first_nan = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.emit_soft_is_nan(fmt, 4, span);
        let br_second_nan = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        self.emit_soft_float_ord_key(fmt, 3, 6, span);
        self.emit_soft_float_ord_key(fmt, 4, 7, span);
        self.load_scratch(6, self.s0, span);
        self.load_scratch(7, self.s1, span);
        if fmt.bits < self.native_bits() {
            self.store_scratch(7, self.s1, span);
            self.emit_sext_in_place(self.s0, fmt.bits, span);
            self.store_scratch(6, self.s0, span);
            self.load_scratch(7, self.s1, span);
            self.emit_sext_in_place(self.s1, fmt.bits, span);
            self.store_scratch(7, self.s1, span);
            self.load_scratch(6, self.s0, span);
        }
        // When keys are equal (including `-0.0` vs `+0.0`), preserve IEEE-754 signed-zero
        // ordering: `a | b` selects `-0.0` for `FMin`, `a & b` selects `+0.0` for `FMax`.
        self.emit_cmp_pred(IntPred::Eq, self.s0, self.s0, self.s1, span);
        let br_equal = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        self.load_scratch(6, self.s0, span);
        self.load_scratch(7, self.s1, span);
        let pred = if is_max { IntPred::SGt } else { IntPred::SLt };
        self.emit_cmp_pred(pred, self.s0, self.s0, self.s1, span);
        let br_pick_first = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_pick_second = self.emitter.emit_jump(&mut self.code, span);

        let equal_off = self.code.byte_offset;
        self.load_scratch(3, self.s0, span);
        self.load_scratch(4, self.s1, span);
        let eq_op = if is_max {
            CoreAluOp::And
        } else {
            CoreAluOp::Or
        };
        self.emitter
            .emit_alu(&mut self.code, eq_op, dst, self.s0, self.s1, span);
        let jmp_eq_done = self.emitter.emit_jump(&mut self.code, span);

        let pick_first_off = self.code.byte_offset;
        self.load_scratch(3, dst, span);
        let jmp_done = self.emitter.emit_jump(&mut self.code, span);

        let pick_second_off = self.code.byte_offset;
        self.load_scratch(4, dst, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_first_nan, pick_second_off, true);
        self.patch_local(br_second_nan, pick_first_off, true);
        self.patch_local(br_equal, equal_off, true);
        self.patch_local(br_pick_first, pick_first_off, true);
        self.patch_local(jmp_pick_second, pick_second_off, false);
        self.patch_local(jmp_eq_done, done_off, false);
        self.patch_local(jmp_done, done_off, false);
    }

    /// Normalizes, rounds (IEEE-754 RNE), handles underflow/overflow, and packs
    /// `(sign_slot, exp_slot, mant_slot)` where `mant_slot` is non-zero with 3 GRS bits.
    #[expect(
        clippy::too_many_lines,
        reason = "shared IEEE-754 normalize + round-to-nearest-even + pack routine"
    )]
    fn emit_soft_fpack(
        &mut self,
        fmt: SoftFloatFmt,
        sign_slot: u32,
        exp_slot: u32,
        mant_slot: u32,
        dst: u8,
        span: Span,
    ) {
        let norm_lo = 1_u64 << (fmt.frac_bits + 3);
        let norm_hi = 1_u64 << (fmt.frac_bits + 4);

        // 1. Shift right while mant >= norm_hi (preserving sticky bit in bit 0).
        let r_loop = self.code.byte_offset;
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, norm_hi, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_rdone = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(12, self.s1, span); // sticky bit
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(12, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span);
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(exp_slot, self.s0, span);
        let jmp_rloop = self.emitter.emit_jump(&mut self.code, span);

        // 2. Shift left while mant < norm_lo && exp > 1.
        let l_loop = self.code.byte_offset;
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, norm_lo, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_lchk = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_ldone1 = self.emitter.emit_jump(&mut self.code, span);
        let lchk_off = self.code.byte_offset;
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Slt,
            self.s0,
            self.s1,
            self.s0,
            span,
        ); // 1 <s exp
        let br_lgo = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_ldone2 = self.emitter.emit_jump(&mut self.code, span);
        let lgo_off = self.code.byte_offset;
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span);
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(exp_slot, self.s0, span);
        let jmp_shift_left_loop = self.emitter.emit_jump(&mut self.code, span);

        // 2b. Entered via `jmp_ldone2` when `mant < norm_lo && exp <= 1`. If `exp == 1`, the
        // significand is already scaled for a subnormal result: clear `exp` to 0 before rounding
        // so Step 5 only promotes back to `exp = 1` if rounding carries into `implicit_bit`.
        let lsub_chk_off = self.code.byte_offset;
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_sub_exp1 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // 3. Underflow / subnormal shift (while exp <= 0 && mant != 0: shift right 1, exp += 1).
        let sub_loop = self.code.byte_offset;
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Slt,
            self.s0,
            self.s1,
            self.s0,
            span,
        ); // 0 <s exp
        let br_subdone1 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(mant_slot, self.s0, span);
        let br_subgo = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.store_scratch(exp_slot, self.s0, span);
        let jmp_subdone2 = self.emitter.emit_jump(&mut self.code, span);
        let subgo_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(12, self.s1, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(12, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span);
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(exp_slot, self.s0, span);
        // Once exp reaches 1 from subnormal shift, check if still subnormal (exp becomes 0).
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_set0 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_subloop = self.emitter.emit_jump(&mut self.code, span);
        let set0_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.store_scratch(exp_slot, self.s0, span);

        // 4. Round-to-nearest-even using bottom 3 GRS bits.
        let rnd_off = self.code.byte_offset;
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 7, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(12, self.s1, span); // grs
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 3, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span); // q = mant >> 3

        // Round up if grs > 4 || (grs == 4 && (q & 1) != 0).
        self.load_scratch(12, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 4, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s1,
            self.s0,
            span,
        ); // 4 < grs
        let br_rup1 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(12, self.s0, span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span); // grs == 4
        let br_tie = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_nornd1 = self.emitter.emit_jump(&mut self.code, span);
        let tie_off = self.code.byte_offset;
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_rup2 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_nornd2 = self.emitter.emit_jump(&mut self.code, span);

        let rup_off = self.code.byte_offset;
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span);
        // Check carry into (2 << frac_bits).
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, 2_u64 << fmt.frac_bits, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_nocarr = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span);
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(exp_slot, self.s0, span);

        // 5. Check subnormal->normal promotion (`exp == 0 && (q & implicit_bit) != 0`), overflow, and pack.
        let pack_off = self.code.byte_offset;
        self.load_scratch(exp_slot, self.s0, span);
        let br_exp_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.implicit_bit(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_prom = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_chk_ovf = self.emitter.emit_jump(&mut self.code, span);
        let prom_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 1, span);
        self.store_scratch(exp_slot, self.s0, span);

        let ovf_off = self.code.byte_offset;
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.exp_mask(), span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_fin = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        // Overflow -> signed Inf.
        self.load_scratch(sign_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_alu(&mut self.code, CoreAluOp::Or, dst, self.s0, self.s1, span);
        let jmp_done = self.emitter.emit_jump(&mut self.code, span);

        let fin_off = self.code.byte_offset;
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.frac_bits), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(sign_slot, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(12, self.s0, span);
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.frac_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(12, self.s1, span);
        self.emitter
            .emit_alu(&mut self.code, CoreAluOp::Or, dst, self.s0, self.s1, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_rdone, l_loop, true);
        self.patch_local(jmp_rloop, r_loop, false);
        self.patch_local(br_lchk, lchk_off, true);
        self.patch_local(jmp_ldone1, sub_loop, false);
        self.patch_local(br_lgo, lgo_off, true);
        self.patch_local(jmp_ldone2, lsub_chk_off, false);
        self.patch_local(jmp_shift_left_loop, l_loop, false);
        self.patch_local(br_sub_exp1, set0_off, true);
        self.patch_local(br_subdone1, rnd_off, true);
        self.patch_local(br_subgo, subgo_off, true);
        self.patch_local(jmp_subdone2, rnd_off, false);
        self.patch_local(br_set0, set0_off, true);
        self.patch_local(jmp_subloop, sub_loop, false);
        self.patch_local(br_rup1, rup_off, true);
        self.patch_local(br_tie, tie_off, true);
        self.patch_local(jmp_nornd1, pack_off, false);
        self.patch_local(br_rup2, rup_off, true);
        self.patch_local(jmp_nornd2, pack_off, false);
        self.patch_local(br_nocarr, pack_off, true);
        self.patch_local(br_exp_nz, ovf_off, true);
        self.patch_local(br_prom, prom_off, true);
        self.patch_local(jmp_chk_ovf, ovf_off, false);
        self.patch_local(br_fin, fin_off, true);
        self.patch_local(jmp_done, done_off, false);
    }

    /// Unpacks IEEE-754 bits in `in_slot` into `(sign_slot, exp_slot, mant_slot)` where
    /// normal values have `implicit_bit` set and subnormals have `exp = 1`.
    fn emit_soft_unpack(
        &mut self,
        fmt: SoftFloatFmt,
        in_slot: u32,
        sign_slot: u32,
        exp_slot: u32,
        mant_slot: u32,
        span: Span,
    ) {
        self.load_scratch(in_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.sign_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(sign_slot, self.s0, span);

        self.load_scratch(in_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.frac_bits), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.exp_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(exp_slot, self.s0, span);

        self.load_scratch(in_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.frac_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span);

        // If exp != 0: mant |= implicit_bit; else: exp = 1 (subnormal).
        self.load_scratch(exp_slot, self.s0, span);
        let br_norm = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 1, span);
        self.store_scratch(exp_slot, self.s0, span);
        let jmp_done = self.emitter.emit_jump(&mut self.code, span);
        let norm_off = self.code.byte_offset;
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.implicit_bit(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span);
        let done_off = self.code.byte_offset;
        self.patch_local(br_norm, norm_off, true);
        self.patch_local(jmp_done, done_off, false);
    }

    /// Software IEEE-754 `FAdd` / `FSub` on inputs in slots `3` (`a`) and `4` (`b`).
    #[expect(
        clippy::too_many_lines,
        reason = "IEEE-754 software floating-point addition/subtraction"
    )]
    fn emit_soft_fadd(&mut self, fmt: SoftFloatFmt, sub: bool, dst: u8, span: Span) {
        if sub {
            self.load_scratch(4, self.s0, span);
            self.emitter
                .emit_mov_imm(&mut self.code, self.s1, fmt.sign_mask(), span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Xor,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(4, self.s0, span);
        }

        // Special cases: NaN, Inf, zero.
        self.emit_soft_is_nan(fmt, 3, span);
        let br_nan1 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.emit_soft_is_nan(fmt, 4, span);
        let br_nan2 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // Check a == ±Inf
        self.load_scratch(3, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_first_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // Check b == ±Inf
        self.load_scratch(4, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_second_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // Check a == ±0 -> return b (with sign a&b if b==±0)
        self.load_scratch(3, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_a_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(4, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_ret_b = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(3, self.s0, span);
        self.load_scratch(4, self.s1, span);
        self.emitter
            .emit_alu(&mut self.code, CoreAluOp::And, dst, self.s0, self.s1, span);
        let jmp_done_z = self.emitter.emit_jump(&mut self.code, span);

        let a_nz_off = self.code.byte_offset;
        // Check b == ±0 -> return a
        self.load_scratch(4, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_both_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_ret_a = self.emitter.emit_jump(&mut self.code, span);

        // Main finite addition path: unpack a -> (5, 6, 7), b -> (8, 9, 10).
        let main_off = self.code.byte_offset;
        self.emit_soft_unpack(fmt, 3, 5, 6, 7, span);
        self.emit_soft_unpack(fmt, 4, 8, 9, 10, span);

        // Ensure ea (6) >= eb (9) by swapping (5,6,7) <-> (8,9,10) if ea < eb.
        self.load_scratch(6, self.s0, span);
        self.load_scratch(9, self.s1, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_swap = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_noswap = self.emitter.emit_jump(&mut self.code, span);
        let swap_off = self.code.byte_offset;
        for (a_sl, b_sl) in [(5_u32, 8_u32), (6, 9), (7, 10)] {
            self.load_scratch(a_sl, self.s0, span);
            self.load_scratch(b_sl, self.s1, span);
            self.store_scratch(a_sl, self.s1, span);
            self.store_scratch(b_sl, self.s0, span);
        }

        let noswap_off = self.code.byte_offset;
        // Shift ma (7) and mb (10) left by 3 for GRS bits.
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 3, span);
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(10, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(10, self.s0, span);

        // diff = min(ea - eb, frac_bits + 4) -> slot 11; shift mb right by diff preserving sticky.
        self.load_scratch(6, self.s0, span);
        self.load_scratch(9, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(11, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.frac_bits + 4), span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_d_ok = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.store_scratch(11, self.s1, span);

        let align_loop = self.code.byte_offset;
        self.load_scratch(11, self.s0, span);
        let br_ago = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_adone = self.emitter.emit_jump(&mut self.code, span);
        let ago_off = self.code.byte_offset;
        self.load_scratch(10, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(12, self.s1, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(12, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(10, self.s0, span);
        self.load_scratch(11, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(11, self.s0, span);
        let jmp_aloop = self.emitter.emit_jump(&mut self.code, span);

        // Combine ma (7) and mb (10) according to signs sa (5) and sb (8).
        let adone_off = self.code.byte_offset;
        self.load_scratch(5, self.s0, span);
        self.load_scratch(8, self.s1, span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_same = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // Opposite signs: compare ma vs mb.
        self.load_scratch(7, self.s0, span);
        self.load_scratch(10, self.s1, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_b_big = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        // ma >= mb: mant = ma - mb, sign = sa
        self.load_scratch(7, self.s0, span);
        self.load_scratch(10, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        let jmp_chk_zero = self.emitter.emit_jump(&mut self.code, span);

        let b_big_off = self.code.byte_offset;
        // mb > ma: mant = mb - ma, sign = sb
        self.load_scratch(10, self.s0, span);
        self.load_scratch(7, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(8, self.s0, span);
        self.store_scratch(5, self.s0, span);
        let jmp_pack1 = self.emitter.emit_jump(&mut self.code, span);

        let same_off = self.code.byte_offset;
        self.load_scratch(7, self.s0, span);
        self.load_scratch(10, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);

        let chk_zero_off = self.code.byte_offset;
        self.load_scratch(7, self.s0, span);
        let br_pack = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, dst, 0, span); // exact cancellation -> +0.0
        let jmp_done_cancel = self.emitter.emit_jump(&mut self.code, span);

        let pack_off = self.code.byte_offset;
        self.emit_soft_fpack(fmt, 5, 6, 7, dst, span);
        let jmp_done_main = self.emitter.emit_jump(&mut self.code, span);

        // Special-case handlers.
        let a_inf_off = self.code.byte_offset;
        self.load_scratch(4, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_both_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_ret_a2 = self.emitter.emit_jump(&mut self.code, span);
        let both_inf_off = self.code.byte_offset;
        self.load_scratch(3, self.s0, span);
        self.load_scratch(4, self.s1, span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_same_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        let nan_off = self.code.byte_offset;
        self.emitter
            .emit_mov_imm(&mut self.code, dst, fmt.qnan_bits(), span);
        let jmp_done_nan = self.emitter.emit_jump(&mut self.code, span);

        let ret_first_off = self.code.byte_offset;
        self.load_scratch(3, dst, span);
        let jmp_done_a = self.emitter.emit_jump(&mut self.code, span);

        let ret_second_off = self.code.byte_offset;
        self.load_scratch(4, dst, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_nan1, nan_off, true);
        self.patch_local(br_nan2, nan_off, true);
        self.patch_local(br_first_inf, a_inf_off, true);
        self.patch_local(br_second_inf, ret_second_off, true);
        self.patch_local(br_a_nz, a_nz_off, true);
        self.patch_local(br_ret_b, ret_second_off, true);
        self.patch_local(jmp_done_z, done_off, false);
        self.patch_local(br_both_nz, main_off, true);
        self.patch_local(jmp_ret_a, ret_first_off, false);
        self.patch_local(br_swap, swap_off, true);
        self.patch_local(jmp_noswap, noswap_off, false);
        self.patch_local(br_d_ok, align_loop, true);
        self.patch_local(br_ago, ago_off, true);
        self.patch_local(jmp_adone, adone_off, false);
        self.patch_local(jmp_aloop, align_loop, false);
        self.patch_local(br_same, same_off, true);
        self.patch_local(br_b_big, b_big_off, true);
        self.patch_local(jmp_chk_zero, chk_zero_off, false);
        self.patch_local(jmp_pack1, pack_off, false);
        self.patch_local(br_pack, pack_off, true);
        self.patch_local(jmp_done_cancel, done_off, false);
        self.patch_local(jmp_done_main, done_off, false);
        self.patch_local(br_both_inf, both_inf_off, true);
        self.patch_local(jmp_ret_a2, ret_first_off, false);
        self.patch_local(br_same_inf, ret_first_off, true);
        self.patch_local(jmp_done_nan, done_off, false);
        self.patch_local(jmp_done_a, done_off, false);
    }

    /// Normalizes a non-zero significand in `mant_slot` (adjusting `exp_slot`) until
    /// `implicit_bit` is set.
    fn emit_soft_norm_sub(&mut self, fmt: SoftFloatFmt, exp_slot: u32, mant_slot: u32, span: Span) {
        let lp = self.code.byte_offset;
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.implicit_bit(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_ok = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(mant_slot, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(mant_slot, self.s0, span);
        self.load_scratch(exp_slot, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(exp_slot, self.s0, span);
        let jmp_lp = self.emitter.emit_jump(&mut self.code, span);
        let done_off = self.code.byte_offset;
        self.patch_local(br_ok, done_off, true);
        self.patch_local(jmp_lp, lp, false);
    }

    /// Software IEEE-754 `FMul` on inputs in slots `3` (`a`) and `4` (`b`).
    /// Preserves slots `0..=2` for `emit_soft_mul` when the target has no hardware multiplier.
    #[expect(
        clippy::too_many_lines,
        reason = "IEEE-754 software floating-point multiplication with split-half product"
    )]
    fn emit_soft_fmul(&mut self, fmt: SoftFloatFmt, dst: u8, span: Span) {
        // Result sign -> slot 5.
        self.load_scratch(3, self.s0, span);
        self.load_scratch(4, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Xor,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.sign_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(5, self.s0, span);

        // NaN checks.
        self.emit_soft_is_nan(fmt, 3, span);
        let br_nan1 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.emit_soft_is_nan(fmt, 4, span);
        let br_nan2 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // Abs values -> slot 6 (|a|), slot 7 (|b|).
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.load_scratch(3, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);
        self.load_scratch(4, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);

        // Check |a| == Inf or |b| == Inf.
        self.load_scratch(6, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_first_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(7, self.s0, span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_second_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // Check |a| == 0 or |b| == 0 -> signed zero.
        self.load_scratch(6, self.s0, span);
        let br_first_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_zero1 = self.emitter.emit_jump(&mut self.code, span);
        let a_nz_off = self.code.byte_offset;
        self.load_scratch(7, self.s0, span);
        let br_second_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_zero2 = self.emitter.emit_jump(&mut self.code, span);

        // Main finite multiply: unpack a -> (8, 6, 7), b -> (8, 9, 10).
        let main_off = self.code.byte_offset;
        self.emit_soft_unpack(fmt, 3, 8, 6, 7, span);
        self.emit_soft_unpack(fmt, 4, 8, 9, 10, span);
        self.emit_soft_norm_sub(fmt, 6, 7, span);
        self.emit_soft_norm_sub(fmt, 9, 10, span);

        // exp (slot 6) = ea + eb - bias.
        self.load_scratch(6, self.s0, span);
        self.load_scratch(9, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.bias), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);

        // Split-half multiply ma (slot 7) * mb (slot 10) using half_bits (12 for F32, 27 for F64).
        // Slots: 7=ma, 10=mb, 8=p0, 9=p1, 11=hi, 12=lo, 13=tmp. (Slots 0..2 free for emit_soft_mul!)
        let half = u64::from(fmt.half_bits);
        let hmask = (1_u64 << fmt.half_bits) - 1;
        // p0 = al * bl -> slot 8
        self.load_scratch(7, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, hmask, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(13, self.s0, span);
        self.load_scratch(10, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(13, self.s0, span);
        self.emit_mul_div_op(MulDivOp::Mul, self.s0, self.s0, self.s1, span);
        self.store_scratch(8, self.s0, span); // p0

        // p1 = ah * bl -> slot 9
        self.load_scratch(7, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, half, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(13, self.s0, span);
        self.load_scratch(10, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, hmask, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(13, self.s0, span);
        self.emit_mul_div_op(MulDivOp::Mul, self.s0, self.s0, self.s1, span);
        self.store_scratch(9, self.s0, span);

        // p1 += al * bh + (p0 >> half)
        self.load_scratch(7, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, hmask, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(13, self.s0, span);
        self.load_scratch(10, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, half, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(13, self.s0, span);
        self.emit_mul_div_op(MulDivOp::Mul, self.s0, self.s0, self.s1, span);
        self.load_scratch(9, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(9, self.s0, span);
        self.load_scratch(8, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, half, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(9, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(9, self.s0, span); // p1

        // hi = ah * bh + (p1 >> half) -> slot 11
        self.load_scratch(7, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, half, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(13, self.s0, span);
        self.load_scratch(10, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(13, self.s0, span);
        self.emit_mul_div_op(MulDivOp::Mul, self.s0, self.s0, self.s1, span);
        self.store_scratch(11, self.s0, span);
        self.load_scratch(9, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, half, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(11, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(11, self.s0, span); // hi

        // lo = ((p1 & hmask) << half) | (p0 & hmask) -> slot 12
        self.load_scratch(9, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, hmask, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, half, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(12, self.s0, span);
        self.load_scratch(8, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, hmask, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(12, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(12, self.s0, span); // lo (2*half bits)

        // Assemble mant_grs (frac_bits + 3 bits + sticky) into slot 7:
        // Product = (hi << (2*half)) + lo; we want product >> (frac_bits - 3) with sticky bit.
        let shift_hi = u64::from(2 * fmt.half_bits - fmt.frac_bits + 3); // 4 for F32, 5 for F64
        let shift_lo = u64::from(fmt.frac_bits - 3); // 20 for F32, 49 for F64
        let sticky_mask = (1_u64 << (fmt.frac_bits - 3)) - 1;
        self.load_scratch(11, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, shift_hi, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(12, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, shift_lo, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(7, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        // OR sticky bit if (lo & sticky_mask) != 0.
        self.load_scratch(12, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, sticky_mask, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s1,
            self.s0,
            span,
        ); // 0 <u rem
        self.load_scratch(7, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);

        self.emit_soft_fpack(fmt, 5, 6, 7, dst, span);
        let jmp_done_main = self.emitter.emit_jump(&mut self.code, span);

        // Special-case handlers.
        let a_inf_off = self.code.byte_offset;
        self.load_scratch(7, self.s0, span); // if |b| == 0 -> NaN, else signed Inf
        let br_inf1 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_nan1 = self.emitter.emit_jump(&mut self.code, span);

        let b_inf_off = self.code.byte_offset;
        self.load_scratch(6, self.s0, span); // if |a| == 0 -> NaN, else signed Inf
        let br_inf2 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        let nan_off = self.code.byte_offset;
        self.emitter
            .emit_mov_imm(&mut self.code, dst, fmt.qnan_bits(), span);
        let jmp_done_nan = self.emitter.emit_jump(&mut self.code, span);

        let inf_off = self.code.byte_offset;
        self.load_scratch(5, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_alu(&mut self.code, CoreAluOp::Or, dst, self.s0, self.s1, span);
        let jmp_done_inf = self.emitter.emit_jump(&mut self.code, span);

        let zero_off = self.code.byte_offset;
        self.load_scratch(5, dst, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_nan1, nan_off, true);
        self.patch_local(br_nan2, nan_off, true);
        self.patch_local(br_first_inf, a_inf_off, true);
        self.patch_local(br_second_inf, b_inf_off, true);
        self.patch_local(br_first_nz, a_nz_off, true);
        self.patch_local(jmp_zero1, zero_off, false);
        self.patch_local(br_second_nz, main_off, true);
        self.patch_local(jmp_zero2, zero_off, false);
        self.patch_local(jmp_done_main, done_off, false);
        self.patch_local(br_inf1, inf_off, true);
        self.patch_local(jmp_nan1, nan_off, false);
        self.patch_local(br_inf2, inf_off, true);
        self.patch_local(jmp_done_nan, done_off, false);
        self.patch_local(jmp_done_inf, done_off, false);
    }

    /// Software IEEE-754 `FDiv` on inputs in slots `3` (`a`) and `4` (`b`).
    #[expect(
        clippy::too_many_lines,
        reason = "IEEE-754 software floating-point restoring binary division"
    )]
    fn emit_soft_fdiv(&mut self, fmt: SoftFloatFmt, dst: u8, span: Span) {
        // Result sign -> slot 5.
        self.load_scratch(3, self.s0, span);
        self.load_scratch(4, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Xor,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.sign_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(5, self.s0, span);

        self.emit_soft_is_nan(fmt, 3, span);
        let br_nan1 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.emit_soft_is_nan(fmt, 4, span);
        let br_nan2 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.load_scratch(3, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span); // |a|
        self.load_scratch(4, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span); // |b|

        // |a| == Inf?
        self.load_scratch(6, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_first_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        // |b| == Inf -> signed zero
        self.load_scratch(7, self.s0, span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_second_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        // |b| == 0? (if |a|==0 -> NaN, else signed Inf)
        self.load_scratch(7, self.s0, span);
        let br_second_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_b_zero = self.emitter.emit_jump(&mut self.code, span);
        let b_nz_off = self.code.byte_offset;
        // |a| == 0 -> signed zero
        self.load_scratch(6, self.s0, span);
        let br_first_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_zero = self.emitter.emit_jump(&mut self.code, span);

        // Main finite division: unpack a -> (8, 6, 7), b -> (8, 9, 10).
        let main_off = self.code.byte_offset;
        self.emit_soft_unpack(fmt, 3, 8, 6, 7, span);
        self.emit_soft_unpack(fmt, 4, 8, 9, 10, span);
        self.emit_soft_norm_sub(fmt, 6, 7, span);
        self.emit_soft_norm_sub(fmt, 9, 10, span);

        // exp (6) = ea - eb + bias.
        self.load_scratch(6, self.s0, span);
        self.load_scratch(9, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.bias), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);

        // Ensure ma (7) >= mb (10); if ma < mb, ma <<= 1, exp -= 1.
        self.load_scratch(7, self.s0, span);
        self.load_scratch(10, self.s1, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_adj = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_noadj = self.emitter.emit_jump(&mut self.code, span);
        let adj_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(6, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);

        // Restoring binary division for (frac_bits + 3) bits: rem=slot 7, den=slot 10, q=slot 8, cnt=slot 11.
        let noadj_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.store_scratch(8, self.s0, span); // q = 0
        self.emitter
            .emit_mov_imm(&mut self.code, self.s0, u64::from(fmt.frac_bits + 3), span);
        self.store_scratch(11, self.s0, span); // cnt

        let div_loop = self.code.byte_offset;
        self.load_scratch(11, self.s0, span);
        let br_dgo = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_ddone = self.emitter.emit_jump(&mut self.code, span);
        let dgo_off = self.code.byte_offset;
        self.load_scratch(8, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(8, self.s0, span);
        self.load_scratch(7, self.s0, span);
        self.load_scratch(10, self.s1, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_dskip = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(7, self.s0, span);
        self.load_scratch(10, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(8, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(8, self.s0, span);
        let dskip_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(11, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(11, self.s0, span);
        let jmp_dloop = self.emitter.emit_jump(&mut self.code, span);

        // Append sticky bit from remaining `rem` (slot 7 != 0): q = (q << 1) | (rem != 0).
        let div_done_off = self.code.byte_offset;
        self.load_scratch(8, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(8, self.s0, span);
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s1,
            self.s0,
            span,
        ); // 0 <u rem
        self.load_scratch(8, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);

        self.emit_soft_fpack(fmt, 5, 6, 7, dst, span);
        let jmp_done_main = self.emitter.emit_jump(&mut self.code, span);

        // Special-case handlers.
        let a_inf_off = self.code.byte_offset;
        self.load_scratch(7, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_inf_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_ret_inf1 = self.emitter.emit_jump(&mut self.code, span);

        let b_zero_off = self.code.byte_offset;
        self.load_scratch(6, self.s0, span);
        let br_ret_inf2 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        let nan_off = self.code.byte_offset;
        self.emitter
            .emit_mov_imm(&mut self.code, dst, fmt.qnan_bits(), span);
        let jmp_done_nan = self.emitter.emit_jump(&mut self.code, span);

        let inf_off = self.code.byte_offset;
        self.load_scratch(5, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_alu(&mut self.code, CoreAluOp::Or, dst, self.s0, self.s1, span);
        let jmp_done_inf = self.emitter.emit_jump(&mut self.code, span);

        let zero_off = self.code.byte_offset;
        self.load_scratch(5, dst, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_nan1, nan_off, true);
        self.patch_local(br_nan2, nan_off, true);
        self.patch_local(br_first_inf, a_inf_off, true);
        self.patch_local(br_second_inf, zero_off, true);
        self.patch_local(br_second_nz, b_nz_off, true);
        self.patch_local(jmp_b_zero, b_zero_off, false);
        self.patch_local(br_first_nz, main_off, true);
        self.patch_local(jmp_zero, zero_off, false);
        self.patch_local(br_adj, adj_off, true);
        self.patch_local(jmp_noadj, noadj_off, false);
        self.patch_local(br_dgo, dgo_off, true);
        self.patch_local(jmp_ddone, div_done_off, false);
        self.patch_local(br_dskip, dskip_off, true);
        self.patch_local(jmp_dloop, div_loop, false);
        self.patch_local(jmp_done_main, done_off, false);
        self.patch_local(br_inf_inf, nan_off, true);
        self.patch_local(jmp_ret_inf1, inf_off, false);
        self.patch_local(br_ret_inf2, inf_off, true);
        self.patch_local(jmp_done_nan, done_off, false);
        self.patch_local(jmp_done_inf, done_off, false);
    }

    /// Software IEEE-754 `FSqrt` on input in slot `3` using exact digit-by-digit binary root.
    #[expect(
        clippy::too_many_lines,
        reason = "IEEE-754 software floating-point exact binary square root"
    )]
    fn emit_soft_fsqrt(&mut self, fmt: SoftFloatFmt, dst: u8, span: Span) {
        // NaN -> qNaN; ±0.0 -> x; negative -> qNaN; +Inf -> +Inf.
        self.emit_soft_is_nan(fmt, 3, span);
        let br_nan1 = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        self.load_scratch(3, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_ret_x1 = self.emitter.emit_jump(&mut self.code, span);

        let nz_off = self.code.byte_offset;
        self.load_scratch(3, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.sign_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_neg = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        self.load_scratch(3, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // Unpack positive finite x -> sign=0 (5), exp (6), mant (7).
        self.emit_soft_unpack(fmt, 3, 5, 6, 7, span);
        self.emit_soft_norm_sub(fmt, 6, 7, span);

        // unbiased = exp - bias; if odd, mant <<= 1, unbiased -= 1; res_exp = (unbiased >>a 1) + bias.
        self.load_scratch(6, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.bias), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_odd = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_even = self.emitter.emit_jump(&mut self.code, span);
        let odd_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(6, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);

        let even_off = self.code.byte_offset;
        self.load_scratch(6, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::AShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.bias), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span); // res_exp

        // Digit-by-digit binary sqrt: R = 2*mant (slot 7), q = 0 (slot 8), bit = 1 << (frac_bits+1) (slot 9).
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.store_scratch(8, self.s0, span); // q = 0
        self.emitter
            .emit_mov_imm(&mut self.code, self.s0, 1_u64 << (fmt.frac_bits + 1), span);
        self.store_scratch(9, self.s0, span); // bit

        let sq_loop = self.code.byte_offset;
        self.load_scratch(9, self.s0, span);
        let br_sgo = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_sdone = self.emitter.emit_jump(&mut self.code, span);
        let sgo_off = self.code.byte_offset;
        // t = (q << 1) + bit -> slot 10
        self.load_scratch(8, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(9, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(10, self.s0, span);
        // if R >= t (i.e. !(R <u t)): R -= t, q += bit
        self.load_scratch(7, self.s0, span);
        self.load_scratch(10, self.s1, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_sskip = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(7, self.s0, span);
        self.load_scratch(10, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(8, self.s0, span);
        self.load_scratch(9, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(8, self.s0, span);
        let sskip_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(9, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(9, self.s0, span);
        let jmp_sloop = self.emitter.emit_jump(&mut self.code, span);

        // q has (frac_bits + 2) bits (1 guard bit); shift left 2 and OR sticky (R != 0) for 3 GRS bits.
        let sdone_off = self.code.byte_offset;
        self.load_scratch(8, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 2, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(8, self.s0, span);
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s1,
            self.s0,
            span,
        );
        self.load_scratch(8, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);

        self.emit_soft_fpack(fmt, 5, 6, 7, dst, span);
        let jmp_done_main = self.emitter.emit_jump(&mut self.code, span);

        let nan_off = self.code.byte_offset;
        self.emitter
            .emit_mov_imm(&mut self.code, dst, fmt.qnan_bits(), span);
        let jmp_done_nan = self.emitter.emit_jump(&mut self.code, span);

        let ret_x_off = self.code.byte_offset;
        self.load_scratch(3, dst, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_nan1, nan_off, true);
        self.patch_local(br_nz, nz_off, true);
        self.patch_local(jmp_ret_x1, ret_x_off, false);
        self.patch_local(br_neg, nan_off, true);
        self.patch_local(br_inf, ret_x_off, true);
        self.patch_local(br_odd, odd_off, true);
        self.patch_local(jmp_even, even_off, false);
        self.patch_local(br_sgo, sgo_off, true);
        self.patch_local(jmp_sdone, sdone_off, false);
        self.patch_local(br_sskip, sskip_off, true);
        self.patch_local(jmp_sloop, sq_loop, false);
        self.patch_local(jmp_done_main, done_off, false);
        self.patch_local(jmp_done_nan, done_off, false);
    }

    /// Software IEEE-754 `IntToFloat`: converts `src_reg` (`signed`, `from`) to `fmt` in `dst`.
    #[expect(
        clippy::too_many_lines,
        reason = "IEEE-754 software integer-to-float conversion"
    )]
    fn emit_soft_itof(
        &mut self,
        signed: bool,
        from: IntWidth,
        fmt: SoftFloatFmt,
        dst: u8,
        span: Span,
    ) {
        let wbits = Self::width_bits(from);
        if signed {
            self.emit_sext_in_place(self.s0, wbits, span);
        } else {
            self.emit_zext_in_place(self.s0, wbits, span);
        }
        self.store_scratch(7, self.s0, span); // val

        // Zero -> +0.0
        let br_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, dst, 0, span);
        let jmp_done_z = self.emitter.emit_jump(&mut self.code, span);

        let nz_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
        self.store_scratch(5, self.s1, span); // sign = 0
        if signed {
            self.load_scratch(7, self.s0, span);
            self.emitter.emit_cmp(
                &mut self.code,
                CmpKind::Slt,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            let br_neg = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
            let jmp_pos = self.emitter.emit_jump(&mut self.code, span);
            let neg_off = self.code.byte_offset;
            self.emitter
                .emit_mov_imm(&mut self.code, self.s0, fmt.sign_mask(), span);
            self.store_scratch(5, self.s0, span);
            self.load_scratch(7, self.s1, span);
            self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Sub,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(7, self.s0, span);
            let pos_off = self.code.byte_offset;
            self.patch_local(br_neg, neg_off, true);
            self.patch_local(jmp_pos, pos_off, false);
        }

        // Compute msb of mag (slot 7) -> slot 6, exp = bias + msb.
        self.load_scratch(7, self.s0, span);
        self.store_scratch(8, self.s0, span); // tmp
        self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
        self.store_scratch(6, self.s0, span); // msb = 0
        let msb_loop = self.code.byte_offset;
        self.load_scratch(8, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(8, self.s0, span);
        let br_mgo = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_mdone = self.emitter.emit_jump(&mut self.code, span);
        let mgo_off = self.code.byte_offset;
        self.load_scratch(6, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);
        let jmp_mloop = self.emitter.emit_jump(&mut self.code, span);

        // Align mag so msb sits at (frac_bits + 3) with sticky bit.
        let mdone_off = self.code.byte_offset;
        let target_bit = u64::from(fmt.frac_bits + 3);
        self.load_scratch(6, self.s0, span); // msb
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, target_bit, span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s1,
            self.s0,
            span,
        ); // target_bit < msb
        let br_shr = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        // msb <= target_bit: shift left by (target_bit - msb)
        self.load_scratch(6, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s1,
            self.s1,
            self.s0,
            span,
        );
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        let jmp_aligned = self.emitter.emit_jump(&mut self.code, span);

        // msb > target_bit: shift right (msb - target_bit) times preserving sticky bit.
        let shr_off = self.code.byte_offset;
        self.load_scratch(6, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, target_bit, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(8, self.s0, span); // cnt
        let shr_loop = self.code.byte_offset;
        self.load_scratch(8, self.s0, span);
        let br_shgo = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_shdone = self.emitter.emit_jump(&mut self.code, span);
        let shgo_off = self.code.byte_offset;
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(12, self.s1, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(12, self.s1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Or,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        self.load_scratch(8, self.s0, span);
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(8, self.s0, span);
        let jmp_shloop = self.emitter.emit_jump(&mut self.code, span);

        let aligned_off = self.code.byte_offset;
        self.load_scratch(6, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.bias), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Add,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);
        self.emit_soft_fpack(fmt, 5, 6, 7, dst, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_nz, nz_off, true);
        self.patch_local(jmp_done_z, done_off, false);
        self.patch_local(br_mgo, mgo_off, true);
        self.patch_local(jmp_mdone, mdone_off, false);
        self.patch_local(jmp_mloop, msb_loop, false);
        self.patch_local(br_shr, shr_off, true);
        self.patch_local(jmp_aligned, aligned_off, false);
        self.patch_local(br_shgo, shgo_off, true);
        self.patch_local(jmp_shdone, aligned_off, false);
        self.patch_local(jmp_shloop, shr_loop, false);
    }

    /// Software IEEE-754 `FloatToInt`: truncates `src_reg` (`fmt`) to `(signed, to)` in `dst`.
    #[expect(
        clippy::too_many_lines,
        reason = "software IEEE-754 float-to-integer truncation with sign and range handling"
    )]
    fn emit_soft_ftoi(
        &mut self,
        signed: bool,
        fmt: SoftFloatFmt,
        to: IntWidth,
        dst: u8,
        src_reg: u8,
        span: Span,
    ) {
        self.store_scratch(3, src_reg, span);
        self.emit_soft_unpack(fmt, 3, 5, 6, 7, span);

        // 1. NaN check: `abs_bits > inf_bits` -> return 0.
        self.load_scratch(3, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, fmt.inf_bits(), span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s1,
            self.s0,
            span,
        );
        let br_nan = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // 2. Negative-to-unsigned saturates to 0.
        let br_neg_unsigned = if signed {
            None
        } else {
            self.load_scratch(5, self.s0, span);
            Some(self.emitter.emit_branch_nz(&mut self.code, self.s0, span))
        };

        // 3. If exp < bias (|x| < 1.0): return 0.
        self.load_scratch(6, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.bias), span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_zero = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // 4. unbiased = exp - bias -> slot 6
        self.load_scratch(6, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(6, self.s0, span);

        // 5. Overflow / ±Inf saturation: if `unbiased >= max_exp` (`max_exp - 1 <u unbiased`),
        //    clamp to signed min/max or unsigned max so the subsequent left shift never wraps.
        let to_bits = Self::width_bits(to);
        let max_exp = if signed { to_bits - 1 } else { to_bits };
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(max_exp - 1), span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s1,
            self.s0,
            span,
        );
        let br_ovf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // 6. If unbiased >= frac_bits: mag = mant << (unbiased - frac_bits), else mant >> (frac_bits - unbiased).
        self.load_scratch(6, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, u64::from(fmt.frac_bits), span);
        self.emitter.emit_cmp(
            &mut self.code,
            CmpKind::Ult,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_shr = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        // Shift left
        self.load_scratch(6, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s1,
            self.s0,
            self.s1,
            span,
        );
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);
        let jmp_sgn = self.emitter.emit_jump(&mut self.code, span);

        let shr_off = self.code.byte_offset;
        self.load_scratch(6, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Sub,
            self.s1,
            self.s1,
            self.s0,
            span,
        );
        self.load_scratch(7, self.s0, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(7, self.s0, span);

        let sgn_off = self.code.byte_offset;
        if signed {
            self.load_scratch(5, self.s0, span);
            let br_neg = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
            let jmp_pos = self.emitter.emit_jump(&mut self.code, span);
            let neg_off = self.code.byte_offset;
            self.load_scratch(7, self.s1, span);
            self.emitter.emit_mov_imm(&mut self.code, self.s0, 0, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Sub,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(7, self.s0, span);
            let pos_off = self.code.byte_offset;
            self.patch_local(br_neg, neg_off, true);
            self.patch_local(jmp_pos, pos_off, false);
        }
        self.load_scratch(7, self.s0, span);
        self.emit_zext_in_place(self.s0, to_bits, span);
        if dst != self.s0 {
            self.emitter
                .emit_mov_reg(&mut self.code, dst, self.s0, span);
        }
        let jmp_done = self.emitter.emit_jump(&mut self.code, span);

        let ovf_off = self.code.byte_offset;
        if signed {
            let smax = (1_u64 << (to_bits - 1)) - 1;
            let smin = 1_u64 << (to_bits - 1);
            self.load_scratch(5, self.s0, span);
            let br_ovf_neg = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
            self.emitter.emit_mov_imm(&mut self.code, dst, smax, span);
            let jmp_ovf_done = self.emitter.emit_jump(&mut self.code, span);
            let ovf_neg_off = self.code.byte_offset;
            self.emitter.emit_mov_imm(&mut self.code, dst, smin, span);
            let ovf_end_off = self.code.byte_offset;
            self.patch_local(br_ovf_neg, ovf_neg_off, true);
            self.patch_local(jmp_ovf_done, ovf_end_off, false);
        } else {
            self.emitter
                .emit_mov_imm(&mut self.code, dst, to.trunc(u64::MAX), span);
        }
        let jmp_ovf_to_done = self.emitter.emit_jump(&mut self.code, span);

        let zero_off = self.code.byte_offset;
        self.emitter.emit_mov_imm(&mut self.code, dst, 0, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_nan, zero_off, true);
        for br in br_neg_unsigned.as_slice() {
            self.patch_local(*br, zero_off, true);
        }
        self.patch_local(br_zero, zero_off, true);
        self.patch_local(br_ovf, ovf_off, true);
        self.patch_local(br_shr, shr_off, true);
        self.patch_local(jmp_sgn, sgn_off, false);
        self.patch_local(jmp_done, done_off, false);
        self.patch_local(jmp_ovf_to_done, done_off, false);
    }

    /// Software IEEE-754 `FloatCast` (`F32 -> F64` promote or `F64 -> F32` demote).
    #[expect(
        clippy::too_many_lines,
        reason = "IEEE-754 F32<->F64 promotion and RNE demotion"
    )]
    fn emit_soft_fcast(
        &mut self,
        from: LirFloatKind,
        to: LirFloatKind,
        dst: u8,
        src_reg: u8,
        span: Span,
    ) {
        let sf = SoftFloatFmt::from_kind(from);
        let df = SoftFloatFmt::from_kind(to);
        self.store_scratch(3, src_reg, span);

        // Extract sign bit shifted to destination sign position -> slot 5.
        self.load_scratch(3, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, sf.sign_shift(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::LShr,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter.emit_mov_imm(&mut self.code, self.s1, 1, span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, df.sign_shift(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::Shl,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        self.store_scratch(5, self.s0, span); // dst_sign

        // Special cases: NaN, Inf, zero.
        self.emit_soft_is_nan(sf, 3, span);
        let br_nan = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        self.load_scratch(3, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, sf.abs_mask(), span);
        self.emitter.emit_alu(
            &mut self.code,
            CoreAluOp::And,
            self.s0,
            self.s0,
            self.s1,
            span,
        );
        let br_nz = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
        let jmp_zero = self.emitter.emit_jump(&mut self.code, span);
        let nz_off = self.code.byte_offset;
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, sf.inf_bits(), span);
        self.emitter
            .emit_cmp(&mut self.code, CmpKind::Eq, self.s0, self.s0, self.s1, span);
        let br_inf = self.emitter.emit_branch_nz(&mut self.code, self.s0, span);

        // Unpack source finite value -> exp (6), mant (7), normalize subnormal.
        self.emit_soft_unpack(sf, 3, 8, 6, 7, span);
        self.emit_soft_norm_sub(sf, 6, 7, span);
        self.load_scratch(6, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, 896, span);

        if from == LirFloatKind::F32 {
            // F32 -> F64: exp += (1023 - 127) = 896, mant = (mant & frac_mask) << (52 - 23).
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Add,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.emitter.emit_mov_imm(&mut self.code, self.s1, 52, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Shl,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.load_scratch(5, self.s1, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Or,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(8, self.s0, span);
            self.load_scratch(7, self.s0, span);
            self.emitter
                .emit_mov_imm(&mut self.code, self.s1, sf.frac_mask(), span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::And,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.emitter.emit_mov_imm(&mut self.code, self.s1, 29, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Shl,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.load_scratch(8, self.s1, span);
            self.emitter
                .emit_alu(&mut self.code, CoreAluOp::Or, dst, self.s0, self.s1, span);
        } else {
            // F64 -> F32: exp -= 896, shift mant right by (52 - 23 - 3 = 26) with sticky, pack F32.
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Sub,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(6, self.s0, span);
            self.load_scratch(7, self.s0, span);
            self.emitter
                .emit_mov_imm(&mut self.code, self.s1, (1_u64 << 26) - 1, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::And,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.emitter.emit_mov_imm(&mut self.code, self.s1, 0, span);
            self.emitter.emit_cmp(
                &mut self.code,
                CmpKind::Ult,
                self.s0,
                self.s1,
                self.s0,
                span,
            );
            self.store_scratch(8, self.s0, span); // sticky
            self.load_scratch(7, self.s0, span);
            self.emitter.emit_mov_imm(&mut self.code, self.s1, 26, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::LShr,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.load_scratch(8, self.s1, span);
            self.emitter.emit_alu(
                &mut self.code,
                CoreAluOp::Or,
                self.s0,
                self.s0,
                self.s1,
                span,
            );
            self.store_scratch(7, self.s0, span);
            self.emit_soft_fpack(df, 5, 6, 7, dst, span);
        }
        let jmp_done_main = self.emitter.emit_jump(&mut self.code, span);

        let nan_off = self.code.byte_offset;
        self.emitter
            .emit_mov_imm(&mut self.code, dst, df.qnan_bits(), span);
        let jmp_done_nan = self.emitter.emit_jump(&mut self.code, span);

        let inf_off = self.code.byte_offset;
        self.load_scratch(5, self.s0, span);
        self.emitter
            .emit_mov_imm(&mut self.code, self.s1, df.inf_bits(), span);
        self.emitter
            .emit_alu(&mut self.code, CoreAluOp::Or, dst, self.s0, self.s1, span);
        let jmp_done_inf = self.emitter.emit_jump(&mut self.code, span);

        let zero_off = self.code.byte_offset;
        self.load_scratch(5, dst, span);
        let done_off = self.code.byte_offset;

        self.patch_local(br_nan, nan_off, true);
        self.patch_local(br_nz, nz_off, true);
        self.patch_local(jmp_zero, zero_off, false);
        self.patch_local(br_inf, inf_off, true);
        self.patch_local(jmp_done_main, done_off, false);
        self.patch_local(jmp_done_nan, done_off, false);
        self.patch_local(jmp_done_inf, done_off, false);
    }

    fn emit_call_args(&mut self, args: &[CallArg], span: Span) {
        let mut gpr_moves: Vec<(u8, u8)> = Vec::new();
        let mut deferred_gpr_loads: Vec<(VReg, u8)> = Vec::new();
        for a in args {
            let sz = self.func.vreg(a.vreg).ty.mem_size_for(self.target);
            match a.loc {
                AbiLocation::Stack(off) => {
                    let s = self.load_vreg(a.vreg, self.s0, span);
                    self.emitter
                        .emit_store(&mut self.code, s, self.sp_reg, off, sz, span);
                }
                AbiLocation::Reg(dst_reg) => {
                    if dst_reg.class == RegClass::Gpr {
                        if let Some(Allocation::Reg(PhysReg {
                            class: RegClass::Gpr,
                            index: src_idx,
                        })) = self.func.vreg(a.vreg).assigned
                        {
                            gpr_moves.push((dst_reg.index, src_idx));
                        } else {
                            deferred_gpr_loads.push((a.vreg, dst_reg.index));
                        }
                    } else {
                        let tmp_off = self.fp_transfer_off();
                        self.store_to_fp_transfer(a.vreg, tmp_off, sz, span);
                        if !self.emitter.emit_load_hw_fpr(
                            &mut self.code,
                            dst_reg.index,
                            self.fp_reg,
                            tmp_off,
                            sz,
                            span,
                        ) {
                            self.code.record_error(Error::Codegen(format!(
                                "{} soft-float ABI does not support FPR register call arguments",
                                self.target.name()
                            )));
                        }
                    }
                }
            }
        }
        // Resolve all GPR register arguments (even 6..12+ register ABIs) via cycle-safe
        // parallel-move ordering using `self.s0`, then load spilled/FPR-slot args into their
        // target argument registers.
        emit_parallel_reg_moves(gpr_moves, self.s0, |d, s| {
            self.emitter.emit_mov_reg(&mut self.code, d, s, span);
        });
        for (vreg, dst_idx) in deferred_gpr_loads {
            self.load_vreg_into(vreg, dst_idx, span);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "lowers all LIR block terminators for generic targets"
    )]
    fn emit_term(&mut self, term: &LirTerm, next_bb: Option<LirBlockId>, span: Span) -> Result<()> {
        match term {
            LirTerm::Jump(bb) => {
                if next_bb != Some(*bb) {
                    let (inst_idx, inst_offset) = self.emitter.emit_jump(&mut self.code, span);
                    self.patches.push(PendingBranch {
                        inst_idx,
                        inst_offset,
                        target_bb: *bb,
                        is_cond: false,
                    });
                }
            }
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            } => {
                self.load_vreg_into(*cond, self.s0, span);
                self.emit_zext_in_place(self.s0, 8, span);
                let (inst_idx, inst_offset) =
                    self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                self.patches.push(PendingBranch {
                    inst_idx,
                    inst_offset,
                    target_bb: *then_bb,
                    is_cond: true,
                });
                if next_bb != Some(*else_bb) {
                    let (j_idx, j_off) = self.emitter.emit_jump(&mut self.code, span);
                    self.patches.push(PendingBranch {
                        inst_idx: j_idx,
                        inst_offset: j_off,
                        target_bb: *else_bb,
                        is_cond: false,
                    });
                }
            }
            LirTerm::SwitchTable {
                scrutinee,
                default_bb,
                cases,
            } => {
                let width = self
                    .func
                    .vreg(*scrutinee)
                    .ty
                    .as_int_width_for(self.target)
                    .unwrap_or(IntWidth::I32);
                let wbits = Self::width_bits(width);
                for &(key, bb) in cases {
                    self.load_vreg_into(*scrutinee, self.s0, span);
                    self.emit_zext_in_place(self.s0, wbits, span);
                    #[expect(clippy::cast_sign_loss, reason = "two's-complement case key")]
                    self.emitter.emit_mov_imm(
                        &mut self.code,
                        self.s1,
                        width.trunc(key as u64),
                        span,
                    );
                    self.emitter.emit_cmp(
                        &mut self.code,
                        CmpKind::Eq,
                        self.s0,
                        self.s0,
                        self.s1,
                        span,
                    );
                    let (inst_idx, inst_offset) =
                        self.emitter.emit_branch_nz(&mut self.code, self.s0, span);
                    self.patches.push(PendingBranch {
                        inst_idx,
                        inst_offset,
                        target_bb: bb,
                        is_cond: true,
                    });
                }
                if next_bb != Some(*default_bb) {
                    let (j_idx, j_off) = self.emitter.emit_jump(&mut self.code, span);
                    self.patches.push(PendingBranch {
                        inst_idx: j_idx,
                        inst_offset: j_off,
                        target_bb: *default_bb,
                        is_cond: false,
                    });
                }
            }
            LirTerm::Return(rets) => {
                let mut gpr_moves: Vec<(u8, u8)> = Vec::new();
                let mut deferred_gpr_loads: Vec<(VReg, u8)> = Vec::new();
                let mut fpr_rets: Vec<(VReg, u8)> = Vec::new();
                for r in rets {
                    for &ret_reg in r.loc.reg_opt().as_slice() {
                        if ret_reg.class == RegClass::Gpr {
                            if let Some(Allocation::Reg(PhysReg {
                                class: RegClass::Gpr,
                                index: src_idx,
                            })) = self.func.vreg(r.vreg).assigned
                            {
                                gpr_moves.push((ret_reg.index, src_idx));
                            } else {
                                deferred_gpr_loads.push((r.vreg, ret_reg.index));
                            }
                        } else {
                            fpr_rets.push((r.vreg, ret_reg.index));
                        }
                    }
                }
                emit_parallel_reg_moves(gpr_moves, self.s0, |d, s| {
                    self.emitter.emit_mov_reg(&mut self.code, d, s, span);
                });
                for (vreg, dst_idx) in deferred_gpr_loads {
                    self.load_vreg_into(vreg, dst_idx, span);
                }
                #[expect(
                    clippy::indexing_slicing,
                    reason = "every LirTarget defines at least one GPR return register"
                )]
                let primary_gpr_ret = self.target.gpr_ret_regs()[0];
                let mut primary_gpr_ret_used = rets
                    .iter()
                    .any(|r| r.loc == AbiLocation::Reg(primary_gpr_ret));
                for (vreg, fpr_idx) in fpr_rets {
                    let sz = self.func.vreg(vreg).ty.mem_size_for(self.target);
                    let tmp_off = self.fp_transfer_off();
                    self.store_to_fp_transfer(vreg, tmp_off, sz, span);
                    if !self.emitter.emit_load_hw_fpr(
                        &mut self.code,
                        fpr_idx,
                        self.fp_reg,
                        tmp_off,
                        sz,
                        span,
                    ) {
                        if primary_gpr_ret_used {
                            return Err(Error::Codegen(format!(
                                "{} soft-float ABI cannot return multiple values via primary GPR return register",
                                self.target.name()
                            )));
                        }
                        primary_gpr_ret_used = true;
                        self.emitter.emit_load(
                            &mut self.code,
                            primary_gpr_ret.index,
                            self.fp_reg,
                            tmp_off,
                            sz,
                            span,
                        );
                    }
                }
                self.emit_epilogue_and_ret(span);
            }
            LirTerm::TailCall { callee, args } => {
                if let LirCallee::Indirect(p) = callee {
                    let s = self.load_vreg(*p, self.s0, span);
                    self.store_scratch(SCRATCH_SLOTS_INT - 1, s, span);
                }
                self.emit_call_args(args, span);
                match callee {
                    LirCallee::Direct(fid) => {
                        self.emitter.emit_call_direct(&mut self.code, *fid, span);
                    }
                    LirCallee::Indirect(_) => {
                        self.load_scratch(SCRATCH_SLOTS_INT - 1, self.s0, span);
                        self.emitter
                            .emit_call_indirect(&mut self.code, self.s0, span)?;
                    }
                }
                self.emit_epilogue_and_ret(span);
            }
            LirTerm::Trap(_) | LirTerm::Unreachable => {
                self.emitter.emit_trap(&mut self.code, span);
            }
        }
        Ok(())
    }
}

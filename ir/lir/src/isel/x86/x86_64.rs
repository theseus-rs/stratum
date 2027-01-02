//! x86-64 (System V AMD64 & Win64) instruction selection and machine-code emission from framed
//! [`LirFunction`].

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::{Error, Result};
use crate::frame::{FrameSlotId, align_up_u32};
use crate::inst::{
    AddrMode, Allocation, CallArg, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp,
    IntWidth, LirCallee, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, LirType, MemSize, VReg,
};
use crate::isel::common::emit_parallel_reg_moves;
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirBlockId, LirFunction, LirGlobalId, LirModule, LirSection};
use crate::target::{AbiLocation, LirTarget, PhysReg, RegClass};
use stratum_diagnostics::Span;
use stratum_mir::AtomicRmwOp;
use stratum_oir::RelocKind;
use stratum_utils::HashMap;

const RAX: u8 = 0;
const RCX: u8 = 1;
const RDX: u8 = 2;
const RBX: u8 = 3;
const RSP: u8 = 4;
const RBP: u8 = 5;
const R10: u8 = 10;
const R11: u8 = 11;

#[derive(Debug, Clone, Copy)]
struct Rel32Patch {
    inst_idx: usize,
    disp_off: usize,
    next_ip: u64,
    target_bb: LirBlockId,
}

/// Lowers one framed x86-64 [`LirFunction`] into exact x86-64 machine instructions and fixups.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    let mut isel = X64Isel::new(module, func);
    isel.emit_all()?;
    Ok(isel.finish())
}

struct X64Isel<'a> {
    module: &'a LirModule,
    target: LirTarget,
    func: &'a LirFunction,
    code: CodeEmitter,
    alloc_size: u32,
    saved_reg_offsets: Vec<(PhysReg, i32)>,
    fip0: u8,
    fip1: u8,
    block_offs: HashMap<LirBlockId, u64>,
    patches: Vec<Rel32Patch>,
}

impl<'a> X64Isel<'a> {
    fn new(module: &'a LirModule, func: &'a LirFunction) -> Self {
        let target = module.target();
        let [s0, s1] = target.scratch_regs(RegClass::Fpr);
        let base = i32::try_from(func.frame.total_size).unwrap_or(0);
        let mut saved_bytes = 0_u32;
        let mut saved_reg_offsets = Vec::with_capacity(func.frame.saved_regs.len());
        for &reg in &func.frame.saved_regs {
            // Microsoft x64 requires preserving full 128-bit non-volatile XMM6..XMM15.
            let slot_size = match reg.class {
                RegClass::Gpr => 8,
                RegClass::Fpr => 16,
            };
            saved_bytes = saved_bytes.saturating_add(slot_size);
            let off = -(base + i32::try_from(saved_bytes).unwrap_or(0));
            saved_reg_offsets.push((reg, off));
        }
        let raw = func
            .frame
            .total_size
            .saturating_add(saved_bytes)
            .saturating_add(func.frame.outgoing_arg_size);
        let alloc_size = align_up_u32(raw, 16).unwrap_or(raw);
        Self {
            module,
            target,
            func,
            code: CodeEmitter::new(),
            alloc_size,
            saved_reg_offsets,
            fip0: s0.index,
            fip1: s1.index,
            block_offs: HashMap::default(),
            patches: Vec::new(),
        }
    }

    fn slot_fp_off(&self, slot: FrameSlotId) -> i32 {
        self.func.frame.slot(slot).fp_offset.unwrap_or(0)
    }

    fn emit_all(&mut self) -> Result<()> {
        let span = self.func.span;
        // Prologue: push rbp; mov rbp, rsp; sub rsp, alloc_size
        self.code.push(vec![0x55], span);
        self.code.push(vec![0x48, 0x89, 0xE5], span);
        if self.alloc_size > 0 {
            let mut b = vec![0x48, 0x81, 0xEC];
            b.extend_from_slice(&self.alloc_size.to_le_bytes());
            self.code.push(b, span);
        }

        // Save callee-saved registers (64-bit GPRs and full 128-bit XMM registers).
        for (reg, off) in self.saved_reg_offsets.clone() {
            match reg.class {
                RegClass::Gpr => self.emit_store_gpr_mem(reg.index, RBP, off, MemSize::B8, span),
                RegClass::Fpr => self.emit_store_xmm128_mem(reg.index, RBP, off, span),
            }
        }

        // Move incoming ABI register parameters in parallel-move order before loading stack
        // parameters so no unread incoming argument register is ever clobbered.
        let params: Vec<CallArg> = self.func.params.clone();
        let reg_params: Vec<(VReg, AbiLocation)> = params.iter().map(|p| (p.vreg, p.loc)).collect();
        self.materialize_abi_reg_inputs(&reg_params, span);
        for p in params {
            if let AbiLocation::Stack(caller_off) = p.loc {
                let ty = self.func.vreg(p.vreg).ty;
                let fp_off = 16 + caller_off;
                match ty.reg_class() {
                    RegClass::Gpr => {
                        self.emit_load_gpr_mem(R10, RBP, fp_off, ty.mem_size(), span);
                        self.store_vreg_from_phys(p.vreg, R10, span);
                    }
                    RegClass::Fpr => {
                        self.emit_load_fpr_mem(self.fip0, RBP, fp_off, ty.mem_size(), span);
                        self.store_vreg_from_phys(p.vreg, self.fip0, span);
                    }
                }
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

        for bid in order {
            self.block_offs.insert(bid, self.code.byte_offset);
            let insts = self.func.block(bid).insts.clone();
            for iid in insts {
                let data = self.func.inst(iid).clone();
                self.emit_inst(&data.kind, data.span)?;
            }
            for term in self.func.block(bid).terminator.clone().as_slice() {
                self.emit_term(term, self.func.block(bid).span);
            }
        }

        self.apply_patches()
    }

    fn apply_patches(&mut self) -> Result<()> {
        #[expect(
            clippy::indexing_slicing,
            reason = "verified block target ids are all emitted into block_offs and patch ranges were pushed above"
        )]
        for patch in self.patches.clone() {
            let target_off = self.block_offs[&patch.target_bb];
            let disp = checked_branch_disp("x86_64", patch.next_ip, target_off, 0, 0, 32)?;
            self.code.insts[patch.inst_idx].bytes[patch.disp_off..patch.disp_off + 4]
                .copy_from_slice(&disp.to_le_bytes());
        }
        Ok(())
    }

    fn finish(self) -> EmittedFunc {
        self.code.finish()
    }

    fn emit_epilogue(&mut self, span: Span) {
        for (reg, off) in self.saved_reg_offsets.clone() {
            match reg.class {
                RegClass::Gpr => self.emit_load_gpr_mem(reg.index, RBP, off, MemSize::B8, span),
                RegClass::Fpr => self.emit_load_xmm128_mem(reg.index, RBP, off, span),
            }
        }
        self.code.push(vec![0x48, 0x89, 0xEC], span); // mov rsp, rbp
        self.code.push(vec![0x5D], span); // pop rbp
    }

    fn emit_mov_gpr64(&mut self, dst: u8, src: u8, span: Span) {
        if dst != src {
            let rex = rex_byte(true, src, 0, dst);
            let modrm = 0xC0 | ((src & 7) << 3) | (dst & 7);
            self.code.push(vec![rex, 0x89, modrm], span);
        }
    }

    fn emit_mov_fpr(&mut self, dst: u8, src: u8, is64: bool, span: Span) {
        if dst != src {
            let mut b = vec![if is64 { 0xF2 } else { 0xF3 }];
            push_opt_rex(&mut b, false, dst, 0, src);
            b.extend_from_slice(&[0x0F, 0x10, 0xC0 | ((dst & 7) << 3) | (src & 7)]);
            self.code.push(b, span);
        }
    }

    fn emit_mov_gpr_to_fpr(&mut self, fpr: u8, gpr: u8, is64: bool, span: Span) {
        let mut b = vec![0x66];
        push_opt_rex(&mut b, is64, fpr, 0, gpr);
        b.extend_from_slice(&[0x0F, 0x6E, 0xC0 | ((fpr & 7) << 3) | (gpr & 7)]);
        self.code.push(b, span);
    }

    fn emit_mov_fpr_to_gpr(&mut self, gpr: u8, fpr: u8, is64: bool, span: Span) {
        let mut b = vec![0x66];
        push_opt_rex(&mut b, is64, fpr, 0, gpr);
        b.extend_from_slice(&[0x0F, 0x7E, 0xC0 | ((fpr & 7) << 3) | (gpr & 7)]);
        self.code.push(b, span);
    }

    fn load_vreg_as_gpr(&mut self, v: VReg, gpr_scratch: u8, span: Span) -> u8 {
        let vdata = self.func.vreg(v);
        match vdata.class {
            RegClass::Gpr => self.load_vreg(v, gpr_scratch, span),
            RegClass::Fpr => {
                let f = self.load_vreg(v, self.fip0, span);
                self.emit_mov_fpr_to_gpr(gpr_scratch, f, vdata.ty == LirType::F64, span);
                gpr_scratch
            }
        }
    }

    fn store_vreg_from_gpr(&mut self, v: VReg, gpr_src: u8, span: Span) {
        let vdata = self.func.vreg(v);
        match vdata.class {
            RegClass::Gpr => self.store_vreg_from_phys(v, gpr_src, span),
            RegClass::Fpr => {
                let d = self.dst_reg(v, self.fip0);
                self.emit_mov_gpr_to_fpr(d, gpr_src, vdata.ty == LirType::F64, span);
                self.commit_dst(v, d, span);
            }
        }
    }

    fn emit_mov_imm64(&mut self, dst: u8, val: u64, span: Span) {
        if val == 0 {
            let mut b = Vec::new();
            push_opt_rex(&mut b, false, dst, 0, dst);
            b.extend_from_slice(&[0x31, 0xC0 | ((dst & 7) << 3) | (dst & 7)]);
            self.code.push(b, span);
        } else if let Ok(imm32) = u32::try_from(val) {
            let mut b = Vec::new();
            push_opt_rex(&mut b, false, 0, 0, dst);
            b.push(0xB8 | (dst & 7));
            b.extend_from_slice(&imm32.to_le_bytes());
            self.code.push(b, span);
        } else {
            let rex = rex_byte(true, 0, 0, dst);
            let mut b = vec![rex, 0xB8 | (dst & 7)];
            b.extend_from_slice(&val.to_le_bytes());
            self.code.push(b, span);
        }
    }

    fn emit_load_gpr_mem(&mut self, dst: u8, base: u8, disp: i32, size: MemSize, span: Span) {
        let mut b = Vec::new();
        match size {
            MemSize::B1 => {
                // movzx dst32, byte [base + disp]
                push_opt_rex(&mut b, false, dst, 0, base);
                b.extend_from_slice(&[0x0F, 0xB6]);
            }
            MemSize::B2 => {
                // movzx dst32, word [base + disp]
                push_opt_rex(&mut b, false, dst, 0, base);
                b.extend_from_slice(&[0x0F, 0xB7]);
            }
            MemSize::B4 => {
                push_opt_rex(&mut b, false, dst, 0, base);
                b.push(0x8B);
            }
            MemSize::B8 => {
                b.push(rex_byte(true, dst, 0, base));
                b.push(0x8B);
            }
        }
        push_modrm_mem(&mut b, dst, base, disp);
        self.code.push(b, span);
    }

    fn emit_store_gpr_mem(&mut self, src: u8, base: u8, disp: i32, size: MemSize, span: Span) {
        let mut b = Vec::new();
        match size {
            MemSize::B1 => {
                if src >= 4 || base >= 8 {
                    b.push(rex_byte(false, src, 0, base));
                }
                b.push(0x88);
            }
            MemSize::B2 => {
                b.push(0x66);
                push_opt_rex(&mut b, false, src, 0, base);
                b.push(0x89);
            }
            MemSize::B4 => {
                push_opt_rex(&mut b, false, src, 0, base);
                b.push(0x89);
            }
            MemSize::B8 => {
                b.push(rex_byte(true, src, 0, base));
                b.push(0x89);
            }
        }
        push_modrm_mem(&mut b, src, base, disp);
        self.code.push(b, span);
    }

    fn emit_load_fpr_mem(&mut self, dst: u8, base: u8, disp: i32, size: MemSize, span: Span) {
        let mut b = vec![if size == MemSize::B8 { 0xF2 } else { 0xF3 }];
        push_opt_rex(&mut b, false, dst, 0, base);
        b.extend_from_slice(&[0x0F, 0x10]);
        push_modrm_mem(&mut b, dst, base, disp);
        self.code.push(b, span);
    }

    fn emit_store_fpr_mem(&mut self, src: u8, base: u8, disp: i32, size: MemSize, span: Span) {
        let mut b = vec![if size == MemSize::B8 { 0xF2 } else { 0xF3 }];
        push_opt_rex(&mut b, false, src, 0, base);
        b.extend_from_slice(&[0x0F, 0x11]);
        push_modrm_mem(&mut b, src, base, disp);
        self.code.push(b, span);
    }

    fn emit_load_xmm128_mem(&mut self, dst: u8, base: u8, disp: i32, span: Span) {
        // movups xmm_dst, [base + disp] (restores all 128 bits without requiring 16-byte alignment)
        let mut b = Vec::new();
        push_opt_rex(&mut b, false, dst, 0, base);
        b.extend_from_slice(&[0x0F, 0x10]);
        push_modrm_mem(&mut b, dst, base, disp);
        self.code.push(b, span);
    }

    fn emit_store_xmm128_mem(&mut self, src: u8, base: u8, disp: i32, span: Span) {
        // movups [base + disp], xmm_src (preserves all 128 bits without requiring 16-byte alignment)
        let mut b = Vec::new();
        push_opt_rex(&mut b, false, src, 0, base);
        b.extend_from_slice(&[0x0F, 0x11]);
        push_modrm_mem(&mut b, src, base, disp);
        self.code.push(b, span);
    }

    fn emit_ucomis(&mut self, lhs: u8, rhs: u8, is64: bool, span: Span) {
        let mut b = Vec::new();
        if is64 {
            b.push(0x66);
        }
        push_opt_rex(&mut b, false, lhs, 0, rhs);
        b.extend_from_slice(&[0x0F, 0x2E, 0xC0 | ((lhs & 7) << 3) | (rhs & 7)]);
        self.code.push(b, span);
    }

    /// Computes IEEE-754 `minNum` / `maxNum` of `self.fip0` (lhs) and `self.fip1` (rhs)
    /// into `self.fip0`, matching `MirInterpreter`/`LirInterpreter` on NaN and `±0.0`.
    fn emit_fminmax(&mut self, is64: bool, is_max: bool, span: Span) {
        let a = self.fip0;
        let b = self.fip1;
        // ucomis{s,d} a, b
        self.emit_ucomis(a, b, is64, span);
        // jp .unordered (PF=1 -> either operand is NaN)
        let br_uno_idx = self.code.push(vec![0x7A, 0], span);
        let after_uno_br = self.code.byte_offset;
        // je .equal (ZF=1, PF=0 -> ordered equal, including -0.0 == +0.0)
        let br_eq_idx = self.code.push(vec![0x74, 0], span);
        let after_eq_br = self.code.byte_offset;
        // jb .done (FMin: a < b -> keep a) / ja .done (FMax: a > b -> keep a)
        let jord_idx = self
            .code
            .push(vec![if is_max { 0x77 } else { 0x72 }, 0], span);
        let after_jord = self.code.byte_offset;
        // jmp .pick_b
        let jmp_pick_idx = self.code.push(vec![0xEB, 0], span);
        let after_jmp_pick = self.code.byte_offset;

        // .equal: FMin -> orp{s,d} a, b (-0.0 wins); FMax -> andp{s,d} a, b (+0.0 wins)
        let equal_off = self.code.byte_offset;
        let mut bitop = Vec::new();
        if is64 {
            bitop.push(0x66);
        }
        push_opt_rex(&mut bitop, false, a, 0, b);
        bitop.extend_from_slice(&[
            0x0F,
            if is_max { 0x54 } else { 0x56 },
            0xC0 | ((a & 7) << 3) | (b & 7),
        ]);
        self.code.push(bitop, span);
        let jmp_eq_done_idx = self.code.push(vec![0xEB, 0], span);
        let after_jmp_eq_done = self.code.byte_offset;

        // .unordered: ucomis{s,d} a, a; jnp .done (a is not NaN -> keep a); else pick b
        let unordered_off = self.code.byte_offset;
        self.emit_ucomis(a, a, is64, span);
        let jnp_done_idx = self.code.push(vec![0x7B, 0], span);
        let after_jnp_done = self.code.byte_offset;

        // .pick_b: movs{s,d} a, b
        let pick_b_off = self.code.byte_offset;
        self.emit_mov_fpr(a, b, is64, span);

        // .done:
        let done_off = self.code.byte_offset;

        #[expect(
            clippy::cast_possible_truncation,
            clippy::indexing_slicing,
            reason = "local fmin/fmax forward branches are < 32 bytes and indices were just pushed"
        )]
        {
            self.code.insts[br_uno_idx].bytes[1] = (unordered_off - after_uno_br) as u8;
            self.code.insts[br_eq_idx].bytes[1] = (equal_off - after_eq_br) as u8;
            self.code.insts[jord_idx].bytes[1] = (done_off - after_jord) as u8;
            self.code.insts[jmp_pick_idx].bytes[1] = (pick_b_off - after_jmp_pick) as u8;
            self.code.insts[jmp_eq_done_idx].bytes[1] = (done_off - after_jmp_eq_done) as u8;
            self.code.insts[jnp_done_idx].bytes[1] = (done_off - after_jnp_done) as u8;
        }
    }

    fn load_vreg(&mut self, v: VReg, scratch: u8, span: Span) -> u8 {
        let vdata = self.func.vreg(v);
        let mut out = scratch;
        for &alloc in vdata.assigned.as_slice() {
            match alloc {
                Allocation::Reg(p) => out = p.index,
                Allocation::Stack(slot) => {
                    let off = self.slot_fp_off(slot);
                    match vdata.class {
                        RegClass::Gpr => {
                            self.emit_load_gpr_mem(scratch, RBP, off, vdata.ty.mem_size(), span);
                        }
                        RegClass::Fpr => {
                            self.emit_load_fpr_mem(scratch, RBP, off, vdata.ty.mem_size(), span);
                        }
                    }
                }
            }
        }
        out
    }

    fn dst_reg(&self, v: VReg, scratch: u8) -> u8 {
        if let Some(Allocation::Reg(p)) = self.func.vreg(v).assigned {
            p.index
        } else {
            scratch
        }
    }

    fn store_vreg_from_phys(&mut self, v: VReg, src: u8, span: Span) {
        let vdata = self.func.vreg(v);
        for &alloc in vdata.assigned.as_slice() {
            match alloc {
                Allocation::Reg(p) => match vdata.class {
                    RegClass::Gpr => self.emit_mov_gpr64(p.index, src, span),
                    RegClass::Fpr => {
                        self.emit_mov_fpr(p.index, src, vdata.ty == LirType::F64, span);
                    }
                },
                Allocation::Stack(slot) => {
                    let off = self.slot_fp_off(slot);
                    match vdata.class {
                        RegClass::Gpr => {
                            self.emit_store_gpr_mem(src, RBP, off, vdata.ty.mem_size(), span);
                        }
                        RegClass::Fpr => {
                            self.emit_store_fpr_mem(src, RBP, off, vdata.ty.mem_size(), span);
                        }
                    }
                }
            }
        }
    }

    fn commit_dst(&mut self, v: VReg, reg_used: u8, span: Span) {
        if let Some(Allocation::Stack(slot)) = self.func.vreg(v).assigned {
            let off = self.slot_fp_off(slot);
            let vdata = self.func.vreg(v);
            match vdata.class {
                RegClass::Gpr => {
                    self.emit_store_gpr_mem(reg_used, RBP, off, vdata.ty.mem_size(), span);
                }
                RegClass::Fpr => {
                    self.emit_store_fpr_mem(reg_used, RBP, off, vdata.ty.mem_size(), span);
                }
            }
        }
    }

    fn emit_lea_rip(&mut self, dst: u8, target: LirSymbolRef, addend: i64, span: Span) {
        // lea dst, [rip + disp32]  -> REX.W 8D mod=00 reg=dst rm=5 disp32
        let rex = rex_byte(true, dst, 0, 0);
        let modrm = ((dst & 7) << 3) | 5;
        let bytes = vec![rex, 0x8D, modrm, 0, 0, 0, 0];
        self.code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 3,
                width: 4,
                target,
                kind: RelocKind::Relative32,
                addend: addend - 4,
                pc_relative: None,
            },
        );
    }

    fn emit_lea_mem(&mut self, dst: u8, base: u8, disp: i32, span: Span) {
        let mut b = vec![rex_byte(true, dst, 0, base), 0x8D];
        push_modrm_mem(&mut b, dst, base, disp);
        self.code.push(b, span);
    }

    fn emit_global_addr(&mut self, dst: u8, global: LirGlobalId, addend: i64, span: Span) {
        let is_tls = matches!(
            self.module.global(global).section,
            LirSection::TData | LirSection::TBss
        );
        if is_tls && self.target == LirTarget::X86_64SysV {
            // ELF Local-Exec TLS:
            //   movq %fs:0, dst             (64 REX.W 8B modrm(0, dst, 4) 25 00 00 00 00)
            //   addq $sym@tpoff + addend, dst (REX.W 81 modrm(3, 0, dst) imm32 [R_X86_64_TPOFF32=23])
            let rex_ld = rex_byte(true, dst, 0, 0);
            let modrm_ld = ((dst & 7) << 3) | 4;
            self.code
                .push(vec![0x64, rex_ld, 0x8B, modrm_ld, 0x25, 0, 0, 0, 0], span);
            let rex_add = rex_byte(true, 0, 0, dst);
            let modrm_add = 0xC0 | (dst & 7);
            self.code.push_with_fixup(
                vec![rex_add, 0x81, modrm_add, 0, 0, 0, 0],
                span,
                EmittedFixup {
                    offset: 3,
                    width: 4,
                    target: LirSymbolRef::Global(global),
                    kind: RelocKind::Other(23), // R_X86_64_TPOFF32
                    addend,
                    pc_relative: Some(false),
                },
            );
        } else {
            self.emit_lea_rip(dst, LirSymbolRef::Global(global), addend, span);
        }
    }

    fn resolve_addr(&mut self, addr: AddrMode, scratch: u8, span: Span) -> (u8, i32) {
        match addr {
            AddrMode::BaseOffset { base, offset } => (self.load_vreg(base, scratch, span), offset),
            AddrMode::FrameOffset { slot, offset } => (RBP, self.slot_fp_off(slot) + offset),
            AddrMode::GlobalOffset { global, offset } => {
                self.emit_global_addr(scratch, global, i64::from(offset), span);
                (scratch, 0)
            }
        }
    }

    fn emit_mask_width(&mut self, reg: u8, width: IntWidth, span: Span) {
        match width {
            IntWidth::I8 => {
                let mut b = Vec::new();
                if reg >= 4 {
                    b.push(rex_byte(false, reg, 0, reg));
                }
                b.extend_from_slice(&[0x0F, 0xB6, 0xC0 | ((reg & 7) << 3) | (reg & 7)]);
                self.code.push(b, span);
            }
            IntWidth::I16 => {
                let mut b = Vec::new();
                push_opt_rex(&mut b, false, reg, 0, reg);
                b.extend_from_slice(&[0x0F, 0xB7, 0xC0 | ((reg & 7) << 3) | (reg & 7)]);
                self.code.push(b, span);
            }
            IntWidth::I32 | IntWidth::I64 => {}
        }
    }

    fn emit_sext_reg(&mut self, dst: u8, src: u8, from: IntWidth, is64: bool, span: Span) {
        let mut b = Vec::new();
        match from {
            IntWidth::I8 => {
                if is64 || dst >= 8 || src >= 4 {
                    b.push(rex_byte(is64, dst, 0, src));
                }
                b.extend_from_slice(&[0x0F, 0xBE, 0xC0 | ((dst & 7) << 3) | (src & 7)]);
            }
            IntWidth::I16 => {
                push_opt_rex(&mut b, is64, dst, 0, src);
                b.extend_from_slice(&[0x0F, 0xBF, 0xC0 | ((dst & 7) << 3) | (src & 7)]);
            }
            IntWidth::I32 | IntWidth::I64 => {
                b.push(rex_byte(true, dst, 0, src));
                b.extend_from_slice(&[0x63, 0xC0 | ((dst & 7) << 3) | (src & 7)]);
            }
        }
        self.code.push(b, span);
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR instructions to x86-64 machine code"
    )]
    fn emit_inst(&mut self, kind: &LirInstKind, span: Span) -> Result<()> {
        match kind {
            LirInstKind::ConstInt { dst, value } => {
                let w = self
                    .func
                    .vreg(*dst)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I64);
                let d = self.dst_reg(*dst, R10);
                self.emit_mov_imm64(d, w.trunc(*value), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat32 { dst, bits } => {
                self.emit_mov_imm64(R10, u64::from(*bits), span);
                let d = self.dst_reg(*dst, self.fip0);
                let mut b = vec![0x66];
                push_opt_rex(&mut b, false, d, 0, R10);
                b.extend_from_slice(&[0x0F, 0x6E, 0xC0 | ((d & 7) << 3) | (R10 & 7)]);
                self.code.push(b, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat64 { dst, bits } => {
                self.emit_mov_imm64(R10, *bits, span);
                let d = self.dst_reg(*dst, self.fip0);
                let b = vec![
                    0x66,
                    rex_byte(true, d, 0, R10),
                    0x0F,
                    0x6E,
                    0xC0 | ((d & 7) << 3) | (R10 & 7),
                ];
                self.code.push(b, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FrameAddr { dst, slot } => {
                let d = self.dst_reg(*dst, R10);
                self.emit_lea_mem(d, RBP, self.slot_fp_off(*slot), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::GlobalAddr { dst, global } => {
                let d = self.dst_reg(*dst, R10);
                self.emit_global_addr(d, *global, 0, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FuncAddr { dst, func } => {
                let d = self.dst_reg(*dst, R10);
                self.emit_lea_rip(d, LirSymbolRef::Func(*func), 0, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Move { dst, src } => {
                let scratch = if self.func.vreg(*src).class == RegClass::Gpr {
                    R10
                } else {
                    self.fip0
                };
                let s = self.load_vreg(*src, scratch, span);
                self.store_vreg_from_phys(*dst, s, span);
            }
            LirInstKind::ParallelCopy(_) => {
                return Err(Error::Codegen(
                    "unlowered parallel_copy in x86_64 isel".to_string(),
                ));
            }
            LirInstKind::IntBin {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, R10, span);
                let r = self.load_vreg(*rhs, R11, span);
                let is64 = *width == IntWidth::I64;
                // Compute in R10 (preserving all live allocated regs when dst aliases rhs!).
                self.emit_mov_gpr64(R10, l, span);
                self.emit_mov_gpr64(R11, r, span);
                match op {
                    IntBinOp::Add
                    | IntBinOp::Sub
                    | IntBinOp::And
                    | IntBinOp::Or
                    | IntBinOp::Xor => {
                        let opc = match op {
                            IntBinOp::Add => 0x01,
                            IntBinOp::Sub => 0x29,
                            IntBinOp::And => 0x21,
                            IntBinOp::Or => 0x09,
                            _ => 0x31,
                        };
                        let rex = rex_byte(is64, R11, 0, R10);
                        self.code
                            .push(vec![rex, opc, 0xC0 | ((R11 & 7) << 3) | (R10 & 7)], span);
                    }
                    IntBinOp::Mul => {
                        let rex = rex_byte(is64, R10, 0, R11);
                        self.code.push(
                            vec![rex, 0x0F, 0xAF, 0xC0 | ((R10 & 7) << 3) | (R11 & 7)],
                            span,
                        );
                    }
                    IntBinOp::Shl | IntBinOp::LShr | IntBinOp::AShr => {
                        if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            if *op == IntBinOp::AShr {
                                self.emit_sext_reg(R10, R10, *width, false, span);
                            } else {
                                self.emit_mask_width(R10, *width, span);
                            }
                            let mask = u32::from(width.bits() - 1);
                            let mut b = vec![rex_byte(false, 0, 0, R11), 0x83, 0xE0 | (R11 & 7)];
                            #[expect(clippy::cast_possible_truncation, reason = "mask <= 15")]
                            b.push(mask as u8);
                            self.code.push(b, span);
                        }
                        // Save RCX on stack, mov rcx, r11, shift r10 by cl, pop rcx.
                        self.code.push(vec![0x51], span); // push rcx
                        self.emit_mov_gpr64(RCX, R11, span);
                        let ext = match op {
                            IntBinOp::Shl => 4,
                            IntBinOp::LShr => 5,
                            _ => 7,
                        };
                        let rex = rex_byte(is64, 0, 0, R10);
                        self.code
                            .push(vec![rex, 0xD3, 0xC0 | (ext << 3) | (R10 & 7)], span);
                        self.code.push(vec![0x59], span); // pop rcx
                    }
                    IntBinOp::SDiv | IntBinOp::UDiv | IntBinOp::SRem | IntBinOp::URem => {
                        let signed = matches!(op, IntBinOp::SDiv | IntBinOp::SRem);
                        if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            if signed {
                                self.emit_sext_reg(R10, R10, *width, false, span);
                                self.emit_sext_reg(R11, R11, *width, false, span);
                            } else {
                                self.emit_mask_width(R10, *width, span);
                                self.emit_mask_width(R11, *width, span);
                            }
                        }
                        // Preserve RAX and RDX around idiv/div.
                        self.code.push(vec![0x50], span); // push rax
                        self.code.push(vec![0x52], span); // push rdx
                        self.emit_mov_gpr64(RAX, R10, span);
                        if signed {
                            if is64 {
                                self.code.push(vec![0x48, 0x99], span); // cqo
                            } else {
                                self.code.push(vec![0x99], span); // cdq
                            }
                        } else {
                            self.code.push(vec![0x31, 0xD2], span); // xor edx, edx
                        }
                        let ext = if signed { 7 } else { 6 };
                        let rex = rex_byte(is64, 0, 0, R11);
                        self.code
                            .push(vec![rex, 0xF7, 0xC0 | (ext << 3) | (R11 & 7)], span);
                        if matches!(op, IntBinOp::SDiv | IntBinOp::UDiv) {
                            self.emit_mov_gpr64(R10, RAX, span);
                        } else {
                            self.emit_mov_gpr64(R10, RDX, span);
                        }
                        self.code.push(vec![0x5A], span); // pop rdx
                        self.code.push(vec![0x58], span); // pop rax
                    }
                }
                self.emit_mask_width(R10, *width, span);
                self.store_vreg_from_phys(*dst, R10, span);
            }
            LirInstKind::IntUnary {
                op,
                width,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, R10, span);
                let is64 = *width == IntWidth::I64;
                self.emit_mov_gpr64(R10, s, span);
                match op {
                    IntUnOp::Neg => {
                        self.code.push(
                            vec![rex_byte(is64, 0, 0, R10), 0xF7, 0xD8 | (R10 & 7)],
                            span,
                        );
                    }
                    IntUnOp::Not => {
                        self.code.push(
                            vec![rex_byte(is64, 0, 0, R10), 0xF7, 0xD0 | (R10 & 7)],
                            span,
                        );
                    }
                    IntUnOp::Bswap => match width {
                        IntWidth::I8 => {}
                        IntWidth::I16 => {
                            // rol r10w, 8 -> 66 41 c1 c2 08
                            self.code.push(vec![0x66, 0x41, 0xC1, 0xC2, 0x08], span);
                        }
                        IntWidth::I32 => {
                            self.code.push(vec![0x41, 0x0F, 0xCA], span); // bswap r10d
                        }
                        IntWidth::I64 => {
                            self.code.push(vec![0x49, 0x0F, 0xCA], span); // bswap r10
                        }
                    },
                    IntUnOp::Clz => {
                        // Baseline x86-64-v1: `test r10, r10; jz zero; bsr r10, r10; xor r10d, w-1; jmp done; zero: mov r10, w`
                        self.emit_mask_width(R10, *width, span);
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, R10), 0x85, 0xD2], span);
                        let jz_idx = self.code.push(vec![0x74, 0], span);
                        let after_jz = self.code.byte_offset;
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, R10), 0x0F, 0xBD, 0xD2], span);
                        self.code
                            .push(vec![0x41, 0x83, 0xF2, width.bits() - 1], span);
                        let jmp_idx = self.code.push(vec![0xEB, 0], span);
                        let zero_off = self.code.byte_offset;
                        self.emit_mov_imm64(R10, u64::from(width.bits()), span);
                        let done_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "short local branches and indices were just pushed"
                        )]
                        {
                            self.code.insts[jz_idx].bytes[1] = (zero_off - after_jz) as u8;
                            self.code.insts[jmp_idx].bytes[1] = (done_off - zero_off) as u8;
                        }
                    }
                    IntUnOp::Ctz => {
                        // Baseline x86-64-v1: `test r10, r10; jz zero; bsf r10, r10; jmp done; zero: mov r10, w`
                        self.emit_mask_width(R10, *width, span);
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, R10), 0x85, 0xD2], span);
                        let jz_idx = self.code.push(vec![0x74, 0], span);
                        let after_jz = self.code.byte_offset;
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, R10), 0x0F, 0xBC, 0xD2], span);
                        let jmp_idx = self.code.push(vec![0xEB, 0], span);
                        let zero_off = self.code.byte_offset;
                        self.emit_mov_imm64(R10, u64::from(width.bits()), span);
                        let done_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "short local branches and indices were just pushed"
                        )]
                        {
                            self.code.insts[jz_idx].bytes[1] = (zero_off - after_jz) as u8;
                            self.code.insts[jmp_idx].bytes[1] = (done_off - zero_off) as u8;
                        }
                    }
                    IntUnOp::Popcnt => {
                        // Baseline x86-64-v1 bit-count loop (avoids SSE4.2/POPCNT `#UD` on v1 CPUs):
                        // `xor r11d, r11d; loop: test r10, r10; jz done; shr r10, 1; adc r11d, 0; jmp loop; done: mov r10, r11`
                        self.emit_mask_width(R10, *width, span);
                        self.code.push(vec![0x45, 0x31, 0xDB], span); // xor r11d, r11d
                        let loop_off = self.code.byte_offset;
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, R10), 0x85, 0xD2], span);
                        let jz_idx = self.code.push(vec![0x74, 0], span);
                        let after_jz = self.code.byte_offset;
                        self.code
                            .push(vec![rex_byte(is64, 0, 0, R10), 0xD1, 0xEA], span); // shr r10, 1
                        self.code.push(vec![0x41, 0x83, 0xD3, 0x00], span); // adc r11d, 0
                        let back_ip = self.code.byte_offset + 2;
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "short negative loop displacement"
                        )]
                        let rel_back = loop_off.wrapping_sub(back_ip) as u8;
                        self.code.push(vec![0xEB, rel_back], span); // jmp loop
                        let done_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "short forward jz displacement and index was just pushed"
                        )]
                        {
                            self.code.insts[jz_idx].bytes[1] = (done_off - after_jz) as u8;
                        }
                        self.emit_mov_gpr64(R10, R11, span);
                    }
                    IntUnOp::BitReverse => {
                        // Clean loop reversing `width.bits()` bits from R10 into R11 using RCX.
                        self.code.push(vec![0x51], span); // push rcx
                        self.emit_mov_imm64(R11, 0, span);
                        self.emit_mov_imm64(RCX, u64::from(width.bits()), span);
                        // loop: add r11, r11; shr r10, 1; adc r11, 0; dec rcx; jnz loop
                        let loop_start = self.code.byte_offset;
                        self.code.push(vec![0x4D, 0x01, 0xDB], span); // add r11, r11
                        self.code.push(vec![0x49, 0xD1, 0xEA], span); // shr r10, 1
                        self.code.push(vec![0x49, 0x83, 0xD3, 0x00], span); // adc r11, 0
                        self.code.push(vec![0x48, 0xFF, 0xC9], span); // dec rcx
                        let next_ip = self.code.byte_offset + 2;
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "small short backward branch"
                        )]
                        let rel8 = loop_start.wrapping_sub(next_ip) as u8;
                        self.code.push(vec![0x75, rel8], span); // jnz rel8
                        self.emit_mov_gpr64(R10, R11, span);
                        self.code.push(vec![0x59], span); // pop rcx
                    }
                }
                self.emit_mask_width(R10, *width, span);
                self.store_vreg_from_phys(*dst, R10, span);
            }
            LirInstKind::FloatBin {
                op,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let is64 = *fk == LirFloatKind::F64;
                let l = self.load_vreg(*lhs, self.fip0, span);
                let r = self.load_vreg(*rhs, self.fip1, span);
                self.emit_mov_fpr(self.fip0, l, is64, span);
                if matches!(op, FloatBinOp::FMin | FloatBinOp::FMax) {
                    self.emit_mov_fpr(self.fip1, r, is64, span);
                    self.emit_fminmax(is64, *op == FloatBinOp::FMax, span);
                } else {
                    let opc = match op {
                        FloatBinOp::FAdd => 0x58,
                        FloatBinOp::FSub => 0x5C,
                        FloatBinOp::FMul => 0x59,
                        _ => 0x5E, // FDiv
                    };
                    let mut b = vec![if is64 { 0xF2 } else { 0xF3 }];
                    push_opt_rex(&mut b, false, self.fip0, 0, r);
                    b.extend_from_slice(&[0x0F, opc, 0xC0 | ((self.fip0 & 7) << 3) | (r & 7)]);
                    self.code.push(b, span);
                }
                self.store_vreg_from_phys(*dst, self.fip0, span);
            }
            LirInstKind::FloatUnary {
                op,
                kind: fk,
                dst,
                src,
            } => {
                let is64 = *fk == LirFloatKind::F64;
                let s = self.load_vreg(*src, self.fip0, span);
                match op {
                    FloatUnOp::FSqrt => {
                        let d = self.dst_reg(*dst, self.fip0);
                        let mut b = vec![if is64 { 0xF2 } else { 0xF3 }];
                        push_opt_rex(&mut b, false, d, 0, s);
                        b.extend_from_slice(&[0x0F, 0x51, 0xC0 | ((d & 7) << 3) | (s & 7)]);
                        self.code.push(b, span);
                        self.commit_dst(*dst, d, span);
                    }
                    FloatUnOp::FNeg | FloatUnOp::FAbs => {
                        // Flip or clear sign bit via GPR R10.
                        let mut gpr_move = vec![0x66];
                        push_opt_rex(&mut gpr_move, is64, s, 0, R10);
                        gpr_move.extend_from_slice(&[
                            0x0F,
                            0x7E,
                            0xC0 | ((s & 7) << 3) | (R10 & 7),
                        ]);
                        self.code.push(gpr_move, span);
                        let mask = match (op, is64) {
                            (FloatUnOp::FNeg, true) => 0x8000_0000_0000_0000_u64,
                            (FloatUnOp::FNeg, false) => 0x8000_0000_u64,
                            (FloatUnOp::FAbs, true) => 0x7fff_ffff_ffff_ffff_u64,
                            _ => 0x7fff_ffff_u64,
                        };
                        self.emit_mov_imm64(R11, mask, span);
                        let opc = if *op == FloatUnOp::FNeg { 0x31 } else { 0x21 };
                        self.code.push(
                            vec![
                                rex_byte(is64, R11, 0, R10),
                                opc,
                                0xC0 | ((R11 & 7) << 3) | (R10 & 7),
                            ],
                            span,
                        );
                        let d = self.dst_reg(*dst, self.fip0);
                        let mut fpr_move = vec![0x66];
                        push_opt_rex(&mut fpr_move, is64, d, 0, R10);
                        fpr_move.extend_from_slice(&[
                            0x0F,
                            0x6E,
                            0xC0 | ((d & 7) << 3) | (R10 & 7),
                        ]);
                        self.code.push(fpr_move, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::IntCmp {
                pred,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, R10, span);
                let r = self.load_vreg(*rhs, R11, span);
                let is64 = *width == IntWidth::I64;
                self.emit_mov_gpr64(R10, l, span);
                self.emit_mov_gpr64(R11, r, span);
                let signed = matches!(
                    pred,
                    IntPred::SLt | IntPred::SLe | IntPred::SGt | IntPred::SGe
                );
                if matches!(width, IntWidth::I8 | IntWidth::I16) {
                    if signed {
                        self.emit_sext_reg(R10, R10, *width, false, span);
                        self.emit_sext_reg(R11, R11, *width, false, span);
                    } else {
                        self.emit_mask_width(R10, *width, span);
                        self.emit_mask_width(R11, *width, span);
                    }
                }
                // cmp r10, r11
                self.code.push(
                    vec![
                        rex_byte(is64, R11, 0, R10),
                        0x39,
                        0xC0 | ((R11 & 7) << 3) | (R10 & 7),
                    ],
                    span,
                );
                let cc = x64_int_cc(*pred);
                // setcc r10b; movzx r10d, r10b
                self.code.push(vec![0x41, 0x0F, 0x90 | cc, 0xC2], span);
                self.emit_mask_width(R10, IntWidth::I8, span);
                self.store_vreg_from_phys(*dst, R10, span);
            }
            LirInstKind::FloatCmp {
                pred,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let is64 = *fk == LirFloatKind::F64;
                let l = self.load_vreg(*lhs, self.fip0, span);
                let r = self.load_vreg(*rhs, self.fip1, span);
                self.emit_ucomis(l, r, is64, span);
                self.emit_x64_fcmp_result(*pred, span);
                self.store_vreg_from_phys(*dst, R10, span);
            }
            LirInstKind::Select {
                dst,
                cond,
                then_val,
                else_val,
            } => {
                let c = self.load_vreg(*cond, R10, span);
                // test cl, cl -> test reg8, reg8
                let mut tb = Vec::new();
                if c >= 4 {
                    tb.push(rex_byte(false, c, 0, c));
                }
                tb.extend_from_slice(&[0x84, 0xC0 | ((c & 7) << 3) | (c & 7)]);
                self.code.push(tb, span);
                match self.func.vreg(*dst).class {
                    RegClass::Gpr => {
                        let tv = self.load_vreg(*then_val, R10, span);
                        let ev = self.load_vreg(*else_val, R11, span);
                        self.emit_mov_gpr64(R10, tv, span);
                        // cmove r10, ev (select ev when cond == 0)
                        self.code.push(
                            vec![
                                rex_byte(true, R10, 0, ev),
                                0x0F,
                                0x44,
                                0xC0 | ((R10 & 7) << 3) | (ev & 7),
                            ],
                            span,
                        );
                        self.store_vreg_from_phys(*dst, R10, span);
                    }
                    RegClass::Fpr => {
                        let is64 = self.func.vreg(*dst).ty == LirType::F64;
                        let tv = self.load_vreg(*then_val, self.fip0, span);
                        let ev = self.load_vreg(*else_val, self.fip1, span);
                        self.emit_mov_fpr(self.fip0, tv, is64, span);
                        // jne +skip (if cond != 0, keep tv; else copy ev)
                        let jnz_idx = self.code.push(vec![0x75, 0], span);
                        let after_jnz = self.code.byte_offset;
                        self.emit_mov_fpr(self.fip0, ev, is64, span);
                        let skip = self.code.byte_offset - after_jnz;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "single movss/movsd skip <= 6 bytes and jnz_idx was just pushed"
                        )]
                        {
                            self.code.insts[jnz_idx].bytes[1] = skip as u8;
                        }
                        self.store_vreg_from_phys(*dst, self.fip0, span);
                    }
                }
            }
            LirInstKind::IntExtend {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, R10, span);
                let d = self.dst_reg(*dst, R10);
                let is64 = *to == IntWidth::I64;
                if *signed {
                    self.emit_sext_reg(d, s, *from, is64, span);
                    if *to == IntWidth::I16 {
                        self.emit_mask_width(d, IntWidth::I16, span);
                    }
                } else {
                    match from {
                        IntWidth::I8 => {
                            let mut b = Vec::new();
                            if d >= 8 || s >= 4 {
                                b.push(rex_byte(false, d, 0, s));
                            }
                            b.extend_from_slice(&[0x0F, 0xB6, 0xC0 | ((d & 7) << 3) | (s & 7)]);
                            self.code.push(b, span);
                        }
                        IntWidth::I16 => {
                            let mut b = Vec::new();
                            push_opt_rex(&mut b, false, d, 0, s);
                            b.extend_from_slice(&[0x0F, 0xB7, 0xC0 | ((d & 7) << 3) | (s & 7)]);
                            self.code.push(b, span);
                        }
                        IntWidth::I32 | IntWidth::I64 => {
                            // mov d32, s32 zero-extends to 64 bits
                            let mut b = Vec::new();
                            push_opt_rex(&mut b, false, s, 0, d);
                            b.extend_from_slice(&[0x89, 0xC0 | ((s & 7) << 3) | (d & 7)]);
                            self.code.push(b, span);
                        }
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntTrunc { to, dst, src, .. } => {
                let s = self.load_vreg(*src, R10, span);
                let d = self.dst_reg(*dst, R10);
                self.emit_mov_gpr64(d, s, span);
                if *to == IntWidth::I32 {
                    let mut b = Vec::new();
                    push_opt_rex(&mut b, false, d, 0, d);
                    b.extend_from_slice(&[0x89, 0xC0 | ((d & 7) << 3) | (d & 7)]);
                    self.code.push(b, span);
                } else {
                    self.emit_mask_width(d, *to, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCast { from, dst, src, .. } => {
                let s = self.load_vreg(*src, self.fip0, span);
                let d = self.dst_reg(*dst, self.fip0);
                let prefix = if *from == LirFloatKind::F32 {
                    0xF3
                } else {
                    0xF2
                };
                let mut b = vec![prefix];
                push_opt_rex(&mut b, false, d, 0, s);
                b.extend_from_slice(&[0x0F, 0x5A, 0xC0 | ((d & 7) << 3) | (s & 7)]);
                self.code.push(b, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntToFloat {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, R10, span);
                let d = self.dst_reg(*dst, self.fip0);
                let is_f64 = *to == LirFloatKind::F64;
                let prefix = if is_f64 { 0xF2 } else { 0xF3 };
                self.emit_mov_gpr64(R10, s, span);
                if *signed {
                    if matches!(from, IntWidth::I8 | IntWidth::I16) {
                        self.emit_sext_reg(R10, R10, *from, true, span);
                    }
                    let is64 = *from != IntWidth::I32;
                    let mut b = vec![prefix];
                    push_opt_rex(&mut b, is64, d, 0, R10);
                    b.extend_from_slice(&[0x0F, 0x2A, 0xC0 | ((d & 7) << 3) | (R10 & 7)]);
                    self.code.push(b, span);
                } else if *from != IntWidth::I64 {
                    self.emit_mask_width(R10, *from, span);
                    if *from == IntWidth::I32 {
                        // Zero-extend 32 -> 64 then cvtsi2s* r64
                        self.code.push(vec![0x45, 0x89, 0xD2], span);
                    }
                    let mut b = vec![prefix, rex_byte(true, d, 0, R10)];
                    b.extend_from_slice(&[0x0F, 0x2A, 0xC0 | ((d & 7) << 3) | (R10 & 7)]);
                    self.code.push(b, span);
                } else {
                    // Unsigned 64-bit -> float: halve with sticky bit when high bit set.
                    self.code.push(vec![0x4D, 0x85, 0xD2], span); // test r10, r10
                    let jns_idx = self.code.push(vec![0x79, 0], span);
                    let after_jns = self.code.byte_offset;
                    self.emit_mov_gpr64(R11, R10, span);
                    self.code.push(vec![0x49, 0xD1, 0xEA], span); // shr r10, 1
                    self.code.push(vec![0x41, 0x83, 0xE3, 0x01], span); // and r11d, 1
                    self.code.push(vec![0x4D, 0x09, 0xDA], span); // or r10, r11
                    let mut b = vec![prefix, rex_byte(true, d, 0, R10)];
                    b.extend_from_slice(&[0x0F, 0x2A, 0xC0 | ((d & 7) << 3) | (R10 & 7)]);
                    self.code.push(b, span);
                    let mut addb = vec![prefix];
                    push_opt_rex(&mut addb, false, d, 0, d);
                    addb.extend_from_slice(&[0x0F, 0x58, 0xC0 | ((d & 7) << 3) | (d & 7)]);
                    self.code.push(addb, span);
                    let jmp_idx = self.code.push(vec![0xEB, 0], span);
                    let neg_end = self.code.byte_offset;
                    let mut posb = vec![prefix, rex_byte(true, d, 0, R10)];
                    posb.extend_from_slice(&[0x0F, 0x2A, 0xC0 | ((d & 7) << 3) | (R10 & 7)]);
                    self.code.push(posb, span);
                    let done_off = self.code.byte_offset;
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::indexing_slicing,
                        reason = "local short jumps <= 32 bytes and indices were just pushed"
                    )]
                    {
                        self.code.insts[jns_idx].bytes[1] = (neg_end - after_jns) as u8;
                        self.code.insts[jmp_idx].bytes[1] = (done_off - neg_end) as u8;
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatToInt {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, self.fip0, span);
                let d = self.dst_reg(*dst, R10);
                let is_f64 = *from == LirFloatKind::F64;
                let prefix = if is_f64 { 0xF2 } else { 0xF3 };
                if *signed || *to != IntWidth::I64 {
                    // For signed conversions, use 64-bit destination iff `to == I64`.
                    // For unsigned `u8`/`u16`/`u32`, a 64-bit signed `cvtt*2si` fits the entire
                    // `[0, 2^32 - 1]` range without overflowing `2^31`.
                    let is64 = !*signed || *to == IntWidth::I64;
                    let mut b = vec![prefix];
                    push_opt_rex(&mut b, is64, d, 0, s);
                    b.extend_from_slice(&[0x0F, 0x2C, 0xC0 | ((d & 7) << 3) | (s & 7)]);
                    self.code.push(b, span);
                    self.emit_mask_width(d, *to, span);
                } else {
                    // Unsigned float -> u64: compare against 2^63; if >= 2^63, subtract 2^63,
                    // convert as signed i64, then toggle bit 63.
                    if is_f64 {
                        self.emit_mov_imm64(R11, 0x43E0_0000_0000_0000, span); // 2.0^63 (f64)
                    } else {
                        self.emit_mov_imm64(R11, 0x5F00_0000, span); // 2.0^63 (f32)
                    }
                    let mut mv = vec![0x66, rex_byte(is_f64, self.fip1, 0, R11)];
                    mv.extend_from_slice(&[0x0F, 0x6E, 0xC0 | ((self.fip1 & 7) << 3) | (R11 & 7)]);
                    self.code.push(mv, span);
                    // ucomiss / ucomisd s, fip1
                    let mut cmpb = Vec::new();
                    if is_f64 {
                        cmpb.push(0x66);
                    }
                    push_opt_rex(&mut cmpb, false, s, 0, self.fip1);
                    cmpb.extend_from_slice(&[0x0F, 0x2E, 0xC0 | ((s & 7) << 3) | (self.fip1 & 7)]);
                    self.code.push(cmpb, span);
                    let jae_idx = self.code.push(vec![0x73, 0], span); // jae big
                    let after_jae = self.code.byte_offset;
                    // Small path (< 2^63): cvtt*2si r64(d), s
                    let mut sm = vec![prefix, rex_byte(true, d, 0, s)];
                    sm.extend_from_slice(&[0x0F, 0x2C, 0xC0 | ((d & 7) << 3) | (s & 7)]);
                    self.code.push(sm, span);
                    let jmp_idx = self.code.push(vec![0xEB, 0], span); // jmp done
                    let big_off = self.code.byte_offset;
                    // Big path (>= 2^63): fip0 = s - 2^63; cvtt*2si d, fip0; xor d, 1<<63
                    self.emit_mov_fpr(self.fip0, s, is_f64, span);
                    let mut subb = vec![prefix];
                    push_opt_rex(&mut subb, false, self.fip0, 0, self.fip1);
                    subb.extend_from_slice(&[
                        0x0F,
                        0x5C,
                        0xC0 | ((self.fip0 & 7) << 3) | (self.fip1 & 7),
                    ]);
                    self.code.push(subb, span);
                    let mut bg = vec![prefix, rex_byte(true, d, 0, self.fip0)];
                    bg.extend_from_slice(&[0x0F, 0x2C, 0xC0 | ((d & 7) << 3) | (self.fip0 & 7)]);
                    self.code.push(bg, span);
                    self.emit_mov_imm64(R11, 0x8000_0000_0000_0000, span);
                    self.code.push(
                        vec![
                            rex_byte(true, R11, 0, d),
                            0x31,
                            0xC0 | ((R11 & 7) << 3) | (d & 7),
                        ],
                        span,
                    );
                    let done_off = self.code.byte_offset;
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::indexing_slicing,
                        reason = "short local branches <= 64 bytes and indices were just pushed"
                    )]
                    {
                        self.code.insts[jae_idx].bytes[1] = (big_off - after_jae) as u8;
                        self.code.insts[jmp_idx].bytes[1] = (done_off - big_off) as u8;
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::BitCast { dst, src } => {
                let st = self.func.vreg(*src).ty;
                let dt = self.func.vreg(*dst).ty;
                match (st.reg_class(), dt.reg_class()) {
                    (RegClass::Gpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, R10, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                    (RegClass::Fpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, self.fip0, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                    (RegClass::Gpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, R10, span);
                        let d = self.dst_reg(*dst, self.fip0);
                        self.emit_mov_gpr_to_fpr(d, s, dt == LirType::F64, span);
                        self.commit_dst(*dst, d, span);
                    }
                    (RegClass::Fpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, self.fip0, span);
                        let d = self.dst_reg(*dst, R10);
                        self.emit_mov_fpr_to_gpr(d, s, st == LirType::F64, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::PtrAdd { dst, base, offset } => {
                let b = self.load_vreg(*base, R10, span);
                let o = self.load_vreg(*offset, R11, span);
                self.emit_mov_gpr64(R10, b, span);
                self.code.push(
                    vec![
                        rex_byte(true, o, 0, R10),
                        0x01,
                        0xC0 | ((o & 7) << 3) | (R10 & 7),
                    ],
                    span,
                );
                self.store_vreg_from_phys(*dst, R10, span);
            }
            LirInstKind::PtrAddImm { dst, base, offset } => {
                let b = self.load_vreg(*base, R10, span);
                let d = self.dst_reg(*dst, R10);
                if let Ok(disp32) = i32::try_from(*offset) {
                    self.emit_lea_mem(d, b, disp32, span);
                } else {
                    self.emit_mov_gpr64(R10, b, span);
                    #[expect(clippy::cast_sign_loss, reason = "two's-complement bit pattern")]
                    self.emit_mov_imm64(R11, *offset as u64, span);
                    self.code.push(vec![0x4D, 0x01, 0xDA], span); // add r10, r11
                    self.emit_mov_gpr64(d, R10, span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Load {
                dst, addr, size, ..
            } => {
                let (base, off) = self.resolve_addr(*addr, R10, span);
                match self.func.vreg(*dst).class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, R10);
                        self.emit_load_gpr_mem(d, base, off, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, self.fip0);
                        self.emit_load_fpr_mem(d, base, off, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::Store {
                addr, val, size, ..
            } => {
                let (base, off) = self.resolve_addr(*addr, R11, span);
                match self.func.vreg(*val).class {
                    RegClass::Gpr => {
                        let v = self.load_vreg(*val, R10, span);
                        self.emit_store_gpr_mem(v, base, off, *size, span);
                    }
                    RegClass::Fpr => {
                        let v = self.load_vreg(*val, self.fip0, span);
                        self.emit_store_fpr_mem(v, base, off, *size, span);
                    }
                }
            }
            LirInstKind::MemCopy { dst, src, len, .. } => {
                self.emit_rep_movsb(*dst, *src, *len, false, span);
            }
            LirInstKind::MemMove { dst, src, len, .. } => {
                self.emit_rep_movsb(*dst, *src, *len, true, span);
            }
            LirInstKind::MemSet { dst, byte, len, .. } => {
                self.code.push(vec![0x57], span); // push rdi
                self.code.push(vec![0x50], span); // push rax
                self.code.push(vec![0x51], span); // push rcx
                let d = self.load_vreg(*dst, R10, span);
                self.emit_mov_gpr64(R10, d, span);
                let b = self.load_vreg(*byte, R11, span);
                self.emit_mov_gpr64(R11, b, span);
                let l = self.load_vreg(*len, RCX, span);
                self.emit_mov_gpr64(RCX, l, span);
                self.emit_mov_gpr64(7, R10, span); // rdi
                self.emit_mov_gpr64(RAX, R11, span);
                self.code.push(vec![0xF3, 0xAA], span); // rep stosb
                self.code.push(vec![0x59], span); // pop rcx
                self.code.push(vec![0x58], span); // pop rax
                self.code.push(vec![0x5F], span); // pop rdi
            }
            LirInstKind::DynAlloca { dst, bytes, align } => {
                let n = self.load_vreg(*bytes, R10, span);
                let align_mask = !u64::from((*align).max(16) - 1);
                self.emit_mov_gpr64(R10, n, span);
                self.code.push(vec![0x4C, 0x29, 0xD4], span); // sub rsp, r10
                self.emit_mov_imm64(R11, align_mask, span);
                self.code.push(vec![0x4C, 0x21, 0xDC], span); // and rsp, r11
                let d = self.dst_reg(*dst, R10);
                self.emit_mov_gpr64(d, RSP, span);
                self.commit_dst(*dst, d, span);
                // Preserve outgoing call-argument / Win64 shadow-space reservation below the
                // allocated buffer while keeping RSP 16-byte aligned.
                let outgoing = align_up_u32(self.func.frame.outgoing_arg_size, 16)
                    .unwrap_or(self.func.frame.outgoing_arg_size);
                if outgoing > 0 {
                    let mut b = vec![0x48, 0x81, 0xEC]; // sub rsp, imm32
                    b.extend_from_slice(&outgoing.to_le_bytes());
                    self.code.push(b, span);
                }
            }
            LirInstKind::StackSave { dst } => {
                let d = self.dst_reg(*dst, R10);
                self.emit_mov_gpr64(d, RSP, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::StackRestore { ptr } => {
                let p = self.load_vreg(*ptr, R10, span);
                self.emit_mov_gpr64(RSP, p, span);
            }
            LirInstKind::AtomicLoad { dst, ptr, size, .. } => {
                let p = self.load_vreg(*ptr, R10, span);
                self.emit_load_gpr_mem(R10, p, 0, *size, span);
                self.store_vreg_from_gpr(*dst, R10, span);
            }
            LirInstKind::AtomicStore { ptr, val, size, .. } => {
                let p = self.load_vreg(*ptr, R11, span);
                let v = self.load_vreg_as_gpr(*val, R10, span);
                self.emit_store_gpr_mem(v, p, 0, *size, span);
                self.code.push(vec![0x0F, 0xAE, 0xF0], span); // mfence
            }
            LirInstKind::AtomicRmw {
                op,
                dst,
                ptr,
                val,
                size,
                ..
            } => {
                // Real hardware-atomic LOCK CMPXCHG loop preserving live RAX/RBX and avoiding
                // any aliasing between dst, ptr, val, and RAX.
                let p = self.load_vreg(*ptr, R11, span);
                self.emit_mov_gpr64(R11, p, span);
                let v = self.load_vreg(*val, R10, span);
                self.emit_mov_gpr64(R10, v, span);
                self.code.push(vec![0x50], span); // push rax
                self.code.push(vec![0x53], span); // push rbx (keeps RSP 16-byte aligned)
                let is64 = *size == MemSize::B8;
                match (op, size) {
                    (AtomicRmwOp::SMax | AtomicRmwOp::SMin, MemSize::B1) => {
                        self.code.push(vec![0x45, 0x0F, 0xBE, 0xD2], span); // movsx r10d, r10b
                    }
                    (AtomicRmwOp::SMax | AtomicRmwOp::SMin, MemSize::B2) => {
                        self.code.push(vec![0x45, 0x0F, 0xBF, 0xD2], span); // movsx r10d, r10w
                    }
                    (AtomicRmwOp::UMax | AtomicRmwOp::UMin, MemSize::B1) => {
                        self.code.push(vec![0x45, 0x0F, 0xB6, 0xD2], span); // movzx r10d, r10b
                    }
                    (AtomicRmwOp::UMax | AtomicRmwOp::UMin, MemSize::B2) => {
                        self.code.push(vec![0x45, 0x0F, 0xB7, 0xD2], span); // movzx r10d, r10w
                    }
                    _ => {}
                }
                self.emit_load_gpr_mem(RAX, R11, 0, *size, span);
                let loop_off = self.code.byte_offset;
                match op {
                    AtomicRmwOp::Xchg => self.emit_mov_gpr64(RBX, R10, span),
                    AtomicRmwOp::Add => {
                        self.emit_mov_gpr64(RBX, RAX, span);
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, RBX), 0x01, 0xD3], span);
                    }
                    AtomicRmwOp::Sub => {
                        self.emit_mov_gpr64(RBX, RAX, span);
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, RBX), 0x29, 0xD3], span);
                    }
                    AtomicRmwOp::And => {
                        self.emit_mov_gpr64(RBX, RAX, span);
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, RBX), 0x21, 0xD3], span);
                    }
                    AtomicRmwOp::Or => {
                        self.emit_mov_gpr64(RBX, RAX, span);
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, RBX), 0x09, 0xD3], span);
                    }
                    AtomicRmwOp::Xor => {
                        self.emit_mov_gpr64(RBX, RAX, span);
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, RBX), 0x31, 0xD3], span);
                    }
                    AtomicRmwOp::Nand => {
                        self.emit_mov_gpr64(RBX, RAX, span);
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, RBX), 0x21, 0xD3], span);
                        let mut nb = Vec::new();
                        push_opt_rex(&mut nb, is64, 0, 0, RBX);
                        nb.extend_from_slice(&[0xF7, 0xD3]);
                        self.code.push(nb, span);
                    }
                    AtomicRmwOp::SMax
                    | AtomicRmwOp::SMin
                    | AtomicRmwOp::UMax
                    | AtomicRmwOp::UMin => {
                        let signed = matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin);
                        match (signed, size) {
                            (true, MemSize::B1) => {
                                self.code.push(vec![0x0F, 0xBE, 0xD8], span); // movsx ebx, al
                            }
                            (true, MemSize::B2) => {
                                self.code.push(vec![0x0F, 0xBF, 0xD8], span); // movsx ebx, ax
                            }
                            (false, MemSize::B1) => {
                                self.code.push(vec![0x0F, 0xB6, 0xD8], span); // movzx ebx, al
                            }
                            (false, MemSize::B2) => {
                                self.code.push(vec![0x0F, 0xB7, 0xD8], span); // movzx ebx, ax
                            }
                            _ => self.emit_mov_gpr64(RBX, RAX, span),
                        }
                        // cmp rbx/ebx, r10/r10d (old - val)
                        self.code
                            .push(vec![rex_byte(is64, R10, 0, RBX), 0x39, 0xD3], span);
                        // Pick val (r10) when val beats old (rbx):
                        let cc = match op {
                            AtomicRmwOp::SMax => 0x4C, // cmovl (old <s val => val)
                            AtomicRmwOp::SMin => 0x4F, // cmovg (old >s val => val)
                            AtomicRmwOp::UMax => 0x42, // cmovb (old <u val => val)
                            _ => 0x47,                 // cmova (old >u val => val)
                        };
                        self.code
                            .push(vec![rex_byte(is64, RBX, 0, R10), 0x0F, cc, 0xDA], span);
                    }
                }
                let mut b = vec![0xF0]; // lock
                match size {
                    MemSize::B1 => {
                        b.push(rex_byte(false, RBX, 0, R11));
                        b.extend_from_slice(&[0x0F, 0xB0]);
                    }
                    MemSize::B2 => {
                        b.push(0x66);
                        b.push(rex_byte(false, RBX, 0, R11));
                        b.extend_from_slice(&[0x0F, 0xB1]);
                    }
                    MemSize::B4 => {
                        b.push(rex_byte(false, RBX, 0, R11));
                        b.extend_from_slice(&[0x0F, 0xB1]);
                    }
                    MemSize::B8 => {
                        b.push(rex_byte(true, RBX, 0, R11));
                        b.extend_from_slice(&[0x0F, 0xB1]);
                    }
                }
                push_modrm_mem(&mut b, RBX, R11, 0);
                self.code.push(b, span);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "short negative CAS retry displacement"
                )]
                let rel8 = loop_off.wrapping_sub(self.code.byte_offset + 2) as u8;
                self.code.push(vec![0x75, rel8], span); // jne loop
                self.emit_mov_gpr64(R10, RAX, span);
                match size {
                    MemSize::B1 => self.emit_mask_width(R10, IntWidth::I8, span),
                    MemSize::B2 => self.emit_mask_width(R10, IntWidth::I16, span),
                    MemSize::B4 => self.emit_mask_width(R10, IntWidth::I32, span),
                    MemSize::B8 => {}
                }
                self.code.push(vec![0x5B], span); // pop rbx
                self.code.push(vec![0x58], span); // pop rax
                self.store_vreg_from_phys(*dst, R10, span);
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
                // lock cmpxchg [r11], r10 with RAX = expected
                let p = self.load_vreg(*ptr, R11, span);
                self.emit_mov_gpr64(R11, p, span);
                let des = self.load_vreg_as_gpr(*desired, R10, span);
                self.emit_mov_gpr64(R10, des, span);
                self.code.push(vec![0x50], span); // push rax
                let exp = self.load_vreg_as_gpr(*expected, RAX, span);
                self.emit_mov_gpr64(RAX, exp, span);
                let mut b = vec![0xF0]; // lock
                match size {
                    MemSize::B1 => {
                        b.push(rex_byte(false, R10, 0, R11));
                        b.extend_from_slice(&[0x0F, 0xB0]);
                    }
                    MemSize::B2 => {
                        b.push(0x66);
                        b.push(rex_byte(false, R10, 0, R11));
                        b.extend_from_slice(&[0x0F, 0xB1]);
                    }
                    MemSize::B4 => {
                        b.push(rex_byte(false, R10, 0, R11));
                        b.extend_from_slice(&[0x0F, 0xB1]);
                    }
                    MemSize::B8 => {
                        b.push(rex_byte(true, R10, 0, R11));
                        b.extend_from_slice(&[0x0F, 0xB1]);
                    }
                }
                push_modrm_mem(&mut b, R10, R11, 0);
                self.code.push(b, span);
                // sete r11b; movzx r11d, r11b; mov r10, rax; mask r10; pop rax
                self.code.push(vec![0x41, 0x0F, 0x94, 0xC3], span);
                self.emit_mask_width(R11, IntWidth::I8, span);
                self.emit_mov_gpr64(R10, RAX, span);
                match size {
                    MemSize::B1 => self.emit_mask_width(R10, IntWidth::I8, span),
                    MemSize::B2 => self.emit_mask_width(R10, IntWidth::I16, span),
                    MemSize::B4 => self.emit_mask_width(R10, IntWidth::I32, span),
                    MemSize::B8 => {}
                }
                self.code.push(vec![0x58], span); // pop rax
                self.store_vreg_from_gpr(*old_dst, R10, span);
                self.store_vreg_from_phys(*ok_dst, R11, span);
            }
            LirInstKind::Fence { .. } => {
                self.code.push(vec![0x0F, 0xAE, 0xF0], span); // mfence
            }
            LirInstKind::Call {
                callee, args, rets, ..
            } => {
                match callee {
                    LirCallee::Direct(fid) => {
                        self.emit_call_args(args, span);
                        self.emit_sysv_variadic_al(args, span);
                        self.code.push_with_fixup(
                            vec![0xE8, 0, 0, 0, 0],
                            span,
                            EmittedFixup {
                                offset: 1,
                                width: 4,
                                target: LirSymbolRef::Func(*fid),
                                kind: RelocKind::PltRelative,
                                addend: -4,
                                pc_relative: None,
                            },
                        );
                    }
                    LirCallee::Indirect(ptr_v) => {
                        self.emit_call_stack_args(args, span);
                        let p = self.load_vreg(*ptr_v, R11, span);
                        self.emit_mov_gpr64(R11, p, span);
                        self.emit_call_reg_args(args, span);
                        self.emit_sysv_variadic_al(args, span);
                        self.code.push(vec![0x41, 0xFF, 0xD3], span); // call r11
                    }
                }
                self.code.record_call_site();
                let ret_items: Vec<(VReg, AbiLocation)> =
                    rets.iter().map(|r| (r.vreg, r.loc)).collect();
                self.materialize_abi_reg_inputs(&ret_items, span);
            }
            LirInstKind::Spill { slot, src } => {
                let off = self.slot_fp_off(*slot);
                let vdata = self.func.vreg(*src);
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(*src, R10, span);
                        self.emit_store_gpr_mem(s, RBP, off, vdata.ty.mem_size(), span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(*src, self.fip0, span);
                        self.emit_store_fpr_mem(s, RBP, off, vdata.ty.mem_size(), span);
                    }
                }
            }
            LirInstKind::Reload { dst, slot } => {
                let off = self.slot_fp_off(*slot);
                let vdata = self.func.vreg(*dst);
                match vdata.class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, R10);
                        self.emit_load_gpr_mem(d, RBP, off, vdata.ty.mem_size(), span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, self.fip0);
                        self.emit_load_fpr_mem(d, RBP, off, vdata.ty.mem_size(), span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
        }
        Ok(())
    }

    fn emit_x64_fcmp_result(&mut self, pred: FloatPred, span: Span) {
        // After ucomiss/ucomisd: ZF=1,PF=1,CF=1 if NaN; ZF=1,PF=0,CF=0 if ==; CF=1 if <; ZF=0,CF=0 if >.
        let set_r10 = |code: &mut CodeEmitter, cc: u8| {
            code.push(vec![0x41, 0x0F, 0x90 | cc, 0xC2], span);
        };
        let set_r11 = |code: &mut CodeEmitter, cc: u8| {
            code.push(vec![0x41, 0x0F, 0x90 | cc, 0xC3], span);
        };
        match pred {
            FloatPred::OEq => {
                set_r10(&mut self.code, 0x04); // sete
                set_r11(&mut self.code, 0x0B); // setnp
                self.code.push(vec![0x45, 0x20, 0xDA], span); // and r10b, r11b
            }
            FloatPred::ONe => {
                set_r10(&mut self.code, 0x05); // setne
                set_r11(&mut self.code, 0x0B); // setnp
                self.code.push(vec![0x45, 0x20, 0xDA], span);
            }
            FloatPred::OLt => {
                set_r10(&mut self.code, 0x02); // setb
                set_r11(&mut self.code, 0x0B); // setnp
                self.code.push(vec![0x45, 0x20, 0xDA], span);
            }
            FloatPred::OLe => {
                set_r10(&mut self.code, 0x06); // setbe
                set_r11(&mut self.code, 0x0B); // setnp
                self.code.push(vec![0x45, 0x20, 0xDA], span);
            }
            FloatPred::OGt => set_r10(&mut self.code, 0x07), // seta (CF=0 & ZF=0)
            FloatPred::OGe => set_r10(&mut self.code, 0x03), // setae (CF=0)
            FloatPred::UEq => set_r10(&mut self.code, 0x04), // sete (ZF=1 includes NaN)
            FloatPred::UNe => {
                set_r10(&mut self.code, 0x05); // setne
                set_r11(&mut self.code, 0x0A); // setp
                self.code.push(vec![0x45, 0x08, 0xDA], span); // or r10b, r11b
            }
            FloatPred::ULt => set_r10(&mut self.code, 0x02), // setb (CF=1 includes NaN)
            FloatPred::ULe => set_r10(&mut self.code, 0x06), // setbe
            FloatPred::UGt => {
                set_r10(&mut self.code, 0x07); // seta
                set_r11(&mut self.code, 0x0A); // setp
                self.code.push(vec![0x45, 0x08, 0xDA], span);
            }
            FloatPred::UGe => {
                set_r10(&mut self.code, 0x03); // setae
                set_r11(&mut self.code, 0x0A); // setp
                self.code.push(vec![0x45, 0x08, 0xDA], span);
            }
            FloatPred::Ord => set_r10(&mut self.code, 0x0B), // setnp
            FloatPred::Uno => set_r10(&mut self.code, 0x0A), // setp
        }
        self.emit_mask_width(R10, IntWidth::I8, span);
    }

    fn emit_rep_movsb(&mut self, dst: VReg, src: VReg, len: VReg, allow_overlap: bool, span: Span) {
        self.code.push(vec![0x57], span); // push rdi
        self.code.push(vec![0x56], span); // push rsi
        self.code.push(vec![0x51], span); // push rcx
        let d = self.load_vreg(dst, R10, span);
        self.emit_mov_gpr64(R10, d, span);
        let s = self.load_vreg(src, R11, span);
        self.emit_mov_gpr64(R11, s, span);
        let l = self.load_vreg(len, RCX, span);
        self.emit_mov_gpr64(RCX, l, span);
        self.emit_mov_gpr64(7, R10, span); // rdi
        self.emit_mov_gpr64(6, R11, span); // rsi
        if allow_overlap {
            // cmp rdi, rsi; jbe fwd; std; add rdi, rcx; dec rdi; add rsi, rcx; dec rsi; rep movsb; cld; jmp done
            self.code.push(vec![0x48, 0x39, 0xF7], span); // cmp rdi, rsi
            let jbe = self.code.push(vec![0x76, 0], span);
            let after_jbe = self.code.byte_offset;
            self.code.push(vec![0xFD], span); // std
            self.code.push(vec![0x48, 0x01, 0xCF], span); // add rdi, rcx
            self.code.push(vec![0x48, 0xFF, 0xCF], span); // dec rdi
            self.code.push(vec![0x48, 0x01, 0xCE], span); // add rsi, rcx
            self.code.push(vec![0x48, 0xFF, 0xCE], span); // dec rsi
            self.code.push(vec![0xF3, 0xA4], span); // rep movsb
            self.code.push(vec![0xFC], span); // cld
            let jmp = self.code.push(vec![0xEB, 0], span);
            let fwd_off = self.code.byte_offset;
            self.code.push(vec![0xF3, 0xA4], span); // rep movsb
            let done_off = self.code.byte_offset;
            #[expect(
                clippy::cast_possible_truncation,
                clippy::indexing_slicing,
                reason = "local short jumps <= 24 bytes and indices were just pushed"
            )]
            {
                self.code.insts[jbe].bytes[1] = (fwd_off - after_jbe) as u8;
                self.code.insts[jmp].bytes[1] = (done_off - fwd_off) as u8;
            }
        } else {
            self.code.push(vec![0xF3, 0xA4], span); // rep movsb
        }
        self.code.push(vec![0x59], span); // pop rcx
        self.code.push(vec![0x5E], span); // pop rsi
        self.code.push(vec![0x5F], span); // pop rdi
    }

    fn emit_call_args(&mut self, args: &[CallArg], span: Span) {
        self.emit_call_stack_args(args, span);
        self.emit_call_reg_args(args, span);
    }

    fn emit_call_stack_args(&mut self, args: &[CallArg], span: Span) {
        for arg in args {
            if let AbiLocation::Stack(off) = arg.loc {
                let vdata = self.func.vreg(arg.vreg);
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(arg.vreg, R10, span);
                        self.emit_store_gpr_mem(s, RSP, off, MemSize::B8, span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(arg.vreg, self.fip0, span);
                        self.emit_store_fpr_mem(s, RSP, off, MemSize::B8, span);
                    }
                }
            }
        }
    }

    /// Moves values from ABI registers into their assigned vreg locations (spilling stack-assigned
    /// vregs first and resolving register-to-register moves in cycle-safe parallel-move order).
    fn materialize_abi_reg_inputs(&mut self, items: &[(VReg, AbiLocation)], span: Span) {
        for class in [RegClass::Gpr, RegClass::Fpr] {
            let scratch = if class == RegClass::Gpr {
                R10
            } else {
                self.fip0
            };
            let mut reg_moves: Vec<(u8, u8)> = Vec::new();
            for &(vreg, loc) in items {
                if let AbiLocation::Reg(src_phys) = loc
                    && src_phys.class == class
                {
                    let vdata = self.func.vreg(vreg);
                    for &alloc in vdata.assigned.as_slice() {
                        match alloc {
                            Allocation::Reg(dst_phys) => {
                                reg_moves.push((dst_phys.index, src_phys.index));
                            }
                            Allocation::Stack(slot) => {
                                let off = self.slot_fp_off(slot);
                                if class == RegClass::Gpr {
                                    self.emit_store_gpr_mem(
                                        src_phys.index,
                                        RBP,
                                        off,
                                        vdata.ty.mem_size(),
                                        span,
                                    );
                                } else {
                                    self.emit_store_fpr_mem(
                                        src_phys.index,
                                        RBP,
                                        off,
                                        vdata.ty.mem_size(),
                                        span,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            emit_parallel_reg_moves(reg_moves, scratch, |d, s| {
                if class == RegClass::Gpr {
                    self.emit_mov_gpr64(d, s, span);
                } else {
                    self.emit_mov_fpr(d, s, true, span);
                }
            });
        }
    }

    /// Moves vreg values into outgoing ABI registers in cycle-safe parallel-move order (used for
    /// call register arguments and multi-value function returns).
    fn materialize_abi_reg_outputs(&mut self, items: &[(VReg, AbiLocation)], span: Span) {
        for class in [RegClass::Gpr, RegClass::Fpr] {
            let scratch = if class == RegClass::Gpr {
                R10
            } else {
                self.fip0
            };
            let mut reg_moves: Vec<(u8, u8)> = Vec::new();
            let mut stack_loads: Vec<(u8, FrameSlotId, MemSize)> = Vec::new();
            for &(vreg, loc) in items {
                if let AbiLocation::Reg(dst_phys) = loc
                    && dst_phys.class == class
                {
                    let dst = dst_phys.index;
                    for &alloc in self.func.vreg(vreg).assigned.as_slice() {
                        match alloc {
                            Allocation::Reg(src_phys) => {
                                reg_moves.push((dst, src_phys.index));
                            }
                            Allocation::Stack(slot) => {
                                stack_loads.push((dst, slot, self.func.vreg(vreg).ty.mem_size()));
                            }
                        }
                    }
                }
            }
            emit_parallel_reg_moves(reg_moves, scratch, |d, s| {
                if class == RegClass::Gpr {
                    self.emit_mov_gpr64(d, s, span);
                } else {
                    self.emit_mov_fpr(d, s, true, span);
                }
            });
            for (dst, slot, sz) in stack_loads {
                let off = self.slot_fp_off(slot);
                if class == RegClass::Gpr {
                    self.emit_load_gpr_mem(dst, RBP, off, sz, span);
                } else {
                    self.emit_load_fpr_mem(dst, RBP, off, sz, span);
                }
            }
        }
    }

    fn emit_call_reg_args(&mut self, args: &[CallArg], span: Span) {
        let items: Vec<(VReg, AbiLocation)> = args.iter().map(|a| (a.vreg, a.loc)).collect();
        self.materialize_abi_reg_outputs(&items, span);
    }

    /// Sets `%rax`/`%al` to the number of XMM argument registers used, as required by the
    /// System V AMD64 and Darwin x86-64 variadic calling conventions.
    fn emit_sysv_variadic_al(&mut self, args: &[CallArg], span: Span) {
        if matches!(self.target, LirTarget::X86_64SysV | LirTarget::X86_64Darwin) {
            let xmm_count = args
                .iter()
                .filter(|a| matches!(a.loc, AbiLocation::Reg(r) if r.class == RegClass::Fpr))
                .count();
            self.emit_mov_imm64(RAX, u64::try_from(xmm_count).unwrap_or(0), span);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR terminators to x86-64 branches/returns/tailcalls"
    )]
    fn emit_term(&mut self, term: &LirTerm, span: Span) {
        match term {
            LirTerm::Jump(target) => {
                let idx = self.code.push(vec![0xE9, 0, 0, 0, 0], span);
                self.patches.push(Rel32Patch {
                    inst_idx: idx,
                    disp_off: 1,
                    next_ip: self.code.byte_offset,
                    target_bb: *target,
                });
            }
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            } => {
                let c = self.load_vreg(*cond, R10, span);
                let mut tb = Vec::new();
                if c >= 4 {
                    tb.push(rex_byte(false, c, 0, c));
                }
                tb.extend_from_slice(&[0x84, 0xC0 | ((c & 7) << 3) | (c & 7)]);
                self.code.push(tb, span);
                let idx1 = self.code.push(vec![0x0F, 0x85, 0, 0, 0, 0], span); // jne rel32
                self.patches.push(Rel32Patch {
                    inst_idx: idx1,
                    disp_off: 2,
                    next_ip: self.code.byte_offset,
                    target_bb: *then_bb,
                });
                let idx2 = self.code.push(vec![0xE9, 0, 0, 0, 0], span); // jmp rel32
                self.patches.push(Rel32Patch {
                    inst_idx: idx2,
                    disp_off: 1,
                    next_ip: self.code.byte_offset,
                    target_bb: *else_bb,
                });
            }
            LirTerm::SwitchTable {
                scrutinee,
                default_bb,
                cases,
            } => {
                let s = self.load_vreg(*scrutinee, R10, span);
                let width = self
                    .func
                    .vreg(*scrutinee)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I64);
                let is64 = width == IntWidth::I64;
                self.emit_mov_gpr64(R10, s, span);
                self.emit_mask_width(R10, width, span);
                for &(key, bb) in cases {
                    #[expect(clippy::cast_sign_loss, reason = "switch key bit pattern")]
                    self.emit_mov_imm64(R11, width.trunc(key as u64), span);
                    self.code.push(
                        vec![
                            rex_byte(is64, R11, 0, R10),
                            0x39,
                            0xC0 | ((R11 & 7) << 3) | (R10 & 7),
                        ],
                        span,
                    );
                    let idx = self.code.push(vec![0x0F, 0x84, 0, 0, 0, 0], span); // je rel32
                    self.patches.push(Rel32Patch {
                        inst_idx: idx,
                        disp_off: 2,
                        next_ip: self.code.byte_offset,
                        target_bb: bb,
                    });
                }
                let idx = self.code.push(vec![0xE9, 0, 0, 0, 0], span);
                self.patches.push(Rel32Patch {
                    inst_idx: idx,
                    disp_off: 1,
                    next_ip: self.code.byte_offset,
                    target_bb: *default_bb,
                });
            }
            LirTerm::Return(rets) => {
                let items: Vec<(VReg, AbiLocation)> =
                    rets.iter().map(|r| (r.vreg, r.loc)).collect();
                self.materialize_abi_reg_outputs(&items, span);
                self.emit_epilogue(span);
                self.code.push(vec![0xC3], span); // ret
            }
            LirTerm::TailCall { callee, args } => {
                let has_stack_args = args.iter().any(|a| a.loc.stack_opt().is_some());
                if has_stack_args {
                    self.emit_call_stack_args(args, span);
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_call_reg_args(args, span);
                            self.emit_sysv_variadic_al(args, span);
                            self.code.push_with_fixup(
                                vec![0xE8, 0, 0, 0, 0],
                                span,
                                EmittedFixup {
                                    offset: 1,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: RelocKind::PltRelative,
                                    addend: -4,
                                    pc_relative: None,
                                },
                            );
                        }
                        LirCallee::Indirect(ptr_v) => {
                            let p = self.load_vreg(*ptr_v, R11, span);
                            self.emit_mov_gpr64(R11, p, span);
                            self.emit_call_reg_args(args, span);
                            self.emit_sysv_variadic_al(args, span);
                            self.code.push(vec![0x41, 0xFF, 0xD3], span); // call r11
                        }
                    }
                    self.emit_epilogue(span);
                    self.code.push(vec![0xC3], span); // ret
                } else {
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_call_reg_args(args, span);
                            self.emit_sysv_variadic_al(args, span);
                            self.emit_epilogue(span);
                            self.code.push_with_fixup(
                                vec![0xE9, 0, 0, 0, 0],
                                span,
                                EmittedFixup {
                                    offset: 1,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: RelocKind::PltRelative,
                                    addend: -4,
                                    pc_relative: None,
                                },
                            );
                        }
                        LirCallee::Indirect(ptr_v) => {
                            let p = self.load_vreg(*ptr_v, R11, span);
                            self.emit_mov_gpr64(R11, p, span);
                            self.emit_call_reg_args(args, span);
                            self.emit_sysv_variadic_al(args, span);
                            self.emit_epilogue(span);
                            self.code.push(vec![0x41, 0xFF, 0xE3], span); // jmp r11
                        }
                    }
                }
            }
            LirTerm::Trap(_) | LirTerm::Unreachable => {
                self.code.push(vec![0x0F, 0x0B], span); // ud2
            }
        }
    }
}

const fn rex_byte(w: bool, r: u8, x: u8, b: u8) -> u8 {
    0x40 | (if w { 8 } else { 0 }) | (((r >> 3) & 1) << 2) | (((x >> 3) & 1) << 1) | ((b >> 3) & 1)
}

fn push_opt_rex(buf: &mut Vec<u8>, w: bool, r: u8, x: u8, b: u8) {
    let rex = rex_byte(w, r, x, b);
    if rex != 0x40 {
        buf.push(rex);
    }
}

fn push_modrm_mem(buf: &mut Vec<u8>, reg_field: u8, base: u8, disp: i32) {
    let r = (reg_field & 7) << 3;
    let b = base & 7;
    let need_sib = b == 4; // rsp or r12
    if disp == 0 && b != 5 {
        buf.push(r | b);
        if need_sib {
            buf.push(0x24);
        }
    } else if let Ok(d8) = i8::try_from(disp) {
        buf.push(0x40 | r | b);
        if need_sib {
            buf.push(0x24);
        }
        #[expect(clippy::cast_sign_loss, reason = "i8 disp8 encoded as u8")]
        buf.push(d8 as u8);
    } else {
        buf.push(0x80 | r | b);
        if need_sib {
            buf.push(0x24);
        }
        buf.extend_from_slice(&disp.to_le_bytes());
    }
}

const fn x64_int_cc(pred: IntPred) -> u8 {
    match pred {
        IntPred::Eq => 0x04,  // e
        IntPred::Ne => 0x05,  // ne
        IntPred::ULt => 0x02, // b
        IntPred::ULe => 0x06, // be
        IntPred::UGt => 0x07, // a
        IntPred::UGe => 0x03, // ae
        IntPred::SLt => 0x0C, // l
        IntPred::SLe => 0x0E, // le
        IntPred::SGt => 0x0F, // g
        IntPred::SGe => 0x0D, // ge
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn rejects_unlowered_parallel_copy() {
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let nm = m.intern("f").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .unwrap();
        let f = m.func_mut(fid);
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.append_inst(bb, LirInstKind::ParallelCopy(vec![]), sp)
            .unwrap();
        f.set_terminator(bb, LirTerm::Return(vec![]));
        assert!(emit_function(&m, m.func(fid)).is_err());
    }

    #[test]
    #[expect(
        clippy::expect_used,
        clippy::indexing_slicing,
        reason = "unit test verifies exact Win64 128-bit XMM callee-save encodings and 16-byte offsets"
    )]
    fn win64_saves_and_restores_callee_saved_xmm_with_128bit_movups_and_16byte_slots() {
        use crate::model::LirStage;

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::X86_64Win64);
        m.set_stage(LirStage::Framed);
        let nm = m.intern("win64_xmm_save").expect("intern");
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .expect("add_func");
        let f = m.func_mut(fid);
        f.frame.total_size = 16;
        f.frame.outgoing_arg_size = 32;
        f.frame.saved_regs = vec![
            PhysReg::gpr(3),  // rbx (8B -> [rbp - 24])
            PhysReg::fpr(6),  // xmm6 (16B -> [rbp - 40])
            PhysReg::fpr(8),  // xmm8 (16B -> [rbp - 56])
            PhysReg::gpr(12), // r12 (8B -> [rbp - 64])
            PhysReg::fpr(13), // xmm13 (16B -> [rbp - 80])
        ];
        let bb = f.add_block(None, sp).expect("bb");
        f.entry = Some(bb);
        f.set_terminator(bb, LirTerm::Return(vec![]));

        let em = emit_function(&m, m.func(fid)).expect("emit");
        // Prologue: push rbp; mov rbp, rsp; sub rsp, 112 (16 + 64 + 32 = 112)
        assert_eq!(em.insts[0].bytes, vec![0x55]);
        assert_eq!(em.insts[1].bytes, vec![0x48, 0x89, 0xE5]);
        assert_eq!(em.insts[2].bytes, vec![0x48, 0x81, 0xEC, 112, 0, 0, 0]);

        // Callee saves (non-overlapping 8B GPR and 16B XMM slots with movups 0F 11)
        assert_eq!(
            em.insts[3].bytes,
            vec![0x48, 0x89, 0x5D, (-24_i8).cast_unsigned()]
        );
        assert_eq!(
            em.insts[4].bytes,
            vec![0x0F, 0x11, 0x75, (-40_i8).cast_unsigned()]
        );
        assert_eq!(
            em.insts[5].bytes,
            vec![0x44, 0x0F, 0x11, 0x45, (-56_i8).cast_unsigned()]
        );
        assert_eq!(
            em.insts[6].bytes,
            vec![0x4C, 0x89, 0x65, (-64_i8).cast_unsigned()]
        );
        assert_eq!(
            em.insts[7].bytes,
            vec![0x44, 0x0F, 0x11, 0x6D, (-80_i8).cast_unsigned()]
        );

        // Callee restores (matching offsets with movups 0F 10)
        assert_eq!(
            em.insts[8].bytes,
            vec![0x48, 0x8B, 0x5D, (-24_i8).cast_unsigned()]
        );
        assert_eq!(
            em.insts[9].bytes,
            vec![0x0F, 0x10, 0x75, (-40_i8).cast_unsigned()]
        );
        assert_eq!(
            em.insts[10].bytes,
            vec![0x44, 0x0F, 0x10, 0x45, (-56_i8).cast_unsigned()]
        );
        assert_eq!(
            em.insts[11].bytes,
            vec![0x4C, 0x8B, 0x65, (-64_i8).cast_unsigned()]
        );
        assert_eq!(
            em.insts[12].bytes,
            vec![0x44, 0x0F, 0x10, 0x6D, (-80_i8).cast_unsigned()]
        );
        // Epilogue: mov rsp, rbp; pop rbp; ret
        assert_eq!(em.insts[13].bytes, vec![0x48, 0x89, 0xEC]);
        assert_eq!(em.insts[14].bytes, vec![0x5D]);
        assert_eq!(em.insts[15].bytes, vec![0xC3]);

        // Also ensure full disassembly via stratum_asm succeeds.
        let asm = crate::lower_to_asm(&m).expect("lower_to_asm");
        assert_ne!(asm.dump(), "");
    }

    #[test]
    fn apply_patches_rejects_rel32_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::X86_64SysV);
        let nm = m.intern("oob").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .unwrap();
        let bb = m.func_mut(fid).add_block(None, sp).unwrap();
        m.func_mut(fid).entry = Some(bb);

        let mut isel = X64Isel::new(&m, m.func(fid));
        let idx = isel.code.push(vec![0xE9, 0, 0, 0, 0], sp);
        isel.block_offs.insert(bb, 0x8000_0005);
        isel.patches.push(Rel32Patch {
            inst_idx: idx,
            disp_off: 1,
            next_ip: 5,
            target_bb: bb,
        });
        assert!(matches!(isel.apply_patches(), Err(Error::Codegen(_))));
    }
}

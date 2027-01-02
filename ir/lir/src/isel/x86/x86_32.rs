//! 32-bit x86 (IA-32 / i686 + SSE2) instruction selection and machine-code emission from framed
//! [`LirFunction`].

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::{Error, Result};
use crate::frame::{FrameSlotId, align_up_u32};
use crate::inst::{
    AddrMode, Allocation, CallArg, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp,
    IntWidth, LirCallee, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, LirType, MemSize, VReg,
};
use crate::isel::common::word::checked_branch_disp;
use crate::isel::common::{emit_parallel_reg_moves, validate_native_widths};
use crate::model::{LirBlockId, LirFunction, LirGlobalId, LirModule, LirSection};
use crate::target::{LirTarget, PhysReg, RegClass};
use stratum_diagnostics::Span;
use stratum_mir::AtomicRmwOp;
use stratum_oir::RelocKind;
use stratum_utils::HashMap;

const EAX: u8 = 0;
const ECX: u8 = 1;
const EDX: u8 = 2;
const EBX: u8 = 3;
const ESP: u8 = 4;
const EBP: u8 = 5;
const ESI: u8 = 6;
const EDI: u8 = 7;
const XMM6: u8 = 6;
const XMM7: u8 = 7;

#[derive(Debug, Clone, Copy)]
struct Rel32Patch {
    inst_idx: usize,
    disp_off: usize,
    next_ip: u64,
    target: LirBlockId,
}

/// Lowers one framed 32-bit x86 [`LirFunction`] into IA-32 + SSE2 machine instructions.
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    let mut isel = X86_32Isel::new(module, func);
    isel.emit_all()?;
    Ok(isel.finish())
}

struct X86_32Isel<'a> {
    module: &'a LirModule,
    target: LirTarget,
    func: &'a LirFunction,
    code: CodeEmitter,
    alloc_size: u32,
    block_offs: HashMap<LirBlockId, u64>,
    patches: Vec<Rel32Patch>,
}

impl<'a> X86_32Isel<'a> {
    fn new(module: &'a LirModule, func: &'a LirFunction) -> Self {
        let saved_bytes = u32::try_from(func.frame.saved_regs.len()).unwrap_or(0) * 8;
        let raw = func
            .frame
            .total_size
            .saturating_add(saved_bytes)
            .saturating_add(func.frame.outgoing_arg_size);
        // On x86-32, caller `call` (4B) + prologue `push ebp` (4B) leave ESP % 16 == 8.
        // Account for that 8-byte header so `(8 + alloc_size) % 16 == 0` (ESP % 16 == 0 at calls).
        let alloc_size = if raw > 0 || func.frame.has_calls {
            let padded = raw.saturating_add(8);
            align_up_u32(padded, 16).unwrap_or(padded) - 8
        } else {
            0
        };
        Self {
            module,
            target: module.target(),
            func,
            code: CodeEmitter::new(),
            alloc_size,
            block_offs: HashMap::default(),
            patches: Vec::new(),
        }
    }

    fn slot_ebp_off(&self, slot: FrameSlotId) -> i32 {
        self.func.frame.slot(slot).fp_offset.unwrap_or(0)
    }

    fn saved_reg_ebp_off(&self, idx: usize) -> i32 {
        let base = i32::try_from(self.func.frame.total_size).unwrap_or(0);
        -(base + (i32::try_from(idx).unwrap_or(0) + 1) * 8)
    }

    fn emit_all(&mut self) -> Result<()> {
        validate_native_widths(self.func, 32, 64)?;
        let span = self.func.span;
        // push ebp; mov ebp, esp
        self.code.push(vec![0x55], span);
        self.code.push(vec![0x89, 0xE5], span);
        if self.alloc_size > 0 {
            let mut b = vec![0x81, 0xEC];
            b.extend_from_slice(&self.alloc_size.to_le_bytes());
            self.code.push(b, span);
        }

        let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
        for (idx, reg) in saved.into_iter().enumerate() {
            let off = self.saved_reg_ebp_off(idx);
            self.emit_store_gpr_mem(reg.index, EBP, off, MemSize::B4, span);
        }

        // Materialize incoming cdecl stack args ([ebp + 8 + caller_off]).
        let params: Vec<CallArg> = self.func.params.clone();
        for p in params {
            let ty = self.func.vreg(p.vreg).ty;
            for &caller_off in p.loc.stack_opt().as_slice() {
                let ebp_off = 8 + caller_off;
                match ty.reg_class() {
                    RegClass::Gpr => {
                        self.emit_load_gpr_mem(
                            ECX,
                            EBP,
                            ebp_off,
                            ty.mem_size_for(self.target),
                            span,
                        );
                        self.store_vreg_from_phys(p.vreg, ECX, span);
                    }
                    RegClass::Fpr => {
                        self.emit_load_fpr_mem(
                            XMM6,
                            EBP,
                            ebp_off,
                            ty.mem_size_for(self.target),
                            span,
                        );
                        self.store_vreg_from_phys(p.vreg, XMM6, span);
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
            reason = "verified block target ids are all recorded in block_offs and patch ranges fit"
        )]
        for p in self.patches.clone() {
            let target_off = self.block_offs[&p.target];
            let rel = checked_branch_disp("x86", p.next_ip, target_off, 0, 0, 32)?;
            self.code.insts[p.inst_idx].bytes[p.disp_off..p.disp_off + 4]
                .copy_from_slice(&rel.to_le_bytes());
        }
        Ok(())
    }

    fn finish(self) -> EmittedFunc {
        self.code.finish()
    }

    fn emit_epilogue(&mut self, span: Span) {
        let saved: Vec<PhysReg> = self.func.frame.saved_regs.clone();
        for (idx, reg) in saved.into_iter().enumerate() {
            let off = self.saved_reg_ebp_off(idx);
            self.emit_load_gpr_mem(reg.index, EBP, off, MemSize::B4, span);
        }
        // leave (mov esp, ebp; pop ebp)
        self.code.push(vec![0xC9], span);
    }

    fn emit_mov_gpr32(&mut self, dst: u8, src: u8, span: Span) {
        if dst != src {
            self.code.push(vec![0x89, modrm(3, src, dst)], span);
        }
    }

    fn emit_mov_imm32(&mut self, dst: u8, val: u32, span: Span) {
        let mut b = vec![0xB8 + (dst & 7)];
        b.extend_from_slice(&val.to_le_bytes());
        self.code.push(b, span);
    }

    fn emit_mov_fpr(&mut self, dst: u8, src: u8, is64: bool, span: Span) {
        if dst != src {
            let pfx = if is64 { 0xF2 } else { 0xF3 };
            self.code
                .push(vec![pfx, 0x0F, 0x10, modrm(3, dst, src)], span);
        }
    }

    fn emit_mov_gpr_to_fpr(&mut self, fpr: u8, gpr: u8, span: Span) {
        self.code
            .push(vec![0x66, 0x0F, 0x6E, modrm(3, fpr, gpr)], span);
    }

    fn emit_mov_fpr_to_gpr(&mut self, gpr: u8, fpr: u8, span: Span) {
        self.code
            .push(vec![0x66, 0x0F, 0x7E, modrm(3, fpr, gpr)], span);
    }

    fn load_vreg_as_gpr(&mut self, v: VReg, gpr_scratch: u8, span: Span) -> u8 {
        match self.func.vreg(v).class {
            RegClass::Gpr => self.load_vreg(v, gpr_scratch, span),
            RegClass::Fpr => {
                let f = self.load_vreg(v, XMM6, span);
                self.emit_mov_fpr_to_gpr(gpr_scratch, f, span);
                gpr_scratch
            }
        }
    }

    fn store_vreg_from_gpr(&mut self, v: VReg, gpr_src: u8, span: Span) {
        match self.func.vreg(v).class {
            RegClass::Gpr => self.store_vreg_from_phys(v, gpr_src, span),
            RegClass::Fpr => {
                let d = self.dst_reg(v, XMM6);
                self.emit_mov_gpr_to_fpr(d, gpr_src, span);
                self.commit_dst(v, d, span);
            }
        }
    }

    fn emit_load_gpr_mem(&mut self, dst: u8, base: u8, disp: i32, size: MemSize, span: Span) {
        let mut b = match size {
            MemSize::B1 => vec![0x0F, 0xB6], // movzx r32, byte ptr
            MemSize::B2 => vec![0x0F, 0xB7], // movzx r32, word ptr
            MemSize::B4 | MemSize::B8 => vec![0x8B],
        };
        push_modrm_disp(&mut b, dst, base, disp);
        self.code.push(b, span);
    }

    fn emit_store_gpr_mem(&mut self, src: u8, base: u8, disp: i32, size: MemSize, span: Span) {
        // On IA-32 without REX, `0x88 /r` encodes reg 4..=7 as AH/CH/DH/BH instead of the low byte
        // of ESP/EBP/ESI/EDI. Stage `src >= 4` through scratch `ECX` (non-allocatable and never
        // used as `base`, since address staging uses `EDX`/`EBP`/`ESP`).
        let (eff_src, mut b) = match size {
            MemSize::B1 => {
                let s = if src >= 4 {
                    self.emit_mov_gpr32(ECX, src, span);
                    ECX
                } else {
                    src
                };
                (s, vec![0x88])
            }
            MemSize::B2 => (src, vec![0x66, 0x89]),
            MemSize::B4 | MemSize::B8 => (src, vec![0x89]),
        };
        push_modrm_disp(&mut b, eff_src, base, disp);
        self.code.push(b, span);
    }

    fn emit_load_fpr_mem(&mut self, dst: u8, base: u8, disp: i32, size: MemSize, span: Span) {
        let pfx = if size == MemSize::B4 { 0xF3 } else { 0xF2 };
        let mut b = vec![pfx, 0x0F, 0x10];
        push_modrm_disp(&mut b, dst, base, disp);
        self.code.push(b, span);
    }

    fn emit_store_fpr_mem(&mut self, src: u8, base: u8, disp: i32, size: MemSize, span: Span) {
        let pfx = if size == MemSize::B4 { 0xF3 } else { 0xF2 };
        let mut b = vec![pfx, 0x0F, 0x11];
        push_modrm_disp(&mut b, src, base, disp);
        self.code.push(b, span);
    }

    fn emit_ucomis(&mut self, lhs: u8, rhs: u8, is64: bool, span: Span) {
        if is64 {
            self.code
                .push(vec![0x66, 0x0F, 0x2E, modrm(3, lhs, rhs)], span);
        } else {
            self.code.push(vec![0x0F, 0x2E, modrm(3, lhs, rhs)], span);
        }
    }

    /// Computes IEEE-754 `minNum` / `maxNum` of `XMM6` (lhs) and `XMM7` (rhs) into `XMM6`,
    /// matching `MirInterpreter`/`LirInterpreter` on NaN and `±0.0`.
    fn emit_fminmax(&mut self, is64: bool, is_max: bool, span: Span) {
        // ucomis{s,d} xmm6, xmm7
        self.emit_ucomis(XMM6, XMM7, is64, span);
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

        // .equal: FMin -> orp{s,d} xmm6, xmm7 (-0.0 wins); FMax -> andp{s,d} xmm6, xmm7 (+0.0 wins)
        let equal_off = self.code.byte_offset;
        let bit_opc = if is_max { 0x54 } else { 0x56 };
        if is64 {
            self.code
                .push(vec![0x66, 0x0F, bit_opc, modrm(3, XMM6, XMM7)], span);
        } else {
            self.code
                .push(vec![0x0F, bit_opc, modrm(3, XMM6, XMM7)], span);
        }
        let jmp_eq_done_idx = self.code.push(vec![0xEB, 0], span);
        let after_jmp_eq_done = self.code.byte_offset;

        // .unordered: ucomis{s,d} xmm6, xmm6; jnp .done (a is not NaN -> keep a); else pick b
        let unordered_off = self.code.byte_offset;
        self.emit_ucomis(XMM6, XMM6, is64, span);
        let jnp_done_idx = self.code.push(vec![0x7B, 0], span);
        let after_jnp_done = self.code.byte_offset;

        // .pick_b: movs{s,d} xmm6, xmm7
        let pick_b_off = self.code.byte_offset;
        self.emit_mov_fpr(XMM6, XMM7, is64, span);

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

    fn emit_lea_mem(&mut self, dst: u8, base: u8, disp: i32, span: Span) {
        let mut b = vec![0x8D];
        push_modrm_disp(&mut b, dst, base, disp);
        self.code.push(b, span);
    }

    /// Sets `reg` to `1` if x86 condition `cc` (`0x0..=0xF`) holds, else `0`, without modifying
    /// EFLAGS (`mov reg, 0; j!cc +5; mov reg, 1`).
    fn emit_setcc_reg32(&mut self, cc: u8, reg: u8, span: Span) {
        self.code.push(vec![0xB8 + (reg & 7), 0, 0, 0, 0], span);
        self.code.push(vec![0x70 | ((cc & 0x0F) ^ 1), 0x05], span);
        self.code.push(vec![0xB8 + (reg & 7), 1, 0, 0, 0], span);
    }

    fn load_vreg(&mut self, v: VReg, scratch: u8, span: Span) -> u8 {
        let vdata = self.func.vreg(v);
        let mut out = scratch;
        for &alloc in vdata.assigned.as_slice() {
            match alloc {
                Allocation::Reg(p) => out = p.index,
                Allocation::Stack(slot) => {
                    let off = self.slot_ebp_off(slot);
                    let sz = vdata.ty.mem_size_for(self.target);
                    match vdata.class {
                        RegClass::Gpr => self.emit_load_gpr_mem(scratch, EBP, off, sz, span),
                        RegClass::Fpr => self.emit_load_fpr_mem(scratch, EBP, off, sz, span),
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
                    RegClass::Gpr => self.emit_mov_gpr32(p.index, src, span),
                    RegClass::Fpr => {
                        self.emit_mov_fpr(p.index, src, vdata.ty == LirType::F64, span);
                    }
                },
                Allocation::Stack(slot) => {
                    let off = self.slot_ebp_off(slot);
                    let sz = vdata.ty.mem_size_for(self.target);
                    match vdata.class {
                        RegClass::Gpr => self.emit_store_gpr_mem(src, EBP, off, sz, span),
                        RegClass::Fpr => self.emit_store_fpr_mem(src, EBP, off, sz, span),
                    }
                }
            }
        }
    }

    fn commit_dst(&mut self, v: VReg, reg_used: u8, span: Span) {
        if let Some(Allocation::Stack(slot)) = self.func.vreg(v).assigned {
            let off = self.slot_ebp_off(slot);
            let vdata = self.func.vreg(v);
            let sz = vdata.ty.mem_size_for(self.target);
            match vdata.class {
                RegClass::Gpr => self.emit_store_gpr_mem(reg_used, EBP, off, sz, span),
                RegClass::Fpr => self.emit_store_fpr_mem(reg_used, EBP, off, sz, span),
            }
        }
    }

    fn emit_sym_imm32(&mut self, dst: u8, target: LirSymbolRef, addend: i64, span: Span) {
        let b = vec![0xB8 + (dst & 7), 0, 0, 0, 0];
        let _ = self.code.push_with_fixup(
            b,
            span,
            EmittedFixup {
                offset: 1,
                width: 4,
                target,
                kind: RelocKind::Absolute32,
                addend,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_global_addr(&mut self, dst: u8, global: LirGlobalId, addend: i64, span: Span) {
        let is_tls = matches!(
            self.module.global(global).section,
            LirSection::TData | LirSection::TBss
        );
        if is_tls && self.target == LirTarget::X86Linux {
            // IA-32 ELF Local-Exec TLS:
            //   movl %gs:0, dst              (65 8B modrm(0, dst, 5) 00 00 00 00)
            //   addl $sym@ntpoff + addend, dst (81 modrm(3, 0, dst) imm32 [R_386_TLS_LE=14])
            self.code
                .push(vec![0x65, 0x8B, modrm(0, dst, 5), 0, 0, 0, 0], span);
            let _ = self.code.push_with_fixup(
                vec![0x81, modrm(3, 0, dst), 0, 0, 0, 0],
                span,
                EmittedFixup {
                    offset: 2,
                    width: 4,
                    target: LirSymbolRef::Global(global),
                    kind: RelocKind::Other(14), // R_386_TLS_LE
                    addend,
                    pc_relative: Some(false),
                },
            );
        } else {
            self.emit_sym_imm32(dst, LirSymbolRef::Global(global), addend, span);
        }
    }

    fn emit_addr_to_reg(&mut self, addr: AddrMode, dst: u8, span: Span) -> (u8, i32) {
        match addr {
            AddrMode::BaseOffset { base, offset } => (self.load_vreg(base, dst, span), offset),
            AddrMode::FrameOffset { slot, offset } => (EBP, self.slot_ebp_off(slot) + offset),
            AddrMode::GlobalOffset { global, offset } => {
                self.emit_global_addr(dst, global, i64::from(offset), span);
                (dst, 0)
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR instructions to IA-32 + SSE2 machine bytes"
    )]
    fn emit_inst(&mut self, kind: &LirInstKind, span: Span) -> Result<()> {
        match kind {
            LirInstKind::ConstInt { dst, value } => {
                let w = self
                    .func
                    .vreg(*dst)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I32);
                let d = self.dst_reg(*dst, ECX);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "32-bit IA-32 register immediate"
                )]
                self.emit_mov_imm32(d, w.trunc(*value) as u32, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat32 { dst, bits } => {
                self.emit_mov_imm32(ECX, *bits, span);
                let d = self.dst_reg(*dst, XMM6);
                self.code
                    .push(vec![0x66, 0x0F, 0x6E, modrm(3, d, ECX)], span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::ConstFloat64 { dst, bits } => {
                let lo = (*bits & 0xffff_ffff) as u32;
                let hi = (*bits >> 32) as u32;
                self.emit_mov_imm32(ECX, lo, span);
                self.emit_mov_imm32(EDX, hi, span);
                let d = self.dst_reg(*dst, XMM6);
                self.code
                    .push(vec![0x66, 0x0F, 0x6E, modrm(3, d, ECX)], span);
                self.code
                    .push(vec![0x66, 0x0F, 0x6E, modrm(3, XMM7, EDX)], span);
                // punpckldq d, xmm7
                self.code
                    .push(vec![0x66, 0x0F, 0x62, modrm(3, d, XMM7)], span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FrameAddr { dst, slot } => {
                let d = self.dst_reg(*dst, ECX);
                self.emit_lea_mem(d, EBP, self.slot_ebp_off(*slot), span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::GlobalAddr { dst, global } => {
                let d = self.dst_reg(*dst, ECX);
                self.emit_global_addr(d, *global, 0, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FuncAddr { dst, func } => {
                let d = self.dst_reg(*dst, ECX);
                self.emit_sym_imm32(d, LirSymbolRef::Func(*func), 0, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Move { dst, src } => {
                let sc = if self.func.vreg(*src).class == RegClass::Gpr {
                    ECX
                } else {
                    XMM6
                };
                let s = self.load_vreg(*src, sc, span);
                self.store_vreg_from_phys(*dst, s, span);
            }
            LirInstKind::ParallelCopy(_) => {
                return Err(Error::Codegen(
                    "unlowered parallel_copy in x86-32 isel".to_string(),
                ));
            }
            LirInstKind::IntBin {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                match op {
                    IntBinOp::Shl | IntBinOp::LShr | IntBinOp::AShr => {
                        // Stage lhs -> EDX, rhs -> ECX (unallocatable scratches; zero aliasing).
                        let l = self.load_vreg(*lhs, EDX, span);
                        self.emit_mov_gpr32(EDX, l, span);
                        let r = self.load_vreg(*rhs, ECX, span);
                        self.emit_mov_gpr32(ECX, r, span);
                        if *width == IntWidth::I8 {
                            self.code.push(vec![0x83, modrm(3, 4, ECX), 7], span);
                        } else if *width == IntWidth::I16 {
                            self.code.push(vec![0x83, modrm(3, 4, ECX), 15], span);
                        }
                        match (op, width) {
                            (IntBinOp::LShr, IntWidth::I8) => {
                                self.code
                                    .push(vec![0x81, modrm(3, 4, EDX), 0xFF, 0, 0, 0], span);
                            }
                            (IntBinOp::LShr, IntWidth::I16) => {
                                self.code
                                    .push(vec![0x81, modrm(3, 4, EDX), 0xFF, 0xFF, 0, 0], span);
                            }
                            (IntBinOp::AShr, IntWidth::I8) => {
                                self.code.push(vec![0x0F, 0xBE, modrm(3, EDX, EDX)], span);
                            }
                            (IntBinOp::AShr, IntWidth::I16) => {
                                self.code.push(vec![0x0F, 0xBF, modrm(3, EDX, EDX)], span);
                            }
                            _ => {}
                        }
                        let sub = match op {
                            IntBinOp::Shl => 4,
                            IntBinOp::LShr => 5,
                            _ => 7,
                        };
                        self.code.push(vec![0xD3, modrm(3, sub, EDX)], span);
                        if *width == IntWidth::I8 {
                            self.code
                                .push(vec![0x81, modrm(3, 4, EDX), 0xFF, 0, 0, 0], span);
                        } else if *width == IntWidth::I16 {
                            self.code
                                .push(vec![0x81, modrm(3, 4, EDX), 0xFF, 0xFF, 0, 0], span);
                        }
                        self.store_vreg_from_phys(*dst, EDX, span);
                    }
                    IntBinOp::SDiv | IntBinOp::UDiv | IntBinOp::SRem | IntBinOp::URem => {
                        let signed = matches!(op, IntBinOp::SDiv | IntBinOp::SRem);
                        let want_rem = matches!(op, IntBinOp::SRem | IntBinOp::URem);
                        let l = self.load_vreg(*lhs, EDX, span);
                        self.emit_mov_gpr32(EDX, l, span);
                        let r = self.load_vreg(*rhs, ECX, span);
                        self.emit_mov_gpr32(ECX, r, span);
                        self.code.push(vec![0x50], span); // push eax
                        self.emit_mov_gpr32(EAX, EDX, span);
                        match (signed, width) {
                            (true, IntWidth::I8) => {
                                self.code.push(vec![0x0F, 0xBE, modrm(3, EAX, EAX)], span);
                                self.code.push(vec![0x0F, 0xBE, modrm(3, ECX, ECX)], span);
                            }
                            (true, IntWidth::I16) => {
                                self.code.push(vec![0x0F, 0xBF, modrm(3, EAX, EAX)], span);
                                self.code.push(vec![0x0F, 0xBF, modrm(3, ECX, ECX)], span);
                            }
                            (false, IntWidth::I8) => {
                                self.code.push(vec![0x0F, 0xB6, modrm(3, EAX, EAX)], span);
                                self.code.push(vec![0x0F, 0xB6, modrm(3, ECX, ECX)], span);
                            }
                            (false, IntWidth::I16) => {
                                self.code.push(vec![0x0F, 0xB7, modrm(3, EAX, EAX)], span);
                                self.code.push(vec![0x0F, 0xB7, modrm(3, ECX, ECX)], span);
                            }
                            _ => {}
                        }
                        if signed {
                            self.code.push(vec![0x99], span); // cdq
                            self.code.push(vec![0xF7, modrm(3, 7, ECX)], span); // idiv ecx
                        } else {
                            self.code.push(vec![0x31, modrm(3, EDX, EDX)], span); // xor edx, edx
                            self.code.push(vec![0xF7, modrm(3, 6, ECX)], span); // div ecx
                        }
                        let res_r = if want_rem { EDX } else { EAX };
                        self.emit_mov_gpr32(ECX, res_r, span);
                        self.code.push(vec![0x58], span); // pop eax
                        if *width == IntWidth::I8 {
                            self.code
                                .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0, 0, 0], span);
                        } else if *width == IntWidth::I16 {
                            self.code
                                .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0xFF, 0, 0], span);
                        }
                        self.store_vreg_from_phys(*dst, ECX, span);
                    }
                    _ => {
                        let l = self.load_vreg(*lhs, ECX, span);
                        let r = self.load_vreg(*rhs, EDX, span);
                        let d = self.dst_reg(*dst, ECX);
                        let rhs_reg = if r == d {
                            self.emit_mov_gpr32(EDX, r, span);
                            EDX
                        } else {
                            r
                        };
                        self.emit_mov_gpr32(d, l, span);
                        match op {
                            IntBinOp::Add => self.code.push(vec![0x01, modrm(3, rhs_reg, d)], span),
                            IntBinOp::Sub => self.code.push(vec![0x29, modrm(3, rhs_reg, d)], span),
                            IntBinOp::And => self.code.push(vec![0x21, modrm(3, rhs_reg, d)], span),
                            IntBinOp::Or => self.code.push(vec![0x09, modrm(3, rhs_reg, d)], span),
                            IntBinOp::Xor => self.code.push(vec![0x31, modrm(3, rhs_reg, d)], span),
                            _ => self.code.push(vec![0x0F, 0xAF, modrm(3, d, rhs_reg)], span),
                        };
                        if *width == IntWidth::I8 {
                            self.code
                                .push(vec![0x81, modrm(3, 4, d), 0xFF, 0, 0, 0], span);
                        } else if *width == IntWidth::I16 {
                            self.code
                                .push(vec![0x81, modrm(3, 4, d), 0xFF, 0xFF, 0, 0], span);
                        }
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::IntUnary {
                op,
                width,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, ECX, span);
                self.emit_mov_gpr32(ECX, s, span);
                let wbits = u32::from(width.bits()).min(32);
                if matches!(
                    op,
                    IntUnOp::Clz
                        | IntUnOp::Ctz
                        | IntUnOp::Popcnt
                        | IntUnOp::Bswap
                        | IntUnOp::BitReverse
                ) {
                    if *width == IntWidth::I8 {
                        self.code
                            .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0, 0, 0], span);
                    } else if *width == IntWidth::I16 {
                        self.code
                            .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0xFF, 0, 0], span);
                    }
                }
                match op {
                    IntUnOp::Neg => {
                        self.code.push(vec![0xF7, modrm(3, 3, ECX)], span);
                    }
                    IntUnOp::Not => {
                        self.code.push(vec![0xF7, modrm(3, 2, ECX)], span);
                    }
                    IntUnOp::Bswap => match width {
                        IntWidth::I8 => {}
                        IntWidth::I16 => {
                            self.code.push(vec![0x66, 0xC1, 0xC1, 8], span); // rol cx, 8
                        }
                        _ => {
                            self.code.push(vec![0x0F, 0xC8 + ECX], span); // bswap ecx
                        }
                    },
                    IntUnOp::Clz => {
                        // test ecx, ecx; jz zero; bsr ecx, ecx; xor ecx, 31; [sub ecx, adj]; jmp done; zero: mov ecx, wbits
                        self.code.push(vec![0x85, modrm(3, ECX, ECX)], span);
                        let jz_idx = self.code.push(vec![0x74, 0], span);
                        let after_jz = self.code.byte_offset;
                        self.code.push(vec![0x0F, 0xBD, modrm(3, ECX, ECX)], span);
                        self.code.push(vec![0x83, modrm(3, 6, ECX), 31], span);
                        if wbits < 32 {
                            #[expect(
                                clippy::cast_possible_truncation,
                                reason = "32 - wbits fits in u8"
                            )]
                            let adj = (32 - wbits) as u8;
                            self.code.push(vec![0x83, modrm(3, 5, ECX), adj], span);
                        }
                        let jmp_idx = self.code.push(vec![0xEB, 0], span);
                        let zero_off = self.code.byte_offset;
                        self.emit_mov_imm32(ECX, wbits, span);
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
                        self.code.push(vec![0x85, modrm(3, ECX, ECX)], span);
                        let jz_idx = self.code.push(vec![0x74, 0], span);
                        let after_jz = self.code.byte_offset;
                        self.code.push(vec![0x0F, 0xBC, modrm(3, ECX, ECX)], span);
                        let jmp_idx = self.code.push(vec![0xEB, 0], span);
                        let zero_off = self.code.byte_offset;
                        self.emit_mov_imm32(ECX, wbits, span);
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
                        // Baseline i686 loop: edx = 0; while ecx != 0 { shr ecx, 1; adc edx, 0 }
                        self.code.push(vec![0x31, modrm(3, EDX, EDX)], span); // xor edx, edx
                        let loop_off = self.code.byte_offset;
                        self.code.push(vec![0x85, modrm(3, ECX, ECX)], span); // test ecx, ecx
                        let jz_idx = self.code.push(vec![0x74, 0], span);
                        let after_jz = self.code.byte_offset;
                        self.code.push(vec![0xD1, modrm(3, 5, ECX)], span); // shr ecx, 1
                        self.code.push(vec![0x83, modrm(3, 2, EDX), 0], span); // adc edx, 0
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "short negative loop displacement"
                        )]
                        let back = loop_off.wrapping_sub(self.code.byte_offset + 2) as u8;
                        self.code.push(vec![0xEB, back], span);
                        let done_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "short local branch and index was just pushed"
                        )]
                        {
                            self.code.insts[jz_idx].bytes[1] = (done_off - after_jz) as u8;
                        }
                        self.emit_mov_gpr32(ECX, EDX, span);
                    }
                    IntUnOp::BitReverse => {
                        // Baseline i686 loop: edx = 0; eax = wbits; loop { shr ecx, 1; rcl edx, 1; dec eax; jnz loop }
                        self.code.push(vec![0x50], span); // push eax
                        self.code.push(vec![0x31, modrm(3, EDX, EDX)], span); // xor edx, edx
                        self.emit_mov_imm32(EAX, wbits, span);
                        let loop_off = self.code.byte_offset;
                        self.code.push(vec![0xD1, modrm(3, 5, ECX)], span); // shr ecx, 1
                        self.code.push(vec![0xD1, modrm(3, 2, EDX)], span); // rcl edx, 1
                        self.code.push(vec![0x48 + EAX], span); // dec eax
                        #[expect(
                            clippy::cast_possible_truncation,
                            reason = "short negative loop displacement"
                        )]
                        let back = loop_off.wrapping_sub(self.code.byte_offset + 2) as u8;
                        self.code.push(vec![0x75, back], span); // jnz loop
                        self.code.push(vec![0x58], span); // pop eax
                        self.emit_mov_gpr32(ECX, EDX, span);
                    }
                }
                if *width == IntWidth::I8 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0, 0, 0], span);
                } else if *width == IntWidth::I16 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0xFF, 0, 0], span);
                }
                self.store_vreg_from_phys(*dst, ECX, span);
            }
            LirInstKind::FloatBin {
                op,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, XMM6, span);
                let r = self.load_vreg(*rhs, XMM7, span);
                let is64 = *fk == LirFloatKind::F64;
                if matches!(op, FloatBinOp::FMin | FloatBinOp::FMax) {
                    self.emit_mov_fpr(XMM6, l, is64, span);
                    self.emit_mov_fpr(XMM7, r, is64, span);
                    self.emit_fminmax(is64, *op == FloatBinOp::FMax, span);
                    self.store_vreg_from_phys(*dst, XMM6, span);
                } else {
                    let d = self.dst_reg(*dst, XMM6);
                    let pfx = if is64 { 0xF2 } else { 0xF3 };
                    let rhs_reg = if d == r && d != l {
                        self.emit_mov_fpr(XMM7, r, is64, span);
                        XMM7
                    } else {
                        r
                    };
                    self.emit_mov_fpr(d, l, is64, span);
                    let opc = match op {
                        FloatBinOp::FAdd => 0x58,
                        FloatBinOp::FSub => 0x5C,
                        FloatBinOp::FMul => 0x59,
                        _ => 0x5E, // FDiv
                    };
                    self.code
                        .push(vec![pfx, 0x0F, opc, modrm(3, d, rhs_reg)], span);
                    self.commit_dst(*dst, d, span);
                }
            }
            LirInstKind::FloatUnary {
                op,
                kind: fk,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, XMM6, span);
                let d = self.dst_reg(*dst, XMM6);
                let is64 = *fk == LirFloatKind::F64;
                match op {
                    FloatUnOp::FSqrt => {
                        let pfx = if is64 { 0xF2 } else { 0xF3 };
                        self.code.push(vec![pfx, 0x0F, 0x51, modrm(3, d, s)], span);
                    }
                    FloatUnOp::FNeg | FloatUnOp::FAbs => {
                        self.emit_mov_fpr(d, s, is64, span);
                        if is64 {
                            if matches!(op, FloatUnOp::FNeg) {
                                // Construct 64-bit sign-bit mask 0x8000_0000_0000_0000 in XMM7.
                                self.emit_mov_imm32(ECX, 0x8000_0000, span);
                                self.code
                                    .push(vec![0x66, 0x0F, 0x6E, modrm(3, XMM7, ECX)], span);
                                self.code.push(vec![0x66, 0x0F, 0x73, 0xF7, 32], span); // psllq xmm7, 32
                                self.code
                                    .push(vec![0x66, 0x0F, 0x57, modrm(3, d, XMM7)], span); // xorpd
                            } else {
                                // Construct 64-bit abs mask 0x7FFF_FFFF_FFFF_FFFF in XMM7.
                                self.code.push(vec![0x66, 0x0F, 0x76, 0xFF], span); // pcmpeqd xmm7, xmm7
                                self.code.push(vec![0x66, 0x0F, 0x73, 0xD7, 1], span); // psrlq xmm7, 1
                                self.code
                                    .push(vec![0x66, 0x0F, 0x54, modrm(3, d, XMM7)], span); // andpd
                            }
                        } else {
                            self.emit_mov_imm32(
                                ECX,
                                if matches!(op, FloatUnOp::FNeg) {
                                    0x8000_0000
                                } else {
                                    0x7FFF_FFFF
                                },
                                span,
                            );
                            self.code
                                .push(vec![0x66, 0x0F, 0x6E, modrm(3, XMM7, ECX)], span);
                            let opc = if matches!(op, FloatUnOp::FNeg) {
                                0x57
                            } else {
                                0x54
                            };
                            self.code.push(vec![0x0F, opc, modrm(3, d, XMM7)], span);
                        }
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntCmp {
                pred,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, ECX, span);
                let r = self.load_vreg(*rhs, EDX, span);
                let d = self.dst_reg(*dst, ECX);
                let signed = matches!(
                    pred,
                    IntPred::SLt | IntPred::SLe | IntPred::SGt | IntPred::SGe
                );
                let (cmp_l, cmp_r) = if matches!(width, IntWidth::I8 | IntWidth::I16) {
                    self.emit_mov_gpr32(ECX, l, span);
                    self.emit_mov_gpr32(EDX, r, span);
                    let ext_op = match (signed, width) {
                        (true, IntWidth::I8) => 0xBE,
                        (true, _) => 0xBF,
                        (false, IntWidth::I8) => 0xB6,
                        (false, _) => 0xB7,
                    };
                    self.code.push(vec![0x0F, ext_op, modrm(3, ECX, ECX)], span);
                    self.code.push(vec![0x0F, ext_op, modrm(3, EDX, EDX)], span);
                    (ECX, EDX)
                } else {
                    (l, r)
                };
                self.code.push(vec![0x39, modrm(3, cmp_r, cmp_l)], span); // cmp cmp_l, cmp_r
                let cc = match pred {
                    IntPred::Eq => 0x04,
                    IntPred::Ne => 0x05,
                    IntPred::SLt => 0x0C,
                    IntPred::SLe => 0x0E,
                    IntPred::SGt => 0x0F,
                    IntPred::SGe => 0x0D,
                    IntPred::ULt => 0x02,
                    IntPred::ULe => 0x06,
                    IntPred::UGt => 0x07,
                    IntPred::UGe => 0x03,
                };
                self.emit_setcc_reg32(cc, d, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCmp {
                pred,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let l = self.load_vreg(*lhs, XMM6, span);
                let r = self.load_vreg(*rhs, XMM7, span);
                let d = self.dst_reg(*dst, ECX);
                self.emit_ucomis(l, r, *fk == LirFloatKind::F64, span);
                // Exact IEEE-754 ucomiss/ucomisd flag combinations (NaN sets ZF=1, PF=1, CF=1):
                // `emit_setcc_reg32` preserves EFLAGS across consecutive checks.
                match pred {
                    FloatPred::OEq => {
                        self.emit_setcc_reg32(0x04, ECX, span); // e
                        self.emit_setcc_reg32(0x0B, EDX, span); // np
                        self.code.push(vec![0x21, modrm(3, EDX, ECX)], span); // and ecx, edx
                        self.emit_mov_gpr32(d, ECX, span);
                    }
                    FloatPred::OLt => {
                        self.emit_setcc_reg32(0x02, ECX, span); // b
                        self.emit_setcc_reg32(0x0B, EDX, span); // np
                        self.code.push(vec![0x21, modrm(3, EDX, ECX)], span); // and ecx, edx
                        self.emit_mov_gpr32(d, ECX, span);
                    }
                    FloatPred::OLe => {
                        self.emit_setcc_reg32(0x06, ECX, span); // be
                        self.emit_setcc_reg32(0x0B, EDX, span); // np
                        self.code.push(vec![0x21, modrm(3, EDX, ECX)], span); // and ecx, edx
                        self.emit_mov_gpr32(d, ECX, span);
                    }
                    FloatPred::UNe => {
                        self.emit_setcc_reg32(0x05, ECX, span); // ne
                        self.emit_setcc_reg32(0x0A, EDX, span); // p
                        self.code.push(vec![0x09, modrm(3, EDX, ECX)], span); // or ecx, edx
                        self.emit_mov_gpr32(d, ECX, span);
                    }
                    FloatPred::UGt => {
                        self.emit_setcc_reg32(0x07, ECX, span); // a
                        self.emit_setcc_reg32(0x0A, EDX, span); // p
                        self.code.push(vec![0x09, modrm(3, EDX, ECX)], span); // or ecx, edx
                        self.emit_mov_gpr32(d, ECX, span);
                    }
                    FloatPred::UGe => {
                        self.emit_setcc_reg32(0x03, ECX, span); // ae
                        self.emit_setcc_reg32(0x0A, EDX, span); // p
                        self.code.push(vec![0x09, modrm(3, EDX, ECX)], span); // or ecx, edx
                        self.emit_mov_gpr32(d, ECX, span);
                    }
                    _ => {
                        let cc = match pred {
                            FloatPred::UEq => 0x04, // e (ZF=1: eq or NaN)
                            FloatPred::ONe => 0x05, // ne (ZF=0: < or >, never NaN)
                            FloatPred::OGt => 0x07, // a (CF=0 && ZF=0)
                            FloatPred::OGe => 0x03, // ae (CF=0)
                            FloatPred::ULt => 0x02, // b (CF=1: < or NaN)
                            FloatPred::ULe => 0x06, // be (CF=1 || ZF=1: <= or NaN)
                            FloatPred::Ord => 0x0B, // np (PF=0)
                            _ => 0x0A,              // p (PF=1: Uno)
                        };
                        self.emit_setcc_reg32(cc, d, span);
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Select {
                dst,
                cond,
                then_val,
                else_val,
            } => {
                let c = self.load_vreg(*cond, ECX, span);
                self.code
                    .push(vec![0xF7, modrm(3, 0, c), 0xFF, 0x00, 0x00, 0x00], span); // test c, 0xff
                if self.func.vreg(*dst).class == RegClass::Gpr {
                    let t = self.load_vreg(*then_val, ECX, span);
                    let e = self.load_vreg(*else_val, EDX, span);
                    let d = self.dst_reg(*dst, ECX);
                    if d == t {
                        self.code.push(vec![0x0F, 0x44, modrm(3, d, e)], span); // cmove d, e
                    } else {
                        self.emit_mov_gpr32(d, e, span);
                        self.code.push(vec![0x0F, 0x45, modrm(3, d, t)], span); // cmovne d, t
                    }
                    self.commit_dst(*dst, d, span);
                } else {
                    let t = self.load_vreg(*then_val, XMM6, span);
                    let e = self.load_vreg(*else_val, XMM7, span);
                    let d = self.dst_reg(*dst, XMM6);
                    let is64 = self.func.vreg(*dst).ty == LirType::F64;
                    if d == t {
                        let jnz_idx = self.code.push(vec![0x75, 0], span); // jnz skip
                        let after_j = self.code.byte_offset;
                        self.emit_mov_fpr(d, e, is64, span);
                        let done_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "short local skip offset and jnz_idx was just pushed"
                        )]
                        {
                            self.code.insts[jnz_idx].bytes[1] = (done_off - after_j) as u8;
                        }
                    } else {
                        self.emit_mov_fpr(d, e, is64, span);
                        let jz_idx = self.code.push(vec![0x74, 0], span); // jz skip
                        let after_j = self.code.byte_offset;
                        self.emit_mov_fpr(d, t, is64, span);
                        let done_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "short local skip offset and jz_idx was just pushed"
                        )]
                        {
                            self.code.insts[jz_idx].bytes[1] = (done_off - after_j) as u8;
                        }
                    }
                    self.commit_dst(*dst, d, span);
                }
            }
            LirInstKind::IntExtend {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, ECX, span);
                let d = self.dst_reg(*dst, ECX);
                match (signed, from) {
                    (false, IntWidth::I8) => {
                        self.emit_mov_gpr32(ECX, s, span);
                        self.code.push(vec![0x0F, 0xB6, modrm(3, d, ECX)], span);
                    }
                    (true, IntWidth::I8) => {
                        self.emit_mov_gpr32(ECX, s, span);
                        self.code.push(vec![0x0F, 0xBE, modrm(3, d, ECX)], span);
                        if *to == IntWidth::I16 {
                            self.code.push(vec![0x0F, 0xB7, modrm(3, d, d)], span); // movzx d, d16
                        }
                    }
                    (false, IntWidth::I16) => {
                        self.code.push(vec![0x0F, 0xB7, modrm(3, d, s)], span);
                    }
                    _ => {
                        self.code.push(vec![0x0F, 0xBF, modrm(3, d, s)], span);
                    }
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntTrunc { to, dst, src, .. } => {
                let s = self.load_vreg(*src, ECX, span);
                let d = self.dst_reg(*dst, ECX);
                self.emit_mov_gpr32(d, s, span);
                if *to == IntWidth::I8 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, d), 0xFF, 0, 0, 0], span);
                } else {
                    self.code
                        .push(vec![0x81, modrm(3, 4, d), 0xFF, 0xFF, 0, 0], span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::FloatCast { from, dst, src, .. } => {
                let s = self.load_vreg(*src, XMM6, span);
                let d = self.dst_reg(*dst, XMM6);
                let pfx = if *from == LirFloatKind::F32 {
                    0xF3
                } else {
                    0xF2
                };
                self.code.push(vec![pfx, 0x0F, 0x5A, modrm(3, d, s)], span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::IntToFloat {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                let s = self.load_vreg(*src, ECX, span);
                self.emit_mov_gpr32(ECX, s, span);
                let d = self.dst_reg(*dst, XMM6);
                let pfx = if *to == LirFloatKind::F64 { 0xF2 } else { 0xF3 };
                match (signed, from) {
                    (true, IntWidth::I8) => {
                        self.code.push(vec![0x0F, 0xBE, modrm(3, ECX, ECX)], span);
                        self.code
                            .push(vec![pfx, 0x0F, 0x2A, modrm(3, d, ECX)], span);
                    }
                    (true, IntWidth::I16) => {
                        self.code.push(vec![0x0F, 0xBF, modrm(3, ECX, ECX)], span);
                        self.code
                            .push(vec![pfx, 0x0F, 0x2A, modrm(3, d, ECX)], span);
                    }
                    (false, IntWidth::I8) => {
                        self.code.push(vec![0x0F, 0xB6, modrm(3, ECX, ECX)], span);
                        self.code
                            .push(vec![pfx, 0x0F, 0x2A, modrm(3, d, ECX)], span);
                    }
                    (false, IntWidth::I16) => {
                        self.code.push(vec![0x0F, 0xB7, modrm(3, ECX, ECX)], span);
                        self.code
                            .push(vec![pfx, 0x0F, 0x2A, modrm(3, d, ECX)], span);
                    }
                    (true, _) => {
                        self.code
                            .push(vec![pfx, 0x0F, 0x2A, modrm(3, d, ECX)], span);
                    }
                    (false, _) if *to == LirFloatKind::F64 => {
                        // Unsigned 32-bit -> f64: every u32 is exactly representable in IEEE-754
                        // binary64. Convert as signed i32 via `cvtsi2sd`; if bit 31 was set
                        // (negative as i32), add 2^32 (`0x41F0_0000_0000_0000`).
                        self.code
                            .push(vec![0xF2, 0x0F, 0x2A, modrm(3, d, ECX)], span); // cvtsi2sd d, ecx
                        self.code.push(vec![0x85, modrm(3, ECX, ECX)], span); // test ecx, ecx
                        let jns_idx = self.code.push(vec![0x79, 0], span); // jns done
                        let after_jns = self.code.byte_offset;
                        self.emit_mov_imm32(EDX, 0x41F0_0000, span); // high 32 bits of 2.0^32 (f64)
                        self.code
                            .push(vec![0x66, 0x0F, 0x6E, modrm(3, XMM7, EDX)], span); // movd xmm7, edx
                        self.code.push(vec![0x66, 0x0F, 0x73, 0xF7, 32], span); // psllq xmm7, 32
                        self.code
                            .push(vec![0xF2, 0x0F, 0x58, modrm(3, d, XMM7)], span); // addsd d, xmm7
                        let done_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "short local branch and index was just pushed"
                        )]
                        {
                            self.code.insts[jns_idx].bytes[1] = (done_off - after_jns) as u8;
                        }
                    }
                    (false, _) => {
                        // Unsigned 32-bit -> f32: halve with sticky bit when bit 31 is set.
                        self.code.push(vec![0x85, modrm(3, ECX, ECX)], span); // test ecx, ecx
                        let jns_idx = self.code.push(vec![0x79, 0], span);
                        let after_jns = self.code.byte_offset;
                        self.emit_mov_gpr32(EDX, ECX, span);
                        self.code.push(vec![0xD1, modrm(3, 5, ECX)], span); // shr ecx, 1
                        self.code.push(vec![0x83, modrm(3, 4, EDX), 1], span); // and edx, 1
                        self.code.push(vec![0x09, modrm(3, EDX, ECX)], span); // or ecx, edx
                        self.code
                            .push(vec![0xF3, 0x0F, 0x2A, modrm(3, d, ECX)], span);
                        self.code.push(vec![0xF3, 0x0F, 0x58, modrm(3, d, d)], span); // addss d, d
                        let jmp_idx = self.code.push(vec![0xEB, 0], span);
                        let pos_off = self.code.byte_offset;
                        self.code
                            .push(vec![0xF3, 0x0F, 0x2A, modrm(3, d, ECX)], span);
                        let done_off = self.code.byte_offset;
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::indexing_slicing,
                            reason = "short local branches and indices were just pushed"
                        )]
                        {
                            self.code.insts[jns_idx].bytes[1] = (pos_off - after_jns) as u8;
                            self.code.insts[jmp_idx].bytes[1] = (done_off - pos_off) as u8;
                        }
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
                let s = self.load_vreg(*src, XMM6, span);
                let d = self.dst_reg(*dst, ECX);
                let is_f64 = *from == LirFloatKind::F64;
                let pfx = if is_f64 { 0xF2 } else { 0xF3 };
                if *signed || matches!(to, IntWidth::I8 | IntWidth::I16) {
                    self.code.push(vec![pfx, 0x0F, 0x2C, modrm(3, d, s)], span);
                } else {
                    // Unsigned float -> u32: compare against 2^31; if >= 2^31, subtract 2^31,
                    // convert as signed i32, then toggle bit 31.
                    if is_f64 {
                        self.emit_mov_imm32(EDX, 0x41E0_0000, span); // high 32 bits of 2.0^31 (f64)
                        self.code
                            .push(vec![0x66, 0x0F, 0x6E, modrm(3, XMM7, EDX)], span);
                        self.code.push(vec![0x66, 0x0F, 0x73, 0xF7, 32], span); // psllq xmm7, 32
                        self.code
                            .push(vec![0x66, 0x0F, 0x2E, modrm(3, s, XMM7)], span); // ucomisd
                    } else {
                        self.emit_mov_imm32(EDX, 0x4F00_0000, span); // 2.0^31 (f32)
                        self.code
                            .push(vec![0x66, 0x0F, 0x6E, modrm(3, XMM7, EDX)], span);
                        self.code.push(vec![0x0F, 0x2E, modrm(3, s, XMM7)], span); // ucomiss
                    }
                    let jae_idx = self.code.push(vec![0x73, 0], span);
                    let after_jae = self.code.byte_offset;
                    self.code.push(vec![pfx, 0x0F, 0x2C, modrm(3, d, s)], span);
                    let jmp_idx = self.code.push(vec![0xEB, 0], span);
                    let big_off = self.code.byte_offset;
                    self.emit_mov_fpr(XMM6, s, is_f64, span);
                    self.code
                        .push(vec![pfx, 0x0F, 0x5C, modrm(3, XMM6, XMM7)], span); // subss/sd
                    self.code
                        .push(vec![pfx, 0x0F, 0x2C, modrm(3, d, XMM6)], span);
                    self.code
                        .push(vec![0x81, modrm(3, 6, d), 0, 0, 0, 0x80], span); // xor d, 0x80000000
                    let done_off = self.code.byte_offset;
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::indexing_slicing,
                        reason = "short local branches and indices were just pushed"
                    )]
                    {
                        self.code.insts[jae_idx].bytes[1] = (big_off - after_jae) as u8;
                        self.code.insts[jmp_idx].bytes[1] = (done_off - big_off) as u8;
                    }
                }
                if *to == IntWidth::I8 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, d), 0xFF, 0, 0, 0], span);
                } else if *to == IntWidth::I16 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, d), 0xFF, 0xFF, 0, 0], span);
                }
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::BitCast { dst, src } => {
                let sc = self.func.vreg(*src).class;
                let dc = self.func.vreg(*dst).class;
                match (sc, dc) {
                    (RegClass::Gpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, ECX, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                    (RegClass::Gpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, ECX, span);
                        let d = self.dst_reg(*dst, XMM6);
                        self.emit_mov_gpr_to_fpr(d, s, span);
                        self.commit_dst(*dst, d, span);
                    }
                    (RegClass::Fpr, RegClass::Gpr) => {
                        let s = self.load_vreg(*src, XMM6, span);
                        let d = self.dst_reg(*dst, ECX);
                        self.emit_mov_fpr_to_gpr(d, s, span);
                        self.commit_dst(*dst, d, span);
                    }
                    (RegClass::Fpr, RegClass::Fpr) => {
                        let s = self.load_vreg(*src, XMM6, span);
                        self.store_vreg_from_phys(*dst, s, span);
                    }
                }
            }
            LirInstKind::PtrAdd { dst, base, offset } => {
                let b = self.load_vreg(*base, ECX, span);
                let o = self.load_vreg(*offset, EDX, span);
                let d = self.dst_reg(*dst, ECX);
                let o_r = if o == d {
                    self.emit_mov_gpr32(EDX, o, span);
                    EDX
                } else {
                    o
                };
                self.emit_mov_gpr32(d, b, span);
                self.code.push(vec![0x01, modrm(3, o_r, d)], span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::PtrAddImm { dst, base, offset } => {
                let b = self.load_vreg(*base, ECX, span);
                let d = self.dst_reg(*dst, ECX);
                #[expect(clippy::cast_possible_truncation, reason = "32-bit offset")]
                self.emit_lea_mem(d, b, *offset as i32, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::Load {
                dst, addr, size, ..
            } => {
                let (base, disp) = self.emit_addr_to_reg(*addr, EDX, span);
                match self.func.vreg(*dst).class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, ECX);
                        self.emit_load_gpr_mem(d, base, disp, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, XMM6);
                        self.emit_load_fpr_mem(d, base, disp, *size, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
            LirInstKind::Store {
                addr, val, size, ..
            } => {
                let (base, disp) = self.emit_addr_to_reg(*addr, EDX, span);
                match self.func.vreg(*val).class {
                    RegClass::Gpr => {
                        let v = self.load_vreg(*val, ECX, span);
                        self.emit_store_gpr_mem(v, base, disp, *size, span);
                    }
                    RegClass::Fpr => {
                        let v = self.load_vreg(*val, XMM6, span);
                        self.emit_store_fpr_mem(v, base, disp, *size, span);
                    }
                }
            }
            LirInstKind::MemCopy { dst, src, len, .. } => {
                // Stage all 3 operands via the stack before writing EDI/ESI/ECX so no live
                // input in EDI/ESI is overwritten before being read.
                self.code.push(vec![0x57], span); // push edi
                self.code.push(vec![0x56], span); // push esi
                let d = self.load_vreg(*dst, ECX, span);
                self.code.push(vec![0x50 + d], span); // push dst
                let s = self.load_vreg(*src, ECX, span);
                self.code.push(vec![0x50 + s], span); // push src
                let n = self.load_vreg(*len, ECX, span);
                self.emit_mov_gpr32(ECX, n, span);
                self.code.push(vec![0x58 + ESI], span); // pop esi
                self.code.push(vec![0x58 + EDI], span); // pop edi
                self.code.push(vec![0xF3, 0xA4], span); // rep movsb
                self.code.push(vec![0x5E], span); // pop esi
                self.code.push(vec![0x5F], span); // pop edi
            }
            LirInstKind::MemMove { dst, src, len, .. } => {
                self.code.push(vec![0x57], span); // push edi
                self.code.push(vec![0x56], span); // push esi
                let d = self.load_vreg(*dst, ECX, span);
                self.code.push(vec![0x50 + d], span); // push dst
                let s = self.load_vreg(*src, ECX, span);
                self.code.push(vec![0x50 + s], span); // push src
                let n = self.load_vreg(*len, ECX, span);
                self.emit_mov_gpr32(ECX, n, span);
                self.code.push(vec![0x58 + ESI], span); // pop esi
                self.code.push(vec![0x58 + EDI], span); // pop edi
                self.code.push(vec![0x85, modrm(3, ECX, ECX)], span); // test ecx, ecx
                let jz_idx = self.code.push(vec![0x74, 0], span);
                let after_jz = self.code.byte_offset;
                self.code.push(vec![0x39, modrm(3, ESI, EDI)], span); // cmp edi, esi
                let jbe_idx = self.code.push(vec![0x76, 0], span); // jbe fwd
                let after_jbe = self.code.byte_offset;
                // Backward copy (dst > src): edi += ecx - 1; esi += ecx - 1; std; rep movsb; cld
                self.code.push(vec![0x8D, 0x7C, 0x0F, 0xFF], span); // lea edi, [edi+ecx-1]
                self.code.push(vec![0x8D, 0x74, 0x0E, 0xFF], span); // lea esi, [esi+ecx-1]
                self.code.push(vec![0xFD], span); // std
                self.code.push(vec![0xF3, 0xA4], span); // rep movsb
                self.code.push(vec![0xFC], span); // cld
                let jmp_idx = self.code.push(vec![0xEB, 0], span);
                let fwd_off = self.code.byte_offset;
                self.code.push(vec![0xF3, 0xA4], span); // rep movsb
                let done_off = self.code.byte_offset;
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::indexing_slicing,
                    reason = "short local branches and indices were just pushed"
                )]
                {
                    self.code.insts[jz_idx].bytes[1] = (done_off - after_jz) as u8;
                    self.code.insts[jbe_idx].bytes[1] = (fwd_off - after_jbe) as u8;
                    self.code.insts[jmp_idx].bytes[1] = (done_off - fwd_off) as u8;
                }
                self.code.push(vec![0x5E], span); // pop esi
                self.code.push(vec![0x5F], span); // pop edi
            }
            LirInstKind::MemSet { dst, byte, len, .. } => {
                self.code.push(vec![0x57], span); // push edi
                self.code.push(vec![0x50], span); // push eax
                let d = self.load_vreg(*dst, ECX, span);
                self.code.push(vec![0x50 + d], span); // push dst
                let bv = self.load_vreg(*byte, ECX, span);
                self.code.push(vec![0x50 + bv], span); // push byte
                let n = self.load_vreg(*len, ECX, span);
                self.emit_mov_gpr32(ECX, n, span);
                self.code.push(vec![0x58 + EAX], span); // pop eax
                self.code.push(vec![0x58 + EDI], span); // pop edi
                self.code.push(vec![0xF3, 0xAA], span); // rep stosb
                self.code.push(vec![0x58], span); // pop eax
                self.code.push(vec![0x5F], span); // pop edi
            }
            LirInstKind::DynAlloca { dst, bytes, align } => {
                let n = self.load_vreg(*bytes, ECX, span);
                let align_mask = !((*align).max(16) - 1);
                self.code.push(vec![0x29, modrm(3, n, ESP)], span); // sub esp, n
                self.emit_mov_imm32(ECX, align_mask, span);
                self.code.push(vec![0x21, modrm(3, ECX, ESP)], span); // and esp, ecx
                let d = self.dst_reg(*dst, ECX);
                self.emit_mov_gpr32(d, ESP, span);
                self.commit_dst(*dst, d, span);
                // Preserve outgoing cdecl call-argument reservation below the allocated buffer
                // while keeping ESP 16-byte aligned.
                let outgoing = align_up_u32(self.func.frame.outgoing_arg_size, 16)
                    .unwrap_or(self.func.frame.outgoing_arg_size);
                if outgoing > 0 {
                    let mut b = vec![0x81, 0xEC]; // sub esp, imm32
                    b.extend_from_slice(&outgoing.to_le_bytes());
                    self.code.push(b, span);
                }
            }
            LirInstKind::StackSave { dst } => {
                let d = self.dst_reg(*dst, ECX);
                self.emit_mov_gpr32(d, ESP, span);
                self.commit_dst(*dst, d, span);
            }
            LirInstKind::StackRestore { ptr } => {
                let p = self.load_vreg(*ptr, ECX, span);
                self.emit_mov_gpr32(ESP, p, span);
            }
            LirInstKind::AtomicLoad { dst, ptr, size, .. } => {
                let p = self.load_vreg(*ptr, EDX, span);
                self.emit_load_gpr_mem(ECX, p, 0, *size, span);
                self.store_vreg_from_gpr(*dst, ECX, span);
            }
            LirInstKind::AtomicStore { ptr, val, size, .. } => {
                let p = self.load_vreg(*ptr, EDX, span);
                let v = self.load_vreg_as_gpr(*val, ECX, span);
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
                // Real hardware-atomic LOCK CMPXCHG loop preserving EAX/EBX with zero aliasing.
                self.code.push(vec![0x50], span); // push eax
                self.code.push(vec![0x53], span); // push ebx
                let p = self.load_vreg(*ptr, EDX, span);
                self.code.push(vec![0x50 + p], span); // push ptr
                let v = self.load_vreg(*val, ECX, span);
                self.emit_mov_gpr32(EBX, v, span); // ebx = val
                self.code.push(vec![0x58 + EDX], span); // pop edx (ptr)
                match (op, size) {
                    (AtomicRmwOp::SMax | AtomicRmwOp::SMin, MemSize::B1) => {
                        self.code.push(vec![0x0F, 0xBE, modrm(3, EBX, EBX)], span);
                    }
                    (AtomicRmwOp::SMax | AtomicRmwOp::SMin, MemSize::B2) => {
                        self.code.push(vec![0x0F, 0xBF, modrm(3, EBX, EBX)], span);
                    }
                    (AtomicRmwOp::UMax | AtomicRmwOp::UMin, MemSize::B1) => {
                        self.code.push(vec![0x0F, 0xB6, modrm(3, EBX, EBX)], span);
                    }
                    (AtomicRmwOp::UMax | AtomicRmwOp::UMin, MemSize::B2) => {
                        self.code.push(vec![0x0F, 0xB7, modrm(3, EBX, EBX)], span);
                    }
                    _ => {}
                }
                self.emit_load_gpr_mem(EAX, EDX, 0, *size, span);
                let loop_off = self.code.byte_offset;
                match op {
                    AtomicRmwOp::Xchg => self.emit_mov_gpr32(ECX, EBX, span),
                    AtomicRmwOp::Add => {
                        self.emit_mov_gpr32(ECX, EAX, span);
                        self.code.push(vec![0x01, modrm(3, EBX, ECX)], span);
                    }
                    AtomicRmwOp::Sub => {
                        self.emit_mov_gpr32(ECX, EAX, span);
                        self.code.push(vec![0x29, modrm(3, EBX, ECX)], span);
                    }
                    AtomicRmwOp::And => {
                        self.emit_mov_gpr32(ECX, EAX, span);
                        self.code.push(vec![0x21, modrm(3, EBX, ECX)], span);
                    }
                    AtomicRmwOp::Or => {
                        self.emit_mov_gpr32(ECX, EAX, span);
                        self.code.push(vec![0x09, modrm(3, EBX, ECX)], span);
                    }
                    AtomicRmwOp::Xor => {
                        self.emit_mov_gpr32(ECX, EAX, span);
                        self.code.push(vec![0x31, modrm(3, EBX, ECX)], span);
                    }
                    AtomicRmwOp::Nand => {
                        self.emit_mov_gpr32(ECX, EAX, span);
                        self.code.push(vec![0x21, modrm(3, EBX, ECX)], span);
                        self.code.push(vec![0xF7, modrm(3, 2, ECX)], span); // not ecx
                    }
                    AtomicRmwOp::SMax
                    | AtomicRmwOp::SMin
                    | AtomicRmwOp::UMax
                    | AtomicRmwOp::UMin => {
                        let signed = matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin);
                        match (signed, size) {
                            (true, MemSize::B1) => {
                                self.code.push(vec![0x0F, 0xBE, modrm(3, ECX, EAX)], span);
                            }
                            (true, MemSize::B2) => {
                                self.code.push(vec![0x0F, 0xBF, modrm(3, ECX, EAX)], span);
                            }
                            (false, MemSize::B1) => {
                                self.code.push(vec![0x0F, 0xB6, modrm(3, ECX, EAX)], span);
                            }
                            (false, MemSize::B2) => {
                                self.code.push(vec![0x0F, 0xB7, modrm(3, ECX, EAX)], span);
                            }
                            _ => self.emit_mov_gpr32(ECX, EAX, span),
                        }
                        self.code.push(vec![0x39, modrm(3, EBX, ECX)], span); // cmp ecx, ebx
                        let cc = match op {
                            AtomicRmwOp::SMax => 0x4C, // cmovl (old <s val => val)
                            AtomicRmwOp::SMin => 0x4F, // cmovg (old >s val => val)
                            AtomicRmwOp::UMax => 0x42, // cmovb (old <u val => val)
                            _ => 0x47,                 // cmova (old >u val => val)
                        };
                        self.code.push(vec![0x0F, cc, modrm(3, ECX, EBX)], span);
                    }
                }
                let mut b = match size {
                    MemSize::B1 => vec![0xF0, 0x0F, 0xB0], // lock cmpxchg [edx], cl
                    MemSize::B2 => vec![0xF0, 0x66, 0x0F, 0xB1], // lock cmpxchg [edx], cx
                    MemSize::B4 | MemSize::B8 => vec![0xF0, 0x0F, 0xB1],
                };
                push_modrm_disp(&mut b, ECX, EDX, 0);
                self.code.push(b, span);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "short negative CAS retry displacement"
                )]
                let rel8 = loop_off.wrapping_sub(self.code.byte_offset + 2) as u8;
                self.code.push(vec![0x75, rel8], span); // jne loop
                self.emit_mov_gpr32(ECX, EAX, span);
                if *size == MemSize::B1 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0, 0, 0], span);
                } else if *size == MemSize::B2 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0xFF, 0, 0], span);
                }
                self.code.push(vec![0x5B], span); // pop ebx
                self.code.push(vec![0x58], span); // pop eax
                self.store_vreg_from_phys(*dst, ECX, span);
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
                // Save EAX so any live VReg in EAX is preserved, stage operands via stack, and
                // emit width-exact `lock cmpxchg` for B1/B2/B4.
                self.code.push(vec![0x50], span); // push eax
                let p = self.load_vreg(*ptr, EDX, span);
                self.code.push(vec![0x50 + p], span); // push ptr
                let exp = self.load_vreg_as_gpr(*expected, ECX, span);
                self.code.push(vec![0x50 + exp], span); // push expected
                let des = self.load_vreg_as_gpr(*desired, ECX, span);
                self.emit_mov_gpr32(ECX, des, span); // ecx = desired
                self.code.push(vec![0x58 + EAX], span); // pop eax (expected)
                self.code.push(vec![0x58 + EDX], span); // pop edx (ptr)
                let mut b = match size {
                    MemSize::B1 => vec![0xF0, 0x0F, 0xB0],
                    MemSize::B2 => vec![0xF0, 0x66, 0x0F, 0xB1],
                    MemSize::B4 | MemSize::B8 => vec![0xF0, 0x0F, 0xB1],
                };
                push_modrm_disp(&mut b, ECX, EDX, 0);
                self.code.push(b, span);
                self.emit_setcc_reg32(0x04, EDX, span); // edx = (ZF == 1)
                self.emit_mov_gpr32(ECX, EAX, span); // ecx = old
                if *size == MemSize::B1 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0, 0, 0], span);
                } else if *size == MemSize::B2 {
                    self.code
                        .push(vec![0x81, modrm(3, 4, ECX), 0xFF, 0xFF, 0, 0], span);
                }
                self.code.push(vec![0x58], span); // pop eax
                self.store_vreg_from_gpr(*old_dst, ECX, span);
                self.store_vreg_from_phys(*ok_dst, EDX, span);
            }
            LirInstKind::Fence { .. } => {
                self.code.push(vec![0x0F, 0xAE, 0xF0], span); // mfence
            }
            LirInstKind::Call {
                callee, args, rets, ..
            } => {
                self.emit_call_args(args, span);
                match callee {
                    LirCallee::Direct(fid) => {
                        let _ = self.code.push_with_fixup(
                            vec![0xE8, 0, 0, 0, 0],
                            span,
                            EmittedFixup {
                                offset: 1,
                                width: 4,
                                target: LirSymbolRef::Func(*fid),
                                kind: RelocKind::Relative32,
                                addend: -4,
                                pc_relative: Some(true),
                            },
                        );
                    }
                    LirCallee::Indirect(p) => {
                        let r = self.load_vreg(*p, ECX, span);
                        self.code.push(vec![0xFF, modrm(3, 2, r)], span);
                    }
                }
                self.code.record_call_site();
                for class in [RegClass::Gpr, RegClass::Fpr] {
                    let scratch = if class == RegClass::Gpr { ECX } else { XMM6 };
                    let mut reg_moves: Vec<(u8, u8)> = Vec::new();
                    for ret in rets {
                        for &src_phys in ret.loc.reg_opt().as_slice() {
                            if src_phys.class == class {
                                let vdata = self.func.vreg(ret.vreg);
                                let sz = vdata.ty.mem_size_for(self.target);
                                for &alloc in vdata.assigned.as_slice() {
                                    match alloc {
                                        Allocation::Reg(dst_phys) => {
                                            reg_moves.push((dst_phys.index, src_phys.index));
                                        }
                                        Allocation::Stack(slot) => {
                                            let off = self.slot_ebp_off(slot);
                                            if class == RegClass::Gpr {
                                                self.emit_store_gpr_mem(
                                                    src_phys.index,
                                                    EBP,
                                                    off,
                                                    sz,
                                                    span,
                                                );
                                            } else {
                                                self.emit_store_fpr_mem(
                                                    src_phys.index,
                                                    EBP,
                                                    off,
                                                    sz,
                                                    span,
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    emit_parallel_reg_moves(reg_moves, scratch, |d, s| {
                        if class == RegClass::Gpr {
                            self.emit_mov_gpr32(d, s, span);
                        } else {
                            self.emit_mov_fpr(d, s, true, span);
                        }
                    });
                }
            }
            LirInstKind::Spill { slot, src } => {
                let off = self.slot_ebp_off(*slot);
                let vdata = self.func.vreg(*src);
                let sz = vdata.ty.mem_size_for(self.target);
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(*src, ECX, span);
                        self.emit_store_gpr_mem(s, EBP, off, sz, span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(*src, XMM6, span);
                        self.emit_store_fpr_mem(s, EBP, off, sz, span);
                    }
                }
            }
            LirInstKind::Reload { dst, slot } => {
                let off = self.slot_ebp_off(*slot);
                let vdata = self.func.vreg(*dst);
                let sz = vdata.ty.mem_size_for(self.target);
                match vdata.class {
                    RegClass::Gpr => {
                        let d = self.dst_reg(*dst, ECX);
                        self.emit_load_gpr_mem(d, EBP, off, sz, span);
                        self.commit_dst(*dst, d, span);
                    }
                    RegClass::Fpr => {
                        let d = self.dst_reg(*dst, XMM6);
                        self.emit_load_fpr_mem(d, EBP, off, sz, span);
                        self.commit_dst(*dst, d, span);
                    }
                }
            }
        }
        Ok(())
    }

    fn emit_call_args(&mut self, args: &[CallArg], span: Span) {
        for arg in args {
            for &off in arg.loc.stack_opt().as_slice() {
                let vdata = self.func.vreg(arg.vreg);
                let sz = vdata.ty.mem_size_for(self.target);
                match vdata.class {
                    RegClass::Gpr => {
                        let s = self.load_vreg(arg.vreg, ECX, span);
                        self.emit_store_gpr_mem(s, ESP, off, sz, span);
                    }
                    RegClass::Fpr => {
                        let s = self.load_vreg(arg.vreg, XMM6, span);
                        self.emit_store_fpr_mem(s, ESP, off, sz, span);
                    }
                }
            }
        }
    }

    fn emit_jmp(&mut self, target: LirBlockId, span: Span) {
        let idx = self.code.push(vec![0xE9, 0, 0, 0, 0], span);
        self.patches.push(Rel32Patch {
            inst_idx: idx,
            disp_off: 1,
            next_ip: self.code.byte_offset,
            target,
        });
    }

    fn emit_jcc(&mut self, cc2: u8, target: LirBlockId, span: Span) {
        let idx = self.code.push(vec![0x0F, cc2, 0, 0, 0, 0], span);
        self.patches.push(Rel32Patch {
            inst_idx: idx,
            disp_off: 2,
            next_ip: self.code.byte_offset,
            target,
        });
    }

    #[expect(
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR terminators including tail calls with stack args"
    )]
    fn emit_term(&mut self, term: &LirTerm, span: Span) {
        match term {
            LirTerm::Jump(bb) => self.emit_jmp(*bb, span),
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            } => {
                let c = self.load_vreg(*cond, ECX, span);
                self.code
                    .push(vec![0xF7, modrm(3, 0, c), 0xFF, 0x00, 0x00, 0x00], span); // test c, 0xff
                self.emit_jcc(0x85, *then_bb, span); // jne
                self.emit_jmp(*else_bb, span);
            }
            LirTerm::SwitchTable {
                scrutinee,
                default_bb,
                cases,
            } => {
                let mut s = self.load_vreg(*scrutinee, ECX, span);
                let width = self
                    .func
                    .vreg(*scrutinee)
                    .ty
                    .as_int_width()
                    .unwrap_or(IntWidth::I32);
                if matches!(width, IntWidth::I8 | IntWidth::I16) {
                    self.emit_mov_gpr32(ECX, s, span);
                    let ext_op = if width == IntWidth::I8 { 0xB6 } else { 0xB7 };
                    self.code.push(vec![0x0F, ext_op, modrm(3, ECX, ECX)], span);
                    s = ECX;
                }
                for &(key, bb) in cases {
                    #[expect(
                        clippy::cast_possible_truncation,
                        clippy::cast_sign_loss,
                        reason = "32-bit switch key"
                    )]
                    let k = width.trunc(key as u64) as u32;
                    let mut b = vec![0x81, modrm(3, 7, s)]; // cmp s, imm32
                    b.extend_from_slice(&k.to_le_bytes());
                    self.code.push(b, span);
                    self.emit_jcc(0x84, bb, span); // je
                }
                self.emit_jmp(*default_bb, span);
            }
            LirTerm::Return(rets) => {
                for class in [RegClass::Gpr, RegClass::Fpr] {
                    let scratch = if class == RegClass::Gpr { ECX } else { XMM6 };
                    let mut reg_moves: Vec<(u8, u8)> = Vec::new();
                    let mut stack_loads: Vec<(u8, FrameSlotId, MemSize)> = Vec::new();
                    for r in rets {
                        for &dst_phys in r.loc.reg_opt().as_slice() {
                            if dst_phys.class == class {
                                let vdata = self.func.vreg(r.vreg);
                                for &alloc in vdata.assigned.as_slice() {
                                    match alloc {
                                        Allocation::Reg(src_phys) => {
                                            reg_moves.push((dst_phys.index, src_phys.index));
                                        }
                                        Allocation::Stack(slot) => {
                                            stack_loads.push((
                                                dst_phys.index,
                                                slot,
                                                vdata.ty.mem_size_for(self.target),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    emit_parallel_reg_moves(reg_moves, scratch, |d, s| {
                        if class == RegClass::Gpr {
                            self.emit_mov_gpr32(d, s, span);
                        } else {
                            self.emit_mov_fpr(d, s, true, span);
                        }
                    });
                    for (dst, slot, sz) in stack_loads {
                        let off = self.slot_ebp_off(slot);
                        if class == RegClass::Gpr {
                            self.emit_load_gpr_mem(dst, EBP, off, sz, span);
                        } else {
                            self.emit_load_fpr_mem(dst, EBP, off, sz, span);
                        }
                    }
                }
                self.emit_epilogue(span);
                self.code.push(vec![0xC3], span);
            }
            LirTerm::TailCall { callee, args } => {
                let has_stack_args = args.iter().any(|a| a.loc.stack_opt().is_some());
                if has_stack_args {
                    self.emit_call_args(args, span);
                    match callee {
                        LirCallee::Direct(fid) => {
                            let _ = self.code.push_with_fixup(
                                vec![0xE8, 0, 0, 0, 0],
                                span,
                                EmittedFixup {
                                    offset: 1,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: RelocKind::Relative32,
                                    addend: -4,
                                    pc_relative: Some(true),
                                },
                            );
                        }
                        LirCallee::Indirect(p) => {
                            let r = self.load_vreg(*p, ECX, span);
                            self.code.push(vec![0xFF, modrm(3, 2, r)], span); // call r
                        }
                    }
                    self.emit_epilogue(span);
                    self.code.push(vec![0xC3], span); // ret
                } else {
                    match callee {
                        LirCallee::Direct(fid) => {
                            self.emit_epilogue(span);
                            let _ = self.code.push_with_fixup(
                                vec![0xE9, 0, 0, 0, 0],
                                span,
                                EmittedFixup {
                                    offset: 1,
                                    width: 4,
                                    target: LirSymbolRef::Func(*fid),
                                    kind: RelocKind::Relative32,
                                    addend: -4,
                                    pc_relative: Some(true),
                                },
                            );
                        }
                        LirCallee::Indirect(p) => {
                            // Load target into ECX BEFORE emit_epilogue (which never touches ECX).
                            let r = self.load_vreg(*p, ECX, span);
                            self.emit_mov_gpr32(ECX, r, span);
                            self.emit_epilogue(span);
                            self.code.push(vec![0xFF, modrm(3, 4, ECX)], span); // jmp ecx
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

const fn modrm(md: u8, reg: u8, rm: u8) -> u8 {
    ((md & 3) << 6) | ((reg & 7) << 3) | (rm & 7)
}

fn push_modrm_disp(out: &mut Vec<u8>, reg: u8, base: u8, disp: i32) {
    let b = base & 7;
    if disp == 0 && b != EBP {
        out.push(modrm(0, reg, b));
        if b == ESP {
            out.push(0x24);
        }
    } else if i8::try_from(disp).is_ok() {
        out.push(modrm(1, reg, b));
        if b == ESP {
            out.push(0x24);
        }
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "checked i8"
        )]
        out.push(disp as u8);
    } else {
        out.push(modrm(2, reg, b));
        if b == ESP {
            out.push(0x24);
        }
        out.extend_from_slice(&disp.to_le_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn apply_patches_rejects_rel32_overflow() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::X86Linux);
        let nm = m.intern("oob").unwrap();
        let fid = m
            .add_func(LirFunction::new(nm, Linkage::External, sp))
            .unwrap();
        let bb = m.func_mut(fid).add_block(None, sp).unwrap();
        m.func_mut(fid).entry = Some(bb);

        let mut isel = X86_32Isel::new(&m, m.func(fid));
        let idx = isel.code.push(vec![0xE9, 0, 0, 0, 0], sp);
        isel.block_offs.insert(bb, 0x8000_0005);
        isel.patches.push(Rel32Patch {
            inst_idx: idx,
            disp_off: 1,
            next_ip: 5,
            target: bb,
        });
        assert!(matches!(isel.apply_patches(), Err(Error::Codegen(_))));
    }
}

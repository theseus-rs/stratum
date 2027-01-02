//! Matsushita `MN10200` (`mn10200`) 32-bit little-endian CISC instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{Expr, MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Mn10200Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Mn10200Emitter {
    coder: AsmCoder,
}

const MN102_A0: u8 = 4; // scratch address register
const MN102_FP: u8 = 6; // a2
const MN102_SP: u8 = 7; // a3

impl Mn10200Emitter {
    fn is_addr(reg: u8) -> bool {
        reg >= 4
    }

    fn mem_a(&mut self, base: u8, disp: i32) -> Operand {
        let br = self.coder.gpr_reg(base);
        let mut m = MemoryOperand::new();
        m.base = Some(br);
        if disp != 0 {
            m.displacement = Some(Expr::Integer(i128::from(disp)));
        }
        Operand::Memory(m)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if dst != src {
            self.emit_mov_reg(code, dst, src, span);
        }
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "add", &[AsmCoder::imm(i128::from(imm)), d], span);
    }

    /// Ensures `base` is in an address register (`a0..a3`), copying via `a0` if `base` is `d0..d3`.
    fn ensure_addr_reg(&mut self, code: &mut CodeEmitter, base: u8, span: Span) -> u8 {
        if Self::is_addr(base) {
            base
        } else {
            self.emit_mov_reg(code, MN102_A0, base, span);
            MN102_A0
        }
    }
}

impl TargetEmitter for Mn10200Emitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        4 // [FP+0] = return address pushed by jsr
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, MN102_SP, MN102_SP, -alloc, span);
        self.emit_store(code, MN102_FP, MN102_SP, alloc - 4, MemSize::B4, span);
        self.emit_add_imm(code, MN102_FP, MN102_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, MN102_A0, MN102_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, MN102_SP, MN102_FP, span);
        self.emit_mov_reg(code, MN102_FP, MN102_A0, span);
        self.coder.emit(code, "rts", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "break", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        // MN10200 supports 24-bit signed immediate moves into d0..d3 and a0..a3.
        #[expect(clippy::cast_possible_truncation, reason = "24-bit MN10200 immediate")]
        let v24 = ((imm as i32) << 8) >> 8;
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "mov", &[AsmCoder::imm(i128::from(v24)), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        if dst == src {
            return;
        }
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "mov", &[s, d], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Force 24-bit immediate encoding (`mov imm24, dst`: 2-byte prefix/op + 3-byte imm24),
        // then zero the immediate bytes for the linker relocation.
        let d = self.coder.gpr(dst);
        let mut bytes = self
            .coder
            .encode_into(code, "mov", &[AsmCoder::imm(0x1_0000), d]);
        let off = bytes.len().saturating_sub(3);
        #[expect(
            clippy::indexing_slicing,
            reason = "24-bit immediate lies at bytes[off..off+3]"
        )]
        bytes[off..off + 3].fill(0);
        code.push_data_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: off as u64,
                width: 3,
                target,
                kind: RelocKind::Other(4), // R_MN10200_24
                addend,
                pc_relative: Some(false),
            },
        );
    }

    fn emit_load(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        let abase = self.ensure_addr_reg(code, base, span);
        let m = self.mem_a(abase, offset);
        match size {
            MemSize::B1 => {
                if Self::is_addr(dst) {
                    // `movbu` only accepts data registers `d0..d3`; stage via scratch `d3`.
                    let tmp = self.coder.gpr(3);
                    self.coder.emit(code, "movbu", &[m, tmp], span);
                    self.emit_mov_reg(code, dst, 3, span);
                } else {
                    let d = self.coder.gpr(dst);
                    self.coder.emit(code, "movbu", &[m, d], span);
                }
            }
            MemSize::B2 => {
                if Self::is_addr(dst) {
                    // `mov (m), an` is a 24-bit transfer; stage 16-bit load through scratch `d3`
                    // and zero-extend bits 16..23 via `extxu d3`.
                    let tmp = self.coder.gpr(3);
                    self.coder.emit(code, "mov", &[m, tmp.clone()], span);
                    self.coder.emit(code, "extxu", &[tmp], span);
                    self.emit_mov_reg(code, dst, 3, span);
                } else {
                    let d = self.coder.gpr(dst);
                    self.coder.emit(code, "mov", &[m, d.clone()], span);
                    self.coder.emit(code, "extxu", &[d], span);
                }
            }
            MemSize::B4 | MemSize::B8 => {
                let d = self.coder.gpr(dst);
                let mnem = if Self::is_addr(dst) { "mov" } else { "movx" };
                self.coder.emit(code, mnem, &[m, d], span);
            }
        }
    }

    fn emit_store(
        &mut self,
        code: &mut CodeEmitter,
        src: u8,
        base: u8,
        offset: i32,
        size: MemSize,
        span: Span,
    ) {
        let abase = self.ensure_addr_reg(code, base, span);
        let m = self.mem_a(abase, offset);
        match size {
            MemSize::B1 => {
                if Self::is_addr(src) {
                    // `movb` only accepts data registers `d0..d3`; stage via scratch `d3`.
                    self.emit_mov_reg(code, 3, src, span);
                    let tmp = self.coder.gpr(3);
                    self.coder.emit(code, "movb", &[tmp, m], span);
                } else {
                    let s = self.coder.gpr(src);
                    self.coder.emit(code, "movb", &[s, m], span);
                }
            }
            MemSize::B2 => {
                if Self::is_addr(src) {
                    // `mov an, (m)` is a 24-bit store; stage 16-bit store through scratch `d3`.
                    self.emit_mov_reg(code, 3, src, span);
                    let tmp = self.coder.gpr(3);
                    self.coder.emit(code, "mov", &[tmp, m], span);
                } else {
                    let s = self.coder.gpr(src);
                    self.coder.emit(code, "mov", &[s, m], span);
                }
            }
            MemSize::B4 | MemSize::B8 => {
                let s = self.coder.gpr(src);
                let mnem = if Self::is_addr(src) { "mov" } else { "movx" };
                self.coder.emit(code, mnem, &[s, m], span);
            }
        }
    }

    fn emit_alu(
        &mut self,
        code: &mut CodeEmitter,
        op: CoreAluOp,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        // MN10200 `and`/`or`/`xor`/`sub`/`lsr`/`asr` require data registers `d0..d3` (0..=3).
        let needs_d = !matches!(op, CoreAluOp::Add);
        let eff_dst = if needs_d && dst >= 4 {
            if rhs == 2 { 3 } else { 2 }
        } else {
            dst
        };
        let mut eff_lhs = lhs;
        let eff_rhs = if (needs_d && rhs >= 4) || (eff_dst == rhs && eff_dst != lhs) {
            let tmp = if eff_dst == 2 { 3 } else { 2 };
            if tmp == eff_lhs {
                // Preserve `lhs` in reserved address temp `a0` before staging `rhs` into `tmp`.
                self.emit_mov_reg(code, MN102_A0, eff_lhs, span);
                eff_lhs = MN102_A0;
            }
            self.emit_mov_reg(code, tmp, rhs, span);
            tmp
        } else {
            rhs
        };
        if eff_dst != eff_lhs {
            self.emit_mov_reg(code, eff_dst, eff_lhs, span);
        }
        let r = self.coder.gpr(eff_rhs);
        let d = self.coder.gpr(eff_dst);
        match op {
            CoreAluOp::Add => {
                self.coder.emit(code, "add", &[r, d], span);
            }
            CoreAluOp::Sub => {
                self.coder.emit(code, "sub", &[r, d], span);
            }
            CoreAluOp::And => {
                self.coder.emit(code, "and", &[r, d], span);
            }
            CoreAluOp::Or => {
                self.coder.emit(code, "or", &[r, d], span);
            }
            CoreAluOp::Xor => {
                self.coder.emit(code, "xor", &[r, d], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr | CoreAluOp::AShr => {
                // Variable shift count loop in a0 (up to 31 iterations).
                self.emit_mov_reg(code, MN102_A0, eff_rhs, span);
                let a0 = self.coder.gpr(MN102_A0);
                let loop_off = code.byte_offset;
                self.coder
                    .emit(code, "cmp", &[AsmCoder::imm(0), a0.clone()], span);
                let br_off = code.byte_offset;
                let br_idx = self.coder.emit(code, "beq", &[AsmCoder::imm(0)], span);
                match op {
                    CoreAluOp::Shl => {
                        self.coder.emit(code, "add", &[d.clone(), d], span);
                    }
                    CoreAluOp::LShr => {
                        self.coder.emit(code, "lsr", &[d], span);
                    }
                    _ => {
                        self.coder.emit(code, "asr", &[d], span);
                    }
                }
                self.coder.emit(code, "add", &[AsmCoder::imm(-1), a0], span);
                let back_off = code.byte_offset;
                let back_idx = self.coder.emit(code, "bra", &[AsmCoder::imm(0)], span);
                let done = code.byte_offset;
                self.coder.patch_inst_rel(code, br_idx, br_off, done, 0, 0);
                self.coder
                    .patch_inst_rel(code, back_idx, back_off, loop_off, 0, 0);
            }
        }
        if eff_dst != dst {
            self.emit_mov_reg(code, dst, eff_dst, span);
        }
    }

    fn emit_mul_div(
        &mut self,
        _code: &mut CodeEmitter,
        _op: MulDivOp,
        _dst: u8,
        _lhs: u8,
        _rhs: u8,
        _span: Span,
    ) -> bool {
        false
    }

    fn emit_cmp(
        &mut self,
        code: &mut CodeEmitter,
        pred: CmpKind,
        dst: u8,
        lhs: u8,
        rhs: u8,
        span: Span,
    ) {
        // Branch immediately after `cmp` because `mov imm, Dn` modifies PSW ZF/NF flags.
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmp", &[r, l], span);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "bcs",
        };
        let br_true_off = code.byte_offset;
        let br_true_idx = self.coder.emit(code, br, &[AsmCoder::imm(0)], span);
        self.emit_mov_imm(code, dst, 0, span);
        let br_done_off = code.byte_offset;
        let br_done_idx = self.coder.emit(code, "bra", &[AsmCoder::imm(0)], span);
        let true_off = code.byte_offset;
        self.emit_mov_imm(code, dst, 1, span);
        let done_off = code.byte_offset;
        self.coder
            .patch_inst_rel(code, br_true_idx, br_true_off, true_off, 0, 0);
        self.coder
            .patch_inst_rel(code, br_done_idx, br_done_off, done_off, 0, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // Canonical 3-byte `jmp disp16` (`0xfc, lo, hi`, ±32 KiB PC-relative).
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmp", &[AsmCoder::imm(0), c], span);
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, "beq", &[AsmCoder::imm(0)], span);
        let jmp_off = code.byte_offset;
        let jmp_idx = self.coder.emit(code, "jmp", &[AsmCoder::imm(0)], span);
        let after = code.byte_offset;
        self.coder.patch_inst_rel(code, br_idx, br_off, after, 0, 0);
        (jmp_idx, jmp_off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let disp = checked_branch_disp("MN10200", inst_offset, target_offset, 0, 0, 16)?;
        #[expect(
            clippy::cast_possible_truncation,
            reason = "checked signed 16-bit MN10200 jump displacement"
        )]
        let delta = disp as i16;
        #[expect(clippy::indexing_slicing, reason = "jmp16 instruction is 3 bytes")]
        bytes[1..3].copy_from_slice(&delta.to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        let mut bytes = self
            .coder
            .encode_into(code, "jsr", &[AsmCoder::imm(0x1_0000)]);
        let off = bytes.len().saturating_sub(3);
        #[expect(
            clippy::indexing_slicing,
            reason = "24-bit displacement lies at bytes[off..off+3]"
        )]
        bytes[off..off + 3].fill(0);
        code.push_data_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: off as u64,
                width: 3,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(7), // R_MN10200_PCREL24
                addend: 0,
                pc_relative: Some(true),
            },
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        let abase = self.ensure_addr_reg(code, target_reg, span);
        let m = self.mem_a(abase, 0);
        self.coder.emit(code, "jsr", &[m], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests verify fixed MN10200 instruction sequences"
)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    #[test]
    fn emit_alu_stages_address_register_rhs_into_data_register() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Mn10200Emitter {
            coder: AsmCoder::new(LirTarget::Mn10200Elf, None),
        };
        let mut code = CodeEmitter::new();
        // `sub a0, d0` is not directly encodable on MN10200; `emit_alu` must stage `a0` (4) into `d2` (2).
        em.emit_alu(&mut code, CoreAluOp::Sub, 0, 0, 4, sp);
        assert!(code.insts.len() >= 2);
    }

    #[test]
    fn emit_alu_preserves_lhs_when_dst_aliases_rhs_and_tmp_aliases_lhs() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Mn10200Emitter {
            coder: AsmCoder::new(LirTarget::Mn10200Elf, None),
        };
        let mut code = CodeEmitter::new();
        // Spilled `Neg` emits `sub dst=d2(2), lhs=d3(3), rhs=d2(2)`: must save `d3` into `a0`
        // before staging `d2` into `d3`, then load `a0` into `d2` and emit `sub d3, d2`.
        em.emit_alu(&mut code, CoreAluOp::Sub, 2, 3, 2, sp);
        assert_eq!(code.insts.len(), 4);
        let r2 = em.coder.gpr(2);
        let r3 = em.coder.gpr(3);
        let ra0 = em.coder.gpr(MN102_A0);
        let save_lhs_a0 = em.coder.encode("mov", &[r3.clone(), ra0.clone()]);
        let stage_rhs_d3 = em.coder.encode("mov", &[r2.clone(), r3.clone()]);
        let restore_lhs_d2 = em.coder.encode("mov", &[ra0, r2.clone()]);
        let sub_d3_d2 = em.coder.encode("sub", &[r3, r2.clone()]);
        assert_eq!(code.insts[0].bytes, save_lhs_a0);
        assert_eq!(code.insts[1].bytes, stage_rhs_d3);
        assert_eq!(code.insts[2].bytes, restore_lhs_d2);
        assert_eq!(code.insts[3].bytes, sub_d3_d2);

        // When `dst == lhs == rhs` (`d2, d2, d2`), no staging is needed: emit `sub d2, d2`.
        let mut same = CodeEmitter::new();
        em.emit_alu(&mut same, CoreAluOp::Sub, 2, 2, 2, sp);
        let sub_d2_d2 = em.coder.encode("sub", &[r2.clone(), r2]);
        assert_eq!(same.insts.len(), 1);
        assert_eq!(same.insts[0].bytes, sub_d2_d2);
    }

    #[test]
    fn incoming_stack_arg_loads_past_return_address() {
        use crate::alloc_prelude::vec;
        use crate::{
            AbiLocation, CallArg, CallRet, FuncRetSpec, LirModule, LirTerm, LirType, RegRole,
            allocate_registers, finalize_frames,
        };
        use stratum_mir::Linkage;

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::Mn10200Elf;
        let mut module = LirModule::new(target);
        let name = module.intern("mn10200_stack_arg").unwrap();
        let mut func = LirFunction::new(name, Linkage::External, sp);
        for reg in target.gpr_arg_regs() {
            let v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
            func.params.push(CallArg {
                vreg: v,
                loc: AbiLocation::Reg(*reg),
            });
        }
        let stack_p = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        func.params.push(CallArg {
            vreg: stack_p,
            loc: AbiLocation::Stack(0),
        });
        let ret_reg = target.gpr_ret_regs()[0];
        func.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_reg),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: stack_p,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        let fid = module.add_func(func).unwrap();
        allocate_registers(&mut module).unwrap();
        finalize_frames(&mut module).unwrap();

        let emitted = emit_function(&module, module.func(fid)).unwrap();
        let mut em = Mn10200Emitter {
            coder: AsmCoder::new(target, None),
        };
        assert_eq!(em.incoming_stack_arg_offset(), 4);
        let s0 = target.scratch_regs(crate::RegClass::Gpr)[0].index;
        let mut expected = CodeEmitter::new();
        em.emit_load(&mut expected, s0, MN102_FP, 4, MemSize::B4, sp);
        let mut wrong = CodeEmitter::new();
        em.emit_load(&mut wrong, s0, MN102_FP, 0, MemSize::B4, sp);
        let load_fp4 = &expected.insts[0].bytes;
        let load_fp0 = &wrong.insts[0].bytes;
        assert!(
            emitted.insts.iter().any(|i| &i.bytes == load_fp4),
            "MN10200 must load stack arg 0 from [FP+4]"
        );
        assert!(
            !emitted.insts.iter().any(|i| &i.bytes == load_fp0),
            "MN10200 must not read return address at [FP+0] as stack arg 0"
        );
    }

    #[test]
    fn mn10200_relocs_movx_24bit_and_self_move_guard() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Mn10200Emitter {
            coder: AsmCoder::new(LirTarget::Mn10200Elf, None),
        };

        // 1. Distinct ELF relocation types: R_MN10200_24 (4) for sym addr, R_MN10200_PCREL24 (7) for direct call.
        let mut sym = CodeEmitter::new();
        em.emit_sym_addr(
            &mut sym,
            0,
            LirSymbolRef::Func(LirFuncId::from_raw(0)),
            0,
            sp,
        );
        assert_eq!(sym.insts.len(), 1);
        assert_eq!(sym.insts[0].fixups[0].kind, RelocKind::Other(4));
        assert_eq!(sym.insts[0].fixups[0].pc_relative, Some(false));
        assert_eq!(sym.insts[0].fixups[0].width, 3);

        let mut call = CodeEmitter::new();
        em.emit_call_direct(&mut call, LirFuncId::from_raw(0), sp);
        assert_eq!(call.insts.len(), 1);
        assert_eq!(call.insts[0].fixups[0].kind, RelocKind::Other(7));
        assert_eq!(call.insts[0].fixups[0].pc_relative, Some(true));
        assert_eq!(call.insts[0].fixups[0].width, 3);

        // 2. B4/B8 loads/stores use `movx` for data regs `d0..d3` and `mov` for address regs `a0..a3`;
        //    B2 loads/stores keep 16-bit `mov`.
        let m_fp4 = em.mem_a(MN102_FP, 4);
        let d0 = em.coder.gpr(0);
        let a1 = em.coder.gpr(5);

        let mut load_data_b4 = CodeEmitter::new();
        em.emit_load(&mut load_data_b4, 0, MN102_FP, 4, MemSize::B4, sp);
        assert_eq!(
            load_data_b4.insts[0].bytes,
            em.coder.encode("movx", &[m_fp4.clone(), d0.clone()])
        );

        let mut store_data_b4 = CodeEmitter::new();
        em.emit_store(&mut store_data_b4, 0, MN102_FP, 4, MemSize::B4, sp);
        assert_eq!(
            store_data_b4.insts[0].bytes,
            em.coder.encode("movx", &[d0.clone(), m_fp4.clone()])
        );

        let mut load_addr_b4 = CodeEmitter::new();
        em.emit_load(&mut load_addr_b4, 5, MN102_FP, 4, MemSize::B4, sp);
        assert_eq!(
            load_addr_b4.insts[0].bytes,
            em.coder.encode("mov", &[m_fp4.clone(), a1.clone()])
        );

        let mut store_addr_b4 = CodeEmitter::new();
        em.emit_store(&mut store_addr_b4, 5, MN102_FP, 4, MemSize::B4, sp);
        assert_eq!(
            store_addr_b4.insts[0].bytes,
            em.coder.encode("mov", &[a1.clone(), m_fp4])
        );

        // 3. `emit_mov_reg` skips self-moves (avoiding unsupported `mov dn, dn`).
        let mut noop_data_move = CodeEmitter::new();
        em.emit_mov_reg(&mut noop_data_move, 0, 0, sp);
        assert!(noop_data_move.insts.is_empty());

        let mut noop_addr_move = CodeEmitter::new();
        em.emit_mov_reg(&mut noop_addr_move, 5, 5, sp);
        assert!(noop_addr_move.insts.is_empty());

        let mut diff = CodeEmitter::new();
        em.emit_mov_reg(&mut diff, 0, 5, sp);
        assert_eq!(diff.insts[0].bytes, em.coder.encode("mov", &[a1, d0]));
    }

    #[test]
    fn mn10200_b2_loads_zero_extend_and_stage_addr_regs() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Mn10200Emitter {
            coder: AsmCoder::new(LirTarget::Mn10200Elf, None),
        };
        let m_fp4 = em.mem_a(MN102_FP, 4);
        let m_a0 = em.mem_a(MN102_A0, 0);
        let d0 = em.coder.gpr(0);
        let d3 = em.coder.gpr(3);
        let a0 = em.coder.gpr(MN102_A0);
        let a1 = em.coder.gpr(5);

        let mut load_half = CodeEmitter::new();
        em.emit_load(&mut load_half, 0, MN102_FP, 4, MemSize::B2, sp);
        assert_eq!(load_half.insts.len(), 2);
        assert_eq!(
            load_half.insts[0].bytes,
            em.coder.encode("mov", &[m_fp4.clone(), d0.clone()])
        );
        assert_eq!(
            load_half.insts[1].bytes,
            em.coder.encode("extxu", core::slice::from_ref(&d0))
        );

        let mut load_half_addr = CodeEmitter::new();
        em.emit_load(&mut load_half_addr, 5, MN102_FP, 4, MemSize::B2, sp);
        assert_eq!(load_half_addr.insts.len(), 3);
        assert_eq!(
            load_half_addr.insts[0].bytes,
            em.coder.encode("mov", &[m_fp4.clone(), d3.clone()])
        );
        assert_eq!(
            load_half_addr.insts[1].bytes,
            em.coder.encode("extxu", core::slice::from_ref(&d3))
        );
        assert_eq!(
            load_half_addr.insts[2].bytes,
            em.coder.encode("mov", &[d3.clone(), a1.clone()])
        );

        let mut store_half = CodeEmitter::new();
        em.emit_store(&mut store_half, 0, MN102_FP, 4, MemSize::B2, sp);
        assert_eq!(store_half.insts.len(), 1);
        assert_eq!(
            store_half.insts[0].bytes,
            em.coder.encode("mov", &[d0, m_fp4.clone()])
        );

        let mut store_half_addr = CodeEmitter::new();
        em.emit_store(&mut store_half_addr, 5, MN102_FP, 4, MemSize::B2, sp);
        assert_eq!(store_half_addr.insts.len(), 2);
        assert_eq!(
            store_half_addr.insts[0].bytes,
            em.coder.encode("mov", &[a1.clone(), d3.clone()])
        );
        assert_eq!(
            store_half_addr.insts[1].bytes,
            em.coder.encode("mov", &[d3.clone(), m_fp4])
        );

        // When base is `d3` and src is `a1`, `ensure_addr_reg` copies `d3` -> `a0` first
        // so staging `a1` through `d3` does not clobber the base address.
        let mut store_half_addr_d3_base = CodeEmitter::new();
        em.emit_store(&mut store_half_addr_d3_base, 5, 3, 0, MemSize::B2, sp);
        assert_eq!(store_half_addr_d3_base.insts.len(), 3);
        assert_eq!(
            store_half_addr_d3_base.insts[0].bytes,
            em.coder.encode("mov", &[d3.clone(), a0])
        );
        assert_eq!(
            store_half_addr_d3_base.insts[1].bytes,
            em.coder.encode("mov", &[a1, d3.clone()])
        );
        assert_eq!(
            store_half_addr_d3_base.insts[2].bytes,
            em.coder.encode("mov", &[d3, m_a0])
        );
    }

    #[test]
    fn mn10200_emit_cmp_branches_immediately_after_cmp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Mn10200Emitter {
            coder: AsmCoder::new(LirTarget::Mn10200Elf, None),
        };
        let d0 = em.coder.gpr(0);
        let d1 = em.coder.gpr(1);
        let cmp_bytes = em.coder.encode("cmp", &[d1, d0]);

        for (pred, expected_br) in [
            (CmpKind::Eq, "beq"),
            (CmpKind::Slt, "blt"),
            (CmpKind::Ult, "bcs"),
        ] {
            let mut code = CodeEmitter::new();
            em.emit_cmp(&mut code, pred, 0, 0, 1, sp);
            assert_eq!(code.insts.len(), 5, "expected cmp/bcc/mov0/bra/mov1");
            assert_eq!(code.insts[0].bytes, cmp_bytes);

            let cond_off = u64::try_from(code.insts[0].bytes.len()).unwrap();
            let mov0_len = u64::try_from(code.insts[2].bytes.len()).unwrap();
            let bra_len = u64::try_from(code.insts[3].bytes.len()).unwrap();
            let mov1_len = u64::try_from(code.insts[4].bytes.len()).unwrap();
            let skip_off = cond_off + u64::try_from(code.insts[1].bytes.len()).unwrap() + mov0_len;
            let true_off = skip_off + bra_len;
            let done_off = true_off + mov1_len;

            let mut expected_bcc = em.coder.encode(expected_br, &[AsmCoder::imm(0)]);
            em.coder
                .patch_branch_rel(&mut expected_bcc, cond_off, true_off, 0, 0)
                .unwrap();
            assert_eq!(
                code.insts[1].bytes, expected_bcc,
                "conditional branch `{expected_br}` must immediately follow `cmp`"
            );

            let mut expected_bra = em.coder.encode("bra", &[AsmCoder::imm(0)]);
            em.coder
                .patch_branch_rel(&mut expected_bra, skip_off, done_off, 0, 0)
                .unwrap();
            assert_eq!(code.insts[3].bytes, expected_bra);
        }
    }

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = Mn10200Emitter {
            coder: AsmCoder::new(LirTarget::Mn10200Elf, None),
        };
        let mut bytes = [0xfc, 0x00, 0x00];
        assert!(em.patch_branch(&mut bytes, 0, 0x8000, false).is_err());
    }
}

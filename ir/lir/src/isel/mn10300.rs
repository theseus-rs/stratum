//! Matsushita `MN10300` / `AM33` (`mn10300`) 32-bit little-endian CISC instruction emitter.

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
        Mn10300Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Mn10300Emitter {
    coder: AsmCoder,
}

const MN103_A0: u8 = 4; // scratch address register
const MN103_A1: u8 = 5; // secondary scratch address register (unallocated)
const MN103_FP: u8 = 7; // a3
const MN103_SP: u8 = 16; // sp

impl Mn10300Emitter {
    fn is_addr_or_sp(reg: u8) -> bool {
        (4..=7).contains(&reg) || reg == MN103_SP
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

    fn ensure_addr(&mut self, code: &mut CodeEmitter, base: u8, span: Span) -> u8 {
        if Self::is_addr_or_sp(base) {
            base
        } else {
            self.emit_mov_reg(code, MN103_A0, base, span);
            MN103_A0
        }
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if dst != src {
            self.emit_mov_reg(code, dst, src, span);
        }
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "add", &[AsmCoder::imm(i128::from(imm)), d], span);
    }
}

impl TargetEmitter for Mn10300Emitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        4 // [FP+0] = return address pushed by calls
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, MN103_SP, MN103_SP, -alloc, span);
        self.emit_store(code, MN103_FP, MN103_SP, alloc - 4, MemSize::B4, span);
        self.emit_add_imm(code, MN103_FP, MN103_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, MN103_A0, MN103_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, MN103_SP, MN103_FP, span);
        self.emit_mov_reg(code, MN103_FP, MN103_A0, span);
        self.coder.emit(code, "rets", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "break", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit MN10300 immediate")]
        let v = (imm as u32).cast_signed();
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "mov", &[AsmCoder::imm(i128::from(v)), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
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
        // Force 32-bit immediate form (`mov imm32, dst`: opcode + 4-byte LE imm32 at tail),
        // then zero the immediate payload bytes for the linker relocation.
        let d = self.coder.gpr(dst);
        let mut bytes = self
            .coder
            .encode_into(code, "mov", &[AsmCoder::imm(0x1234_5678), d]);
        let off = bytes.len().saturating_sub(4);
        #[expect(
            clippy::indexing_slicing,
            reason = "32-bit immediate lies at bytes[off..off+4]"
        )]
        bytes[off..off + 4].fill(0);
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: off as u64,
                width: 4,
                target,
                kind: RelocKind::Absolute32,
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
        let abase = self.ensure_addr(code, base, span);
        let m = self.mem_a(abase, offset);
        let mnem = match size {
            MemSize::B1 => "movbu",
            MemSize::B2 => "movhu",
            MemSize::B4 | MemSize::B8 => "mov",
        };
        if dst == MN103_SP {
            // `mov (disp, aN), sp` only encodes nonzero 8-bit displacements; stage via `a0`.
            let tmp = self.coder.gpr(MN103_A0);
            self.coder.emit(code, mnem, &[m, tmp], span);
            self.emit_mov_reg(code, MN103_SP, MN103_A0, span);
        } else {
            let d = self.coder.gpr(dst);
            self.coder.emit(code, mnem, &[m, d], span);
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
        let abase = self.ensure_addr(code, base, span);
        let m = self.mem_a(abase, offset);
        let mnem = match size {
            MemSize::B1 => "movbu",
            MemSize::B2 => "movhu",
            MemSize::B4 | MemSize::B8 => "mov",
        };
        let eff_src = if src == MN103_SP {
            // `mov sp, (disp, aN)` only encodes nonzero 8-bit displacements; stage via an
            // unallocated address register distinct from `abase` (`a0` or `a1`).
            let tmp = if abase == MN103_A0 {
                MN103_A1
            } else {
                MN103_A0
            };
            self.emit_mov_reg(code, tmp, MN103_SP, span);
            tmp
        } else {
            src
        };
        let s = self.coder.gpr(eff_src);
        self.coder.emit(code, mnem, &[s, m], span);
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
        // MN10300/AM33 ALU instructions accept GPRs (`d0..d3`, `a0..a3`, `r0..r7`), not `sp`.
        let eff_dst = if dst == MN103_SP { MN103_A0 } else { dst };
        let eff_rhs = if eff_dst == rhs {
            self.emit_mov_reg(code, MN103_A0, rhs, span);
            MN103_A0
        } else {
            rhs
        };
        if eff_dst != lhs {
            self.emit_mov_reg(code, eff_dst, lhs, span);
        }
        let mnem = match op {
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "asl",
            CoreAluOp::LShr => "lsr",
            CoreAluOp::AShr => "asr",
        };
        let r = self.coder.gpr(eff_rhs);
        let d = self.coder.gpr(eff_dst);
        self.coder.emit(code, mnem, &[r, d], span);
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
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmp", &[r, l], span);
        self.emit_mov_imm(code, dst, 1, span);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "bcs",
        };
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, br, &[AsmCoder::imm(0)], span);
        self.emit_mov_imm(code, dst, 0, span);
        let done = code.byte_offset;
        self.coder.patch_inst_rel(code, br_idx, br_off, done, 0, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // Force 5-byte `jmp disp32` (`0xdc` + LE i32) via large placeholder displacement.
        let off = code.byte_offset;
        let idx = self
            .coder
            .emit(code, "jmp", &[AsmCoder::imm(0x10_0000)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmp", &[AsmCoder::imm(0), c], span);
        let br_off = code.byte_offset;
        let br_idx = self.coder.emit(code, "beq", &[AsmCoder::imm(0)], span);
        let jmp_off = code.byte_offset;
        let jmp_idx = self
            .coder
            .emit(code, "jmp", &[AsmCoder::imm(0x10_0000)], span);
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
        let delta = checked_branch_disp("MN10300", inst_offset, target_offset, 0, 0, 32)?;
        let n = bytes.len();
        #[expect(clippy::indexing_slicing, reason = "32-bit jmp is at least 5 bytes")]
        bytes[n - 4..n].copy_from_slice(&delta.to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // 6-byte `calls disp32` (`0xfc, 0xff` + LE i32 PCREL32 at tail), zeroed for linker.
        let mut bytes = self
            .coder
            .encode_into(code, "calls", &[AsmCoder::imm(0x10_0000)]);
        let off = bytes.len().saturating_sub(4);
        #[expect(
            clippy::indexing_slicing,
            reason = "32-bit displacement lies at bytes[off..off+4]"
        )]
        bytes[off..off + 4].fill(0);
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: off as u64,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(4), // R_MN10300_PCREL32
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
        let abase = self.ensure_addr(code, target_reg, span);
        let m = self.mem_a(abase, 0);
        self.coder.emit(code, "calls", &[m], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit test indexes fixed single-instruction load sequences"
)]
mod tests {
    use super::*;
    use crate::alloc_prelude::vec;
    use crate::{
        AbiLocation, CallArg, CallRet, FuncRetSpec, LirModule, LirTarget, LirTerm, LirType,
        RegRole, allocate_registers, finalize_frames,
    };
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn incoming_stack_arg_loads_past_return_address() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::Mn10300Elf;
        let mut module = LirModule::new(target);
        let name = module.intern("mn10300_stack_arg").unwrap();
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
        let mut em = Mn10300Emitter {
            coder: AsmCoder::new(target, None),
        };
        assert_eq!(em.incoming_stack_arg_offset(), 4);
        let s0 = target.scratch_regs(crate::RegClass::Gpr)[0].index;
        let mut expected = CodeEmitter::new();
        em.emit_load(&mut expected, s0, MN103_FP, 4, MemSize::B4, sp);
        let mut wrong = CodeEmitter::new();
        em.emit_load(&mut wrong, s0, MN103_FP, 0, MemSize::B4, sp);
        let load_fp4 = &expected.insts[0].bytes;
        let load_fp0 = &wrong.insts[0].bytes;
        assert!(
            emitted.insts.iter().any(|i| &i.bytes == load_fp4),
            "MN10300 must load stack arg 0 from [FP+4]"
        );
        assert!(
            !emitted.insts.iter().any(|i| &i.bytes == load_fp0),
            "MN10300 must not read return address at [FP+0] as stack arg 0"
        );
    }

    #[test]
    fn emit_load_and_store_sp_support_zero_and_large_displacements() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Mn10300Emitter {
            coder: AsmCoder::new(LirTarget::Mn10300Elf, None),
        };
        let a0 = em.coder.gpr(MN103_A0);
        let a1 = em.coder.gpr(MN103_A1);
        let sp_op = em.coder.gpr(MN103_SP);
        let mov_a0_sp = em.coder.encode("mov", &[a0.clone(), sp_op.clone()]);
        let mov_sp_a0 = em.coder.encode("mov", &[sp_op.clone(), a0]);
        let mov_sp_a1 = em.coder.encode("mov", &[sp_op, a1]);

        // Load `sp` with offset 0 and offset -200 (outside disp8 range).
        for off in [0, -200] {
            let mut ld = CodeEmitter::new();
            em.emit_load(&mut ld, MN103_SP, MN103_FP, off, MemSize::B4, sp);
            assert_eq!(ld.insts.len(), 2);
            assert_eq!(ld.insts[1].bytes, mov_a0_sp);

            let mut st = CodeEmitter::new();
            em.emit_store(&mut st, MN103_SP, MN103_FP, off, MemSize::B4, sp);
            assert_eq!(st.insts.len(), 2);
            assert_eq!(st.insts[0].bytes, mov_sp_a0);
        }

        // Store `sp` through a data-register base (`d0` -> `a0`): must stage `sp` in `a1`.
        let mut st_d0 = CodeEmitter::new();
        em.emit_store(&mut st_d0, MN103_SP, 0, -200, MemSize::B4, sp);
        assert_eq!(st_d0.insts.len(), 3);
        assert_eq!(st_d0.insts[1].bytes, mov_sp_a1);
    }

    #[test]
    fn spilled_stack_save_restore_and_dyn_alloca_encode_in_large_frame() {
        use crate::{
            Allocation, FrameSlot, FrameSlotRole, LirInstKind, LirStage, emit_object, lower_to_asm,
        };

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mk_slot = |size, role| FrameSlot {
            name: None,
            size,
            align: 4,
            fp_offset: None,
            role,
            span: sp,
        };
        let target = LirTarget::Mn10300Elf;
        let mut module = LirModule::new(target);
        let name = module.intern("mn10300_large_frame_stack_ops").unwrap();
        let mut func = LirFunction::new(name, Linkage::External, sp);
        // Reserve >128 bytes of locals so spilled slots lie beyond `-128(a3)`.
        let _pad = func
            .frame
            .add_slot(mk_slot(192, FrameSlotRole::Local))
            .unwrap();
        let s_saved = func
            .frame
            .add_slot(mk_slot(4, FrameSlotRole::Spill))
            .unwrap();
        let s_dyn = func
            .frame
            .add_slot(mk_slot(4, FrameSlotRole::Spill))
            .unwrap();

        let saved = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let size = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let dyn_ptr = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let ret_v = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ret_reg = target.gpr_ret_regs()[0];
        func.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_reg),
        });
        func.vreg_mut(saved).assigned = Some(Allocation::Stack(s_saved));
        func.vreg_mut(size).assigned = Some(Allocation::Reg(target.allocatable_gprs()[0]));
        func.vreg_mut(dyn_ptr).assigned = Some(Allocation::Stack(s_dyn));
        func.vreg_mut(ret_v).assigned = Some(Allocation::Reg(ret_reg));

        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        for kind in [
            LirInstKind::StackSave { dst: saved },
            LirInstKind::ConstInt {
                dst: size,
                value: 16,
            },
            LirInstKind::DynAlloca {
                dst: dyn_ptr,
                bytes: size,
                align: 4,
            },
            LirInstKind::StackRestore { ptr: saved },
            LirInstKind::ConstInt {
                dst: ret_v,
                value: 42,
            },
        ] {
            func.append_inst(bb, kind, sp).unwrap();
        }
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: ret_v,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        let fid = module.add_func(func).unwrap();
        module.set_stage(LirStage::Allocated);
        finalize_frames(&mut module).unwrap();

        let emitted = emit_function(&module, module.func(fid)).unwrap();
        assert!(!emitted.insts.is_empty());
        let asm_mod = lower_to_asm(&module).unwrap();
        assert!(asm_mod.sections().next().is_some());
        let obj = emit_object(&module, target.default_format()).unwrap();
        assert!(obj.sections().next().is_some());
    }

    #[test]
    fn patch_branch_rejects_overflow() {
        let mut em = Mn10300Emitter {
            coder: AsmCoder::new(LirTarget::Mn10300Elf, None),
        };
        let mut bytes = [0xdc, 0, 0, 0, 0];
        assert!(em.patch_branch(&mut bytes, 0, 0x8000_0000, false).is_err());
    }
}

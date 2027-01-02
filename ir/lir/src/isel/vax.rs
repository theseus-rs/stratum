//! DEC `VAX` (`vax`) 32-bit little-endian CISC instruction emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        VaxEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct VaxEmitter {
    coder: AsmCoder,
}

const VAX_TMP: u8 = 5;
const VAX_FP: u8 = 13;
const VAX_SP: u8 = 14;

impl VaxEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "addl3", &[AsmCoder::imm(i128::from(imm)), s, d], span);
    }
}

impl TargetEmitter for VaxEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        4 // [FP+0] = return address pushed by bsbw/jsb
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // VAX subroutine entry (`bsbw`/`jsb` pushes return PC onto stack; `rsb` returns).
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, VAX_SP, VAX_SP, -alloc, span);
        self.emit_store(code, VAX_FP, VAX_SP, alloc - 4, MemSize::B4, span);
        self.emit_add_imm(code, VAX_FP, VAX_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, VAX_TMP, VAX_FP, -4, MemSize::B4, span);
        self.emit_mov_reg(code, VAX_SP, VAX_FP, span);
        self.emit_mov_reg(code, VAX_FP, VAX_TMP, span);
        self.coder.emit(code, "rsb", &[], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "halt", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit VAX immediate")]
        let v = (imm as u32).cast_signed();
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "movl", &[AsmCoder::imm(i128::from(v)), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let s = self.coder.gpr(src);
        let d = self.coder.gpr(dst);
        self.coder.emit(code, "movl", &[s, d], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Force 7-byte `movl $imm32, rD` (`0xd0, 0x8f, b0..b3, 0x50|d`) with zeroed imm32 and R_VAX_32 at offset 2.
        let d = self.coder.gpr(dst);
        let mut bytes = self
            .coder
            .encode_into(code, "movl", &[AsmCoder::imm(0x1234_5678), d]);
        #[expect(
            clippy::indexing_slicing,
            reason = "7-byte VAX movl has imm32 at bytes[2..6]"
        )]
        bytes[2..6].fill(0);
        code.push_data_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
                width: 4,
                target,
                kind: RelocKind::Other(1), // R_VAX_32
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
        let mnem = match size {
            MemSize::B1 => "movzbl",
            MemSize::B2 => "movzwl",
            MemSize::B4 | MemSize::B8 => "movl",
        };
        let m = self.coder.mem(base, i128::from(offset));
        let d = self.coder.gpr(dst);
        self.coder.emit(code, mnem, &[m, d], span);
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
        let mnem = match size {
            MemSize::B1 => "movb",
            MemSize::B2 => "movw",
            MemSize::B4 | MemSize::B8 => "movl",
        };
        let s = self.coder.gpr(src);
        let m = self.coder.mem(base, i128::from(offset));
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
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        match op {
            CoreAluOp::Add => {
                self.coder.emit(code, "addl3", &[r, l, d], span);
            }
            CoreAluOp::Sub => {
                // VAX `subl3 sub, dif_from, dst` computes `dif_from - sub` = `lhs - rhs`.
                self.coder.emit(code, "subl3", &[r, l, d], span);
            }
            CoreAluOp::And => {
                // VAX has `bicl3 mask, src, dst` (`src & ~mask`): complement `rhs` into `VAX_TMP`.
                let t = self.coder.gpr(VAX_TMP);
                self.coder.emit(code, "mcoml", &[r, t.clone()], span);
                self.coder.emit(code, "bicl3", &[t, l, d], span);
            }
            CoreAluOp::Or => {
                self.coder.emit(code, "bisl3", &[r, l, d], span);
            }
            CoreAluOp::Xor => {
                self.coder.emit(code, "xorl3", &[r, l, d], span);
            }
            CoreAluOp::Shl => {
                self.coder.emit(code, "ashl", &[r, l, d], span);
            }
            CoreAluOp::AShr => {
                // VAX `ashl` shifts right arithmetically when count is negative (`-rhs`).
                let t = self.coder.gpr(VAX_TMP);
                self.coder.emit(code, "mnegl", &[r, t.clone()], span);
                self.coder.emit(code, "ashl", &[t, l, d], span);
            }
            CoreAluOp::LShr => {
                // Exact logical right shift using `ashl`:
                // if rhs == 0 -> dst = lhs; else `((lhs >>_a rhs) & ~((-1) << (32 - rhs)))`.
                let t = self.coder.gpr(VAX_TMP);
                self.coder.emit(
                    code,
                    "bicl3",
                    &[AsmCoder::imm(!31_i128), r, t.clone()],
                    span,
                );
                let br_zero_off = code.byte_offset;
                let br_zero_idx = self.coder.emit(code, "beql", &[AsmCoder::imm(0)], span);
                // Non-zero shift (1..=31): compute arithmetic shift first into dst.
                // Stage shift count in t, negate into t for ashl, then compute mask.
                self.coder
                    .emit(code, "mnegl", &[t.clone(), t.clone()], span);
                self.coder
                    .emit(code, "ashl", &[t.clone(), l.clone(), d.clone()], span);
                // Now t = -count; `32 + t = 32 - count`; compute `(-1) << (32 - count)` into t.
                self.coder.emit(
                    code,
                    "addl3",
                    &[AsmCoder::imm(32), t.clone(), t.clone()],
                    span,
                );
                self.coder.emit(
                    code,
                    "ashl",
                    &[t.clone(), AsmCoder::imm(-1), t.clone()],
                    span,
                );
                self.coder
                    .emit(code, "bicl3", &[t, d.clone(), d.clone()], span);
                let br_done_off = code.byte_offset;
                let br_done_idx = self.coder.emit(code, "brb", &[AsmCoder::imm(0)], span);
                let zero_off = code.byte_offset;
                if dst != lhs {
                    self.coder.emit(code, "movl", &[l, d], span);
                }
                let done_off = code.byte_offset;
                self.coder
                    .patch_inst_rel(code, br_zero_idx, br_zero_off, zero_off, 2, 0);
                self.coder
                    .patch_inst_rel(code, br_done_idx, br_done_off, done_off, 2, 0);
            }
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
        // VAX `cmpl src1, src2` computes `src1 - src2`: pass `[lhs, rhs]`!
        // Branch immediately before writing `dst` because `movl`/`clrl` clobber N/Z/V flags.
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, "cmpl", &[l, r], span);
        let br = match pred {
            CmpKind::Eq => "beql",
            CmpKind::Slt => "blss",
            CmpKind::Ult => "blssu",
        };
        let d = self.coder.gpr(dst);
        let br_true_off = code.byte_offset;
        let br_true_idx = self.coder.emit(code, br, &[AsmCoder::imm(0)], span);
        self.coder
            .emit(code, "clrl", core::slice::from_ref(&d), span);
        let br_done_off = code.byte_offset;
        let br_done_idx = self.coder.emit(code, "brb", &[AsmCoder::imm(0)], span);
        let true_off = code.byte_offset;
        self.coder.emit(code, "movl", &[AsmCoder::imm(1), d], span);
        let done_off = code.byte_offset;
        self.coder
            .patch_inst_rel(code, br_true_idx, br_true_off, true_off, 2, 0);
        self.coder
            .patch_inst_rel(code, br_done_idx, br_done_off, done_off, 2, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // 3-byte `brw disp16` supports ±32 KiB relative branches.
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "brw", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "tstl", &[c], span);
        // 2-byte `beql +3` skips 3-byte `brw` when cond == 0 (PC is after `beql`).
        self.coder.emit(code, "beql", &[AsmCoder::imm(3)], span);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "brw", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // VAX `brw` PC-relative offset is relative to end of the 3-byte `brw` instruction.
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 3, 0)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // 3-byte `bsbw disp16` (`0x30, lo, hi`) with R_VAX_PC16 at offset 1.
        self.coder.emit_fixup(
            code,
            "bsbw",
            &[AsmCoder::imm(0)],
            EmittedFixup {
                offset: 1,
                width: 2,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(5), // R_VAX_PC16
                addend: 0,
                pc_relative: Some(true),
            },
            span,
        );
    }

    fn emit_call_indirect(
        &mut self,
        code: &mut CodeEmitter,
        target_reg: u8,
        span: Span,
    ) -> Result<()> {
        // VAX `jsb (rN)` (`0x16, 0x60 | rN`).
        code.push(vec![0x16], span);
        code.push_data(vec![0x60 | (target_reg & 0x0f)], span);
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
    use crate::{
        AbiLocation, CallArg, CallRet, FuncRetSpec, LirModule, LirTarget, LirTerm, LirType,
        RegRole, allocate_registers, finalize_frames,
    };
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn incoming_stack_arg_loads_past_return_address() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::VaxElf;
        let mut module = LirModule::new(target);
        let name = module.intern("vax_stack_arg").unwrap();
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
        let mut em = VaxEmitter {
            coder: AsmCoder::new(target, None),
        };
        assert_eq!(em.incoming_stack_arg_offset(), 4);
        let s0 = target.scratch_regs(crate::RegClass::Gpr)[0].index;
        let mut expected = CodeEmitter::new();
        em.emit_load(&mut expected, s0, VAX_FP, 4, MemSize::B4, sp);
        let mut wrong = CodeEmitter::new();
        em.emit_load(&mut wrong, s0, VAX_FP, 0, MemSize::B4, sp);
        let load_fp4 = &expected.insts[0].bytes;
        let load_fp0 = &wrong.insts[0].bytes;
        assert!(
            emitted.insts.iter().any(|i| &i.bytes == load_fp4),
            "VAX must load stack arg 0 from [FP+4]"
        );
        assert!(
            !emitted.insts.iter().any(|i| &i.bytes == load_fp0),
            "VAX must not read return address at [FP+0] as stack arg 0"
        );
    }
}

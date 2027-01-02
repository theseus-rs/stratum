//! National Semiconductor `CR16C` (`cr16`) 32-bit little-endian CompactRISC emitter.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_asm::{MemoryOperand, Operand};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        Cr16Emitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Cr16Emitter {
    coder: AsmCoder,
}

// CR16C architectural register layout:
// - `r0..r11` are 16-bit registers paired on even indices (`rp0=(r1,r0)`, `rp2=(r3,r2)`,
//   `rp4=(r5,r4)`, `rp6=(r7,r6)`, `rp8=(r9,r8)`, `rp10=(r11,r10)`).
// - `r12`, `r13`, `ra` (`14`), and `sp` (`15`) are four independent native 32-bit registers.
const CR16_TMP: u8 = 12;
const CR16_FP: u8 = 13;
const CR16_RA: u8 = 14;
const CR16_SP: u8 = 15;

impl Cr16Emitter {
    fn pair(&mut self, idx: u8) -> Operand {
        let name = format!("rp{idx}");
        self.coder.reg_classed(&name, "gpr-pair", u16::from(idx))
    }

    fn gpr16(&mut self, idx: u8) -> Operand {
        let name = format!("r{idx}");
        self.coder.reg_classed(&name, "gpr", u16::from(idx))
    }

    fn mem_pair_plain(&mut self, base: u8) -> Operand {
        let name = format!("rp{base}");
        let br = self
            .coder
            .reg_classed_reg(&name, "gpr-pair", u16::from(base));
        let mut m = MemoryOperand::new();
        m.base = Some(br);
        Operand::Memory(m)
    }

    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.pair(dst);
        if dst == src {
            self.emit_mov_imm(code, CR16_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.pair(CR16_TMP);
            self.coder.emit(code, "addd", &[d, t], span);
        } else {
            self.emit_mov_imm(code, dst, i64::from(imm).cast_unsigned(), span);
            let s = self.pair(src);
            self.coder.emit(code, "addd", &[d, s], span);
        }
    }
}

impl TargetEmitter for Cr16Emitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, CR16_SP, CR16_SP, -alloc, span);
        self.emit_store(code, CR16_RA, CR16_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, CR16_FP, CR16_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, CR16_FP, CR16_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, CR16_RA, CR16_FP, -4, MemSize::B4, span);
        self.emit_load(code, CR16_TMP, CR16_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, CR16_SP, CR16_FP, span);
        self.emit_mov_reg(code, CR16_FP, CR16_TMP, span);
        let ra = self.pair(CR16_RA);
        let al = self.coder.cc("always");
        self.coder.emit(code, "jcondb", &[ra, al], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "excp", &[AsmCoder::imm(8)], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit CR16 immediate")]
        let v = (imm as u32).cast_signed();
        let d = self.pair(dst);
        self.coder
            .emit(code, "movd", &[d, AsmCoder::imm(i128::from(v))], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.pair(dst);
        let s = self.pair(src);
        self.coder.emit(code, "movd", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // 6-byte `movd rpD, imm32` (FORM_7_OPERANDS) with zeroed 32-bit payload at offset 2.
        let d = self.pair(dst);
        let mut bytes = self
            .coder
            .encode_into(code, "movd", &[d, AsmCoder::imm(0x1234_5678)]);
        #[expect(clippy::indexing_slicing, reason = "long CR16 movd is always 6 bytes")]
        bytes[2..6].fill(0);
        code.push_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 2,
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
        let (eff_base, eff_off) = if (0..=65535).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, CR16_TMP, base, offset, span);
            (CR16_TMP, 0)
        };
        let m = self.mem_pair_plain(eff_base);
        let disp = AsmCoder::expr(i128::from(eff_off));
        match size {
            MemSize::B1 => {
                let d = self.gpr16(dst);
                let dp = self.pair(dst);
                self.coder.emit(code, "loadb", &[m, d.clone(), disp], span);
                self.coder
                    .emit(code, "movzb", &[d.clone(), d.clone()], span);
                self.coder.emit(code, "movzw", &[dp, d], span);
            }
            MemSize::B2 => {
                let d = self.gpr16(dst);
                let dp = self.pair(dst);
                self.coder.emit(code, "loadw", &[m, d.clone(), disp], span);
                self.coder.emit(code, "movzw", &[dp, d], span);
            }
            MemSize::B4 | MemSize::B8 => {
                let d = self.pair(dst);
                self.coder.emit(code, "loadd", &[m, d, disp], span);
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
        let (eff_base, eff_off) = if (0..=65535).contains(&offset) {
            (base, offset)
        } else {
            self.emit_add_imm(code, CR16_TMP, base, offset, span);
            (CR16_TMP, 0)
        };
        let m = self.mem_pair_plain(eff_base);
        let disp = AsmCoder::expr(i128::from(eff_off));
        match size {
            MemSize::B1 => {
                let s = self.gpr16(src);
                self.coder.emit(code, "storb", &[m, s, disp], span);
            }
            MemSize::B2 => {
                let s = self.gpr16(src);
                self.coder.emit(code, "storw", &[m, s, disp], span);
            }
            MemSize::B4 | MemSize::B8 => {
                let s = self.pair(src);
                self.coder.emit(code, "stord", &[m, s, disp], span);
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
        let eff_rhs = if matches!(op, CoreAluOp::LShr | CoreAluOp::AShr) {
            // CR16 `lshd`/`ashud` shift right when count is negative (`-rhs`).
            // Negate original `rhs` into `CR16_TMP` before overwriting `dst` with `lhs`
            // so `dst == rhs` never clobbers the shift count.
            self.emit_mov_imm(code, CR16_TMP, 0, span);
            let t = self.pair(CR16_TMP);
            let r = self.pair(rhs);
            self.coder.emit(code, "subd", &[t, r], span);
            CR16_TMP
        } else if dst == rhs {
            self.emit_mov_reg(code, CR16_TMP, rhs, span);
            CR16_TMP
        } else {
            rhs
        };
        if dst != lhs {
            self.emit_mov_reg(code, dst, lhs, span);
        }
        let d = self.pair(dst);
        match op {
            CoreAluOp::Add => {
                let r = self.pair(eff_rhs);
                self.coder.emit(code, "addd", &[d, r], span);
            }
            CoreAluOp::Sub => {
                let r = self.pair(eff_rhs);
                self.coder.emit(code, "subd", &[d, r], span);
            }
            CoreAluOp::And => {
                let r = self.pair(eff_rhs);
                self.coder.emit(code, "andd", &[d, r], span);
            }
            CoreAluOp::Or => {
                let r = self.pair(eff_rhs);
                self.coder.emit(code, "ord", &[d, r], span);
            }
            CoreAluOp::Xor => {
                let r = self.pair(eff_rhs);
                self.coder.emit(code, "xord", &[d, r], span);
            }
            CoreAluOp::Shl | CoreAluOp::LShr => {
                let r = self.gpr16(eff_rhs);
                self.coder.emit(code, "lshd", &[d, r], span);
            }
            CoreAluOp::AShr => {
                let r = self.gpr16(eff_rhs);
                self.coder.emit(code, "ashud", &[d, r], span);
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
        let l = self.pair(lhs);
        let r = self.pair(rhs);
        self.coder.emit(code, "cmpd", &[l, r], span);
        self.emit_mov_imm(code, dst, 1, span);
        let cc = match pred {
            CmpKind::Eq => "eq",
            CmpKind::Slt => "lt",
            CmpKind::Ult => "lo",
        };
        let cc_op = self.coder.cc(cc);
        let br_off = code.byte_offset;
        let br_idx = self
            .coder
            .emit(code, "br", &[cc_op, AsmCoder::expr(0)], span);
        self.emit_mov_imm(code, dst, 0, span);
        let done = code.byte_offset;
        self.coder.patch_inst_rel(code, br_idx, br_off, done, 0, 0);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let al = self.coder.cc("always");
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "br", &[al, AsmCoder::expr(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.pair(cond);
        self.coder.emit(code, "cmpd", &[c, AsmCoder::imm(0)], span);
        let ne = self.coder.cc("ne");
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "br", &[ne, AsmCoder::expr(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        self.coder
            .patch_branch_rel(bytes, inst_offset, target_offset, 0, 0)
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // 4-byte `bal disp24` (FORM_201_OPERANDS) links implicitly into `(ra)`.
        self.coder.emit_fixup(
            code,
            "bal",
            &[AsmCoder::expr(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(24), // R_CR16_DISP24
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
        // 2-byte `jal rpT` links implicitly into `(ra)`.
        let t = self.pair(target_reg);
        self.coder.emit(code, "jal", &[t], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit tests verify fixed 4-instruction CR16 right-shift sequences"
)]
mod tests {
    use super::*;
    use crate::{
        AbiLocation, CallArg, CallRet, FuncRetSpec, IntBinOp, IntWidth, LirInstKind, LirTarget,
        LirTerm, LirType, RegRole, allocate_registers, finalize_frames,
    };
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn emit_alu_right_shifts_preserve_rhs_when_dst_equals_rhs() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Cr16Emitter {
            coder: AsmCoder::new(LirTarget::Cr16Elf, None),
        };
        let rp12 = em.pair(CR16_TMP);
        let rp10 = em.pair(10);
        let rp8 = em.pair(8);
        let cnt16 = em.gpr16(CR16_TMP);
        let mov_zero_rp12 = em.coder.encode("movd", &[rp12.clone(), AsmCoder::imm(0)]);
        let sub_rp12_rp10 = em.coder.encode("subd", &[rp12.clone(), rp10.clone()]);
        let sub_rp12_rp12 = em.coder.encode("subd", &[rp12.clone(), rp12]);
        let mov_rp10_rp8 = em.coder.encode("movd", &[rp10.clone(), rp8]);
        let lshd_rp10_r12 = em.coder.encode("lshd", &[rp10.clone(), cnt16.clone()]);
        let ashud_rp10_r12 = em.coder.encode("ashud", &[rp10, cnt16]);

        for (op, expected_shift) in [
            (CoreAluOp::LShr, lshd_rp10_r12),
            (CoreAluOp::AShr, ashud_rp10_r12),
        ] {
            let mut code = CodeEmitter::new();
            em.emit_alu(&mut code, op, 10, 8, 10, sp);
            assert_eq!(code.insts.len(), 4);
            assert_eq!(code.insts[0].bytes, mov_zero_rp12);
            assert_eq!(code.insts[1].bytes, sub_rp12_rp10);
            assert_ne!(code.insts[1].bytes, sub_rp12_rp12);
            assert_eq!(code.insts[2].bytes, mov_rp10_rp8);
            assert_eq!(code.insts[3].bytes, expected_shift);
        }
    }

    #[test]
    fn emit_sdiv_and_srem_never_emit_self_clobbering_subd_rp12() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let target = LirTarget::Cr16Elf;
        let mut module = LirModule::new(target);
        let name = module.intern("cr16_sdiv_srem").unwrap();
        let mut func = LirFunction::new(name, Linkage::External, sp);
        let a = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let b = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let q = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let r = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let sum = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let args = target.gpr_arg_regs();
        func.params.push(CallArg {
            vreg: a,
            loc: AbiLocation::Reg(args[0]),
        });
        func.params.push(CallArg {
            vreg: b,
            loc: AbiLocation::Reg(args[1]),
        });
        let ret_reg = target.gpr_ret_regs()[0];
        func.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_reg),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::SDiv,
                width: IntWidth::I32,
                dst: q,
                lhs: a,
                rhs: b,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::SRem,
                width: IntWidth::I32,
                dst: r,
                lhs: a,
                rhs: b,
            },
            sp,
        )
        .unwrap();
        func.append_inst(
            bb,
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: sum,
                lhs: q,
                rhs: r,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: sum,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        let fid = module.add_func(func).unwrap();
        allocate_registers(&mut module).unwrap();
        finalize_frames(&mut module).unwrap();

        let emitted = emit_function(&module, module.func(fid)).unwrap();
        let mut em = Cr16Emitter {
            coder: AsmCoder::new(target, None),
        };
        let rp12 = em.pair(CR16_TMP);
        let rp10 = em.pair(10);
        let sub_rp12_rp12 = em.coder.encode("subd", &[rp12.clone(), rp12.clone()]);
        let sub_rp12_rp10 = em.coder.encode("subd", &[rp12, rp10]);
        assert!(
            emitted.insts.iter().any(|i| i.bytes == sub_rp12_rp10),
            "CR16 soft SDiv/SRem must negate original rp10 count into rp12"
        );
        assert!(
            !emitted.insts.iter().any(|i| i.bytes == sub_rp12_rp12),
            "CR16 soft SDiv/SRem must not emit self-clobbering `subd rp12, rp12`"
        );
    }
}

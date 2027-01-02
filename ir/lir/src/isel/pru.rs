//! TI `PRU` (`pru`) 32-bit little-endian RISC instruction emitter.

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
        PruEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct PruEmitter {
    coder: AsmCoder,
}

const PRU_TMP: u8 = 0;
const PRU_SP: u8 = 2;
const PRU_RA: u8 = 3;
const PRU_FP: u8 = 4;

/// Encodes TI PRU Format 4 Quick Branch (`qbne`/`qbeq`/`qblt`/`qbgt`/`qba`):
/// bits 31:27 = `[0, 1, GT, EQ, LT]` (`0x09` = `qblt` (`rs2 < rs1`), `0x0a` = `qbeq`,
/// `0x0c` = `qbgt` (`rs2 > rs1`), `0x0d` = `qbne`, `0x0f` = `qba`),
/// 26:25 = `off[9:8]`, 24 = 0 (reg rs2), 23:21 = `rs2_sel`(7), 20:16 = rs2,
/// 15:13 = `rs1_sel`(7), 12:8 = rs1, 7:0 = `off[7:0]`.
fn pru_qb_reg(op5: u32, rs1: u8, rs2: u8, disp10: i32) -> u32 {
    #[expect(clippy::cast_sign_loss, reason = "masked 10-bit PRU branch offset")]
    let off = (disp10 as u32) & 0x3ff;
    let hi2 = (off >> 8) & 0x3;
    let lo8 = off & 0xff;
    (op5 << 27)
        | (hi2 << 25)
        | (0x7 << 21)
        | (u32::from(rs2) << 16)
        | (0x7 << 13)
        | (u32::from(rs1) << 8)
        | lo8
}

/// Encodes TI PRU Format 5 Quick Branch with 8-bit immediate (`rs2 = imm8`):
/// bit 24 = 1 (imm), 23:16 = imm8.
fn pru_qb_imm(op5: u32, rs1: u8, imm8: u8, disp10: i32) -> u32 {
    #[expect(clippy::cast_sign_loss, reason = "masked 10-bit PRU branch offset")]
    let off = (disp10 as u32) & 0x3ff;
    let hi2 = (off >> 8) & 0x3;
    let lo8 = off & 0xff;
    (op5 << 27)
        | (hi2 << 25)
        | (1 << 24)
        | (u32::from(imm8) << 16)
        | (0x7 << 13)
        | (u32::from(rs1) << 8)
        | lo8
}

impl PruEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        if (0..=255).contains(&imm) {
            self.coder
                .emit(code, "add", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else if (-255..0).contains(&imm) {
            self.coder
                .emit(code, "sub", &[d, s, AsmCoder::imm(i128::from(-imm))], span);
        } else {
            self.emit_mov_imm(code, PRU_TMP, i64::from(imm).cast_unsigned(), span);
            let t = self.coder.gpr(PRU_TMP);
            self.coder.emit(code, "add", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for PruEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, PRU_SP, PRU_SP, -alloc, span);
        self.emit_store(code, PRU_RA, PRU_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, PRU_FP, PRU_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, PRU_FP, PRU_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, PRU_RA, PRU_FP, -4, MemSize::B4, span);
        self.emit_load(code, PRU_TMP, PRU_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, PRU_SP, PRU_FP, span);
        self.emit_mov_reg(code, PRU_FP, PRU_TMP, span);
        let ra = self.coder.gpr(PRU_RA);
        self.coder.emit(code, "jmp", &[ra], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "halt", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit PRU immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        let hi = v >> 16;
        let lo = v & 0xffff;
        if hi == 0 {
            self.coder
                .emit(code, "ldi", &[d, AsmCoder::imm(i128::from(lo))], span);
        } else {
            self.coder.emit(
                code,
                "ldi",
                &[d.clone(), AsmCoder::imm(i128::from(hi))],
                span,
            );
            self.coder
                .emit(code, "lsl", &[d.clone(), d.clone(), AsmCoder::imm(8)], span);
            self.coder.emit(
                code,
                "or",
                &[
                    d.clone(),
                    d.clone(),
                    AsmCoder::imm(i128::from((lo >> 8) & 0xff)),
                ],
                span,
            );
            self.coder
                .emit(code, "lsl", &[d.clone(), d.clone(), AsmCoder::imm(8)], span);
            self.coder.emit(
                code,
                "or",
                &[d.clone(), d, AsmCoder::imm(i128::from(lo & 0xff))],
                span,
            );
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "mov", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // Architectural TI PRU `ldi32 dst, sym` two-`ldi` pair with `R_PRU_LDI32` (ELF reloc 18):
        // word 0: `ldi dst.w2, hi16` (`RSEL=6 -> 0xc0`), word 1: `ldi dst.w0, lo16` (`RSEL=4 -> 0x80`).
        // Both words are Format 2 `ldi` instructions with 16-bit immediate fields at bits [23:8].
        let reg = u32::from(dst & 0x1f);
        let ldi_hi = 0x2400_00c0_u32 | reg;
        let ldi_lo = 0x2400_0080_u32 | reg;
        let mut bytes = Vec::with_capacity(8);
        bytes.extend_from_slice(&ldi_hi.to_le_bytes());
        bytes.extend_from_slice(&ldi_lo.to_le_bytes());
        code.push_data_with_fixup(
            bytes,
            span,
            EmittedFixup {
                offset: 0,
                width: 8,
                target,
                kind: RelocKind::Other(18), // R_PRU_LDI32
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
        let len = match size {
            MemSize::B1 => 1_i128,
            MemSize::B2 => 2,
            MemSize::B4 | MemSize::B8 => 4,
        };
        if (0..=255).contains(&offset) {
            let d = self.coder.gpr(dst);
            let b = self.coder.gpr(base);
            self.coder.emit(
                code,
                "lbbo",
                &[d, b, AsmCoder::imm(i128::from(offset)), AsmCoder::imm(len)],
                span,
            );
        } else {
            self.emit_add_imm(code, PRU_TMP, base, offset, span);
            let d = self.coder.gpr(dst);
            let t = self.coder.gpr(PRU_TMP);
            self.coder.emit(
                code,
                "lbbo",
                &[d, t, AsmCoder::imm(0), AsmCoder::imm(len)],
                span,
            );
        }
        match size {
            MemSize::B1 => {
                let d = self.coder.gpr(dst);
                self.coder
                    .emit(code, "and", &[d.clone(), d, AsmCoder::imm(0xff)], span);
            }
            MemSize::B2 => {
                let t = self.coder.gpr(PRU_TMP);
                self.coder
                    .emit(code, "ldi", &[t.clone(), AsmCoder::imm(0xffff)], span);
                let d = self.coder.gpr(dst);
                self.coder.emit(code, "and", &[d.clone(), d, t], span);
            }
            MemSize::B4 | MemSize::B8 => {}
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
        let len = match size {
            MemSize::B1 => 1_i128,
            MemSize::B2 => 2,
            MemSize::B4 | MemSize::B8 => 4,
        };
        if (0..=255).contains(&offset) {
            let s = self.coder.gpr(src);
            let b = self.coder.gpr(base);
            self.coder.emit(
                code,
                "sbbo",
                &[s, b, AsmCoder::imm(i128::from(offset)), AsmCoder::imm(len)],
                span,
            );
        } else {
            self.emit_add_imm(code, PRU_TMP, base, offset, span);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(PRU_TMP);
            self.coder.emit(
                code,
                "sbbo",
                &[s, t, AsmCoder::imm(0), AsmCoder::imm(len)],
                span,
            );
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
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        match op {
            CoreAluOp::Add => {
                self.coder.emit(code, "add", &[d, l, r], span);
            }
            CoreAluOp::Sub => {
                self.coder.emit(code, "sub", &[d, l, r], span);
            }
            CoreAluOp::And => {
                self.coder.emit(code, "and", &[d, l, r], span);
            }
            CoreAluOp::Or => {
                self.coder.emit(code, "or", &[d, l, r], span);
            }
            CoreAluOp::Xor => {
                self.coder.emit(code, "xor", &[d, l, r], span);
            }
            CoreAluOp::Shl => {
                self.coder.emit(code, "lsl", &[d, l, r], span);
            }
            CoreAluOp::LShr => {
                self.coder.emit(code, "lsr", &[d, l, r], span);
            }
            CoreAluOp::AShr => {
                // Exact arithmetic right shift: sign = -(lhs >> 31),
                // result = ((lhs ^ sign) >>_u rhs) ^ sign.
                let t = self.coder.gpr(PRU_TMP);
                self.coder.emit(
                    code,
                    "lsr",
                    &[t.clone(), l.clone(), AsmCoder::imm(31)],
                    span,
                );
                self.coder
                    .emit(code, "rsb", &[t.clone(), t.clone(), AsmCoder::imm(0)], span);
                if dst == lhs {
                    self.coder
                        .emit(code, "xor", &[d.clone(), l, t.clone()], span);
                    self.coder
                        .emit(code, "lsr", &[d.clone(), d.clone(), r], span);
                } else {
                    self.coder
                        .emit(code, "xor", &[t.clone(), l.clone(), t.clone()], span);
                    self.coder
                        .emit(code, "lsr", &[t.clone(), t.clone(), r], span);
                    self.coder
                        .emit(code, "lsr", &[d.clone(), l, AsmCoder::imm(31)], span);
                    self.coder
                        .emit(code, "rsb", &[d.clone(), d.clone(), AsmCoder::imm(0)], span);
                }
                self.coder.emit(code, "xor", &[d.clone(), d, t], span);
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
        let t = self.coder.gpr(PRU_TMP);
        let d = self.coder.gpr(dst);
        match pred {
            CmpKind::Eq => {
                self.coder
                    .emit(code, "ldi", &[t.clone(), AsmCoder::imm(1)], span);
                // `qbeq +2, lhs, rhs` (op5 = 0x0a): skip `ldi tmp, 0` when lhs == rhs.
                code.push(pru_qb_reg(0x0a, lhs, rhs, 2).to_le_bytes().to_vec(), span);
                self.coder
                    .emit(code, "ldi", &[t.clone(), AsmCoder::imm(0)], span);
                self.coder.emit(code, "mov", &[d, t], span);
            }
            CmpKind::Ult => {
                self.coder
                    .emit(code, "ldi", &[t.clone(), AsmCoder::imm(1)], span);
                // `qbgt +2, lhs, rhs` (op5 = 0x0c: branch if rs2 > rs1, i.e. rhs > lhs).
                code.push(pru_qb_reg(0x0c, lhs, rhs, 2).to_le_bytes().to_vec(), span);
                self.coder
                    .emit(code, "ldi", &[t.clone(), AsmCoder::imm(0)], span);
                self.coder.emit(code, "mov", &[d, t], span);
            }
            CmpKind::Slt => {
                // Signed `<`: branch on sign diff:
                // `(lhs ^ rhs) >> 31 != 0` -> result is `lhs >> 31`; else unsigned `lhs < rhs`.
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                self.coder
                    .emit(code, "xor", &[t.clone(), l.clone(), r], span);
                self.coder.emit(
                    code,
                    "lsr",
                    &[t.clone(), t.clone(), AsmCoder::imm(31)],
                    span,
                );
                // If sign bits differ (t != 0), jump +5 instructions to sign-diff path (`lsr`).
                code.push(pru_qb_imm(0x0d, PRU_TMP, 0, 5).to_le_bytes().to_vec(), span);
                // Same sign: unsigned `<`.
                self.coder
                    .emit(code, "ldi", &[t.clone(), AsmCoder::imm(1)], span);
                // If rhs >u lhs (`qbgt`, op5 = 0x0c), jump +4 instructions directly to `mov d, t`.
                code.push(pru_qb_reg(0x0c, lhs, rhs, 4).to_le_bytes().to_vec(), span);
                self.coder
                    .emit(code, "ldi", &[t.clone(), AsmCoder::imm(0)], span);
                // Unconditional skip `qba +2` (op5 = 0x0f: GT|EQ|LT) to `mov dst, tmp`.
                code.push(
                    pru_qb_reg(0x0f, PRU_TMP, PRU_TMP, 2).to_le_bytes().to_vec(),
                    span,
                );
                // Different signs: lhs <_s rhs iff lhs < 0 (lhs >> 31).
                self.coder
                    .emit(code, "lsr", &[t.clone(), l, AsmCoder::imm(31)], span);
                self.coder.emit(code, "mov", &[d, t], span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        // PRU `jmp imm16` (word address) has full 64 Ki-instruction range; use `qbeq`? No,
        // `qbeq` is PC-relative! Use `jmp target_word_addr` (absolute in PRU IMEM) so long
        // functions never overflow 10-bit quick branch!
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `qbeq +2, cond, 0` (op5 = 0x0a) skips the 4-byte `jmp target` when cond == 0.
        code.push(pru_qb_imm(0x0a, cond, 0, 2).to_le_bytes().to_vec(), span);
        let off = code.byte_offset;
        let idx = self.coder.emit(code, "jmp", &[AsmCoder::imm(0)], span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        _inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        // PRU `jmp imm16` targets word index (`target_offset >> 2`).
        self.coder
            .patch_branch_disp(bytes, i128::from(target_offset >> 2))
    }

    fn abs_branch_reloc(&self) -> Option<(u64, u8, RelocKind)> {
        Some((0, 4, RelocKind::Other(6))) // R_PRU_U16_PMEMIMM
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        let ra = self.coder.gpr(PRU_RA);
        self.coder.emit_fixup(
            code,
            "jal",
            &[ra, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(6), // R_PRU_U16_PMEMIMM
                addend: 0,
                pc_relative: Some(false),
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
        let ra = self.coder.gpr(PRU_RA);
        let t = self.coder.gpr(target_reg);
        self.coder.emit(code, "jal", &[ra, t], span);
        Ok(())
    }
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "unit test verifies fixed 8-byte R_PRU_LDI32 pair encoding"
)]
mod tests {
    use super::*;
    use crate::{
        AbiLocation, CallRet, FuncRetSpec, LirDataItem, LirGlobal, LirGlobalId, LirInstKind,
        LirModule, LirSection, LirTarget, LirTerm, LirType, RegRole, allocate_registers,
        emit_elf_bytes, finalize_frames,
    };
    use stratum_diagnostics::FileId;
    use stratum_mir::Linkage;

    #[test]
    fn emit_sym_addr_uses_architectural_ldi32_pair_and_reloc_18() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = PruEmitter {
            coder: AsmCoder::new(LirTarget::PruElf, None),
        };
        let mut code = CodeEmitter::new();
        em.emit_sym_addr(
            &mut code,
            14,
            LirSymbolRef::Global(LirGlobalId::from_raw(0)),
            4,
            sp,
        );
        assert_eq!(code.insts.len(), 1);
        let inst = &code.insts[0];
        assert_eq!(
            inst.bytes,
            vec![0xce, 0x00, 0x00, 0x24, 0x8e, 0x00, 0x00, 0x24]
        );
        assert_eq!(inst.fixups.len(), 1);
        assert_eq!(inst.fixups[0].offset, 0);
        assert_eq!(inst.fixups[0].width, 8);
        assert_eq!(inst.fixups[0].kind, RelocKind::Other(18));
        assert_eq!(inst.fixups[0].addend, 4);
        assert_eq!(inst.fixups[0].pc_relative, Some(false));

        // End-to-end ELF emission with GlobalAddr on PruElf.
        let mut module = LirModule::new(LirTarget::PruElf);
        let gname = module.intern("g_pru").unwrap();
        let gid = module
            .add_global(LirGlobal {
                name: gname,
                linkage: Linkage::External,
                section: LirSection::Data,
                align: 4,
                size: 4,
                items: Some(vec![LirDataItem::Bytes(42_u32.to_le_bytes().to_vec())]),
                span: sp,
            })
            .unwrap();
        let fname = module.intern("addr_of_g").unwrap();
        let mut func = LirFunction::new(fname, Linkage::External, sp);
        let ptr = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let ret_reg = LirTarget::PruElf.gpr_ret_regs()[0];
        func.returns.push(FuncRetSpec {
            ty: LirType::Ptr,
            loc: AbiLocation::Reg(ret_reg),
        });
        let bb = func.add_block(None, sp).unwrap();
        func.entry = Some(bb);
        func.append_inst(
            bb,
            LirInstKind::GlobalAddr {
                dst: ptr,
                global: gid,
            },
            sp,
        )
        .unwrap();
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: ptr,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        module.add_func(func).unwrap();
        allocate_registers(&mut module).unwrap();
        finalize_frames(&mut module).unwrap();
        let elf = emit_elf_bytes(&module).unwrap();
        let parsed = stratum_elf::read(&elf).unwrap();
        assert!(
            parsed
                .relocations()
                .any(|(_, r)| r.kind == RelocKind::Other(18)),
            "PRU ELF must emit R_PRU_LDI32 (18) for GlobalAddr"
        );
    }

    #[test]
    fn quick_branches_use_exact_qbeq_qbgt_qbne_qba_opcodes() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = PruEmitter {
            coder: AsmCoder::new(LirTarget::PruElf, None),
        };
        let word = |bytes: &[u8]| u32::from_le_bytes(bytes.try_into().unwrap_or([0; 4]));

        let mut eq_code = CodeEmitter::new();
        em.emit_cmp(&mut eq_code, CmpKind::Eq, 5, 1, 2, sp);
        assert_eq!(word(&eq_code.insts[1].bytes), 0x50e2_e102); // qbeq +2, r1, r2

        let mut ult_code = CodeEmitter::new();
        em.emit_cmp(&mut ult_code, CmpKind::Ult, 5, 1, 2, sp);
        assert_eq!(word(&ult_code.insts[1].bytes), 0x60e2_e102); // qbgt +2, r1, r2

        let mut slt_code = CodeEmitter::new();
        em.emit_cmp(&mut slt_code, CmpKind::Slt, 5, 1, 2, sp);
        assert_eq!(word(&slt_code.insts[2].bytes) >> 27, 0x0d); // qbne
        assert_eq!(word(&slt_code.insts[4].bytes), 0x60e2_e104); // qbgt +4, r1, r2
        assert_eq!(word(&slt_code.insts[6].bytes) >> 27, 0x0f); // qba +2

        let mut br_code = CodeEmitter::new();
        let _ = em.emit_branch_nz(&mut br_code, 1, sp);
        assert_eq!(word(&br_code.insts[0].bytes), 0x5100_e102); // qbeq +2, r1, 0
    }
}

//! Tilera `TILE-Gx` (`tilegx`) 64-bit little-endian VLIW instruction emitter.

use crate::emit_asm::{CodeEmitter, EmittedFixup, EmittedFunc};
use crate::error::Result;
use crate::inst::{LirSymbolRef, MemSize};
use crate::isel::common::catalog::AsmCoder;
use crate::isel::common::generic::{
    CmpKind, CoreAluOp, MulDivOp, TargetEmitter, emit_generic_function,
};
use crate::isel::common::word::checked_branch_disp;
use crate::model::{LirFuncId, LirFunction, LirModule};
use stratum_diagnostics::Span;
use stratum_oir::RelocKind;

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_generic_function(
        module,
        func,
        TileGxEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct TileGxEmitter {
    coder: AsmCoder,
}

const TGX_TMP: u8 = 27;
const TGX_FP: u8 = 52;
const TGX_SP: u8 = 54;
const TGX_LR: u8 = 55;

// Tilera TILE-Gx X0 FNOP (`0x5148_3000`) and X1/Y2 bundle builders.
// TILE-Gx 64-bit X-mode bundle: bits 63:62 = 0 (X-mode), bits 30:0 = X0 slot, bits 61:31 = X1 slot.
const TGX_X0_FNOP: u64 = 0x5148_3000;

const fn tgx_x1_bundle(x1_slot: u64) -> u64 {
    TGX_X0_FNOP | ((x1_slot & 0x7fff_ffff) << 31)
}

/// Encodes TILE-Gx X1 `shl16insli dst, src, imm16` (`SHL16INSLI_OPCODE_X1 = 7` in bits 61:59)
/// paired with an X0 `fnop` (`0x5148_3000`).
const fn tgx_x1_shl16insli(dst: u8, src: u8, imm16: u16) -> u64 {
    TGX_X0_FNOP
        | (7_u64 << 59)
        | ((imm16 as u64) << 43)
        | (((src as u64) & 0x3f) << 37)
        | (((dst as u64) & 0x3f) << 31)
}

/// Encodes TILE-Gx X1 `j disp27` (`is_j = true`: `JUMP_OPCODE_X1 = 4`, ext = 1) or
/// `jal disp27` (`is_j = false`: `JUMP_OPCODE_X1 = 4`, ext = 0).
const fn tgx_x1_jump(is_j: bool, disp27: i32) -> u64 {
    #[expect(clippy::cast_sign_loss, reason = "masked 27-bit TILE-Gx bundle offset")]
    let raw = (disp27 as u32) as u64 & 0x07ff_ffff;
    let ext = if is_j { 1_u64 << 27 } else { 0 };
    tgx_x1_bundle((4_u64 << 28) | ext | raw)
}

/// Encodes TILE-Gx X1 conditional branch (`BRANCH_OPCODE_X1 = 2`, `btype` in X1 bits 27:23:
/// `BEQZ = 17`, `BNEZ = 31`, `disp17` split across X1 bits 22:12 and 5:0).
const fn tgx_x1_branch(btype: u64, src: u8, disp17: i32) -> u64 {
    #[expect(clippy::cast_sign_loss, reason = "masked 17-bit TILE-Gx branch offset")]
    let raw = (disp17 as u32) as u64 & 0x1_ffff;
    let lo6 = raw & 0x3f;
    let hi11 = (raw >> 6) & 0x7ff;
    tgx_x1_bundle(
        (2_u64 << 28) | ((btype & 0x1f) << 23) | (hi11 << 12) | ((src as u64 & 0x3f) << 6) | lo6,
    )
}

/// Encodes TILE-Gx X1 unary `RRR_0` instruction (`RRR_0_OPCODE_X1 = 5`,
/// `UNARY_RRR_0_OPCODE_X1 = 53`, unary op in X1 bits 17:12: `8 = ill`, `12 = jalr`, `14 = jr`).
const fn tgx_x1_unary(unary_op: u64, src: u8) -> u64 {
    tgx_x1_bundle(
        (5_u64 << 28) | (53_u64 << 18) | ((unary_op & 0x3f) << 12) | ((src as u64 & 0x3f) << 6),
    )
}

/// Encodes TILE-Gx X1 `RRR_0` 3-register instruction (`RRR_0_OPCODE_X1 = 5`, `op10` in X1
/// bits 27:18: `10 = cmplts`, `11 = cmpltu`, `39 = shrs`) paired with X0 `fnop`.
const fn tgx_x1_rrr(op10: u64, dst: u8, lhs: u8, rhs: u8) -> u64 {
    tgx_x1_bundle(
        (5_u64 << 28)
            | ((op10 & 0x3ff) << 18)
            | ((rhs as u64 & 0x3f) << 12)
            | ((lhs as u64 & 0x3f) << 6)
            | (dst as u64 & 0x3f),
    )
}

/// Encodes TILE-Gx Y2 sub-word load bundle (`ld1u`/`ld2u`/`ld4u dst, addr`).
const fn tgx_y2_load(base_word: u64, dst: u8, addr: u8) -> u64 {
    base_word | ((dst as u64 & 0x3f) << 51) | ((addr as u64 & 0x3f) << 20)
}

/// Encodes TILE-Gx Y2 sub-word store bundle (`st1`/`st2 addr, val`).
const fn tgx_y2_store(base_word: u64, addr: u8, val: u8) -> u64 {
    base_word | ((addr as u64 & 0x3f) << 20) | ((val as u64 & 0x3f) << 51)
}

const TGX_LD1U_BASE: u64 = 0x5c06_4000_340c_3000;
const TGX_LD2U_BASE: u64 = 0x5e06_4000_340c_3000;
const TGX_LD4U_BASE: u64 = 0x9e06_4000_300c_3000;
const TGX_ST1_BASE: u64 = 0xdc06_4000_300c_3000;
const TGX_ST2_BASE: u64 = 0xdc06_4000_340c_3000;

impl TileGxEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i64, span: Span) {
        if (-128..=127).contains(&imm) {
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            self.coder
                .emit(code, "addi", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, TGX_TMP, imm.cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(TGX_TMP);
            self.coder.emit(code, "add", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for TileGxEmitter {
    fn word_bytes(&self) -> u32 {
        8
    }

    fn fp_header_bytes(&self) -> u32 {
        16
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i64::from(alloc_size);
        let alloc32 = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, TGX_SP, TGX_SP, -alloc, span);
        self.emit_store(code, TGX_LR, TGX_SP, alloc32 - 8, MemSize::B8, span);
        self.emit_store(code, TGX_FP, TGX_SP, alloc32 - 16, MemSize::B8, span);
        self.emit_add_imm(code, TGX_FP, TGX_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, TGX_LR, TGX_FP, -8, MemSize::B8, span);
        self.emit_load(code, TGX_TMP, TGX_FP, -16, MemSize::B8, span);
        self.emit_mov_reg(code, TGX_SP, TGX_FP, span);
        self.emit_mov_reg(code, TGX_FP, TGX_TMP, span);
        code.push(tgx_x1_unary(14, TGX_LR).to_le_bytes().to_vec(), span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        // TILE-Gx `ill` trap bundle (`{ fnop ; ill }` = `0x286a_4000_5148_3000`).
        code.push(tgx_x1_unary(8, 0).to_le_bytes().to_vec(), span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        let sv = imm.cast_signed();
        let d = self.coder.gpr(dst);
        if (-32768..=32767).contains(&sv) {
            self.coder
                .emit(code, "moveli", &[d, AsmCoder::imm(i128::from(sv))], span);
        } else {
            // Build full 64-bit constant using 16-bit chunks (`moveli` + `shl` 16 + `or`).
            // Use `TGX_TMP` as chunk staging when `dst != TGX_TMP` (or 8-bit `addi` when `dst == TGX_TMP`).
            let top = ((imm >> 48) as u16).cast_signed();
            self.coder.emit(
                code,
                "moveli",
                &[d.clone(), AsmCoder::imm(i128::from(top))],
                span,
            );
            if dst == TGX_TMP {
                // `dst == TGX_TMP`: shift by 4 using `add d, d, d` (doubling) + 4-bit `addi` nibbles (`0..=15`).
                for shift in (0..48_u32).step_by(4).rev() {
                    for _ in 0..4 {
                        self.coder
                            .emit(code, "add", &[d.clone(), d.clone(), d.clone()], span);
                    }
                    let nib = i128::from((imm >> shift) & 0x0f);
                    if nib != 0 {
                        self.coder.emit(
                            code,
                            "addi",
                            &[d.clone(), d.clone(), AsmCoder::imm(nib)],
                            span,
                        );
                    }
                }
            } else {
                let t = self.coder.gpr(TGX_TMP);
                for shift in [32_u32, 16, 0] {
                    self.coder
                        .emit(code, "moveli", &[t.clone(), AsmCoder::imm(16)], span);
                    self.coder
                        .emit(code, "shl", &[d.clone(), d.clone(), t.clone()], span);
                    let chunk = ((imm >> shift) & 0xffff) as u16;
                    if chunk != 0 {
                        if chunk < 0x8000 {
                            self.coder.emit(
                                code,
                                "moveli",
                                &[t.clone(), AsmCoder::imm(i128::from(chunk))],
                                span,
                            );
                        } else {
                            let lo15 = chunk & 0x7fff;
                            if lo15 != 0 {
                                self.coder.emit(
                                    code,
                                    "moveli",
                                    &[t.clone(), AsmCoder::imm(i128::from(lo15))],
                                    span,
                                );
                                self.coder.emit(
                                    code,
                                    "or",
                                    &[d.clone(), d.clone(), t.clone()],
                                    span,
                                );
                            }
                            self.coder.emit(
                                code,
                                "moveli",
                                &[t.clone(), AsmCoder::imm(0x4000)],
                                span,
                            );
                            self.coder
                                .emit(code, "add", &[t.clone(), t.clone(), t.clone()], span);
                        }
                        self.coder
                            .emit(code, "or", &[d.clone(), d.clone(), t.clone()], span);
                    }
                }
            }
        }
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        let d = self.coder.gpr(dst);
        let s = self.coder.gpr(src);
        self.coder.emit(code, "move", &[d, s], span);
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // TILE-Gx 64-bit symbol materialization in pipeline X1:
        //   moveli     dst, hw3(sym)        ; R_TILEGX_IMM16_X1_HW3 (43)
        //   shl16insli dst, dst, hw2(sym)   ; R_TILEGX_IMM16_X1_HW2 (41)
        //   shl16insli dst, dst, hw1(sym)   ; R_TILEGX_IMM16_X1_HW1 (39)
        //   shl16insli dst, dst, hw0(sym)   ; R_TILEGX_IMM16_X1_HW0 (37)
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "moveli",
            &[d, AsmCoder::imm(0)],
            EmittedFixup {
                offset: 0,
                width: 8,
                target,
                kind: RelocKind::Other(43), // R_TILEGX_IMM16_X1_HW3
                addend,
                pc_relative: Some(false),
            },
            span,
        );
        let shl16_bytes = tgx_x1_shl16insli(dst, dst, 0).to_le_bytes().to_vec();
        for reloc in [41_u32, 39, 37] {
            code.push_with_fixup(
                shl16_bytes.clone(),
                span,
                EmittedFixup {
                    offset: 0,
                    width: 8,
                    target,
                    kind: RelocKind::Other(reloc),
                    addend,
                    pc_relative: Some(false),
                },
            );
        }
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
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, TGX_TMP, base, i64::from(offset), span);
            TGX_TMP
        };
        match size {
            MemSize::B1 => {
                code.push(
                    tgx_y2_load(TGX_LD1U_BASE, dst, eff_base)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B2 => {
                code.push(
                    tgx_y2_load(TGX_LD2U_BASE, dst, eff_base)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B4 => {
                code.push(
                    tgx_y2_load(TGX_LD4U_BASE, dst, eff_base)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B8 => {
                let d = self.coder.gpr(dst);
                let b = self.coder.gpr(eff_base);
                self.coder.emit(code, "ld", &[d, b], span);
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
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, TGX_TMP, base, i64::from(offset), span);
            TGX_TMP
        };
        match size {
            MemSize::B1 => {
                code.push(
                    tgx_y2_store(TGX_ST1_BASE, eff_base, src)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B2 => {
                code.push(
                    tgx_y2_store(TGX_ST2_BASE, eff_base, src)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B4 => {
                let b = self.coder.gpr(eff_base);
                let s = self.coder.gpr(src);
                self.coder.emit(code, "st4", &[b, s], span);
            }
            MemSize::B8 => {
                let b = self.coder.gpr(eff_base);
                let s = self.coder.gpr(src);
                self.coder.emit(code, "st", &[b, s], span);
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
        if op == CoreAluOp::AShr {
            code.push(tgx_x1_rrr(39, dst, lhs, rhs).to_le_bytes().to_vec(), span);
            return;
        }
        let mnem = match op {
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "shl",
            CoreAluOp::LShr | CoreAluOp::AShr => "shru",
        };
        let d = self.coder.gpr(dst);
        let l = self.coder.gpr(lhs);
        let r = self.coder.gpr(rhs);
        self.coder.emit(code, mnem, &[d, l, r], span);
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
        match pred {
            CmpKind::Eq => {
                let d = self.coder.gpr(dst);
                let l = self.coder.gpr(lhs);
                let r = self.coder.gpr(rhs);
                self.coder.emit(code, "cmpeq", &[d, l, r], span);
            }
            CmpKind::Slt => {
                code.push(tgx_x1_rrr(10, dst, lhs, rhs).to_le_bytes().to_vec(), span);
            }
            CmpKind::Ult => {
                code.push(tgx_x1_rrr(11, dst, lhs, rhs).to_le_bytes().to_vec(), span);
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = code.push(tgx_x1_jump(true, 0).to_le_bytes().to_vec(), span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `beqz cond, +2` (`BrType_X1 = 17`, skips `beqz` + `j disp27` when cond == 0), then `j`.
        code.push(tgx_x1_branch(17, cond, 2).to_le_bytes().to_vec(), span);
        let off = code.byte_offset;
        let idx = code.push(tgx_x1_jump(true, 0).to_le_bytes().to_vec(), span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let disp = checked_branch_disp("TILE-Gx", inst_offset, target_offset, 0, 3, 27)?;
        bytes.copy_from_slice(&tgx_x1_jump(true, disp).to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            tgx_x1_jump(false, 0).to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 8,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(21), // R_TILEGX_JUMPOFF_X1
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
        code.push(tgx_x1_unary(12, target_reg).to_le_bytes().to_vec(), span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    #[test]
    #[expect(
        clippy::indexing_slicing,
        reason = "unit test indexes asserted single fixup per bundle"
    )]
    fn emit_sym_addr_emits_x1_moveli_and_three_shl16insli_hw3_to_hw0() {
        let mut emitter = TileGxEmitter {
            coder: AsmCoder::new(LirTarget::TileGxLinux, None),
        };
        let mut code = CodeEmitter::new();
        let sym = LirSymbolRef::Func(LirFuncId::from_raw(2));
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        emitter.emit_sym_addr(&mut code, 5, sym, 12, sp);

        assert_eq!(code.insts.len(), 4);
        assert_eq!(code.byte_offset, 32);

        let expected_relocs = [43_u32, 41, 39, 37];
        let mut addr = 0_u64;
        let sym_val: u64 = 0x1234_5678_9abc_def0;
        for (idx, (inst, &reloc)) in code.insts.iter().zip(expected_relocs.iter()).enumerate() {
            assert_eq!(inst.bytes.len(), 8);
            let bundle = u64::from_le_bytes(inst.bytes.as_slice().try_into().unwrap_or([0; 8]));
            // X-mode bundle (bits 63:62 == 0), X0 fnop == 0x5148_3000, imm16 zeroed (bits 58:43).
            assert_eq!(bundle >> 62, 0);
            assert_eq!(bundle & 0x7fff_ffff, TGX_X0_FNOP);
            assert_eq!((bundle >> 43) & 0xffff, 0);
            assert_eq!((bundle >> 31) & 0x3f, 5);
            if idx == 0 {
                // `moveli r5, 0` (`ADDLI_OPCODE_X1 = 0`, `srca = zero (63)`).
                assert_eq!((bundle >> 59) & 0x7, 0);
                assert_eq!((bundle >> 37) & 0x3f, 63);
            } else {
                // `shl16insli r5, r5, 0` (`SHL16INSLI_OPCODE_X1 = 7`, `srca = r5`).
                assert_eq!((bundle >> 59) & 0x7, 7);
                assert_eq!((bundle >> 37) & 0x3f, 5);
            }

            assert_eq!(inst.fixups.len(), 1);
            let fixup = inst.fixups[0];
            assert_eq!(fixup.offset, 0);
            assert_eq!(fixup.width, 8);
            assert_eq!(fixup.kind, RelocKind::Other(reloc));
            assert_eq!(fixup.addend, 12);
            assert_eq!(fixup.pc_relative, Some(false));

            // Simulate X1 IMM16_HW{3..0} relocation application & execution.
            let shift = (3 - idx) * 16;
            let hw = (sym_val >> shift) & 0xffff;
            let patched = bundle | (hw << 43);
            let imm16 = (patched >> 43) & 0xffff;
            addr = if idx == 0 {
                imm16
            } else {
                (addr << 16) | imm16
            };
        }
        assert_eq!(addr, sym_val);
    }

    #[test]
    fn raw_vliw_bundles_match_tilegx_architectural_encodings() {
        assert_eq!(tgx_x1_jump(true, 2), 0x2400_0001_5148_3000);
        assert_eq!(tgx_x1_jump(true, -1), 0x27ff_ffff_d148_3000);
        assert_eq!(tgx_x1_jump(false, 2), 0x2000_0001_5148_3000);
        assert_eq!(tgx_x1_branch(17, 1, 2), 0x1440_0021_5148_3000);
        assert_eq!(tgx_x1_branch(17, 5, 3), 0x1440_00a1_d148_3000);
        assert_eq!(tgx_x1_branch(17, 1, -1), 0x147f_f83f_d148_3000);
        assert_eq!(tgx_x1_unary(14, 55), 0x286a_76e0_5148_3000);
        assert_eq!(tgx_x1_unary(12, 1), 0x286a_6020_5148_3000);
        assert_eq!(tgx_x1_unary(8, 0), 0x286a_4000_5148_3000);
        assert_eq!(tgx_x1_rrr(39, 1, 2, 3), 0x284e_1840_d148_3000);
        assert_eq!(tgx_x1_rrr(10, 1, 2, 3), 0x2814_1840_d148_3000);
        assert_eq!(tgx_x1_rrr(11, 1, 2, 3), 0x2816_1840_d148_3000);
        assert_eq!(tgx_y2_load(TGX_LD1U_BASE, 1, 2), 0x5c0e_4000_342c_3000);
        assert_eq!(tgx_y2_load(TGX_LD2U_BASE, 1, 2), 0x5e0e_4000_342c_3000);
        assert_eq!(tgx_y2_load(TGX_LD4U_BASE, 1, 2), 0x9e0e_4000_302c_3000);
        assert_eq!(tgx_y2_store(TGX_ST1_BASE, 1, 2), 0xdc16_4000_301c_3000);
        assert_eq!(tgx_y2_store(TGX_ST2_BASE, 1, 2), 0xdc16_4000_341c_3000);

        let mut em = TileGxEmitter {
            coder: AsmCoder::new(LirTarget::TileGxLinux, None),
        };
        let mut br = [0; 8];
        assert!(em.patch_branch(&mut br, 0, 0x2000_0000, false).is_err());
    }
}

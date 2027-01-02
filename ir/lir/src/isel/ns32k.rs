//! National Semiconductor `NS32000` (`ns32k`) 32-bit little-endian CISC instruction emitter.

use crate::alloc_prelude::*;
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
        Ns32kEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct Ns32kEmitter {
    coder: AsmCoder,
}

const NS_FP: u8 = 8;
const NS_SP: u8 = 9;

/// Encodes a 30-bit NS32000 big-endian signed displacement (`11xx_xxxx ...`, 4 bytes).
fn ns32k_disp30(disp: i32) -> [u8; 4] {
    #[expect(clippy::cast_sign_loss, reason = "masked 30-bit NS32k displacement")]
    let raw = 0xc000_0000_u32 | ((disp as u32) & 0x3fff_ffff);
    raw.to_be_bytes()
}

/// Packs an NS32000 16-bit 2-operand basic word (`op6 | (gen2_dst << 6) | (gen1_src << 11)`):
/// `gen2` (destination) occupies bits 6..=10 and `gen1` (source) occupies bits 11..=15.
fn ns32k_two_op_word(op6: u8, gen1_src: u8, gen2_dst: u8) -> [u8; 2] {
    let word = u16::from(op6 & 0x3f)
        | (u16::from(gen2_dst & 0x1f) << 6)
        | (u16::from(gen1_src & 0x1f) << 11);
    word.to_le_bytes()
}

/// Encodes a genuine NS32000 Format 6 (`lshd` = 0x17, `ashd` = 0x07) register-register shift:
/// byte 0 = 0x4e, bytes 1..=2 = `op6 | (gen2_dst << 6) | (gen1_cnt << 11)`.
fn ns32k_shift_rr(op6: u8, cnt_reg: u8, dst_reg: u8) -> [u8; 3] {
    let [b1, b2] = ns32k_two_op_word(op6, cnt_reg & 7, dst_reg & 7);
    [0x4e, b1, b2]
}

/// Encodes NS32000 `negd src, dst` (`0x4e, 0x23 | ...` Format 6 op = 0x23).
fn ns32k_negd_rr(src_reg: u8, dst_reg: u8) -> [u8; 3] {
    ns32k_shift_rr(0x23, src_reg, dst_reg)
}

/// Encodes NS32000 `movd` / `movzbd` / `movzwd` from/to `disp30(base)` where `base` is
/// `r0..r7` (mode `0x08 + r`), `fp` (mode `0x18`), or `sp` (mode `0x19`).
fn ns32k_mem_mode(base: u8) -> u8 {
    match base {
        NS_FP => 0x18,
        NS_SP => 0x19,
        r => 0x08 | (r & 7),
    }
}

/// Encodes a genuine NS32000 2-operand Format 4 (`movd` = 0x17, `movb` = 0x14, `movw` = 0x15)
/// instruction between a general register and a base+disp30 memory operand.
fn ns32k_fmt4_reg_mem(op6: u8, gen1_src: u8, gen2_dst: u8, disp: i32) -> Vec<u8> {
    let [b0, b1] = ns32k_two_op_word(op6, gen1_src, gen2_dst);
    let mut out = vec![b0, b1];
    out.extend_from_slice(&ns32k_disp30(disp));
    out
}

/// Emits an architectural NS32000 instruction outside `be/asm/ns32k`'s structured subset:
/// pushes opcode byte `b0` via `code.push` (decoded as 1-byte raw opcode) and operand bytes
/// via `code.push_data`, preserving exact contiguous NS32000 machine code in `.text`.
fn emit_ns32k_raw(code: &mut CodeEmitter, bytes: &[u8], span: Span) -> usize {
    #[expect(
        clippy::indexing_slicing,
        reason = "NS32k raw encodings are >= 2 bytes"
    )]
    let first = bytes[0];
    #[expect(
        clippy::indexing_slicing,
        reason = "NS32k raw encodings are >= 2 bytes"
    )]
    let rest = &bytes[1..];
    code.push(vec![first], span);
    code.push_data(rest.to_vec(), span)
}

impl Ns32kEmitter {
    fn emit_save_sp_reg(code: &mut CodeEmitter, reg: u8, span: Span) {
        // `movd reg, tos` (gen1/src = reg 0..7, gen2/dst = tos 0x17).
        emit_ns32k_raw(code, &ns32k_two_op_word(0x17, reg & 7, 0x17), span);
    }

    fn emit_restore_sp_reg(code: &mut CodeEmitter, reg: u8, span: Span) {
        // `movd tos, reg` (gen1/src = tos 0x17, gen2/dst = reg 0..7).
        emit_ns32k_raw(code, &ns32k_two_op_word(0x17, 0x17, reg & 7), span);
    }
}

impl TargetEmitter for Ns32kEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        4
    }

    fn incoming_stack_arg_offset(&self) -> i32 {
        8 // [FP+0] = saved FP (pushed by enter), [FP+4] = return address (pushed by bsr/jsr)
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        // NS32000 `enter [], disp` (`0x82, 0x00` + disp30): pushes FP, sets FP = SP, SP -= disp.
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        let mut bytes = vec![0x82, 0x00];
        bytes.extend_from_slice(&ns32k_disp30(alloc));
        emit_ns32k_raw(code, &bytes, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        // NS32000 `exit []` (`0x92, 0x00`) + `ret 0` (`0x12, 0x00`).
        emit_ns32k_raw(code, &[0x92, 0x00], span);
        emit_ns32k_raw(code, &[0x12, 0x00], span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "bpt", &[], span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit NS32k immediate")]
        let v = imm as u32;
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "movd", &[AsmCoder::imm(i128::from(v)), d], span);
    }

    fn emit_mov_reg(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, span: Span) {
        if dst < 8 && src < 8 {
            let s = self.coder.gpr(src);
            let d = self.coder.gpr(dst);
            self.coder.emit(code, "movd", &[s, d], span);
        } else if src >= 8 {
            // NS32000 Format 2 `sprd fp/sp, dst`: word = 0x2f | (preg4 << 7) | (gen5 << 11).
            let preg: u16 = if src == NS_FP { 0x08 } else { 0x09 };
            let word: u16 = 0x2f | (preg << 7) | (u16::from(dst & 7) << 11);
            emit_ns32k_raw(code, &word.to_le_bytes(), span);
        } else {
            // NS32000 Format 2 `lprd fp/sp, src`: word = 0x6f | (preg4 << 7) | (gen5 << 11).
            let preg: u16 = if dst == NS_FP { 0x08 } else { 0x09 };
            let word: u16 = 0x6f | (preg << 7) | (u16::from(src & 7) << 11);
            emit_ns32k_raw(code, &word.to_le_bytes(), span);
        }
    }

    fn emit_sym_addr(
        &mut self,
        code: &mut CodeEmitter,
        dst: u8,
        target: LirSymbolRef,
        addend: i64,
        span: Span,
    ) {
        // `movd imm32, dst` (2-byte opcode + 4-byte immediate payload at offset 2).
        let d = self.coder.gpr(dst);
        self.coder.emit_fixup(
            code,
            "movd",
            &[AsmCoder::imm(0), d],
            EmittedFixup {
                offset: 2,
                width: 4,
                target,
                kind: RelocKind::Other(1), // R_NS32K_32
                addend,
                pc_relative: Some(false),
            },
            span,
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
        // NS32000 Format-4 `mov*` only encodes `r0..r7`; stage processor registers
        // (`NS_FP` / `NS_SP`) through unallocated scratch `r6`/`r7` distinct from `base`
        // so `sp` is never modified by `tos` push/pop around `lprd`.
        let eff_dst = if dst >= 8 {
            if base == 7 { 6 } else { 7 }
        } else {
            dst
        };
        let base_m = ns32k_mem_mode(base);
        let op6 = match size {
            MemSize::B1 => 0x14,               // movb
            MemSize::B2 => 0x15,               // movw
            MemSize::B4 | MemSize::B8 => 0x17, // movd
        };
        if matches!(size, MemSize::B1 | MemSize::B2) {
            // Zero-clear dst before loading sub-word byte/halfword.
            let d = self.coder.gpr(eff_dst);
            self.coder.emit(code, "movqd", &[AsmCoder::imm(0), d], span);
        }
        let bytes = ns32k_fmt4_reg_mem(op6, base_m, eff_dst & 7, offset);
        emit_ns32k_raw(code, &bytes, span);
        if eff_dst != dst {
            self.emit_mov_reg(code, dst, eff_dst, span);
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
        // NS32000 Format-4 `mov*` only encodes `r0..r7`; stage processor registers
        // (`NS_FP` / `NS_SP`) through unallocated scratch `r6`/`r7` distinct from `base`
        // without pushing onto `tos` before reading `sp`.
        let eff_src = if src >= 8 {
            let tmp = if base == 7 { 6 } else { 7 };
            self.emit_mov_reg(code, tmp, src, span);
            tmp
        } else {
            src
        };
        let base_m = ns32k_mem_mode(base);
        let op6 = match size {
            MemSize::B1 => 0x14,
            MemSize::B2 => 0x15,
            MemSize::B4 | MemSize::B8 => 0x17,
        };
        let bytes = ns32k_fmt4_reg_mem(op6, eff_src & 7, base_m, offset);
        emit_ns32k_raw(code, &bytes, span);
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
        // NS32000 GPR ALU takes r0..r7; if dst >= 8 (FP/SP) stage through scratch r6/r7
        // without colliding with `rhs` so no `tos` push/pop is emitted around an SP update.
        let eff_dst = if dst >= 8 {
            if rhs == 7 { 6 } else { 7 }
        } else {
            dst
        };
        let need_tmp = eff_dst == rhs;
        // Stage through a saved temp distinct from both `eff_dst` and `lhs` (`r5` whenever
        // `eff_dst != 5`; when `eff_dst == 5`, `need_tmp` is false and `r6` is safe for shift).
        let tmp = if eff_dst == 5 { 6 } else { 5 };
        let eff_rhs = if need_tmp {
            Self::emit_save_sp_reg(code, tmp, span);
            self.emit_mov_reg(code, tmp, rhs, span);
            tmp
        } else {
            rhs
        };
        if eff_dst != lhs {
            self.emit_mov_reg(code, eff_dst, lhs, span);
        }
        match op {
            CoreAluOp::Add | CoreAluOp::Sub | CoreAluOp::And | CoreAluOp::Or | CoreAluOp::Xor => {
                let mnem = match op {
                    CoreAluOp::Add => "addd",
                    CoreAluOp::Sub => "subd",
                    CoreAluOp::And => "andd",
                    CoreAluOp::Or => "ord",
                    _ => "xord",
                };
                let r = self.coder.gpr(eff_rhs);
                let d = self.coder.gpr(eff_dst);
                self.coder.emit(code, mnem, &[r, d], span);
            }
            CoreAluOp::Shl => {
                emit_ns32k_raw(code, &ns32k_shift_rr(0x17, eff_rhs, eff_dst), span);
            }
            CoreAluOp::LShr | CoreAluOp::AShr => {
                // NS32000 `lshd` / `ashd` shift right when shift count is negative (`-rhs`).
                let op6 = if op == CoreAluOp::LShr { 0x17 } else { 0x07 };
                if !need_tmp {
                    Self::emit_save_sp_reg(code, tmp, span);
                }
                emit_ns32k_raw(code, &ns32k_negd_rr(eff_rhs, tmp), span);
                emit_ns32k_raw(code, &ns32k_shift_rr(op6, tmp, eff_dst), span);
                if !need_tmp {
                    Self::emit_restore_sp_reg(code, tmp, span);
                }
            }
        }
        if eff_dst != dst {
            self.emit_mov_reg(code, dst, eff_dst, span);
        }
        if need_tmp {
            Self::emit_restore_sp_reg(code, tmp, span);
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
        // NS32000 `cmpd src1, src2` sets flags for `src1` vs `src2` (Z: src1==src2, N: src1>src2,
        // L: src1>_u src2). Pass `[rhs, lhs]` so `blt` means `lhs <_s rhs` and `blo` means `lhs <_u rhs`.
        let r = self.coder.gpr(rhs);
        let l = self.coder.gpr(lhs);
        self.coder.emit(code, "cmpd", &[r, l], span);
        let d = self.coder.gpr(dst);
        self.coder
            .emit(code, "movqd", &[AsmCoder::imm(1), d.clone()], span);
        let br = match pred {
            CmpKind::Eq => "beq",
            CmpKind::Slt => "blt",
            CmpKind::Ult => "blo",
        };
        // Skip 2-byte `movqd 0, dst` (branch is 2B -> disp = +4 from branch start).
        self.coder.emit(code, br, &[AsmCoder::imm(4)], span);
        self.coder.emit(code, "movqd", &[AsmCoder::imm(0), d], span);
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        // 5-byte NS32000 `br disp30` (`0xea` + 4-byte disp30).
        let off = code.byte_offset;
        code.push(vec![0xea], span);
        let idx = code.push_data(ns32k_disp30(0).to_vec(), span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        let c = self.coder.gpr(cond);
        self.coder.emit(code, "cmpqd", &[AsmCoder::imm(0), c], span);
        // Short `beq +7` skips 2B `beq` + 5B `br disp30` when cond == 0.
        self.coder.emit(code, "beq", &[AsmCoder::imm(7)], span);
        self.emit_jump(code, span)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let delta = checked_branch_disp("NS32k", inst_offset, target_offset, 0, 0, 30)?;
        bytes.copy_from_slice(&ns32k_disp30(delta));
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        // NS32000 `bsr disp30` (`0x02` + 4-byte disp30).
        code.push(vec![0x02], span);
        code.push_data_with_fixup(
            ns32k_disp30(0).to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 4,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(2), // R_NS32K_DISP32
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
        // NS32000 `jsr 0(target_reg)` (`0x7f`, gen1 = `0x08 | target_reg`, disp = 0).
        let m = 0x08 | (target_reg & 7);
        emit_ns32k_raw(code, &[0x7f, (m << 3) | 0x06, 0x00], span);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::target::LirTarget;
    use stratum_diagnostics::FileId;

    fn flatten(code: &CodeEmitter) -> Vec<u8> {
        let mut out = Vec::new();
        for inst in &code.insts {
            out.extend_from_slice(&inst.bytes);
        }
        out
    }

    #[test]
    fn emit_mov_reg_encodes_format2_sprd_and_lprd_for_fp_and_sp() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Ns32kEmitter {
            coder: AsmCoder::new(LirTarget::Ns32kElf, None),
        };

        // GPR <- GPR (`movd r1, r2`)
        let mut gpr = CodeEmitter::new();
        em.emit_mov_reg(&mut gpr, 2, 1, sp);
        let r1 = em.coder.gpr(1);
        let r2 = em.coder.gpr(2);
        assert_eq!(flatten(&gpr), em.coder.encode("movd", &[r1, r2]));

        // `sprd fp, r3`: 0x2f | (0x08 << 7) | (3 << 11) = 0x1c2f -> [0x2f, 0x1c]
        let mut read_frame_ptr = CodeEmitter::new();
        em.emit_mov_reg(&mut read_frame_ptr, 3, NS_FP, sp);
        assert_eq!(flatten(&read_frame_ptr), vec![0x2f, 0x1c]);

        // `sprd sp, r3`: 0x2f | (0x09 << 7) | (3 << 11) = 0x1caf -> [0xaf, 0x1c]
        let mut read_stack_ptr = CodeEmitter::new();
        em.emit_mov_reg(&mut read_stack_ptr, 3, NS_SP, sp);
        assert_eq!(flatten(&read_stack_ptr), vec![0xaf, 0x1c]);

        // `lprd fp, r3`: 0x6f | (0x08 << 7) | (3 << 11) = 0x1c6f -> [0x6f, 0x1c]
        let mut write_frame_ptr = CodeEmitter::new();
        em.emit_mov_reg(&mut write_frame_ptr, NS_FP, 3, sp);
        assert_eq!(flatten(&write_frame_ptr), vec![0x6f, 0x1c]);

        // `lprd sp, r3`: 0x6f | (0x09 << 7) | (3 << 11) = 0x1cef -> [0xef, 0x1c]
        let mut write_stack_ptr = CodeEmitter::new();
        em.emit_mov_reg(&mut write_stack_ptr, NS_SP, 3, sp);
        assert_eq!(flatten(&write_stack_ptr), vec![0xef, 0x1c]);
    }

    #[test]
    fn emit_load_and_store_stage_processor_regs_via_sprd_and_lprd() {
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Ns32kEmitter {
            coder: AsmCoder::new(LirTarget::Ns32kElf, None),
        };

        // Load `NS_SP` from `-16(fp)`: `movd -16(fp), r7` (`0x17 | (7<<6) | (0x18<<11) = 0xc1d7` ->
        // `[0xd7, 0xc1]` + disp30(-16)) followed by `lprd sp, r7` (`[0xef, 0x3c]`).
        let mut ld_fp = CodeEmitter::new();
        em.emit_load(&mut ld_fp, NS_SP, NS_FP, -16, MemSize::B4, sp);
        assert_eq!(
            flatten(&ld_fp),
            vec![0xd7, 0xc1, 0xff, 0xff, 0xff, 0xf0, 0xef, 0x3c]
        );

        // Load `NS_SP` from `0(r7)`: `movd 0(r7), r6` (`0x17 | (6<<6) | (0x0f<<11) = 0x7997` ->
        // `[0x97, 0x79]` + disp30(0)) + `lprd sp, r6` (`[0xef, 0x34]`).
        let mut ld_r7 = CodeEmitter::new();
        em.emit_load(&mut ld_r7, NS_SP, 7, 0, MemSize::B4, sp);
        assert_eq!(
            flatten(&ld_r7),
            vec![0x97, 0x79, 0xc0, 0x00, 0x00, 0x00, 0xef, 0x34]
        );

        // Store `NS_SP` to `-16(fp)`: `sprd sp, r7` (`[0xaf, 0x3c]`) followed by `movd r7, -16(fp)`
        // (`0x17 | (0x18<<6) | (7<<11) = 0x3e17` -> `[0x17, 0x3e]` + disp30(-16)).
        let mut st_fp = CodeEmitter::new();
        em.emit_store(&mut st_fp, NS_SP, NS_FP, -16, MemSize::B4, sp);
        assert_eq!(
            flatten(&st_fp),
            vec![0xaf, 0x3c, 0x17, 0x3e, 0xff, 0xff, 0xff, 0xf0]
        );

        // Store `NS_SP` to `0(r7)`: `sprd sp, r6` (`[0xaf, 0x34]`) followed by `movd r6, 0(r7)`
        // (`0x17 | (0x0f<<6) | (6<<11) = 0x33d7` -> `[0xd7, 0x33]` + disp30(0)).
        let mut st_r7 = CodeEmitter::new();
        em.emit_store(&mut st_r7, NS_SP, 7, 0, MemSize::B4, sp);
        assert_eq!(
            flatten(&st_r7),
            vec![0xaf, 0x34, 0xd7, 0x33, 0xc0, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn raw_fmt4_fmt6_and_tos_match_be_asm_ns32k_operand_order() {
        use stratum_asm::{Expr, MemoryOperand, Operand};

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mut em = Ns32kEmitter {
            coder: AsmCoder::new(LirTarget::Ns32kElf, None),
        };

        // Cross-check Format 4 load/store opcode words directly against `be/asm/ns32k`.
        let r1 = em.coder.gpr(1);
        let r4_reg = em.coder.gpr_reg(4);
        let mut mem_r4 = MemoryOperand::new();
        mem_r4.base = Some(r4_reg);
        mem_r4.displacement = Some(Expr::Integer(0));
        let m4 = Operand::Memory(mem_r4);

        let asm_load = em.coder.encode("movd", &[m4.clone(), r1.clone()]);
        let mut ld = CodeEmitter::new();
        em.emit_load(&mut ld, 1, 4, 0, MemSize::B4, sp);
        let ld_bytes = flatten(&ld);
        assert_eq!(ld_bytes, vec![0x57, 0x60, 0xc0, 0x00, 0x00, 0x00]);
        assert_eq!(ld_bytes.get(..2), asm_load.get(..2));

        let asm_store = em.coder.encode("movd", &[r1.clone(), m4]);
        let mut st = CodeEmitter::new();
        em.emit_store(&mut st, 1, 4, 0, MemSize::B4, sp);
        let st_bytes = flatten(&st);
        assert_eq!(st_bytes, vec![0x17, 0x0b, 0xc0, 0x00, 0x00, 0x00]);
        assert_eq!(st_bytes.get(..2), asm_store.get(..2));

        // Format 6 shifts and negation: `gen2` (dst) in bits 6..10, `gen1` (src/cnt) in bits 11..15.
        // `lshd r1, r2` shares op6=0x17 with `movd r1, r2` (`[0x97, 0x08]`).
        let r2 = em.coder.gpr(2);
        let asm_movd_r1_r2 = em.coder.encode("movd", &[r1, r2]);
        assert_eq!(ns32k_shift_rr(0x17, 1, 2), [0x4e, 0x97, 0x08]);
        assert_eq!(&ns32k_shift_rr(0x17, 1, 2)[1..], asm_movd_r1_r2.as_slice());
        // `ashd r5, r2`: 0x07 | (2<<6) | (5<<11) = 0x2887 -> [0x4e, 0x87, 0x28].
        assert_eq!(ns32k_shift_rr(0x07, 5, 2), [0x4e, 0x87, 0x28]);
        // `negd r1, r5`: 0x23 | (5<<6) | (1<<11) = 0x0963 -> [0x4e, 0x63, 0x09].
        assert_eq!(ns32k_negd_rr(1, 5), [0x4e, 0x63, 0x09]);

        // Stack push/pop via `tos` (0x17):
        // `movd r5, tos`: 0x17 | (0x17<<6) | (5<<11) = 0x2dd7 -> [0xd7, 0x2d].
        let mut push_r5 = CodeEmitter::new();
        Ns32kEmitter::emit_save_sp_reg(&mut push_r5, 5, sp);
        assert_eq!(flatten(&push_r5), vec![0xd7, 0x2d]);

        // `movd tos, r5`: 0x17 | (5<<6) | (0x17<<11) = 0xb957 -> [0x57, 0xb9].
        let mut pop_r5 = CodeEmitter::new();
        Ns32kEmitter::emit_restore_sp_reg(&mut pop_r5, 5, sp);
        assert_eq!(flatten(&pop_r5), vec![0x57, 0xb9]);
    }

    #[test]
    fn spilled_stack_save_restore_and_dyn_alloca_use_sprd_lprd() {
        use crate::{
            AbiLocation, Allocation, CallRet, FrameSlot, FrameSlotRole, FuncRetSpec, IntBinOp,
            IntWidth, LirInstKind, LirStage, LirTerm, LirType, RegRole, finalize_frames,
        };
        use stratum_mir::Linkage;

        let sp = Span::new(FileId::from_raw(0), 0, 0);
        let mk_slot = || FrameSlot {
            name: None,
            size: 4,
            align: 4,
            fp_offset: None,
            role: FrameSlotRole::Spill,
            span: sp,
        };
        let target = LirTarget::Ns32kElf;
        let mut module = LirModule::new(target);
        let name = module.intern("ns32k_spilled_stack_ops").unwrap();
        let mut func = LirFunction::new(name, Linkage::External, sp);
        let saved = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let size = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let dyn_ptr = func.add_vreg(LirType::Ptr, RegRole::General).unwrap();
        let out = func.add_vreg(LirType::I32, RegRole::General).unwrap();
        let ret_reg = target.gpr_ret_regs().first().copied().unwrap();
        let alloc0 = target.allocatable_gprs().first().copied().unwrap();
        func.returns.push(FuncRetSpec {
            ty: LirType::I32,
            loc: AbiLocation::Reg(ret_reg),
        });
        let s_saved = func.frame.add_slot(mk_slot()).unwrap();
        let s_dyn = func.frame.add_slot(mk_slot()).unwrap();
        func.vreg_mut(saved).assigned = Some(Allocation::Stack(s_saved));
        func.vreg_mut(size).assigned = Some(Allocation::Reg(alloc0));
        func.vreg_mut(dyn_ptr).assigned = Some(Allocation::Stack(s_dyn));
        func.vreg_mut(out).assigned = Some(Allocation::Reg(ret_reg));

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
            LirInstKind::IntBin {
                op: IntBinOp::Add,
                width: IntWidth::I32,
                dst: out,
                lhs: size,
                rhs: size,
            },
        ] {
            func.append_inst(bb, kind, sp).unwrap();
        }
        func.set_terminator(
            bb,
            LirTerm::Return(vec![CallRet {
                vreg: out,
                loc: AbiLocation::Reg(ret_reg),
            }]),
        );
        let fid = module.add_func(func).unwrap();
        module.set_stage(LirStage::Allocated);
        finalize_frames(&mut module).unwrap();

        let emitted = emit_function(&module, module.func(fid)).unwrap();
        let mut flat = Vec::new();
        for inst in &emitted.insts {
            flat.extend_from_slice(&inst.bytes);
        }
        // Must contain `sprd sp, r7` (`[0xaf, 0x3c]`) for spilled StackSave/DynAlloca
        // and `lprd sp, r7` (`[0xef, 0x3c]`) for spilled StackRestore.
        assert!(flat.windows(2).any(|w| w == [0xaf, 0x3c]));
        assert!(flat.windows(2).any(|w| w == [0xef, 0x3c]));
        // Must NOT encode `movd r1, off(fp)` or `movd off(fp), r1` for the spilled slot.
        let saved_off = module.func(fid).frame.slot(s_saved).fp_offset.unwrap() - 4;
        let bad_store_r1 = ns32k_fmt4_reg_mem(0x17, 1, ns32k_mem_mode(NS_FP), saved_off);
        let bad_load_r1 = ns32k_fmt4_reg_mem(0x17, ns32k_mem_mode(NS_FP), 1, saved_off);
        assert!(
            !flat
                .windows(bad_store_r1.len())
                .any(|w| w == bad_store_r1.as_slice())
        );
        assert!(
            !flat
                .windows(bad_load_r1.len())
                .any(|w| w == bad_load_r1.as_slice())
        );

        let mut em = Ns32kEmitter {
            coder: AsmCoder::new(LirTarget::Ns32kElf, None),
        };
        let mut bytes = [0; 4];
        assert!(em.patch_branch(&mut bytes, 0, 0x2000_0000, false).is_err());
    }
}

//! Tilera `TILEPro` (`tilepro`) 32-bit little-endian 64-bit-VLIW instruction emitter.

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
        TileProEmitter {
            coder: AsmCoder::new(module.target(), None),
        },
    )
}

struct TileProEmitter {
    coder: AsmCoder,
}

const TPRO_TMP: u8 = 27;
const TPRO_FP: u8 = 52;
const TPRO_SP: u8 = 54;
const TPRO_LR: u8 = 55;

// TILEPro 64-bit X-mode bundle: bit 63 = 0, X0 FNOP = 0x7016_5000 (bits 30:0),
// 32-bit X1 slot in bits 62:31.
const TPRO_X0_FNOP: u64 = 0x7016_5000;
const TPRO_ZERO_REG: u8 = 63;

const fn tpro_x1_bundle(x1_slot: u64) -> u64 {
    TPRO_X0_FNOP | ((x1_slot & 0xffff_ffff) << 31)
}

/// Encodes TILEPro X1 `addli dst, src, imm16` (`ADDLI_OPCODE_X1 = 3` in bits 62:59,
/// 16-bit immediate in bits 58:43) paired with an X0 `fnop` (`0x7016_5000`).
/// When `src == 63` (`zero`), this is the canonical `moveli dst, imm16` bundle.
const fn tpro_x1_addli(dst: u8, src: u8, imm16: u16) -> u64 {
    let slot = (3_u64 << 28)
        | ((imm16 as u64) << 12)
        | (((src as u64) & 0x3f) << 6)
        | ((dst as u64) & 0x3f);
    tpro_x1_bundle(slot)
}

/// Encodes TILEPro X1 `j disp29` (`is_j = true`, base X1 `0xa000_0000`) or
/// `jal disp29` (`is_j = false`, base X1 `0xc000_0000`) using the 29-bit `JOffLong_X1` layout:
/// `imm[14:0] -> X1[26:12]`, `imm[16:15] -> X1[5:4]`, `imm[20:17] -> X1[3:0]`,
/// `imm[26:21] -> X1[11:6]`, `imm[28:27] -> X1[28:27]`.
const fn tpro_x1_jump(is_j: bool, disp29: i32) -> u64 {
    #[expect(clippy::cast_sign_loss, reason = "masked 29-bit TILEPro bundle offset")]
    let u = (disp29 as u32) as u64 & 0x1fff_ffff;
    let base = if is_j { 0xa000_0000_u64 } else { 0xc000_0000 };
    let off_bits = ((u & 0x7fff) << 12)
        | (((u >> 15) & 0x3) << 4)
        | ((u >> 17) & 0xf)
        | (((u >> 21) & 0x3f) << 6)
        | (((u >> 27) & 0x3) << 27);
    tpro_x1_bundle(base | off_bits)
}

/// Encodes TILEPro X1 `bz src, disp17` (base X1 `0x5000_0000`, `src` in X1 bits 11:6,
/// `disp17[14:0]` in X1 bits 26:12, `disp17[16:15]` in X1 bits 5:4).
const fn tpro_x1_bz(src: u8, disp17: i32) -> u64 {
    #[expect(clippy::cast_sign_loss, reason = "masked 17-bit TILEPro branch offset")]
    let u = (disp17 as u32) as u64 & 0x1_ffff;
    let slot = 0x5000_0000_u64
        | ((u & 0x7fff) << 12)
        | (((u >> 15) & 0x3) << 4)
        | ((src as u64 & 0x3f) << 6);
    tpro_x1_bundle(slot)
}

/// Encodes TILEPro X1 `jr src` (`is_jalr = false`, `0x1030_0000`) or
/// `jalr src` (`is_jalr = true`, `0x1028_0000`).
const fn tpro_x1_jr(is_jalr: bool, src: u8) -> u64 {
    let base = if is_jalr {
        0x1028_0000_u64
    } else {
        0x1030_0000
    };
    tpro_x1_bundle(base | ((src as u64 & 0x3f) << 6))
}

/// Encodes TILEPro X1 3-register `RRR_0` instruction (`sra = 0x10f0_0000`, `slt = 0x10d4_0000`,
/// `slt_u = 0x10d8_0000`) paired with X0 `fnop`.
const fn tpro_x1_rrr(slot_op: u64, dst: u8, lhs: u8, rhs: u8) -> u64 {
    tpro_x1_bundle(
        slot_op | ((rhs as u64 & 0x3f) << 12) | ((lhs as u64 & 0x3f) << 6) | (dst as u64 & 0x3f),
    )
}

/// Encodes TILEPro Y2 address-register split bitfield (`bit 0` at bit 26, `bits 5:1` at 55:51).
const fn tpro_mem_reg_field(reg: u8) -> u64 {
    let r = (reg as u64) & 0x3f;
    ((r & 1) << 26) | ((r >> 1) << 51)
}

/// Encodes TILEPro Y2 sub-word load bundle (`lb_u`/`lh_u dst, addr`).
const fn tpro_y2_load(base_word: u64, dst: u8, addr: u8) -> u64 {
    base_word | ((dst as u64 & 0x3f) << 20) | tpro_mem_reg_field(addr)
}

/// Encodes TILEPro Y2 sub-word store bundle (`sb`/`sh addr, val`).
const fn tpro_y2_store(base_word: u64, addr: u8, val: u8) -> u64 {
    base_word | tpro_mem_reg_field(addr) | ((val as u64 & 0x3f) << 20)
}

const TPRO_LBU_BASE: u64 = 0xd905_0800_680a_5000;
const TPRO_LHU_BASE: u64 = 0xdb05_0800_680a_5000;
const TPRO_SB_BASE: u64 = 0xdd05_0800_680a_5000;
const TPRO_SH_BASE: u64 = 0xde05_0800_680a_5000;
const TPRO_X1_ILL: u64 = 0x8016_7000;

impl TileProEmitter {
    fn emit_add_imm(&mut self, code: &mut CodeEmitter, dst: u8, src: u8, imm: i32, span: Span) {
        if (-128..=127).contains(&imm) {
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            self.coder
                .emit(code, "addi", &[d, s, AsmCoder::imm(i128::from(imm))], span);
        } else {
            self.emit_mov_imm(code, TPRO_TMP, i64::from(imm).cast_unsigned(), span);
            let d = self.coder.gpr(dst);
            let s = self.coder.gpr(src);
            let t = self.coder.gpr(TPRO_TMP);
            self.coder.emit(code, "add", &[d, s, t], span);
        }
    }
}

impl TargetEmitter for TileProEmitter {
    fn word_bytes(&self) -> u32 {
        4
    }

    fn fp_header_bytes(&self) -> u32 {
        8
    }

    fn emit_prologue(&mut self, code: &mut CodeEmitter, alloc_size: u32, span: Span) {
        let alloc = i32::try_from(alloc_size).unwrap_or(16);
        self.emit_add_imm(code, TPRO_SP, TPRO_SP, -alloc, span);
        self.emit_store(code, TPRO_LR, TPRO_SP, alloc - 4, MemSize::B4, span);
        self.emit_store(code, TPRO_FP, TPRO_SP, alloc - 8, MemSize::B4, span);
        self.emit_add_imm(code, TPRO_FP, TPRO_SP, alloc, span);
    }

    fn emit_epilogue_ret(&mut self, code: &mut CodeEmitter, _alloc_size: u32, span: Span) {
        self.emit_load(code, TPRO_LR, TPRO_FP, -4, MemSize::B4, span);
        self.emit_load(code, TPRO_TMP, TPRO_FP, -8, MemSize::B4, span);
        self.emit_mov_reg(code, TPRO_SP, TPRO_FP, span);
        self.emit_mov_reg(code, TPRO_FP, TPRO_TMP, span);
        code.push(tpro_x1_jr(false, TPRO_LR).to_le_bytes().to_vec(), span);
    }

    fn emit_nop(&mut self, code: &mut CodeEmitter, span: Span) {
        self.coder.emit(code, "nop", &[], span);
    }

    fn emit_trap(&mut self, code: &mut CodeEmitter, span: Span) {
        // TILEPro `ill` trap bundle (`{ fnop ; ill }` = `0x400b_3800_7016_5000`).
        code.push(tpro_x1_bundle(TPRO_X1_ILL).to_le_bytes().to_vec(), span);
    }

    fn emit_mov_imm(&mut self, code: &mut CodeEmitter, dst: u8, imm: u64, span: Span) {
        #[expect(clippy::cast_possible_truncation, reason = "32-bit TILEPro immediate")]
        let v = imm as u32;
        let sv = v.cast_signed();
        let d = self.coder.gpr(dst);
        if (-128..=127).contains(&sv) {
            self.coder
                .emit(code, "movei", &[d, AsmCoder::imm(i128::from(sv))], span);
        } else {
            // Exact 32-bit construction from 8-bit chunks via `movei` + doubling `add` + `addi`.
            let top = ((v >> 24) as u8).cast_signed();
            self.coder.emit(
                code,
                "movei",
                &[d.clone(), AsmCoder::imm(i128::from(top))],
                span,
            );
            for shift in [16_u32, 8, 0] {
                for _ in 0..8 {
                    self.coder
                        .emit(code, "add", &[d.clone(), d.clone(), d.clone()], span);
                }
                let byte = i128::from((v >> shift) & 0xff);
                if byte <= 127 {
                    if byte != 0 {
                        self.coder.emit(
                            code,
                            "addi",
                            &[d.clone(), d.clone(), AsmCoder::imm(byte)],
                            span,
                        );
                    }
                } else {
                    self.coder.emit(
                        code,
                        "addi",
                        &[d.clone(), d.clone(), AsmCoder::imm(96)],
                        span,
                    );
                    self.coder.emit(
                        code,
                        "addi",
                        &[d.clone(), d.clone(), AsmCoder::imm(96)],
                        span,
                    );
                    self.coder.emit(
                        code,
                        "addi",
                        &[d.clone(), d.clone(), AsmCoder::imm(byte - 192)],
                        span,
                    );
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
        // TILEPro 32-bit symbol materialization in pipeline X1:
        //   moveli dst, ha16(sym)           ; addli dst, zero, ha16 (R_TILEPRO_IMM16_X1_HA = 30)
        //   movei  r27, 16
        //   shl    dst, dst, r27            ; dst = ha16 << 16
        //   addli  dst, dst, lo16(sym)      ; dst = (ha16 << 16) + sext16(lo16) (R_TILEPRO_IMM16_X1_LO = 26)
        code.push_with_fixup(
            tpro_x1_addli(dst, TPRO_ZERO_REG, 0).to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 8,
                target,
                kind: RelocKind::Other(30), // R_TILEPRO_IMM16_X1_HA
                addend,
                pc_relative: Some(false),
            },
        );
        let d = self.coder.gpr(dst);
        let t = self.coder.gpr(TPRO_TMP);
        self.coder
            .emit(code, "movei", &[t.clone(), AsmCoder::imm(16)], span);
        self.coder.emit(code, "shl", &[d.clone(), d, t], span);
        code.push_with_fixup(
            tpro_x1_addli(dst, dst, 0).to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 8,
                target,
                kind: RelocKind::Other(26), // R_TILEPRO_IMM16_X1_LO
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
        let eff_base = if offset == 0 {
            base
        } else {
            self.emit_add_imm(code, TPRO_TMP, base, offset, span);
            TPRO_TMP
        };
        match size {
            MemSize::B1 => {
                code.push(
                    tpro_y2_load(TPRO_LBU_BASE, dst, eff_base)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B2 => {
                code.push(
                    tpro_y2_load(TPRO_LHU_BASE, dst, eff_base)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B4 | MemSize::B8 => {
                let d = self.coder.gpr(dst);
                let b = self.coder.gpr(eff_base);
                self.coder.emit(code, "lw", &[d, b], span);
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
            self.emit_add_imm(code, TPRO_TMP, base, offset, span);
            TPRO_TMP
        };
        match size {
            MemSize::B1 => {
                code.push(
                    tpro_y2_store(TPRO_SB_BASE, eff_base, src)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B2 => {
                code.push(
                    tpro_y2_store(TPRO_SH_BASE, eff_base, src)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            MemSize::B4 | MemSize::B8 => {
                let b = self.coder.gpr(eff_base);
                let s = self.coder.gpr(src);
                self.coder.emit(code, "sw", &[b, s], span);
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
            code.push(
                tpro_x1_rrr(0x10f0_0000, dst, lhs, rhs)
                    .to_le_bytes()
                    .to_vec(),
                span,
            );
            return;
        }
        let mnem = match op {
            CoreAluOp::Add => "add",
            CoreAluOp::Sub => "sub",
            CoreAluOp::And => "and",
            CoreAluOp::Or => "or",
            CoreAluOp::Xor => "xor",
            CoreAluOp::Shl => "shl",
            CoreAluOp::LShr | CoreAluOp::AShr => "shr",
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
                self.coder.emit(code, "seq", &[d, l, r], span);
            }
            CmpKind::Slt => {
                code.push(
                    tpro_x1_rrr(0x10d4_0000, dst, lhs, rhs)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
            CmpKind::Ult => {
                code.push(
                    tpro_x1_rrr(0x10d8_0000, dst, lhs, rhs)
                        .to_le_bytes()
                        .to_vec(),
                    span,
                );
            }
        }
    }

    fn emit_jump(&mut self, code: &mut CodeEmitter, span: Span) -> (usize, u64) {
        let off = code.byte_offset;
        let idx = code.push(tpro_x1_jump(true, 0).to_le_bytes().to_vec(), span);
        (idx, off)
    }

    fn emit_branch_nz(&mut self, code: &mut CodeEmitter, cond: u8, span: Span) -> (usize, u64) {
        // `bz cond, +2` (skips `bz` + `j disp29` when cond == 0), then `j disp29`.
        code.push(tpro_x1_bz(cond, 2).to_le_bytes().to_vec(), span);
        let off = code.byte_offset;
        let idx = code.push(tpro_x1_jump(true, 0).to_le_bytes().to_vec(), span);
        (idx, off)
    }

    fn patch_branch(
        &mut self,
        bytes: &mut [u8],
        inst_offset: u64,
        target_offset: u64,
        _is_cond: bool,
    ) -> Result<()> {
        let disp = checked_branch_disp("TILEPro", inst_offset, target_offset, 0, 3, 29)?;
        bytes.copy_from_slice(&tpro_x1_jump(true, disp).to_le_bytes());
        Ok(())
    }

    fn emit_call_direct(&mut self, code: &mut CodeEmitter, fid: LirFuncId, span: Span) {
        code.push_with_fixup(
            tpro_x1_jump(false, 0).to_le_bytes().to_vec(),
            span,
            EmittedFixup {
                offset: 0,
                width: 8,
                target: LirSymbolRef::Func(fid),
                kind: RelocKind::Other(15), // R_TILEPRO_JOFFLONG_X1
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
        code.push(tpro_x1_jr(true, target_reg).to_le_bytes().to_vec(), span);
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
        reason = "unit test indexes asserted emitted bundles and fixups"
    )]
    fn emit_sym_addr_emits_x1_moveli_ha_shift_and_addli_lo() {
        let mut emitter = TileProEmitter {
            coder: AsmCoder::new(LirTarget::TileProElf, None),
        };
        let mut code = CodeEmitter::new();
        let sym = LirSymbolRef::Func(LirFuncId::from_raw(1));
        let sp = Span::new(FileId::from_raw(0), 0, 0);
        emitter.emit_sym_addr(&mut code, 4, sym, 8, sp);

        assert_eq!(code.insts.len(), 4);
        assert_eq!(code.byte_offset, 32);

        let b0 = u64::from_le_bytes(code.insts[0].bytes.as_slice().try_into().unwrap_or([0; 8]));
        let b3 = u64::from_le_bytes(code.insts[3].bytes.as_slice().try_into().unwrap_or([0; 8]));
        // X-mode bundle (bit 63 == 0), ADDLI_OPCODE_X1 == 3 in bits 62:59, zeroed imm16 in 58:43.
        assert_eq!(b0 >> 59, 3);
        assert_eq!((b0 >> 43) & 0xffff, 0);
        assert_eq!((b0 >> 37) & 0x3f, 63);
        assert_eq!((b0 >> 31) & 0x3f, 4);
        assert_eq!(b0 & 0x7fff_ffff, TPRO_X0_FNOP);

        assert_eq!(b3 >> 59, 3);
        assert_eq!((b3 >> 43) & 0xffff, 0);
        assert_eq!((b3 >> 37) & 0x3f, 4);
        assert_eq!((b3 >> 31) & 0x3f, 4);
        assert_eq!(b3 & 0x7fff_ffff, TPRO_X0_FNOP);

        assert_eq!(code.insts[0].fixups.len(), 1);
        let f0 = code.insts[0].fixups[0];
        assert_eq!(f0.kind, RelocKind::Other(30)); // R_TILEPRO_IMM16_X1_HA
        assert_eq!(f0.addend, 8);
        assert_eq!(code.insts[3].fixups.len(), 1);
        let f3 = code.insts[3].fixups[0];
        assert_eq!(f3.kind, RelocKind::Other(26)); // R_TILEPRO_IMM16_X1_LO
        assert_eq!(f3.addend, 8);

        // Verify exact 32-bit address reconstruction for both bit-15-clear and bit-15-set addresses.
        for addr in [0x1234_5678_u32, 0x1234_89ab, 0x8000_8000, 0xffff_ffff] {
            let ha16 = (addr.wrapping_add(0x8000) >> 16) as u16;
            let lo16 = (addr & 0xffff) as u16;
            let p0 = b0 | (u64::from(ha16) << 43);
            let p3 = b3 | (u64::from(lo16) << 43);
            let hi = ((p0 >> 43) & 0xffff) as u32;
            let lo = i32::from((((p3 >> 43) & 0xffff) as u16).cast_signed()).cast_unsigned();
            assert_eq!((hi << 16).wrapping_add(lo), addr);
        }
    }

    #[test]
    fn raw_vliw_bundles_match_tilepro_architectural_encodings() {
        assert_eq!(tpro_x1_jump(true, 2), 0x5000_1000_7016_5000);
        assert_eq!(tpro_x1_jump(true, -1), 0x5fff_ffff_f016_5000);
        assert_eq!(tpro_x1_jump(false, 2), 0x6000_1000_7016_5000);
        assert_eq!(tpro_x1_jump(false, -1), 0x6fff_ffff_f016_5000);
        assert_eq!(tpro_x1_bz(1, 2), 0x2800_1020_7016_5000);
        assert_eq!(tpro_x1_bz(5, 3), 0x2800_18a0_7016_5000);
        assert_eq!(tpro_x1_bz(1, -1), 0x2bff_f838_7016_5000);
        assert_eq!(tpro_x1_jr(false, 55), 0x0818_06e0_7016_5000);
        assert_eq!(tpro_x1_jr(true, 1), 0x0814_0020_7016_5000);
        assert_eq!(tpro_x1_bundle(TPRO_X1_ILL), 0x400b_3800_7016_5000);
        assert_eq!(tpro_x1_rrr(0x10f0_0000, 1, 2, 3), 0x0878_1840_f016_5000);
        assert_eq!(tpro_x1_rrr(0x10d4_0000, 1, 2, 3), 0x086a_1840_f016_5000);
        assert_eq!(tpro_x1_rrr(0x10d8_0000, 1, 2, 3), 0x086c_1840_f016_5000);
        assert_eq!(tpro_y2_load(TPRO_LBU_BASE, 1, 2), 0xd90d_0800_681a_5000);
        assert_eq!(tpro_y2_load(TPRO_LHU_BASE, 1, 2), 0xdb0d_0800_681a_5000);
        assert_eq!(tpro_y2_store(TPRO_SB_BASE, 1, 2), 0xdd05_0800_6c2a_5000);
        assert_eq!(tpro_y2_store(TPRO_SH_BASE, 1, 2), 0xde05_0800_6c2a_5000);

        let mut em = TileProEmitter {
            coder: AsmCoder::new(LirTarget::TileProElf, None),
        };
        let mut br = [0; 8];
        assert!(em.patch_branch(&mut br, 0, 0x8000_0000, false).is_err());
    }
}

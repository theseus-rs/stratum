//! Altera/Intel `Nios II` (`nios2`) 32-bit little-endian RISC instruction emitter.

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::isel::common::catalog::{
    MemSyntax, RiscBranchNzMode, RiscCallIndMode, RiscCmpMode, RiscImmMode, RiscRetMode, RiscSpec,
    emit_risc_isa,
};
use crate::model::{LirFunction, LirModule};
use stratum_oir::RelocKind;

const NIOS2_SPEC: RiscSpec = RiscSpec {
    reg_prefix: None,
    ra_reg: 31,
    tmp_reg: 1,
    zero_reg: Some(0),
    mem_syntax: MemSyntax::RegMem,
    mem_disp_min: -32768,
    mem_disp_max: 32767,
    mem_disp_scaled: false,
    subword_be_rmw: false,
    nop: "nop",
    trap: "trap",
    trap_imm: Some(0),
    add: "add",
    sub: "sub",
    and: "and",
    or: "or",
    xor: "xor",
    shl: "sll",
    lshr: "srl",
    ashr: "sra",
    addi: "addi",
    addi_min: -32768,
    addi_max: 32767,
    mov_reg: Some("mov"),
    ld_b1: "ldbu",
    ld_b2: "ldhu",
    ld_b4: "ldw",
    st_b1: "stb",
    st_b2: "sth",
    st_b4: "stw",
    imm_mode: RiscImmMode::HiLo {
        hi: "movhi",
        lo: "ori",
        hi_shift: 16,
        lo_mask: 0xffff,
    },
    cmp_mode: RiscCmpMode::Direct3 {
        eq: "cmpeq",
        slt: "cmplt",
        ult: "cmpltu",
    },
    jmp_op: "br",
    jmp_zero_eq: false,
    br_nz_mode: RiscBranchNzMode::RegZero { op: "bne", zero: 0 },
    br_delay_nop: false,
    br_pc_bias: 4,
    br_shift: 0,
    call_dir_op: Some("call"),
    call_dir_reloc: RelocKind::Other(4), // R_NIOS2_CALL26
    call_dir_pcrel: false,
    call_ind_mode: RiscCallIndMode::OneReg("callr"),
    ret_mode: RiscRetMode::Fixed("ret"),
    sym_hi_reloc: RelocKind::Other(9),  // R_NIOS2_HI16
    sym_lo_reloc: RelocKind::Other(10), // R_NIOS2_LO16
};

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_risc_isa(module, func, &NIOS2_SPEC)
}

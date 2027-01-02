//! Vitesse `IQ2000` (`iq2000`) 32-bit big-endian RISC instruction emitter.

use crate::emit_asm::EmittedFunc;
use crate::error::Result;
use crate::isel::common::catalog::{
    MemSyntax, RiscBranchNzMode, RiscCallIndMode, RiscCmpMode, RiscImmMode, RiscRetMode, RiscSpec,
    emit_risc_isa,
};
use crate::model::{LirFunction, LirModule};
use stratum_oir::RelocKind;

const IQ2000_SPEC: RiscSpec = RiscSpec {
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
    trap: "break",
    trap_imm: None,
    add: "addu",
    sub: "subu",
    and: "and",
    or: "or",
    xor: "xor",
    shl: "sllv",
    lshr: "srlv",
    ashr: "srav",
    addi: "addiu",
    addi_min: -32768,
    addi_max: 32767,
    mov_reg: Some("move"),
    ld_b1: "lbu",
    ld_b2: "lhu",
    ld_b4: "lw",
    st_b1: "sb",
    st_b2: "sh",
    st_b4: "sw",
    imm_mode: RiscImmMode::HiLo {
        hi: "lui",
        lo: "ori",
        hi_shift: 16,
        lo_mask: 0xffff,
    },
    cmp_mode: RiscCmpMode::XorSlt {
        slti_one: "sltiu",
        slt: "slt",
        sltu: "sltu",
    },
    jmp_op: "beq",
    jmp_zero_eq: true,
    br_nz_mode: RiscBranchNzMode::RegZero { op: "bne", zero: 0 },
    br_delay_nop: true,
    br_pc_bias: 4,
    br_shift: 0,
    call_dir_op: Some("jal"),
    call_dir_reloc: RelocKind::Other(7), // R_IQ2000_OFFSET_16
    call_dir_pcrel: false,
    call_ind_mode: RiscCallIndMode::LinkAndReg("jalr"),
    ret_mode: RiscRetMode::JumpReg { op: "jr" },
    sym_hi_reloc: RelocKind::Other(5), // R_IQ2000_HI16
    sym_lo_reloc: RelocKind::Other(6), // R_IQ2000_LO16
};

pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    emit_risc_isa(module, func, &IQ2000_SPEC)
}

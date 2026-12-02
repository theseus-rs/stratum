//! The byte-identical PowerPC (PPC32 / PPC64) GAS instruction encoder.

use crate::error::{Error, ErrorKind, Result};
use crate::operand::{Mem, Operand, parse};
use crate::reg::RegClass;
use crate::reloc::{Encoded, RelocKind, RelocReq};
use alloc::string::String;
use alloc::vec::Vec;
use stratum_gas_expr::{BinaryOp as GasBinaryOp, Expr, UnaryOp as GasUnaryOp, eval};

/// Encodes a single 32-bit PowerPC instruction into big-endian machine-code bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, an immediate is out of range, or the operand requires an unresolved
/// symbol.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let encoded = encode_inner(mnemonic, operands, false)?;
    Ok(encoded.bytes)
}

/// Encodes a single 32-bit PowerPC instruction, reporting any ELF relocations required by
/// symbolic operands (`sym`, `sym@plt`, `sym@l`, `sym@h`, `sym@ha`, `sym@higher`, `sym@highest`,
/// `sym@toc`, `sym@toc@l`, `sym@toc@ha`).
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, operands are malformed, or an immediate is out
/// of range.
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    encode_inner(mnemonic, operands, true)
}

fn encode_inner(mnemonic: &str, operands: &str, allow_relocs: bool) -> Result<Encoded> {
    let base = mnemonic.to_ascii_lowercase();
    let ops = parse(operands)?;
    let mut relocations = Vec::new();
    let word = encode_word(&base, &ops, allow_relocs, &mut relocations)?;
    Ok(Encoded {
        bytes: word.to_be_bytes().to_vec(),
        relocations,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignMode {
    Signed,
    SignedOrU16,
    Unsigned,
}

#[derive(Clone, Copy)]
struct ImmMode {
    sign: SignMode,
    ds_form: bool,
    allow_relocs: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    DArith { op: u8 },
    DLogical { op: u8 },
    DMem { op: u8, update: u8 },
    DsMem { op: u8, xo: u8, update: u8 },
    XThreeRt { xo: u16, rc: u8 },
    XThreeRaRs { xo: u16, rc: u8 },
    XThreeSub { xo: u16, rc: u8 },
    XTwoRtRa { xo: u16, rc: u8 },
    XTwoRaRs { xo: u16, rc: u8 },
    XIdxMem { xo: u16, update: u8 },
    Rotate32Imm { op: u8, rc: u8 },
    Rotate32Reg { op: u8, rc: u8 },
    Shift32Imm { xo: u16, rc: u8 },
    MdRotate { xo: u8, rc: u8 },
    MdsRotate { xo: u8, rc: u8 },
    CrLogic { xo: u16 },
    TrapImm { op: u8 },
    TrapReg { xo: u16 },
    SprAlias { xo: u16, spr: u16 },
}

const FIXED_WORDS: &[(&str, u32)] = &[
    ("nop", 0x6000_0000),
    ("blr", 0x4e80_0020),
    ("blrl", 0x4e80_0021),
    ("bctr", 0x4e80_0420),
    ("bctrl", 0x4e80_0421),
    ("rfi", 0x4c00_0064),
    ("rfid", 0x4c00_0024),
    ("isync", 0x4c00_012c),
    ("sync", 0x7c00_04ac),
    ("lwsync", 0x7c20_04ac),
    ("ptesync", 0x7c40_04ac),
    ("eieio", 0x7c00_06ac),
    ("trap", 0x7fe0_0008),
    ("beqlr", 0x4d82_0020),
    ("bnelr", 0x4c82_0020),
    ("bltlr", 0x4d80_0020),
    ("blelr", 0x4c81_0020),
    ("bgtlr", 0x4d81_0020),
    ("bgelr", 0x4c80_0020),
    ("bsolr", 0x4d83_0020),
    ("bnslr", 0x4c83_0020),
    ("bdnzlr", 0x4e00_0020),
    ("bdzlr", 0x4e40_0020),
];

const FORMS: &[(&str, Form)] = &[
    ("addi", Form::DArith { op: 14 }),
    ("addis", Form::DArith { op: 15 }),
    ("addic", Form::DArith { op: 12 }),
    ("addic.", Form::DArith { op: 13 }),
    ("subfic", Form::DArith { op: 8 }),
    ("mulli", Form::DArith { op: 7 }),
    ("ori", Form::DLogical { op: 24 }),
    ("oris", Form::DLogical { op: 25 }),
    ("xori", Form::DLogical { op: 26 }),
    ("xoris", Form::DLogical { op: 27 }),
    ("andi.", Form::DLogical { op: 28 }),
    ("andis.", Form::DLogical { op: 29 }),
    ("lwz", Form::DMem { op: 32, update: 0 }),
    ("lwzu", Form::DMem { op: 33, update: 2 }),
    ("lbz", Form::DMem { op: 34, update: 0 }),
    ("lbzu", Form::DMem { op: 35, update: 2 }),
    ("stw", Form::DMem { op: 36, update: 0 }),
    ("stwu", Form::DMem { op: 37, update: 1 }),
    ("stb", Form::DMem { op: 38, update: 0 }),
    ("stbu", Form::DMem { op: 39, update: 1 }),
    ("lhz", Form::DMem { op: 40, update: 0 }),
    ("lhzu", Form::DMem { op: 41, update: 2 }),
    ("lha", Form::DMem { op: 42, update: 0 }),
    ("lhau", Form::DMem { op: 43, update: 2 }),
    ("sth", Form::DMem { op: 44, update: 0 }),
    ("sthu", Form::DMem { op: 45, update: 1 }),
    (
        "ld",
        Form::DsMem {
            op: 58,
            xo: 0,
            update: 0,
        },
    ),
    (
        "ldu",
        Form::DsMem {
            op: 58,
            xo: 1,
            update: 2,
        },
    ),
    (
        "lwa",
        Form::DsMem {
            op: 58,
            xo: 2,
            update: 0,
        },
    ),
    (
        "std",
        Form::DsMem {
            op: 62,
            xo: 0,
            update: 0,
        },
    ),
    (
        "stdu",
        Form::DsMem {
            op: 62,
            xo: 1,
            update: 1,
        },
    ),
    ("lbzx", Form::XIdxMem { xo: 87, update: 0 }),
    ("lbzux", Form::XIdxMem { xo: 119, update: 2 }),
    ("lhzx", Form::XIdxMem { xo: 279, update: 0 }),
    ("lhzux", Form::XIdxMem { xo: 311, update: 2 }),
    ("lhax", Form::XIdxMem { xo: 343, update: 0 }),
    ("lhaux", Form::XIdxMem { xo: 375, update: 2 }),
    ("lwzx", Form::XIdxMem { xo: 23, update: 0 }),
    ("lwzux", Form::XIdxMem { xo: 55, update: 2 }),
    ("lwax", Form::XIdxMem { xo: 341, update: 0 }),
    ("lwaux", Form::XIdxMem { xo: 373, update: 2 }),
    ("ldx", Form::XIdxMem { xo: 21, update: 0 }),
    ("ldux", Form::XIdxMem { xo: 53, update: 2 }),
    ("lhbrx", Form::XIdxMem { xo: 790, update: 0 }),
    ("lwbrx", Form::XIdxMem { xo: 534, update: 0 }),
    ("ldbrx", Form::XIdxMem { xo: 532, update: 0 }),
    ("stbx", Form::XIdxMem { xo: 215, update: 0 }),
    ("stbux", Form::XIdxMem { xo: 247, update: 1 }),
    ("sthx", Form::XIdxMem { xo: 407, update: 0 }),
    ("sthux", Form::XIdxMem { xo: 439, update: 1 }),
    ("stwx", Form::XIdxMem { xo: 151, update: 0 }),
    ("stwux", Form::XIdxMem { xo: 183, update: 1 }),
    ("stdx", Form::XIdxMem { xo: 149, update: 0 }),
    ("stdux", Form::XIdxMem { xo: 181, update: 1 }),
    ("sthbrx", Form::XIdxMem { xo: 918, update: 0 }),
    ("stwbrx", Form::XIdxMem { xo: 662, update: 0 }),
    ("stdbrx", Form::XIdxMem { xo: 660, update: 0 }),
    ("lbarx", Form::XThreeRt { xo: 52, rc: 0 }),
    ("lharx", Form::XThreeRt { xo: 116, rc: 0 }),
    ("lwarx", Form::XThreeRt { xo: 20, rc: 0 }),
    ("ldarx", Form::XThreeRt { xo: 84, rc: 0 }),
    ("stbcx.", Form::XThreeRt { xo: 694, rc: 1 }),
    ("sthcx.", Form::XThreeRt { xo: 726, rc: 1 }),
    ("stwcx.", Form::XThreeRt { xo: 150, rc: 1 }),
    ("stdcx.", Form::XThreeRt { xo: 214, rc: 1 }),
    ("add", Form::XThreeRt { xo: 266, rc: 0 }),
    ("add.", Form::XThreeRt { xo: 266, rc: 1 }),
    ("addo", Form::XThreeRt { xo: 778, rc: 0 }),
    ("addo.", Form::XThreeRt { xo: 778, rc: 1 }),
    ("subf", Form::XThreeRt { xo: 40, rc: 0 }),
    ("subf.", Form::XThreeRt { xo: 40, rc: 1 }),
    ("subfo", Form::XThreeRt { xo: 552, rc: 0 }),
    ("subfo.", Form::XThreeRt { xo: 552, rc: 1 }),
    ("sub", Form::XThreeSub { xo: 40, rc: 0 }),
    ("sub.", Form::XThreeSub { xo: 40, rc: 1 }),
    ("addc", Form::XThreeRt { xo: 10, rc: 0 }),
    ("addc.", Form::XThreeRt { xo: 10, rc: 1 }),
    ("adde", Form::XThreeRt { xo: 138, rc: 0 }),
    ("adde.", Form::XThreeRt { xo: 138, rc: 1 }),
    ("subfc", Form::XThreeRt { xo: 8, rc: 0 }),
    ("subfc.", Form::XThreeRt { xo: 8, rc: 1 }),
    ("subfe", Form::XThreeRt { xo: 136, rc: 0 }),
    ("subfe.", Form::XThreeRt { xo: 136, rc: 1 }),
    ("addg6s", Form::XThreeRt { xo: 74, rc: 0 }),
    ("addme", Form::XTwoRtRa { xo: 234, rc: 0 }),
    ("addme.", Form::XTwoRtRa { xo: 234, rc: 1 }),
    ("addze", Form::XTwoRtRa { xo: 202, rc: 0 }),
    ("addze.", Form::XTwoRtRa { xo: 202, rc: 1 }),
    ("subfme", Form::XTwoRtRa { xo: 232, rc: 0 }),
    ("subfme.", Form::XTwoRtRa { xo: 232, rc: 1 }),
    ("subfze", Form::XTwoRtRa { xo: 200, rc: 0 }),
    ("subfze.", Form::XTwoRtRa { xo: 200, rc: 1 }),
    ("neg", Form::XTwoRtRa { xo: 104, rc: 0 }),
    ("neg.", Form::XTwoRtRa { xo: 104, rc: 1 }),
    ("nego", Form::XTwoRtRa { xo: 616, rc: 0 }),
    ("nego.", Form::XTwoRtRa { xo: 616, rc: 1 }),
    ("mullw", Form::XThreeRt { xo: 235, rc: 0 }),
    ("mullw.", Form::XThreeRt { xo: 235, rc: 1 }),
    ("mulhw", Form::XThreeRt { xo: 75, rc: 0 }),
    ("mulhw.", Form::XThreeRt { xo: 75, rc: 1 }),
    ("mulhwu", Form::XThreeRt { xo: 11, rc: 0 }),
    ("mulhwu.", Form::XThreeRt { xo: 11, rc: 1 }),
    ("mulld", Form::XThreeRt { xo: 233, rc: 0 }),
    ("mulld.", Form::XThreeRt { xo: 233, rc: 1 }),
    ("mulhd", Form::XThreeRt { xo: 73, rc: 0 }),
    ("mulhd.", Form::XThreeRt { xo: 73, rc: 1 }),
    ("mulhdu", Form::XThreeRt { xo: 9, rc: 0 }),
    ("mulhdu.", Form::XThreeRt { xo: 9, rc: 1 }),
    ("divw", Form::XThreeRt { xo: 491, rc: 0 }),
    ("divw.", Form::XThreeRt { xo: 491, rc: 1 }),
    ("divwu", Form::XThreeRt { xo: 459, rc: 0 }),
    ("divwu.", Form::XThreeRt { xo: 459, rc: 1 }),
    ("divwe", Form::XThreeRt { xo: 427, rc: 0 }),
    ("divweu", Form::XThreeRt { xo: 395, rc: 0 }),
    ("divd", Form::XThreeRt { xo: 489, rc: 0 }),
    ("divd.", Form::XThreeRt { xo: 489, rc: 1 }),
    ("divdu", Form::XThreeRt { xo: 457, rc: 0 }),
    ("divdu.", Form::XThreeRt { xo: 457, rc: 1 }),
    ("modsw", Form::XThreeRt { xo: 779, rc: 0 }),
    ("moduw", Form::XThreeRt { xo: 267, rc: 0 }),
    ("modsd", Form::XThreeRt { xo: 777, rc: 0 }),
    ("modud", Form::XThreeRt { xo: 265, rc: 0 }),
    ("and", Form::XThreeRaRs { xo: 28, rc: 0 }),
    ("and.", Form::XThreeRaRs { xo: 28, rc: 1 }),
    ("andc", Form::XThreeRaRs { xo: 60, rc: 0 }),
    ("andc.", Form::XThreeRaRs { xo: 60, rc: 1 }),
    ("or", Form::XThreeRaRs { xo: 444, rc: 0 }),
    ("or.", Form::XThreeRaRs { xo: 444, rc: 1 }),
    ("orc", Form::XThreeRaRs { xo: 412, rc: 0 }),
    ("orc.", Form::XThreeRaRs { xo: 412, rc: 1 }),
    ("xor", Form::XThreeRaRs { xo: 316, rc: 0 }),
    ("xor.", Form::XThreeRaRs { xo: 316, rc: 1 }),
    ("nor", Form::XThreeRaRs { xo: 124, rc: 0 }),
    ("nor.", Form::XThreeRaRs { xo: 124, rc: 1 }),
    ("nand", Form::XThreeRaRs { xo: 476, rc: 0 }),
    ("nand.", Form::XThreeRaRs { xo: 476, rc: 1 }),
    ("eqv", Form::XThreeRaRs { xo: 284, rc: 0 }),
    ("eqv.", Form::XThreeRaRs { xo: 284, rc: 1 }),
    ("cmpb", Form::XThreeRaRs { xo: 508, rc: 0 }),
    ("slw", Form::XThreeRaRs { xo: 24, rc: 0 }),
    ("slw.", Form::XThreeRaRs { xo: 24, rc: 1 }),
    ("srw", Form::XThreeRaRs { xo: 536, rc: 0 }),
    ("srw.", Form::XThreeRaRs { xo: 536, rc: 1 }),
    ("sraw", Form::XThreeRaRs { xo: 792, rc: 0 }),
    ("sraw.", Form::XThreeRaRs { xo: 792, rc: 1 }),
    ("sld", Form::XThreeRaRs { xo: 27, rc: 0 }),
    ("sld.", Form::XThreeRaRs { xo: 27, rc: 1 }),
    ("srd", Form::XThreeRaRs { xo: 539, rc: 0 }),
    ("srd.", Form::XThreeRaRs { xo: 539, rc: 1 }),
    ("srad", Form::XThreeRaRs { xo: 794, rc: 0 }),
    ("srad.", Form::XThreeRaRs { xo: 794, rc: 1 }),
    ("extsb", Form::XTwoRaRs { xo: 954, rc: 0 }),
    ("extsb.", Form::XTwoRaRs { xo: 954, rc: 1 }),
    ("extsh", Form::XTwoRaRs { xo: 922, rc: 0 }),
    ("extsh.", Form::XTwoRaRs { xo: 922, rc: 1 }),
    ("extsw", Form::XTwoRaRs { xo: 986, rc: 0 }),
    ("extsw.", Form::XTwoRaRs { xo: 986, rc: 1 }),
    ("cntlzw", Form::XTwoRaRs { xo: 26, rc: 0 }),
    ("cntlzw.", Form::XTwoRaRs { xo: 26, rc: 1 }),
    ("cntlzd", Form::XTwoRaRs { xo: 58, rc: 0 }),
    ("cntlzd.", Form::XTwoRaRs { xo: 58, rc: 1 }),
    ("cnttzw", Form::XTwoRaRs { xo: 538, rc: 0 }),
    ("cnttzw.", Form::XTwoRaRs { xo: 538, rc: 1 }),
    ("cnttzd", Form::XTwoRaRs { xo: 570, rc: 0 }),
    ("cnttzd.", Form::XTwoRaRs { xo: 570, rc: 1 }),
    ("popcntb", Form::XTwoRaRs { xo: 122, rc: 0 }),
    ("popcntw", Form::XTwoRaRs { xo: 378, rc: 0 }),
    ("popcntd", Form::XTwoRaRs { xo: 506, rc: 0 }),
    ("prtyw", Form::XTwoRaRs { xo: 154, rc: 0 }),
    ("prtyd", Form::XTwoRaRs { xo: 186, rc: 0 }),
    ("cdtbcd", Form::XTwoRaRs { xo: 282, rc: 0 }),
    ("cbcdtd", Form::XTwoRaRs { xo: 314, rc: 0 }),
    ("brh", Form::XTwoRaRs { xo: 219, rc: 0 }),
    ("brw", Form::XTwoRaRs { xo: 155, rc: 0 }),
    ("brd", Form::XTwoRaRs { xo: 187, rc: 0 }),
    ("rlwinm", Form::Rotate32Imm { op: 21, rc: 0 }),
    ("rlwinm.", Form::Rotate32Imm { op: 21, rc: 1 }),
    ("rlwimi", Form::Rotate32Imm { op: 20, rc: 0 }),
    ("rlwimi.", Form::Rotate32Imm { op: 20, rc: 1 }),
    ("rlwnm", Form::Rotate32Reg { op: 23, rc: 0 }),
    ("rlwnm.", Form::Rotate32Reg { op: 23, rc: 1 }),
    ("srawi", Form::Shift32Imm { xo: 824, rc: 0 }),
    ("srawi.", Form::Shift32Imm { xo: 824, rc: 1 }),
    ("rldicl", Form::MdRotate { xo: 0, rc: 0 }),
    ("rldicl.", Form::MdRotate { xo: 0, rc: 1 }),
    ("rldicr", Form::MdRotate { xo: 1, rc: 0 }),
    ("rldicr.", Form::MdRotate { xo: 1, rc: 1 }),
    ("rldic", Form::MdRotate { xo: 2, rc: 0 }),
    ("rldic.", Form::MdRotate { xo: 2, rc: 1 }),
    ("rldimi", Form::MdRotate { xo: 3, rc: 0 }),
    ("rldimi.", Form::MdRotate { xo: 3, rc: 1 }),
    ("rldcl", Form::MdsRotate { xo: 8, rc: 0 }),
    ("rldcl.", Form::MdsRotate { xo: 8, rc: 1 }),
    ("rldcr", Form::MdsRotate { xo: 9, rc: 0 }),
    ("rldcr.", Form::MdsRotate { xo: 9, rc: 1 }),
    ("crand", Form::CrLogic { xo: 257 }),
    ("cror", Form::CrLogic { xo: 449 }),
    ("crnand", Form::CrLogic { xo: 225 }),
    ("crxor", Form::CrLogic { xo: 193 }),
    ("crnor", Form::CrLogic { xo: 33 }),
    ("crandc", Form::CrLogic { xo: 129 }),
    ("creqv", Form::CrLogic { xo: 289 }),
    ("crorc", Form::CrLogic { xo: 417 }),
    ("twi", Form::TrapImm { op: 3 }),
    ("tdi", Form::TrapImm { op: 2 }),
    ("tw", Form::TrapReg { xo: 4 }),
    ("td", Form::TrapReg { xo: 68 }),
    ("mtxer", Form::SprAlias { xo: 467, spr: 1 }),
    ("mfxer", Form::SprAlias { xo: 339, spr: 1 }),
    ("mtlr", Form::SprAlias { xo: 467, spr: 8 }),
    ("mflr", Form::SprAlias { xo: 339, spr: 8 }),
    ("mtctr", Form::SprAlias { xo: 467, spr: 9 }),
    ("mfctr", Form::SprAlias { xo: 339, spr: 9 }),
    ("mtsrr0", Form::SprAlias { xo: 467, spr: 26 }),
    ("mfsrr0", Form::SprAlias { xo: 339, spr: 26 }),
    ("mtsrr1", Form::SprAlias { xo: 467, spr: 27 }),
    ("mfsrr1", Form::SprAlias { xo: 339, spr: 27 }),
    ("mttar", Form::SprAlias { xo: 467, spr: 815 }),
    ("mftar", Form::SprAlias { xo: 339, spr: 815 }),
];

fn encode_word(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    if ops.is_empty()
        && let Some(&(_, word)) = FIXED_WORDS.iter().find(|&&(name, _)| name == mnemonic)
    {
        return Ok(word);
    }
    if let Some((bo, bi, lk, kind)) = cond_branch_alias(mnemonic) {
        return encode_cond_branch_alias(bo, bi, lk, kind, ops, allow_relocs, relocs);
    }
    match mnemonic {
        "li" => return encode_li(ops, 14, false, allow_relocs, relocs),
        "lis" => return encode_li(ops, 15, true, allow_relocs, relocs),
        "subi" => return encode_subi(ops, 14),
        "subis" => return encode_subi(ops, 15),
        "la" => return encode_la(ops, allow_relocs, relocs),
        "mr" => return encode_mr_not(ops, 444, 0),
        "mr." => return encode_mr_not(ops, 444, 1),
        "not" => return encode_mr_not(ops, 124, 0),
        "not." => return encode_mr_not(ops, 124, 1),
        "b" | "bl" | "ba" | "bla" => return encode_branch_i(mnemonic, ops, allow_relocs, relocs),
        "bc" | "bca" | "bcl" | "bcla" => {
            return encode_branch_b(mnemonic, ops, allow_relocs, relocs);
        }
        "bclr" | "bclrl" | "bcctr" | "bcctrl" | "bctar" | "bctarl" => {
            return encode_branch_reg(mnemonic, ops);
        }
        "sc" => return encode_sc(ops, 0x4400_0002),
        "scv" => return encode_sc(ops, 0x4400_0001),
        "mtspr" | "mfspr" => return encode_spr(mnemonic, ops),
        "mtmsr" | "mfmsr" | "mtmsrd" => return encode_msr(mnemonic, ops),
        "cmpi" | "cmpli" => return encode_cmp_imm(mnemonic == "cmpli", ops),
        "cmpwi" | "cmpdi" | "cmplwi" | "cmpldi" => return encode_cmp_imm_alias(mnemonic, ops),
        "cmp" | "cmpl" | "cmprb" => return encode_cmp_reg(mnemonic, ops),
        "cmpw" | "cmpd" | "cmplw" | "cmpld" => return encode_cmp_reg_alias(mnemonic, ops),
        "cmpeqb" => return encode_cmpeqb(ops),
        "crset" => return encode_cr_unary(ops, 289),
        "crclr" => return encode_cr_unary(ops, 193),
        "crmove" => return encode_cr_binary(ops, 449),
        "crnot" => return encode_cr_binary(ops, 33),
        "mcrf" => return encode_mcrf(ops),
        "mcrxrx" => return encode_mcrxrx(ops),
        "mtcrf" => return encode_mtcrf(ops, 0),
        "mtocrf" => return encode_mtcrf(ops, 1),
        "mfcr" => return encode_mfcr(ops),
        "mfocrf" => return encode_mfocrf(ops),
        "setb" => return encode_setb(ops),
        "setbc" => return encode_setbc(ops, 384),
        "setbcr" => return encode_setbc(ops, 416),
        "setnbc" => return encode_setbc(ops, 448),
        "setnbcr" => return encode_setbc(ops, 480),
        "addpcis" => return encode_addpcis(ops),
        "addex" => return encode_addex(ops),
        "isel" => return encode_isel(ops),
        "sradi" => return encode_sradi(ops, 0),
        "sradi." => return encode_sradi(ops, 1),
        "slwi" | "srwi" | "clrlwi" | "clrrwi" | "rotlwi" | "rotrwi" | "rotlw" => {
            return encode_shift32_alias(mnemonic, ops);
        }
        "sldi" | "srdi" | "clrldi" | "clrrdi" | "rotldi" => {
            return encode_shift64_alias(mnemonic, ops);
        }
        _ => {}
    }
    let &(_, form) = FORMS
        .iter()
        .find(|&&(name, _)| name == mnemonic)
        .ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
    encode_form(form, ops, allow_relocs, relocs)
}

#[derive(Clone, Copy)]
enum CondTarget {
    Branch,
    Lr,
    Ctr,
}

fn cond_branch_alias(mnemonic: &str) -> Option<(u32, u32, u32, CondTarget)> {
    let (stem, lk, kind) = if let Some(s) = mnemonic.strip_suffix("lrl") {
        (s, 1, CondTarget::Lr)
    } else if let Some(s) = mnemonic.strip_suffix("lr") {
        (s, 0, CondTarget::Lr)
    } else if let Some(s) = mnemonic.strip_suffix("ctrl") {
        (s, 1, CondTarget::Ctr)
    } else if let Some(s) = mnemonic.strip_suffix("ctr") {
        (s, 0, CondTarget::Ctr)
    } else if let Some(s) = mnemonic.strip_suffix('l') {
        (s, 1, CondTarget::Branch)
    } else {
        (mnemonic, 0, CondTarget::Branch)
    };
    let (bo, bi) = match stem {
        "blt" => (12, 0),
        "bgt" => (12, 1),
        "beq" => (12, 2),
        "bso" | "bun" => (12, 3),
        "bge" | "bnl" => (4, 0),
        "ble" | "bng" => (4, 1),
        "bne" => (4, 2),
        "bns" | "bnu" => (4, 3),
        "bdnz" => (16, 0),
        "bdz" => (18, 0),
        _ => return None,
    };
    Some((bo, bi, lk, kind))
}

fn encode_cond_branch_alias(
    bo: u32,
    bi_base: u32,
    lk: u32,
    kind: CondTarget,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    let is_ctr_dec = matches!(bo, 16 | 18);
    match kind {
        CondTarget::Branch => {
            let (cr, target_idx) = if !is_ctr_dec && ops.len() == 2 {
                (cr_at(ops, 0)?, 1)
            } else {
                expect_count(ops, 1)?;
                (0, 0)
            };
            let bi = cr * 4 + bi_base;
            let disp = encode_branch_disp(ops, target_idx, 16, true, false, allow_relocs, relocs)?;
            Ok((16 << 26) | (bo << 21) | (bi << 16) | disp | lk)
        }
        CondTarget::Lr | CondTarget::Ctr => {
            if matches!(kind, CondTarget::Ctr) && (bo & 0b0_0100 == 0) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let cr = match ops {
                [] => 0,
                [_] if !is_ctr_dec => cr_at(ops, 0)?,
                _ => return Err(Error::new(ErrorKind::OperandCount)),
            };
            let xo = if matches!(kind, CondTarget::Ctr) {
                528_u32
            } else {
                16_u32
            };
            Ok((19 << 26) | (bo << 21) | ((cr * 4 + bi_base) << 16) | (xo << 1) | lk)
        }
    }
}

fn encode_form(
    form: Form,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    match form {
        Form::DArith { .. }
        | Form::DLogical { .. }
        | Form::DMem { .. }
        | Form::DsMem { .. }
        | Form::XThreeRt { .. }
        | Form::XThreeSub { .. }
        | Form::XThreeRaRs { .. }
        | Form::XTwoRtRa { .. }
        | Form::XTwoRaRs { .. }
        | Form::XIdxMem { .. } => encode_mem_alu_form(form, ops, allow_relocs, relocs),
        _ => encode_rot_cr_sys_form(form, ops),
    }
}

fn encode_mem_alu_form(
    form: Form,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    match form {
        Form::DArith { op } => {
            expect_count(ops, 3)?;
            let rt = gpr_at(ops, 0)?;
            let ra = gpr_at(ops, 1)?;
            let mode = ImmMode {
                sign: SignMode::Signed,
                ds_form: false,
                allow_relocs,
            };
            let imm = eval_imm16(ops, 2, mode, relocs)?;
            Ok(d_word(op, rt, ra, imm))
        }
        Form::DLogical { op } => {
            expect_count(ops, 3)?;
            let ra = gpr_at(ops, 0)?;
            let rs = gpr_at(ops, 1)?;
            let mode = ImmMode {
                sign: SignMode::Unsigned,
                ds_form: false,
                allow_relocs,
            };
            let imm = eval_imm16(ops, 2, mode, relocs)?;
            Ok(d_word(op, rs, ra, imm))
        }
        Form::DMem { op, update } => {
            expect_count(ops, 2)?;
            let reg = gpr_at(ops, 0)?;
            let (ra, disp) = mem_parts(mem_at(ops, 1)?, false, allow_relocs, relocs)?;
            check_update_legality(update, reg, ra)?;
            Ok(d_word(op, reg, ra, disp))
        }
        Form::DsMem { op, xo, update } => {
            expect_count(ops, 2)?;
            let reg = gpr_at(ops, 0)?;
            let (ra, disp) = mem_parts(mem_at(ops, 1)?, true, allow_relocs, relocs)?;
            check_update_legality(update, reg, ra)?;
            Ok(d_word(op, reg, ra, (disp & 0xfffc) | u32::from(xo)))
        }
        Form::XThreeRt { xo, rc } => {
            expect_count(ops, 3)?;
            Ok(x_word(xo, gpr_at(ops, 0)?, gpr_at(ops, 1)?, gpr_at(ops, 2)?) | u32::from(rc))
        }
        Form::XThreeSub { xo, rc } => {
            expect_count(ops, 3)?;
            Ok(x_word(xo, gpr_at(ops, 0)?, gpr_at(ops, 2)?, gpr_at(ops, 1)?) | u32::from(rc))
        }
        Form::XThreeRaRs { xo, rc } => {
            expect_count(ops, 3)?;
            Ok(x_word(xo, gpr_at(ops, 1)?, gpr_at(ops, 0)?, gpr_at(ops, 2)?) | u32::from(rc))
        }
        Form::XTwoRtRa { xo, rc } => {
            expect_count(ops, 2)?;
            Ok(x_word(xo, gpr_at(ops, 0)?, gpr_at(ops, 1)?, 0) | u32::from(rc))
        }
        Form::XTwoRaRs { xo, rc } => {
            expect_count(ops, 2)?;
            Ok(x_word(xo, gpr_at(ops, 1)?, gpr_at(ops, 0)?, 0) | u32::from(rc))
        }
        Form::XIdxMem { xo, update } => {
            expect_count(ops, 3)?;
            let reg = gpr_at(ops, 0)?;
            let ra = gpr_at(ops, 1)?;
            let rb = gpr_at(ops, 2)?;
            check_update_legality(update, reg, ra)?;
            Ok(x_word(xo, reg, ra, rb))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_rot_cr_sys_form(form: Form, ops: &[Operand]) -> Result<u32> {
    match form {
        Form::Rotate32Imm { op, rc } => {
            expect_count(ops, 5)?;
            let ra = gpr_at(ops, 0)?;
            let rs = gpr_at(ops, 1)?;
            let sh = unsigned_imm(imm_at(ops, 2)?, 5)?;
            let mb = unsigned_imm(imm_at(ops, 3)?, 5)?;
            let me = unsigned_imm(imm_at(ops, 4)?, 5)?;
            Ok(m_word(op, rs, ra, sh, mb, me, rc))
        }
        Form::Rotate32Reg { op, rc } => {
            expect_count(ops, 5)?;
            let ra = gpr_at(ops, 0)?;
            let rs = gpr_at(ops, 1)?;
            let rb = gpr_at(ops, 2)?;
            let mb = unsigned_imm(imm_at(ops, 3)?, 5)?;
            let me = unsigned_imm(imm_at(ops, 4)?, 5)?;
            Ok(m_word(op, rs, ra, u32::from(rb), mb, me, rc))
        }
        Form::Shift32Imm { xo, rc } => {
            expect_count(ops, 3)?;
            let ra = gpr_at(ops, 0)?;
            let rs = gpr_at(ops, 1)?;
            let sh = unsigned_imm(imm_at(ops, 2)?, 5)?;
            Ok((31 << 26)
                | (u32::from(rs) << 21)
                | (u32::from(ra) << 16)
                | (sh << 11)
                | (u32::from(xo) << 1)
                | u32::from(rc))
        }
        Form::MdRotate { xo, rc } => {
            expect_count(ops, 4)?;
            let ra = gpr_at(ops, 0)?;
            let rs = gpr_at(ops, 1)?;
            let sh = unsigned_imm(imm_at(ops, 2)?, 6)?;
            let m = unsigned_imm(imm_at(ops, 3)?, 6)?;
            Ok(md_word(rs, ra, sh, m, xo, rc))
        }
        Form::MdsRotate { xo, rc } => {
            expect_count(ops, 4)?;
            let ra = gpr_at(ops, 0)?;
            let rs = gpr_at(ops, 1)?;
            let rb = gpr_at(ops, 2)?;
            let m = unsigned_imm(imm_at(ops, 3)?, 6)?;
            Ok((30 << 26)
                | (u32::from(rs) << 21)
                | (u32::from(ra) << 16)
                | (u32::from(rb) << 11)
                | ((m & 0x1f) << 6)
                | (((m >> 5) & 1) << 5)
                | (u32::from(xo) << 1)
                | u32::from(rc))
        }
        Form::CrLogic { xo } => {
            expect_count(ops, 3)?;
            let bt = unsigned_imm(imm_at(ops, 0)?, 5)?;
            let ba = unsigned_imm(imm_at(ops, 1)?, 5)?;
            let bb = unsigned_imm(imm_at(ops, 2)?, 5)?;
            Ok((19 << 26) | (bt << 21) | (ba << 16) | (bb << 11) | (u32::from(xo) << 1))
        }
        Form::TrapImm { op } => {
            expect_count(ops, 3)?;
            let to = unsigned_imm(imm_at(ops, 0)?, 5)?;
            let ra = gpr_at(ops, 1)?;
            let si = signed_imm(imm_at(ops, 2)?, 16)?;
            Ok((u32::from(op) << 26) | (to << 21) | (u32::from(ra) << 16) | si)
        }
        Form::TrapReg { xo } => {
            expect_count(ops, 3)?;
            let to = unsigned_imm(imm_at(ops, 0)?, 5)?;
            let ra = gpr_at(ops, 1)?;
            let rb = gpr_at(ops, 2)?;
            Ok((31 << 26)
                | (to << 21)
                | (u32::from(ra) << 16)
                | (u32::from(rb) << 11)
                | (u32::from(xo) << 1))
        }
        Form::SprAlias { xo, spr } => {
            expect_count(ops, 1)?;
            Ok(spr_word(xo, gpr_at(ops, 0)?, spr))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn check_update_legality(update: u8, reg: u8, ra: u8) -> Result<()> {
    if update != 0 && (ra == 0 || (update == 2 && ra == reg)) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(())
}

fn encode_li(
    ops: &[Operand],
    opcode: u8,
    allow_u16: bool,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    expect_count(ops, 2)?;
    let rt = gpr_at(ops, 0)?;
    let mode = ImmMode {
        sign: if allow_u16 {
            SignMode::SignedOrU16
        } else {
            SignMode::Signed
        },
        ds_form: false,
        allow_relocs,
    };
    let imm = eval_imm16(ops, 1, mode, relocs)?;
    Ok(d_word(opcode, rt, 0, imm))
}

fn encode_subi(ops: &[Operand], opcode: u8) -> Result<u32> {
    expect_count(ops, 3)?;
    let rt = gpr_at(ops, 0)?;
    let ra = gpr_at(ops, 1)?;
    let imm = signed_imm(-imm_at(ops, 2)?, 16)?;
    Ok(d_word(opcode, rt, ra, imm))
}

fn encode_la(ops: &[Operand], allow_relocs: bool, relocs: &mut Vec<RelocReq>) -> Result<u32> {
    expect_count(ops, 2)?;
    let rt = gpr_at(ops, 0)?;
    let (ra, disp) = mem_parts(mem_at(ops, 1)?, false, allow_relocs, relocs)?;
    Ok(d_word(14, rt, ra, disp))
}

fn encode_mr_not(ops: &[Operand], xo: u16, rc: u8) -> Result<u32> {
    expect_count(ops, 2)?;
    let dst = gpr_at(ops, 0)?;
    let src = gpr_at(ops, 1)?;
    Ok(x_word(xo, src, dst, src) | u32::from(rc))
}

fn encode_branch_i(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    expect_count(ops, 1)?;
    let aa = u32::from(matches!(mnemonic, "ba" | "bla"));
    let lk = u32::from(matches!(mnemonic, "bl" | "bla"));
    let disp = encode_branch_disp(ops, 0, 26, aa == 0, true, allow_relocs, relocs)?;
    Ok((18 << 26) | disp | (aa << 1) | lk)
}

fn encode_branch_b(
    mnemonic: &str,
    ops: &[Operand],
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    expect_count(ops, 3)?;
    let bo = unsigned_imm(imm_at(ops, 0)?, 5)?;
    let bi = unsigned_imm(imm_at(ops, 1)?, 5)?;
    let aa = u32::from(matches!(mnemonic, "bca" | "bcla"));
    let lk = u32::from(matches!(mnemonic, "bcl" | "bcla"));
    let disp = encode_branch_disp(ops, 2, 16, aa == 0, false, allow_relocs, relocs)?;
    Ok((16 << 26) | (bo << 21) | (bi << 16) | disp | (aa << 1) | lk)
}

fn encode_branch_reg(mnemonic: &str, ops: &[Operand]) -> Result<u32> {
    let (bo, bi, bh) = match ops {
        [bo, bi] => (
            unsigned_imm(value(bo)?, 5)?,
            unsigned_imm(value(bi)?, 5)?,
            0,
        ),
        [bo, bi, bh] => (
            unsigned_imm(value(bo)?, 5)?,
            unsigned_imm(value(bi)?, 5)?,
            unsigned_imm(value(bh)?, 2)?,
        ),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    if matches!(mnemonic, "bcctr" | "bcctrl") && bo & 0b0_0100 == 0 {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let xo = match mnemonic {
        "bclr" | "bclrl" => 16_u32,
        "bcctr" | "bcctrl" => 528_u32,
        _ => 560_u32,
    };
    let lk = u32::from(mnemonic.ends_with('l'));
    Ok((19 << 26) | (bo << 21) | (bi << 16) | (bh << 11) | (xo << 1) | lk)
}

fn encode_sc(ops: &[Operand], base: u32) -> Result<u32> {
    let lev = match ops {
        [] => 0,
        [lev] => unsigned_imm(value(lev)?, 7)?,
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    Ok(base | (lev << 5))
}

fn encode_spr(mnemonic: &str, ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 2)?;
    if mnemonic == "mtspr" {
        let spr = spr_imm(imm_at(ops, 0)?)?;
        let rs = gpr_at(ops, 1)?;
        Ok(spr_word(467, rs, spr))
    } else {
        let rt = gpr_at(ops, 0)?;
        let spr = spr_imm(imm_at(ops, 1)?)?;
        Ok(spr_word(339, rt, spr))
    }
}

fn encode_msr(mnemonic: &str, ops: &[Operand]) -> Result<u32> {
    if mnemonic == "mfmsr" {
        expect_count(ops, 1)?;
        let rt = gpr_at(ops, 0)?;
        return Ok((31 << 26) | (u32::from(rt) << 21) | (83 << 1));
    }
    let (rs, l) = match ops {
        [_] => (gpr_at(ops, 0)?, 0),
        [_, l] => (gpr_at(ops, 0)?, unsigned_imm(value(l)?, 1)?),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let xo = if mnemonic == "mtmsrd" {
        178_u32
    } else {
        146_u32
    };
    Ok((31 << 26) | (u32::from(rs) << 21) | (l << 16) | (xo << 1))
}

fn encode_cmp_imm(logical: bool, ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 4)?;
    let bf = cr_at(ops, 0)?;
    let l = unsigned_imm(imm_at(ops, 1)?, 1)?;
    let ra = gpr_at(ops, 2)?;
    let imm = if logical {
        unsigned_imm(imm_at(ops, 3)?, 16)?
    } else {
        signed_imm(imm_at(ops, 3)?, 16)?
    };
    let op = if logical { 10_u32 } else { 11_u32 };
    Ok((op << 26) | (bf << 23) | (l << 21) | (u32::from(ra) << 16) | imm)
}

fn encode_cmp_imm_alias(mnemonic: &str, ops: &[Operand]) -> Result<u32> {
    let logical = matches!(mnemonic, "cmplwi" | "cmpldi");
    let l = u32::from(matches!(mnemonic, "cmpdi" | "cmpldi"));
    let (bf, ra_idx, imm_idx) = match ops.len() {
        2 => (0, 0, 1),
        3 => (cr_at(ops, 0)?, 1, 2),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let ra = gpr_at(ops, ra_idx)?;
    let imm = if logical {
        unsigned_imm(imm_at(ops, imm_idx)?, 16)?
    } else {
        signed_imm(imm_at(ops, imm_idx)?, 16)?
    };
    let op = if logical { 10_u32 } else { 11_u32 };
    Ok((op << 26) | (bf << 23) | (l << 21) | (u32::from(ra) << 16) | imm)
}

fn encode_cmp_reg(mnemonic: &str, ops: &[Operand]) -> Result<u32> {
    let (bf, l, ra, rb) = match ops.len() {
        2 if mnemonic != "cmprb" => (0, 0, gpr_at(ops, 0)?, gpr_at(ops, 1)?),
        4 => (
            cr_at(ops, 0)?,
            unsigned_imm(imm_at(ops, 1)?, 1)?,
            gpr_at(ops, 2)?,
            gpr_at(ops, 3)?,
        ),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let xo = match mnemonic {
        "cmp" => 0_u32,
        "cmpl" => 32_u32,
        _ => 192_u32,
    };
    Ok((31 << 26)
        | (bf << 23)
        | (l << 21)
        | (u32::from(ra) << 16)
        | (u32::from(rb) << 11)
        | (xo << 1))
}

fn encode_cmp_reg_alias(mnemonic: &str, ops: &[Operand]) -> Result<u32> {
    let logical = matches!(mnemonic, "cmplw" | "cmpld");
    let l = u32::from(matches!(mnemonic, "cmpd" | "cmpld"));
    let (bf, left_idx, right_idx) = match ops.len() {
        2 => (0, 0, 1),
        3 => (cr_at(ops, 0)?, 1, 2),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    let left = gpr_at(ops, left_idx)?;
    let right = gpr_at(ops, right_idx)?;
    let xo = if logical { 32_u32 } else { 0_u32 };
    Ok((31 << 26)
        | (bf << 23)
        | (l << 21)
        | (u32::from(left) << 16)
        | (u32::from(right) << 11)
        | (xo << 1))
}

fn encode_cmpeqb(ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 3)?;
    let bf = cr_at(ops, 0)?;
    let ra = gpr_at(ops, 1)?;
    let rb = gpr_at(ops, 2)?;
    Ok((31 << 26) | (bf << 23) | (u32::from(ra) << 16) | (u32::from(rb) << 11) | (224 << 1))
}

fn encode_cr_unary(ops: &[Operand], xo: u16) -> Result<u32> {
    expect_count(ops, 1)?;
    let bt = unsigned_imm(imm_at(ops, 0)?, 5)?;
    Ok((19 << 26) | (bt << 21) | (bt << 16) | (bt << 11) | (u32::from(xo) << 1))
}

fn encode_cr_binary(ops: &[Operand], xo: u16) -> Result<u32> {
    expect_count(ops, 2)?;
    let bt = unsigned_imm(imm_at(ops, 0)?, 5)?;
    let ba = unsigned_imm(imm_at(ops, 1)?, 5)?;
    Ok((19 << 26) | (bt << 21) | (ba << 16) | (ba << 11) | (u32::from(xo) << 1))
}

fn encode_mcrf(ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 2)?;
    let bf = cr_at(ops, 0)?;
    let bfa = cr_at(ops, 1)?;
    Ok((19 << 26) | (bf << 23) | (bfa << 18))
}

fn encode_mcrxrx(ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 1)?;
    let bf = cr_at(ops, 0)?;
    Ok((31 << 26) | (bf << 23) | (576 << 1))
}

fn encode_mtcrf(ops: &[Operand], one_field: u32) -> Result<u32> {
    expect_count(ops, 2)?;
    let fxm = unsigned_imm(imm_at(ops, 0)?, 8)?;
    let rs = gpr_at(ops, 1)?;
    Ok((31 << 26) | (u32::from(rs) << 21) | (one_field << 20) | (fxm << 12) | (144 << 1))
}

fn encode_mfcr(ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 1)?;
    let rt = gpr_at(ops, 0)?;
    Ok((31 << 26) | (u32::from(rt) << 21) | (19 << 1))
}

fn encode_mfocrf(ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 2)?;
    let rt = gpr_at(ops, 0)?;
    let fxm = unsigned_imm(imm_at(ops, 1)?, 8)?;
    Ok((31 << 26) | (u32::from(rt) << 21) | (1 << 20) | (fxm << 12) | (19 << 1))
}

fn encode_setb(ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 2)?;
    let rt = gpr_at(ops, 0)?;
    let bfa = cr_at(ops, 1)?;
    Ok((31 << 26) | (u32::from(rt) << 21) | (bfa << 18) | (128 << 1))
}

fn encode_setbc(ops: &[Operand], xo: u16) -> Result<u32> {
    expect_count(ops, 2)?;
    let rt = gpr_at(ops, 0)?;
    let bi = unsigned_imm(imm_at(ops, 1)?, 5)?;
    Ok((31 << 26) | (u32::from(rt) << 21) | (bi << 16) | (u32::from(xo) << 1))
}

fn encode_addpcis(ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 2)?;
    let rt = gpr_at(ops, 0)?;
    let d = signed_imm(imm_at(ops, 1)?, 16)?;
    let high = (d >> 6) & 0x3ff;
    let mid = (d >> 1) & 0x1f;
    let low = d & 1;
    Ok((19 << 26) | (u32::from(rt) << 21) | (mid << 16) | (high << 6) | (2 << 1) | low)
}

fn encode_addex(ops: &[Operand]) -> Result<u32> {
    let (rt, ra, rb, cy) = match ops.len() {
        3 => (gpr_at(ops, 0)?, gpr_at(ops, 1)?, gpr_at(ops, 2)?, 0),
        4 => (
            gpr_at(ops, 0)?,
            gpr_at(ops, 1)?,
            gpr_at(ops, 2)?,
            unsigned_imm(imm_at(ops, 3)?, 2)?,
        ),
        _ => return Err(Error::new(ErrorKind::OperandCount)),
    };
    Ok((31 << 26)
        | (u32::from(rt) << 21)
        | (u32::from(ra) << 16)
        | (u32::from(rb) << 11)
        | (cy << 9)
        | (170 << 1))
}

fn encode_isel(ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 4)?;
    let rt = gpr_at(ops, 0)?;
    let ra = gpr_at(ops, 1)?;
    let rb = gpr_at(ops, 2)?;
    let bc = unsigned_imm(imm_at(ops, 3)?, 5)?;
    Ok((31 << 26)
        | (u32::from(rt) << 21)
        | (u32::from(ra) << 16)
        | (u32::from(rb) << 11)
        | (bc << 6)
        | (15 << 1))
}

fn encode_sradi(ops: &[Operand], rc: u8) -> Result<u32> {
    expect_count(ops, 3)?;
    let ra = gpr_at(ops, 0)?;
    let rs = gpr_at(ops, 1)?;
    let sh = unsigned_imm(imm_at(ops, 2)?, 6)?;
    Ok((31 << 26)
        | (u32::from(rs) << 21)
        | (u32::from(ra) << 16)
        | ((sh & 0x1f) << 11)
        | (413 << 2)
        | (((sh >> 5) & 1) << 1)
        | u32::from(rc))
}

fn encode_shift32_alias(mnemonic: &str, ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 3)?;
    let ra = gpr_at(ops, 0)?;
    let rs = gpr_at(ops, 1)?;
    if mnemonic == "rotlw" {
        let rb = gpr_at(ops, 2)?;
        return Ok(m_word(23, rs, ra, u32::from(rb), 0, 31, 0));
    }
    let n = unsigned_imm(imm_at(ops, 2)?, 5)?;
    let (sh, mb, me) = match mnemonic {
        "slwi" => (n, 0, 31 - n),
        "srwi" => ((32 - n) & 31, n, 31),
        "clrlwi" => (0, n, 31),
        "clrrwi" => (0, 0, 31 - n),
        "rotlwi" => (n, 0, 31),
        _ => ((32 - n) & 31, 0, 31),
    };
    Ok(m_word(21, rs, ra, sh, mb, me, 0))
}

fn encode_shift64_alias(mnemonic: &str, ops: &[Operand]) -> Result<u32> {
    expect_count(ops, 3)?;
    let ra = gpr_at(ops, 0)?;
    let rs = gpr_at(ops, 1)?;
    let n = unsigned_imm(imm_at(ops, 2)?, 6)?;
    let (sh, m, xo) = match mnemonic {
        "sldi" => (n, 63 - n, 1),
        "srdi" => ((64 - n) & 63, n, 0),
        "clrldi" => (0, n, 0),
        "clrrdi" => (0, 63 - n, 1),
        _ => (n, 0, 0),
    };
    Ok(md_word(rs, ra, sh, m, xo, 0))
}

fn d_word(opcode: u8, rt: u8, ra: u8, imm: u32) -> u32 {
    (u32::from(opcode) << 26) | (u32::from(rt) << 21) | (u32::from(ra) << 16) | (imm & 0xffff)
}

fn x_word(xo: u16, rt: u8, ra: u8, rb: u8) -> u32 {
    (31 << 26)
        | (u32::from(rt) << 21)
        | (u32::from(ra) << 16)
        | (u32::from(rb) << 11)
        | (u32::from(xo) << 1)
}

fn m_word(op: u8, rs: u8, ra: u8, sh_or_rb: u32, mb: u32, me: u32, rc: u8) -> u32 {
    (u32::from(op) << 26)
        | (u32::from(rs) << 21)
        | (u32::from(ra) << 16)
        | (sh_or_rb << 11)
        | (mb << 6)
        | (me << 1)
        | u32::from(rc)
}

fn md_word(rs: u8, ra: u8, sh: u32, m: u32, xo: u8, rc: u8) -> u32 {
    (30 << 26)
        | (u32::from(rs) << 21)
        | (u32::from(ra) << 16)
        | ((sh & 0x1f) << 11)
        | ((m & 0x1f) << 6)
        | (((m >> 5) & 1) << 5)
        | (u32::from(xo) << 2)
        | (((sh >> 5) & 1) << 1)
        | u32::from(rc)
}

fn spr_word(xo: u16, reg: u8, spr: u16) -> u32 {
    let spr_field = ((u32::from(spr) & 0x1f) << 16) | ((u32::from(spr) >> 5) << 11);
    (31 << 26) | (u32::from(reg) << 21) | spr_field | (u32::from(xo) << 1)
}

fn mem_parts(
    mem: &Mem,
    ds_form: bool,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<(u8, u32)> {
    let mode = ImmMode {
        sign: SignMode::Signed,
        ds_form,
        allow_relocs,
    };
    let disp = match mem.offset() {
        Some(expr) => eval_expr_imm16(expr, mode, relocs)?,
        None => 0,
    };
    Ok((mem.base().number(), disp))
}

fn eval_imm16(
    ops: &[Operand],
    index: usize,
    mode: ImmMode,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    match ops.get(index) {
        Some(Operand::Immediate(expr)) => eval_expr_imm16(expr, mode, relocs),
        Some(Operand::Register(reg)) if reg.class() == RegClass::Gpr => {
            let val = i128::from(reg.number());
            if mode.sign == SignMode::Unsigned {
                unsigned_imm(val, 16)
            } else {
                signed_imm(val, 16)
            }
        }
        Some(Operand::Register(_) | Operand::Memory(_)) => {
            Err(Error::new(ErrorKind::InvalidOperand))
        }
        None => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn eval_expr_imm16(expr: &Expr, mode: ImmMode, relocs: &mut Vec<RelocReq>) -> Result<u32> {
    if let Expr::Reloc {
        modifier,
        expr: inner,
        ..
    } = expr
    {
        if let Some(const_val) = eval(inner, &|_| None) {
            let adjusted = apply_const_modifier(modifier, const_val)?;
            if mode.ds_form && adjusted & 3 != 0 {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            return Ok(adjusted);
        }
        if !mode.allow_relocs {
            return Err(Error::new(ErrorKind::Expr));
        }
        let (kind, sym, addend) = extract_imm16_reloc(modifier, inner, mode.ds_form)?;
        relocs.push(RelocReq {
            offset: 0,
            kind,
            symbol: sym,
            addend,
        });
        return Ok(0);
    }
    let val = expr_value(expr)?;
    if mode.ds_form && val % 4 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    match mode.sign {
        SignMode::Signed => signed_imm(val, 16),
        SignMode::SignedOrU16 => {
            if (0..=65535).contains(&val) {
                unsigned_imm(val, 16)
            } else {
                signed_imm(val, 16)
            }
        }
        SignMode::Unsigned => unsigned_imm(val, 16),
    }
}

fn apply_const_modifier(modifier: &str, value: i128) -> Result<u32> {
    let m = modifier.to_ascii_lowercase();
    let shifted = match m.as_str() {
        "l" => value,
        "h" => value >> 16,
        "ha" => (value + 0x8000) >> 16,
        "higher" => value >> 32,
        "highest" => value >> 48,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(low_u32(shifted & 0xffff))
}

fn extract_imm16_reloc(
    modifier: &str,
    inner: &Expr,
    ds_form: bool,
) -> Result<(RelocKind, String, i64)> {
    let m = modifier.to_ascii_lowercase();
    if let Expr::Reloc {
        modifier: inner_mod,
        expr: base,
        ..
    } = inner
        && inner_mod.eq_ignore_ascii_case("toc")
    {
        let (sym, addend) = symbol_ref(base).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let kind = match (m.as_str(), ds_form) {
            ("l", false) => RelocKind::Toc16Lo,
            ("l", true) => RelocKind::Toc16LoDs,
            ("ha", false) => RelocKind::Toc16Ha,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        return Ok((kind, sym, addend));
    }
    let (sym, addend) = symbol_ref(inner).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let kind = match (m.as_str(), ds_form) {
        ("l", false) => RelocKind::Addr16Lo,
        ("h", false) => RelocKind::Addr16Hi,
        ("ha", false) => RelocKind::Addr16Ha,
        ("higher", false) => RelocKind::Addr16Higher,
        ("highest", false) => RelocKind::Addr16Highest,
        ("toc", false) => RelocKind::Toc16,
        ("toc", true) => RelocKind::Toc16Ds,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok((kind, sym, addend))
}

fn encode_branch_disp(
    ops: &[Operand],
    index: usize,
    bits: u32,
    relative: bool,
    is_24: bool,
    allow_relocs: bool,
    relocs: &mut Vec<RelocReq>,
) -> Result<u32> {
    if let Some(Operand::Immediate(expr)) = ops.get(index)
        && !contains_dot(expr)
        && eval(expr, &|_| None).is_none()
    {
        if !allow_relocs || !relative {
            return Err(Error::new(ErrorKind::Expr));
        }
        let (kind, symbol, addend) = match expr {
            Expr::Reloc { modifier, expr, .. } if modifier.eq_ignore_ascii_case("plt") && is_24 => {
                let (sym, add) = symbol_ref(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                (RelocKind::PltRel24, sym, add)
            }
            _ => {
                let (sym, add) = symbol_ref(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?;
                let k = if is_24 {
                    RelocKind::Rel24
                } else {
                    RelocKind::Rel14
                };
                (k, sym, add)
            }
        };
        relocs.push(RelocReq {
            offset: 0,
            kind,
            symbol,
            addend,
        });
        return Ok(0);
    }
    let raw = branch_value_at(ops, index, relative)?;
    branch_displacement(raw, bits)
}

fn symbol_ref(expr: &Expr) -> Option<(String, i64)> {
    match expr {
        Expr::Symbol { name, .. } => Some((name.clone(), 0)),
        Expr::Binary {
            op: GasBinaryOp::Add,
            lhs,
            rhs,
        } => symbol_plus_const(lhs, rhs, 1).or_else(|| symbol_plus_const(rhs, lhs, 1)),
        Expr::Binary {
            op: GasBinaryOp::Sub,
            lhs,
            rhs,
        } => symbol_plus_const(lhs, rhs, -1),
        _ => None,
    }
}

fn symbol_plus_const(symbol: &Expr, constant: &Expr, sign: i64) -> Option<(String, i64)> {
    let (name, base) = symbol_ref(symbol)?;
    let value = eval(constant, &|_| None)?;
    let narrowed = i64::try_from(value).ok()?;
    Some((name, base.wrapping_add(sign.wrapping_mul(narrowed))))
}

fn gpr_at(ops: &[Operand], index: usize) -> Result<u8> {
    match ops.get(index) {
        Some(Operand::Register(register)) if register.class() == RegClass::Gpr => {
            Ok(register.number())
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn cr_at(ops: &[Operand], index: usize) -> Result<u32> {
    match ops.get(index) {
        Some(Operand::Register(register)) if register.class() == RegClass::Cr => {
            Ok(u32::from(register.number()))
        }
        Some(Operand::Register(register)) if register.class() == RegClass::Gpr => {
            unsigned_imm(i128::from(register.number()), 3)
        }
        Some(Operand::Immediate(expr)) => unsigned_imm(expr_value(expr)?, 3),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn mem_at(ops: &[Operand], index: usize) -> Result<&Mem> {
    match ops.get(index) {
        Some(Operand::Memory(mem)) => Ok(mem),
        _ => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn imm_at(ops: &[Operand], index: usize) -> Result<i128> {
    value(ops.get(index).ok_or(Error::new(ErrorKind::OperandCount))?)
}

fn value(operand: &Operand) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) => expr_value(expr),
        Operand::Register(register) if register.class() == RegClass::Gpr => {
            Ok(i128::from(register.number()))
        }
        Operand::Register(_) | Operand::Memory(_) => Err(Error::new(ErrorKind::InvalidOperand)),
    }
}

fn branch_value_at(ops: &[Operand], index: usize, relative: bool) -> Result<i128> {
    match ops.get(index) {
        Some(Operand::Immediate(expr)) => branch_expr_value(expr, relative),
        Some(operand) => value(operand),
        None => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn expr_value(expr: &Expr) -> Result<i128> {
    eval(expr, &|_| None).ok_or(Error::new(ErrorKind::Expr))
}

fn contains_dot(expr: &Expr) -> bool {
    match expr {
        Expr::Dot(_) => true,
        Expr::Unary { expr, .. } | Expr::Reloc { expr, .. } => contains_dot(expr),
        Expr::Binary { lhs, rhs, .. } => contains_dot(lhs) || contains_dot(rhs),
        Expr::Integer(_) | Expr::BigInteger(_) | Expr::Symbol { .. } => false,
    }
}

fn dot_relative_offset(expr: &Expr) -> Result<Option<i128>> {
    match expr {
        Expr::Dot(_) => Ok(Some(0)),
        Expr::Unary {
            op: GasUnaryOp::Pos,
            expr,
        } => dot_relative_offset(expr),
        Expr::Binary {
            op: GasBinaryOp::Add,
            lhs,
            rhs,
        } => match (contains_dot(lhs), contains_dot(rhs)) {
            (true, false) => {
                let Some(offset) = dot_relative_offset(lhs)? else {
                    return Ok(None);
                };
                Ok(offset.checked_add(expr_value(rhs)?))
            }
            (false, true) => {
                let Some(offset) = dot_relative_offset(rhs)? else {
                    return Ok(None);
                };
                Ok(expr_value(lhs)?.checked_add(offset))
            }
            _ => Ok(None),
        },
        Expr::Binary {
            op: GasBinaryOp::Sub,
            lhs,
            rhs,
        } if contains_dot(lhs) && !contains_dot(rhs) => {
            let Some(offset) = dot_relative_offset(lhs)? else {
                return Ok(None);
            };
            Ok(offset.checked_sub(expr_value(rhs)?))
        }
        _ => Ok(None),
    }
}

fn branch_expr_value(expr: &Expr, relative: bool) -> Result<i128> {
    if !contains_dot(expr) {
        return expr_value(expr);
    }
    if !relative {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    dot_relative_offset(expr)?.ok_or_else(|| Error::new(ErrorKind::UnsupportedForm))
}

fn expect_count(ops: &[Operand], count: usize) -> Result<()> {
    if ops.len() == count {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn signed_imm(value: i128, bits: u32) -> Result<u32> {
    let min = -(1_i128 << (bits - 1));
    let max = (1_i128 << (bits - 1)) - 1;
    if (min..=max).contains(&value) {
        let masked = value & ((1_i128 << bits) - 1);
        Ok(low_u32(masked))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn unsigned_imm(value: i128, bits: u32) -> Result<u32> {
    let max = (1_i128 << bits) - 1;
    if (0..=max).contains(&value) {
        Ok(low_u32(value))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn spr_imm(value: i128) -> Result<u16> {
    let value = unsigned_imm(value, 10)?;
    Ok(low_u16(value))
}

fn low_u32(value: i128) -> u32 {
    let bytes = value.to_le_bytes();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn low_u16(value: u32) -> u16 {
    let bytes = value.to_le_bytes();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

fn branch_displacement(value: i128, bits: u32) -> Result<u32> {
    if value % 4 != 0 {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let masked = signed_imm(value, bits)?;
    Ok(masked & ((1_u32 << bits) - 4))
}

#[cfg(test)]
mod tests {
    use super::{
        Form, ImmMode, SignMode, branch_value_at, encode, encode_mem_alu_form,
        encode_rot_cr_sys_form, encode_with_relocs, eval_imm16,
    };
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::reloc::RelocKind;

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut out = String::new();
        for byte in bytes {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    fn enc(mnemonic: &str, operands: &str) -> String {
        hex(&encode(mnemonic, operands).unwrap())
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands).unwrap_err().kind()
    }

    fn first_reloc(mnemonic: &str, operands: &str) -> crate::reloc::RelocReq {
        encode_with_relocs(mnemonic, operands)
            .unwrap()
            .relocations
            .into_iter()
            .next()
            .unwrap()
    }

    #[test]
    fn fixed_and_alias_forms_encode() {
        assert_eq!(enc("nop", ""), "60000000");
        assert_eq!(enc("blr", ""), "4e800020");
        assert_eq!(enc("blrl", ""), "4e800021");
        assert_eq!(enc("bctr", ""), "4e800420");
        assert_eq!(enc("bctrl", ""), "4e800421");
        assert_eq!(enc("sc", ""), "44000002");
        assert_eq!(enc("sc", "1"), "44000022");
        assert_eq!(enc("scv", ""), "44000001");
        assert_eq!(enc("rfi", ""), "4c000064");
        assert_eq!(enc("rfid", ""), "4c000024");
        assert_eq!(enc("isync", ""), "4c00012c");
        assert_eq!(enc("sync", ""), "7c0004ac");
        assert_eq!(enc("lwsync", ""), "7c2004ac");
        assert_eq!(enc("ptesync", ""), "7c4004ac");
        assert_eq!(enc("eieio", ""), "7c0006ac");
        assert_eq!(enc("trap", ""), "7fe00008");
        assert_eq!(enc("beqlr", ""), "4d820020");
        assert_eq!(enc("bnelr", ""), "4c820020");
        assert_eq!(enc("bltlr", ""), "4d800020");
        assert_eq!(enc("blelr", ""), "4c810020");
        assert_eq!(enc("bgtlr", ""), "4d810020");
        assert_eq!(enc("bgelr", ""), "4c800020");
        assert_eq!(enc("bsolr", ""), "4d830020");
        assert_eq!(enc("bnslr", ""), "4c830020");
        assert_eq!(enc("bdnzlr", ""), "4e000020");
        assert_eq!(enc("bdzlr", ""), "4e400020");
        assert_eq!(enc("li", "3,-1"), "3860ffff");
        assert_eq!(enc("lis", "4,0x1234"), "3c801234");
        assert_eq!(enc("lis", "%r3,0xffff"), "3c60ffff");
        assert_eq!(enc("lis", "%r3,-1"), "3c60ffff");
        assert_eq!(enc("subi", "3,4,5"), "3864fffb");
        assert_eq!(enc("subis", "3,4,1"), "3c64ffff");
        assert_eq!(enc("la", "3,16(1)"), "38610010");
        assert_eq!(enc("mr", "6,7"), "7ce63b78");
        assert_eq!(enc("mr.", "6,7"), "7ce63b79");
        assert_eq!(enc("not", "6,7"), "7ce638f8");
        assert_eq!(enc("not.", "6,7"), "7ce638f9");
    }

    #[test]
    fn mem_alu_and_rotate_forms_encode() {
        assert_eq!(enc("addi", "3,4,-5"), "3864fffb");
        assert_eq!(enc("ori", "3,3,0x5678"), "60635678");
        assert_eq!(enc("oris", "3,4,0x1234"), "64831234");
        assert_eq!(enc("andi.", "3,4,0xff"), "708300ff");
        assert_eq!(enc("lwz", "5,8(1)"), "80a10008");
        assert_eq!(enc("lwz", "5,(1)"), "80a10000");
        assert_eq!(enc("stw", "5,8(1)"), "90a10008");
        assert_eq!(enc("ld", "%r3,16(%r1)"), "e8610010");
        assert_eq!(enc("std", "%r4,-8(%r1)"), "f881fff8");
        assert_eq!(enc("ldu", "%r3,8(%r1)"), "e8610009");
        assert_eq!(enc("stdu", "%r4,-16(%r1)"), "f881fff1");
        assert_eq!(enc("lwa", "%r3,4(%r1)"), "e8610006");
        assert_eq!(enc("lwzx", "3,4,5"), "7c64282e");
        assert_eq!(enc("stdx", "3,4,5"), "7c64292a");
        assert_eq!(enc("add", "3,4,5"), "7c642a14");
        assert_eq!(enc("subf", "3,4,5"), "7c642850");
        assert_eq!(enc("sub", "%r3,%r4,%r5"), "7c652050");
        assert_eq!(enc("sub.", "%r3,%r4,%r5"), "7c652051");
        assert_eq!(enc("neg", "3,4"), "7c6400d0");
        assert_eq!(enc("mulld", "%r3,%r4,%r5"), "7c6429d2");
        assert_eq!(enc("divd", "%r3,%r4,%r5"), "7c642bd2");
        assert_eq!(enc("mullw", "3,4,5"), "7c6429d6");
        assert_eq!(enc("divw", "3,4,5"), "7c642bd6");
        assert_eq!(enc("or", "3,4,5"), "7c832b78");
        assert_eq!(enc("extsw", "%r3,%r4"), "7c8307b4");
        assert_eq!(enc("extsb", "3,4"), "7c830774");
        assert_eq!(enc("sldi", "%r3,%r4,3"), "78831f24");
        assert_eq!(enc("srdi", "%r3,%r4,5"), "7883d942");
        assert_eq!(enc("sradi", "%r3,%r4,33"), "7c830e76");
        assert_eq!(enc("sradi.", "%r3,%r4,1"), "7c830e75");
        assert_eq!(enc("clrldi", "%r3,%r4,32"), "78830020");
        assert_eq!(enc("clrrdi", "%r3,%r4,3"), "78830724");
        assert_eq!(enc("rotldi", "%r3,%r4,4"), "78832000");
        assert_eq!(enc("slwi", "%r3,%r4,2"), "5483103a");
        assert_eq!(enc("srwi", "%r3,%r4,4"), "5483e13e");
        assert_eq!(enc("clrlwi", "%r3,%r4,24"), "5483063e");
        assert_eq!(enc("clrrwi", "%r3,%r4,4"), "54830036");
        assert_eq!(enc("rotlwi", "%r3,%r4,4"), "5483203e");
        assert_eq!(enc("rotrwi", "%r3,%r4,4"), "5483e03e");
        assert_eq!(enc("rotlw", "%r3,%r4,%r5"), "5c83283e");
        assert_eq!(enc("rlwinm", "3,4,2,0,29"), "5483103a");
        assert_eq!(enc("rlwnm", "3,4,5,0,31"), "5c83283e");
        assert_eq!(enc("srawi", "3,4,3"), "7c831e70");
        assert_eq!(enc("rldicl", "3,4,0,32"), "78830020");
        assert_eq!(enc("rldcl", "3,4,5,32"), "78832830");
    }

    #[test]
    fn branch_compare_cr_and_system_forms_encode() {
        assert_eq!(enc("cmpwi", "3,-1"), "2c03ffff");
        assert_eq!(enc("cmpwi", "%cr0,%r3,-1"), "2c03ffff");
        assert_eq!(enc("cmpwi", "1+1,3,0"), "2d030000");
        assert_eq!(enc("cmpdi", "%cr1,%r3,42"), "2ca3002a");
        assert_eq!(enc("cmplwi", "3,0xffff"), "2803ffff");
        assert_eq!(enc("cmpldi", "cr2,3,16"), "29230010");
        assert_eq!(enc("cmpi", "cr1,1,3,-1"), "2ca3ffff");
        assert_eq!(enc("cmpli", "1,0,3,5"), "28830005");
        assert_eq!(enc("cmpw", "%cr2,%r3,%r4"), "7d032000");
        assert_eq!(enc("cmpd", "%r3,%r4"), "7c232000");
        assert_eq!(enc("cmplw", "3,4"), "7c032040");
        assert_eq!(enc("cmpld", "cr1,3,4"), "7ca32040");
        assert_eq!(enc("cmp", "3,4"), "7c032000");
        assert_eq!(enc("cmpl", "cr0,0,3,4"), "7c032040");
        assert_eq!(enc("cmprb", "cr0,1,3,4"), "7c232180");
        assert_eq!(enc("cmpeqb", "cr2,3,4"), "7d0321c0");
        assert_eq!(enc("b", "4"), "48000004");
        assert_eq!(enc("bl", "-4"), "4bfffffd");
        assert_eq!(enc("bc", "20,0,8"), "42800008");
        assert_eq!(enc("beq", ".+8"), "41820008");
        assert_eq!(enc("bne", "%cr1,.+8"), "40860008");
        assert_eq!(enc("blt", ".+8"), "41800008");
        assert_eq!(enc("ble", ".+8"), "40810008");
        assert_eq!(enc("bgt", ".+8"), "41810008");
        assert_eq!(enc("bge", ".+8"), "40800008");
        assert_eq!(enc("bso", ".+8"), "41830008");
        assert_eq!(enc("bns", ".+8"), "40830008");
        assert_eq!(enc("bdnz", ".+8"), "42000008");
        assert_eq!(enc("bdz", ".+8"), "42400008");
        assert_eq!(enc("beql", ".+8"), "41820009");
        assert_eq!(enc("beqlr", "cr1"), "4d860020");
        assert_eq!(enc("beqlrl", ""), "4d820021");
        assert_eq!(enc("beqctr", "cr2"), "4d8a0420");
        assert_eq!(enc("beqctrl", ""), "4d820421");
        assert_eq!(enc("bclr", "20,0"), "4e800020");
        assert_eq!(enc("bclr", "20,0,1"), "4e800820");
        assert_eq!(enc("bcctr", "20,0"), "4e800420");
        assert_eq!(enc("bctar", "20,0"), "4e800460");
        assert_eq!(enc("crxor", "1,2,3"), "4c221982");
        assert_eq!(enc("crset", "2"), "4c421242");
        assert_eq!(enc("crclr", "2"), "4c421182");
        assert_eq!(enc("crmove", "1,2"), "4c221382");
        assert_eq!(enc("crnot", "1,2"), "4c221042");
        assert_eq!(enc("mcrf", "cr1,cr2"), "4c880000");
        assert_eq!(enc("mcrxrx", "cr3"), "7d800480");
        assert_eq!(enc("mtcrf", "0xff,3"), "7c6ff120");
        assert_eq!(enc("mtocrf", "0x80,3"), "7c780120");
        assert_eq!(enc("mfcr", "3"), "7c600026");
        assert_eq!(enc("mfocrf", "3,0x80"), "7c780026");
        assert_eq!(enc("setb", "3,cr2"), "7c680100");
        assert_eq!(enc("setbc", "3,5"), "7c650300");
        assert_eq!(enc("setbcr", "3,5"), "7c650340");
        assert_eq!(enc("setnbc", "3,5"), "7c650380");
        assert_eq!(enc("setnbcr", "3,5"), "7c6503c0");
        assert_eq!(enc("addpcis", "3,1"), "4c600005");
        assert_eq!(enc("addex", "3,4,5,0"), "7c642954");
        assert_eq!(enc("isel", "3,4,5,2"), "7c64289e");
        assert_eq!(enc("twi", "31,3,0"), "0fe30000");
        assert_eq!(enc("tw", "31,3,4"), "7fe32008");
        assert_eq!(enc("mtspr", "8,3"), "7c6803a6");
        assert_eq!(enc("mfspr", "3,8"), "7c6802a6");
        assert_eq!(enc("mtlr", "3"), "7c6803a6");
        assert_eq!(enc("mflr", "3"), "7c6802a6");
        assert_eq!(enc("mtctr", "3"), "7c6903a6");
        assert_eq!(enc("mfctr", "3"), "7c6902a6");
        assert_eq!(enc("mttar", "3"), "7c6fcba6");
        assert_eq!(enc("mftar", "3"), "7c6fcaa6");
        assert_eq!(enc("mtmsr", "3"), "7c600124");
        assert_eq!(enc("mtmsr", "3,1"), "7c610124");
        assert_eq!(enc("mtmsrd", "3,1"), "7c610164");
        assert_eq!(enc("mfmsr", "3"), "7c6000a6");
    }

    #[test]
    fn relocation_modifiers_constant_and_symbolic_encode() {
        assert_eq!(enc("lis", "%r3,0x12348000@ha"), "3c601235");
        assert_eq!(enc("addi", "%r3,%r3,0x12348000@l"), "38638000");
        assert_eq!(enc("lis", "%r3,0x12348000@h"), "3c601234");
        assert_eq!(enc("ori", "%r3,%r3,0x1122334455667788@higher"), "60633344");
        assert_eq!(enc("ori", "%r3,%r3,0x1122334455667788@highest"), "60631122");
        assert_eq!(enc("ld", "%r3,0x12340010@l(%r2)"), "e8620010");

        let b_rel = encode_with_relocs("bl", "foo+4").unwrap();
        assert_eq!(hex(&b_rel.bytes), "48000001");
        let first = b_rel.relocations.first().unwrap();
        assert_eq!(first.kind, RelocKind::Rel24);
        assert_eq!(first.symbol, "foo");
        assert_eq!(first.addend, 4);

        assert_eq!(first_reloc("b", "4+foo").addend, 4);
        assert_eq!(first_reloc("b", "foo-4").addend, -4);
        let plt = first_reloc("bl", "puts@plt");
        assert_eq!(plt.kind, RelocKind::PltRel24);
        assert_eq!(plt.symbol, "puts");
        assert_eq!(first_reloc("beq", "done").kind, RelocKind::Rel14);
        assert_eq!(first_reloc("lis", "3,msg@ha").kind, RelocKind::Addr16Ha);
        assert_eq!(first_reloc("lis", "3,msg@h").kind, RelocKind::Addr16Hi);
        assert_eq!(first_reloc("addi", "3,3,msg@l").kind, RelocKind::Addr16Lo);
        assert_eq!(
            first_reloc("ori", "3,3,msg@higher").kind,
            RelocKind::Addr16Higher
        );
        assert_eq!(
            first_reloc("ori", "3,3,msg@highest").kind,
            RelocKind::Addr16Highest
        );
        assert_eq!(first_reloc("addi", "3,2,msg@toc").kind, RelocKind::Toc16);
        assert_eq!(
            first_reloc("addis", "3,2,msg@toc@ha").kind,
            RelocKind::Toc16Ha
        );
        assert_eq!(
            first_reloc("addi", "3,3,msg@toc@l").kind,
            RelocKind::Toc16Lo
        );
        assert_eq!(first_reloc("ld", "3,msg@toc(2)").kind, RelocKind::Toc16Ds);
        assert_eq!(
            first_reloc("ld", "3,msg@toc@l(3)").kind,
            RelocKind::Toc16LoDs
        );
    }

    #[test]
    fn relative_location_counter_branches_use_the_current_instruction_pc() {
        assert_eq!(enc("b", "."), "48000000");
        assert_eq!(enc("b", "+."), "48000000");
        assert_eq!(enc("bl", ".+4"), "48000005");
        assert_eq!(enc("b", "4+."), "48000004");
        assert_eq!(enc("bc", "20,0,.-4"), "4280fffc");
        for expression in [".*2+4", "4+.*2", ".*2-4"] {
            assert_eq!(err("b", expression), ErrorKind::UnsupportedForm);
        }
        assert_eq!(err("b", "1-."), ErrorKind::UnsupportedForm);
        assert_eq!(err("b", ".+."), ErrorKind::UnsupportedForm);
        assert_eq!(err("ba", "."), ErrorKind::UnsupportedForm);
        assert_eq!(err("bca", "20,0,."), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn encoding_errors_are_classified() {
        assert_eq!(
            branch_value_at(&[], 0, true).unwrap_err().kind(),
            ErrorKind::OperandCount
        );
        let default_mode = ImmMode {
            sign: SignMode::Signed,
            ds_form: false,
            allow_relocs: false,
        };
        assert_eq!(
            eval_imm16(&[], 0, default_mode, &mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::OperandCount
        );
        assert_eq!(
            encode_mem_alu_form(Form::CrLogic { xo: 257 }, &[], false, &mut Vec::new())
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode_rot_cr_sys_form(Form::DArith { op: 14 }, &[])
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(err("bogus", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("nop", "1"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("li", "3,32768"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("ori", "3,4,-1"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("lwz", "5,8"), ErrorKind::InvalidMemory);
        assert_eq!(err("lwzu", "5,4(0)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lwzu", "5,4(5)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("ld", "3,2(1)"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("ld", "3,0x12340002@l(1)"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("b", "2"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("b", "0(1)"), ErrorKind::InvalidOperand);
        assert_eq!(err("addi", "3,4,0(1)"), ErrorKind::InvalidOperand);
        assert_eq!(err("addi", "3,4,cr0"), ErrorKind::InvalidOperand);
        assert_eq!(err("bclr", "20"), ErrorKind::OperandCount);
        assert_eq!(err("bcctr", "16,0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("bdnzctr", ""), ErrorKind::UnsupportedForm);
        assert_eq!(err("beqlr", "cr0,cr1"), ErrorKind::OperandCount);
        assert_eq!(err("sc", "1,2"), ErrorKind::OperandCount);
        assert_eq!(err("mtmsr", ""), ErrorKind::OperandCount);
        assert_eq!(err("cmpwi", "3"), ErrorKind::OperandCount);
        assert_eq!(err("cmp", "3"), ErrorKind::OperandCount);
        assert_eq!(err("cmpw", "3"), ErrorKind::OperandCount);
        assert_eq!(err("cmpwi", "0(1),3,0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cmpwi", "8,3,0"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("li", "33,1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("li", "1"), ErrorKind::OperandCount);
        assert_eq!(err("mtspr", "1024,3"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("li", "3,0x1234@bogus"), ErrorKind::UnsupportedForm);
        assert_eq!(err("li", "3,foo@l"), ErrorKind::Expr);
        assert_eq!(err("b", "foo"), ErrorKind::Expr);
        assert_eq!(
            encode_with_relocs("li", "3,foo@bogus").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode_with_relocs("li", "3,foo@toc@h").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            encode_with_relocs("b", "foo*2").unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(enc("ori", "3,4,1"), "60830001");
        assert_eq!(enc("addi", "3,4,1"), "38640001");
        assert_eq!(enc("sc", ""), "44000002");
        assert_eq!(enc("scv", ""), "44000001");
        assert_eq!(enc("scv", "1"), "44000021");
    }

    #[test]
    fn handles_addex_and_remaining_operand_reloc_and_dot_error_paths() {
        assert_eq!(enc("addex", "3, 4, 5"), "7c642954");
        assert_eq!(err("addex", "3, 4"), ErrorKind::OperandCount);
        assert_eq!(err("bdnzlr", "cr0"), ErrorKind::OperandCount);
        assert_eq!(err("cmprb", "3, 4"), ErrorKind::OperandCount);
        assert_eq!(err("add", "cr0, 4, 5"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cmpwi", "f0, 3, 0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addpcis", "3, cr0"), ErrorKind::InvalidOperand);
        assert_eq!(err("b", ".-."), ErrorKind::UnsupportedForm);
        assert_eq!(
            encode_with_relocs("addi", "3, 3, msg@h@l")
                .err()
                .map(super::Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode_with_relocs("ba", "target")
                .err()
                .map(super::Error::kind),
            Some(ErrorKind::Expr)
        );
        assert_eq!(
            encode_with_relocs("bl", "puts@l")
                .err()
                .map(super::Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode_with_relocs("beq", "puts@plt")
                .err()
                .map(super::Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
    }
}

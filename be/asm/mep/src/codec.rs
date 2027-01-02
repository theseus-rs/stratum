use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};
use stratum_oir::Endianness;

const GPR_NAMES: [&str; 16] = [
    "$0", "$1", "$2", "$3", "$4", "$5", "$6", "$7", "$8", "$9", "$10", "$11", "$12", "$13", "$14",
    "$15",
];

const COP_NAMES: [&str; 16] = [
    "$c0", "$c1", "$c2", "$c3", "$c4", "$c5", "$c6", "$c7", "$c8", "$c9", "$c10", "$c11", "$c12",
    "$c13", "$c14", "$c15",
];

const CR_NAMES: [Option<&str>; 32] = [
    Some("$pc"),
    Some("$lp"),
    Some("$sar"),
    None,
    Some("$rpb"),
    Some("$rpe"),
    Some("$rpc"),
    Some("$hi"),
    Some("$lo"),
    None,
    None,
    None,
    Some("$mb0"),
    Some("$me0"),
    Some("$mb1"),
    Some("$me1"),
    Some("$psw"),
    Some("$id"),
    Some("$tmp"),
    Some("$epc"),
    Some("$exc"),
    Some("$cfg"),
    None,
    Some("$npc"),
    Some("$dbg"),
    Some("$depc"),
    Some("$opt"),
    Some("$rcfg"),
    Some("$ccfg"),
    None,
    None,
    None,
];

const FIXED_OPS: &[(&str, u16)] = &[
    ("nop", 0x0000),
    ("di", 0x7000),
    ("ei", 0x7010),
    ("syncm", 0x7011),
    ("synccp", 0x7021),
    ("ret", 0x7002),
    ("reti", 0x7012),
    ("halt", 0x7022),
    ("break", 0x7032),
    ("dret", 0x7013),
    ("dbreak", 0x7033),
];

const ONE_REG_RN_OPS: &[(&str, u16)] = &[
    ("extb", 0x100D),
    ("exth", 0x102D),
    ("extub", 0x108D),
    ("extuh", 0x10AD),
];

const ONE_REG_RM_OPS: &[(&str, u16)] = &[("jsr", 0x100F), ("jsrv", 0x180F)];

const RR_16_OPS: &[(&str, u16)] = &[
    ("neg", 0x0001),
    ("sub", 0x0004),
    ("or", 0x1000),
    ("and", 0x1001),
    ("xor", 0x1002),
    ("nor", 0x1003),
    ("mul", 0x1004),
    ("mulu", 0x1005),
    ("mulr", 0x1006),
    ("mulru", 0x1007),
    ("div", 0x1008),
    ("divu", 0x1009),
    ("fsft", 0x200F),
];

const ZERO_RR_OPS: &[(&str, u16)] = &[
    ("sbvck3", 0x0005),
    ("advck3", 0x0007),
    ("sl1ad3", 0x2006),
    ("sl2ad3", 0x2007),
];

const BITMEM_OPS: &[(&str, u16)] = &[("bsetm", 0x2000), ("bclrm", 0x2001), ("bnotm", 0x2002)];

const COP_POSTINC_OPS: &[(&str, u16)] = &[
    ("swcpi", 0x3000),
    ("lwcpi", 0x3001),
    ("smcpi", 0x3002),
    ("lmcpi", 0x3003),
];

const COP_MEM_OPS: &[(&str, u16)] = &[("swcp", 0x0), ("lwcp", 0x1), ("smcp", 0x2), ("lmcp", 0x3)];

const MEM_OPS: &[(&str, u16)] = &[
    ("sb", 0x8),
    ("sh", 0x9),
    ("sw", 0xA),
    ("lbu", 0xB),
    ("lb", 0xC),
    ("lh", 0xD),
    ("lw", 0xE),
    ("lhu", 0xF),
];

const LOGIC3_OPS: &[(&str, u16)] = &[("or3", 0xC004), ("and3", 0xC005), ("xor3", 0xC006)];

const BCP_OPS: &[(&str, u16)] = &[
    ("bcpeq", 0xD804),
    ("bcpne", 0xD805),
    ("bcpat", 0xD806),
    ("bcpaf", 0xD807),
];

const BR_IMM_OPS: &[(&str, u16)] = &[
    ("beqi", 0xE000),
    ("bnei", 0xE004),
    ("bgei", 0xE008),
    ("blti", 0xE00C),
];

const DSP_RR_OPS: &[(&str, u16)] = &[
    ("ldz", 0x0000),
    ("ave", 0x0002),
    ("abs", 0x0003),
    ("min", 0x0004),
    ("max", 0x0005),
    ("minu", 0x0006),
    ("maxu", 0x0007),
    ("sadd", 0x0008),
    ("saddu", 0x0009),
    ("ssub", 0x000A),
    ("ssubu", 0x000B),
    ("madd", 0x3004),
    ("maddu", 0x3005),
    ("maddr", 0x3006),
    ("maddru", 0x3007),
];

const COP_AUTO_OPS: &[(&str, u16, i128)] = &[
    ("sbcpa", 0x0000, 1),
    ("shcpa", 0x1000, 2),
    ("swcpa", 0x2000, 4),
    ("smcpa", 0x3000, 8),
    ("lbcpa", 0x4000, 1),
    ("lhcpa", 0x5000, 2),
    ("lwcpa", 0x6000, 4),
    ("lmcpa", 0x7000, 8),
    ("sbcpm0", 0x0800, 1),
    ("shcpm0", 0x1800, 2),
    ("swcpm0", 0x2800, 4),
    ("smcpm0", 0x3800, 8),
    ("lbcpm0", 0x4800, 1),
    ("lhcpm0", 0x5800, 2),
    ("lwcpm0", 0x6800, 4),
    ("lmcpm0", 0x7800, 8),
    ("sbcpm1", 0x0C00, 1),
    ("shcpm1", 0x1C00, 2),
    ("swcpm1", 0x2C00, 4),
    ("smcpm1", 0x3C00, 8),
    ("lbcpm1", 0x4C00, 1),
    ("lhcpm1", 0x5C00, 2),
    ("lwcpm1", 0x6C00, 4),
    ("lmcpm1", 0x7C00, 8),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelocMod {
    None,
    Hi,
    Uhi,
    Lo,
    SdaOff,
    TpOff,
}

impl RelocMod {
    const fn is_reloc16(self) -> bool {
        matches!(self, Self::Hi | Self::Uhi | Self::Lo | Self::SdaOff)
    }

    const fn is_masked_u16(self) -> bool {
        matches!(self, Self::Hi | Self::Uhi | Self::Lo)
    }
}

fn is_big_endian(module: &AsmModule) -> bool {
    matches!(module.target().spec, Some(spec) if spec.endian == Endianness::Big)
}

fn emit_hw16(big: bool, hw0: u16) -> Vec<u8> {
    if big {
        hw0.to_be_bytes().to_vec()
    } else {
        hw0.to_le_bytes().to_vec()
    }
}

fn emit_hw32(big: bool, hw0: u16, hw1: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(4);
    if big {
        out.extend_from_slice(&hw0.to_be_bytes());
        out.extend_from_slice(&hw1.to_be_bytes());
    } else {
        out.extend_from_slice(&hw0.to_le_bytes());
        out.extend_from_slice(&hw1.to_le_bytes());
    }
    out
}

const fn read_hw16(big: bool, b0: u8, b1: u8) -> u16 {
    if big {
        u16::from_be_bytes([b0, b1])
    } else {
        u16::from_le_bytes([b0, b1])
    }
}

pub(crate) fn encode(module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;
    let ops = &instruction.operands;
    let big = is_big_endian(module);

    if mnemonic.eq_ignore_ascii_case("insn8") {
        let (val, _) = single_expr(module, ops)?;
        let byte = u8::try_from(val).map_err(|_| Error::ValueOutOfRange("mep insn8"))?;
        return Ok(vec![byte]);
    }
    if mnemonic.eq_ignore_ascii_case("insn16") {
        let (val, _) = single_expr(module, ops)?;
        let hw0 = u16::try_from(val).map_err(|_| Error::ValueOutOfRange("mep insn16"))?;
        return Ok(emit_hw16(big, hw0));
    }
    if mnemonic.eq_ignore_ascii_case("insn32") {
        let (val, _) = single_expr(module, ops)?;
        let word = u32::try_from(val).map_err(|_| Error::ValueOutOfRange("mep insn32"))?;
        return Ok(emit_hw32(big, (word >> 16) as u16, (word & 0xFFFF) as u16));
    }

    if let Some(bytes) = encode_simple_16(module, mnemonic, ops, big)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_alu_and_mov(module, mnemonic, ops, big)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_mem(module, mnemonic, ops, big)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_branch_and_ctrl(module, mnemonic, instruction, big)? {
        return Ok(bytes);
    }
    if let Some(bytes) = encode_dsp_and_cop(module, mnemonic, ops, big)? {
        return Ok(bytes);
    }
    Err(Error::Unsupported("mep instruction"))
}

fn encode_simple_16(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    big: bool,
) -> Result<Option<Vec<u8>>> {
    for &(name, code) in FIXED_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            if !ops.is_empty() {
                return Err(Error::Malformed("mep fixed-op operand count"));
            }
            return Ok(Some(emit_hw16(big, code)));
        }
    }
    for &(name, base) in ONE_REG_RN_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0] = ops else {
                return Err(Error::Malformed("mep single-reg operand count"));
            };
            return Ok(Some(emit_hw16(big, base | (gpr_op(module, o0)? << 8))));
        }
    }
    for &(name, base) in ONE_REG_RM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0] = ops else {
                return Err(Error::Malformed("mep single-reg operand count"));
            };
            return Ok(Some(emit_hw16(big, base | (gpr_op(module, o0)? << 4))));
        }
    }
    for &(name, base) in RR_16_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("mep reg-reg operand count"));
            };
            let hw0 = base | (gpr_op(module, o0)? << 8) | (gpr_op(module, o1)? << 4);
            return Ok(Some(emit_hw16(big, hw0)));
        }
    }
    for &(name, base) in ZERO_RR_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("mep zero-dest operand count"));
            };
            if gpr_op(module, o0)? != 0 {
                return Err(Error::Unsupported("mep destination must be $0"));
            }
            let hw0 = base | (gpr_op(module, o1)? << 8) | (gpr_op(module, o2)? << 4);
            return Ok(Some(emit_hw16(big, hw0)));
        }
    }
    for &(name, base) in BITMEM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [Operand::Memory(mem), o1] = ops else {
                return Err(Error::Malformed("mep bitmem operand count"));
            };
            let rm = indirect_gpr(module, mem)?;
            let u3 = u16_range(plain_imm(module, o1)?, 0, 7, "mep bit index")?;
            return Ok(Some(emit_hw16(big, base | (u3 << 8) | (rm << 4))));
        }
    }
    if mnemonic.eq_ignore_ascii_case("btstm") {
        let [o0, Operand::Memory(mem), o2] = ops else {
            return Err(Error::Malformed("mep btstm operand count"));
        };
        if gpr_op(module, o0)? != 0 {
            return Err(Error::Unsupported("mep btstm destination must be $0"));
        }
        let rm = indirect_gpr(module, mem)?;
        let u3 = u16_range(plain_imm(module, o2)?, 0, 7, "mep bit index")?;
        return Ok(Some(emit_hw16(big, 0x2003 | (u3 << 8) | (rm << 4))));
    }
    if mnemonic.eq_ignore_ascii_case("tas") {
        let [o0, Operand::Memory(mem)] = ops else {
            return Err(Error::Malformed("mep tas operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let rm = indirect_gpr(module, mem)?;
        return Ok(Some(emit_hw16(big, 0x2004 | (rn << 8) | (rm << 4))));
    }
    if mnemonic.eq_ignore_ascii_case("ssarb") {
        let [Operand::Memory(mem)] = ops else {
            return Err(Error::Malformed("mep ssarb operand count"));
        };
        let (rm, u2) = ssarb_mem(module, mem)?;
        return Ok(Some(emit_hw16(big, 0x100C | (u2 << 8) | (rm << 4))));
    }
    Ok(None)
}

fn encode_alu_and_mov(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    big: bool,
) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("mov") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep mov operand count"));
        };
        let rn = gpr_op(module, o0)?;
        if let Operand::Register(_) = o1 {
            return Ok(Some(emit_hw16(big, (rn << 8) | (gpr_op(module, o1)? << 4))));
        }
        let (val, reloc) = expr_op(module, o1)?;
        if !reloc.is_reloc16() && (-128..=127).contains(&val) {
            #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
            let s8 = (val & 0xFF) as u16;
            return Ok(Some(emit_hw16(big, 0x5000 | (rn << 8) | s8)));
        }
        let hw1 = s16_bits(val, reloc)?;
        return Ok(Some(emit_hw32(big, 0xC001 | (rn << 8), hw1)));
    }
    if mnemonic.eq_ignore_ascii_case("movu") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep movu operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let (val, reloc) = expr_op(module, o1)?;
        if rn >= 8 || reloc.is_reloc16() {
            let hw1 = u16_bits(val)?;
            return Ok(Some(emit_hw32(big, 0xC011 | (rn << 8), hw1)));
        }
        if !(0..=0x00FF_FFFF).contains(&val) {
            return Err(Error::ValueOutOfRange("mep movu u24"));
        }
        #[expect(clippy::cast_sign_loss, reason = "checked 0..=0xFFFFFF")]
        let lo = (val & 0xFF) as u16;
        #[expect(clippy::cast_sign_loss, reason = "checked 0..=0xFFFFFF")]
        let hi = ((val >> 8) & 0xFFFF) as u16;
        return Ok(Some(emit_hw32(big, 0xD000 | (rn << 8) | lo, hi)));
    }
    if mnemonic.eq_ignore_ascii_case("movh") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep movh operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let (val, _) = expr_op(module, o1)?;
        return Ok(Some(emit_hw32(big, 0xC021 | (rn << 8), u16_bits(val)?)));
    }
    if mnemonic.eq_ignore_ascii_case("add") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep add operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let val = plain_imm(module, o1)?;
        if !(-32..=31).contains(&val) {
            return Err(Error::ValueOutOfRange("mep add s6"));
        }
        #[expect(clippy::cast_sign_loss, reason = "masked to 6 bits")]
        let s6 = (val & 0x3F) as u16;
        return Ok(Some(emit_hw16(big, 0x6000 | (rn << 8) | (s6 << 2))));
    }
    if mnemonic.eq_ignore_ascii_case("add3") {
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("mep add3 operand count"));
        };
        let rd = gpr_op(module, o0)?;
        let rn = gpr_op(module, o1)?;
        if let Operand::Register(_) = o2 {
            let rm = gpr_op(module, o2)?;
            return Ok(Some(emit_hw16(big, 0x9000 | (rn << 8) | (rm << 4) | rd)));
        }
        let (val, reloc) = expr_op(module, o2)?;
        if rn == 15 && !reloc.is_reloc16() && (0..=124).contains(&val) && val.trailing_zeros() >= 2
        {
            #[expect(clippy::cast_sign_loss, reason = "checked 0..=124")]
            let u7a4 = (val & 0x7C) as u16;
            return Ok(Some(emit_hw16(big, 0x4000 | (rd << 8) | u7a4)));
        }
        let hw1 = s16_bits(val, reloc)?;
        return Ok(Some(emit_hw32(big, 0xC000 | (rd << 8) | (rn << 4), hw1)));
    }
    encode_cmp_shift_logic(module, mnemonic, ops, big)
}

fn encode_cmp_shift_logic(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    big: bool,
) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("slt3") || mnemonic.eq_ignore_ascii_case("sltu3") {
        let is_unsigned = mnemonic.eq_ignore_ascii_case("sltu3");
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("mep slt3 operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let rm = gpr_op(module, o1)?;
        if let Operand::Register(_) = o2 {
            if rn != 0 {
                return Err(Error::Unsupported(
                    "mep slt3 reg-reg destination must be $0",
                ));
            }
            let r2 = gpr_op(module, o2)?;
            let op = if is_unsigned { 0x0003 } else { 0x0002 };
            return Ok(Some(emit_hw16(big, op | (rm << 8) | (r2 << 4))));
        }
        let (val, reloc) = expr_op(module, o2)?;
        if rn == 0 && !reloc.is_reloc16() && (0..=31).contains(&val) {
            #[expect(clippy::cast_sign_loss, reason = "checked 0..=31")]
            let u5 = (val & 0x1F) as u16;
            let op = if is_unsigned { 0x6005 } else { 0x6001 };
            return Ok(Some(emit_hw16(big, op | (rm << 8) | (u5 << 3))));
        }
        let hw1 = if is_unsigned {
            u16_bits(val)?
        } else {
            s16_bits(val, reloc)?
        };
        let op = if is_unsigned { 0xC003 } else { 0xC002 };
        return Ok(Some(emit_hw32(big, op | (rn << 8) | (rm << 4), hw1)));
    }
    if let Some((reg_op, imm_op)) = match_shift(mnemonic) {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep shift operand count"));
        };
        let rn = gpr_op(module, o0)?;
        if let Operand::Register(_) = o1 {
            return Ok(Some(emit_hw16(
                big,
                reg_op | (rn << 8) | (gpr_op(module, o1)? << 4),
            )));
        }
        let u5 = u16_range(plain_imm(module, o1)?, 0, 31, "mep shift amount")?;
        return Ok(Some(emit_hw16(big, imm_op | (rn << 8) | (u5 << 3))));
    }
    if mnemonic.eq_ignore_ascii_case("sll3") {
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("mep sll3 operand count"));
        };
        if gpr_op(module, o0)? != 0 {
            return Err(Error::Unsupported("mep sll3 destination must be $0"));
        }
        let rn = gpr_op(module, o1)?;
        let u5 = u16_range(plain_imm(module, o2)?, 0, 31, "mep shift amount")?;
        return Ok(Some(emit_hw16(big, 0x6007 | (rn << 8) | (u5 << 3))));
    }
    for &(name, base) in LOGIC3_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("mep logic3 operand count"));
            };
            let rn = gpr_op(module, o0)?;
            let rm = gpr_op(module, o1)?;
            let (val, _) = expr_op(module, o2)?;
            return Ok(Some(emit_hw32(
                big,
                base | (rn << 8) | (rm << 4),
                u16_bits(val)?,
            )));
        }
    }
    Ok(None)
}

fn match_shift(mnemonic: &str) -> Option<(u16, u16)> {
    if mnemonic.eq_ignore_ascii_case("srl") {
        Some((0x200C, 0x6002))
    } else if mnemonic.eq_ignore_ascii_case("sra") {
        Some((0x200D, 0x6003))
    } else if mnemonic.eq_ignore_ascii_case("sll") {
        Some((0x200E, 0x6006))
    } else {
        None
    }
}

fn encode_mem(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    big: bool,
) -> Result<Option<Vec<u8>>> {
    for &(name, sub) in MEM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, Operand::Memory(mem)] = ops else {
                return Err(Error::Malformed("mep load/store operand count"));
            };
            let rn = gpr_op(module, o0)?;
            return Ok(Some(encode_gpr_mem(module, sub, rn, mem, big)?));
        }
    }
    Ok(None)
}

fn encode_gpr_mem(
    module: &AsmModule,
    sub: u16,
    rn: u16,
    mem: &MemoryOperand,
    big: bool,
) -> Result<Vec<u8>> {
    if mem.scale != 1 || mem.index.is_some() {
        return Err(Error::Unsupported("mep memory addressing mode"));
    }
    let Some(base_reg) = &mem.base else {
        if sub != 0xA && sub != 0xE {
            return Err(Error::Unsupported("mep absolute addressing requires sw/lw"));
        }
        let Some(disp_expr) = &mem.displacement else {
            return Err(Error::Malformed("mep missing absolute address"));
        };
        let (addr, reloc) = eval_expr(module, disp_expr)?;
        if reloc != RelocMod::None || !(0..=0x00FF_FFFC).contains(&addr) || (addr & 3) != 0 {
            return Err(Error::ValueOutOfRange("mep abs24a4"));
        }
        let base_op = if sub == 0xA { 0xE002 } else { 0xE003 };
        #[expect(clippy::cast_sign_loss, reason = "checked 0..=0xFFFFFC")]
        let lo = (addr & 0xFC) as u16;
        #[expect(clippy::cast_sign_loss, reason = "checked 0..=0xFFFFFC")]
        let hi = ((addr >> 8) & 0xFFFF) as u16;
        return Ok(emit_hw32(big, base_op | (rn << 8) | lo, hi));
    };

    let rm = parse_gpr(module.resolve(base_reg.name)?)?;
    let Some(disp_expr) = &mem.displacement else {
        return Ok(emit_hw16(big, sub | (rn << 8) | (rm << 4)));
    };

    if let Expr::RelocModifier { modifier, expr } = disp_expr {
        let _ = parse_reloc_mod(module, *modifier)?;
        match expr.as_ref() {
            Expr::Integer(0) => {
                return Ok(emit_hw16(big, sub | (rn << 8) | (rm << 4)));
            }
            Expr::Symbol(_) => {
                return Ok(emit_hw32(big, 0xC000 | sub | (rn << 8) | (rm << 4), 0));
            }
            _ => {}
        }
    }

    let (val, reloc) = eval_expr(module, disp_expr)?;
    if reloc == RelocMod::TpOff && !(0..=127).contains(&val) {
        return Err(Error::ValueOutOfRange("mep tpoff"));
    }
    if !reloc.is_reloc16() {
        if val == 0 {
            return Ok(emit_hw16(big, sub | (rn << 8) | (rm << 4)));
        }
        if let Some(hw0) = try_short_sp_tp_mem(sub, rn, rm, val) {
            return Ok(emit_hw16(big, hw0));
        }
    }
    let hw1 = s16_bits(val, reloc)?;
    Ok(emit_hw32(big, 0xC000 | sub | (rn << 8) | (rm << 4), hw1))
}

fn try_short_sp_tp_mem(sub: u16, rn: u16, rm: u16, val: i128) -> Option<u16> {
    if rm == 15
        && (sub == 0xA || sub == 0xE)
        && (4..=124).contains(&val)
        && val.trailing_zeros() >= 2
    {
        let base = if sub == 0xA { 0x4002 } else { 0x4003 };
        #[expect(clippy::cast_sign_loss, reason = "checked 4..=124")]
        let u7a4 = (val & 0x7C) as u16;
        return Some(base | (rn << 8) | u7a4);
    }
    if rm == 13 && rn < 8 {
        #[expect(clippy::cast_sign_loss, reason = "checked 1..=127 below")]
        let lo = (val & 0x7F) as u16;
        return match sub {
            0xA if (4..=124).contains(&val) && val.trailing_zeros() >= 2 => {
                Some(0x4082 | (rn << 8) | (lo & 0x7C))
            }
            0xE if (4..=124).contains(&val) && val.trailing_zeros() >= 2 => {
                Some(0x4083 | (rn << 8) | (lo & 0x7C))
            }
            0xB if (1..=127).contains(&val) => Some(0x4880 | (rn << 8) | lo),
            0x8 if (1..=127).contains(&val) => Some(0x8000 | (rn << 8) | lo),
            0x9 if (2..=126).contains(&val) && (val & 1) == 0 => {
                Some(0x8080 | (rn << 8) | (lo & 0x7E))
            }
            0xC if (1..=127).contains(&val) => Some(0x8800 | (rn << 8) | lo),
            0xD if (2..=126).contains(&val) && (val & 1) == 0 => {
                Some(0x8880 | (rn << 8) | (lo & 0x7E))
            }
            0xF if (2..=126).contains(&val) && (val & 1) == 0 => {
                Some(0x8881 | (rn << 8) | (lo & 0x7E))
            }
            _ => None,
        };
    }
    None
}

fn encode_branch_and_ctrl(
    module: &AsmModule,
    mnemonic: &str,
    instruction: &Instruction,
    big: bool,
) -> Result<Option<Vec<u8>>> {
    let ops = instruction.operands.as_slice();
    if let Some(bytes) = encode_ctrl_ops(module, mnemonic, ops, big)? {
        return Ok(Some(bytes));
    }
    if mnemonic.eq_ignore_ascii_case("beqz") || mnemonic.eq_ignore_ascii_case("bnez") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep br-zero operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let hw = plain_imm(module, o1)? >> 1;
        let is_ne = mnemonic.eq_ignore_ascii_case("bnez");
        if (-64..=63).contains(&hw) {
            let base = if is_ne { 0xA001 } else { 0xA000 };
            #[expect(clippy::cast_sign_loss, reason = "masked to 7 bits")]
            let bits = ((hw & 0x7F) as u16) << 1;
            return Ok(Some(emit_hw16(big, base | (rn << 8) | bits)));
        }
        let base32 = if is_ne { 0xE004 } else { 0xE000 };
        return Ok(Some(encode_relaxable_br17(
            base32 | (rn << 8),
            0x0004,
            hw,
            big,
        )));
    }
    if mnemonic.eq_ignore_ascii_case("bra") {
        let hw = single_plain_imm(module, ops)? >> 1;
        if (-1024..=1023).contains(&hw) {
            #[expect(clippy::cast_sign_loss, reason = "masked to 11 bits")]
            let bits = ((hw & 0x7FF) as u16) << 1;
            return Ok(Some(emit_hw16(big, 0xB000 | bits)));
        }
        return Ok(Some(emit_hw32(big, 0xE001, disp17_hw_bits(hw)?)));
    }
    if mnemonic.eq_ignore_ascii_case("bsr") {
        let hw = single_plain_imm(module, ops)? >> 1;
        if (-1024..=1023).contains(&hw) {
            #[expect(clippy::cast_sign_loss, reason = "masked to 11 bits")]
            let bits = ((hw & 0x7FF) as u16) << 1;
            return Ok(Some(emit_hw16(big, 0xB001 | bits)));
        }
        return Ok(Some(encode_disp24_hw(0xD809, hw, big)));
    }
    if mnemonic.eq_ignore_ascii_case("bsrv") {
        let hw = single_plain_imm(module, ops)? >> 1;
        if !(-0x0040_0000..=0x003F_FFFF).contains(&hw) {
            return Err(Error::ValueOutOfRange("mep disp24"));
        }
        return Ok(Some(encode_disp24_hw(0xD80B, hw, big)));
    }
    if mnemonic.eq_ignore_ascii_case("jmp") {
        let [o0] = ops else {
            return Err(Error::Malformed("mep jmp operand count"));
        };
        if let Operand::Register(_) = o0 {
            return Ok(Some(emit_hw16(big, 0x100E | (gpr_op(module, o0)? << 4))));
        }
        let abs24 = plain_imm(module, o0)?;
        if !(0..=0x00FF_FFFE).contains(&abs24) || (abs24 & 1) != 0 {
            return Err(Error::ValueOutOfRange("mep jmp abs24"));
        }
        #[expect(clippy::cast_sign_loss, reason = "checked 0..=0xFFFFFE")]
        let lo = (((abs24 >> 1) & 0x7F) as u16) << 4;
        #[expect(clippy::cast_sign_loss, reason = "checked 0..=0xFFFFFE")]
        let hi = ((abs24 >> 8) & 0xFFFF) as u16;
        return Ok(Some(emit_hw32(big, 0xD808 | lo, hi)));
    }
    encode_wide_branches(module, mnemonic, instruction, big)
}

fn encode_ctrl_ops(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    big: bool,
) -> Result<Option<Vec<u8>>> {
    if mnemonic.eq_ignore_ascii_case("cache") {
        let [o0, Operand::Memory(mem)] = ops else {
            return Err(Error::Malformed("mep cache operand count"));
        };
        let u4 = u16_range(plain_imm(module, o0)?, 0, 15, "mep cache op")?;
        let rm = indirect_gpr(module, mem)?;
        return Ok(Some(emit_hw16(big, 0x7004 | (u4 << 8) | (rm << 4))));
    }
    if mnemonic.eq_ignore_ascii_case("swi") {
        let u2 = u16_range(single_plain_imm(module, ops)?, 0, 3, "mep swi")?;
        return Ok(Some(emit_hw16(big, 0x7006 | (u2 << 4))));
    }
    if mnemonic.eq_ignore_ascii_case("stc") || mnemonic.eq_ignore_ascii_case("ldc") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep ctrl reg operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let cr5 = ctrl_reg_op(module, o1)?;
        let base = if mnemonic.eq_ignore_ascii_case("stc") {
            0x7008
        } else {
            0x700A
        };
        let hw0 = base | (rn << 8) | ((cr5 & 0xF) << 4) | ((cr5 >> 4) & 1);
        return Ok(Some(emit_hw16(big, hw0)));
    }
    if mnemonic.eq_ignore_ascii_case("stcb") || mnemonic.eq_ignore_ascii_case("ldcb") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep ctrl bus operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let (val, _) = expr_op(module, o1)?;
        let base = if mnemonic.eq_ignore_ascii_case("stcb") {
            0xF004
        } else {
            0xF014
        };
        return Ok(Some(emit_hw32(big, base | (rn << 8), u16_bits(val)?)));
    }
    Ok(None)
}

fn encode_wide_branches(
    module: &AsmModule,
    mnemonic: &str,
    instruction: &Instruction,
    big: bool,
) -> Result<Option<Vec<u8>>> {
    let ops = instruction.operands.as_slice();
    // The decoded opcode includes the original operands. Match only the fixed
    // bits from decode_grp_d/e so operand edits cannot re-enable relaxation.
    let decoded_hw0 = (instruction.opcode >> 16) as u16;
    for &(name, base) in BCP_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("mep bcp operand count"));
            };
            let u4 = u16_range(plain_imm(module, o0)?, 0, 15, "mep bcp cc")?;
            let hw0 = base | (u4 << 4);
            let disp = plain_imm(module, o1)?;
            if decoded_hw0 & 0xFF0F == base {
                return encode_fixed_br17(hw0, disp, big).map(Some);
            }
            return Ok(Some(encode_relaxable_br17(hw0, 0x0001, disp >> 1, big)));
        }
    }
    for &(name, base) in BR_IMM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("mep br-imm operand count"));
            };
            let rn = gpr_op(module, o0)?;
            let u4 = u16_range(plain_imm(module, o1)?, 0, 15, "mep br-imm u4")?;
            let hw0 = base | (rn << 8) | (u4 << 4);
            let disp = plain_imm(module, o2)?;
            if decoded_hw0 & 0xF00F == base {
                return encode_fixed_br17(hw0, disp, big).map(Some);
            }
            return Ok(Some(encode_relaxable_br17(hw0, 0x0004, disp >> 1, big)));
        }
    }
    if mnemonic.eq_ignore_ascii_case("beq") || mnemonic.eq_ignore_ascii_case("bne") {
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("mep br-reg operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let rm = gpr_op(module, o1)?;
        let hw1 = disp17_hw_bits(plain_imm(module, o2)? >> 1)?;
        let base = if mnemonic.eq_ignore_ascii_case("bne") {
            0xE005
        } else {
            0xE001
        };
        return Ok(Some(emit_hw32(big, base | (rn << 8) | (rm << 4), hw1)));
    }
    if mnemonic.eq_ignore_ascii_case("repeat") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep repeat operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let hw1 = disp17_hw_bits(plain_imm(module, o1)? >> 1)?;
        return Ok(Some(emit_hw32(big, 0xE009 | (rn << 8), hw1)));
    }
    if mnemonic.eq_ignore_ascii_case("erepeat") {
        let hw1 = disp17_hw_bits(single_plain_imm(module, ops)? >> 1)?;
        return Ok(Some(emit_hw32(big, 0xE019, hw1)));
    }
    Ok(None)
}

fn encode_dsp_and_cop(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
    big: bool,
) -> Result<Option<Vec<u8>>> {
    for &(name, hw1) in DSP_RR_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("mep dsp operand count"));
            };
            let hw0 = 0xF001 | (gpr_op(module, o0)? << 8) | (gpr_op(module, o1)? << 4);
            return Ok(Some(emit_hw32(big, hw0, hw1)));
        }
    }
    if mnemonic.eq_ignore_ascii_case("clip") || mnemonic.eq_ignore_ascii_case("clipu") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("mep clip operand count"));
        };
        let rn = gpr_op(module, o0)?;
        let u5 = u16_range(plain_imm(module, o1)?, 0, 31, "mep clip u5")?;
        let base = if mnemonic.eq_ignore_ascii_case("clipu") {
            0x1001
        } else {
            0x1000
        };
        return Ok(Some(emit_hw32(big, 0xF001 | (rn << 8), base | (u5 << 3))));
    }
    for &(name, base) in COP_POSTINC_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, Operand::Memory(mem)] = ops else {
                return Err(Error::Malformed("mep cop post-inc operand count"));
            };
            let crn = cop_op(module, o0)?;
            let rm = postinc_gpr(module, mem)?;
            return Ok(Some(emit_hw16(big, base | (crn << 8) | (rm << 4))));
        }
    }
    for &(name, sub) in COP_MEM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, Operand::Memory(mem)] = ops else {
                return Err(Error::Malformed("mep cop mem operand count"));
            };
            let crn = cop_op(module, o0)?;
            if mem.scale != 1 || mem.index.is_some() {
                return Err(Error::Unsupported("mep cop memory addressing mode"));
            }
            let base_reg = mem
                .base
                .as_ref()
                .ok_or(Error::Unsupported("mep cop missing base register"))?;
            let rm = parse_gpr(module.resolve(base_reg.name)?)?;
            let Some(disp_expr) = &mem.displacement else {
                return Ok(Some(emit_hw16(big, 0x3008 | sub | (crn << 8) | (rm << 4))));
            };
            let (val, reloc) = eval_expr(module, disp_expr)?;
            if !reloc.is_reloc16() && val == 0 {
                return Ok(Some(emit_hw16(big, 0x3008 | sub | (crn << 8) | (rm << 4))));
            }
            let hw1 = s16_bits(val, reloc)?;
            return Ok(Some(emit_hw32(
                big,
                0xF00C | sub | (crn << 8) | (rm << 4),
                hw1,
            )));
        }
    }
    for &(name, hw1_base, align) in COP_AUTO_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, Operand::Memory(mem), o2] = ops else {
                return Err(Error::Malformed("mep cop auto-inc operand count"));
            };
            let crn = cop_op(module, o0)?;
            let rm = postinc_gpr(module, mem)?;
            let s8 = plain_imm(module, o2)?;
            if !(-128..=127).contains(&s8) || (s8 & (align - 1)) != 0 {
                return Err(Error::ValueOutOfRange("mep cop auto-inc step"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
            let step = (s8 & 0xFF) as u16;
            return Ok(Some(emit_hw32(
                big,
                0xF005 | (crn << 8) | (rm << 4),
                hw1_base | step,
            )));
        }
    }
    Ok(None)
}

fn encode_disp24_hw(base: u16, hw: i128, big: bool) -> Vec<u8> {
    #[expect(clippy::cast_sign_loss, reason = "masked to 7 bits")]
    let lo = ((hw & 0x7F) as u16) << 4;
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    let hi = ((hw >> 7) & 0xFFFF) as u16;
    emit_hw32(big, base | lo, hi)
}

fn encode_fixed_br17(hw0: u16, disp: i128, big: bool) -> Result<Vec<u8>> {
    // A decoded branch has no fixup for the assembler's placeholder jump.
    if disp & 1 != 0 {
        return Err(Error::ValueOutOfRange("mep disp17"));
    }
    Ok(emit_hw32(big, hw0, disp17_hw_bits(disp >> 1)?))
}

fn encode_relaxable_br17(hw0: u16, invert_mask: u16, hw: i128, big: bool) -> Vec<u8> {
    if (-32_767..=32_768).contains(&hw) {
        #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
        let hw1 = (hw & 0xFFFF) as u16;
        return emit_hw32(big, hw0, hw1);
    }
    let mut out = emit_hw32(big, hw0 ^ invert_mask, 0x0004);
    out.extend_from_slice(&emit_hw32(big, 0xD808, 0x0000));
    out
}

fn disp17_hw_bits(hw: i128) -> Result<u16> {
    if !(-32_768..=32_767).contains(&hw) {
        return Err(Error::ValueOutOfRange("mep disp17"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    Ok((hw & 0xFFFF) as u16)
}

pub(crate) fn decode(module: &mut AsmModule, bytes: &[u8]) -> Result<Option<(Instruction, usize)>> {
    let Some((&b0, rest)) = bytes.split_first() else {
        return Ok(None);
    };
    let Some(&b1) = rest.first() else {
        let ops = vec![Operand::Immediate(Expr::Integer(i128::from(b0)))];
        let insn = make_insn(module, u32::from(b0), "insn8", ops, vec![b0], false)?;
        return Ok(Some((insn, 1)));
    };
    let big = is_big_endian(module);
    let hw0 = read_hw16(big, b0, b1);

    if hw0 >= 0xC000 {
        if let Some(&[_, _, b2, b3, ..]) = bytes.get(..) {
            let hw1 = read_hw16(big, b2, b3);
            let raw = vec![b0, b1, b2, b3];
            let insn = decode_hw32(module, hw0, hw1, raw)?;
            return Ok(Some((insn, 4)));
        }
        return Ok(Some((fallback_insn16(module, hw0, vec![b0, b1])?, 2)));
    }

    let insn = decode_hw16(module, hw0, vec![b0, b1])?;
    Ok(Some((insn, 2)))
}

fn decode_hw16(module: &mut AsmModule, hw0: u16, raw: Vec<u8>) -> Result<Instruction> {
    let op = u32::from(hw0);
    let rn = (hw0 >> 8) & 0xF;
    let rm = (hw0 >> 4) & 0xF;
    match hw0 >> 12 {
        0x0 => decode_grp0(module, hw0, rn, rm, raw),
        0x1 => decode_grp1(module, hw0, rn, rm, raw),
        0x2 => decode_grp2(module, hw0, rn, rm, raw),
        0x3 => decode_grp3(module, hw0, rn, rm, raw),
        0x4 => decode_grp4(module, hw0, raw),
        0x5 => {
            let s8 = i128::from(((hw0 & 0xFF) as u8).cast_signed());
            let ops = vec![
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(s8)),
            ];
            make_insn(module, op, "mov", ops, raw, true)
        }
        0x6 => decode_grp6(module, hw0, rn, raw),
        0x7 => decode_grp7(module, hw0, rn, rm, raw),
        0x8 => decode_grp8(module, hw0, raw),
        0x9 => {
            let rd = hw0 & 0xF;
            let ops = vec![
                make_gpr_op(module, rd)?,
                make_gpr_op(module, rn)?,
                make_gpr_op(module, rm)?,
            ];
            make_insn(module, op, "add3", ops, raw, true)
        }
        0xA => {
            let disp8 = i128::from(((hw0 & 0xFE) as u8).cast_signed());
            let name = if (hw0 & 1) == 0 { "beqz" } else { "bnez" };
            let ops = vec![
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(disp8)),
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        _ => {
            let raw12 = i128::from(hw0 & 0xFFE);
            let disp12 = if raw12 >= 2048 { raw12 - 4096 } else { raw12 };
            let name = if (hw0 & 1) == 0 { "bra" } else { "bsr" };
            let ops = vec![Operand::Immediate(Expr::Integer(disp12))];
            make_insn(module, op, name, ops, raw, true)
        }
    }
}

fn decode_grp0(
    module: &mut AsmModule,
    hw0: u16,
    rn: u16,
    rm: u16,
    raw: Vec<u8>,
) -> Result<Instruction> {
    if hw0 == 0x0000 {
        return make_insn(module, 0, "nop", Vec::new(), raw, true);
    }
    let op = u32::from(hw0);
    let low = hw0 & 0xF;
    match low {
        0x0 | 0x1 | 0x4 => {
            let name = match low {
                0x0 => "mov",
                0x1 => "neg",
                _ => "sub",
            };
            let ops = vec![make_gpr_op(module, rn)?, make_gpr_op(module, rm)?];
            make_insn(module, op, name, ops, raw, true)
        }
        0x2 | 0x3 | 0x5 | 0x7 => {
            let name = match low {
                0x2 => "slt3",
                0x3 => "sltu3",
                0x5 => "sbvck3",
                _ => "advck3",
            };
            let ops = vec![
                make_gpr_op(module, 0)?,
                make_gpr_op(module, rn)?,
                make_gpr_op(module, rm)?,
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        0x8..=0xF => {
            let name = mem_name(low);
            let ops = vec![
                make_gpr_op(module, rn)?,
                make_indirect_mem(module, rm, None)?,
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        _ => fallback_insn16(module, hw0, raw),
    }
}

fn decode_grp1(
    module: &mut AsmModule,
    hw0: u16,
    rn: u16,
    rm: u16,
    raw: Vec<u8>,
) -> Result<Instruction> {
    let op = u32::from(hw0);
    let low = hw0 & 0xF;
    match low {
        0x0..=0x9 => {
            let name = match low {
                0x0 => "or",
                0x1 => "and",
                0x2 => "xor",
                0x3 => "nor",
                0x4 => "mul",
                0x5 => "mulu",
                0x6 => "mulr",
                0x7 => "mulru",
                0x8 => "div",
                _ => "divu",
            };
            let ops = vec![make_gpr_op(module, rn)?, make_gpr_op(module, rm)?];
            make_insn(module, op, name, ops, raw, true)
        }
        0xC if (hw0 & 0x0C00) == 0 => {
            let u2 = i128::from((hw0 >> 8) & 0x3);
            let ops = vec![make_indirect_mem(module, rm, Some(Expr::Integer(u2)))?];
            make_insn(module, op, "ssarb", ops, raw, true)
        }
        0xD => {
            let name = match rm {
                0x0 => "extb",
                0x2 => "exth",
                0x8 => "extub",
                0xA => "extuh",
                _ => return fallback_insn16(module, hw0, raw),
            };
            let ops = vec![make_gpr_op(module, rn)?];
            make_insn(module, op, name, ops, raw, true)
        }
        0xE if rn == 0 => {
            let ops = vec![make_gpr_op(module, rm)?];
            make_insn(module, op, "jmp", ops, raw, true)
        }
        0xF if rn == 0 || rn == 8 => {
            let name = if rn == 0 { "jsr" } else { "jsrv" };
            let ops = vec![make_gpr_op(module, rm)?];
            make_insn(module, op, name, ops, raw, true)
        }
        _ => fallback_insn16(module, hw0, raw),
    }
}

fn decode_grp2(
    module: &mut AsmModule,
    hw0: u16,
    rn: u16,
    rm: u16,
    raw: Vec<u8>,
) -> Result<Instruction> {
    let op = u32::from(hw0);
    let low = hw0 & 0xF;
    match low {
        0x0..=0x2 if (hw0 & 0x0800) == 0 => {
            let name = match low {
                0x0 => "bsetm",
                0x1 => "bclrm",
                _ => "bnotm",
            };
            let u3 = i128::from((hw0 >> 8) & 0x7);
            let ops = vec![
                make_indirect_mem(module, rm, None)?,
                Operand::Immediate(Expr::Integer(u3)),
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        0x3 if (hw0 & 0x0800) == 0 => {
            let u3 = i128::from((hw0 >> 8) & 0x7);
            let ops = vec![
                make_gpr_op(module, 0)?,
                make_indirect_mem(module, rm, None)?,
                Operand::Immediate(Expr::Integer(u3)),
            ];
            make_insn(module, op, "btstm", ops, raw, true)
        }
        0x4 => {
            let ops = vec![
                make_gpr_op(module, rn)?,
                make_indirect_mem(module, rm, None)?,
            ];
            make_insn(module, op, "tas", ops, raw, true)
        }
        0x6 | 0x7 => {
            let name = if low == 0x6 { "sl1ad3" } else { "sl2ad3" };
            let ops = vec![
                make_gpr_op(module, 0)?,
                make_gpr_op(module, rn)?,
                make_gpr_op(module, rm)?,
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        0xC..=0xF => {
            let name = match low {
                0xC => "srl",
                0xD => "sra",
                0xE => "sll",
                _ => "fsft",
            };
            let ops = vec![make_gpr_op(module, rn)?, make_gpr_op(module, rm)?];
            make_insn(module, op, name, ops, raw, true)
        }
        _ => fallback_insn16(module, hw0, raw),
    }
}

fn decode_grp3(
    module: &mut AsmModule,
    hw0: u16,
    crn: u16,
    rm: u16,
    raw: Vec<u8>,
) -> Result<Instruction> {
    let op = u32::from(hw0);
    let low = hw0 & 0xF;
    match low {
        0x0..=0x3 => {
            let name = match low {
                0x0 => "swcpi",
                0x1 => "lwcpi",
                0x2 => "smcpi",
                _ => "lmcpi",
            };
            let ops = vec![make_cop_op(module, crn)?, make_postinc_mem(module, rm)?];
            make_insn(module, op, name, ops, raw, true)
        }
        0x8..=0xB => {
            let name = match low {
                0x8 => "swcp",
                0x9 => "lwcp",
                0xA => "smcp",
                _ => "lmcp",
            };
            let ops = vec![
                make_cop_op(module, crn)?,
                make_indirect_mem(module, rm, None)?,
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        _ => fallback_insn16(module, hw0, raw),
    }
}

fn decode_grp4(module: &mut AsmModule, hw0: u16, raw: Vec<u8>) -> Result<Instruction> {
    let op = u32::from(hw0);
    if (hw0 & 0x0080) == 0 {
        let rn = (hw0 >> 8) & 0xF;
        let u7a4 = i128::from(hw0 & 0x7C);
        return match hw0 & 0x3 {
            0x0 => {
                let ops = vec![
                    make_gpr_op(module, rn)?,
                    make_gpr_op(module, 15)?,
                    Operand::Immediate(Expr::Integer(u7a4)),
                ];
                make_insn(module, op, "add3", ops, raw, true)
            }
            0x2 if u7a4 != 0 => {
                let ops = vec![
                    make_gpr_op(module, rn)?,
                    make_indirect_mem(module, 15, Some(Expr::Integer(u7a4)))?,
                ];
                make_insn(module, op, "sw", ops, raw, true)
            }
            0x3 if u7a4 != 0 => {
                let ops = vec![
                    make_gpr_op(module, rn)?,
                    make_indirect_mem(module, 15, Some(Expr::Integer(u7a4)))?,
                ];
                make_insn(module, op, "lw", ops, raw, true)
            }
            _ => fallback_insn16(module, hw0, raw),
        };
    }

    let rn3 = (hw0 >> 8) & 0x7;
    if (hw0 & 0x0800) != 0 {
        let u7 = i128::from(hw0 & 0x7F);
        if u7 == 0 {
            return fallback_insn16(module, hw0, raw);
        }
        let ops = vec![
            make_gpr_op(module, rn3)?,
            make_indirect_mem(module, 13, Some(Expr::Integer(u7)))?,
        ];
        return make_insn(module, op, "lbu", ops, raw, true);
    }

    let u7a4 = i128::from(hw0 & 0x7C);
    match hw0 & 0x3 {
        0x2 if u7a4 != 0 => {
            let ops = vec![
                make_gpr_op(module, rn3)?,
                make_indirect_mem(module, 13, Some(Expr::Integer(u7a4)))?,
            ];
            make_insn(module, op, "sw", ops, raw, true)
        }
        0x3 if u7a4 != 0 => {
            let ops = vec![
                make_gpr_op(module, rn3)?,
                make_indirect_mem(module, 13, Some(Expr::Integer(u7a4)))?,
            ];
            make_insn(module, op, "lw", ops, raw, true)
        }
        _ => fallback_insn16(module, hw0, raw),
    }
}

fn decode_grp6(module: &mut AsmModule, hw0: u16, rn: u16, raw: Vec<u8>) -> Result<Instruction> {
    let op = u32::from(hw0);
    if hw0.trailing_zeros() >= 2 {
        let raw6 = i128::from((hw0 >> 2) & 0x3F);
        let s6 = if raw6 >= 32 { raw6 - 64 } else { raw6 };
        let ops = vec![
            make_gpr_op(module, rn)?,
            Operand::Immediate(Expr::Integer(s6)),
        ];
        return make_insn(module, op, "add", ops, raw, true);
    }
    let u5 = i128::from((hw0 >> 3) & 0x1F);
    match hw0 & 0x7 {
        0x1 => {
            let ops = vec![
                make_gpr_op(module, 0)?,
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(u5)),
            ];
            make_insn(module, op, "slt3", ops, raw, true)
        }
        0x2 => {
            let ops = vec![
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(u5)),
            ];
            make_insn(module, op, "srl", ops, raw, true)
        }
        0x3 => {
            let ops = vec![
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(u5)),
            ];
            make_insn(module, op, "sra", ops, raw, true)
        }
        0x5 => {
            let ops = vec![
                make_gpr_op(module, 0)?,
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(u5)),
            ];
            make_insn(module, op, "sltu3", ops, raw, true)
        }
        0x6 => {
            let ops = vec![
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(u5)),
            ];
            make_insn(module, op, "sll", ops, raw, true)
        }
        _ => {
            let ops = vec![
                make_gpr_op(module, 0)?,
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(u5)),
            ];
            make_insn(module, op, "sll3", ops, raw, true)
        }
    }
}

fn decode_grp7(
    module: &mut AsmModule,
    hw0: u16,
    rn: u16,
    rm: u16,
    raw: Vec<u8>,
) -> Result<Instruction> {
    let op = u32::from(hw0);
    for &(name, code) in FIXED_OPS {
        if hw0 == code {
            return make_insn(module, op, name, Vec::new(), raw, true);
        }
    }
    if (hw0 & 0xF) == 0x4 {
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(rn))),
            make_indirect_mem(module, rm, None)?,
        ];
        return make_insn(module, op, "cache", ops, raw, true);
    }
    if (hw0 & 0xFFCF) == 0x7006 {
        let u2 = i128::from((hw0 >> 4) & 0x3);
        let ops = vec![Operand::Immediate(Expr::Integer(u2))];
        return make_insn(module, op, "swi", ops, raw, true);
    }
    let low_ctrl = hw0 & 0xE;
    if low_ctrl == 0x8 || low_ctrl == 0xA {
        let name = if low_ctrl == 0x8 { "stc" } else { "ldc" };
        let cr5 = ((hw0 & 1) << 4) | rm;
        let ops = vec![make_gpr_op(module, rn)?, make_cr_op(module, cr5)?];
        return make_insn(module, op, name, ops, raw, true);
    }
    fallback_insn16(module, hw0, raw)
}

fn decode_grp8(module: &mut AsmModule, hw0: u16, raw: Vec<u8>) -> Result<Instruction> {
    let op = u32::from(hw0);
    let rn3 = (hw0 >> 8) & 0x7;
    let is_load = (hw0 & 0x0800) != 0;
    let is_half = (hw0 & 0x0080) != 0;
    if !is_half {
        let u7 = i128::from(hw0 & 0x7F);
        if u7 == 0 {
            return fallback_insn16(module, hw0, raw);
        }
        let name = if is_load { "lb" } else { "sb" };
        let ops = vec![
            make_gpr_op(module, rn3)?,
            make_indirect_mem(module, 13, Some(Expr::Integer(u7)))?,
        ];
        return make_insn(module, op, name, ops, raw, true);
    }
    let u7a2 = i128::from(hw0 & 0x7E);
    if u7a2 == 0 {
        return fallback_insn16(module, hw0, raw);
    }
    let name = match (is_load, hw0 & 1) {
        (false, 0) => "sh",
        (true, 0) => "lh",
        (true, _) => "lhu",
        (false, _) => return fallback_insn16(module, hw0, raw),
    };
    let ops = vec![
        make_gpr_op(module, rn3)?,
        make_indirect_mem(module, 13, Some(Expr::Integer(u7a2)))?,
    ];
    make_insn(module, op, name, ops, raw, true)
}

fn decode_hw32(module: &mut AsmModule, hw0: u16, hw1: u16, raw: Vec<u8>) -> Result<Instruction> {
    match hw0 >> 12 {
        0xC => decode_grp_c(module, hw0, hw1, raw),
        0xD => decode_grp_d(module, hw0, hw1, raw),
        0xE => decode_grp_e(module, hw0, hw1, raw),
        _ => decode_grp_f(module, hw0, hw1, raw),
    }
}

fn decode_grp_c(module: &mut AsmModule, hw0: u16, hw1: u16, raw: Vec<u8>) -> Result<Instruction> {
    let op = (u32::from(hw0) << 16) | u32::from(hw1);
    let rn = (hw0 >> 8) & 0xF;
    let rm = (hw0 >> 4) & 0xF;
    let s16 = i128::from(hw1.cast_signed());
    let u16_val = i128::from(hw1);
    let low = hw0 & 0xF;

    match low {
        0x0 => {
            if rm == 15 && (0..=124).contains(&s16) && s16.trailing_zeros() >= 2 {
                return fallback_insn32(module, hw0, hw1, raw);
            }
            let ops = vec![
                make_gpr_op(module, rn)?,
                make_gpr_op(module, rm)?,
                Operand::Immediate(Expr::Integer(s16)),
            ];
            make_insn(module, op, "add3", ops, raw, true)
        }
        0x1 => match rm {
            0x0 => {
                if (-128..=127).contains(&s16) {
                    return fallback_insn32(module, hw0, hw1, raw);
                }
                let ops = vec![
                    make_gpr_op(module, rn)?,
                    Operand::Immediate(Expr::Integer(s16)),
                ];
                make_insn(module, op, "mov", ops, raw, true)
            }
            0x1 => {
                let imm_expr = if rn < 8 {
                    let lo_sym = module.intern("lo")?;
                    Expr::reloc_modifier(lo_sym, Expr::Integer(u16_val))
                } else {
                    Expr::Integer(u16_val)
                };
                let ops = vec![make_gpr_op(module, rn)?, Operand::Immediate(imm_expr)];
                make_insn(module, op, "movu", ops, raw, true)
            }
            0x2 => {
                let ops = vec![
                    make_gpr_op(module, rn)?,
                    Operand::Immediate(Expr::Integer(u16_val)),
                ];
                make_insn(module, op, "movh", ops, raw, true)
            }
            _ => fallback_insn32(module, hw0, hw1, raw),
        },
        0x2 => {
            if rn == 0 && (0..=31).contains(&s16) {
                return fallback_insn32(module, hw0, hw1, raw);
            }
            let ops = vec![
                make_gpr_op(module, rn)?,
                make_gpr_op(module, rm)?,
                Operand::Immediate(Expr::Integer(s16)),
            ];
            make_insn(module, op, "slt3", ops, raw, true)
        }
        0x3 => {
            if rn == 0 && u16_val <= 31 {
                return fallback_insn32(module, hw0, hw1, raw);
            }
            let ops = vec![
                make_gpr_op(module, rn)?,
                make_gpr_op(module, rm)?,
                Operand::Immediate(Expr::Integer(u16_val)),
            ];
            make_insn(module, op, "sltu3", ops, raw, true)
        }
        0x4..=0x6 => {
            let name = match low {
                0x4 => "or3",
                0x5 => "and3",
                _ => "xor3",
            };
            let ops = vec![
                make_gpr_op(module, rn)?,
                make_gpr_op(module, rm)?,
                Operand::Immediate(Expr::Integer(u16_val)),
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        0x8..=0xF => {
            if s16 == 0 || try_short_sp_tp_mem(low, rn, rm, s16).is_some() {
                return fallback_insn32(module, hw0, hw1, raw);
            }
            let ops = vec![
                make_gpr_op(module, rn)?,
                make_indirect_mem(module, rm, Some(Expr::Integer(s16)))?,
            ];
            make_insn(module, op, mem_name(low), ops, raw, true)
        }
        _ => fallback_insn32(module, hw0, hw1, raw),
    }
}

fn decode_grp_d(module: &mut AsmModule, hw0: u16, hw1: u16, raw: Vec<u8>) -> Result<Instruction> {
    let op = (u32::from(hw0) << 16) | u32::from(hw1);
    if (hw0 & 0x0800) == 0 {
        let rn3 = (hw0 >> 8) & 0x7;
        let u24 = (i128::from(hw1) << 8) | i128::from(hw0 & 0xFF);
        let ops = vec![
            make_gpr_op(module, rn3)?,
            Operand::Immediate(Expr::Integer(u24)),
        ];
        return make_insn(module, op, "movu", ops, raw, true);
    }

    let low = hw0 & 0xF;
    match low {
        0x4..=0x7 if (hw0 & 0x0700) == 0 => {
            let name = match low {
                0x4 => "bcpeq",
                0x5 => "bcpne",
                0x6 => "bcpat",
                _ => "bcpaf",
            };
            let u4 = i128::from((hw0 >> 4) & 0xF);
            let disp17 = i128::from(hw1.cast_signed()) << 1;
            let ops = vec![
                Operand::Immediate(Expr::Integer(u4)),
                Operand::Immediate(Expr::Integer(disp17)),
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        0x8 => {
            let abs24 = (i128::from(hw1) << 8) | (i128::from((hw0 >> 4) & 0x7F) << 1);
            let ops = vec![Operand::Immediate(Expr::Integer(abs24))];
            make_insn(module, op, "jmp", ops, raw, true)
        }
        0x9 | 0xB => {
            let raw24 = (i128::from(hw1) << 8) | (i128::from((hw0 >> 4) & 0x7F) << 1);
            let disp24 = if raw24 >= 8_388_608 {
                raw24 - 16_777_216
            } else {
                raw24
            };
            if low == 0x9 && (-2048..=2046).contains(&disp24) {
                return fallback_insn32(module, hw0, hw1, raw);
            }
            let name = if low == 0x9 { "bsr" } else { "bsrv" };
            let ops = vec![Operand::Immediate(Expr::Integer(disp24))];
            make_insn(module, op, name, ops, raw, true)
        }
        _ => fallback_insn32(module, hw0, hw1, raw),
    }
}

fn decode_grp_e(module: &mut AsmModule, hw0: u16, hw1: u16, raw: Vec<u8>) -> Result<Instruction> {
    let op = (u32::from(hw0) << 16) | u32::from(hw1);
    let rn = (hw0 >> 8) & 0xF;
    let rm = (hw0 >> 4) & 0xF;

    if (hw0 & 0x2) != 0 {
        let name = if (hw0 & 1) == 0 { "sw" } else { "lw" };
        let abs24a4 = (i128::from(hw1) << 8) | i128::from(hw0 & 0xFC);
        let mem = Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(abs24a4)),
        });
        let ops = vec![make_gpr_op(module, rn)?, mem];
        return make_insn(module, op, name, ops, raw, true);
    }

    let disp17 = i128::from(hw1.cast_signed()) << 1;
    let low = hw0 & 0xF;
    match low {
        0x0 | 0x4 | 0x8 | 0xC => {
            let name = match low {
                0x0 => "beqi",
                0x4 => "bnei",
                0x8 => "bgei",
                _ => "blti",
            };
            let ops = vec![
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(i128::from(rm))),
                Operand::Immediate(Expr::Integer(disp17)),
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        0x1 | 0x5 => {
            let name = if low == 0x1 { "beq" } else { "bne" };
            let ops = vec![
                make_gpr_op(module, rn)?,
                make_gpr_op(module, rm)?,
                Operand::Immediate(Expr::Integer(disp17)),
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        0x9 if rm == 0 => {
            let ops = vec![
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(disp17)),
            ];
            make_insn(module, op, "repeat", ops, raw, true)
        }
        0x9 if hw0 == 0xE019 => {
            let ops = vec![Operand::Immediate(Expr::Integer(disp17))];
            make_insn(module, op, "erepeat", ops, raw, true)
        }
        _ => fallback_insn32(module, hw0, hw1, raw),
    }
}

fn decode_grp_f(module: &mut AsmModule, hw0: u16, hw1: u16, raw: Vec<u8>) -> Result<Instruction> {
    let op = (u32::from(hw0) << 16) | u32::from(hw1);
    let rn = (hw0 >> 8) & 0xF;
    let rm = (hw0 >> 4) & 0xF;
    let low = hw0 & 0xF;

    match low {
        0x1 => {
            for &(name, code) in DSP_RR_OPS {
                if hw1 == code {
                    let ops = vec![make_gpr_op(module, rn)?, make_gpr_op(module, rm)?];
                    return make_insn(module, op, name, ops, raw, true);
                }
            }
            if rm == 0 && ((hw1 & 0xFF07) == 0x1000 || (hw1 & 0xFF07) == 0x1001) {
                let name = if (hw1 & 1) == 0 { "clip" } else { "clipu" };
                let u5 = i128::from((hw1 >> 3) & 0x1F);
                let ops = vec![
                    make_gpr_op(module, rn)?,
                    Operand::Immediate(Expr::Integer(u5)),
                ];
                return make_insn(module, op, name, ops, raw, true);
            }
            fallback_insn32(module, hw0, hw1, raw)
        }
        0x4 if rm == 0 || rm == 1 => {
            let name = if rm == 0 { "stcb" } else { "ldcb" };
            let ops = vec![
                make_gpr_op(module, rn)?,
                Operand::Immediate(Expr::Integer(i128::from(hw1))),
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        0x5 => {
            let base = hw1 & 0xFF00;
            let s8 = i128::from(((hw1 & 0xFF) as u8).cast_signed());
            for &(name, hw1_base, align) in COP_AUTO_OPS {
                if base == hw1_base && (s8 & (align - 1)) == 0 {
                    let ops = vec![
                        make_cop_op(module, rn)?,
                        make_postinc_mem(module, rm)?,
                        Operand::Immediate(Expr::Integer(s8)),
                    ];
                    return make_insn(module, op, name, ops, raw, true);
                }
            }
            fallback_insn32(module, hw0, hw1, raw)
        }
        0xC..=0xF if hw1 != 0 => {
            let name = match low {
                0xC => "swcp",
                0xD => "lwcp",
                0xE => "smcp",
                _ => "lmcp",
            };
            let s16 = i128::from(hw1.cast_signed());
            let ops = vec![
                make_cop_op(module, rn)?,
                make_indirect_mem(module, rm, Some(Expr::Integer(s16)))?,
            ];
            make_insn(module, op, name, ops, raw, true)
        }
        _ => fallback_insn32(module, hw0, hw1, raw),
    }
}

const fn mem_name(low: u16) -> &'static str {
    match low {
        0x8 => "sb",
        0x9 => "sh",
        0xA => "sw",
        0xB => "lbu",
        0xC => "lb",
        0xD => "lh",
        0xE => "lw",
        _ => "lhu",
    }
}

fn fallback_insn16(module: &mut AsmModule, hw0: u16, raw: Vec<u8>) -> Result<Instruction> {
    let ops = vec![Operand::Immediate(Expr::Integer(i128::from(hw0)))];
    make_insn(module, u32::from(hw0), "insn16", ops, raw, false)
}

fn fallback_insn32(
    module: &mut AsmModule,
    hw0: u16,
    hw1: u16,
    raw: Vec<u8>,
) -> Result<Instruction> {
    let word = (u32::from(hw0) << 16) | u32::from(hw1);
    let ops = vec![Operand::Immediate(Expr::Integer(i128::from(word)))];
    make_insn(module, word, "insn32", ops, raw, false)
}

fn make_insn(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
    raw: Vec<u8>,
    canonical: bool,
) -> Result<Instruction> {
    let mut insn = Instruction::new(opcode, module.intern(mnemonic)?);
    insn.operands = operands;
    insn.encoding = Some(InstructionEncoding {
        bytes: raw,
        canonical,
    });
    Ok(insn)
}

fn make_gpr_op(module: &mut AsmModule, reg: u16) -> Result<Operand> {
    Ok(Operand::Register(make_gpr(module, reg)?))
}

fn make_gpr(module: &mut AsmModule, reg: u16) -> Result<Register> {
    let name = GPR_NAMES.get(usize::from(reg)).copied().unwrap_or("$0");
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(reg),
    })
}

fn make_cop_op(module: &mut AsmModule, reg: u16) -> Result<Operand> {
    let name = COP_NAMES.get(usize::from(reg)).copied().unwrap_or("$c0");
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(reg),
    }))
}

fn make_cr_op(module: &mut AsmModule, cr5: u16) -> Result<Operand> {
    if let Some(Some(name)) = CR_NAMES.get(usize::from(cr5)) {
        return Ok(Operand::Register(Register {
            name: module.intern(name)?,
            class: None,
            index: Some(cr5),
        }));
    }
    Ok(Operand::Immediate(Expr::Integer(i128::from(cr5))))
}

fn make_indirect_mem(
    module: &mut AsmModule,
    rm: u16,
    displacement: Option<Expr>,
) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(make_gpr(module, rm)?),
        index: None,
        scale: 1,
        displacement,
    }))
}

fn make_postinc_mem(module: &mut AsmModule, rm: u16) -> Result<Operand> {
    Ok(Operand::Memory(MemoryOperand {
        base: Some(make_gpr(module, rm)?),
        index: None,
        scale: 2,
        displacement: None,
    }))
}

fn parse_reloc_mod(module: &AsmModule, modifier: stratum_asm::Symbol) -> Result<RelocMod> {
    let name = module.resolve(modifier)?;
    if name.eq_ignore_ascii_case("hi") {
        Ok(RelocMod::Hi)
    } else if name.eq_ignore_ascii_case("uhi") {
        Ok(RelocMod::Uhi)
    } else if name.eq_ignore_ascii_case("lo") {
        Ok(RelocMod::Lo)
    } else if name.eq_ignore_ascii_case("sdaoff") {
        Ok(RelocMod::SdaOff)
    } else if name.eq_ignore_ascii_case("tpoff") {
        Ok(RelocMod::TpOff)
    } else {
        Err(Error::Unsupported("mep relocation modifier"))
    }
}

fn eval_expr(module: &AsmModule, expr: &Expr) -> Result<(i128, RelocMod)> {
    match expr {
        Expr::Integer(v) => Ok((*v, RelocMod::None)),
        Expr::RelocModifier { modifier, expr } => {
            let Expr::Integer(v) = expr.as_ref() else {
                return Err(Error::Unsupported("mep non-constant modifier expression"));
            };
            let reloc = parse_reloc_mod(module, *modifier)?;
            let val = match reloc {
                RelocMod::Hi => ((*v + 0x8000) >> 16) & 0xFFFF,
                RelocMod::Uhi => (*v >> 16) & 0xFFFF,
                RelocMod::Lo => *v & 0xFFFF,
                RelocMod::SdaOff | RelocMod::TpOff | RelocMod::None => *v,
            };
            Ok((val, reloc))
        }
        _ => Err(Error::Unsupported("mep non-constant expression")),
    }
}

fn expr_op(module: &AsmModule, op: &Operand) -> Result<(i128, RelocMod)> {
    match op {
        Operand::Immediate(expr) | Operand::Expression(expr) => eval_expr(module, expr),
        _ => Err(Error::Unsupported("mep immediate expected")),
    }
}

fn single_expr(module: &AsmModule, ops: &[Operand]) -> Result<(i128, RelocMod)> {
    let [o0] = ops else {
        return Err(Error::Malformed("mep immediate operand count"));
    };
    expr_op(module, o0)
}

fn plain_imm(module: &AsmModule, op: &Operand) -> Result<i128> {
    let (val, reloc) = expr_op(module, op)?;
    if reloc != RelocMod::None {
        return Err(Error::Unsupported("mep relocation modifier not valid here"));
    }
    Ok(val)
}

fn single_plain_imm(module: &AsmModule, ops: &[Operand]) -> Result<i128> {
    let [o0] = ops else {
        return Err(Error::Malformed("mep immediate operand count"));
    };
    plain_imm(module, o0)
}

fn s16_bits(val: i128, reloc: RelocMod) -> Result<u16> {
    if reloc.is_masked_u16() {
        #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
        return Ok((val & 0xFFFF) as u16);
    }
    if !(-32_768..=32_767).contains(&val) {
        return Err(Error::ValueOutOfRange("mep s16"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to 16 bits")]
    Ok((val & 0xFFFF) as u16)
}

fn u16_bits(val: i128) -> Result<u16> {
    u16::try_from(val).map_err(|_| Error::ValueOutOfRange("mep u16"))
}

fn u16_range(val: i128, min: i128, max: i128, label: &'static str) -> Result<u16> {
    if val < min || val > max {
        return Err(Error::ValueOutOfRange(label));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "range validated by caller"
    )]
    Ok(val as u16)
}

fn gpr_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("mep register expected"));
    };
    parse_gpr(module.resolve(reg.name)?)
}

fn parse_gpr(name: &str) -> Result<u16> {
    if name.eq_ignore_ascii_case("$fp") {
        return Ok(8);
    }
    if name.eq_ignore_ascii_case("$tp") {
        return Ok(13);
    }
    if name.eq_ignore_ascii_case("$gp") {
        return Ok(14);
    }
    if name.eq_ignore_ascii_case("$sp") {
        return Ok(15);
    }
    if let Some(digits) = name.strip_prefix('$')
        && let Ok(idx) = digits.parse::<u16>()
        && idx < 16
    {
        return Ok(idx);
    }
    Err(Error::Unsupported("mep general register"))
}

fn cop_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("mep coprocessor register expected"));
    };
    let name = module.resolve(reg.name)?;
    if let Some(digits) = name.strip_prefix("$c").or_else(|| name.strip_prefix("$C"))
        && let Ok(idx) = digits.parse::<u16>()
        && idx < 16
    {
        return Ok(idx);
    }
    Err(Error::Unsupported("mep coprocessor register"))
}

fn ctrl_reg_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    match op {
        Operand::Register(reg) => {
            let name = module.resolve(reg.name)?;
            for (idx, entry) in CR_NAMES.iter().enumerate() {
                if let Some(cr_name) = entry
                    && name.eq_ignore_ascii_case(cr_name)
                {
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "CR_NAMES has 32 entries"
                    )]
                    return Ok(idx as u16);
                }
            }
            Err(Error::Unsupported("mep control register"))
        }
        Operand::Immediate(_) | Operand::Expression(_) => {
            u16_range(plain_imm(module, op)?, 0, 31, "mep control register index")
        }
        _ => Err(Error::Unsupported("mep control register expected")),
    }
}

fn indirect_gpr(module: &AsmModule, mem: &MemoryOperand) -> Result<u16> {
    if mem.scale != 1 || mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Unsupported("mep indirect register required"));
    }
    let base = mem
        .base
        .as_ref()
        .ok_or(Error::Unsupported("mep missing base register"))?;
    parse_gpr(module.resolve(base.name)?)
}

fn postinc_gpr(module: &AsmModule, mem: &MemoryOperand) -> Result<u16> {
    if mem.scale != 2 || mem.index.is_some() || mem.displacement.is_some() {
        return Err(Error::Unsupported("mep post-increment register required"));
    }
    let base = mem
        .base
        .as_ref()
        .ok_or(Error::Unsupported("mep missing base register"))?;
    parse_gpr(module.resolve(base.name)?)
}

fn ssarb_mem(module: &AsmModule, mem: &MemoryOperand) -> Result<(u16, u16)> {
    if mem.scale != 1 || mem.index.is_some() {
        return Err(Error::Unsupported("mep ssarb addressing mode"));
    }
    let base = mem
        .base
        .as_ref()
        .ok_or(Error::Unsupported("mep ssarb missing base register"))?;
    let rm = parse_gpr(module.resolve(base.name)?)?;
    let disp_expr = mem
        .displacement
        .as_ref()
        .ok_or(Error::Unsupported("mep ssarb missing displacement"))?;
    let (val, reloc) = eval_expr(module, disp_expr)?;
    if reloc != RelocMod::None {
        return Err(Error::Unsupported("mep ssarb relocation modifier"));
    }
    let u2 = u16_range(val, 0, 3, "mep ssarb u2")?;
    Ok((rm, u2))
}

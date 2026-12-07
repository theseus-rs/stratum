use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Error, Expr, MemoryOperand, Operand, Register, Result};

pub const NOP_SUB15: u16 = 0x5E00;

/// Execution unit affinity of a D10V 15-bit short sub-instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Either MU or IU (left-default standalone).
    Either,
    /// Memory unit only (left slot).
    Mu,
    /// Integer / DSP unit only (right slot).
    Iu,
}

const REG_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];

const CR_NAMES: [&str; 16] = [
    "cr0", "cr1", "cr2", "cr3", "cr4", "cr5", "cr6", "cr7", "cr8", "cr9", "cr10", "cr11", "cr12",
    "cr13", "cr14", "cr15",
];

const FIXED_EITHER: &[(&str, u16)] = &[
    ("nop", 0x5E00),
    ("dbt", 0x5F20),
    ("rte", 0x5F40),
    ("rtd", 0x5F60),
    ("wait", 0x5F80),
    ("sleep", 0x5FC0),
    ("stop", 0x5FE0),
    ("exefaf", 0x4E00),
    ("exefat", 0x4E02),
    ("exef0f", 0x4E04),
    ("exetaf", 0x4E20),
    ("exetat", 0x4E22),
    ("exef0t", 0x4E24),
    ("exef1f", 0x4E40),
    ("exef1t", 0x4E42),
];

const RR_EITHER: &[(&str, u16)] = &[
    ("sub", 0x0000),
    ("add", 0x0200),
    ("cmpeq", 0x0400),
    ("cmp", 0x0600),
    ("or", 0x0800),
    ("xor", 0x0A00),
    ("and", 0x0C00),
    ("mv", 0x4000),
    ("mvf0f", 0x4400),
    ("mvf0t", 0x4401),
    ("cmpu", 0x4600),
];

const RR_IU: &[(&str, u16)] = &[
    ("srl", 0x2000),
    ("sll", 0x2200),
    ("sra", 0x2400),
    ("max", 0x2600),
    ("min", 0x2601),
    ("mul", 0x2E00),
    ("mvb", 0x5400),
    ("mvub", 0x5401),
];

const R_U4_IU: &[(&str, u16)] = &[
    ("bseti", 0x0801),
    ("bnoti", 0x0A01),
    ("bclri", 0x0C01),
    ("btsti", 0x0E01),
    ("srli", 0x2001),
    ("slli", 0x2201),
    ("srai", 0x2401),
];

const MAC_IU: &[(&str, u16)] = &[
    ("msbsu", 0x1800),
    ("macsu", 0x1A00),
    ("mulxsu", 0x1C00),
    ("msb", 0x2800),
    ("mac", 0x2A00),
    ("mulx", 0x2C00),
    ("msbu", 0x3800),
    ("macu", 0x3A00),
    ("mulxu", 0x3C00),
];

const ACC_ACC_IU: &[(&str, u16)] = &[
    ("sub", 0x1003),
    ("add", 0x1203),
    ("sadd", 0x1223),
    ("cmpeq", 0x1403),
    ("cmp", 0x1603),
    ("max", 0x3602),
    ("min", 0x3603),
    ("mvac", 0x3E03),
];

const ACC_EVEN_REG_IU: &[(&str, u16)] = &[("add", 0x1201), ("max", 0x3600), ("min", 0x3601)];

const EVEN_RR_IU: &[(&str, u16)] = &[("sub2w", 0x1000), ("add2w", 0x1200), ("mv2w", 0x5000)];

const ONE_REG_EITHER: &[(&str, u16)] = &[
    ("not", 0x4603),
    ("neg", 0x4605),
    ("abs", 0x4607),
    ("setf0f", 0x4611),
    ("setf0t", 0x4613),
];

const ONE_REG_IU: &[(&str, u16)] = &[("srx", 0x4609), ("slx", 0x460B)];

const ONE_ACC_IU: &[(&str, u16)] = &[("clrac", 0x5601), ("neg", 0x5605), ("abs", 0x5607)];

const BRANCH_S: &[(&str, u16)] = &[
    ("bra.s", 0x4800),
    ("bl.s", 0x4900),
    ("brf0f.s", 0x4A00),
    ("brf0t.s", 0x4B00),
];

const ACC_SHIFT_REG: &[(&str, u16)] = &[
    ("srl", 0x3000),
    ("sll", 0x3200),
    ("slae", 0x3220),
    ("sra", 0x3400),
];

const ACC_SHIFT_IMM: &[(&str, u16)] = &[("srli", 0x3001), ("slli", 0x3201), ("srai", 0x3401)];

const MVFAC_OPS: &[(&str, u16, bool)] = &[
    ("mvfachi", 0x1E00, false),
    ("mvfaclo", 0x1E02, false),
    ("mvfacg", 0x1E04, false),
    ("mv2wfac", 0x3E00, true),
    ("sachi", 0x4209, false),
    ("sac", 0x5209, true),
];

const MVTAC_OPS: &[(&str, u16, bool)] = &[
    ("mvtachi", 0x1E01, false),
    ("mvtaclo", 0x1E21, false),
    ("mvtacg", 0x1E41, false),
    ("mv2wtac", 0x3E01, true),
];

const MU_MEM_OPS: &[(&str, bool, bool, bool, [u16; 3])] = &[
    ("ld", false, false, true, [0x6000, 0x6001, 0x6401]),
    ("ld2w", false, true, true, [0x6200, 0x6201, 0x6601]),
    ("ldb", false, false, false, [0x7000, 0, 0]),
    ("ldub", false, false, false, [0x7200, 0, 0]),
    ("st", true, false, true, [0x6800, 0x6801, 0x6C01]),
    ("st2w", true, true, true, [0x6A00, 0x6A01, 0x6E01]),
    ("stb", true, false, false, [0x7800, 0, 0]),
];

const CR_ALIASES: &[(&str, u16)] = &[
    ("psw", 0),
    ("bpsw", 1),
    ("pc", 2),
    ("bpc", 3),
    ("rpt_c", 7),
    ("rpt_s", 8),
    ("rpt_e", 9),
    ("mod_s", 10),
    ("mod_e", 11),
    ("iba", 14),
];

/// Encodes a single D10V short 15-bit sub-instruction and returns `(sub15, unit)`.
pub(crate) fn encode_short(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<(u16, Unit)>> {
    for &(name, code) in FIXED_EITHER {
        if mnemonic.eq_ignore_ascii_case(name) {
            if !ops.is_empty() {
                return Err(Error::Malformed("d10v fixed-op operand count"));
            }
            return Ok(Some((code, Unit::Either)));
        }
    }
    if let Some(res) = encode_short_mu(module, mnemonic, ops)? {
        return Ok(Some(res));
    }
    if let Some(res) = encode_short_either(module, mnemonic, ops)? {
        return Ok(Some(res));
    }
    encode_short_iu(module, mnemonic, ops)
}

fn encode_short_mu(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<(u16, Unit)>> {
    let mut matched = None;
    for &(name, is_store, even_reg, allow_inc_dec, bases) in MU_MEM_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            matched = Some((is_store, even_reg, allow_inc_dec, bases));
            break;
        }
    }
    let Some((is_store, even_reg, allow_inc_dec, bases)) = matched else {
        return Ok(None);
    };
    let [Operand::Register(reg), Operand::Memory(mem)] = ops else {
        return Ok(None);
    };
    if mem.displacement.is_some() || mem.index.is_some() {
        return Ok(None);
    }
    let Some(base_reg) = &mem.base else {
        return Ok(None);
    };
    let r = parse_gpr(module.resolve(reg.name)?)?;
    if even_reg && (r & 1) != 0 {
        return Err(Error::Unsupported("d10v even register required"));
    }
    let rb = parse_gpr(module.resolve(base_reg.name)?)?;
    let base = match mem.scale {
        1 => bases[0],
        2 if allow_inc_dec => bases[1],
        3 if allow_inc_dec => {
            if rb == 15 {
                return Err(Error::Unsupported("d10v @r15- is forbidden"));
            }
            bases[2]
        }
        4 if allow_inc_dec && is_store => {
            if rb != 15 {
                return Err(Error::Unsupported("d10v pre-decrement requires sp"));
            }
            bases[2]
        }
        _ => return Err(Error::Unsupported("d10v short memory mode")),
    };
    Ok(Some((base | (r << 5) | (rb << 1), Unit::Mu)))
}

fn encode_short_either(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<(u16, Unit)>> {
    for &(name, base) in BRANCH_S {
        if mnemonic.eq_ignore_ascii_case(name) {
            let disp = single_imm(ops)?;
            if !(-128..=127).contains(&disp) {
                return Err(Error::ValueOutOfRange("d10v short branch"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 8 bits")]
            return Ok(Some((base | ((disp & 0xFF) as u16), Unit::Either)));
        }
    }
    if mnemonic.eq_ignore_ascii_case("jmp") || mnemonic.eq_ignore_ascii_case("jl") {
        let [o0] = ops else {
            return Err(Error::Malformed("d10v jmp/jl operand count"));
        };
        let base = if mnemonic.eq_ignore_ascii_case("jmp") {
            0x4C00
        } else {
            0x4D00
        };
        return Ok(Some((base | (gpr_op(module, o0)? << 1), Unit::Either)));
    }
    if mnemonic.eq_ignore_ascii_case("trap") {
        let u4 = u16_range(single_imm(ops)?, 0, 15, "d10v trap")?;
        return Ok(Some((0x5F00 | (u4 << 1), Unit::Either)));
    }
    if mnemonic.eq_ignore_ascii_case("cpfg") {
        let [Operand::Register(dst), Operand::Register(src)] = ops else {
            return Err(Error::Malformed("d10v cpfg operand count"));
        };
        let d = parse_flag(module.resolve(dst.name)?, false)?;
        let s = parse_flag(module.resolve(src.name)?, true)?;
        return Ok(Some((0x4E09 | (d << 5) | (s << 1), Unit::Either)));
    }
    if mnemonic.eq_ignore_ascii_case("mvfc") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d10v mvfc operand count"));
        };
        let rd = gpr_op(module, o0)?;
        let cr = cr_op(module, o1)?;
        return Ok(Some((0x5200 | (rd << 5) | (cr << 1), Unit::Either)));
    }
    if mnemonic.eq_ignore_ascii_case("mvtc") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d10v mvtc operand count"));
        };
        let rs = gpr_op(module, o0)?;
        let cr = cr_op(module, o1)?;
        return Ok(Some((0x5600 | (cr << 5) | (rs << 1), Unit::Either)));
    }
    encode_short_either_alu(module, mnemonic, ops)
}

fn encode_short_either_alu(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<(u16, Unit)>> {
    if mnemonic.eq_ignore_ascii_case("addi") || mnemonic.eq_ignore_ascii_case("subi") {
        let [o0, o1] = ops else {
            return Err(Error::Malformed("d10v addi/subi operand count"));
        };
        let rd = gpr_op(module, o0)?;
        let imm = imm_val(o1)?;
        if !(0..=16).contains(&imm) {
            return Err(Error::ValueOutOfRange("d10v addi/subi"));
        }
        #[expect(clippy::cast_sign_loss, reason = "masked to 4 bits")]
        let enc = (imm & 0xF) as u16;
        let base = if mnemonic.eq_ignore_ascii_case("addi") {
            0x0201
        } else {
            0x0001
        };
        return Ok(Some((base | (rd << 5) | (enc << 1), Unit::Either)));
    }
    for &(name, base) in &[
        ("cmpeqi.s", 0x0401_u16),
        ("cmpi.s", 0x0601),
        ("ldi.s", 0x4001),
    ] {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d10v simm4 operand count"));
            };
            let rd = gpr_op(module, o0)?;
            let imm = imm_val(o1)?;
            if !(-8..=7).contains(&imm) {
                return Err(Error::ValueOutOfRange("d10v simm4"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 4 bits")]
            let enc = (imm & 0xF) as u16;
            return Ok(Some((base | (rd << 5) | (enc << 1), Unit::Either)));
        }
    }
    for &(name, base) in ONE_REG_EITHER {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(reg)] = ops
            && parse_acc(module.resolve(reg.name)?).is_none()
        {
            return Ok(Some((
                base | (parse_gpr(module.resolve(reg.name)?)? << 5),
                Unit::Either,
            )));
        }
    }
    for &(name, base) in RR_EITHER {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(r0), Operand::Register(r1)] = ops
            && parse_acc(module.resolve(r0.name)?).is_none()
            && parse_acc(module.resolve(r1.name)?).is_none()
        {
            let rd = parse_gpr(module.resolve(r0.name)?)?;
            let rs = parse_gpr(module.resolve(r1.name)?)?;
            return Ok(Some((base | (rd << 5) | (rs << 1), Unit::Either)));
        }
    }
    Ok(None)
}

fn encode_short_iu(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<(u16, Unit)>> {
    if let Some(res) = encode_short_iu_acc_and_mac(module, mnemonic, ops)? {
        return Ok(Some(res));
    }
    for &(name, base) in RR_IU {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(r0), Operand::Register(r1)] = ops
            && parse_acc(module.resolve(r0.name)?).is_none()
        {
            let rd = parse_gpr(module.resolve(r0.name)?)?;
            let rs = parse_gpr(module.resolve(r1.name)?)?;
            return Ok(Some((base | (rd << 5) | (rs << 1), Unit::Iu)));
        }
    }
    for &(name, base) in R_U4_IU {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(r0), o1] = ops
            && parse_acc(module.resolve(r0.name)?).is_none()
        {
            let rd = parse_gpr(module.resolve(r0.name)?)?;
            let u4 = u16_range(imm_val(o1)?, 0, 15, "d10v u4")?;
            return Ok(Some((base | (rd << 5) | (u4 << 1), Unit::Iu)));
        }
    }
    for &(name, base) in EVEN_RR_IU {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d10v 2w operand count"));
            };
            let rd = even_gpr_op(module, o0)?;
            let rs = even_gpr_op(module, o1)?;
            return Ok(Some((base | (rd << 5) | (rs << 1), Unit::Iu)));
        }
    }
    for &(name, base) in ONE_REG_IU {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0] = ops else {
                return Err(Error::Malformed("d10v shift-1 operand count"));
            };
            return Ok(Some((base | (gpr_op(module, o0)? << 5), Unit::Iu)));
        }
    }
    Ok(None)
}

fn encode_short_iu_acc_and_mac(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<(u16, Unit)>> {
    for &(name, base) in MAC_IU {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1, o2] = ops else {
                return Err(Error::Malformed("d10v mac operand count"));
            };
            let ad = acc_op(module, o0)?;
            let rx = gpr_op(module, o1)?;
            let ry = gpr_op(module, o2)?;
            return Ok(Some((base | (rx << 5) | (ry << 1) | ad, Unit::Iu)));
        }
    }
    for &(name, base) in ONE_ACC_IU {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(reg)] = ops
            && let Some(ad) = parse_acc(module.resolve(reg.name)?)
        {
            return Ok(Some((base | (ad << 8), Unit::Iu)));
        }
    }
    for &(name, base) in ACC_ACC_IU {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(r0), Operand::Register(r1)] = ops
            && let (Some(ad), Some(as_)) = (
                parse_acc(module.resolve(r0.name)?),
                parse_acc(module.resolve(r1.name)?),
            )
        {
            return Ok(Some((base | (ad << 8) | (as_ << 4), Unit::Iu)));
        }
    }
    if mnemonic.eq_ignore_ascii_case("sub")
        && let [Operand::Register(r0), Operand::Register(r1)] = ops
        && let Some(ad) = parse_acc(module.resolve(r0.name)?)
    {
        let rs = parse_gpr(module.resolve(r1.name)?)?;
        return Ok(Some((0x1001 | (ad << 8) | (rs << 1), Unit::Iu)));
    }
    for &(name, base) in ACC_EVEN_REG_IU {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(r0), Operand::Register(r1)] = ops
            && let Some(ad) = parse_acc(module.resolve(r0.name)?)
        {
            let rs = even_gpr(module.resolve(r1.name)?)?;
            return Ok(Some((base | (ad << 8) | (rs << 1), Unit::Iu)));
        }
    }
    for &(name, base) in ACC_SHIFT_REG {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(r0), Operand::Register(r1)] = ops
            && let Some(ad) = parse_acc(module.resolve(r0.name)?)
        {
            let rs = parse_gpr(module.resolve(r1.name)?)?;
            return Ok(Some((base | (ad << 8) | (rs << 1), Unit::Iu)));
        }
    }
    for &(name, base) in ACC_SHIFT_IMM {
        if mnemonic.eq_ignore_ascii_case(name)
            && let [Operand::Register(r0), o1] = ops
            && let Some(ad) = parse_acc(module.resolve(r0.name)?)
        {
            let imm = imm_val(o1)?;
            if !(0..=16).contains(&imm) {
                return Err(Error::ValueOutOfRange("d10v acc shift imm"));
            }
            #[expect(clippy::cast_sign_loss, reason = "masked to 4 bits")]
            let enc = (imm & 0xF) as u16;
            return Ok(Some((base | (ad << 8) | (enc << 1), Unit::Iu)));
        }
    }
    encode_short_iu_mv_rac(module, mnemonic, ops)
}

fn encode_short_iu_mv_rac(
    module: &AsmModule,
    mnemonic: &str,
    ops: &[Operand],
) -> Result<Option<(u16, Unit)>> {
    for &(name, base, even_rd) in MVFAC_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d10v mvfac operand count"));
            };
            let rd = if even_rd {
                even_gpr_op(module, o0)?
            } else {
                gpr_op(module, o0)?
            };
            let as_ = acc_op(module, o1)?;
            return Ok(Some((base | (rd << 5) | (as_ << 4), Unit::Iu)));
        }
    }
    for &(name, base, even_rs) in MVTAC_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d10v mvtac operand count"));
            };
            let rs = if even_rs {
                even_gpr_op(module, o0)?
            } else {
                gpr_op(module, o0)?
            };
            let ad = acc_op(module, o1)?;
            return Ok(Some((base | (ad << 8) | (rs << 1), Unit::Iu)));
        }
    }
    if mnemonic.eq_ignore_ascii_case("rac") || mnemonic.eq_ignore_ascii_case("rachi") {
        let is_rac = mnemonic.eq_ignore_ascii_case("rac");
        let [o0, o1, o2] = ops else {
            return Err(Error::Malformed("d10v rac operand count"));
        };
        let rd = if is_rac {
            even_gpr_op(module, o0)?
        } else {
            gpr_op(module, o0)?
        };
        let as_ = acc_op(module, o1)?;
        if is_rac && as_ != 0 {
            return Err(Error::Unsupported("d10v rac requires a0"));
        }
        let sh = imm_val(o2)?;
        if !(-2..=3).contains(&sh) {
            return Err(Error::ValueOutOfRange("d10v rac shift"));
        }
        #[expect(clippy::cast_sign_loss, reason = "masked to 3 bits")]
        let sh3 = (sh & 7) as u16;
        let base = if is_rac { 0x5201 } else { 0x4201 };
        return Ok(Some((base | (rd << 5) | (as_ << 4) | (sh3 << 1), Unit::Iu)));
    }
    Ok(None)
}

/// Decodes a 15-bit short sub-instruction, returning `Some((mnemonic, operands, unit))` if valid.
pub(crate) fn decode_short(
    module: &mut AsmModule,
    sub: u16,
) -> Result<Option<(&'static str, Vec<Operand>, Unit)>> {
    let sub = sub & 0x7FFF;
    for &(name, code) in FIXED_EITHER {
        if sub == code {
            return Ok(Some((name, Vec::new(), Unit::Either)));
        }
    }
    if let Some(res) = decode_short_mu(module, sub)? {
        return Ok(Some(res));
    }
    if let Some(res) = decode_short_either(module, sub)? {
        return Ok(Some(res));
    }
    decode_short_iu(module, sub)
}

fn decode_short_mu(
    module: &mut AsmModule,
    sub: u16,
) -> Result<Option<(&'static str, Vec<Operand>, Unit)>> {
    let rd = (sub >> 5) & 0xF;
    let rb = (sub >> 1) & 0xF;
    let masked = sub & 0x7E01;
    let (name, scale, even) = match masked {
        0x6000 => ("ld", 1, false),
        0x6001 => ("ld", 2, false),
        0x6401 if rb != 15 => ("ld", 3, false),
        0x6200 => ("ld2w", 1, true),
        0x6201 => ("ld2w", 2, true),
        0x6601 if rb != 15 => ("ld2w", 3, true),
        0x7000 => ("ldb", 1, false),
        0x7200 => ("ldub", 1, false),
        0x6800 => ("st", 1, false),
        0x6801 => ("st", 2, false),
        0x6C01 => ("st", if rb == 15 { 4 } else { 3 }, false),
        0x6A00 => ("st2w", 1, true),
        0x6A01 => ("st2w", 2, true),
        0x6E01 => ("st2w", if rb == 15 { 4 } else { 3 }, true),
        0x7800 => ("stb", 1, false),
        _ => return Ok(None),
    };
    if even && (rd & 1) != 0 {
        return Ok(None);
    }
    let ops = vec![
        make_gpr_op(module, rd)?,
        Operand::Memory(MemoryOperand {
            base: Some(make_gpr(module, rb)?),
            index: None,
            scale,
            displacement: None,
        }),
    ];
    Ok(Some((name, ops, Unit::Mu)))
}

fn decode_short_either(
    module: &mut AsmModule,
    sub: u16,
) -> Result<Option<(&'static str, Vec<Operand>, Unit)>> {
    let rd = (sub >> 5) & 0xF;
    let rs = (sub >> 1) & 0xF;

    for &(name, base) in BRANCH_S {
        if (sub & 0x7F00) == base {
            let s8 = i128::from(((sub & 0xFF) as u8).cast_signed());
            return Ok(Some((
                name,
                vec![Operand::Immediate(Expr::Integer(s8))],
                Unit::Either,
            )));
        }
    }
    if (sub & 0x7FE1) == 0x4C00 {
        return Ok(Some(("jmp", vec![make_gpr_op(module, rs)?], Unit::Either)));
    }
    if (sub & 0x7FE1) == 0x4D00 {
        return Ok(Some(("jl", vec![make_gpr_op(module, rs)?], Unit::Either)));
    }
    if (sub & 0x7FE1) == 0x5F00 {
        return Ok(Some((
            "trap",
            vec![Operand::Immediate(Expr::Integer(i128::from(rs)))],
            Unit::Either,
        )));
    }
    if (sub & 0x7FD9) == 0x4E09 {
        let src_bits = (sub >> 1) & 3;
        if src_bits == 2 {
            return Ok(None);
        }
        let dst = if (sub & 0x0020) != 0 { "f1" } else { "f0" };
        let src = match src_bits {
            0 => "f0",
            1 => "f1",
            _ => "c",
        };
        return Ok(Some((
            "cpfg",
            vec![make_named_op(module, dst)?, make_named_op(module, src)?],
            Unit::Either,
        )));
    }
    if (sub & 0x7E01) == 0x5200 {
        return Ok(Some((
            "mvfc",
            vec![make_gpr_op(module, rd)?, make_cr_op(module, rs)?],
            Unit::Either,
        )));
    }
    if (sub & 0x7E01) == 0x5600 {
        return Ok(Some((
            "mvtc",
            vec![make_gpr_op(module, rs)?, make_cr_op(module, rd)?],
            Unit::Either,
        )));
    }
    decode_short_either_alu(module, sub)
}

fn decode_short_either_alu(
    module: &mut AsmModule,
    sub: u16,
) -> Result<Option<(&'static str, Vec<Operand>, Unit)>> {
    let rd = (sub >> 5) & 0xF;
    let rs = (sub >> 1) & 0xF;
    if matches!(sub & 0x7E01, 0x0001 | 0x0201) {
        let name = if (sub & 0x7E01) == 0x0201 {
            "addi"
        } else {
            "subi"
        };
        let imm = if rs == 0 { 16 } else { i128::from(rs) };
        return Ok(Some((
            name,
            vec![
                make_gpr_op(module, rd)?,
                Operand::Immediate(Expr::Integer(imm)),
            ],
            Unit::Either,
        )));
    }
    for &(name, base) in &[
        ("cmpeqi.s", 0x0401_u16),
        ("cmpi.s", 0x0601),
        ("ldi.s", 0x4001),
    ] {
        if (sub & 0x7E01) == base {
            let s4 = if rs >= 8 {
                i128::from(rs) - 16
            } else {
                i128::from(rs)
            };
            return Ok(Some((
                name,
                vec![
                    make_gpr_op(module, rd)?,
                    Operand::Immediate(Expr::Integer(s4)),
                ],
                Unit::Either,
            )));
        }
    }
    for &(name, base) in ONE_REG_EITHER {
        if (sub & 0x7E1F) == base {
            return Ok(Some((name, vec![make_gpr_op(module, rd)?], Unit::Either)));
        }
    }
    for &(name, base) in RR_EITHER {
        if (sub & 0x7E01) == base {
            return Ok(Some((
                name,
                vec![make_gpr_op(module, rd)?, make_gpr_op(module, rs)?],
                Unit::Either,
            )));
        }
    }
    Ok(None)
}

fn decode_short_iu(
    module: &mut AsmModule,
    sub: u16,
) -> Result<Option<(&'static str, Vec<Operand>, Unit)>> {
    let rd = (sub >> 5) & 0xF;
    let rs = (sub >> 1) & 0xF;
    let ad = (sub >> 8) & 1;
    let as_ = (sub >> 4) & 1;

    for &(name, base) in MAC_IU {
        if (sub & 0x7E00) == base {
            return Ok(Some((
                name,
                vec![
                    make_acc_op(module, sub & 1)?,
                    make_gpr_op(module, rd)?,
                    make_gpr_op(module, rs)?,
                ],
                Unit::Iu,
            )));
        }
    }
    for &(name, base) in ONE_ACC_IU {
        if (sub & 0x7EFF) == base {
            return Ok(Some((name, vec![make_acc_op(module, ad)?], Unit::Iu)));
        }
    }
    for &(name, base) in ACC_ACC_IU {
        if (sub & 0x7EEF) == base {
            return Ok(Some((
                name,
                vec![make_acc_op(module, ad)?, make_acc_op(module, as_)?],
                Unit::Iu,
            )));
        }
    }
    if (sub & 0x7EE1) == 0x1001 {
        return Ok(Some((
            "sub",
            vec![make_acc_op(module, ad)?, make_gpr_op(module, rs)?],
            Unit::Iu,
        )));
    }
    for &(name, base) in ACC_EVEN_REG_IU {
        if (sub & 0x7EE1) == base && (rs & 1) == 0 {
            return Ok(Some((
                name,
                vec![make_acc_op(module, ad)?, make_gpr_op(module, rs)?],
                Unit::Iu,
            )));
        }
    }
    for &(name, base) in EVEN_RR_IU {
        if (sub & 0x7E01) == base && (rd & 1) == 0 && (rs & 1) == 0 {
            return Ok(Some((
                name,
                vec![make_gpr_op(module, rd)?, make_gpr_op(module, rs)?],
                Unit::Iu,
            )));
        }
    }
    for &(name, base) in ONE_REG_IU {
        if (sub & 0x7E1F) == base {
            return Ok(Some((name, vec![make_gpr_op(module, rd)?], Unit::Iu)));
        }
    }
    for &(name, base) in ACC_SHIFT_REG {
        if (sub & 0x7EE1) == base {
            return Ok(Some((
                name,
                vec![make_acc_op(module, ad)?, make_gpr_op(module, rs)?],
                Unit::Iu,
            )));
        }
    }
    for &(name, base) in ACC_SHIFT_IMM {
        if (sub & 0x7EE1) == base {
            let imm = if rs == 0 { 16 } else { i128::from(rs) };
            return Ok(Some((
                name,
                vec![
                    make_acc_op(module, ad)?,
                    Operand::Immediate(Expr::Integer(imm)),
                ],
                Unit::Iu,
            )));
        }
    }
    decode_short_iu_tail(module, sub)
}

fn decode_short_iu_tail(
    module: &mut AsmModule,
    sub: u16,
) -> Result<Option<(&'static str, Vec<Operand>, Unit)>> {
    let rd = (sub >> 5) & 0xF;
    let rs = (sub >> 1) & 0xF;
    let ad = (sub >> 8) & 1;
    let as_ = (sub >> 4) & 1;

    for &(name, base, even_rd) in MVFAC_OPS {
        if (sub & 0x7E0F) == base && (!even_rd || (rd & 1) == 0) {
            return Ok(Some((
                name,
                vec![make_gpr_op(module, rd)?, make_acc_op(module, as_)?],
                Unit::Iu,
            )));
        }
    }
    for &(name, base, even_rs) in MVTAC_OPS {
        if (sub & 0x7EE1) == base && (!even_rs || (rs & 1) == 0) {
            return Ok(Some((
                name,
                vec![make_gpr_op(module, rs)?, make_acc_op(module, ad)?],
                Unit::Iu,
            )));
        }
    }
    if (sub & 0x7E11) == 0x5201 && (rd & 1) == 0 {
        let sh3 = (sub >> 1) & 7;
        if let Some(sh) = decode_rac_shift(sh3) {
            return Ok(Some((
                "rac",
                vec![
                    make_gpr_op(module, rd)?,
                    make_acc_op(module, 0)?,
                    Operand::Immediate(Expr::Integer(sh)),
                ],
                Unit::Iu,
            )));
        }
    }
    if (sub & 0x7E01) == 0x4201 {
        let sh3 = (sub >> 1) & 7;
        if let Some(sh) = decode_rac_shift(sh3) {
            return Ok(Some((
                "rachi",
                vec![
                    make_gpr_op(module, rd)?,
                    make_acc_op(module, as_)?,
                    Operand::Immediate(Expr::Integer(sh)),
                ],
                Unit::Iu,
            )));
        }
    }
    for &(name, base) in R_U4_IU {
        if (sub & 0x7E01) == base {
            return Ok(Some((
                name,
                vec![
                    make_gpr_op(module, rd)?,
                    Operand::Immediate(Expr::Integer(i128::from(rs))),
                ],
                Unit::Iu,
            )));
        }
    }
    for &(name, base) in RR_IU {
        if (sub & 0x7E01) == base {
            return Ok(Some((
                name,
                vec![make_gpr_op(module, rd)?, make_gpr_op(module, rs)?],
                Unit::Iu,
            )));
        }
    }
    Ok(None)
}

const fn decode_rac_shift(sh3: u16) -> Option<i128> {
    match sh3 {
        0..=3 => Some(sh3 as i128),
        6 => Some(-2),
        7 => Some(-1),
        _ => None,
    }
}

pub(crate) fn parse_gpr(name: &str) -> Result<u16> {
    if name.eq_ignore_ascii_case("sp") {
        return Ok(15);
    }
    let digits = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Unsupported("d10v gpr"))?;
    let idx: u16 = digits.parse().map_err(|_| Error::Unsupported("d10v gpr"))?;
    if idx < 16 {
        Ok(idx)
    } else {
        Err(Error::ValueOutOfRange("d10v gpr"))
    }
}

pub(crate) fn even_gpr(name: &str) -> Result<u16> {
    let idx = parse_gpr(name)?;
    if (idx & 1) == 0 {
        Ok(idx)
    } else {
        Err(Error::Unsupported("d10v even register required"))
    }
}

pub(crate) fn parse_acc(name: &str) -> Option<u16> {
    if name.eq_ignore_ascii_case("a0") {
        Some(0)
    } else if name.eq_ignore_ascii_case("a1") {
        Some(1)
    } else {
        None
    }
}

pub(crate) fn parse_cr(name: &str) -> Result<u16> {
    for &(alias, idx) in CR_ALIASES {
        if name.eq_ignore_ascii_case(alias) {
            return Ok(idx);
        }
    }
    let Some((prefix, digits)) = name.split_at_checked(2) else {
        return Err(Error::Unsupported("d10v control register"));
    };
    if !prefix.eq_ignore_ascii_case("cr") {
        return Err(Error::Unsupported("d10v control register"));
    }
    let idx: u16 = digits
        .parse()
        .map_err(|_| Error::Unsupported("d10v control register"))?;
    if idx < 16 {
        Ok(idx)
    } else {
        Err(Error::ValueOutOfRange("d10v control register"))
    }
}

fn parse_flag(name: &str, allow_c: bool) -> Result<u16> {
    if name.eq_ignore_ascii_case("f0") {
        Ok(0)
    } else if name.eq_ignore_ascii_case("f1") {
        Ok(1)
    } else if allow_c && name.eq_ignore_ascii_case("c") {
        Ok(3)
    } else {
        Err(Error::Unsupported("d10v flag operand"))
    }
}

pub(crate) fn gpr_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("d10v expected gpr"));
    };
    parse_gpr(module.resolve(reg.name)?)
}

pub(crate) fn even_gpr_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("d10v expected even gpr"));
    };
    even_gpr(module.resolve(reg.name)?)
}

pub(crate) fn acc_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("d10v expected accumulator"));
    };
    parse_acc(module.resolve(reg.name)?).ok_or(Error::Unsupported("d10v expected accumulator"))
}

fn cr_op(module: &AsmModule, op: &Operand) -> Result<u16> {
    let Operand::Register(reg) = op else {
        return Err(Error::Unsupported("d10v expected control register"));
    };
    parse_cr(module.resolve(reg.name)?)
}

pub(crate) fn single_imm(ops: &[Operand]) -> Result<i128> {
    let [op] = ops else {
        return Err(Error::Malformed("d10v operand count"));
    };
    imm_val(op)
}

pub(crate) fn imm_val(op: &Operand) -> Result<i128> {
    match op {
        Operand::Immediate(Expr::Integer(v)) | Operand::Expression(Expr::Integer(v)) => Ok(*v),
        _ => Err(Error::Unsupported("d10v expected integer immediate")),
    }
}

pub(crate) fn u16_range(v: i128, min: u16, max: u16, what: &'static str) -> Result<u16> {
    if v < i128::from(min) || v > i128::from(max) {
        return Err(Error::ValueOutOfRange(what));
    }
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "checked within u16 bounds"
    )]
    Ok(v as u16)
}

pub(crate) fn make_gpr(module: &mut AsmModule, idx: u16) -> Result<Register> {
    let name = *REG_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("d10v gpr"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(idx),
    })
}

pub(crate) fn make_gpr_op(module: &mut AsmModule, idx: u16) -> Result<Operand> {
    Ok(Operand::Register(make_gpr(module, idx)?))
}

pub(crate) fn make_acc_op(module: &mut AsmModule, idx: u16) -> Result<Operand> {
    let name = if idx == 0 { "a0" } else { "a1" };
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(idx),
    }))
}

fn make_cr_op(module: &mut AsmModule, idx: u16) -> Result<Operand> {
    let name = *CR_NAMES
        .get(usize::from(idx))
        .ok_or(Error::ValueOutOfRange("d10v cr"))?;
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(idx),
    }))
}

fn make_named_op(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Register(Register {
        name: module.intern(name)?,
        class: None,
        index: None,
    }))
}

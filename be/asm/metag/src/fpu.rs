use crate::regs::{UNIT_FX, bits_u8, is_acf0, make_arch_reg, make_named_reg, parse_arch_reg};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{AsmModule, Error, Expr, Instruction, Operand, Result};

const FPU_D: u8 = 1 << 0;
const FPU_L: u8 = 1 << 1;
const FPU_I: u8 = 1 << 2;
const FPU_A: u8 = 1 << 3;
const FPU_Q: u8 = 1 << 4;
const FPU_Z: u8 = 1 << 5;

#[derive(Clone, Copy)]
struct FpuMods(u8);

impl FpuMods {
    const fn has(self, flag: u8) -> bool {
        (self.0 & flag) != 0
    }

    const fn any(self, mask: u8) -> bool {
        (self.0 & mask) != 0
    }

    const fn even(self) -> bool {
        self.any(FPU_D | FPU_L)
    }

    const fn prec_bits(self) -> u32 {
        (if self.has(FPU_D) { 0x20 } else { 0 }) | (if self.has(FPU_L) { 0x40 } else { 0 })
    }

    const fn fi_bit(self) -> u32 {
        if self.has(FPU_I) { 0x80 } else { 0 }
    }
}

fn parse_fpu_prefix(prefix: &str) -> Option<FpuMods> {
    let rest = prefix.strip_prefix('f')?;
    let mut mask = 0_u8;
    for b in rest.bytes() {
        let bit = match b {
            b'd' => FPU_D,
            b'l' => FPU_L,
            b'i' => FPU_I,
            b'a' => FPU_A,
            b'q' => FPU_Q,
            b'z' => FPU_Z,
            _ => return None,
        };
        if (mask & bit) != 0 {
            return None;
        }
        mask |= bit;
    }
    if (mask & (FPU_D | FPU_L)) == (FPU_D | FPU_L) {
        return None;
    }
    Some(FpuMods(mask))
}

fn format_fpu_prefix(mods: FpuMods) -> String {
    let mut s = String::from("f");
    for (flag, ch) in [
        (FPU_D, 'd'),
        (FPU_L, 'l'),
        (FPU_I, 'i'),
        (FPU_A, 'a'),
        (FPU_Q, 'q'),
        (FPU_Z, 'z'),
    ] {
        if mods.has(flag) {
            s.push(ch);
        }
    }
    s
}

fn fx_reg(module: &AsmModule, op: &Operand, even_only: bool) -> Result<u32> {
    let Operand::Register(reg) = op else {
        return Err(Error::Malformed("expected FX register"));
    };
    let name = module.resolve(reg.name)?;
    let parsed = parse_arch_reg(name).ok_or(Error::Malformed("unknown register"))?;
    if parsed.unit != UNIT_FX || (even_only && (parsed.index & 1) != 0) {
        return Err(Error::Malformed("invalid FX register"));
    }
    Ok(u32::from(parsed.index))
}

fn imm_u16(op: &Operand) -> Result<u32> {
    let Operand::Immediate(Expr::Integer(v)) = op else {
        return Err(Error::Malformed("expected immediate"));
    };
    u16::try_from(*v)
        .map(u32::from)
        .map_err(|_| Error::ValueOutOfRange("fpu imm16"))
}

fn imm_u_bits(op: &Operand, max: u32) -> Result<u32> {
    let Operand::Immediate(Expr::Integer(v)) = op else {
        return Err(Error::Malformed("expected immediate"));
    };
    let val = u32::try_from(*v).map_err(|_| Error::ValueOutOfRange("fpu shift"))?;
    if val > max {
        return Err(Error::ValueOutOfRange("fpu shift"));
    }
    Ok(val)
}

struct ConvSpec {
    name: &'static str,
    bits: u32,
    fixed_bits: u8, // 0 = non-fixed, 5 = u5@13:9, 6 = u6@13:8
    allow_l: bool,
    allow_z_bit: bool,
    allow_z_noop: bool,
}

const CONVS: &[ConvSpec] = &[
    ConvSpec {
        name: "ftoi",
        bits: 0x2100,
        fixed_bits: 0,
        allow_l: true,
        allow_z_bit: true,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "itof",
        bits: 0x2101,
        fixed_bits: 0,
        allow_l: true,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "dtoi",
        bits: 0x2120,
        fixed_bits: 0,
        allow_l: false,
        allow_z_bit: true,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "itod",
        bits: 0x2121,
        fixed_bits: 0,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "ftoh",
        bits: 0x0300,
        fixed_bits: 0,
        allow_l: true,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "htof",
        bits: 0x0301,
        fixed_bits: 0,
        allow_l: true,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "dtoh",
        bits: 0x0320,
        fixed_bits: 0,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "htod",
        bits: 0x0321,
        fixed_bits: 0,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "ftod",
        bits: 0x0101,
        fixed_bits: 0,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "dtof",
        bits: 0x0121,
        fixed_bits: 0,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "dtol",
        bits: 0x2320,
        fixed_bits: 0,
        allow_l: false,
        allow_z_bit: true,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "ltod",
        bits: 0x2321,
        fixed_bits: 0,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "ftox",
        bits: 0x0000,
        fixed_bits: 5,
        allow_l: true,
        allow_z_bit: false,
        allow_z_noop: true,
    },
    ConvSpec {
        name: "xtof",
        bits: 0x0001,
        fixed_bits: 5,
        allow_l: true,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "dtox",
        bits: 0x0020,
        fixed_bits: 5,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: true,
    },
    ConvSpec {
        name: "xtod",
        bits: 0x0021,
        fixed_bits: 5,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: false,
    },
    ConvSpec {
        name: "dtoxl",
        bits: 0x00A0,
        fixed_bits: 6,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: true,
    },
    ConvSpec {
        name: "xltod",
        bits: 0x00A1,
        fixed_bits: 6,
        allow_l: false,
        allow_z_bit: false,
        allow_z_noop: false,
    },
];

/// Returns `true` if `op` is a dedicated native FPU-only mnemonic.
pub fn is_native_fpu_only_op(op: &str) -> bool {
    matches!(
        op,
        "pack"
            | "addre"
            | "subre"
            | "mulre"
            | "mxa"
            | "mxa1"
            | "mxas"
            | "mxas1"
            | "mac"
            | "mar"
            | "mars"
            | "maw"
            | "maw1"
            | "maws"
            | "maws1"
            | "muz"
            | "muz1"
            | "muzs"
            | "muzs1"
            | "rcp"
            | "rsq"
    ) || CONVS.iter().any(|c| c.name == op)
}

/// Encodes an FPU instruction (`prefix` + `op`, e.g. `("fd", "add")`).
pub fn encode_fpu(module: &AsmModule, prefix: &str, op: &str, operands: &[Operand]) -> Result<u32> {
    let mods = parse_fpu_prefix(prefix).ok_or(Error::Unsupported("instruction"))?;
    match op {
        "mov" | "abs" | "neg" | "pack" | "swap" => encode_fpu_f0(module, mods, op, operands),
        "add" | "sub" | "mul" | "min" | "max" | "cmp" | "addre" | "subre" | "mulre" => {
            encode_fpu_arith(module, mods, op, operands)
        }
        "mxa" | "mxa1" | "mxas" | "mxas1" | "mac" | "mar" | "mars" | "maw" | "maw1" | "maws"
        | "maws1" | "muz" | "muz1" | "muzs" | "muzs1" | "rcp" | "rsq" => {
            encode_fpu_mac_rcp(module, prefix, mods, op, operands)
        }
        _ => encode_conv(module, mods, op, operands),
    }
}

fn encode_fpu_f0(module: &AsmModule, mods: FpuMods, op: &str, operands: &[Operand]) -> Result<u32> {
    if op == "pack" {
        if mods.0 != 0 {
            return Err(Error::Unsupported("fpu modifier"));
        }
        let [d, s1, s2] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let fd = fx_reg(module, d, false)?;
        let fs1 = fx_reg(module, s1, false)?;
        let fs2 = fx_reg(module, s2, false)?;
        return Ok(0xF000_0180 | (fd << 19) | (fs1 << 14) | (fs2 << 9));
    }
    if op == "swap" {
        if mods.0 != FPU_L {
            return Err(Error::Unsupported("fpu modifier"));
        }
        let [d, s] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let fd = fx_reg(module, d, true)?;
        let fs1 = fx_reg(module, s, true)?;
        return Ok(0xF000_01C0 | (fd << 19) | (fs1 << 14));
    }
    if mods.any(FPU_I | FPU_A | FPU_Q | FPU_Z) {
        return Err(Error::Unsupported("fpu modifier"));
    }
    let [d, s] = operands else {
        return Err(Error::Malformed("operand count"));
    };
    let even = mods.even();
    let fd = fx_reg(module, d, even)?;
    if op == "mov" && matches!(s, Operand::Immediate(_)) {
        let u16v = imm_u16(s)?;
        return Ok(0xF000_0001
            | (fd << 19)
            | (u16v << 3)
            | (u32::from(mods.has(FPU_D)) << 1)
            | (u32::from(mods.has(FPU_L)) << 2));
    }
    let fs1 = fx_reg(module, s, even)?;
    let sub = match op {
        "mov" => 0x000,
        "abs" => 0x080,
        _ => 0x100,
    };
    Ok(0xF000_0000 | (fd << 19) | (fs1 << 14) | sub | mods.prec_bits())
}

fn encode_fpu_arith(
    module: &AsmModule,
    mods: FpuMods,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    let even = mods.even();
    match op {
        "add" | "sub" | "mul" => {
            if mods.any(FPU_A | FPU_Q | FPU_Z) {
                return Err(Error::Unsupported("fpu modifier"));
            }
            let [d, s1, s2] = operands else {
                return Err(Error::Malformed("operand count"));
            };
            let fd = fx_reg(module, d, even)?;
            let fs1 = fx_reg(module, s1, even)?;
            let fs2 = fx_reg(module, s2, even)?;
            let sub = match op {
                "add" => 0x001,
                "sub" => 0x101,
                _ => 0x100,
            };
            Ok(0xF100_0000
                | (fd << 19)
                | (fs1 << 14)
                | (fs2 << 9)
                | sub
                | mods.prec_bits()
                | mods.fi_bit())
        }
        "min" | "max" => {
            if mods.any(FPU_I | FPU_A | FPU_Q | FPU_Z) {
                return Err(Error::Unsupported("fpu modifier"));
            }
            let [d, s1, s2] = operands else {
                return Err(Error::Malformed("operand count"));
            };
            let fd = fx_reg(module, d, even)?;
            let fs1 = fx_reg(module, s1, even)?;
            let fs2 = fx_reg(module, s2, even)?;
            let sub = if op == "min" { 0x001 } else { 0x081 };
            Ok(0xF300_0000 | (fd << 19) | (fs1 << 14) | (fs2 << 9) | sub | mods.prec_bits())
        }
        "cmp" => {
            if mods.any(FPU_I | FPU_Z) {
                return Err(Error::Unsupported("fpu modifier"));
            }
            let [s1, s2] = operands else {
                return Err(Error::Malformed("operand count"));
            };
            let fs1 = fx_reg(module, s1, even)?;
            let fa = u32::from(mods.has(FPU_A)) << 19;
            let fq = u32::from(mods.has(FPU_Q)) << 7;
            if matches!(s2, Operand::Immediate(Expr::Integer(0))) {
                return Ok(0xF300_0100 | fa | (fs1 << 14) | fq | mods.prec_bits());
            }
            let fs2 = fx_reg(module, s2, even)?;
            Ok(0xF300_0000 | fa | (fs1 << 14) | (fs2 << 9) | fq | mods.prec_bits())
        }
        _ => {
            if !mods.has(FPU_L) || mods.any(FPU_D | FPU_A | FPU_Q | FPU_Z) {
                return Err(Error::Unsupported("fpu modifier"));
            }
            let [d, s1, s2] = operands else {
                return Err(Error::Malformed("operand count"));
            };
            let fd = fx_reg(module, d, true)?;
            let fs1 = fx_reg(module, s1, true)?;
            let fs2 = fx_reg(module, s2, true)?;
            let sub = match op {
                "addre" => 0x000,
                "subre" => 0x100,
                _ => 0x001,
            };
            Ok(0xF400_0000 | (fd << 19) | (fs1 << 14) | (fs2 << 9) | sub | mods.fi_bit())
        }
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "encodes F5 MXA, F6 MAC/MAW/MUZ, and F7 RCP/RSQ classes"
)]
fn encode_fpu_mac_rcp(
    module: &AsmModule,
    prefix: &str,
    mods: FpuMods,
    op: &str,
    operands: &[Operand],
) -> Result<u32> {
    let even = mods.even();
    match op {
        "mxa" | "mxa1" | "mxas" | "mxas1" => {
            if mods.any(FPU_A | FPU_Q | FPU_Z) {
                return Err(Error::Unsupported("fpu modifier"));
            }
            let [d, s1, s2] = operands else {
                return Err(Error::Malformed("operand count"));
            };
            let fd = fx_reg(module, d, even)?;
            let fs1 = fx_reg(module, s1, even)?;
            let fs2 = fx_reg(module, s2, even)?;
            let sub = match op {
                "mxa" => 0x000,
                "mxa1" => 0x001,
                "mxas" => 0x100,
                _ => 0x101,
            };
            Ok(0xF500_0000
                | (fd << 19)
                | (fs1 << 14)
                | (fs2 << 9)
                | sub
                | mods.prec_bits()
                | mods.fi_bit())
        }
        "rcp" | "rsq" => {
            if mods.any(FPU_A)
                || (mods.has(FPU_Z) && mods.has(FPU_Q) && prefix.find('z') < prefix.find('q'))
            {
                return Err(Error::Unsupported("fpu modifier"));
            }
            let [d, s1] = operands else {
                return Err(Error::Malformed("operand count"));
            };
            let fd = fx_reg(module, d, even)?;
            let fs1 = fx_reg(module, s1, even)?;
            let sub = if op == "rcp" { 0x000 } else { 0x100 };
            let fz = u32::from(mods.has(FPU_Z)) << 10;
            let fq = u32::from(!mods.has(FPU_Z) && mods.has(FPU_Q)) << 9;
            Ok(0xF700_0000
                | (fd << 19)
                | (fs1 << 14)
                | fz
                | fq
                | sub
                | mods.prec_bits()
                | mods.fi_bit())
        }
        _ => {
            if mods.any(FPU_A | FPU_Z) {
                return Err(Error::Unsupported("fpu modifier"));
            }
            if matches!(op, "maw1" | "maws1")
                && let [s1, s2] = operands
            {
                let fs1 = fx_reg(module, s1, even)?;
                let fs2 = fx_reg(module, s2, even)?;
                let sub = if op == "maw1" { 0x009_u32 } else { 0x109_u32 };
                return Ok(0xF600_0000 | (fs1 << 14) | (fs2 << 9) | sub | mods.prec_bits());
            }
            let [d, s1, s2] = operands else {
                return Err(Error::Malformed("operand count"));
            };
            let fd = if op == "mac" {
                let Operand::Register(reg) = d else {
                    return Err(Error::Malformed("expected ACF.0"));
                };
                if !is_acf0(module.resolve(reg.name)?) {
                    return Err(Error::Malformed("expected ACF.0"));
                }
                0
            } else {
                fx_reg(module, d, even)?
            };
            let fs1 = fx_reg(module, s1, even)?;
            let fs2 = fx_reg(module, s2, even)?;
            let sub = match op {
                "mac" => 0x000,
                "mar" => 0x004,
                "mars" => 0x104,
                "maw" => 0x008,
                "maw1" => 0x009,
                "maws" => 0x108,
                "maws1" => 0x109,
                "muz" => 0x010,
                "muz1" => 0x011,
                "muzs" => 0x110,
                _ => 0x111,
            };
            let fq = u32::from(mods.has(FPU_Q)) << 1;
            Ok(0xF600_0000
                | (fd << 19)
                | (fs1 << 14)
                | (fs2 << 9)
                | sub
                | fq
                | mods.prec_bits()
                | mods.fi_bit())
        }
    }
}

fn encode_conv(module: &AsmModule, mods: FpuMods, op: &str, operands: &[Operand]) -> Result<u32> {
    let spec = CONVS
        .iter()
        .find(|c| c.name == op)
        .ok_or(Error::Unsupported("instruction"))?;
    let z_allowed = spec.allow_z_bit || spec.allow_z_noop;
    if mods.any(FPU_D | FPU_I | FPU_A | FPU_Q)
        || (mods.has(FPU_L) && !spec.allow_l)
        || (mods.has(FPU_Z) && !z_allowed)
    {
        return Err(Error::Unsupported("fpu modifier"));
    }
    let fl = u32::from(mods.has(FPU_L)) << 6;
    let fz = u32::from(mods.has(FPU_Z) && spec.allow_z_bit) << 12;
    if spec.fixed_bits == 6 {
        let [d, s1, sh] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let fd = fx_reg(module, d, false)?;
        let fs1 = fx_reg(module, s1, false)?;
        let u6 = imm_u_bits(sh, 63)?;
        Ok(0xF200_0000 | (fd << 19) | (fs1 << 14) | (u6 << 8) | spec.bits)
    } else if spec.fixed_bits == 5 {
        let [d, s1, sh] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let fd = fx_reg(module, d, false)?;
        let fs1 = fx_reg(module, s1, false)?;
        let u5 = imm_u_bits(sh, 31)?;
        Ok(0xF200_0000 | (fd << 19) | (fs1 << 14) | (u5 << 9) | spec.bits | fl)
    } else {
        let [d, s1] = operands else {
            return Err(Error::Malformed("operand count"));
        };
        let fd = fx_reg(module, d, false)?;
        let fs1 = fx_reg(module, s1, false)?;
        Ok(0xF200_0000 | (fd << 19) | (fs1 << 14) | spec.bits | fl | fz)
    }
}

fn make_fx(module: &mut AsmModule, idx: u8, even_only: bool) -> Result<Option<Operand>> {
    if idx > 15 || (even_only && (idx & 1) != 0) {
        return Ok(None);
    }
    Ok(make_arch_reg(module, UNIT_FX, idx)?.map(Operand::Register))
}

fn finish(module: &mut AsmModule, mnem: &str, ops: Vec<Operand>) -> Result<Option<Instruction>> {
    let mut insn = Instruction::new(0, module.intern(mnem)?);
    insn.operands = ops;
    Ok(Some(insn))
}

const fn mods_from_bits(d: bool, l: bool, i: bool) -> Option<FpuMods> {
    if d && l {
        return None;
    }
    let mut m = 0_u8;
    if d {
        m |= FPU_D;
    }
    if l {
        m |= FPU_L;
    }
    if i {
        m |= FPU_I;
    }
    Some(FpuMods(m))
}

/// Decodes a 32-bit word with `byte3` in `0xF0..=0xF7`, returning `Ok(None)` if unallocated.
pub fn decode_fpu(module: &mut AsmModule, word: u32) -> Result<Option<Instruction>> {
    let byte3 = bits_u8(word, 24, 0xFF);
    let fd_idx = bits_u8(word, 19, 0x1F);
    let fs1_idx = bits_u8(word, 14, 0x1F);
    let fs2_idx = bits_u8(word, 9, 0x1F);

    match byte3 {
        0xF0 => decode_f0(module, word, fd_idx, fs1_idx, fs2_idx),
        0xF1 => decode_f1(module, word, fd_idx, fs1_idx, fs2_idx),
        0xF2 => decode_f2(module, word, fd_idx, fs1_idx, fs2_idx),
        0xF3 => decode_f3(module, word, fd_idx, fs1_idx, fs2_idx),
        0xF4 => decode_f4(module, word, fd_idx, fs1_idx, fs2_idx),
        0xF5 => decode_f5(module, word, fd_idx, fs1_idx, fs2_idx),
        0xF6 => decode_f6(module, word, fd_idx, fs1_idx, fs2_idx),
        _ => decode_f7(module, word, fd_idx, fs1_idx),
    }
}

fn decode_f0(
    module: &mut AsmModule,
    word: u32,
    fd_idx: u8,
    fs1_idx: u8,
    fs2_idx: u8,
) -> Result<Option<Instruction>> {
    if (word & 1) == 1 {
        let Some(mods) = mods_from_bits((word & 2) != 0, (word & 4) != 0, false) else {
            return Ok(None);
        };
        let Some(fd) = make_fx(module, fd_idx, mods.even())? else {
            return Ok(None);
        };
        let imm = i128::from((word >> 3) & 0xFFFF);
        let pfx = format_fpu_prefix(mods);
        return finish(
            module,
            &format!("{pfx} mov"),
            vec![fd, Operand::Immediate(Expr::Integer(imm))],
        );
    }
    if (word & 0x1F) != 0 {
        return Ok(None);
    }
    let Some(mods) = mods_from_bits((word & 0x20) != 0, (word & 0x40) != 0, false) else {
        return Ok(None);
    };
    let sub = word & 0x180;
    if sub == 0x180 {
        if mods.0 == FPU_L && fs2_idx == 0 {
            let (Some(fd), Some(fs1)) = (
                make_fx(module, fd_idx, true)?,
                make_fx(module, fs1_idx, true)?,
            ) else {
                return Ok(None);
            };
            return finish(module, "fl swap", vec![fd, fs1]);
        }
        if mods.0 != 0 {
            return Ok(None);
        }
        let (Some(fd), Some(fs1), Some(fs2)) = (
            make_fx(module, fd_idx, false)?,
            make_fx(module, fs1_idx, false)?,
            make_fx(module, fs2_idx, false)?,
        ) else {
            return Ok(None);
        };
        return finish(module, "f pack", vec![fd, fs1, fs2]);
    }
    if fs2_idx != 0 {
        return Ok(None);
    }
    let even = mods.even();
    let (Some(fd), Some(fs1)) = (
        make_fx(module, fd_idx, even)?,
        make_fx(module, fs1_idx, even)?,
    ) else {
        return Ok(None);
    };
    let op = match sub {
        0x000 => "mov",
        0x080 => "abs",
        _ => "neg",
    };
    let pfx = format_fpu_prefix(mods);
    finish(module, &format!("{pfx} {op}"), vec![fd, fs1])
}

fn decode_f1(
    module: &mut AsmModule,
    word: u32,
    fd_idx: u8,
    fs1_idx: u8,
    fs2_idx: u8,
) -> Result<Option<Instruction>> {
    if (word & 0x1E) != 0 {
        return Ok(None);
    }
    let Some(mods) = mods_from_bits((word & 0x20) != 0, (word & 0x40) != 0, (word & 0x80) != 0)
    else {
        return Ok(None);
    };
    let op = match word & 0x101 {
        0x001 => "add",
        0x101 => "sub",
        0x100 => "mul",
        _ => return Ok(None),
    };
    let even = mods.even();
    let (Some(fd), Some(fs1), Some(fs2)) = (
        make_fx(module, fd_idx, even)?,
        make_fx(module, fs1_idx, even)?,
        make_fx(module, fs2_idx, even)?,
    ) else {
        return Ok(None);
    };
    let pfx = format_fpu_prefix(mods);
    finish(module, &format!("{pfx} {op}"), vec![fd, fs1, fs2])
}

fn decode_f2(
    module: &mut AsmModule,
    word: u32,
    fd_idx: u8,
    fs1_idx: u8,
    fs2_idx: u8,
) -> Result<Option<Instruction>> {
    let fl = if (word & 0x40) != 0 { FPU_L } else { 0 };
    if (word & 0x80) != 0 {
        if (word & 0xFE) != 0xA0 {
            return Ok(None);
        }
        let (Some(fd), Some(fs1)) = (
            make_fx(module, fd_idx, false)?,
            make_fx(module, fs1_idx, false)?,
        ) else {
            return Ok(None);
        };
        let u6 = i128::from((word >> 8) & 0x3F);
        let mnem = if (word & 1) == 0 {
            "f dtoxl"
        } else {
            "f xltod"
        };
        return finish(
            module,
            mnem,
            vec![fd, fs1, Operand::Immediate(Expr::Integer(u6))],
        );
    }
    if (word & 0x100) == 0 {
        let base = word & 0x01BF;
        let Some(spec) = CONVS.iter().find(|c| c.fixed_bits == 5 && c.bits == base) else {
            return Ok(None);
        };
        if fl != 0 && !spec.allow_l {
            return Ok(None);
        }
        let (Some(fd), Some(fs1)) = (
            make_fx(module, fd_idx, false)?,
            make_fx(module, fs1_idx, false)?,
        ) else {
            return Ok(None);
        };
        let pfx = format_fpu_prefix(FpuMods(fl));
        return finish(
            module,
            &format!("{pfx} {}", spec.name),
            vec![
                fd,
                fs1,
                Operand::Immediate(Expr::Integer(i128::from(fs2_idx))),
            ],
        );
    }
    let fz = if (word & 0x1000) != 0 { FPU_Z } else { 0 };
    let base = word & 0x2FBF;
    let Some(spec) = CONVS.iter().find(|c| c.fixed_bits == 0 && c.bits == base) else {
        return Ok(None);
    };
    if (fl != 0 && !spec.allow_l) || (fz != 0 && !spec.allow_z_bit) {
        return Ok(None);
    }
    let (Some(fd), Some(fs1)) = (
        make_fx(module, fd_idx, false)?,
        make_fx(module, fs1_idx, false)?,
    ) else {
        return Ok(None);
    };
    let pfx = format_fpu_prefix(FpuMods(fl | fz));
    finish(module, &format!("{pfx} {}", spec.name), vec![fd, fs1])
}

fn decode_f3(
    module: &mut AsmModule,
    word: u32,
    fd_idx: u8,
    fs1_idx: u8,
    fs2_idx: u8,
) -> Result<Option<Instruction>> {
    if (word & 0x1E) != 0 {
        return Ok(None);
    }
    let Some(mut mods) = mods_from_bits((word & 0x20) != 0, (word & 0x40) != 0, false) else {
        return Ok(None);
    };
    let even = mods.even();
    if (word & 1) == 1 {
        if (word & 0x100) != 0 {
            return Ok(None);
        }
        let op = if (word & 0x80) == 0 { "min" } else { "max" };
        let (Some(fd), Some(fs1), Some(fs2)) = (
            make_fx(module, fd_idx, even)?,
            make_fx(module, fs1_idx, even)?,
            make_fx(module, fs2_idx, even)?,
        ) else {
            return Ok(None);
        };
        let pfx = format_fpu_prefix(mods);
        return finish(module, &format!("{pfx} {op}"), vec![fd, fs1, fs2]);
    }
    if (fd_idx & !1) != 0 {
        return Ok(None);
    }
    if (fd_idx & 1) != 0 {
        mods.0 |= FPU_A;
    }
    if (word & 0x80) != 0 {
        mods.0 |= FPU_Q;
    }
    let Some(fs1) = make_fx(module, fs1_idx, even)? else {
        return Ok(None);
    };
    let pfx = format_fpu_prefix(mods);
    if (word & 0x100) != 0 {
        if fs2_idx != 0 {
            return Ok(None);
        }
        return finish(
            module,
            &format!("{pfx} cmp"),
            vec![fs1, Operand::Immediate(Expr::Integer(0))],
        );
    }
    let Some(fs2) = make_fx(module, fs2_idx, even)? else {
        return Ok(None);
    };
    finish(module, &format!("{pfx} cmp"), vec![fs1, fs2])
}

fn decode_f4(
    module: &mut AsmModule,
    word: u32,
    fd_idx: u8,
    fs1_idx: u8,
    fs2_idx: u8,
) -> Result<Option<Instruction>> {
    if (word & 0x7E) != 0 {
        return Ok(None);
    }
    let op = match word & 0x101 {
        0x000 => "addre",
        0x100 => "subre",
        0x001 => "mulre",
        _ => return Ok(None),
    };
    let (Some(fd), Some(fs1), Some(fs2)) = (
        make_fx(module, fd_idx, true)?,
        make_fx(module, fs1_idx, true)?,
        make_fx(module, fs2_idx, true)?,
    ) else {
        return Ok(None);
    };
    let pfx = if (word & 0x80) != 0 { "fli" } else { "fl" };
    finish(module, &format!("{pfx} {op}"), vec![fd, fs1, fs2])
}

fn decode_f5(
    module: &mut AsmModule,
    word: u32,
    fd_idx: u8,
    fs1_idx: u8,
    fs2_idx: u8,
) -> Result<Option<Instruction>> {
    if (word & 0x1E) != 0 {
        return Ok(None);
    }
    let Some(mods) = mods_from_bits((word & 0x20) != 0, (word & 0x40) != 0, (word & 0x80) != 0)
    else {
        return Ok(None);
    };
    let even = mods.even();
    let (Some(fd), Some(fs1), Some(fs2)) = (
        make_fx(module, fd_idx, even)?,
        make_fx(module, fs1_idx, even)?,
        make_fx(module, fs2_idx, even)?,
    ) else {
        return Ok(None);
    };
    let op = match word & 0x101 {
        0x000 => "mxa",
        0x001 => "mxa1",
        0x100 => "mxas",
        _ => "mxas1",
    };
    let pfx = format_fpu_prefix(mods);
    finish(module, &format!("{pfx} {op}"), vec![fd, fs1, fs2])
}

fn decode_f6(
    module: &mut AsmModule,
    word: u32,
    fd_idx: u8,
    fs1_idx: u8,
    fs2_idx: u8,
) -> Result<Option<Instruction>> {
    let Some(mut mods) = mods_from_bits((word & 0x20) != 0, (word & 0x40) != 0, (word & 0x80) != 0)
    else {
        return Ok(None);
    };
    if (word & 0x02) != 0 {
        mods.0 |= FPU_Q;
    }
    let op = match word & 0x11D {
        0x000 => "mac",
        0x004 => "mar",
        0x104 => "mars",
        0x008 => "maw",
        0x009 => "maw1",
        0x108 => "maws",
        0x109 => "maws1",
        0x010 => "muz",
        0x011 => "muz1",
        0x110 => "muzs",
        0x111 => "muzs1",
        _ => return Ok(None),
    };
    let even = mods.even();
    let fd = if op == "mac" {
        if fd_idx != 0 {
            return Ok(None);
        }
        Operand::Register(make_named_reg(module, "acf.0", 0)?)
    } else {
        let Some(r) = make_fx(module, fd_idx, even)? else {
            return Ok(None);
        };
        r
    };
    let (Some(fs1), Some(fs2)) = (
        make_fx(module, fs1_idx, even)?,
        make_fx(module, fs2_idx, even)?,
    ) else {
        return Ok(None);
    };
    let pfx = format_fpu_prefix(mods);
    finish(module, &format!("{pfx} {op}"), vec![fd, fs1, fs2])
}

fn decode_f7(
    module: &mut AsmModule,
    word: u32,
    fd_idx: u8,
    fs1_idx: u8,
) -> Result<Option<Instruction>> {
    if (word & 0x381F) != 0 || (word & 0x600) == 0x600 {
        return Ok(None);
    }
    let Some(mut mods) = mods_from_bits((word & 0x20) != 0, (word & 0x40) != 0, (word & 0x80) != 0)
    else {
        return Ok(None);
    };
    if (word & 0x200) != 0 {
        mods.0 |= FPU_Q;
    }
    if (word & 0x400) != 0 {
        mods.0 |= FPU_Z;
    }
    let even = mods.even();
    let (Some(fd), Some(fs1)) = (
        make_fx(module, fd_idx, even)?,
        make_fx(module, fs1_idx, even)?,
    ) else {
        return Ok(None);
    };
    let op = if (word & 0x100) == 0 { "rcp" } else { "rsq" };
    let pfx = format_fpu_prefix(mods);
    finish(module, &format!("{pfx} {op}"), vec![fd, fs1])
}

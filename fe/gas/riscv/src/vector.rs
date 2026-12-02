//! RISC-V Vector (`V`) GAS operand parsing and instruction encoding.

use crate::encode::{gpr_at, imm_at, mem_at, reg_at};
use crate::error::{Error, ErrorKind, Result};
use crate::operand::Operand;
use crate::reg::RegClass;
use alloc::vec::Vec;
use stratum_gas_expr::Expr;

#[derive(Clone, Copy)]
enum VKind {
    Vv,
    Vx,
    Vf,
    ViSimm,
    ViZimm,
    Unary,
    MaskRd,
    MvVv,
    MvVx,
    MvVf,
    MvVi,
    MvXv,
    MvFv,
    UnitLoad,
    UnitStore,
    StrideLoad,
    StrideStore,
    IdxLoad,
    IdxStore,
    WholeLoad,
    WholeStore,
    Vid,
}

#[derive(Clone, Copy)]
struct VOp {
    name: &'static str,
    base: u32,
    kind: VKind,
}

const V_OPS: &[VOp] = &[
    // Integer arithmetic
    VOp {
        name: "vadd.vv",
        base: 0x0000_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vadd.vx",
        base: 0x0000_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vadd.vi",
        base: 0x0000_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vsub.vv",
        base: 0x0800_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vsub.vx",
        base: 0x0800_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vrsub.vx",
        base: 0x0c00_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vrsub.vi",
        base: 0x0c00_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vminu.vv",
        base: 0x1000_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vminu.vx",
        base: 0x1000_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmin.vv",
        base: 0x1400_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmin.vx",
        base: 0x1400_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmaxu.vv",
        base: 0x1800_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmaxu.vx",
        base: 0x1800_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmax.vv",
        base: 0x1c00_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmax.vx",
        base: 0x1c00_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vand.vv",
        base: 0x2400_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vand.vx",
        base: 0x2400_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vand.vi",
        base: 0x2400_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vor.vv",
        base: 0x2800_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vor.vx",
        base: 0x2800_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vor.vi",
        base: 0x2800_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vxor.vv",
        base: 0x2c00_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vxor.vx",
        base: 0x2c00_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vxor.vi",
        base: 0x2c00_3057,
        kind: VKind::ViSimm,
    },
    // Shifts
    VOp {
        name: "vsll.vv",
        base: 0x9400_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vsll.vx",
        base: 0x9400_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vsll.vi",
        base: 0x9400_3057,
        kind: VKind::ViZimm,
    },
    VOp {
        name: "vsrl.vv",
        base: 0xa000_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vsrl.vx",
        base: 0xa000_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vsrl.vi",
        base: 0xa000_3057,
        kind: VKind::ViZimm,
    },
    VOp {
        name: "vsra.vv",
        base: 0xa400_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vsra.vx",
        base: 0xa400_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vsra.vi",
        base: 0xa400_3057,
        kind: VKind::ViZimm,
    },
    // Compare
    VOp {
        name: "vmseq.vv",
        base: 0x6000_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmseq.vx",
        base: 0x6000_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmseq.vi",
        base: 0x6000_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vmsne.vv",
        base: 0x6400_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmsne.vx",
        base: 0x6400_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmsne.vi",
        base: 0x6400_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vmsltu.vv",
        base: 0x6800_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmsltu.vx",
        base: 0x6800_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmslt.vv",
        base: 0x6c00_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmslt.vx",
        base: 0x6c00_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmsleu.vv",
        base: 0x7000_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmsleu.vx",
        base: 0x7000_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmsleu.vi",
        base: 0x7000_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vmsle.vv",
        base: 0x7400_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmsle.vx",
        base: 0x7400_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmsle.vi",
        base: 0x7400_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vmsgtu.vx",
        base: 0x7800_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmsgtu.vi",
        base: 0x7800_3057,
        kind: VKind::ViSimm,
    },
    VOp {
        name: "vmsgt.vx",
        base: 0x7c00_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmsgt.vi",
        base: 0x7c00_3057,
        kind: VKind::ViSimm,
    },
    // Multiply / divide / multiply-add / reduction
    VOp {
        name: "vmul.vv",
        base: 0x9400_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmul.vx",
        base: 0x9400_6057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vmulh.vv",
        base: 0x9c00_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmulhu.vv",
        base: 0x9000_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vdivu.vv",
        base: 0x8000_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vdiv.vv",
        base: 0x8400_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vremu.vv",
        base: 0x8800_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vrem.vv",
        base: 0x8c00_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmacc.vv",
        base: 0xb400_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmacc.vx",
        base: 0xb400_6057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vnmsac.vv",
        base: 0xbc00_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vmadd.vv",
        base: 0xa400_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vredsum.vs",
        base: 0x0000_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vredmax.vs",
        base: 0x1c00_2057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vredmin.vs",
        base: 0x1400_2057,
        kind: VKind::Vv,
    },
    // Floating-point vector
    VOp {
        name: "vfadd.vv",
        base: 0x0000_1057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vfadd.vf",
        base: 0x0000_5057,
        kind: VKind::Vf,
    },
    VOp {
        name: "vfsub.vv",
        base: 0x0800_1057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vfsub.vf",
        base: 0x0800_5057,
        kind: VKind::Vf,
    },
    VOp {
        name: "vfmul.vv",
        base: 0x9000_1057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vfmul.vf",
        base: 0x9000_5057,
        kind: VKind::Vf,
    },
    VOp {
        name: "vfdiv.vv",
        base: 0x8000_1057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vfdiv.vf",
        base: 0x8000_5057,
        kind: VKind::Vf,
    },
    VOp {
        name: "vfmacc.vv",
        base: 0xb000_1057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vfmacc.vf",
        base: 0xb000_5057,
        kind: VKind::Vf,
    },
    VOp {
        name: "vfsqrt.v",
        base: 0x4c00_1057,
        kind: VKind::Unary,
    },
    // Slide / gather / mask / move
    VOp {
        name: "vslideup.vx",
        base: 0x3800_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vslideup.vi",
        base: 0x3800_3057,
        kind: VKind::ViZimm,
    },
    VOp {
        name: "vslidedown.vx",
        base: 0x3c00_4057,
        kind: VKind::Vx,
    },
    VOp {
        name: "vslidedown.vi",
        base: 0x3c00_3057,
        kind: VKind::ViZimm,
    },
    VOp {
        name: "vrgather.vv",
        base: 0x3000_0057,
        kind: VKind::Vv,
    },
    VOp {
        name: "vrgather.vi",
        base: 0x3000_3057,
        kind: VKind::ViZimm,
    },
    VOp {
        name: "vmv.v.v",
        base: 0x5e00_0057,
        kind: VKind::MvVv,
    },
    VOp {
        name: "vmv.v.x",
        base: 0x5e00_4057,
        kind: VKind::MvVx,
    },
    VOp {
        name: "vmv.v.i",
        base: 0x5e00_3057,
        kind: VKind::MvVi,
    },
    VOp {
        name: "vfmv.v.f",
        base: 0x5e00_5057,
        kind: VKind::MvVf,
    },
    VOp {
        name: "vmv.x.s",
        base: 0x4200_2057,
        kind: VKind::MvXv,
    },
    VOp {
        name: "vmv.s.x",
        base: 0x4200_6057,
        kind: VKind::MvVx,
    },
    VOp {
        name: "vfmv.f.s",
        base: 0x4200_1057,
        kind: VKind::MvFv,
    },
    VOp {
        name: "vfmv.s.f",
        base: 0x4200_5057,
        kind: VKind::MvVf,
    },
    VOp {
        name: "vcpop.m",
        base: 0x4008_2057,
        kind: VKind::MaskRd,
    },
    VOp {
        name: "vfirst.m",
        base: 0x4008_a057,
        kind: VKind::MaskRd,
    },
    VOp {
        name: "vid.v",
        base: 0x5008_a057,
        kind: VKind::Vid,
    },
    // Loads & stores
    VOp {
        name: "vle8.v",
        base: 0x0000_0007,
        kind: VKind::UnitLoad,
    },
    VOp {
        name: "vle16.v",
        base: 0x0000_5007,
        kind: VKind::UnitLoad,
    },
    VOp {
        name: "vle32.v",
        base: 0x0000_6007,
        kind: VKind::UnitLoad,
    },
    VOp {
        name: "vle64.v",
        base: 0x0000_7007,
        kind: VKind::UnitLoad,
    },
    VOp {
        name: "vle8ff.v",
        base: 0x0100_0007,
        kind: VKind::UnitLoad,
    },
    VOp {
        name: "vle16ff.v",
        base: 0x0100_5007,
        kind: VKind::UnitLoad,
    },
    VOp {
        name: "vle32ff.v",
        base: 0x0100_6007,
        kind: VKind::UnitLoad,
    },
    VOp {
        name: "vle64ff.v",
        base: 0x0100_7007,
        kind: VKind::UnitLoad,
    },
    VOp {
        name: "vse8.v",
        base: 0x0000_0027,
        kind: VKind::UnitStore,
    },
    VOp {
        name: "vse16.v",
        base: 0x0000_5027,
        kind: VKind::UnitStore,
    },
    VOp {
        name: "vse32.v",
        base: 0x0000_6027,
        kind: VKind::UnitStore,
    },
    VOp {
        name: "vse64.v",
        base: 0x0000_7027,
        kind: VKind::UnitStore,
    },
    VOp {
        name: "vlse8.v",
        base: 0x0800_0007,
        kind: VKind::StrideLoad,
    },
    VOp {
        name: "vlse16.v",
        base: 0x0800_5007,
        kind: VKind::StrideLoad,
    },
    VOp {
        name: "vlse32.v",
        base: 0x0800_6007,
        kind: VKind::StrideLoad,
    },
    VOp {
        name: "vlse64.v",
        base: 0x0800_7007,
        kind: VKind::StrideLoad,
    },
    VOp {
        name: "vsse8.v",
        base: 0x0800_0027,
        kind: VKind::StrideStore,
    },
    VOp {
        name: "vsse16.v",
        base: 0x0800_5027,
        kind: VKind::StrideStore,
    },
    VOp {
        name: "vsse32.v",
        base: 0x0800_6027,
        kind: VKind::StrideStore,
    },
    VOp {
        name: "vsse64.v",
        base: 0x0800_7027,
        kind: VKind::StrideStore,
    },
    VOp {
        name: "vluxei8.v",
        base: 0x0400_0007,
        kind: VKind::IdxLoad,
    },
    VOp {
        name: "vluxei16.v",
        base: 0x0400_5007,
        kind: VKind::IdxLoad,
    },
    VOp {
        name: "vluxei32.v",
        base: 0x0400_6007,
        kind: VKind::IdxLoad,
    },
    VOp {
        name: "vluxei64.v",
        base: 0x0400_7007,
        kind: VKind::IdxLoad,
    },
    VOp {
        name: "vloxei8.v",
        base: 0x0c00_0007,
        kind: VKind::IdxLoad,
    },
    VOp {
        name: "vloxei16.v",
        base: 0x0c00_5007,
        kind: VKind::IdxLoad,
    },
    VOp {
        name: "vloxei32.v",
        base: 0x0c00_6007,
        kind: VKind::IdxLoad,
    },
    VOp {
        name: "vloxei64.v",
        base: 0x0c00_7007,
        kind: VKind::IdxLoad,
    },
    VOp {
        name: "vsuxei8.v",
        base: 0x0400_0027,
        kind: VKind::IdxStore,
    },
    VOp {
        name: "vsuxei16.v",
        base: 0x0400_5027,
        kind: VKind::IdxStore,
    },
    VOp {
        name: "vsuxei32.v",
        base: 0x0400_6027,
        kind: VKind::IdxStore,
    },
    VOp {
        name: "vsuxei64.v",
        base: 0x0400_7027,
        kind: VKind::IdxStore,
    },
    VOp {
        name: "vsoxei8.v",
        base: 0x0c00_0027,
        kind: VKind::IdxStore,
    },
    VOp {
        name: "vsoxei16.v",
        base: 0x0c00_5027,
        kind: VKind::IdxStore,
    },
    VOp {
        name: "vsoxei32.v",
        base: 0x0c00_6027,
        kind: VKind::IdxStore,
    },
    VOp {
        name: "vsoxei64.v",
        base: 0x0c00_7027,
        kind: VKind::IdxStore,
    },
    VOp {
        name: "vlm.v",
        base: 0x02b0_0007,
        kind: VKind::WholeLoad,
    },
    VOp {
        name: "vsm.v",
        base: 0x02b0_0027,
        kind: VKind::WholeStore,
    },
    VOp {
        name: "vl1r.v",
        base: 0x0280_0007,
        kind: VKind::WholeLoad,
    },
    VOp {
        name: "vl2r.v",
        base: 0x2280_0007,
        kind: VKind::WholeLoad,
    },
    VOp {
        name: "vl4r.v",
        base: 0x6280_0007,
        kind: VKind::WholeLoad,
    },
    VOp {
        name: "vl8r.v",
        base: 0xe280_0007,
        kind: VKind::WholeLoad,
    },
    VOp {
        name: "vs1r.v",
        base: 0x0280_0027,
        kind: VKind::WholeStore,
    },
    VOp {
        name: "vs2r.v",
        base: 0x2280_0027,
        kind: VKind::WholeStore,
    },
    VOp {
        name: "vs4r.v",
        base: 0x6280_0027,
        kind: VKind::WholeStore,
    },
    VOp {
        name: "vs8r.v",
        base: 0xe280_0027,
        kind: VKind::WholeStore,
    },
];

fn parse_vtype_flags(ops: &[Operand], start: usize) -> Result<u32> {
    let flags = ops.get(start..).unwrap_or(&[]);
    let mut sew: Option<u32> = None;
    let mut lmul: u32 = 0; // default m1
    let mut vta: u32 = 0; // default tu
    let mut vma: u32 = 0; // default mu
    for op in flags {
        let Operand::Immediate(Expr::Symbol { name, .. }) = op else {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        };
        match name.to_ascii_lowercase().as_str() {
            "e8" => sew = Some(0),
            "e16" => sew = Some(1),
            "e32" => sew = Some(2),
            "e64" => sew = Some(3),
            "m1" => lmul = 0,
            "m2" => lmul = 1,
            "m4" => lmul = 2,
            "m8" => lmul = 3,
            "mf8" => lmul = 5,
            "mf4" => lmul = 6,
            "mf2" => lmul = 7,
            "tu" => vta = 0,
            "ta" => vta = 1,
            "mu" => vma = 0,
            "ma" => vma = 1,
            _ => return Err(Error::new(ErrorKind::InvalidOperand)),
        }
    }
    let sew = sew.ok_or(Error::new(ErrorKind::InvalidOperand))?;
    Ok((vma << 7) | (vta << 6) | (sew << 3) | lmul)
}

fn opt_mask(ops: &[Operand], base_len: usize) -> Result<u32> {
    if ops.len() == base_len {
        return Ok(1);
    }
    if ops.len() == base_len + 1 {
        let _ = reg_at(ops, base_len, RegClass::VecMask)?;
        return Ok(0);
    }
    Err(Error::new(ErrorKind::OperandCount))
}

fn zero_mem_base(ops: &[Operand], idx: usize) -> Result<u8> {
    let mem = mem_at(ops, idx)?;
    if let Some(expr) = mem.offset() {
        let v = stratum_gas_expr::eval(expr, &|_| None)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        if v != 0 {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
    }
    Ok(mem.base().number())
}

fn simm5(val: i128) -> Result<u32> {
    if (-16..=15).contains(&val) {
        Ok(u32::try_from(val & 0x1f).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn zimm5(val: i128) -> Result<u32> {
    if (0..=31).contains(&val) {
        Ok(u32::try_from(val).unwrap_or(0))
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "single table-driven vector encoder covers vset* and all V instruction shapes"
)]
pub(crate) fn try_encode(mnemonic: &str, ops: &[Operand], bytes: &mut Vec<u8>) -> Result<bool> {
    if mnemonic == "vsetvli" {
        if ops.len() < 3 {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        let rd = gpr_at(ops, 0)?.number();
        let rs1 = gpr_at(ops, 1)?.number();
        let vtype = parse_vtype_flags(ops, 2)?;
        let word = (vtype << 20) | (u32::from(rs1) << 15) | (7 << 12) | (u32::from(rd) << 7) | 0x57;
        bytes.extend_from_slice(&word.to_le_bytes());
        return Ok(true);
    }
    if mnemonic == "vsetivli" {
        if ops.len() < 3 {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        let rd = gpr_at(ops, 0)?.number();
        let uimm5 = zimm5(imm_at(ops, 1)?)?;
        let vtype = parse_vtype_flags(ops, 2)?;
        let word =
            (0x3 << 30) | (vtype << 20) | (uimm5 << 15) | (7 << 12) | (u32::from(rd) << 7) | 0x57;
        bytes.extend_from_slice(&word.to_le_bytes());
        return Ok(true);
    }
    if mnemonic == "vsetvl" {
        if ops.len() != 3 {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        let rd = gpr_at(ops, 0)?.number();
        let rs1 = gpr_at(ops, 1)?.number();
        let rs2 = gpr_at(ops, 2)?.number();
        let word = (0x40 << 25)
            | (u32::from(rs2) << 20)
            | (u32::from(rs1) << 15)
            | (7 << 12)
            | (u32::from(rd) << 7)
            | 0x57;
        bytes.extend_from_slice(&word.to_le_bytes());
        return Ok(true);
    }

    let Some(def) = V_OPS.iter().find(|def| def.name == mnemonic) else {
        return Ok(false);
    };
    let word = match def.kind {
        VKind::Vv | VKind::Vx | VKind::Vf => {
            let vm = opt_mask(ops, 3)?;
            let vd = reg_at(ops, 0, RegClass::Vec)?.number();
            let vs2 = reg_at(ops, 1, RegClass::Vec)?.number();
            let s1_cls = match def.kind {
                VKind::Vv => RegClass::Vec,
                VKind::Vx => RegClass::Gpr,
                _ => RegClass::Fpr,
            };
            let s1 = reg_at(ops, 2, s1_cls)?.number();
            def.base
                | (vm << 25)
                | (u32::from(vs2) << 20)
                | (u32::from(s1) << 15)
                | (u32::from(vd) << 7)
        }
        VKind::ViSimm | VKind::ViZimm => {
            let vm = opt_mask(ops, 3)?;
            let vd = reg_at(ops, 0, RegClass::Vec)?.number();
            let vs2 = reg_at(ops, 1, RegClass::Vec)?.number();
            let imm = if matches!(def.kind, VKind::ViSimm) {
                simm5(imm_at(ops, 2)?)?
            } else {
                zimm5(imm_at(ops, 2)?)?
            };
            def.base | (vm << 25) | (u32::from(vs2) << 20) | (imm << 15) | (u32::from(vd) << 7)
        }
        VKind::Unary | VKind::MaskRd => {
            let vm = opt_mask(ops, 2)?;
            let d_cls = if matches!(def.kind, VKind::MaskRd) {
                RegClass::Gpr
            } else {
                RegClass::Vec
            };
            let d = reg_at(ops, 0, d_cls)?.number();
            let vs2 = reg_at(ops, 1, RegClass::Vec)?.number();
            def.base | (vm << 25) | (u32::from(vs2) << 20) | (u32::from(d) << 7)
        }
        VKind::MvVv | VKind::MvVx | VKind::MvVf => {
            if ops.len() != 2 {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            let vd = reg_at(ops, 0, RegClass::Vec)?.number();
            let s1_cls = match def.kind {
                VKind::MvVv => RegClass::Vec,
                VKind::MvVx => RegClass::Gpr,
                _ => RegClass::Fpr,
            };
            let s1 = reg_at(ops, 1, s1_cls)?.number();
            def.base | (u32::from(s1) << 15) | (u32::from(vd) << 7)
        }
        VKind::MvVi => {
            if ops.len() != 2 {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            let vd = reg_at(ops, 0, RegClass::Vec)?.number();
            let imm = simm5(imm_at(ops, 1)?)?;
            def.base | (imm << 15) | (u32::from(vd) << 7)
        }
        VKind::MvXv | VKind::MvFv => {
            if ops.len() != 2 {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            let d_cls = if matches!(def.kind, VKind::MvFv) {
                RegClass::Fpr
            } else {
                RegClass::Gpr
            };
            let d = reg_at(ops, 0, d_cls)?.number();
            let vs2 = reg_at(ops, 1, RegClass::Vec)?.number();
            def.base | (u32::from(vs2) << 20) | (u32::from(d) << 7)
        }
        VKind::Vid => {
            let vm = opt_mask(ops, 1)?;
            let vd = reg_at(ops, 0, RegClass::Vec)?.number();
            def.base | (vm << 25) | (u32::from(vd) << 7)
        }
        VKind::UnitLoad | VKind::UnitStore => {
            let vm = opt_mask(ops, 2)?;
            let v = reg_at(ops, 0, RegClass::Vec)?.number();
            let base = zero_mem_base(ops, 1)?;
            def.base | (vm << 25) | (u32::from(base) << 15) | (u32::from(v) << 7)
        }
        VKind::WholeLoad | VKind::WholeStore => {
            if ops.len() != 2 {
                return Err(Error::new(ErrorKind::OperandCount));
            }
            let v = reg_at(ops, 0, RegClass::Vec)?.number();
            let base = zero_mem_base(ops, 1)?;
            def.base | (u32::from(base) << 15) | (u32::from(v) << 7)
        }
        VKind::StrideLoad | VKind::StrideStore => {
            let vm = opt_mask(ops, 3)?;
            let v = reg_at(ops, 0, RegClass::Vec)?.number();
            let base = zero_mem_base(ops, 1)?;
            let rs2 = gpr_at(ops, 2)?.number();
            def.base
                | (vm << 25)
                | (u32::from(rs2) << 20)
                | (u32::from(base) << 15)
                | (u32::from(v) << 7)
        }
        VKind::IdxLoad | VKind::IdxStore => {
            let vm = opt_mask(ops, 3)?;
            let v = reg_at(ops, 0, RegClass::Vec)?.number();
            let base = zero_mem_base(ops, 1)?;
            let vs2 = reg_at(ops, 2, RegClass::Vec)?.number();
            def.base
                | (vm << 25)
                | (u32::from(vs2) << 20)
                | (u32::from(base) << 15)
                | (u32::from(v) << 7)
        }
    };
    bytes.extend_from_slice(&word.to_le_bytes());
    Ok(true)
}

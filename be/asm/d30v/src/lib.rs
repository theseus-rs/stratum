#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod decode;
mod encode;

pub use encode::Unit;

use alloc::vec;
use alloc::vec::Vec;
use encode::{Encoded, NOP_SUB31, pair_be};
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Mitsubishi/Renesas D30V neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 64-bit big-endian D30V VLIW ISA specification covering short 31-bit MU/IU/Either sub-instructions, execution predicates, and long 64-bit split-immediate forms",
    },
    TableProvenance {
        source: "Stratum first-party D30V backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 64-bit big-endian D30V VLIW packet encoder/decoder plus raw insn64/insn8 preservation fallback",
    },
];

/// Total number of declared D30V instruction forms plus VLIW packet and raw preservation forms.
pub const INSTRUCTION_FORMS: usize = 138;

/// Representative smoke-test instruction definitions for the D30V backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x00F0_0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0xF0, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00],
        big: Some(&[0x00, 0xF0, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0080_0000,
        mnemonic: "reit",
        operands: &[],
        little: &[0x00, 0x80, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00],
        big: Some(&[0x00, 0x80, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00]),
    },
];

/// Metadata for the structured D30V backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::D30v,
    aliases: &["d30v", "d30v-unknown-elf"],
    modes: &["d30v-vliw64"],
    features: &[
        "big-endian",
        "vliw-64",
        "dual-issue",
        "predicated-execution",
        "simd-2h",
        "raw-fallback",
    ],
    operand_kinds: &[
        "register",
        "accumulator",
        "flag",
        "control-register",
        "memory",
        "immediate",
        "sub31-pair",
        "raw-qword",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// D30V structured VLIW assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the D30V backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::D30v
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the D30V backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }

    /// Encodes a single 31-bit short sub-instruction and returns `(sub31, unit)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the instruction cannot be encoded as a 31-bit short D30V sub-instruction.
    pub fn encode_short_sub(
        self,
        module: &AsmModule,
        instruction: &Instruction,
    ) -> Result<(u32, Unit)> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        match encode::encode_mnemonic(module, mnemonic, &instruction.operands, false)? {
            Encoded::Short(sub, unit) => Ok((sub, unit)),
            Encoded::Long(_, _) => Err(Error::Unsupported("d30v long form in short slot")),
        }
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        let ops = instruction.operands.as_slice();

        if mnemonic.eq_ignore_ascii_case("insn8") {
            let v = encode::single_imm(ops)?;
            let byte = u8::try_from(v).map_err(|_| Error::ValueOutOfRange("d30v insn8"))?;
            return Ok(vec![byte]);
        }
        if mnemonic.eq_ignore_ascii_case("insn64") {
            let v = encode::single_imm(ops)?;
            let word = u64::try_from(v).map_err(|_| Error::ValueOutOfRange("d30v insn64"))?;
            return Ok(word.to_be_bytes().to_vec());
        }
        if let Some((l_msb, r_msb)) = packet_fm(mnemonic) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d30v packet operand count"));
            };
            let sub_l = encode::u32_range(encode::imm_val(o0)?, 0, 0x7FFF_FFFF, "d30v sub_l")?;
            let sub_r = encode::u32_range(encode::imm_val(o1)?, 0, 0x7FFF_FFFF, "d30v sub_r")?;
            return Ok(pair_be(l_msb | sub_l, r_msb | sub_r));
        }

        match encode::encode_mnemonic(module, mnemonic, ops, false)? {
            Encoded::Short(sub, Unit::Either | Unit::Mu) => Ok(pair_be(sub, NOP_SUB31)),
            Encoded::Short(sub, Unit::Iu) => Ok(pair_be(NOP_SUB31, sub)),
            Encoded::Long(w_l, w_r) => Ok(pair_be(w_l, w_r)),
        }
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(&[b0, b1, b2, b3, b4, b5, b6, b7, ..]) = bytes.get(..) else {
            let Some(&first) = bytes.first() else {
                return Ok(None);
            };
            let ops = vec![Operand::Immediate(Expr::Integer(i128::from(first)))];
            let insn = make_insn(module, u32::from(first), "insn8", ops, vec![first], false)?;
            return Ok(Some((insn, 1)));
        };
        let w_l = u32::from_be_bytes([b0, b1, b2, b3]);
        let w_r = u32::from_be_bytes([b4, b5, b6, b7]);
        let raw = vec![b0, b1, b2, b3, b4, b5, b6, b7];
        let insn = decode_packet(module, w_l, w_r, raw)?;
        Ok(Some((insn, 8)))
    }
}

/// Returns the D30V backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

fn packet_fm(mnemonic: &str) -> Option<(u32, u32)> {
    if mnemonic.eq_ignore_ascii_case("pkt.par") {
        Some((0, 0))
    } else if mnemonic.eq_ignore_ascii_case("pkt.lr") {
        Some((0, 0x8000_0000))
    } else if mnemonic.eq_ignore_ascii_case("pkt.rl") {
        Some((0x8000_0000, 0))
    } else {
        None
    }
}

fn decode_packet(module: &mut AsmModule, w_l: u32, w_r: u32, raw: Vec<u8>) -> Result<Instruction> {
    let fm = ((w_l >> 31) << 1) | (w_r >> 31);
    if fm == 3 {
        if let Some((name, ops)) = decode::decode_long(module, w_l, w_r)? {
            return make_insn(module, w_l, &name, ops, raw, true);
        }
        return make_raw64(module, w_l, w_r, raw);
    }

    let sub_l = w_l & 0x7FFF_FFFF;
    let sub_r = w_r & 0x7FFF_FFFF;
    let dec_l = decode::decode_short(module, sub_l)?;
    let dec_r = decode::decode_short(module, sub_r)?;

    if fm == 0 {
        if sub_l == NOP_SUB31 && sub_r == NOP_SUB31 {
            return make_insn(module, w_l, "nop", Vec::new(), raw, true);
        }
        if sub_r == NOP_SUB31
            && let Some((name, ops, Unit::Either | Unit::Mu)) = dec_l
        {
            return make_insn(module, w_l, &name, ops, raw, true);
        }
        if sub_l == NOP_SUB31
            && let Some((name, ops, Unit::Iu)) = dec_r
        {
            return make_insn(module, w_r, &name, ops, raw, true);
        }
    }

    if dec_l.is_some() && dec_r.is_some() {
        let name = match fm {
            0 => "pkt.par",
            1 => "pkt.lr",
            _ => "pkt.rl",
        };
        let ops = vec![
            Operand::Immediate(Expr::Integer(i128::from(sub_l))),
            Operand::Immediate(Expr::Integer(i128::from(sub_r))),
        ];
        return make_insn(module, w_l, name, ops, raw, true);
    }

    make_raw64(module, w_l, w_r, raw)
}

fn make_raw64(module: &mut AsmModule, w_l: u32, w_r: u32, raw: Vec<u8>) -> Result<Instruction> {
    let qword = (u64::from(w_l) << 32) | u64::from(w_r);
    let ops = vec![Operand::Immediate(Expr::Integer(i128::from(qword)))];
    make_insn(module, w_l, "insn64", ops, raw, false)
}

fn make_insn(
    module: &mut AsmModule,
    opcode: u32,
    mnemonic: &str,
    operands: Vec<Operand>,
    raw: Vec<u8>,
    canonical: bool,
) -> Result<Instruction> {
    let mnemonic = module.intern(mnemonic)?;
    let mut insn = Instruction::new(opcode, mnemonic);
    insn.operands = operands;
    insn.encoding = Some(InstructionEncoding {
        bytes: raw,
        canonical,
    });
    Ok(insn)
}

#[cfg(test)]
mod tests {
    use super::{Backend, INSTRUCTION_FORMS, INSTRUCTIONS, METADATA, Unit, backend};
    use crate::encode::{NOP_SUB31, pair_be};
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };

    fn rt64(backend: Backend, module: &mut AsmModule, w_l: u32, w_r: u32) -> Instruction {
        let bytes = pair_be(w_l, w_r);
        let (mut insn, consumed) = backend.decode_instruction(module, &bytes).unwrap().unwrap();
        assert_eq!(consumed, 8);
        insn.encoding = None;
        assert_eq!(backend.encode_instruction(module, &insn).unwrap(), bytes);
        insn
    }

    #[test]
    fn metadata_and_round_trips_all_short_and_long_d30v_groups() {
        let backend = backend();
        assert_eq!(Backend.family(), IsaFamily::D30v);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        const {
            assert!(INSTRUCTION_FORMS == 138);
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D30v));
        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );

        // Short standalone Left (Either/Mu)
        let left_subs: &[u32] = &[
            NOP_SUB31,
            0x0080_0000, // reit
            0x1800_1083, // add/tx r1, r2, r3
            0x2808_10BF, // add/fx r1, r2, -1
            0x3880_1080, // abs/xt r1, r2
            0x4390_1080, // not/xf r1, r2
            0x5308_1084, // sra/tt r1, r2, 4
            0x6200_3084, // btst/tf f3, r2, r4
            0x0208_3085, // btst f3, r2, 5
            0x0218_109F, // bnot r1, r2, 31
            0x0280_1083, // andfg f1, f2, f3
            0x0288_1095, // andfg f1, f2, 21
            0x0290_1080, // notfg f1, f2
            0x02C0_9083, // cmpne f1, r2, r3
            0x02C8_90BF, // cmpne f1, r2, -1
            0x02DA_D0BF, // cmpule f5, r2, 63
            0x0440_1083, // ldw r1, @(r2, r3)
            0x0444_1083, // ldw r1, @(r2+, r3)
            0x044C_1083, // ldw r1, @(r2-, r3)
            0x0448_10BF, // ldw r1, @(r2, -1)
            0x0460_2083, // ld2w r2, @(r2, r3)
            0x0474_0085, // modinc r2, 5
            0x047C_00BF, // moddec r2, -1
            0x0000_0005, // bra r5
            0x0008_0004, // bra 32
            0x0040_1005, // bratzr r1, r5
            0x0048_1FFF, // bratzr r1, -8
            0x0148_2004, // dbrai 16, 32
            0x01A8_3004, // repeati 3, 32
            0x0090_0005, // trap r5
            0x0098_0007, // trap 7
            0x00E0_0080, // mvtsys cr0, r2
            0x00E0_0081, // mvtsys pswl, r2
            0x00E0_0082, // mvtsys pswh, r2
            0x00E0_3083, // mvtsys f3, r2
            0x01E0_11C0, // mvfsys r1, cr7
        ];
        for &sub in left_subs {
            let _ = rt64(backend, &mut module, sub, NOP_SUB31);
        }
    }

    #[test]
    fn round_trips_iu_long_packets_and_fallbacks() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D30v));

        // Short standalone Right (IU-only)
        for sub in [
            0x0A00_1083, // mul2h
            0x0A18_20BF, // mulx2h even ra + simm6
            0x0AF0_1083, // mvtacc a1, r2, r3
            0x0B44_1083, // mac1
            0x0B88_0085, // mulx a0, r2, 5
            0x0B90_1083, // mulxs a1, r2, r3
            0x0BF8_1045, // mvfacc r1, a1, 5
        ] {
            let _ = rt64(backend, &mut module, NOP_SUB31, sub);
        }

        // Long 64-bit forms (FM = 11)
        let imm32 = 0x2A4C_6E80_u32;
        let lo_r = 0x8000_0000 | (((imm32 >> 18) & 0xFF) << 20) | (imm32 & 0x3_FFFF);
        let hi_imm = (imm32 >> 26) & 0x3F;
        for base in [
            0x8808_1080, // add.l
            0x82C8_9080, // cmpne.l
            0x82DA_D080, // cmpule.l
            0x8448_1080, // ldw.l
            0x8468_2080, // ld2w.l (even ra)
            0x8008_0000, // bra.l
            0x8048_1000, // bratzr.l
            0x8148_2000, // dbrai.l
            0x81A8_3000, // repeati.l
        ] {
            let _ = rt64(backend, &mut module, base | hi_imm, lo_r);
        }

        // Packets (||, ->, <-) and raw fallbacks (insn64, insn8)
        let _ = rt64(backend, &mut module, 0x0800_1083, 0x0B00_4146);
        let _ = rt64(backend, &mut module, NOP_SUB31, 0x0800_1083);
        let _ = rt64(backend, &mut module, 0x0800_1083, 0x80F0_0000);
        let _ = rt64(backend, &mut module, 0x8800_1083, 0x00F0_0000);
        // Unallocated -> insn64
        for (wl, wr) in [
            (0xF000_0000, 0x8000_0000),           // cc = 7 long
            (0x8808_1080, 0x9000_0000),           // bad W_R header
            (0x80FF_0000, 0x8000_0000),           // unallocated long
            (0x8468_1080 | hi_imm, lo_r),         // ld2w.l with odd ra
            (0x8048_1040, 0x8000_0000),           // br2 long with rb != 0
            (0x8000_0000, 0x8000_0000),           // long without I=1
            (0x70F0_0000, NOP_SUB31),             // cc = 7 short
            (0x0200_8080, NOP_SUB31),             // btst ra >= 8
            (0x0208_109F | 0x20, NOP_SUB31),      // btst rc >= 32
            (0x0290_8080, NOP_SUB31),             // notfg ra >= 8
            (0x0290_1200, NOP_SUB31),             // notfg rb >= 8
            (0x0280_8080, NOP_SUB31),             // andfg ra >= 8
            (0x0280_1200, NOP_SUB31),             // andfg rb >= 8
            (0x0280_1088, NOP_SUB31),             // andfg rc >= 8
            (0x0460_1083, NOP_SUB31),             // ld2w with odd ra
            (0x0040_1040, NOP_SUB31),             // br12 reg with rb != 0
            (0x0000_0040, NOP_SUB31),             // br1 reg with non-zero bits[17:6]
            (0x00E0_0083 | (8 << 12), NOP_SUB31), // invalid sys flag
            (0x00E0_1081, NOP_SUB31),             // invalid pswl cr != 0
            (0x00E0_1082, NOP_SUB31),             // invalid pswh cr != 0
            (0x01E0_14C0, NOP_SUB31),             // mvfsys invalid cr19
            (0x0098_0020, NOP_SUB31),             // trap imm >= 32
            (0x0A18_10BF, NOP_SUB31),             // mulx2h odd ra
            (0x0AF0_2083, NOP_SUB31),             // mvtacc ra >= 2
            (0x0B80_2083, NOP_SUB31),             // mulx ra >= 2
            (0x0BF0_1083, NOP_SUB31),             // mvfacc rb >= 2
            (0x07FF_FFFF, NOP_SUB31),             // unallocated short left
            (NOP_SUB31, 0x07FF_FFFF),             // unallocated short right
        ] {
            let insn = rt64(backend, &mut module, wl, wr);
            assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn64");
        }

        // Trailing < 8 bytes -> insn8
        let (mut i8, c) = backend
            .decode_instruction(&mut module, &[0x42, 0x99])
            .unwrap()
            .unwrap();
        assert_eq!(c, 1);
        i8.encoding = None;
        assert_eq!(backend.encode_instruction(&module, &i8).unwrap(), [0x42]);
    }

    fn reg(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: module.intern(name).unwrap(),
            class: None,
            index: None,
        }
    }

    fn mem(
        base: Option<Register>,
        index: Option<Register>,
        scale: u8,
        displacement: Option<Expr>,
    ) -> Operand {
        Operand::Memory(MemoryOperand {
            base,
            index,
            scale,
            displacement,
        })
    }

    #[test]
    #[expect(clippy::too_many_lines, reason = "error-path coverage matrix")]
    fn covers_aliases_short_sub_and_error_paths() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D30v));
        let r0 = reg(&mut module, "r0");
        let r1 = reg(&mut module, "r1");
        let sp = reg(&mut module, "sp");
        let link = reg(&mut module, "link");
        let a0 = reg(&mut module, "a0");
        let f0 = reg(&mut module, "f0");
        let sym = module.intern("lbl").unwrap();

        // Check encode_short_sub + aliases
        let mut insn = Instruction::new(0, module.intern("add/al").unwrap());
        insn.operands = vec![
            Operand::Register(link),
            Operand::Register(sp),
            Operand::Register(r0),
        ];
        assert_eq!(
            backend.encode_short_sub(&module, &insn).unwrap(),
            (0x0803_EFC0, Unit::Either)
        );
        let mut long_insn = Instruction::new(0, module.intern("add.l").unwrap());
        long_insn.operands = vec![
            Operand::Register(r0),
            Operand::Register(r0),
            Operand::Immediate(Expr::Integer(1)),
        ];
        assert!(backend.encode_short_sub(&module, &long_insn).is_err());

        // Check control register aliases
        for alias in [
            "psw", "pswl", "pswh", "bpsw", "pc", "bpc", "dpsw", "dpc", "rpt_c", "rpt_s", "rpt_e",
            "mod_s", "mod_e", "iba", "eit_vb", "int_s", "int_m", "s", "v", "va", "c", "f0", "f1",
            "f2", "f3", "cr18",
        ] {
            let mut m = Instruction::new(0, module.intern("mvfsys").unwrap());
            m.operands = vec![
                Operand::Register(r0),
                Operand::Register(reg(&mut module, alias)),
            ];
            assert!(backend.encode_instruction(&module, &m).is_ok(), "{alias}");
        }

        let mut ldw_none = Instruction::new(0, module.intern("ldw").unwrap());
        ldw_none.operands = vec![Operand::Register(r0), mem(Some(r0), None, 1, None)];
        assert_eq!(
            backend.encode_instruction(&module, &ldw_none).unwrap(),
            pair_be(0x0448_0000, NOP_SUB31)
        );
        // Auto-promotion to long form when immediate/displacement exceeds short 6-bit range.
        let mut cmp_auto_long = Instruction::new(0, module.intern("cmpeq").unwrap());
        cmp_auto_long.operands = vec![
            Operand::Register(f0),
            Operand::Register(r0),
            Operand::Immediate(Expr::Integer(100)),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &cmp_auto_long).unwrap(),
            pair_be(0x82C8_0000, 0x8000_0064)
        );
        let mut ldw_auto_long = Instruction::new(0, module.intern("ldw").unwrap());
        ldw_auto_long.operands = vec![
            Operand::Register(r0),
            mem(Some(r0), None, 1, Some(Expr::Integer(100))),
        ];
        assert_eq!(
            backend.encode_instruction(&module, &ldw_auto_long).unwrap(),
            pair_be(0x8448_0000, 0x8000_0064)
        );
        let mut mul2h_bad = Instruction::new(0, module.intern("mul2h").unwrap());
        mul2h_bad.operands = vec![Operand::Register(r0)];
        assert!(backend.encode_instruction(&module, &mul2h_bad).is_err());

        let errs: &[(&str, Vec<Operand>)] = &[
            ("insn8", vec![Operand::Immediate(Expr::Integer(256))]),
            ("insn8", vec![]),
            ("insn64", vec![Operand::Immediate(Expr::Integer(-1))]),
            ("pkt.par", vec![]),
            (
                "pkt.par",
                vec![
                    Operand::Immediate(Expr::Integer(0x8000_0000)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            ("bogus", vec![]),
            ("add/bad", vec![]),
            (
                "add.l",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(1_i128 << 33)),
                ],
            ),
            ("abs", vec![]),
            ("abs.l", vec![Operand::Register(r0), Operand::Register(r0)]),
            (
                "sra",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(40)),
                ],
            ),
            (
                "add.s",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(40)),
                ],
            ),
            ("btst", vec![]),
            ("notfg", vec![]),
            ("andfg", vec![]),
            ("cmpeq", vec![]),
            (
                "cmpeq.s",
                vec![
                    Operand::Register(f0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(40)),
                ],
            ),
            (
                "cmpugt.s",
                vec![
                    Operand::Register(f0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(64)),
                ],
            ),
            ("add", vec![]),
            (
                "ld2w",
                vec![Operand::Register(r1), mem(Some(r0), None, 1, None)],
            ),
            ("ldw", vec![]),
            ("ldw", vec![Operand::Register(r0), mem(None, None, 1, None)]),
            (
                "ldw",
                vec![
                    Operand::Register(r0),
                    mem(Some(r0), Some(r1), 1, Some(Expr::Integer(0))),
                ],
            ),
            (
                "ldw",
                vec![Operand::Register(r0), mem(Some(r0), Some(r1), 4, None)],
            ),
            (
                "ldw",
                vec![Operand::Register(r0), mem(Some(r0), None, 2, None)],
            ),
            (
                "ldw",
                vec![
                    Operand::Register(r0),
                    mem(Some(r0), None, 1, Some(Expr::Symbol(sym))),
                ],
            ),
            (
                "ldw.s",
                vec![
                    Operand::Register(r0),
                    mem(Some(r0), None, 1, Some(Expr::Integer(40))),
                ],
            ),
            ("modinc", vec![]),
            (
                "modinc",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(40))],
            ),
            ("bra", vec![]),
            ("bra.s", vec![Operand::Immediate(Expr::Integer(0x10_0000))]),
            ("bra.s", vec![Operand::Immediate(Expr::Integer(-0x10_0001))]),
            ("bratzr", vec![]),
            (
                "bratzr.s",
                vec![
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(0x4000)),
                ],
            ),
            (
                "bratzr.s",
                vec![
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(-0x4001)),
                ],
            ),
            ("dbrai", vec![]),
            (
                "dbrai",
                vec![
                    Operand::Immediate(Expr::Integer(3)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "dbrai",
                vec![
                    Operand::Immediate(Expr::Integer(512)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            ("repeati", vec![]),
            ("nop", vec![Operand::Immediate(Expr::Integer(0))]),
            ("trap", vec![]),
            ("trap", vec![Operand::Immediate(Expr::Integer(-1))]),
            ("mvtsys", vec![]),
            ("mvfsys", vec![]),
            (
                "mvfsys",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(0))],
            ),
            (
                "mvfsys",
                vec![
                    Operand::Register(r0),
                    Operand::Register(reg(&mut module, "cr19")),
                ],
            ),
            (
                "mvfsys",
                vec![
                    Operand::Register(r0),
                    Operand::Register(reg(&mut module, "bad")),
                ],
            ),
            (
                "mvfsys",
                vec![
                    Operand::Register(r0),
                    Operand::Register(reg(&mut module, "crbad")),
                ],
            ),
            (
                "add",
                vec![
                    Operand::Register(reg(&mut module, "rbad")),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            ("mvtacc", vec![]),
            ("mulx", vec![]),
            (
                "mulx",
                vec![
                    Operand::Register(a0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(100)),
                ],
            ),
            (
                "mulx",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "mulx",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            ("mvfacc", vec![]),
            (
                "mvfacc",
                vec![
                    Operand::Register(r0),
                    Operand::Register(a0),
                    Operand::Immediate(Expr::Integer(100)),
                ],
            ),
            (
                "btst",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "btst",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "add",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "add",
                vec![
                    Operand::Register(reg(&mut module, "r64")),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "add",
                vec![
                    Operand::Register(reg(&mut module, "xx")),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "add",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Symbol(sym)),
                ],
            ),
            (
                "add",
                vec![
                    Operand::Register(a0),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
        ];
        for (mnem, ops) in errs {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(&module, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }

    #[test]
    fn branch_targets_round_trip_without_saved_encoding() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D30v));
        let imm = |v| Operand::Immediate(Expr::Integer(v));
        for (name, target, canonical) in [
            ("bra.s", 8, "bra"),
            ("bra", -0x10_0000, "bra"),
            ("bra", 0xF_FFF8, "bra"),
            ("bra", -0x10_0001, "bra.l"),
            ("bra.l", 9, "bra.l"),
            ("repeati", -0x4000, "repeati"),
            ("repeati", 0x3FF8, "repeati"),
            ("repeati", 0x4001, "repeati.l"),
            ("repeati.l/tx", -9, "repeati.l/tx"),
        ] {
            let mut insn = Instruction::new(0, module.intern(name).unwrap());
            if name.starts_with("repeati") {
                insn.operands.push(imm(6));
            }
            insn.operands.push(imm(target));
            let bytes = backend.encode_instruction(&module, &insn).unwrap();
            let (mut decoded, consumed) = backend
                .decode_instruction(&mut module, &bytes)
                .unwrap()
                .unwrap();
            assert_eq!(consumed, 8);
            decoded.encoding = None;
            assert_eq!(module.resolve(decoded.mnemonic).unwrap(), canonical);
            assert_eq!(decoded.operands, insn.operands);
            assert_eq!(
                backend.encode_instruction(&module, &decoded).unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn encodes_short_vs_long_branches() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D30v));

        for (mnem, disp, expected) in [
            (
                "bra",
                0x0_i128,
                [0x00, 0x08, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00],
            ),
            ("bra", 0x8, [0x00, 0x08, 0x00, 0x01, 0x00, 0xF0, 0x00, 0x00]),
            (
                "bra",
                -0x8,
                [0x00, 0x0B, 0xFF, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                0x4A28,
                [0x00, 0x08, 0x09, 0x45, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bsr",
                0x4A28,
                [0x00, 0x28, 0x09, 0x45, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "jmp",
                0x4A28,
                [0x00, 0x18, 0x09, 0x45, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "jsr",
                0x4A28,
                [0x00, 0x38, 0x09, 0x45, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                0x2_0000,
                [0x00, 0x08, 0x40, 0x00, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                0xF_FFFF,
                [0x00, 0x09, 0xFF, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra",
                -0x10_0000,
                [0x00, 0x0A, 0x00, 0x00, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "bra.l",
                0x4A28,
                [0x80, 0x08, 0x00, 0x00, 0x80, 0x00, 0x4A, 0x28],
            ),
            (
                "bra",
                0x10_0000,
                [0x80, 0x08, 0x00, 0x00, 0x80, 0x40, 0x00, 0x00],
            ),
            (
                "bra",
                0x1F_FFF8,
                [0x80, 0x08, 0x00, 0x00, 0x80, 0x73, 0xFF, 0xF8],
            ),
            (
                "bra",
                0x20_0000,
                [0x80, 0x08, 0x00, 0x00, 0x80, 0x80, 0x00, 0x00],
            ),
            (
                "bra",
                -0x10_0008,
                [0x80, 0x08, 0x00, 0x3F, 0x8F, 0xB3, 0xFF, 0xF8],
            ),
        ] {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = vec![Operand::Immediate(Expr::Integer(disp))];
            assert_eq!(
                backend.encode_instruction(&module, &insn).unwrap(),
                expected,
                "{mnem} {disp:#x}"
            );
        }
    }

    #[test]
    fn encodes_short_vs_long_repeats() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D30v));
        let r1 = reg(&mut module, "r1");

        for (mnem, first, disp, expected) in [
            (
                "repeati",
                Operand::Immediate(Expr::Integer(0x6)),
                0x1208_i128,
                [0x01, 0xA8, 0x62, 0x41, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                Operand::Immediate(Expr::Integer(0x6)),
                0x3FFF,
                [0x01, 0xA8, 0x67, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                Operand::Immediate(Expr::Integer(0x6)),
                -0x8,
                [0x01, 0xA8, 0x6F, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                Operand::Immediate(Expr::Integer(0x6)),
                -0x4000,
                [0x01, 0xA8, 0x68, 0x00, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeat",
                Operand::Register(r1),
                0x1208,
                [0x01, 0x88, 0x12, 0x41, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "dbra",
                Operand::Register(r1),
                0x3FF8,
                [0x01, 0x08, 0x17, 0xFF, 0x00, 0xF0, 0x00, 0x00],
            ),
            (
                "repeati",
                Operand::Immediate(Expr::Integer(0x6)),
                0x4000,
                [0x81, 0xA8, 0x60, 0x00, 0x80, 0x00, 0x40, 0x00],
            ),
            (
                "repeati.l",
                Operand::Immediate(Expr::Integer(0x6)),
                0x1208,
                [0x81, 0xA8, 0x60, 0x00, 0x80, 0x00, 0x12, 0x08],
            ),
            (
                "repeati",
                Operand::Immediate(Expr::Integer(0x6)),
                -0x4008,
                [0x81, 0xA8, 0x60, 0x3F, 0x8F, 0xF3, 0xBF, 0xF8],
            ),
            (
                "dbra",
                Operand::Register(r1),
                0x4A28,
                [0x81, 0x08, 0x10, 0x00, 0x80, 0x00, 0x4A, 0x28],
            ),
        ] {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = vec![first, Operand::Immediate(Expr::Integer(disp))];
            assert_eq!(
                backend.encode_instruction(&module, &insn).unwrap(),
                expected,
                "{mnem} {disp:#x}"
            );
        }
    }
}

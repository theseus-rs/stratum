#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod long;
mod short;

pub use short::Unit;

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Mitsubishi/Renesas D10V neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 32-bit big-endian D10V VLIW ISA specification covering short 15-bit MU/IU/Either sub-instructions, packet container placement, and long 32-bit forms",
    },
    TableProvenance {
        source: "Stratum first-party D10V backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 32-bit big-endian D10V VLIW packet encoder/decoder plus raw insn32/insn8 preservation fallback",
    },
];

/// Total number of declared D10V instruction forms plus VLIW packet and raw preservation forms.
pub const INSTRUCTION_FORMS: usize = 166;

/// Representative smoke-test instruction definitions for the D10V backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x2F00_5E00,
        mnemonic: "nop",
        operands: &[],
        little: &[0x2F, 0x00, 0x5E, 0x00],
        big: Some(&[0x2F, 0x00, 0x5E, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x2FA0_5E00,
        mnemonic: "rte",
        operands: &[],
        little: &[0x2F, 0xA0, 0x5E, 0x00],
        big: Some(&[0x2F, 0xA0, 0x5E, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x2FE0_5E00,
        mnemonic: "sleep",
        operands: &[],
        little: &[0x2F, 0xE0, 0x5E, 0x00],
        big: Some(&[0x2F, 0xE0, 0x5E, 0x00]),
    },
];

/// Metadata for the structured D10V backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::D10v,
    aliases: &["d10v", "d10v-unknown-elf"],
    modes: &["d10v-vliw32"],
    features: &[
        "big-endian",
        "vliw-32",
        "dual-issue",
        "dsp-accumulators",
        "raw-fallback",
    ],
    operand_kinds: &[
        "register",
        "accumulator",
        "control-register",
        "flag",
        "memory",
        "immediate",
        "sub15-pair",
        "raw-word",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// D10V structured VLIW assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the D10V backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::D10v
    }

    /// Returns the declared instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the D10V backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }

    /// Encodes a single 15-bit short sub-instruction and returns `(sub15, unit)`.
    ///
    /// # Errors
    ///
    /// Returns an error if the instruction is not a valid 15-bit short D10V sub-instruction.
    pub fn encode_short_sub(
        self,
        module: &AsmModule,
        instruction: &Instruction,
    ) -> Result<(u16, Unit)> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        short::encode_short(module, mnemonic, &instruction.operands)?
            .ok_or(Error::Unsupported("d10v short instruction"))
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        let ops = instruction.operands.as_slice();

        if mnemonic.eq_ignore_ascii_case("insn8") {
            let v = short::single_imm(ops)?;
            let byte = u8::try_from(v).map_err(|_| Error::ValueOutOfRange("d10v insn8"))?;
            return Ok(vec![byte]);
        }
        if mnemonic.eq_ignore_ascii_case("insn32") {
            let v = short::single_imm(ops)?;
            let word = u32::try_from(v).map_err(|_| Error::ValueOutOfRange("d10v insn32"))?;
            return Ok(word.to_be_bytes().to_vec());
        }
        if let Some(fm) = packet_fm(mnemonic) {
            let [o0, o1] = ops else {
                return Err(Error::Malformed("d10v packet operand count"));
            };
            let sub_l = u32::from(short::u16_range(
                short::imm_val(o0)?,
                0,
                0x7FFF,
                "d10v sub_l",
            )?);
            let sub_r = u32::from(short::u16_range(
                short::imm_val(o1)?,
                0,
                0x7FFF,
                "d10v sub_r",
            )?);
            let word = (fm << 30) | (sub_l << 15) | sub_r;
            return Ok(word.to_be_bytes().to_vec());
        }
        if let Some(word) = long::encode_long(module, mnemonic, ops)? {
            return Ok(word.to_be_bytes().to_vec());
        }
        if let Some((sub15, unit)) = short::encode_short(module, mnemonic, ops)? {
            let (sub_l, sub_r) = match unit {
                Unit::Either | Unit::Mu => (sub15, short::NOP_SUB15),
                Unit::Iu => (short::NOP_SUB15, sub15),
            };
            let word = (u32::from(sub_l) << 15) | u32::from(sub_r);
            return Ok(word.to_be_bytes().to_vec());
        }
        Err(Error::Unsupported("d10v instruction"))
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some(&[b0, b1, b2, b3, ..]) = bytes.get(..) else {
            let Some(&first) = bytes.first() else {
                return Ok(None);
            };
            let ops = vec![Operand::Immediate(Expr::Integer(i128::from(first)))];
            let insn = make_insn(module, u32::from(first), "insn8", ops, vec![first], false)?;
            return Ok(Some((insn, 1)));
        };
        let word = u32::from_be_bytes([b0, b1, b2, b3]);
        let raw = vec![b0, b1, b2, b3];
        let insn = decode_packet(module, word, raw)?;
        Ok(Some((insn, 4)))
    }
}

/// Returns the D10V backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend::new()
}

fn packet_fm(mnemonic: &str) -> Option<u32> {
    if mnemonic.eq_ignore_ascii_case("pkt.par") {
        Some(0)
    } else if mnemonic.eq_ignore_ascii_case("pkt.lr") {
        Some(1)
    } else if mnemonic.eq_ignore_ascii_case("pkt.rl") {
        Some(2)
    } else {
        None
    }
}

fn decode_packet(module: &mut AsmModule, word: u32, raw: Vec<u8>) -> Result<Instruction> {
    let fm = word >> 30;
    if fm == 3 {
        if let Some((name, ops)) = long::decode_long(module, word)? {
            return make_insn(module, word, name, ops, raw, true);
        }
        let ops = vec![Operand::Immediate(Expr::Integer(i128::from(word)))];
        return make_insn(module, word, "insn32", ops, raw, false);
    }

    let sub_l = ((word >> 15) & 0x7FFF) as u16;
    let sub_r = (word & 0x7FFF) as u16;
    let dec_l = short::decode_short(module, sub_l)?;
    let dec_r = short::decode_short(module, sub_r)?;

    if fm == 0 {
        if sub_l == short::NOP_SUB15 && sub_r == short::NOP_SUB15 {
            return make_insn(module, word, "nop", Vec::new(), raw, true);
        }
        if sub_r == short::NOP_SUB15
            && let Some((name, ops, Unit::Either | Unit::Mu)) = dec_l
        {
            return make_insn(module, word, name, ops, raw, true);
        }
        if sub_l == short::NOP_SUB15
            && let Some((name, ops, Unit::Iu)) = dec_r
        {
            return make_insn(module, word, name, ops, raw, true);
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
        return make_insn(module, word, name, ops, raw, true);
    }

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
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };

    fn rt32(backend: Backend, module: &mut AsmModule, word: u32) -> Instruction {
        let bytes = word.to_be_bytes();
        let (mut insn, consumed) = backend.decode_instruction(module, &bytes).unwrap().unwrap();
        assert_eq!(consumed, 4);
        insn.encoding = None;
        assert_eq!(backend.encode_instruction(module, &insn).unwrap(), bytes);
        insn
    }

    #[test]
    fn exhaustively_round_trips_all_32768_short_subinstructions_and_packets() {
        let backend = backend();
        assert_eq!(Backend.family(), IsaFamily::D10v);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        const {
            assert!(INSTRUCTION_FORMS == 166);
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D10v));
        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );

        // Exhaustively test every 15-bit sub-instruction in Left with NOP in Right and Right with NOP in Left!
        for sub in 0_u16..=0x7FFF {
            let _ = rt32(backend, &mut module, (u32::from(sub) << 15) | 0x5E00);
            let _ = rt32(backend, &mut module, (0x5E00_u32 << 15) | u32::from(sub));
        }

        // Paired packets: ||, ->, <-
        let p0 = rt32(backend, &mut module, (0x0246_u32 << 15) | 0x2E24);
        assert_eq!(module.resolve(p0.mnemonic).unwrap(), "pkt.par");
        let p1 = rt32(
            backend,
            &mut module,
            (1_u32 << 30) | (0x5E00 << 15) | 0x4E04,
        );
        assert_eq!(module.resolve(p1.mnemonic).unwrap(), "pkt.lr");
        let p2 = rt32(
            backend,
            &mut module,
            (2_u32 << 30) | (0x6024 << 15) | 0x5E00,
        );
        assert_eq!(module.resolve(p2.mnemonic).unwrap(), "pkt.rl");

        // Short trailing bytes -> insn8
        let (mut i8, c) = backend
            .decode_instruction(&mut module, &[0xAB, 0xCD])
            .unwrap()
            .unwrap();
        assert_eq!(c, 1);
        assert_eq!(module.resolve(i8.mnemonic).unwrap(), "insn8");
        i8.encoding = None;
        assert_eq!(backend.encode_instruction(&module, &i8).unwrap(), [0xAB]);
    }

    #[test]
    fn round_trips_all_long_forms_and_error_paths() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D10v));

        for word in [
            0xC112_1234, // add3
            0xC230_00FF, // cmpeqi.l
            0xC340_8000, // cmpi.l
            0xC456_ABCD, // or3
            0xC578_1122, // xor3
            0xC69A_3344, // and3
            0xC7B0_0001, // tst0i
            0xCFC0_0002, // tst1i
            0xE0D0_BEEF, // ldi.l
            0xE3E0_FFFF, // cmpui
            0xE400_FFFE, // bra.l
            0xE480_0010, // bl.l
            0xE500_0020, // brf0f.l
            0xE580_FFF0, // brf0t.l
            0xE705_0008, // rep
            0xEF10_0004, // repi
            0xF023_0010, // ld disp
            0xF145_0020, // ld2w disp
            0xF261_0400, // ld abs
            0xF381_0800, // ld2w abs
            0xF4A1_0030, // st disp
            0xF5C2_0040, // st2w disp
            0xF6E1_0C00, // st abs
            0xF701_1000, // st2w abs
            0xF812_0005, // ldb disp
            0xF934_0006, // ldub disp
            0xFC56_0007, // stb disp
            0xD423_2846, // divs r2, r3
            0xD500_2A24, // exp r1, r2
            0xD500_2A32, // exp r1, a1
            0xD700_0045, // subac3 r2, r2, a1
            0xD700_0053, // subac3 r2, a1, a1
            0xD700_1044, // subac3s r2, r2, a0
            0xD700_1042, // subac3s r2, a0, a0
            0xD700_0244, // addac3 r2, r2, a0
            0xD700_0252, // addac3 r2, a1, a0
            0xD700_1245, // addac3s r2, r2, a1
            0xD700_1243, // addac3s r2, a0, a1
            0xC000_0000, // unallocated long -> insn32
            0xD423_2848, // divs src mismatch -> insn32
            0xD423_2806, // divs dst mismatch -> insn32
            0xD413_2826, // divs odd dst -> insn32
            0xF110_0000, // ld2w disp odd rd -> insn32
            0xF311_0000, // ld2w abs odd rd -> insn32
            0xD500_2A26, // exp odd gpr src -> insn32
            0xD700_0022, // subac3 acc odd dst -> insn32
            0xD700_0020, // subac3 reg odd dst -> insn32
        ] {
            let _ = rt32(backend, &mut module, word);
        }

        // encode_short_sub API + error paths
        let mnem = module.intern("mac").unwrap();
        let mut insn = Instruction::new(0, mnem);
        let a0 = reg(&mut module, "a0");
        let r0 = reg(&mut module, "r0");
        let r1 = reg(&mut module, "r1");
        let sp = reg(&mut module, "sp");
        insn.operands = vec![
            Operand::Register(a0),
            Operand::Register(r0),
            Operand::Register(r1),
        ];
        assert_eq!(
            backend.encode_short_sub(&module, &insn).unwrap(),
            (0x2A02, Unit::Iu)
        );

        let bad_mnem = module.intern("add3").unwrap();
        assert!(
            backend
                .encode_short_sub(&module, &Instruction::new(0, bad_mnem))
                .is_err()
        );

        check_error_cases(backend, &mut module, r0, r1, sp, a0);
    }

    #[test]
    fn encodes_sub_acc_all_gprs_and_rejects_odd_add_acc() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::D10v));
        for (mnem, dst, src, expected) in [
            ("sub", "a0", "r0", [0x2F, 0x00, 0x10, 0x01]),
            ("sub", "a0", "r1", [0x2F, 0x00, 0x10, 0x03]),
            ("sub", "a0", "r5", [0x2F, 0x00, 0x10, 0x0B]),
            ("sub", "a0", "r9", [0x2F, 0x00, 0x10, 0x13]),
            ("sub", "a0", "r15", [0x2F, 0x00, 0x10, 0x1F]),
            ("sub", "a1", "r0", [0x2F, 0x00, 0x11, 0x01]),
            ("sub", "a1", "r5", [0x2F, 0x00, 0x11, 0x0B]),
            ("sub", "a1", "r15", [0x2F, 0x00, 0x11, 0x1F]),
            ("sub", "a0", "a1", [0x2F, 0x00, 0x10, 0x13]),
            ("sub", "a1", "a0", [0x2F, 0x00, 0x11, 0x03]),
            ("sub", "a1", "a1", [0x2F, 0x00, 0x11, 0x13]),
            ("add", "a0", "r0", [0x2F, 0x00, 0x12, 0x01]),
            ("add", "a0", "r4", [0x2F, 0x00, 0x12, 0x09]),
            ("add", "a1", "r0", [0x2F, 0x00, 0x13, 0x01]),
            ("add", "a0", "a1", [0x2F, 0x00, 0x12, 0x13]),
            ("cmp", "a0", "a1", [0x2F, 0x00, 0x16, 0x13]),
            ("cmpeq", "a0", "a1", [0x2F, 0x00, 0x14, 0x13]),
        ] {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = vec![
                Operand::Register(reg(&mut module, dst)),
                Operand::Register(reg(&mut module, src)),
            ];
            assert_eq!(
                backend.encode_instruction(&module, &insn).unwrap(),
                expected,
                "{mnem} {dst}, {src}"
            );
        }

        for (mnem, dst, src) in [
            ("add", "a0", "r1"),
            ("add", "a0", "r5"),
            ("add", "a1", "r15"),
            ("cmp", "a0", "r0"),
            ("cmpeq", "a0", "r0"),
            ("sub", "r0", "a0"),
            ("add", "r0", "a0"),
            ("sub", "a0", "f0"),
        ] {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = vec![
                Operand::Register(reg(&mut module, dst)),
                Operand::Register(reg(&mut module, src)),
            ];
            assert!(
                backend.encode_instruction(&module, &insn).is_err(),
                "expected error for {mnem} {dst}, {src}"
            );
        }
    }

    fn reg(module: &mut AsmModule, name: &str) -> Register {
        Register {
            name: module.intern(name).unwrap(),
            class: None,
            index: None,
        }
    }

    fn mem(base: Option<Register>, scale: u8, displacement: Option<Expr>) -> Operand {
        Operand::Memory(MemoryOperand {
            base,
            index: None,
            scale,
            displacement,
        })
    }

    #[expect(clippy::too_many_lines, reason = "error-path coverage matrix")]
    fn check_error_cases(
        backend: Backend,
        module: &mut AsmModule,
        r0: Register,
        r1: Register,
        sp: Register,
        a0: Register,
    ) {
        let a1 = reg(module, "a1");
        let bad_gpr = reg(module, "r16");
        let bad_ctrl = reg(module, "cr16");
        let bad_name = reg(module, "xx");
        let short_name = reg(module, "x");
        let psw = reg(module, "psw");
        let f0 = reg(module, "f0");
        let sym = module.intern("lbl").unwrap();

        // Check control register aliases via mvfc
        let mut mvfc = Instruction::new(0, module.intern("mvfc").unwrap());
        for alias in [
            "psw", "bpsw", "pc", "bpc", "rpt_c", "rpt_s", "rpt_e", "mod_s", "mod_e", "iba",
        ] {
            mvfc.operands = vec![Operand::Register(r0), Operand::Register(reg(module, alias))];
            assert!(backend.encode_instruction(module, &mvfc).is_ok());
        }

        let errs: &[(&str, Vec<Operand>)] = &[
            ("insn8", vec![Operand::Immediate(Expr::Integer(256))]),
            ("insn8", vec![]),
            ("insn32", vec![Operand::Immediate(Expr::Integer(-1))]),
            ("pkt.par", vec![]),
            (
                "pkt.par",
                vec![
                    Operand::Immediate(Expr::Integer(0x8000)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "pkt.par",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(0x8000)),
                ],
            ),
            ("ld", vec![]),
            (
                "ldb",
                vec![
                    Operand::Register(r0),
                    mem(None, 1, Some(Expr::Integer(0x100))),
                ],
            ),
            ("nop", vec![Operand::Immediate(Expr::Integer(0))]),
            ("ld2w", vec![Operand::Register(r1), mem(Some(r0), 1, None)]),
            ("ld", vec![Operand::Register(r0), mem(Some(sp), 3, None)]),
            ("st", vec![Operand::Register(r0), mem(Some(r0), 4, None)]),
            ("ldb", vec![Operand::Register(r0), mem(Some(r0), 2, None)]),
            ("ld", vec![Operand::Register(r0), mem(None, 1, None)]),
            ("bra.s", vec![Operand::Immediate(Expr::Integer(128))]),
            ("jmp", vec![]),
            ("trap", vec![Operand::Immediate(Expr::Integer(16))]),
            ("cpfg", vec![]),
            ("cpfg", vec![Operand::Register(psw), Operand::Register(r0)]),
            ("mvfc", vec![]),
            (
                "mvfc",
                vec![Operand::Register(r0), Operand::Register(bad_ctrl)],
            ),
            (
                "mvfc",
                vec![Operand::Register(r0), Operand::Register(bad_name)],
            ),
            (
                "mvfc",
                vec![
                    Operand::Register(r0),
                    Operand::Register(reg(module, "crbad")),
                ],
            ),
            (
                "mvfc",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(0))],
            ),
            ("mvtc", vec![]),
            ("addi", vec![]),
            (
                "addi",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(17))],
            ),
            ("ldi.s", vec![]),
            (
                "ldi.s",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Integer(8))],
            ),
            ("add2w", vec![]),
            ("add2w", vec![Operand::Register(r1), Operand::Register(r0)]),
            (
                "add2w",
                vec![Operand::Immediate(Expr::Integer(0)), Operand::Register(r0)],
            ),
            ("srx", vec![]),
            ("mac", vec![]),
            (
                "mac",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "mac",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Register(r0),
                    Operand::Register(r0),
                ],
            ),
            (
                "slli",
                vec![Operand::Register(a0), Operand::Immediate(Expr::Integer(17))],
            ),
            ("mvfachi", vec![]),
            ("mvtachi", vec![]),
            ("rac", vec![]),
            (
                "rac",
                vec![
                    Operand::Register(r0),
                    Operand::Register(a1),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "rac",
                vec![
                    Operand::Register(r0),
                    Operand::Register(a0),
                    Operand::Immediate(Expr::Integer(4)),
                ],
            ),
            ("add3", vec![]),
            (
                "add3",
                vec![
                    Operand::Register(r0),
                    Operand::Register(r0),
                    Operand::Immediate(Expr::Integer(70000)),
                ],
            ),
            ("ldi.l", vec![]),
            ("bra.l", vec![Operand::Immediate(Expr::Integer(40000))]),
            ("rep", vec![]),
            ("repi", vec![]),
            ("divs", vec![]),
            ("exp", vec![]),
            ("addac3", vec![]),
            ("bogus", vec![]),
            (
                "add",
                vec![Operand::Register(bad_gpr), Operand::Register(r0)],
            ),
            (
                "add",
                vec![Operand::Register(bad_name), Operand::Register(r0)],
            ),
            (
                "add",
                vec![
                    Operand::Register(reg(module, "rbad")),
                    Operand::Register(r0),
                ],
            ),
            (
                "addi",
                vec![
                    Operand::Immediate(Expr::Integer(0)),
                    Operand::Immediate(Expr::Integer(1)),
                ],
            ),
            (
                "addi",
                vec![Operand::Register(r0), Operand::Immediate(Expr::Symbol(sym))],
            ),
            (
                "ld",
                vec![
                    Operand::Register(r0),
                    mem(Some(r0), 2, Some(Expr::Integer(4))),
                ],
            ),
            (
                "st",
                vec![
                    Operand::Register(r0),
                    mem(Some(r0), 1, Some(Expr::Symbol(sym))),
                ],
            ),
            (
                "ld",
                vec![
                    Operand::Register(r0),
                    Operand::Memory(MemoryOperand {
                        base: Some(r0),
                        index: Some(r1),
                        scale: 1,
                        displacement: Some(Expr::Integer(4)),
                    }),
                ],
            ),
            (
                "ld",
                vec![
                    Operand::Register(r0),
                    Operand::Memory(MemoryOperand {
                        base: Some(r0),
                        index: Some(r1),
                        scale: 1,
                        displacement: None,
                    }),
                ],
            ),
            ("ldb", vec![Operand::Register(r0), mem(Some(r0), 3, None)]),
            ("stb", vec![Operand::Register(r0), mem(Some(sp), 4, None)]),
            ("ld", vec![Operand::Register(r0), mem(Some(sp), 4, None)]),
            ("not", vec![]),
            ("add", vec![]),
            ("sub", vec![]),
            ("srl", vec![]),
            ("mul", vec![Operand::Register(a0), Operand::Register(r0)]),
            ("srli", vec![]),
            (
                "bseti",
                vec![Operand::Register(a0), Operand::Immediate(Expr::Integer(1))],
            ),
            ("clrac", vec![]),
            ("clrac", vec![Operand::Register(r0)]),
            ("cpfg", vec![Operand::Register(f0), Operand::Register(r0)]),
            ("trap", vec![Operand::Immediate(Expr::Integer(-1))]),
            (
                "mvfc",
                vec![Operand::Register(r0), Operand::Register(short_name)],
            ),
        ];
        for (mnem, ops) in errs {
            let mut insn = Instruction::new(0, module.intern(mnem).unwrap());
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(module, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }
}

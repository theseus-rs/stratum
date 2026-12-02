#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily, Operand,
    Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};
use stratum_oir::Endianness;

const RAW_FORMS: usize = 1;
const RAW_MNEMONICS: &[&str] = &["insn", "insn64", ".insn", ".quad", ".inst"];
type DecodeResult = Result<Option<(Instruction, usize)>>;

const BUNDLE_BASE: u64 = 0x7016_5000;
const SLOT_SHIFT: u32 = 31;
const REG_BITS: u32 = 6;
const REG2_SHIFT: u32 = 12;
const IMM8_SHIFT: u32 = 12;
const ZERO_REG: u64 = 63;

const NOP_SLOT: u64 = 0x8017_1000;
const FNOP_SLOT: u64 = 0x8016_5000;
const OR_SLOT_OPCODE: u64 = 0x1064_0000;
const MOVE_SLOT_OPCODE: u64 = 0x1067_f000;
const ADDI_SLOT_OPCODE: u64 = 0x6030_0000;
const MOVEI_SLOT_OPCODE: u64 = 0x60b0_0fc0;
const LW_BUNDLE_BASE: u64 = 0xdc05_0800_680a_5000;
const SW_BUNDLE_BASE: u64 = 0xdf05_0800_680a_5000;
const MEM_VAR_MASK: u64 = 0x00f8_0000_07f0_0000;

const NOP_BUNDLE: u64 = BUNDLE_BASE | (NOP_SLOT << SLOT_SHIFT);
const FNOP_BUNDLE: u64 = BUNDLE_BASE | (FNOP_SLOT << SLOT_SHIFT);

/// Number of structured `TILEPro` bundle forms plus raw 64-bit bundle preservation.
pub const INSTRUCTION_FORMS: usize = 15 + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Tilera TILEPro neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "64-bit little-endian VLIW single-instruction bundle encodings for core X1 ALU, immediate, move, memory, and control forms",
    },
    TableProvenance {
        source: "Stratum first-party Tilera TILEPro backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const FEATURES: &[&str] = &["base", "raw", "vliw64"];
const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];

/// Representative smoke instruction definitions for the `TILEPro` backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x01,
        mnemonic: "nop",
        operands: &[],
        little: &NOP_BUNDLE.to_le_bytes(),
        big: Some(&NOP_BUNDLE.to_be_bytes()),
    },
    StaticInstructionDef {
        opcode: 0x02,
        mnemonic: "fnop",
        operands: &[],
        little: &FNOP_BUNDLE.to_le_bytes(),
        big: Some(&FNOP_BUNDLE.to_be_bytes()),
    },
];

/// Backend family metadata for `TILEPro`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::TilePro,
    aliases: &["tilepro", "tilepro64"],
    modes: &["tilepro"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Tilera `TILEPro` target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::TilePro
    }

    /// Returns the instruction form count.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns family metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

/// Returns the `TILEPro` target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        ensure_target(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }

        let mnemonic = module.resolve(instruction.mnemonic)?;
        if RAW_MNEMONICS.contains(&mnemonic) {
            return encode_raw(module, &instruction.operands);
        }
        let bundle = encode_named(module, mnemonic, &instruction.operands)?;
        Ok(encode_u64(module, bundle).to_vec())
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        ensure_target(module)?;
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *bytes else {
            return Ok(None);
        };
        let raw = [b0, b1, b2, b3, b4, b5, b6, b7];
        let bundle = read_u64(module, raw);
        if let Some((opcode, name, operands)) = decode_bundle(module, bundle)? {
            let mnemonic = module.intern(name)?;
            let mut instruction = Instruction::new(opcode, mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: raw.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, 8)));
        }

        let mnemonic = module.intern("insn")?;
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.features.push(module.intern("raw")?);
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(i128::from(bundle))));
        instruction.encoding = Some(InstructionEncoding {
            bytes: raw.to_vec(),
            canonical: false,
        });
        Ok(Some((instruction, 8)))
    }
}

const RRR_OPS: &[(&str, u64)] = &[
    ("add", 0x100c_0000),
    ("and", 0x1010_0000),
    ("or", OR_SLOT_OPCODE),
    ("seq", 0x108c_0000),
    ("shl", 0x1098_0000),
    ("shr", 0x10a4_0000),
    ("sub", 0x10fc_0000),
    ("xor", 0x1104_0000),
];

fn ensure_target(module: &AsmModule) -> Result<()> {
    if module.target().family != IsaFamily::TilePro {
        return Err(Error::Unsupported(
            "TILEPro backend used with another ISA family",
        ));
    }
    Ok(())
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Malformed("tilepro raw operand count"));
    };
    let bundle = operand_u64(operand, "tilepro raw bundle")?;
    Ok(encode_u64(module, bundle).to_vec())
}

fn encode_named(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u64> {
    if let Some((_, opcode)) = RRR_OPS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(mnemonic))
    {
        let [dst_op, lhs_op, rhs_op] = operands else {
            return Err(Error::Malformed("tilepro operand count"));
        };
        let dst = parse_reg(module, dst_op)?;
        let lhs = parse_reg(module, lhs_op)?;
        let rhs = parse_reg(module, rhs_op)?;
        return Ok(slot_bundle(
            *opcode | dst | (lhs << REG_BITS) | (rhs << REG2_SHIFT),
        ));
    }

    match mnemonic.to_ascii_lowercase().as_str() {
        "nop" => encode_fixed(operands, NOP_BUNDLE),
        "fnop" => encode_fixed(operands, FNOP_BUNDLE),
        "addi" => {
            let [dst_op, src_op, imm_op] = operands else {
                return Err(Error::Malformed("tilepro operand count"));
            };
            let dst = parse_reg(module, dst_op)?;
            let src = parse_reg(module, src_op)?;
            let imm = simm8_field(operand_value(imm_op, "tilepro simm8")?)?;
            Ok(slot_bundle(
                ADDI_SLOT_OPCODE | dst | (src << REG_BITS) | (imm << IMM8_SHIFT),
            ))
        }
        "movei" => {
            let [dst_op, imm_op] = operands else {
                return Err(Error::Malformed("tilepro operand count"));
            };
            let dst = parse_reg(module, dst_op)?;
            let imm = simm8_field(operand_value(imm_op, "tilepro simm8")?)?;
            Ok(slot_bundle(MOVEI_SLOT_OPCODE | dst | (imm << IMM8_SHIFT)))
        }
        "move" => {
            let [dst_op, src_op] = operands else {
                return Err(Error::Malformed("tilepro operand count"));
            };
            let dst = parse_reg(module, dst_op)?;
            let src = parse_reg(module, src_op)?;
            Ok(slot_bundle(MOVE_SLOT_OPCODE | dst | (src << REG_BITS)))
        }
        "lw" => {
            let [rd_op, addr_op] = operands else {
                return Err(Error::Malformed("tilepro operand count"));
            };
            let rd = parse_reg(module, rd_op)?;
            let ra = parse_addr_reg(module, addr_op)?;
            Ok(LW_BUNDLE_BASE | (rd << 20) | mem_reg_field(ra))
        }
        "sw" => {
            let [addr_op, val_op] = operands else {
                return Err(Error::Malformed("tilepro operand count"));
            };
            let rs = parse_addr_reg(module, addr_op)?;
            let ra = parse_reg(module, val_op)?;
            Ok(SW_BUNDLE_BASE | mem_reg_field(rs) | (ra << 20))
        }
        _ => Err(Error::Unsupported("tilepro instruction")),
    }
}

fn encode_fixed(operands: &[Operand], bundle: u64) -> Result<u64> {
    if operands.is_empty() {
        Ok(bundle)
    } else {
        Err(Error::Malformed("tilepro operand count"))
    }
}

fn slot_bundle(slot: u64) -> u64 {
    BUNDLE_BASE | (slot << SLOT_SHIFT)
}

fn mem_reg_field(reg: u64) -> u64 {
    ((reg & 1) << 26) | ((reg >> 1) << 51)
}

fn decode_mem_reg_field(bundle: u64) -> u64 {
    ((bundle >> 26) & 1) | (((bundle >> 51) & 0x1f) << 1)
}

type DecodedTilePro = (u32, &'static str, Vec<Operand>);

fn decode_bundle(module: &mut AsmModule, bundle: u64) -> Result<Option<DecodedTilePro>> {
    if bundle == NOP_BUNDLE {
        return Ok(Some((0x01, "nop", Vec::new())));
    }
    if bundle == FNOP_BUNDLE {
        return Ok(Some((0x02, "fnop", Vec::new())));
    }

    let mem_base = bundle & !MEM_VAR_MASK;
    if mem_base == LW_BUNDLE_BASE {
        let rd = (bundle >> 20) & 0x3f;
        let ra = decode_mem_reg_field(bundle);
        return Ok(Some((
            0x40,
            "lw",
            vec![reg_operand(module, rd)?, reg_operand(module, ra)?],
        )));
    }
    if mem_base == SW_BUNDLE_BASE {
        let rs = decode_mem_reg_field(bundle);
        let ra = (bundle >> 20) & 0x3f;
        return Ok(Some((
            0x41,
            "sw",
            vec![reg_operand(module, rs)?, reg_operand(module, ra)?],
        )));
    }

    if (bundle & 0x7fff_ffff) != BUNDLE_BASE || (bundle >> 63) != 0 {
        return Ok(None);
    }
    let slot = (bundle >> SLOT_SHIFT) & 0xffff_ffff;
    let rd = slot & 0x3f;
    let ra = (slot >> REG_BITS) & 0x3f;
    let rb = (slot >> REG2_SHIFT) & 0x3f;

    let rrr_opcode = slot & 0xfffc_0000;
    if rrr_opcode == OR_SLOT_OPCODE && rb == ZERO_REG {
        return Ok(Some((
            0x20,
            "move",
            vec![reg_operand(module, rd)?, reg_operand(module, ra)?],
        )));
    }
    if let Some((name, code)) = RRR_OPS.iter().find(|(_, code)| *code == rrr_opcode) {
        return Ok(Some((
            u32::try_from(*code >> 18).unwrap_or(0),
            *name,
            vec![
                reg_operand(module, rd)?,
                reg_operand(module, ra)?,
                reg_operand(module, rb)?,
            ],
        )));
    }

    if (slot & 0xfff0_0000) == ADDI_SLOT_OPCODE {
        let imm = i8::from_le_bytes([((slot >> IMM8_SHIFT) & 0xff) as u8]);
        return Ok(Some((
            0x30,
            "addi",
            vec![
                reg_operand(module, rd)?,
                reg_operand(module, ra)?,
                Operand::Immediate(Expr::Integer(i128::from(imm))),
            ],
        )));
    }
    if (slot & 0xfff0_0fc0) == MOVEI_SLOT_OPCODE {
        let imm = i8::from_le_bytes([((slot >> IMM8_SHIFT) & 0xff) as u8]);
        return Ok(Some((
            0x31,
            "movei",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(imm))),
            ],
        )));
    }
    Ok(None)
}

fn parse_addr_reg(module: &AsmModule, operand: &Operand) -> Result<u64> {
    match operand {
        Operand::Register(reg) => reg_number(module, reg),
        Operand::Memory(mem) => {
            if mem.index.is_some() || mem.displacement.is_some() {
                return Err(Error::Malformed("tilepro address operand"));
            }
            let Some(base) = mem.base else {
                return Err(Error::Malformed("tilepro address base"));
            };
            reg_number(module, &base)
        }
        _ => Err(Error::Malformed("tilepro address operand")),
    }
}

fn parse_reg(module: &AsmModule, operand: &Operand) -> Result<u64> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("tilepro register operand"));
    };
    reg_number(module, reg)
}

fn reg_number(module: &AsmModule, reg: &Register) -> Result<u64> {
    if let Some(index) = reg.index {
        if index < 64 {
            return Ok(u64::from(index));
        }
        return Err(Error::ValueOutOfRange("tilepro register"));
    }
    let name = module.resolve(reg.name)?;
    if name.eq_ignore_ascii_case("fp") {
        return Ok(52);
    }
    if name.eq_ignore_ascii_case("tp") {
        return Ok(53);
    }
    if name.eq_ignore_ascii_case("sp") {
        return Ok(54);
    }
    if name.eq_ignore_ascii_case("lr") {
        return Ok(55);
    }
    if name.eq_ignore_ascii_case("zero") {
        return Ok(63);
    }
    let body = name
        .strip_prefix('r')
        .or_else(|| name.strip_prefix('R'))
        .ok_or(Error::Malformed("tilepro register"))?;
    let number: u64 = body
        .parse()
        .map_err(|_| Error::Malformed("tilepro register"))?;
    if number < 64 {
        Ok(number)
    } else {
        Err(Error::ValueOutOfRange("tilepro register"))
    }
}

fn reg_operand(module: &mut AsmModule, number: u64) -> Result<Operand> {
    let name = format!("r{number}");
    Ok(Operand::Register(Register {
        name: module.intern(&name)?,
        class: Some(module.intern("gpr")?),
        index: Some(u16::try_from(number).unwrap_or(0)),
    }))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        _ => Err(Error::Unsupported(what)),
    }
}

fn operand_u64(operand: &Operand, what: &'static str) -> Result<u64> {
    u64::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn simm8_field(value: i128) -> Result<u64> {
    if (-128..=127).contains(&value) {
        Ok(u64::try_from(value & 0xff).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tilepro simm8"))
    }
}

fn endian(module: &AsmModule) -> Endianness {
    module
        .target()
        .spec
        .map_or(Endianness::Little, |spec| spec.endian)
}

fn read_u64(module: &AsmModule, bytes: [u8; 8]) -> u64 {
    match endian(module) {
        Endianness::Little => u64::from_le_bytes(bytes),
        Endianness::Big => u64::from_be_bytes(bytes),
    }
}

fn encode_u64(module: &AsmModule, value: u64) -> [u8; 8] {
    match endian(module) {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap validated test inputs"
)]
mod tests {
    use super::{INSTRUCTION_FORMS, INSTRUCTIONS, RRR_OPS, backend};
    use alloc::{vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, InstructionEncoding, IsaFamily, MemoryOperand,
        Operand, Register, TargetBackend,
    };
    use stratum_oir::{Architecture, Endianness, PtrWidth, TargetSpec};

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("test input should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::tilepro())
    }

    fn reg(module: &mut AsmModule, name: &str) -> Operand {
        Operand::Register(Register {
            name: must(module.intern(name)),
            class: None,
            index: None,
        })
    }

    fn imm(value: i128) -> Operand {
        Operand::Immediate(Expr::Integer(value))
    }

    fn encode(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let sym = must(module.intern(mnemonic));
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        must(backend().encode_instruction(module, &insn))
    }

    fn try_encode(
        module: &mut AsmModule,
        mnemonic: &str,
        operands: Vec<Operand>,
    ) -> stratum_asm::Result<Vec<u8>> {
        let sym = module.intern(mnemonic)?;
        let mut insn = Instruction::new(0, sym);
        insn.operands = operands;
        backend().encode_instruction(module, &insn)
    }

    fn round_trip(module: &mut AsmModule, mnemonic: &str, operands: Vec<Operand>) -> Vec<u8> {
        let bytes = encode(module, mnemonic, operands);
        assert_eq!(bytes.len(), 8);
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(module, &bytes)).ok_or(()));
        assert_eq!(consumed, 8);
        assert_eq!(
            must(module.resolve(decoded.mnemonic)),
            mnemonic.to_ascii_lowercase()
        );
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(module, &decoded)), bytes);
        bytes
    }

    #[test]
    fn metadata_and_smoke_table() {
        let b = backend();
        assert_eq!(b.family(), IsaFamily::TilePro);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::TilePro);
        assert_eq!(INSTRUCTIONS.len(), 2);
    }

    #[test]
    fn all_structured_forms_round_trip_cache_free() {
        let mut m = module();

        round_trip(&mut m, "nop", vec![]);
        round_trip(&mut m, "fnop", vec![]);

        let r1 = reg(&mut m, "R1");
        let r2 = reg(&mut m, "r2");
        let r3 = reg(&mut m, "r3");
        for &(name, _) in RRR_OPS {
            round_trip(&mut m, name, vec![r1.clone(), r2.clone(), r3.clone()]);
        }

        assert_eq!(
            round_trip(&mut m, "addi", vec![r1.clone(), r2.clone(), imm(0x3f)]),
            [0x00, 0x50, 0x16, 0xf0, 0x40, 0xf8, 0x19, 0x30]
        );
        assert_eq!(
            round_trip(&mut m, "addi", vec![r1.clone(), r2.clone(), imm(-1)]),
            [0x00, 0x50, 0x16, 0xf0, 0x40, 0xf8, 0x1f, 0x30]
        );
        round_trip(&mut m, "movei", vec![r1.clone(), imm(-128)]);
        let r62 = reg(&mut m, "r62");
        let r63 = reg(&mut m, "r63");
        assert_eq!(
            round_trip(&mut m, "move", vec![r63, r62]),
            [0x00, 0x50, 0x16, 0xf0, 0xdf, 0xff, 0x33, 0x08]
        );
        round_trip(&mut m, "lw", vec![r1.clone(), r2.clone()]);
        round_trip(&mut m, "sw", vec![r1.clone(), r2]);

        let mut mem_addr = MemoryOperand::new();
        mem_addr.base = Some(Register {
            name: must(m.intern("sp")),
            class: None,
            index: None,
        });
        let bytes = encode(&mut m, "lw", vec![r1.clone(), Operand::Memory(mem_addr)]);
        let (mut decoded, _) = must(must(backend().decode_instruction(&mut m, &bytes)).ok_or(()));
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(&m, &decoded)), bytes);

        for alias in ["fp", "tp", "sp", "lr", "zero"] {
            let alias_op = reg(&mut m, alias);
            assert_eq!(encode(&mut m, "move", vec![r1.clone(), alias_op]).len(), 8);
        }
    }

    #[test]
    fn raw_fallback_endianness_and_cached_encoding() {
        let mut m = module();
        let sym = must(m.intern("nop"));
        let mut cached = Instruction::new(0, sym);
        cached.encoding = Some(InstructionEncoding {
            bytes: vec![1, 2, 3, 4, 5, 6, 7, 8],
            canonical: false,
        });
        assert_eq!(
            must(backend().encode_instruction(&m, &cached)),
            [1, 2, 3, 4, 5, 6, 7, 8]
        );

        assert_eq!(
            encode(&mut m, "insn64", vec![imm(0x0102_0304_0506_0708)]),
            [0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01]
        );
        assert!(must(backend().decode_instruction(&mut m, &[0; 7])).is_none());

        for word in [
            super::BUNDLE_BASE | (0x1234_0000_u64 << super::SLOT_SHIFT),
            super::BUNDLE_BASE | (1_u64 << 63),
            0xffff_ffff_ffff_ffff_u64,
        ] {
            let bytes = word.to_le_bytes();
            let (mut decoded, consumed) =
                must(must(backend().decode_instruction(&mut m, &bytes)).ok_or(()));
            assert_eq!(consumed, 8);
            assert_eq!(must(m.resolve(decoded.mnemonic)), "insn");
            decoded.encoding = None;
            assert_eq!(must(backend().encode_instruction(&m, &decoded)), bytes);
        }

        let mut be = AsmModule::from_target_spec(TargetSpec::new(
            Architecture::TilePro,
            Endianness::Big,
            PtrWidth::W32,
        ));
        let bytes = encode(&mut be, "nop", vec![]);
        assert_eq!(bytes, super::NOP_BUNDLE.to_be_bytes());
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(&mut be, &bytes)).ok_or(()));
        assert_eq!(consumed, 8);
        assert_eq!(must(be.resolve(decoded.mnemonic)), "nop");
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(&be, &decoded)), bytes);

        let mut no_spec = AsmModule::new(AsmTarget::new(IsaFamily::TilePro));
        assert_eq!(
            encode(&mut no_spec, "fnop", vec![]),
            super::FNOP_BUNDLE.to_le_bytes()
        );
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::from_target_spec(TargetSpec::tilegx());
        let nop = must(wrong.intern("nop"));
        assert!(
            backend()
                .encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(backend().decode_instruction(&mut wrong, &[0; 8]).is_err());

        let mut m = module();
        let r0 = reg(&mut m, "r0");
        let r1 = reg(&mut m, "r1");
        let r64 = reg(&mut m, "r64");
        let rx = reg(&mut m, "rx");
        let bad = reg(&mut m, "x0");
        let bad_idx = Operand::Register(Register {
            name: must(m.intern("r64")),
            class: None,
            index: Some(64),
        });
        let empty_mem = Operand::Memory(MemoryOperand::new());
        let mut disp_mem = MemoryOperand::new();
        disp_mem.base = Some(Register {
            name: must(m.intern("r0")),
            class: None,
            index: None,
        });
        disp_mem.displacement = Some(Expr::Integer(4));
        let mut idx_mem = MemoryOperand::new();
        idx_mem.base = Some(Register {
            name: must(m.intern("r0")),
            class: None,
            index: None,
        });
        idx_mem.index = Some(Register {
            name: must(m.intern("r1")),
            class: None,
            index: None,
        });
        let sym_expr = Operand::Expression(Expr::Symbol(must(m.intern("sym"))));

        for (name, ops) in [
            ("unknown", vec![]),
            ("nop", vec![r0.clone()]),
            ("insn", vec![]),
            ("insn", vec![imm(-1)]),
            ("add", vec![r0.clone(), r1.clone()]),
            ("addi", vec![r0.clone(), r1.clone()]),
            ("movei", vec![r0.clone()]),
            ("move", vec![r0.clone()]),
            ("lw", vec![r0.clone()]),
            ("sw", vec![r0.clone()]),
            ("add", vec![imm(1), r0.clone(), r1.clone()]),
            ("add", vec![bad, r0.clone(), r1.clone()]),
            ("add", vec![rx, r0.clone(), r1.clone()]),
            ("add", vec![r64, r0.clone(), r1.clone()]),
            ("add", vec![bad_idx, r0.clone(), r1.clone()]),
            ("lw", vec![r0.clone(), imm(1)]),
            ("lw", vec![r0.clone(), empty_mem]),
            ("lw", vec![r0.clone(), Operand::Memory(disp_mem)]),
            ("lw", vec![r0.clone(), Operand::Memory(idx_mem)]),
            ("addi", vec![r0.clone(), r1.clone(), imm(128)]),
            ("addi", vec![r0, r1, sym_expr]),
        ] {
            assert!(try_encode(&mut m, name, ops).is_err(), "{name}");
        }
    }
}

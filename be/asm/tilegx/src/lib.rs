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

const REG_REG_BUNDLE_BASE: u64 = 0x2800_0000_5148_3000;
const IMM8_BUNDLE_BASE: u64 = 0x1800_0000_5148_3000;
const MOVELI_BUNDLE_BASE: u64 = 0x0000_07e0_5148_3000;
const LD_BUNDLE_BASE: u64 = 0x9e06_4000_340c_3000;
const LD4S_BUNDLE_BASE: u64 = 0x9c06_4000_340c_3000;
const ST_BUNDLE_BASE: u64 = 0xde06_4000_340c_3000;
const ST4_BUNDLE_BASE: u64 = 0xde06_4000_300c_3000;
const NOP_BUNDLE: u64 = 0x286b_0800_5148_3000;
const FNOP_BUNDLE: u64 = 0x286a_3000_5148_3000;
const OR_OPCODE: u64 = 29;
const ZERO_REG: u64 = 63;

const RRR_VAR_MASK: u64 = 0x00ff_ffff_8000_0000;
const MOVELI_VAR_MASK: u64 = 0x07ff_f81f_8000_0000;
const MEM_VAR_MASK: u64 = 0x01f8_0000_03f0_0000;

/// Number of structured `TILE-Gx` bundle forms plus raw 64-bit bundle preservation.
pub const INSTRUCTION_FORMS: usize = 18 + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Tilera TILE-Gx neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "64-bit bi-endian VLIW single-instruction bundle encodings for core X0/X1 ALU, immediate, move, memory, and control forms",
    },
    TableProvenance {
        source: "Stratum first-party Tilera TILE-Gx backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const FEATURES: &[&str] = &["base", "raw", "bi-endian", "vliw64"];
const OPERANDS: &[&str] = &["register", "immediate", "expression", "memory"];

/// Representative smoke instruction definitions for the `TILE-Gx` backend.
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

/// Backend family metadata for `TILE-Gx`.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::TileGx,
    aliases: &["tilegx", "tilegxbe", "tile-gx"],
    modes: &["tilegx-le", "tilegx-be"],
    features: FEATURES,
    operand_kinds: OPERANDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// Tilera `TILE-Gx` target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::TileGx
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

/// Returns the `TILE-Gx` target backend instance.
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
    ("add", 3),
    ("and", 4),
    ("cmpeq", 5),
    ("or", OR_OPCODE),
    ("shl", 38),
    ("shru", 41),
    ("sub", 52),
    ("xor", 107),
];

fn ensure_target(module: &AsmModule) -> Result<()> {
    if module.target().family != IsaFamily::TileGx {
        return Err(Error::Unsupported(
            "TILE-Gx backend used with another ISA family",
        ));
    }
    Ok(())
}

fn encode_raw(module: &AsmModule, operands: &[Operand]) -> Result<Vec<u8>> {
    let [operand] = operands else {
        return Err(Error::Malformed("tilegx raw operand count"));
    };
    let bundle = operand_u64(operand, "tilegx raw bundle")?;
    Ok(encode_u64(module, bundle).to_vec())
}

fn encode_named(module: &AsmModule, mnemonic: &str, operands: &[Operand]) -> Result<u64> {
    if let Some((_, opcode)) = RRR_OPS
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(mnemonic))
    {
        return encode_rrr(module, operands, *opcode);
    }

    match mnemonic.to_ascii_lowercase().as_str() {
        "nop" => encode_fixed(operands, NOP_BUNDLE),
        "fnop" => encode_fixed(operands, FNOP_BUNDLE),
        "addi" => encode_rri8(module, operands, 4),
        "cmpeqi" => encode_rri8(module, operands, 16),
        "moveli" => {
            let [rd_op, imm_op] = operands else {
                return Err(Error::Malformed("tilegx operand count"));
            };
            let rd = parse_reg(module, rd_op)?;
            let imm = simm16_field(operand_value(imm_op, "tilegx simm16")?)?;
            Ok(MOVELI_BUNDLE_BASE | (rd << 31) | (imm << 43))
        }
        "move" => {
            let [dst_op, src_op] = operands else {
                return Err(Error::Malformed("tilegx operand count"));
            };
            let dst = parse_reg(module, dst_op)?;
            let src = parse_reg(module, src_op)?;
            Ok(rrr_bundle(OR_OPCODE, dst, src, ZERO_REG))
        }
        "ld" => encode_load(module, operands, LD_BUNDLE_BASE),
        "ld4s" => encode_load(module, operands, LD4S_BUNDLE_BASE),
        "st" => encode_store(module, operands, ST_BUNDLE_BASE),
        "st4" => encode_store(module, operands, ST4_BUNDLE_BASE),
        _ => Err(Error::Unsupported("tilegx instruction")),
    }
}

fn encode_fixed(operands: &[Operand], bundle: u64) -> Result<u64> {
    if operands.is_empty() {
        Ok(bundle)
    } else {
        Err(Error::Malformed("tilegx operand count"))
    }
}

fn encode_rrr(module: &AsmModule, operands: &[Operand], opcode: u64) -> Result<u64> {
    let [dst_op, lhs_op, rhs_op] = operands else {
        return Err(Error::Malformed("tilegx operand count"));
    };
    let dst = parse_reg(module, dst_op)?;
    let lhs = parse_reg(module, lhs_op)?;
    let rhs = parse_reg(module, rhs_op)?;
    Ok(rrr_bundle(opcode, dst, lhs, rhs))
}

fn encode_rri8(module: &AsmModule, operands: &[Operand], opcode: u64) -> Result<u64> {
    let [dst_op, src_op, imm_op] = operands else {
        return Err(Error::Malformed("tilegx operand count"));
    };
    let dst = parse_reg(module, dst_op)?;
    let src = parse_reg(module, src_op)?;
    let imm = simm8_field(operand_value(imm_op, "tilegx simm8")?)?;
    Ok(IMM8_BUNDLE_BASE | (opcode << 49) | (dst << 31) | (src << 37) | (imm << 43))
}

fn encode_load(module: &AsmModule, operands: &[Operand], base: u64) -> Result<u64> {
    let [rd_op, addr_op] = operands else {
        return Err(Error::Malformed("tilegx operand count"));
    };
    let rd = parse_reg(module, rd_op)?;
    let ra = parse_addr_reg(module, addr_op)?;
    Ok(base | (rd << 51) | (ra << 20))
}

fn encode_store(module: &AsmModule, operands: &[Operand], base: u64) -> Result<u64> {
    let [addr_op, val_op] = operands else {
        return Err(Error::Malformed("tilegx operand count"));
    };
    let rs = parse_addr_reg(module, addr_op)?;
    let ra = parse_reg(module, val_op)?;
    Ok(base | (rs << 20) | (ra << 51))
}

fn rrr_bundle(opcode: u64, rd: u64, ra: u64, rb: u64) -> u64 {
    REG_REG_BUNDLE_BASE | (opcode << 49) | (rd << 31) | (ra << 37) | (rb << 43)
}

type DecodedTileGx = (u32, &'static str, Vec<Operand>);

fn decode_bundle(module: &mut AsmModule, bundle: u64) -> Result<Option<DecodedTileGx>> {
    if bundle == NOP_BUNDLE {
        return Ok(Some((0x01, "nop", Vec::new())));
    }
    if bundle == FNOP_BUNDLE {
        return Ok(Some((0x02, "fnop", Vec::new())));
    }

    if (bundle & !RRR_VAR_MASK) == REG_REG_BUNDLE_BASE {
        let opcode = (bundle >> 49) & 0x7f;
        let rb = (bundle >> 43) & 0x3f;
        let ra = (bundle >> 37) & 0x3f;
        let rd = (bundle >> 31) & 0x3f;
        if opcode == OR_OPCODE && rb == ZERO_REG {
            return Ok(Some((
                0x20,
                "move",
                vec![reg_operand(module, rd)?, reg_operand(module, ra)?],
            )));
        }
        if let Some((name, code)) = RRR_OPS.iter().find(|(_, code)| *code == opcode) {
            return Ok(Some((
                u32::try_from(*code).unwrap_or(0),
                *name,
                vec![
                    reg_operand(module, rd)?,
                    reg_operand(module, ra)?,
                    reg_operand(module, rb)?,
                ],
            )));
        }
        return Ok(None);
    }

    if (bundle & !RRR_VAR_MASK) == IMM8_BUNDLE_BASE {
        let opcode_hi = (bundle >> 51) & 0x1f;
        let name = match opcode_hi {
            1 => "addi",
            4 => "cmpeqi",
            _ => return Ok(None),
        };
        let imm = i8::from_le_bytes([((bundle >> 43) & 0xff) as u8]);
        let ra = (bundle >> 37) & 0x3f;
        let rd = (bundle >> 31) & 0x3f;
        return Ok(Some((
            u32::try_from(opcode_hi << 2).unwrap_or(0),
            name,
            vec![
                reg_operand(module, rd)?,
                reg_operand(module, ra)?,
                Operand::Immediate(Expr::Integer(i128::from(imm))),
            ],
        )));
    }

    if (bundle & !MOVELI_VAR_MASK) == MOVELI_BUNDLE_BASE {
        let rd = (bundle >> 31) & 0x3f;
        let raw_imm = u16::try_from((bundle >> 43) & 0xffff).unwrap_or(0);
        let imm = i16::from_le_bytes(raw_imm.to_le_bytes());
        return Ok(Some((
            0x30,
            "moveli",
            vec![
                reg_operand(module, rd)?,
                Operand::Immediate(Expr::Integer(i128::from(imm))),
            ],
        )));
    }

    let mem_base = bundle & !MEM_VAR_MASK;
    let hi_reg = (bundle >> 51) & 0x3f;
    let lo_reg = (bundle >> 20) & 0x3f;
    match mem_base {
        LD_BUNDLE_BASE => Ok(Some((
            0x40,
            "ld",
            vec![reg_operand(module, hi_reg)?, reg_operand(module, lo_reg)?],
        ))),
        LD4S_BUNDLE_BASE => Ok(Some((
            0x41,
            "ld4s",
            vec![reg_operand(module, hi_reg)?, reg_operand(module, lo_reg)?],
        ))),
        ST_BUNDLE_BASE => Ok(Some((
            0x42,
            "st",
            vec![reg_operand(module, lo_reg)?, reg_operand(module, hi_reg)?],
        ))),
        ST4_BUNDLE_BASE => Ok(Some((
            0x43,
            "st4",
            vec![reg_operand(module, lo_reg)?, reg_operand(module, hi_reg)?],
        ))),
        _ => Ok(None),
    }
}

fn parse_addr_reg(module: &AsmModule, operand: &Operand) -> Result<u64> {
    match operand {
        Operand::Register(reg) => reg_number(module, reg),
        Operand::Memory(mem) => {
            if mem.index.is_some() || mem.displacement.is_some() {
                return Err(Error::Malformed("tilegx address operand"));
            }
            let Some(base) = mem.base else {
                return Err(Error::Malformed("tilegx address base"));
            };
            reg_number(module, &base)
        }
        _ => Err(Error::Malformed("tilegx address operand")),
    }
}

fn parse_reg(module: &AsmModule, operand: &Operand) -> Result<u64> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Malformed("tilegx register operand"));
    };
    reg_number(module, reg)
}

fn reg_number(module: &AsmModule, reg: &Register) -> Result<u64> {
    if let Some(index) = reg.index {
        if index < 64 {
            return Ok(u64::from(index));
        }
        return Err(Error::ValueOutOfRange("tilegx register"));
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
        .ok_or(Error::Malformed("tilegx register"))?;
    let number: u64 = body
        .parse()
        .map_err(|_| Error::Malformed("tilegx register"))?;
    if number < 64 {
        Ok(number)
    } else {
        Err(Error::ValueOutOfRange("tilegx register"))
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
        Err(Error::ValueOutOfRange("tilegx simm8"))
    }
}

fn simm16_field(value: i128) -> Result<u64> {
    if (-32_768..=32_767).contains(&value) {
        Ok(u64::try_from(value & 0xffff).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("tilegx simm16"))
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
        AsmModule::from_target_spec(TargetSpec::tilegx())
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
        assert_eq!(b.family(), IsaFamily::TileGx);
        assert_eq!(b.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(b.metadata().family, IsaFamily::TileGx);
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
            let bytes = round_trip(&mut m, name, vec![r1.clone(), r2.clone(), r3.clone()]);
            if name == "add" {
                assert_eq!(bytes, [0x00, 0x30, 0x48, 0xd1, 0x40, 0x18, 0x06, 0x28]);
            }
        }

        let r0 = reg(&mut m, "r0");
        let r6 = reg(&mut m, "r6");
        let r7 = reg(&mut m, "r7");
        let r17 = reg(&mut m, "r17");
        let r63 = reg(&mut m, "r63");
        assert_eq!(
            round_trip(&mut m, "addi", vec![r0.clone(), r0, imm(0x10)]),
            [0x00, 0x30, 0x48, 0x51, 0x00, 0x80, 0x08, 0x18]
        );
        assert_eq!(
            round_trip(&mut m, "cmpeqi", vec![r6.clone(), r7, imm(-128)]),
            [0x00, 0x30, 0x48, 0x51, 0xe3, 0x00, 0x24, 0x18]
        );
        assert_eq!(
            round_trip(&mut m, "moveli", vec![r6, imm(-32_768)]),
            [0x00, 0x30, 0x48, 0x51, 0xe3, 0x07, 0x00, 0x04]
        );
        assert_eq!(
            round_trip(&mut m, "move", vec![r63.clone(), r63]),
            [0x00, 0x30, 0x48, 0xd1, 0xff, 0xff, 0x3b, 0x28]
        );
        assert_eq!(
            round_trip(&mut m, "ld", vec![r3.clone(), r17.clone()]),
            [0x00, 0x30, 0x1c, 0x35, 0x00, 0x40, 0x1e, 0x9e]
        );
        round_trip(&mut m, "ld4s", vec![r3.clone(), r17.clone()]);
        assert_eq!(
            round_trip(&mut m, "st", vec![r17.clone(), r3.clone()]),
            [0x00, 0x30, 0x1c, 0x35, 0x00, 0x40, 0x1e, 0xde]
        );
        round_trip(&mut m, "st4", vec![r17, r3.clone()]);

        // Memory operand form and ABI register aliases
        let mut mem_addr = MemoryOperand::new();
        mem_addr.base = Some(Register {
            name: must(m.intern("sp")),
            class: None,
            index: None,
        });
        let bytes = encode(&mut m, "ld", vec![r3.clone(), Operand::Memory(mem_addr)]);
        let (mut decoded, _) = must(must(backend().decode_instruction(&mut m, &bytes)).ok_or(()));
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(&m, &decoded)), bytes);

        for alias in ["fp", "tp", "sp", "lr", "zero"] {
            let alias_op = reg(&mut m, alias);
            assert_eq!(encode(&mut m, "move", vec![r3.clone(), alias_op]).len(), 8);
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

        // Unrecognized bundles: unknown RRR opcode, unknown IMM8 opcode, and generic unknown bundle.
        for word in [
            super::REG_REG_BUNDLE_BASE | (127_u64 << 49),
            super::IMM8_BUNDLE_BASE | (3_u64 << 51),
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
            Architecture::TileGx,
            Endianness::Big,
            PtrWidth::W64,
        ));
        let bytes = encode(&mut be, "nop", vec![]);
        assert_eq!(bytes, super::NOP_BUNDLE.to_be_bytes());
        let (mut decoded, consumed) =
            must(must(backend().decode_instruction(&mut be, &bytes)).ok_or(()));
        assert_eq!(consumed, 8);
        assert_eq!(must(be.resolve(decoded.mnemonic)), "nop");
        decoded.encoding = None;
        assert_eq!(must(backend().encode_instruction(&be, &decoded)), bytes);

        let mut no_spec = AsmModule::new(AsmTarget::new(IsaFamily::TileGx));
        assert_eq!(
            encode(&mut no_spec, "fnop", vec![]),
            super::FNOP_BUNDLE.to_le_bytes()
        );
    }

    #[test]
    fn wrong_family_and_error_paths_are_rejected() {
        let mut wrong = AsmModule::from_target_spec(TargetSpec::tilepro());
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
            ("moveli", vec![r0.clone()]),
            ("move", vec![r0.clone()]),
            ("ld", vec![r0.clone()]),
            ("st", vec![r0.clone()]),
            ("add", vec![imm(1), r0.clone(), r1.clone()]),
            ("add", vec![bad, r0.clone(), r1.clone()]),
            ("add", vec![rx, r0.clone(), r1.clone()]),
            ("add", vec![r64, r0.clone(), r1.clone()]),
            ("add", vec![bad_idx, r0.clone(), r1.clone()]),
            ("ld", vec![r0.clone(), imm(1)]),
            ("ld", vec![r0.clone(), empty_mem]),
            ("ld", vec![r0.clone(), Operand::Memory(disp_mem)]),
            ("ld", vec![r0.clone(), Operand::Memory(idx_mem)]),
            ("addi", vec![r0.clone(), r1.clone(), imm(128)]),
            ("addi", vec![r0.clone(), r1, sym_expr]),
            ("moveli", vec![r0, imm(32_768)]),
        ] {
            assert!(try_encode(&mut m, name, ops).is_err(), "{name}");
        }
    }
}

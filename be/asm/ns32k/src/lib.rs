#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, FamilyMetadata, Instruction, InstructionEncoding, IsaFamily,
    MemoryOperand, Operand, Register, Result, StaticInstructionDef, TableProvenance, TargetBackend,
};

const RAW_FORMS: usize = 3;
const GEN_IMMEDIATE: u16 = 0x14;
type DecodeResult = Result<Option<(Instruction, usize)>>;

/// Total number of declared NS32000 instruction forms (structured plus raw preservation).
pub const INSTRUCTION_FORMS: usize = DEFS.len() + RAW_FORMS;

const PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (National Semiconductor NS32000 neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "Little-endian variable-length Series 32000 Format 0 branches, Format 1 fixed control ops, Format 2 quick-immediate ops, and Format 4 general two-operand byte/word/double ops",
    },
    TableProvenance {
        source: "Stratum first-party National Semiconductor NS32000 backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "Validation evidence is maintained separately in docs/provenance/backends/families.json",
    },
];

const OPERAND_KINDS: &[&str] = &["register", "immediate", "expression", "memory"];
const FEATURES: &[&str] = &["base", "alu", "branch", "quick", "memory", "raw"];

/// Compatibility smoke table of canonical NS32000 instructions.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0xa2,
        mnemonic: "nop",
        operands: &[],
        little: &[0xa2],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xb2,
        mnemonic: "wait",
        operands: &[],
        little: &[0xb2],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0x42,
        mnemonic: "reti",
        operands: &[],
        little: &[0x42],
        big: None,
    },
    StaticInstructionDef {
        opcode: 0xf2,
        mnemonic: "bpt",
        operands: &[],
        little: &[0xf2],
        big: None,
    },
];

/// Backend family metadata for National Semiconductor NS32000.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Ns32k,
    aliases: &["ns32k", "ns32000", "ns32532", "ns32k-unknown-elf"],
    modes: &["ns32k"],
    features: FEATURES,
    operand_kinds: OPERAND_KINDS,
    provenance: PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

/// National Semiconductor NS32000 target backend.
#[derive(Debug, Clone, Copy)]
pub struct Backend;

impl Backend {
    /// Returns the ISA family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Ns32k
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

/// Returns the NS32000 target backend instance.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        ensure_family(module)?;
        if let Some(encoding) = &instruction.encoding {
            return Ok(encoding.bytes.clone());
        }
        let mnemonic = module.resolve(instruction.mnemonic)?;
        if let Some(raw) = try_encode_raw(mnemonic, &instruction.operands)? {
            return Ok(raw);
        }
        let def = def_by_name(mnemonic).ok_or(Error::Unsupported("ns32k instruction"))?;
        encode_def(module, def, &instruction.operands)
    }

    fn encode_instruction_at(
        &self,
        module: &AsmModule,
        instruction: &Instruction,
        _address: u64,
    ) -> Result<Vec<u8>> {
        self.encode_instruction(module, instruction)
    }

    fn decode_instruction(&self, module: &mut AsmModule, bytes: &[u8]) -> DecodeResult {
        ensure_family(module)?;
        let Some(&first) = bytes.first() else {
            return Ok(None);
        };
        if let Some((def, operands, len)) = decode_bytes(module, first, bytes)? {
            let mnemonic = module.intern(def.mnemonic)?;
            let mut instruction = Instruction::new(u32::from(def.opcode), mnemonic);
            instruction.operands = operands;
            instruction.encoding = Some(InstructionEncoding {
                bytes: bytes.get(..len).unwrap_or(&[first]).to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, len)));
        }
        raw_byte(module, first)
    }

    fn decode_instruction_at(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
        _address: u64,
    ) -> DecodeResult {
        self.decode_instruction(module, bytes)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Width {
    Byte,
    Word,
    Double,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Form {
    Fixed1,
    Branch0,
    Quick2,
    General4(Width),
}

#[derive(Debug, Clone, Copy)]
struct Def {
    mnemonic: &'static str,
    opcode: u16,
    form: Form,
}

macro_rules! def {
    ($mnemonic:expr, $opcode:expr, $form:expr) => {
        Def {
            mnemonic: $mnemonic,
            opcode: $opcode,
            form: $form,
        }
    };
}

const DEFS: &[Def] = &[
    // Format 1: 1-byte fixed instructions
    def!("reti", 0x42, Form::Fixed1),
    def!("nop", 0xa2, Form::Fixed1),
    def!("wait", 0xb2, Form::Fixed1),
    def!("dia", 0xc2, Form::Fixed1),
    def!("flag", 0xd2, Form::Fixed1),
    def!("svc", 0xe2, Form::Fixed1),
    def!("bpt", 0xf2, Form::Fixed1),
    // Format 0: branches with 7-bit displacement
    def!("beq", 0x0a, Form::Branch0),
    def!("bne", 0x1a, Form::Branch0),
    def!("bcs", 0x2a, Form::Branch0),
    def!("bcc", 0x3a, Form::Branch0),
    def!("bhi", 0x4a, Form::Branch0),
    def!("bls", 0x5a, Form::Branch0),
    def!("bgt", 0x6a, Form::Branch0),
    def!("ble", 0x7a, Form::Branch0),
    def!("bfs", 0x8a, Form::Branch0),
    def!("bfc", 0x9a, Form::Branch0),
    def!("blo", 0xaa, Form::Branch0),
    def!("bhs", 0xba, Form::Branch0),
    def!("blt", 0xca, Form::Branch0),
    def!("bge", 0xda, Form::Branch0),
    def!("br", 0xea, Form::Branch0),
    // Format 2: quick-immediate instructions
    def!("addqb", 0x0c, Form::Quick2),
    def!("addqw", 0x0d, Form::Quick2),
    def!("addqd", 0x0f, Form::Quick2),
    def!("cmpqb", 0x1c, Form::Quick2),
    def!("cmpqw", 0x1d, Form::Quick2),
    def!("cmpqd", 0x1f, Form::Quick2),
    def!("movqb", 0x5c, Form::Quick2),
    def!("movqw", 0x5d, Form::Quick2),
    def!("movqd", 0x5f, Form::Quick2),
    // Format 4: general two-operand byte/word/double instructions
    def!("addb", 0x00, Form::General4(Width::Byte)),
    def!("addw", 0x01, Form::General4(Width::Word)),
    def!("addd", 0x03, Form::General4(Width::Double)),
    def!("cmpb", 0x04, Form::General4(Width::Byte)),
    def!("cmpw", 0x05, Form::General4(Width::Word)),
    def!("cmpd", 0x07, Form::General4(Width::Double)),
    def!("bicb", 0x08, Form::General4(Width::Byte)),
    def!("bicw", 0x09, Form::General4(Width::Word)),
    def!("bicd", 0x0b, Form::General4(Width::Double)),
    def!("addcb", 0x10, Form::General4(Width::Byte)),
    def!("addcw", 0x11, Form::General4(Width::Word)),
    def!("addcd", 0x13, Form::General4(Width::Double)),
    def!("movb", 0x14, Form::General4(Width::Byte)),
    def!("movw", 0x15, Form::General4(Width::Word)),
    def!("movd", 0x17, Form::General4(Width::Double)),
    def!("orb", 0x18, Form::General4(Width::Byte)),
    def!("orw", 0x19, Form::General4(Width::Word)),
    def!("ord", 0x1b, Form::General4(Width::Double)),
    def!("subb", 0x20, Form::General4(Width::Byte)),
    def!("subw", 0x21, Form::General4(Width::Word)),
    def!("subd", 0x23, Form::General4(Width::Double)),
    def!("andb", 0x28, Form::General4(Width::Byte)),
    def!("andw", 0x29, Form::General4(Width::Word)),
    def!("andd", 0x2b, Form::General4(Width::Double)),
    def!("subcb", 0x30, Form::General4(Width::Byte)),
    def!("subcw", 0x31, Form::General4(Width::Word)),
    def!("subcd", 0x33, Form::General4(Width::Double)),
    def!("tbitb", 0x34, Form::General4(Width::Byte)),
    def!("tbitw", 0x35, Form::General4(Width::Word)),
    def!("tbitd", 0x37, Form::General4(Width::Double)),
    def!("xorb", 0x38, Form::General4(Width::Byte)),
    def!("xorw", 0x39, Form::General4(Width::Word)),
    def!("xord", 0x3b, Form::General4(Width::Double)),
];

fn ensure_family(module: &AsmModule) -> Result<()> {
    if module.target().family == IsaFamily::Ns32k {
        Ok(())
    } else {
        Err(Error::Unsupported("ns32k target family"))
    }
}

fn def_by_name(mnemonic: &str) -> Option<&'static Def> {
    DEFS.iter()
        .find(|def| def.mnemonic.eq_ignore_ascii_case(mnemonic))
}

fn try_encode_raw(mnemonic: &str, operands: &[Operand]) -> Result<Option<Vec<u8>>> {
    if matches!(mnemonic, "insn" | "insn8" | ".insn" | ".byte") {
        let [op] = operands else {
            return Err(Error::Malformed("ns32k raw byte operand count"));
        };
        return Ok(Some(vec![operand_u8(op, "ns32k raw byte")?]));
    }
    if matches!(mnemonic, "insn16" | ".short" | ".word") {
        let [op] = operands else {
            return Err(Error::Malformed("ns32k raw word operand count"));
        };
        return Ok(Some(
            operand_u16(op, "ns32k raw word")?.to_le_bytes().to_vec(),
        ));
    }
    if matches!(mnemonic, "insn32" | ".inst") {
        let [op] = operands else {
            return Err(Error::Malformed("ns32k raw doubleword operand count"));
        };
        return Ok(Some(
            operand_u32(op, "ns32k raw doubleword")?
                .to_le_bytes()
                .to_vec(),
        ));
    }
    Ok(None)
}

fn encode_def(module: &AsmModule, def: &Def, operands: &[Operand]) -> Result<Vec<u8>> {
    match def.form {
        Form::Fixed1 => {
            if !operands.is_empty() {
                return Err(Error::Malformed("ns32k operand count"));
            }
            Ok(vec![u8::try_from(def.opcode).unwrap_or(0)])
        }
        Form::Branch0 => {
            let [disp] = operands else {
                return Err(Error::Malformed("ns32k operand count"));
            };
            let byte = encode_disp7(operand_value(disp, "ns32k branch displacement")?)?;
            Ok(vec![u8::try_from(def.opcode).unwrap_or(0), byte])
        }
        Form::Quick2 => {
            let [imm, dst] = operands else {
                return Err(Error::Malformed("ns32k operand count"));
            };
            let quick = quick_field(operand_value(imm, "ns32k quick immediate")?)?;
            let (gen_dst, ext) = encode_gen(module, dst, None)?;
            let word = def.opcode | (quick << 7) | (gen_dst << 11);
            let mut out = word.to_le_bytes().to_vec();
            out.extend_from_slice(&ext);
            Ok(out)
        }
        Form::General4(width) => {
            let [src, dst] = operands else {
                return Err(Error::Malformed("ns32k operand count"));
            };
            let (gen_src, ext_src) = encode_gen(module, src, Some(width))?;
            let (gen_dst, ext_dst) = encode_gen(module, dst, None)?;
            let word = def.opcode | (gen_dst << 6) | (gen_src << 11);
            let mut out = word.to_le_bytes().to_vec();
            out.extend_from_slice(&ext_src);
            out.extend_from_slice(&ext_dst);
            Ok(out)
        }
    }
}

fn encode_gen(
    module: &AsmModule,
    operand: &Operand,
    imm_width: Option<Width>,
) -> Result<(u16, Vec<u8>)> {
    match operand {
        Operand::Register(reg) => Ok((register_index(module, reg)?, Vec::new())),
        Operand::Memory(mem) => {
            if mem.index.is_some() {
                return Err(Error::Malformed("ns32k indexed memory operand"));
            }
            let Some(base) = mem.base else {
                return Err(Error::Malformed("ns32k memory base"));
            };
            let reg = register_index(module, &base)?;
            let disp = match &mem.displacement {
                Some(expr) => expr_value(expr, "ns32k displacement")?,
                None => 0,
            };
            Ok((0x08 | reg, vec![encode_disp7(disp)?]))
        }
        Operand::Immediate(expr) | Operand::Expression(expr) => {
            let Some(width) = imm_width else {
                return Err(Error::Unsupported("ns32k destination immediate"));
            };
            let value = expr_value(expr, "ns32k immediate")?;
            let bytes = match width {
                Width::Byte => vec![
                    u8::try_from(value)
                        .map_err(|_| Error::ValueOutOfRange("ns32k byte immediate"))?,
                ],
                Width::Word => u16::try_from(value)
                    .map_err(|_| Error::ValueOutOfRange("ns32k word immediate"))?
                    .to_be_bytes()
                    .to_vec(),
                Width::Double => u32::try_from(value)
                    .map_err(|_| Error::ValueOutOfRange("ns32k double immediate"))?
                    .to_be_bytes()
                    .to_vec(),
            };
            Ok((GEN_IMMEDIATE, bytes))
        }
        _ => Err(Error::Unsupported("ns32k operand kind")),
    }
}

fn decode_bytes(
    module: &mut AsmModule,
    first: u8,
    bytes: &[u8],
) -> Result<Option<(&'static Def, Vec<Operand>, usize)>> {
    if let Some(def) = DEFS
        .iter()
        .find(|def| def.form == Form::Fixed1 && def.opcode == u16::from(first))
    {
        return Ok(Some((def, Vec::new(), 1)));
    }
    if let Some(def) = DEFS
        .iter()
        .find(|def| def.form == Form::Branch0 && def.opcode == u16::from(first))
    {
        let Some(&disp_byte) = bytes.get(1) else {
            return Ok(None);
        };
        let Some(disp) = decode_disp7(disp_byte) else {
            return Ok(None);
        };
        return Ok(Some((def, vec![imm_operand(disp)], 2)));
    }
    let Some(&[b0, b1]) = bytes.first_chunk::<2>() else {
        return Ok(None);
    };
    let word = u16::from_le_bytes([b0, b1]);
    let op7 = word & 0x7f;
    if let Some(def) = DEFS
        .iter()
        .find(|def| def.form == Form::Quick2 && def.opcode == op7)
    {
        let quick = sign_extend_4((word >> 7) & 0x0f);
        let gen_dst = (word >> 11) & 0x1f;
        let Some((dst, ext_len)) =
            decode_gen(module, gen_dst, bytes.get(2..).unwrap_or(&[]), None)?
        else {
            return Ok(None);
        };
        return Ok(Some((def, vec![imm_operand(quick), dst], 2 + ext_len)));
    }
    let op6 = word & 0x3f;
    if let Some((def, width)) = DEFS.iter().find_map(|def| match def.form {
        Form::General4(width) if def.opcode == op6 => Some((def, width)),
        _ => None,
    }) {
        let gen_dst = (word >> 6) & 0x1f;
        let gen_src = (word >> 11) & 0x1f;
        let rest = bytes.get(2..).unwrap_or(&[]);
        let Some((src, len1)) = decode_gen(module, gen_src, rest, Some(width))? else {
            return Ok(None);
        };
        let rest2 = rest.get(len1..).unwrap_or(&[]);
        let Some((dst, len2)) = decode_gen(module, gen_dst, rest2, None)? else {
            return Ok(None);
        };
        return Ok(Some((def, vec![src, dst], 2 + len1 + len2)));
    }
    Ok(None)
}

fn decode_gen(
    module: &mut AsmModule,
    gen_code: u16,
    ext: &[u8],
    imm_width: Option<Width>,
) -> Result<Option<(Operand, usize)>> {
    if gen_code < 8 {
        return Ok(Some((reg_operand(module, gen_code)?, 0)));
    }
    if (0x08..=0x0f).contains(&gen_code) {
        let Some(&disp_byte) = ext.first() else {
            return Ok(None);
        };
        let Some(disp) = decode_disp7(disp_byte) else {
            return Ok(None);
        };
        return Ok(Some((memory_operand(module, gen_code & 7, disp)?, 1)));
    }
    if gen_code == GEN_IMMEDIATE {
        let Some(width) = imm_width else {
            return Ok(None);
        };
        return Ok(match width {
            Width::Byte => ext.first().map(|&b| (imm_operand(i128::from(b)), 1)),
            Width::Word => ext
                .first_chunk::<2>()
                .map(|&raw| (imm_operand(i128::from(u16::from_be_bytes(raw))), 2)),
            Width::Double => ext
                .first_chunk::<4>()
                .map(|&raw| (imm_operand(i128::from(u32::from_be_bytes(raw))), 4)),
        });
    }
    Ok(None)
}

fn raw_byte(module: &mut AsmModule, byte: u8) -> DecodeResult {
    let mnemonic = module.intern("insn8")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction.features.push(module.intern("raw")?);
    instruction.operands.push(imm_operand(i128::from(byte)));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![byte],
        canonical: false,
    });
    Ok(Some((instruction, 1)))
}

fn encode_disp7(value: i128) -> Result<u8> {
    if (-64..=63).contains(&value) {
        Ok(u8::try_from(value & 0x7f).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("ns32k 7-bit displacement"))
    }
}

const fn decode_disp7(byte: u8) -> Option<i128> {
    if (byte & 0x80) != 0 {
        return None;
    }
    let signed = if (byte & 0x40) != 0 {
        (byte | 0x80).cast_signed()
    } else {
        byte.cast_signed()
    };
    Some(signed as i128)
}

fn quick_field(value: i128) -> Result<u16> {
    if (-8..=7).contains(&value) {
        Ok(u16::try_from(value & 0x0f).unwrap_or(0))
    } else {
        Err(Error::ValueOutOfRange("ns32k quick immediate"))
    }
}

const fn sign_extend_4(raw: u16) -> i128 {
    let val = (raw & 0x0f).cast_signed();
    if (val & 0x08) != 0 {
        (val - 16) as i128
    } else {
        val as i128
    }
}

const REG_NAMES: [&str; 8] = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"];

fn register_index(module: &AsmModule, register: &Register) -> Result<u16> {
    let name = module.resolve(register.name)?;
    let parsed = register_name(name);
    if let Some(index) = register.index {
        if index >= 8 {
            return Err(Error::ValueOutOfRange("ns32k register"));
        }
        if let Some(named) = parsed
            && named != index
        {
            return Err(Error::Malformed("ns32k register mismatch"));
        }
        return Ok(index);
    }
    parsed.ok_or(Error::Malformed("ns32k register"))
}

fn register_name(name: &str) -> Option<u16> {
    let digits = name.strip_prefix('r').or_else(|| name.strip_prefix('R'))?;
    let num = digits.parse::<u16>().ok()?;
    (num < 8).then_some(num)
}

fn reg_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    Ok(Operand::Register(make_register(module, index)?))
}

fn make_register(module: &mut AsmModule, index: u16) -> Result<Register> {
    let name = REG_NAMES
        .get(usize::from(index))
        .copied()
        .ok_or(Error::ValueOutOfRange("ns32k register"))?;
    Ok(Register {
        name: module.intern(name)?,
        class: Some(module.intern("gpr")?),
        index: Some(index),
    })
}

fn memory_operand(module: &mut AsmModule, base: u16, disp: i128) -> Result<Operand> {
    let mut mem = MemoryOperand::new();
    mem.base = Some(make_register(module, base)?);
    mem.displacement = Some(Expr::Integer(disp));
    Ok(Operand::Memory(mem))
}

const fn imm_operand(value: i128) -> Operand {
    Operand::Immediate(Expr::Integer(value))
}

fn operand_value(operand: &Operand, what: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(expr) | Operand::Expression(expr) => expr_value(expr, what),
        _ => Err(Error::Unsupported(what)),
    }
}

fn expr_value(expr: &Expr, what: &'static str) -> Result<i128> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        _ => Err(Error::Unsupported(what)),
    }
}

fn operand_u32(operand: &Operand, what: &'static str) -> Result<u32> {
    u32::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u16(operand: &Operand, what: &'static str) -> Result<u16> {
    u16::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

fn operand_u8(operand: &Operand, what: &'static str) -> Result<u8> {
    u8::try_from(operand_value(operand, what)?).map_err(|_| Error::ValueOutOfRange(what))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "unit tests unwrap results after constructing valid inputs"
)]
mod tests {
    use super::{DEFS, Form, INSTRUCTION_FORMS, Width, backend};
    use alloc::{format, vec, vec::Vec};
    use stratum_asm::{
        AsmModule, AsmTarget, Expr, Instruction, IsaFamily, MemoryOperand, Operand, Register,
        TargetBackend,
    };
    use stratum_oir::TargetSpec;

    fn must<T, E: core::fmt::Debug>(result: Result<T, E>) -> T {
        result.expect("valid test case should succeed")
    }

    fn module() -> AsmModule {
        AsmModule::from_target_spec(TargetSpec::ns32k())
    }

    fn reg(module: &mut AsmModule, idx: u16) -> Operand {
        must(super::reg_operand(module, idx))
    }

    fn imm(val: i128) -> Operand {
        Operand::Immediate(Expr::Integer(val))
    }

    fn mem(module: &mut AsmModule, base: u16, disp: i128) -> Operand {
        must(super::memory_operand(module, base, disp))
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

    #[test]
    fn metadata_and_accessors() {
        let be = backend();
        assert_eq!(be.family(), IsaFamily::Ns32k);
        assert_eq!(be.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(be.metadata().family, IsaFamily::Ns32k);
        assert_ne!(format!("{be:?}"), "");
    }

    #[test]
    fn all_forms_cache_free_round_trip() {
        let be = backend();
        let mut m = module();

        for def in DEFS {
            let cases: Vec<Vec<Operand>> = match def.form {
                Form::Fixed1 => vec![vec![]],
                Form::Branch0 => vec![vec![imm(-64)], vec![imm(63)]],
                Form::Quick2 => vec![
                    vec![imm(-8), reg(&mut m, 0)],
                    vec![imm(7), reg(&mut m, 7)],
                    vec![imm(3), mem(&mut m, 2, -16)],
                ],
                Form::General4(width) => {
                    let imm_val = match width {
                        Width::Byte => 0xab,
                        Width::Word => 0x1234,
                        Width::Double => 0x1234_5678,
                    };
                    vec![
                        vec![reg(&mut m, 0), reg(&mut m, 1)],
                        vec![reg(&mut m, 7), reg(&mut m, 6)],
                        vec![imm(imm_val), reg(&mut m, 3)],
                        vec![mem(&mut m, 4, -8), mem(&mut m, 5, 12)],
                    ]
                }
            };
            for ops in cases {
                let bytes = must(try_encode(&mut m, def.mnemonic, ops));
                let (mut decoded, consumed) =
                    must(must(be.decode_instruction_at(&mut m, &bytes, 0x300)).ok_or(()));
                assert_eq!(consumed, bytes.len(), "{}", def.mnemonic);
                assert_eq!(must(m.resolve(decoded.mnemonic)), def.mnemonic);

                assert_eq!(must(be.encode_instruction_at(&m, &decoded, 0x300)), bytes);
                decoded.encoding = None;
                assert_eq!(must(be.encode_instruction(&m, &decoded)), bytes);
            }
        }
    }

    #[test]
    fn known_series_32000_encodings() {
        let mut m = module();
        let r0 = reg(&mut m, 0);
        let r1 = reg(&mut m, 1);
        let r7 = reg(&mut m, 7);
        assert_eq!(
            must(try_encode(&mut m, "movd", vec![r0.clone(), r1.clone()])),
            [0x57, 0x00]
        );
        assert_eq!(
            must(try_encode(&mut m, "movqd", vec![imm(7), r7])),
            [0xdf, 0x3b]
        );
        assert_eq!(
            must(try_encode(&mut m, "movqd", vec![imm(-8), r0])),
            [0x5f, 0x04]
        );
        // Memory with None displacement defaults to 0
        let mut zero_mem = MemoryOperand::new();
        zero_mem.base = Some(must(super::make_register(&mut m, 3)));
        let m3_zero = mem(&mut m, 3, 0);
        assert_eq!(
            must(try_encode(
                &mut m,
                "movb",
                vec![Operand::Memory(zero_mem), r1.clone()]
            )),
            must(try_encode(&mut m, "movb", vec![m3_zero, r1]))
        );
    }

    #[test]
    fn raw_preservation_and_truncation_fallback() {
        let be = backend();
        let mut m = module();
        assert_eq!(must(try_encode(&mut m, "insn8", vec![imm(0xfe)])), [0xfe]);
        assert_eq!(
            must(try_encode(&mut m, "insn16", vec![imm(0x1234)])),
            [0x34, 0x12]
        );
        assert_eq!(
            must(try_encode(&mut m, "insn32", vec![imm(0x1234_5678)])),
            [0x78, 0x56, 0x34, 0x12]
        );
        assert!(must(be.decode_instruction(&mut m, &[])).is_none());

        // Truncated or unrecognized byte sequences fall back cleanly to insn8
        for sample in [
            &[0x0a][..],             // truncated branch
            &[0x0a, 0x80][..],       // multi-byte branch disp -> raw
            &[0x17][..],             // truncated 16-bit basic word
            &[0x5f, 0x40][..],       // Quick2 with register-relative gen missing disp byte
            &[0x5f, 0x40, 0x80][..], // Quick2 with multi-byte disp
            &[0x5f, 0xa0][..],       // Quick2 with immediate dst (invalid)
            &[0x5f, 0xf8][..],       // Quick2 with unsupported gen 0x1f
            &[0x57, 0xa0][..],       // General4 movd imm missing 4-byte immediate
            &[0x55, 0xa0, 0x01][..], // General4 movw imm missing 2nd byte
            &[0x54, 0xa0][..],       // General4 movb imm missing byte
            &[0x17, 0x05][..],       // General4 movd with gen_dst=0x14 (immediate dst)
            &[0x1e, 0x00][..],       // Unknown opcode
        ] {
            let (mut dec, len) = must(must(be.decode_instruction(&mut m, sample)).ok_or(()));
            assert_eq!(len, 1);
            assert_eq!(must(m.resolve(dec.mnemonic)), "insn8");
            dec.encoding = None;
            let first = *must(sample.first().ok_or(()));
            assert_eq!(must(be.encode_instruction(&m, &dec)), [first]);
        }
    }

    #[test]
    fn wrong_family_and_error_paths() {
        let be = backend();
        let mut wrong = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let nop = must(wrong.intern("nop"));
        assert!(
            be.encode_instruction(&wrong, &Instruction::new(0, nop))
                .is_err()
        );
        assert!(be.decode_instruction(&mut wrong, &[0xa2]).is_err());

        let mut m = module();
        let r0 = reg(&mut m, 0);

        assert!(try_encode(&mut m, "unknown", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![]).is_err());
        assert!(try_encode(&mut m, "insn8", vec![imm(256)]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![]).is_err());
        assert!(try_encode(&mut m, "insn16", vec![imm(0x1_0000)]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![]).is_err());
        assert!(try_encode(&mut m, "insn32", vec![imm(-1)]).is_err());

        // Operand counts and range errors
        assert!(try_encode(&mut m, "nop", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "beq", vec![]).is_err());
        assert!(try_encode(&mut m, "beq", vec![imm(64)]).is_err());
        assert!(try_encode(&mut m, "beq", vec![imm(-65)]).is_err());
        assert!(try_encode(&mut m, "movqd", vec![imm(0)]).is_err());
        assert!(try_encode(&mut m, "movqd", vec![imm(8), r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movqd", vec![imm(-9), r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movqd", vec![imm(0), imm(1)]).is_err());
        assert!(try_encode(&mut m, "movd", vec![r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movb", vec![imm(256), r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movw", vec![imm(65_536), r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movd", vec![imm(-1), r0.clone()]).is_err());
        assert!(try_encode(&mut m, "movd", vec![r0.clone(), imm(1)]).is_err());

        // Unsupported operand kind
        let cc = Operand::ConditionCode(must(m.intern("eq")));
        assert!(try_encode(&mut m, "movd", vec![cc, r0.clone()]).is_err());

        // Register and memory errors
        let named = Register {
            name: must(m.intern("R5")),
            class: None,
            index: None,
        };
        assert_eq!(must(super::register_index(&m, &named)), 5);
        assert!(super::make_register(&mut m, 8).is_err());
        let bad_idx = Register {
            name: must(m.intern("r0")),
            class: None,
            index: Some(8),
        };
        assert!(super::register_index(&m, &bad_idx).is_err());
        let mismatch = Register {
            name: must(m.intern("r1")),
            class: None,
            index: Some(2),
        };
        assert!(super::register_index(&m, &mismatch).is_err());
        let bad_name = Register {
            name: must(m.intern("bogus")),
            class: None,
            index: None,
        };
        assert!(super::register_index(&m, &bad_name).is_err());
        let indexed_alias = Register {
            name: must(m.intern("alias")),
            class: None,
            index: Some(3),
        };
        assert_eq!(must(super::register_index(&m, &indexed_alias)), 3);

        let mut indexed = MemoryOperand::new();
        indexed.index = Some(must(super::make_register(&mut m, 1)));
        assert!(try_encode(&mut m, "movd", vec![Operand::Memory(indexed), r0.clone()]).is_err());
        assert!(
            try_encode(
                &mut m,
                "movd",
                vec![Operand::Memory(MemoryOperand::new()), r0.clone()]
            )
            .is_err()
        );

        let sym = must(m.intern("sym"));
        assert!(super::operand_value(&r0, "test").is_err());
        assert!(super::expr_value(&Expr::Symbol(sym), "test").is_err());
    }
}

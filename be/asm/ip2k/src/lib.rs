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

const ALIASES: &[&str] = &["ip2k", "ip2022", "ip2022ext", "ip2k-unknown-elf"];

const SPEC_PROVENANCE: &[TableProvenance] = &[
    TableProvenance {
        source: "Stratum two-team clean-room specification (Ubicom IP2K neutral architecture facts; see AUDIT.md)",
        license: "Stratum two-team clean-room specification (cleanroom-black-box; neutral facts only)",
        baseline: "2026-12-01; clean-room 16-bit big-endian IP2K ISA specification covering zero-operand, file-register, literal, bit, and direct branch forms",
    },
    TableProvenance {
        source: "Stratum first-party IP2K backend implementation",
        license: "Apache-2.0 OR MIT",
        baseline: "2026-12-01; structured 16-bit big-endian IP2K encoder/decoder plus raw insn16/insn8 preservation fallback",
    },
];

/// Total number of structured IP2K instruction forms plus `insn16` and `insn8` raw fallbacks.
pub const INSTRUCTION_FORMS: usize = 86;

/// Representative smoke-test instruction definitions for the IP2K backend.
pub const INSTRUCTIONS: &[StaticInstructionDef] = &[
    StaticInstructionDef {
        opcode: 0x0000,
        mnemonic: "nop",
        operands: &[],
        little: &[0x00, 0x00],
        big: Some(&[0x00, 0x00]),
    },
    StaticInstructionDef {
        opcode: 0x0007,
        mnemonic: "ret",
        operands: &[],
        little: &[0x00, 0x07],
        big: Some(&[0x00, 0x07]),
    },
    StaticInstructionDef {
        opcode: 0x0004,
        mnemonic: "cwdt",
        operands: &[],
        little: &[0x00, 0x04],
        big: Some(&[0x00, 0x04]),
    },
    StaticInstructionDef {
        opcode: 0x00FF,
        mnemonic: "system",
        operands: &[],
        little: &[0x00, 0xFF],
        big: Some(&[0x00, 0xFF]),
    },
];

/// Metadata for the structured IP2K backend.
pub const METADATA: FamilyMetadata = FamilyMetadata {
    family: IsaFamily::Ip2k,
    aliases: ALIASES,
    modes: &["ip2k-16"],
    features: &[
        "big-endian",
        "harvard-16",
        "file-register-addressing",
        "bit-ops",
        "raw-fallback",
    ],
    operand_kinds: &[
        "register",
        "file-register",
        "immediate",
        "bit-index",
        "address",
        "raw-word",
        "raw-byte",
    ],
    provenance: SPEC_PROVENANCE,
    instruction_forms: INSTRUCTION_FORMS,
};

#[derive(Clone, Copy)]
enum FrForm {
    WFr,
    FrW,
    FrOnly,
}

#[derive(Clone, Copy)]
enum LitForm {
    ImmOnly,
    WImm,
}

const ZERO_OPS: &[(&str, u16)] = &[
    ("nop", 0x0000),
    ("break", 0x0001),
    ("retnp", 0x0002),
    ("ferase", 0x0003),
    ("cwdt", 0x0004),
    ("breakx", 0x0005),
    ("int", 0x0006),
    ("ret", 0x0007),
    ("iwrite", 0x0018),
    ("iread", 0x0019),
    ("fwrite", 0x001A),
    ("fread", 0x001B),
    ("iwritei", 0x001C),
    ("ireadi", 0x001D),
    ("system", 0x00FF),
];

const FR_OPS: &[(&str, u16, FrForm)] = &[
    ("mov", 0x0200, FrForm::FrW),
    ("cmp", 0x0400, FrForm::WFr),
    ("clr", 0x0600, FrForm::FrOnly),
    ("sub", 0x0800, FrForm::WFr),
    ("sub", 0x0A00, FrForm::FrW),
    ("dec", 0x0C00, FrForm::WFr),
    ("dec", 0x0E00, FrForm::FrOnly),
    ("or", 0x1000, FrForm::WFr),
    ("or", 0x1200, FrForm::FrW),
    ("and", 0x1400, FrForm::WFr),
    ("and", 0x1600, FrForm::FrW),
    ("xor", 0x1800, FrForm::WFr),
    ("xor", 0x1A00, FrForm::FrW),
    ("add", 0x1C00, FrForm::WFr),
    ("add", 0x1E00, FrForm::FrW),
    ("mov", 0x2000, FrForm::WFr),
    ("test", 0x2200, FrForm::FrOnly),
    ("not", 0x2400, FrForm::WFr),
    ("not", 0x2600, FrForm::FrOnly),
    ("inc", 0x2800, FrForm::WFr),
    ("inc", 0x2A00, FrForm::FrOnly),
    ("decsz", 0x2C00, FrForm::WFr),
    ("decsz", 0x2E00, FrForm::FrOnly),
    ("rr", 0x3000, FrForm::WFr),
    ("rr", 0x3200, FrForm::FrOnly),
    ("rl", 0x3400, FrForm::WFr),
    ("rl", 0x3600, FrForm::FrOnly),
    ("swap", 0x3800, FrForm::WFr),
    ("swap", 0x3A00, FrForm::FrOnly),
    ("incsz", 0x3C00, FrForm::WFr),
    ("incsz", 0x3E00, FrForm::FrOnly),
    ("csne", 0x4000, FrForm::WFr),
    ("cse", 0x4200, FrForm::WFr),
    ("push", 0x4400, FrForm::FrOnly),
    ("pop", 0x4600, FrForm::FrOnly),
    ("subc", 0x4800, FrForm::WFr),
    ("subc", 0x4A00, FrForm::FrW),
    ("decsnz", 0x4C00, FrForm::WFr),
    ("decsnz", 0x4E00, FrForm::FrOnly),
    ("mulu", 0x5000, FrForm::WFr),
    ("muls", 0x5400, FrForm::WFr),
    ("incsnz", 0x5800, FrForm::WFr),
    ("incsnz", 0x5A00, FrForm::FrOnly),
    ("addc", 0x5C00, FrForm::WFr),
    ("addc", 0x5E00, FrForm::FrW),
];

const LIT_OPS: &[(&str, u16, LitForm)] = &[
    ("loadh", 0x7000, LitForm::ImmOnly),
    ("loadl", 0x7100, LitForm::ImmOnly),
    ("mulu", 0x7200, LitForm::WImm),
    ("muls", 0x7300, LitForm::WImm),
    ("push", 0x7400, LitForm::ImmOnly),
    ("csne", 0x7600, LitForm::WImm),
    ("cse", 0x7700, LitForm::WImm),
    ("retw", 0x7800, LitForm::ImmOnly),
    ("cmp", 0x7900, LitForm::WImm),
    ("sub", 0x7A00, LitForm::WImm),
    ("add", 0x7B00, LitForm::WImm),
    ("mov", 0x7C00, LitForm::WImm),
    ("or", 0x7D00, LitForm::WImm),
    ("and", 0x7E00, LitForm::WImm),
    ("xor", 0x7F00, LitForm::WImm),
];

const BIT_OPS: &[(&str, u16)] = &[
    ("clrb", 0x8000),
    ("setb", 0x9000),
    ("snb", 0xA000),
    ("sb", 0xB000),
];

/// IP2K structured assembly backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct Backend;

impl Backend {
    /// Creates the IP2K backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    /// Returns the target family.
    #[must_use]
    pub const fn family(self) -> IsaFamily {
        IsaFamily::Ip2k
    }

    /// Returns the number of declared instruction forms.
    #[must_use]
    pub const fn instruction_count(self) -> usize {
        INSTRUCTION_FORMS
    }

    /// Returns the IP2K backend metadata.
    #[must_use]
    pub const fn metadata(self) -> FamilyMetadata {
        METADATA
    }
}

impl TargetBackend for Backend {
    fn encode_instruction(&self, module: &AsmModule, instruction: &Instruction) -> Result<Vec<u8>> {
        let mnemonic = module.resolve(instruction.mnemonic)?;
        let ops = &instruction.operands;

        if mnemonic.eq_ignore_ascii_case("insn8") {
            let value = single_imm(ops)?;
            let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("ip2k insn8"))?;
            return Ok(vec![byte]);
        }
        if mnemonic.eq_ignore_ascii_case("insn16") {
            let value = single_imm(ops)?;
            let word = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("ip2k insn16"))?;
            return Ok(word.to_be_bytes().to_vec());
        }

        let word = encode_structured(module, mnemonic, ops)?;
        Ok(word.to_be_bytes().to_vec())
    }

    fn decode_instruction(
        &self,
        module: &mut AsmModule,
        bytes: &[u8],
    ) -> Result<Option<(Instruction, usize)>> {
        let Some((&hi, rest)) = bytes.split_first() else {
            return Ok(None);
        };
        let Some(&lo) = rest.first() else {
            let ops = vec![Operand::Immediate(Expr::Integer(i128::from(hi)))];
            let insn = make_insn(module, u32::from(hi), "insn8", ops, vec![hi], false)?;
            return Ok(Some((insn, 1)));
        };
        let word = u16::from_be_bytes([hi, lo]);
        let raw = vec![hi, lo];
        let insn = decode_word(module, word, raw)?;
        Ok(Some((insn, 2)))
    }
}

/// Returns the IP2K backend.
#[must_use]
pub const fn backend() -> Backend {
    Backend
}

fn encode_structured(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<u16> {
    for &(name, word) in ZERO_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            if !ops.is_empty() {
                return Err(Error::Malformed("ip2k zero-op operand count"));
            }
            return Ok(word);
        }
    }

    if mnemonic.eq_ignore_ascii_case("reti") {
        let imm = single_imm(ops)?;
        let u3 = u16::try_from(imm).map_err(|_| Error::ValueOutOfRange("ip2k reti"))?;
        if u3 > 7 {
            return Err(Error::ValueOutOfRange("ip2k reti"));
        }
        return Ok(0x0008 | u3);
    }

    if mnemonic.eq_ignore_ascii_case("page") {
        let addr = single_imm(ops)?;
        let addr_u32 = u32::try_from(addr).map_err(|_| Error::ValueOutOfRange("ip2k page"))?;
        let page = ((addr_u32 >> 14) & 7) as u16;
        return Ok(0x0010 | page);
    }

    if mnemonic.eq_ignore_ascii_case("speed") {
        let imm = single_imm(ops)?;
        let u8_val = u8::try_from(imm).map_err(|_| Error::ValueOutOfRange("ip2k speed"))?;
        return Ok(0x0100 | u16::from(u8_val));
    }

    if mnemonic.eq_ignore_ascii_case("call") {
        return encode_branch(0xC000, ops);
    }
    if mnemonic.eq_ignore_ascii_case("jmp") {
        return encode_branch(0xE000, ops);
    }

    for &(name, base) in BIT_OPS {
        if mnemonic.eq_ignore_ascii_case(name) {
            return encode_bit_op(module, base, ops);
        }
    }

    encode_fr_or_lit(module, mnemonic, ops)
}

fn encode_branch(base: u16, ops: &[Operand]) -> Result<u16> {
    let addr = single_imm(ops)?;
    let addr_u32 = u32::try_from(addr).map_err(|_| Error::ValueOutOfRange("ip2k branch addr"))?;
    if addr_u32 & 1 != 0 {
        return Err(Error::Malformed("ip2k unaligned branch address"));
    }
    let word_addr = ((addr_u32 >> 1) & 0x1FFF) as u16;
    Ok(base | word_addr)
}

fn encode_bit_op(module: &AsmModule, base: u16, ops: &[Operand]) -> Result<u16> {
    let [op0, op1] = ops else {
        return Err(Error::Malformed("ip2k bit-op operand count"));
    };
    let fr = encode_fr_operand(module, op0)?;
    let bit = imm_value(op1)?;
    let bit3 = u16::try_from(bit).map_err(|_| Error::ValueOutOfRange("ip2k bit3"))?;
    if bit3 > 7 {
        return Err(Error::ValueOutOfRange("ip2k bit3"));
    }
    Ok(base | (bit3 << 9) | fr)
}

fn encode_fr_or_lit(module: &AsmModule, mnemonic: &str, ops: &[Operand]) -> Result<u16> {
    let mut matched_mnemonic = false;

    for &(name, base, form) in LIT_OPS {
        if !mnemonic.eq_ignore_ascii_case(name) {
            continue;
        }
        matched_mnemonic = true;
        match (form, ops) {
            (LitForm::ImmOnly, [Operand::Immediate(expr)]) => {
                let k8 = encode_lit8(expr)?;
                return Ok(base | u16::from(k8));
            }
            (LitForm::WImm, [Operand::Register(reg), Operand::Immediate(expr)])
                if is_w_reg(module, reg)? =>
            {
                let k8 = encode_lit8(expr)?;
                return Ok(base | u16::from(k8));
            }
            _ => {}
        }
    }

    for &(name, base, form) in FR_OPS {
        if !mnemonic.eq_ignore_ascii_case(name) {
            continue;
        }
        matched_mnemonic = true;
        match (form, ops) {
            (FrForm::FrOnly, [op0 @ Operand::Memory(_)]) => {
                let fr = encode_fr_operand(module, op0)?;
                return Ok(base | fr);
            }
            (FrForm::WFr, [Operand::Register(reg), op1 @ Operand::Memory(_)])
                if is_w_reg(module, reg)? =>
            {
                let fr = encode_fr_operand(module, op1)?;
                return Ok(base | fr);
            }
            (FrForm::FrW, [op0 @ Operand::Memory(_), Operand::Register(reg)])
                if is_w_reg(module, reg)? =>
            {
                let fr = encode_fr_operand(module, op0)?;
                return Ok(base | fr);
            }
            _ => {}
        }
    }

    if matched_mnemonic {
        Err(Error::Unsupported("ip2k operand form"))
    } else {
        Err(Error::Unsupported("ip2k instruction"))
    }
}

fn decode_word(module: &mut AsmModule, word: u16, raw: Vec<u8>) -> Result<Instruction> {
    let opcode = u32::from(word);
    if word >= 0xE000 {
        let ops = vec![Operand::Immediate(Expr::Integer(
            i128::from(word & 0x1FFF) << 1,
        ))];
        return make_insn(module, opcode, "jmp", ops, raw, true);
    }
    if word >= 0xC000 {
        let ops = vec![Operand::Immediate(Expr::Integer(
            i128::from(word & 0x1FFF) << 1,
        ))];
        return make_insn(module, opcode, "call", ops, raw, true);
    }
    if word >= 0x8000 {
        let op4 = word & 0xF000;
        let bit3 = i128::from((word >> 9) & 7);
        let fr = decode_fr_operand(module, word & 0x01FF)?;
        for &(name, base) in BIT_OPS {
            if base == op4 {
                let ops = vec![fr, Operand::Immediate(Expr::Integer(bit3))];
                return make_insn(module, opcode, name, ops, raw, true);
            }
        }
    }
    if (0x7000..=0x7FFF).contains(&word) {
        let base_mask = word & 0xFF00;
        let k8 = i128::from(word & 0x00FF);
        for &(name, base, form) in LIT_OPS {
            if base == base_mask {
                let ops = match form {
                    LitForm::ImmOnly => vec![Operand::Immediate(Expr::Integer(k8))],
                    LitForm::WImm => vec![
                        make_reg(module, "w")?,
                        Operand::Immediate(Expr::Integer(k8)),
                    ],
                };
                return make_insn(module, opcode, name, ops, raw, true);
            }
        }
    }
    if (0x0200..=0x5FFF).contains(&word) {
        let base_mask = word & 0xFE00;
        for &(name, base, form) in FR_OPS {
            if base == base_mask {
                let fr = decode_fr_operand(module, word & 0x01FF)?;
                let ops = match form {
                    FrForm::FrOnly => vec![fr],
                    FrForm::WFr => vec![make_reg(module, "w")?, fr],
                    FrForm::FrW => vec![fr, make_reg(module, "w")?],
                };
                return make_insn(module, opcode, name, ops, raw, true);
            }
        }
    }
    decode_low_word(module, word, raw)
}

fn decode_low_word(module: &mut AsmModule, word: u16, raw: Vec<u8>) -> Result<Instruction> {
    let opcode = u32::from(word);
    if (0x0100..=0x01FF).contains(&word) {
        let ops = vec![Operand::Immediate(Expr::Integer(i128::from(word & 0x00FF)))];
        return make_insn(module, opcode, "speed", ops, raw, true);
    }
    if (0x0008..=0x000F).contains(&word) {
        let ops = vec![Operand::Immediate(Expr::Integer(i128::from(word & 7)))];
        return make_insn(module, opcode, "reti", ops, raw, true);
    }
    if (0x0010..=0x0017).contains(&word) {
        let ops = vec![Operand::Immediate(Expr::Integer(
            i128::from(word & 7) << 14,
        ))];
        return make_insn(module, opcode, "page", ops, raw, true);
    }
    for &(name, code) in ZERO_OPS {
        if word == code {
            return make_insn(module, opcode, name, Vec::new(), raw, true);
        }
    }
    let ops = vec![Operand::Immediate(Expr::Integer(i128::from(word)))];
    make_insn(module, opcode, "insn16", ops, raw, false)
}

fn encode_fr_operand(module: &AsmModule, operand: &Operand) -> Result<u16> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Unsupported("ip2k expected file-register operand"));
    };
    if mem.index.is_some() || mem.scale != 1 {
        return Err(Error::Unsupported("ip2k invalid file-register scale/index"));
    }
    match (&mem.base, &mem.displacement) {
        (None, Some(Expr::Integer(addr))) => {
            if !(1..=255).contains(addr) {
                return Err(Error::ValueOutOfRange("ip2k direct file register"));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked 1..=255"
            )]
            Ok(*addr as u16)
        }
        (Some(base), disp) => {
            let name = module.resolve(base.name)?;
            if name.eq_ignore_ascii_case("ip") {
                if disp.is_some() {
                    return Err(Error::Unsupported("ip2k offset(IP) is invalid"));
                }
                Ok(0x000)
            } else if name.eq_ignore_ascii_case("dp") {
                let off = decode_ptr_offset(disp.as_ref())?;
                Ok(0x100 | off)
            } else if name.eq_ignore_ascii_case("sp") {
                let off = decode_ptr_offset(disp.as_ref())?;
                Ok(0x180 | off)
            } else {
                Err(Error::Unsupported("ip2k pointer register"))
            }
        }
        (None, _) => Err(Error::Unsupported("ip2k file-register address")),
    }
}

fn decode_ptr_offset(disp: Option<&Expr>) -> Result<u16> {
    match disp {
        None => Ok(0),
        Some(Expr::Integer(off)) => {
            if !(0..=127).contains(off) {
                return Err(Error::ValueOutOfRange("ip2k pointer offset"));
            }
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "checked 0..=127"
            )]
            Ok(*off as u16)
        }
        Some(_) => Err(Error::Unsupported("ip2k non-constant pointer offset")),
    }
}

fn decode_fr_operand(module: &mut AsmModule, fr9: u16) -> Result<Operand> {
    if fr9 == 0 {
        let ip = named_reg(module, "ip")?;
        return Ok(Operand::Memory(MemoryOperand {
            base: Some(ip),
            index: None,
            scale: 1,
            displacement: None,
        }));
    }
    if fr9 <= 0x0FF {
        return Ok(Operand::Memory(MemoryOperand {
            base: None,
            index: None,
            scale: 1,
            displacement: Some(Expr::Integer(i128::from(fr9))),
        }));
    }
    let (ptr_name, off) = if fr9 < 0x180 {
        ("dp", fr9 & 0x7F)
    } else {
        ("sp", fr9 & 0x7F)
    };
    let ptr = named_reg(module, ptr_name)?;
    let displacement = if off == 0 {
        None
    } else {
        Some(Expr::Integer(i128::from(off)))
    };
    Ok(Operand::Memory(MemoryOperand {
        base: Some(ptr),
        index: None,
        scale: 1,
        displacement,
    }))
}

fn encode_lit8(expr: &Expr) -> Result<u8> {
    let Expr::Integer(value) = expr else {
        return Err(Error::Unsupported("ip2k non-constant literal"));
    };
    if !(-128..=255).contains(value) {
        return Err(Error::ValueOutOfRange("ip2k lit8"));
    }
    #[expect(clippy::cast_sign_loss, reason = "masked to low 8 bits")]
    Ok((*value & 0xFF) as u8)
}

fn is_w_reg(module: &AsmModule, reg: &Register) -> Result<bool> {
    Ok(module.resolve(reg.name)?.eq_ignore_ascii_case("w"))
}

fn single_imm(ops: &[Operand]) -> Result<i128> {
    let [op] = ops else {
        return Err(Error::Malformed("ip2k operand count"));
    };
    imm_value(op)
}

fn imm_value(op: &Operand) -> Result<i128> {
    match op {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        _ => Err(Error::Unsupported("ip2k expected constant immediate")),
    }
}

fn named_reg(module: &mut AsmModule, name: &str) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: None,
    })
}

fn make_reg(module: &mut AsmModule, name: &str) -> Result<Operand> {
    Ok(Operand::Register(named_reg(module, name)?))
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
    use super::*;
    use stratum_asm::{AsmTarget, TargetBackend};

    fn round_trip_word(
        backend: Backend,
        module: &mut AsmModule,
        word: u16,
    ) -> (Instruction, Vec<u8>) {
        let bytes = word.to_be_bytes();
        let (mut insn, consumed) = backend.decode_instruction(module, &bytes).unwrap().unwrap();
        assert_eq!(consumed, 2);
        insn.encoding = None;
        let reencoded = backend.encode_instruction(module, &insn).unwrap();
        assert_eq!(reencoded, bytes);
        (insn, reencoded)
    }

    #[test]
    fn metadata_and_exhaustively_round_trips_all_65536_words_cache_free() {
        let backend = backend();
        assert_eq!(Backend::new().family(), IsaFamily::Ip2k);
        assert_eq!(Backend.family(), IsaFamily::Ip2k);
        assert_eq!(backend.instruction_count(), INSTRUCTION_FORMS);
        assert_eq!(backend.metadata(), METADATA);
        assert_eq!(METADATA.instruction_forms, 86);
        const {
            assert!(!INSTRUCTIONS.is_empty());
        }

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ip2k));
        assert!(
            backend
                .decode_instruction(&mut module, &[])
                .unwrap()
                .is_none()
        );

        for word in 0_u16..=u16::MAX {
            let _ = round_trip_word(backend, &mut module, word);
        }

        let (mut insn, consumed) = backend
            .decode_instruction(&mut module, &[0xAB])
            .unwrap()
            .unwrap();
        assert_eq!(consumed, 1);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn8");
        assert!(!insn.encoding.as_ref().unwrap().canonical);
        insn.encoding = None;
        assert_eq!(backend.encode_instruction(&module, &insn).unwrap(), [0xAB]);
    }

    #[test]
    fn verifies_specific_encodings() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ip2k));

        let (insn, _) = round_trip_word(backend, &mut module, 0x0000);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "nop");
        let (insn, _) = round_trip_word(backend, &mut module, 0x000F);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "reti");
        let (insn, _) = round_trip_word(backend, &mut module, 0x0015);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "page");
        let (insn, _) = round_trip_word(backend, &mut module, 0x01A5);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "speed");
        let (insn, _) = round_trip_word(backend, &mut module, 0x7C42);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "mov");
        let (insn, _) = round_trip_word(backend, &mut module, 0x8685);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "clrb");
        let (insn, _) = round_trip_word(backend, &mut module, 0xC123);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "call");
        let (insn, _) = round_trip_word(backend, &mut module, 0xE456);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "jmp");
        let (insn, _) = round_trip_word(backend, &mut module, 0x7500);
        assert_eq!(module.resolve(insn.mnemonic).unwrap(), "insn16");
    }

    #[test]
    fn branches_reject_odd_targets_and_preserve_page_extraction() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ip2k));

        for word in [0xC001, 0xE001] {
            let (mut insn, bytes) = round_trip_word(backend, &mut module, word);
            assert_eq!(insn.operands, [Operand::Immediate(Expr::Integer(2))]);
            for operand in [Operand::Immediate, Operand::Expression] {
                insn.operands = vec![operand(Expr::Integer(0x1_4002))];
                assert_eq!(backend.encode_instruction(&module, &insn).unwrap(), bytes);
                insn.operands = vec![operand(Expr::Integer(3))];
                assert!(backend.encode_instruction(&module, &insn).is_err());
            }
        }

        let (mut page, bytes) = round_trip_word(backend, &mut module, 0x0015);
        page.operands = vec![Operand::Immediate(Expr::Integer(0x1_4003))];
        assert_eq!(backend.encode_instruction(&module, &page).unwrap(), bytes);
    }

    fn mem_op(
        base: Option<Register>,
        index: Option<Register>,
        scale: u8,
        disp: Option<Expr>,
    ) -> Operand {
        Operand::Memory(MemoryOperand {
            base,
            index,
            scale,
            displacement: disp,
        })
    }

    #[test]
    fn verifies_error_paths() {
        let backend = backend();
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Ip2k));
        let sym = module.intern("lbl").unwrap();
        let w = make_reg(&mut module, "w").unwrap();
        let bad_reg = make_reg(&mut module, "x").unwrap();
        let ip = named_reg(&mut module, "ip").unwrap();
        let dp = named_reg(&mut module, "dp").unwrap();
        let sp = named_reg(&mut module, "sp").unwrap();
        let bad_ptr = named_reg(&mut module, "bad").unwrap();

        let err_cases: &[(&str, Vec<Operand>)] = &[
            ("insn8", vec![Operand::Immediate(Expr::Integer(256))]),
            ("insn8", vec![]),
            ("insn16", vec![Operand::Immediate(Expr::Integer(65536))]),
            ("nop", vec![Operand::Immediate(Expr::Integer(0))]),
            ("reti", vec![Operand::Immediate(Expr::Integer(-1))]),
            ("reti", vec![Operand::Immediate(Expr::Integer(8))]),
            ("page", vec![Operand::Immediate(Expr::Integer(-1))]),
            ("speed", vec![Operand::Immediate(Expr::Integer(256))]),
            ("call", vec![Operand::Immediate(Expr::Integer(-2))]),
            ("clrb", vec![]),
            (
                "clrb",
                vec![
                    Operand::Immediate(Expr::Integer(1)),
                    Operand::Immediate(Expr::Integer(0)),
                ],
            ),
            (
                "clrb",
                vec![
                    mem_op(Some(ip), None, 1, None),
                    Operand::Immediate(Expr::Integer(-1)),
                ],
            ),
            (
                "clrb",
                vec![
                    mem_op(Some(ip), None, 1, None),
                    Operand::Immediate(Expr::Integer(8)),
                ],
            ),
            (
                "mov",
                vec![w.clone(), Operand::Immediate(Expr::Integer(256))],
            ),
            (
                "mov",
                vec![w.clone(), Operand::Immediate(Expr::Integer(-129))],
            ),
            (
                "mov",
                vec![w.clone(), Operand::Immediate(Expr::Symbol(sym))],
            ),
            (
                "mov",
                vec![bad_reg.clone(), Operand::Immediate(Expr::Integer(1))],
            ),
            (
                "mov",
                vec![bad_reg.clone(), mem_op(Some(ip), None, 1, None)],
            ),
            (
                "mov",
                vec![mem_op(Some(ip), None, 1, None), bad_reg.clone()],
            ),
            ("mov", vec![w.clone(), bad_reg]),
            ("bogus", vec![]),
            ("clr", vec![mem_op(None, Some(ip), 1, None)]),
            ("clr", vec![mem_op(None, None, 2, Some(Expr::Integer(1)))]),
            ("clr", vec![mem_op(None, None, 1, Some(Expr::Integer(0)))]),
            ("clr", vec![mem_op(None, None, 1, Some(Expr::Integer(256)))]),
            ("clr", vec![mem_op(None, None, 1, None)]),
            (
                "clr",
                vec![mem_op(Some(ip), None, 1, Some(Expr::Integer(1)))],
            ),
            (
                "clr",
                vec![mem_op(Some(dp), None, 1, Some(Expr::Integer(128)))],
            ),
            (
                "clr",
                vec![mem_op(Some(sp), None, 1, Some(Expr::Symbol(sym)))],
            ),
            ("clr", vec![mem_op(Some(bad_ptr), None, 1, None)]),
            ("reti", vec![w]),
        ];

        for (mnem, ops) in err_cases {
            let mnem_id = module.intern(mnem).unwrap();
            let mut insn = Instruction::new(0, mnem_id);
            insn.operands = ops.clone();
            assert!(
                backend.encode_instruction(&module, &insn).is_err(),
                "expected error for {mnem} {ops:?}"
            );
        }
    }
}

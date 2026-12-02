//! Clean-room MCS-48 instruction encoder and decoder.

use alloc::vec;
use alloc::vec::Vec;
use stratum_asm::{
    AsmModule, Error, Expr, Instruction, InstructionEncoding, MemoryOperand, Operand, Register,
    Result,
};

use crate::table::{FORMS, FormOperand, FormSpec};

const GPR_NAMES: [&str; 8] = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"];
const EXPANDER_NAMES: [&str; 4] = ["p4", "p5", "p6", "p7"];

pub(crate) fn encode_instruction(
    module: &AsmModule,
    instruction: &Instruction,
    address: Option<u64>,
) -> Result<Vec<u8>> {
    let mnemonic = module.resolve(instruction.mnemonic)?;

    if is_raw_mnemonic(mnemonic) {
        return encode_raw(instruction);
    }

    if let Some(bit) = parse_jb_alias(mnemonic)
        && (instruction.opcode == 0 || instruction.opcode == 100)
    {
        return encode_jb_alias(bit, &instruction.operands, address);
    }

    let mut recognized = false;
    let mut first_error = None;
    for form in FORMS {
        if !form.mnemonic.eq_ignore_ascii_case(mnemonic) {
            continue;
        }
        if instruction.opcode != 0 && instruction.opcode != form.opcode {
            continue;
        }
        recognized = true;
        match encode_form(module, form, &instruction.operands, address) {
            Ok(bytes) => return Ok(bytes),
            Err(err) => {
                if first_error.is_none() {
                    first_error = Some(err);
                }
            }
        }
    }

    if recognized {
        Err(first_error.unwrap_or(Error::Unsupported("instruction operand form")))
    } else {
        Err(Error::Unsupported("instruction encoding"))
    }
}

pub(crate) fn decode_instruction(
    module: &mut AsmModule,
    bytes: &[u8],
) -> Result<Option<(Instruction, usize)>> {
    let Some(&b0) = bytes.first() else {
        return Ok(None);
    };

    if let Some(form) = FORMS
        .iter()
        .find(|form| (b0 & form.mask) == (form.value & form.mask))
    {
        let size = usize::from(form.size);
        if let Some(prefix) = bytes.get(..size) {
            let mnemonic = module.intern(form.mnemonic)?;
            let mut instruction = Instruction::new(form.opcode, mnemonic);
            let b1 = prefix.get(1).copied().unwrap_or(0);
            for &op in form.operands {
                instruction
                    .operands
                    .push(decode_operand(module, b0, b1, op)?);
            }
            instruction.encoding = Some(InstructionEncoding {
                bytes: prefix.to_vec(),
                canonical: true,
            });
            return Ok(Some((instruction, size)));
        }
    }

    let mnemonic = module.intern("insn")?;
    let mut instruction = Instruction::new(0, mnemonic);
    instruction
        .operands
        .push(Operand::Immediate(Expr::Integer(i128::from(b0))));
    instruction.encoding = Some(InstructionEncoding {
        bytes: vec![b0],
        canonical: false,
    });
    Ok(Some((instruction, 1)))
}

fn is_raw_mnemonic(mnemonic: &str) -> bool {
    mnemonic.eq_ignore_ascii_case("insn8")
        || mnemonic.eq_ignore_ascii_case("insn")
        || mnemonic.eq_ignore_ascii_case(".byte")
        || mnemonic.eq_ignore_ascii_case(".inst")
}

fn encode_raw(instruction: &Instruction) -> Result<Vec<u8>> {
    if instruction.opcode != 0 {
        return Err(Error::Unsupported("instruction encoding"));
    }
    let [operand] = instruction.operands.as_slice() else {
        return Err(Error::Malformed("raw-byte operand count"));
    };
    let value = extract_integer(operand, "raw byte")?;
    let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("raw byte"))?;
    Ok(vec![byte])
}

fn parse_jb_alias(mnemonic: &str) -> Option<u8> {
    let bytes = mnemonic.as_bytes();
    let [b0, b1, b2] = *bytes else {
        return None;
    };
    if !b0.eq_ignore_ascii_case(&b'j') || !b1.eq_ignore_ascii_case(&b'b') {
        return None;
    }
    if (b'0'..=b'7').contains(&b2) {
        Some(b2 - b'0')
    } else {
        None
    }
}

fn encode_jb_alias(bit: u8, operands: &[Operand], address: Option<u64>) -> Result<Vec<u8>> {
    let [target] = operands else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let addr8 = encode_addr8(target, address)?;
    Ok(vec![0x12 | (bit << 5), addr8])
}

fn encode_form(
    module: &AsmModule,
    form: &FormSpec,
    operands: &[Operand],
    address: Option<u64>,
) -> Result<Vec<u8>> {
    if operands.len() != form.operands.len() {
        return Err(Error::Unsupported("instruction operand form"));
    }

    let mut b0 = form.value;
    let mut b1 = 0_u8;

    for (actual, &expected) in operands.iter().zip(form.operands) {
        match expected {
            FormOperand::ConstReg(name) => match_const_reg(module, actual, name)?,
            FormOperand::Modifier(name) => match_modifier(module, actual, name)?,
            FormOperand::GprLow3 => {
                b0 |= parse_gpr(module, actual)?;
            }
            FormOperand::ExpanderPortLow2 => {
                b0 |= parse_expander_port(module, actual)?;
            }
            FormOperand::IndirectRegBit0 => {
                b0 |= parse_indirect_reg(module, actual)?;
            }
            FormOperand::IndirectAcc => match_indirect_acc(module, actual)?,
            FormOperand::Imm8 => {
                b1 = encode_imm8(actual)?;
            }
            FormOperand::Addr8 => {
                b1 = encode_addr8(actual, address)?;
            }
            FormOperand::Addr11 => {
                let addr11 = encode_addr11(actual)?;
                let [low, high] = addr11.to_le_bytes();
                b0 |= high << 5;
                b1 = low;
            }
            FormOperand::AccBit5To7 => {
                let bit = encode_bit3(actual)?;
                b0 |= bit << 5;
            }
        }
    }

    if form.size == 1 {
        Ok(vec![b0])
    } else {
        Ok(vec![b0, b1])
    }
}

fn match_const_reg(module: &AsmModule, operand: &Operand, expected: &str) -> Result<()> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let name = module.resolve(reg.name)?;
    if name.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(Error::Unsupported("instruction operand form"))
    }
}

fn match_modifier(module: &AsmModule, operand: &Operand, expected: &str) -> Result<()> {
    let sym = match operand {
        Operand::Register(reg) => reg.name,
        Operand::Opaque(sym)
        | Operand::Predicate(sym)
        | Operand::Mask(sym)
        | Operand::ConditionCode(sym) => *sym,
        _ => return Err(Error::Unsupported("instruction operand form")),
    };
    let name = module.resolve(sym)?;
    if name.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(Error::Unsupported("instruction operand form"))
    }
}

fn parse_gpr(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let name = module.resolve(reg.name)?;
    let Some(idx) = parse_gpr_name(name) else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    if let Some(explicit) = reg.index
        && explicit != u16::from(idx)
    {
        return Err(Error::Malformed("register index mismatch"));
    }
    Ok(idx)
}

fn parse_gpr_name(name: &str) -> Option<u8> {
    let bytes = name.as_bytes();
    let [b0, b1] = *bytes else {
        return None;
    };
    if b0.eq_ignore_ascii_case(&b'r') && (b'0'..=b'7').contains(&b1) {
        Some(b1 - b'0')
    } else {
        None
    }
}

fn parse_expander_port(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Register(reg) = operand else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let name = module.resolve(reg.name)?;
    let [b0, b1] = *name.as_bytes() else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    if b0.eq_ignore_ascii_case(&b'p') && (b'4'..=b'7').contains(&b1) {
        Ok(b1 - b'4')
    } else {
        Err(Error::Unsupported("instruction operand form"))
    }
}

fn validate_indirect_shape(mem: &MemoryOperand) -> Result<()> {
    if mem.index.is_some() {
        return Err(Error::Unsupported("instruction operand form"));
    }
    if let Some(disp) = &mem.displacement
        && *disp != Expr::Integer(0)
    {
        return Err(Error::Unsupported("instruction operand form"));
    }
    Ok(())
}

fn parse_indirect_reg(module: &AsmModule, operand: &Operand) -> Result<u8> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    validate_indirect_shape(mem)?;
    let Some(base) = mem.base else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let name = module.resolve(base.name)?;
    let idx = if name.eq_ignore_ascii_case("r0") || name.eq_ignore_ascii_case("@r0") {
        0_u8
    } else if name.eq_ignore_ascii_case("r1") || name.eq_ignore_ascii_case("@r1") {
        1_u8
    } else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    if let Some(explicit) = base.index
        && explicit != u16::from(idx)
    {
        return Err(Error::Malformed("indirect register index mismatch"));
    }
    Ok(idx)
}

fn match_indirect_acc(module: &AsmModule, operand: &Operand) -> Result<()> {
    let Operand::Memory(mem) = operand else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    validate_indirect_shape(mem)?;
    let Some(base) = mem.base else {
        return Err(Error::Unsupported("instruction operand form"));
    };
    let name = module.resolve(base.name)?;
    if name.eq_ignore_ascii_case("a") || name.eq_ignore_ascii_case("@a") {
        Ok(())
    } else {
        Err(Error::Unsupported("instruction operand form"))
    }
}

fn extract_integer(operand: &Operand, label: &'static str) -> Result<i128> {
    match operand {
        Operand::Immediate(Expr::Integer(value)) | Operand::Expression(Expr::Integer(value)) => {
            Ok(*value)
        }
        Operand::Immediate(_) | Operand::Expression(_) => Err(Error::Unsupported(label)),
        _ => Err(Error::Unsupported("instruction operand form")),
    }
}

fn encode_imm8(operand: &Operand) -> Result<u8> {
    let value = extract_integer(operand, "symbolic immediate")?;
    u8::try_from(value).map_err(|_| Error::ValueOutOfRange("imm8"))
}

fn encode_bit3(operand: &Operand) -> Result<u8> {
    let value = extract_integer(operand, "symbolic bit selector")?;
    let byte = u8::try_from(value).map_err(|_| Error::ValueOutOfRange("bit selector"))?;
    if byte <= 7 {
        Ok(byte)
    } else {
        Err(Error::ValueOutOfRange("bit selector"))
    }
}

fn encode_addr8(operand: &Operand, address: Option<u64>) -> Result<u8> {
    let value = extract_integer(operand, "symbolic branch target")?;
    if let Ok(byte) = u8::try_from(value) {
        return Ok(byte);
    }
    if let Some(pc) = address
        && let Ok(target) = u64::try_from(value)
        && target <= 0xFFF
    {
        let next_page = (pc.wrapping_add(2)) & 0xF00;
        if (target & 0xF00) == next_page {
            let [low, ..] = target.to_le_bytes();
            return Ok(low);
        }
    }
    Err(Error::ValueOutOfRange("intra-page branch target"))
}

fn encode_addr11(operand: &Operand) -> Result<u16> {
    let value = extract_integer(operand, "symbolic jump target")?;
    let addr = u16::try_from(value).map_err(|_| Error::ValueOutOfRange("11-bit branch target"))?;
    if addr <= 0x7FF {
        Ok(addr)
    } else {
        Err(Error::ValueOutOfRange("11-bit branch target"))
    }
}

fn decode_operand(module: &mut AsmModule, b0: u8, b1: u8, spec: FormOperand) -> Result<Operand> {
    match spec {
        FormOperand::ConstReg(name) | FormOperand::Modifier(name) => {
            Ok(Operand::Register(Register {
                name: module.intern(name)?,
                class: None,
                index: None,
            }))
        }
        FormOperand::GprLow3 => {
            let idx = usize::from(b0 & 7);
            let name = GPR_NAMES
                .get(idx)
                .copied()
                .ok_or(Error::Malformed("gpr index"))?;
            Ok(Operand::Register(Register {
                name: module.intern(name)?,
                class: Some(module.intern("gpr")?),
                index: Some(u16::from(b0 & 7)),
            }))
        }
        FormOperand::ExpanderPortLow2 => {
            let idx = usize::from(b0 & 3);
            let name = EXPANDER_NAMES
                .get(idx)
                .copied()
                .ok_or(Error::Malformed("expander port index"))?;
            Ok(Operand::Register(Register {
                name: module.intern(name)?,
                class: Some(module.intern("expander-port")?),
                index: Some(u16::from((b0 & 3) + 4)),
            }))
        }
        FormOperand::IndirectRegBit0 => {
            let idx = b0 & 1;
            let name = if idx == 0 { "r0" } else { "r1" };
            let mut mem = MemoryOperand::new();
            mem.base = Some(Register {
                name: module.intern(name)?,
                class: Some(module.intern("gpr")?),
                index: Some(u16::from(idx)),
            });
            Ok(Operand::Memory(mem))
        }
        FormOperand::IndirectAcc => {
            let mut mem = MemoryOperand::new();
            mem.base = Some(Register {
                name: module.intern("a")?,
                class: Some(module.intern("acc")?),
                index: None,
            });
            Ok(Operand::Memory(mem))
        }
        FormOperand::Imm8 => Ok(Operand::Immediate(Expr::Integer(i128::from(b1)))),
        FormOperand::Addr8 => Ok(Operand::Expression(Expr::Integer(i128::from(b1)))),
        FormOperand::Addr11 => {
            let addr11 = (u16::from(b0 >> 5) << 8) | u16::from(b1);
            Ok(Operand::Expression(Expr::Integer(i128::from(addr11))))
        }
        FormOperand::AccBit5To7 => {
            let bit = (b0 >> 5) & 7;
            Ok(Operand::Immediate(Expr::Integer(i128::from(bit))))
        }
    }
}

#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::string::String;
    pub use alloc::vec::Vec;
}

use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

const RAW_MNEMONICS: &[&str] = &[
    ".byte", ".short", ".2byte", ".word", ".long", ".int", ".4byte",
];

/// A classification of a M32R GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is outside the covered seed.
    UnsupportedForm,
    /// The backend rejected the instruction for a non-parser reason.
    Backend,
}

impl ErrorKind {
    /// Returns a short, human-readable description of the error kind.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownMnemonic => "unknown or unsupported mnemonic",
            Self::OperandCount => "wrong number of operands",
            Self::UnsupportedForm => "unsupported instruction form",
            Self::Backend => "backend encoding failed",
        }
    }
}

impl fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl core::error::Error for ErrorKind {}

/// A M32R GAS adapter failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    /// Creates an error of `kind`.
    #[must_use]
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    /// Returns the classification of this error.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&self.kind)
    }
}

impl From<stratum_asm::Error> for Error {
    fn from(error: stratum_asm::Error) -> Self {
        match error {
            stratum_asm::Error::Malformed(what) => {
                if what.contains("operand count") {
                    Self::new(ErrorKind::OperandCount)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::Unsupported(what) => {
                if what.contains("instruction") {
                    Self::new(ErrorKind::UnknownMnemonic)
                } else {
                    Self::new(ErrorKind::UnsupportedForm)
                }
            }
            stratum_asm::Error::ValueOutOfRange(_)
            | stratum_asm::Error::Arena(_)
            | stratum_asm::Error::Oir(_)
            | stratum_asm::Error::UnknownSection
            | stratum_asm::Error::UnknownItem
            | stratum_asm::Error::UnknownSymbol => Self::new(ErrorKind::Backend),
        }
    }
}

/// Convenience result alias for fallible M32R GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a single M32R source line (including M32R2 parallel `||` pairs) into big-endian bytes.
///
/// Standalone 16-bit M32R instructions are padded to a 32-bit bundle with the parallel NOP
/// halfword `0xf000`, matching GNU `as -O` section output.
///
/// # Errors
///
/// Returns an [`Error`] if the normalized instruction or addressing form is not supported.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    let operand_text = operands.trim();
    if RAW_MNEMONICS.contains(&mnemonic_text.as_str()) {
        return encode_raw(&mnemonic_text, parse_integer(operand_text)?);
    }

    if let Some((left_ops, right_insn)) = operand_text.split_once("||") {
        let (right_mnem, right_ops) = split_instruction(right_insn.trim());
        let right_mnem = right_mnem.to_ascii_lowercase();
        let left_half = encode_halfword(&mnemonic_text, left_ops.trim())?;
        let right_half = encode_halfword(&right_mnem, right_ops)?;
        let left_pipe = instruction_pipe(&mnemonic_text);
        let right_pipe = instruction_pipe(&right_mnem);
        let (slot0, slot1) = if left_pipe == Pipe::SOnly || right_pipe == Pipe::OOnly {
            (right_half, left_half)
        } else {
            (left_half, right_half)
        };
        let word = (u32::from(slot0) << 16) | u32::from(slot1 | 0x8000);
        return Ok(word.to_be_bytes().to_vec());
    }

    let mut bytes = encode_single(&mnemonic_text, operand_text)?;
    if bytes.len() == 2 {
        bytes.extend_from_slice(&[0xf0, 0x00]);
    }
    Ok(bytes)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pipe {
    OOnly,
    SOnly,
    Either,
}

fn instruction_pipe(mnemonic: &str) -> Pipe {
    match mnemonic {
        "bc" | "bc.s" | "bcl" | "bcl.s" | "bl" | "bl.s" | "bnc" | "bnc.s" | "bncl" | "bncl.s"
        | "bra" | "bra.s" | "jc" | "jnc" | "jl" | "jmp" | "rte" | "trap" | "sc" | "snc" | "ld"
        | "ldb" | "ldh" | "ldub" | "lduh" | "lock" | "st" | "stb" | "sth" | "unlock" | "push"
        | "pop" | "mvfc" | "mvtc" | "btst" => Pipe::OOnly,
        "mul" | "machi" | "maclo" | "macwhi" | "macwlo" | "maclh1" | "macwu1" | "msblo"
        | "mulhi" | "mullo" | "mulwhi" | "mulwlo" | "mulwu1" | "mvfachi" | "mvfaclo"
        | "mvfacmi" | "mvtachi" | "mvtaclo" | "rac" | "rach" | "sadd" => Pipe::SOnly,
        _ => Pipe::Either,
    }
}

fn split_instruction(text: &str) -> (&str, &str) {
    match text.split_once(char::is_whitespace) {
        Some((mnem, ops)) => (mnem, ops.trim()),
        None => (text, ""),
    }
}

fn encode_halfword(mnemonic: &str, operands: &str) -> Result<u16> {
    let bytes = encode_single(mnemonic, operands)?;
    let [hi, lo] = bytes.as_slice() else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    Ok(u16::from_be_bytes([*hi, *lo]))
}

fn unsupported_err<E>(_: E) -> Error {
    Error::new(ErrorKind::UnsupportedForm)
}

fn expect0(ops: &[&str]) -> Result<()> {
    if ops.is_empty() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn expect1<'a>(ops: &[&'a str]) -> Result<&'a str> {
    let [a] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    Ok(a)
}

fn expect2<'a>(ops: &[&'a str]) -> Result<(&'a str, &'a str)> {
    let [a, b] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    Ok((a, b))
}

fn expect3<'a>(ops: &[&'a str]) -> Result<(&'a str, &'a str, &'a str)> {
    let [a, b, c] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    Ok((a, b, c))
}

fn encode_raw(mnemonic: &str, value: i128) -> Result<Vec<u8>> {
    let width = match mnemonic {
        ".byte" => 1,
        ".short" | ".2byte" => 2,
        _ => 4,
    };
    let bits = width * 8;
    let minimum = -(1_i128 << (bits - 1));
    let modulus = 1_i128 << bits;
    if value < minimum || value >= modulus {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let encoded = if value < 0 { modulus + value } else { value };
    let bytes = encoded.to_be_bytes();
    let slice = bytes
        .get(bytes.len() - width..)
        .ok_or(Error::new(ErrorKind::Backend))?;
    Ok(slice.to_vec())
}

fn encode_single(mnemonic: &str, operand_text: &str) -> Result<Vec<u8>> {
    let ops = split_operands(operand_text);
    if let Some(bytes) = encode_m32r2_or_special(mnemonic, &ops)? {
        return Ok(bytes);
    }

    let mut module = configured_module()?;
    let (backend_mnemonic, opcode_hint, typed_ops) = lower_to_backend(&mut module, mnemonic, &ops)?;
    let sym = module.intern(backend_mnemonic)?;
    let mut instruction = Instruction::new(opcode_hint, sym);
    instruction.operands = typed_ops;
    Ok(stratum_asm_m32r::backend().encode_instruction(&module, &instruction)?)
}

fn configured_module() -> Result<AsmModule> {
    let mut module = AsmModule::from_target_spec(TargetSpec::m32r());
    for feature in stratum_asm_m32r::METADATA.features {
        let interned = module.intern(feature)?;
        module.target_mut().features.push(interned);
    }
    Ok(module)
}

#[expect(
    clippy::too_many_lines,
    reason = "flat dispatch for M32R/M32R2 GAS extended instruction forms"
)]
fn encode_m32r2_or_special(mnemonic: &str, ops: &[&str]) -> Result<Option<Vec<u8>>> {
    match mnemonic {
        "sc" | "snc" | "sadd" => {
            expect0(ops)?;
            let word: u16 = match mnemonic {
                "sc" => 0x7401,
                "snc" => 0x7501,
                _ => 0x50e4,
            };
            return Ok(Some(word.to_be_bytes().to_vec()));
        }
        "push" | "pop" => {
            let reg_text = expect1(ops)?;
            let reg = parse_gpr(reg_text)?;
            let base: u16 = if mnemonic == "push" { 0x207f } else { 0x20ef };
            return Ok(Some((base | (reg << 8)).to_be_bytes().to_vec()));
        }
        "jc" | "jnc" | "cmpz" | "pcmpbz" => {
            let reg_text = expect1(ops)?;
            let reg = parse_gpr(reg_text)?;
            let base: u16 = match mnemonic {
                "jc" => 0x1cc0,
                "jnc" => 0x1dc0,
                "cmpz" => 0x0070,
                _ => 0x0370,
            };
            return Ok(Some((base | reg).to_be_bytes().to_vec()));
        }
        "setpsw" | "clrpsw" => {
            let imm_text = expect1(ops)?;
            let imm = u8::try_from(parse_integer(imm_text)?)
                .ok()
                .ok_or(Error::new(ErrorKind::Backend))?;
            let base: u16 = if mnemonic == "setpsw" { 0x7100 } else { 0x7200 };
            return Ok(Some((base | u16::from(imm)).to_be_bytes().to_vec()));
        }
        "cmpeq" | "mulwu1" | "macwu1" | "maclh1" | "msblo" => {
            let (r1, r2) = expect2(ops)?;
            let rd = parse_gpr(r1)?;
            let rs = parse_gpr(r2)?;
            let base: u16 = match mnemonic {
                "cmpeq" => 0x0060,
                "mulwu1" => 0x50a0,
                "macwu1" => 0x50b0,
                "maclh1" => 0x50c0,
                _ => 0x50d0,
            };
            return Ok(Some((base | (rd << 8) | rs).to_be_bytes().to_vec()));
        }
        "btst" => {
            let (imm_text, reg_text) = expect2(ops)?;
            let bit = parse_u3(imm_text)?;
            let rs = parse_gpr(reg_text)?;
            let word = 0x00f0_u16 | (bit << 8) | rs;
            return Ok(Some(word.to_be_bytes().to_vec()));
        }
        "bset" | "bclr" => {
            let (imm_text, mem_text) = expect2(ops)?;
            let bit = u32::from(parse_u3(imm_text)?);
            let MemSpec::Disp(base_reg, disp) = parse_memory(mem_text)? else {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            };
            let disp16 = encode_i16(disp)?;
            let op: u32 = if mnemonic == "bset" {
                0xa060_0000
            } else {
                0xa070_0000
            };
            let word = op | (bit << 24) | (u32::from(base_reg) << 16) | u32::from(disp16);
            return Ok(Some(word.to_be_bytes().to_vec()));
        }
        "divh" | "divuh" | "divb" | "divub" | "remh" | "remuh" | "remb" | "remub" | "sat"
        | "sath" | "satb" => {
            let (r1, r2) = expect2(ops)?;
            let rd = u32::from(parse_gpr(r1)?);
            let rs = u32::from(parse_gpr(r2)?);
            let base: u32 = match mnemonic {
                "divh" => 0x9000_0010,
                "divuh" => 0x9010_0010,
                "divb" => 0x9000_0018,
                "divub" => 0x9010_0018,
                "remh" => 0x9020_0010,
                "remuh" => 0x9030_0010,
                "remb" => 0x9020_0018,
                "remub" => 0x9030_0018,
                "sat" => 0x8060_0000,
                "sath" => 0x8060_0200,
                _ => 0x8060_0300,
            };
            let word = base | (rd << 24) | (rs << 16);
            return Ok(Some(word.to_be_bytes().to_vec()));
        }
        "bcl" | "bcl.s" | "bcl.l" | "bncl" | "bncl.s" | "bncl.l" => {
            let target_text = expect1(ops)?;
            let disp = parse_branch_offset(target_text)?;
            let is_bncl = mnemonic.starts_with("bncl");
            let force_long = mnemonic.strip_suffix(".l").is_some();
            let force_short = mnemonic.strip_suffix(".s").is_some();
            return encode_branch_24_or_8(
                disp,
                if is_bncl { 0x7900 } else { 0x7800 },
                if is_bncl { 0xf900_0000 } else { 0xf800_0000 },
                force_short,
                force_long,
            )
            .map(Some);
        }
        "bc" | "bc.s" | "bc.l" | "bl" | "bl.s" | "bl.l" | "bnc" | "bnc.s" | "bnc.l" | "bra"
        | "bra.s" | "bra.l" => {
            let target_text = expect1(ops)?;
            let disp = parse_branch_offset(target_text)?;
            let force_long = mnemonic.strip_suffix(".l").is_some();
            let force_short = mnemonic.strip_suffix(".s").is_some();
            let stem = mnemonic
                .strip_suffix(".s")
                .or_else(|| mnemonic.strip_suffix(".l"))
                .unwrap_or(mnemonic);
            let (short_op, long_op) = match stem {
                "bc" => (0x7c00_u16, 0xfc00_0000_u32),
                "bnc" => (0x7d00, 0xfd00_0000),
                "bl" => (0x7e00, 0xfe00_0000),
                _ => (0x7f00, 0xff00_0000),
            };
            return encode_branch_24_or_8(disp, short_op, long_op, force_short, force_long)
                .map(Some);
        }
        "mulhi" | "mullo" | "mulwhi" | "mulwlo" | "machi" | "maclo" | "macwhi" | "macwlo" => {
            if let [r1, r2, acc_text] = ops {
                let rd = parse_gpr(r1)?;
                let rs = parse_gpr(r2)?;
                let acc = parse_acc(acc_text)?;
                let base: u16 = match mnemonic {
                    "mulhi" => 0x3000,
                    "mullo" => 0x3010,
                    "mulwhi" => 0x3020,
                    "mulwlo" => 0x3030,
                    "machi" => 0x3040,
                    "maclo" => 0x3050,
                    "macwhi" => 0x3060,
                    _ => 0x3070,
                };
                let word = base | (rd << 8) | (acc << 7) | rs;
                return Ok(Some(word.to_be_bytes().to_vec()));
            }
        }
        "mvfachi" | "mvfaclo" | "mvfacmi" | "mvtachi" | "mvtaclo" => {
            if let [r_text, acc_text] = ops {
                let reg = parse_gpr(r_text)?;
                let acc = parse_acc(acc_text)?;
                let base: u16 = match mnemonic {
                    "mvfachi" => 0x50f0,
                    "mvfaclo" => 0x50f1,
                    "mvfacmi" => 0x50f2,
                    "mvtachi" => 0x5070,
                    _ => 0x5071,
                };
                let word = base | (reg << 8) | (acc << 2);
                return Ok(Some(word.to_be_bytes().to_vec()));
            }
        }
        "rac" | "rach" => {
            if !ops.is_empty() {
                let (a_dst, a_src, imm) = match ops {
                    [dst] => (parse_acc(dst)?, 0_u16, 1_i128),
                    [dst, src] => (parse_acc(dst)?, parse_acc(src)?, 1_i128),
                    [dst, src, imm_text] => {
                        (parse_acc(dst)?, parse_acc(src)?, parse_integer(imm_text)?)
                    }
                    _ => return Err(Error::new(ErrorKind::OperandCount)),
                };
                if !(1..=2).contains(&imm) {
                    return Err(Error::new(ErrorKind::Backend));
                }
                let base: u16 = if mnemonic == "rac" { 0x5090 } else { 0x5080 };
                let shift_bit = u16::try_from(imm - 1).unwrap_or(0);
                let word = base | (a_dst << 10) | (a_src << 2) | shift_bit;
                return Ok(Some(word.to_be_bytes().to_vec()));
            }
        }
        "ld" | "st" | "stb" | "sth" => {
            if let [reg_text, mem_text] = ops {
                let reg = parse_gpr(reg_text)?;
                match (mnemonic, parse_memory(mem_text)?) {
                    ("ld", MemSpec::PostInc(base)) => {
                        let word = 0x20e0_u16 | (reg << 8) | base;
                        return Ok(Some(word.to_be_bytes().to_vec()));
                    }
                    ("st", MemSpec::PreInc(base)) => {
                        let word = 0x2060_u16 | (reg << 8) | base;
                        return Ok(Some(word.to_be_bytes().to_vec()));
                    }
                    ("st", MemSpec::PreDec(base)) => {
                        let word = 0x2070_u16 | (reg << 8) | base;
                        return Ok(Some(word.to_be_bytes().to_vec()));
                    }
                    ("stb", MemSpec::PostInc(base)) => {
                        let word = 0x2010_u16 | (reg << 8) | base;
                        return Ok(Some(word.to_be_bytes().to_vec()));
                    }
                    ("sth", MemSpec::PostInc(base)) => {
                        let word = 0x2030_u16 | (reg << 8) | base;
                        return Ok(Some(word.to_be_bytes().to_vec()));
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    Ok(None)
}

fn encode_branch_24_or_8(
    disp: i128,
    short_op: u16,
    long_op: u32,
    force_short: bool,
    force_long: bool,
) -> Result<Vec<u8>> {
    if disp % 4 != 0 {
        return Err(Error::new(ErrorKind::Backend));
    }
    let scaled = disp / 4;
    let fits_short = (-128..=127).contains(&scaled);
    if !force_long && (force_short || fits_short) {
        if !fits_short {
            return Err(Error::new(ErrorKind::Backend));
        }
        let field = u16::try_from(scaled & 0xff).unwrap_or(0);
        return Ok((short_op | field).to_be_bytes().to_vec());
    }
    if !(-(1_i128 << 23)..=(1_i128 << 23) - 1).contains(&scaled) {
        return Err(Error::new(ErrorKind::Backend));
    }
    let field = u32::try_from(scaled & 0x00ff_ffff).unwrap_or(0);
    Ok((long_op | field).to_be_bytes().to_vec())
}

#[expect(
    clippy::too_many_lines,
    reason = "flat dispatch lowering M32R GAS operands to backend forms"
)]
fn lower_to_backend<'a>(
    module: &mut AsmModule,
    mnemonic: &'a str,
    ops: &[&str],
) -> Result<(&'a str, u32, Vec<Operand>)> {
    match mnemonic {
        "nop" | "rte" | "rac" | "rach" => {
            expect0(ops)?;
            Ok((mnemonic, 0, Vec::new()))
        }
        "jl" | "jmp" | "mvfachi" | "mvfaclo" | "mvfacmi" | "mvtachi" | "mvtaclo" => {
            let r_text = expect1(ops)?;
            Ok((
                mnemonic,
                0,
                alloc::vec![gpr_operand(module, parse_gpr(r_text)?)?],
            ))
        }
        "trap" => {
            let imm_text = expect1(ops)?;
            Ok((
                mnemonic,
                0,
                alloc::vec![Operand::Immediate(Expr::Integer(parse_integer(imm_text)?))],
            ))
        }
        "add" | "addv" | "addx" | "and" | "cmp" | "cmpu" | "div" | "divu" | "machi" | "maclo"
        | "macwhi" | "macwlo" | "mul" | "mulhi" | "mullo" | "mulwhi" | "mulwlo" | "mv" | "neg"
        | "not" | "or" | "rem" | "remu" | "sll" | "sra" | "srl" | "sub" | "subv" | "subx"
        | "xor" => {
            let (r1, r2) = expect2(ops)?;
            Ok((
                mnemonic,
                0,
                alloc::vec![
                    gpr_operand(module, parse_gpr(r1)?)?,
                    gpr_operand(module, parse_gpr(r2)?)?,
                ],
            ))
        }
        "mvfc" | "mvtc" => {
            let (r1, cr_text) = expect2(ops)?;
            Ok((
                mnemonic,
                0,
                alloc::vec![
                    gpr_operand(module, parse_gpr(r1)?)?,
                    ctrl_operand(module, parse_ctrl(cr_text)?)?,
                ],
            ))
        }
        "addi" | "cmpi" | "cmpui" | "ld24" | "ldi" | "seth" | "slli" | "srai" | "srli" => {
            let (r_text, imm_text) = expect2(ops)?;
            let imm = parse_integer(imm_text)?;
            let imm =
                if matches!(mnemonic, "cmpi" | "cmpui" | "ldi") && imm > 32_767 && imm <= 65_535 {
                    imm - 65_536
                } else {
                    imm
                };
            Ok((
                mnemonic,
                0,
                alloc::vec![
                    gpr_operand(module, parse_gpr(r_text)?)?,
                    Operand::Immediate(Expr::Integer(imm)),
                ],
            ))
        }
        "add3" | "addv3" | "and3" | "or3" | "xor3" | "sll3" | "sra3" | "srl3" => {
            let (r1, r2, imm_text) = expect3(ops)?;
            let mut imm = parse_integer(imm_text)?;
            if matches!(mnemonic, "add3" | "addv3") && imm > 32_767 && imm <= 65_535 {
                imm -= 65_536;
            }
            Ok((
                mnemonic,
                0,
                alloc::vec![
                    gpr_operand(module, parse_gpr(r1)?)?,
                    gpr_operand(module, parse_gpr(r2)?)?,
                    Operand::Immediate(Expr::Integer(imm)),
                ],
            ))
        }
        "beqz" | "bgez" | "bgtz" | "blez" | "bltz" | "bnez" => {
            let (r_text, target_text) = expect2(ops)?;
            Ok((
                mnemonic,
                0,
                alloc::vec![
                    gpr_operand(module, parse_gpr(r_text)?)?,
                    Operand::Expression(Expr::Integer(parse_branch_offset(target_text)?)),
                ],
            ))
        }
        "beq" | "bne" => {
            let (r1, r2, target_text) = expect3(ops)?;
            Ok((
                mnemonic,
                0,
                alloc::vec![
                    gpr_operand(module, parse_gpr(r1)?)?,
                    gpr_operand(module, parse_gpr(r2)?)?,
                    Operand::Expression(Expr::Integer(parse_branch_offset(target_text)?)),
                ],
            ))
        }
        "ld" | "ldb" | "ldh" | "ldub" | "lduh" | "lock" | "st" | "stb" | "sth" | "unlock" => {
            let (reg_text, mem_text) = expect2(ops)?;
            let reg = gpr_operand(module, parse_gpr(reg_text)?)?;
            match parse_memory(mem_text)? {
                MemSpec::Indirect(base) => {
                    let hint = match mnemonic {
                        "ld" => 33,
                        "st" => 86,
                        _ => 0,
                    };
                    Ok((mnemonic, hint, alloc::vec![reg, mem_operand(module, base)?]))
                }
                MemSpec::Disp(base, disp) => {
                    let disp = if disp > 32_767 && disp <= 65_535 {
                        disp - 65_536
                    } else {
                        disp
                    };
                    Ok((
                        mnemonic,
                        0,
                        alloc::vec![
                            reg,
                            mem_operand(module, base)?,
                            Operand::Immediate(Expr::Integer(disp)),
                        ],
                    ))
                }
                MemSpec::PostInc(_) | MemSpec::PreInc(_) | MemSpec::PreDec(_) => {
                    Err(Error::new(ErrorKind::UnsupportedForm))
                }
            }
        }
        _ => {
            let mut operands = Vec::with_capacity(ops.len());
            for &op in ops {
                operands.push(Operand::Opaque(module.intern(op)?));
            }
            Ok((mnemonic, 0, operands))
        }
    }
}

fn split_operands(operands: &str) -> Vec<&str> {
    if operands.is_empty() {
        return Vec::new();
    }
    let mut parts = Vec::new();
    let mut depth = 0_u32;
    let mut start = 0_usize;
    for (index, ch) in operands.char_indices() {
        match ch {
            '(' => depth = depth.saturating_add(1),
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.extend(operands.get(start..index).map(str::trim));
                start = index + ch.len_utf8();
            }
            _ => {}
        }
    }
    parts.extend(operands.get(start..).map(str::trim));
    parts
}

enum MemSpec {
    Indirect(u16),
    PostInc(u16),
    PreInc(u16),
    PreDec(u16),
    Disp(u16, i128),
}

fn parse_memory(text: &str) -> Result<MemSpec> {
    let rest = text
        .trim()
        .strip_prefix('@')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?
        .trim();
    if let Some(inner) = rest.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        let parts = split_operands(inner.trim());
        return match parts.as_slice() {
            [reg_text] => Ok(MemSpec::Indirect(parse_gpr(reg_text)?)),
            [first, second] => {
                if let Ok(base) = parse_gpr(second) {
                    Ok(MemSpec::Disp(base, parse_integer(first)?))
                } else if let Ok(base) = parse_gpr(first) {
                    Ok(MemSpec::Disp(base, parse_integer(second)?))
                } else {
                    Err(Error::new(ErrorKind::UnsupportedForm))
                }
            }
            _ => Err(Error::new(ErrorKind::UnsupportedForm)),
        };
    }
    if let Some(reg_text) = rest.strip_prefix('+') {
        return Ok(MemSpec::PreInc(parse_gpr(reg_text)?));
    }
    if let Some(reg_text) = rest.strip_prefix('-') {
        return Ok(MemSpec::PreDec(parse_gpr(reg_text)?));
    }
    if let Some(reg_text) = rest.strip_suffix('+') {
        return Ok(MemSpec::PostInc(parse_gpr(reg_text)?));
    }
    Ok(MemSpec::Indirect(parse_gpr(rest)?))
}

fn gpr_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    let name = alloc::format!("r{index}");
    Ok(Operand::Register(Register {
        name: module.intern(&name)?,
        class: Some(module.intern("general")?),
        index: Some(index),
    }))
}

fn mem_operand(module: &mut AsmModule, base: u16) -> Result<Operand> {
    let name = alloc::format!("r{base}");
    Ok(Operand::Memory(MemoryOperand {
        base: Some(Register {
            name: module.intern(&name)?,
            class: Some(module.intern("general")?),
            index: Some(base),
        }),
        index: None,
        scale: 1,
        displacement: None,
    }))
}

fn ctrl_operand(module: &mut AsmModule, index: u16) -> Result<Operand> {
    let name = alloc::format!("cr{index}");
    Ok(Operand::Register(Register {
        name: module.intern(&name)?,
        class: Some(module.intern("control")?),
        index: Some(index),
    }))
}

fn parse_gpr(text: &str) -> Result<u16> {
    let lower = text.trim().to_ascii_lowercase();
    match lower.as_str() {
        "fp" => return Ok(13),
        "lr" => return Ok(14),
        "sp" => return Ok(15),
        _ => {}
    }
    let num_text = lower
        .strip_prefix('r')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    let index = num_text.parse::<u16>().map_err(unsupported_err)?;
    if index <= 15 {
        Ok(index)
    } else {
        Err(Error::new(ErrorKind::Backend))
    }
}

fn parse_ctrl(text: &str) -> Result<u16> {
    let lower = text.trim().to_ascii_lowercase();
    let idx = match lower.as_str() {
        "cr0" | "psw" => 0,
        "cr1" | "cbr" => 1,
        "cr2" | "spi" => 2,
        "cr3" | "spu" => 3,
        "cr6" | "bpc" => 6,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    Ok(idx)
}

fn parse_acc(text: &str) -> Result<u16> {
    match text.trim().to_ascii_lowercase().as_str() {
        "a0" => Ok(0),
        "a1" => Ok(1),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn parse_u3(text: &str) -> Result<u16> {
    let value = parse_integer(text)?;
    if !(0..=7).contains(&value) {
        return Err(Error::new(ErrorKind::Backend));
    }
    Ok(u16::try_from(value).unwrap_or(0))
}

fn encode_i16(value: i128) -> Result<u16> {
    if !(-32_768..=65_535).contains(&value) {
        return Err(Error::new(ErrorKind::Backend));
    }
    Ok(u16::try_from(value & 0xffff).unwrap_or(0))
}

fn parse_branch_offset(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    if trimmed == "." {
        return Ok(0);
    }
    if let Some(rest) = trimmed.strip_prefix('.') {
        return parse_integer(rest);
    }
    parse_integer(trimmed)
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text.trim();
    let text = text.strip_prefix('#').unwrap_or(text).trim();
    if let Some(inner) = strip_func(text, "shigh") {
        let value = parse_integer(inner)?;
        return Ok(((value + 0x8000) >> 16) & 0xffff);
    }
    if let Some(inner) = strip_func(text, "high") {
        let value = parse_integer(inner)?;
        return Ok((value >> 16) & 0xffff);
    }
    if let Some(inner) = strip_func(text, "low") {
        let value = parse_integer(inner)?;
        return Ok(value & 0xffff);
    }
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest.trim()),
        None => match text.strip_prefix('+') {
            Some(rest) => (false, rest.trim()),
            None => (false, text),
        },
    };
    let (radix, digits) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
        .map_or((10, digits), |digits| (16, digits));
    if !digits.starts_with('+')
        && let Ok(magnitude) = u128::from_str_radix(digits, radix)
        && let Ok(value) = i128::try_from(magnitude)
    {
        return Ok(if negative { -value } else { value });
    }
    Err(unsupported_err(()))
}

fn strip_func<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let rest = text.strip_suffix(')')?;
    let (prefix, inner) = rest.split_once('(')?;
    if prefix.trim().eq_ignore_ascii_case(name) {
        Some(inner.trim())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, parse_integer};
    use alloc::{format, string::String, vec};
    use core::error::Error as _;
    use core::fmt::Write as _;

    #[test]
    fn encodes_representative_m32r_forms() {
        assert_eq!(encode("nop", ""), Ok(vec![0x70, 0x00, 0xf0, 0x00]));
        assert_eq!(encode("rte", ""), Ok(vec![0x10, 0xd6, 0xf0, 0x00]));
        assert_eq!(encode("rac", ""), Ok(vec![0x50, 0x90, 0xf0, 0x00]));
        assert_eq!(encode("rach", ""), Ok(vec![0x50, 0x80, 0xf0, 0x00]));
        assert_eq!(encode(".byte", "0x12"), Ok(vec![0x12]));
        assert_eq!(encode(".byte", "-1"), Ok(vec![0xff]));
        assert_eq!(encode(".short", "0x1234"), Ok(vec![0x12, 0x34]));
        assert_eq!(
            encode(".word", "0x12345678"),
            Ok(vec![0x12, 0x34, 0x56, 0x78])
        );
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/m32r/insn/core.txt");
        let mut count = 0usize;
        for (expected, insn) in fixture
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('\t'))
        {
            let (mnemonic, operands) = insn
                .split_once(char::is_whitespace)
                .map_or((insn, ""), |(m, o)| (m, o.trim()));
            let bytes = encode(mnemonic, operands).unwrap_or_default();
            let mut actual = String::new();
            for byte in bytes {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "fmt::Write for String is infallible"
                )]
                let _ = write!(&mut actual, "{byte:02x}");
            }
            assert_eq!(actual, expected, "{insn}");
            count += 1;
        }
        assert_eq!(count, 73);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all M32R edge and error paths in one test"
    )]
    fn covers_m32r_edge_and_error_paths() {
        assert_eq!(
            encode("ld24", "r0,0 || nop")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode(".byte", "300").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode(".byte", "-129").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("nop", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("push", "").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("add", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("add3", "r0,r1").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("bset", "0,@r1").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("rac", "a0,a1,1,2").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("rac", "a0,a1,3").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("bra.s", "2").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("bra.s", "1024").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("bra.l", "0x4000000").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(encode("bra.s", "."), Ok(vec![0x7f, 0x00, 0xf0, 0x00]));
        assert_eq!(encode("bra.s", "4"), Ok(vec![0x7f, 0x01, 0xf0, 0x00]));
        assert_eq!(
            encode("ldi", "r0,#0xffff"),
            Ok(vec![0x60, 0xff, 0xf0, 0x00])
        );
        assert_eq!(
            encode("ldb", "r0,@r1+").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("unknown", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnknownMnemonic)
        );
        assert_eq!(
            encode("push", "r16").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("push", "rbad").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("ldi", "r0,#0x10000").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("add3", "r0,r1,0x10000")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("ld", "r0,@(0x10000,r1)")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnknownMnemonic)
        );
        assert_eq!(encode("mvfc", "r0,spi"), Ok(vec![0x10, 0x92, 0xf0, 0x00]));
        assert_eq!(encode("mvfc", "r0,spu"), Ok(vec![0x10, 0x93, 0xf0, 0x00]));
        assert_eq!(encode("mvfc", "r0,bpc"), Ok(vec![0x10, 0x96, 0xf0, 0x00]));
        assert_eq!(
            encode("mvfc", "r0,cr9").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("rac", "a2").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("btst", "8,r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("bset", "0,@(0x20000,r1)")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("ld", "r0,@(bad").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("ld", "r0,@(1,2,3)").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("setpsw", "300").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("ld", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("ld", "r0,@(1,2)").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
    }

    #[test]
    fn rejects_unseeded_forms() {
        let error = encode("unknown", "").unwrap_err();
        assert_eq!(error.kind(), ErrorKind::UnknownMnemonic);
    }

    #[test]
    fn integer_and_error_contract_are_complete() {
        assert_eq!(parse_integer(" #+0X2a "), Ok(42));
        assert_eq!(parse_integer("-0x2a"), Ok(-42));
        assert!(parse_integer("invalid").is_err());
        assert!(parse_integer("++1").is_err());
        assert!(parse_integer("0x80000000000000000000000000000000").is_err());

        for (kind, message) in [
            (
                ErrorKind::UnknownMnemonic,
                "unknown or unsupported mnemonic",
            ),
            (ErrorKind::OperandCount, "wrong number of operands"),
            (ErrorKind::UnsupportedForm, "unsupported instruction form"),
            (ErrorKind::Backend, "backend encoding failed"),
        ] {
            let error = Error::new(kind);
            assert_eq!(kind.message(), message);
            assert_eq!(format!("{kind}"), message);
            assert_eq!(format!("{error}"), message);
            assert_eq!(error.kind(), kind);
            assert!(error.source().is_some());
        }
        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("operand count"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("syntax"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("mode"),
                ErrorKind::UnsupportedForm,
            ),
            (stratum_asm::Error::UnknownItem, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn encodes_m32r2_parallel_and_extended_forms() {
        // Parallel `||` pairs covering Either+Either, SOnly+Either, Either+OOnly
        assert_eq!(encode("nop", "|| nop"), Ok(vec![0x70, 0x00, 0xf0, 0x00]));
        assert_eq!(
            encode("mul", "r0,r1 || nop"),
            Ok(vec![0x70, 0x00, 0x90, 0x61])
        );
        assert_eq!(
            encode("nop", "|| ld r0,@r1"),
            Ok(vec![0x20, 0xc1, 0xf0, 0x00])
        );

        // Zero-operand M32R2 instructions
        assert_eq!(encode("sc", ""), Ok(vec![0x74, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("snc", ""), Ok(vec![0x75, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("sadd", ""), Ok(vec![0x50, 0xe4, 0xf0, 0x00]));

        // Single-register M32R2 instructions
        assert_eq!(encode("jc", "r1"), Ok(vec![0x1c, 0xc1, 0xf0, 0x00]));
        assert_eq!(encode("jnc", "r2"), Ok(vec![0x1d, 0xc2, 0xf0, 0x00]));
        assert_eq!(encode("cmpz", "r3"), Ok(vec![0x00, 0x73, 0xf0, 0x00]));
        assert_eq!(encode("pcmpbz", "r4"), Ok(vec![0x03, 0x74, 0xf0, 0x00]));

        // PSW bit manipulation
        assert_eq!(encode("setpsw", "0x40"), Ok(vec![0x71, 0x40, 0xf0, 0x00]));
        assert_eq!(encode("clrpsw", "0x40"), Ok(vec![0x72, 0x40, 0xf0, 0x00]));

        // Two-register M32R2 DSP/compare forms
        assert_eq!(encode("cmpeq", "r1,r2"), Ok(vec![0x01, 0x62, 0xf0, 0x00]));
        assert_eq!(encode("mulwu1", "r1,r2"), Ok(vec![0x51, 0xa2, 0xf0, 0x00]));
        assert_eq!(encode("macwu1", "r1,r2"), Ok(vec![0x51, 0xb2, 0xf0, 0x00]));
        assert_eq!(encode("maclh1", "r1,r2"), Ok(vec![0x51, 0xc2, 0xf0, 0x00]));
        assert_eq!(encode("msblo", "r1,r2"), Ok(vec![0x51, 0xd2, 0xf0, 0x00]));

        // Bit test/set/clear
        assert_eq!(encode("btst", "3,r2"), Ok(vec![0x03, 0xf2, 0xf0, 0x00]));
        assert_eq!(
            encode("bset", "3,@(4,r2)"),
            Ok(vec![0xa3, 0x62, 0x00, 0x04])
        );
        assert_eq!(
            encode("bclr", "3,@(4,r2)"),
            Ok(vec![0xa3, 0x72, 0x00, 0x04])
        );

        // 32-bit M32R2 divide/remainder/saturate forms
        assert_eq!(encode("divh", "r1,r2"), Ok(vec![0x91, 0x02, 0x00, 0x10]));
        assert_eq!(encode("divuh", "r1,r2"), Ok(vec![0x91, 0x12, 0x00, 0x10]));
        assert_eq!(encode("divb", "r1,r2"), Ok(vec![0x91, 0x02, 0x00, 0x18]));
        assert_eq!(encode("divub", "r1,r2"), Ok(vec![0x91, 0x12, 0x00, 0x18]));
        assert_eq!(encode("remh", "r1,r2"), Ok(vec![0x91, 0x22, 0x00, 0x10]));
        assert_eq!(encode("remuh", "r1,r2"), Ok(vec![0x91, 0x32, 0x00, 0x10]));
        assert_eq!(encode("remb", "r1,r2"), Ok(vec![0x91, 0x22, 0x00, 0x18]));
        assert_eq!(encode("remub", "r1,r2"), Ok(vec![0x91, 0x32, 0x00, 0x18]));
        assert_eq!(encode("sat", "r1,r2"), Ok(vec![0x81, 0x62, 0x00, 0x00]));
        assert_eq!(encode("sath", "r1,r2"), Ok(vec![0x81, 0x62, 0x02, 0x00]));
        assert_eq!(encode("satb", "r1,r2"), Ok(vec![0x81, 0x62, 0x03, 0x00]));
    }

    #[test]
    fn encodes_m32r2_branches_dsp_memory_and_relocations() {
        // Branch short/long variants and `.+offset`
        assert_eq!(encode("bcl", ".+4"), Ok(vec![0x78, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("bcl.s", "4"), Ok(vec![0x78, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("bcl.l", "1024"), Ok(vec![0xf8, 0x00, 0x01, 0x00]));
        assert_eq!(encode("bncl", "4"), Ok(vec![0x79, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("bncl.s", "4"), Ok(vec![0x79, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("bncl.l", "1024"), Ok(vec![0xf9, 0x00, 0x01, 0x00]));
        assert_eq!(encode("bc", "4"), Ok(vec![0x7c, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("bnc", "4"), Ok(vec![0x7d, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("bl", "4"), Ok(vec![0x7e, 0x01, 0xf0, 0x00]));
        assert_eq!(encode("bra.l", "1024"), Ok(vec![0xff, 0x00, 0x01, 0x00]));
        assert_eq!(encode("bra", "1024"), Ok(vec![0xff, 0x00, 0x01, 0x00]));

        // Explicit-accumulator DSP instructions
        assert_eq!(
            encode("mulhi", "r1,r2,a0"),
            Ok(vec![0x31, 0x02, 0xf0, 0x00])
        );
        assert_eq!(
            encode("mullo", "r1,r2,a1"),
            Ok(vec![0x31, 0x92, 0xf0, 0x00])
        );
        assert_eq!(
            encode("mulwhi", "r1,r2,a0"),
            Ok(vec![0x31, 0x22, 0xf0, 0x00])
        );
        assert_eq!(
            encode("mulwlo", "r1,r2,a1"),
            Ok(vec![0x31, 0xb2, 0xf0, 0x00])
        );
        assert_eq!(
            encode("machi", "r1,r2,a0"),
            Ok(vec![0x31, 0x42, 0xf0, 0x00])
        );
        assert_eq!(
            encode("maclo", "r1,r2,a1"),
            Ok(vec![0x31, 0xd2, 0xf0, 0x00])
        );
        assert_eq!(
            encode("macwhi", "r1,r2,a0"),
            Ok(vec![0x31, 0x62, 0xf0, 0x00])
        );
        assert_eq!(
            encode("macwlo", "r1,r2,a1"),
            Ok(vec![0x31, 0xf2, 0xf0, 0x00])
        );

        assert_eq!(encode("mvfachi", "r1,a0"), Ok(vec![0x51, 0xf0, 0xf0, 0x00]));
        assert_eq!(encode("mvfaclo", "r1,a1"), Ok(vec![0x51, 0xf5, 0xf0, 0x00]));
        assert_eq!(encode("mvfacmi", "r1,a0"), Ok(vec![0x51, 0xf2, 0xf0, 0x00]));
        assert_eq!(encode("mvtachi", "r1,a1"), Ok(vec![0x51, 0x74, 0xf0, 0x00]));
        assert_eq!(encode("mvtaclo", "r1,a0"), Ok(vec![0x51, 0x71, 0xf0, 0x00]));

        assert_eq!(encode("rac", "a0"), Ok(vec![0x50, 0x90, 0xf0, 0x00]));
        assert_eq!(encode("rac", "a0,a1"), Ok(vec![0x50, 0x94, 0xf0, 0x00]));
        assert_eq!(encode("rach", "a1,a0,2"), Ok(vec![0x54, 0x81, 0xf0, 0x00]));

        // Post-increment store byte/halfword
        assert_eq!(encode("stb", "r1,@r2+"), Ok(vec![0x21, 0x12, 0xf0, 0x00]));
        assert_eq!(encode("sth", "r1,@r2+"), Ok(vec![0x21, 0x32, 0xf0, 0x00]));

        // Compare-and-branch forms, signed 16-bit wrapping, and memory operand variants
        assert!(encode("add3", "r0,r1,0x8000").is_ok());
        assert!(encode("beqz", "r1,4").is_ok());
        assert!(encode("beq", "r1,r2,4").is_ok());
        assert!(encode("ld", "r0,@(0x8000,r1)").is_ok());
        assert!(encode("ld", "r0,@(r1)").is_ok());
        assert!(encode("ld", "r0,@(r1,4)").is_ok());

        // GPR aliases (fp, lr, sp) and control register cbr
        assert_eq!(encode("mv", "fp,lr"), Ok(vec![0x1d, 0x8e, 0xf0, 0x00]));
        assert_eq!(encode("mv", "sp,fp"), Ok(vec![0x1f, 0x8d, 0xf0, 0x00]));
        assert_eq!(encode("mvfc", "r0,cbr"), Ok(vec![0x10, 0x91, 0xf0, 0x00]));

        // Relocation helper expressions shigh / high / low and unknown function fallback
        assert_eq!(parse_integer("shigh(0x12348000)"), Ok(0x1235));
        assert_eq!(parse_integer("high(0x12348000)"), Ok(0x1234));
        assert_eq!(parse_integer("low(0x12348000)"), Ok(0x8000));
        assert_eq!(
            parse_integer("unknown(0x10)")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
    }
}

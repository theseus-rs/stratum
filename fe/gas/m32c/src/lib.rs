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

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_oir::TargetSpec;

const RAW_MNEMONICS: &[(&str, usize)] = &[
    (".byte", 1),
    (".short", 2),
    (".3byte", 3),
    (".word", 4),
    (".long", 4),
    (".int", 4),
];

/// A classification of a M32C GAS adapter failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The mnemonic is not one of the covered instructions.
    UnknownMnemonic,
    /// The instruction was given the wrong number of operands.
    OperandCount,
    /// The operand combination is outside the covered ISA forms.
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

/// A M32C GAS adapter failure.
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

/// Convenience result alias for fallible M32C GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes a M32C/80 GAS instruction line into machine bytes.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic or operand syntax cannot be encoded as a valid M32C/80
/// instruction.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnemonic_text = mnemonic.trim().to_ascii_lowercase();
    let operand_text = operands.trim();

    if let Some(prefix) = standalone_indirect_prefix(&mnemonic_text) {
        if !operand_text.is_empty() {
            return Err(Error::new(ErrorKind::OperandCount));
        }
        return Ok(vec![prefix]);
    }

    if let Some((_, width)) = RAW_MNEMONICS
        .iter()
        .find(|(name, _)| *name == mnemonic_text)
    {
        return encode_raw_directive(operand_text, *width);
    }

    let parts = split_operands(operand_text);

    if let Some(bytes) = try_encode_gas_special(&mnemonic_text, &parts)? {
        return Ok(bytes);
    }

    let mut module = AsmModule::from_target_spec(TargetSpec::m32c());
    let base = strip_mnemonic_suffixes(&mnemonic_text);

    if matches!(base, "pushm" | "popm") {
        let mut regs = Vec::with_capacity(parts.len());
        for part in &parts {
            regs.push(parse_register(&mut module, part)?);
        }
        let kind = module.intern("m32c.register-list")?;
        let mnemonic_id = module.intern(&mnemonic_text)?;
        let mut instruction = Instruction::new(0, mnemonic_id);
        instruction
            .operands
            .push(Operand::TargetSpecific { kind, fields: regs });
        return Ok(stratum_asm_m32c::backend().encode_instruction(&module, &instruction)?);
    }

    if is_bit_mnemonic(base)
        && let [bit_text, addr_text] = parts.as_slice()
    {
        let bit_val = parse_integer(bit_text)?;
        if let Some(inner) = strip_outer_indirect(addr_text) {
            let mut inner_bytes =
                encode_bit_instruction(&mut module, &mnemonic_text, bit_val, inner)?;
            let mut prefixed = Vec::with_capacity(inner_bytes.len() + 1);
            prefixed.push(0x09);
            prefixed.append(&mut inner_bytes);
            return Ok(prefixed);
        }
        return encode_bit_instruction(&mut module, &mnemonic_text, bit_val, addr_text);
    }

    let (backend_mnemonic, forced_opcode) = map_backend_mnemonic(&mnemonic_text, &parts);
    let mnemonic_id = module.intern(backend_mnemonic)?;
    let mut instruction = Instruction::new(forced_opcode, mnemonic_id);
    let branch_index = branch_operand_index(&mnemonic_text, parts.len());
    for (index, part) in parts.iter().enumerate() {
        let operand = if branch_index == Some(index) {
            Operand::Expression(Expr::Integer(parse_integer(part)?))
        } else {
            parse_operand(&mut module, part, &mnemonic_text)?
        };
        instruction.operands.push(operand);
    }

    let result = stratum_asm_m32c::backend().encode_instruction(&module, &instruction);
    match result {
        Ok(bytes) => Ok(bytes),
        Err(first_err) => {
            if let Some(without_fmt) = backend_mnemonic
                .strip_suffix(":g")
                .or_else(|| backend_mnemonic.strip_suffix(":q"))
            {
                instruction.mnemonic = module.intern(without_fmt)?;
                if let Ok(bytes) =
                    stratum_asm_m32c::backend().encode_instruction(&module, &instruction)
                {
                    return Ok(bytes);
                }
            }
            Err(Error::from(first_err))
        }
    }
}

/// Handles M32C/80 Chapter 4.2 instruction forms where GAS syntax or operand allowances extend
/// beyond the strict base backend subset (`NOT`, `BTST:S`, `JMPS`/`JSRS`, `DIV`/`DIVU` `#imm`,
/// `AND.W:S`/`CMP.W:S`, `PUSHA`/`MOVA` `[An]`, `MUL.W`/`MULU.W` memory dest, `SHA.L`/`SHL.L`
/// `R1H, R3R1`).
#[expect(
    clippy::too_many_lines,
    reason = "flat dispatch for M32C/80 GAS extended instruction forms"
)]
fn try_encode_gas_special(mnemonic: &str, parts: &[&str]) -> Result<Option<Vec<u8>>> {
    // JMPS #imm8 / JSRS #imm8: GAS accepts all 8-bit vector numbers 0..=255.
    if matches!(mnemonic, "jmps" | "jsrs")
        && let [op] = parts
    {
        let value = parse_immediate(op)?;
        let byte = u8::try_from(value).map_err(|_| Error::new(ErrorKind::Backend))?;
        let opcode = if mnemonic == "jmps" { 0xdc } else { 0xdd };
        return Ok(Some(vec![opcode, byte]));
    }

    // BTST:S bit, abs16: Renesas M32C/80 short bit-test (0x3b + 16-bit bit address).
    if mnemonic == "btst:s"
        && let [bit_s, addr_s] = parts
    {
        let bit = parse_integer(bit_s)?;
        let addr = parse_integer(addr_s)?;
        if !(0..=7).contains(&bit) || !(0..=0x1fff).contains(&addr) {
            return Err(Error::new(ErrorKind::Backend));
        }
        let encoded = u16::try_from((addr << 3) | bit).unwrap_or(0);
        let [lo, hi] = encoded.to_le_bytes();
        return Ok(Some(vec![0x3b, lo, hi]));
    }

    // DIV.<size> #imm / DIVU.<size> #imm: Chapter 4.2 tables (0xb0 0x43/0x53 and 0xb0 0x03/0x13).
    if matches!(mnemonic, "div.b" | "div.w" | "divu.b" | "divu.w")
        && let [op] = parts
        && op.starts_with('#')
    {
        let value = parse_immediate(op)?;
        let is_word = mnemonic.strip_suffix(".w").is_some();
        let is_signed = mnemonic.starts_with("div.");
        let mut out = vec![
            0xb0,
            (if is_signed { 0x43 } else { 0x03 }) | (if is_word { 0x10 } else { 0x00 }),
        ];
        append_le_int(&mut out, value, if is_word { 2 } else { 1 });
        return Ok(Some(out));
    }

    // NOT.<size>[:g] <dest>: Chapter 4.2 (1010 d4 d3 d2 SIZE | d1 d0 01 1110).
    if matches!(mnemonic, "not.b" | "not.w" | "not.b:g" | "not.w:g")
        && let [dest_s] = parts
    {
        let is_word = mnemonic.contains(".w");
        let dest = encode_gas_address(dest_s, if is_word { 2 } else { 1 })?;
        let b0 = 0xa0 | ((dest.code >> 2) << 1) | u8::from(is_word);
        let b1 = ((dest.code & 0x03) << 6) | 0x1e;
        let mut out = Vec::with_capacity(3 + dest.ext.len());
        if dest.indirect {
            out.push(0x09);
        }
        out.push(b0);
        out.push(b1);
        out.extend_from_slice(&dest.ext);
        return Ok(Some(out));
    }

    // AND.W:S #imm16, <dest> / CMP.W:S #imm16, <dest>: 16-bit immediate for word size.
    if matches!(mnemonic, "and.w:s" | "cmp.w:s")
        && let [imm_s, dest_s] = parts
        && imm_s.starts_with('#')
    {
        let imm = parse_immediate(imm_s)?;
        let dest = encode_gas_address(dest_s, 2)?;
        let short_code = match dest.code {
            0x12 => 0_u8,
            0x0f => 1_u8,
            0x06 => 2_u8,
            0x07 => 3_u8,
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        let base = if mnemonic == "and.w:s" { 0x4d } else { 0x47 };
        let mut out = Vec::with_capacity(4 + dest.ext.len());
        if dest.indirect {
            out.push(0x09);
        }
        out.push(base | (short_code << 4));
        out.extend_from_slice(&dest.ext);
        append_le_int(&mut out, imm, 2);
        return Ok(Some(out));
    }

    // PUSHA [a0]/[a1] and MOVA [a0]/[a1], <dest>: effective address register-indirect forms.
    if mnemonic == "pusha"
        && let [src_s] = parts
    {
        let lower = src_s.to_ascii_lowercase();
        if lower == "[a0]" {
            return Ok(Some(vec![0xb0, 0x01]));
        }
        if lower == "[a1]" {
            return Ok(Some(vec![0xb0, 0x41]));
        }
    }
    if mnemonic == "mova"
        && let [src_s, dst_s] = parts
    {
        let src_lower = src_s.to_ascii_lowercase();
        let src_code = match src_lower.as_str() {
            "[a0]" => Some(0x00_u8),
            "[a1]" => Some(0x01_u8),
            _ => None,
        };
        if let Some(sc) = src_code {
            let dst_sel = match dst_s.to_ascii_lowercase().as_str() {
                "r2r0" => 0_u8,
                "r3r1" => 1_u8,
                "a0" => 2_u8,
                "a1" => 3_u8,
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            return Ok(Some(vec![0xd1, (sc << 6) | 0x18 | dst_sel]));
        }
    }

    // MUL.W[:g] / MULU.W[:g] with memory destination: Chapter 4.2 two-address and immediate forms.
    if matches!(mnemonic, "mul.w" | "mul.w:g" | "mulu.w" | "mulu.w:g")
        && let [src_s, dst_s] = parts
    {
        let is_signed = mnemonic.starts_with("mul.");
        if let Some(imm_str) = src_s.strip_prefix('#') {
            let imm = parse_integer(imm_str)?;
            let dst = encode_gas_address(dst_s, 2)?;
            let mut out = Vec::with_capacity(5 + dst.ext.len());
            if dst.indirect {
                out.push(0x09);
            }
            out.push(0x81 | ((dst.code >> 2) << 1));
            out.push(((dst.code & 0x03) << 6) | if is_signed { 0x1f } else { 0x0f });
            out.extend_from_slice(&dst.ext);
            append_le_int(&mut out, imm, 2);
            return Ok(Some(out));
        }
        let src = encode_gas_address(src_s, 2)?;
        let dst = encode_gas_address(dst_s, 2)?;
        let mut out = Vec::with_capacity(3 + src.ext.len() + dst.ext.len());
        match (src.indirect, dst.indirect) {
            (true, true) => out.push(0x49),
            (true, false) => out.push(0x41),
            (false, true) => out.push(0x09),
            (false, false) => {}
        }
        out.push(0x81 | ((src.code >> 2) << 4) | ((dst.code >> 2) << 1));
        out.push(
            ((dst.code & 0x03) << 6)
                | ((src.code & 0x03) << 4)
                | if is_signed { 0x0c } else { 0x04 },
        );
        out.extend_from_slice(&src.ext);
        out.extend_from_slice(&dst.ext);
        return Ok(Some(out));
    }

    // SHA.L / SHL.L R1H, R3R1: GAS permits R3R1 as destination.
    if matches!(mnemonic, "sha.l" | "shl.l")
        && let [src_s, dst_s] = parts
        && src_s.eq_ignore_ascii_case("r1h")
        && dst_s.eq_ignore_ascii_case("r3r1")
    {
        let b1 = if mnemonic == "sha.l" { 0xd1 } else { 0xc1 };
        return Ok(Some(vec![0xc8, b1]));
    }

    Ok(None)
}

struct GasAddress {
    code: u8,
    ext: Vec<u8>,
    indirect: bool,
}

fn encode_gas_address(text: &str, size_bytes: u8) -> Result<GasAddress> {
    let trimmed = text.trim();
    if let Some(inner) = strip_outer_indirect(trimmed) {
        let mut inner_addr = encode_gas_address(inner, size_bytes)?;
        inner_addr.indirect = true;
        return Ok(inner_addr);
    }
    let lower = trimmed.to_ascii_lowercase();
    let reg_code = match (size_bytes, lower.as_str()) {
        (1, "r0l") | (2, "r0") | (4, "r2r0") => Some(0x12),
        (1, "r1l") | (2, "r1") | (4, "r3r1") => Some(0x13),
        (1, "r0h") | (2, "r2") => Some(0x10),
        (1, "r1h") | (2, "r3") => Some(0x11),
        (_, "a0") => Some(0x02),
        (_, "a1") => Some(0x03),
        _ => None,
    };
    if let Some(code) = reg_code {
        return Ok(GasAddress {
            code,
            ext: Vec::new(),
            indirect: false,
        });
    }
    if lower == "[a0]" {
        return Ok(GasAddress {
            code: 0x00,
            ext: Vec::new(),
            indirect: false,
        });
    }
    if lower == "[a1]" {
        return Ok(GasAddress {
            code: 0x01,
            ext: Vec::new(),
            indirect: false,
        });
    }
    if let Some(open) = lower.find('[')
        && let Some(close_inner) = lower.strip_suffix(']')
    {
        let disp_str = lower.get(..open).unwrap_or("").trim();
        let base = close_inner.get(open + 1..).unwrap_or("").trim();
        let disp = parse_integer(disp_str)?;
        let (code, width) = match base {
            "a0" | "a1" => {
                let offset = u8::from(base == "a1");
                if (0..=0xff).contains(&disp) {
                    (0x04 + offset, 1_usize)
                } else if (0..=0xffff).contains(&disp) {
                    (0x08 + offset, 2_usize)
                } else if (0..=0xff_ffff).contains(&disp) {
                    (0x0c + offset, 3_usize)
                } else {
                    return Err(Error::new(ErrorKind::Backend));
                }
            }
            "sb" => {
                if (0..=0xff).contains(&disp) {
                    (0x06, 1_usize)
                } else if (0..=0xffff).contains(&disp) {
                    (0x0a, 2_usize)
                } else {
                    return Err(Error::new(ErrorKind::Backend));
                }
            }
            "fb" => {
                if (-128..=127).contains(&disp) {
                    (0x07, 1_usize)
                } else if (-32768..=32767).contains(&disp) {
                    (0x0b, 2_usize)
                } else {
                    return Err(Error::new(ErrorKind::Backend));
                }
            }
            _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
        };
        let mut ext = Vec::with_capacity(width);
        append_le_int(&mut ext, disp, width);
        return Ok(GasAddress {
            code,
            ext,
            indirect: false,
        });
    }
    let abs = parse_integer(&lower)?;
    let (code, width) = if (0..=0xffff).contains(&abs) {
        (0x0f, 2_usize)
    } else if (0..=0xff_ffff).contains(&abs) {
        (0x0e, 3_usize)
    } else {
        return Err(Error::new(ErrorKind::Backend));
    };
    let mut ext = Vec::with_capacity(width);
    append_le_int(&mut ext, abs, width);
    Ok(GasAddress {
        code,
        ext,
        indirect: false,
    })
}

fn append_le_int(out: &mut Vec<u8>, value: i128, width: usize) {
    let raw = value.cast_unsigned();
    for idx in 0..width {
        let byte = u8::try_from((raw >> (idx * 8)) & 0xff).unwrap_or(0);
        out.push(byte);
    }
}

fn map_backend_mnemonic<'a>(mnemonic: &'a str, parts: &[&str]) -> (&'a str, u32) {
    // Select exact backend form for jump/call length suffixes (be/asm/m32c strips `.a`/`.s`).
    let fixed_jump = match mnemonic {
        "jmp.s" => Some(88),
        "jmp.b" => Some(89),
        "jmp.w" => Some(90),
        "jmp.a" => Some(91),
        "jmpi.w" => Some(92),
        "jmpi.a" => Some(94),
        "jsr.a" => Some(95),
        "jsr.w" => Some(96),
        "jsri.a" => Some(97),
        "jsri.w" => Some(98),
        _ => None,
    };
    if let Some(opcode) = fixed_jump {
        return (mnemonic, opcode);
    }

    // MOVDir: align o1..o0 (MOVLH=01, MOVHL=10) and prefer `<src>, R0L` (form 128) when dst is R0L.
    if matches!(mnemonic, "movll" | "movlh" | "movhl" | "movhh") {
        let mapped = match mnemonic {
            "movhl" => "movlh",
            "movlh" => "movhl",
            other => other,
        };
        let opcode = if parts
            .get(1)
            .is_some_and(|op| op.eq_ignore_ascii_case("r0l"))
        {
            128
        } else {
            127
        };
        return (mapped, opcode);
    }

    (mnemonic, 0)
}

fn encode_bit_instruction(
    module: &mut AsmModule,
    mnemonic_text: &str,
    bit_val: i128,
    addr_text: &str,
) -> Result<Vec<u8>> {
    let addr = parse_operand(module, addr_text, mnemonic_text)?;
    let kind = module.intern("m32c.bit")?;
    let mnemonic_id = module.intern(mnemonic_text)?;
    let mut instruction = Instruction::new(0, mnemonic_id);
    instruction.operands.push(Operand::TargetSpecific {
        kind,
        fields: vec![Operand::Immediate(Expr::Integer(bit_val)), addr],
    });
    Ok(stratum_asm_m32c::backend().encode_instruction(module, &instruction)?)
}

fn standalone_indirect_prefix(mnemonic: &str) -> Option<u8> {
    match mnemonic {
        "src-indirect" => Some(0x41),
        "dest-indirect" => Some(0x09),
        "src-dest-indirect" => Some(0x49),
        _ => None,
    }
}

fn encode_raw_directive(operand_text: &str, width: usize) -> Result<Vec<u8>> {
    let parts = split_operands(operand_text);
    if parts.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    let mut bytes = Vec::with_capacity(parts.len() * width);
    for part in parts {
        let value = parse_integer(part)?;
        append_le_int(&mut bytes, value, width);
    }
    Ok(bytes)
}

fn split_operands(text: &str) -> Vec<&str> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed.split(',').map(str::trim).collect()
}

fn strip_mnemonic_suffixes(mnemonic: &str) -> &str {
    let without_fmt = mnemonic.split(':').next().unwrap_or(mnemonic);
    without_fmt.split('.').next().unwrap_or(without_fmt)
}

fn is_bit_mnemonic(base: &str) -> bool {
    matches!(
        base,
        "band"
            | "bclr"
            | "bnand"
            | "bnor"
            | "bnot"
            | "bntst"
            | "bnxor"
            | "bor"
            | "bset"
            | "btst"
            | "btstc"
            | "btsts"
            | "bxor"
    ) || is_bm_condition(base)
}

fn is_bm_condition(base: &str) -> bool {
    matches!(
        base,
        "bmgeu"
            | "bmc"
            | "bmgtu"
            | "bmeq"
            | "bmz"
            | "bmn"
            | "bmltu"
            | "bmnc"
            | "bmleu"
            | "bmne"
            | "bmnz"
            | "bmpz"
            | "bmle"
            | "bmo"
            | "bmge"
            | "bmgt"
            | "bmno"
            | "bmlt"
    )
}

fn is_j_condition(base: &str) -> bool {
    matches!(
        base,
        "jgeu"
            | "jc"
            | "jgtu"
            | "jeq"
            | "jz"
            | "jn"
            | "jltu"
            | "jnc"
            | "jleu"
            | "jne"
            | "jnz"
            | "jpz"
            | "jle"
            | "jo"
            | "jge"
            | "jgt"
            | "jno"
            | "jlt"
    )
}

fn branch_operand_index(mnemonic: &str, operand_count: usize) -> Option<usize> {
    let base = strip_mnemonic_suffixes(mnemonic);
    if matches!(base, "adjnz" | "sbjnz") && operand_count == 3 {
        return Some(2);
    }
    if operand_count == 1
        && (matches!(
            mnemonic,
            "jmp.s" | "jmp.b" | "jmp.w" | "jmp.a" | "jsr.w" | "jsr.a"
        ) || is_j_condition(base))
    {
        return Some(0);
    }
    None
}

fn strip_outer_indirect(text: &str) -> Option<&str> {
    let trimmed = text.trim();
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.eq_ignore_ascii_case("a0") || inner.eq_ignore_ascii_case("a1") {
        return None;
    }
    let mut depth = 0_usize;
    for (idx, ch) in trimmed.char_indices() {
        match ch {
            '[' => depth += 1,
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && idx + 1 != trimmed.len() {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some(inner)
}

fn parse_operand(module: &mut AsmModule, text: &str, mnemonic: &str) -> Result<Operand> {
    let trimmed = text.trim();
    if let Some(imm) = trimmed.strip_prefix('#') {
        return Ok(Operand::Immediate(Expr::Integer(parse_integer(imm)?)));
    }
    if let Some(inner) = strip_outer_indirect(trimmed) {
        let target = parse_operand(module, inner, mnemonic)?;
        let kind = module.intern("m32c.indirect")?;
        return Ok(Operand::TargetSpecific {
            kind,
            fields: vec![target],
        });
    }
    if let Some(open) = trimmed.find('[')
        && let Some(close_inner) = trimmed.strip_suffix(']')
    {
        let disp_str = trimmed.get(..open).unwrap_or("").trim();
        let base_str = close_inner.get(open + 1..).unwrap_or("").trim();
        let base_reg = parse_base_register(module, base_str)?;
        let mut memory = MemoryOperand::new();
        memory.base = Some(base_reg);
        if !disp_str.is_empty() {
            memory.displacement = Some(Expr::Integer(parse_integer(disp_str)?));
        }
        let operand = Operand::Memory(memory);
        return maybe_force_jsri_width(
            module,
            operand,
            mnemonic,
            Some(base_str),
            !disp_str.is_empty(),
        );
    }
    if let Some(reg) = try_parse_register(module, trimmed)? {
        return Ok(reg);
    }
    let addr = parse_integer(trimmed)?;
    let mut memory = MemoryOperand::new();
    memory.displacement = Some(Expr::Integer(addr));
    maybe_force_jsri_width(module, Operand::Memory(memory), mnemonic, None, true)
}

fn maybe_force_jsri_width(
    module: &mut AsmModule,
    operand: Operand,
    mnemonic: &str,
    base: Option<&str>,
    has_disp: bool,
) -> Result<Operand> {
    if mnemonic != "jsri.a" || !has_disp {
        return Ok(operand);
    }
    let width_kind = match base.map(str::to_ascii_lowercase).as_deref() {
        None | Some("a0" | "a1") => "m32c.addr24",
        Some("sb" | "fb") => "m32c.addr16",
        _ => return Ok(operand),
    };
    let kind = module.intern(width_kind)?;
    Ok(Operand::TargetSpecific {
        kind,
        fields: vec![operand],
    })
}

fn parse_base_register(module: &mut AsmModule, text: &str) -> Result<Register> {
    let lower = text.trim().to_ascii_lowercase();
    if matches!(lower.as_str(), "a0" | "a1" | "sb" | "fb" | "sp") {
        let name = module.intern(&lower)?;
        let class = module.intern("addr")?;
        Ok(Register {
            name,
            class: Some(class),
            index: None,
        })
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn parse_register(module: &mut AsmModule, text: &str) -> Result<Operand> {
    try_parse_register(module, text)?.ok_or(Error::new(ErrorKind::UnsupportedForm))
}

fn try_parse_register(module: &mut AsmModule, text: &str) -> Result<Option<Operand>> {
    let lower = text.trim().to_ascii_lowercase();
    let class = match lower.as_str() {
        "r0l" | "r0h" | "r1l" | "r1h" | "r0" | "r1" | "r2" | "r3" | "r2r0" | "r3r1" | "a0"
        | "a1" => "gpr",
        "sp" | "sb" | "fb" | "flg" | "intb" | "isp" | "svp" | "vct" | "dct0" | "dct1" | "svf"
        | "drc0" | "drc1" | "dmd0" | "dmd1" | "dma0" | "dma1" | "dra0" | "dra1" | "dsa0"
        | "dsa1" | "c" | "d" | "z" | "s" | "b" | "o" | "i" | "u" => "control",
        _ => return Ok(None),
    };
    let name = module.intern(&lower)?;
    let class = module.intern(class)?;
    Ok(Some(Operand::Register(Register {
        name,
        class: Some(class),
        index: None,
    })))
}

fn parse_immediate(text: &str) -> Result<i128> {
    let trimmed = text.trim();
    let rest = trimmed
        .strip_prefix('#')
        .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
    parse_integer(rest)
}

fn parse_integer(text: &str) -> Result<i128> {
    let text = text
        .trim()
        .strip_prefix('#')
        .unwrap_or_else(|| text.trim())
        .trim();
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, text.get(1..).unwrap_or("")),
        Some(b'+') => (false, text.get(1..).unwrap_or("")),
        _ => (false, text),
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
    Err(Error::new(ErrorKind::UnsupportedForm))
}

#[cfg(test)]
mod tests {
    use super::{Error, ErrorKind, encode, parse_integer};
    use alloc::{format, vec, vec::Vec};
    use core::error::Error as _;

    #[test]
    fn encodes_representative_m32c_forms() {
        assert_eq!(encode("nop", ""), Ok(vec![0xde]));
        assert_eq!(encode("brk", ""), Ok(vec![0x00]));
        assert_eq!(encode("rts", ""), Ok(vec![0xdf]));
        assert_eq!(encode("wait", ""), Ok(vec![0xb2, 0x03]));
        assert_eq!(encode("extz", "0[a0],r0"), Ok(vec![0x01, 0x98, 0x8b, 0x00]));
    }

    #[test]
    fn rejects_unseeded_forms() {
        let error = encode("unknown", "");
        assert_eq!(
            error.err().map(|err| err.kind()),
            Some(ErrorKind::UnknownMnemonic)
        );
    }

    #[test]
    fn encodes_every_core_fixture_line() {
        let fixture = include_str!("../../../../fixtures/gas/m32c/insn/core.txt");
        let mut total = 0_usize;
        for (expected_hex, insn) in fixture
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#'))
            .filter_map(|line| line.split_once('\t'))
        {
            let (mnemonic, operands) = insn
                .split_once(char::is_whitespace)
                .map_or((insn, ""), |(m, o)| (m, o.trim()));
            total += 1;
            let expected: Vec<u8> = (0..expected_hex.len())
                .step_by(2)
                .map(|idx| {
                    u8::from_str_radix(expected_hex.get(idx..idx + 2).unwrap_or(""), 16)
                        .unwrap_or(0)
                })
                .collect();
            assert_eq!(encode(mnemonic, operands), Ok(expected), "{insn}");
        }
        assert_eq!(total, 65);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises all M32C GAS special and address paths in one test"
    )]
    fn covers_gas_special_and_address_paths() {
        assert_eq!(
            encode("src-indirect", "r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode(".byte", "").err().as_ref().map(Error::kind),
            Some(ErrorKind::OperandCount)
        );
        assert_eq!(
            encode("jmps", "#300").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("btst:s", "8,0").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("not.w", "[0]"),
            Ok(vec![0x09, 0xa7, 0xde, 0x00, 0x00])
        );
        assert_eq!(encode("not.w", "[a1]"), Ok(vec![0xa1, 0x5e]));
        assert_eq!(
            encode("not.w", "0x100[a0]"),
            Ok(vec![0xa5, 0x1e, 0x00, 0x01])
        );
        assert_eq!(
            encode("not.w", "0x10000[a0]"),
            Ok(vec![0xa7, 0x1e, 0x00, 0x00, 0x01])
        );
        assert_eq!(
            encode("not.w", "0x100[sb]"),
            Ok(vec![0xa5, 0x9e, 0x00, 0x01])
        );
        assert_eq!(
            encode("not.w", "0x100[fb]"),
            Ok(vec![0xa5, 0xde, 0x00, 0x01])
        );
        assert_eq!(
            encode("not.w", "0x10000"),
            Ok(vec![0xa7, 0x9e, 0x00, 0x00, 0x01])
        );
        assert_eq!(
            encode("not.w", "0x1000000[a0]")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("not.w", "0x10000[sb]")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("not.w", "0x10000[fb]")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("not.w", "0[sp]").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("not.w", "0x1000000").err().as_ref().map(Error::kind),
            Some(ErrorKind::Backend)
        );
        assert_eq!(
            encode("and.w:s", "#1,[0]"),
            Ok(vec![0x09, 0x5d, 0x00, 0x00, 0x01, 0x00])
        );
        assert_eq!(
            encode("and.w:s", "#1,[a0]").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(encode("pusha", "[a1]"), Ok(vec![0xb0, 0x41]));
        assert_eq!(
            encode("mova", "[a0],r0").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("mul.w", "#1,[0]"),
            Ok(vec![0x09, 0x87, 0xdf, 0x00, 0x00, 0x01, 0x00])
        );
        assert_eq!(
            encode("mul.w", "[0],[0]"),
            Ok(vec![0x49, 0xb7, 0xfc, 0x00, 0x00, 0x00, 0x00])
        );
        assert_eq!(
            encode("mul.w", "[0],r0"),
            Ok(vec![0x41, 0xb9, 0xbc, 0x00, 0x00])
        );
        assert_eq!(
            encode("mul.w", "r0,[0]"),
            Ok(vec![0x09, 0xc7, 0xec, 0x00, 0x00])
        );
        assert_eq!(
            encode("add.w:g", "[0],r0"),
            Ok(vec![0x41, 0xb9, 0xb8, 0x00, 0x00])
        );
        assert_eq!(
            encode("add.w:g", "0[r0],r0")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("jsri.a", "0[sp]").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("add.w:g", "[0][0],r0")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );
        assert_eq!(
            encode("unknown:g", "").err().as_ref().map(Error::kind),
            Some(ErrorKind::UnknownMnemonic)
        );
    }

    #[test]
    fn covers_adapter_boundaries_and_error_contract() {
        assert!(encode(".byte", "0x2a").is_ok());
        assert_eq!(parse_integer(" #+0X2a "), Ok(42));
        assert_eq!(parse_integer("-0x2a"), Ok(-42));
        assert_eq!(
            parse_integer("invalid").err().map(|err| err.kind()),
            Some(ErrorKind::UnsupportedForm)
        );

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
            assert!(error.source().is_some());
        }

        for (source, expected) in [
            (
                stratum_asm::Error::Malformed("operand count"),
                ErrorKind::OperandCount,
            ),
            (
                stratum_asm::Error::Malformed("operand syntax"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::Unsupported("instruction name"),
                ErrorKind::UnknownMnemonic,
            ),
            (
                stratum_asm::Error::Unsupported("target mode"),
                ErrorKind::UnsupportedForm,
            ),
            (
                stratum_asm::Error::ValueOutOfRange("immediate"),
                ErrorKind::Backend,
            ),
            (stratum_asm::Error::UnknownSection, ErrorKind::Backend),
        ] {
            assert_eq!(Error::from(source).kind(), expected);
        }
    }

    #[test]
    fn encodes_extended_m32c_forms_and_prefixes() {
        // Standalone indirect prefixes
        assert_eq!(encode("src-indirect", ""), Ok(vec![0x41]));
        assert_eq!(encode("dest-indirect", ""), Ok(vec![0x09]));
        assert_eq!(encode("src-dest-indirect", ""), Ok(vec![0x49]));

        // Register-list pushm / popm and parse_register error
        assert!(encode("pushm", "r0,r1,a0").is_ok());
        assert!(encode("popm", "r0,r1").is_ok());
        assert_eq!(
            encode("pushm", "invalid_reg")
                .err()
                .as_ref()
                .map(Error::kind),
            Some(ErrorKind::UnsupportedForm)
        );

        // Bit instructions (direct and indirect)
        assert!(encode("bset", "3,0x10[sb]").is_ok());
        let indirect_bit = encode("bset", "3,[0x100]");
        assert!(
            indirect_bit
                .as_ref()
                .is_ok_and(|b| b.first() == Some(&0x09))
        );

        // Format suffix stripping fallback (`:g` / `:q` stripped when backend accepts bare form)
        assert_eq!(encode("nop:g", ""), Ok(vec![0xde]));

        // Branch operand index: adjnz/sbjnz, jmp.*, jsr.*, j<cc>
        assert!(encode("adjnz.b", "#1,r0l,4").is_ok());
        assert!(encode("jmp.s", "4").is_ok());
        assert!(encode("jmp.b", "4").is_ok());
        assert!(encode("jmp.w", "0x100").is_ok());
        assert!(encode("jmp.a", "0x1000").is_ok());
        assert!(encode("jmpi.w", "r0").is_ok());
        assert!(encode("jmpi.a", "0x100[a0]").is_ok());
        assert!(encode("jsr.w", "0x100").is_ok());
        assert!(encode("jsr.a", "0x1000").is_ok());
        assert!(encode("jsri.w", "r0").is_ok());
        assert!(encode("jsri.a", "0x100[a0]").is_ok());
        assert!(encode("jsri.a", "0x100[sb]").is_ok());
        assert!(encode("jsri.a", "0x100").is_ok());
        assert!(encode("jeq", "4").is_ok());

        // jmps / jsrs, btst:s, div/divu immediate
        assert_eq!(encode("jmps", "#0x10"), Ok(vec![0xdc, 0x10]));
        assert_eq!(encode("jsrs", "#0x20"), Ok(vec![0xdd, 0x20]));
        assert_eq!(encode("btst:s", "3,0x10"), Ok(vec![0x3b, 0x83, 0x00]));
        assert_eq!(encode("div.b", "#5"), Ok(vec![0xb0, 0x43, 0x05]));
        assert_eq!(encode("div.w", "#0x1234"), Ok(vec![0xb0, 0x53, 0x34, 0x12]));
        assert_eq!(encode("divu.b", "#5"), Ok(vec![0xb0, 0x03, 0x05]));
        assert_eq!(
            encode("divu.w", "#0x1234"),
            Ok(vec![0xb0, 0x13, 0x34, 0x12])
        );

        // and.w:s / cmp.w:s with r0, sb, fb, and non-indirect
        assert_eq!(encode("and.w:s", "#1,r0"), Ok(vec![0x4d, 0x01, 0x00]));
        assert_eq!(
            encode("cmp.w:s", "#1,0x10[sb]"),
            Ok(vec![0x67, 0x10, 0x01, 0x00])
        );
        assert_eq!(
            encode("cmp.w:s", "#1,0x10[fb]"),
            Ok(vec![0x77, 0x10, 0x01, 0x00])
        );

        // pusha / mova register-indirect and fallthrough
        assert_eq!(encode("pusha", "[a0]"), Ok(vec![0xb0, 0x01]));
        assert!(encode("pusha", "0x10[a0]").is_ok());
        assert_eq!(encode("mova", "[a0],r2r0"), Ok(vec![0xd1, 0x18]));
        assert_eq!(encode("mova", "[a0],r3r1"), Ok(vec![0xd1, 0x19]));
        assert_eq!(encode("mova", "[a1],a0"), Ok(vec![0xd1, 0x5a]));
        assert_eq!(encode("mova", "[a1],a1"), Ok(vec![0xd1, 0x5b]));
        assert!(encode("mova", "0x10[a0],a0").is_ok());

        // mul.w / mulu.w immediate with non-indirect dest
        assert_eq!(encode("mul.w", "#1,r0"), Ok(vec![0x89, 0x9f, 0x01, 0x00]));
        assert_eq!(encode("mulu.w", "#1,r0"), Ok(vec![0x89, 0x8f, 0x01, 0x00]));

        // sha.l / shl.l R1H, R3R1
        assert_eq!(encode("sha.l", "r1h,r3r1"), Ok(vec![0xc8, 0xd1]));
        assert_eq!(encode("shl.l", "r1h,r3r1"), Ok(vec![0xc8, 0xc1]));

        // GasAddress register codes and 8-bit displacements
        assert_eq!(encode("not.b", "r0h"), Ok(vec![0xa8, 0x1e]));
        assert_eq!(encode("not.b", "r1h"), Ok(vec![0xa8, 0x5e]));
        assert_eq!(encode("not.w", "r2"), Ok(vec![0xa9, 0x1e]));
        assert_eq!(encode("not.w", "r3"), Ok(vec![0xa9, 0x5e]));
        assert_eq!(encode("not.w", "a0"), Ok(vec![0xa1, 0x9e]));
        assert_eq!(encode("not.w", "a1"), Ok(vec![0xa1, 0xde]));
        assert_eq!(encode("not.w", "0x10[a0]"), Ok(vec![0xa3, 0x1e, 0x10]));
        assert_eq!(encode("not.w", "0x10[sb]"), Ok(vec![0xa3, 0x9e, 0x10]));
        assert_eq!(encode("not.w", "0x10[fb]"), Ok(vec![0xa3, 0xde, 0x10]));

        // MOVDir (movll, movlh, movhl, movhh) with both dst=r0l and src=r0l
        assert!(encode("movll", "r0l,0x10[a0]").is_ok());
        assert!(encode("movlh", "0x10[a0],r0l").is_ok());
        assert!(encode("movhl", "r0l,0x10[a0]").is_ok());
        assert!(encode("movhh", "0x10[a0],r0l").is_ok());

        // Control/flag register in try_parse_register
        assert!(encode("fset", "c").is_ok());
    }

    #[test]
    fn covers_remaining_m32c_branch_edges() {
        assert!(encode("bset", "3").is_err());
        assert!(encode("jmps", "").is_err());
        assert!(encode("btst:s", "3").is_err());
        assert_eq!(
            encode("btst:s", "3,0x2000"),
            Err(Error::new(ErrorKind::Backend))
        );
        assert!(encode("div.b", "").is_err());
        assert!(encode("div.b", "r0l").is_ok());
        assert!(encode("not.b", "").is_err());
        assert!(encode("and.w:s", "#1").is_err());
        assert!(encode("and.w:s", "r1,r0").is_err());
        assert!(encode("pusha", "").is_err());
        assert!(encode("mova", "[a0]").is_err());
        assert!(encode("mul.w", "r0").is_err());
        assert!(encode("sha.l", "r1h").is_err());
        assert!(encode("sha.l", "#1,r2r0").is_ok());
        assert!(encode("sha.l", "r1h,r2r0").is_ok());
        assert_eq!(
            encode("not.w", "0[a0"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert!(encode("adjnz.b", "#1,r0l").is_err());
        assert!(encode("not.w", "[0[a0]]").is_ok());
        assert_eq!(
            encode("add.w:g", "0[a0,r0"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert!(encode("jsri.a", "[a0]").is_ok());
        assert_eq!(
            parse_integer("++1"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
        assert_eq!(
            parse_integer("0x80000000000000000000000000000000"),
            Err(Error::new(ErrorKind::UnsupportedForm))
        );
    }
}

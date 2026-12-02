//! The byte-identical x86-64 instruction encoder.
//!
//! [`encode`] takes a mnemonic (with an optional AT&T size suffix) and the raw operand text,
//! parses the operands, and emits exactly the bytes GNU `as` 2.47 produces for the covered
//! core instruction set. See the crate-level documentation for the precise list of covered
//! mnemonics and forms.

use crate::error::{Error, ErrorKind, Result};
use crate::operand::{Mem, Operand, parse};
use crate::reg::{RegClass, Register};
use crate::reloc::{Encoded, RelocKind, RelocReq};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use stratum_gas_expr::{
    BinaryOp as GasBinaryOp, Expr, contains_location as contains_dot, eval, eval_dot_relative,
};

/// Encodes a single x86-64 instruction into its machine-code bytes.
///
/// `mnemonic` is the instruction mnemonic, optionally carrying an AT&T operand-size suffix
/// (`b`/`w`/`l`/`q`). `operands` is the raw AT&T operand text in source order (source, dest);
/// it may be empty for instructions that take no operands.
///
/// The returned bytes are identical to those emitted by GNU `as` 2.47 for every covered form.
/// Symbolic branch targets, immediate values, and memory references encode with zero-valued
/// relocation fields, matching the `.text` bytes GAS emits before relocations are applied.
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic is unknown, the operand text is malformed, an operand
/// names an unknown register, the operand size is ambiguous or contradictory, an immediate is
/// out of range, or the operand combination is outside the covered core.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let (base, suffix) = split_mnemonic(mnemonic)?;
    let ops = parse(operands)?;
    let bytes = base.encode(suffix, &ops)?;
    // Relocation modifiers constrain the instruction form as well as the object relocation.
    // Validate them even for callers interested only in the bytes so an invalid modifier can
    // never be silently encoded as an ordinary zero displacement.
    let _ = collect_relocs(base, suffix, &ops, bytes.len(), &bytes)?;
    Ok(bytes)
}

/// Encodes a single x86-64 instruction, reporting any relocations its symbolic operands need.
///
/// Behaves exactly like [`encode`] for the instruction bytes, and additionally returns the
/// relocation requests for symbolic branch targets (`call`/`jmp sym` &rarr; `R_X86_64_PLT32`),
/// immediates (`$sym` &rarr; the width-appropriate absolute relocation), ordinary RIP-relative
/// or displacement-only symbol references, and the supported GOT/TLS relocation modifiers.
/// Each request's `offset` is relative to the start of the returned bytes.
///
/// # Errors
///
/// Returns an [`Error`] under exactly the same conditions as [`encode`].
pub fn encode_with_relocs(mnemonic: &str, operands: &str) -> Result<Encoded> {
    encode_with_symbols(mnemonic, operands, &no_symbols)
}

/// Encodes operands using the absolute symbol values applicable at this instruction.
///
/// # Errors
/// Returns the same encoding and relocation errors as [`encode_with_relocs`].
pub fn encode_with_symbols(
    mnemonic: &str,
    operands: &str,
    resolve: &dyn Fn(&str) -> Option<i128>,
) -> Result<Encoded> {
    let (base, suffix) = split_mnemonic(mnemonic)?;
    let ops = crate::operand::parse_with_symbols(operands, resolve)?;
    let bytes = base.encode(suffix, &ops)?;
    let relocations = collect_relocs(base, suffix, &ops, bytes.len(), &bytes)?;
    Ok(Encoded { bytes, relocations })
}

/// Extracts the symbol name and constant offset from a symbolic branch/displacement expression.
///
/// Returns `None` when the expression has no symbol (a pure constant), which leaves the field
/// resolved at assembly time with no relocation.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SymbolRef {
    symbol: String,
    addend: i64,
    modifier: Option<String>,
}

fn symbol_ref(expr: &Expr) -> Result<Option<SymbolRef>> {
    match expr {
        Expr::Symbol { name, .. } => Ok(Some(SymbolRef {
            symbol: name.clone(),
            addend: 0,
            modifier: None,
        })),
        Expr::Reloc { modifier, expr, .. } => {
            let Some(mut reference) = symbol_ref(expr)? else {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            };
            if reference.modifier.is_some() {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            reference.modifier = Some(modifier.clone());
            Ok(Some(reference))
        }
        Expr::Binary {
            op: GasBinaryOp::Add,
            lhs,
            rhs,
        } => {
            let left = symbol_plus_const(lhs, rhs, 1)?;
            if left.is_some() {
                Ok(left)
            } else {
                symbol_plus_const(rhs, lhs, 1)
            }
        }
        Expr::Binary {
            op: GasBinaryOp::Sub,
            lhs,
            rhs,
        } => symbol_plus_const(lhs, rhs, -1),
        _ => Ok(None),
    }
}

fn symbol_plus_const(symbol: &Expr, constant: &Expr, sign: i64) -> Result<Option<SymbolRef>> {
    let Some(mut reference) = symbol_ref(symbol)? else {
        return Ok(None);
    };
    let Some(value) = eval(constant, &no_symbols) else {
        return Ok(None);
    };
    let narrowed = i64::try_from(value).map_err(|_| Error::new(ErrorKind::ImmediateOutOfRange))?;
    reference.addend = reference.addend.wrapping_add(sign.wrapping_mul(narrowed));
    Ok(Some(reference))
}

/// Reports `RelocReq`s for the symbolic operands of an already-encoded instruction.
fn collect_relocs(
    base: Mnemonic,
    suffix: Option<Width>,
    ops: &[Operand],
    len: usize,
    bytes: &[u8],
) -> Result<Vec<RelocReq>> {
    let mut relocations = Vec::new();
    let trailing_immediate = collect_immediate_reloc(base, suffix, ops, len, &mut relocations)?;
    for (operand_index, operand) in ops.iter().enumerate() {
        let (expr, rip_relative) = match operand {
            Operand::Memory(mem) => {
                let Some(expr) = mem.disp() else {
                    continue;
                };
                let rip_relative = mem
                    .base()
                    .is_some_and(|reg| matches!(reg.class(), RegClass::Ip));
                (expr, rip_relative)
            }
            Operand::Target(expr) => {
                if matches!(base, Mnemonic::Call | Mnemonic::Jmp | Mnemonic::Jcc(_)) {
                    return collect_branch_reloc(base, expr);
                }
                (expr, false)
            }
            _ => continue,
        };
        let Some(reference) = symbol_ref(expr)? else {
            if requires_assembly_context(expr) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            // A resolved numeric displacement may use either an 8- or 32-bit field. It needs no
            // relocation, so do not apply the fixed four-byte relocation-field accounting below.
            continue;
        };
        let field_offset = len
            .checked_sub(trailing_immediate)
            .and_then(|end| end.checked_sub(4))
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        if !rip_relative {
            if reference.modifier.as_deref().is_some() {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            relocations.push(RelocReq {
                offset: field_offset,
                kind: RelocKind::Abs32S,
                symbol: reference.symbol,
                addend: reference.addend,
            });
            continue;
        }
        let kind = instruction_reloc_kind(
            base,
            ops,
            operand_index,
            bytes,
            reference.modifier.as_deref(),
        )?;
        let pc_bias = i64::try_from(4 + trailing_immediate).unwrap_or(4);
        relocations.push(RelocReq {
            offset: field_offset,
            kind,
            symbol: reference.symbol,
            addend: reference.addend.wrapping_sub(pc_bias),
        });
    }
    relocations.sort_by_key(|relocation| relocation.offset);
    Ok(relocations)
}

fn collect_branch_reloc(base: Mnemonic, expr: &Expr) -> Result<Vec<RelocReq>> {
    if let Some(reference) = symbol_ref(expr)? {
        if reference
            .modifier
            .as_deref()
            .is_some_and(|modifier| !modifier.eq_ignore_ascii_case("plt"))
        {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        let field_offset = if matches!(base, Mnemonic::Jcc(_)) {
            2
        } else {
            1
        };
        let kind = if reference.modifier.is_some() || reference.addend == 0 {
            RelocKind::Plt32
        } else {
            RelocKind::Pc32
        };
        return Ok(vec![RelocReq {
            offset: field_offset,
            kind,
            symbol: reference.symbol,
            addend: reference.addend.wrapping_sub(4),
        }]);
    }
    if !contains_dot(expr)
        && let Some(target) = eval(expr, &no_symbols)
    {
        if !in_range(target, -(1i128 << 63), (1i128 << 64) - 1) {
            return Err(Error::new(ErrorKind::ImmediateOutOfRange));
        }
        let target = i64::try_from(signed_at_width(target, Width::W64))
            .ok()
            .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?;
        return Ok(vec![RelocReq {
            offset: if matches!(base, Mnemonic::Jcc(_)) {
                2
            } else {
                1
            },
            kind: RelocKind::Pc32,
            symbol: String::new(),
            addend: target.wrapping_sub(4),
        }]);
    }
    if contains_symbol_or_modifier(expr) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(Vec::new())
}

fn collect_immediate_reloc(
    base: Mnemonic,
    suffix: Option<Width>,
    ops: &[Operand],
    len: usize,
    relocations: &mut Vec<RelocReq>,
) -> Result<usize> {
    let Some(expr) = relocatable_immediate(base, ops) else {
        return Ok(0);
    };
    let field_width = encoded_immediate_width(base, suffix, ops, expr)?;
    let Some(reference) = symbol_ref(expr)? else {
        if requires_assembly_context(expr) {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return Ok(field_width);
    };
    if reference.modifier.is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let kind = immediate_reloc_kind(base, suffix, ops)?;
    relocations.push(RelocReq {
        offset: len
            .checked_sub(field_width)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?,
        kind,
        symbol: reference.symbol,
        addend: reference.addend,
    });
    Ok(field_width)
}

fn relocatable_immediate(base: Mnemonic, ops: &[Operand]) -> Option<&Expr> {
    match (base, ops) {
        (Mnemonic::Mov | Mnemonic::Movabs, [Operand::Immediate(expr), Operand::Register(_)])
        | (
            Mnemonic::Mov,
            [
                Operand::Immediate(expr),
                Operand::Memory(_) | Operand::Target(_),
            ],
        )
        | (Mnemonic::Push, [Operand::Immediate(expr)])
        | (
            Mnemonic::Add
            | Mnemonic::Adc
            | Mnemonic::Or
            | Mnemonic::And
            | Mnemonic::Sub
            | Mnemonic::Sbb
            | Mnemonic::Xor
            | Mnemonic::Cmp
            | Mnemonic::Test,
            [
                Operand::Immediate(expr),
                Operand::Register(_) | Operand::Memory(_),
            ],
        )
        | (
            Mnemonic::Imul,
            [
                Operand::Immediate(expr),
                Operand::Register(_) | Operand::Memory(_),
                Operand::Register(_),
            ],
        ) => Some(expr),
        _ => None,
    }
}

fn immediate_reloc_kind(
    base: Mnemonic,
    suffix: Option<Width>,
    ops: &[Operand],
) -> Result<RelocKind> {
    if base == Mnemonic::Movabs {
        return Ok(RelocKind::Abs64);
    }
    let width = immediate_operand_width(base, suffix, ops)?;
    Ok(match width {
        Width::W8 => RelocKind::Abs8,
        Width::W16 => RelocKind::Abs16,
        Width::W32 => RelocKind::Abs32,
        Width::W64 => RelocKind::Abs32S,
    })
}

fn encoded_immediate_width(
    base: Mnemonic,
    suffix: Option<Width>,
    ops: &[Operand],
    expr: &Expr,
) -> Result<usize> {
    if base == Mnemonic::Movabs {
        return Ok(8);
    }
    let width = immediate_operand_width(base, suffix, ops)?;
    if matches!(
        base,
        Mnemonic::Push
            | Mnemonic::Add
            | Mnemonic::Adc
            | Mnemonic::Or
            | Mnemonic::And
            | Mnemonic::Sub
            | Mnemonic::Sbb
            | Mnemonic::Xor
            | Mnemonic::Cmp
            | Mnemonic::Imul
    ) && !matches!(width, Width::W8)
        && eval(expr, &no_symbols).is_some_and(|value| fits_i8(signed_at_width(value, width)))
    {
        return Ok(1);
    }
    Ok(width.imm_len())
}

fn immediate_operand_width(
    base: Mnemonic,
    suffix: Option<Width>,
    ops: &[Operand],
) -> Result<Width> {
    if base == Mnemonic::Push {
        return Ok(suffix.unwrap_or(Width::W64));
    }
    resolve_size(suffix, ops)
}

fn contains_symbol_or_modifier(expr: &Expr) -> bool {
    match expr {
        Expr::Symbol { .. } | Expr::Reloc { .. } => true,
        Expr::Unary { expr, .. } => contains_symbol_or_modifier(expr),
        Expr::Binary { lhs, rhs, .. } => {
            contains_symbol_or_modifier(lhs) || contains_symbol_or_modifier(rhs)
        }
        Expr::Integer(_) | Expr::BigInteger(_) | Expr::Dot(_) => false,
    }
}

/// Returns the constant offset in an expression of the form `.` plus or minus constants.
///
/// This restricted form is independent of the instruction's section offset, so the standalone
/// encoder can turn it into an x86 next-IP-relative displacement. Other uses of `.` need layout
/// context and are rejected instead of being mistaken for an unresolved symbol with value zero.
fn dot_relative_offset(expr: &Expr) -> Option<i128> {
    eval_dot_relative(expr, &no_symbols)
}

fn requires_assembly_context(expr: &Expr) -> bool {
    match expr {
        Expr::Integer(_) | Expr::BigInteger(_) => false,
        Expr::Symbol { .. } | Expr::Dot(_) | Expr::Reloc { .. } => true,
        Expr::Unary { expr, .. } => requires_assembly_context(expr),
        Expr::Binary { lhs, rhs, .. } => {
            requires_assembly_context(lhs) || requires_assembly_context(rhs)
        }
    }
}

fn instruction_reloc_kind(
    base: Mnemonic,
    ops: &[Operand],
    operand_index: usize,
    bytes: &[u8],
    modifier: Option<&str>,
) -> Result<RelocKind> {
    let Some(modifier) = modifier else {
        return Ok(RelocKind::Pc32);
    };
    if modifier.eq_ignore_ascii_case("gotpcrel") {
        let relaxable = match base {
            Mnemonic::Mov
            | Mnemonic::Add
            | Mnemonic::Adc
            | Mnemonic::Or
            | Mnemonic::And
            | Mnemonic::Sub
            | Mnemonic::Sbb
            | Mnemonic::Xor
            | Mnemonic::Cmp => operand_index == 0,
            Mnemonic::Test | Mnemonic::Push => true,
            _ => false,
        };
        return Ok(if relaxable {
            if has_rex_prefix(bytes) {
                RelocKind::RexGotPcRelX
            } else {
                RelocKind::GotPcRelX
            }
        } else {
            RelocKind::GotPcRel
        });
    }
    if modifier.eq_ignore_ascii_case("tlsgd") {
        require_tls_lea(base, ops)?;
        return Ok(RelocKind::TlsGd);
    }
    if modifier.eq_ignore_ascii_case("tlsld") {
        require_tls_lea(base, ops)?;
        return Ok(RelocKind::TlsLd);
    }
    if modifier.eq_ignore_ascii_case("gottpoff") {
        let valid_opcode = matches!(base, Mnemonic::Mov | Mnemonic::Add);
        let valid_operands = operand_index == 0
            && matches!(
                ops,
                [Operand::Memory(_), Operand::Register(register)] if register.width() == 64
            );
        if !valid_opcode || !valid_operands {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return Ok(RelocKind::GotTpOff);
    }
    Err(Error::new(ErrorKind::UnsupportedForm))
}

fn require_tls_lea(base: Mnemonic, ops: &[Operand]) -> Result<()> {
    if base == Mnemonic::Lea
        && matches!(
            ops,
            [Operand::Memory(_), Operand::Register(register)] if register.name() == "rdi"
        )
    {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn has_rex_prefix(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .copied()
        .find(|byte| !matches!(byte, 0x66 | 0xf2 | 0xf3))
        .is_some_and(|byte| (0x40..=0x4f).contains(&byte))
}

/// The operand size of an instruction, in the four x86 general-purpose widths.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Width {
    W8,
    W16,
    W32,
    W64,
}

impl Width {
    fn from_bits(bits: u16) -> Option<Self> {
        match bits {
            8 => Some(Self::W8),
            16 => Some(Self::W16),
            32 => Some(Self::W32),
            64 => Some(Self::W64),
            _ => None,
        }
    }

    fn rex_w(self) -> bool {
        matches!(self, Self::W64)
    }

    fn needs_op16(self) -> bool {
        matches!(self, Self::W16)
    }

    /// The number of immediate bytes used by "full-width" immediates: 64-bit operands take a
    /// sign-extended 32-bit immediate, so this returns 4 for both [`Width::W32`] and
    /// [`Width::W64`].
    fn imm_len(self) -> usize {
        match self {
            Self::W8 => 1,
            Self::W16 => 2,
            Self::W32 | Self::W64 => 4,
        }
    }
}

/// The base mnemonics this encoder covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mnemonic {
    Fixed(&'static [u8]),
    Nop,
    Ret,
    Leave,
    Push,
    Pop,
    Mov,
    Movabs,
    Movx {
        sign_extend: bool,
        src: Width,
        dst: Width,
    },
    Movsxd,
    Lea,
    Inc,
    Dec,
    Not,
    Neg,
    Mul,
    Imul,
    Div,
    Idiv,
    Call,
    Jmp,
    Jcc(u8),
    Setcc(u8),
    Cmovcc(u8),
    Test,
    Xchg,
    Xadd,
    Cmpxchg,
    Add,
    Adc,
    Or,
    And,
    Sub,
    Sbb,
    Xor,
    Cmp,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    Rcl,
    Rcr,
    Bswap,
    Bsf,
    Bsr,
    Popcnt,
    Lzcnt,
    Tzcnt,
    BitTest {
        reg_opcode: u8,
        imm_digit: u8,
    },
    Int,
    Sse(SseOp),
    Avx(AvxOp),
}

const FIXED_INSNS: &[(&str, &[u8])] = &[
    ("syscall", &[0x0f, 0x05]),
    ("sysret", &[0x0f, 0x07]),
    ("sysretq", &[0x48, 0x0f, 0x07]),
    ("int3", &[0xcc]),
    ("ud2", &[0x0f, 0x0b]),
    ("hlt", &[0xf4]),
    ("cpuid", &[0x0f, 0xa2]),
    ("rdtsc", &[0x0f, 0x31]),
    ("rdtscp", &[0x0f, 0x01, 0xf9]),
    ("pause", &[0xf3, 0x90]),
    ("mfence", &[0x0f, 0xae, 0xf0]),
    ("lfence", &[0x0f, 0xae, 0xe8]),
    ("sfence", &[0x0f, 0xae, 0xf8]),
    ("endbr64", &[0xf3, 0x0f, 0x1e, 0xfa]),
    ("endbr32", &[0xf3, 0x0f, 0x1e, 0xfb]),
    ("clc", &[0xf8]),
    ("stc", &[0xf9]),
    ("cmc", &[0xf5]),
    ("cld", &[0xfc]),
    ("std", &[0xfd]),
    ("cbw", &[0x66, 0x98]),
    ("cbtw", &[0x66, 0x98]),
    ("cwde", &[0x98]),
    ("cwtl", &[0x98]),
    ("cdqe", &[0x48, 0x98]),
    ("cltq", &[0x48, 0x98]),
    ("cwd", &[0x66, 0x99]),
    ("cwtd", &[0x66, 0x99]),
    ("cdq", &[0x99]),
    ("cltd", &[0x99]),
    ("cqo", &[0x48, 0x99]),
    ("cqto", &[0x48, 0x99]),
    ("pushf", &[0x9c]),
    ("pushfq", &[0x9c]),
    ("pushfw", &[0x66, 0x9c]),
    ("popf", &[0x9d]),
    ("popfq", &[0x9d]),
    ("popfw", &[0x66, 0x9d]),
    ("vzeroupper", &[0xc5, 0xf8, 0x77]),
    ("vzeroall", &[0xc5, 0xfc, 0x77]),
    ("movsb", &[0xa4]),
    ("movsw", &[0x66, 0xa5]),
    ("movsl", &[0xa5]),
    ("movsq", &[0x48, 0xa5]),
    ("stosb", &[0xaa]),
    ("stosw", &[0x66, 0xab]),
    ("stosl", &[0xab]),
    ("stosq", &[0x48, 0xab]),
    ("lodsb", &[0xac]),
    ("lodsw", &[0x66, 0xad]),
    ("lodsl", &[0xad]),
    ("lodsq", &[0x48, 0xad]),
    ("scasb", &[0xae]),
    ("scasw", &[0x66, 0xaf]),
    ("scasl", &[0xaf]),
    ("scasq", &[0x48, 0xaf]),
    ("cmpsb", &[0xa6]),
    ("cmpsw", &[0x66, 0xa7]),
    ("cmpsl", &[0xa7]),
    ("cmpsq", &[0x48, 0xa7]),
];

fn condition_code(suffix: &str) -> Option<u8> {
    Some(match suffix {
        "o" => 0x0,
        "no" => 0x1,
        "b" | "c" | "nae" => 0x2,
        "ae" | "nb" | "nc" => 0x3,
        "e" | "z" => 0x4,
        "ne" | "nz" => 0x5,
        "be" | "na" => 0x6,
        "a" | "nbe" => 0x7,
        "s" => 0x8,
        "ns" => 0x9,
        "p" | "pe" => 0xa,
        "np" | "po" => 0xb,
        "l" | "nge" => 0xc,
        "ge" | "nl" => 0xd,
        "le" | "ng" => 0xe,
        "g" | "nle" => 0xf,
        _ => return None,
    })
}

impl Mnemonic {
    fn from_movx(name: &str) -> Option<Self> {
        let (sign_extend, src, dst) = match name {
            "movzbw" => (false, Width::W8, Width::W16),
            "movzbl" => (false, Width::W8, Width::W32),
            "movzbq" => (false, Width::W8, Width::W64),
            "movzwl" => (false, Width::W16, Width::W32),
            "movzwq" => (false, Width::W16, Width::W64),
            "movsbw" => (true, Width::W8, Width::W16),
            "movsbl" => (true, Width::W8, Width::W32),
            "movsbq" => (true, Width::W8, Width::W64),
            "movswl" => (true, Width::W16, Width::W32),
            "movswq" => (true, Width::W16, Width::W64),
            _ => return None,
        };
        Some(Self::Movx {
            sign_extend,
            src,
            dst,
        })
    }

    fn from_base(name: &str) -> Option<Self> {
        if let Some((_, bytes)) = FIXED_INSNS.iter().find(|(entry, _)| *entry == name) {
            return Some(Self::Fixed(bytes));
        }
        if let Some(movx) = Self::from_movx(name) {
            return Some(movx);
        }
        if let Some(cond) = name.strip_prefix("set").and_then(condition_code) {
            return Some(Self::Setcc(0x90 | cond));
        }
        if let Some(cond) = name.strip_prefix("cmov").and_then(condition_code) {
            return Some(Self::Cmovcc(0x40 | cond));
        }
        if let Some(cond) = name.strip_prefix('j').and_then(condition_code) {
            return Some(Self::Jcc(0x80 | cond));
        }
        let mnemonic = match name {
            "nop" => Self::Nop,
            "ret" => Self::Ret,
            "leave" => Self::Leave,
            "push" => Self::Push,
            "pop" => Self::Pop,
            "mov" => Self::Mov,
            "movabs" => Self::Movabs,
            "movslq" | "movsxd" => Self::Movsxd,
            "lea" => Self::Lea,
            "inc" => Self::Inc,
            "dec" => Self::Dec,
            "not" => Self::Not,
            "neg" => Self::Neg,
            "mul" => Self::Mul,
            "imul" => Self::Imul,
            "div" => Self::Div,
            "idiv" => Self::Idiv,
            "call" => Self::Call,
            "jmp" => Self::Jmp,
            "test" => Self::Test,
            "xchg" => Self::Xchg,
            "xadd" => Self::Xadd,
            "cmpxchg" => Self::Cmpxchg,
            "add" => Self::Add,
            "adc" => Self::Adc,
            "or" => Self::Or,
            "and" => Self::And,
            "sub" => Self::Sub,
            "sbb" => Self::Sbb,
            "xor" => Self::Xor,
            "cmp" => Self::Cmp,
            "shl" | "sal" => Self::Shl,
            "shr" => Self::Shr,
            "sar" => Self::Sar,
            "rol" => Self::Rol,
            "ror" => Self::Ror,
            "rcl" => Self::Rcl,
            "rcr" => Self::Rcr,
            "bswap" => Self::Bswap,
            "bsf" => Self::Bsf,
            "bsr" => Self::Bsr,
            "popcnt" => Self::Popcnt,
            "lzcnt" => Self::Lzcnt,
            "tzcnt" => Self::Tzcnt,
            "bt" => Self::BitTest {
                reg_opcode: 0xa3,
                imm_digit: 4,
            },
            "bts" => Self::BitTest {
                reg_opcode: 0xab,
                imm_digit: 5,
            },
            "btr" => Self::BitTest {
                reg_opcode: 0xb3,
                imm_digit: 6,
            },
            "btc" => Self::BitTest {
                reg_opcode: 0xbb,
                imm_digit: 7,
            },
            "int" => Self::Int,
            _ if let Some(op) = SseOp::from_name(name) => Self::Sse(op),
            _ if let Some(op) = AvxOp::from_name(name) => Self::Avx(op),
            _ => return None,
        };
        Some(mnemonic)
    }

    fn allows_suffix(self) -> bool {
        !matches!(
            self,
            Self::Fixed(_)
                | Self::Nop
                | Self::Leave
                | Self::Call
                | Self::Jmp
                | Self::Jcc(_)
                | Self::Setcc(_)
                | Self::Movx { .. }
                | Self::Movsxd
                | Self::Int
                | Self::Sse(_)
                | Self::Avx(_)
        )
    }

    fn alu_ops(self) -> Option<AluOps> {
        let ops = match self {
            Self::Add => AluOps::new(0x00, 0x04, 0),
            Self::Or => AluOps::new(0x08, 0x0c, 1),
            Self::Adc => AluOps::new(0x10, 0x14, 2),
            Self::Sbb => AluOps::new(0x18, 0x1c, 3),
            Self::And => AluOps::new(0x20, 0x24, 4),
            Self::Sub => AluOps::new(0x28, 0x2c, 5),
            Self::Xor => AluOps::new(0x30, 0x34, 6),
            Self::Cmp => AluOps::new(0x38, 0x3c, 7),
            _ => return None,
        };
        Some(ops)
    }

    fn encode(self, suffix: Option<Width>, ops: &[Operand]) -> Result<Vec<u8>> {
        match self {
            Self::Fixed(bytes) => fixed_operand(ops, bytes),
            Self::Nop => zero_operand(ops, 0x90),
            Self::Ret => encode_ret(suffix, ops),
            Self::Leave => zero_operand(ops, 0xc9),
            Self::Push => encode_push_pop(suffix, ops, 0x50),
            Self::Pop => encode_push_pop(suffix, ops, 0x58),
            Self::Inc => encode_inc_dec(suffix, ops, 0),
            Self::Dec => encode_inc_dec(suffix, ops, 1),
            Self::Not => encode_unary_f6(suffix, ops, 2),
            Self::Neg => encode_unary_f6(suffix, ops, 3),
            Self::Mul => encode_unary_f6(suffix, ops, 4),
            Self::Imul => encode_imul(suffix, ops),
            Self::Div => encode_unary_f6(suffix, ops, 6),
            Self::Idiv => encode_unary_f6(suffix, ops, 7),
            Self::Call => encode_branch(ops, 0xe8),
            Self::Jmp => encode_branch(ops, 0xe9),
            Self::Jcc(opcode) => encode_jcc(ops, opcode),
            Self::Setcc(opcode) => encode_setcc(ops, opcode),
            Self::Cmovcc(opcode) => encode_0f_rm_r(suffix, ops, None, opcode),
            Self::Lea => encode_lea(suffix, ops),
            Self::Mov => encode_mov(suffix, ops, false),
            Self::Movabs => encode_mov(suffix, ops, true),
            Self::Movx {
                sign_extend,
                src,
                dst,
            } => encode_movx(ops, sign_extend, src, dst),
            Self::Movsxd => encode_movsxd(ops),
            Self::Test => encode_test(suffix, ops),
            Self::Xchg => encode_xchg(suffix, ops),
            Self::Xadd => encode_0f_r_rm(suffix, ops, 0xc0, 0xc1),
            Self::Cmpxchg => encode_0f_r_rm(suffix, ops, 0xb0, 0xb1),
            Self::Add
            | Self::Adc
            | Self::Or
            | Self::And
            | Self::Sub
            | Self::Sbb
            | Self::Xor
            | Self::Cmp => {
                let alu = self
                    .alu_ops()
                    .ok_or(Error::new(ErrorKind::UnknownMnemonic))?;
                encode_alu(suffix, ops, alu)
            }
            Self::Shl => encode_shift(suffix, ops, 4),
            Self::Shr => encode_shift(suffix, ops, 5),
            Self::Sar => encode_shift(suffix, ops, 7),
            Self::Rol => encode_shift(suffix, ops, 0),
            Self::Ror => encode_shift(suffix, ops, 1),
            Self::Rcl => encode_shift(suffix, ops, 2),
            Self::Rcr => encode_shift(suffix, ops, 3),
            Self::Bswap => encode_bswap(suffix, ops),
            Self::Bsf => encode_0f_rm_r(suffix, ops, None, 0xbc),
            Self::Bsr => encode_0f_rm_r(suffix, ops, None, 0xbd),
            Self::Popcnt => encode_0f_rm_r(suffix, ops, Some(0xf3), 0xb8),
            Self::Lzcnt => encode_0f_rm_r(suffix, ops, Some(0xf3), 0xbd),
            Self::Tzcnt => encode_0f_rm_r(suffix, ops, Some(0xf3), 0xbc),
            Self::BitTest {
                reg_opcode,
                imm_digit,
            } => encode_bit_test(suffix, ops, reg_opcode, imm_digit),
            Self::Int => encode_int(ops),
            Self::Sse(op) => encode_sse(op, ops),
            Self::Avx(op) => encode_avx(op, ops),
        }
    }
}

fn encode_ret(suffix: Option<Width>, ops: &[Operand]) -> Result<Vec<u8>> {
    if !ops.is_empty() {
        return Err(Error::new(ErrorKind::OperandCount));
    }
    match suffix {
        None | Some(Width::W64) => Ok(vec![0xc3]),
        Some(Width::W16) => Ok(vec![0x66, 0xc3]),
        Some(Width::W8 | Width::W32) => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

/// A legacy SSE opcode descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SseOp {
    prefix: Option<u8>,
    opcode: u8,
    store_opcode: Option<u8>,
}

impl SseOp {
    const fn new(prefix: Option<u8>, opcode: u8, store_opcode: Option<u8>) -> Self {
        Self {
            prefix,
            opcode,
            store_opcode,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        let op = match name {
            "movaps" => Self::new(None, 0x28, Some(0x29)),
            "movups" => Self::new(None, 0x10, Some(0x11)),
            "movapd" => Self::new(Some(0x66), 0x28, Some(0x29)),
            "movupd" => Self::new(Some(0x66), 0x10, Some(0x11)),
            "addps" => Self::new(None, 0x58, None),
            "addpd" => Self::new(Some(0x66), 0x58, None),
            "addss" => Self::new(Some(0xf3), 0x58, None),
            "addsd" => Self::new(Some(0xf2), 0x58, None),
            "subps" => Self::new(None, 0x5c, None),
            "subpd" => Self::new(Some(0x66), 0x5c, None),
            "subss" => Self::new(Some(0xf3), 0x5c, None),
            "subsd" => Self::new(Some(0xf2), 0x5c, None),
            "mulps" => Self::new(None, 0x59, None),
            "mulpd" => Self::new(Some(0x66), 0x59, None),
            "mulss" => Self::new(Some(0xf3), 0x59, None),
            "mulsd" => Self::new(Some(0xf2), 0x59, None),
            "divps" => Self::new(None, 0x5e, None),
            "divpd" => Self::new(Some(0x66), 0x5e, None),
            "divss" => Self::new(Some(0xf3), 0x5e, None),
            "divsd" => Self::new(Some(0xf2), 0x5e, None),
            "sqrtps" => Self::new(None, 0x51, None),
            "sqrtpd" => Self::new(Some(0x66), 0x51, None),
            "sqrtss" => Self::new(Some(0xf3), 0x51, None),
            "sqrtsd" => Self::new(Some(0xf2), 0x51, None),
            "andps" => Self::new(None, 0x54, None),
            "andpd" => Self::new(Some(0x66), 0x54, None),
            "andnps" => Self::new(None, 0x55, None),
            "andnpd" => Self::new(Some(0x66), 0x55, None),
            "orps" => Self::new(None, 0x56, None),
            "orpd" => Self::new(Some(0x66), 0x56, None),
            "xorps" => Self::new(None, 0x57, None),
            "xorpd" => Self::new(Some(0x66), 0x57, None),
            "minps" => Self::new(None, 0x5d, None),
            "minpd" => Self::new(Some(0x66), 0x5d, None),
            "minss" => Self::new(Some(0xf3), 0x5d, None),
            "minsd" => Self::new(Some(0xf2), 0x5d, None),
            "maxps" => Self::new(None, 0x5f, None),
            "maxpd" => Self::new(Some(0x66), 0x5f, None),
            "maxss" => Self::new(Some(0xf3), 0x5f, None),
            "maxsd" => Self::new(Some(0xf2), 0x5f, None),
            "ucomiss" => Self::new(None, 0x2e, None),
            "ucomisd" => Self::new(Some(0x66), 0x2e, None),
            "comiss" => Self::new(None, 0x2f, None),
            "comisd" => Self::new(Some(0x66), 0x2f, None),
            "movss" => Self::new(Some(0xf3), 0x10, Some(0x11)),
            "movsd" => Self::new(Some(0xf2), 0x10, Some(0x11)),
            "movdqa" => Self::new(Some(0x66), 0x6f, Some(0x7f)),
            "movdqu" => Self::new(Some(0xf3), 0x6f, Some(0x7f)),
            "pxor" => Self::new(Some(0x66), 0xef, None),
            "por" => Self::new(Some(0x66), 0xeb, None),
            "pand" => Self::new(Some(0x66), 0xdb, None),
            "pandn" => Self::new(Some(0x66), 0xdf, None),
            "paddb" => Self::new(Some(0x66), 0xfc, None),
            "paddw" => Self::new(Some(0x66), 0xfd, None),
            "paddd" => Self::new(Some(0x66), 0xfe, None),
            "paddq" => Self::new(Some(0x66), 0xd4, None),
            "psubb" => Self::new(Some(0x66), 0xf8, None),
            "psubw" => Self::new(Some(0x66), 0xf9, None),
            "psubd" => Self::new(Some(0x66), 0xfa, None),
            "psubq" => Self::new(Some(0x66), 0xfb, None),
            _ => return None,
        };
        Some(op)
    }
}

/// A VEX-encoded AVX opcode descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AvxOp {
    pp: u8,
    opcode: u8,
    store_opcode: Option<u8>,
    arithmetic: bool,
    scalar: bool,
}

impl AvxOp {
    const fn new(
        pp: u8,
        opcode: u8,
        store_opcode: Option<u8>,
        arithmetic: bool,
        scalar: bool,
    ) -> Self {
        Self {
            pp,
            opcode,
            store_opcode,
            arithmetic,
            scalar,
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        let op = match name {
            "vmovaps" => Self::new(0, 0x28, Some(0x29), false, false),
            "vmovups" => Self::new(0, 0x10, Some(0x11), false, false),
            "vmovapd" => Self::new(1, 0x28, Some(0x29), false, false),
            "vmovupd" => Self::new(1, 0x10, Some(0x11), false, false),
            "vaddps" => Self::new(0, 0x58, None, true, false),
            "vaddpd" => Self::new(1, 0x58, None, true, false),
            "vaddss" => Self::new(2, 0x58, None, true, true),
            "vaddsd" => Self::new(3, 0x58, None, true, true),
            "vsubps" => Self::new(0, 0x5c, None, true, false),
            "vsubpd" => Self::new(1, 0x5c, None, true, false),
            "vsubss" => Self::new(2, 0x5c, None, true, true),
            "vsubsd" => Self::new(3, 0x5c, None, true, true),
            "vmulps" => Self::new(0, 0x59, None, true, false),
            "vmulpd" => Self::new(1, 0x59, None, true, false),
            "vmulss" => Self::new(2, 0x59, None, true, true),
            "vmulsd" => Self::new(3, 0x59, None, true, true),
            "vdivps" => Self::new(0, 0x5e, None, true, false),
            "vdivpd" => Self::new(1, 0x5e, None, true, false),
            "vdivss" => Self::new(2, 0x5e, None, true, true),
            "vdivsd" => Self::new(3, 0x5e, None, true, true),
            "vandps" => Self::new(0, 0x54, None, true, false),
            "vandpd" => Self::new(1, 0x54, None, true, false),
            "vandnps" => Self::new(0, 0x55, None, true, false),
            "vandnpd" => Self::new(1, 0x55, None, true, false),
            "vorps" => Self::new(0, 0x56, None, true, false),
            "vorpd" => Self::new(1, 0x56, None, true, false),
            "vxorps" => Self::new(0, 0x57, None, true, false),
            "vxorpd" => Self::new(1, 0x57, None, true, false),
            "vmovdqa" => Self::new(1, 0x6f, Some(0x7f), false, false),
            "vmovdqu" => Self::new(2, 0x6f, Some(0x7f), false, false),
            "vpxor" => Self::new(1, 0xef, None, true, false),
            "vpor" => Self::new(1, 0xeb, None, true, false),
            "vpand" => Self::new(1, 0xdb, None, true, false),
            "vpandn" => Self::new(1, 0xdf, None, true, false),
            "vpaddb" => Self::new(1, 0xfc, None, true, false),
            "vpaddw" => Self::new(1, 0xfd, None, true, false),
            "vpaddd" => Self::new(1, 0xfe, None, true, false),
            "vpaddq" => Self::new(1, 0xd4, None, true, false),
            "vpsubb" => Self::new(1, 0xf8, None, true, false),
            "vpsubw" => Self::new(1, 0xf9, None, true, false),
            "vpsubd" => Self::new(1, 0xfa, None, true, false),
            "vpsubq" => Self::new(1, 0xfb, None, true, false),
            _ => return None,
        };
        Some(op)
    }
}

/// The opcode family of an ALU instruction (`add`/`or`/`and`/`sub`/`xor`/`cmp`).
#[derive(Clone, Copy, Debug)]
struct AluOps {
    /// The `r/m8, r8` store-form opcode; the wider store form is this plus one.
    rm_r: u8,
    /// The `AL, imm8` accumulator opcode; the wider accumulator form is this plus one.
    acc: u8,
    /// The `ModRM` `/digit` extension used by the `80`/`81`/`83` immediate forms.
    digit: u8,
}

impl AluOps {
    const fn new(rm_r: u8, acc: u8, digit: u8) -> Self {
        Self { rm_r, acc, digit }
    }
}

fn split_mnemonic(mnemonic: &str) -> Result<(Mnemonic, Option<Width>)> {
    let lower = mnemonic.to_ascii_lowercase();
    if let Some(base) = Mnemonic::from_base(&lower) {
        return Ok((base, None));
    }
    let mut chars = lower.chars();
    if let Some(last) = chars.next_back()
        && let Some(width) = suffix_width(last)
        && let Some(base) = Mnemonic::from_base(chars.as_str())
        && base.allows_suffix()
    {
        return Ok((base, Some(width)));
    }
    Err(Error::new(ErrorKind::UnknownMnemonic))
}

fn suffix_width(suffix: char) -> Option<Width> {
    match suffix {
        'b' => Some(Width::W8),
        'w' => Some(Width::W16),
        'l' => Some(Width::W32),
        'q' => Some(Width::W64),
        _ => None,
    }
}

/// Resolves the operand size from an explicit suffix and the register operands.
fn resolve_size(suffix: Option<Width>, ops: &[Operand]) -> Result<Width> {
    let mut reg_width: Option<Width> = None;
    for operand in ops {
        if let Operand::Register(register) = operand {
            let width =
                Width::from_bits(register.width()).ok_or(Error::new(ErrorKind::MissingSize))?;
            match reg_width {
                Some(existing) if existing != width => {
                    return Err(Error::new(ErrorKind::SizeMismatch));
                }
                _ => reg_width = Some(width),
            }
        }
    }
    match (suffix, reg_width) {
        (Some(suffix_width), Some(reg)) if suffix_width != reg => {
            Err(Error::new(ErrorKind::SizeMismatch))
        }
        (Some(suffix_width), _) => Ok(suffix_width),
        (None, Some(reg)) => Ok(reg),
        (None, None) => Err(Error::new(ErrorKind::MissingSize)),
    }
}

fn no_symbols(_: &str) -> Option<i128> {
    None
}

/// Folds an immediate expression to a required constant value.
fn eval_const(expr: &Expr) -> Result<i128> {
    match eval(expr, &no_symbols) {
        Some(value) => Ok(value),
        None => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

/// Folds an immediate or accepts one simple `symbol +/- constant` reference for relocation.
fn eval_immediate(expr: &Expr) -> Result<Option<i128>> {
    if let Some(value) = eval(expr, &no_symbols) {
        return Ok(Some(value));
    }
    let Some(reference) = symbol_ref(expr)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if reference.modifier.is_some() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    Ok(None)
}

fn fits_i8(value: i128) -> bool {
    (-128..=127).contains(&value)
}

fn fits_i32(value: i128) -> bool {
    i128::from(i32::MIN) <= value && value <= i128::from(i32::MAX)
}

fn in_range(value: i128, lo: i128, hi: i128) -> bool {
    lo <= value && value <= hi
}

/// Validates that an immediate fits the natural signed-or-unsigned range of `width`, where a
/// 64-bit operand's immediate is the sign-extended 32-bit field.
fn check_imm_range(value: i128, width: Width) -> Result<()> {
    let ok = match width {
        Width::W8 => in_range(value, -128, 255),
        Width::W16 => in_range(value, -32768, 65535),
        Width::W32 => in_range(value, -(1 << 31), (1 << 32) - 1),
        Width::W64 => fits_i32(value),
    };
    if ok {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::ImmediateOutOfRange))
    }
}

fn push_imm(buf: &mut Vec<u8>, value: i128, bytes: usize) {
    for index in 0..bytes {
        let shift = 8u32.saturating_mul(u32::try_from(index).unwrap_or(0));
        let byte = u8::try_from((value >> shift) & 0xff).unwrap_or(0);
        buf.push(byte);
    }
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the four REX.WRXB bits plus a forced-prefix flag map one-to-one to the hardware encoding"
)]
fn compute_rex(w: bool, r: bool, x: bool, b: bool, forced: bool) -> Option<u8> {
    let mut byte = 0x40u8;
    if w {
        byte |= 0x08;
    }
    if r {
        byte |= 0x04;
    }
    if x {
        byte |= 0x02;
    }
    if b {
        byte |= 0x01;
    }
    if byte != 0x40 || forced {
        Some(byte)
    } else {
        None
    }
}

fn modrm(mod_bits: u8, reg: u8, rm: u8) -> u8 {
    (mod_bits << 6) | ((reg & 0x07) << 3) | (rm & 0x07)
}

fn fixed_operand(ops: &[Operand], bytes: &[u8]) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(bytes.to_vec())
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn zero_operand(ops: &[Operand], opcode: u8) -> Result<Vec<u8>> {
    if ops.is_empty() {
        Ok(vec![opcode])
    } else {
        Err(Error::new(ErrorKind::OperandCount))
    }
}

fn encode_int(ops: &[Operand]) -> Result<Vec<u8>> {
    let Operand::Immediate(expr) = expect_one(ops)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let value = eval_const(expr)?;
    if !in_range(value, 0, 255) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    Ok(vec![0xcd, u8::try_from(value).unwrap_or(0)])
}

fn encode_unary_f6(suffix: Option<Width>, ops: &[Operand], digit: u8) -> Result<Vec<u8>> {
    let target = expect_one(ops)?;
    let width = resolve_rm_size(suffix, target)?;
    let opcode = if matches!(width, Width::W8) {
        0xf6
    } else {
        0xf7
    };
    emit_digit_rm(width, digit, target, opcode)
}

fn encode_imul(suffix: Option<Width>, ops: &[Operand]) -> Result<Vec<u8>> {
    match ops {
        [_] => encode_unary_f6(suffix, ops, 5),
        [_, _] => encode_0f_rm_r(suffix, ops, None, 0xaf),
        [Operand::Immediate(imm), src, Operand::Register(dst)] => {
            if !dst.is_gpr() {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let width = resolve_size(suffix, &[src.clone(), Operand::Register(*dst)])?;
            if matches!(width, Width::W8) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let value = eval_immediate(imm)?;
            if let Some(value) = value {
                check_imm_range(value, width)?;
            }
            let signed = value.map(|value| signed_at_width(value, width));
            let short_imm = signed.is_some_and(fits_i8);
            let opcode = if short_imm { 0x6b } else { 0x69 };
            let mut buf = match src {
                Operand::Register(src_reg) => {
                    if !src_reg.is_gpr() {
                        return Err(Error::new(ErrorKind::UnsupportedForm));
                    }
                    let rex = compute_rex(
                        width.rex_w(),
                        dst.extended(),
                        false,
                        src_reg.extended(),
                        false,
                    );
                    assemble(
                        width.needs_op16(),
                        rex,
                        opcode,
                        &[modrm(0b11, dst.low3(), src_reg.low3())],
                    )
                }
                Operand::Memory(mem) => emit_mem_insn(width, None, opcode, *dst, mem, false)?,
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            let imm_len = if short_imm { 1 } else { width.imm_len() };
            push_imm(
                &mut buf,
                if short_imm {
                    signed.unwrap_or(0)
                } else {
                    value.unwrap_or(0)
                },
                imm_len,
            );
            Ok(buf)
        }
        [_, _, _] => Err(Error::new(ErrorKind::UnsupportedForm)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_setcc(ops: &[Operand], opcode: u8) -> Result<Vec<u8>> {
    match expect_one(ops)? {
        Operand::Register(reg) => {
            if !reg.is_gpr() || reg.width() != 8 {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let rex = compute_rex(false, false, false, reg.extended(), reg.needs_rex_byte());
            Ok(assemble_0f(
                None,
                rex,
                opcode,
                &[modrm(0b11, 0, reg.low3())],
            ))
        }
        Operand::Memory(mem) => {
            let encoded = encode_mem_modrm(0, mem)?;
            let rex = compute_rex(false, false, encoded.rex_x, encoded.rex_b, false);
            Ok(assemble_0f(None, rex, opcode, &encoded.bytes))
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn emit_0f_rm_r_inner(
    prefix: Option<u8>,
    width: Width,
    opcode: u8,
    src: &Operand,
    dst: Register,
) -> Result<Vec<u8>> {
    if !dst.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let mut buf = Vec::new();
    if let Some(byte) = prefix {
        buf.push(byte);
    } else if width.needs_op16() {
        buf.push(0x66);
    }
    if prefix.is_some() && width.needs_op16() {
        buf.push(0x66);
    }
    match src {
        Operand::Register(src_reg) => {
            if !src_reg.is_gpr() {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let rex = compute_rex(
                width.rex_w(),
                dst.extended(),
                false,
                src_reg.extended(),
                src_reg.needs_rex_byte() || dst.needs_rex_byte(),
            );
            if let Some(byte) = rex {
                buf.push(byte);
            }
            buf.push(0x0f);
            buf.push(opcode);
            buf.push(modrm(0b11, dst.low3(), src_reg.low3()));
            Ok(buf)
        }
        Operand::Memory(mem) => {
            let encoded = encode_mem_modrm(dst.low3(), mem)?;
            let rex = compute_rex(
                width.rex_w(),
                dst.extended(),
                encoded.rex_x,
                encoded.rex_b,
                dst.needs_rex_byte(),
            );
            if let Some(byte) = rex {
                buf.push(byte);
            }
            buf.push(0x0f);
            buf.push(opcode);
            buf.extend_from_slice(&encoded.bytes);
            Ok(buf)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_0f_rm_r(
    suffix: Option<Width>,
    ops: &[Operand],
    prefix: Option<u8>,
    opcode: u8,
) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    let Operand::Register(dst_reg) = dst else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let width = resolve_size(suffix, ops)?;
    if matches!(width, Width::W8) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    emit_0f_rm_r_inner(prefix, width, opcode, src, *dst_reg)
}

fn encode_0f_r_rm(
    suffix: Option<Width>,
    ops: &[Operand],
    opcode8: u8,
    opcode_wide: u8,
) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    let Operand::Register(src_reg) = src else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let width = resolve_size(suffix, ops)?;
    let opcode = if matches!(width, Width::W8) {
        opcode8
    } else {
        opcode_wide
    };
    emit_0f_rm_r_inner(None, width, opcode, dst, *src_reg)
}

fn encode_movx(ops: &[Operand], sign_extend: bool, src_w: Width, dst_w: Width) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    let Operand::Register(dst_reg) = dst else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !dst_reg.is_gpr() || Width::from_bits(dst_reg.width()) != Some(dst_w) {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    if let Operand::Register(src_reg) = src
        && (!src_reg.is_gpr() || Width::from_bits(src_reg.width()) != Some(src_w))
    {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    let opcode = match (sign_extend, src_w) {
        (false, Width::W8) => 0xb6,
        (false, Width::W16) => 0xb7,
        (true, Width::W8) => 0xbe,
        (true, Width::W16) => 0xbf,
        _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
    };
    emit_0f_rm_r_inner(None, dst_w, opcode, src, *dst_reg)
}

fn encode_movsxd(ops: &[Operand]) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    let Operand::Register(dst_reg) = dst else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !dst_reg.is_gpr() || dst_reg.width() != 64 {
        return Err(Error::new(ErrorKind::SizeMismatch));
    }
    match src {
        Operand::Register(src_reg) => {
            if !src_reg.is_gpr() || src_reg.width() != 32 {
                return Err(Error::new(ErrorKind::SizeMismatch));
            }
            let rex = compute_rex(true, dst_reg.extended(), false, src_reg.extended(), false);
            Ok(assemble(
                false,
                rex,
                0x63,
                &[modrm(0b11, dst_reg.low3(), src_reg.low3())],
            ))
        }
        Operand::Memory(mem) => emit_mem_insn(Width::W64, None, 0x63, *dst_reg, mem, false),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_bswap(suffix: Option<Width>, ops: &[Operand]) -> Result<Vec<u8>> {
    let Operand::Register(reg) = expect_one(ops)? else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let width = resolve_size(suffix, ops)?;
    if !matches!(width, Width::W32 | Width::W64) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let rex = compute_rex(width.rex_w(), false, false, reg.extended(), false);
    Ok(assemble_0f(None, rex, 0xc8 | reg.low3(), &[]))
}

fn encode_bit_test(
    suffix: Option<Width>,
    ops: &[Operand],
    reg_opcode: u8,
    imm_digit: u8,
) -> Result<Vec<u8>> {
    let (bit, target) = expect_two(ops)?;
    match bit {
        Operand::Register(bit_reg) => {
            let width = resolve_size(suffix, ops)?;
            if matches!(width, Width::W8) {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            emit_0f_rm_r_inner(None, width, reg_opcode, target, *bit_reg)
        }
        Operand::Immediate(imm) => {
            let value = eval_const(imm)?;
            if !in_range(value, 0, 255) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let mut buf = match target {
                Operand::Register(reg) => {
                    if !reg.is_gpr() {
                        return Err(Error::new(ErrorKind::UnsupportedForm));
                    }
                    let width = resolve_rm_size(suffix, target)?;
                    if matches!(width, Width::W8) {
                        return Err(Error::new(ErrorKind::UnsupportedForm));
                    }
                    let rex = compute_rex(width.rex_w(), false, false, reg.extended(), false);
                    assemble_0f(
                        width.needs_op16().then_some(0x66),
                        rex,
                        0xba,
                        &[modrm(0b11, imm_digit, reg.low3())],
                    )
                }
                Operand::Memory(mem) => {
                    let width = resolve_rm_size(suffix, target)?;
                    if matches!(width, Width::W8) {
                        return Err(Error::new(ErrorKind::UnsupportedForm));
                    }
                    let encoded = encode_mem_modrm(imm_digit, mem)?;
                    let rex =
                        compute_rex(width.rex_w(), false, encoded.rex_x, encoded.rex_b, false);
                    assemble_0f(
                        width.needs_op16().then_some(0x66),
                        rex,
                        0xba,
                        &encoded.bytes,
                    )
                }
                _ => return Err(Error::new(ErrorKind::UnsupportedForm)),
            };
            push_imm(&mut buf, value, 1);
            Ok(buf)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn expect_one(ops: &[Operand]) -> Result<&Operand> {
    match ops {
        [single] => Ok(single),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn expect_two(ops: &[Operand]) -> Result<(&Operand, &Operand)> {
    match ops {
        [first, second] => Ok((first, second)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn assemble(op16: bool, rex: Option<u8>, opcode: u8, tail: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    if op16 {
        buf.push(0x66);
    }
    if let Some(prefix) = rex {
        buf.push(prefix);
    }
    buf.push(opcode);
    buf.extend_from_slice(tail);
    buf
}

fn assemble_0f(prefix: Option<u8>, rex: Option<u8>, opcode: u8, tail: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Some(byte) = prefix {
        buf.push(byte);
    }
    if let Some(byte) = rex {
        buf.push(byte);
    }
    buf.push(0x0f);
    buf.push(opcode);
    buf.extend_from_slice(tail);
    buf
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "VEX prefix bits are boolean fields in the encoding"
)]
fn assemble_vex(
    reg_ext: bool,
    vvvv: u8,
    x_ext: bool,
    b_ext: bool,
    wide_256: bool,
    pp: u8,
) -> Vec<u8> {
    let inverted_v = (!vvvv) & 0x0f;
    if !x_ext && !b_ext {
        let r = if reg_ext { 0 } else { 0x80 };
        return vec![
            0xc5,
            r | (inverted_v << 3) | (u8::from(wide_256) << 2) | (pp & 0x03),
        ];
    }
    let r = if reg_ext { 0 } else { 0x80 };
    let x = if x_ext { 0 } else { 0x40 };
    let b = if b_ext { 0 } else { 0x20 };
    vec![
        0xc4,
        r | x | b | 0x01,
        (inverted_v << 3) | (u8::from(wide_256) << 2) | (pp & 0x03),
    ]
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "VEX prefix bits are boolean fields in the encoding"
)]
fn append_vex(
    buf: &mut Vec<u8>,
    reg_ext: bool,
    vvvv: u8,
    x_ext: bool,
    b_ext: bool,
    wide_256: bool,
    pp: u8,
) {
    let prefix = assemble_vex(reg_ext, vvvv, x_ext, b_ext, wide_256, pp);
    buf.extend_from_slice(&prefix);
}

fn sign_extend(value: i128, bits: u32) -> i128 {
    let modulus = 1i128 << bits;
    let wrapped = value & (modulus - 1);
    let sign = 1i128 << (bits - 1);
    if wrapped & sign == 0 {
        wrapped
    } else {
        wrapped - modulus
    }
}

fn signed_at_width(value: i128, width: Width) -> i128 {
    match width {
        Width::W8 => sign_extend(value, 8),
        Width::W16 => sign_extend(value, 16),
        Width::W32 => sign_extend(value, 32),
        Width::W64 => sign_extend(value, 64),
    }
}

/// A register-to-register (`ModRM` `mod == 11`) store-form instruction with one opcode byte.
fn encode_rr(
    width: Width,
    opcode8: u8,
    opcode_wide: u8,
    src: Register,
    dst: Register,
) -> Result<Vec<u8>> {
    if !src.is_gpr() || !dst.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let opcode = if matches!(width, Width::W8) {
        opcode8
    } else {
        opcode_wide
    };
    let rex = compute_rex(
        width.rex_w(),
        src.extended(),
        false,
        dst.extended(),
        src.needs_rex_byte() || dst.needs_rex_byte(),
    );
    let byte = modrm(0b11, src.low3(), dst.low3());
    Ok(assemble(width.needs_op16(), rex, opcode, &[byte]))
}

fn encode_push_pop(suffix: Option<Width>, ops: &[Operand], base_opcode: u8) -> Result<Vec<u8>> {
    let operand = expect_one(ops)?;
    if let Operand::Immediate(expr) = operand {
        if base_opcode != 0x50 {
            return Err(Error::new(ErrorKind::UnsupportedForm));
        }
        return encode_push_imm(suffix, expr);
    }
    let Operand::Register(reg) = operand else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let width = resolve_size(suffix, ops)?;
    if !matches!(width, Width::W16 | Width::W64) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let opcode = base_opcode | reg.low3();
    let rex = compute_rex(false, false, false, reg.extended(), false);
    Ok(assemble(width.needs_op16(), rex, opcode, &[]))
}

fn encode_push_imm(suffix: Option<Width>, expr: &Expr) -> Result<Vec<u8>> {
    let width = suffix.unwrap_or(Width::W64);
    if !matches!(width, Width::W16 | Width::W64) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let value = eval_immediate(expr)?;
    if let Some(value) = value {
        check_imm_range(value, width)?;
        let signed = signed_at_width(value, width);
        if fits_i8(signed) {
            let mut bytes = assemble(width.needs_op16(), None, 0x6a, &[]);
            push_imm(&mut bytes, signed, 1);
            return Ok(bytes);
        }
    }
    let mut bytes = assemble(width.needs_op16(), None, 0x68, &[]);
    push_imm(&mut bytes, value.unwrap_or(0), width.imm_len());
    Ok(bytes)
}

fn encode_inc_dec(suffix: Option<Width>, ops: &[Operand], digit: u8) -> Result<Vec<u8>> {
    let operand = expect_one(ops)?;
    let Operand::Register(reg) = operand else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let width = resolve_size(suffix, ops)?;
    let opcode = if matches!(width, Width::W8) {
        0xfe
    } else {
        0xff
    };
    let rex = compute_rex(
        width.rex_w(),
        false,
        false,
        reg.extended(),
        reg.needs_rex_byte(),
    );
    let byte = modrm(0b11, digit, reg.low3());
    Ok(assemble(width.needs_op16(), rex, opcode, &[byte]))
}

fn encode_branch(ops: &[Operand], opcode: u8) -> Result<Vec<u8>> {
    let operand = expect_one(ops)?;
    let Operand::Target(expr) = operand else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let dot_offset = if contains_dot(expr) {
        Some(dot_relative_offset(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?)
    } else {
        None
    };
    if opcode == 0xe9
        && let Some(offset) = dot_offset
        && let Some(rel) = offset.checked_sub(2)
        && fits_i8(rel)
    {
        let mut buf = vec![0xeb];
        push_imm(&mut buf, rel, 1);
        return Ok(buf);
    }
    let rel = match dot_offset {
        Some(offset) => offset
            .checked_sub(5)
            .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?,
        None => 0,
    };
    if !fits_i32(rel) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let mut buf = vec![opcode];
    push_imm(&mut buf, rel, 4);
    Ok(buf)
}

fn encode_jcc(ops: &[Operand], opcode: u8) -> Result<Vec<u8>> {
    let operand = expect_one(ops)?;
    let Operand::Target(expr) = operand else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    let dot_offset = if contains_dot(expr) {
        Some(dot_relative_offset(expr).ok_or(Error::new(ErrorKind::UnsupportedForm))?)
    } else {
        None
    };
    if let Some(offset) = dot_offset
        && let Some(rel) = offset.checked_sub(2)
        && fits_i8(rel)
    {
        let short_opcode = opcode
            .checked_sub(0x10)
            .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
        let mut buf = vec![short_opcode];
        push_imm(&mut buf, rel, 1);
        return Ok(buf);
    }
    let rel = match dot_offset {
        Some(offset) => offset
            .checked_sub(6)
            .ok_or(Error::new(ErrorKind::ImmediateOutOfRange))?,
        None => 0,
    };
    if !fits_i32(rel) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let mut buf = vec![0x0f, opcode];
    push_imm(&mut buf, rel, 4);
    Ok(buf)
}

struct MemEnc {
    rex_x: bool,
    rex_b: bool,
    bytes: Vec<u8>,
}

struct Disp {
    present: bool,
    value: i128,
    reloc: bool,
}

fn scale_bits(scale: u8) -> Result<u8> {
    match scale {
        1 => Ok(0),
        2 => Ok(1),
        4 => Ok(2),
        8 => Ok(3),
        _ => Err(Error::new(ErrorKind::InvalidMemory)),
    }
}

fn disp_of(mem: &Mem) -> Result<Disp> {
    match mem.disp() {
        None => Ok(Disp {
            present: false,
            value: 0,
            reloc: false,
        }),
        Some(expr) => match eval(expr, &no_symbols) {
            None => Ok(Disp {
                present: true,
                value: 0,
                reloc: true,
            }),
            Some(value) => {
                if fits_i32(value) {
                    Ok(Disp {
                        present: true,
                        value,
                        reloc: false,
                    })
                } else {
                    Err(Error::new(ErrorKind::InvalidMemory))
                }
            }
        },
    }
}

fn validate_mem_registers(mem: &Mem) -> Result<()> {
    if let Some(base) = mem.base()
        && !(matches!(base.class(), RegClass::Ip) || (base.is_gpr() && base.width() == 64))
    {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    if let Some(index) = mem.index()
        && (!(index.is_gpr() && index.width() == 64) || index.is_stack_pointer())
    {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    Ok(())
}

fn encode_mem_rip(reg_field: u8, disp: &Disp, has_index: bool) -> Result<MemEnc> {
    if has_index {
        return Err(Error::new(ErrorKind::InvalidMemory));
    }
    let mut bytes = vec![modrm(0b00, reg_field, 0b101)];
    push_imm(&mut bytes, disp.value, 4);
    Ok(MemEnc {
        rex_x: false,
        rex_b: false,
        bytes,
    })
}

fn encode_mem_modrm(reg_field: u8, mem: &Mem) -> Result<MemEnc> {
    validate_mem_registers(mem)?;
    let disp = disp_of(mem)?;
    let base = mem.base();
    let index = mem.index();
    if let Some(rip) = base
        && matches!(rip.class(), RegClass::Ip)
    {
        return encode_mem_rip(reg_field, &disp, index.is_some());
    }

    let base_low3 = base.map(Register::low3);
    let need_sib = index.is_some() || base.is_none() || base_low3 == Some(4);
    let (mod_bits, disp_len) = mem_mod_disp(base.is_some(), base_low3, &disp);
    let rm = if need_sib {
        0b100
    } else {
        base_low3.unwrap_or(0)
    };
    let mut bytes = vec![modrm(mod_bits, reg_field, rm)];

    let mut rex_x = false;
    let mut rex_b = base.is_some_and(Register::extended);
    if need_sib {
        let bits = scale_bits(mem.scale())?;
        let (index_field, x) = match index {
            Some(register) => (register.low3(), register.extended()),
            None => (0b100, false),
        };
        let (sib_base, b) = match base {
            Some(register) => (register.low3(), register.extended()),
            None => (0b101, false),
        };
        rex_x = x;
        rex_b = b;
        bytes.push((bits << 6) | ((index_field & 0x07) << 3) | (sib_base & 0x07));
    }
    push_imm(&mut bytes, disp.value, disp_len);
    Ok(MemEnc {
        rex_x,
        rex_b,
        bytes,
    })
}

/// Chooses the `ModRM` `mod` field and displacement byte count for a base-register memory
/// operand (or an index-only operand when `has_base` is `false`).
fn mem_mod_disp(has_base: bool, base_low3: Option<u8>, disp: &Disp) -> (u8, usize) {
    if !has_base {
        (0b00, 4)
    } else if disp.reloc {
        (0b10, 4)
    } else if !disp.present || disp.value == 0 {
        if base_low3 == Some(5) {
            (0b01, 1)
        } else {
            (0b00, 0)
        }
    } else if fits_i8(disp.value) {
        (0b01, 1)
    } else {
        (0b10, 4)
    }
}

fn emit_mem_insn(
    width: Width,
    opcode8: Option<u8>,
    opcode_wide: u8,
    reg: Register,
    mem: &Mem,
    forced: bool,
) -> Result<Vec<u8>> {
    let encoded = encode_mem_modrm(reg.low3(), mem)?;
    let opcode = match (width, opcode8) {
        (Width::W8, Some(opcode)) => opcode,
        _ => opcode_wide,
    };
    let rex = compute_rex(
        width.rex_w(),
        reg.extended(),
        encoded.rex_x,
        encoded.rex_b,
        reg.needs_rex_byte() || forced,
    );
    Ok(assemble(width.needs_op16(), rex, opcode, &encoded.bytes))
}

fn emit_digit_reg(width: Width, digit: u8, reg: Register, opcode: u8) -> Result<Vec<u8>> {
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let rex = compute_rex(
        width.rex_w(),
        false,
        false,
        reg.extended(),
        reg.needs_rex_byte(),
    );
    let byte = modrm(0b11, digit, reg.low3());
    Ok(assemble(width.needs_op16(), rex, opcode, &[byte]))
}

fn emit_digit_mem(width: Width, digit: u8, mem: &Mem, opcode: u8) -> Result<Vec<u8>> {
    let encoded = encode_mem_modrm(digit, mem)?;
    let rex = compute_rex(width.rex_w(), false, encoded.rex_x, encoded.rex_b, false);
    Ok(assemble(width.needs_op16(), rex, opcode, &encoded.bytes))
}

fn emit_digit_rm(width: Width, digit: u8, operand: &Operand, opcode: u8) -> Result<Vec<u8>> {
    match operand {
        Operand::Register(reg) => emit_digit_reg(width, digit, *reg, opcode),
        Operand::Memory(mem) => emit_digit_mem(width, digit, mem, opcode),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn resolve_rm_size(suffix: Option<Width>, operand: &Operand) -> Result<Width> {
    match operand {
        Operand::Register(reg) => {
            if !reg.is_gpr() {
                return Err(Error::new(ErrorKind::UnsupportedForm));
            }
            let width = Width::from_bits(reg.width()).ok_or(Error::new(ErrorKind::MissingSize))?;
            match suffix {
                Some(explicit) if explicit != width => Err(Error::new(ErrorKind::SizeMismatch)),
                Some(explicit) => Ok(explicit),
                None => Ok(width),
            }
        }
        Operand::Memory(_) => suffix.ok_or(Error::new(ErrorKind::MissingSize)),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_lea(suffix: Option<Width>, ops: &[Operand]) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    let Operand::Register(reg) = dst else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let width = resolve_size(suffix, ops)?;
    if matches!(width, Width::W8) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    match src {
        Operand::Memory(mem) => emit_mem_insn(width, None, 0x8d, *reg, mem, false),
        Operand::Target(expr) => {
            emit_mem_insn(width, None, 0x8d, *reg, &Mem::absolute(expr.clone()), false)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_mov(suffix: Option<Width>, ops: &[Operand], movabs: bool) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    match (src, dst) {
        (Operand::Immediate(imm), Operand::Register(reg)) => {
            encode_mov_imm(suffix, *reg, imm, movabs)
        }
        _ if movabs => Err(Error::new(ErrorKind::UnsupportedForm)),
        (Operand::Immediate(imm), Operand::Memory(mem)) => encode_mov_imm_mem(suffix, mem, imm),
        (Operand::Immediate(imm), Operand::Target(expr)) => {
            encode_mov_imm_mem(suffix, &Mem::absolute(expr.clone()), imm)
        }
        (Operand::Register(s), Operand::Register(d)) => {
            let width = resolve_size(suffix, ops)?;
            encode_rr(width, 0x88, 0x89, *s, *d)
        }
        (Operand::Register(s), Operand::Memory(m)) => {
            let width = resolve_size(suffix, ops)?;
            emit_mem_insn(width, Some(0x88), 0x89, *s, m, false)
        }
        (Operand::Memory(m), Operand::Register(d)) => {
            let width = resolve_size(suffix, ops)?;
            emit_mem_insn(width, Some(0x8a), 0x8b, *d, m, false)
        }
        (Operand::Register(s), Operand::Target(expr)) => {
            let width = resolve_size(suffix, ops)?;
            emit_mem_insn(
                width,
                Some(0x88),
                0x89,
                *s,
                &Mem::absolute(expr.clone()),
                false,
            )
        }
        (Operand::Target(expr), Operand::Register(d)) => {
            let width = resolve_size(suffix, ops)?;
            emit_mem_insn(
                width,
                Some(0x8a),
                0x8b,
                *d,
                &Mem::absolute(expr.clone()),
                false,
            )
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_mov_imm_mem(suffix: Option<Width>, mem: &Mem, imm: &Expr) -> Result<Vec<u8>> {
    let width = suffix.ok_or(Error::new(ErrorKind::MissingSize))?;
    let value = eval_immediate(imm)?;
    if let Some(value) = value {
        check_imm_range(value, width)?;
    }
    let opcode = if matches!(width, Width::W8) {
        0xc6
    } else {
        0xc7
    };
    let mut bytes = emit_digit_mem(width, 0, mem, opcode)?;
    push_imm(&mut bytes, value.unwrap_or(0), width.imm_len());
    Ok(bytes)
}

fn encode_mov_imm(
    suffix: Option<Width>,
    reg: Register,
    imm: &Expr,
    movabs: bool,
) -> Result<Vec<u8>> {
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let width = resolve_size(suffix, &[Operand::Register(reg)])?;
    if movabs && !matches!(width, Width::W64) {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let value = eval_immediate(imm)?;
    match width {
        Width::W8 | Width::W16 | Width::W32 => {
            if let Some(value) = value {
                check_imm_range(value, width)?;
            }
            let opcode = (if matches!(width, Width::W8) {
                0xb0
            } else {
                0xb8
            }) | reg.low3();
            let rex = compute_rex(false, false, false, reg.extended(), reg.needs_rex_byte());
            let mut buf = assemble(width.needs_op16(), rex, opcode, &[]);
            push_imm(&mut buf, value.unwrap_or(0), width.imm_len());
            Ok(buf)
        }
        Width::W64 => encode_mov_imm64(reg, value, movabs),
    }
}

fn encode_mov_imm64(reg: Register, value: Option<i128>, movabs: bool) -> Result<Vec<u8>> {
    let rex = compute_rex(true, false, false, reg.extended(), false);
    if value.is_some_and(|value| !in_range(value, -(1i128 << 63), (1i128 << 64) - 1)) {
        return Err(Error::new(ErrorKind::ImmediateOutOfRange));
    }
    let value = value.map(|value| signed_at_width(value, Width::W64));
    if movabs || value.is_some_and(|value| !fits_i32(value)) {
        let opcode = 0xb8 | reg.low3();
        let mut buf = assemble(false, rex, opcode, &[]);
        push_imm(&mut buf, value.unwrap_or(0), 8);
        Ok(buf)
    } else {
        let byte = modrm(0b11, 0, reg.low3());
        let mut buf = assemble(false, rex, 0xc7, &[byte]);
        push_imm(&mut buf, value.unwrap_or(0), 4);
        Ok(buf)
    }
}

fn encode_alu(suffix: Option<Width>, ops: &[Operand], alu: AluOps) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    match (src, dst) {
        (Operand::Register(s), Operand::Register(d)) => {
            let width = resolve_size(suffix, ops)?;
            encode_rr(width, alu.rm_r, alu.rm_r + 1, *s, *d)
        }
        (Operand::Register(s), Operand::Memory(m)) => {
            let width = resolve_size(suffix, ops)?;
            emit_mem_insn(width, Some(alu.rm_r), alu.rm_r + 1, *s, m, false)
        }
        (Operand::Memory(m), Operand::Register(d)) => {
            let width = resolve_size(suffix, ops)?;
            emit_mem_insn(width, Some(alu.rm_r + 2), alu.rm_r + 3, *d, m, false)
        }
        (Operand::Immediate(imm), Operand::Register(d)) => {
            encode_alu_imm(suffix, ops, alu, *d, imm)
        }
        (Operand::Immediate(imm), Operand::Memory(m)) => encode_alu_imm_mem(suffix, alu, m, imm),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_alu_imm_mem(
    suffix: Option<Width>,
    alu: AluOps,
    mem: &Mem,
    imm: &Expr,
) -> Result<Vec<u8>> {
    let width = suffix.ok_or(Error::new(ErrorKind::MissingSize))?;
    let value = eval_immediate(imm)?;
    if let Some(value) = value {
        check_imm_range(value, width)?;
    }
    if matches!(width, Width::W8) {
        let mut buf = emit_digit_mem(width, alu.digit, mem, 0x80)?;
        push_imm(&mut buf, value.unwrap_or(0), 1);
        return Ok(buf);
    }
    let signed = value.map(|value| signed_at_width(value, width));
    let opcode = if signed.is_some_and(fits_i8) {
        0x83
    } else {
        0x81
    };
    let imm_len = if opcode == 0x83 { 1 } else { width.imm_len() };
    let mut buf = emit_digit_mem(width, alu.digit, mem, opcode)?;
    push_imm(
        &mut buf,
        if opcode == 0x83 {
            signed.unwrap_or(0)
        } else {
            value.unwrap_or(0)
        },
        imm_len,
    );
    Ok(buf)
}

fn encode_alu_imm(
    suffix: Option<Width>,
    ops: &[Operand],
    alu: AluOps,
    reg: Register,
    imm: &Expr,
) -> Result<Vec<u8>> {
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let width = resolve_size(suffix, ops)?;
    let value = eval_immediate(imm)?;
    if let Some(value) = value {
        check_imm_range(value, width)?;
    }
    if matches!(width, Width::W8) {
        return Ok(encode_alu_imm8(alu, reg, value.unwrap_or(0)));
    }
    let signed = value.map(|value| signed_at_width(value, width));
    if signed.is_some_and(fits_i8) {
        let rex = compute_rex(
            width.rex_w(),
            false,
            false,
            reg.extended(),
            reg.needs_rex_byte(),
        );
        let byte = modrm(0b11, alu.digit, reg.low3());
        let mut buf = assemble(width.needs_op16(), rex, 0x83, &[byte]);
        push_imm(&mut buf, signed.unwrap_or(0), 1);
        return Ok(buf);
    }
    if reg.is_accumulator() {
        let rex = compute_rex(width.rex_w(), false, false, false, false);
        let mut buf = assemble(width.needs_op16(), rex, alu.acc + 1, &[]);
        push_imm(&mut buf, value.unwrap_or(0), width.imm_len());
        return Ok(buf);
    }
    let rex = compute_rex(
        width.rex_w(),
        false,
        false,
        reg.extended(),
        reg.needs_rex_byte(),
    );
    let byte = modrm(0b11, alu.digit, reg.low3());
    let mut buf = assemble(width.needs_op16(), rex, 0x81, &[byte]);
    push_imm(&mut buf, value.unwrap_or(0), width.imm_len());
    Ok(buf)
}

fn encode_alu_imm8(alu: AluOps, reg: Register, value: i128) -> Vec<u8> {
    if reg.is_accumulator() {
        let mut buf = vec![alu.acc];
        push_imm(&mut buf, value, 1);
        return buf;
    }
    let rex = compute_rex(false, false, false, reg.extended(), reg.needs_rex_byte());
    let byte = modrm(0b11, alu.digit, reg.low3());
    let mut buf = assemble(false, rex, 0x80, &[byte]);
    push_imm(&mut buf, value, 1);
    buf
}

fn encode_test(suffix: Option<Width>, ops: &[Operand]) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    match (src, dst) {
        (Operand::Register(s), Operand::Register(d)) => {
            let width = resolve_size(suffix, ops)?;
            encode_rr(width, 0x84, 0x85, *s, *d)
        }
        (Operand::Immediate(imm), Operand::Register(d)) => encode_test_imm(suffix, ops, *d, imm),
        (Operand::Immediate(imm), Operand::Memory(mem)) => encode_test_imm_mem(suffix, mem, imm),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_test_imm_mem(suffix: Option<Width>, mem: &Mem, imm: &Expr) -> Result<Vec<u8>> {
    let width = suffix.ok_or(Error::new(ErrorKind::MissingSize))?;
    let value = eval_immediate(imm)?;
    if let Some(value) = value {
        check_imm_range(value, width)?;
    }
    let opcode = if matches!(width, Width::W8) {
        0xf6
    } else {
        0xf7
    };
    let mut bytes = emit_digit_mem(width, 0, mem, opcode)?;
    push_imm(&mut bytes, value.unwrap_or(0), width.imm_len());
    Ok(bytes)
}

fn encode_test_imm(
    suffix: Option<Width>,
    ops: &[Operand],
    reg: Register,
    imm: &Expr,
) -> Result<Vec<u8>> {
    if !reg.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let width = resolve_size(suffix, ops)?;
    let value = eval_immediate(imm)?;
    if let Some(value) = value {
        check_imm_range(value, width)?;
    }
    if matches!(width, Width::W8) {
        if reg.is_accumulator() {
            let mut buf = vec![0xa8];
            push_imm(&mut buf, value.unwrap_or(0), 1);
            return Ok(buf);
        }
        let rex = compute_rex(false, false, false, reg.extended(), reg.needs_rex_byte());
        let byte = modrm(0b11, 0, reg.low3());
        let mut buf = assemble(false, rex, 0xf6, &[byte]);
        push_imm(&mut buf, value.unwrap_or(0), 1);
        return Ok(buf);
    }
    if reg.is_accumulator() {
        let rex = compute_rex(width.rex_w(), false, false, false, false);
        let mut buf = assemble(width.needs_op16(), rex, 0xa9, &[]);
        push_imm(&mut buf, value.unwrap_or(0), width.imm_len());
        return Ok(buf);
    }
    let rex = compute_rex(
        width.rex_w(),
        false,
        false,
        reg.extended(),
        reg.needs_rex_byte(),
    );
    let byte = modrm(0b11, 0, reg.low3());
    let mut buf = assemble(width.needs_op16(), rex, 0xf7, &[byte]);
    push_imm(&mut buf, value.unwrap_or(0), width.imm_len());
    Ok(buf)
}

fn encode_xchg(suffix: Option<Width>, ops: &[Operand]) -> Result<Vec<u8>> {
    let (first, second) = expect_two(ops)?;
    let (Operand::Register(a), Operand::Register(b)) = (first, second) else {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    };
    if !a.is_gpr() || !b.is_gpr() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let width = resolve_size(suffix, ops)?;
    if matches!(width, Width::W8) {
        return encode_rr(width, 0x86, 0x87, *a, *b);
    }
    if a.is_accumulator() ^ b.is_accumulator() {
        let other = if a.is_accumulator() { *b } else { *a };
        let opcode = 0x90 | other.low3();
        let rex = compute_rex(width.rex_w(), false, false, other.extended(), false);
        return Ok(assemble(width.needs_op16(), rex, opcode, &[]));
    }
    encode_rr(width, 0x86, 0x87, *a, *b)
}

fn encode_shift(suffix: Option<Width>, ops: &[Operand], digit: u8) -> Result<Vec<u8>> {
    match ops {
        [target] => {
            let width = resolve_rm_size(suffix, target)?;
            let opcode = if matches!(width, Width::W8) {
                0xd0
            } else {
                0xd1
            };
            emit_digit_rm(width, digit, target, opcode)
        }
        [Operand::Immediate(imm), target] => {
            let width = resolve_rm_size(suffix, target)?;
            let value = eval_const(imm)?;
            if !in_range(value, 0, 255) {
                return Err(Error::new(ErrorKind::ImmediateOutOfRange));
            }
            let opcode = match (width, value) {
                (Width::W8, 1) => 0xd0,
                (Width::W8, _) => 0xc0,
                (_, 1) => 0xd1,
                _ => 0xc1,
            };
            let mut buf = emit_digit_rm(width, digit, target, opcode)?;
            if !matches!(opcode, 0xd0 | 0xd1) {
                push_imm(&mut buf, value, 1);
            }
            Ok(buf)
        }
        [Operand::Register(count), target] if count.name() == "cl" => {
            let width = resolve_rm_size(suffix, target)?;
            let opcode = if matches!(width, Width::W8) {
                0xd2
            } else {
                0xd3
            };
            emit_digit_rm(width, digit, target, opcode)
        }
        [Operand::Register(_), _] => Err(Error::new(ErrorKind::UnsupportedForm)),
        _ => Err(Error::new(ErrorKind::OperandCount)),
    }
}

fn encode_sse(op: SseOp, ops: &[Operand]) -> Result<Vec<u8>> {
    let (src, dst) = expect_two(ops)?;
    match (src, dst) {
        (Operand::Register(s), Operand::Register(d)) => {
            validate_sse_regs(*s, *d)?;
            emit_sse_reg(op.prefix, op.opcode, *d, *s)
        }
        (Operand::Memory(m), Operand::Register(d)) => {
            validate_sse_reg(*d)?;
            emit_sse_mem(op.prefix, op.opcode, *d, m)
        }
        (Operand::Register(s), Operand::Memory(m)) => {
            validate_sse_reg(*s)?;
            let opcode = op
                .store_opcode
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            emit_sse_mem(op.prefix, opcode, *s, m)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn validate_sse_regs(src: Register, dst: Register) -> Result<()> {
    validate_sse_reg(src)?;
    validate_sse_reg(dst)?;
    Ok(())
}

fn validate_sse_reg(reg: Register) -> Result<()> {
    if reg.is_xmm() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn emit_sse_reg(prefix: Option<u8>, opcode: u8, reg: Register, rm: Register) -> Result<Vec<u8>> {
    if !reg.is_xmm() || !rm.is_xmm() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let rex = compute_rex(false, reg.extended(), false, rm.extended(), false);
    let byte = modrm(0b11, reg.low3(), rm.low3());
    Ok(assemble_0f(prefix, rex, opcode, &[byte]))
}

fn emit_sse_mem(prefix: Option<u8>, opcode: u8, reg: Register, mem: &Mem) -> Result<Vec<u8>> {
    if !reg.is_xmm() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let encoded = encode_mem_modrm(reg.low3(), mem)?;
    let rex = compute_rex(false, reg.extended(), encoded.rex_x, encoded.rex_b, false);
    Ok(assemble_0f(prefix, rex, opcode, &encoded.bytes))
}

fn encode_avx(op: AvxOp, ops: &[Operand]) -> Result<Vec<u8>> {
    if op.arithmetic {
        return encode_avx_arith(op, ops);
    }
    let (src, dst) = expect_two(ops)?;
    match (src, dst) {
        (Operand::Register(s), Operand::Register(d)) => {
            validate_avx_regs(op, *s, *d)?;
            emit_avx_reg(op.pp, op.opcode, *d, 0, *s)
        }
        (Operand::Memory(m), Operand::Register(d)) => {
            validate_avx_reg(op, *d)?;
            emit_avx_mem(op.pp, op.opcode, *d, 0, m)
        }
        (Operand::Register(s), Operand::Memory(m)) => {
            validate_avx_reg(op, *s)?;
            let opcode = op
                .store_opcode
                .ok_or(Error::new(ErrorKind::UnsupportedForm))?;
            emit_avx_mem(op.pp, opcode, *s, 0, m)
        }
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn encode_avx_arith(op: AvxOp, ops: &[Operand]) -> Result<Vec<u8>> {
    let [src1, Operand::Register(src2), Operand::Register(dst)] = ops else {
        return Err(Error::new(ErrorKind::OperandCount));
    };
    validate_avx_regs(op, *src2, *dst)?;
    let vvvv = src2.vector_index();
    match src1 {
        Operand::Register(src) => {
            validate_avx_regs(op, *src, *dst)?;
            emit_avx_reg(op.pp, op.opcode, *dst, vvvv, *src)
        }
        Operand::Memory(mem) => emit_avx_mem(op.pp, op.opcode, *dst, vvvv, mem),
        _ => Err(Error::new(ErrorKind::UnsupportedForm)),
    }
}

fn validate_avx_regs(op: AvxOp, src: Register, dst: Register) -> Result<()> {
    validate_avx_reg(op, src)?;
    validate_avx_reg(op, dst)?;
    if src.class() == dst.class() {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::SizeMismatch))
    }
}

fn validate_avx_reg(op: AvxOp, reg: Register) -> Result<()> {
    let ok = if op.scalar {
        reg.is_xmm()
    } else {
        reg.is_vector()
    };
    if ok {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::UnsupportedForm))
    }
}

fn emit_avx_reg(pp: u8, opcode: u8, reg: Register, vvvv: u8, rm: Register) -> Result<Vec<u8>> {
    if !reg.is_vector() || !rm.is_vector() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let wide = reg.is_ymm();
    let mut buf = Vec::new();
    append_vex(
        &mut buf,
        reg.extended(),
        vvvv,
        false,
        rm.extended(),
        wide,
        pp,
    );
    buf.push(opcode);
    buf.push(modrm(0b11, reg.low3(), rm.low3()));
    Ok(buf)
}

fn emit_avx_mem(pp: u8, opcode: u8, reg: Register, vvvv: u8, mem: &Mem) -> Result<Vec<u8>> {
    if !reg.is_vector() {
        return Err(Error::new(ErrorKind::UnsupportedForm));
    }
    let encoded = encode_mem_modrm(reg.low3(), mem)?;
    let mut buf = Vec::new();
    append_vex(
        &mut buf,
        reg.extended(),
        vvvv,
        encoded.rex_x,
        encoded.rex_b,
        reg.is_ymm(),
        pp,
    );
    buf.push(opcode);
    buf.extend_from_slice(&encoded.bytes);
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::{encode, encode_with_relocs, split_mnemonic};
    use crate::alloc_prelude::*;
    use crate::error::ErrorKind;
    use crate::operand::Operand;
    use crate::reg::lookup;
    use crate::reloc::RelocKind;
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_expr::{BinaryOp, Expr, UnaryOp};

    const FIXTURES: &str = include_str!("../../../../fixtures/gas/x86_64-linux-gnu/insn/core.txt");

    fn decode_hex(hex: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut index = 0;
        while index + 2 <= hex.len() {
            let pair = hex.get(index..index + 2).unwrap_or("");
            out.push(u8::from_str_radix(pair, 16).unwrap_or(0));
            index += 2;
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        use core::fmt::Write as _;
        let mut text = String::new();
        for byte in bytes {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    #[test]
    fn byte_identical_against_gnu_as() {
        let mut count = 0;
        for line in FIXTURES.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let (expected_hex, instruction) = line.split_once('\t').unwrap();
            let expected = decode_hex(expected_hex);
            let (mnemonic, operands) = match instruction.split_once(' ') {
                Some((mnemonic, operands)) => (mnemonic, operands),
                None => (instruction, ""),
            };
            let result = encode(mnemonic, operands);
            assert!(result.is_ok(), "encode {instruction:?} failed: {result:?}");
            let actual = result.unwrap_or_default();
            assert_eq!(hex(&actual), hex(&expected), "mismatch for {instruction:?}");
            count += 1;
        }
        assert!(
            count > 100,
            "expected a substantial fixture corpus, got {count}"
        );
    }

    fn err(mnemonic: &str, operands: &str) -> ErrorKind {
        encode(mnemonic, operands).unwrap_err().kind()
    }

    fn span() -> Span {
        Span::point(FileId::from_raw(0), 0)
    }

    fn symbol(name: &str) -> Expr {
        Expr::Symbol {
            name: String::from(name),
            span: span(),
        }
    }

    #[test]
    fn branch_relocations_match_gnu_as() {
        // `call sym` -> E8 00000000, R_X86_64_PLT32 at offset 1, addend -4.
        let call = encode_with_relocs("call", "foo").unwrap();
        assert_eq!(call.bytes, vec![0xe8, 0, 0, 0, 0]);
        assert_eq!(call.relocations.len(), 1);
        let reloc = call.relocations.first().unwrap();
        assert_eq!(reloc.offset, 1);
        assert_eq!(reloc.kind, RelocKind::Plt32);
        assert_eq!(reloc.kind.elf_type(), 4);
        assert_eq!(reloc.symbol, "foo");
        assert_eq!(reloc.addend, -4);

        // `jmp sym` -> E9 00000000, same relocation.
        let jmp = encode_with_relocs("jmp", "ext").unwrap();
        assert_eq!(jmp.bytes, vec![0xe9, 0, 0, 0, 0]);
        let reloc = jmp.relocations.first().unwrap();
        assert_eq!(reloc.offset, 1);
        assert_eq!(reloc.kind, RelocKind::Plt32);
        assert_eq!(reloc.symbol, "ext");
        assert_eq!(reloc.addend, -4);

        // An explicit `@plt` modifier resolves to the same PLT32 relocation.
        let plt = encode_with_relocs("call", "foo@plt").unwrap();
        assert_eq!(plt.bytes, vec![0xe8, 0, 0, 0, 0]);
        assert_eq!(plt.relocations.first().unwrap().symbol, "foo");

        // Conditional branches use the near Jcc form and carry the relocation at byte 2.
        let je = encode_with_relocs("je", "ext").unwrap();
        assert_eq!(je.bytes, vec![0x0f, 0x84, 0, 0, 0, 0]);
        let reloc = je.relocations.first().unwrap();
        assert_eq!(reloc.offset, 2);
        assert_eq!(reloc.kind, RelocKind::Plt32);
        assert_eq!(reloc.symbol, "ext");

        // Symbolic addends are folded into the ELF RELA addend; the encoded field stays zero.
        let addend = encode_with_relocs("call", "foo+4").unwrap();
        assert_eq!(addend.bytes, vec![0xe8, 0, 0, 0, 0]);
        assert_eq!(addend.relocations.first().unwrap().kind, RelocKind::Pc32);
        assert_eq!(addend.relocations.first().unwrap().addend, 0);

        let reversed_addend = encode_with_relocs("call", "4+foo").unwrap();
        assert_eq!(reversed_addend.bytes, vec![0xe8, 0, 0, 0, 0]);
        assert_eq!(
            reversed_addend.relocations.first().unwrap().kind,
            RelocKind::Pc32
        );
        assert_eq!(reversed_addend.relocations.first().unwrap().addend, 0);

        let subtract = encode_with_relocs("call", "foo-4").unwrap();
        assert_eq!(subtract.bytes, vec![0xe8, 0, 0, 0, 0]);
        assert_eq!(subtract.relocations.first().unwrap().kind, RelocKind::Pc32);
        assert_eq!(subtract.relocations.first().unwrap().addend, -8);

        for mnemonic in ["jmp", "je"] {
            let branch = encode_with_relocs(mnemonic, "foo+4").unwrap();
            assert_eq!(branch.relocations.first().unwrap().kind, RelocKind::Pc32);
        }
        let explicit_plt = encode_with_relocs("call", "foo@plt+4").unwrap();
        assert_eq!(
            explicit_plt.relocations.first().unwrap().kind,
            RelocKind::Plt32
        );
    }

    #[test]
    fn rip_relative_relocations_match_gnu_as() {
        // `mov sym(%rip),%rax` -> 48 8b 05 00000000, R_X86_64_PC32 at offset 3, addend -4.
        let mov = encode_with_relocs("mov", "sym(%rip),%rax").unwrap();
        assert_eq!(mov.bytes, vec![0x48, 0x8b, 0x05, 0, 0, 0, 0]);
        let reloc = mov.relocations.first().unwrap();
        assert_eq!(reloc.offset, 3);
        assert_eq!(reloc.kind, RelocKind::Pc32);
        assert_eq!(reloc.kind.elf_type(), 2);
        assert_eq!(reloc.symbol, "sym");
        assert_eq!(reloc.addend, -4);

        // `lea sym(%rip),%rax` -> 48 8d 05 00000000, same relocation.
        let lea = encode_with_relocs("lea", "sym(%rip),%rax").unwrap();
        assert_eq!(lea.bytes, vec![0x48, 0x8d, 0x05, 0, 0, 0, 0]);
        assert_eq!(lea.relocations.first().unwrap().offset, 3);
        assert_eq!(lea.relocations.first().unwrap().kind, RelocKind::Pc32);
    }

    #[test]
    fn non_rip_symbol_displacements_use_signed_absolute_relocations() {
        let base = encode_with_relocs("movq", "ext(%rbx),%rax").unwrap();
        assert_eq!(base.bytes, vec![0x48, 0x8b, 0x83, 0, 0, 0, 0]);
        assert_eq!(
            base.relocations,
            vec![crate::RelocReq {
                offset: 3,
                kind: RelocKind::Abs32S,
                symbol: String::from("ext"),
                addend: 0,
            }]
        );
        assert_eq!(RelocKind::Abs32S.elf_type(), 11);

        let indexed = encode_with_relocs("movq", "ext+8(%rbx,%rcx,4),%rax").unwrap();
        assert_eq!(indexed.bytes, vec![0x48, 0x8b, 0x84, 0x8b, 0, 0, 0, 0]);
        let relocation = indexed.relocations.first().unwrap();
        assert_eq!(relocation.offset, 4);
        assert_eq!(relocation.kind, RelocKind::Abs32S);
        assert_eq!(relocation.symbol, "ext");
        assert_eq!(relocation.addend, 8);
    }

    fn assert_symbolic_reloc(
        mnemonic: &str,
        operands: &str,
        expected_bytes: &[u8],
        kind: RelocKind,
        offset: usize,
        addend: i64,
    ) {
        let encoded = encode_with_relocs(mnemonic, operands).unwrap();
        assert_eq!(encoded.bytes, expected_bytes, "{mnemonic} {operands}");
        assert_eq!(encoded.relocations.len(), 1, "{mnemonic} {operands}");
        let relocation = encoded.relocations.first().unwrap();
        assert_eq!(relocation.kind, kind, "{mnemonic} {operands}");
        assert_eq!(relocation.offset, offset, "{mnemonic} {operands}");
        assert_eq!(relocation.addend, addend, "{mnemonic} {operands}");
        assert_eq!(
            usize::from(kind.field_width()),
            expected_bytes.len() - offset
        );
    }

    #[test]
    fn symbolic_mov_and_push_immediates_match_gnu_as() {
        for (mnemonic, operands, bytes, kind, offset, addend) in [
            ("movb", "$sym+1,%al", &b"\xb0\0"[..], RelocKind::Abs8, 1, 1),
            (
                "movw",
                "$sym+2,%ax",
                &b"\x66\xb8\0\0"[..],
                RelocKind::Abs16,
                2,
                2,
            ),
            (
                "movl",
                "$sym+3,%eax",
                &b"\xb8\0\0\0\0"[..],
                RelocKind::Abs32,
                1,
                3,
            ),
            (
                "movq",
                "$sym+4,%rax",
                &b"\x48\xc7\xc0\0\0\0\0"[..],
                RelocKind::Abs32S,
                3,
                4,
            ),
            (
                "movabsq",
                "$sym+5,%rax",
                &b"\x48\xb8\0\0\0\0\0\0\0\0"[..],
                RelocKind::Abs64,
                2,
                5,
            ),
            (
                "pushw",
                "$sym+6",
                &b"\x66\x68\0\0"[..],
                RelocKind::Abs16,
                2,
                6,
            ),
            (
                "pushq",
                "$sym+7",
                &b"\x68\0\0\0\0"[..],
                RelocKind::Abs32S,
                1,
                7,
            ),
        ] {
            assert_symbolic_reloc(mnemonic, operands, bytes, kind, offset, addend);
        }
    }

    #[test]
    fn symbolic_alu_and_test_immediates_match_gnu_as() {
        for (mnemonic, operands, bytes, kind, offset) in [
            ("addb", "$sym,%al", &b"\x04\0"[..], RelocKind::Abs8, 1),
            (
                "subw",
                "$sym,%bx",
                &b"\x66\x81\xeb\0\0"[..],
                RelocKind::Abs16,
                3,
            ),
            (
                "andl",
                "$sym,%ebx",
                &b"\x81\xe3\0\0\0\0"[..],
                RelocKind::Abs32,
                2,
            ),
            (
                "orq",
                "$sym,%rbx",
                &b"\x48\x81\xcb\0\0\0\0"[..],
                RelocKind::Abs32S,
                3,
            ),
            ("xorb", "$sym,%bl", &b"\x80\xf3\0"[..], RelocKind::Abs8, 2),
            (
                "cmpw",
                "$sym,%bx",
                &b"\x66\x81\xfb\0\0"[..],
                RelocKind::Abs16,
                3,
            ),
            ("testb", "$sym,%al", &b"\xa8\0"[..], RelocKind::Abs8, 1),
            (
                "testw",
                "$sym,%bx",
                &b"\x66\xf7\xc3\0\0"[..],
                RelocKind::Abs16,
                3,
            ),
            (
                "testl",
                "$sym,%eax",
                &b"\xa9\0\0\0\0"[..],
                RelocKind::Abs32,
                1,
            ),
            (
                "testq",
                "$sym,%rbx",
                &b"\x48\xf7\xc3\0\0\0\0"[..],
                RelocKind::Abs32S,
                3,
            ),
        ] {
            assert_symbolic_reloc(mnemonic, operands, bytes, kind, offset, 0);
        }
    }

    #[test]
    fn displacement_only_mov_and_lea_match_gnu_as() {
        for (mnemonic, operands, opcode, addend) in [
            ("movq", "sym+22,%rax", 0x8b, 22),
            ("movq", "%rax,sym+23", 0x89, 23),
            ("leaq", "sym+24,%rax", 0x8d, 24),
        ] {
            let encoded = encode_with_relocs(mnemonic, operands).unwrap();
            assert_eq!(
                encoded.bytes,
                [0x48, opcode, 0x04, 0x25, 0, 0, 0, 0],
                "{mnemonic} {operands}"
            );
            let relocation = encoded.relocations.first().unwrap();
            assert_eq!(relocation.offset, 4);
            assert_eq!(relocation.kind, RelocKind::Abs32S);
            assert_eq!(relocation.addend, addend);
        }
    }

    #[test]
    fn symbolic_immediate_and_memory_fields_are_both_relocated() {
        let encoded = encode_with_relocs("movq", "$imm+1,dst+2").unwrap();
        assert_eq!(
            encoded.bytes,
            [0x48, 0xc7, 0x04, 0x25, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            encoded.relocations,
            [
                crate::RelocReq {
                    offset: 4,
                    kind: RelocKind::Abs32S,
                    symbol: String::from("dst"),
                    addend: 2,
                },
                crate::RelocReq {
                    offset: 8,
                    kind: RelocKind::Abs32S,
                    symbol: String::from("imm"),
                    addend: 1,
                },
            ]
        );
    }

    #[test]
    fn symbolic_immediates_to_memory_use_full_width_fields() {
        for (mnemonic, opcode) in [("movq", 0xc7), ("addq", 0x81), ("testq", 0xf7)] {
            let encoded = encode_with_relocs(mnemonic, "$sym,8(%rax)").unwrap();
            assert_eq!(encoded.bytes.len(), 8, "{mnemonic}");
            assert_eq!(encoded.bytes.first(), Some(&0x48), "{mnemonic}");
            assert_eq!(encoded.bytes.get(1), Some(&opcode), "{mnemonic}");
            let relocation = encoded.relocations.first().unwrap();
            assert_eq!(relocation.offset, 4, "{mnemonic}");
            assert_eq!(relocation.kind, RelocKind::Abs32S, "{mnemonic}");
        }
    }

    #[test]
    fn got_and_tls_instruction_modifiers_match_gnu_as() {
        for (mnemonic, operands, expected_bytes, expected_kind, expected_elf_type) in [
            (
                "movq",
                "ext@GOTPCREL(%rip),%rax",
                vec![0x48, 0x8b, 0x05, 0, 0, 0, 0],
                RelocKind::RexGotPcRelX,
                42,
            ),
            (
                "movl",
                "ext@GOTPCREL(%rip),%eax",
                vec![0x8b, 0x05, 0, 0, 0, 0],
                RelocKind::GotPcRelX,
                41,
            ),
            (
                "leaq",
                "ext@GOTPCREL(%rip),%rax",
                vec![0x48, 0x8d, 0x05, 0, 0, 0, 0],
                RelocKind::GotPcRel,
                9,
            ),
            (
                "leaq",
                "ext@TLSGD(%rip),%rdi",
                vec![0x48, 0x8d, 0x3d, 0, 0, 0, 0],
                RelocKind::TlsGd,
                19,
            ),
            (
                "leaq",
                "ext@TLSLD(%rip),%rdi",
                vec![0x48, 0x8d, 0x3d, 0, 0, 0, 0],
                RelocKind::TlsLd,
                20,
            ),
            (
                "movq",
                "ext@GOTTPOFF(%rip),%rax",
                vec![0x48, 0x8b, 0x05, 0, 0, 0, 0],
                RelocKind::GotTpOff,
                22,
            ),
        ] {
            let encoded = encode_with_relocs(mnemonic, operands).unwrap();
            assert_eq!(encoded.bytes, expected_bytes, "{mnemonic} {operands}");
            let relocation = encoded.relocations.first().unwrap();
            assert_eq!(relocation.offset, expected_bytes.len() - 4);
            assert_eq!(relocation.kind, expected_kind);
            assert_eq!(relocation.kind.elf_type(), expected_elf_type);
            assert_eq!(relocation.symbol, "ext");
            assert_eq!(relocation.addend, -4);
        }

        let test = encode_with_relocs("testq", "$1,ext@GOTPCREL(%rip)").unwrap();
        assert_eq!(test.bytes, [0x48, 0xf7, 0x05, 0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(test.relocations.first().unwrap().offset, 3);
        assert_eq!(
            test.relocations.first().unwrap().kind,
            RelocKind::RexGotPcRelX
        );
    }

    #[test]
    fn relocation_helpers_reject_unrepresentable_expressions() {
        let constant_modifier = Expr::reloc(String::from("plt"), Expr::Integer(1), span());
        assert_eq!(
            super::symbol_ref(&constant_modifier).unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );

        let nested_modifier = Expr::reloc(
            String::from("plt"),
            Expr::reloc(String::from("got"), symbol("ext"), span()),
            span(),
        );
        assert_eq!(
            super::symbol_ref(&nested_modifier).unwrap_err().kind(),
            ErrorKind::UnsupportedForm
        );

        let overflow = Expr::binary(
            BinaryOp::Add,
            symbol("ext"),
            Expr::Integer(i128::from(i64::MAX) + 1),
        );
        assert_eq!(
            super::symbol_ref(&overflow).unwrap_err().kind(),
            ErrorKind::ImmediateOutOfRange
        );

        let unary_symbol = Expr::unary(UnaryOp::Neg, symbol("ext"));
        assert!(super::contains_symbol_or_modifier(&unary_symbol));

        let rax = lookup("rax").unwrap();
        let mut relocations = Vec::new();
        let location_ops = [
            Operand::Immediate(Expr::Dot(span())),
            Operand::Register(rax),
        ];
        assert_eq!(
            super::collect_immediate_reloc(
                super::Mnemonic::Mov,
                Some(super::Width::W64),
                &location_ops,
                7,
                &mut relocations,
            )
            .unwrap_err()
            .kind(),
            ErrorKind::UnsupportedForm
        );

        let modifier_ops = [
            Operand::Immediate(Expr::reloc(String::from("got"), symbol("ext"), span())),
            Operand::Register(rax),
        ];
        assert_eq!(
            super::collect_immediate_reloc(
                super::Mnemonic::Mov,
                Some(super::Width::W64),
                &modifier_ops,
                7,
                &mut relocations,
            )
            .unwrap_err()
            .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(relocations, []);
    }

    #[test]
    fn invalid_instruction_relocation_forms_are_rejected_before_emission() {
        for (mnemonic, operands) in [
            ("movq", "ext@TLSGD(%rip),%rax"),
            ("leaq", "ext@TLSGD(%rip),%rax"),
            ("leaq", "ext@GOTTPOFF(%rip),%rax"),
            ("movl", "ext@GOTTPOFF(%rip),%eax"),
            ("movq", "ext@NOT_A_RELOC(%rip),%rax"),
            ("movq", "ext@GOTPCREL(%rbx),%rax"),
            ("call", "ext@GOTPCREL"),
        ] {
            assert_eq!(
                encode_with_relocs(mnemonic, operands).unwrap_err().kind(),
                ErrorKind::UnsupportedForm,
                "{mnemonic} {operands}"
            );
            assert_eq!(
                encode(mnemonic, operands).unwrap_err().kind(),
                ErrorKind::UnsupportedForm,
                "byte-only entry point accepted {mnemonic} {operands}"
            );
        }

        for (mnemonic, operands) in [
            ("call", "foo+bar"),
            ("jmp", "foo+bar"),
            ("je", "foo+bar"),
            ("movq", "ext+other(%rbx),%rax"),
            ("movq", "ext+other(%rip),%rax"),
            ("movl", "$foo+bar,%eax"),
            ("movabsq", "$foo@got,%rax"),
            ("addq", "$foo+bar,%rax"),
            ("testq", "$.,%rax"),
            ("movq", "foo+bar,%rax"),
        ] {
            assert_eq!(
                encode_with_relocs(mnemonic, operands).unwrap_err().kind(),
                ErrorKind::UnsupportedForm,
                "{mnemonic} {operands}"
            );
        }
    }

    #[test]
    fn non_symbolic_forms_report_no_relocations() {
        // A constant branch target and a register move have no relocations.
        let here = encode_with_relocs("call", ".").unwrap();
        assert_eq!(here.bytes, vec![0xe8, 0xfb, 0xff, 0xff, 0xff]);
        assert_eq!(here.relocations, []);
        let reg = encode_with_relocs("mov", "%rsp,%rbp").unwrap();
        assert_eq!(reg.bytes, vec![0x48, 0x89, 0xe5]);
        assert_eq!(reg.relocations, []);
        // A non-RIP memory operand with a constant displacement has no relocation.
        let mem = encode_with_relocs("mov", "8(%rax),%rbx").unwrap();
        assert_eq!(mem.relocations, []);
        assert_ne!(format!("{mem:?}"), "");
        // An invalid mnemonic still errors through the relocation entry point.
        assert!(encode_with_relocs("frobnicate", "").is_err());
    }

    #[test]
    fn mnemonic_parsing() {
        assert_eq!(split_mnemonic("movq").unwrap().0, super::Mnemonic::Mov);
        assert_eq!(err("frobnicate", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("movz", "%al,%ebx"), ErrorKind::UnknownMnemonic);
        assert_eq!(err("nopq", ""), ErrorKind::UnknownMnemonic);
        assert_eq!(err("callq", "foo"), ErrorKind::UnknownMnemonic);
        // Uppercase mnemonics are accepted (lower-cased internally).
        assert_eq!(encode("NOP", "").unwrap(), vec![0x90]);
    }

    #[test]
    fn return_suffixes_match_gnu_as_in_64_bit_mode() {
        for (mnemonic, expected) in [
            ("ret", &b"\xc3"[..]),
            ("retw", &b"\x66\xc3"[..]),
            ("retq", &b"\xc3"[..]),
        ] {
            assert_eq!(encode(mnemonic, "").unwrap(), expected, "{mnemonic}");
            let encoded = encode_with_relocs(mnemonic, "").unwrap();
            assert_eq!(encoded.bytes, expected, "{mnemonic}");
            assert!(encoded.relocations.is_empty(), "{mnemonic}");
        }
        assert_eq!(err("retl", ""), ErrorKind::UnsupportedForm);
        assert_eq!(err("retb", ""), ErrorKind::UnsupportedForm);
        assert_eq!(err("retq", "%rax"), ErrorKind::OperandCount);
        assert_eq!(encode("RETQ", "").unwrap(), [0xc3]);
    }

    #[test]
    fn operand_count_and_shape_errors() {
        assert_eq!(err("nop", "%rax"), ErrorKind::OperandCount);
        assert_eq!(err("push", "%rax,%rbx"), ErrorKind::OperandCount);
        assert_eq!(err("mov", "%rax"), ErrorKind::OperandCount);
        assert_eq!(encode("push", "$1").unwrap(), [0x6a, 1]);
        assert_eq!(err("inc", "$1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lea", "%rax,%rbx"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lea", "(%rax),$1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("add", "(%rax),(%rbx)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("test", "(%rax),%rbx"), ErrorKind::UnsupportedForm);
        assert_eq!(err("xchg", "(%rax),%rbx"), ErrorKind::UnsupportedForm);
        assert_eq!(err("call", "%rax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("mov", "(%rax),(%rbx)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("pop", "$1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("push", "(%rax)"), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn size_resolution_errors() {
        assert_eq!(err("movl", "%eax,%rbx"), ErrorKind::SizeMismatch);
        assert_eq!(err("mov", "%eax,%rbx"), ErrorKind::SizeMismatch);
        // A suffix that contradicts a single register operand also mismatches.
        assert_eq!(err("incl", "%rax"), ErrorKind::SizeMismatch);
    }

    #[test]
    fn rip_register_outside_memory_is_unsupported() {
        // `%rip` is only valid as a memory base; as a plain operand every form rejects it.
        assert_eq!(err("movq", "%rip,%rax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("push", "%rip"), ErrorKind::UnsupportedForm);
        assert_eq!(err("inc", "%rip"), ErrorKind::UnsupportedForm);
        assert_eq!(err("lea", "(%rax),%rip"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movq", "$1,%rip"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addq", "$1,%rip"), ErrorKind::UnsupportedForm);
        assert_eq!(err("testq", "$1,%rip"), ErrorKind::UnsupportedForm);
        assert_eq!(err("xchgq", "%rip,%rax"), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn scale_and_sign_extension_helpers() {
        use super::{Width, scale_bits, signed_at_width};
        // The `_` arm of `scale_bits` is unreachable through the parser, which only accepts
        // 1/2/4/8, so it is exercised directly here.
        assert_eq!(scale_bits(8).unwrap(), 3);
        assert_eq!(scale_bits(3).unwrap_err().kind(), ErrorKind::InvalidMemory);
        // `signed_at_width` for a byte is only reached via this direct call.
        assert_eq!(signed_at_width(0xff, Width::W8), -1);
        assert_eq!(signed_at_width(0x7f, Width::W8), 0x7f);
    }

    #[test]
    fn private_helpers_cover_unreachable_arms() {
        use super::{Mnemonic, Width, resolve_size};
        // No suffix and no register operand leaves the size unknowable.
        assert_eq!(
            resolve_size(None, &[]).unwrap_err().kind(),
            ErrorKind::MissingSize
        );
        // A width that is not a general-purpose operand size has no `Width`.
        assert!(Width::from_bits(128).is_none());
        // `alu_ops` only yields opcodes for the ALU mnemonics.
        assert!(Mnemonic::Nop.alu_ops().is_none());
        assert!(Mnemonic::Add.alu_ops().is_some());
        // A suffixable-looking mnemonic whose stem is unknown is still unknown.
        assert_eq!(err("xyzq", ""), ErrorKind::UnknownMnemonic);
    }

    #[test]
    fn push_pop_width_limits() {
        assert_eq!(err("pushl", "%eax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("pushb", "%al"), ErrorKind::UnsupportedForm);
        assert_eq!(err("pushl", "$1"), ErrorKind::UnsupportedForm);
        assert_eq!(err("pushb", "$1"), ErrorKind::UnsupportedForm);
        assert_eq!(encode("pushq", "$128").unwrap(), [0x68, 0x80, 0, 0, 0]);
    }

    #[test]
    fn immediate_range_errors() {
        assert_eq!(
            err("addq", "$0xffffffff,%rax"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("movb", "$0x100,%al"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("movw", "$0x10000,%ax"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(
            err("movl", "$0x100000000,%eax"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("testl", "$0x100000000,%eax"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("movabsq", "$0x1ffffffffffffffff,%rax"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(err("shlq", "$foo,%rax"), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn byte_immediates_to_memory_select_byte_opcodes() {
        assert_eq!(encode("movb", "$1,(%rax)").unwrap(), [0xc6, 0, 1]);
        assert_eq!(encode("testb", "$1,(%rax)").unwrap(), [0xf6, 0, 1]);
    }

    #[test]
    fn immediate_and_expression_evaluation() {
        let symbolic = encode_with_relocs("movl", "$sym,%eax").unwrap();
        assert_eq!(symbolic.bytes, [0xb8, 0, 0, 0, 0]);
        assert_eq!(symbolic.relocations.first().unwrap().kind, RelocKind::Abs32);
        // GNU expression recovery substitutes the numerator for division by zero.
        assert_eq!(encode("movl", "$1/0,%eax").unwrap(), [0xb8, 1, 0, 0, 0]);
        // Constant-folded arithmetic immediates encode like their literal value.
        assert_eq!(
            encode("movl", "$1+2,%eax").unwrap(),
            encode("movl", "$3,%eax").unwrap()
        );
    }

    #[test]
    fn movabs_restrictions() {
        assert_eq!(err("movabsl", "$1,%eax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movabs", "%rax,%rbx"), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn movabs_small_value_is_imm64() {
        // movabs always uses the 10-byte imm64 form, even for a small value.
        assert_eq!(
            encode("movabsq", "$1,%rax").unwrap(),
            vec![0x48, 0xb8, 1, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn branch_numeric_target_and_range() {
        assert_eq!(encode("call", "0").unwrap(), vec![0xe8, 0, 0, 0, 0]);
        assert_eq!(
            err("call", "0x10000000000000000"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(encode("je", "0").unwrap(), vec![0x0f, 0x84, 0, 0, 0, 0]);
        assert_eq!(err("je", "%rax"), ErrorKind::UnsupportedForm);
        assert_eq!(
            err("je", "0x10000000000000000"),
            ErrorKind::ImmediateOutOfRange
        );
    }

    #[test]
    fn location_counter_branches_use_next_ip_relative_displacements() {
        assert_eq!(encode("call", ".").unwrap(), [0xe8, 0xfb, 0xff, 0xff, 0xff]);
        assert_eq!(encode("call", ".+5").unwrap(), [0xe8, 0, 0, 0, 0]);
        assert_eq!(encode("jmp", ".").unwrap(), [0xeb, 0xfe]);
        assert_eq!(encode("je", ".").unwrap(), [0x74, 0xfe]);
        assert_eq!(encode("jmp", ".+130").unwrap(), [0xe9, 0x7d, 0, 0, 0]);
        assert_eq!(encode("je", ".+130").unwrap(), [0x0f, 0x84, 0x7c, 0, 0, 0]);

        // These depend on the instruction's absolute section offset, which the standalone
        // adapter does not have. Reject them rather than silently substituting zero.
        assert_eq!(err("call", "1-."), ErrorKind::UnsupportedForm);
        assert_eq!(err("call", ".+."), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn memory_displacement_and_addressing() {
        // Large displacement promotes to disp32.
        assert_eq!(
            encode("movq", "0x100(%rax),%rbx").unwrap(),
            vec![0x48, 0x8b, 0x98, 0x00, 0x01, 0x00, 0x00]
        );
        // A symbolic displacement on a base register forces disp32 with a zero field.
        assert_eq!(
            encode("movq", "sym(%rax),%rbx").unwrap(),
            vec![0x48, 0x8b, 0x98, 0x00, 0x00, 0x00, 0x00]
        );
        // RIP-relative addressing rejects an index register.
        assert_eq!(
            err("lea", "sym(%rip,%rax,2),%rax"),
            ErrorKind::InvalidMemory
        );
        // The stack pointer is not a legal index register.
        assert_eq!(err("lea", "(%rax,%rsp,1),%rax"), ErrorKind::InvalidMemory);
        // A 32-bit address-size base is outside the covered core.
        assert_eq!(err("lea", "(%eax),%rbx"), ErrorKind::InvalidMemory);
        // A displacement that overflows 32 bits is rejected.
        assert_eq!(
            err("movq", "0x100000000(%rax),%rbx"),
            ErrorKind::InvalidMemory
        );
    }

    #[test]
    fn lea_widths_and_numeric_addressing_match_gnu_as() {
        for (mnemonic, operands, expected) in [
            ("leaw", "2(%rdi),%ax", &b"\x66\x8d\x47\x02"[..]),
            ("leal", "2(%rdi),%eax", &b"\x8d\x47\x02"[..]),
            ("leaq", "2(%rdi),%rax", &b"\x48\x8d\x47\x02"[..]),
            ("leal", "(%rdi,%rsi,4),%eax", &b"\x8d\x04\xb7"[..]),
            (
                "leal",
                "0x12345678(%rdi,%rsi,8),%eax",
                &b"\x8d\x84\xf7\x78\x56\x34\x12"[..],
            ),
            ("leaq", "-16(%r8,%r9,2),%r10", &b"\x4f\x8d\x54\x48\xf0"[..]),
            ("leal", "(%rbp),%eax", &b"\x8d\x45\x00"[..]),
            ("leal", "2(%rsp),%eax", &b"\x8d\x44\x24\x02"[..]),
            (
                "leal",
                "2(,%rsi,4),%eax",
                &b"\x8d\x04\xb5\x02\x00\x00\x00"[..],
            ),
            ("leal", "(%rdi),%eax", &b"\x8d\x07"[..]),
        ] {
            assert_eq!(encode(mnemonic, operands).unwrap(), expected);
            let relocated = encode_with_relocs(mnemonic, operands).unwrap();
            assert_eq!(relocated.bytes, expected);
            assert_eq!(relocated.relocations, []);
        }
    }

    #[test]
    fn lea_byte_form_rejected() {
        assert_eq!(err("leab", "(%rax),%al"), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn shift_vector_and_error_paths() {
        assert_eq!(encode("rolq", "%rax").unwrap(), vec![0x48, 0xd1, 0xc0]);
        assert_eq!(encode("rol", "%rax").unwrap(), vec![0x48, 0xd1, 0xc0]);
        assert_eq!(encode("shlb", "%al").unwrap(), vec![0xd0, 0xe0]);
        assert_eq!(encode("shlb", "$3,%al").unwrap(), vec![0xc0, 0xe0, 3]);
        assert_eq!(encode("shlb", "%cl,%al").unwrap(), vec![0xd2, 0xe0]);
        assert_eq!(err("shlq", "%xmm0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("shlq", "$1,$2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("shl", "$1,(%rax)"), ErrorKind::MissingSize);
        assert_eq!(err("shlq", "$256,%rax"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("shlq", "%rax,%rbx"), ErrorKind::UnsupportedForm);
        assert_eq!(err("shlq", ""), ErrorKind::OperandCount);
    }

    #[test]
    fn sse_and_avx_error_paths() {
        assert_eq!(err("movaps", "$1,%xmm0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("addps", "%ymm1,%ymm2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("vmovaps", "$1,%xmm0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("vaddps", "%xmm1,%xmm2"), ErrorKind::OperandCount);
        assert_eq!(err("vaddps", "$1,%xmm2,%xmm3"), ErrorKind::UnsupportedForm);
        assert_eq!(err("vaddps", "%xmm1,%ymm2,%ymm3"), ErrorKind::SizeMismatch);
        assert_eq!(
            err("vaddsd", "%ymm1,%ymm2,%ymm3"),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn private_vector_helpers_reject_bad_registers() {
        use crate::operand::{Operand, parse};
        use crate::reg::lookup;
        let rax = lookup("rax").unwrap();
        let xmm0 = lookup("xmm0").unwrap();
        let ymm0 = lookup("ymm0").unwrap();
        let mem = parse("%rax,(%rax)")
            .unwrap()
            .into_iter()
            .find_map(|operand| match operand {
                Operand::Memory(mem) => Some(mem),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            super::emit_digit_reg(super::Width::W64, 0, xmm0, 0xd1)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            super::emit_digit_rm(
                super::Width::W64,
                0,
                &Operand::Immediate(Expr::Integer(1)),
                0xd1
            )
            .unwrap_err()
            .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            super::emit_sse_reg(None, 0x58, xmm0, ymm0)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            super::emit_sse_reg(None, 0x58, ymm0, xmm0)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            super::emit_sse_mem(None, 0x58, rax, &mem)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            super::emit_avx_reg(0, 0x58, rax, 0, xmm0)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            super::emit_avx_reg(0, 0x58, xmm0, 0, rax)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
        assert_eq!(
            super::emit_avx_mem(0, 0x58, rax, 0, &mem)
                .unwrap_err()
                .kind(),
            ErrorKind::UnsupportedForm
        );
    }
    #[test]
    fn absolute_targets_and_dot_displacements_have_distinct_ranges() {
        for mnemonic in ["call", "jmp", "je"] {
            let absolute = encode_with_relocs(mnemonic, "0x100000000").unwrap();
            assert_eq!(absolute.relocations.first().unwrap().addend, 0xffff_fffc);
            let negative = encode_with_relocs(mnemonic, "0xffffffffffffffff").unwrap();
            assert_eq!(negative.relocations.first().unwrap().addend, -5);
            assert_eq!(
                err(mnemonic, ".+0x100000000"),
                ErrorKind::ImmediateOutOfRange
            );
        }
    }

    #[test]
    fn extended_system_integer_bit_and_vector_instructions_match_gnu_as() {
        for (mnemonic, expected) in super::FIXED_INSNS {
            assert_eq!(encode(mnemonic, "").unwrap(), *expected);
            assert_eq!(err(mnemonic, "%rax"), ErrorKind::OperandCount);
        }

        // int $imm8
        assert_eq!(encode("int", "$0x80").unwrap(), vec![0xcd, 0x80]);
        assert_eq!(err("int", "%rax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("int", "$256"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("int", "$-1"), ErrorKind::ImmediateOutOfRange);

        // adc / sbb / rcl / rcr
        assert_eq!(encode("adcq", "%rbx,%rax").unwrap(), vec![0x48, 0x11, 0xd8]);
        assert_eq!(
            encode("adcq", "$7,%rax").unwrap(),
            vec![0x48, 0x83, 0xd0, 7]
        );
        assert_eq!(encode("sbbq", "%rcx,%rdx").unwrap(), vec![0x48, 0x19, 0xca]);
        assert_eq!(
            encode("sbbq", "$1000,%r8").unwrap(),
            vec![0x49, 0x81, 0xd8, 0xe8, 0x03, 0x00, 0x00]
        );
        assert_eq!(encode("rclq", "$1,%rax").unwrap(), vec![0x48, 0xd1, 0xd0]);
        assert_eq!(encode("rcrq", "%cl,%r9").unwrap(), vec![0x49, 0xd3, 0xd9]);

        // Unary Group-3: not, neg, mul, imul (1-op), div, idiv
        assert_eq!(encode("notb", "%al").unwrap(), vec![0xf6, 0xd0]);
        assert_eq!(encode("notw", "%ax").unwrap(), vec![0x66, 0xf7, 0xd0]);
        assert_eq!(encode("notl", "%eax").unwrap(), vec![0xf7, 0xd0]);
        assert_eq!(encode("notq", "%rax").unwrap(), vec![0x48, 0xf7, 0xd0]);
        assert_eq!(
            encode("notq", "8(%rbp)").unwrap(),
            vec![0x48, 0xf7, 0x55, 0x08]
        );
        assert_eq!(encode("negb", "%sil").unwrap(), vec![0x40, 0xf6, 0xde]);
        assert_eq!(encode("negq", "%r15").unwrap(), vec![0x49, 0xf7, 0xdf]);
        assert_eq!(encode("mulq", "%rbx").unwrap(), vec![0x48, 0xf7, 0xe3]);
        assert_eq!(encode("divq", "%rcx").unwrap(), vec![0x48, 0xf7, 0xf1]);
        assert_eq!(encode("idivl", "%edx").unwrap(), vec![0xf7, 0xfa]);
        assert_eq!(encode("imulq", "%rbx").unwrap(), vec![0x48, 0xf7, 0xeb]);

        // imul 2-op & 3-op (reg, mem, imm8, imm32, symbolic imm)
        assert_eq!(
            encode("imulq", "%rcx,%rax").unwrap(),
            vec![0x48, 0x0f, 0xaf, 0xc1]
        );
        assert_eq!(
            encode("imulq", "8(%rdi),%r10").unwrap(),
            vec![0x4c, 0x0f, 0xaf, 0x57, 0x08]
        );
        assert_eq!(
            encode("imull", "$7,%ecx,%eax").unwrap(),
            vec![0x6b, 0xc1, 0x07]
        );
        assert_eq!(
            encode("imulq", "$1000,%rbx,%r8").unwrap(),
            vec![0x4c, 0x69, 0xc3, 0xe8, 0x03, 0x00, 0x00]
        );
        assert_eq!(
            encode("imulq", "$9,16(%rsi),%r9").unwrap(),
            vec![0x4c, 0x6b, 0x4e, 0x10, 0x09]
        );
        assert_eq!(
            encode("imulw", "$1000,16(%rsi),%ax").unwrap(),
            vec![0x66, 0x69, 0x46, 0x10, 0xe8, 0x03]
        );
        let imul_sym = encode_with_relocs("imulq", "$sym,%rbx,%rax").unwrap();
        assert_eq!(imul_sym.bytes, vec![0x48, 0x69, 0xc3, 0, 0, 0, 0]);
        assert_eq!(imul_sym.relocations.len(), 1);
        assert_eq!(err("imulq", "$1,%rax,%xmm0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("imulb", "$1,%al,%bl"), ErrorKind::UnsupportedForm);
        assert_eq!(err("imulq", "$1,%xmm0,%rax"), ErrorKind::MissingSize);
        assert_eq!(err("imulq", "$1,%rip,%rax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("imulq", "$1,$2,%rax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("imulq", "%rax,%rbx,%rcx"), ErrorKind::UnsupportedForm);
        assert_eq!(err("imulq", ""), ErrorKind::OperandCount);
        assert_eq!(
            err("imulq", "$0x100000000,%rax,%rbx"),
            ErrorKind::ImmediateOutOfRange
        );
    }

    #[test]
    fn extended_setcc_cmov_movx_and_bit_instructions_match_gnu_as() {
        // setcc & cmovcc across all 16 condition codes + aliases
        assert_eq!(encode("sete", "%al").unwrap(), vec![0x0f, 0x94, 0xc0]);
        assert_eq!(
            encode("setne", "%dil").unwrap(),
            vec![0x40, 0x0f, 0x95, 0xc7]
        );
        assert_eq!(
            encode("setg", "%r8b").unwrap(),
            vec![0x41, 0x0f, 0x9f, 0xc0]
        );
        assert_eq!(encode("setle", "(%rdi)").unwrap(), vec![0x0f, 0x9e, 0x07]);
        assert_eq!(err("sete", "%eax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("sete", "%xmm0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("sete", "$1"), ErrorKind::UnsupportedForm);

        assert_eq!(
            encode("cmoveq", "%rbx,%rax").unwrap(),
            vec![0x48, 0x0f, 0x44, 0xc3]
        );
        assert_eq!(
            encode("cmovnel", "4(%rsi),%edx").unwrap(),
            vec![0x0f, 0x45, 0x56, 0x04]
        );
        assert_eq!(
            encode("cmovgw", "%cx,%dx").unwrap(),
            vec![0x66, 0x0f, 0x4f, 0xd1]
        );
        assert_eq!(err("cmoveq", "%rax,(%rdi)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cmoveb", "%al,%bl"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cmoveq", "%xmm0,%rax"), ErrorKind::MissingSize);
        assert_eq!(err("cmoveq", "%rip,%rax"), ErrorKind::UnsupportedForm);
        assert_eq!(err("cmoveq", "$1,%rax"), ErrorKind::UnsupportedForm);

        // movzx / movsx / movsxd
        assert_eq!(
            encode("movzbw", "%al,%bx").unwrap(),
            vec![0x66, 0x0f, 0xb6, 0xd8]
        );
        assert_eq!(
            encode("movzbl", "%cl,%edx").unwrap(),
            vec![0x0f, 0xb6, 0xd1]
        );
        assert_eq!(
            encode("movzbq", "%dil,%r8").unwrap(),
            vec![0x4c, 0x0f, 0xb6, 0xc7]
        );
        assert_eq!(
            encode("movzwl", "%si,%edi").unwrap(),
            vec![0x0f, 0xb7, 0xfe]
        );
        assert_eq!(
            encode("movzwq", "4(%rbp),%r9").unwrap(),
            vec![0x4c, 0x0f, 0xb7, 0x4d, 0x04]
        );
        assert_eq!(
            encode("movsbw", "%al,%bx").unwrap(),
            vec![0x66, 0x0f, 0xbe, 0xd8]
        );
        assert_eq!(
            encode("movsbl", "%cl,%edx").unwrap(),
            vec![0x0f, 0xbe, 0xd1]
        );
        assert_eq!(
            encode("movsbq", "%r8b,%r9").unwrap(),
            vec![0x4d, 0x0f, 0xbe, 0xc8]
        );
        assert_eq!(
            encode("movswl", "%si,%edi").unwrap(),
            vec![0x0f, 0xbf, 0xfe]
        );
        assert_eq!(
            encode("movswq", "(%rax),%r10").unwrap(),
            vec![0x4c, 0x0f, 0xbf, 0x10]
        );
        assert_eq!(err("movzbl", "%al,(%rdi)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movzbl", "%al,%rax"), ErrorKind::SizeMismatch);
        assert_eq!(err("movzbl", "%ax,%eax"), ErrorKind::SizeMismatch);
        assert_eq!(err("movzbl", "%xmm0,%eax"), ErrorKind::SizeMismatch);
        assert_eq!(
            super::encode_movx(
                &[
                    Operand::Register(lookup("eax").unwrap()),
                    Operand::Register(lookup("rax").unwrap()),
                ],
                false,
                super::Width::W32,
                super::Width::W64
            )
            .unwrap_err()
            .kind(),
            ErrorKind::UnsupportedForm
        );

        assert_eq!(
            encode("movslq", "%eax,%rax").unwrap(),
            vec![0x48, 0x63, 0xc0]
        );
        assert_eq!(
            encode("movsxd", "8(%rdi),%r11").unwrap(),
            vec![0x4c, 0x63, 0x5f, 0x08]
        );
        assert_eq!(err("movslq", "%eax,(%rdi)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("movslq", "%eax,%eax"), ErrorKind::SizeMismatch);
        assert_eq!(err("movslq", "%rax,%rbx"), ErrorKind::SizeMismatch);
        assert_eq!(err("movslq", "$1,%rax"), ErrorKind::UnsupportedForm);
    }

    #[test]
    fn extended_bit_and_atomic_instructions_match_gnu_as() {
        // bswap / bsf / bsr / popcnt / lzcnt / tzcnt / bt / bts / btr / btc / xadd / cmpxchg
        assert_eq!(encode("bswapl", "%eax").unwrap(), vec![0x0f, 0xc8]);
        assert_eq!(encode("bswapq", "%r12").unwrap(), vec![0x49, 0x0f, 0xcc]);
        assert_eq!(err("bswap", "(%rax)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("bswap", "%xmm0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("bswapw", "%ax"), ErrorKind::UnsupportedForm);

        assert_eq!(
            encode("bsfq", "%rbx,%rax").unwrap(),
            vec![0x48, 0x0f, 0xbc, 0xc3]
        );
        assert_eq!(
            encode("bsrl", "4(%rdi),%ecx").unwrap(),
            vec![0x0f, 0xbd, 0x4f, 0x04]
        );
        assert_eq!(
            encode("popcntq", "%rbx,%rax").unwrap(),
            vec![0xf3, 0x48, 0x0f, 0xb8, 0xc3]
        );
        assert_eq!(
            encode("popcntw", "%bx,%ax").unwrap(),
            vec![0xf3, 0x66, 0x0f, 0xb8, 0xc3]
        );
        assert_eq!(
            encode("lzcntl", "%ecx,%edx").unwrap(),
            vec![0xf3, 0x0f, 0xbd, 0xd1]
        );
        assert_eq!(
            encode("tzcntq", "8(%rsi),%r8").unwrap(),
            vec![0xf3, 0x4c, 0x0f, 0xbc, 0x46, 0x08]
        );

        assert_eq!(
            encode("btq", "%rcx,%rax").unwrap(),
            vec![0x48, 0x0f, 0xa3, 0xc8]
        );
        assert_eq!(
            encode("btsq", "$5,%rbx").unwrap(),
            vec![0x48, 0x0f, 0xba, 0xeb, 5]
        );
        assert_eq!(
            encode("btrl", "$3,4(%rdi)").unwrap(),
            vec![0x0f, 0xba, 0x77, 0x04, 3]
        );
        assert_eq!(
            encode("btcw", "%ax,(%rsi)").unwrap(),
            vec![0x66, 0x0f, 0xbb, 0x06]
        );
        assert_eq!(err("btb", "%al,%bl"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btb", "$1,%al"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btb", "$1,(%rdi)"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btq", "$256,%rax"), ErrorKind::ImmediateOutOfRange);
        assert_eq!(err("btq", "$1,%xmm0"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btq", "$1,$2"), ErrorKind::UnsupportedForm);
        assert_eq!(err("btq", "(%rdi),%rax"), ErrorKind::UnsupportedForm);

        assert_eq!(
            encode("xaddq", "%rax,%rbx").unwrap(),
            vec![0x48, 0x0f, 0xc1, 0xc3]
        );
        assert_eq!(
            encode("xaddb", "%cl,(%rdi)").unwrap(),
            vec![0x0f, 0xc0, 0x0f]
        );
        assert_eq!(
            encode("cmpxchgq", "%rdx,%rax").unwrap(),
            vec![0x48, 0x0f, 0xb1, 0xd0]
        );
        assert_eq!(
            encode("cmpxchgl", "%ecx,8(%rsi)").unwrap(),
            vec![0x0f, 0xb1, 0x4e, 0x08]
        );
        assert_eq!(err("xaddq", "(%rdi),%rax"), ErrorKind::UnsupportedForm);
        assert_eq!(
            super::emit_0f_rm_r_inner(
                None,
                super::Width::W64,
                0xaf,
                &Operand::Register(lookup("rax").unwrap()),
                lookup("xmm0").unwrap(),
            )
            .unwrap_err()
            .kind(),
            ErrorKind::UnsupportedForm
        );
    }

    #[test]
    fn extended_sse_and_avx_instructions_match_gnu_as() {
        // Expanded SSE & AVX ops
        for (m, o, exp) in [
            ("xorps", "%xmm1,%xmm0", &b"\x0f\x57\xc1"[..]),
            ("xorpd", "%xmm9,%xmm8", &b"\x66\x45\x0f\x57\xc1"[..]),
            ("andps", "%xmm2,%xmm3", &b"\x0f\x54\xda"[..]),
            ("andpd", "%xmm2,%xmm3", &b"\x66\x0f\x54\xda"[..]),
            ("andnps", "%xmm2,%xmm3", &b"\x0f\x55\xda"[..]),
            ("andnpd", "%xmm2,%xmm3", &b"\x66\x0f\x55\xda"[..]),
            ("orps", "%xmm2,%xmm3", &b"\x0f\x56\xda"[..]),
            ("orpd", "(%rdi),%xmm4", &b"\x66\x0f\x56\x27"[..]),
            ("sqrtps", "%xmm1,%xmm0", &b"\x0f\x51\xc1"[..]),
            ("sqrtpd", "%xmm1,%xmm0", &b"\x66\x0f\x51\xc1"[..]),
            ("sqrtss", "%xmm1,%xmm0", &b"\xf3\x0f\x51\xc1"[..]),
            ("sqrtsd", "%xmm2,%xmm3", &b"\xf2\x0f\x51\xda"[..]),
            ("minps", "%xmm1,%xmm0", &b"\x0f\x5d\xc1"[..]),
            ("minpd", "%xmm1,%xmm0", &b"\x66\x0f\x5d\xc1"[..]),
            ("minss", "%xmm1,%xmm0", &b"\xf3\x0f\x5d\xc1"[..]),
            ("minsd", "%xmm1,%xmm0", &b"\xf2\x0f\x5d\xc1"[..]),
            ("maxps", "%xmm1,%xmm0", &b"\x0f\x5f\xc1"[..]),
            ("maxpd", "%xmm1,%xmm0", &b"\x66\x0f\x5f\xc1"[..]),
            ("maxss", "%xmm1,%xmm0", &b"\xf3\x0f\x5f\xc1"[..]),
            ("maxsd", "%xmm1,%xmm0", &b"\xf2\x0f\x5f\xc1"[..]),
            ("ucomiss", "%xmm0,%xmm1", &b"\x0f\x2e\xc8"[..]),
            ("ucomisd", "%xmm0,%xmm1", &b"\x66\x0f\x2e\xc8"[..]),
            ("comiss", "%xmm0,%xmm1", &b"\x0f\x2f\xc8"[..]),
            ("comisd", "%xmm2,%xmm3", &b"\x66\x0f\x2f\xda"[..]),
            ("movss", "%xmm0,(%rdi)", &b"\xf3\x0f\x11\x07"[..]),
            ("movsd", "(%rsi),%xmm1", &b"\xf2\x0f\x10\x0e"[..]),
            ("movdqa", "%xmm0,%xmm1", &b"\x66\x0f\x6f\xc8"[..]),
            ("movdqu", "%xmm2,(%rdi)", &b"\xf3\x0f\x7f\x17"[..]),
            ("pxor", "%xmm0,%xmm0", &b"\x66\x0f\xef\xc0"[..]),
            ("por", "%xmm1,%xmm2", &b"\x66\x0f\xeb\xd1"[..]),
            ("pand", "%xmm3,%xmm4", &b"\x66\x0f\xdb\xe3"[..]),
            ("pandn", "%xmm5,%xmm6", &b"\x66\x0f\xdf\xf5"[..]),
            ("paddb", "%xmm0,%xmm1", &b"\x66\x0f\xfc\xc8"[..]),
            ("paddw", "%xmm1,%xmm2", &b"\x66\x0f\xfd\xd1"[..]),
            ("paddd", "%xmm2,%xmm3", &b"\x66\x0f\xfe\xda"[..]),
            ("paddq", "%xmm3,%xmm4", &b"\x66\x0f\xd4\xe3"[..]),
            ("psubb", "%xmm0,%xmm1", &b"\x66\x0f\xf8\xc8"[..]),
            ("psubw", "%xmm1,%xmm2", &b"\x66\x0f\xf9\xd1"[..]),
            ("psubd", "%xmm2,%xmm3", &b"\x66\x0f\xfa\xda"[..]),
            ("psubq", "%xmm3,%xmm4", &b"\x66\x0f\xfb\xe3"[..]),
            ("vandps", "%ymm1,%ymm2,%ymm3", &b"\xc5\xec\x54\xd9"[..]),
            ("vandpd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe9\x54\xd9"[..]),
            ("vandnps", "%ymm1,%ymm2,%ymm3", &b"\xc5\xec\x55\xd9"[..]),
            ("vandnpd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe9\x55\xd9"[..]),
            ("vorps", "%ymm1,%ymm2,%ymm3", &b"\xc5\xec\x56\xd9"[..]),
            ("vorpd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe9\x56\xd9"[..]),
            ("vxorps", "%ymm1,%ymm2,%ymm3", &b"\xc5\xec\x57\xd9"[..]),
            ("vxorpd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe9\x57\xd9"[..]),
            ("vmovdqa", "%ymm0,(%rdi)", &b"\xc5\xfd\x7f\x07"[..]),
            ("vmovdqu", "(%rsi),%ymm1", &b"\xc5\xfe\x6f\x0e"[..]),
            ("vpxor", "%ymm0,%ymm1,%ymm2", &b"\xc5\xf5\xef\xd0"[..]),
            ("vpor", "%ymm0,%ymm1,%ymm2", &b"\xc5\xf5\xeb\xd0"[..]),
            ("vpand", "%ymm0,%ymm1,%ymm2", &b"\xc5\xf5\xdb\xd0"[..]),
            ("vpandn", "%ymm0,%ymm1,%ymm2", &b"\xc5\xf5\xdf\xd0"[..]),
            ("vpaddb", "%ymm0,%ymm1,%ymm2", &b"\xc5\xf5\xfc\xd0"[..]),
            ("vpaddw", "%ymm0,%ymm1,%ymm2", &b"\xc5\xf5\xfd\xd0"[..]),
            ("vpaddd", "%ymm0,%ymm1,%ymm2", &b"\xc5\xf5\xfe\xd0"[..]),
            ("vpaddq", "%ymm3,%ymm4,%ymm5", &b"\xc5\xdd\xd4\xeb"[..]),
            ("vpsubb", "%xmm0,%xmm1,%xmm2", &b"\xc5\xf1\xf8\xd0"[..]),
            ("vpsubw", "%xmm0,%xmm1,%xmm2", &b"\xc5\xf1\xf9\xd0"[..]),
            ("vpsubd", "%xmm6,%xmm7,%xmm8", &b"\xc5\x41\xfa\xc6"[..]),
            ("vpsubq", "%xmm0,%xmm1,%xmm2", &b"\xc5\xf1\xfb\xd0"[..]),
        ] {
            assert_eq!(encode(m, o).unwrap(), exp, "{m} {o}");
        }
    }

    #[test]
    fn rip_relative_memory_immediate_accounts_for_trailing_immediate_in_addend() {
        let long_store = encode_with_relocs("movl", "$1, sym(%rip)").unwrap();
        assert_eq!(long_store.relocations.len(), 1);
        let long_reloc = long_store.relocations.first().unwrap();
        assert_eq!(long_reloc.offset, 2);
        assert_eq!(long_reloc.addend, -8);

        let byte_store = encode_with_relocs("movb", "$0, sym+4(%rip)").unwrap();
        assert_eq!(byte_store.relocations.len(), 1);
        let byte_reloc = byte_store.relocations.first().unwrap();
        assert_eq!(byte_reloc.offset, 2);
        assert_eq!(byte_reloc.addend, -1);
    }

    #[test]
    fn encodes_remaining_condition_codes_sse_and_avx_arithmetic_forms() {
        for (m, o, exp) in [
            ("seto", "%al", &b"\x0f\x90\xc0"[..]),
            ("setno", "%al", &b"\x0f\x91\xc0"[..]),
            ("setb", "%al", &b"\x0f\x92\xc0"[..]),
            ("setae", "%al", &b"\x0f\x93\xc0"[..]),
            ("sets", "%al", &b"\x0f\x98\xc0"[..]),
            ("setns", "%al", &b"\x0f\x99\xc0"[..]),
            ("setp", "%al", &b"\x0f\x9a\xc0"[..]),
            ("setnp", "%al", &b"\x0f\x9b\xc0"[..]),
            ("movapd", "%xmm1,%xmm0", &b"\x66\x0f\x28\xc1"[..]),
            ("movupd", "%xmm1,%xmm0", &b"\x66\x0f\x10\xc1"[..]),
            ("addpd", "%xmm1,%xmm0", &b"\x66\x0f\x58\xc1"[..]),
            ("addss", "%xmm1,%xmm0", &b"\xf3\x0f\x58\xc1"[..]),
            ("subps", "%xmm1,%xmm0", &b"\x0f\x5c\xc1"[..]),
            ("subss", "%xmm1,%xmm0", &b"\xf3\x0f\x5c\xc1"[..]),
            ("subsd", "%xmm1,%xmm0", &b"\xf2\x0f\x5c\xc1"[..]),
            ("mulps", "%xmm1,%xmm0", &b"\x0f\x59\xc1"[..]),
            ("mulpd", "%xmm1,%xmm0", &b"\x66\x0f\x59\xc1"[..]),
            ("mulsd", "%xmm1,%xmm0", &b"\xf2\x0f\x59\xc1"[..]),
            ("divps", "%xmm1,%xmm0", &b"\x0f\x5e\xc1"[..]),
            ("divpd", "%xmm1,%xmm0", &b"\x66\x0f\x5e\xc1"[..]),
            ("divss", "%xmm1,%xmm0", &b"\xf3\x0f\x5e\xc1"[..]),
            ("vmovapd", "%xmm1,%xmm0", &b"\xc5\xf9\x28\xc1"[..]),
            ("vmovupd", "%xmm1,%xmm0", &b"\xc5\xf9\x10\xc1"[..]),
            ("vaddpd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe9\x58\xd9"[..]),
            ("vaddss", "%xmm1,%xmm2,%xmm3", &b"\xc5\xea\x58\xd9"[..]),
            ("vsubps", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe8\x5c\xd9"[..]),
            ("vsubss", "%xmm1,%xmm2,%xmm3", &b"\xc5\xea\x5c\xd9"[..]),
            ("vsubsd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xeb\x5c\xd9"[..]),
            ("vmulps", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe8\x59\xd9"[..]),
            ("vmulpd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe9\x59\xd9"[..]),
            ("vmulsd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xeb\x59\xd9"[..]),
            ("vdivps", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe8\x5e\xd9"[..]),
            ("vdivpd", "%xmm1,%xmm2,%xmm3", &b"\xc5\xe9\x5e\xd9"[..]),
            ("vdivss", "%xmm1,%xmm2,%xmm3", &b"\xc5\xea\x5e\xd9"[..]),
        ] {
            assert_eq!(encode(m, o).unwrap(), exp, "{m} {o}");
        }
    }

    #[test]
    fn covers_remaining_encoder_edge_branches() {
        // GOTTPOFF in destination (operand_index != 0) is rejected.
        assert_eq!(
            err("movq", "%rax, sym@GOTTPOFF(%rip)"),
            ErrorKind::UnsupportedForm
        );
        // Empty mnemonic exercises the None branch of chars().next_back().
        assert_eq!(err("", ""), ErrorKind::UnknownMnemonic);
        // Immediate below i32::MIN exercises the lower bound of fits_i32.
        assert_eq!(
            err("addq", "$-2147483649, %rax"),
            ErrorKind::ImmediateOutOfRange
        );
        // Non-GPR operands in movx and movsxd reject with SizeMismatch.
        assert_eq!(err("movzbl", "%al, %xmm0"), ErrorKind::SizeMismatch);
        assert_eq!(err("movslq", "%eax, %xmm0"), ErrorKind::SizeMismatch);
        assert_eq!(err("movslq", "%xmm0, %rax"), ErrorKind::SizeMismatch);
        // 3-byte VEX with x_ext=true, reg_ext=false, b_ext=false.
        assert_eq!(
            encode("vmovaps", "(%rax,%r8,4), %xmm0").unwrap(),
            vec![0xc4, 0xa1, 0x78, 0x28, 0x04, 0x80]
        );
        // Non-GPR destination register in reg-to-reg mov.
        assert_eq!(err("movq", "%rax, %rip"), ErrorKind::UnsupportedForm);
        // Dot-relative offsets at i128::MIN overflow checked_sub(2) on jmp and jcc.
        assert_eq!(
            err("jmp", ". - 0x7fffffffffffffffffffffffffffffff - 1"),
            ErrorKind::ImmediateOutOfRange
        );
        assert_eq!(
            err("je", ". - 0x7fffffffffffffffffffffffffffffff - 1"),
            ErrorKind::ImmediateOutOfRange
        );
        // Invalid memory base and index registers (non-GPR and non-64-bit).
        assert_eq!(err("movq", "(%xmm0), %rax"), ErrorKind::InvalidMemory);
        assert_eq!(
            err("movq", "(%rax,%xmm0,1), %rbx"),
            ErrorKind::InvalidMemory
        );
        assert_eq!(err("movq", "(%rax,%ecx,1), %rbx"), ErrorKind::InvalidMemory);
        // Explicit zero displacement matches base-only encoding.
        assert_eq!(
            encode("movq", "0(%rax), %rbx").unwrap(),
            vec![0x48, 0x8b, 0x18]
        );
        // Suffix mismatch on single-operand r/m instruction.
        assert_eq!(err("negq", "%eax"), ErrorKind::SizeMismatch);
        // Non-GPR second register in xchg.
        assert_eq!(err("xchgq", "%rax, %xmm0"), ErrorKind::UnsupportedForm);
    }
}

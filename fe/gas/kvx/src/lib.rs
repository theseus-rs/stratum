#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use stratum_asm::{AsmModule, Expr, Instruction, MemoryOperand, Operand, Register, TargetBackend};
use stratum_asm_kvx::codec::{parse_gpr, parse_gpr_pair, parse_gpr_quad, parse_sfr};
use stratum_asm_kvx::{EU_ALL, EU_ALU, EU_BCU, EU_EXT, EU_LSU, EU_MAU, KVX_FORMS, PARALLEL_BIT};
use stratum_oir::TargetSpec;

pub use stratum_asm_kvx::Revision;

/// Classification of KVX GAS assembly errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    /// Unrecognized instruction mnemonic or unsupported revision form.
    InvalidMnemonic,
    /// Malformed syntax or missing separator (`=`, `,`, `?`, `[...]`).
    InvalidSyntax,
    /// Unexpected operand count or operand shape.
    InvalidOperand,
    /// Invalid or mismatched register name.
    InvalidRegister,
    /// Out-of-range, unaligned, or malformed immediate expression.
    InvalidImmediate,
    /// Bundle constraint or parallel-bit error.
    BundleError,
    /// Backend encoding error.
    EncodingError,
}

/// Error returned by KVX GAS parsing and encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
    message: String,
}

impl Error {
    /// Creates a new error with the given kind and message.
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    /// Returns the error classification.
    #[must_use]
    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the human-readable error message.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl core::error::Error for Error {}

/// Result type for KVX GAS operations.
pub type Result<T> = core::result::Result<T, Error>;

/// Encodes one KVX instruction (or bundle) for the default revision (`Revision::Kv3V1`).
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic, syntax, registers, or immediates are invalid.
pub fn encode(mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    encode_for_revision(Revision::Kv3V1, mnemonic, operands)
}

/// Encodes one KVX instruction (or bundle) for the specified [`Revision`].
///
/// # Errors
///
/// Returns an [`Error`] if the mnemonic, syntax, registers, or immediates are invalid or
/// unsupported in `revision`.
pub fn encode_for_revision(revision: Revision, mnemonic: &str, operands: &str) -> Result<Vec<u8>> {
    let mnem_clean = strip_line_comment(mnemonic).trim();
    if mnem_clean.is_empty() {
        return Err(Error::new(ErrorKind::InvalidMnemonic, "empty mnemonic"));
    }

    let ops_trimmed = operands.trim();
    if ops_trimmed.contains('\n') {
        return encode_bundle_lines(revision, mnem_clean, ops_trimmed);
    }

    // Single-line input (optionally terminated by `;;` or a comment).
    let (before_term, _) = split_bundle_terminator(ops_trimmed);
    let ops_clean = strip_line_comment(before_term).trim();
    encode_single_syllable_group(revision, mnem_clean, ops_clean)
}

fn encode_bundle_lines(
    revision: Revision,
    first_mnemonic: &str,
    rest_operands: &str,
) -> Result<Vec<u8>> {
    let mut full = String::from(first_mnemonic);
    full.push(' ');
    full.push_str(rest_operands);

    let mut out = Vec::new();
    let mut current_bundle: Vec<(u8, u32, Vec<u32>)> = Vec::new();

    for raw_line in full.lines() {
        let mut line = raw_line.trim();
        while !line.is_empty() {
            if let Some(idx) = line.find(";;") {
                let head = strip_line_comment(line.get(..idx).unwrap_or("")).trim();
                if !head.is_empty() {
                    let (mnem, ops) = split_mnemonic_operands(head);
                    let encoded = encode_to_words(revision, mnem, ops)?;
                    current_bundle.push(encoded);
                }
                flush_bundle(&mut current_bundle, &mut out);
                line = line.get(idx + 2..).unwrap_or("").trim();
            } else {
                let clean = strip_line_comment(line).trim();
                if !clean.is_empty() {
                    let (mnem, ops) = split_mnemonic_operands(clean);
                    let encoded = encode_to_words(revision, mnem, ops)?;
                    current_bundle.push(encoded);
                }
                break;
            }
        }
    }

    if !current_bundle.is_empty() {
        flush_bundle(&mut current_bundle, &mut out);
    }
    Ok(out)
}

fn flush_bundle(bundle: &mut Vec<(u8, u32, Vec<u32>)>, out: &mut Vec<u8>) {
    if bundle.is_empty() {
        return;
    }
    // Order base syllables by EU (BCU < ALU < MAU < LSU < ALL < EXT) and place IMMX words last.
    let mut base_syllables: Vec<(u8, u32)> = Vec::new();
    let mut ext_syllables: Vec<u32> = Vec::new();
    for (eu, first, tail) in bundle.drain(..) {
        base_syllables.push((eu, first & !PARALLEL_BIT));
        for ext in tail {
            ext_syllables.push(ext & !PARALLEL_BIT);
        }
    }
    base_syllables.sort_by_key(|(eu, _)| eu_sort_rank(*eu));

    let mut all_words: Vec<u32> = Vec::with_capacity(base_syllables.len() + ext_syllables.len());
    for (_, w) in base_syllables {
        all_words.push(w);
    }
    for w in ext_syllables {
        all_words.push(w);
    }

    let last = all_words.len().saturating_sub(1);
    for (idx, word) in all_words.iter().enumerate() {
        let encoded = if idx < last {
            *word | PARALLEL_BIT
        } else {
            *word & !PARALLEL_BIT
        };
        out.extend_from_slice(&encoded.to_le_bytes());
    }
}

const fn eu_sort_rank(eu: u8) -> u8 {
    match eu {
        EU_BCU => 0,
        EU_ALU => 1,
        EU_MAU => 2,
        EU_LSU => 3,
        EU_ALL => 4,
        EU_EXT => 5,
        _ => 6,
    }
}

fn split_mnemonic_operands(line: &str) -> (&str, &str) {
    let trimmed = line.trim();
    if let Some(pos) = trimmed.find(char::is_whitespace) {
        let mnem = trimmed.get(..pos).unwrap_or(trimmed);
        let ops = trimmed.get(pos..).unwrap_or("").trim();
        (mnem, ops)
    } else {
        (trimmed, "")
    }
}

fn split_bundle_terminator(s: &str) -> (&str, bool) {
    if let Some(idx) = s.find(";;") {
        (s.get(..idx).unwrap_or(""), true)
    } else {
        (s, false)
    }
}

fn strip_line_comment(s: &str) -> &str {
    // Strip `# ...`, `// ...`, or single `; ...` (not `;;`).
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = *bytes.get(i).unwrap_or(&0);
        if b == b'#' {
            return s.get(..i).unwrap_or("");
        }
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            return s.get(..i).unwrap_or("");
        }
        if b == b';' {
            if bytes.get(i + 1) == Some(&b';') {
                i += 2;
                continue;
            }
            return s.get(..i).unwrap_or("");
        }
        i += 1;
    }
    s
}

fn encode_single_syllable_group(
    revision: Revision,
    mnemonic: &str,
    operands: &str,
) -> Result<Vec<u8>> {
    let (_, first, tail) = encode_to_words(revision, mnemonic, operands)?;
    let mut out = Vec::with_capacity((1 + tail.len()) * 4);
    out.extend_from_slice(&first.to_le_bytes());
    for w in tail {
        out.extend_from_slice(&w.to_le_bytes());
    }
    Ok(out)
}

fn bytes_to_words(bytes: &[u8]) -> Result<(u32, Vec<u32>)> {
    let (chunks, remainder) = bytes.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(Error::new(
            ErrorKind::EncodingError,
            "encoded KVX instruction is not 4-byte aligned",
        ));
    }
    let Some((&first_arr, tail_chunks)) = chunks.split_first() else {
        return Err(Error::new(
            ErrorKind::EncodingError,
            "encoded KVX instruction is empty",
        ));
    };
    let first = u32::from_le_bytes(first_arr);
    let mut ext = Vec::with_capacity(tail_chunks.len());
    for &arr in tail_chunks {
        ext.push(u32::from_le_bytes(arr));
    }
    Ok((first, ext))
}

fn encode_to_words(
    revision: Revision,
    mnemonic: &str,
    operands: &str,
) -> Result<(u8, u32, Vec<u32>)> {
    let mnem_lower = mnemonic.to_ascii_lowercase();
    let ops = operands.trim();

    let mut module = AsmModule::from_target_spec(TargetSpec::kvx());
    let mode_sym = module.intern(revision.mode_name()).map_err(map_asm_error)?;
    module.target_mut().mode = Some(mode_sym);

    let parsed_operands = parse_operands_for_mnemonic(&mut module, &mnem_lower, ops)?;
    let mnem_sym = module.intern(&mnem_lower).map_err(map_asm_error)?;
    let mut instruction = Instruction::new(0, mnem_sym);
    instruction.operands = parsed_operands;

    let bytes = stratum_asm_kvx::backend()
        .encode_instruction(&module, &instruction)
        .map_err(map_asm_error)?;
    let (first, ext) = bytes_to_words(&bytes)?;

    let eu = lookup_eu(&mnem_lower);
    Ok((eu, first, ext))
}

fn lookup_eu(mnemonic: &str) -> u8 {
    if matches!(mnemonic, "set" | "wfxl" | "wfxm" | "iget") {
        return EU_BCU;
    }
    let base = mnemonic.split('.').next().unwrap_or(mnemonic);
    KVX_FORMS
        .iter()
        .find(|f| f.mnemonic == mnemonic || (f.fp_rounding && f.mnemonic == base))
        .map_or(EU_ALU, |f| f.eu)
}

fn map_asm_error(err: stratum_asm::Error) -> Error {
    match err {
        stratum_asm::Error::ValueOutOfRange(msg) => Error::new(
            ErrorKind::InvalidImmediate,
            format_err("value out of range", msg),
        ),
        stratum_asm::Error::Unsupported(msg) => {
            if msg.contains("mnemonic") {
                Error::new(ErrorKind::InvalidMnemonic, format_err("unsupported", msg))
            } else if msg.contains("register") {
                Error::new(ErrorKind::InvalidRegister, format_err("unsupported", msg))
            } else {
                Error::new(ErrorKind::InvalidOperand, format_err("unsupported", msg))
            }
        }
        stratum_asm::Error::Malformed(msg) => {
            Error::new(ErrorKind::InvalidSyntax, format_err("malformed", msg))
        }
        other => Error::new(ErrorKind::EncodingError, other.to_string()),
    }
}

fn format_err(prefix: &str, msg: &str) -> String {
    let mut out = String::from(prefix);
    out.push_str(": ");
    out.push_str(msg);
    out
}

fn is_known_mnemonic(mnemonic: &str) -> bool {
    if matches!(mnemonic, "set" | "wfxl" | "wfxm" | "iget") {
        return true;
    }
    if KVX_FORMS.iter().any(|f| f.mnemonic == mnemonic) {
        return true;
    }
    if let Some((base, suffix)) = mnemonic.split_once('.') {
        return stratum_asm_kvx::parse_fp_rounding(suffix).is_some()
            && KVX_FORMS
                .iter()
                .any(|f| f.mnemonic == base && f.fp_rounding);
    }
    false
}

fn parse_operands_for_mnemonic(
    module: &mut AsmModule,
    mnemonic: &str,
    ops: &str,
) -> Result<Vec<Operand>> {
    if !is_known_mnemonic(mnemonic) {
        return Err(Error::new(
            ErrorKind::InvalidMnemonic,
            format_err("unknown mnemonic", mnemonic),
        ));
    }
    // 1. Zero-operand instructions
    if is_zero_op(mnemonic) {
        if !ops.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "instruction takes no operands",
            ));
        }
        return Ok(Vec::new());
    }

    // 2. Single GPR: syncgroup, waitit, igoto, icall, iget
    if matches!(
        mnemonic,
        "syncgroup" | "waitit" | "igoto" | "icall" | "iget"
    ) {
        let reg = parse_gpr_operand(module, ops)?;
        return Ok(alloc::vec![reg]);
    }

    // 3. Single immediate: scall, immx.alu, immx.lsu
    if matches!(mnemonic, "scall" | "immx.alu" | "immx.lsu") {
        let imm = parse_imm_operand(ops)?;
        return Ok(alloc::vec![imm]);
    }

    // 4. Branch: goto, call
    if matches!(mnemonic, "goto" | "call") {
        let target = parse_branch_target(ops)?;
        return Ok(alloc::vec![target]);
    }

    // 5. loopdo <rcount>, <target>
    if mnemonic == "loopdo" {
        let (left, right) = split_once_required(ops, ',', "loopdo expects `<rcount>, <target>`")?;
        let rcount = parse_gpr_operand(module, left)?;
        let target = parse_branch_target(right)?;
        return Ok(alloc::vec![rcount, target]);
    }

    // 6. cb.<cond> <rc> ? <target>
    if mnemonic.starts_with("cb.") {
        let (left, right) = split_once_required(ops, '?', "cb.* expects `<rc> ? <target>`")?;
        let rc = parse_gpr_operand(module, left)?;
        let target = parse_branch_target(right)?;
        return Ok(alloc::vec![rc, target]);
    }

    // 7. get <rd> = <sfr>
    if mnemonic == "get" {
        let (left, right) = split_once_required(ops, '=', "get expects `<rd> = <sfr>`")?;
        let rd = parse_gpr_operand(module, left)?;
        let sfr = parse_sfr_operand(module, right)?;
        return Ok(alloc::vec![rd, sfr]);
    }

    // 8. set <sfr> = <rs1>, wfxl <sfr>, <rs1>, wfxm <sfr>, <rs1>
    if mnemonic == "set" {
        let (left, right) = split_once_required(ops, '=', "set expects `<sfr> = <rs1>`")?;
        let sfr = parse_sfr_operand(module, left)?;
        let rs1 = parse_gpr_operand(module, right)?;
        return Ok(alloc::vec![sfr, rs1]);
    }
    if matches!(mnemonic, "wfxl" | "wfxm") {
        let (left, right) = split_once_required(ops, ',', "wfxl/wfxm expects `<sfr>, <rs1>`")?;
        let sfr = parse_sfr_operand(module, left)?;
        let rs1 = parse_gpr_operand(module, right)?;
        return Ok(alloc::vec![sfr, rs1]);
    }

    // 9. cmoved.<cond> <rc> ? <rd> = <rs1|imm>
    if mnemonic.starts_with("cmoved.") {
        let (cond_part, assign_part) =
            split_once_required(ops, '?', "cmoved.* expects `<rc> ? <rd> = <src>`")?;
        let (rd_part, rhs_part) =
            split_once_required(assign_part, '=', "cmoved.* expects `<rc> ? <rd> = <src>`")?;
        let rc = parse_gpr_operand(module, cond_part)?;
        let rd = parse_gpr_operand(module, rd_part)?;
        let rhs = parse_gpr_or_imm_operand(module, rhs_part)?;
        return Ok(alloc::vec![rc, rd, rhs]);
    }

    // 10. Cache ops without `=`: dtouchl, dzerol, dinvall <disp>[<rs1>]
    if matches!(mnemonic, "dtouchl" | "dzerol" | "dinvall") {
        let mem = parse_memory_operand(module, ops, false)?;
        return Ok(alloc::vec![mem]);
    }

    // 11. All remaining forms use `<lhs> = <rhs>`
    parse_assign_operands(module, mnemonic, ops)
}

fn parse_assign_operands(
    module: &mut AsmModule,
    mnemonic: &str,
    ops: &str,
) -> Result<Vec<Operand>> {
    let (lhs, rhs) = split_once_required(ops, '=', "expected `=` in operand list")?;

    // Store: `<mem> = <rs>` (lhs contains `[`)
    if lhs.contains('[') {
        let mem = parse_memory_operand(module, lhs, true)?;
        let src = if matches!(mnemonic, "sq" | "acswapw" | "acswapd") {
            parse_gpr_pair_operand(module, rhs)?
        } else if mnemonic == "so" {
            parse_gpr_quad_operand(module, rhs)?
        } else {
            parse_gpr_operand(module, rhs)?
        };
        return Ok(alloc::vec![mem, src]);
    }

    // Load: `<rd> = <mem>` (rhs contains `[`)
    if rhs.contains('[') {
        let rd = if mnemonic == "lq" {
            parse_gpr_pair_operand(module, lhs)?
        } else if mnemonic == "lo" {
            parse_gpr_quad_operand(module, lhs)?
        } else {
            parse_gpr_operand(module, lhs)?
        };
        let mem = parse_memory_operand(module, rhs, true)?;
        return Ok(alloc::vec![rd, mem]);
    }

    // ALU / MAU / make: `<rd> = ...`
    let rd = parse_gpr_operand(module, lhs)?;
    if mnemonic == "make" {
        let imm = parse_imm_operand(rhs)?;
        return Ok(alloc::vec![rd, imm]);
    }

    // Bitfield: `<rd> = <rs1>, <stop>, <start>`
    if matches!(mnemonic, "extfz" | "extfs" | "insf") {
        let (rs1_str, rest) =
            split_once_required(rhs, ',', "bitfield op expects `<rs1>, <stop>, <start>`")?;
        let (stop_str, start_str) =
            split_once_required(rest, ',', "bitfield op expects `<rs1>, <stop>, <start>`")?;
        let rs1 = parse_gpr_operand(module, rs1_str)?;
        let stop = parse_imm_operand(stop_str)?;
        let start = parse_imm_operand(start_str)?;
        return Ok(alloc::vec![rd, rs1, stop, start]);
    }

    // Binary or unary: check if rhs contains `,`
    if let Some((arg1, arg2)) = rhs.split_once(',') {
        let rs1 = parse_gpr_operand(module, arg1)?;
        let rhs2 = parse_gpr_or_imm_operand(module, arg2)?;
        Ok(alloc::vec![rd, rs1, rhs2])
    } else {
        let rs1 = parse_gpr_operand(module, rhs)?;
        Ok(alloc::vec![rd, rs1])
    }
}

fn is_zero_op(mnemonic: &str) -> bool {
    matches!(
        mnemonic,
        "nop"
            | "ret"
            | "rfe"
            | "await"
            | "barrier"
            | "sleep"
            | "stop"
            | "fence"
            | "d1inval"
            | "tlbread"
            | "tlbwrite"
            | "tlbprobe"
            | "tlbdinval"
            | "tlbiinval"
            | "errop"
    )
}

fn split_once_required<'a>(s: &'a str, sep: char, msg: &str) -> Result<(&'a str, &'a str)> {
    let (a, b) = s
        .split_once(sep)
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, msg))?;
    Ok((a.trim(), b.trim()))
}

fn make_register(
    module: &mut AsmModule,
    canonical_name: &str,
    class: &str,
    index: u8,
) -> Result<Register> {
    let name_sym = module.intern(canonical_name).map_err(map_asm_error)?;
    let class_sym = module.intern(class).map_err(map_asm_error)?;
    Ok(Register {
        name: name_sym,
        class: Some(class_sym),
        index: Some(u16::from(index)),
    })
}

fn parse_gpr_register(module: &mut AsmModule, text: &str) -> Result<Register> {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let idx = parse_gpr(&lower).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidRegister,
            format_err("invalid GPR register", trimmed),
        )
    })?;
    make_register(module, &lower, "gpr", idx)
}

fn parse_gpr_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    Ok(Operand::Register(parse_gpr_register(module, text)?))
}

fn parse_gpr_pair_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let idx = parse_gpr_pair(&lower).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidRegister,
            format_err("invalid GPR pair register", trimmed),
        )
    })?;
    Ok(Operand::Register(make_register(
        module, &lower, "gpr_pair", idx,
    )?))
}

fn parse_gpr_quad_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let idx = parse_gpr_quad(&lower).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidRegister,
            format_err("invalid GPR quad register", trimmed),
        )
    })?;
    Ok(Operand::Register(make_register(
        module, &lower, "gpr_quad", idx,
    )?))
}

fn parse_sfr_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let idx = parse_sfr(&lower).ok_or_else(|| {
        Error::new(
            ErrorKind::InvalidRegister,
            format_err("invalid SFR register", trimmed),
        )
    })?;
    Ok(Operand::Register(make_register(
        module, &lower, "sfr", idx,
    )?))
}

fn parse_gpr_or_imm_operand(module: &mut AsmModule, text: &str) -> Result<Operand> {
    let trimmed = text.trim();
    if trimmed.starts_with('$') {
        parse_gpr_operand(module, trimmed)
    } else {
        parse_imm_operand(trimmed)
    }
}

fn parse_imm_operand(text: &str) -> Result<Operand> {
    let val = eval_int_expr(text.trim())?;
    Ok(Operand::Immediate(Expr::Integer(val)))
}

fn parse_branch_target(text: &str) -> Result<Operand> {
    let trimmed = text.trim();
    if trimmed == "." {
        return Ok(Operand::Immediate(Expr::Integer(0)));
    }
    let val = eval_int_expr(trimmed)?;
    Ok(Operand::Immediate(Expr::Integer(val)))
}

fn parse_memory_operand(
    module: &mut AsmModule,
    text: &str,
    allow_index_reg: bool,
) -> Result<Operand> {
    let trimmed = text.trim();
    let open = trimmed
        .find('[')
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, "expected `[` in memory operand"))?;
    let close = trimmed
        .rfind(']')
        .ok_or_else(|| Error::new(ErrorKind::InvalidSyntax, "expected `]` in memory operand"))?;
    if close <= open || !trimmed.get(close + 1..).unwrap_or("").trim().is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            "malformed memory operand brackets",
        ));
    }

    let prefix = trimmed.get(..open).unwrap_or("").trim();
    let base_str = trimmed.get(open + 1..close).unwrap_or("").trim();
    if prefix.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidSyntax,
            "KVX memory operand requires explicit displacement or index register",
        ));
    }
    let base_reg = parse_gpr_register(module, base_str)?;

    let mut mem = MemoryOperand::new();
    mem.base = Some(base_reg);

    if prefix.starts_with('$') {
        if !allow_index_reg {
            return Err(Error::new(
                ErrorKind::InvalidOperand,
                "indexed addressing not supported for this instruction",
            ));
        }
        let idx_reg = parse_gpr_register(module, prefix)?;
        mem.index = Some(idx_reg);
    } else {
        let disp = eval_int_expr(prefix)?;
        mem.displacement = Some(Expr::Integer(disp));
    }

    Ok(Operand::Memory(mem))
}

struct ExprParser<'a> {
    src: &'a str,
    pos: usize,
}

impl<'a> ExprParser<'a> {
    const fn new(s: &'a str) -> Self {
        Self { src: s, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self
            .src
            .as_bytes()
            .get(self.pos)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.pos += 1;
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.src.as_bytes().get(self.pos).copied()
    }

    fn peek2(&mut self) -> Option<(u8, u8)> {
        self.skip_ws();
        let bytes = self.src.as_bytes();
        Some((*bytes.get(self.pos)?, *bytes.get(self.pos + 1)?))
    }

    fn parse_expr(&mut self) -> Result<i128> {
        self.parse_bitor()
    }

    fn parse_bitor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_bitxor()?;
        while self.peek() == Some(b'|') {
            self.pos += 1;
            let rhs = self.parse_bitxor()?;
            lhs |= rhs;
        }
        Ok(lhs)
    }

    fn parse_bitxor(&mut self) -> Result<i128> {
        let mut lhs = self.parse_bitand()?;
        while self.peek() == Some(b'^') {
            self.pos += 1;
            let rhs = self.parse_bitand()?;
            lhs ^= rhs;
        }
        Ok(lhs)
    }

    fn parse_bitand(&mut self) -> Result<i128> {
        let mut lhs = self.parse_shift()?;
        while self.peek() == Some(b'&') {
            self.pos += 1;
            let rhs = self.parse_shift()?;
            lhs &= rhs;
        }
        Ok(lhs)
    }

    fn parse_shift(&mut self) -> Result<i128> {
        let mut lhs = self.parse_add()?;
        loop {
            match self.peek2() {
                Some((b'<', b'<')) => {
                    self.pos += 2;
                    let rhs = self.parse_add()?;
                    let sh = u32::try_from(rhs).map_err(|_| {
                        Error::new(ErrorKind::InvalidImmediate, "invalid shift amount")
                    })?;
                    lhs = lhs
                        .checked_shl(sh)
                        .ok_or_else(|| Error::new(ErrorKind::InvalidImmediate, "shift overflow"))?;
                }
                Some((b'>', b'>')) => {
                    self.pos += 2;
                    let rhs = self.parse_add()?;
                    let sh = u32::try_from(rhs).map_err(|_| {
                        Error::new(ErrorKind::InvalidImmediate, "invalid shift amount")
                    })?;
                    lhs = lhs
                        .checked_shr(sh)
                        .ok_or_else(|| Error::new(ErrorKind::InvalidImmediate, "shift overflow"))?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_add(&mut self) -> Result<i128> {
        let mut lhs = self.parse_mul()?;
        loop {
            match self.peek() {
                Some(b'+') => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    lhs = lhs.checked_add(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::InvalidImmediate, "integer overflow")
                    })?;
                }
                Some(b'-') => {
                    self.pos += 1;
                    let rhs = self.parse_mul()?;
                    lhs = lhs.checked_sub(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::InvalidImmediate, "integer overflow")
                    })?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<i128> {
        let mut lhs = self.parse_unary()?;
        loop {
            match self.peek() {
                Some(b'*') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = lhs.checked_mul(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::InvalidImmediate, "integer overflow")
                    })?;
                }
                Some(b'/') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = lhs.checked_div(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::InvalidImmediate, "division by zero")
                    })?;
                }
                Some(b'%') => {
                    self.pos += 1;
                    let rhs = self.parse_unary()?;
                    lhs = lhs.checked_rem(rhs).ok_or_else(|| {
                        Error::new(ErrorKind::InvalidImmediate, "division by zero")
                    })?;
                }
                _ => break,
            }
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<i128> {
        match self.peek() {
            Some(b'-') => {
                self.pos += 1;
                let inner = self.parse_unary()?;
                inner
                    .checked_neg()
                    .ok_or_else(|| Error::new(ErrorKind::InvalidImmediate, "integer overflow"))
            }
            Some(b'+') => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(b'~') => {
                self.pos += 1;
                let inner = self.parse_unary()?;
                Ok(!inner)
            }
            _ => self.parse_atom(),
        }
    }

    fn parse_atom(&mut self) -> Result<i128> {
        match self.peek() {
            Some(b'(') => {
                self.pos += 1;
                let val = self.parse_expr()?;
                if self.peek() != Some(b')') {
                    return Err(Error::new(
                        ErrorKind::InvalidSyntax,
                        "unclosed parenthesis in immediate expression",
                    ));
                }
                self.pos += 1;
                Ok(val)
            }
            Some(b) if b.is_ascii_digit() => self.parse_number(),
            _ => Err(Error::new(
                ErrorKind::InvalidImmediate,
                "expected integer literal",
            )),
        }
    }

    fn parse_number(&mut self) -> Result<i128> {
        let start = self.pos;
        while self
            .src
            .as_bytes()
            .get(self.pos)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            self.pos += 1;
        }
        let token = self.src.get(start..self.pos).unwrap_or("");
        let clean: String = token.chars().filter(|&c| c != '_').collect();
        let (radix, digits) = if let Some(rest) = clean
            .strip_prefix("0x")
            .or_else(|| clean.strip_prefix("0X"))
        {
            (16, rest)
        } else if let Some(rest) = clean
            .strip_prefix("0b")
            .or_else(|| clean.strip_prefix("0B"))
        {
            (2, rest)
        } else if let Some(rest) = clean
            .strip_prefix("0o")
            .or_else(|| clean.strip_prefix("0O"))
        {
            (8, rest)
        } else if clean.len() > 1 && clean.starts_with('0') {
            (8, clean.as_str())
        } else {
            (10, clean.as_str())
        };
        if digits.is_empty() {
            return Err(Error::new(
                ErrorKind::InvalidImmediate,
                "empty integer literal",
            ));
        }
        i128::from_str_radix(digits, radix).map_err(|_| {
            Error::new(
                ErrorKind::InvalidImmediate,
                format_err("invalid integer literal", token),
            )
        })
    }
}

fn eval_int_expr(s: &str) -> Result<i128> {
    let mut parser = ExprParser::new(s);
    let value = parser.parse_expr()?;
    if parser.peek().is_some() {
        return Err(Error::new(
            ErrorKind::InvalidImmediate,
            format_err("trailing tokens in immediate expression", s),
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::error::Error as _;

    fn words_from_bytes(bytes: &[u8]) -> Vec<u32> {
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&chunk| u32::from_le_bytes(chunk))
            .collect()
    }

    #[test]
    fn encodes_all_operand_forms() {
        assert_eq!(words_from_bytes(&encode("nop", "").unwrap()), [0x7f03_f000]);
        assert_eq!(
            words_from_bytes(&encode("nop", ";;").unwrap()),
            [0x7f03_f000]
        );
        assert_eq!(words_from_bytes(&encode("ret", "").unwrap()), [0x0fd0_0000]);
        assert_eq!(words_from_bytes(&encode("rfe", "").unwrap()), [0x0fd4_0000]);
        assert_eq!(
            words_from_bytes(&encode("syncgroup", "$r1").unwrap()),
            [0x0fb4_0001]
        );
        assert_eq!(
            words_from_bytes(&encode("iget", "$r5").unwrap()),
            [0x0fcc_0005]
        );
        assert_eq!(
            words_from_bytes(&encode("scall", "1").unwrap()),
            [0x0fe0_0001]
        );
        assert_eq!(
            words_from_bytes(&encode("immx.alu", "1").unwrap()),
            [0x0000_0001]
        );
        assert_eq!(
            words_from_bytes(&encode("immx.lsu", "1").unwrap()),
            [0x1800_0001]
        );
        assert_eq!(
            words_from_bytes(&encode("goto", ".").unwrap()),
            [0x1000_0000]
        );
        assert_eq!(
            words_from_bytes(&encode("call", "16").unwrap()),
            [0x1800_0004]
        );
        assert_eq!(
            words_from_bytes(&encode("loopdo", "$r0, .").unwrap()),
            [0x0f00_0000]
        );
        assert_eq!(
            words_from_bytes(&encode("loopdo", "$r1, 16").unwrap()),
            [0x0f00_0101]
        );
        assert_eq!(
            words_from_bytes(&encode("cb.dnez", "$r0 ? .").unwrap()),
            [0x0800_0000]
        );
        assert_eq!(
            words_from_bytes(&encode("cb.dnez", "$r0 ? 16").unwrap()),
            [0x0800_0100]
        );
        assert_eq!(
            words_from_bytes(&encode("get", "$r0 = $ra").unwrap()),
            [0x0fc4_00c0]
        );
        assert_eq!(
            words_from_bytes(&encode("set", "$ra = $r5").unwrap()),
            [0x0fc0_00c5]
        );
        assert_eq!(
            words_from_bytes(&encode("wfxl", "$pcr, $r5").unwrap()),
            [0x0fb8_0085]
        );
        assert_eq!(
            words_from_bytes(&encode("wfxm", "$pcr, $r5").unwrap()),
            [0x0fbc_0085]
        );
        assert_eq!(encode("cmoved.dnez", "$r0 ? $r1 = $r2").unwrap().len(), 4);
        assert_eq!(encode("cmoved.dnez", "$r0 ? $r1 = 5").unwrap().len(), 4);
        assert_eq!(encode("dtouchl", "0[$r1]").unwrap().len(), 4);
        assert_eq!(encode("dzerol", "0[$r1]").unwrap().len(), 4);
        assert_eq!(encode("dinvall", "0[$r1]").unwrap().len(), 4);
    }

    #[test]
    fn encodes_memory_alu_bitfield_and_fp_forms() {
        assert_eq!(encode("sd", "0[$r1] = $r2").unwrap().len(), 4);
        assert_eq!(encode("sd", "$r3[$r1] = $r2").unwrap().len(), 4);
        assert_eq!(encode("sq", "0[$r1] = $r2r3").unwrap().len(), 4);
        assert_eq!(encode("acswapw", "0[$r1] = $r2r3").unwrap().len(), 4);
        assert_eq!(encode("acswapd", "0[$r1] = $r2r3").unwrap().len(), 4);
        assert_eq!(encode("so", "0[$r1] = $r0r1r2r3").unwrap().len(), 4);
        assert_eq!(encode("ld", "$r3 = 0x123456[$r4]").unwrap().len(), 8);
        assert_eq!(encode("ld", "$r3 = $r2[$r4]").unwrap().len(), 4);
        assert_eq!(encode("lq", "$r0r1 = 16[$r2]").unwrap().len(), 4);
        assert_eq!(encode("lo", "$r4r5r6r7 = -32[$r8]").unwrap().len(), 4);
        assert_eq!(
            encode("make", "$r2 = 0x123456789abcdef0").unwrap().len(),
            12
        );
        assert_eq!(encode("extfz", "$r0 = $r1, 7, 0").unwrap().len(), 4);
        assert_eq!(encode("extfs", "$r0 = $r1, 7, 0").unwrap().len(), 4);
        assert_eq!(encode("insf", "$r0 = $r1, 7, 0").unwrap().len(), 4);
        assert_eq!(encode("copyw", "$r0 = $r1").unwrap().len(), 4);
        assert_eq!(encode("addw", "$r0 = $r1, $r2").unwrap().len(), 4);
        assert_eq!(encode("addd", "$r0 = $r1, 5").unwrap().len(), 4);
        assert_eq!(encode("faddw.rn.s", "$r0 = $r1, $r2").unwrap().len(), 4);
        assert_eq!(encode("fmulw.rn.s", "$r0 = $r1, $r2").unwrap().len(), 4);
        assert_eq!(
            encode_for_revision(Revision::Kv3V2, "ffmaw.rn", "$r0 = $r1, $r2")
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn encodes_bundles_comments_and_eu_sorting() {
        // Comments on single lines.
        assert_eq!(
            words_from_bytes(&encode("nop", "# trailing hash comment").unwrap()),
            [0x7f03_f000]
        );
        assert_eq!(
            words_from_bytes(&encode("nop", "// trailing slash comment").unwrap()),
            [0x7f03_f000]
        );
        assert_eq!(
            words_from_bytes(&encode("nop", "; trailing single semicolon").unwrap()),
            [0x7f03_f000]
        );
        assert_eq!(strip_line_comment("nop;;next;comment"), "nop;;next");
        assert_eq!(strip_line_comment("8 / 2 // comment"), "8 / 2 ");

        // Multi-line bundle covering all 6 execution units, comments, empty `;;`, and
        // trailing non-terminated bundle.
        let bundle = encode(
            "immx.alu",
            "1\nrfe\nld $r3 = 8[$r4]\nfaddw.rn.s $r0 = $r1, $r2\naddd $r2 = $r3, 0x123456\nret ;;\n# comment only\n;; ;;\nnop\nret",
        )
        .unwrap();
        let words = words_from_bytes(&bundle);
        assert_eq!(words.len(), 9);
        assert_eq!(words.get(6).copied().unwrap() & PARALLEL_BIT, 0);
        assert_eq!(words.get(8).copied().unwrap() & PARALLEL_BIT, 0);

        // Multi-line bundle ending with standalone `;;`.
        let terminated = encode("nop", ";;\nret\n;;").unwrap();
        assert_eq!(words_from_bytes(&terminated).len(), 2);

        // Direct check of fallback rank.
        assert_eq!(eu_sort_rank(0xff), 6);
    }

    #[test]
    fn evaluates_immediate_expressions_and_errors() {
        assert_eq!(eval_int_expr(" 1 | 2 ").unwrap(), 3);
        assert_eq!(eval_int_expr("3 ^ 1").unwrap(), 2);
        assert_eq!(eval_int_expr("3 & 1").unwrap(), 1);
        assert_eq!(eval_int_expr("1 << 3").unwrap(), 8);
        assert_eq!(eval_int_expr("16 >> 2").unwrap(), 4);
        assert_eq!(eval_int_expr("1 + 2 - 1").unwrap(), 2);
        assert_eq!(eval_int_expr("(2 * 6) / 3 % 3").unwrap(), 1);
        assert_eq!(eval_int_expr("+5 + -2 + ~0").unwrap(), 2);
        assert_eq!(eval_int_expr("0x10 + 0X10").unwrap(), 32);
        assert_eq!(eval_int_expr("0b101 + 0B010").unwrap(), 7);
        assert_eq!(eval_int_expr("0o10 + 0O10 + 010").unwrap(), 24);
        assert_eq!(eval_int_expr("0 + 1_000").unwrap(), 1000);

        // Expression errors.
        assert_eq!(
            eval_int_expr("1 << -1").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("1 << 200").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("8 >> -1").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("8 >> 200").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff + 1")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("(-0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff - 1) - 1")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff * 2")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("8 / 0").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("8 % 0").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("-(-0x7fff_ffff_ffff_ffff_ffff_ffff_ffff_ffff - 1)")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("(1 + 2").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            eval_int_expr("abc").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("0x").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("0xZZ").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            eval_int_expr("1 2").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive validation and mapping error test matrix"
    )]
    fn reports_all_validation_and_mapping_errors() {
        let empty = encode("", "").unwrap_err();
        assert_eq!(empty.kind(), ErrorKind::InvalidMnemonic);
        assert_eq!(empty.message(), "empty mnemonic");
        assert_eq!(empty.to_string(), "empty mnemonic");
        assert!(empty.source().is_none());

        assert_eq!(
            encode("# comment", "").unwrap_err().kind(),
            ErrorKind::InvalidMnemonic
        );
        assert_eq!(
            encode("bogusop", "").unwrap_err().kind(),
            ErrorKind::InvalidMnemonic
        );
        assert_eq!(
            encode("faddw.bogus", "$r0 = $r1, $r2").unwrap_err().kind(),
            ErrorKind::InvalidMnemonic
        );
        assert_eq!(
            encode("addw.rn.s", "$r0 = $r1, $r2").unwrap_err().kind(),
            ErrorKind::InvalidMnemonic
        );
        assert_eq!(
            encode("bogus.rn.s", "").unwrap_err().kind(),
            ErrorKind::InvalidMnemonic
        );
        assert_eq!(
            encode("nop", "$r0").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        assert_eq!(
            encode("addw", "$r0, $r1, $r2").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("loopdo", "$r0").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("cb.dnez", "$r0").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("get", "$r0").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("set", "$ra").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("wfxl", "$pcr").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("cmoved.dnez", "$r0").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("cmoved.dnez", "$r0 ? $r1").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("extfz", "$r0 = $r1").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("extfz", "$r0 = $r1, 7").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );

        assert_eq!(
            encode("addw", "$r99 = $r1, $r2").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("lq", "$r1r2 = 0[$r0]").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("lo", "$r1r2r3r4 = 0[$r0]").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("get", "$r0 = $bogus").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );

        assert_eq!(
            encode("dtouchl", "0").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("ld", "$r0 = 0[$r1").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("ld", "$r0 = 0]$r1[").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("ld", "$r0 = 0[$r1]extra").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("lwz", "$r0 = [$r1]").unwrap_err().kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            encode("dtouchl", "$r2[$r1]").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        assert_eq!(
            encode_for_revision(Revision::Kv3V2, "dzerol", "0[$r1]")
                .unwrap_err()
                .kind(),
            ErrorKind::InvalidMnemonic
        );
        assert_eq!(
            encode("scall", "999999").unwrap_err().kind(),
            ErrorKind::InvalidImmediate
        );
        assert_eq!(
            encode("faddw.rn.s", "$r0 = $r1, 5").unwrap_err().kind(),
            ErrorKind::InvalidRegister
        );
        assert_eq!(
            encode("clzw", "$r0 = $r1, $r2").unwrap_err().kind(),
            ErrorKind::InvalidOperand
        );

        // Internal helper coverage: bytes_to_words and map_asm_error variants.
        assert_eq!(
            bytes_to_words(&[1, 2, 3]).unwrap_err().kind(),
            ErrorKind::EncodingError
        );
        assert_eq!(
            bytes_to_words(&[]).unwrap_err().kind(),
            ErrorKind::EncodingError
        );
        assert_eq!(
            map_asm_error(stratum_asm::Error::Malformed("bad")).kind(),
            ErrorKind::InvalidSyntax
        );
        assert_eq!(
            map_asm_error(stratum_asm::Error::UnknownSymbol).kind(),
            ErrorKind::EncodingError
        );
    }
}

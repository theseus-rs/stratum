//! Recursive-descent parser for textual MIR emitted by [`MirModule::dump`].
//!
//! Supports both canonical lossless dumps (including `!span` and `!dbg` metadata) and clean
//! hand-written MIR modules with symbolic block, slot, and value names.

use crate::alloc_prelude::*;
use crate::builder::const_value_type;
use crate::debug::{DebugLocation, DebugScope, DebugVar, DebugVarId, ScopeId, SourceTypeHint};
use crate::error::{Error, Result};
use crate::inst::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CmpOp, InstKind, Intrinsic,
    MemFlags, Terminator, UnOp,
};
use crate::layout::{DataLayout, Endian};
use crate::model::{
    BlockId, FuncAttrs, FuncId, GlobalId, GlobalVar, InlineHint, InstId, Linkage, MirFunction,
    MirModule, StackSlot, StackSlotId, ValueId, synthetic_span,
};
use crate::types::{FloatKind, IntBits, MirType, MirTypeId, StructField};
use crate::value::ConstValue;
use alloc::collections::VecDeque;
use core::ops::{Index, IndexMut};
use stratum_arena::Symbol;
use stratum_diagnostics::{FileId, Span};
use stratum_utils::{HashMap, HashSet};

/// Parses a textual MIR module into a [`MirModule`].
///
/// The returned module is not automatically verified; call [`verify_module`](crate::verify_module)
/// to enforce all SSA, CFG, and type invariants.
///
/// # Errors
///
/// Returns [`Error::Parse`] on syntax or symbol-resolution failures.
pub fn parse_module(input: &str) -> Result<MirModule> {
    let tokens = tokenize(input)?;
    let mut parser = Parser {
        tokens,
        pos: 0,
        module: MirModule::new(),
        type_aliases: HashMap::default(),
        globals_by_name: HashMap::default(),
        funcs_by_name: HashMap::default(),
        pending_globals: Vec::new(),
        pending_funcs: Vec::new(),
        scope_map: HashMap::default(),
        var_map: HashMap::default(),
        func_val_maps: HashMap::default(),
        func_slot_maps: HashMap::default(),
    };
    parser.parse_all()?;
    Ok(parser.module)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Global(String), // @name
    Local(String),  // %name
    Bang(String),   // !name
    Hash(u32),      // #N
    Int(String),    // decimal or 0x...
    Float(String),  // decimal with '.'
    Str(Vec<u8>),   // "..."
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Comma,
    Colon,
    Semi,
    Eq,
    Arrow,    // ->
    FatArrow, // =>
    DotDot,   // ..
    Ellipsis, // ...
    Plus,
    Minus,
    Slash,
    Star,
    Eof,
}

#[expect(
    clippy::too_many_lines,
    reason = "single-pass lexer handles all MIR punctuation, literals, and prefixed identifiers"
)]
fn tokenize(input: &str) -> Result<Vec<Tok>> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = *bytes.index(i);
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comments starting with `//`.
        if b == b'/' && bytes.get(i + 1) == Some(&b'/') {
            while i < bytes.len() && *bytes.index(i) != b'\n' {
                i += 1;
            }
            continue;
        }
        match b {
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            b'{' => {
                out.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                out.push(Tok::RBrace);
                i += 1;
            }
            b'[' => {
                out.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                out.push(Tok::RBracket);
                i += 1;
            }
            b'<' => {
                out.push(Tok::LAngle);
                i += 1;
            }
            b'>' => {
                out.push(Tok::RAngle);
                i += 1;
            }
            b',' => {
                out.push(Tok::Comma);
                i += 1;
            }
            b':' => {
                out.push(Tok::Colon);
                i += 1;
            }
            b';' => {
                out.push(Tok::Semi);
                i += 1;
            }
            b'+' => {
                out.push(Tok::Plus);
                i += 1;
            }
            b'/' => {
                out.push(Tok::Slash);
                i += 1;
            }
            b'*' => {
                out.push(Tok::Star);
                i += 1;
            }
            b'-' => {
                if bytes.get(i + 1) == Some(&b'>') {
                    out.push(Tok::Arrow);
                    i += 2;
                } else {
                    out.push(Tok::Minus);
                    i += 1;
                }
            }
            b'=' => {
                if bytes.get(i + 1) == Some(&b'>') {
                    out.push(Tok::FatArrow);
                    i += 2;
                } else {
                    out.push(Tok::Eq);
                    i += 1;
                }
            }
            b'.' => {
                if bytes.get(i + 1) == Some(&b'.') && bytes.get(i + 2) == Some(&b'.') {
                    out.push(Tok::Ellipsis);
                    i += 3;
                } else if bytes.get(i + 1) == Some(&b'.') {
                    out.push(Tok::DotDot);
                    i += 2;
                } else {
                    return Err(Error::Parse("unexpected `.`".to_string()));
                }
            }
            b'@' => {
                i += 1;
                if bytes.get(i) == Some(&b'"') {
                    let raw = read_quoted_bytes(bytes, &mut i)?;
                    let ident = String::from_utf8(raw).map_err(|_| {
                        Error::Parse("quoted global name must be valid UTF-8".to_string())
                    })?;
                    out.push(Tok::Global(ident));
                } else {
                    let ident = read_ident(bytes, &mut i, true);
                    if ident.is_empty() {
                        return Err(Error::Parse("expected identifier after `@`".to_string()));
                    }
                    out.push(Tok::Global(ident));
                }
            }
            b'%' => {
                i += 1;
                let ident = read_ident(bytes, &mut i, false);
                if ident.is_empty() {
                    return Err(Error::Parse("expected identifier after `%`".to_string()));
                }
                out.push(Tok::Local(ident));
            }
            b'!' => {
                i += 1;
                let ident = read_ident(bytes, &mut i, false);
                if ident.is_empty() {
                    return Err(Error::Parse("expected identifier after `!`".to_string()));
                }
                out.push(Tok::Bang(ident));
            }
            b'#' => {
                i += 1;
                let start = i;
                while i < bytes.len() && bytes.index(i).is_ascii_digit() {
                    i += 1;
                }
                let text = core::str::from_utf8(bytes.index(start..i)).unwrap_or("");
                let id = text
                    .parse::<u32>()
                    .map_err(|_| Error::Parse(format!("invalid metadata id `#{text}`")))?;
                out.push(Tok::Hash(id));
            }
            b'"' => {
                let buf = read_quoted_bytes(bytes, &mut i)?;
                out.push(Tok::Str(buf));
            }
            b'0'..=b'9' => {
                let start = i;
                if b == b'0' && matches!(bytes.get(i + 1), Some(b'x' | b'X')) {
                    i += 2;
                    while i < bytes.len() && bytes.index(i).is_ascii_hexdigit() {
                        i += 1;
                    }
                    let text = core::str::from_utf8(bytes.index(start..i)).unwrap_or("");
                    out.push(Tok::Int(text.to_string()));
                } else {
                    while i < bytes.len() && bytes.index(i).is_ascii_digit() {
                        i += 1;
                    }
                    let mut is_float = false;
                    if bytes.get(i) == Some(&b'.')
                        && bytes.get(i + 1).is_some_and(u8::is_ascii_digit)
                    {
                        is_float = true;
                        i += 1;
                        while i < bytes.len() && bytes.index(i).is_ascii_digit() {
                            i += 1;
                        }
                    }
                    if matches!(bytes.get(i), Some(b'e' | b'E')) {
                        let exp_digit_pos = if matches!(bytes.get(i + 1), Some(b'+' | b'-')) {
                            i + 2
                        } else {
                            i + 1
                        };
                        if bytes.get(exp_digit_pos).is_some_and(u8::is_ascii_digit) {
                            is_float = true;
                            i = exp_digit_pos;
                            while i < bytes.len() && bytes.index(i).is_ascii_digit() {
                                i += 1;
                            }
                        }
                    }
                    let text = core::str::from_utf8(bytes.index(start..i)).unwrap_or("");
                    if is_float {
                        out.push(Tok::Float(text.to_string()));
                    } else {
                        out.push(Tok::Int(text.to_string()));
                    }
                }
            }
            b if b.is_ascii_alphabetic() || b == b'_' => {
                let ident = read_ident(bytes, &mut i, true);
                out.push(Tok::Ident(ident));
            }
            _ => {
                return Err(Error::Parse(format!(
                    "unexpected character `{}`",
                    char::from(b)
                )));
            }
        }
    }
    out.push(Tok::Eof);
    Ok(out)
}

fn read_quoted_bytes(bytes: &[u8], i: &mut usize) -> Result<Vec<u8>> {
    *i += 1; // skip opening `"`
    let mut buf = Vec::new();
    let mut closed = false;
    while *i < bytes.len() {
        let c = *bytes.index(*i);
        *i += 1;
        if c == b'"' {
            closed = true;
            break;
        }
        if c == b'\\' {
            let esc = *bytes
                .get(*i)
                .ok_or_else(|| Error::Parse("unterminated escape".to_string()))?;
            *i += 1;
            match esc {
                b'\\' => buf.push(b'\\'),
                b'"' => buf.push(b'"'),
                b'n' => buf.push(b'\n'),
                b'r' => buf.push(b'\r'),
                b't' => buf.push(b'\t'),
                b'x' => {
                    let hex_slice = bytes
                        .get(*i..*i + 2)
                        .ok_or_else(|| Error::Parse("truncated \\x escape".to_string()))?;
                    if !hex_slice.iter().all(u8::is_ascii_hexdigit) {
                        return Err(Error::Parse("invalid hex escape".to_string()));
                    }
                    let hex_str = core::str::from_utf8(hex_slice).unwrap_or("");
                    let byte = u8::from_str_radix(hex_str, 16).unwrap_or(0);
                    buf.push(byte);
                    *i += 2;
                }
                _ => return Err(Error::Parse("unknown string escape".to_string())),
            }
        } else {
            buf.push(c);
        }
    }
    if !closed {
        return Err(Error::Parse("unterminated string literal".to_string()));
    }
    Ok(buf)
}

fn read_ident(bytes: &[u8], i: &mut usize, allow_dot: bool) -> String {
    let start = *i;
    while *i < bytes.len() {
        let c = *bytes.index(*i);
        let ok = c.is_ascii_alphanumeric()
            || c == b'_'
            || c == b'$'
            || (allow_dot && c == b'.' && bytes.get(*i + 1) != Some(&b'.'));
        if !ok {
            break;
        }
        *i += 1;
    }
    core::str::from_utf8(bytes.get(start..*i).unwrap_or(&[]))
        .unwrap_or("")
        .to_string()
}

struct PendingGlobal {
    id: GlobalId,
    init_start: usize,
    init_end: usize,
}

struct PendingFunc {
    id: FuncId,
    body_start: usize,
    body_end: usize,
}

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
    module: MirModule,
    type_aliases: HashMap<String, MirTypeId>,
    globals_by_name: HashMap<String, GlobalId>,
    funcs_by_name: HashMap<String, FuncId>,
    pending_globals: Vec<PendingGlobal>,
    pending_funcs: Vec<PendingFunc>,
    scope_map: HashMap<u32, ScopeId>,
    var_map: HashMap<u32, (DebugVarId, FuncId)>,
    func_val_maps: HashMap<FuncId, HashMap<String, ValueId>>,
    func_slot_maps: HashMap<FuncId, HashMap<String, StackSlotId>>,
}

impl Parser {
    fn peek(&self) -> &Tok {
        self.tokens.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let tok = self.peek().clone();
        self.pos = (self.pos + 1).min(self.tokens.len());
        tok
    }

    fn expect(&mut self, expected: &Tok) -> Result<()> {
        let got = self.bump();
        if &got == expected {
            Ok(())
        } else {
            Err(Error::Parse(format!("expected {expected:?}, got {got:?}")))
        }
    }

    fn expect_ident(&mut self) -> Result<String> {
        match self.bump() {
            Tok::Ident(s) => Ok(s),
            other => Err(Error::Parse(format!("expected identifier, got {other:?}"))),
        }
    }

    fn expect_keyword(&mut self, kw: &str) -> Result<()> {
        let ident = self.expect_ident()?;
        if ident == kw {
            Ok(())
        } else {
            Err(Error::Parse(format!("expected `{kw}`, got `{ident}`")))
        }
    }

    fn expect_global(&mut self) -> Result<String> {
        match self.bump() {
            Tok::Global(s) => Ok(s),
            other => Err(Error::Parse(format!("expected `@name`, got {other:?}"))),
        }
    }

    fn expect_local(&mut self) -> Result<String> {
        match self.bump() {
            Tok::Local(s) => Ok(s),
            other => Err(Error::Parse(format!("expected `%name`, got {other:?}"))),
        }
    }

    fn expect_str_utf8(&mut self) -> Result<String> {
        match self.bump() {
            Tok::Str(bytes) => String::from_utf8(bytes)
                .map_err(|_| Error::Parse("expected valid UTF-8 string".to_string())),
            other => Err(Error::Parse(format!("expected string, got {other:?}"))),
        }
    }

    fn expect_u128(&mut self) -> Result<u128> {
        match self.bump() {
            Tok::Int(s) => parse_u128(&s),
            other => Err(Error::Parse(format!("expected integer, got {other:?}"))),
        }
    }

    fn expect_i64(&mut self) -> Result<i64> {
        let neg = matches!(self.peek(), Tok::Minus);
        if neg {
            let _ = self.bump();
        }
        let mag = self.expect_u128()?;
        let val = i128::try_from(mag)
            .map_err(|_| Error::Parse("integer offset out of range".to_string()))?;
        let signed = if neg { -val } else { val };
        i64::try_from(signed)
            .map_err(|_| Error::Parse("integer offset out of i64 range".to_string()))
    }

    fn expect_u64(&mut self) -> Result<u64> {
        u64::try_from(self.expect_u128()?)
            .map_err(|_| Error::Parse("integer out of u64 range".to_string()))
    }

    fn expect_u32(&mut self) -> Result<u32> {
        u32::try_from(self.expect_u128()?)
            .map_err(|_| Error::Parse("integer out of u32 range".to_string()))
    }

    fn expect_u16(&mut self) -> Result<u16> {
        u16::try_from(self.expect_u128()?)
            .map_err(|_| Error::Parse("integer out of u16 range".to_string()))
    }

    fn expect_u8(&mut self) -> Result<u8> {
        u8::try_from(self.expect_u128()?)
            .map_err(|_| Error::Parse("integer out of u8 range".to_string()))
    }

    fn expect_usize(&mut self) -> Result<usize> {
        usize::try_from(self.expect_u128()?)
            .map_err(|_| Error::Parse("integer out of usize range".to_string()))
    }

    fn parse_all(&mut self) -> Result<()> {
        let mut debug_starts = Vec::new();
        while !matches!(self.peek(), Tok::Eof) {
            match self.peek() {
                Tok::Ident(kw) if kw == "layout" => self.parse_layout()?,
                Tok::Ident(kw) if kw == "type" => self.parse_type_alias()?,
                Tok::Ident(kw) if kw == "global" => self.parse_global_header()?,
                Tok::Ident(kw) if kw == "declare" => self.parse_func_header(true)?,
                Tok::Ident(kw) if kw == "func" => self.parse_func_header(false)?,
                Tok::Bang(kind) => {
                    let kind = kind.clone();
                    let start = self.pos + 1;
                    self.skip_debug_record();
                    debug_starts.push((kind, start, self.pos));
                }
                other => {
                    return Err(Error::Parse(format!(
                        "unexpected top-level token {other:?}"
                    )));
                }
            }
        }

        // Pass 2: parse deferred global initializers and function bodies with all @names known.
        let globals = core::mem::take(&mut self.pending_globals);
        for pg in globals {
            let saved = self.pos;
            self.pos = pg.init_start;
            let init = self.parse_const()?;
            if self.pos != pg.init_end {
                return Err(Error::Parse(
                    "trailing tokens in global initializer".to_string(),
                ));
            }
            self.module.global_mut(pg.id).init = Some(init);
            self.pos = saved;
        }

        let funcs = core::mem::take(&mut self.pending_funcs);
        for pf in funcs {
            let saved = self.pos;
            self.pos = pf.body_start;
            self.parse_func_body(pf.id, pf.body_end)?;
            self.pos = saved;
        }

        // Pass 3: parse `!scope` records first (with 2-pass parent resolution for forward parents),
        // then parse all remaining debug provenance records.
        let mut pending_scope_parents: Vec<(ScopeId, u32)> = Vec::new();
        for (kind, start, end) in &debug_starts {
            if kind == "scope" {
                self.pos = *start;
                self.parse_scope_record(*end, &mut pending_scope_parents)?;
            }
        }
        for (sid, pid) in pending_scope_parents {
            let parent_sid = *self
                .scope_map
                .get(&pid)
                .ok_or_else(|| Error::Parse(format!("unknown parent scope #{pid}")))?;
            self.module.debug_mut().set_scope_parent(sid, parent_sid);
        }
        for (kind, start, end) in debug_starts {
            if kind != "scope" {
                self.pos = start;
                self.parse_debug_record(&kind, end)?;
            }
        }
        Ok(())
    }

    fn parse_layout(&mut self) -> Result<()> {
        self.expect_keyword("layout")?;
        let endian = match self.expect_ident()?.as_str() {
            "little" => Endian::Little,
            "big" => Endian::Big,
            other => return Err(Error::Parse(format!("unknown endianness `{other}`"))),
        };
        self.expect_keyword("ptr")?;
        self.expect(&Tok::Eq)?;
        let pointer_bytes = self.expect_u8()?;
        self.expect(&Tok::Slash)?;
        let pointer_align = self.expect_u8()?;
        self.expect_keyword("int")?;
        self.expect(&Tok::Eq)?;
        let max_int_align = self.expect_u8()?;
        self.expect_keyword("f128")?;
        self.expect(&Tok::Eq)?;
        let f128_align = self.expect_u8()?;
        let layout = DataLayout {
            endian,
            pointer_bytes,
            pointer_align,
            max_int_align,
            f128_align,
        };
        if !layout.is_valid() {
            return Err(Error::Parse("invalid data layout parameters".to_string()));
        }
        self.module.set_data_layout(Some(layout));
        Ok(())
    }

    fn parse_type_alias(&mut self) -> Result<()> {
        self.expect_keyword("type")?;
        let name = self.expect_local()?;
        self.expect(&Tok::Eq)?;
        let ty = self.parse_type()?;
        if self.type_aliases.insert(name.clone(), ty).is_some() {
            return Err(Error::Parse(format!("duplicate type alias `%{name}`")));
        }
        Ok(())
    }

    fn parse_global_header(&mut self) -> Result<()> {
        self.expect_keyword("global")?;
        let mut linkage = Linkage::External;
        let mut is_const = false;
        let mut thread_local = false;
        let mut align = None;
        while let Tok::Ident(kw) = self.peek() {
            if let Some(l) = Linkage::from_name(kw) {
                linkage = l;
                let _ = self.bump();
            } else if kw == "const" {
                is_const = true;
                let _ = self.bump();
            } else if kw == "tls" {
                thread_local = true;
                let _ = self.bump();
            } else if kw == "align" {
                let _ = self.bump();
                align = Some(self.expect_u32()?);
            } else {
                break;
            }
        }
        let name_str = self.expect_global()?;
        let name = self.module.intern(&name_str)?;
        self.expect(&Tok::Colon)?;
        let ty = self.parse_type()?;
        let init_range = if matches!(self.peek(), Tok::Eq) {
            let _ = self.bump();
            let start = self.pos;
            self.skip_const_tokens()?;
            Some((start, self.pos))
        } else {
            None
        };
        let span = self.parse_optional_span()?;
        let gid = self.module.add_global(GlobalVar {
            name,
            ty,
            linkage,
            is_const,
            thread_local,
            align,
            init: None,
            span,
        })?;
        if self.globals_by_name.insert(name_str.clone(), gid).is_some() {
            return Err(Error::Parse(format!("duplicate global `@{name_str}`")));
        }
        if let Some((init_start, init_end)) = init_range {
            self.pending_globals.push(PendingGlobal {
                id: gid,
                init_start,
                init_end,
            });
        }
        Ok(())
    }

    fn skip_const_tokens(&mut self) -> Result<()> {
        let mut depth = 0_usize;
        while !matches!(self.peek(), Tok::Eof) {
            match self.peek() {
                Tok::LBrace => {
                    depth += 1;
                    let _ = self.bump();
                }
                Tok::RBrace => {
                    if depth == 0 {
                        break;
                    }
                    depth -= 1;
                    let _ = self.bump();
                }
                Tok::Bang(_) if depth == 0 => break,
                Tok::Ident(kw)
                    if depth == 0
                        && matches!(
                            kw.as_str(),
                            "layout" | "type" | "global" | "declare" | "func"
                        ) =>
                {
                    break;
                }
                _ => {
                    let _ = self.bump();
                }
            }
        }
        if depth != 0 {
            return Err(Error::Parse(
                "unbalanced braces in global initializer".to_string(),
            ));
        }
        Ok(())
    }

    fn parse_func_header(&mut self, is_decl: bool) -> Result<()> {
        let _ = self.bump(); // `declare` or `func`
        let mut linkage = Linkage::External;
        if let Tok::Ident(kw) = self.peek()
            && let Some(l) = Linkage::from_name(kw)
        {
            linkage = l;
            let _ = self.bump();
        }
        let name_str = self.expect_global()?;
        let name = self.module.intern(&name_str)?;
        self.expect(&Tok::LParen)?;
        let mut params = Vec::new();
        let mut variadic = false;
        while !matches!(self.peek(), Tok::RParen | Tok::Eof) {
            if matches!(self.peek(), Tok::Ellipsis) {
                let _ = self.bump();
                variadic = true;
                break;
            }
            if matches!(self.peek(), Tok::Local(_))
                && matches!(self.tokens.get(self.pos + 1), Some(Tok::Colon))
            {
                let _ = self.bump();
                self.expect(&Tok::Colon)?;
            }
            params.push(self.parse_type()?);
            if matches!(self.peek(), Tok::Comma) {
                let _ = self.bump();
            } else {
                break;
            }
        }
        self.expect(&Tok::RParen)?;
        self.expect(&Tok::Arrow)?;
        let ret = self.parse_type()?;
        let attrs = self.parse_optional_attrs()?;
        let span = self.parse_optional_span()?;
        let sig = self.module.intern_type(MirType::Func {
            params,
            ret,
            variadic,
        })?;
        let mut func = MirFunction::new(name, sig, linkage, span);
        func.attrs = attrs;
        let fid = self.module.add_func(func)?;
        if self.funcs_by_name.insert(name_str.clone(), fid).is_some() {
            return Err(Error::Parse(format!("duplicate function `@{name_str}`")));
        }
        if !is_decl {
            self.expect(&Tok::LBrace)?;
            let body_start = self.pos;
            let mut depth = 1_usize;
            while depth > 0 {
                match self.bump() {
                    Tok::LBrace => depth += 1,
                    Tok::RBrace => depth -= 1,
                    Tok::Eof => {
                        return Err(Error::Parse("unterminated function body".to_string()));
                    }
                    _ => {}
                }
            }
            let body_end = self.pos - 1;
            self.pending_funcs.push(PendingFunc {
                id: fid,
                body_start,
                body_end,
            });
        }
        Ok(())
    }

    fn parse_optional_attrs(&mut self) -> Result<FuncAttrs> {
        let mut attrs = FuncAttrs::default();
        if !matches!(self.peek(), Tok::Bang(s) if s == "attrs") {
            return Ok(attrs);
        }
        let _ = self.bump();
        self.expect(&Tok::LParen)?;
        while !matches!(self.peek(), Tok::RParen | Tok::Eof) {
            let key = self.expect_ident()?;
            match key.as_str() {
                "inline" => {
                    self.expect(&Tok::Eq)?;
                    attrs.inline = match self.expect_ident()?.as_str() {
                        "hint" => InlineHint::Hint,
                        "always" => InlineHint::Always,
                        "never" => InlineHint::Never,
                        other => {
                            return Err(Error::Parse(format!("unknown inline hint `{other}`")));
                        }
                    };
                }
                "noreturn" => attrs.noreturn = true,
                "nounwind" => attrs.nounwind = true,
                other => return Err(Error::Parse(format!("unknown function attr `{other}`"))),
            }
            if matches!(self.peek(), Tok::Comma) {
                let _ = self.bump();
            } else {
                break;
            }
        }
        self.expect(&Tok::RParen)?;
        Ok(attrs)
    }

    fn parse_optional_span(&mut self) -> Result<Span> {
        if !matches!(self.peek(), Tok::Bang(s) if s == "span") {
            return Ok(synthetic_span());
        }
        let _ = self.bump();
        self.parse_span_value()
    }

    fn parse_span_value(&mut self) -> Result<Span> {
        let file = self.expect_u32()?;
        self.expect(&Tok::Colon)?;
        let start = self.expect_u32()?;
        self.expect(&Tok::DotDot)?;
        let end = self.expect_u32()?;
        Ok(Span::new(FileId::from_raw(file), start, end))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "parses slots, scans block boundaries, parses instructions in RPO, and resolves terminators"
    )]
    fn parse_func_body(&mut self, fid: FuncId, body_end: usize) -> Result<()> {
        let mut slot_map: HashMap<String, StackSlotId> = HashMap::default();
        let mut val_map: HashMap<String, ValueId> = HashMap::default();

        // 1. Parse leading `slot` declarations (require `slot %name` so a block label `slot:`
        //    is not misclassified as a slot declaration).
        while self.pos < body_end
            && matches!(self.peek(), Tok::Ident(s) if s == "slot")
            && matches!(self.tokens.get(self.pos + 1), Some(Tok::Local(_)))
        {
            let _ = self.bump();
            let sname = self.expect_local()?;
            self.expect(&Tok::Colon)?;
            let ty = self.parse_type()?;
            let align = if matches!(self.peek(), Tok::Comma) {
                let _ = self.bump();
                self.expect_keyword("align")?;
                Some(self.expect_u32()?)
            } else {
                None
            };
            let debug_name = if matches!(self.peek(), Tok::Ident(s) if s == "name")
                && matches!(self.tokens.get(self.pos + 1), Some(Tok::Eq))
            {
                let _ = self.bump();
                self.expect(&Tok::Eq)?;
                let text = self.expect_str_utf8()?;
                Some(self.module.intern(&text)?)
            } else {
                None
            };
            let span = self.parse_optional_span()?;
            let sid = self.module.func_mut(fid).add_slot(StackSlot {
                name: debug_name,
                ty,
                align,
                span,
            })?;
            if slot_map.insert(sname.clone(), sid).is_some() {
                return Err(Error::Parse(format!("duplicate stack slot `%{sname}`")));
            }
        }

        // 2. Pre-scan block labels to allocate BlockIds in source order so forward branches resolve.
        let blocks_start = self.pos;
        let mut block_map: HashMap<String, BlockId> = HashMap::default();
        let mut block_starts: Vec<(usize, BlockId)> = Vec::new();
        let mut scan = blocks_start;
        let mut brace_depth = 0_usize;
        let mut paren_depth = 0_usize;
        let mut bracket_depth = 0_usize;
        while scan < body_end {
            match self.tokens.get(scan) {
                Some(Tok::LBrace) => brace_depth += 1,
                Some(Tok::RBrace) => brace_depth = brace_depth.saturating_sub(1),
                Some(Tok::LParen) => paren_depth += 1,
                Some(Tok::RParen) => paren_depth = paren_depth.saturating_sub(1),
                Some(Tok::LBracket) => bracket_depth += 1,
                Some(Tok::RBracket) => bracket_depth = bracket_depth.saturating_sub(1),
                _ if brace_depth == 0 && paren_depth == 0 && bracket_depth == 0 => {
                    if let Some(label) = self.is_block_header_at(scan, body_end) {
                        let label = label.to_string();
                        let bid = self
                            .module
                            .func_mut(fid)
                            .add_block(None, synthetic_span())?;
                        if self.module.func(fid).entry.is_none() {
                            self.module.func_mut(fid).entry = Some(bid);
                        }
                        if block_map.insert(label.clone(), bid).is_some() {
                            return Err(Error::Parse(format!("duplicate block label `{label}`")));
                        }
                        block_starts.push((scan, bid));
                    }
                }
                _ => {}
            }
            scan += 1;
        }
        if block_starts.is_empty() {
            return Err(Error::Parse(
                "function body must contain at least one basic block".to_string(),
            ));
        }
        if block_starts.index(0).0 != blocks_start {
            return Err(Error::Parse(
                "unexpected tokens before first basic block".to_string(),
            ));
        }

        // 3. Parse every block's header, parameters, and terminator first so all block params and
        //    CFG edges are known before parsing instruction bodies in RPO order.
        let mut parsed_blocks: Vec<ParsedBlockRange> = Vec::with_capacity(block_starts.len());
        for (i, &(bstart, bid)) in block_starts.iter().enumerate() {
            let bend = block_starts.get(i + 1).map_or(body_end, |&(pos, _)| pos);
            self.pos = bstart;
            let _ = self.expect_ident()?;
            if matches!(self.peek(), Tok::LParen) {
                let _ = self.bump();
                while !matches!(self.peek(), Tok::RParen) {
                    let vname = self.expect_local()?;
                    self.expect(&Tok::Colon)?;
                    let ty = self.parse_type()?;
                    let vid = self.module.func_mut(fid).add_block_param(bid, ty)?;
                    if val_map.insert(vname.clone(), vid).is_some() {
                        return Err(Error::Parse(format!("duplicate SSA value `%{vname}`")));
                    }
                    if matches!(self.peek(), Tok::Comma) {
                        let _ = self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(&Tok::RParen)?;
            }
            self.expect(&Tok::Colon)?;
            if matches!(self.peek(), Tok::Ident(s) if s == "name")
                && matches!(self.tokens.get(self.pos + 1), Some(Tok::Eq))
            {
                let _ = self.bump();
                self.expect(&Tok::Eq)?;
                let text = self.expect_str_utf8()?;
                let sym = self.module.intern(&text)?;
                self.module.func_mut(fid).block_mut(bid).name = Some(sym);
            }
            let bspan = self.parse_optional_span()?;
            self.module.func_mut(fid).block_mut(bid).span = bspan;

            let insts_start = self.pos;
            let (term_pos, raw_term) =
                if let Some((tpos, tkw)) = self.find_terminator_pos(insts_start, bend) {
                    self.pos = tpos;
                    let raw = self.parse_terminator(tkw, &block_map)?;
                    if self.pos != bend {
                        return Err(Error::Parse(
                            "unexpected tokens after block terminator".to_string(),
                        ));
                    }
                    (tpos, Some(raw))
                } else {
                    (bend, None)
                };
            parsed_blocks.push(ParsedBlockRange {
                bid,
                insts_start,
                term_pos,
                raw_term,
            });
        }

        // 4. Parse ordinary instructions in CFG reverse postorder, retrying blocks whose next
        //    instruction references an SSA value defined in another not-yet-parsed block (e.g.
        //    unreachable blocks listed out of dependency order).
        let mut known_defs: HashSet<String> = val_map.keys().cloned().collect();
        for blk in &parsed_blocks {
            let mut scan_pos = blk.insts_start;
            let mut depth = 0_usize;
            while scan_pos < blk.term_pos {
                match self.tokens.get(scan_pos) {
                    Some(Tok::LParen | Tok::LBrace | Tok::LBracket) => depth += 1,
                    Some(Tok::RParen | Tok::RBrace | Tok::RBracket) => {
                        depth = depth.saturating_sub(1);
                    }
                    Some(Tok::Local(name))
                        if depth == 0 && matches!(self.tokens.get(scan_pos + 1), Some(Tok::Eq)) =>
                    {
                        known_defs.insert(name.clone());
                    }
                    _ => {}
                }
                scan_pos += 1;
            }
        }
        let parse_order = compute_parse_rpo(&parsed_blocks);
        let mut cursors: Vec<usize> = parsed_blocks.iter().map(|b| b.insts_start).collect();
        let mut ready: VecDeque<usize> = parse_order.iter().copied().collect();
        let mut in_ready: Vec<bool> = vec![true; parsed_blocks.len()];
        let mut waiters: HashMap<String, Vec<usize>> = HashMap::default();
        let mut deferred_errs: HashMap<usize, Error> = HashMap::default();
        let mut deferred_inst_ops: Vec<DeferredInstOperands> = Vec::new();

        while let Some(idx) = ready.pop_front() {
            *in_ready.index_mut(idx) = false;
            let blk = parsed_blocks.index(idx);
            let mut cur = *cursors.index(idx);
            while cur < blk.term_pos {
                self.pos = cur;
                match self.parse_inst(
                    fid,
                    blk.bid,
                    &slot_map,
                    &mut val_map,
                    &mut deferred_inst_ops,
                ) {
                    Ok(defined_name) => {
                        if self.pos > blk.term_pos {
                            return Err(Error::Parse(
                                "instruction extended past block boundary".to_string(),
                            ));
                        }
                        cur = self.pos;
                        *cursors.index_mut(idx) = cur;
                        if let Some(def_name) = defined_name
                            && let Some(woken) = waiters.remove(&def_name)
                        {
                            for w_idx in woken {
                                let _ = deferred_errs.remove(&w_idx);
                                if !*in_ready.index(w_idx) {
                                    *in_ready.index_mut(w_idx) = true;
                                    ready.push_back(w_idx);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        if let Some(missing) = extract_forward_ssa_ref(&err, &known_defs) {
                            let missing_owned = missing.to_string();
                            waiters.entry(missing_owned).or_default().push(idx);
                            deferred_errs.insert(idx, err);
                            break;
                        }
                        return Err(err);
                    }
                }
            }
        }
        if !deferred_errs.is_empty() {
            for &idx in &parse_order {
                if let Some(err) = deferred_errs.remove(&idx) {
                    return Err(err);
                }
            }
            return Err(Error::Parse(
                "unresolvable forward SSA value reference".to_string(),
            ));
        }
        self.pos = body_end;

        // 5. Resolve deferred call/intrinsic and terminator SSA operands now that all instructions
        //    in all blocks are parsed (avoiding O(K^2) / O(K * M) re-parsing on multi-arg calls).
        for deferred in deferred_inst_ops {
            match deferred {
                DeferredInstOperands::Call {
                    inst_id,
                    callee_ptr,
                    args,
                } => {
                    let resolved_ptr = match callee_ptr {
                        Some(name) => Some(resolve_name(&val_map, &name)?),
                        None => None,
                    };
                    let mut resolved_args = Vec::with_capacity(args.len());
                    for name in args {
                        resolved_args.push(resolve_name(&val_map, &name)?);
                    }
                    let inst = self.module.func_mut(fid).inst_mut(inst_id);
                    if let InstKind::Call { callee, args, .. } = &mut inst.kind {
                        if let (Callee::Indirect { ptr, .. }, Some(rptr)) = (callee, resolved_ptr) {
                            *ptr = rptr;
                        }
                        *args = resolved_args;
                    }
                }
                DeferredInstOperands::Intrinsic { inst_id, args } => {
                    let mut resolved_args = Vec::with_capacity(args.len());
                    for name in args {
                        resolved_args.push(resolve_name(&val_map, &name)?);
                    }
                    let inst = self.module.func_mut(fid).inst_mut(inst_id);
                    if let InstKind::CallIntrinsic { args, .. } = &mut inst.kind {
                        *args = resolved_args;
                    }
                }
            }
        }
        for blk in parsed_blocks {
            if let Some(raw) = blk.raw_term {
                let term = resolve_raw_terminator(raw, &val_map)?;
                self.module.func_mut(fid).set_terminator(blk.bid, term);
            }
        }

        self.func_val_maps.insert(fid, val_map);
        self.func_slot_maps.insert(fid, slot_map);
        Ok(())
    }

    fn find_terminator_pos(&self, start: usize, end: usize) -> Option<(usize, TerminatorKw)> {
        let mut pos = start;
        let mut depth = 0_usize;
        while pos < end {
            match self.tokens.get(pos) {
                Some(Tok::LParen | Tok::LBrace | Tok::LBracket) => depth += 1,
                Some(Tok::RParen | Tok::RBrace | Tok::RBracket) => depth = depth.saturating_sub(1),
                Some(Tok::Ident(kw)) if depth == 0 => {
                    if let Some(tkw) = TerminatorKw::from_name(kw) {
                        return Some((pos, tkw));
                    }
                }
                _ => {}
            }
            pos += 1;
        }
        None
    }

    fn is_block_header_at(&self, pos: usize, limit: usize) -> Option<&str> {
        let Tok::Ident(name) = self.tokens.get(pos)? else {
            return None;
        };
        let next = pos + 1;
        if next >= limit {
            return None;
        }
        match self.tokens.get(next)? {
            Tok::Colon => Some(name.as_str()),
            Tok::LParen => {
                let mut cur = next + 1;
                let mut depth = 1_usize;
                while cur < limit && depth > 0 {
                    match self.tokens.get(cur)? {
                        Tok::LParen => depth += 1,
                        Tok::RParen => depth -= 1,
                        _ => {}
                    }
                    cur += 1;
                }
                (cur < limit && matches!(self.tokens.get(cur), Some(Tok::Colon)))
                    .then_some(name.as_str())
            }
            _ => None,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "instruction parser dispatches every MIR opcode cleanly in one place"
    )]
    fn parse_inst(
        &mut self,
        fid: FuncId,
        bid: BlockId,
        slot_map: &HashMap<String, StackSlotId>,
        val_map: &mut HashMap<String, ValueId>,
        deferred_inst_ops: &mut Vec<DeferredInstOperands>,
    ) -> Result<Option<String>> {
        let result_name = if matches!(self.peek(), Tok::Local(_)) {
            let name = self.expect_local()?;
            self.expect(&Tok::Eq)?;
            Some(name)
        } else {
            None
        };
        let kw = self.expect_ident()?;
        let mut pending_deferred: Option<PendingInstOperands> = None;
        let (kind, inferred_ty) = match kw.as_str() {
            "const" => {
                let c = self.parse_const()?;
                let ty = const_value_type(&mut self.module, &c)?;
                (InstKind::Const(c), Some(ty))
            }
            "copy" => {
                let src = self.resolve_val(val_map)?;
                let ty = self.module.func(fid).value_ty(src);
                (InstKind::Copy(src), Some(ty))
            }
            "select" => {
                let ty = self.parse_type()?;
                let cond = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let then_val = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let else_val = self.resolve_val(val_map)?;
                (
                    InstKind::Select {
                        cond,
                        then_val,
                        else_val,
                    },
                    Some(ty),
                )
            }
            "sizeof" => {
                let ty = self.parse_type()?;
                self.expect_keyword("as")?;
                let result_ty = self.parse_type()?;
                (InstKind::SizeOf { ty, result_ty }, Some(result_ty))
            }
            "alignof" => {
                let ty = self.parse_type()?;
                self.expect_keyword("as")?;
                let result_ty = self.parse_type()?;
                (InstKind::AlignOf { ty, result_ty }, Some(result_ty))
            }
            "stack_addr" => {
                let sname = self.expect_local()?;
                let sid = *slot_map
                    .get(&sname)
                    .ok_or_else(|| Error::Parse(format!("unknown stack slot `%{sname}`")))?;
                let ptr_ty = self.module.ty_ptr()?;
                (InstKind::StackAddr(sid), Some(ptr_ty))
            }
            "global_addr" => {
                let gname = self.expect_global()?;
                let gid = *self
                    .globals_by_name
                    .get(&gname)
                    .ok_or_else(|| Error::Parse(format!("unknown global `@{gname}`")))?;
                let ptr_ty = self.module.ty_ptr()?;
                (InstKind::GlobalAddr(gid), Some(ptr_ty))
            }
            "func_addr" => {
                let fname = self.expect_global()?;
                let target = *self
                    .funcs_by_name
                    .get(&fname)
                    .ok_or_else(|| Error::Parse(format!("unknown function `@{fname}`")))?;
                let ptr_ty = self.module.ty_ptr()?;
                (InstKind::FuncAddr(target), Some(ptr_ty))
            }
            "alloca" => {
                let ty = self.parse_type()?;
                self.expect(&Tok::Comma)?;
                let count = self.resolve_val(val_map)?;
                let align = if matches!(self.peek(), Tok::Comma) {
                    let _ = self.bump();
                    self.expect_keyword("align")?;
                    Some(self.expect_u32()?)
                } else {
                    None
                };
                let ptr_ty = self.module.ty_ptr()?;
                (InstKind::Alloca { ty, count, align }, Some(ptr_ty))
            }
            "stack_save" => {
                let ptr_ty = self.module.ty_ptr()?;
                (InstKind::StackSave, Some(ptr_ty))
            }
            "stack_restore" => {
                let ptr = self.resolve_val(val_map)?;
                (InstKind::StackRestore(ptr), None)
            }
            "field_addr" => {
                let base = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let record_ty = self.parse_type()?;
                self.expect(&Tok::Comma)?;
                let field = self.expect_usize()?;
                let ptr_ty = self.module.ty_ptr()?;
                (
                    InstKind::FieldAddr {
                        base,
                        record_ty,
                        field,
                    },
                    Some(ptr_ty),
                )
            }
            "elem_addr" => {
                let base = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let elem_ty = self.parse_type()?;
                self.expect(&Tok::Comma)?;
                let index = self.resolve_val(val_map)?;
                let ptr_ty = self.module.ty_ptr()?;
                (
                    InstKind::ElemAddr {
                        base,
                        elem_ty,
                        index,
                    },
                    Some(ptr_ty),
                )
            }
            "load" => {
                let ty = self.parse_type()?;
                self.expect(&Tok::Comma)?;
                let ptr = self.resolve_val(val_map)?;
                let flags = self.parse_mem_flags()?;
                (InstKind::Load { ptr, ty, flags }, Some(ty))
            }
            "store" => {
                let ty = self.parse_type()?;
                let val = self.resolve_val(val_map)?;
                if self.module.func(fid).value_ty(val) != ty {
                    return Err(Error::Parse(
                        "store type does not match value type".to_string(),
                    ));
                }
                self.expect(&Tok::Comma)?;
                let ptr = self.resolve_val(val_map)?;
                let flags = self.parse_mem_flags()?;
                (InstKind::Store { ptr, val, flags }, None)
            }
            "atomic_load" => {
                let ordering = self.parse_ordering()?;
                let ty = self.parse_type()?;
                self.expect(&Tok::Comma)?;
                let ptr = self.resolve_val(val_map)?;
                (InstKind::AtomicLoad { ptr, ty, ordering }, Some(ty))
            }
            "atomic_store" => {
                let ordering = self.parse_ordering()?;
                let ty = self.parse_type()?;
                let val = self.resolve_val(val_map)?;
                if self.module.func(fid).value_ty(val) != ty {
                    return Err(Error::Parse(
                        "atomic_store type does not match value type".to_string(),
                    ));
                }
                self.expect(&Tok::Comma)?;
                let ptr = self.resolve_val(val_map)?;
                (InstKind::AtomicStore { ptr, val, ordering }, None)
            }
            "atomic_rmw" => {
                let op_name = self.expect_ident()?;
                let op = AtomicRmwOp::from_name(&op_name)
                    .ok_or_else(|| Error::Parse(format!("unknown atomic_rmw op `{op_name}`")))?;
                let ordering = self.parse_ordering()?;
                let ty = self.parse_type()?;
                let ptr = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let val = self.resolve_val(val_map)?;
                if self.module.func(fid).value_ty(val) != ty {
                    return Err(Error::Parse(
                        "atomic_rmw type does not match value type".to_string(),
                    ));
                }
                (
                    InstKind::AtomicRmw {
                        op,
                        ptr,
                        val,
                        ordering,
                    },
                    Some(ty),
                )
            }
            "atomic_cmpxchg" => {
                let weak = if matches!(self.peek(), Tok::Ident(s) if s == "weak") {
                    let _ = self.bump();
                    true
                } else {
                    false
                };
                let success = self.parse_ordering()?;
                let failure = self.parse_ordering()?;
                let ty = self.parse_type()?;
                let ptr = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let expected = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let desired = self.resolve_val(val_map)?;
                if self.module.func(fid).value_ty(expected) != ty
                    || self.module.func(fid).value_ty(desired) != ty
                {
                    return Err(Error::Parse(
                        "atomic_cmpxchg type does not match operand types".to_string(),
                    ));
                }
                let i1_ty = self.module.ty_i1()?;
                let pair_ty = self.module.intern_type(MirType::Struct {
                    name: None,
                    fields: vec![
                        StructField {
                            name: None,
                            ty,
                            bit_width: None,
                        },
                        StructField {
                            name: None,
                            ty: i1_ty,
                            bit_width: None,
                        },
                    ],
                    packed: false,
                })?;
                (
                    InstKind::AtomicCmpXchg {
                        ptr,
                        expected,
                        desired,
                        success,
                        failure,
                        weak,
                    },
                    Some(pair_ty),
                )
            }
            "fence" => {
                let ordering = self.parse_ordering()?;
                (InstKind::Fence { ordering }, None)
            }
            "extract_value" => {
                let agg = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let index = self.expect_usize()?;
                let ty = match self.module.ty(self.module.func(fid).value_ty(agg)) {
                    MirType::Struct { fields, .. } | MirType::Union { fields, .. } => {
                        fields.get(index).map(|f| f.ty).ok_or_else(|| {
                            Error::Parse("extract_value index out of bounds".to_string())
                        })?
                    }
                    MirType::Array { elem, .. } => *elem,
                    _ => {
                        return Err(Error::Parse(
                            "extract_value requires aggregate operand".to_string(),
                        ));
                    }
                };
                (InstKind::ExtractValue { agg, index }, Some(ty))
            }
            "insert_value" => {
                let agg = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let val = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let index = self.expect_usize()?;
                let ty = self.module.func(fid).value_ty(agg);
                (InstKind::InsertValue { agg, val, index }, Some(ty))
            }
            "vec_splat" => {
                let val = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let lanes = self.expect_u16()?;
                let elem = self.module.func(fid).value_ty(val);
                let ty = self.module.intern_type(MirType::Vector { elem, lanes })?;
                (InstKind::VecSplat { val, lanes }, Some(ty))
            }
            "vec_extract" => {
                let vec = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let lane = self.resolve_val(val_map)?;
                let MirType::Vector { elem, .. } =
                    *self.module.ty(self.module.func(fid).value_ty(vec))
                else {
                    return Err(Error::Parse(
                        "vec_extract requires vector operand".to_string(),
                    ));
                };
                (InstKind::VecExtract { vec, lane }, Some(elem))
            }
            "vec_insert" => {
                let vec = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let val = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let lane = self.resolve_val(val_map)?;
                let ty = self.module.func(fid).value_ty(vec);
                (InstKind::VecInsert { vec, val, lane }, Some(ty))
            }
            "vec_shuffle" => {
                let lhs = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let rhs = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                self.expect(&Tok::LBracket)?;
                let mut mask = Vec::new();
                while !matches!(self.peek(), Tok::RBracket) {
                    mask.push(self.expect_u16()?);
                    if matches!(self.peek(), Tok::Comma) {
                        let _ = self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(&Tok::RBracket)?;
                let MirType::Vector { elem, .. } =
                    *self.module.ty(self.module.func(fid).value_ty(lhs))
                else {
                    return Err(Error::Parse(
                        "vec_shuffle requires vector operand".to_string(),
                    ));
                };
                let lanes = u16::try_from(mask.len()).unwrap_or(0);
                let ty = self.module.intern_type(MirType::Vector { elem, lanes })?;
                (InstKind::VecShuffle { lhs, rhs, mask }, Some(ty))
            }
            "tail" => {
                let call_kw = self.expect_ident()?;
                if !matches!(call_kw.as_str(), "call" | "call_indirect") {
                    return Err(Error::Parse(format!(
                        "expected `call` or `call_indirect` after `tail`, got `{call_kw}`"
                    )));
                }
                let parsed = self.parse_call_parts(&call_kw)?;
                pending_deferred = Some(PendingInstOperands::Call {
                    callee_ptr: parsed.callee_ptr,
                    args: parsed.args,
                });
                (
                    InstKind::Call {
                        callee: parsed.callee,
                        args: Vec::new(),
                        tail: true,
                    },
                    parsed.ret_ty,
                )
            }
            "call" | "call_indirect" => {
                let parsed = self.parse_call_parts(&kw)?;
                pending_deferred = Some(PendingInstOperands::Call {
                    callee_ptr: parsed.callee_ptr,
                    args: parsed.args,
                });
                (
                    InstKind::Call {
                        callee: parsed.callee,
                        args: Vec::new(),
                        tail: false,
                    },
                    parsed.ret_ty,
                )
            }
            "intrinsic" => {
                let raw_name = self.expect_global()?;
                let stripped = raw_name.strip_prefix("mir.").ok_or_else(|| {
                    Error::Parse(format!("expected `@mir.<name>`, got `@{raw_name}`"))
                })?;
                let intrinsic = match stripped {
                    "va_arg" => {
                        self.expect(&Tok::LAngle)?;
                        let ty = self.parse_type()?;
                        self.expect(&Tok::RAngle)?;
                        Intrinsic::VaArg { ty }
                    }
                    "bitfield.load" | "bitfield.load.volatile" => {
                        let volatile = stripped.ends_with(".volatile");
                        self.expect(&Tok::LAngle)?;
                        let record_ty = self.parse_type()?;
                        self.expect(&Tok::Comma)?;
                        let field = self.expect_usize()?;
                        self.expect(&Tok::RAngle)?;
                        Intrinsic::BitFieldLoad {
                            record_ty,
                            field,
                            volatile,
                        }
                    }
                    "bitfield.store" | "bitfield.store.volatile" => {
                        let volatile = stripped.ends_with(".volatile");
                        self.expect(&Tok::LAngle)?;
                        let record_ty = self.parse_type()?;
                        self.expect(&Tok::Comma)?;
                        let field = self.expect_usize()?;
                        self.expect(&Tok::RAngle)?;
                        Intrinsic::BitFieldStore {
                            record_ty,
                            field,
                            volatile,
                        }
                    }
                    _ => Intrinsic::from_name(stripped)
                        .ok_or_else(|| Error::Parse(format!("unknown intrinsic `@{raw_name}`")))?,
                };
                let raw_args = self.parse_raw_arg_list()?;
                let ret_ty = if matches!(self.peek(), Tok::Arrow) {
                    let _ = self.bump();
                    Some(self.parse_type()?)
                } else {
                    None
                };
                pending_deferred = Some(PendingInstOperands::Intrinsic { args: raw_args });
                (
                    InstKind::CallIntrinsic {
                        intrinsic,
                        args: Vec::new(),
                    },
                    ret_ty,
                )
            }
            other if other.starts_with("cmp.") => {
                let pred = other.strip_prefix("cmp.").unwrap_or("");
                let op = CmpOp::from_name(pred)
                    .ok_or_else(|| Error::Parse(format!("unknown cmp predicate `{pred}`")))?;
                let ty = self.parse_type()?;
                let lhs = self.resolve_val(val_map)?;
                self.expect(&Tok::Comma)?;
                let rhs = self.resolve_val(val_map)?;
                if self.module.func(fid).value_ty(lhs) != ty {
                    return Err(Error::Parse(
                        "cmp declared type does not match lhs operand type".to_string(),
                    ));
                }
                if self.module.func(fid).value_ty(rhs) != ty {
                    return Err(Error::Parse(
                        "cmp declared type does not match rhs operand type".to_string(),
                    ));
                }
                let i1_ty = self.module.ty_i1()?;
                let res_ty = match *self.module.ty(ty) {
                    MirType::Vector { lanes, .. } => self
                        .module
                        .intern_type(MirType::Vector { elem: i1_ty, lanes })?,
                    _ => i1_ty,
                };
                (InstKind::Cmp { op, lhs, rhs }, Some(res_ty))
            }
            other => {
                if let Some(op) = BinOp::from_name(other) {
                    let ty = self.parse_type()?;
                    let lhs = self.resolve_val(val_map)?;
                    self.expect(&Tok::Comma)?;
                    let rhs = self.resolve_val(val_map)?;
                    (InstKind::Binary { op, lhs, rhs }, Some(ty))
                } else if let Some(op) = UnOp::from_name(other) {
                    let ty = self.parse_type()?;
                    let operand = self.resolve_val(val_map)?;
                    (InstKind::Unary { op, operand }, Some(ty))
                } else if let Some(op) = CastOp::from_name(other) {
                    let val = self.resolve_val(val_map)?;
                    self.expect_keyword("to")?;
                    let to = self.parse_type()?;
                    (InstKind::Cast { op, val, to }, Some(to))
                } else {
                    return Err(Error::Parse(format!("unknown instruction `{other}`")));
                }
            }
        };

        let span = self.parse_optional_span()?;
        let res_ty = if result_name.is_some() {
            Some(inferred_ty.ok_or_else(|| {
                Error::Parse(format!("instruction `{kw}` does not produce a value"))
            })?)
        } else {
            None
        };
        let (inst_id, val_opt) = self
            .module
            .func_mut(fid)
            .append_inst(bid, kind, res_ty, span)?;
        if let (Some(name), Some(vid)) = (&result_name, val_opt)
            && val_map.insert(name.clone(), vid).is_some()
        {
            return Err(Error::Parse(format!("duplicate SSA value `%{name}`")));
        }
        if let Some(pending) = pending_deferred {
            deferred_inst_ops.push(match pending {
                PendingInstOperands::Call { callee_ptr, args } => DeferredInstOperands::Call {
                    inst_id,
                    callee_ptr,
                    args,
                },
                PendingInstOperands::Intrinsic { args } => {
                    DeferredInstOperands::Intrinsic { inst_id, args }
                }
            });
        }
        Ok(result_name)
    }

    fn parse_call_parts(&mut self, kw: &str) -> Result<ParsedCallParts> {
        let (callee, callee_ptr, sig_ty) = if kw == "call" {
            let fname = self.expect_global()?;
            let target = *self
                .funcs_by_name
                .get(&fname)
                .ok_or_else(|| Error::Parse(format!("unknown function `@{fname}`")))?;
            (Callee::Direct(target), None, self.module.func(target).sig)
        } else {
            let ptr_name = self.expect_local()?;
            self.expect(&Tok::Colon)?;
            let sig = self.parse_type()?;
            (
                Callee::Indirect {
                    ptr: ValueId::from_raw(0),
                    sig,
                },
                Some(ptr_name),
                sig,
            )
        };
        let args = self.parse_raw_arg_list()?;
        let ret_ty = match self.module.ty(sig_ty) {
            MirType::Func { ret, .. } if !matches!(self.module.ty(*ret), MirType::Void) => {
                Some(*ret)
            }
            _ => None,
        };
        Ok(ParsedCallParts {
            callee,
            callee_ptr,
            args,
            ret_ty,
        })
    }

    fn parse_raw_arg_list(&mut self) -> Result<Vec<String>> {
        self.expect(&Tok::LParen)?;
        let mut args = Vec::new();
        while !matches!(self.peek(), Tok::RParen | Tok::Eof) {
            args.push(self.expect_local()?);
            if matches!(self.peek(), Tok::Comma) {
                let _ = self.bump();
            } else {
                break;
            }
        }
        self.expect(&Tok::RParen)?;
        Ok(args)
    }

    fn parse_raw_target(&mut self, block_map: &HashMap<String, BlockId>) -> Result<RawTarget> {
        let label = self.expect_ident()?;
        let block = *block_map
            .get(&label)
            .ok_or_else(|| Error::Parse(format!("unknown target block `{label}`")))?;
        let args = if matches!(self.peek(), Tok::LParen) {
            self.parse_raw_arg_list()?
        } else {
            Vec::new()
        };
        Ok(RawTarget { block, args })
    }

    #[expect(
        clippy::too_many_lines,
        reason = "parses every MIR terminator variant in one flat dispatch"
    )]
    fn parse_terminator(
        &mut self,
        kw: TerminatorKw,
        block_map: &HashMap<String, BlockId>,
    ) -> Result<RawTerminator> {
        let _ = self.bump();
        let raw = match kw {
            TerminatorKw::Jump => RawTerminator::Jump(self.parse_raw_target(block_map)?),
            TerminatorKw::Br => {
                let cond = self.expect_local()?;
                self.expect(&Tok::Comma)?;
                let then_target = self.parse_raw_target(block_map)?;
                self.expect(&Tok::Comma)?;
                let else_target = self.parse_raw_target(block_map)?;
                RawTerminator::Branch {
                    cond,
                    then_target,
                    else_target,
                }
            }
            TerminatorKw::Switch => {
                let scrutinee = self.expect_local()?;
                self.expect(&Tok::Comma)?;
                self.expect_keyword("default")?;
                let default = self.parse_raw_target(block_map)?;
                self.expect(&Tok::Comma)?;
                self.expect(&Tok::LBracket)?;
                let mut cases = Vec::new();
                while !matches!(self.peek(), Tok::RBracket | Tok::Eof) {
                    let key = self.expect_u128()?;
                    self.expect(&Tok::FatArrow)?;
                    let target = self.parse_raw_target(block_map)?;
                    cases.push((key, target));
                    if matches!(self.peek(), Tok::Comma) {
                        let _ = self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(&Tok::RBracket)?;
                RawTerminator::Switch {
                    scrutinee,
                    default,
                    cases,
                }
            }
            TerminatorKw::Ret => {
                let val = if matches!(self.peek(), Tok::Local(_)) {
                    Some(self.expect_local()?)
                } else {
                    None
                };
                RawTerminator::Return(val)
            }
            TerminatorKw::ReturnCall => {
                let (callee, args) = self.parse_raw_callee(true)?;
                RawTerminator::ReturnCall { callee, args }
            }
            TerminatorKw::ReturnCallIndirect => {
                let (callee, args) = self.parse_raw_callee(false)?;
                RawTerminator::ReturnCall { callee, args }
            }
            TerminatorKw::Invoke => {
                let (callee, args) = self.parse_raw_callee(true)?;
                self.expect(&Tok::Arrow)?;
                let normal = self.parse_raw_target(block_map)?;
                self.expect_keyword("unwind")?;
                let unwind = self.parse_raw_target(block_map)?;
                RawTerminator::Invoke {
                    callee,
                    args,
                    normal,
                    unwind,
                }
            }
            TerminatorKw::InvokeIndirect => {
                let (callee, args) = self.parse_raw_callee(false)?;
                self.expect(&Tok::Arrow)?;
                let normal = self.parse_raw_target(block_map)?;
                self.expect_keyword("unwind")?;
                let unwind = self.parse_raw_target(block_map)?;
                RawTerminator::Invoke {
                    callee,
                    args,
                    normal,
                    unwind,
                }
            }
            TerminatorKw::Resume => {
                let exception = self.expect_local()?;
                self.expect(&Tok::Comma)?;
                let selector = self.expect_local()?;
                RawTerminator::Resume {
                    exception,
                    selector,
                }
            }
            TerminatorKw::Throw => {
                let exception = self.expect_local()?;
                self.expect(&Tok::Comma)?;
                let selector = self.expect_local()?;
                RawTerminator::Throw {
                    exception,
                    selector,
                }
            }
            TerminatorKw::Trap => {
                let code = self.expect_u32()?;
                RawTerminator::Trap { code }
            }
            TerminatorKw::Unreachable => RawTerminator::Unreachable,
        };
        Ok(raw)
    }

    fn parse_raw_callee(&mut self, direct: bool) -> Result<(RawCallee, Vec<String>)> {
        let callee = if direct {
            let fname = self.expect_global()?;
            let target = *self
                .funcs_by_name
                .get(&fname)
                .ok_or_else(|| Error::Parse(format!("unknown function `@{fname}`")))?;
            RawCallee::Direct(target)
        } else {
            let ptr = self.expect_local()?;
            self.expect(&Tok::Colon)?;
            let sig = self.parse_type()?;
            RawCallee::Indirect { ptr, sig }
        };
        let args = self.parse_raw_arg_list()?;
        Ok((callee, args))
    }

    fn parse_mem_flags(&mut self) -> Result<MemFlags> {
        let mut flags = MemFlags::default();
        while matches!(self.peek(), Tok::Comma) {
            let _ = self.bump();
            let kw = self.expect_ident()?;
            match kw.as_str() {
                "volatile" => flags.volatile = true,
                "align" => flags.align = Some(self.expect_u32()?),
                other => return Err(Error::Parse(format!("unknown memory flag `{other}`"))),
            }
        }
        Ok(flags)
    }

    fn parse_ordering(&mut self) -> Result<AtomicOrdering> {
        let name = self.expect_ident()?;
        AtomicOrdering::from_name(&name)
            .ok_or_else(|| Error::Parse(format!("unknown atomic ordering `{name}`")))
    }

    fn resolve_val(&mut self, val_map: &HashMap<String, ValueId>) -> Result<ValueId> {
        let name = self.expect_local()?;
        val_map
            .get(&name)
            .copied()
            .ok_or_else(|| Error::Parse(format!("unknown SSA value `%{name}`")))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iterative explicit-stack MIR type parser avoiding call-stack overflow on deep types"
    )]
    fn parse_type(&mut self) -> Result<MirTypeId> {
        enum TypeFrame {
            Array,
            Vector {
                lanes: u16,
            },
            Record {
                is_struct: bool,
                packed: bool,
                name: Option<Symbol>,
                fields: Vec<StructField>,
                cur_field_name: Option<Symbol>,
            },
            FuncParams {
                params: Vec<MirTypeId>,
            },
            FuncRet {
                params: Vec<MirTypeId>,
                variadic: bool,
            },
        }

        let mut stack: Vec<TypeFrame> = Vec::new();
        loop {
            let mut cur: MirTypeId = match self.peek().clone() {
                Tok::LBracket => {
                    let _ = self.bump();
                    stack.push(TypeFrame::Array);
                    continue;
                }
                Tok::Local(name) => {
                    let _ = self.bump();
                    *self
                        .type_aliases
                        .get(&name)
                        .ok_or_else(|| Error::Parse(format!("unknown type alias `%{name}`")))?
                }
                Tok::Ident(kw) => {
                    let _ = self.bump();
                    match kw.as_str() {
                        "void" => self.module.ty_void()?,
                        "ptr" => self.module.ty_ptr()?,
                        "f32" => self.module.ty_float(FloatKind::F32)?,
                        "f64" => self.module.ty_float(FloatKind::F64)?,
                        "f128" => self.module.ty_float(FloatKind::F128)?,
                        "vec" => {
                            self.expect(&Tok::LAngle)?;
                            let lanes = self.expect_u16()?;
                            self.expect_keyword("x")?;
                            stack.push(TypeFrame::Vector { lanes });
                            continue;
                        }
                        "packed" | "struct" | "union" => {
                            let (is_struct, packed) = match kw.as_str() {
                                "packed" => {
                                    self.expect_keyword("struct")?;
                                    (true, true)
                                }
                                "struct" => (true, false),
                                _ => (false, false),
                            };
                            let name = if matches!(self.peek(), Tok::Str(_)) {
                                let s = self.expect_str_utf8()?;
                                Some(self.module.intern(&s)?)
                            } else {
                                None
                            };
                            self.expect(&Tok::LBrace)?;
                            if matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                                self.expect(&Tok::RBrace)?;
                                let ty = if is_struct {
                                    MirType::Struct {
                                        name,
                                        fields: Vec::new(),
                                        packed,
                                    }
                                } else {
                                    MirType::Union {
                                        name,
                                        fields: Vec::new(),
                                    }
                                };
                                self.module.intern_type(ty)?
                            } else {
                                let cur_field_name = if matches!(self.peek(), Tok::Str(_)) {
                                    let s = self.expect_str_utf8()?;
                                    self.expect(&Tok::Colon)?;
                                    Some(self.module.intern(&s)?)
                                } else {
                                    None
                                };
                                stack.push(TypeFrame::Record {
                                    is_struct,
                                    packed,
                                    name,
                                    fields: Vec::new(),
                                    cur_field_name,
                                });
                                continue;
                            }
                        }
                        "fn" => {
                            self.expect(&Tok::LParen)?;
                            if matches!(self.peek(), Tok::RParen | Tok::Eof) {
                                self.expect(&Tok::RParen)?;
                                self.expect(&Tok::Arrow)?;
                                stack.push(TypeFrame::FuncRet {
                                    params: Vec::new(),
                                    variadic: false,
                                });
                                continue;
                            }
                            if matches!(self.peek(), Tok::Ellipsis) {
                                let _ = self.bump();
                                self.expect(&Tok::RParen)?;
                                self.expect(&Tok::Arrow)?;
                                stack.push(TypeFrame::FuncRet {
                                    params: Vec::new(),
                                    variadic: true,
                                });
                                continue;
                            }
                            stack.push(TypeFrame::FuncParams { params: Vec::new() });
                            continue;
                        }
                        other => {
                            let bits = parse_int_type_name(other)?;
                            self.module.ty_int(bits)?
                        }
                    }
                }
                other => return Err(Error::Parse(format!("expected type, got {other:?}"))),
            };

            let mut need_next = false;
            while let Some(frame) = stack.pop() {
                match frame {
                    TypeFrame::Array => {
                        self.expect(&Tok::Semi)?;
                        let len = self.expect_u64()?;
                        self.expect(&Tok::RBracket)?;
                        cur = self.module.intern_type(MirType::Array { elem: cur, len })?;
                    }
                    TypeFrame::Vector { lanes } => {
                        self.expect(&Tok::RAngle)?;
                        cur = self
                            .module
                            .intern_type(MirType::Vector { elem: cur, lanes })?;
                    }
                    TypeFrame::Record {
                        is_struct,
                        packed,
                        name,
                        mut fields,
                        cur_field_name,
                    } => {
                        let bit_width = if matches!(self.peek(), Tok::Colon) {
                            let _ = self.bump();
                            Some(self.expect_u32()?)
                        } else {
                            None
                        };
                        fields.push(StructField {
                            name: cur_field_name,
                            ty: cur,
                            bit_width,
                        });
                        if matches!(self.peek(), Tok::Comma) {
                            let _ = self.bump();
                            if !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                                let next_name = if matches!(self.peek(), Tok::Str(_)) {
                                    let s = self.expect_str_utf8()?;
                                    self.expect(&Tok::Colon)?;
                                    Some(self.module.intern(&s)?)
                                } else {
                                    None
                                };
                                stack.push(TypeFrame::Record {
                                    is_struct,
                                    packed,
                                    name,
                                    fields,
                                    cur_field_name: next_name,
                                });
                                need_next = true;
                                break;
                            }
                        }
                        self.expect(&Tok::RBrace)?;
                        let ty = if is_struct {
                            MirType::Struct {
                                name,
                                fields,
                                packed,
                            }
                        } else {
                            MirType::Union { name, fields }
                        };
                        cur = self.module.intern_type(ty)?;
                    }
                    TypeFrame::FuncParams { mut params } => {
                        params.push(cur);
                        let mut variadic = false;
                        if matches!(self.peek(), Tok::Comma) {
                            let _ = self.bump();
                            if matches!(self.peek(), Tok::Ellipsis) {
                                let _ = self.bump();
                                variadic = true;
                            } else if !matches!(self.peek(), Tok::RParen | Tok::Eof) {
                                stack.push(TypeFrame::FuncParams { params });
                                need_next = true;
                                break;
                            }
                        }
                        self.expect(&Tok::RParen)?;
                        self.expect(&Tok::Arrow)?;
                        stack.push(TypeFrame::FuncRet { params, variadic });
                        need_next = true;
                        break;
                    }
                    TypeFrame::FuncRet { params, variadic } => {
                        cur = self.module.intern_type(MirType::Func {
                            params,
                            ret: cur,
                            variadic,
                        })?;
                    }
                }
            }
            if !need_next {
                return Ok(cur);
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iterative explicit-stack MIR constant parser avoiding call-stack overflow on deep constants"
    )]
    fn parse_const(&mut self) -> Result<ConstValue> {
        enum ConstFrame {
            Union {
                ty: MirTypeId,
                field: usize,
            },
            Aggregate {
                ty: MirTypeId,
                elements: Vec<ConstValue>,
            },
        }

        let mut stack: Vec<ConstFrame> = Vec::new();
        'outer: loop {
            let kw = self.expect_ident()?;
            let mut cur: ConstValue = match kw.as_str() {
                "null" => ConstValue::NullPtr,
                "zero" => ConstValue::Zero(self.parse_type()?),
                "undef" => ConstValue::Undef(self.parse_type()?),
                "func_addr" => {
                    let fname = self.expect_global()?;
                    let fid = *self
                        .funcs_by_name
                        .get(&fname)
                        .ok_or_else(|| Error::Parse(format!("unknown function `@{fname}`")))?;
                    ConstValue::FuncAddr(fid)
                }
                "global_addr" => {
                    let gname = self.expect_global()?;
                    let global = *self
                        .globals_by_name
                        .get(&gname)
                        .ok_or_else(|| Error::Parse(format!("unknown global `@{gname}`")))?;
                    let offset = if matches!(self.peek(), Tok::Plus) {
                        let _ = self.bump();
                        self.expect_i64()?
                    } else {
                        0
                    };
                    ConstValue::GlobalAddr { global, offset }
                }
                "agg" => {
                    let ty = self.parse_type()?;
                    self.expect(&Tok::LBrace)?;
                    if let Tok::Hash(field) = self.peek().clone() {
                        let _ = self.bump();
                        self.expect(&Tok::Colon)?;
                        stack.push(ConstFrame::Union {
                            ty,
                            field: field as usize,
                        });
                        continue;
                    }
                    if matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                        self.expect(&Tok::RBrace)?;
                        ConstValue::Aggregate {
                            ty,
                            elements: Vec::new(),
                        }
                    } else {
                        stack.push(ConstFrame::Aggregate {
                            ty,
                            elements: Vec::new(),
                        });
                        continue;
                    }
                }
                "bytes" => match self.bump() {
                    Tok::Str(bytes) => ConstValue::Bytes(bytes),
                    other => {
                        return Err(Error::Parse(format!(
                            "expected string after `bytes`, got {other:?}"
                        )));
                    }
                },
                "f32" => ConstValue::Float32(self.parse_f32_bits()?),
                "f64" => ConstValue::Float64(self.parse_f64_bits()?),
                "f128" => ConstValue::Float128(self.parse_f128_bits()?),
                other => {
                    let bits = parse_int_type_name(other)?;
                    let neg = matches!(self.peek(), Tok::Minus);
                    if neg {
                        let _ = self.bump();
                    }
                    let raw = self.expect_u128()?;
                    let in_range = if neg {
                        raw <= bits.sign_bit()
                    } else {
                        raw <= bits.mask()
                    };
                    if !in_range {
                        return Err(Error::Parse(format!(
                            "integer constant out of range for `i{}`",
                            bits.bits()
                        )));
                    }
                    let value = if neg { raw.wrapping_neg() } else { raw };
                    ConstValue::int(bits, value)
                }
            };

            while let Some(frame) = stack.pop() {
                match frame {
                    ConstFrame::Union { ty, field } => {
                        self.expect(&Tok::RBrace)?;
                        cur = ConstValue::Union {
                            ty,
                            field,
                            value: Box::new(cur),
                        };
                    }
                    ConstFrame::Aggregate { ty, mut elements } => {
                        elements.push(cur);
                        if matches!(self.peek(), Tok::Comma) {
                            let _ = self.bump();
                            if !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                                stack.push(ConstFrame::Aggregate { ty, elements });
                                continue 'outer;
                            }
                        }
                        self.expect(&Tok::RBrace)?;
                        cur = ConstValue::Aggregate { ty, elements };
                    }
                }
            }
            return Ok(cur);
        }
    }

    fn parse_f32_bits(&mut self) -> Result<u32> {
        let neg = matches!(self.peek(), Tok::Minus);
        if neg {
            let _ = self.bump();
        }
        match self.bump() {
            Tok::Int(s) if s.starts_with("0x") || s.starts_with("0X") => {
                if neg {
                    return Err(Error::Parse(
                        "f32 hex bit pattern cannot be negated".to_string(),
                    ));
                }
                u32::try_from(parse_u128(&s)?)
                    .map_err(|_| Error::Parse("f32 hex constant out of range".to_string()))
            }
            Tok::Float(s) | Tok::Int(s) => {
                let v = s
                    .parse::<f32>()
                    .map_err(|_| Error::Parse(format!("invalid f32 literal `{s}`")))?;
                Ok((if neg { -v } else { v }).to_bits())
            }
            other => Err(Error::Parse(format!("expected f32 literal, got {other:?}"))),
        }
    }

    fn parse_f64_bits(&mut self) -> Result<u64> {
        let neg = matches!(self.peek(), Tok::Minus);
        if neg {
            let _ = self.bump();
        }
        match self.bump() {
            Tok::Int(s) if s.starts_with("0x") || s.starts_with("0X") => {
                if neg {
                    return Err(Error::Parse(
                        "f64 hex bit pattern cannot be negated".to_string(),
                    ));
                }
                u64::try_from(parse_u128(&s)?)
                    .map_err(|_| Error::Parse("f64 hex constant out of range".to_string()))
            }
            Tok::Float(s) | Tok::Int(s) => {
                let v = s
                    .parse::<f64>()
                    .map_err(|_| Error::Parse(format!("invalid f64 literal `{s}`")))?;
                Ok((if neg { -v } else { v }).to_bits())
            }
            other => Err(Error::Parse(format!("expected f64 literal, got {other:?}"))),
        }
    }

    fn parse_f128_bits(&mut self) -> Result<u128> {
        let neg = matches!(self.peek(), Tok::Minus);
        if neg {
            let _ = self.bump();
        }
        match self.bump() {
            Tok::Int(s) if s.starts_with("0x") || s.starts_with("0X") => {
                if neg {
                    return Err(Error::Parse(
                        "f128 hex bit pattern cannot be negated".to_string(),
                    ));
                }
                parse_u128(&s)
            }
            Tok::Float(s) | Tok::Int(s) => {
                let bits = stratum_hir::float_lit::parse_c_float_f128_bits(&s)
                    .ok_or_else(|| Error::Parse(format!("invalid f128 literal `{s}`")))?;
                Ok(if neg { bits ^ (1_u128 << 127) } else { bits })
            }
            other => Err(Error::Parse(format!(
                "expected f128 literal, got {other:?}"
            ))),
        }
    }

    fn skip_debug_record(&mut self) {
        let _ = self.bump(); // leading `!kind`
        while !matches!(self.peek(), Tok::Eof | Tok::Bang(_)) {
            if matches!(
                self.peek(),
                Tok::Ident(kw)
                    if matches!(
                        kw.as_str(),
                        "layout" | "type" | "global" | "declare" | "func"
                    )
            ) && !matches!(self.tokens.get(self.pos + 1), Some(Tok::Eq))
            {
                break;
            }
            let _ = self.bump();
        }
    }

    fn parse_scope_record(
        &mut self,
        end: usize,
        pending_parents: &mut Vec<(ScopeId, u32)>,
    ) -> Result<()> {
        let Tok::Hash(raw_id) = self.bump() else {
            return Err(Error::Parse("expected `#id` in `!scope`".to_string()));
        };
        let parent_raw = if matches!(self.peek(), Tok::Ident(s) if s == "parent") {
            let _ = self.bump();
            self.expect(&Tok::Eq)?;
            let Tok::Hash(pid) = self.bump() else {
                return Err(Error::Parse("expected `#id` for scope parent".to_string()));
            };
            Some(pid)
        } else {
            None
        };
        self.expect_keyword("span")?;
        self.expect(&Tok::Eq)?;
        let span = self.parse_span_value()?;
        if self.pos != end {
            return Err(Error::Parse("trailing tokens in `!scope`".to_string()));
        }
        let sid = self
            .module
            .debug_mut()
            .add_scope(DebugScope { parent: None, span })?;
        if self.scope_map.insert(raw_id, sid).is_some() {
            return Err(Error::Parse(format!("duplicate debug scope #{raw_id}")));
        }
        if let Some(pid) = parent_raw {
            pending_parents.push((sid, pid));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "parses all module-level debug provenance record kinds"
    )]
    fn parse_debug_record(&mut self, kind: &str, end: usize) -> Result<()> {
        match kind {
            "var" => {
                let Tok::Hash(raw_id) = self.bump() else {
                    return Err(Error::Parse("expected `#id` in `!var`".to_string()));
                };
                let name_str = self.expect_str_utf8()?;
                let name = self.module.intern(&name_str)?;
                self.expect_keyword("func")?;
                self.expect(&Tok::Eq)?;
                let fname = self.expect_global()?;
                let func = *self
                    .funcs_by_name
                    .get(&fname)
                    .ok_or_else(|| Error::Parse(format!("unknown func `@{fname}` in `!var`")))?;
                let scope = if matches!(self.peek(), Tok::Ident(s) if s == "scope") {
                    let _ = self.bump();
                    self.expect(&Tok::Eq)?;
                    let Tok::Hash(sid) = self.bump() else {
                        return Err(Error::Parse("expected `#id` for var scope".to_string()));
                    };
                    Some(
                        *self
                            .scope_map
                            .get(&sid)
                            .ok_or_else(|| Error::Parse(format!("unknown scope #{sid}")))?,
                    )
                } else {
                    None
                };
                self.expect_keyword("span")?;
                self.expect(&Tok::Eq)?;
                let span = self.parse_span_value()?;
                let type_hint =
                    if self.pos < end && matches!(self.peek(), Tok::Ident(s) if s == "type") {
                        let _ = self.bump();
                        self.expect(&Tok::Eq)?;
                        Some(self.parse_type_hint()?)
                    } else {
                        None
                    };
                let vid = self.module.debug_mut().add_var(DebugVar {
                    name,
                    func,
                    scope,
                    span,
                    type_hint,
                })?;
                if self.var_map.insert(raw_id, (vid, func)).is_some() {
                    return Err(Error::Parse(format!("duplicate debug var #{raw_id}")));
                }
            }
            "bind" => {
                let Tok::Hash(raw_id) = self.bump() else {
                    return Err(Error::Parse("expected `#id` in `!bind`".to_string()));
                };
                let (var, func) = *self
                    .var_map
                    .get(&raw_id)
                    .ok_or_else(|| Error::Parse(format!("unknown debug var #{raw_id}")))?;
                let loc_kw = self.expect_ident()?;
                self.expect(&Tok::Eq)?;
                let loc_name = self.expect_local()?;
                let location = match loc_kw.as_str() {
                    "slot" => {
                        let sid = self
                            .func_slot_maps
                            .get(&func)
                            .and_then(|m| m.get(&loc_name).copied())
                            .ok_or_else(|| {
                                Error::Parse(format!("unknown slot `%{loc_name}` in `!bind`"))
                            })?;
                        DebugLocation::Slot(sid)
                    }
                    "val" => {
                        let vid = self
                            .func_val_maps
                            .get(&func)
                            .and_then(|m| m.get(&loc_name).copied())
                            .ok_or_else(|| {
                                Error::Parse(format!("unknown value `%{loc_name}` in `!bind`"))
                            })?;
                        DebugLocation::Value(vid)
                    }
                    other => return Err(Error::Parse(format!("unknown bind kind `{other}`"))),
                };
                self.module.debug_mut().bind(var, location);
            }
            "func_param_hints" => {
                let fname = self.expect_global()?;
                let fid = *self
                    .funcs_by_name
                    .get(&fname)
                    .ok_or_else(|| Error::Parse(format!("unknown func `@{fname}`")))?;
                self.expect(&Tok::LBracket)?;
                let mut hints = Vec::new();
                while !matches!(self.peek(), Tok::RBracket | Tok::Eof) {
                    if matches!(self.peek(), Tok::Ident(s) if s == "_") {
                        let _ = self.bump();
                        hints.push(None);
                    } else {
                        hints.push(Some(self.parse_type_hint()?));
                    }
                    if matches!(self.peek(), Tok::Comma) {
                        let _ = self.bump();
                    } else {
                        break;
                    }
                }
                self.expect(&Tok::RBracket)?;
                self.module.debug_mut().set_func_param_hints(fid, hints);
            }
            "func_ret_hint" => {
                let fname = self.expect_global()?;
                let fid = *self
                    .funcs_by_name
                    .get(&fname)
                    .ok_or_else(|| Error::Parse(format!("unknown func `@{fname}`")))?;
                let hint = self.parse_type_hint()?;
                self.module.debug_mut().set_func_ret_hint(fid, hint);
            }
            "global_hint" => {
                let gname = self.expect_global()?;
                let gid = *self
                    .globals_by_name
                    .get(&gname)
                    .ok_or_else(|| Error::Parse(format!("unknown global `@{gname}`")))?;
                let hint = self.parse_type_hint()?;
                self.module.debug_mut().set_global_hint(gid, hint);
            }
            other => {
                return Err(Error::Parse(format!("unknown debug record `!{other}`")));
            }
        }
        if self.pos != end {
            return Err(Error::Parse(format!("trailing tokens in `!{kind}`")));
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "iterative explicit-stack MIR type-hint parser avoiding call-stack overflow on deep hints"
    )]
    fn parse_type_hint(&mut self) -> Result<SourceTypeHint> {
        enum HintFrame {
            Pointer,
            Array,
            FuncParams {
                params: Vec<SourceTypeHint>,
            },
            FuncRet {
                params: Vec<SourceTypeHint>,
                variadic: bool,
            },
        }

        let mut stack: Vec<HintFrame> = Vec::new();
        'outer: loop {
            let mut cur: SourceTypeHint = match self.peek().clone() {
                Tok::Star => {
                    let _ = self.bump();
                    stack.push(HintFrame::Pointer);
                    continue;
                }
                Tok::LBracket => {
                    let _ = self.bump();
                    stack.push(HintFrame::Array);
                    continue;
                }
                Tok::Ident(kw) => {
                    let _ = self.bump();
                    match kw.as_str() {
                        "void" => SourceTypeHint::Void,
                        "bool" => SourceTypeHint::Bool,
                        "struct" => SourceTypeHint::Struct(self.parse_tag_hint_name()?),
                        "union" => SourceTypeHint::Union(self.parse_tag_hint_name()?),
                        "enum" => SourceTypeHint::Enum(self.parse_tag_hint_name()?),
                        "fn" => {
                            self.expect(&Tok::LParen)?;
                            if matches!(self.peek(), Tok::RParen | Tok::Eof) {
                                self.expect(&Tok::RParen)?;
                                self.expect(&Tok::Arrow)?;
                                stack.push(HintFrame::FuncRet {
                                    params: Vec::new(),
                                    variadic: false,
                                });
                                continue;
                            }
                            if matches!(self.peek(), Tok::Ellipsis) {
                                let _ = self.bump();
                                self.expect(&Tok::RParen)?;
                                self.expect(&Tok::Arrow)?;
                                stack.push(HintFrame::FuncRet {
                                    params: Vec::new(),
                                    variadic: true,
                                });
                                continue;
                            }
                            stack.push(HintFrame::FuncParams { params: Vec::new() });
                            continue;
                        }
                        other => {
                            if let Some(rest) = other.strip_prefix("si") {
                                let w = rest.parse::<u8>().map_err(|_| {
                                    Error::Parse(format!("invalid type hint `{other}`"))
                                })?;
                                SourceTypeHint::SignedInt(w)
                            } else if let Some(rest) = other.strip_prefix("ui") {
                                let w = rest.parse::<u8>().map_err(|_| {
                                    Error::Parse(format!("invalid type hint `{other}`"))
                                })?;
                                SourceTypeHint::UnsignedInt(w)
                            } else if let Some(rest) = other.strip_prefix('f') {
                                let bits = rest.parse::<u32>().map_err(|_| {
                                    Error::Parse(format!("invalid type hint `{other}`"))
                                })?;
                                SourceTypeHint::Float(bits)
                            } else {
                                return Err(Error::Parse(format!("unknown type hint `{other}`")));
                            }
                        }
                    }
                }
                other => return Err(Error::Parse(format!("expected type hint, got {other:?}"))),
            };

            while let Some(frame) = stack.pop() {
                match frame {
                    HintFrame::Pointer => {
                        cur = SourceTypeHint::Pointer(Box::new(cur));
                    }
                    HintFrame::Array => {
                        let length = if matches!(self.peek(), Tok::Semi) {
                            let _ = self.bump();
                            Some(self.expect_u64()?)
                        } else {
                            None
                        };
                        self.expect(&Tok::RBracket)?;
                        cur = SourceTypeHint::Array {
                            element: Box::new(cur),
                            length,
                        };
                    }
                    HintFrame::FuncParams { mut params } => {
                        params.push(cur);
                        let mut variadic = false;
                        if matches!(self.peek(), Tok::Comma) {
                            let _ = self.bump();
                            if matches!(self.peek(), Tok::Ellipsis) {
                                let _ = self.bump();
                                variadic = true;
                            } else if !matches!(self.peek(), Tok::RParen | Tok::Eof) {
                                stack.push(HintFrame::FuncParams { params });
                                continue 'outer;
                            }
                        }
                        self.expect(&Tok::RParen)?;
                        self.expect(&Tok::Arrow)?;
                        stack.push(HintFrame::FuncRet { params, variadic });
                        continue 'outer;
                    }
                    HintFrame::FuncRet { params, variadic } => {
                        cur = SourceTypeHint::Func {
                            params,
                            ret: Box::new(cur),
                            variadic,
                        };
                    }
                }
            }
            return Ok(cur);
        }
    }

    fn parse_tag_hint_name(&mut self) -> Result<Option<Symbol>> {
        self.expect(&Tok::LParen)?;
        let name = if matches!(self.peek(), Tok::Str(_)) {
            let s = self.expect_str_utf8()?;
            Some(self.module.intern(&s)?)
        } else {
            None
        };
        self.expect(&Tok::RParen)?;
        Ok(name)
    }
}

struct ParsedCallParts {
    callee: Callee,
    callee_ptr: Option<String>,
    args: Vec<String>,
    ret_ty: Option<MirTypeId>,
}

enum PendingInstOperands {
    Call {
        callee_ptr: Option<String>,
        args: Vec<String>,
    },
    Intrinsic {
        args: Vec<String>,
    },
}

enum DeferredInstOperands {
    Call {
        inst_id: InstId,
        callee_ptr: Option<String>,
        args: Vec<String>,
    },
    Intrinsic {
        inst_id: InstId,
        args: Vec<String>,
    },
}

struct RawTarget {
    block: BlockId,
    args: Vec<String>,
}

enum RawCallee {
    Direct(FuncId),
    Indirect { ptr: String, sig: MirTypeId },
}

enum RawTerminator {
    Jump(RawTarget),
    Branch {
        cond: String,
        then_target: RawTarget,
        else_target: RawTarget,
    },
    Switch {
        scrutinee: String,
        default: RawTarget,
        cases: Vec<(u128, RawTarget)>,
    },
    Return(Option<String>),
    ReturnCall {
        callee: RawCallee,
        args: Vec<String>,
    },
    Invoke {
        callee: RawCallee,
        args: Vec<String>,
        normal: RawTarget,
        unwind: RawTarget,
    },
    Resume {
        exception: String,
        selector: String,
    },
    Throw {
        exception: String,
        selector: String,
    },
    Trap {
        code: u32,
    },
    Unreachable,
}

struct ParsedBlockRange {
    bid: BlockId,
    insts_start: usize,
    term_pos: usize,
    raw_term: Option<RawTerminator>,
}

#[derive(Debug, Clone, Copy)]
enum TerminatorKw {
    Jump,
    Br,
    Switch,
    Ret,
    ReturnCall,
    ReturnCallIndirect,
    Invoke,
    InvokeIndirect,
    Resume,
    Throw,
    Trap,
    Unreachable,
}

impl TerminatorKw {
    fn from_name(kw: &str) -> Option<Self> {
        match kw {
            "jump" => Some(Self::Jump),
            "br" => Some(Self::Br),
            "switch" => Some(Self::Switch),
            "ret" => Some(Self::Ret),
            "return_call" => Some(Self::ReturnCall),
            "return_call_indirect" => Some(Self::ReturnCallIndirect),
            "invoke" => Some(Self::Invoke),
            "invoke_indirect" => Some(Self::InvokeIndirect),
            "resume" => Some(Self::Resume),
            "throw" => Some(Self::Throw),
            "trap" => Some(Self::Trap),
            "unreachable" => Some(Self::Unreachable),
            _ => None,
        }
    }
}

fn extract_forward_ssa_ref<'a>(err: &'a Error, known_defs: &HashSet<String>) -> Option<&'a str> {
    let Error::Parse(msg) = err else {
        return None;
    };
    let rest = msg.strip_prefix("unknown SSA value `%")?;
    let name = rest.strip_suffix('`')?;
    known_defs.contains(name).then_some(name)
}

fn compute_parse_rpo(blocks: &[ParsedBlockRange]) -> Vec<usize> {
    let mut bid_to_idx: HashMap<BlockId, usize> = HashMap::default();
    for (idx, blk) in blocks.iter().enumerate() {
        bid_to_idx.insert(blk.bid, idx);
    }
    let mut in_deg = vec![0_usize; blocks.len()];
    for blk in blocks {
        for s in raw_term_succs(blk.raw_term.as_ref(), &bid_to_idx) {
            *in_deg.index_mut(s) += 1;
        }
    }
    let mut visited = vec![false; blocks.len()];
    let mut rpo = Vec::with_capacity(blocks.len());
    // Visit entry block first, then zero-in-degree unreachable roots, then any remaining cycles.
    let mut start_order = Vec::with_capacity(blocks.len());
    if !blocks.is_empty() {
        start_order.push(0);
    }
    for (i, &deg) in in_deg.iter().enumerate().skip(1) {
        if deg == 0 {
            start_order.push(i);
        }
    }
    for (i, &deg) in in_deg.iter().enumerate().skip(1) {
        if deg > 0 {
            start_order.push(i);
        }
    }
    for start in start_order {
        if *visited.index(start) {
            continue;
        }
        let mut post = Vec::new();
        let mut stack: Vec<(usize, Vec<usize>)> = Vec::new();
        *visited.index_mut(start) = true;
        let succs = raw_term_succs(blocks.index(start).raw_term.as_ref(), &bid_to_idx);
        stack.push((start, succs));
        while let Some((node, mut rem)) = stack.pop() {
            if let Some(next) = rem.pop() {
                stack.push((node, rem));
                if !*visited.index(next) {
                    *visited.index_mut(next) = true;
                    let next_succs =
                        raw_term_succs(blocks.index(next).raw_term.as_ref(), &bid_to_idx);
                    stack.push((next, next_succs));
                }
            } else {
                post.push(node);
            }
        }
        post.reverse();
        rpo.extend(post);
    }
    rpo
}

fn raw_term_succs(raw: Option<&RawTerminator>, bid_to_idx: &HashMap<BlockId, usize>) -> Vec<usize> {
    let mut succs = Vec::new();
    let Some(term) = raw else {
        return succs;
    };
    match term {
        RawTerminator::Jump(t) => succs.push(*bid_to_idx.index(&t.block)),
        RawTerminator::Branch {
            then_target,
            else_target,
            ..
        } => {
            succs.push(*bid_to_idx.index(&else_target.block));
            succs.push(*bid_to_idx.index(&then_target.block));
        }
        RawTerminator::Switch { default, cases, .. } => {
            succs.push(*bid_to_idx.index(&default.block));
            for (_, t) in cases {
                succs.push(*bid_to_idx.index(&t.block));
            }
        }
        RawTerminator::Invoke { normal, unwind, .. } => {
            succs.push(*bid_to_idx.index(&unwind.block));
            succs.push(*bid_to_idx.index(&normal.block));
        }
        RawTerminator::Return(_)
        | RawTerminator::ReturnCall { .. }
        | RawTerminator::Resume { .. }
        | RawTerminator::Throw { .. }
        | RawTerminator::Trap { .. }
        | RawTerminator::Unreachable => {}
    }
    succs
}

fn resolve_name(val_map: &HashMap<String, ValueId>, name: &str) -> Result<ValueId> {
    val_map
        .get(name)
        .copied()
        .ok_or_else(|| Error::Parse(format!("unknown SSA value `%{name}`")))
}

fn resolve_target(raw: &RawTarget, val_map: &HashMap<String, ValueId>) -> Result<BlockTarget> {
    let mut args = Vec::with_capacity(raw.args.len());
    for a in &raw.args {
        args.push(resolve_name(val_map, a)?);
    }
    Ok(BlockTarget::with_args(raw.block, args))
}

fn resolve_callee(raw: RawCallee, val_map: &HashMap<String, ValueId>) -> Result<Callee> {
    match raw {
        RawCallee::Direct(fid) => Ok(Callee::Direct(fid)),
        RawCallee::Indirect { ptr, sig } => Ok(Callee::Indirect {
            ptr: resolve_name(val_map, &ptr)?,
            sig,
        }),
    }
}

fn resolve_raw_terminator(
    raw: RawTerminator,
    val_map: &HashMap<String, ValueId>,
) -> Result<Terminator> {
    Ok(match raw {
        RawTerminator::Jump(t) => Terminator::Jump(resolve_target(&t, val_map)?),
        RawTerminator::Branch {
            cond,
            then_target,
            else_target,
        } => Terminator::Branch {
            cond: resolve_name(val_map, &cond)?,
            then_target: resolve_target(&then_target, val_map)?,
            else_target: resolve_target(&else_target, val_map)?,
        },
        RawTerminator::Switch {
            scrutinee,
            default,
            cases,
        } => {
            let scrut = resolve_name(val_map, &scrutinee)?;
            let def = resolve_target(&default, val_map)?;
            let mut resolved_cases = Vec::with_capacity(cases.len());
            for (k, t) in cases {
                resolved_cases.push((k, resolve_target(&t, val_map)?));
            }
            Terminator::Switch {
                scrutinee: scrut,
                default: def,
                cases: resolved_cases,
            }
        }
        RawTerminator::Return(v) => Terminator::Return(match v {
            Some(name) => Some(resolve_name(val_map, &name)?),
            None => None,
        }),
        RawTerminator::ReturnCall { callee, args } => {
            let mut rargs = Vec::with_capacity(args.len());
            for a in &args {
                rargs.push(resolve_name(val_map, a)?);
            }
            Terminator::ReturnCall {
                callee: resolve_callee(callee, val_map)?,
                args: rargs,
            }
        }
        RawTerminator::Invoke {
            callee,
            args,
            normal,
            unwind,
        } => {
            let mut rargs = Vec::with_capacity(args.len());
            for a in &args {
                rargs.push(resolve_name(val_map, a)?);
            }
            Terminator::Invoke {
                callee: resolve_callee(callee, val_map)?,
                args: rargs,
                normal: resolve_target(&normal, val_map)?,
                unwind: resolve_target(&unwind, val_map)?,
            }
        }
        RawTerminator::Resume {
            exception,
            selector,
        } => Terminator::Resume {
            exception: resolve_name(val_map, &exception)?,
            selector: resolve_name(val_map, &selector)?,
        },
        RawTerminator::Throw {
            exception,
            selector,
        } => Terminator::Throw {
            exception: resolve_name(val_map, &exception)?,
            selector: resolve_name(val_map, &selector)?,
        },
        RawTerminator::Trap { code } => Terminator::Trap { code },
        RawTerminator::Unreachable => Terminator::Unreachable,
    })
}

fn parse_int_type_name(name: &str) -> Result<IntBits> {
    let rest = name
        .strip_prefix('i')
        .ok_or_else(|| Error::Parse(format!("unknown type `{name}`")))?;
    let bits = rest
        .parse::<u8>()
        .map_err(|_| Error::Parse(format!("invalid integer type `{name}`")))?;
    IntBits::new(bits).ok_or_else(|| Error::Parse(format!("integer width `{name}` out of 1..=128")))
}

fn parse_u128(text: &str) -> Result<u128> {
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16)
            .map_err(|_| Error::Parse(format!("invalid hex integer `{text}`")))
    } else {
        text.parse::<u128>()
            .map_err(|_| Error::Parse(format!("invalid integer `{text}`")))
    }
}

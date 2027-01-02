//! Parser for canonical textual LIR emitted by [`LirModule::dump`].

use crate::alloc_prelude::*;
use crate::debug::{LirDebugLocation, LirDebugScope, LirDebugVar, LirDebugVarId, LirScopeId};
use crate::error::{Error, Result};
use crate::frame::{FrameSlot, FrameSlotId, FrameSlotRole};
use crate::inst::{
    AddrMode, Allocation, CallArg, CallRet, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred,
    IntUnOp, IntWidth, LirCallee, LirDataItem, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm,
    LirType, MemSize, VReg,
};
use crate::model::{
    FuncRetSpec, LirBlockId, LirFuncId, LirFunction, LirGlobal, LirGlobalId, LirModule, LirSection,
    LirStage, synthetic_span,
};
use crate::target::{AbiLocation, LirTarget, PhysReg, RegRole};
use stratum_diagnostics::{FileId, Span};
use stratum_mir::{AtomicOrdering, AtomicRmwOp, Linkage};
use stratum_utils::HashMap;

fn parse_err(line: usize, msg: impl Into<String>) -> Error {
    Error::Parse {
        line,
        message: msg.into(),
    }
}

fn req<T>(opt: Option<T>, line: usize, msg: &'static str) -> Result<T> {
    opt.ok_or_else(|| parse_err(line, msg))
}

fn req_fmt<T>(opt: Option<T>, line: usize, what: &str, tok: &str) -> Result<T> {
    opt.ok_or_else(|| parse_err(line, format!("{what} `{tok}`")))
}

fn parse_num<T: core::str::FromStr>(s: &str, line: usize, msg: &'static str) -> Result<T> {
    s.parse().map_err(|_| parse_err(line, msg))
}

fn expect_len(slice: &[&str], expected: usize, line: usize, msg: &'static str) -> Result<()> {
    if slice.len() == expected {
        Ok(())
    } else {
        Err(parse_err(line, msg))
    }
}

fn expect_min_len(slice: &[&str], min: usize, line: usize, msg: &'static str) -> Result<()> {
    if slice.len() >= min {
        Ok(())
    } else {
        Err(parse_err(line, msg))
    }
}

fn expect_eq(actual: Option<&str>, expected: &str, line: usize, msg: &'static str) -> Result<()> {
    if actual == Some(expected) {
        Ok(())
    } else {
        Err(parse_err(line, msg))
    }
}

type LineRef<'a> = (usize, &'a str);

enum TopFunc<'a> {
    Decl(usize, &'a str),
    Def(usize, &'a str, Vec<LineRef<'a>>),
}

/// Parses canonical textual LIR into a [`LirModule`].
///
/// Supports two-pass symbol resolution so forward references to globals and functions inside
/// initializers and function bodies resolve deterministically.
///
/// # Errors
///
/// Returns [`Error::Parse`] on syntax errors or [`Error::Arena`] on interning/allocation errors.
#[expect(
    clippy::too_many_lines,
    reason = "two-pass top-level textual LIR parser handling headers, globals, functions, and debug records"
)]
pub fn parse_module(input: &str) -> Result<LirModule> {
    let raw_lines: Vec<(usize, &str)> = input
        .lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with(';'))
        .collect();

    let mut target = LirTarget::default();
    let mut stage = LirStage::Virtual;
    let mut global_lines: Vec<(usize, &str)> = Vec::new();
    let mut decl_lines: Vec<(usize, &str)> = Vec::new();
    let mut func_blocks: Vec<(usize, &str, Vec<LineRef<'_>>)> = Vec::new();
    let mut debug_lines: Vec<(usize, &str)> = Vec::new();

    let mut i = 0_usize;
    while let Some(&(line_no, line)) = raw_lines.get(i) {
        if let Some(rest) = line.strip_prefix("target ") {
            target = req_fmt(
                LirTarget::from_name(rest.trim()),
                line_no,
                "unknown target",
                rest,
            )?;
            i += 1;
        } else if let Some(rest) = line.strip_prefix("stage ") {
            stage = req_fmt(
                LirStage::from_name(rest.trim()),
                line_no,
                "unknown stage",
                rest,
            )?;
            i += 1;
        } else if line.starts_with("global ") {
            global_lines.push((line_no, line));
            i += 1;
        } else if line.starts_with("decl ") {
            decl_lines.push((line_no, line));
            i += 1;
        } else if line.starts_with("func ") {
            if !line.ends_with('{') {
                return Err(parse_err(line_no, "expected `{` at end of function header"));
            }
            let header = line.trim_end_matches('{').trim();
            i += 1;
            let mut body = Vec::new();
            let mut closed = false;
            while let Some(&(bl, bline)) = raw_lines.get(i) {
                i += 1;
                if bline == "}" {
                    closed = true;
                    break;
                }
                body.push((bl, bline));
            }
            if !closed {
                return Err(parse_err(line_no, "unterminated function body"));
            }
            func_blocks.push((line_no, header, body));
        } else if line.starts_with('!') {
            debug_lines.push((line_no, line));
            i += 1;
        } else {
            return Err(parse_err(
                line_no,
                format!("unexpected top-level line `{line}`"),
            ));
        }
    }

    let mut module = LirModule::new(target);
    module.set_stage(stage);

    // Pass 1: register global & function symbols so forward references work.
    let mut parsed_globals: Vec<(usize, &str, LirGlobalId)> = Vec::new();
    for &(line_no, line) in &global_lines {
        let (head, span) = split_span(line, line_no)?;
        let pre_eq = head.split('=').next().unwrap_or(head).trim();
        let parts: Vec<&str> = pre_eq.split_whitespace().collect();
        expect_len(&parts, 8, line_no, "malformed global declaration")?;
        expect_eq(
            parts.get(3).copied(),
            "align",
            line_no,
            "expected `align` in global",
        )?;
        expect_eq(
            parts.get(5).copied(),
            "size",
            line_no,
            "expected `size` in global",
        )?;
        let linkage = req(
            Linkage::from_name(parts.get(1).copied().unwrap_or("")),
            line_no,
            "invalid global linkage",
        )?;
        let section = req(
            LirSection::from_name(parts.get(2).copied().unwrap_or("")),
            line_no,
            "invalid global section",
        )?;
        let align: u32 = parse_num(
            parts.get(4).copied().unwrap_or(""),
            line_no,
            "invalid global align",
        )?;
        let size: u64 = parse_num(
            parts.get(6).copied().unwrap_or(""),
            line_no,
            "invalid global size",
        )?;
        let name_str = req(
            parts.get(7).copied().unwrap_or("").strip_prefix('@'),
            line_no,
            "expected `@name` for global",
        )?;
        let name = module.intern(name_str)?;
        let gid = module.add_global(LirGlobal {
            name,
            linkage,
            section,
            size,
            align,
            items: None,
            span,
        })?;
        parsed_globals.push((line_no, head, gid));
    }

    let mut ordered_funcs: Vec<TopFunc<'_>> = Vec::new();
    for (l, s) in decl_lines {
        ordered_funcs.push(TopFunc::Decl(l, s));
    }
    for (l, h, b) in func_blocks {
        ordered_funcs.push(TopFunc::Def(l, h, b));
    }
    ordered_funcs.sort_by_key(|f| match f {
        TopFunc::Decl(l, _) | TopFunc::Def(l, _, _) => *l,
    });

    let mut func_ids: Vec<LirFuncId> = Vec::with_capacity(ordered_funcs.len());
    for item in &ordered_funcs {
        let (line_no, header_line) = match item {
            TopFunc::Decl(l, s) => (*l, *s),
            TopFunc::Def(l, h, _) => (*l, *h),
        };
        let (head, span) = split_span(header_line, line_no)?;
        let stripped = head
            .strip_prefix("decl ")
            .or_else(|| head.strip_prefix("func "));
        let rest = req(stripped, line_no, "expected `decl` or `func`")?;
        let (linkage_str, after_link) =
            req(rest.split_once(' '), line_no, "missing function name")?;
        let linkage = req(
            Linkage::from_name(linkage_str),
            line_no,
            "invalid function linkage",
        )?;
        let after_at = req(
            after_link.trim_start().strip_prefix('@'),
            line_no,
            "expected `@name` for function",
        )?;
        let (fname, _) = req(
            after_at.split_once('('),
            line_no,
            "expected `(` in function signature",
        )?;
        let sym = module.intern(fname.trim())?;
        let fid = module.add_func(LirFunction::new(sym, linkage, span))?;
        func_ids.push(fid);
    }

    // Pass 2: populate global initializers.
    for (line_no, head, gid) in parsed_globals {
        if let Some((_, rhs)) = head.split_once('=') {
            let items = parse_data_items(&module, rhs.trim(), line_no)?;
            module.global_mut(gid).items = Some(items);
        }
    }

    // Pass 3: populate function signatures and bodies.
    for (item, fid) in ordered_funcs.into_iter().zip(func_ids) {
        match item {
            TopFunc::Decl(line_no, line) => {
                let (head, _) = split_span(line, line_no)?;
                parse_func_sig(&mut module, fid, head, line_no, true)?;
            }
            TopFunc::Def(line_no, header, body) => {
                let (head, _) = split_span(header, line_no)?;
                parse_func_def(&mut module, fid, head, &body, line_no)?;
            }
        }
    }

    // Pass 4: debug metadata.
    parse_debug_lines(&mut module, &debug_lines)?;

    Ok(module)
}

fn split_span(line: &str, line_no: usize) -> Result<(&str, Span)> {
    if let Some((head, tail)) = line.rsplit_once(" !span ") {
        let span = parse_span_token(tail.trim(), line_no)?;
        Ok((head.trim_end(), span))
    } else {
        Ok((line, synthetic_span()))
    }
}

fn parse_span_token(token: &str, line_no: usize) -> Result<Span> {
    let (file_s, range_s) = req(
        token.split_once(':'),
        line_no,
        "expected `file:start-end` span",
    )?;
    let (start_s, end_s) = req(
        range_s.split_once('-'),
        line_no,
        "expected `start-end` in span",
    )?;
    let file: u32 = parse_num(file_s, line_no, "invalid span file id")?;
    let start: u32 = parse_num(start_s, line_no, "invalid span start")?;
    let end: u32 = parse_num(end_s, line_no, "invalid span end")?;
    Ok(Span::new(FileId::from_raw(file), start, end))
}

fn parse_data_items(module: &LirModule, text: &str, line_no: usize) -> Result<Vec<LirDataItem>> {
    let stripped = text.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
    let inner = req(stripped, line_no, "expected `[...]` for global initializer")?.trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for raw in inner.split(',') {
        let part = raw.trim();
        if let Some(hex) = part.strip_prefix("bytes ") {
            items.push(LirDataItem::Bytes(parse_hex_bytes(hex.trim(), line_no)?));
        } else if let Some(n_str) = part.strip_prefix("zero ") {
            let n: u64 = parse_num(n_str.trim(), line_no, "invalid zero byte count")?;
            items.push(LirDataItem::Zero(n));
        } else if let Some(rest) = part.strip_prefix("reloc ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            expect_len(&toks, 5, line_no, "malformed reloc data item")?;
            expect_eq(
                toks.get(3).copied(),
                "width",
                line_no,
                "expected `width` in reloc",
            )?;
            let kind = toks.first().copied().unwrap_or("");
            let sym = req(
                toks.get(1).copied().unwrap_or("").strip_prefix('@'),
                line_no,
                "expected `@symbol` in reloc",
            )?;
            let target = match kind {
                "global" => LirSymbolRef::Global(req_fmt(
                    module.find_global(sym),
                    line_no,
                    "unknown global",
                    sym,
                )?),
                "func" => LirSymbolRef::Func(req_fmt(
                    module.find_func(sym),
                    line_no,
                    "unknown func",
                    sym,
                )?),
                _ => return Err(parse_err(line_no, "expected `global` or `func` in reloc")),
            };
            let addend: i64 = parse_num(
                toks.get(2).copied().unwrap_or(""),
                line_no,
                "invalid reloc addend",
            )?;
            let width: u8 = parse_num(
                toks.get(4).copied().unwrap_or(""),
                line_no,
                "invalid reloc width",
            )?;
            items.push(LirDataItem::Reloc {
                target,
                addend,
                width,
            });
        } else {
            return Err(parse_err(line_no, format!("unknown data item `{part}`")));
        }
    }
    Ok(items)
}

fn hex_nibble(b: u8, line_no: usize) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(parse_err(line_no, "invalid hex byte")),
    }
}

fn parse_hex_bytes(hex: &str, line_no: usize) -> Result<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(parse_err(line_no, "odd-length hex byte string"));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_b, lo_b] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi_b, line_no)?;
        let lo = hex_nibble(lo_b, line_no)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn parse_phys(target: LirTarget, tok: &str, line_no: usize) -> Result<PhysReg> {
    let name = req_fmt(tok.strip_prefix('@'), line_no, "expected `@reg`, got", tok)?;
    req_fmt(
        target.parse_reg_name(name),
        line_no,
        "unknown register",
        name,
    )
}

fn parse_abi_loc(target: LirTarget, tok: &str, line_no: usize) -> Result<AbiLocation> {
    if tok.starts_with('@') {
        Ok(AbiLocation::Reg(parse_phys(target, tok, line_no)?))
    } else if let Some(inner) = tok.strip_prefix("[sp+").and_then(|s| s.strip_suffix(']')) {
        let off: i32 = parse_num(inner, line_no, "invalid stack arg offset")?;
        Ok(AbiLocation::Stack(off))
    } else {
        Err(parse_err(line_no, format!("invalid ABI location `{tok}`")))
    }
}

fn parse_vreg_id(tok: &str, line_no: usize) -> Result<VReg> {
    let idx_s = req_fmt(tok.strip_prefix("%v"), line_no, "expected `%vN`, got", tok)?;
    let idx: u32 = parse_num(idx_s, line_no, "invalid vreg index")?;
    Ok(VReg::from_raw(idx))
}

fn parse_slot_id(tok: &str, line_no: usize) -> Result<FrameSlotId> {
    let idx_s = req_fmt(tok.strip_prefix("%s"), line_no, "expected `%sN`, got", tok)?;
    let idx: u32 = parse_num(idx_s, line_no, "invalid slot index")?;
    Ok(FrameSlotId::from_raw(idx))
}

fn parse_bb_id(tok: &str, line_no: usize) -> Result<LirBlockId> {
    let idx_s = req_fmt(tok.strip_prefix("bb"), line_no, "expected `bbN`, got", tok)?;
    let idx: u32 = parse_num(idx_s, line_no, "invalid block id")?;
    Ok(LirBlockId::from_raw(idx))
}

fn parse_quoted(tok: &str, line_no: usize) -> Result<String> {
    let stripped = tok.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
    let inner = req_fmt(stripped, line_no, "expected quoted string, got", tok)?;
    let mut out = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                _ => return Err(parse_err(line_no, "invalid escape in quoted string")),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_func_sig(
    module: &mut LirModule,
    fid: LirFuncId,
    head: &str,
    line_no: usize,
    alloc_param_vregs: bool,
) -> Result<Vec<(LirType, VReg, AbiLocation)>> {
    let target = module.target();
    let open = req(head.find('('), line_no, "missing `(` in signature")?;
    let arrow = req(
        head.find(") -> ("),
        line_no,
        "missing `) -> (` in signature",
    )?;
    let close = req(head.rfind(')'), line_no, "missing closing `)` in signature")?;
    let params_str = head.get(open + 1..arrow).unwrap_or("").trim();
    let rets_str = head.get(arrow + 6..close).unwrap_or("").trim();

    let mut params_parsed = Vec::new();
    let mut variadic = false;
    if !params_str.is_empty() {
        for raw in params_str.split(',') {
            let p = raw.trim();
            if p == "..." {
                variadic = true;
                continue;
            }
            let toks: Vec<&str> = p.split_whitespace().collect();
            expect_len(&toks, 3, line_no, "malformed parameter")?;
            let ty = req(
                LirType::from_name(toks.first().copied().unwrap_or("")),
                line_no,
                "invalid parameter type",
            )?;
            let vreg = parse_vreg_id(toks.get(1).copied().unwrap_or(""), line_no)?;
            let loc = parse_abi_loc(target, toks.get(2).copied().unwrap_or(""), line_no)?;
            params_parsed.push((ty, vreg, loc));
        }
    }

    let mut returns = Vec::new();
    if !rets_str.is_empty() {
        for raw in rets_str.split(',') {
            let r = raw.trim();
            let toks: Vec<&str> = r.split_whitespace().collect();
            expect_len(&toks, 2, line_no, "malformed return spec")?;
            let ty = req(
                LirType::from_name(toks.first().copied().unwrap_or("")),
                line_no,
                "invalid return type",
            )?;
            let loc = parse_abi_loc(target, toks.get(1).copied().unwrap_or(""), line_no)?;
            returns.push(FuncRetSpec { ty, loc });
        }
    }

    let func = module.func_mut(fid);
    func.variadic = variadic;
    func.returns = returns;
    if alloc_param_vregs {
        for (idx, &(ty, expected_v, loc)) in params_parsed.iter().enumerate() {
            let arg_idx = u8::try_from(idx).unwrap_or(u8::MAX);
            let v = func.add_vreg(ty, RegRole::Arg(arg_idx))?;
            if v != expected_v {
                return Err(parse_err(
                    line_no,
                    "declaration parameter vregs must be sequentially numbered from %v0",
                ));
            }
            func.params.push(CallArg { vreg: v, loc });
        }
    }
    Ok(params_parsed)
}

fn parse_func_def(
    module: &mut LirModule,
    fid: LirFuncId,
    head: &str,
    body: &[(usize, &str)],
    header_line: usize,
) -> Result<()> {
    let target = module.target();
    let params_parsed = parse_func_sig(module, fid, head, header_line, false)?;

    // First scan body to pre-create blocks in exact index order.
    let mut bb_headers: Vec<(usize, usize, Option<String>, Span)> = Vec::new();
    for &(line_no, line) in body {
        if line.starts_with("bb") && line.ends_with(':') {
            let trimmed = line.trim_end_matches(':');
            let (before_span, span) = split_span(trimmed, line_no)?;
            let (bb_tok, opt_name) = match before_span.split_once(' ') {
                Some((a, b)) => (a, Some(parse_quoted(b.trim(), line_no)?)),
                None => (before_span, None),
            };
            let bb_id = parse_bb_id(bb_tok, line_no)?;
            bb_headers.push((line_no, bb_id.index(), opt_name, span));
        }
    }
    for (expected, (line_no, idx, name, span)) in bb_headers.iter().enumerate() {
        let (line_no, idx, span) = (*line_no, *idx, *span);
        if idx != expected {
            return Err(parse_err(
                line_no,
                format!("expected bb{expected}, got bb{idx}"),
            ));
        }
        let sym = match name {
            Some(n) => Some(module.intern(n)?),
            None => None,
        };
        let bid = module.func_mut(fid).add_block(sym, span)?;
        if expected == 0 {
            module.func_mut(fid).entry = Some(bid);
        }
    }

    let mut current_bb: Option<LirBlockId> = None;
    for &(line_no, line) in body {
        if let Some(rest) = line.strip_prefix("frame ") {
            parse_frame_line(target, module.func_mut(fid), rest, line_no)?;
        } else if let Some(rest) = line.strip_prefix("slot ") {
            parse_slot_line(module, fid, rest, line_no)?;
        } else if let Some(rest) = line.strip_prefix("vreg ") {
            parse_vreg_line(target, module.func_mut(fid), rest, line_no)?;
        } else if line.starts_with("bb") && line.ends_with(':') {
            let bb_tok = line
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches(':');
            current_bb = Some(parse_bb_id(bb_tok, line_no)?);
        } else {
            let bb = req(current_bb, line_no, "instruction outside basic block")?;
            let (stmt, span) = split_span(line, line_no)?;
            if let Some(term) = try_parse_term(module, stmt, line_no)? {
                module.func_mut(fid).set_terminator(bb, term);
            } else {
                let kind = parse_inst(module, stmt, line_no)?;
                let _ = module.func_mut(fid).append_inst(bb, kind, span)?;
            }
        }
    }

    let func = module.func_mut(fid);
    for (_, vreg, loc) in params_parsed {
        func.params.push(CallArg { vreg, loc });
    }
    Ok(())
}

fn parse_frame_line(
    target: LirTarget,
    func: &mut LirFunction,
    rest: &str,
    line_no: usize,
) -> Result<()> {
    let (before_saved, saved_part) = req(
        rest.split_once("saved ["),
        line_no,
        "missing `saved [...]` in frame line",
    )?;
    let saved_inner = req(
        saved_part.strip_suffix(']'),
        line_no,
        "missing closing `]` in frame saved regs",
    )?
    .trim();
    let toks: Vec<&str> = before_saved.split_whitespace().collect();
    expect_len(&toks, 8, line_no, "malformed frame header line")?;
    expect_eq(
        toks.first().copied(),
        "total",
        line_no,
        "expected `total` in frame line",
    )?;
    expect_eq(
        toks.get(2).copied(),
        "outgoing",
        line_no,
        "expected `outgoing` in frame line",
    )?;
    expect_eq(
        toks.get(4).copied(),
        "dyn",
        line_no,
        "expected `dyn` in frame line",
    )?;
    expect_eq(
        toks.get(6).copied(),
        "calls",
        line_no,
        "expected `calls` in frame line",
    )?;
    func.frame.total_size = parse_num(
        toks.get(1).copied().unwrap_or(""),
        line_no,
        "invalid frame total size",
    )?;
    func.frame.outgoing_arg_size = parse_num(
        toks.get(3).copied().unwrap_or(""),
        line_no,
        "invalid frame outgoing size",
    )?;
    func.frame.has_dynamic_alloca = toks.get(5).copied() == Some("1");
    func.frame.has_calls = toks.get(7).copied() == Some("1");
    if !saved_inner.is_empty() {
        for raw in saved_inner.split(',') {
            func.frame
                .saved_regs
                .push(parse_phys(target, raw.trim(), line_no)?);
        }
    }
    Ok(())
}

fn parse_slot_line(
    module: &mut LirModule,
    fid: LirFuncId,
    rest: &str,
    line_no: usize,
) -> Result<()> {
    let (before_span, span) = split_span(rest, line_no)?;
    let (before_name, opt_name) = if let Some((l, r)) = before_span.split_once(" name ") {
        (l, Some(parse_quoted(r.trim(), line_no)?))
    } else {
        (before_span, None)
    };
    let toks: Vec<&str> = before_name.split_whitespace().collect();
    expect_min_len(&toks, 6, line_no, "malformed slot declaration")?;
    expect_eq(
        toks.get(2).copied(),
        "size",
        line_no,
        "expected `size` in slot declaration",
    )?;
    expect_eq(
        toks.get(4).copied(),
        "align",
        line_no,
        "expected `align` in slot declaration",
    )?;
    let expected = parse_slot_id(toks.first().copied().unwrap_or(""), line_no)?;
    let role = req(
        FrameSlotRole::from_name(toks.get(1).copied().unwrap_or("")),
        line_no,
        "invalid slot role",
    )?;
    let size: u32 = parse_num(
        toks.get(3).copied().unwrap_or(""),
        line_no,
        "invalid slot size",
    )?;
    let align: u32 = parse_num(
        toks.get(5).copied().unwrap_or(""),
        line_no,
        "invalid slot align",
    )?;
    let fp_offset = if toks.len() == 8 {
        expect_eq(
            toks.get(6).copied(),
            "fp",
            line_no,
            "expected `fp` in slot declaration",
        )?;
        Some(parse_num::<i32>(
            toks.get(7).copied().unwrap_or(""),
            line_no,
            "invalid slot fp offset",
        )?)
    } else {
        expect_len(&toks, 6, line_no, "unexpected tokens in slot declaration")?;
        None
    };
    let name_sym = match opt_name {
        Some(n) => Some(module.intern(&n)?),
        None => None,
    };
    let actual = module.func_mut(fid).frame.add_slot(FrameSlot {
        name: name_sym,
        size,
        align,
        fp_offset,
        role,
        span,
    })?;
    if actual != expected {
        return Err(parse_err(
            line_no,
            "slot indices must be sequential from %s0",
        ));
    }
    Ok(())
}

fn parse_vreg_line(
    target: LirTarget,
    func: &mut LirFunction,
    rest: &str,
    line_no: usize,
) -> Result<()> {
    let toks: Vec<&str> = rest.split_whitespace().collect();
    expect_min_len(&toks, 5, line_no, "malformed vreg declaration")?;
    expect_eq(
        toks.get(1).copied(),
        ":",
        line_no,
        "expected `:` in vreg declaration",
    )?;
    expect_eq(
        toks.get(3).copied(),
        "role",
        line_no,
        "expected `role` in vreg declaration",
    )?;
    let expected = parse_vreg_id(toks.first().copied().unwrap_or(""), line_no)?;
    let ty = req(
        LirType::from_name(toks.get(2).copied().unwrap_or("")),
        line_no,
        "invalid vreg type",
    )?;
    let role = parse_role(target, toks.get(4).copied().unwrap_or(""), line_no)?;
    let assigned = if toks.len() == 7 {
        expect_eq(
            toks.get(5).copied(),
            "alloc",
            line_no,
            "expected `alloc` in vreg declaration",
        )?;
        let loc_tok = toks.get(6).copied().unwrap_or("");
        if loc_tok.starts_with('@') {
            Some(Allocation::Reg(parse_phys(target, loc_tok, line_no)?))
        } else {
            Some(Allocation::Stack(parse_slot_id(loc_tok, line_no)?))
        }
    } else {
        expect_len(&toks, 5, line_no, "unexpected tokens in vreg declaration")?;
        None
    };
    let actual = func.add_allocated_vreg(ty, role, assigned)?;
    if actual != expected {
        return Err(parse_err(
            line_no,
            "vreg indices must be sequential from %v0",
        ));
    }
    Ok(())
}

fn parse_role(target: LirTarget, tok: &str, line_no: usize) -> Result<RegRole> {
    if tok == "general" {
        Ok(RegRole::General)
    } else if let Some(inner) = tok.strip_prefix("arg(").and_then(|s| s.strip_suffix(')')) {
        Ok(RegRole::Arg(parse_num::<u8>(
            inner,
            line_no,
            "invalid arg role index",
        )?))
    } else if let Some(inner) = tok.strip_prefix("ret(").and_then(|s| s.strip_suffix(')')) {
        Ok(RegRole::Ret(parse_num::<u8>(
            inner,
            line_no,
            "invalid ret role index",
        )?))
    } else if let Some(inner) = tok.strip_prefix("fixed(").and_then(|s| s.strip_suffix(')')) {
        Ok(RegRole::Fixed(parse_phys(target, inner, line_no)?))
    } else {
        Err(parse_err(line_no, format!("invalid vreg role `{tok}`")))
    }
}

fn parse_call_arg_list(target: LirTarget, text: &str, line_no: usize) -> Result<Vec<CallArg>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let toks: Vec<&str> = part.split_whitespace().collect();
        expect_len(&toks, 2, line_no, "malformed call arg")?;
        out.push(CallArg {
            vreg: parse_vreg_id(toks.first().copied().unwrap_or(""), line_no)?,
            loc: parse_abi_loc(target, toks.get(1).copied().unwrap_or(""), line_no)?,
        });
    }
    Ok(out)
}

fn parse_call_ret_list(target: LirTarget, text: &str, line_no: usize) -> Result<Vec<CallRet>> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for part in trimmed.split(',') {
        let toks: Vec<&str> = part.split_whitespace().collect();
        expect_len(&toks, 2, line_no, "malformed call ret")?;
        out.push(CallRet {
            vreg: parse_vreg_id(toks.first().copied().unwrap_or(""), line_no)?,
            loc: parse_abi_loc(target, toks.get(1).copied().unwrap_or(""), line_no)?,
        });
    }
    Ok(out)
}

fn parse_callee(module: &LirModule, tok: &str, line_no: usize) -> Result<LirCallee> {
    if let Some(name) = tok.strip_prefix('@') {
        let fid = req_fmt(module.find_func(name), line_no, "unknown callee", name)?;
        Ok(LirCallee::Direct(fid))
    } else {
        Ok(LirCallee::Indirect(parse_vreg_id(tok, line_no)?))
    }
}

fn parse_addr(module: &LirModule, tok: &str, line_no: usize) -> Result<AddrMode> {
    let stripped = tok
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'));
    let inner = req_fmt(stripped, line_no, "expected `[base + off]`, got", tok)?;
    let (lhs, rhs) = req(
        inner.split_once(" + "),
        line_no,
        "expected ` + ` inside address mode",
    )?;
    let offset: i32 = parse_num(rhs.trim(), line_no, "invalid address offset")?;
    let base = lhs.trim();
    if base.starts_with("%v") {
        Ok(AddrMode::BaseOffset {
            base: parse_vreg_id(base, line_no)?,
            offset,
        })
    } else if base.starts_with("%s") {
        Ok(AddrMode::FrameOffset {
            slot: parse_slot_id(base, line_no)?,
            offset,
        })
    } else if let Some(gname) = base.strip_prefix('@') {
        let global = req_fmt(module.find_global(gname), line_no, "unknown global", gname)?;
        Ok(AddrMode::GlobalOffset { global, offset })
    } else {
        Err(parse_err(line_no, format!("invalid address base `{base}`")))
    }
}

fn try_parse_term(module: &LirModule, stmt: &str, line_no: usize) -> Result<Option<LirTerm>> {
    let target = module.target();
    if let Some(rest) = stmt.strip_prefix("jmp ") {
        return Ok(Some(LirTerm::Jump(parse_bb_id(rest.trim(), line_no)?)));
    }
    if let Some(rest) = stmt.strip_prefix("br ") {
        let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
        expect_len(&parts, 3, line_no, "malformed `br` terminator")?;
        return Ok(Some(LirTerm::CondBranch {
            cond: parse_vreg_id(parts.first().copied().unwrap_or(""), line_no)?,
            then_bb: parse_bb_id(parts.get(1).copied().unwrap_or(""), line_no)?,
            else_bb: parse_bb_id(parts.get(2).copied().unwrap_or(""), line_no)?,
        }));
    }
    if let Some(rest) = stmt.strip_prefix("switch ") {
        let (head, bracket) = req(
            rest.split_once(", ["),
            line_no,
            "malformed `switch` terminator",
        )?;
        let (scrut_s, def_s) = req(
            head.split_once(", default "),
            line_no,
            "missing `default` in switch",
        )?;
        let scrutinee = parse_vreg_id(scrut_s.trim(), line_no)?;
        let default_bb = parse_bb_id(def_s.trim(), line_no)?;
        let inner = req(bracket.strip_suffix(']'), line_no, "missing `]` in switch")?.trim();
        let mut cases = Vec::new();
        if !inner.is_empty() {
            for arm in inner.split(',') {
                let (k_s, b_s) = req(
                    arm.split_once("=>"),
                    line_no,
                    "expected `key => bbN` in switch",
                )?;
                let key: i64 = parse_num(k_s.trim(), line_no, "invalid switch key")?;
                cases.push((key, parse_bb_id(b_s.trim(), line_no)?));
            }
        }
        return Ok(Some(LirTerm::SwitchTable {
            scrutinee,
            default_bb,
            cases,
        }));
    }
    if let Some(rest) = stmt.strip_prefix("ret ") {
        let stripped = rest
            .trim()
            .strip_prefix('(')
            .and_then(|s| s.strip_suffix(')'));
        let inner = req(stripped, line_no, "expected `ret (...)`")?;
        return Ok(Some(LirTerm::Return(parse_call_ret_list(
            target, inner, line_no,
        )?)));
    }
    if let Some(rest) = stmt.strip_prefix("tailcall ") {
        let open = req(rest.find('('), line_no, "expected `(` in tailcall")?;
        let close = req(rest.rfind(')'), line_no, "expected `)` in tailcall")?;
        let callee = parse_callee(module, rest.get(..open).unwrap_or("").trim(), line_no)?;
        let args = parse_call_arg_list(target, rest.get(open + 1..close).unwrap_or(""), line_no)?;
        return Ok(Some(LirTerm::TailCall { callee, args }));
    }
    if let Some(rest) = stmt.strip_prefix("trap ") {
        let code: u32 = parse_num(rest.trim(), line_no, "invalid trap code")?;
        return Ok(Some(LirTerm::Trap(code)));
    }
    if stmt == "unreachable" {
        return Ok(Some(LirTerm::Unreachable));
    }
    Ok(None)
}

#[expect(
    clippy::too_many_lines,
    reason = "dispatches canonical LIR instruction mnemonics cleanly"
)]
fn parse_inst(module: &LirModule, stmt: &str, line_no: usize) -> Result<LirInstKind> {
    let target = module.target();
    let (op, rest) = req_fmt(stmt.split_once(' '), line_no, "malformed instruction", stmt)?;
    let rest = rest.trim();

    if op == "const.int" {
        let (d, v) = split2(rest, line_no)?;
        return Ok(LirInstKind::ConstInt {
            dst: parse_vreg_id(d, line_no)?,
            value: parse_num::<u64>(v, line_no, "invalid const.int value")?,
        });
    }
    if op == "const.f32" {
        let (d, v) = split2(rest, line_no)?;
        let hex = req(
            v.strip_prefix("0x"),
            line_no,
            "expected `0x...` for const.f32",
        )?;
        let bits = req(
            u32::from_str_radix(hex, 16).ok(),
            line_no,
            "invalid f32 bits",
        )?;
        return Ok(LirInstKind::ConstFloat32 {
            dst: parse_vreg_id(d, line_no)?,
            bits,
        });
    }
    if op == "const.f64" {
        let (d, v) = split2(rest, line_no)?;
        let hex = req(
            v.strip_prefix("0x"),
            line_no,
            "expected `0x...` for const.f64",
        )?;
        let bits = req(
            u64::from_str_radix(hex, 16).ok(),
            line_no,
            "invalid f64 bits",
        )?;
        return Ok(LirInstKind::ConstFloat64 {
            dst: parse_vreg_id(d, line_no)?,
            bits,
        });
    }
    if op == "frame_addr" {
        let (d, s) = split2(rest, line_no)?;
        return Ok(LirInstKind::FrameAddr {
            dst: parse_vreg_id(d, line_no)?,
            slot: parse_slot_id(s, line_no)?,
        });
    }
    if op == "global_addr" {
        let (d, g) = split2(rest, line_no)?;
        let gname = req(g.strip_prefix('@'), line_no, "expected `@global`")?;
        let global = req_fmt(module.find_global(gname), line_no, "unknown global", gname)?;
        return Ok(LirInstKind::GlobalAddr {
            dst: parse_vreg_id(d, line_no)?,
            global,
        });
    }
    if op == "func_addr" {
        let (d, f) = split2(rest, line_no)?;
        let fname = req(f.strip_prefix('@'), line_no, "expected `@func`")?;
        let func = req_fmt(module.find_func(fname), line_no, "unknown func", fname)?;
        return Ok(LirInstKind::FuncAddr {
            dst: parse_vreg_id(d, line_no)?,
            func,
        });
    }
    if op == "mov" {
        let (d, s) = split2(rest, line_no)?;
        return Ok(LirInstKind::Move {
            dst: parse_vreg_id(d, line_no)?,
            src: parse_vreg_id(s, line_no)?,
        });
    }
    if op == "pcopy" {
        let stripped = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']'));
        let inner = req(stripped, line_no, "expected `[...]` for pcopy")?.trim();
        let mut pairs = Vec::new();
        if !inner.is_empty() {
            for part in inner.split(',') {
                let (d, s) = req(
                    part.split_once("<-"),
                    line_no,
                    "expected `%vD <- %vS` in pcopy",
                )?;
                pairs.push((
                    parse_vreg_id(d.trim(), line_no)?,
                    parse_vreg_id(s.trim(), line_no)?,
                ));
            }
        }
        return Ok(LirInstKind::ParallelCopy(pairs));
    }
    if op == "select" {
        let (d, c, t, e) = split4(rest, line_no)?;
        return Ok(LirInstKind::Select {
            dst: parse_vreg_id(d, line_no)?,
            cond: parse_vreg_id(c, line_no)?,
            then_val: parse_vreg_id(t, line_no)?,
            else_val: parse_vreg_id(e, line_no)?,
        });
    }
    if op == "bitcast" {
        let (d, s) = split2(rest, line_no)?;
        return Ok(LirInstKind::BitCast {
            dst: parse_vreg_id(d, line_no)?,
            src: parse_vreg_id(s, line_no)?,
        });
    }
    if op == "ptr_add" {
        let (d, b, o) = split3(rest, line_no)?;
        return Ok(LirInstKind::PtrAdd {
            dst: parse_vreg_id(d, line_no)?,
            base: parse_vreg_id(b, line_no)?,
            offset: parse_vreg_id(o, line_no)?,
        });
    }
    if op == "ptr_add_imm" {
        let (d, b, o) = split3(rest, line_no)?;
        return Ok(LirInstKind::PtrAddImm {
            dst: parse_vreg_id(d, line_no)?,
            base: parse_vreg_id(b, line_no)?,
            offset: parse_num::<i64>(o, line_no, "invalid ptr_add_imm offset")?,
        });
    }
    if let Some(sub) = op.strip_prefix("load.") {
        let (sz_s, volatile) = strip_volatile(sub);
        let size = req(MemSize::from_name(sz_s), line_no, "invalid load size")?;
        let (d, a) = split2(rest, line_no)?;
        return Ok(LirInstKind::Load {
            dst: parse_vreg_id(d, line_no)?,
            addr: parse_addr(module, a, line_no)?,
            size,
            volatile,
        });
    }
    if let Some(sub) = op.strip_prefix("store.") {
        let (sz_s, volatile) = strip_volatile(sub);
        let size = req(MemSize::from_name(sz_s), line_no, "invalid store size")?;
        let (a, v) = split2(rest, line_no)?;
        return Ok(LirInstKind::Store {
            addr: parse_addr(module, a, line_no)?,
            val: parse_vreg_id(v, line_no)?,
            size,
            volatile,
        });
    }
    if op == "memcpy" || op == "memcpy.volatile" {
        let (d, s, l) = split3(rest, line_no)?;
        return Ok(LirInstKind::MemCopy {
            dst: parse_vreg_id(d, line_no)?,
            src: parse_vreg_id(s, line_no)?,
            len: parse_vreg_id(l, line_no)?,
            volatile: op.ends_with(".volatile"),
        });
    }
    if op == "memmove" || op == "memmove.volatile" {
        let (d, s, l) = split3(rest, line_no)?;
        return Ok(LirInstKind::MemMove {
            dst: parse_vreg_id(d, line_no)?,
            src: parse_vreg_id(s, line_no)?,
            len: parse_vreg_id(l, line_no)?,
            volatile: op.ends_with(".volatile"),
        });
    }
    if op == "memset" || op == "memset.volatile" {
        let (d, b, l) = split3(rest, line_no)?;
        return Ok(LirInstKind::MemSet {
            dst: parse_vreg_id(d, line_no)?,
            byte: parse_vreg_id(b, line_no)?,
            len: parse_vreg_id(l, line_no)?,
            volatile: op.ends_with(".volatile"),
        });
    }
    if op == "dyn_alloca" {
        let (d, b, a) = split3(rest, line_no)?;
        let align_s = req(
            a.strip_prefix("align "),
            line_no,
            "expected `align N` in dyn_alloca",
        )?;
        let align: u32 = parse_num(align_s, line_no, "invalid dyn_alloca align")?;
        return Ok(LirInstKind::DynAlloca {
            dst: parse_vreg_id(d, line_no)?,
            bytes: parse_vreg_id(b, line_no)?,
            align,
        });
    }
    if op == "stack_save" {
        return Ok(LirInstKind::StackSave {
            dst: parse_vreg_id(rest, line_no)?,
        });
    }
    if op == "stack_restore" {
        return Ok(LirInstKind::StackRestore {
            ptr: parse_vreg_id(rest, line_no)?,
        });
    }
    if let Some(sz_s) = op.strip_prefix("atomic_load.") {
        let size = req(
            MemSize::from_name(sz_s),
            line_no,
            "invalid atomic_load size",
        )?;
        let (ord_s, tail) = req(rest.split_once(' '), line_no, "malformed atomic_load")?;
        let ordering = req(
            AtomicOrdering::from_name(ord_s),
            line_no,
            "invalid atomic ordering",
        )?;
        let (d, p) = split2(tail, line_no)?;
        return Ok(LirInstKind::AtomicLoad {
            dst: parse_vreg_id(d, line_no)?,
            ptr: parse_vreg_id(p, line_no)?,
            size,
            ordering,
        });
    }
    if let Some(sz_s) = op.strip_prefix("atomic_store.") {
        let size = req(
            MemSize::from_name(sz_s),
            line_no,
            "invalid atomic_store size",
        )?;
        let (ord_s, tail) = req(rest.split_once(' '), line_no, "malformed atomic_store")?;
        let ordering = req(
            AtomicOrdering::from_name(ord_s),
            line_no,
            "invalid atomic ordering",
        )?;
        let (p, v) = split2(tail, line_no)?;
        return Ok(LirInstKind::AtomicStore {
            ptr: parse_vreg_id(p, line_no)?,
            val: parse_vreg_id(v, line_no)?,
            size,
            ordering,
        });
    }
    if let Some(sub) = op.strip_prefix("atomic_rmw.") {
        let (rmw_s, sz_s) = req(sub.split_once('.'), line_no, "malformed atomic_rmw op")?;
        let rmw_op = req(
            AtomicRmwOp::from_name(rmw_s),
            line_no,
            "invalid atomic_rmw op",
        )?;
        let size = req(MemSize::from_name(sz_s), line_no, "invalid atomic_rmw size")?;
        let (ord_s, tail) = req(
            rest.split_once(' '),
            line_no,
            "malformed atomic_rmw operands",
        )?;
        let ordering = req(
            AtomicOrdering::from_name(ord_s),
            line_no,
            "invalid atomic ordering",
        )?;
        let (d, p, v) = split3(tail, line_no)?;
        return Ok(LirInstKind::AtomicRmw {
            op: rmw_op,
            dst: parse_vreg_id(d, line_no)?,
            ptr: parse_vreg_id(p, line_no)?,
            val: parse_vreg_id(v, line_no)?,
            size,
            ordering,
        });
    }
    if let Some(sz_s) = op.strip_prefix("atomic_cmpxchg.") {
        let size = req(MemSize::from_name(sz_s), line_no, "invalid cmpxchg size")?;
        let (succ_s, rest1) = req(rest.split_once(' '), line_no, "malformed cmpxchg")?;
        let (fail_s, tail) = req(rest1.split_once(' '), line_no, "malformed cmpxchg")?;
        let success = req(
            AtomicOrdering::from_name(succ_s),
            line_no,
            "invalid cmpxchg success ordering",
        )?;
        let failure = req(
            AtomicOrdering::from_name(fail_s),
            line_no,
            "invalid cmpxchg failure ordering",
        )?;
        let parts: Vec<&str> = tail.split(',').map(str::trim).collect();
        expect_len(&parts, 5, line_no, "expected 5 operands for atomic_cmpxchg")?;
        return Ok(LirInstKind::AtomicCmpXchg {
            old_dst: parse_vreg_id(parts.first().copied().unwrap_or(""), line_no)?,
            ok_dst: parse_vreg_id(parts.get(1).copied().unwrap_or(""), line_no)?,
            ptr: parse_vreg_id(parts.get(2).copied().unwrap_or(""), line_no)?,
            expected: parse_vreg_id(parts.get(3).copied().unwrap_or(""), line_no)?,
            desired: parse_vreg_id(parts.get(4).copied().unwrap_or(""), line_no)?,
            size,
            success,
            failure,
        });
    }
    if op == "fence" {
        let ordering = req(
            AtomicOrdering::from_name(rest),
            line_no,
            "invalid fence ordering",
        )?;
        return Ok(LirInstKind::Fence { ordering });
    }
    if op == "call" {
        let open = req(rest.find('('), line_no, "missing `(` in call")?;
        let arrow = req(rest.find(") -> ("), line_no, "missing `) -> (` in call")?;
        let clob_pos = req(
            rest.find(") clobbers ["),
            line_no,
            "missing `) clobbers [` in call",
        )?;
        let callee = parse_callee(module, rest.get(..open).unwrap_or("").trim(), line_no)?;
        let args = parse_call_arg_list(target, rest.get(open + 1..arrow).unwrap_or(""), line_no)?;
        let rets =
            parse_call_ret_list(target, rest.get(arrow + 6..clob_pos).unwrap_or(""), line_no)?;
        let clob_inner = req(
            rest.get(clob_pos + 12..).unwrap_or("").strip_suffix(']'),
            line_no,
            "missing `]` in call clobbers",
        )?
        .trim();
        let mut clobbers = Vec::new();
        if !clob_inner.is_empty() {
            for r in clob_inner.split(',') {
                clobbers.push(parse_phys(target, r.trim(), line_no)?);
            }
        }
        return Ok(LirInstKind::Call {
            callee,
            args,
            rets,
            clobbers,
        });
    }
    if op == "spill" {
        let (s, v) = split2(rest, line_no)?;
        return Ok(LirInstKind::Spill {
            slot: parse_slot_id(s, line_no)?,
            src: parse_vreg_id(v, line_no)?,
        });
    }
    if op == "reload" {
        let (d, s) = split2(rest, line_no)?;
        return Ok(LirInstKind::Reload {
            dst: parse_vreg_id(d, line_no)?,
            slot: parse_slot_id(s, line_no)?,
        });
    }
    if let Some(pred_s) = op.strip_prefix("icmp.") {
        let pred = req(IntPred::from_name(pred_s), line_no, "invalid icmp pred")?;
        let (w_s, tail) = req(rest.split_once(' '), line_no, "malformed icmp")?;
        let width = req(IntWidth::from_name(w_s), line_no, "invalid icmp width")?;
        let (d, l, r) = split3(tail, line_no)?;
        return Ok(LirInstKind::IntCmp {
            pred,
            width,
            dst: parse_vreg_id(d, line_no)?,
            lhs: parse_vreg_id(l, line_no)?,
            rhs: parse_vreg_id(r, line_no)?,
        });
    }
    if let Some(pred_s) = op.strip_prefix("fcmp.") {
        let pred = req(FloatPred::from_name(pred_s), line_no, "invalid fcmp pred")?;
        let (k_s, tail) = req(rest.split_once(' '), line_no, "malformed fcmp")?;
        let kind = req(LirFloatKind::from_name(k_s), line_no, "invalid fcmp kind")?;
        let (d, l, r) = split3(tail, line_no)?;
        return Ok(LirInstKind::FloatCmp {
            pred,
            kind,
            dst: parse_vreg_id(d, line_no)?,
            lhs: parse_vreg_id(l, line_no)?,
            rhs: parse_vreg_id(r, line_no)?,
        });
    }

    // Conversion ops: `op.from.to dst, src`
    let dot_parts: Vec<&str> = op.split('.').collect();
    if dot_parts.len() == 3 {
        let base = dot_parts.first().copied().unwrap_or("");
        let a = dot_parts.get(1).copied().unwrap_or("");
        let b = dot_parts.get(2).copied().unwrap_or("");
        let (d, s) = split2(rest, line_no)?;
        let dst = parse_vreg_id(d, line_no)?;
        let src = parse_vreg_id(s, line_no)?;
        match base {
            "sext" | "zext" => {
                let from = req(IntWidth::from_name(a), line_no, "invalid ext source width")?;
                let to = req(IntWidth::from_name(b), line_no, "invalid ext dest width")?;
                return Ok(LirInstKind::IntExtend {
                    signed: base == "sext",
                    from,
                    to,
                    dst,
                    src,
                });
            }
            "trunc" => {
                let from = req(
                    IntWidth::from_name(a),
                    line_no,
                    "invalid trunc source width",
                )?;
                let to = req(IntWidth::from_name(b), line_no, "invalid trunc dest width")?;
                return Ok(LirInstKind::IntTrunc { from, to, dst, src });
            }
            "fcast" => {
                let from = req(LirFloatKind::from_name(a), line_no, "invalid fcast source")?;
                let to = req(LirFloatKind::from_name(b), line_no, "invalid fcast dest")?;
                return Ok(LirInstKind::FloatCast { from, to, dst, src });
            }
            "sitofp" | "uitofp" => {
                let from = req(IntWidth::from_name(a), line_no, "invalid itofp source")?;
                let to = req(LirFloatKind::from_name(b), line_no, "invalid itofp dest")?;
                return Ok(LirInstKind::IntToFloat {
                    signed: base == "sitofp",
                    from,
                    to,
                    dst,
                    src,
                });
            }
            "fptosi" | "fptoui" => {
                let from = req(LirFloatKind::from_name(a), line_no, "invalid fptoi source")?;
                let to = req(IntWidth::from_name(b), line_no, "invalid fptoi dest")?;
                return Ok(LirInstKind::FloatToInt {
                    signed: base == "fptosi",
                    from,
                    to,
                    dst,
                    src,
                });
            }
            _ => {}
        }
    }

    // Typed ALU ops: `op.width ...`
    if let Some((base, suffix)) = op.split_once('.') {
        if let Some(bin) = IntBinOp::from_name(base) {
            let width = req(
                IntWidth::from_name(suffix),
                line_no,
                "invalid int_bin width",
            )?;
            let (d, l, r) = split3(rest, line_no)?;
            return Ok(LirInstKind::IntBin {
                op: bin,
                width,
                dst: parse_vreg_id(d, line_no)?,
                lhs: parse_vreg_id(l, line_no)?,
                rhs: parse_vreg_id(r, line_no)?,
            });
        }
        if let Some(un) = IntUnOp::from_name(base) {
            let width = req(
                IntWidth::from_name(suffix),
                line_no,
                "invalid int_unary width",
            )?;
            let (d, s) = split2(rest, line_no)?;
            return Ok(LirInstKind::IntUnary {
                op: un,
                width,
                dst: parse_vreg_id(d, line_no)?,
                src: parse_vreg_id(s, line_no)?,
            });
        }
        if let Some(fbin) = FloatBinOp::from_name(base) {
            let kind = req(
                LirFloatKind::from_name(suffix),
                line_no,
                "invalid float_bin kind",
            )?;
            let (d, l, r) = split3(rest, line_no)?;
            return Ok(LirInstKind::FloatBin {
                op: fbin,
                kind,
                dst: parse_vreg_id(d, line_no)?,
                lhs: parse_vreg_id(l, line_no)?,
                rhs: parse_vreg_id(r, line_no)?,
            });
        }
        if let Some(fun) = FloatUnOp::from_name(base) {
            let kind = req(
                LirFloatKind::from_name(suffix),
                line_no,
                "invalid float_unary kind",
            )?;
            let (d, s) = split2(rest, line_no)?;
            return Ok(LirInstKind::FloatUnary {
                op: fun,
                kind,
                dst: parse_vreg_id(d, line_no)?,
                src: parse_vreg_id(s, line_no)?,
            });
        }
    }

    Err(parse_err(line_no, format!("unknown instruction `{op}`")))
}

fn strip_volatile(s: &str) -> (&str, bool) {
    if let Some(base) = s.strip_suffix(".volatile") {
        (base, true)
    } else {
        (s, false)
    }
}

fn split2(s: &str, line_no: usize) -> Result<(&str, &str)> {
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    expect_len(&parts, 2, line_no, "expected 2 comma-separated operands")?;
    Ok((
        parts.first().copied().unwrap_or(""),
        parts.get(1).copied().unwrap_or(""),
    ))
}

fn split3(s: &str, line_no: usize) -> Result<(&str, &str, &str)> {
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    expect_len(&parts, 3, line_no, "expected 3 comma-separated operands")?;
    Ok((
        parts.first().copied().unwrap_or(""),
        parts.get(1).copied().unwrap_or(""),
        parts.get(2).copied().unwrap_or(""),
    ))
}

fn split4(s: &str, line_no: usize) -> Result<(&str, &str, &str, &str)> {
    let parts: Vec<&str> = s.split(',').map(str::trim).collect();
    expect_len(&parts, 4, line_no, "expected 4 comma-separated operands")?;
    Ok((
        parts.first().copied().unwrap_or(""),
        parts.get(1).copied().unwrap_or(""),
        parts.get(2).copied().unwrap_or(""),
        parts.get(3).copied().unwrap_or(""),
    ))
}

#[expect(
    clippy::too_many_lines,
    reason = "parses !scope, !var, and !bind debug metadata records"
)]
fn parse_debug_lines(module: &mut LirModule, lines: &[(usize, &str)]) -> Result<()> {
    let target = module.target();
    let mut scope_map: HashMap<usize, LirScopeId> = HashMap::default();
    let mut var_map: HashMap<usize, LirDebugVarId> = HashMap::default();
    for &(line_no, line) in lines {
        if let Some(rest) = line.strip_prefix("!scope ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            expect_len(&toks, 5, line_no, "malformed !scope record")?;
            expect_eq(
                toks.get(1).copied(),
                "parent",
                line_no,
                "expected `parent` in !scope",
            )?;
            expect_eq(
                toks.get(3).copied(),
                "span",
                line_no,
                "expected `span` in !scope",
            )?;
            let idx: usize = parse_num(
                toks.first().copied().unwrap_or(""),
                line_no,
                "invalid scope id",
            )?;
            let parent = match toks.get(2).copied().unwrap_or("") {
                "none" => None,
                p => {
                    let pidx: usize = parse_num(p, line_no, "invalid parent scope id")?;
                    Some(*req(scope_map.get(&pidx), line_no, "unknown parent scope")?)
                }
            };
            let span = parse_span_token(toks.get(4).copied().unwrap_or(""), line_no)?;
            let id = module
                .debug_mut()
                .add_scope(LirDebugScope { parent, span })?;
            scope_map.insert(idx, id);
        } else if let Some(rest) = line.strip_prefix("!var ") {
            let (id_s, after_id) = req(rest.split_once(' '), line_no, "malformed !var record")?;
            let idx: usize = parse_num(id_s, line_no, "invalid var id")?;
            let (qname, after_name) = req(
                after_id.split_once(" func "),
                line_no,
                "missing `func` in !var",
            )?;
            let name_str = parse_quoted(qname.trim(), line_no)?;
            let toks: Vec<&str> = after_name.split_whitespace().collect();
            expect_len(&toks, 5, line_no, "malformed !var tail")?;
            expect_eq(
                toks.get(1).copied(),
                "scope",
                line_no,
                "expected `scope` in !var",
            )?;
            expect_eq(
                toks.get(3).copied(),
                "span",
                line_no,
                "expected `span` in !var",
            )?;
            let fname = req(
                toks.first().copied().unwrap_or("").strip_prefix('@'),
                line_no,
                "expected `@func` in !var",
            )?;
            let func = req_fmt(module.find_func(fname), line_no, "unknown func", fname)?;
            let scope = match toks.get(2).copied().unwrap_or("") {
                "none" => None,
                s => {
                    let sidx: usize = parse_num(s, line_no, "invalid var scope id")?;
                    Some(*req(scope_map.get(&sidx), line_no, "unknown var scope")?)
                }
            };
            let span = parse_span_token(toks.get(4).copied().unwrap_or(""), line_no)?;
            let sym = module.intern(&name_str)?;
            let id = module.debug_mut().add_var(LirDebugVar {
                name: sym,
                func,
                scope,
                span,
            })?;
            var_map.insert(idx, id);
        } else if let Some(rest) = line.strip_prefix("!bind ") {
            let toks: Vec<&str> = rest.split_whitespace().collect();
            expect_len(&toks, 3, line_no, "malformed !bind record")?;
            let vidx: usize = parse_num(
                toks.first().copied().unwrap_or(""),
                line_no,
                "invalid bind var id",
            )?;
            let var = *req(var_map.get(&vidx), line_no, "unknown bind var id")?;
            let kind = toks.get(1).copied().unwrap_or("");
            let val = toks.get(2).copied().unwrap_or("");
            let location = match kind {
                "slot" => LirDebugLocation::FrameSlot(parse_slot_id(val, line_no)?),
                "vreg" => LirDebugLocation::VReg(parse_vreg_id(val, line_no)?),
                "phys" => LirDebugLocation::PhysReg(parse_phys(target, val, line_no)?),
                "fpoff" => LirDebugLocation::FrameOffset(parse_num::<i32>(
                    val,
                    line_no,
                    "invalid fpoff in !bind",
                )?),
                _ => return Err(parse_err(line_no, format!("unknown !bind kind `{kind}`"))),
            };
            module.debug_mut().bind(var, location);
        } else {
            return Err(parse_err(
                line_no,
                format!("unknown metadata line `{line}`"),
            ));
        }
    }
    Ok(())
}

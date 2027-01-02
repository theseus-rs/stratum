//! WebAssembly (`wasm32` / `wasm64`) instruction selection and complete binary `.wasm`
//! [`ObjectModule`] emission from framed [`LirModule`].
//!
//! Arbitrary LIR CFGs (including loops, switches, and irreducible control flow) are lowered to
//! spec-compliant structured WebAssembly bytecode via a local `$pc` dispatcher loop when a
//! function has multiple basic blocks, and directly when single-block. The emitted `.wasm`
//! binaries validate and execute directly under `wasmtime`.

use crate::alloc_prelude::*;
use crate::emit_asm::{CodeEmitter, EmittedFunc};
use crate::error::{Error, Result};
use crate::frame::{FrameSlotId, align_up_u32};
use crate::inst::{
    AddrMode, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred, IntUnOp, IntWidth, LirCallee,
    LirDataItem, LirFloatKind, LirInstKind, LirSymbolRef, LirTerm, LirType, MemSize, VReg,
};
use crate::model::{LirBlockId, LirFuncId, LirFunction, LirGlobalId, LirModule, LirSection};
use crate::target::LirTarget;
use stratum_mir::{AtomicRmwOp, Linkage};
use stratum_oir::{
    BinaryFormat, Export, Import, ObjectKind, ObjectModule, Section, SectionFlags, SectionKind,
    SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind, WasmSection,
};
use stratum_utils::HashMap;

const DATA_BASE_ADDR: u32 = 0x0400;
const BASE_STACK_RESERVE: u32 = 0x0001_0000; // 64 KiB baseline stack headroom
const MIN_INITIAL_SP: u32 = 0x0001_8000; // 96 KiB minimum initial stack pointer
const WASM_PAGE_BYTES: u32 = 0x0001_0000; // 64 KiB per WebAssembly memory page
const MIN_MEMORY_PAGES: u32 = 2; // 128 KiB minimum linear memory

const VALTYPE_I32: u8 = 0x7F;
const VALTYPE_I64: u8 = 0x7E;
const VALTYPE_F32: u8 = 0x7D;
const VALTYPE_F64: u8 = 0x7C;

/// Layout of functions, types, imports, TLS, and globals inside a compiled WebAssembly module.
struct WasmModuleLayout {
    is_wasm64: bool,
    func_indices: HashMap<LirFuncId, u32>,
    imported_funcs: Vec<(LirFuncId, u32)>,
    defined_funcs: Vec<(LirFuncId, u32)>,
    imported_globals: Vec<LirGlobalId>,
    imported_global_idxs: HashMap<LirGlobalId, u32>,
    global_addrs: HashMap<LirGlobalId, u32>,
    tls_offsets: HashMap<LirGlobalId, u32>,
    tls_base: u32,
    has_tls: bool,
    sp_global_idx: u32,
    tls_base_global_idx: u32,
    data_bytes: Vec<u8>,
    initial_sp: u32,
    memory_pages: u32,
    sigs: Vec<(Vec<u8>, Vec<u8>)>,
}

impl WasmModuleLayout {
    fn intern_sig(sigs: &mut Vec<(Vec<u8>, Vec<u8>)>, sig: (Vec<u8>, Vec<u8>)) -> u32 {
        if let Some(pos) = sigs.iter().position(|s| *s == sig) {
            u32::try_from(pos).unwrap_or(0)
        } else {
            let idx = u32::try_from(sigs.len()).unwrap_or(0);
            sigs.push(sig);
            idx
        }
    }

    fn sig_index(&self, params: &[u8], results: &[u8]) -> u32 {
        self.sigs
            .iter()
            .position(|(p, r)| p.as_slice() == params && r.as_slice() == results)
            .and_then(|pos| u32::try_from(pos).ok())
            .unwrap_or(0)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "computes Wasm imported/defined function indices, TLS layout, signatures, indirect table, and data layout"
    )]
    fn compute(module: &LirModule) -> Self {
        let is_wasm64 = module.target() == LirTarget::Wasm64;
        let mut func_indices = HashMap::default();
        let mut sigs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        let mut imported_funcs: Vec<(LirFuncId, u32)> = Vec::new();
        let mut defined_funcs: Vec<(LirFuncId, u32)> = Vec::new();

        // WebAssembly requires all imported functions to occupy indices 0..num_imports,
        // followed by defined functions at num_imports..total.
        for (fid, func) in module.funcs() {
            let params: Vec<u8> = func
                .params
                .iter()
                .map(|p| wasm_valtype(func.vreg(p.vreg).ty, is_wasm64))
                .collect();
            let results: Vec<u8> = func
                .returns
                .iter()
                .map(|r| wasm_valtype(r.ty, is_wasm64))
                .collect();
            let tidx = Self::intern_sig(&mut sigs, (params, results));
            if func.is_declaration() {
                imported_funcs.push((fid, tidx));
            } else {
                defined_funcs.push((fid, tidx));
            }
        }
        let mut next_fidx = 0_u32;
        for &(fid, _) in &imported_funcs {
            func_indices.insert(fid, next_fidx);
            next_fidx += 1;
        }
        for &(fid, _) in &defined_funcs {
            func_indices.insert(fid, next_fidx);
            next_fidx += 1;
        }

        // Also intern signatures for all indirect calls and indirect tail calls so `call_indirect`
        // always references its exact WebAssembly type index.
        for (_, func) in module.funcs() {
            for (_, block) in &func.blocks {
                for &iid in &block.insts {
                    if let LirInstKind::Call {
                        callee: LirCallee::Indirect(_),
                        args,
                        rets,
                        ..
                    } = &func.inst(iid).kind
                    {
                        let params: Vec<u8> = args
                            .iter()
                            .map(|a| wasm_valtype(func.vreg(a.vreg).ty, is_wasm64))
                            .collect();
                        let results: Vec<u8> = rets
                            .iter()
                            .map(|r| wasm_valtype(func.vreg(r.vreg).ty, is_wasm64))
                            .collect();
                        let _ = Self::intern_sig(&mut sigs, (params, results));
                    }
                }
                if let Some(LirTerm::TailCall {
                    callee: LirCallee::Indirect(_),
                    args,
                }) = &block.terminator
                {
                    let params: Vec<u8> = args
                        .iter()
                        .map(|a| wasm_valtype(func.vreg(a.vreg).ty, is_wasm64))
                        .collect();
                    let results: Vec<u8> = func
                        .returns
                        .iter()
                        .map(|r| wasm_valtype(r.ty, is_wasm64))
                        .collect();
                    let _ = Self::intern_sig(&mut sigs, (params, results));
                }
            }
        }

        let mut imported_globals: Vec<LirGlobalId> = Vec::new();
        let mut imported_global_idxs: HashMap<LirGlobalId, u32> = HashMap::default();
        let mut global_addrs = HashMap::default();
        let mut tls_offsets = HashMap::default();
        let mut cursor = DATA_BASE_ADDR;
        // 1. Regular defined globals + track external global declarations.
        for (gid, g) in module.globals() {
            if g.is_declaration() {
                let gidx = u32::try_from(imported_globals.len()).unwrap_or(0);
                imported_globals.push(gid);
                imported_global_idxs.insert(gid, gidx);
                continue;
            }
            if matches!(g.section, LirSection::TData | LirSection::TBss) {
                continue;
            }
            let align = g.align.max(1);
            cursor = align_up_u32(cursor, align).unwrap_or(cursor);
            global_addrs.insert(gid, cursor);
            cursor = cursor.saturating_add(u32::try_from(g.size.max(1)).unwrap_or(1));
        }

        // 2. TLS defined globals (`TData` followed by `TBss`) laid out in a contiguous TLS region
        //    addressed dynamically via `$__tls_base + offset`.
        let tls_base = align_up_u32(cursor, 16).unwrap_or(cursor);
        let mut tls_cursor = 0_u32;
        let mut has_tls = false;
        for target_sec in [LirSection::TData, LirSection::TBss] {
            for (gid, g) in module.globals() {
                if g.is_declaration() || g.section != target_sec {
                    continue;
                }
                has_tls = true;
                let align = g.align.max(1);
                tls_cursor = align_up_u32(tls_cursor, align).unwrap_or(tls_cursor);
                tls_offsets.insert(gid, tls_cursor);
                global_addrs.insert(gid, tls_base.saturating_add(tls_cursor));
                tls_cursor = tls_cursor.saturating_add(u32::try_from(g.size.max(1)).unwrap_or(1));
            }
        }
        let end_cursor = if has_tls {
            tls_base.saturating_add(tls_cursor)
        } else {
            cursor
        };

        let sp_global_idx = u32::try_from(imported_globals.len()).unwrap_or(0);
        let tls_base_global_idx = sp_global_idx.saturating_add(1);

        let data_len = usize::try_from(end_cursor.saturating_sub(DATA_BASE_ADDR)).unwrap_or(0);
        let mut data_bytes = vec![0_u8; data_len];
        #[expect(
            clippy::indexing_slicing,
            reason = "global offsets and item lengths fit within computed `data_len`"
        )]
        for (gid, g) in module.globals() {
            let Some(&addr) = global_addrs.get(&gid) else {
                continue;
            };
            let base = usize::try_from(addr - DATA_BASE_ADDR).unwrap_or(0);
            if let Some(items) = &g.items {
                let mut off = base;
                for item in items {
                    match item {
                        LirDataItem::Bytes(b) => {
                            data_bytes[off..off + b.len()].copy_from_slice(b);
                            off += b.len();
                        }
                        LirDataItem::Zero(n) => {
                            off += usize::try_from(*n).unwrap_or(0);
                        }
                        LirDataItem::Reloc {
                            target,
                            addend,
                            width,
                        } => {
                            let sym_val: u64 = match target {
                                LirSymbolRef::Global(rg) => {
                                    u64::from(global_addrs.get(rg).copied().unwrap_or(0))
                                }
                                // Table slot 0 is reserved as uninitialized/null so no valid
                                // function pointer ever compares equal to NULL (0).
                                LirSymbolRef::Func(rf) => u64::from(func_indices[rf]) + 1,
                            };
                            #[expect(clippy::cast_sign_loss, reason = "wrapping relocation addend")]
                            let patched = sym_val.wrapping_add(*addend as u64);
                            let w = usize::from(*width);
                            let le = patched.to_le_bytes();
                            data_bytes[off..off + w].copy_from_slice(&le[..w]);
                            off += w;
                        }
                    }
                }
            }
        }

        let mut max_frame_size = 0_u32;
        for (_, func) in module.funcs() {
            if !func.is_declaration() {
                let fsz = align_up_u32(func.frame.total_size, 16).unwrap_or(func.frame.total_size);
                max_frame_size = max_frame_size.max(fsz);
            }
        }
        let data_end = DATA_BASE_ADDR.saturating_add(u32::try_from(data_bytes.len()).unwrap_or(0));
        let min_sp_raw = data_end
            .saturating_add(BASE_STACK_RESERVE)
            .saturating_add(max_frame_size);
        let initial_sp = align_up_u32(min_sp_raw, 16)
            .unwrap_or(min_sp_raw)
            .max(MIN_INITIAL_SP);
        let memory_pages = initial_sp.div_ceil(WASM_PAGE_BYTES).max(MIN_MEMORY_PAGES);

        Self {
            is_wasm64,
            func_indices,
            imported_funcs,
            defined_funcs,
            imported_globals,
            imported_global_idxs,
            global_addrs,
            tls_offsets,
            tls_base,
            has_tls,
            sp_global_idx,
            tls_base_global_idx,
            data_bytes,
            initial_sp,
            memory_pages,
            sigs,
        }
    }
}

const fn wasm_valtype(ty: LirType, is_wasm64: bool) -> u8 {
    match ty {
        LirType::I8 | LirType::I16 | LirType::I32 => VALTYPE_I32,
        LirType::I64 => VALTYPE_I64,
        LirType::F32 => VALTYPE_F32,
        LirType::F64 => VALTYPE_F64,
        LirType::Ptr => {
            if is_wasm64 {
                VALTYPE_I64
            } else {
                VALTYPE_I32
            }
        }
    }
}

/// Emits standalone WebAssembly bytecode for one framed [`LirFunction`] (used by `lower_to_asm`).
pub(crate) fn emit_function(module: &LirModule, func: &LirFunction) -> Result<EmittedFunc> {
    use stratum_asm::{AsmModule, TargetBackend as _};
    let layout = WasmModuleLayout::compute(module);
    let body = compile_func_body(module, func, &layout)?;
    let backend = stratum_asm_targets::backend_for_family(module.target().isa_family());
    let mut asm = AsmModule::from_target_spec(module.target().oir_target());
    let mut code = CodeEmitter::new();
    let mut rest = body.instructions.as_slice();
    while !rest.is_empty() {
        let step = backend
            .decode_instruction(&mut asm, rest)?
            .map_or(rest.len(), |(_, n)| n);
        let (head, tail) = rest.split_at(step);
        code.push(head.to_vec(), func.span);
        rest = tail;
    }
    Ok(code.finish())
}

/// Compiles a framed WebAssembly [`LirModule`] into a complete binary [`ObjectModule`]
/// (`BinaryFormat::Wasm`) ready for `stratum_wasm::Wasm.write(...)` and execution under `wasmtime`.
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "assembles all standard WebAssembly sections (type, import, function, table, memory, global, export, element, code, data)"
)]
pub(crate) fn emit_wasm_object(module: &LirModule) -> Result<ObjectModule> {
    let layout = WasmModuleLayout::compute(module);
    let mut oir = ObjectModule::new(BinaryFormat::Wasm, module.target().oir_target());
    oir.set_kind(ObjectKind::Executable);

    // Compile bodies for defined functions only (declarations become real Wasm imports).
    let mut func_bodies: Vec<Vec<u8>> = Vec::with_capacity(layout.defined_funcs.len());
    for &(fid, _) in &layout.defined_funcs {
        let func = module.func(fid);
        let compiled = compile_func_body(module, func, &layout)?;
        let mut body = Vec::new();
        write_uleb(
            &mut body,
            u64::try_from(compiled.extra_locals.len()).unwrap_or(0),
        );
        for vt in compiled.extra_locals {
            write_uleb(&mut body, 1);
            body.push(vt);
        }
        body.extend_from_slice(&compiled.instructions);
        body.push(0x0B); // end
        func_bodies.push(body);
    }

    // 1. Type section (id = 1)
    let mut type_sec = Vec::new();
    write_uleb(&mut type_sec, u64::try_from(layout.sigs.len()).unwrap_or(0));
    for (params, results) in &layout.sigs {
        type_sec.push(0x60);
        write_uleb(&mut type_sec, u64::try_from(params.len()).unwrap_or(0));
        type_sec.extend_from_slice(params);
        write_uleb(&mut type_sec, u64::try_from(results.len()).unwrap_or(0));
        type_sec.extend_from_slice(results);
    }
    add_wasm_section(&mut oir, 1, "wasm.type", SectionKind::Other, type_sec)?;

    // 2. Import section (id = 2): real WebAssembly imports for external functions and globals.
    let total_imports = layout.imported_funcs.len() + layout.imported_globals.len();
    if total_imports > 0 {
        let mut imp_sec = Vec::new();
        write_uleb(&mut imp_sec, u64::try_from(total_imports).unwrap_or(0));
        let env_sym = oir.intern("env")?;
        for &(fid, tidx) in &layout.imported_funcs {
            let fname = module.resolve(module.func(fid).name)?;
            write_uleb(&mut imp_sec, 3);
            imp_sec.extend_from_slice(b"env");
            write_uleb(&mut imp_sec, u64::try_from(fname.len()).unwrap_or(0));
            imp_sec.extend_from_slice(fname.as_bytes());
            imp_sec.push(0x00); // DESC_FUNC
            write_uleb(&mut imp_sec, u64::from(tidx));
            let sym = oir.intern(fname)?;
            oir.add_import(Import {
                library: env_sym,
                name: sym,
                ordinal: None,
                hint: None,
            });
            let _ = oir.add_symbol(SymbolEntry {
                name: sym,
                value: u64::from(layout.func_indices[&fid]),
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })?;
        }
        let ptr_vt = if layout.is_wasm64 {
            VALTYPE_I64
        } else {
            VALTYPE_I32
        };
        for &gid in &layout.imported_globals {
            let gname = module.resolve(module.global(gid).name)?;
            write_uleb(&mut imp_sec, 3);
            imp_sec.extend_from_slice(b"env");
            write_uleb(&mut imp_sec, u64::try_from(gname.len()).unwrap_or(0));
            imp_sec.extend_from_slice(gname.as_bytes());
            imp_sec.push(0x03); // DESC_GLOBAL
            imp_sec.push(ptr_vt);
            imp_sec.push(0x00); // immutable address global
            let sym = oir.intern(gname)?;
            oir.add_import(Import {
                library: env_sym,
                name: sym,
                ordinal: None,
                hint: None,
            });
        }
        add_wasm_section(&mut oir, 2, "wasm.import", SectionKind::Other, imp_sec)?;
    }

    // 3. Function section (id = 3): defined functions only
    let mut fn_sec = Vec::new();
    write_uleb(
        &mut fn_sec,
        u64::try_from(layout.defined_funcs.len()).unwrap_or(0),
    );
    for &(_, tidx) in &layout.defined_funcs {
        write_uleb(&mut fn_sec, u64::from(tidx));
    }
    add_wasm_section(&mut oir, 3, "wasm.function", SectionKind::Other, fn_sec)?;

    // 4. Table section (id = 4): funcref table for indirect calls (slot 0 reserved for NULL)
    let fn_count =
        u32::try_from(layout.imported_funcs.len() + layout.defined_funcs.len()).unwrap_or(0);
    if fn_count > 0 {
        let mut tbl_sec = Vec::new();
        write_uleb(&mut tbl_sec, 1); // 1 table
        tbl_sec.push(0x70); // funcref
        tbl_sec.push(0x00); // min-only limits
        write_uleb(&mut tbl_sec, u64::from(fn_count) + 1);
        add_wasm_section(&mut oir, 4, "wasm.table", SectionKind::Other, tbl_sec)?;
    }

    // 5. Memory section (id = 5)
    let mut mem_sec = Vec::new();
    write_uleb(&mut mem_sec, 1);
    mem_sec.push(if layout.is_wasm64 { 0x04 } else { 0x00 }); // memory64 flag bit 2 when wasm64
    write_uleb(&mut mem_sec, u64::from(layout.memory_pages));
    add_wasm_section(&mut oir, 5, "wasm.memory", SectionKind::Other, mem_sec)?;

    // 6. Global section (id = 6): mutable $sp (+ mutable $__tls_base when TLS globals exist)
    let ptr_vt = if layout.is_wasm64 {
        VALTYPE_I64
    } else {
        VALTYPE_I32
    };
    let const_op = if layout.is_wasm64 { 0x42 } else { 0x41 };
    let num_globals = if layout.has_tls { 2_u64 } else { 1_u64 };
    let mut glob_sec = Vec::new();
    write_uleb(&mut glob_sec, num_globals);
    // $sp
    glob_sec.push(ptr_vt);
    glob_sec.push(0x01); // mutable
    glob_sec.push(const_op);
    write_sleb(&mut glob_sec, i64::from(layout.initial_sp));
    glob_sec.push(0x0B); // end
    if layout.has_tls {
        // $__tls_base
        glob_sec.push(ptr_vt);
        glob_sec.push(0x01); // mutable
        glob_sec.push(const_op);
        write_sleb(&mut glob_sec, i64::from(layout.tls_base));
        glob_sec.push(0x0B); // end
    }
    add_wasm_section(&mut oir, 6, "wasm.global", SectionKind::Other, glob_sec)?;

    // 7. Export section (id = 7): export "memory" and every external defined function
    let mut exports: Vec<(String, u8, u32)> = vec![("memory".to_string(), 0x02, 0)];
    for &(fid, _) in &layout.defined_funcs {
        let f = module.func(fid);
        if f.linkage != Linkage::Internal {
            let fname = module.resolve(f.name)?.to_string();
            let fidx = layout.func_indices[&fid];
            exports.push((fname, 0x00, fidx));
        }
    }
    let mut exp_sec = Vec::new();
    write_uleb(&mut exp_sec, u64::try_from(exports.len()).unwrap_or(0));
    for (ename, kind, idx) in &exports {
        write_uleb(&mut exp_sec, u64::try_from(ename.len()).unwrap_or(0));
        exp_sec.extend_from_slice(ename.as_bytes());
        exp_sec.push(*kind);
        write_uleb(&mut exp_sec, u64::from(*idx));
        let sym = oir.intern(ename)?;
        oir.add_export(Export {
            name: sym,
            address: u64::from(*idx),
            ordinal: None,
        });
        if *kind == 0x00 {
            let _ = oir.add_symbol(SymbolEntry {
                name: sym,
                value: u64::from(*idx),
                size: 0,
                section: None,
                kind: SymbolKind::Function,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })?;
        }
    }
    add_wasm_section(&mut oir, 7, "wasm.export", SectionKind::Other, exp_sec)?;

    // 7. Element section (id = 9): populate table[1..=fn_count] (slot 0 stays null)
    if fn_count > 0 {
        let mut elem_sec = Vec::new();
        write_uleb(&mut elem_sec, 1); // 1 segment
        write_uleb(&mut elem_sec, 0); // active segment for table 0
        elem_sec.push(0x41); // i32.const 1
        write_sleb(&mut elem_sec, 1);
        elem_sec.push(0x0B); // end
        write_uleb(&mut elem_sec, u64::from(fn_count));
        for idx in 0..fn_count {
            write_uleb(&mut elem_sec, u64::from(idx));
        }
        add_wasm_section(&mut oir, 9, "wasm.element", SectionKind::Other, elem_sec)?;
    }

    // 8. Code section (id = 10)
    let mut code_sec = Vec::new();
    write_uleb(&mut code_sec, u64::try_from(func_bodies.len()).unwrap_or(0));
    for body in &func_bodies {
        write_uleb(&mut code_sec, u64::try_from(body.len()).unwrap_or(0));
        code_sec.extend_from_slice(body);
    }
    add_wasm_section(&mut oir, 10, "wasm.code", SectionKind::Text, code_sec)?;

    // 9. Data section (id = 11)
    if !layout.data_bytes.is_empty() {
        let mut data_sec = Vec::new();
        write_uleb(&mut data_sec, 1); // 1 active segment
        write_uleb(&mut data_sec, 0); // memory 0
        if layout.is_wasm64 {
            data_sec.push(0x42);
        } else {
            data_sec.push(0x41);
        }
        write_sleb(&mut data_sec, i64::from(DATA_BASE_ADDR));
        data_sec.push(0x0B); // end
        write_uleb(
            &mut data_sec,
            u64::try_from(layout.data_bytes.len()).unwrap_or(0),
        );
        data_sec.extend_from_slice(&layout.data_bytes);
        add_wasm_section(&mut oir, 11, "wasm.data", SectionKind::Data, data_sec)?;
    }

    Ok(oir)
}

fn add_wasm_section(
    oir: &mut ObjectModule,
    id: u8,
    name: &str,
    kind: SectionKind,
    payload: Vec<u8>,
) -> Result<()> {
    let sym = oir.intern(name)?;
    let flags = match kind {
        SectionKind::Text => SectionFlags::code(),
        SectionKind::Data => SectionFlags::data(),
        _ => SectionFlags::read_only(),
    };
    oir.wasm_mut().sections.push(WasmSection {
        id,
        name: sym,
        payload: payload.clone(),
    });
    let _ = oir.add_section(Section {
        name: sym,
        kind,
        flags,
        align: 1,
        address: 0,
        size: u64::try_from(payload.len()).unwrap_or(u64::MAX),
        data: payload,
    })?;
    Ok(())
}

struct CompiledWasmBody {
    extra_locals: Vec<u8>,
    instructions: Vec<u8>,
}

struct WasmFnEmitter<'a> {
    module: &'a LirModule,
    func: &'a LirFunction,
    layout: &'a WasmModuleLayout,
    vreg_locals: HashMap<VReg, u32>,
    extra_locals: Vec<u8>,
    fp_local: u32,
    pc_local: u32,
    tmp32_local: u32,
    tmp_ok_local: u32,
    tmp64_local: u32,
    frame_size: u32,
    has_dyn_alloca: bool,
    block_indices: HashMap<LirBlockId, u32>,
    out: Vec<u8>,
}

impl<'a> WasmFnEmitter<'a> {
    fn new(module: &'a LirModule, func: &'a LirFunction, layout: &'a WasmModuleLayout) -> Self {
        let mut vreg_locals = HashMap::default();
        let mut next_local = 0_u32;
        // Function parameters occupy locals 0..params.len().
        for p in &func.params {
            vreg_locals.insert(p.vreg, next_local);
            next_local += 1;
        }
        let mut extra_locals = Vec::new();
        for (vid, vdata) in &func.vregs {
            if !vreg_locals.contains_key(&vid) {
                vreg_locals.insert(vid, next_local);
                extra_locals.push(wasm_valtype(vdata.ty, layout.is_wasm64));
                next_local += 1;
            }
        }
        let ptr_vt = if layout.is_wasm64 {
            VALTYPE_I64
        } else {
            VALTYPE_I32
        };
        let fp_local = next_local;
        extra_locals.push(ptr_vt);
        next_local += 1;
        let pc_local = next_local;
        extra_locals.push(VALTYPE_I32);
        next_local += 1;
        let tmp32_local = next_local;
        extra_locals.push(VALTYPE_I32);
        next_local += 1;
        let tmp_ok_local = next_local;
        extra_locals.push(VALTYPE_I32);
        next_local += 1;
        let tmp64_local = next_local;
        extra_locals.push(VALTYPE_I64);

        let frame_size = align_up_u32(func.frame.total_size, 16).unwrap_or(func.frame.total_size);
        let has_dyn_alloca = func.blocks.iter().any(|(_, b)| {
            b.insts
                .iter()
                .any(|&iid| matches!(func.inst(iid).kind, LirInstKind::DynAlloca { .. }))
        });

        Self {
            module,
            func,
            layout,
            vreg_locals,
            extra_locals,
            fp_local,
            pc_local,
            tmp32_local,
            tmp_ok_local,
            tmp64_local,
            frame_size,
            has_dyn_alloca,
            block_indices: HashMap::default(),
            out: Vec::new(),
        }
    }

    const fn is64(&self) -> bool {
        self.layout.is_wasm64
    }

    const fn is_i64_ty(&self, ty: LirType) -> bool {
        matches!(ty, LirType::I64) || (self.is64() && matches!(ty, LirType::Ptr))
    }

    fn slot_offset(&self, slot: FrameSlotId) -> u32 {
        // `fp_offset` is negative in [-frame_size..0); shift by +frame_size so fp_local is base.
        let neg = self.func.frame.slot(slot).fp_offset.unwrap_or(0);
        let base = i64::from(self.frame_size) + i64::from(neg);
        u32::try_from(base.max(0)).unwrap_or(0)
    }

    fn emit_get(&mut self, local: u32) {
        self.out.push(0x20);
        write_uleb(&mut self.out, u64::from(local));
    }

    fn emit_set(&mut self, local: u32) {
        self.out.push(0x21);
        write_uleb(&mut self.out, u64::from(local));
    }

    fn emit_i32_const(&mut self, v: i32) {
        self.out.push(0x41);
        write_sleb(&mut self.out, i64::from(v));
    }

    fn emit_i64_const(&mut self, v: i64) {
        self.out.push(0x42);
        write_sleb(&mut self.out, v);
    }

    fn emit_ptr_const(&mut self, v: u64) {
        if self.is64() {
            #[expect(clippy::cast_possible_wrap, reason = "two's-complement bit pattern")]
            self.emit_i64_const(v as i64);
        } else {
            #[expect(clippy::cast_possible_truncation, reason = "32-bit wasm pointer")]
            self.emit_i32_const(v as i32);
        }
    }

    fn emit_ptr_add(&mut self) {
        self.out.push(if self.is64() { 0x7C } else { 0x6A });
    }

    fn emit_ptr_sub(&mut self) {
        self.out.push(if self.is64() { 0x7D } else { 0x6B });
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "every verified vreg has a preallocated Wasm local"
    )]
    fn emit_ptr_width_operand(&mut self, v: VReg) {
        self.emit_get(self.vreg_locals[&v]);
        if !self.is64() && self.func.vreg(v).ty == LirType::I64 {
            self.out.push(0xA7); // wrap i64 -> i32
        }
    }

    fn emit_memarg(&mut self, align_pow: u32, offset: u32) {
        write_uleb(&mut self.out, u64::from(align_pow));
        write_uleb(&mut self.out, u64::from(offset));
    }

    fn emit_swar_swap32(&mut self, mask: i32, shift: i32) {
        // Expects value in tmp32_local; replaces tmp32_local with ((x & mask) << shift) | ((x >>u shift) & mask).
        self.emit_get(self.tmp32_local);
        self.emit_i32_const(mask);
        self.out.push(0x71); // i32.and
        self.emit_i32_const(shift);
        self.out.push(0x74); // i32.shl
        self.emit_get(self.tmp32_local);
        self.emit_i32_const(shift);
        self.out.push(0x76); // i32.shr_u
        self.emit_i32_const(mask);
        self.out.push(0x71); // i32.and
        self.out.push(0x72); // i32.or
        self.emit_set(self.tmp32_local);
    }

    fn emit_swar_swap64(&mut self, mask: i64, shift: i64) {
        // Expects value in tmp64_local; replaces tmp64_local with ((x & mask) << shift) | ((x >>u shift) & mask).
        self.emit_get(self.tmp64_local);
        self.emit_i64_const(mask);
        self.out.push(0x83); // i64.and
        self.emit_i64_const(shift);
        self.out.push(0x86); // i64.shl
        self.emit_get(self.tmp64_local);
        self.emit_i64_const(shift);
        self.out.push(0x88); // i64.shr_u
        self.emit_i64_const(mask);
        self.out.push(0x83); // i64.and
        self.out.push(0x84); // i64.or
        self.emit_set(self.tmp64_local);
    }

    fn emit_epilogue(&mut self) {
        let sp = u64::from(self.layout.sp_global_idx);
        if self.frame_size > 0 {
            self.emit_get(self.fp_local);
            self.emit_ptr_const(u64::from(self.frame_size));
            self.emit_ptr_add();
            self.out.push(0x24); // global.set $sp
            write_uleb(&mut self.out, sp);
        } else if self.has_dyn_alloca {
            self.emit_get(self.fp_local);
            self.out.push(0x24); // global.set $sp
            write_uleb(&mut self.out, sp);
        }
    }

    fn emit_global_ptr(&mut self, global: LirGlobalId, offset: i32) {
        if let Some(&imp_idx) = self.layout.imported_global_idxs.get(&global) {
            self.out.push(0x23); // global.get $imported_global
            write_uleb(&mut self.out, u64::from(imp_idx));
            if offset != 0 {
                #[expect(clippy::cast_sign_loss, reason = "two's-complement offset")]
                self.emit_ptr_const(offset as u64);
                self.emit_ptr_add();
            }
        } else if let Some(&tls_off) = self.layout.tls_offsets.get(&global) {
            self.out.push(0x23); // global.get $__tls_base
            write_uleb(&mut self.out, u64::from(self.layout.tls_base_global_idx));
            let total = i64::from(tls_off) + i64::from(offset);
            if total != 0 {
                #[expect(clippy::cast_sign_loss, reason = "two's-complement TLS offset")]
                self.emit_ptr_const(total as u64);
                self.emit_ptr_add();
            }
        } else {
            let base = i64::from(self.layout.global_addrs.get(&global).copied().unwrap_or(0))
                + i64::from(offset);
            #[expect(clippy::cast_sign_loss, reason = "two's-complement address")]
            self.emit_ptr_const(base as u64);
        }
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "all vreg and global ids are pre-indexed in vreg_locals and global_addrs"
    )]
    fn emit_addr(&mut self, addr: AddrMode) {
        match addr {
            AddrMode::BaseOffset { base, offset } => {
                self.emit_get(self.vreg_locals[&base]);
                if offset != 0 {
                    #[expect(clippy::cast_sign_loss, reason = "two's-complement offset")]
                    self.emit_ptr_const(offset as u64);
                    self.emit_ptr_add();
                }
            }
            AddrMode::FrameOffset { slot, offset } => {
                self.emit_get(self.fp_local);
                let total = i64::from(self.slot_offset(slot)) + i64::from(offset);
                if total != 0 {
                    #[expect(clippy::cast_sign_loss, reason = "two's-complement offset")]
                    self.emit_ptr_const(total as u64);
                    self.emit_ptr_add();
                }
            }
            AddrMode::GlobalOffset { global, offset } => {
                self.emit_global_ptr(global, offset);
            }
        }
    }

    fn emit_load_op(&mut self, dst_ty: LirType, size: MemSize) {
        let opc = match (dst_ty, size) {
            (LirType::F32, _) => 0x2A, // f32.load
            (LirType::F64, _) => 0x2B, // f64.load
            (LirType::I64, _) => 0x29, // i64.load
            (LirType::Ptr, _) if self.is64() => 0x29,
            (_, MemSize::B1) => 0x2D, // i32.load8_u
            (_, MemSize::B2) => 0x2F, // i32.load16_u
            _ => 0x28,                // i32.load
        };
        self.out.push(opc);
        self.emit_memarg(0, 0);
    }

    fn emit_store_op(&mut self, val_ty: LirType, size: MemSize) {
        let opc = match (val_ty, size) {
            (LirType::F32, _) => 0x38, // f32.store
            (LirType::F64, _) => 0x39, // f64.store
            (LirType::I64, _) => 0x37, // i64.store
            (LirType::Ptr, _) if self.is64() => 0x37,
            (_, MemSize::B1) => 0x3A, // i32.store8
            (_, MemSize::B2) => 0x3B, // i32.store16
            _ => 0x36,                // i32.store
        };
        self.out.push(opc);
        self.emit_memarg(0, 0);
    }

    #[expect(
        clippy::too_many_lines,
        clippy::indexing_slicing,
        reason = "exhaustively lowers all LIR instructions; all vreg/func/global ids are pre-indexed"
    )]
    fn emit_inst(&mut self, kind: &LirInstKind) -> Result<()> {
        match kind {
            LirInstKind::ConstInt { dst, value } => {
                match self.func.vreg(*dst).ty {
                    LirType::I64 => {
                        #[expect(clippy::cast_possible_wrap, reason = "bit pattern")]
                        self.emit_i64_const(*value as i64);
                    }
                    LirType::Ptr => self.emit_ptr_const(*value),
                    ty => {
                        let masked = ty.as_int_width().map_or(*value, |w| w.trunc(*value));
                        #[expect(clippy::cast_possible_truncation, reason = "32-bit wasm local")]
                        self.emit_i32_const(masked as i32);
                    }
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::ConstFloat32 { dst, bits } => {
                self.out.push(0x43); // f32.const
                self.out.extend_from_slice(&bits.to_le_bytes());
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::ConstFloat64 { dst, bits } => {
                self.out.push(0x44); // f64.const
                self.out.extend_from_slice(&bits.to_le_bytes());
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::FrameAddr { dst, slot } => {
                self.emit_get(self.fp_local);
                self.emit_ptr_const(u64::from(self.slot_offset(*slot)));
                self.emit_ptr_add();
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::GlobalAddr { dst, global } => {
                self.emit_global_ptr(*global, 0);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::FuncAddr { dst, func } => {
                // Table slot 0 is reserved as NULL; function pointers are 1-based table indices.
                self.emit_ptr_const(u64::from(self.layout.func_indices[func]) + 1);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::Move { dst, src } => {
                self.emit_get(self.vreg_locals[src]);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::ParallelCopy(_) => {
                return Err(Error::Codegen(
                    "unlowered parallel_copy in wasm isel".to_string(),
                ));
            }
            LirInstKind::IntBin {
                op,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let is64 = *width == IntWidth::I64;
                let signed = matches!(op, IntBinOp::SDiv | IntBinOp::SRem | IntBinOp::AShr);
                let narrow = matches!(width, IntWidth::I8 | IntWidth::I16);
                let narrow_mask = if *width == IntWidth::I8 { 0xFF } else { 0xFFFF };
                self.emit_get(self.vreg_locals[lhs]);
                if narrow {
                    if signed {
                        let sh = if *width == IntWidth::I8 { 24 } else { 16 };
                        self.emit_i32_const(sh);
                        self.out.push(0x74); // i32.shl
                        self.emit_i32_const(sh);
                        self.out.push(0x75); // i32.shr_s
                    } else if matches!(op, IntBinOp::LShr | IntBinOp::UDiv | IntBinOp::URem) {
                        self.emit_i32_const(narrow_mask);
                        self.out.push(0x71); // i32.and
                    }
                }
                self.emit_get(self.vreg_locals[rhs]);
                if narrow {
                    if matches!(op, IntBinOp::SDiv | IntBinOp::SRem) {
                        let sh = if *width == IntWidth::I8 { 24 } else { 16 };
                        self.emit_i32_const(sh);
                        self.out.push(0x74);
                        self.emit_i32_const(sh);
                        self.out.push(0x75);
                    } else if matches!(op, IntBinOp::UDiv | IntBinOp::URem) {
                        self.emit_i32_const(narrow_mask);
                        self.out.push(0x71);
                    } else if matches!(op, IntBinOp::Shl | IntBinOp::LShr | IntBinOp::AShr) {
                        let sh_mask = if *width == IntWidth::I8 { 7 } else { 15 };
                        self.emit_i32_const(sh_mask);
                        self.out.push(0x71);
                    }
                }
                let opc = match (is64, op) {
                    (false, IntBinOp::Add) => 0x6A,
                    (false, IntBinOp::Sub) => 0x6B,
                    (false, IntBinOp::Mul) => 0x6C,
                    (false, IntBinOp::SDiv) => 0x6D,
                    (false, IntBinOp::UDiv) => 0x6E,
                    (false, IntBinOp::SRem) => 0x6F,
                    (false, IntBinOp::URem) => 0x70,
                    (false, IntBinOp::And) => 0x71,
                    (false, IntBinOp::Or) => 0x72,
                    (false, IntBinOp::Xor) => 0x73,
                    (false, IntBinOp::Shl) => 0x74,
                    (false, IntBinOp::AShr) => 0x75,
                    (false, IntBinOp::LShr) => 0x76,
                    (true, IntBinOp::Add) => 0x7C,
                    (true, IntBinOp::Sub) => 0x7D,
                    (true, IntBinOp::Mul) => 0x7E,
                    (true, IntBinOp::SDiv) => 0x7F,
                    (true, IntBinOp::UDiv) => 0x80,
                    (true, IntBinOp::SRem) => 0x81,
                    (true, IntBinOp::URem) => 0x82,
                    (true, IntBinOp::And) => 0x83,
                    (true, IntBinOp::Or) => 0x84,
                    (true, IntBinOp::Xor) => 0x85,
                    (true, IntBinOp::Shl) => 0x86,
                    (true, IntBinOp::AShr) => 0x87,
                    (true, IntBinOp::LShr) => 0x88,
                };
                self.out.push(opc);
                if *width == IntWidth::I8 {
                    self.emit_i32_const(0xFF);
                    self.out.push(0x71);
                } else if *width == IntWidth::I16 {
                    self.emit_i32_const(0xFFFF);
                    self.out.push(0x71);
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::IntUnary {
                op,
                width,
                dst,
                src,
            } => {
                let is64 = *width == IntWidth::I64;
                match op {
                    IntUnOp::Neg => {
                        if is64 {
                            self.emit_i64_const(0);
                            self.emit_get(self.vreg_locals[src]);
                            self.out.push(0x7D);
                        } else {
                            self.emit_i32_const(0);
                            self.emit_get(self.vreg_locals[src]);
                            self.out.push(0x6B);
                        }
                    }
                    IntUnOp::Not => {
                        self.emit_get(self.vreg_locals[src]);
                        if is64 {
                            self.emit_i64_const(-1);
                            self.out.push(0x85);
                        } else {
                            self.emit_i32_const(-1);
                            self.out.push(0x73);
                        }
                    }
                    IntUnOp::Clz => {
                        self.emit_get(self.vreg_locals[src]);
                        if *width == IntWidth::I8 {
                            self.emit_i32_const(0xFF);
                            self.out.push(0x71);
                        } else if *width == IntWidth::I16 {
                            self.emit_i32_const(0xFFFF);
                            self.out.push(0x71);
                        }
                        self.out.push(if is64 { 0x79 } else { 0x67 });
                        if *width == IntWidth::I8 {
                            self.emit_i32_const(24);
                            self.out.push(0x6B);
                        } else if *width == IntWidth::I16 {
                            self.emit_i32_const(16);
                            self.out.push(0x6B);
                        }
                    }
                    IntUnOp::Ctz => {
                        self.emit_get(self.vreg_locals[src]);
                        if *width == IntWidth::I8 {
                            self.emit_i32_const(0x100);
                            self.out.push(0x72); // i32.or (ensures 0 -> 8)
                        } else if *width == IntWidth::I16 {
                            self.emit_i32_const(0x10000);
                            self.out.push(0x72); // i32.or (ensures 0 -> 16)
                        }
                        self.out.push(if is64 { 0x7A } else { 0x68 });
                    }
                    IntUnOp::Popcnt => {
                        self.emit_get(self.vreg_locals[src]);
                        if *width == IntWidth::I8 {
                            self.emit_i32_const(0xFF);
                            self.out.push(0x71);
                        } else if *width == IntWidth::I16 {
                            self.emit_i32_const(0xFFFF);
                            self.out.push(0x71);
                        }
                        self.out.push(if is64 { 0x7B } else { 0x69 });
                    }
                    IntUnOp::Bswap => {
                        self.emit_get(self.vreg_locals[src]);
                        match width {
                            IntWidth::I8 => {}
                            IntWidth::I16 => {
                                self.emit_i32_const(0xFFFF);
                                self.out.push(0x71);
                                self.emit_set(self.tmp32_local);
                                self.emit_swar_swap32(0x00FF, 8);
                                self.emit_get(self.tmp32_local);
                            }
                            IntWidth::I32 => {
                                self.emit_set(self.tmp32_local);
                                self.emit_swar_swap32(0x00FF_00FF, 8);
                                self.emit_get(self.tmp32_local);
                                self.emit_i32_const(16);
                                self.out.push(0x78); // i32.rotr
                            }
                            IntWidth::I64 => {
                                self.emit_set(self.tmp64_local);
                                self.emit_swar_swap64(0x00FF_00FF_00FF_00FF, 8);
                                self.emit_swar_swap64(0x0000_FFFF_0000_FFFF, 16);
                                self.emit_get(self.tmp64_local);
                                self.emit_i64_const(32);
                                self.out.push(0x8A); // i64.rotr
                            }
                        }
                    }
                    IntUnOp::BitReverse => {
                        self.emit_get(self.vreg_locals[src]);
                        match width {
                            IntWidth::I8 => {
                                self.emit_i32_const(0xFF);
                                self.out.push(0x71);
                                self.emit_set(self.tmp32_local);
                                self.emit_swar_swap32(0x55, 1);
                                self.emit_swar_swap32(0x33, 2);
                                self.emit_swar_swap32(0x0F, 4);
                                self.emit_get(self.tmp32_local);
                            }
                            IntWidth::I16 => {
                                self.emit_i32_const(0xFFFF);
                                self.out.push(0x71);
                                self.emit_set(self.tmp32_local);
                                self.emit_swar_swap32(0x5555, 1);
                                self.emit_swar_swap32(0x3333, 2);
                                self.emit_swar_swap32(0x0F0F, 4);
                                self.emit_swar_swap32(0x00FF, 8);
                                self.emit_get(self.tmp32_local);
                            }
                            IntWidth::I32 => {
                                self.emit_set(self.tmp32_local);
                                self.emit_swar_swap32(0x5555_5555, 1);
                                self.emit_swar_swap32(0x3333_3333, 2);
                                self.emit_swar_swap32(0x0F0F_0F0F, 4);
                                self.emit_swar_swap32(0x00FF_00FF, 8);
                                self.emit_get(self.tmp32_local);
                                self.emit_i32_const(16);
                                self.out.push(0x78); // i32.rotr
                            }
                            IntWidth::I64 => {
                                self.emit_set(self.tmp64_local);
                                self.emit_swar_swap64(0x5555_5555_5555_5555, 1);
                                self.emit_swar_swap64(0x3333_3333_3333_3333, 2);
                                self.emit_swar_swap64(0x0F0F_0F0F_0F0F_0F0F, 4);
                                self.emit_swar_swap64(0x00FF_00FF_00FF_00FF, 8);
                                self.emit_swar_swap64(0x0000_FFFF_0000_FFFF, 16);
                                self.emit_get(self.tmp64_local);
                                self.emit_i64_const(32);
                                self.out.push(0x8A); // i64.rotr
                            }
                        }
                    }
                }
                if *width == IntWidth::I8 {
                    self.emit_i32_const(0xFF);
                    self.out.push(0x71);
                } else if *width == IntWidth::I16 {
                    self.emit_i32_const(0xFFFF);
                    self.out.push(0x71);
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::FloatBin {
                op,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let is64 = *fk == LirFloatKind::F64;
                if matches!(op, FloatBinOp::FMin | FloatBinOp::FMax) {
                    // IEEE-754 minNum/maxNum matching MirInterpreter/LirInterpreter:
                    // Wasm `f{32,64}.{min,max}` already returns -0.0 (min) / +0.0 (max) for
                    // signed zeros, but propagates NaN when either operand is NaN. Override NaN
                    // via: `select(rhs, select(lhs, fmin/fmax(lhs, rhs), rhs != rhs), lhs != lhs)`.
                    let (minmax_opc, ne_opc) = match (is64, op) {
                        (false, FloatBinOp::FMin) => (0x96_u8, 0x5C_u8),
                        (false, _) => (0x97_u8, 0x5C_u8),
                        (true, FloatBinOp::FMin) => (0xA4_u8, 0x62_u8),
                        (true, _) => (0xA5_u8, 0x62_u8),
                    };
                    let lhs_loc = self.vreg_locals[lhs];
                    let rhs_loc = self.vreg_locals[rhs];
                    self.emit_get(rhs_loc);
                    self.emit_get(lhs_loc);
                    self.emit_get(lhs_loc);
                    self.emit_get(rhs_loc);
                    self.out.push(minmax_opc);
                    self.emit_get(rhs_loc);
                    self.emit_get(rhs_loc);
                    self.out.push(ne_opc);
                    self.out.push(0x1B); // select
                    self.emit_get(lhs_loc);
                    self.emit_get(lhs_loc);
                    self.out.push(ne_opc);
                    self.out.push(0x1B); // select
                } else {
                    self.emit_get(self.vreg_locals[lhs]);
                    self.emit_get(self.vreg_locals[rhs]);
                    let opc = match (is64, op) {
                        (false, FloatBinOp::FAdd) => 0x92,
                        (false, FloatBinOp::FSub) => 0x93,
                        (false, FloatBinOp::FMul) => 0x94,
                        (false, _) => 0x95, // FDiv
                        (true, FloatBinOp::FAdd) => 0xA0,
                        (true, FloatBinOp::FSub) => 0xA1,
                        (true, FloatBinOp::FMul) => 0xA2,
                        (true, _) => 0xA3, // FDiv
                    };
                    self.out.push(opc);
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::FloatUnary {
                op,
                kind: fk,
                dst,
                src,
            } => {
                self.emit_get(self.vreg_locals[src]);
                let is64 = *fk == LirFloatKind::F64;
                let opc = match (is64, op) {
                    (false, FloatUnOp::FAbs) => 0x8B,
                    (false, FloatUnOp::FNeg) => 0x8C,
                    (false, FloatUnOp::FSqrt) => 0x91,
                    (true, FloatUnOp::FAbs) => 0x99,
                    (true, FloatUnOp::FNeg) => 0x9A,
                    (true, FloatUnOp::FSqrt) => 0x9F,
                };
                self.out.push(opc);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::IntCmp {
                pred,
                width,
                dst,
                lhs,
                rhs,
            } => {
                let is64 = *width == IntWidth::I64;
                let signed = matches!(
                    pred,
                    IntPred::SLt | IntPred::SLe | IntPred::SGt | IntPred::SGe
                );
                for v in [*lhs, *rhs] {
                    self.emit_get(self.vreg_locals[&v]);
                    if matches!(width, IntWidth::I8 | IntWidth::I16) {
                        if signed {
                            let sh = if *width == IntWidth::I8 { 24 } else { 16 };
                            self.emit_i32_const(sh);
                            self.out.push(0x74);
                            self.emit_i32_const(sh);
                            self.out.push(0x75);
                        } else {
                            let mask = if *width == IntWidth::I8 { 0xFF } else { 0xFFFF };
                            self.emit_i32_const(mask);
                            self.out.push(0x71);
                        }
                    }
                }
                let opc = match (is64, pred) {
                    (false, IntPred::Eq) => 0x46,
                    (false, IntPred::Ne) => 0x47,
                    (false, IntPred::SLt) => 0x48,
                    (false, IntPred::ULt) => 0x49,
                    (false, IntPred::SGt) => 0x4A,
                    (false, IntPred::UGt) => 0x4B,
                    (false, IntPred::SLe) => 0x4C,
                    (false, IntPred::ULe) => 0x4D,
                    (false, IntPred::SGe) => 0x4E,
                    (false, IntPred::UGe) => 0x4F,
                    (true, IntPred::Eq) => 0x51,
                    (true, IntPred::Ne) => 0x52,
                    (true, IntPred::SLt) => 0x53,
                    (true, IntPred::ULt) => 0x54,
                    (true, IntPred::SGt) => 0x55,
                    (true, IntPred::UGt) => 0x56,
                    (true, IntPred::SLe) => 0x57,
                    (true, IntPred::ULe) => 0x58,
                    (true, IntPred::SGe) => 0x59,
                    (true, IntPred::UGe) => 0x5A,
                };
                self.out.push(opc);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::FloatCmp {
                pred,
                kind: fk,
                dst,
                lhs,
                rhs,
            } => {
                let is64 = *fk == LirFloatKind::F64;
                let (eq, ne, lt, gt, le, ge) = if is64 {
                    (0x61, 0x62, 0x63, 0x64, 0x65, 0x66)
                } else {
                    (0x5B, 0x5C, 0x5D, 0x5E, 0x5F, 0x60)
                };
                // Wasm eq/lt/gt/le/ge are ordered (false on NaN); ne is unordered (true on NaN).
                match pred {
                    FloatPred::OEq => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(eq);
                    }
                    FloatPred::UNe => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(ne);
                    }
                    FloatPred::OLt => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(lt);
                    }
                    FloatPred::OGt => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(gt);
                    }
                    FloatPred::OLe => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(le);
                    }
                    FloatPred::OGe => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(ge);
                    }
                    FloatPred::ONe | FloatPred::UEq => {
                        // ONe = (lhs < rhs) | (lhs > rhs); UEq = !ONe.
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(lt);
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(gt);
                        self.out.push(0x72); // i32.or
                        if matches!(pred, FloatPred::UEq) {
                            self.out.push(0x45); // i32.eqz
                        }
                    }
                    FloatPred::ULt => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(ge);
                        self.out.push(0x45); // !(lhs >= rhs)
                    }
                    FloatPred::ULe => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(gt);
                        self.out.push(0x45); // !(lhs > rhs)
                    }
                    FloatPred::UGt => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(le);
                        self.out.push(0x45); // !(lhs <= rhs)
                    }
                    FloatPred::UGe => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(lt);
                        self.out.push(0x45); // !(lhs < rhs)
                    }
                    FloatPred::Ord | FloatPred::Uno => {
                        self.emit_get(self.vreg_locals[lhs]);
                        self.emit_get(self.vreg_locals[lhs]);
                        self.out.push(eq);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.emit_get(self.vreg_locals[rhs]);
                        self.out.push(eq);
                        self.out.push(0x71); // i32.and
                        if matches!(pred, FloatPred::Uno) {
                            self.out.push(0x45); // i32.eqz
                        }
                    }
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::Select {
                dst,
                cond,
                then_val,
                else_val,
            } => {
                self.emit_get(self.vreg_locals[then_val]);
                self.emit_get(self.vreg_locals[else_val]);
                self.emit_get(self.vreg_locals[cond]);
                self.emit_i32_const(0xFF);
                self.out.push(0x71); // i32.and
                self.out.push(0x1B); // select
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::IntExtend {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                self.emit_get(self.vreg_locals[src]);
                if matches!(from, IntWidth::I8 | IntWidth::I16) {
                    if *signed {
                        let sh = if *from == IntWidth::I8 { 24 } else { 16 };
                        self.emit_i32_const(sh);
                        self.out.push(0x74);
                        self.emit_i32_const(sh);
                        self.out.push(0x75);
                    } else {
                        let mask = if *from == IntWidth::I8 { 0xFF } else { 0xFFFF };
                        self.emit_i32_const(mask);
                        self.out.push(0x71);
                    }
                }
                if *to == IntWidth::I64 {
                    self.out.push(if *signed { 0xAC } else { 0xAD }); // i64.extend_i32_s / u
                } else if *to == IntWidth::I16 {
                    self.emit_i32_const(0xFFFF);
                    self.out.push(0x71);
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::IntTrunc { from, to, dst, src } => {
                self.emit_get(self.vreg_locals[src]);
                if *from == IntWidth::I64 {
                    self.out.push(0xA7); // i32.wrap_i64
                }
                if *to == IntWidth::I8 {
                    self.emit_i32_const(0xFF);
                    self.out.push(0x71);
                } else if *to == IntWidth::I16 {
                    self.emit_i32_const(0xFFFF);
                    self.out.push(0x71);
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::FloatCast { from, dst, src, .. } => {
                self.emit_get(self.vreg_locals[src]);
                self.out.push(if *from == LirFloatKind::F32 {
                    0xBB // f64.promote_f32
                } else {
                    0xB6 // f32.demote_f64
                });
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::IntToFloat {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                self.emit_get(self.vreg_locals[src]);
                match (signed, from) {
                    (true, IntWidth::I8) => {
                        self.emit_i32_const(24);
                        self.out.push(0x74); // i32.shl
                        self.emit_i32_const(24);
                        self.out.push(0x75); // i32.shr_s
                    }
                    (true, IntWidth::I16) => {
                        self.emit_i32_const(16);
                        self.out.push(0x74);
                        self.emit_i32_const(16);
                        self.out.push(0x75);
                    }
                    (false, IntWidth::I8) => {
                        self.emit_i32_const(0xFF);
                        self.out.push(0x71);
                    }
                    (false, IntWidth::I16) => {
                        self.emit_i32_const(0xFFFF);
                        self.out.push(0x71);
                    }
                    _ => {}
                }
                let opc = match (*from == IntWidth::I64, *to == LirFloatKind::F64, *signed) {
                    (false, false, true) => 0xB2,
                    (false, false, false) => 0xB3,
                    (true, false, true) => 0xB4,
                    (true, false, false) => 0xB5,
                    (false, true, true) => 0xB7,
                    (false, true, false) => 0xB8,
                    (true, true, true) => 0xB9,
                    (true, true, false) => 0xBA,
                };
                self.out.push(opc);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::FloatToInt {
                signed,
                from,
                to,
                dst,
                src,
            } => {
                self.emit_get(self.vreg_locals[src]);
                let opc = match (*from == LirFloatKind::F64, *to == IntWidth::I64, *signed) {
                    (false, false, true) => 0xA8,
                    (false, false, false) => 0xA9,
                    (true, false, true) => 0xAA,
                    (true, false, false) => 0xAB,
                    (false, true, true) => 0xAE,
                    (false, true, false) => 0xAF,
                    (true, true, true) => 0xB0,
                    (true, true, false) => 0xB1,
                };
                self.out.push(opc);
                if *to == IntWidth::I8 {
                    self.emit_i32_const(0xFF);
                    self.out.push(0x71);
                } else if *to == IntWidth::I16 {
                    self.emit_i32_const(0xFFFF);
                    self.out.push(0x71);
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::BitCast { dst, src } => {
                self.emit_get(self.vreg_locals[src]);
                let src_vt = wasm_valtype(self.func.vreg(*src).ty, self.is64());
                let dst_vt = wasm_valtype(self.func.vreg(*dst).ty, self.is64());
                match (src_vt, dst_vt) {
                    (VALTYPE_F32, VALTYPE_I32) => self.out.push(0xBC),
                    (VALTYPE_F64, VALTYPE_I64) => self.out.push(0xBD),
                    (VALTYPE_I32, VALTYPE_F32) => self.out.push(0xBE),
                    (VALTYPE_I64, VALTYPE_F64) => self.out.push(0xBF),
                    _ => {}
                }
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::PtrAdd { dst, base, offset } => {
                self.emit_get(self.vreg_locals[base]);
                self.emit_ptr_width_operand(*offset);
                self.emit_ptr_add();
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::PtrAddImm { dst, base, offset } => {
                self.emit_get(self.vreg_locals[base]);
                #[expect(clippy::cast_sign_loss, reason = "two's-complement offset")]
                self.emit_ptr_const(*offset as u64);
                self.emit_ptr_add();
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::Load {
                dst, addr, size, ..
            } => {
                self.emit_addr(*addr);
                self.emit_load_op(self.func.vreg(*dst).ty, *size);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::Store {
                addr, val, size, ..
            } => {
                self.emit_addr(*addr);
                self.emit_get(self.vreg_locals[val]);
                self.emit_store_op(self.func.vreg(*val).ty, *size);
            }
            LirInstKind::MemCopy { dst, src, len, .. }
            | LirInstKind::MemMove { dst, src, len, .. } => {
                // Bulk-memory memory.copy (0xFC 0x0A 0x00 0x00)
                self.emit_get(self.vreg_locals[dst]);
                self.emit_get(self.vreg_locals[src]);
                self.emit_ptr_width_operand(*len);
                self.out.extend_from_slice(&[0xFC, 0x0A, 0x00, 0x00]);
            }
            LirInstKind::MemSet { dst, byte, len, .. } => {
                // Bulk-memory memory.fill (0xFC 0x0B 0x00)
                self.emit_get(self.vreg_locals[dst]);
                self.emit_get(self.vreg_locals[byte]);
                self.emit_ptr_width_operand(*len);
                self.out.extend_from_slice(&[0xFC, 0x0B, 0x00]);
            }
            LirInstKind::DynAlloca { dst, bytes, align } => {
                let sp = u64::from(self.layout.sp_global_idx);
                let eff_align = (*align).max(16);
                let align_mask = !u64::from(eff_align - 1);
                self.out.push(0x23); // global.get $sp
                write_uleb(&mut self.out, sp);
                self.emit_ptr_width_operand(*bytes);
                self.emit_ptr_sub();
                self.emit_ptr_const(align_mask);
                self.out.push(if self.is64() { 0x83 } else { 0x71 }); // align down
                self.out.push(0x22); // local.tee dst
                write_uleb(&mut self.out, u64::from(self.vreg_locals[dst]));
                self.out.push(0x24); // global.set $sp
                write_uleb(&mut self.out, sp);
            }
            LirInstKind::StackSave { dst } => {
                self.out.push(0x23);
                write_uleb(&mut self.out, u64::from(self.layout.sp_global_idx));
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::StackRestore { ptr } => {
                self.emit_get(self.vreg_locals[ptr]);
                self.out.push(0x24);
                write_uleb(&mut self.out, u64::from(self.layout.sp_global_idx));
            }
            LirInstKind::AtomicLoad { dst, ptr, size, .. } => {
                self.emit_get(self.vreg_locals[ptr]);
                self.emit_load_op(self.func.vreg(*dst).ty, *size);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::AtomicStore { ptr, val, size, .. } => {
                self.emit_get(self.vreg_locals[ptr]);
                self.emit_get(self.vreg_locals[val]);
                self.emit_store_op(self.func.vreg(*val).ty, *size);
            }
            LirInstKind::AtomicRmw {
                op,
                dst,
                ptr,
                val,
                size,
                ..
            } => {
                let dty = self.func.vreg(*dst).ty;
                let is64 = self.is_i64_ty(dty);
                // Stage old value in tmp before writing dst so dst == ptr / dst == val is safe.
                let old_tmp = if is64 {
                    self.tmp64_local
                } else {
                    self.tmp32_local
                };
                self.emit_get(self.vreg_locals[ptr]);
                self.emit_load_op(dty, *size);
                self.emit_set(old_tmp);
                self.emit_get(self.vreg_locals[ptr]);
                match op {
                    AtomicRmwOp::Xchg => {
                        self.emit_get(self.vreg_locals[val]);
                    }
                    AtomicRmwOp::Add
                    | AtomicRmwOp::Sub
                    | AtomicRmwOp::And
                    | AtomicRmwOp::Or
                    | AtomicRmwOp::Xor
                    | AtomicRmwOp::Nand => {
                        self.emit_get(old_tmp);
                        self.emit_get(self.vreg_locals[val]);
                        let opc = match (is64, op) {
                            (false, AtomicRmwOp::Add) => 0x6A,
                            (false, AtomicRmwOp::Sub) => 0x6B,
                            (false, AtomicRmwOp::And | AtomicRmwOp::Nand) => 0x71,
                            (false, AtomicRmwOp::Or) => 0x72,
                            (false, AtomicRmwOp::Xor) => 0x73,
                            (true, AtomicRmwOp::Add) => 0x7C,
                            (true, AtomicRmwOp::Sub) => 0x7D,
                            (true, AtomicRmwOp::And | AtomicRmwOp::Nand) => 0x83,
                            (true, AtomicRmwOp::Or) => 0x84,
                            _ => 0x85,
                        };
                        self.out.push(opc);
                        if matches!(op, AtomicRmwOp::Nand) {
                            if is64 {
                                self.emit_i64_const(-1);
                                self.out.push(0x85);
                            } else {
                                self.emit_i32_const(-1);
                                self.out.push(0x73);
                            }
                        }
                    }
                    AtomicRmwOp::SMax
                    | AtomicRmwOp::SMin
                    | AtomicRmwOp::UMax
                    | AtomicRmwOp::UMin => {
                        let signed = matches!(op, AtomicRmwOp::SMax | AtomicRmwOp::SMin);
                        // select(old, val, cmp(old, val))
                        self.emit_get(old_tmp);
                        self.emit_get(self.vreg_locals[val]);
                        for src_local in [old_tmp, self.vreg_locals[val]] {
                            self.emit_get(src_local);
                            if !is64 && matches!(size, MemSize::B1 | MemSize::B2) {
                                if signed {
                                    let sh = if *size == MemSize::B1 { 24 } else { 16 };
                                    self.emit_i32_const(sh);
                                    self.out.push(0x74);
                                    self.emit_i32_const(sh);
                                    self.out.push(0x75);
                                } else {
                                    let m = if *size == MemSize::B1 { 0xFF } else { 0xFFFF };
                                    self.emit_i32_const(m);
                                    self.out.push(0x71);
                                }
                            }
                        }
                        let cmp_opc = match (is64, op) {
                            (false, AtomicRmwOp::SMax) => 0x4A, // i32.gt_s
                            (false, AtomicRmwOp::SMin) => 0x48, // i32.lt_s
                            (false, AtomicRmwOp::UMax) => 0x4B, // i32.gt_u
                            (false, AtomicRmwOp::UMin) => 0x49, // i32.lt_u
                            (true, AtomicRmwOp::SMax) => 0x55,  // i64.gt_s
                            (true, AtomicRmwOp::SMin) => 0x53,  // i64.lt_s
                            (true, AtomicRmwOp::UMax) => 0x56,  // i64.gt_u
                            _ => 0x54,                          // i64.lt_u
                        };
                        self.out.push(cmp_opc);
                        self.out.push(0x1B); // select
                    }
                }
                self.emit_store_op(dty, *size);
                self.emit_get(old_tmp);
                self.emit_set(self.vreg_locals[dst]);
            }
            LirInstKind::AtomicCmpXchg {
                old_dst,
                ok_dst,
                ptr,
                expected,
                desired,
                size,
                ..
            } => {
                let dty = self.func.vreg(*old_dst).ty;
                let (is64, load_ty) = match dty {
                    LirType::F32 => (false, LirType::I32),
                    LirType::F64 => (true, LirType::I64),
                    _ => (self.is_i64_ty(dty), dty),
                };
                let old_tmp = if is64 {
                    self.tmp64_local
                } else {
                    self.tmp32_local
                };
                self.emit_get(self.vreg_locals[ptr]);
                self.emit_load_op(load_ty, *size);
                self.emit_set(old_tmp);
                self.emit_get(old_tmp);
                self.emit_get(self.vreg_locals[expected]);
                match dty {
                    LirType::F32 => self.out.push(0xBC), // i32.reinterpret_f32
                    LirType::F64 => self.out.push(0xBD), // i64.reinterpret_f64
                    _ if !is64 && matches!(size, MemSize::B1 | MemSize::B2) => {
                        let mask = if *size == MemSize::B1 { 0xFF } else { 0xFFFF };
                        self.emit_i32_const(mask);
                        self.out.push(0x71); // i32.and
                    }
                    _ => {}
                }
                self.out.push(if is64 { 0x51 } else { 0x46 });
                self.out.push(0x22); // local.tee tmp_ok_local
                write_uleb(&mut self.out, u64::from(self.tmp_ok_local));
                self.out.push(0x04); // if void
                self.out.push(0x40);
                self.emit_get(self.vreg_locals[ptr]);
                self.emit_get(self.vreg_locals[desired]);
                self.emit_store_op(dty, *size);
                self.out.push(0x0B); // end if
                self.emit_get(old_tmp);
                match dty {
                    LirType::F32 => self.out.push(0xBE), // f32.reinterpret_i32
                    LirType::F64 => self.out.push(0xBF), // f64.reinterpret_i64
                    _ => {}
                }
                self.emit_set(self.vreg_locals[old_dst]);
                self.emit_get(self.tmp_ok_local);
                self.emit_set(self.vreg_locals[ok_dst]);
            }
            LirInstKind::Fence { .. } => {
                self.out.push(0x01); // nop
            }
            LirInstKind::Call {
                callee, args, rets, ..
            } => {
                match callee {
                    LirCallee::Direct(fid) => {
                        self.check_direct_call_args(*fid, args)?;
                        let excess_drops = self.module.func(*fid).returns.len() - rets.len();
                        for a in args {
                            self.emit_get(self.vreg_locals[&a.vreg]);
                        }
                        self.out.push(0x10); // call
                        write_uleb(&mut self.out, u64::from(self.layout.func_indices[fid]));
                        for _ in 0..excess_drops {
                            self.out.push(0x1A); // drop discarded trailing return value
                        }
                    }
                    LirCallee::Indirect(p) => {
                        for a in args {
                            self.emit_get(self.vreg_locals[&a.vreg]);
                        }
                        let params: Vec<u8> = args
                            .iter()
                            .map(|a| wasm_valtype(self.func.vreg(a.vreg).ty, self.is64()))
                            .collect();
                        let results: Vec<u8> = rets
                            .iter()
                            .map(|r| wasm_valtype(self.func.vreg(r.vreg).ty, self.is64()))
                            .collect();
                        let tidx = self.layout.sig_index(&params, &results);
                        self.emit_get(self.vreg_locals[p]);
                        if self.is64() {
                            self.out.push(0xA7);
                        }
                        self.out.push(0x11); // call_indirect type tidx table 0
                        write_uleb(&mut self.out, u64::from(tidx));
                        write_uleb(&mut self.out, 0);
                    }
                }
                for r in rets.iter().rev() {
                    self.emit_set(self.vreg_locals[&r.vreg]);
                }
            }
            LirInstKind::Spill { slot, src } => {
                self.emit_addr(AddrMode::FrameOffset {
                    slot: *slot,
                    offset: 0,
                });
                let vty = self.func.vreg(*src).ty;
                self.emit_get(self.vreg_locals[src]);
                self.emit_store_op(vty, vty.mem_size_for(self.module.target()));
            }
            LirInstKind::Reload { dst, slot } => {
                self.emit_addr(AddrMode::FrameOffset {
                    slot: *slot,
                    offset: 0,
                });
                let vty = self.func.vreg(*dst).ty;
                self.emit_load_op(vty, vty.mem_size_for(self.module.target()));
                self.emit_set(self.vreg_locals[dst]);
            }
        }
        Ok(())
    }

    fn check_direct_call_args(&self, fid: LirFuncId, args: &[crate::inst::CallArg]) -> Result<()> {
        let callee_fn = self.module.func(fid);
        if args.len() != callee_fn.params.len() {
            return Err(Error::Codegen(
                "direct wasm call with extra variadic arguments is unsupported".to_string(),
            ));
        }
        Ok(())
    }

    fn emit_block(&mut self, bid: LirBlockId, depth_to_loop: u32) -> Result<()> {
        let insts = self.func.block(bid).insts.clone();
        for iid in insts {
            let kind = self.func.inst(iid).kind.clone();
            self.emit_inst(&kind)?;
        }
        for term in self.func.block(bid).terminator.clone().as_slice() {
            self.emit_term(term, depth_to_loop)?;
        }
        Ok(())
    }

    #[expect(
        clippy::indexing_slicing,
        clippy::too_many_lines,
        reason = "exhaustively lowers all LIR terminators; all block, vreg, and func ids are pre-indexed in layout/emitter maps"
    )]
    fn emit_term(&mut self, term: &LirTerm, dispatch_depth: u32) -> Result<()> {
        match term {
            LirTerm::Jump(bb) => {
                let target = i32::try_from(self.block_indices[bb]).unwrap_or(0);
                self.emit_i32_const(target);
                self.emit_set(self.pc_local);
                self.out.push(0x0C); // br $loop
                write_uleb(&mut self.out, u64::from(dispatch_depth));
            }
            LirTerm::CondBranch {
                cond,
                then_bb,
                else_bb,
            } => {
                let t = i32::try_from(self.block_indices[then_bb]).unwrap_or(0);
                let e = i32::try_from(self.block_indices[else_bb]).unwrap_or(0);
                self.emit_i32_const(t);
                self.emit_i32_const(e);
                self.emit_get(self.vreg_locals[cond]);
                self.emit_i32_const(0xFF);
                self.out.push(0x71); // i32.and
                self.out.push(0x1B); // select
                self.emit_set(self.pc_local);
                self.out.push(0x0C); // br $loop
                write_uleb(&mut self.out, u64::from(dispatch_depth));
            }
            LirTerm::SwitchTable {
                scrutinee,
                default_bb,
                cases,
            } => {
                let def_idx = i32::try_from(self.block_indices[default_bb]).unwrap_or(0);
                self.emit_i32_const(def_idx);
                self.emit_set(self.pc_local);
                let width = self
                    .func
                    .vreg(*scrutinee)
                    .ty
                    .as_int_width_for(self.module.target())
                    .unwrap_or(IntWidth::I32);
                for &(key, bb) in cases {
                    let bidx = i32::try_from(self.block_indices[&bb]).unwrap_or(0);
                    self.emit_i32_const(bidx);
                    self.emit_get(self.pc_local);
                    self.emit_get(self.vreg_locals[scrutinee]);
                    if width == IntWidth::I64 {
                        self.emit_i64_const(key);
                        self.out.push(0x51); // i64.eq
                    } else {
                        if matches!(width, IntWidth::I8 | IntWidth::I16) {
                            let mask = if width == IntWidth::I8 { 0xFF } else { 0xFFFF };
                            self.emit_i32_const(mask);
                            self.out.push(0x71); // i32.and
                        }
                        #[expect(
                            clippy::cast_possible_truncation,
                            clippy::cast_sign_loss,
                            reason = "32-bit masked switch key"
                        )]
                        let k = width.trunc(key as u64) as i32;
                        self.emit_i32_const(k);
                        self.out.push(0x46); // i32.eq
                    }
                    self.out.push(0x1B); // select
                    self.emit_set(self.pc_local);
                }
                self.out.push(0x0C);
                write_uleb(&mut self.out, u64::from(dispatch_depth));
            }
            LirTerm::Return(rets) => {
                self.emit_epilogue();
                for r in rets {
                    self.emit_get(self.vreg_locals[&r.vreg]);
                }
                self.out.push(0x0F); // return
            }
            LirTerm::TailCall { callee, args } => {
                if let LirCallee::Direct(fid) = callee {
                    self.check_direct_call_args(*fid, args)?;
                }
                self.emit_epilogue();
                for a in args {
                    self.emit_get(self.vreg_locals[&a.vreg]);
                }
                match callee {
                    LirCallee::Direct(fid) => {
                        self.out.push(0x10);
                        write_uleb(&mut self.out, u64::from(self.layout.func_indices[fid]));
                    }
                    LirCallee::Indirect(p) => {
                        let params: Vec<u8> = args
                            .iter()
                            .map(|a| wasm_valtype(self.func.vreg(a.vreg).ty, self.is64()))
                            .collect();
                        let results: Vec<u8> = self
                            .func
                            .returns
                            .iter()
                            .map(|r| wasm_valtype(r.ty, self.is64()))
                            .collect();
                        let tidx = self.layout.sig_index(&params, &results);
                        self.emit_get(self.vreg_locals[p]);
                        if self.is64() {
                            self.out.push(0xA7);
                        }
                        self.out.push(0x11);
                        write_uleb(&mut self.out, u64::from(tidx));
                        write_uleb(&mut self.out, 0);
                    }
                }
                self.out.push(0x0F); // return
            }
            LirTerm::Trap(_) | LirTerm::Unreachable => {
                self.out.push(0x00); // unreachable
            }
        }
        Ok(())
    }

    fn emit_all(mut self) -> Result<CompiledWasmBody> {
        let sp = u64::from(self.layout.sp_global_idx);
        // Prologue: allocate linear-memory stack frame if needed.
        if self.frame_size > 0 {
            self.out.push(0x23); // global.get $sp
            write_uleb(&mut self.out, sp);
            self.emit_ptr_const(u64::from(self.frame_size));
            self.emit_ptr_sub();
            self.out.push(0x22); // local.tee $fp
            write_uleb(&mut self.out, u64::from(self.fp_local));
            self.out.push(0x24); // global.set $sp
            write_uleb(&mut self.out, sp);
        } else {
            self.out.push(0x23);
            write_uleb(&mut self.out, sp);
            self.emit_set(self.fp_local);
        }

        let mut order = Vec::with_capacity(self.func.blocks.len());
        for &entry in self.func.entry.as_slice() {
            order.push(entry);
        }
        for (bid, _) in &self.func.blocks {
            if Some(bid) != self.func.entry {
                order.push(bid);
            }
        }
        for (idx, &bid) in order.iter().enumerate() {
            self.block_indices
                .insert(bid, u32::try_from(idx).unwrap_or(0));
        }

        let needs_dispatch = order.len() > 1
            || order.first().is_some_and(|b| {
                matches!(
                    self.func.block(*b).terminator,
                    Some(
                        LirTerm::Jump(_) | LirTerm::CondBranch { .. } | LirTerm::SwitchTable { .. }
                    )
                )
            });

        if needs_dispatch {
            // Structured dispatcher loop:
            //   local.set $pc = 0
            //   loop $dispatch
            //     block $b_{n-1} { ... block $b_0 { local.get $pc; br_table 0 1 ... n-1 } <bb0> } ...
            //   end
            //   unreachable
            let n = order.len();
            self.emit_i32_const(0);
            self.emit_set(self.pc_local);
            self.out.push(0x03); // loop void
            self.out.push(0x40);
            for _ in 0..n {
                self.out.push(0x02); // block void
                self.out.push(0x40);
            }
            self.emit_get(self.pc_local);
            self.out.push(0x0E); // br_table
            write_uleb(&mut self.out, u64::try_from(n - 1).unwrap_or(0));
            for i in 0..n {
                write_uleb(&mut self.out, u64::try_from(i).unwrap_or(0));
            }
            for (idx, bid) in order.into_iter().enumerate() {
                self.out.push(0x0B); // end block $b_idx -> land here when $pc == idx
                let depth_to_loop = u32::try_from(n - 1 - idx).unwrap_or(0);
                self.emit_block(bid, depth_to_loop)?;
            }
            self.out.push(0x0B); // end loop
            self.out.push(0x00); // unreachable (satisfies non-void Wasm function result typing)
        } else {
            for bid in order {
                self.emit_block(bid, 0)?;
            }
        }

        Ok(CompiledWasmBody {
            extra_locals: self.extra_locals,
            instructions: self.out,
        })
    }
}

fn compile_func_body(
    module: &LirModule,
    func: &LirFunction,
    layout: &WasmModuleLayout,
) -> Result<CompiledWasmBody> {
    let emitter = WasmFnEmitter::new(module, func, layout);
    emitter.emit_all()
}

/// Serializes a [`BinaryFormat::Wasm`] [`ObjectModule`] into standard binary `.wasm` format
/// (`\0asm\x01\0\0\0` header + ordered sections), supporting both `wasm32` and `wasm64` (memory64).
pub(crate) fn write_wasm_binary(obj: &ObjectModule) -> Vec<u8> {
    let mut out = vec![0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    for wasm in obj.wasm().as_slice() {
        for sec in &wasm.sections {
            out.push(sec.id);
            write_uleb(&mut out, u64::try_from(sec.payload.len()).unwrap_or(0));
            out.extend_from_slice(&sec.payload);
        }
    }
    out
}

fn write_uleb(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn write_sleb(out: &mut Vec<u8>, mut val: i64) {
    loop {
        #[expect(clippy::cast_sign_loss, reason = "LEB128 7-bit chunk")]
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        let sign_bit = (byte & 0x40) != 0;
        let done = (val == 0 && !sign_bit) || (val == -1 && sign_bit);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

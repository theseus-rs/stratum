//! Multi-object static & external/runtime linker for LIR modules and relocatable object files
//! (`ELF`, `Mach-O` `MH_OBJECT`, and `PE` COFF `.obj`).
//!
//! Provides two complementary linking layers:
//! - [`link_lir_modules`]: links multiple [`LirModule`]s (any of the 103 targets, including
//!   WebAssembly) by resolving external, weak, common, and module-private internal symbols across
//!   translation units.
//! - [`link_objects_to_executable`] and [`emit_linked_executable_bytes`]: link multiple
//!   relocatable [`ObjectModule`]s (plus optional static runtime objects, explicit external symbol
//!   addresses, and dynamic library imports) into a runnable `ELF`, `Mach-O`, or `PE` executable
//!   preserving merged TLS (`PT_TLS` / `__thread_data`+`__thread_bss` / `.tls`+`.tlsdir`),
//!   `.eh_frame` unwind tables, and `.llvm_stackmaps` stack maps.

use crate::alloc_prelude::*;
use crate::debug::{LirDebugScope, LirDebugVar, LirDebugVarId, LirScopeId};
use crate::emit_asm::{emit_native_object_bytes, emit_object};
use crate::error::{Error, Result};
use crate::frame::FrameSlot;
use crate::inst::{AddrMode, LirCallee, LirDataItem, LirInstKind, LirSymbolRef, LirTerm};
use crate::model::{LirBlock, LirFuncId, LirFunction, LirGlobal, LirGlobalId, LirModule, LirStage};
use crate::target::LirTarget;
use crate::unwind_emit::{StackMapTable, encode_stackmap_table, parse_stackmap};
use alloc::collections::{BTreeMap, BTreeSet};
use stratum_mir::Linkage;
use stratum_oir::{
    Architecture, BinaryFormat, Endianness, Export, Import, ObjectKind, ObjectModule, PtrWidth,
    RelocKind, Section, SectionFlags, SectionId, SectionKind, Segment, SymbolBinding, SymbolEntry,
    SymbolFlags, SymbolId, SymbolKind, TargetSpec, TlsTemplate,
};
use stratum_utils::HashMap;

const ELF_LOAD_BASE: u64 = 0x40_0000;
const ELF_PAGE_SIZE: u64 = 0x1000;
const PE_IMAGE_BASE64: u64 = 0x1_4000_0000;
const PE_IMAGE_BASE32: u64 = 0x0040_0000;
const PE_SECTION_ALIGN: u64 = 0x1000;

/// An external dynamic library symbol import resolved at runtime by the OS loader
/// (`LC_LOAD_DYLIB` on Mach-O, `.idata` IAT on PE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternImport {
    /// Dynamic library path or DLL name (e.g., `"/usr/lib/libSystem.B.dylib"` or `"kernel32.dll"`).
    pub library: String,
    /// Imported symbol name (matched against both exact and target-prefixed symbol names).
    pub symbol: String,
}

/// Configuration controlling [`link_objects_to_executable`] and [`emit_linked_executable_bytes`].
#[derive(Debug, Default)]
pub struct LinkOptions {
    /// Entry function symbol name (e.g., `"main"`; target prefixes such as `_` on Darwin are
    /// matched automatically if omitted).
    pub entry: String,
    /// Explicit runtime virtual addresses for external symbols (e.g., host runtime helpers or
    /// fixed system addresses).
    pub extern_addrs: BTreeMap<String, u64>,
    /// Dynamic library imports to emit into the executable's import table (`LC_LOAD_DYLIB` on
    /// Mach-O, `.idata` IAT on PE) when referenced by input objects.
    pub dynamic_imports: Vec<ExternImport>,
    /// Additional static runtime / support relocatable [`ObjectModule`]s linked alongside the
    /// primary input objects.
    pub runtime_objects: Vec<ObjectModule>,
}

impl LinkOptions {
    /// Creates default link options targeting `entry`.
    #[must_use]
    pub fn with_entry(entry: impl Into<String>) -> Self {
        Self {
            entry: entry.into(),
            extern_addrs: BTreeMap::new(),
            dynamic_imports: Vec::new(),
            runtime_objects: Vec::new(),
        }
    }
}

#[derive(Clone, Copy)]
enum FuncChoice {
    Strong(usize, LirFuncId),
    Weak(usize, LirFuncId),
    Decl(usize, LirFuncId),
}

#[derive(Clone, Copy)]
enum GlobalChoice {
    Strong(usize, LirGlobalId),
    Weak(usize, LirGlobalId),
    Common {
        mod_idx: usize,
        gid: LirGlobalId,
        size: u64,
        align: u32,
    },
    Decl(usize, LirGlobalId),
}

struct GlobalSourceSpec {
    new_gid: LirGlobalId,
    mod_idx: usize,
    old_gid: LirGlobalId,
    common_override: Option<(u64, u32)>,
}

/// Links one or more [`LirModule`]s sharing the same [`LirTarget`] and [`LirStage`] into a single
/// verified [`LirModule`].
///
/// Cross-module symbol resolution follows standard static linker rules:
/// - `Linkage::Internal` symbols stay private to their originating module (deterministically
///   renamed when colliding across modules).
/// - Strong `Linkage::External` definitions override `Linkage::Weak` definitions,
///   `Linkage::Common` tentative definitions, and external declarations.
/// - Duplicate strong `Linkage::External` definitions return [`Error::Codegen`].
/// - `Linkage::Common` globals coalesce by keeping the largest size and alignment.
/// - Still-unresolved external declarations are preserved as deduplicated declarations.
///
/// # Errors
///
/// Returns [`Error::Codegen`] if `modules` is empty, targets or stages disagree, or duplicate
/// strong definitions exist.
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "merges multi-TU LIR symbol tables, functions, globals, and debug metadata with pre-mapped indices"
)]
pub fn link_lir_modules(modules: &[&LirModule]) -> Result<LirModule> {
    let Some(first) = modules.first().copied() else {
        return Err(Error::Codegen(
            "link_lir_modules requires at least one module".to_string(),
        ));
    };
    let target = first.target();
    let stage = first.stage();
    for (idx, m) in modules.iter().enumerate() {
        if m.target() != target {
            return Err(Error::Codegen(format!(
                "module {idx} target {} does not match {}",
                m.target().name(),
                target.name()
            )));
        }
        if m.stage() != stage {
            return Err(Error::Codegen(format!(
                "module {idx} stage {} does not match {}",
                m.stage().name(),
                stage.name()
            )));
        }
    }

    // 1. Resolve global (non-Internal) function & global winners across all modules.
    let mut func_winners: BTreeMap<String, FuncChoice> = BTreeMap::new();
    let mut global_winners: BTreeMap<String, GlobalChoice> = BTreeMap::new();
    let mut all_names: BTreeMap<String, usize> = BTreeMap::new();

    for (mod_idx, m) in modules.iter().enumerate() {
        for (fid, f) in m.funcs() {
            let name = m.resolve(f.name)?.to_string();
            *all_names.entry(name.clone()).or_insert(0) += 1;
            if f.linkage == Linkage::Internal {
                continue;
            }
            let incoming = if f.is_declaration() {
                FuncChoice::Decl(mod_idx, fid)
            } else if f.linkage == Linkage::Weak {
                FuncChoice::Weak(mod_idx, fid)
            } else {
                FuncChoice::Strong(mod_idx, fid)
            };
            match (func_winners.get(&name).copied(), incoming) {
                (None, c) => {
                    func_winners.insert(name, c);
                }
                (Some(FuncChoice::Strong(..)), FuncChoice::Strong(..)) => {
                    return Err(Error::Codegen(format!(
                        "duplicate strong definition of function `@{name}`"
                    )));
                }
                (Some(FuncChoice::Weak(..) | FuncChoice::Decl(..)), FuncChoice::Strong(..))
                | (Some(FuncChoice::Decl(..)), FuncChoice::Weak(..)) => {
                    func_winners.insert(name, incoming);
                }
                _ => {}
            }
        }
        for (gid, g) in m.globals() {
            let name = m.resolve(g.name)?.to_string();
            *all_names.entry(name.clone()).or_insert(0) += 1;
            if g.linkage == Linkage::Internal {
                continue;
            }
            let incoming = if g.is_declaration() {
                GlobalChoice::Decl(mod_idx, gid)
            } else if g.linkage == Linkage::Common {
                GlobalChoice::Common {
                    mod_idx,
                    gid,
                    size: g.size,
                    align: g.align,
                }
            } else if g.linkage == Linkage::Weak {
                GlobalChoice::Weak(mod_idx, gid)
            } else {
                GlobalChoice::Strong(mod_idx, gid)
            };
            match (global_winners.get(&name).copied(), incoming) {
                (None, c) => {
                    global_winners.insert(name, c);
                }
                (Some(GlobalChoice::Strong(..)), GlobalChoice::Strong(..)) => {
                    return Err(Error::Codegen(format!(
                        "duplicate strong definition of global `@{name}`"
                    )));
                }
                (
                    Some(
                        GlobalChoice::Weak(..)
                        | GlobalChoice::Common { .. }
                        | GlobalChoice::Decl(..),
                    ),
                    GlobalChoice::Strong(..),
                )
                | (
                    Some(GlobalChoice::Common { .. } | GlobalChoice::Decl(..)),
                    GlobalChoice::Weak(..),
                )
                | (Some(GlobalChoice::Decl(..)), GlobalChoice::Common { .. }) => {
                    global_winners.insert(name, incoming);
                }
                (
                    Some(GlobalChoice::Common {
                        mod_idx: m0,
                        gid: g0,
                        size: s0,
                        align: a0,
                    }),
                    GlobalChoice::Common {
                        size: s1,
                        align: a1,
                        ..
                    },
                ) => {
                    global_winners.insert(
                        name,
                        GlobalChoice::Common {
                            mod_idx: m0,
                            gid: g0,
                            size: s0.max(s1),
                            align: a0.max(a1),
                        },
                    );
                }
                _ => {}
            }
        }
    }

    // 2. Allocate placeholder slots in `out` for all winning globals and functions plus internal
    //    definitions, producing `(mod_idx, old_id) -> new_id` remapping tables.
    let mut out = LirModule::new(target);
    out.set_stage(stage);

    let mut used_names: BTreeSet<String> = BTreeSet::new();
    let pick_internal_name = |base: &str, mod_idx: usize, used: &mut BTreeSet<String>| -> String {
        if !used.contains(base) && all_names.get(base).copied().unwrap_or(0) <= 1 {
            used.insert(base.to_string());
            return base.to_string();
        }
        let mut candidate = format!("__stratum_local_{mod_idx}_{base}");
        let mut suffix = 0_usize;
        while used.contains(&candidate) || all_names.contains_key(&candidate) {
            suffix += 1;
            candidate = format!("__stratum_local_{mod_idx}_{base}_{suffix}");
        }
        used.insert(candidate.clone());
        candidate
    };

    // Reserve global winner names first so internal mangling never collides with them.
    for name in func_winners.keys().chain(global_winners.keys()) {
        used_names.insert(name.clone());
    }

    let mut func_map: HashMap<(usize, LirFuncId), LirFuncId> = HashMap::default();
    let mut global_map: HashMap<(usize, LirGlobalId), LirGlobalId> = HashMap::default();
    let mut winner_func_ids: BTreeMap<String, LirFuncId> = BTreeMap::new();
    let mut winner_global_ids: BTreeMap<String, LirGlobalId> = BTreeMap::new();

    // Pre-register every global in `out` (with empty items for now; relocs patched in pass 3).
    let mut global_sources: Vec<GlobalSourceSpec> = Vec::new();
    for (name, choice) in &global_winners {
        let (mod_idx, gid, common_override) = match *choice {
            GlobalChoice::Strong(mi, id)
            | GlobalChoice::Weak(mi, id)
            | GlobalChoice::Decl(mi, id) => (mi, id, None),
            GlobalChoice::Common {
                mod_idx,
                gid,
                size,
                align,
            } => (mod_idx, gid, Some((size, align))),
        };
        let src = modules[mod_idx].global(gid);
        let sym = out.intern(name)?;
        let (size, align) = common_override.unwrap_or((src.size, src.align));
        let new_gid = out.add_global(LirGlobal {
            name: sym,
            linkage: src.linkage,
            section: src.section,
            size,
            align,
            items: None,
            span: src.span,
        })?;
        winner_global_ids.insert(name.clone(), new_gid);
        global_sources.push(GlobalSourceSpec {
            new_gid,
            mod_idx,
            old_gid: gid,
            common_override,
        });
    }

    for (mod_idx, m) in modules.iter().enumerate() {
        for (gid, g) in m.globals() {
            let raw = m.resolve(g.name)?;
            if g.linkage == Linkage::Internal {
                let unique = pick_internal_name(raw, mod_idx, &mut used_names);
                let sym = out.intern(&unique)?;
                let new_gid = out.add_global(LirGlobal {
                    name: sym,
                    linkage: Linkage::Internal,
                    section: g.section,
                    size: g.size,
                    align: g.align,
                    items: None,
                    span: g.span,
                })?;
                global_map.insert((mod_idx, gid), new_gid);
                global_sources.push(GlobalSourceSpec {
                    new_gid,
                    mod_idx,
                    old_gid: gid,
                    common_override: None,
                });
            } else {
                global_map.insert((mod_idx, gid), winner_global_ids[raw]);
            }
        }
    }

    // Pre-register every function shell in `out`.
    let mut func_sources: Vec<(LirFuncId, usize, LirFuncId)> = Vec::new();
    for (name, choice) in &func_winners {
        let (mod_idx, fid) = match *choice {
            FuncChoice::Strong(mi, id) | FuncChoice::Weak(mi, id) | FuncChoice::Decl(mi, id) => {
                (mi, id)
            }
        };
        let src = modules[mod_idx].func(fid);
        let sym = out.intern(name)?;
        let mut f = LirFunction::new(sym, src.linkage, src.span);
        f.params.clone_from(&src.params);
        f.returns.clone_from(&src.returns);
        f.variadic = src.variadic;
        let new_fid = out.add_func(f)?;
        winner_func_ids.insert(name.clone(), new_fid);
        func_sources.push((new_fid, mod_idx, fid));
    }

    for (mod_idx, m) in modules.iter().enumerate() {
        for (fid, f) in m.funcs() {
            let raw = m.resolve(f.name)?;
            if f.linkage == Linkage::Internal {
                let unique = pick_internal_name(raw, mod_idx, &mut used_names);
                let sym = out.intern(&unique)?;
                let mut dst_f = LirFunction::new(sym, Linkage::Internal, f.span);
                dst_f.params.clone_from(&f.params);
                dst_f.returns.clone_from(&f.returns);
                dst_f.variadic = f.variadic;
                let new_fid = out.add_func(dst_f)?;
                func_map.insert((mod_idx, fid), new_fid);
                func_sources.push((new_fid, mod_idx, fid));
            } else {
                func_map.insert((mod_idx, fid), winner_func_ids[raw]);
            }
        }
    }

    // 3. Populate global initializers with remapped symbol relocations.
    for GlobalSourceSpec {
        new_gid,
        mod_idx,
        old_gid,
        common_override,
    } in global_sources
    {
        let src = modules[mod_idx].global(old_gid);
        let items = if let Some((size, _)) = common_override {
            Some(vec![LirDataItem::Zero(size)])
        } else {
            src.items.as_ref().map(|list| {
                list.iter()
                    .map(|item| match item {
                        LirDataItem::Bytes(b) => LirDataItem::Bytes(b.clone()),
                        LirDataItem::Zero(n) => LirDataItem::Zero(*n),
                        LirDataItem::Reloc {
                            target: sym_ref,
                            addend,
                            width,
                        } => {
                            let mapped = match *sym_ref {
                                LirSymbolRef::Func(fid) => {
                                    LirSymbolRef::Func(func_map[&(mod_idx, fid)])
                                }
                                LirSymbolRef::Global(gid) => {
                                    LirSymbolRef::Global(global_map[&(mod_idx, gid)])
                                }
                            };
                            LirDataItem::Reloc {
                                target: mapped,
                                addend: *addend,
                                width: *width,
                            }
                        }
                    })
                    .collect()
            })
        };
        out.global_mut(new_gid).items = items;
    }

    // 4. Populate function bodies, frame slots, vregs, instructions, and terminators with remapped
    //    `LirFuncId` and `LirGlobalId` references.
    for (new_fid, mod_idx, old_fid) in func_sources {
        let src_mod = modules[mod_idx];
        let src_f = src_mod.func(old_fid);

        // Pre-intern slot names and block names into `out` before mutably borrowing `out.func_mut`.
        let mut slot_names: Vec<Option<stratum_arena::Symbol>> =
            Vec::with_capacity(src_f.frame.slots.len());
        for (_, slot) in &src_f.frame.slots {
            let mapped = match slot.name {
                Some(sym) => Some(out.intern(src_mod.resolve(sym)?)?),
                None => None,
            };
            slot_names.push(mapped);
        }
        let mut block_names: Vec<Option<stratum_arena::Symbol>> =
            Vec::with_capacity(src_f.blocks.len());
        for (_, bb) in &src_f.blocks {
            let mapped = match bb.name {
                Some(sym) => Some(out.intern(src_mod.resolve(sym)?)?),
                None => None,
            };
            block_names.push(mapped);
        }

        let dst_f = out.func_mut(new_fid);
        dst_f.frame.saved_regs.clone_from(&src_f.frame.saved_regs);
        dst_f.frame.outgoing_arg_size = src_f.frame.outgoing_arg_size;
        dst_f.frame.total_size = src_f.frame.total_size;
        dst_f.frame.has_dynamic_alloca = src_f.frame.has_dynamic_alloca;
        dst_f.frame.has_calls = src_f.frame.has_calls;
        for ((_, slot), name) in src_f.frame.slots.iter().zip(slot_names) {
            let _ = dst_f.frame.add_slot(FrameSlot {
                name,
                size: slot.size,
                align: slot.align,
                fp_offset: slot.fp_offset,
                role: slot.role,
                span: slot.span,
            })?;
        }
        for (_, vreg_data) in &src_f.vregs {
            let _ = dst_f.vregs.alloc(*vreg_data)?;
        }
        for (_, inst_data) in &src_f.insts {
            let mut kind = inst_data.kind.clone();
            remap_inst_symbols(&mut kind, mod_idx, &func_map, &global_map);
            let _ = dst_f.insts.alloc(crate::inst::LirInstData {
                kind,
                span: inst_data.span,
            })?;
        }
        for ((_, bb), name) in src_f.blocks.iter().zip(block_names) {
            let terminator = bb.terminator.clone().map(|mut t| {
                if let LirTerm::TailCall {
                    callee: LirCallee::Direct(fid),
                    ..
                } = &mut t
                {
                    *fid = func_map[&(mod_idx, *fid)];
                }
                t
            });
            let _ = dst_f.blocks.alloc(LirBlock {
                name,
                insts: bb.insts.clone(),
                terminator,
                span: bb.span,
            })?;
        }
        dst_f.entry = src_f.entry;
    }

    // 5. Merge debug scopes, variables, and bindings.
    for (mod_idx, src_mod) in modules.iter().enumerate() {
        let mut scope_map: HashMap<LirScopeId, LirScopeId> = HashMap::default();
        for (sid, scope) in src_mod.debug().scopes() {
            let parent = scope.parent.and_then(|p| scope_map.get(&p).copied());
            let new_sid = out.debug_mut().add_scope(LirDebugScope {
                parent,
                span: scope.span,
            })?;
            scope_map.insert(sid, new_sid);
        }
        let mut var_map: HashMap<LirDebugVarId, LirDebugVarId> = HashMap::default();
        for (vid, var) in src_mod.debug().vars() {
            let vname = out.intern(src_mod.resolve(var.name)?)?;
            let mapped_func = func_map[&(mod_idx, var.func)];
            let mapped_scope = var.scope.and_then(|s| scope_map.get(&s).copied());
            let new_vid = out.debug_mut().add_var(LirDebugVar {
                name: vname,
                func: mapped_func,
                scope: mapped_scope,
                span: var.span,
            })?;
            var_map.insert(vid, new_vid);
        }
        for binding in src_mod.debug().bindings() {
            if let Some(&new_var) = var_map.get(&binding.var) {
                out.debug_mut().bind(new_var, binding.location);
            }
        }
    }

    crate::verify::verify_module(&out)?;
    Ok(out)
}

fn remap_inst_symbols(
    kind: &mut LirInstKind,
    mod_idx: usize,
    func_map: &HashMap<(usize, LirFuncId), LirFuncId>,
    global_map: &HashMap<(usize, LirGlobalId), LirGlobalId>,
) {
    match kind {
        LirInstKind::GlobalAddr { global, .. }
        | LirInstKind::Load {
            addr: AddrMode::GlobalOffset { global, .. },
            ..
        }
        | LirInstKind::Store {
            addr: AddrMode::GlobalOffset { global, .. },
            ..
        } => {
            *global = global_map[&(mod_idx, *global)];
        }
        LirInstKind::FuncAddr { func, .. }
        | LirInstKind::Call {
            callee: LirCallee::Direct(func),
            ..
        } => {
            *func = func_map[&(mod_idx, *func)];
        }
        _ => {}
    }
}

/// Lowers one or more framed [`LirModule`]s to relocatable objects (or links them directly for
/// WebAssembly) and produces a linked executable binary using `options`.
///
/// # Errors
///
/// Returns an error if `modules` is empty, targets disagree, a module is not framed, or linking
/// fails.
pub fn emit_linked_executable_bytes(
    modules: &[&LirModule],
    options: &LinkOptions,
) -> Result<Vec<u8>> {
    let Some(first) = modules.first().copied() else {
        return Err(Error::Codegen(
            "emit_linked_executable_bytes requires at least one module".to_string(),
        ));
    };
    let target = first.target();
    for m in modules {
        if m.target() != target {
            return Err(Error::Codegen(format!(
                "cannot link modules with different targets ({} vs {})",
                target.name(),
                m.target().name()
            )));
        }
        if m.stage() != LirStage::Framed {
            return Err(Error::Codegen(format!(
                "linked executable emission requires framed LIR, found stage {}",
                m.stage().name()
            )));
        }
    }
    if matches!(target, LirTarget::Wasm32 | LirTarget::Wasm64) {
        let merged = link_lir_modules(modules)?;
        if merged.find_func(&options.entry).is_none() {
            return Err(Error::Codegen(format!(
                "entry function `@{}` not found",
                options.entry
            )));
        }
        return emit_native_object_bytes(&merged);
    }
    let fmt = target.default_format();
    let mut objs = Vec::with_capacity(modules.len());
    for m in modules {
        objs.push(emit_object(m, fmt)?);
    }
    let refs: Vec<&ObjectModule> = objs.iter().collect();
    link_objects_to_executable(&refs, options)
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum OutBucket {
    Text,
    RoData,
    EhFrame,
    StackMap,
    Data,
    Bss,
    TData,
    TBss,
}

#[derive(Clone, Copy)]
enum SymBindingDef {
    Section {
        obj_idx: usize,
        sec_id: SectionId,
        offset: u64,
        is_weak: bool,
    },
    Common {
        size: u64,
        align: u64,
        bss_off: u64,
    },
    Absolute {
        value: u64,
        is_weak: bool,
    },
}

/// Links relocatable [`ObjectModule`]s into an executable binary.
///
/// Merges `ELF` `ET_REL`, `Mach-O` `MH_OBJECT`, or `PE` COFF `.obj` inputs together with any
/// [`LinkOptions::runtime_objects`], [`LinkOptions::extern_addrs`], and
/// [`LinkOptions::dynamic_imports`].
///
/// Supported output formats & architectures:
/// - **ELF** (`x86_64`, `aarch64` little-endian): freestanding static ELF executable with `PT_LOAD`,
///   optional `PT_TLS` + TLS startup setup, merged `.eh_frame` and `.llvm_stackmaps`.
/// - **Mach-O** (`aarch64`, `x86_64` little-endian): ad-hoc signed Mach-O executable with
///   `__TEXT`, optional `__DATA` (`__data`/`__bss`/`__thread_data`/`__thread_bss`), merged
///   `__eh_frame` and `__llvm_stackmaps`, PIE self-relocation, and optional `LC_LOAD_DYLIB`
///   dynamic imports.
/// - **PE** (`x86_64`, `aarch64`, `x86` little-endian): PE32/PE32+ executable with `.text`,
///   `.rdata`, `.data`, `.bss`, optional `.tls`/`.tls$z` + `.tlsdir` (`IMAGE_DIRECTORY_ENTRY_TLS`),
///   merged unwind/stackmap sections, and optional `.idata` dynamic DLL imports with IAT call
///   thunks.
///
/// # Errors
///
/// Returns an error if inputs are empty, non-relocatable, have mismatched formats/targets,
/// contain duplicate strong symbols, have unresolved external symbols, or use unsupported
/// relocation kinds.
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "performs multi-object section merging, symbol resolution, relocation patching, and executable emission across ELF, Mach-O, and PE"
)]
pub fn link_objects_to_executable(
    objects: &[&ObjectModule],
    options: &LinkOptions,
) -> Result<Vec<u8>> {
    let mut all_objs: Vec<&ObjectModule> =
        Vec::with_capacity(objects.len() + options.runtime_objects.len());
    all_objs.extend_from_slice(objects);
    for rt in &options.runtime_objects {
        all_objs.push(rt);
    }
    let Some(first) = all_objs.first().copied() else {
        return Err(Error::Codegen(
            "link_objects_to_executable requires at least one object".to_string(),
        ));
    };
    let format = first.format();
    let target = first.target();
    if target.endian != Endianness::Little {
        return Err(Error::Unsupported(
            "object linker supports little-endian targets only",
        ));
    }
    for (idx, obj) in all_objs.iter().enumerate() {
        if obj.kind() != ObjectKind::Relocatable {
            return Err(Error::Codegen(format!(
                "input object {idx} is {:?}, expected Relocatable",
                obj.kind()
            )));
        }
        if obj.format() != format || obj.target() != target {
            return Err(Error::Codegen(format!(
                "input object {idx} format/target ({:?}/{:?}) does not match ({format:?}/{target:?})",
                obj.format(),
                obj.target()
            )));
        }
    }
    validate_linker_target(format, target)?;

    let ptr_bytes = if target.ptr_width == PtrWidth::W64 {
        8_u64
    } else {
        4_u64
    };
    let sym_prefix = if format == BinaryFormat::MachO
        || (format == BinaryFormat::Pe && target.arch == Architecture::X86)
    {
        "_"
    } else {
        ""
    };

    // 1. Resolve global symbol definitions (Strong / Weak / Common / Absolute) across all objects.
    let mut globals: BTreeMap<String, SymBindingDef> = BTreeMap::new();
    for (obj_idx, obj) in all_objs.iter().enumerate() {
        for (_, sym) in obj.symbols() {
            if sym.binding == SymbolBinding::Local {
                continue;
            }
            let name = obj.resolve(sym.name)?.to_string();
            if name.is_empty() || sym.flags.undefined {
                continue;
            }
            if sym.flags.common {
                let csize = if format == BinaryFormat::MachO {
                    sym.value.max(1)
                } else {
                    sym.size.max(1)
                };
                let calign = if format == BinaryFormat::Elf {
                    sym.value.max(1).next_power_of_two().min(4096)
                } else {
                    16
                };
                match globals.get_mut(&name) {
                    None => {
                        globals.insert(
                            name,
                            SymBindingDef::Common {
                                size: csize,
                                align: calign,
                                bss_off: 0,
                            },
                        );
                    }
                    Some(SymBindingDef::Common { size, align, .. }) => {
                        *size = (*size).max(csize);
                        *align = (*align).max(calign);
                    }
                    Some(SymBindingDef::Section { .. } | SymBindingDef::Absolute { .. }) => {}
                }
                continue;
            }
            let is_weak = sym.binding == SymbolBinding::Weak;
            let incoming = if let Some(sec_id) = sym.section {
                let sec = obj.section(sec_id);
                SymBindingDef::Section {
                    obj_idx,
                    sec_id,
                    offset: sym.value.saturating_sub(sec.address),
                    is_weak,
                }
            } else {
                SymBindingDef::Absolute {
                    value: sym.value,
                    is_weak,
                }
            };
            match globals.get(&name).copied() {
                None => {
                    globals.insert(name, incoming);
                }
                Some(
                    SymBindingDef::Section { is_weak: false, .. }
                    | SymBindingDef::Absolute { is_weak: false, .. },
                ) if !is_weak => {
                    return Err(Error::Codegen(format!(
                        "duplicate strong symbol definition `{name}`"
                    )));
                }
                Some(
                    SymBindingDef::Section { is_weak: true, .. }
                    | SymBindingDef::Absolute { is_weak: true, .. }
                    | SymBindingDef::Common { .. },
                ) if !is_weak => {
                    globals.insert(name, incoming);
                }
                Some(SymBindingDef::Common { .. }) if is_weak => {
                    globals.insert(name, incoming);
                }
                _ => {}
            }
        }
    }

    // 2. Discover which referenced undefined symbols bind to `extern_addrs` or `dynamic_imports`.
    let mut active_dyn_imports: Vec<(String, String)> = Vec::new(); // (library, resolved_sym_name)
    let mut dyn_import_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut resolved_extern_addrs: BTreeMap<String, u64> = BTreeMap::new();

    for obj in &all_objs {
        for (_, reloc) in obj.relocations() {
            let sym = obj.symbol(reloc.symbol);
            if sym.binding == SymbolBinding::Local {
                continue;
            }
            let name = obj.resolve(sym.name)?.to_string();
            if globals.contains_key(&name)
                || resolved_extern_addrs.contains_key(&name)
                || dyn_import_index.contains_key(&name)
            {
                continue;
            }
            if let Some(addr) = lookup_extern_addr(&options.extern_addrs, &name, sym_prefix) {
                resolved_extern_addrs.insert(name, addr);
                continue;
            }
            if let Some(imp) = lookup_dynamic_import(&options.dynamic_imports, &name, sym_prefix) {
                if format == BinaryFormat::Elf {
                    return Err(Error::Unsupported(
                        "ELF static linker does not emit PT_DYNAMIC; provide runtime_objects or extern_addrs",
                    ));
                }
                let idx = active_dyn_imports.len();
                active_dyn_imports.push((imp.library.clone(), name.clone()));
                dyn_import_index.insert(name, idx);
                continue;
            }
            return Err(Error::Codegen(format!(
                "unresolved external symbol `{name}`"
            )));
        }
    }

    // Verify entry symbol exists.
    let entry_key = if globals.contains_key(&options.entry)
        || resolved_extern_addrs.contains_key(&options.entry)
    {
        options.entry.clone()
    } else if !sym_prefix.is_empty() {
        let prefixed = format!("{sym_prefix}{}", options.entry);
        if globals.contains_key(&prefixed) || resolved_extern_addrs.contains_key(&prefixed) {
            prefixed
        } else {
            return Err(Error::Codegen(format!(
                "entry symbol `{}` not found in linked objects",
                options.entry
            )));
        }
    } else {
        return Err(Error::Codegen(format!(
            "entry symbol `{}` not found in linked objects",
            options.entry
        )));
    };

    // 3. Classify every input section into output buckets and lay out bucket-relative offsets.
    let mut bucket_len: HashMap<OutBucket, u64> = HashMap::default();
    let mut bucket_align: HashMap<OutBucket, u64> = HashMap::default();
    let mut sec_placements: HashMap<(usize, SectionId), (OutBucket, u64)> = HashMap::default();
    let mut eh_inputs: Vec<(usize, SectionId, usize, u64)> = Vec::new();
    let mut stk_inputs: Vec<(usize, SectionId)> = Vec::new();

    // Count Mach-O AArch64 64-bit data/tdata relocations up front to size the PIE trampoline.
    let mut macho_a64_data_reloc_count = 0_usize;
    let mut has_tls = false;
    for (obj_idx, obj) in all_objs.iter().enumerate() {
        for (sec_id, sec) in obj.sections() {
            let sname = obj.resolve(sec.name)?;
            if let Some(bucket) = classify_section(sname, sec) {
                if matches!(bucket, OutBucket::TData | OutBucket::TBss) {
                    has_tls = true;
                }
                if format == BinaryFormat::MachO
                    && target.arch == Architecture::Aarch64
                    && matches!(bucket, OutBucket::Data | OutBucket::TData)
                {
                    for (_, r) in obj.relocations() {
                        if r.section == sec_id && r.kind == RelocKind::Absolute64 {
                            macho_a64_data_reloc_count += 1;
                        }
                    }
                }
                let _ = obj_idx;
            }
        }
    }

    let trampoline_len: u64 = match (format, target.arch) {
        (BinaryFormat::MachO, Architecture::Aarch64) if macho_a64_data_reloc_count > 0 => {
            4 * (9 + 5 * u64::try_from(macho_a64_data_reloc_count).unwrap_or(0))
        }
        (BinaryFormat::Elf, Architecture::Aarch64) if has_tls => 32,
        (BinaryFormat::MachO | BinaryFormat::Elf, Architecture::Aarch64) => 12,
        (BinaryFormat::Elf, Architecture::X86_64) if has_tls => 39,
        (BinaryFormat::MachO | BinaryFormat::Elf | BinaryFormat::Pe, Architecture::X86_64) => 14,
        (BinaryFormat::Pe, Architecture::Aarch64) => 16,
        (BinaryFormat::Pe, Architecture::X86) => 6,
        _ => {
            return Err(Error::Unsupported(
                "unsupported format/architecture combination for trampoline emission",
            ));
        }
    };
    bucket_len.insert(OutBucket::Text, trampoline_len);
    bucket_align.insert(OutBucket::Text, 16);

    for (obj_idx, obj) in all_objs.iter().enumerate() {
        for (sec_id, sec) in obj.sections() {
            let sname = obj.resolve(sec.name)?;
            let Some(bucket) = classify_section(sname, sec) else {
                continue;
            };
            if bucket == OutBucket::StackMap {
                stk_inputs.push((obj_idx, sec_id));
                continue;
            }
            if bucket == OutBucket::EhFrame {
                let effective_len = strip_eh_frame_terminator(&sec.data);
                if effective_len == 0 {
                    continue;
                }
                let cur = bucket_len.entry(OutBucket::EhFrame).or_insert(0);
                let rem = *cur % ptr_bytes;
                if rem != 0 {
                    *cur += ptr_bytes - rem;
                }
                let off = *cur;
                eh_inputs.push((obj_idx, sec_id, effective_len, off));
                sec_placements.insert((obj_idx, sec_id), (OutBucket::EhFrame, off));
                *cur += u64::try_from(effective_len).unwrap_or(0);
                bucket_align
                    .entry(OutBucket::EhFrame)
                    .and_modify(|a| *a = (*a).max(ptr_bytes))
                    .or_insert(ptr_bytes);
                continue;
            }
            let align = sec.align.max(1).next_power_of_two().min(4096);
            let min_align = if bucket == OutBucket::Text { 16 } else { 1 };
            let eff_align = align.max(min_align);
            let cur = bucket_len.entry(bucket).or_insert(0);
            let rem = *cur % eff_align;
            if rem != 0 {
                *cur += eff_align - rem;
            }
            let off = *cur;
            sec_placements.insert((obj_idx, sec_id), (bucket, off));
            *cur += sec.vm_size();
            bucket_align
                .entry(bucket)
                .and_modify(|a| *a = (*a).max(eff_align))
                .or_insert(eff_align);
        }
    }

    // Reserve space for Common symbols inside `Bss`.
    for def in globals.values_mut() {
        if let SymBindingDef::Common {
            size,
            align,
            bss_off,
        } = def
        {
            let cur = bucket_len.entry(OutBucket::Bss).or_insert(0);
            let a = (*align).max(1);
            let rem = *cur % a;
            if rem != 0 {
                *cur += a - rem;
            }
            *bss_off = *cur;
            *cur += *size;
            bucket_align
                .entry(OutBucket::Bss)
                .and_modify(|cur_a| *cur_a = (*cur_a).max(a))
                .or_insert(a);
        }
    }

    // Append final `.eh_frame` zero terminator (padded to `ptr_bytes`) when present.
    if let Some(eh_cur) = bucket_len.get_mut(&OutBucket::EhFrame)
        && *eh_cur > 0
    {
        *eh_cur += 4;
        let rem = *eh_cur % ptr_bytes;
        if rem != 0 {
            *eh_cur += ptr_bytes - rem;
        }
    }

    // Reserve dynamic import stubs at the end of `Text`.
    let stub_size: u64 = match (format, target.arch) {
        (BinaryFormat::Pe, Architecture::X86_64 | Architecture::X86) => 6,
        (BinaryFormat::Pe, Architecture::Aarch64) => 12,
        (BinaryFormat::MachO, Architecture::Aarch64 | Architecture::X86_64) => 16,
        _ => 0,
    };
    let mut dyn_stub_offs: Vec<u64> = Vec::with_capacity(active_dyn_imports.len());
    if !active_dyn_imports.is_empty() {
        let cur = bucket_len.entry(OutBucket::Text).or_insert(0);
        let rem = *cur % 16;
        if rem != 0 {
            *cur += 16 - rem;
        }
        for _ in &active_dyn_imports {
            dyn_stub_offs.push(*cur);
            *cur += stub_size;
        }
    }

    // Compute exact merged StackMap byte size by dry-running the merge with placeholder 0 addrs.
    let probe_stackmap_bytes = if stk_inputs.is_empty() {
        None
    } else {
        Some(merge_stackmaps(&all_objs, &stk_inputs, &|_, _| Ok(0))?)
    };
    if let Some(b) = &probe_stackmap_bytes {
        bucket_len.insert(OutBucket::StackMap, u64::try_from(b.len()).unwrap_or(0));
        bucket_align.insert(OutBucket::StackMap, 8);
    }

    let text_len = bucket_len.get(&OutBucket::Text).copied().unwrap_or(0);
    let rodata_len = bucket_len.get(&OutBucket::RoData).copied().unwrap_or(0);
    let eh_len = bucket_len.get(&OutBucket::EhFrame).copied().unwrap_or(0);
    let stk_len = bucket_len.get(&OutBucket::StackMap).copied().unwrap_or(0);
    let data_len = bucket_len.get(&OutBucket::Data).copied().unwrap_or(0);
    let bss_len = bucket_len.get(&OutBucket::Bss).copied().unwrap_or(0);
    let tdata_len = bucket_len.get(&OutBucket::TData).copied().unwrap_or(0);
    let tbss_len = bucket_len.get(&OutBucket::TBss).copied().unwrap_or(0);
    let tdata_align = bucket_align.get(&OutBucket::TData).copied().unwrap_or(1);
    let tbss_align = bucket_align.get(&OutBucket::TBss).copied().unwrap_or(1);
    let tls_align = tdata_align.max(tbss_align).max(16);
    let tbss_rel_off = if tbss_len > 0 {
        stratum_mir::align_up(tdata_len, tbss_align)
    } else {
        tdata_len
    };
    let tls_memsz = if has_tls {
        stratum_mir::align_up(tbss_rel_off + tbss_len, tls_align)
    } else {
        0
    };

    // 4. Determine final virtual addresses of every non-empty output bucket (plus TCB & PE IAT).
    let mut bucket_bases: HashMap<OutBucket, u64> = HashMap::default();
    let mut tcb_vaddr = 0_u64;
    let mut pe_iat_vaddrs: Vec<u64> = Vec::new();
    let mut pe_sec_rvas: HashMap<OutBucket, u64> = HashMap::default();

    match format {
        BinaryFormat::Elf => {
            let page = ELF_PAGE_SIZE;
            let mut cursor = ELF_LOAD_BASE + page;
            bucket_bases.insert(OutBucket::Text, cursor);
            cursor += stratum_mir::align_up(text_len.max(1), page);

            let has_ro = rodata_len > 0 || eh_len > 0 || stk_len > 0;
            if has_ro {
                let mut ro_cur = cursor;
                if rodata_len > 0 {
                    bucket_bases.insert(OutBucket::RoData, ro_cur);
                    ro_cur += rodata_len;
                }
                if eh_len > 0 {
                    ro_cur = stratum_mir::align_up(ro_cur, ptr_bytes);
                    bucket_bases.insert(OutBucket::EhFrame, ro_cur);
                    ro_cur += eh_len;
                }
                if stk_len > 0 {
                    ro_cur = stratum_mir::align_up(ro_cur, 8);
                    bucket_bases.insert(OutBucket::StackMap, ro_cur);
                    ro_cur += stk_len;
                }
                cursor += stratum_mir::align_up((ro_cur - cursor).max(1), page);
            }

            if data_len > 0 || bss_len > 0 {
                let mut rw_cur = cursor;
                if data_len > 0 {
                    bucket_bases.insert(OutBucket::Data, rw_cur);
                    rw_cur += data_len;
                }
                if bss_len > 0 {
                    let b_align = bucket_align.get(&OutBucket::Bss).copied().unwrap_or(8);
                    rw_cur = stratum_mir::align_up(rw_cur, b_align);
                    bucket_bases.insert(OutBucket::Bss, rw_cur);
                    rw_cur += bss_len;
                }
                cursor += stratum_mir::align_up((rw_cur - cursor).max(1), page);
            }

            if has_tls {
                let tls_base = cursor;
                bucket_bases.insert(OutBucket::TData, tls_base);
                bucket_bases.insert(OutBucket::TBss, tls_base + tbss_rel_off);
                tcb_vaddr = if target.arch == Architecture::X86_64 {
                    tls_base + tls_memsz
                } else {
                    tls_base.wrapping_sub(16)
                };
            }
        }
        BinaryFormat::MachO => {
            // Probe exact canonical section virtual addresses from `stratum_macho`.
            let probe_obj = build_macho_linked_exec(
                target,
                vec![0_u8; usize::try_from(text_len).unwrap_or(0)],
                (rodata_len > 0).then(|| vec![0_u8; usize::try_from(rodata_len).unwrap_or(0)]),
                (eh_len > 0).then(|| vec![0_u8; usize::try_from(eh_len).unwrap_or(0)]),
                (stk_len > 0).then(|| vec![0_u8; usize::try_from(stk_len).unwrap_or(0)]),
                (data_len > 0).then(|| vec![0_u8; usize::try_from(data_len).unwrap_or(0)]),
                bss_len,
                (tdata_len > 0).then(|| vec![0_u8; usize::try_from(tdata_len).unwrap_or(0)]),
                tbss_len,
                tls_align,
                &active_dyn_imports,
                0,
                &[],
            )?;
            let raw = stratum_macho::write(&probe_obj)?;
            let parsed = stratum_macho::read(&raw)?;
            for (_, sec) in parsed.sections() {
                let sname = parsed.resolve(sec.name)?;
                match sname {
                    "__text" => {
                        bucket_bases.insert(OutBucket::Text, sec.address);
                    }
                    "__const" => {
                        bucket_bases.insert(OutBucket::RoData, sec.address);
                    }
                    "__eh_frame" => {
                        bucket_bases.insert(OutBucket::EhFrame, sec.address);
                    }
                    "__llvm_stackmaps" => {
                        bucket_bases.insert(OutBucket::StackMap, sec.address);
                    }
                    "__data" => {
                        bucket_bases.insert(OutBucket::Data, sec.address);
                    }
                    "__bss" => {
                        bucket_bases.insert(OutBucket::Bss, sec.address);
                    }
                    "__thread_data" => {
                        bucket_bases.insert(OutBucket::TData, sec.address);
                    }
                    "__thread_bss" => {
                        bucket_bases.insert(OutBucket::TBss, sec.address);
                    }
                    _ => {}
                }
            }
        }
        BinaryFormat::Pe => {
            let image_base = if target.ptr_width == PtrWidth::W64 {
                PE_IMAGE_BASE64
            } else {
                PE_IMAGE_BASE32
            };
            let mut rva = PE_SECTION_ALIGN;
            let place = |bucket: OutBucket,
                         len: u64,
                         rva: &mut u64,
                         rvas: &mut HashMap<OutBucket, u64>,
                         bases: &mut HashMap<OutBucket, u64>| {
                if len == 0 {
                    return;
                }
                rvas.insert(bucket, *rva);
                bases.insert(bucket, image_base + *rva);
                *rva += stratum_mir::align_up(len, PE_SECTION_ALIGN);
            };
            place(
                OutBucket::Text,
                text_len,
                &mut rva,
                &mut pe_sec_rvas,
                &mut bucket_bases,
            );
            place(
                OutBucket::RoData,
                rodata_len,
                &mut rva,
                &mut pe_sec_rvas,
                &mut bucket_bases,
            );
            place(
                OutBucket::EhFrame,
                eh_len,
                &mut rva,
                &mut pe_sec_rvas,
                &mut bucket_bases,
            );
            place(
                OutBucket::StackMap,
                stk_len,
                &mut rva,
                &mut pe_sec_rvas,
                &mut bucket_bases,
            );
            place(
                OutBucket::Data,
                data_len,
                &mut rva,
                &mut pe_sec_rvas,
                &mut bucket_bases,
            );
            place(
                OutBucket::Bss,
                bss_len,
                &mut rva,
                &mut pe_sec_rvas,
                &mut bucket_bases,
            );
            place(
                OutBucket::TData,
                tdata_len,
                &mut rva,
                &mut pe_sec_rvas,
                &mut bucket_bases,
            );
            place(
                OutBucket::TBss,
                tbss_len,
                &mut rva,
                &mut pe_sec_rvas,
                &mut bucket_bases,
            );

            // Compute exact `.idata` IAT slot VAs matching `stratum_pe::write::build_import_section`.
            if !active_dyn_imports.is_empty() {
                let idata_rva = rva;
                let thunk_w = if target.ptr_width == PtrWidth::W64 {
                    8_u64
                } else {
                    4_u64
                };
                let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
                for (imp_idx, (lib, _)) in active_dyn_imports.iter().enumerate() {
                    if let Some((_, list)) = groups.iter_mut().find(|(l, _)| l == lib) {
                        list.push(imp_idx);
                    } else {
                        groups.push((lib.clone(), vec![imp_idx]));
                    }
                }
                let mut idata_cur = u64::try_from(groups.len() + 1).unwrap_or(0) * 20;
                pe_iat_vaddrs.resize(active_dyn_imports.len(), 0);
                for (_, list) in &groups {
                    let entries_bytes = u64::try_from(list.len() + 1).unwrap_or(0) * thunk_w;
                    let lookup_end = idata_cur + entries_bytes;
                    let iat_start = lookup_end;
                    for (slot, &imp_idx) in list.iter().enumerate() {
                        pe_iat_vaddrs[imp_idx] = image_base
                            + idata_rva
                            + iat_start
                            + u64::try_from(slot).unwrap_or(0) * thunk_w;
                    }
                    idata_cur = iat_start + entries_bytes;
                }
            }
        }
        BinaryFormat::Wasm => {
            return Err(Error::Unsupported(
                "use emit_linked_executable_bytes or link_lir_modules for WebAssembly",
            ));
        }
    }

    let text_base = bucket_bases[&OutBucket::Text];

    // Helper resolving any `(obj_idx, sym_id)` to its final runtime virtual address.
    let resolve_global_name = |name: &str| -> Result<u64> {
        if let Some(def) = globals.get(name) {
            return match *def {
                SymBindingDef::Section {
                    obj_idx,
                    sec_id,
                    offset,
                    ..
                } => {
                    let (bucket, sec_off) = sec_placements[&(obj_idx, sec_id)];
                    Ok(bucket_bases[&bucket] + sec_off + offset)
                }
                SymBindingDef::Common { bss_off, .. } => {
                    Ok(bucket_bases[&OutBucket::Bss] + bss_off)
                }
                SymBindingDef::Absolute { value, .. } => Ok(value),
            };
        }
        if let Some(&addr) = resolved_extern_addrs.get(name) {
            return Ok(addr);
        }
        if let Some(&imp_idx) = dyn_import_index.get(name) {
            return Ok(text_base + dyn_stub_offs[imp_idx]);
        }
        Err(Error::Codegen(format!(
            "unresolved external symbol `{name}`"
        )))
    };

    let resolve_sym_vaddr = |obj_idx: usize, sym_id: SymbolId| -> Result<u64> {
        let obj = all_objs[obj_idx];
        let sym = obj.symbol(sym_id);
        if sym.binding == SymbolBinding::Local {
            if let Some(sec_id) = sym.section {
                let sec = obj.section(sec_id);
                let (bucket, sec_off) = sec_placements[&(obj_idx, sec_id)];
                return Ok(bucket_bases[&bucket] + sec_off + sym.value.saturating_sub(sec.address));
            }
            return Ok(sym.value);
        }
        let name = obj.resolve(sym.name)?;
        resolve_global_name(name)
    };

    let entry_vaddr = resolve_global_name(&entry_key)?;

    // 5. Materialize merged section byte buffers (Text, RoData, EhFrame, Data, TData).
    let mut bucket_bytes: HashMap<OutBucket, Vec<u8>> = HashMap::default();
    for (&b, &len) in &bucket_len {
        if !matches!(b, OutBucket::Bss | OutBucket::TBss | OutBucket::StackMap) && len > 0 {
            bucket_bytes.insert(b, vec![0_u8; usize::try_from(len).unwrap_or(0)]);
        }
    }

    for (&(obj_idx, sec_id), &(bucket, off)) in &sec_placements {
        if matches!(
            bucket,
            OutBucket::Bss | OutBucket::TBss | OutBucket::EhFrame | OutBucket::StackMap
        ) {
            continue;
        }
        let sec = all_objs[obj_idx].section(sec_id);
        let Some(dst) = bucket_bytes.get_mut(&bucket) else {
            continue;
        };
        let start = usize::try_from(off).unwrap_or(0);
        dst[start..start + sec.data.len()].copy_from_slice(&sec.data);
    }
    for &(obj_idx, sec_id, eff_len, off) in &eh_inputs {
        let sec = all_objs[obj_idx].section(sec_id);
        let Some(dst) = bucket_bytes.get_mut(&OutBucket::EhFrame) else {
            continue;
        };
        let start = usize::try_from(off).unwrap_or(0);
        dst[start..start + eff_len].copy_from_slice(&sec.data[..eff_len]);
    }

    // 6. Patch all cross-object and intra-object relocations across all merged sections.
    let mut macho_a64_pie_reloc_vaddrs: Vec<u64> = Vec::new();
    for (obj_idx, obj) in all_objs.iter().enumerate() {
        for (rid, reloc) in obj.relocations() {
            let Some(&(bucket, sec_off)) = sec_placements.get(&(obj_idx, reloc.section)) else {
                continue;
            };
            if matches!(
                bucket,
                OutBucket::Bss | OutBucket::TBss | OutBucket::StackMap
            ) {
                continue;
            }
            let sym_vaddr = resolve_sym_vaddr(obj_idx, reloc.symbol)?;
            let Some(buf) = bucket_bytes.get_mut(&bucket) else {
                continue;
            };
            let patch_off = usize::try_from(sec_off + reloc.offset).unwrap_or(0);
            let patch_vaddr = bucket_bases[&bucket] + sec_off + reloc.offset;
            let implicit = obj.relocation_explicit_addend(rid) == Some(false);
            if format == BinaryFormat::MachO
                && target.arch == Architecture::Aarch64
                && matches!(bucket, OutBucket::Data | OutBucket::TData)
                && reloc.kind == RelocKind::Absolute64
            {
                macho_a64_pie_reloc_vaddrs.push(patch_vaddr);
            }
            patch_linked_reloc(
                format,
                target,
                buf,
                patch_off,
                patch_vaddr,
                sym_vaddr,
                tcb_vaddr,
                reloc.kind,
                reloc.addend,
                implicit,
            )?;
        }
    }

    // 7. Emit startup trampoline at offset 0 of `Text` and dynamic import stubs at the end.
    if let Some(text) = bucket_bytes.get_mut(&OutBucket::Text) {
        let mut tramp = Vec::with_capacity(usize::try_from(trampoline_len).unwrap_or(0));
        write_startup_trampoline(
            format,
            target.arch,
            text_base,
            entry_vaddr,
            has_tls,
            tcb_vaddr,
            &macho_a64_pie_reloc_vaddrs,
            &mut tramp,
        );
        text[..tramp.len()].copy_from_slice(&tramp);

        for (imp_idx, &stub_off) in dyn_stub_offs.iter().enumerate() {
            let stub_pos = usize::try_from(stub_off).unwrap_or(0);
            let stub_vaddr = text_base + stub_off;
            match (format, target.arch) {
                (BinaryFormat::Pe, Architecture::X86_64) => {
                    // jmp qword ptr [rip + disp32]
                    let iat_va = pe_iat_vaddrs[imp_idx];
                    let disp = iat_va.wrapping_sub(stub_vaddr + 6) as u32;
                    text[stub_pos..stub_pos + 2].copy_from_slice(&[0xFF, 0x25]);
                    text[stub_pos + 2..stub_pos + 6].copy_from_slice(&disp.to_le_bytes());
                }
                (BinaryFormat::Pe, Architecture::X86) => {
                    // jmp dword ptr [iat_va]
                    let iat_va = pe_iat_vaddrs[imp_idx] as u32;
                    text[stub_pos..stub_pos + 2].copy_from_slice(&[0xFF, 0x25]);
                    text[stub_pos + 2..stub_pos + 6].copy_from_slice(&iat_va.to_le_bytes());
                }
                (BinaryFormat::Pe, Architecture::Aarch64) => {
                    // adrp x16, iat_va; ldr x16, [x16, #lo12]; br x16
                    let iat_va = pe_iat_vaddrs[imp_idx];
                    let page_delta = ((iat_va & !0xfff).wrapping_sub(stub_vaddr & !0xfff)) >> 12;
                    let immlo = (page_delta as u32) & 0x3;
                    let immhi = ((page_delta >> 2) as u32) & 0x7_ffff;
                    let adrp = 0x9000_0010_u32 | (immlo << 29) | (immhi << 5);
                    let ldr = 0xF940_0210_u32 | ((((iat_va as u32) & 0xfff) >> 3) << 10);
                    let br = 0xD61F_0200_u32;
                    text[stub_pos..stub_pos + 4].copy_from_slice(&adrp.to_le_bytes());
                    text[stub_pos + 4..stub_pos + 8].copy_from_slice(&ldr.to_le_bytes());
                    text[stub_pos + 8..stub_pos + 12].copy_from_slice(&br.to_le_bytes());
                }
                (BinaryFormat::MachO, Architecture::Aarch64) => {
                    // brk #0x1; ret (placeholder stub for unresolved dyld import)
                    text[stub_pos..stub_pos + 4].copy_from_slice(&0xD420_0020_u32.to_le_bytes());
                    text[stub_pos + 4..stub_pos + 8]
                        .copy_from_slice(&0xD65F_03C0_u32.to_le_bytes());
                }
                (BinaryFormat::MachO, Architecture::X86_64) => {
                    // ud2; ret
                    text[stub_pos..stub_pos + 3].copy_from_slice(&[0x0F, 0x0B, 0xC3]);
                }
                _ => {}
            }
        }
    }

    // 8. Finalize merged StackMap v3 table with linked function virtual addresses.
    let stackmap_bytes = if stk_inputs.is_empty() {
        None
    } else {
        Some(merge_stackmaps(&all_objs, &stk_inputs, &resolve_sym_vaddr)?)
    };

    let text_bytes = bucket_bytes.remove(&OutBucket::Text).unwrap_or_default();
    let rodata_bytes = bucket_bytes.remove(&OutBucket::RoData);
    let eh_bytes = bucket_bytes.remove(&OutBucket::EhFrame);
    let data_bytes = bucket_bytes.remove(&OutBucket::Data);
    let tdata_bytes = bucket_bytes.remove(&OutBucket::TData);

    // 9. Serialize final executable container.
    match format {
        BinaryFormat::Elf => {
            let obj = build_elf_linked_exec(
                target,
                text_base,
                text_bytes,
                &bucket_bases,
                rodata_bytes,
                eh_bytes,
                stackmap_bytes,
                data_bytes,
                bss_len,
                bucket_align.get(&OutBucket::Bss).copied().unwrap_or(8),
                tdata_bytes,
                tdata_align,
                tbss_len,
                tbss_align,
                tls_memsz,
                tls_align,
            )?;
            Ok(stratum_elf::write(&obj)?)
        }
        BinaryFormat::MachO => {
            let obj = build_macho_linked_exec(
                target,
                text_bytes,
                rodata_bytes,
                eh_bytes,
                stackmap_bytes,
                data_bytes,
                bss_len,
                tdata_bytes,
                tbss_len,
                tls_align,
                &active_dyn_imports,
                text_base,
                &[("_start", text_base)],
            )?;
            Ok(stratum_macho::write(&obj)?)
        }
        BinaryFormat::Pe => {
            let obj = build_pe_linked_exec(
                target,
                &pe_sec_rvas,
                text_bytes,
                rodata_bytes,
                eh_bytes,
                stackmap_bytes,
                data_bytes,
                bss_len,
                tdata_bytes,
                tbss_len,
                tls_align,
                &active_dyn_imports,
            )?;
            Ok(stratum_pe::write(&obj)?)
        }
        BinaryFormat::Wasm => Err(Error::Unsupported(
            "use emit_linked_executable_bytes or link_lir_modules for WebAssembly",
        )),
    }
}

const fn validate_linker_target(format: BinaryFormat, target: TargetSpec) -> Result<()> {
    let ok = matches!(
        (format, target.arch, target.ptr_width),
        (
            BinaryFormat::Elf | BinaryFormat::MachO | BinaryFormat::Pe,
            Architecture::X86_64 | Architecture::Aarch64,
            PtrWidth::W64,
        ) | (BinaryFormat::Pe, Architecture::X86, PtrWidth::W32)
    );
    if ok {
        Ok(())
    } else {
        Err(Error::Unsupported(
            "object linker supports ELF (x86_64, aarch64), Mach-O (x86_64, aarch64), and PE (x86_64, aarch64, x86)",
        ))
    }
}

fn classify_section(name: &str, sec: &Section) -> Option<OutBucket> {
    if name == ".eh_frame" || name == "__eh_frame" {
        return Some(OutBucket::EhFrame);
    }
    if name == ".llvm_stackmaps" || name == "__llvm_stackmaps" {
        return Some(OutBucket::StackMap);
    }
    if name.starts_with(".note") || name == ".comment" || sec.kind == SectionKind::Debug {
        return None;
    }
    match sec.kind {
        SectionKind::Text => Some(OutBucket::Text),
        SectionKind::ReadOnlyData => Some(OutBucket::RoData),
        SectionKind::Data if sec.flags.tls => Some(OutBucket::TData),
        SectionKind::Bss if sec.flags.tls => Some(OutBucket::TBss),
        SectionKind::Data => Some(OutBucket::Data),
        SectionKind::Bss => Some(OutBucket::Bss),
        SectionKind::Debug => None,
        SectionKind::Other => {
            if sec.vm_size() == 0 {
                None
            } else if sec.flags.write {
                Some(OutBucket::Data)
            } else {
                Some(OutBucket::RoData)
            }
        }
    }
}

/// Walks DWARF `.eh_frame` length-prefixed CIE/FDE records and returns the byte offset of the
/// terminating 0-length entry (stripping the terminator and any trailing alignment padding).
fn strip_eh_frame_terminator(bytes: &[u8]) -> usize {
    let mut pos = 0_usize;
    while pos + 4 <= bytes.len() {
        let Some(slice) = bytes.get(pos..pos + 4) else {
            break;
        };
        #[expect(clippy::indexing_slicing, reason = "slice length verified as 4")]
        let len = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
        if len == 0 {
            return pos;
        }
        let next = pos
            .saturating_add(4)
            .saturating_add(usize::try_from(len).unwrap_or(0));
        if next > bytes.len() {
            return bytes.len();
        }
        pos = next;
    }
    pos
}

#[expect(
    clippy::indexing_slicing,
    clippy::cast_sign_loss,
    reason = "relocation offsets are validated against each input object's stackmap section bounds"
)]
fn merge_stackmaps(
    all_objs: &[&ObjectModule],
    stk_inputs: &[(usize, SectionId)],
    resolve_sym: &dyn Fn(usize, SymbolId) -> Result<u64>,
) -> Result<Vec<u8>> {
    let mut merged = StackMapTable {
        version: crate::unwind_emit::STACKMAP_VERSION,
        functions: Vec::new(),
        records: Vec::new(),
    };
    for &(obj_idx, sec_id) in stk_inputs {
        let obj = all_objs[obj_idx];
        let mut buf = obj.section(sec_id).data.clone();
        for (rid, reloc) in obj.relocations() {
            if reloc.section != sec_id {
                continue;
            }
            let addr = resolve_sym(obj_idx, reloc.symbol)?;
            let off = usize::try_from(reloc.offset).unwrap_or(0);
            let implicit = obj.relocation_explicit_addend(rid) == Some(false);
            match reloc.kind {
                RelocKind::Absolute64 => {
                    let base_addend = if implicit {
                        read_u64_le(&buf, off)?
                    } else {
                        reloc.addend as u64
                    };
                    write_u64_le(&mut buf, off, addr.wrapping_add(base_addend))?;
                }
                RelocKind::Absolute32 => {
                    let base_addend = if implicit {
                        u64::from(read_u32_le(&buf, off)?)
                    } else {
                        reloc.addend as u64
                    };
                    #[expect(clippy::cast_possible_truncation, reason = "32-bit address field")]
                    write_u32_le(&mut buf, off, addr.wrapping_add(base_addend) as u32)?;
                }
                _ => {}
            }
        }
        let parsed = parse_stackmap(&buf, false)?;
        merged.functions.extend(parsed.functions);
        merged.records.extend(parsed.records);
    }
    Ok(encode_stackmap_table(&merged, false))
}

fn lookup_extern_addr(addrs: &BTreeMap<String, u64>, sym_name: &str, prefix: &str) -> Option<u64> {
    if let Some(&v) = addrs.get(sym_name) {
        return Some(v);
    }
    if !prefix.is_empty()
        && let Some(stripped) = sym_name.strip_prefix(prefix)
        && let Some(&v) = addrs.get(stripped)
    {
        return Some(v);
    }
    None
}

fn lookup_dynamic_import<'a>(
    imports: &'a [ExternImport],
    sym_name: &str,
    prefix: &str,
) -> Option<&'a ExternImport> {
    imports.iter().find(|imp| {
        imp.symbol == sym_name
            || (!prefix.is_empty()
                && (sym_name.strip_prefix(prefix) == Some(imp.symbol.as_str())
                    || imp.symbol.strip_prefix(prefix) == Some(sym_name)))
    })
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "applies ELF, Mach-O, and COFF relocation arithmetic to merged executable sections"
)]
fn patch_linked_reloc(
    format: BinaryFormat,
    target: TargetSpec,
    bytes: &mut [u8],
    patch_off: usize,
    patch_vaddr: u64,
    sym_vaddr: u64,
    tcb_vaddr: u64,
    kind: RelocKind,
    addend: i64,
    implicit: bool,
) -> Result<()> {
    match (format, target.arch, kind) {
        (_, _, RelocKind::Absolute64) => {
            let eff_add = if implicit {
                read_u64_le(bytes, patch_off)?
            } else {
                addend as u64
            };
            write_u64_le(bytes, patch_off, sym_vaddr.wrapping_add(eff_add))?;
        }
        (_, _, RelocKind::Absolute32) => {
            let eff_add = if implicit {
                i64::from(read_u32_le(bytes, patch_off)?.cast_signed()) as u64
            } else {
                addend as u64
            };
            write_u32_le(bytes, patch_off, sym_vaddr.wrapping_add(eff_add) as u32)?;
        }
        // PE/COFF x86_64 & x86 end-relative REL32 (`sym + implicit - (P + 4)`)
        (
            BinaryFormat::Pe,
            Architecture::X86_64 | Architecture::X86,
            RelocKind::Relative32 | RelocKind::PltRelative,
        ) => {
            let imp = if implicit {
                i64::from(read_u32_le(bytes, patch_off)?.cast_signed())
            } else {
                addend.wrapping_add(4)
            };
            let disp = sym_vaddr
                .wrapping_add(imp as u64)
                .wrapping_sub(patch_vaddr.wrapping_add(4)) as u32;
            write_u32_le(bytes, patch_off, disp)?;
        }
        // ELF & Mach-O x86_64 PC-relative (`sym + neutral_addend - P`, neutral_addend includes -4)
        (
            BinaryFormat::Elf | BinaryFormat::MachO,
            Architecture::X86_64,
            RelocKind::Relative32 | RelocKind::PltRelative,
        ) => {
            let disp = sym_vaddr
                .wrapping_add(addend as u64)
                .wrapping_sub(patch_vaddr) as u32;
            write_u32_le(bytes, patch_off, disp)?;
        }
        // ELF x86_64 Local-Exec TLS `R_X86_64_TPOFF32` (23)
        (BinaryFormat::Elf, Architecture::X86_64, RelocKind::Other(23)) => {
            let tpoff = sym_vaddr
                .wrapping_add(addend as u64)
                .wrapping_sub(tcb_vaddr) as u32;
            write_u32_le(bytes, patch_off, tpoff)?;
        }
        // AArch64 26-bit PC-relative branch (`CALL26`/`JUMP26` / `ARM64_RELOC_BRANCH26` / COFF `BRANCH26`)
        (BinaryFormat::Elf, Architecture::Aarch64, RelocKind::Other(282 | 283))
        | (BinaryFormat::MachO, Architecture::Aarch64, RelocKind::PltRelative)
        | (BinaryFormat::Pe, Architecture::Aarch64, RelocKind::Other(3)) => {
            let mut word = read_u32_le(bytes, patch_off)?;
            let delta = sym_vaddr
                .wrapping_add(addend as u64)
                .wrapping_sub(patch_vaddr);
            word = (word & 0xfc00_0000) | (((delta >> 2) as u32) & 0x03ff_ffff);
            write_u32_le(bytes, patch_off, word)?;
        }
        // AArch64 `adrp` page delta (`ADR_PREL_PG_HI21` / `ARM64_RELOC_PAGE21` / COFF `PAGEBASE_REL21`)
        (BinaryFormat::Elf, Architecture::Aarch64, RelocKind::Other(275))
        | (BinaryFormat::MachO, Architecture::Aarch64, RelocKind::Other(3))
        | (BinaryFormat::Pe, Architecture::Aarch64, RelocKind::Other(4)) => {
            let mut word = read_u32_le(bytes, patch_off)?;
            let s_page = sym_vaddr.wrapping_add(addend as u64) & !0xfff;
            let p_page = patch_vaddr & !0xfff;
            let page_delta = s_page.wrapping_sub(p_page) >> 12;
            let immlo = (page_delta as u32) & 0x3;
            let immhi = ((page_delta >> 2) as u32) & 0x7_ffff;
            word = (word & 0x9f00_001f) | (immlo << 29) | (immhi << 5);
            write_u32_le(bytes, patch_off, word)?;
        }
        // AArch64 `add` lo12 (`ADD_ABS_LO12_NC` / `ARM64_RELOC_PAGEOFF12` / COFF `PAGEOFFSET_12A`)
        (BinaryFormat::Elf, Architecture::Aarch64, RelocKind::Other(277))
        | (BinaryFormat::MachO, Architecture::Aarch64, RelocKind::Other(4))
        | (BinaryFormat::Pe, Architecture::Aarch64, RelocKind::Other(6)) => {
            let mut word = read_u32_le(bytes, patch_off)?;
            let lo12 = (sym_vaddr.wrapping_add(addend as u64) as u32) & 0xfff;
            word = (word & 0xffc0_03ff) | (lo12 << 10);
            write_u32_le(bytes, patch_off, word)?;
        }
        // ELF AArch64 Local-Exec TLS `TLSLE_ADD_TPREL_HI12` (549) & `LO12_NC` (551)
        (BinaryFormat::Elf, Architecture::Aarch64, RelocKind::Other(549)) => {
            let mut word = read_u32_le(bytes, patch_off)?;
            let tprel = sym_vaddr
                .wrapping_add(addend as u64)
                .wrapping_sub(tcb_vaddr);
            let hi12 = ((tprel >> 12) as u32) & 0xfff;
            word = (word & 0xffc0_03ff) | (hi12 << 10);
            write_u32_le(bytes, patch_off, word)?;
        }
        (BinaryFormat::Elf, Architecture::Aarch64, RelocKind::Other(551)) => {
            let mut word = read_u32_le(bytes, patch_off)?;
            let tprel = sym_vaddr
                .wrapping_add(addend as u64)
                .wrapping_sub(tcb_vaddr);
            let lo12 = (tprel as u32) & 0xfff;
            word = (word & 0xffc0_03ff) | (lo12 << 10);
            write_u32_le(bytes, patch_off, word)?;
        }
        _ => {
            return Err(Error::Codegen(format!(
                "unsupported linker relocation {kind:?} for {format:?}/{:?}",
                target.arch
            )));
        }
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    reason = "emits architecture-specific startup trampoline machine code"
)]
fn write_startup_trampoline(
    format: BinaryFormat,
    arch: Architecture,
    text_base: u64,
    entry_vaddr: u64,
    has_tls: bool,
    tcb_vaddr: u64,
    macho_a64_pie_reloc_vaddrs: &[u64],
    out: &mut Vec<u8>,
) {
    match (format, arch) {
        (BinaryFormat::MachO, Architecture::Aarch64) => {
            if !macho_a64_pie_reloc_vaddrs.is_empty() {
                out.extend_from_slice(&0x1000_0010_u32.to_le_bytes()); // adr x16, .
                let hw0 = (text_base & 0xffff) as u32;
                let hw1 = ((text_base >> 16) & 0xffff) as u32;
                let hw2 = ((text_base >> 32) & 0xffff) as u32;
                let hw3 = ((text_base >> 48) & 0xffff) as u32;
                out.extend_from_slice(&(0xD280_0011_u32 | (hw0 << 5)).to_le_bytes());
                out.extend_from_slice(&(0xF2A0_0011_u32 | (hw1 << 5)).to_le_bytes());
                out.extend_from_slice(&(0xF2C0_0011_u32 | (hw2 << 5)).to_le_bytes());
                out.extend_from_slice(&(0xF2E0_0011_u32 | (hw3 << 5)).to_le_bytes());
                out.extend_from_slice(&0xCB11_0211_u32.to_le_bytes()); // sub x17, x16, x17
                for &slot_vaddr in macho_a64_pie_reloc_vaddrs {
                    let adrp_pc = text_base + u64::try_from(out.len()).unwrap_or(0);
                    let page_delta = ((slot_vaddr & !0xfff).wrapping_sub(adrp_pc & !0xfff)) >> 12;
                    let immlo = (page_delta as u32) & 0x3;
                    let immhi = ((page_delta >> 2) as u32) & 0x7_ffff;
                    let adrp = 0x9000_0010_u32 | (immlo << 29) | (immhi << 5);
                    let add = 0x9100_0210_u32 | (((slot_vaddr as u32) & 0xfff) << 10);
                    out.extend_from_slice(&adrp.to_le_bytes());
                    out.extend_from_slice(&add.to_le_bytes());
                    out.extend_from_slice(&0xF940_020F_u32.to_le_bytes()); // ldr x15, [x16]
                    out.extend_from_slice(&0x8B11_01EF_u32.to_le_bytes()); // add x15, x15, x17
                    out.extend_from_slice(&0xF900_020F_u32.to_le_bytes()); // str x15, [x16]
                }
            }
            let bl_pc = text_base + u64::try_from(out.len()).unwrap_or(0);
            let bl_delta = entry_vaddr.wrapping_sub(bl_pc);
            let bl_word = 0x9400_0000_u32 | (((bl_delta >> 2) as u32) & 0x03ff_ffff);
            out.extend_from_slice(&bl_word.to_le_bytes());
            out.extend_from_slice(&0xD280_0030_u32.to_le_bytes()); // movz x16, #1
            out.extend_from_slice(&0xD400_1001_u32.to_le_bytes()); // svc #0x80
        }
        (BinaryFormat::MachO, Architecture::X86_64) => {
            let rel = entry_vaddr.wrapping_sub(text_base + 5) as u32;
            out.push(0xE8);
            out.extend_from_slice(&rel.to_le_bytes());
            out.extend_from_slice(&[0x89, 0xC7]); // mov eax, edi
            out.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x02]); // mov eax, 0x2000001
            out.extend_from_slice(&[0x0F, 0x05]); // syscall
        }
        (BinaryFormat::Elf, Architecture::Aarch64) => {
            if has_tls {
                let hw0 = (tcb_vaddr & 0xffff) as u32;
                let hw1 = ((tcb_vaddr >> 16) & 0xffff) as u32;
                let hw2 = ((tcb_vaddr >> 32) & 0xffff) as u32;
                let hw3 = ((tcb_vaddr >> 48) & 0xffff) as u32;
                out.extend_from_slice(&(0xD280_0010_u32 | (hw0 << 5)).to_le_bytes());
                out.extend_from_slice(&(0xF2A0_0010_u32 | (hw1 << 5)).to_le_bytes());
                out.extend_from_slice(&(0xF2C0_0010_u32 | (hw2 << 5)).to_le_bytes());
                out.extend_from_slice(&(0xF2E0_0010_u32 | (hw3 << 5)).to_le_bytes());
                out.extend_from_slice(&0xD51B_D050_u32.to_le_bytes()); // msr tpidr_el0, x16
            }
            let bl_pc = text_base + u64::try_from(out.len()).unwrap_or(0);
            let bl_delta = entry_vaddr.wrapping_sub(bl_pc);
            let bl_word = 0x9400_0000_u32 | (((bl_delta >> 2) as u32) & 0x03ff_ffff);
            out.extend_from_slice(&bl_word.to_le_bytes());
            out.extend_from_slice(&(0xD280_0008_u32 | (93 << 5)).to_le_bytes());
            out.extend_from_slice(&0xD400_0001_u32.to_le_bytes());
        }
        (BinaryFormat::Elf, Architecture::X86_64) => {
            if has_tls {
                out.extend_from_slice(&[0x48, 0xBE]);
                out.extend_from_slice(&tcb_vaddr.to_le_bytes());
                out.extend_from_slice(&[0x48, 0x89, 0x36]);
                out.extend_from_slice(&[0xBF, 0x02, 0x10, 0x00, 0x00]);
                out.extend_from_slice(&[0xB8, 0x9E, 0x00, 0x00, 0x00]);
                out.extend_from_slice(&[0x0F, 0x05]);
            }
            let call_next = text_base + u64::try_from(out.len()).unwrap_or(0) + 5;
            let rel = entry_vaddr.wrapping_sub(call_next) as u32;
            out.push(0xE8);
            out.extend_from_slice(&rel.to_le_bytes());
            out.extend_from_slice(&[0x89, 0xC7]);
            out.extend_from_slice(&[0xB8, 0x3C, 0x00, 0x00, 0x00]);
            out.extend_from_slice(&[0x0F, 0x05]);
        }
        (BinaryFormat::Pe, Architecture::X86_64) => {
            // sub rsp, 40; call entry; add rsp, 40; ret
            out.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
            let call_next = text_base + 4 + 5;
            let rel = entry_vaddr.wrapping_sub(call_next) as u32;
            out.push(0xE8);
            out.extend_from_slice(&rel.to_le_bytes());
            out.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
        }
        (BinaryFormat::Pe, Architecture::Aarch64) => {
            // stp x29, x30, [sp, #-16]!; bl entry; ldp x29, x30, [sp], #16; ret
            out.extend_from_slice(&0xA9BF_7BFD_u32.to_le_bytes());
            let bl_delta = entry_vaddr.wrapping_sub(text_base + 4);
            let bl_word = 0x9400_0000_u32 | (((bl_delta >> 2) as u32) & 0x03ff_ffff);
            out.extend_from_slice(&bl_word.to_le_bytes());
            out.extend_from_slice(&0xA8C1_7BFD_u32.to_le_bytes());
            out.extend_from_slice(&0xD65F_03C0_u32.to_le_bytes());
        }
        (BinaryFormat::Pe, Architecture::X86) => {
            let rel = entry_vaddr.wrapping_sub(text_base + 5) as u32;
            out.push(0xE8);
            out.extend_from_slice(&rel.to_le_bytes());
            out.push(0xC3);
        }
        _ => {}
    }
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "constructs an ELF executable with merged code, rodata/unwind/stackmap, data/bss, and PT_TLS segments"
)]
fn build_elf_linked_exec(
    target: TargetSpec,
    text_base: u64,
    text: Vec<u8>,
    bases: &HashMap<OutBucket, u64>,
    rodata: Option<Vec<u8>>,
    eh_frame: Option<Vec<u8>>,
    stackmap: Option<Vec<u8>>,
    data: Option<Vec<u8>>,
    bss_len: u64,
    bss_align: u64,
    tdata: Option<Vec<u8>>,
    tdata_align: u64,
    tbss_len: u64,
    tbss_align: u64,
    tls_memsz: u64,
    tls_align: u64,
) -> Result<ObjectModule> {
    let page = ELF_PAGE_SIZE;
    let mut obj = ObjectModule::new(BinaryFormat::Elf, target);
    let text_name = obj.intern(".text")?;
    let text_sz = u64::try_from(text.len()).unwrap_or(0);
    let text_sec = obj.add_section(Section {
        name: text_name,
        kind: SectionKind::Text,
        address: text_base,
        align: page,
        flags: SectionFlags::code(),
        data: text,
        size: text_sz,
    })?;
    let seg_name = obj.intern("PT_LOAD")?;
    obj.add_segment(Segment {
        name: seg_name,
        address: text_base,
        vm_size: text_sz,
        flags: SectionFlags::code(),
        sections: vec![text_sec],
    });

    if rodata.is_some() || eh_frame.is_some() || stackmap.is_some() {
        let mut ro_secs = Vec::new();
        let mut seg_start = None;
        let mut seg_end = 0_u64;
        for (bucket, name_str, bytes_opt) in [
            (OutBucket::RoData, ".rodata", rodata),
            (OutBucket::EhFrame, ".eh_frame", eh_frame),
            (OutBucket::StackMap, ".llvm_stackmaps", stackmap),
        ] {
            if let Some(bytes) = bytes_opt {
                let addr = bases[&bucket];
                let sz = u64::try_from(bytes.len()).unwrap_or(0);
                let align = if ro_secs.is_empty() { page } else { 8 };
                let sname = obj.intern(name_str)?;
                let sid = obj.add_section(Section {
                    name: sname,
                    kind: SectionKind::ReadOnlyData,
                    address: addr,
                    align,
                    flags: SectionFlags::read_only(),
                    data: bytes,
                    size: sz,
                })?;
                if seg_start.is_none() {
                    seg_start = Some(addr);
                }
                seg_end = addr + sz;
                ro_secs.push(sid);
            }
        }
        if let Some(start) = seg_start {
            obj.add_segment(Segment {
                name: seg_name,
                address: start,
                vm_size: seg_end - start,
                flags: SectionFlags::read_only(),
                sections: ro_secs,
            });
        }
    }

    if data.is_some() || bss_len > 0 {
        let mut rw_secs = Vec::new();
        let mut seg_start = None;
        let mut seg_end = 0_u64;
        if let Some(db) = data {
            let addr = bases[&OutBucket::Data];
            let sz = u64::try_from(db.len()).unwrap_or(0);
            let sname = obj.intern(".data")?;
            let sid = obj.add_section(Section {
                name: sname,
                kind: SectionKind::Data,
                address: addr,
                align: page,
                flags: SectionFlags::data(),
                data: db,
                size: sz,
            })?;
            seg_start = Some(addr);
            seg_end = addr + sz;
            rw_secs.push(sid);
        }
        if bss_len > 0 {
            let addr = bases[&OutBucket::Bss];
            let align = if rw_secs.is_empty() {
                page
            } else {
                bss_align.max(1)
            };
            let sname = obj.intern(".bss")?;
            let sid = obj.add_section(Section {
                name: sname,
                kind: SectionKind::Bss,
                address: addr,
                align,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: bss_len,
            })?;
            if seg_start.is_none() {
                seg_start = Some(addr);
            }
            seg_end = addr + bss_len;
            rw_secs.push(sid);
        }
        if let Some(start) = seg_start {
            obj.add_segment(Segment {
                name: seg_name,
                address: start,
                vm_size: seg_end - start,
                flags: SectionFlags::data(),
                sections: rw_secs,
            });
        }
    }

    if tls_memsz > 0 {
        let tls_base = bases[&OutBucket::TData];
        let mut tls_secs = Vec::new();
        let tdata_len = tdata
            .as_ref()
            .map_or(0_u64, |b| u64::try_from(b.len()).unwrap_or(0));
        if let Some(td) = tdata {
            let sname = obj.intern(".tdata")?;
            let sid = obj.add_section(Section {
                name: sname,
                kind: SectionKind::Data,
                address: tls_base,
                align: tdata_align.max(1),
                flags: SectionFlags::data().with_tls(),
                data: td,
                size: tdata_len,
            })?;
            tls_secs.push(sid);
        }
        if tbss_len > 0 {
            let sname = obj.intern(".tbss")?;
            let sid = obj.add_section(Section {
                name: sname,
                kind: SectionKind::Bss,
                address: bases[&OutBucket::TBss],
                align: tbss_align.max(1),
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: tbss_len,
            })?;
            tls_secs.push(sid);
        }
        let mut seg_vm_size = tls_memsz;
        if target.arch == Architecture::X86_64 {
            let sname = obj.intern(".tcb")?;
            let sid = obj.add_section(Section {
                name: sname,
                kind: SectionKind::Bss,
                address: tls_base + tls_memsz,
                align: 16,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 16,
            })?;
            tls_secs.push(sid);
            seg_vm_size += 16;
        }
        obj.set_tls_template(TlsTemplate {
            address: tls_base,
            file_size: tdata_len,
            memory_size: tls_memsz,
            align: tls_align.max(16),
        });
        obj.add_segment(Segment {
            name: seg_name,
            address: tls_base,
            vm_size: seg_vm_size,
            flags: SectionFlags::data(),
            sections: tls_secs,
        });
    }

    let start_name = obj.intern("_start")?;
    obj.add_symbol(SymbolEntry {
        name: start_name,
        value: text_base,
        size: text_sz,
        section: Some(text_sec),
        kind: SymbolKind::Function,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::none(),
    })?;
    obj.set_entry(text_base);
    Ok(obj)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "constructs a linked Mach-O executable with merged text, const, unwind/stackmap, data/bss, TLS, and dylib imports"
)]
fn build_macho_linked_exec(
    target: TargetSpec,
    text: Vec<u8>,
    rodata: Option<Vec<u8>>,
    eh_frame: Option<Vec<u8>>,
    stackmap: Option<Vec<u8>>,
    data: Option<Vec<u8>>,
    bss_len: u64,
    tdata: Option<Vec<u8>>,
    tbss_len: u64,
    tls_align: u64,
    dyn_imports: &[(String, String)],
    entry: u64,
    exports: &[(&str, u64)],
) -> Result<ObjectModule> {
    let mut obj = ObjectModule::new(BinaryFormat::MachO, target);
    let text_name = obj.intern("__text")?;
    let text_sz = u64::try_from(text.len()).unwrap_or(0);
    let text_sec = obj.add_section(Section {
        name: text_name,
        kind: SectionKind::Text,
        address: entry,
        align: 16,
        flags: SectionFlags::code(),
        data: text,
        size: text_sz,
    })?;
    if let Some(ro) = rodata {
        let name = obj.intern("__const")?;
        let sz = u64::try_from(ro.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::ReadOnlyData,
            address: 0,
            align: 16,
            flags: SectionFlags::read_only(),
            data: ro,
            size: sz,
        })?;
    }
    if let Some(eh) = eh_frame {
        let name = obj.intern("__eh_frame")?;
        let sz = u64::try_from(eh.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::Other,
            address: 0,
            align: 8,
            flags: SectionFlags::read_only(),
            data: eh,
            size: sz,
        })?;
    }
    if let Some(stk) = stackmap {
        let name = obj.intern("__llvm_stackmaps")?;
        let sz = u64::try_from(stk.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::Other,
            address: 0,
            align: 8,
            flags: SectionFlags::read_only(),
            data: stk,
            size: sz,
        })?;
    }
    if let Some(db) = data {
        let name = obj.intern("__data")?;
        let sz = u64::try_from(db.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::Data,
            address: 0,
            align: 16,
            flags: SectionFlags::data(),
            data: db,
            size: sz,
        })?;
    }
    if bss_len > 0 {
        let name = obj.intern("__bss")?;
        obj.add_section(Section {
            name,
            kind: SectionKind::Bss,
            address: 0,
            align: 16,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: bss_len,
        })?;
    }
    if let Some(td) = tdata {
        let name = obj.intern("__thread_data")?;
        let sz = u64::try_from(td.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::Data,
            address: 0,
            align: tls_align.max(16),
            flags: SectionFlags::data().with_tls(),
            data: td,
            size: sz,
        })?;
    }
    if tbss_len > 0 {
        let name = obj.intern("__thread_bss")?;
        obj.add_section(Section {
            name,
            kind: SectionKind::Bss,
            address: 0,
            align: tls_align.max(16),
            flags: SectionFlags::data().with_tls(),
            data: Vec::new(),
            size: tbss_len,
        })?;
    }
    for (lib, sym_str) in dyn_imports {
        let lib_sym = obj.intern(lib)?;
        let name = obj.intern(sym_str)?;
        obj.add_import(Import {
            library: lib_sym,
            name,
            ordinal: None,
            hint: None,
        });
        obj.add_symbol(SymbolEntry {
            name,
            value: 0,
            size: 0,
            section: None,
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::imported(),
        })?;
    }
    for &(exp_name, exp_addr) in exports {
        let sym = obj.intern(exp_name)?;
        obj.add_export(Export {
            name: sym,
            address: exp_addr,
            ordinal: None,
        });
        obj.add_symbol(SymbolEntry {
            name: sym,
            value: exp_addr,
            size: 0,
            section: Some(text_sec),
            kind: SymbolKind::None,
            binding: SymbolBinding::Global,
            flags: SymbolFlags::exported(),
        })?;
    }
    if entry != 0 {
        obj.set_entry(entry);
    }
    Ok(obj)
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "constructs a linked PE32/PE32+ executable with merged code, rodata, unwind/stackmap, data/bss, TLS, and .idata imports"
)]
fn build_pe_linked_exec(
    target: TargetSpec,
    rvas: &HashMap<OutBucket, u64>,
    text: Vec<u8>,
    rodata: Option<Vec<u8>>,
    eh_frame: Option<Vec<u8>>,
    stackmap: Option<Vec<u8>>,
    data: Option<Vec<u8>>,
    bss_len: u64,
    tdata: Option<Vec<u8>>,
    tbss_len: u64,
    tls_align: u64,
    dyn_imports: &[(String, String)],
) -> Result<ObjectModule> {
    let mut obj = ObjectModule::new(BinaryFormat::Pe, target);
    let text_rva = rvas[&OutBucket::Text];
    let text_name = obj.intern(".text")?;
    let text_sz = u64::try_from(text.len()).unwrap_or(0);
    obj.add_section(Section {
        name: text_name,
        kind: SectionKind::Text,
        address: text_rva,
        align: 16,
        flags: SectionFlags::code(),
        data: text,
        size: text_sz,
    })?;
    if let Some(ro) = rodata {
        let name = obj.intern(".rdata")?;
        let sz = u64::try_from(ro.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::ReadOnlyData,
            address: rvas[&OutBucket::RoData],
            align: 16,
            flags: SectionFlags::read_only(),
            data: ro,
            size: sz,
        })?;
    }
    // PE executable section headers are limited to 8 bytes; use `.ehframe` and `.stkmap`.
    if let Some(eh) = eh_frame {
        let name = obj.intern(".ehframe")?;
        let sz = u64::try_from(eh.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::Other,
            address: rvas[&OutBucket::EhFrame],
            align: 8,
            flags: SectionFlags::read_only(),
            data: eh,
            size: sz,
        })?;
    }
    if let Some(stk) = stackmap {
        let name = obj.intern(".stkmap")?;
        let sz = u64::try_from(stk.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::Other,
            address: rvas[&OutBucket::StackMap],
            align: 8,
            flags: SectionFlags::read_only(),
            data: stk,
            size: sz,
        })?;
    }
    if let Some(db) = data {
        let name = obj.intern(".data")?;
        let sz = u64::try_from(db.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::Data,
            address: rvas[&OutBucket::Data],
            align: 16,
            flags: SectionFlags::data(),
            data: db,
            size: sz,
        })?;
    }
    if bss_len > 0 {
        let name = obj.intern(".bss")?;
        obj.add_section(Section {
            name,
            kind: SectionKind::Bss,
            address: rvas[&OutBucket::Bss],
            align: 16,
            flags: SectionFlags::data(),
            data: Vec::new(),
            size: bss_len,
        })?;
    }
    if let Some(td) = tdata {
        let name = obj.intern(".tls")?;
        let sz = u64::try_from(td.len()).unwrap_or(0);
        obj.add_section(Section {
            name,
            kind: SectionKind::Data,
            address: rvas[&OutBucket::TData],
            align: tls_align.max(16),
            flags: SectionFlags::data().with_tls(),
            data: td,
            size: sz,
        })?;
    }
    if tbss_len > 0 {
        let name = obj.intern(".tls$z")?;
        obj.add_section(Section {
            name,
            kind: SectionKind::Bss,
            address: rvas[&OutBucket::TBss],
            align: tls_align.max(16),
            flags: SectionFlags::data().with_tls(),
            data: Vec::new(),
            size: tbss_len,
        })?;
    }
    for (lib, sym_str) in dyn_imports {
        let lib_sym = obj.intern(lib)?;
        let import_sym = sym_str.strip_prefix('_').unwrap_or(sym_str);
        let name = obj.intern(import_sym)?;
        obj.add_import(Import {
            library: lib_sym,
            name,
            ordinal: None,
            hint: Some(0),
        });
    }
    obj.set_entry(text_rva);
    Ok(obj)
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32> {
    let Some(s) = bytes.get(off..off + 4) else {
        return Err(Error::Codegen(
            "linker relocation patch out of bounds".to_string(),
        ));
    };
    #[expect(clippy::indexing_slicing, reason = "slice length verified as 4")]
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn write_u32_le(bytes: &mut [u8], off: usize, word: u32) -> Result<()> {
    let Some(dst) = bytes.get_mut(off..off + 4) else {
        return Err(Error::Codegen(
            "linker relocation patch out of bounds".to_string(),
        ));
    };
    dst.copy_from_slice(&word.to_le_bytes());
    Ok(())
}

fn read_u64_le(bytes: &[u8], off: usize) -> Result<u64> {
    let Some(s) = bytes.get(off..off + 8) else {
        return Err(Error::Codegen(
            "linker relocation patch out of bounds".to_string(),
        ));
    };
    #[expect(clippy::indexing_slicing, reason = "slice length verified as 8")]
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn write_u64_le(bytes: &mut [u8], off: usize, word: u64) -> Result<()> {
    let Some(dst) = bytes.get_mut(off..off + 8) else {
        return Err(Error::Codegen(
            "linker relocation patch out of bounds".to_string(),
        ));
    };
    dst.copy_from_slice(&word.to_le_bytes());
    Ok(())
}

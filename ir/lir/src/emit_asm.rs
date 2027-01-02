//! `LIR -> ASM -> OIR -> Binary` emission pipeline covering all 83 ISA families (103 target
//! profiles): builds structured [`AsmModule`]s with sections, symbols, fixups, and debug
//! provenance, lowers to [`ObjectModule`] / native binary formats (ELF, Mach-O, PE, Wasm), and
//! supports freestanding executable and bare-metal flat-image linking.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::inst::{LirDataItem, LirSymbolRef};
use crate::model::{LirFuncId, LirGlobalId, LirModule, LirSection, LirStage};
use crate::target::LirTarget;
use crate::unwind_emit::{
    EmittedCallSite, EmittedFrameInfo, RelocatableMetaSection, build_eh_frame_linked,
    build_eh_frame_relocatable, build_stackmap_linked, build_stackmap_relocatable,
};
use stratum_asm::{
    AsmBridge as _, AsmItem, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmSymbolId, Data,
    DataValue, Expr, Fixup, Instruction, ObjectLowering, TargetBackend as _,
};
use stratum_asm_targets::{AnyTargetBackend, backend_for_family};
use stratum_diagnostics::Span;
use stratum_mir::Linkage;
use stratum_oir::{
    BinaryFormat, FunctionRecord, LineRecord, ObjectKind, ObjectModule, RelocKind, Relocation,
    Section, SectionFlags, SectionId, SectionKind, Segment, SymbolBinding, SymbolEntry,
    SymbolFlags, SymbolId, SymbolKind, TargetSpec, TlsTemplate,
};
use stratum_utils::HashMap;

const ELF_LOAD_BASE: u64 = 0x40_0000;
const ELF_PAGE_SIZE: u64 = 0x1000;

/// One emitted machine instruction (or inline constant-pool data item), its source span,
/// optional local labels, and fixups.
#[derive(Debug, Clone)]
pub(crate) struct EmittedInst {
    pub(crate) bytes: Vec<u8>,
    pub(crate) span: Span,
    pub(crate) is_data: bool,
    pub(crate) local_labels: Vec<u32>,
    pub(crate) fixups: Vec<EmittedFixup>,
    pub(crate) local_fixups: Vec<LocalLabelFixup>,
}

/// External symbol relocation attached to an [`EmittedInst`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct EmittedFixup {
    /// Byte offset inside [`EmittedInst::bytes`].
    pub(crate) offset: u64,
    /// Relocation field width in bytes (`1`, `2`, `4`, or `8`).
    pub(crate) width: u8,
    /// Referenced global or function symbol.
    pub(crate) target: LirSymbolRef,
    /// Neutral or format-specific relocation kind.
    pub(crate) kind: RelocKind,
    /// Constant addend.
    pub(crate) addend: i64,
    /// Optional explicit PC-relative override for [`RelocKind::Other`].
    pub(crate) pc_relative: Option<bool>,
}

/// Function-local label relocation attached to an [`EmittedInst`] (e.g. RISC-V
/// `R_RISCV_PCREL_LO12_I` targeting the label placed on its paired `auipc`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct LocalLabelFixup {
    /// Byte offset inside [`EmittedInst::bytes`].
    pub(crate) offset: u64,
    /// Relocation field width in bytes (`4`).
    pub(crate) width: u8,
    /// Function-local label identifier placed on a preceding instruction.
    pub(crate) label_id: u32,
    /// Format-specific relocation kind.
    pub(crate) kind: RelocKind,
    /// Constant addend.
    pub(crate) addend: i64,
    /// Optional explicit PC-relative override for [`RelocKind::Other`].
    pub(crate) pc_relative: Option<bool>,
}

/// Compiled machine code for one [`LirFunction`](crate::LirFunction).
#[derive(Debug, Clone)]
pub(crate) struct EmittedFunc {
    pub(crate) insts: Vec<EmittedInst>,
    pub(crate) total_bytes: u64,
    pub(crate) call_sites: Vec<EmittedCallSite>,
}

/// Helper for encoding a machine instruction stream in [`EmittedFunc`].
#[derive(Debug, Default)]
pub(crate) struct CodeEmitter {
    pub(crate) insts: Vec<EmittedInst>,
    pub(crate) byte_offset: u64,
    pub(crate) call_sites: Vec<EmittedCallSite>,
    next_local_label: u32,
    first_error: Option<Error>,
}

impl CodeEmitter {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn record_call_site(&mut self) {
        let id = u64::try_from(self.call_sites.len()).unwrap_or(0);
        self.call_sites.push(EmittedCallSite {
            offset: self.byte_offset,
            patchpoint_id: id,
        });
    }

    pub(crate) fn record_error(&mut self, err: Error) {
        if self.first_error.is_none() {
            self.first_error = Some(err);
        }
    }

    pub(crate) fn alloc_local_label(&mut self) -> u32 {
        let id = self.next_local_label;
        self.next_local_label = self.next_local_label.wrapping_add(1);
        id
    }

    pub(crate) fn push(&mut self, bytes: Vec<u8>, span: Span) -> usize {
        let idx = self.insts.len();
        self.byte_offset += u64::try_from(bytes.len()).unwrap_or(0);
        self.insts.push(EmittedInst {
            bytes,
            span,
            is_data: false,
            local_labels: Vec::new(),
            fixups: Vec::new(),
            local_fixups: Vec::new(),
        });
        idx
    }

    pub(crate) fn push_with_fixup(
        &mut self,
        bytes: Vec<u8>,
        span: Span,
        fixup: EmittedFixup,
    ) -> usize {
        let idx = self.insts.len();
        self.byte_offset += u64::try_from(bytes.len()).unwrap_or(0);
        self.insts.push(EmittedInst {
            bytes,
            span,
            is_data: false,
            local_labels: Vec::new(),
            fixups: vec![fixup],
            local_fixups: Vec::new(),
        });
        idx
    }

    pub(crate) fn push_data(&mut self, bytes: Vec<u8>, span: Span) -> usize {
        let idx = self.insts.len();
        self.byte_offset += u64::try_from(bytes.len()).unwrap_or(0);
        self.insts.push(EmittedInst {
            bytes,
            span,
            is_data: true,
            local_labels: Vec::new(),
            fixups: Vec::new(),
            local_fixups: Vec::new(),
        });
        idx
    }

    pub(crate) fn push_data_with_fixup(
        &mut self,
        bytes: Vec<u8>,
        span: Span,
        fixup: EmittedFixup,
    ) -> usize {
        let idx = self.insts.len();
        self.byte_offset += u64::try_from(bytes.len()).unwrap_or(0);
        self.insts.push(EmittedInst {
            bytes,
            span,
            is_data: true,
            local_labels: Vec::new(),
            fixups: vec![fixup],
            local_fixups: Vec::new(),
        });
        idx
    }

    pub(crate) fn push_with_label_and_fixup(
        &mut self,
        bytes: Vec<u8>,
        span: Span,
        label_id: u32,
        fixup: EmittedFixup,
    ) -> usize {
        let idx = self.insts.len();
        self.byte_offset += u64::try_from(bytes.len()).unwrap_or(0);
        self.insts.push(EmittedInst {
            bytes,
            span,
            is_data: false,
            local_labels: vec![label_id],
            fixups: vec![fixup],
            local_fixups: Vec::new(),
        });
        idx
    }

    pub(crate) fn push_with_local_fixup(
        &mut self,
        bytes: Vec<u8>,
        span: Span,
        fixup: LocalLabelFixup,
    ) -> usize {
        let idx = self.insts.len();
        self.byte_offset += u64::try_from(bytes.len()).unwrap_or(0);
        self.insts.push(EmittedInst {
            bytes,
            span,
            is_data: false,
            local_labels: Vec::new(),
            fixups: Vec::new(),
            local_fixups: vec![fixup],
        });
        idx
    }

    /// Attaches `label_id` to an already-emitted instruction at `inst_idx`.
    #[expect(
        clippy::indexing_slicing,
        reason = "callers pass instruction indices previously returned by CodeEmitter"
    )]
    pub(crate) fn attach_local_label(&mut self, inst_idx: usize, label_id: u32) {
        self.insts[inst_idx].local_labels.push(label_id);
    }

    /// Attaches a function-local label fixup to an already-emitted instruction at `inst_idx`.
    #[expect(
        clippy::indexing_slicing,
        reason = "callers pass instruction indices previously returned by CodeEmitter"
    )]
    pub(crate) fn add_local_fixup(&mut self, inst_idx: usize, fixup: LocalLabelFixup) {
        self.insts[inst_idx].local_fixups.push(fixup);
    }

    pub(crate) fn finish(self) -> EmittedFunc {
        EmittedFunc {
            insts: self.insts,
            total_bytes: self.byte_offset,
            call_sites: self.call_sites,
        }
    }

    pub(crate) fn finish_checked(self) -> Result<EmittedFunc> {
        if let Some(err) = self.first_error {
            return Err(err);
        }
        Ok(self.finish())
    }
}

/// Linked bare-metal / freestanding flat binary image (`code` + `data` + resolved symbol addresses)
/// suitable for loading directly into hardware emulators and freestanding runtime environments.
#[derive(Debug, Clone)]
pub struct FlatImage {
    /// Linked machine-code bytes starting at the requested `code_base`.
    pub code: Vec<u8>,
    /// Linked static data bytes starting at the requested `data_base`.
    pub data: Vec<u8>,
    /// Starting virtual address of every defined function in the module.
    pub func_addrs: HashMap<LirFuncId, u64>,
    /// Starting virtual address of every defined global in the module.
    pub global_addrs: HashMap<LirGlobalId, u64>,
}

/// Ensures `module` is compiled to [`LirStage::Framed`] and passes strict verification.
fn require_framed(module: &LirModule) -> Result<()> {
    if module.stage() != LirStage::Framed {
        return Err(Error::Codegen(format!(
            "code emission requires framed LIR (run compile_lir first), found stage {}",
            module.stage().name()
        )));
    }
    crate::verify::verify_module(module)
}

fn emit_function_for_target(
    module: &LirModule,
    fid: LirFuncId,
    base_addr: u64,
) -> Result<EmittedFunc> {
    crate::isel::emit_function(module, fid, base_addr)
}

const fn map_linkage(linkage: Linkage) -> (SymbolBinding, SymbolFlags) {
    match linkage {
        Linkage::External => (SymbolBinding::Global, SymbolFlags::none()),
        Linkage::Internal => (SymbolBinding::Local, SymbolFlags::none()),
        Linkage::Weak => (SymbolBinding::Weak, SymbolFlags::none()),
        Linkage::Common => (SymbolBinding::Global, SymbolFlags::common()),
    }
}

fn decode_instruction(
    target: LirTarget,
    backend: AnyTargetBackend,
    asm: &mut AsmModule,
    bytes: &[u8],
) -> Result<Instruction> {
    if bytes.is_empty() {
        return Err(Error::Codegen(format!(
            "empty instruction encoding for {}",
            target.name()
        )));
    }
    // ARMv8-A A64 instructions are always little-endian in `.text` even on `aarch64_be`, whereas
    // `be/asm/aarch64` inspects `asm.target().spec.endian` when decoding raw words. Temporarily
    // decode under little-endian `TargetSpec::aarch64()` so symbols intern directly into `asm`
    // while keeping `encoding.bytes` little-endian and preserving `asm`'s big-endian target spec.
    let is_aarch64_be = target == LirTarget::Aarch64BeLinux;
    let saved_spec = if is_aarch64_be {
        asm.target_mut().spec.replace(TargetSpec::aarch64())
    } else {
        None
    };
    let decoded = backend.decode_instruction(asm, bytes);
    if is_aarch64_be {
        asm.target_mut().spec = saved_spec;
    }
    match decoded {
        Ok(Some((insn, consumed))) if consumed == bytes.len() => Ok(insn),
        Ok(Some((_, consumed))) => Err(Error::Codegen(format!(
            "decoder consumed {consumed} of {} bytes ({bytes:02x?}) for {}",
            bytes.len(),
            target.name()
        ))),
        Ok(None) => Err(Error::Codegen(format!(
            "decoder returned None for {} bytes ({bytes:02x?}) on {}",
            bytes.len(),
            target.name()
        ))),
        Err(err) => Err(Error::Codegen(format!(
            "decoder rejected bytes {bytes:02x?} for {}: {err}",
            target.name()
        ))),
    }
}

/// Minimum byte alignment required at the start of each defined function in `.text` so
/// PC-relative 4-byte literal pools and 32-byte fetch packets (`TMS320C6x`) stay aligned
/// across multi-function modules.
const fn function_text_align(target: LirTarget) -> u64 {
    match target {
        LirTarget::XtensaElf | LirTarget::McoreElf | LirTarget::SuperHLinux => 4,
        LirTarget::Tic6xElf => 32,
        _ => 1,
    }
}

/// Lowers a [`LirStage::Framed`] [`LirModule`] into a structured [`AsmModule`].
///
/// The resulting module contains decoded target instructions, data sections, symbols, fixups, and
/// debug provenance for any of the 103 supported [`LirTarget`] profiles across all 83 ISA families.
///
/// # Errors
///
/// Returns [`Error::Codegen`] if `module` is not framed or target emission fails.
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "coordinates text/data section creation, instruction decoding, fixups, and debug provenance; all function/global ids are pre-registered in maps"
)]
pub fn lower_to_asm(module: &LirModule) -> Result<AsmModule> {
    require_framed(module)?;

    let target = module.target();
    let backend = backend_for_family(target.isa_family());
    let mut asm = AsmModule::from_target_spec(target.oir_target());
    asm.set_object_kind(ObjectKind::Relocatable);
    match target.isa_family() {
        stratum_asm::IsaFamily::Kvx => {
            let mode = asm.intern("kv3-v1")?;
            asm.target_mut().mode = Some(mode);
        }
        stratum_asm::IsaFamily::Avr => {
            let mode = asm.intern("avr5")?;
            asm.target_mut().mode = Some(mode);
        }
        stratum_asm::IsaFamily::Wdc65816 => {
            let mode = asm.intern("native")?;
            let m16 = asm.intern("m16")?;
            let x16 = asm.intern("x16")?;
            asm.target_mut().mode = Some(mode);
            asm.target_mut().features.push(m16);
            asm.target_mut().features.push(x16);
        }
        stratum_asm::IsaFamily::Microblaze => {
            for feat in [
                "branch",
                "return",
                "break",
                "barrel-shift",
                "hw-mul",
                "divider",
                "exception",
            ] {
                let sym = asm.intern(feat)?;
                asm.target_mut().features.push(sym);
            }
        }
        _ => {}
    }

    let text_name = asm.intern(".text")?;
    let text_sec = asm.add_section(AsmSection::new(
        text_name,
        SectionKind::Text,
        u64::from(target.stack_align().max(1)).max(function_text_align(target)),
        SectionFlags::code(),
    ))?;

    let mut rodata_sec: Option<AsmSectionId> = None;
    let mut data_sec: Option<AsmSectionId> = None;
    let mut bss_sec: Option<AsmSectionId> = None;
    let mut tdata_sec: Option<AsmSectionId> = None;
    let mut tbss_sec: Option<AsmSectionId> = None;

    let mut func_syms: HashMap<LirFuncId, AsmSymbolId> = HashMap::default();
    let mut global_syms: HashMap<LirGlobalId, AsmSymbolId> = HashMap::default();
    let prefix = target.symbol_prefix();

    for (fid, func) in module.funcs() {
        let raw_name = module.resolve(func.name)?;
        let full_name = format!("{prefix}{raw_name}");
        let name = asm.intern(&full_name)?;
        let (binding, mut flags) = map_linkage(func.linkage);
        let section = if func.is_declaration() {
            flags.undefined = true;
            None
        } else {
            Some(text_sec)
        };
        let sid = asm.add_symbol(AsmSymbol {
            name,
            section,
            offset: 0,
            size: 0,
            kind: SymbolKind::Function,
            binding,
            flags,
        })?;
        func_syms.insert(fid, sid);
    }

    // z/Architecture `LARL` (`R_390_PC32DBL`) requires 2-byte-aligned symbol addresses.
    let min_global_align: u32 = if target == LirTarget::S390xLinux {
        2
    } else {
        1
    };

    for (gid, global) in module.globals() {
        let raw_name = module.resolve(global.name)?;
        let full_name = format!("{prefix}{raw_name}");
        let name = asm.intern(&full_name)?;
        let (binding, mut flags) = map_linkage(global.linkage);
        let is_tls = matches!(global.section, LirSection::TData | LirSection::TBss);
        let (section, sym_offset) = if global.is_declaration() {
            flags.undefined = true;
            (None, 0)
        } else if global.linkage == Linkage::Common {
            (None, u64::from(global.align.max(min_global_align)))
        } else {
            let sec = match global.section {
                LirSection::RoData => {
                    if let Some(s) = rodata_sec {
                        s
                    } else {
                        let sname = asm.intern(".rodata")?;
                        let s = asm.add_section(AsmSection::new(
                            sname,
                            SectionKind::ReadOnlyData,
                            u64::from(target.ptr_bytes()),
                            SectionFlags::read_only(),
                        ))?;
                        rodata_sec = Some(s);
                        s
                    }
                }
                LirSection::Bss => {
                    if let Some(s) = bss_sec {
                        s
                    } else {
                        let sname = asm.intern(".bss")?;
                        let s = asm.add_section(AsmSection::new(
                            sname,
                            SectionKind::Bss,
                            u64::from(target.ptr_bytes()),
                            SectionFlags::data(),
                        ))?;
                        bss_sec = Some(s);
                        s
                    }
                }
                LirSection::TData => {
                    if let Some(s) = tdata_sec {
                        s
                    } else {
                        let sname = asm.intern(".tdata")?;
                        let s = asm.add_section(AsmSection::new(
                            sname,
                            SectionKind::Data,
                            u64::from(target.ptr_bytes()),
                            SectionFlags::data().with_tls(),
                        ))?;
                        tdata_sec = Some(s);
                        s
                    }
                }
                LirSection::TBss => {
                    if let Some(s) = tbss_sec {
                        s
                    } else {
                        let sname = asm.intern(".tbss")?;
                        let s = asm.add_section(AsmSection::new(
                            sname,
                            SectionKind::Bss,
                            u64::from(target.ptr_bytes()),
                            SectionFlags::data().with_tls(),
                        ))?;
                        tbss_sec = Some(s);
                        s
                    }
                }
                LirSection::Data => {
                    if let Some(s) = data_sec {
                        s
                    } else {
                        let sname = asm.intern(".data")?;
                        let s = asm.add_section(AsmSection::new(
                            sname,
                            SectionKind::Data,
                            u64::from(target.ptr_bytes()),
                            SectionFlags::data(),
                        ))?;
                        data_sec = Some(s);
                        s
                    }
                }
            };
            (Some(sec), 0)
        };
        let sid = asm.add_symbol(AsmSymbol {
            name,
            section,
            offset: sym_offset,
            size: global.size,
            kind: if is_tls {
                SymbolKind::Tls
            } else {
                SymbolKind::Object
            },
            binding,
            flags,
        })?;
        global_syms.insert(gid, sid);
    }

    let func_align = function_text_align(target);
    let mut text_cursor = 0_u64;
    let mut decode_cache: HashMap<Vec<u8>, Instruction> = HashMap::default();
    let mut emitted_frames: Vec<EmittedFrameInfo> = Vec::new();
    for (fid, func) in module.funcs() {
        if func.is_declaration() {
            continue;
        }
        let rem = text_cursor % func_align;
        if rem != 0 {
            let _ = asm.add_item(
                text_sec,
                AsmItem::Align(stratum_asm::Align {
                    bytes: func_align,
                    fill: None,
                }),
                func.span,
            )?;
            text_cursor += func_align - rem;
        }
        let emitted = emit_function_for_target(module, fid, text_cursor)?;
        let f_sym = func_syms[&fid];
        let fn_start = text_cursor;
        emitted_frames.push(EmittedFrameInfo::from_func(
            fid,
            func,
            fn_start,
            emitted.total_bytes,
            emitted.call_sites,
        ));

        asm.symbol_mut(f_sym).size = emitted.total_bytes;
        let _ = asm.add_item(text_sec, AsmItem::Label(f_sym), func.span)?;
        let mut local_syms: HashMap<u32, AsmSymbolId> = HashMap::default();
        // Pre-register all function-local label symbols so forward intra-function
        // `LocalLabelFixup` references resolve before their target instruction is emitted.
        for einst in &emitted.insts {
            for &lbl_id in &einst.local_labels {
                let lname = asm.intern(&format!(".Lpcrel_{}_{lbl_id}", fid.index()))?;
                let lsym = asm.add_symbol(AsmSymbol {
                    name: lname,
                    section: Some(text_sec),
                    offset: 0,
                    size: 0,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Local,
                    flags: SymbolFlags::none(),
                })?;
                local_syms.insert(lbl_id, lsym);
            }
        }

        for einst in emitted.insts {
            for &lbl_id in &einst.local_labels {
                let lsym = local_syms[&lbl_id];
                let _ = asm.add_item(text_sec, AsmItem::Label(lsym), einst.span)?;
            }
            let inst_len = u64::try_from(einst.bytes.len()).unwrap_or(0);
            let item = if einst.is_data {
                AsmItem::Data(Data {
                    values: vec![DataValue::Bytes(einst.bytes)],
                })
            } else if let Some(cached) = decode_cache.get(&einst.bytes) {
                AsmItem::Instruction(cached.clone())
            } else {
                let decoded = decode_instruction(target, backend, &mut asm, &einst.bytes)?;
                decode_cache.insert(einst.bytes, decoded.clone());
                AsmItem::Instruction(decoded)
            };
            let item_id = asm.add_item(text_sec, item, einst.span)?;

            if einst.span.start() != 0 || einst.span.end() != 0 {
                asm.debug_mut().add_line(LineRecord {
                    address: text_cursor,
                    length: inst_len,
                    span: einst.span,
                });
            }

            for fx in einst.fixups {
                let sym_id = match fx.target {
                    LirSymbolRef::Global(g) => global_syms[&g],
                    LirSymbolRef::Func(f) => func_syms[&f],
                };
                let sym_name = asm.symbol(sym_id).name;
                let fx_id = asm.add_fixup_for_symbol(
                    Fixup {
                        section: text_sec,
                        item: item_id,
                        offset: fx.offset,
                        width: fx.width,
                        target: Expr::Symbol(sym_name),
                        kind: fx.kind,
                        addend: fx.addend,
                    },
                    sym_id,
                )?;
                if matches!(fx.kind, RelocKind::Other(_)) {
                    asm.set_fixup_pc_relative(fx_id, fx.pc_relative.unwrap_or(false))?;
                    if matches!(target, LirTarget::D10vElf | LirTarget::M68hc11Elf) {
                        asm.set_fixup_explicit_addend(fx_id, true)?;
                    }
                }
            }

            for lfx in einst.local_fixups {
                let sym_id = local_syms[&lfx.label_id];
                let sym_name = asm.symbol(sym_id).name;
                let fx_id = asm.add_fixup_for_symbol(
                    Fixup {
                        section: text_sec,
                        item: item_id,
                        offset: lfx.offset,
                        width: lfx.width,
                        target: Expr::Symbol(sym_name),
                        kind: lfx.kind,
                        addend: lfx.addend,
                    },
                    sym_id,
                )?;
                if matches!(lfx.kind, RelocKind::Other(_)) {
                    asm.set_fixup_pc_relative(fx_id, lfx.pc_relative.unwrap_or(false))?;
                    if matches!(target, LirTarget::D10vElf | LirTarget::M68hc11Elf) {
                        asm.set_fixup_explicit_addend(fx_id, true)?;
                    }
                }
            }

            text_cursor += inst_len;
        }

        let fn_name = asm.intern(module.resolve(func.name)?)?;
        asm.debug_mut().add_function(FunctionRecord {
            address: fn_start,
            length: emitted.total_bytes,
            name: fn_name,
        });
    }

    for (gid, global) in module.globals() {
        let Some(items) = &global.items else {
            continue;
        };
        let g_sym = global_syms[&gid];
        let Some(sec) = asm.symbol(g_sym).section else {
            continue;
        };
        let eff_align = global.align.max(min_global_align);
        if eff_align > 1 {
            let _ = asm.add_item(
                sec,
                AsmItem::Align(stratum_asm::Align {
                    bytes: u64::from(eff_align),
                    fill: None,
                }),
                global.span,
            )?;
        }
        let _ = asm.add_item(sec, AsmItem::Label(g_sym), global.span)?;

        if matches!(global.section, LirSection::Bss | LirSection::TBss) {
            if global.size > 0 {
                let _ = asm.add_item(
                    sec,
                    AsmItem::Data(Data {
                        values: vec![DataValue::ZeroFill(global.size)],
                    }),
                    global.span,
                )?;
            }
            continue;
        }

        for item in items {
            match item {
                LirDataItem::Bytes(bytes) => {
                    let _ =
                        asm.add_item(sec, AsmItem::Data(Data::bytes(bytes.clone())), global.span)?;
                }
                LirDataItem::Zero(n) => {
                    if *n > 0 {
                        let _ = asm.add_item(
                            sec,
                            AsmItem::Data(Data {
                                values: vec![DataValue::ZeroFill(*n)],
                            }),
                            global.span,
                        )?;
                    }
                }
                LirDataItem::Reloc {
                    target: sym_ref,
                    addend,
                    width,
                } => {
                    let sym_id = match sym_ref {
                        LirSymbolRef::Global(g) => global_syms[g],
                        LirSymbolRef::Func(f) => func_syms[f],
                    };
                    let sym_name = asm.symbol(sym_id).name;
                    let zeroes = vec![0_u8; usize::from(*width)];
                    let item_id =
                        asm.add_item(sec, AsmItem::Data(Data::bytes(zeroes)), global.span)?;
                    let rkind = match (*width, target.abs_reloc_kind()) {
                        (4, RelocKind::Absolute64) => RelocKind::Absolute32,
                        (_, kind) => kind,
                    };
                    let fx_id = asm.add_fixup_for_symbol(
                        Fixup {
                            section: sec,
                            item: item_id,
                            offset: 0,
                            width: *width,
                            target: Expr::Symbol(sym_name),
                            kind: rkind,
                            addend: *addend,
                        },
                        sym_id,
                    )?;
                    if matches!(rkind, RelocKind::Other(_))
                        && matches!(target, LirTarget::D10vElf | LirTarget::M68hc11Elf)
                    {
                        asm.set_fixup_explicit_addend(fx_id, true)?;
                    }
                }
            }
        }
    }

    if !emitted_frames.is_empty() {
        let meta_span = crate::model::synthetic_span();
        let meta_align = u64::from(target.ptr_bytes()).max(4);
        let eh = build_eh_frame_relocatable(target, &emitted_frames);
        append_asm_meta_section(
            &mut asm,
            target,
            ".eh_frame",
            meta_align,
            &eh,
            &func_syms,
            meta_span,
        )?;
        let stk = build_stackmap_relocatable(target, &emitted_frames);
        append_asm_meta_section(
            &mut asm,
            target,
            ".llvm_stackmaps",
            8,
            &stk,
            &func_syms,
            meta_span,
        )?;
    }

    Ok(asm)
}

#[expect(
    clippy::indexing_slicing,
    reason = "reloc offsets are produced inside bytes bounds and func_syms covers all defined functions"
)]
fn append_asm_meta_section(
    asm: &mut AsmModule,
    target: LirTarget,
    sec_name: &str,
    align: u64,
    meta: &RelocatableMetaSection,
    func_syms: &HashMap<LirFuncId, AsmSymbolId>,
    span: Span,
) -> Result<()> {
    let sname = asm.intern(sec_name)?;
    let sec = asm.add_section(AsmSection::new(
        sname,
        SectionKind::ReadOnlyData,
        align,
        SectionFlags::read_only(),
    ))?;
    let mut relocs = meta.relocs.clone();
    relocs.sort_by_key(|&(off, _, _)| off);
    let mut cursor = 0_usize;
    for (rel_off, width, fid) in relocs {
        let off = usize::try_from(rel_off).unwrap_or(0);
        if off > cursor {
            let _ = asm.add_item(
                sec,
                AsmItem::Data(Data::bytes(meta.bytes[cursor..off].to_vec())),
                span,
            )?;
        }
        let w = usize::from(width);
        let sym_id = func_syms[&fid];
        let sym_name = asm.symbol(sym_id).name;
        let item_id = asm.add_item(
            sec,
            AsmItem::Data(Data::bytes(meta.bytes[off..off + w].to_vec())),
            span,
        )?;
        let rkind = match (width, target.abs_reloc_kind()) {
            (4, RelocKind::Absolute64) => RelocKind::Absolute32,
            (_, kind) => kind,
        };
        let fx_id = asm.add_fixup_for_symbol(
            Fixup {
                section: sec,
                item: item_id,
                offset: 0,
                width,
                target: Expr::Symbol(sym_name),
                kind: rkind,
                addend: 0,
            },
            sym_id,
        )?;
        if matches!(rkind, RelocKind::Other(_))
            && matches!(target, LirTarget::D10vElf | LirTarget::M68hc11Elf)
        {
            asm.set_fixup_explicit_addend(fx_id, true)?;
        }
        cursor = off + w;
    }
    if cursor < meta.bytes.len() {
        let _ = asm.add_item(
            sec,
            AsmItem::Data(Data::bytes(meta.bytes[cursor..].to_vec())),
            span,
        )?;
    }
    Ok(())
}

/// Lowers a framed [`LirModule`] into an [`ObjectModule`] (`stratum_oir`) in `format`.
///
/// - [`BinaryFormat::Wasm`] emits a complete binary WebAssembly module (`type`, `import`,
///   `function`, `table`, `memory`, `global`, `export`, `element`, `code`, `data` sections).
/// - [`BinaryFormat::Elf`] lowers through `ASM` to a relocatable ELF `.o` for all 83 ISA families,
///   including TLS (`.tdata`/`.tbss`), `.eh_frame`, and `.llvm_stackmaps`.
/// - [`BinaryFormat::MachO`] emits a relocatable `MH_OBJECT` with `__text`, data/TLS sections,
///   `__eh_frame`, `__llvm_stackmaps`, symbols (defined & external), and Mach-O relocations.
/// - [`BinaryFormat::Pe`] emits a relocatable COFF `.obj` with `.text`, data/TLS sections,
///   `.eh_frame`, `.llvm_stackmaps`, COFF symbols (defined & external), and COFF relocations.
///
/// # Errors
///
/// Returns an error if `module` is not framed or object lowering fails.
pub fn emit_object(module: &LirModule, format: BinaryFormat) -> Result<ObjectModule> {
    require_framed(module)?;
    match format {
        BinaryFormat::Wasm => crate::isel::wasm::emit_wasm_object(module),
        BinaryFormat::Elf => {
            let asm = lower_to_asm(module)?;
            let bridge = ObjectLowering::new(backend_for_family(module.target().isa_family()));
            Ok(bridge.lower_to_oir(&asm, BinaryFormat::Elf)?)
        }
        BinaryFormat::MachO => build_relocatable_native_object(module, BinaryFormat::MachO),
        BinaryFormat::Pe => build_relocatable_native_object(module, BinaryFormat::Pe),
    }
}

/// Compiles a framed [`LirModule`] into relocatable ELF `.o` bytes (`ET_REL`) for any target.
///
/// # Errors
///
/// Returns an error if `module` is not framed or ELF serialization fails.
pub fn emit_elf_bytes(module: &LirModule) -> Result<Vec<u8>> {
    let mut obj = emit_object(module, BinaryFormat::Elf)?;
    *obj.debug_mut() = stratum_oir::DebugInfo::new();
    write_elf_object(&obj)
}

/// Compiles a framed [`LirModule`] into its target's native binary format (`ELF` for Linux/bare-metal
/// targets, `Mach-O` for Darwin targets, `PE` for Windows targets, or `Wasm` for `wasm32`/`wasm64`).
///
/// # Errors
///
/// Returns an error if `module` is not framed or native object serialization fails.
pub fn emit_native_object_bytes(module: &LirModule) -> Result<Vec<u8>> {
    require_framed(module)?;
    let fmt = module.target().default_format();
    let mut obj = emit_object(module, fmt)?;
    if module.target() == LirTarget::Wasm64 {
        return Ok(crate::isel::wasm::write_wasm_binary(&obj));
    }
    if fmt == BinaryFormat::Elf {
        *obj.debug_mut() = stratum_oir::DebugInfo::new();
        return write_elf_object(&obj);
    }
    Ok(stratum_object_driver::write(&obj)?)
}

/// Serializes an ELF [`ObjectModule`], stripping explicit width metadata from format-specific
/// [`RelocKind::Other`] relocations that `stratum_elf` does not track in its audited table.
fn write_elf_object(obj: &ObjectModule) -> Result<Vec<u8>> {
    match stratum_elf::write(obj) {
        Ok(bytes) => Ok(bytes),
        Err(stratum_oir::Error::Unsupported("unknown ELF relocation field width")) => {
            let cloned = clone_without_unaudited_reloc_widths(obj)?;
            Ok(stratum_elf::write(&cloned)?)
        }
        Err(err) => Err(err.into()),
    }
}

/// Copies an ELF [`ObjectModule`] preserving all sections, symbols, flags, and relocations while
/// leaving `relocation_width` unset on unaudited `RelocKind::Other(_)` entries.
#[expect(
    clippy::indexing_slicing,
    reason = "all section and symbol ids from src are pre-mapped in sec_map and sym_map"
)]
fn clone_without_unaudited_reloc_widths(src: &ObjectModule) -> Result<ObjectModule> {
    let mut dst = ObjectModule::new(src.format(), src.target());
    dst.set_kind(src.kind());
    if let Some(facts) = src.format_facts() {
        dst.set_format_facts(facts.clone());
    }
    let mut sec_map = HashMap::default();
    for (sid, sec) in src.sections() {
        let name = dst.intern(src.resolve(sec.name)?)?;
        let new_sid = dst.add_section(Section {
            name,
            kind: sec.kind,
            address: sec.address,
            align: sec.align,
            flags: sec.flags,
            data: sec.data.clone(),
            size: sec.size,
        })?;
        sec_map.insert(sid, new_sid);
    }
    let mut sym_map = HashMap::default();
    for (sym_id, sym) in src.symbols() {
        let name = dst.intern(src.resolve(sym.name)?)?;
        let entry = SymbolEntry {
            name,
            kind: sym.kind,
            binding: sym.binding,
            section: sym.section.map(|s| sec_map[&s]),
            value: sym.value,
            size: sym.size,
            flags: sym.flags,
        };
        let new_sym = dst.add_symbol(entry)?;
        sym_map.insert(sym_id, new_sym);
    }
    let arch = src.target().arch;
    for (rid, rel) in src.relocations() {
        let mapped = Relocation {
            section: sec_map[&rel.section],
            offset: rel.offset,
            symbol: sym_map[&rel.symbol],
            kind: rel.kind,
            addend: rel.addend,
        };
        let keep_width =
            !matches!(rel.kind, RelocKind::Other(raw) if !is_mixed_audited_other(arch, raw));
        let new_rid = if let Some(w) = src.relocation_width(rid).filter(|_| keep_width) {
            dst.add_relocation_with_width(mapped, w)?
        } else {
            dst.add_relocation(mapped)?
        };
        let exp = src.relocation_explicit_addend(rid).unwrap_or(true);
        dst.set_relocation_explicit_addend(new_rid, exp)?;
    }
    Ok(dst)
}

/// Returns `true` for `RelocKind::Other` codes that `stratum_elf` requires an explicit width on
/// even when the same module also carries unaudited `RelocKind::Other` relocation codes
/// (e.g., AVR bare-metal fixups or PowerPC64 `R_PPC64_REL24` alongside `R_PPC64_ADDR16_*`).
const fn is_mixed_audited_other(arch: stratum_oir::Architecture, raw: u32) -> bool {
    matches!(
        (arch, raw),
        (stratum_oir::Architecture::Avr, 3 | 4 | 26)
            | (stratum_oir::Architecture::Hexagon, 1)
            | (stratum_oir::Architecture::PowerPc64, 10)
    )
}

/// Builds a relocatable Mach-O (`MH_OBJECT`) or COFF (`.obj`) [`ObjectModule`] containing code,
/// data, read-only data, BSS, thread-local storage (`TData`/`TBss`), `.eh_frame`,
/// `.llvm_stackmaps`, defined/external/common symbols, and format-native relocations ready for
/// `stratum_macho::write` / `stratum_pe::write` and multi-object linking.
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::cast_sign_loss,
    reason = "emits relocatable Mach-O/COFF sections, symbols, and format-native relocations with implicit addend materialization"
)]
fn build_relocatable_native_object(
    module: &LirModule,
    format: BinaryFormat,
) -> Result<ObjectModule> {
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    enum DataBucket {
        RoData,
        Data,
        Bss,
        TData,
        TBss,
    }

    struct PendingReloc {
        offset: u64,
        target: LirSymbolRef,
        kind: RelocKind,
        addend: i64,
        width: u8,
        explicit_addend: Option<bool>,
        pc_relative: Option<bool>,
    }

    struct BucketBuf {
        align: u64,
        size: u64,
        bytes: Vec<u8>,
        relocs: Vec<PendingReloc>,
    }

    let target = module.target();
    let is_pe = format == BinaryFormat::Pe;
    let func_align = function_text_align(target);

    // 1. Emit all defined functions into `.text` / `__text` and collect pending code relocations.
    let mut text = Vec::new();
    let mut text_relocs: Vec<PendingReloc> = Vec::new();
    let mut func_offs: HashMap<LirFuncId, u64> = HashMap::default();
    let mut emitted_frames: Vec<EmittedFrameInfo> = Vec::new();
    let mut text_cursor = 0_u64;
    for (fid, f) in module.funcs() {
        if f.is_declaration() {
            continue;
        }
        let rem = text_cursor % func_align;
        if rem != 0 {
            let pad = func_align - rem;
            text.resize(text.len() + usize::try_from(pad).unwrap_or(0), 0);
            text_cursor += pad;
        }
        let ef = emit_function_for_target(module, fid, text_cursor)?;
        func_offs.insert(fid, text_cursor);
        let fn_start = text_cursor;
        emitted_frames.push(EmittedFrameInfo::from_func(
            fid,
            f,
            fn_start,
            ef.total_bytes,
            ef.call_sites,
        ));
        for mut einst in ef.insts {
            let inst_off = text_cursor;
            for fx in einst.fixups {
                let patch_off = usize::try_from(fx.offset).unwrap_or(0);
                let rel_off = inst_off + fx.offset;
                let mapped = map_native_code_reloc(
                    format,
                    target,
                    &mut einst.bytes,
                    patch_off,
                    fx.kind,
                    fx.addend,
                    fx.width,
                )?;
                text_relocs.push(PendingReloc {
                    offset: rel_off,
                    target: fx.target,
                    kind: mapped.kind,
                    addend: mapped.addend,
                    width: mapped.width,
                    explicit_addend: mapped.explicit_addend,
                    pc_relative: mapped.pc_relative,
                });
            }
            text_cursor += u64::try_from(einst.bytes.len()).unwrap_or(0);
            text.extend_from_slice(&einst.bytes);
        }
    }

    // 2. Lay out defined non-common globals into per-section buckets (`RoData`, `Data`, `Bss`,
    //    `TData`, `TBss`).
    let bucket_order = [
        DataBucket::RoData,
        DataBucket::Data,
        DataBucket::Bss,
        DataBucket::TData,
        DataBucket::TBss,
    ];
    let mut buckets: HashMap<DataBucket, BucketBuf> = HashMap::default();
    let mut global_locs: HashMap<LirGlobalId, (DataBucket, u64)> = HashMap::default();
    for (gid, g) in module.globals() {
        let Some(items) = &g.items else {
            continue;
        };
        if g.linkage == Linkage::Common {
            continue;
        }
        let bkind = match g.section {
            LirSection::RoData => DataBucket::RoData,
            LirSection::Data => DataBucket::Data,
            LirSection::Bss => DataBucket::Bss,
            LirSection::TData => DataBucket::TData,
            LirSection::TBss => DataBucket::TBss,
        };
        let is_bss = matches!(bkind, DataBucket::Bss | DataBucket::TBss);
        let align = u64::from(g.align.max(1)).next_power_of_two().min(4096);
        let entry = buckets.entry(bkind).or_insert_with(|| BucketBuf {
            align: 1,
            size: 0,
            bytes: Vec::new(),
            relocs: Vec::new(),
        });
        entry.align = entry.align.max(align);
        let rem = entry.size % align;
        if rem != 0 {
            let pad = align - rem;
            entry.size += pad;
            if !is_bss {
                entry
                    .bytes
                    .resize(usize::try_from(entry.size).unwrap_or(0), 0);
            }
        }
        let g_off = entry.size;
        global_locs.insert(gid, (bkind, g_off));
        if is_bss {
            entry.size += g.size.max(1);
            continue;
        }
        let mut cursor = g_off;
        for item in items {
            match item {
                LirDataItem::Bytes(b) => {
                    entry.bytes.extend_from_slice(b);
                    cursor += u64::try_from(b.len()).unwrap_or(0);
                }
                LirDataItem::Zero(n) => {
                    entry
                        .bytes
                        .resize(entry.bytes.len() + usize::try_from(*n).unwrap_or(0), 0);
                    cursor += *n;
                }
                LirDataItem::Reloc {
                    target: sym_ref,
                    addend,
                    width,
                } => {
                    let w = usize::from(*width);
                    let rkind = if *width == 8 {
                        RelocKind::Absolute64
                    } else {
                        RelocKind::Absolute32
                    };
                    if is_pe {
                        let raw = (*addend as u64).to_le_bytes();
                        entry.bytes.extend_from_slice(&raw[..w]);
                        entry.relocs.push(PendingReloc {
                            offset: cursor,
                            target: *sym_ref,
                            kind: rkind,
                            addend: 0,
                            width: *width,
                            explicit_addend: Some(false),
                            pc_relative: None,
                        });
                    } else {
                        entry.bytes.resize(entry.bytes.len() + w, 0);
                        entry.relocs.push(PendingReloc {
                            offset: cursor,
                            target: *sym_ref,
                            kind: rkind,
                            addend: *addend,
                            width: *width,
                            explicit_addend: None,
                            pc_relative: None,
                        });
                    }
                    cursor += u64::from(*width);
                }
            }
        }
        let min_end = g_off + g.size.max(1);
        if cursor < min_end {
            entry.bytes.resize(usize::try_from(min_end).unwrap_or(0), 0);
            cursor = min_end;
        }
        entry.size = cursor;
    }

    // 3. Build relocatable unwind (`.eh_frame`) and stackmap (`.llvm_stackmaps`) sections.
    let eh_meta =
        (!emitted_frames.is_empty()).then(|| build_eh_frame_relocatable(target, &emitted_frames));
    let stk_meta =
        (!emitted_frames.is_empty()).then(|| build_stackmap_relocatable(target, &emitted_frames));

    // 4. Populate ObjectModule sections (`ObjectKind::Relocatable`).
    let mut obj = ObjectModule::new(format, target.oir_target());
    obj.set_kind(ObjectKind::Relocatable);

    let text_sec = if text.is_empty() {
        None
    } else {
        let name = obj.intern(if is_pe { ".text" } else { "__text" })?;
        let sz = u64::try_from(text.len()).unwrap_or(0);
        Some(obj.add_section(Section {
            name,
            kind: SectionKind::Text,
            address: 0,
            align: 16,
            flags: SectionFlags::code(),
            data: text,
            size: sz,
        })?)
    };

    let mut bucket_secs: HashMap<DataBucket, SectionId> = HashMap::default();
    let mut bucket_relocs: Vec<(SectionId, Vec<PendingReloc>)> = Vec::new();
    for bkind in bucket_order {
        let Some(buf) = buckets.remove(&bkind) else {
            continue;
        };
        let (sname, skind, sflags) = match (is_pe, bkind) {
            (true, DataBucket::RoData) => (
                ".rdata",
                SectionKind::ReadOnlyData,
                SectionFlags::read_only(),
            ),
            (false, DataBucket::RoData) => (
                "__const",
                SectionKind::ReadOnlyData,
                SectionFlags::read_only(),
            ),
            (true, DataBucket::Data) => (".data", SectionKind::Data, SectionFlags::data()),
            (false, DataBucket::Data) => ("__data", SectionKind::Data, SectionFlags::data()),
            (true, DataBucket::Bss) => (".bss", SectionKind::Bss, SectionFlags::data()),
            (false, DataBucket::Bss) => ("__bss", SectionKind::Bss, SectionFlags::data()),
            (true, DataBucket::TData) => {
                (".tls", SectionKind::Data, SectionFlags::data().with_tls())
            }
            (false, DataBucket::TData) => (
                "__thread_data",
                SectionKind::Data,
                SectionFlags::data().with_tls(),
            ),
            (true, DataBucket::TBss) => {
                (".tls$z", SectionKind::Bss, SectionFlags::data().with_tls())
            }
            (false, DataBucket::TBss) => (
                "__thread_bss",
                SectionKind::Bss,
                SectionFlags::data().with_tls(),
            ),
        };
        let name = obj.intern(sname)?;
        let sid = obj.add_section(Section {
            name,
            kind: skind,
            address: 0,
            align: buf.align.clamp(1, 4096),
            flags: sflags,
            data: buf.bytes,
            size: buf.size,
        })?;
        bucket_secs.insert(bkind, sid);
        if !buf.relocs.is_empty() {
            bucket_relocs.push((sid, buf.relocs));
        }
    }

    let eh_sec = if let Some(meta) = &eh_meta {
        let name = obj.intern(if is_pe { ".eh_frame" } else { "__eh_frame" })?;
        let sz = u64::try_from(meta.bytes.len()).unwrap_or(0);
        Some(obj.add_section(Section {
            name,
            kind: SectionKind::Other,
            address: 0,
            align: u64::from(target.ptr_bytes()).max(4),
            flags: SectionFlags::read_only(),
            data: meta.bytes.clone(),
            size: sz,
        })?)
    } else {
        None
    };

    let stk_sec = if let Some(meta) = &stk_meta {
        let name = obj.intern(if is_pe {
            ".llvm_stackmaps"
        } else {
            "__llvm_stackmaps"
        })?;
        let sz = u64::try_from(meta.bytes.len()).unwrap_or(0);
        Some(obj.add_section(Section {
            name,
            kind: SectionKind::Other,
            address: 0,
            align: 8,
            flags: SectionFlags::read_only(),
            data: meta.bytes.clone(),
            size: sz,
        })?)
    } else {
        None
    };

    // 5. Add all function and global symbols (defined, common, and external/undefined).
    let prefix = target.symbol_prefix();
    let mut func_syms: HashMap<LirFuncId, SymbolId> = HashMap::default();
    let mut global_syms: HashMap<LirGlobalId, SymbolId> = HashMap::default();

    for (fid, f) in module.funcs() {
        let raw = module.resolve(f.name)?;
        let sym_name = obj.intern(&format!("{prefix}{raw}"))?;
        let binding = match (is_pe, f.linkage) {
            (_, Linkage::Internal) => SymbolBinding::Local,
            (false, Linkage::Weak) => SymbolBinding::Weak,
            _ => SymbolBinding::Global,
        };
        let entry = if let Some(&off) = func_offs.get(&fid) {
            SymbolEntry {
                name: sym_name,
                value: off,
                size: 0,
                section: text_sec,
                kind: if is_pe {
                    SymbolKind::Function
                } else {
                    SymbolKind::None
                },
                binding,
                flags: SymbolFlags::none(),
            }
        } else {
            SymbolEntry {
                name: sym_name,
                value: 0,
                size: 0,
                section: None,
                kind: if is_pe {
                    SymbolKind::Function
                } else {
                    SymbolKind::None
                },
                binding: if binding == SymbolBinding::Local {
                    SymbolBinding::Global
                } else {
                    binding
                },
                flags: SymbolFlags::undefined(),
            }
        };
        let sid = obj.add_symbol(entry)?;
        func_syms.insert(fid, sid);
    }

    for (gid, g) in module.globals() {
        let raw = module.resolve(g.name)?;
        let sym_name = obj.intern(&format!("{prefix}{raw}"))?;
        let binding = match (is_pe, g.linkage) {
            (_, Linkage::Internal) => SymbolBinding::Local,
            (false, Linkage::Weak) => SymbolBinding::Weak,
            _ => SymbolBinding::Global,
        };
        let entry = if g.is_declaration() {
            SymbolEntry {
                name: sym_name,
                value: 0,
                size: 0,
                section: None,
                kind: SymbolKind::None,
                binding: if binding == SymbolBinding::Local {
                    SymbolBinding::Global
                } else {
                    binding
                },
                flags: SymbolFlags::undefined(),
            }
        } else if g.linkage == Linkage::Common {
            if is_pe {
                SymbolEntry {
                    name: sym_name,
                    value: 1,
                    size: g.size.max(1),
                    section: None,
                    kind: SymbolKind::Object,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::common(),
                }
            } else {
                SymbolEntry {
                    name: sym_name,
                    value: g.size.max(1),
                    size: 0,
                    section: None,
                    kind: SymbolKind::None,
                    binding: SymbolBinding::Global,
                    flags: SymbolFlags::common(),
                }
            }
        } else {
            let (bkind, off) = global_locs[&gid];
            let sec_id = bucket_secs[&bkind];
            let is_tls = matches!(bkind, DataBucket::TData | DataBucket::TBss);
            let kind = if is_tls {
                SymbolKind::Tls
            } else if is_pe {
                SymbolKind::Object
            } else {
                SymbolKind::None
            };
            SymbolEntry {
                name: sym_name,
                value: off,
                size: 0,
                section: Some(sec_id),
                kind,
                binding,
                flags: SymbolFlags::none(),
            }
        };
        let sid = obj.add_symbol(entry)?;
        global_syms.insert(gid, sid);
    }

    // 6. Emit code, data, unwind, and stackmap relocations.
    let resolve_sym_id = |sym: LirSymbolRef| -> SymbolId {
        match sym {
            LirSymbolRef::Func(fid) => func_syms[&fid],
            LirSymbolRef::Global(gid) => global_syms[&gid],
        }
    };

    if let Some(tsec) = text_sec {
        for r in text_relocs {
            let reloc = Relocation {
                section: tsec,
                offset: r.offset,
                symbol: resolve_sym_id(r.target),
                kind: r.kind,
                addend: r.addend,
            };
            let rid = if let Some(pcrel) = r.pc_relative {
                obj.add_format_relocation(reloc, r.width, pcrel)?
            } else {
                obj.add_relocation_with_width(reloc, r.width)?
            };
            if let Some(exp) = r.explicit_addend {
                obj.set_relocation_explicit_addend(rid, exp)?;
            }
        }
    }

    for (sec_id, rels) in bucket_relocs {
        for r in rels {
            let reloc = Relocation {
                section: sec_id,
                offset: r.offset,
                symbol: resolve_sym_id(r.target),
                kind: r.kind,
                addend: r.addend,
            };
            let rid = if let Some(pcrel) = r.pc_relative {
                obj.add_format_relocation(reloc, r.width, pcrel)?
            } else {
                obj.add_relocation_with_width(reloc, r.width)?
            };
            if let Some(exp) = r.explicit_addend {
                obj.set_relocation_explicit_addend(rid, exp)?;
            }
        }
    }

    for (sec_opt, meta_opt) in [(eh_sec, eh_meta), (stk_sec, stk_meta)] {
        if let (Some(sec_id), Some(meta)) = (sec_opt, meta_opt) {
            for (rel_off, width, fid) in meta.relocs {
                let kind = if width == 8 {
                    RelocKind::Absolute64
                } else {
                    RelocKind::Absolute32
                };
                let rid = obj.add_relocation_with_width(
                    Relocation {
                        section: sec_id,
                        offset: rel_off,
                        symbol: func_syms[&fid],
                        kind,
                        addend: 0,
                    },
                    width,
                )?;
                if is_pe {
                    obj.set_relocation_explicit_addend(rid, false)?;
                }
            }
        }
    }

    Ok(obj)
}

/// Mapped Mach-O or COFF relocation parameters returned by [`map_native_code_reloc`].
struct MappedCodeReloc {
    kind: RelocKind,
    width: u8,
    addend: i64,
    explicit_addend: Option<bool>,
    pc_relative: Option<bool>,
}

/// Maps an internal LIR code fixup into a Mach-O or COFF relocation entry, writing any COFF
/// implicit addend directly into `inst_bytes`.
#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "implicit relocation addends intentionally write fixed-width two's-complement fields"
)]
fn map_native_code_reloc(
    format: BinaryFormat,
    target: LirTarget,
    inst_bytes: &mut [u8],
    patch_off: usize,
    kind: RelocKind,
    addend: i64,
    width: u8,
) -> Result<MappedCodeReloc> {
    let mk = |kind, width, addend, explicit_addend, pc_relative| {
        Ok(MappedCodeReloc {
            kind,
            width,
            addend,
            explicit_addend,
            pc_relative,
        })
    };
    match (format, target, kind) {
        // Mach-O AArch64 relocations
        (BinaryFormat::MachO, LirTarget::Aarch64Darwin, RelocKind::Other(282 | 283)) => {
            mk(RelocKind::PltRelative, 4, 0, None, None)
        }
        (BinaryFormat::MachO, LirTarget::Aarch64Darwin, RelocKind::Other(275)) => {
            mk(RelocKind::Other(3), 4, 0, None, Some(true))
        }
        (BinaryFormat::MachO, LirTarget::Aarch64Darwin, RelocKind::Other(277)) => {
            mk(RelocKind::Other(4), 4, 0, None, Some(false))
        }
        // Mach-O x86_64 and i386 relocations
        (BinaryFormat::MachO, LirTarget::X86_64Darwin, RelocKind::PltRelative) => {
            mk(RelocKind::PltRelative, 4, addend, None, None)
        }
        (BinaryFormat::MachO, LirTarget::X86_64Darwin, RelocKind::Relative32)
        | (
            BinaryFormat::MachO,
            LirTarget::X86Darwin,
            RelocKind::PltRelative | RelocKind::Relative32,
        ) => mk(RelocKind::Relative32, 4, addend, None, None),
        (BinaryFormat::MachO, _, RelocKind::Absolute32) => {
            mk(RelocKind::Absolute32, 4, addend, None, None)
        }
        (BinaryFormat::MachO, _, RelocKind::Absolute64) => {
            mk(RelocKind::Absolute64, 8, addend, None, None)
        }
        // COFF AArch64 relocations
        (BinaryFormat::Pe, LirTarget::Aarch64Windows, RelocKind::Other(282 | 283)) => {
            mk(RelocKind::Other(3), 4, 0, Some(false), Some(true))
        }
        (BinaryFormat::Pe, LirTarget::Aarch64Windows, RelocKind::Other(275)) => {
            mk(RelocKind::Other(4), 4, 0, Some(false), Some(true))
        }
        (BinaryFormat::Pe, LirTarget::Aarch64Windows, RelocKind::Other(277)) => {
            mk(RelocKind::Other(6), 4, 0, Some(false), Some(false))
        }
        // COFF x86_64 & i386 PC-relative relocations (end-relative: addend + 4 in section bytes)
        (
            BinaryFormat::Pe,
            LirTarget::X86_64Win64 | LirTarget::X86Windows,
            RelocKind::PltRelative | RelocKind::Relative32,
        ) => {
            let implicit = addend.wrapping_add(4) as u32;
            write_u32_le(inst_bytes, patch_off, implicit)?;
            mk(RelocKind::Relative32, 4, 0, Some(false), None)
        }
        (BinaryFormat::Pe, _, RelocKind::Absolute32) => {
            write_u32_le(inst_bytes, patch_off, addend as u32)?;
            mk(RelocKind::Absolute32, 4, 0, Some(false), None)
        }
        (BinaryFormat::Pe, _, RelocKind::Absolute64) => {
            let Some(dst) = inst_bytes.get_mut(patch_off..patch_off + 8) else {
                return Err(Error::Codegen(
                    "COFF Absolute64 addend out of bounds".to_string(),
                ));
            };
            dst.copy_from_slice(&(addend as u64).to_le_bytes());
            mk(RelocKind::Absolute64, 8, 0, Some(false), None)
        }
        _ => Err(Error::Codegen(format!(
            "unsupported {format:?} code relocation {kind:?} (width {width}) for {target}"
        ))),
    }
}

/// Links a framed [`LirModule`] into a flat freestanding code+data image placed at
/// `(code_base, data_base)` with all intra-module function and global fixups resolved.
///
/// Designed for bare-metal targets and live execution on Stratum's 16 native Rust emulators.
///
/// # Errors
///
/// Returns [`Error::Codegen`] if `module` is not framed, external declarations remain unresolved,
/// or a fixup cannot be patched.
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "lays out globals and functions sequentially and resolves all intra-module relocations for flat bare-metal images"
)]
pub fn emit_flat_image(module: &LirModule, code_base: u64, data_base: u64) -> Result<FlatImage> {
    require_framed(module)?;
    for (_, f) in module.funcs() {
        if f.is_declaration() {
            let name = module.resolve(f.name)?;
            return Err(Error::Codegen(format!(
                "unresolved external function `@{name}` in flat image"
            )));
        }
    }
    for (_, g) in module.globals() {
        if g.is_declaration() {
            let name = module.resolve(g.name)?;
            return Err(Error::Codegen(format!(
                "unresolved external global `@{name}` in flat image"
            )));
        }
    }

    let target = module.target();
    let be = target.is_big_endian();
    let func_align = function_text_align(target);
    if !code_base.is_multiple_of(func_align) {
        return Err(Error::Codegen(format!(
            "flat image code_base {code_base:#x} is not {func_align}-byte aligned for {}",
            target.name()
        )));
    }

    // 1. Lay out globals from `data_base`.
    let mut global_addrs: HashMap<LirGlobalId, u64> = HashMap::default();
    let mut data_len = 0_u64;
    for (gid, g) in module.globals() {
        let align = u64::from(g.align.max(1));
        let rem = data_len % align;
        if rem != 0 {
            data_len += align - rem;
        }
        global_addrs.insert(gid, data_base + data_len);
        data_len += g.size.max(1);
    }

    // 2. Emit every defined function at its exact final address `code_base + offset`.
    let mut func_addrs: HashMap<LirFuncId, u64> = HashMap::default();
    let mut emitted_funcs: Vec<(u64, EmittedFunc)> = Vec::new();
    let mut code_cursor = 0_u64;
    for (fid, _) in module.funcs() {
        let rem = code_cursor % func_align;
        if rem != 0 {
            code_cursor += func_align - rem;
        }
        let fn_addr = code_base + code_cursor;
        let ef = emit_function_for_target(module, fid, fn_addr)?;
        func_addrs.insert(fid, fn_addr);
        let len = ef.total_bytes;
        emitted_funcs.push((code_cursor, ef));
        code_cursor += len;
    }

    let resolve_sym = |sym: LirSymbolRef| -> u64 {
        match sym {
            LirSymbolRef::Func(fid) => func_addrs[&fid],
            LirSymbolRef::Global(gid) => global_addrs[&gid],
        }
    };

    // 3. Patch all external and function-local code fixups and flatten instructions into `code`.
    let mut code = Vec::with_capacity(usize::try_from(code_cursor).unwrap_or(0));
    for (fn_off, ef) in emitted_funcs {
        let target_len = usize::try_from(fn_off).unwrap_or(0);
        if code.len() < target_len {
            code.resize(target_len, 0);
        }
        let mut local_label_addrs: HashMap<u32, u64> = HashMap::default();
        let mut lbl_cursor = fn_off;
        for einst in &ef.insts {
            for &lid in &einst.local_labels {
                local_label_addrs.insert(lid, code_base + lbl_cursor);
            }
            lbl_cursor += u64::try_from(einst.bytes.len()).unwrap_or(0);
        }
        let mut cursor = fn_off;
        for mut einst in ef.insts {
            let inst_addr = code_base + cursor;
            for fx in einst.fixups {
                #[expect(clippy::cast_sign_loss, reason = "wrapping relocation addend")]
                let sym_addr = resolve_sym(fx.target).wrapping_add(fx.addend as u64);
                let patch_off = usize::try_from(fx.offset).unwrap_or(0);
                patch_flat_fixup(
                    target,
                    be,
                    &mut einst.bytes,
                    patch_off,
                    inst_addr,
                    sym_addr,
                    fx.kind,
                    fx.width,
                )?;
            }
            for lfx in einst.local_fixups {
                #[expect(clippy::cast_sign_loss, reason = "wrapping relocation addend")]
                let sym_addr = local_label_addrs[&lfx.label_id].wrapping_add(lfx.addend as u64);
                let patch_off = usize::try_from(lfx.offset).unwrap_or(0);
                patch_flat_fixup(
                    target,
                    be,
                    &mut einst.bytes,
                    patch_off,
                    inst_addr,
                    sym_addr,
                    lfx.kind,
                    lfx.width,
                )?;
            }
            cursor += u64::try_from(einst.bytes.len()).unwrap_or(0);
            code.extend_from_slice(&einst.bytes);
        }
    }

    // 4. Materialize `data` and patch static global pointer relocations.
    let mut data = vec![0_u8; usize::try_from(data_len).unwrap_or(0)];
    for (gid, g) in module.globals() {
        for items in g.items.as_slice() {
            let mut off = usize::try_from(global_addrs[&gid] - data_base).unwrap_or(0);
            for item in items {
                match item {
                    LirDataItem::Bytes(b) => {
                        data[off..off + b.len()].copy_from_slice(b);
                        off += b.len();
                    }
                    LirDataItem::Zero(n) => {
                        off += usize::try_from(*n).unwrap_or(0);
                    }
                    LirDataItem::Reloc {
                        target: sym_ref,
                        addend,
                        width,
                    } => {
                        #[expect(clippy::cast_sign_loss, reason = "wrapping relocation addend")]
                        let addr = resolve_sym(*sym_ref).wrapping_add(*addend as u64);
                        let w = usize::from(*width);
                        if be {
                            let raw = addr.to_be_bytes();
                            data[off..off + w].copy_from_slice(&raw[8 - w..]);
                        } else {
                            let raw = addr.to_le_bytes();
                            data[off..off + w].copy_from_slice(&raw[..w]);
                        }
                        off += w;
                    }
                }
            }
        }
    }

    Ok(FlatImage {
        code,
        data,
        func_addrs,
        global_addrs,
    })
}

#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::indexing_slicing,
    reason = "patches architecture-specific flat image relocations across all flat-image ISAs"
)]
fn patch_flat_fixup(
    target: LirTarget,
    be: bool,
    bytes: &mut [u8],
    patch_off: usize,
    inst_addr: u64,
    sym_addr: u64,
    kind: RelocKind,
    width: u8,
) -> Result<()> {
    match (target, kind) {
        // eBPF LDDW (16 bytes, R_BPF_64_64 = 1 at offset 0): split 64-bit address into imm_lo at +4 and imm_hi at +12
        (LirTarget::BpfEl | LirTarget::BpfEb, RelocKind::Other(1)) => {
            let lo = sym_addr as u32;
            let hi = (sym_addr >> 32) as u32;
            if be {
                bytes[patch_off + 4..patch_off + 8].copy_from_slice(&lo.to_be_bytes());
                bytes[patch_off + 12..patch_off + 16].copy_from_slice(&hi.to_be_bytes());
            } else {
                bytes[patch_off + 4..patch_off + 8].copy_from_slice(&lo.to_le_bytes());
                bytes[patch_off + 12..patch_off + 16].copy_from_slice(&hi.to_le_bytes());
            }
        }
        // eBPF PC-relative call (8 bytes): slot delta `(sym_addr - (inst_addr + 8)) / 8`
        (LirTarget::BpfEl | LirTarget::BpfEb, RelocKind::Other(10)) => {
            let next_pc = inst_addr.wrapping_add(8);
            let slots = ((sym_addr as i64) - (next_pc as i64)) / 8;
            let imm = slots as i32;
            let enc = if be {
                imm.to_be_bytes()
            } else {
                imm.to_le_bytes()
            };
            bytes[4..8].copy_from_slice(&enc);
        }
        // DLX HI16 (1) / LM32 R_LM32_HI16 (4) (BE 16-bit immediate at +2)
        (LirTarget::DlxElf, RelocKind::Other(1)) | (LirTarget::Lm32Elf, RelocKind::Other(4)) => {
            let hi = (sym_addr >> 16) as u16;
            bytes[patch_off..patch_off + 2].copy_from_slice(&hi.to_be_bytes());
        }
        // DLX LO16 (2) / LM32 R_LM32_LO16 (5) (BE 16-bit immediate at +2)
        (LirTarget::DlxElf, RelocKind::Other(2)) | (LirTarget::Lm32Elf, RelocKind::Other(5)) => {
            let lo = sym_addr as u16;
            bytes[patch_off..patch_off + 2].copy_from_slice(&lo.to_be_bytes());
        }
        // DLX 26-bit byte PC-relative JAL (addend already -4)
        (LirTarget::DlxElf, RelocKind::Other(3)) => {
            let disp = (sym_addr.wrapping_sub(inst_addr) as u32) & 0x03ff_ffff;
            let w = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            bytes[0..4].copy_from_slice(&((w & 0xfc00_0000) | disp).to_be_bytes());
        }
        // LM32 R_LM32_CALL (7): 26-bit word PC-relative CALLI from insn_pc
        (LirTarget::Lm32Elf, RelocKind::Other(7)) => {
            let words = (((sym_addr as i64) - (inst_addr as i64)) >> 2) as u32;
            let w = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            bytes[0..4].copy_from_slice(&((w & 0xfc00_0000) | (words & 0x03ff_ffff)).to_be_bytes());
        }
        // AVR LDI lo8 / hi8 (R_AVR_LO8_LDI=6, R_AVR_HI8_LDI=7, R_AVR_LO8_LDI_PM=12, R_AVR_HI8_LDI_PM=13)
        (LirTarget::AvrElf, RelocKind::Other(6 | 7 | 12 | 13)) => {
            let val = if matches!(kind, RelocKind::Other(12 | 13)) {
                sym_addr / 2
            } else {
                sym_addr
            };
            let k = if matches!(kind, RelocKind::Other(6 | 12)) {
                val as u8
            } else {
                (val >> 8) as u8
            };
            let w = u16::from_le_bytes([bytes[0], bytes[1]]);
            let patched = (w & 0xf0f0) | ((u16::from(k) & 0xf0) << 4) | (u16::from(k) & 0x0f);
            bytes[0..2].copy_from_slice(&patched.to_le_bytes());
        }
        // AVR R_AVR_CALL (18): 4-byte JMP / CALL word address at instruction offset 0
        (LirTarget::AvrElf, RelocKind::Other(18)) => {
            let word_addr = crate::isel::checked_abs_branch_addr("AVR", sym_addr, 1, 16)? as u16;
            bytes[patch_off + 2..patch_off + 4].copy_from_slice(&word_addr.to_le_bytes());
        }
        // 8-bit lo8 / hi8 immediates (6502, M6800/05/09, MCS-51, MCS-48)
        (
            LirTarget::Mos6502Elf
            | LirTarget::M6800Elf
            | LirTarget::M6805Elf
            | LirTarget::M6809Elf
            | LirTarget::Mcs51Elf
            | LirTarget::Mcs48Elf,
            RelocKind::Other(20),
        ) => {
            bytes[patch_off] = sym_addr as u8;
        }
        (
            LirTarget::Mos6502Elf
            | LirTarget::M6800Elf
            | LirTarget::M6805Elf
            | LirTarget::M6809Elf
            | LirTarget::Mcs51Elf
            | LirTarget::Mcs48Elf,
            RelocKind::Other(21),
        ) => {
            bytes[patch_off] = (sym_addr >> 8) as u8;
        }
        // MCS-48 11-bit CALL (0x14) / JMP (0x04): preserve low 5 opcode bits
        (LirTarget::Mcs48Elf, RelocKind::Other(30)) => {
            let addr11 = crate::isel::checked_abs_branch_addr("MCS-48", sym_addr, 0, 11)?;
            let hi3 = ((addr11 >> 8) & 0x07) as u8;
            bytes[0] = (bytes[0] & 0x1f) | (hi3 << 5);
            bytes[1] = addr11 as u8;
        }
        // Raw 2- or 4-byte absolute address fields across flat-image targets
        (_, RelocKind::Absolute32)
        | (LirTarget::Rl78Elf, RelocKind::Other(3))
        | (LirTarget::M68hc11Elf, RelocKind::Other(5))
        | (
            LirTarget::MoxieElf
            | LirTarget::Msp430Elf
            | LirTarget::Pdp11Elf
            | LirTarget::Z80Elf
            | LirTarget::I8085Elf
            | LirTarget::Mos6502Elf
            | LirTarget::Wdc65816Elf
            | LirTarget::M6800Elf
            | LirTarget::M6805Elf
            | LirTarget::M6809Elf
            | LirTarget::Mcs51Elf
            | LirTarget::Z8kElf
            | LirTarget::XgateElf,
            RelocKind::Other(1 | 2),
        ) => {
            if width == 2 {
                let v = sym_addr as u16;
                let enc = if be { v.to_be_bytes() } else { v.to_le_bytes() };
                bytes[patch_off..patch_off + 2].copy_from_slice(&enc);
            } else {
                let v = sym_addr as u32;
                let enc = if be { v.to_be_bytes() } else { v.to_le_bytes() };
                bytes[patch_off..patch_off + 4].copy_from_slice(&enc);
            }
        }
        _ => {
            return Err(Error::Codegen(format!(
                "unsupported flat-image relocation {kind:?} for {target}"
            )));
        }
    }
    Ok(())
}

/// Emits a self-contained freestanding executable binary that invokes `entry_fn` and passes its
/// integer return value to the OS `exit` syscall (or exports `entry_fn` for WebAssembly).
///
/// Supported targets:
/// - [`LirTarget::Aarch64Darwin`] -> ad-hoc signed 64-bit Mach-O executable (`svc #0x80` `SYS_EXIT`)
/// - [`LirTarget::Aarch64Linux`] -> 64-bit ELF executable (`svc #0` Linux `exit` #93)
/// - [`LirTarget::X86_64SysV`] -> 64-bit ELF executable (`syscall` Linux `exit` #60)
/// - [`LirTarget::Wasm32`] / [`LirTarget::Wasm64`] -> standalone `.wasm` module (`wasmtime`-ready)
///
/// # Errors
///
/// Returns [`Error::Unsupported`] for other targets or [`Error::Codegen`] if `entry_fn` is
/// missing, external declarations remain unresolved, or binary layout fails.
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "links intra-module code and data sections and builds a freestanding Mach-O, ELF, or Wasm executable; every module id is pre-mapped and A64 bl imm26 intentionally masks displacement"
)]
pub fn emit_executable_bytes(module: &LirModule, entry_fn: &str) -> Result<Vec<u8>> {
    #[derive(Clone, Copy)]
    enum ExecTarget {
        Aarch64Darwin,
        Aarch64Linux,
        X86_64SysV,
    }
    #[derive(Clone, Copy)]
    enum ExecDataKind {
        Data,
        TData,
        TBss,
    }

    require_framed(module)?;
    let target = module.target();
    if matches!(target, LirTarget::Wasm32 | LirTarget::Wasm64) {
        let _ = module
            .find_func(entry_fn)
            .ok_or_else(|| Error::Codegen(format!("entry function `@{entry_fn}` not found")))?;
        return emit_native_object_bytes(module);
    }

    let exec_target = match target {
        LirTarget::Aarch64Darwin => ExecTarget::Aarch64Darwin,
        LirTarget::Aarch64Linux => ExecTarget::Aarch64Linux,
        LirTarget::X86_64SysV => ExecTarget::X86_64SysV,
        _ => {
            return Err(Error::Unsupported(
                "freestanding executable emission supports aarch64-apple-darwin, aarch64-linux-gnu, x86_64-linux-gnu, wasm32, and wasm64",
            ));
        }
    };
    let entry_fid = module
        .find_func(entry_fn)
        .ok_or_else(|| Error::Codegen(format!("entry function `@{entry_fn}` not found")))?;
    for (_, f) in module.funcs() {
        if f.is_declaration() {
            let name = module.resolve(f.name)?;
            return Err(Error::Codegen(format!(
                "unresolved external function `@{name}` in freestanding executable"
            )));
        }
    }
    for (_, g) in module.globals() {
        if g.is_declaration() {
            let name = module.resolve(g.name)?;
            return Err(Error::Codegen(format!(
                "unresolved external global `@{name}` in freestanding executable"
            )));
        }
    }

    // 1. Lay out regular globals into `.data`, initialized TLS globals into `.tdata`/`__thread_data`,
    //    and zero-initialized TLS globals into `.tbss`/`__thread_bss`.
    let mut global_locs: HashMap<LirGlobalId, (ExecDataKind, u64)> = HashMap::default();
    let mut data_reloc_locs: Vec<(ExecDataKind, u64)> = Vec::new();
    let mut data_len = 0_u64;
    let mut tdata_len = 0_u64;
    let mut tbss_len = 0_u64;
    let mut tdata_align = 1_u64;
    let mut tbss_align = 1_u64;
    let mut tls_align = 16_u64;
    for (gid, g) in module.globals() {
        let align = u64::from(g.align.max(1)).next_power_of_two().min(4096);
        let (kind, cursor_ref) = match g.section {
            LirSection::TData => {
                tdata_align = tdata_align.max(align);
                tls_align = tls_align.max(align);
                (ExecDataKind::TData, &mut tdata_len)
            }
            LirSection::TBss => {
                tbss_align = tbss_align.max(align);
                tls_align = tls_align.max(align);
                (ExecDataKind::TBss, &mut tbss_len)
            }
            LirSection::RoData | LirSection::Data | LirSection::Bss => {
                (ExecDataKind::Data, &mut data_len)
            }
        };
        let rem = *cursor_ref % align;
        if rem != 0 {
            *cursor_ref += align - rem;
        }
        let g_off = *cursor_ref;
        global_locs.insert(gid, (kind, g_off));
        if !matches!(kind, ExecDataKind::TBss) {
            for items in g.items.as_slice() {
                let mut cursor = g_off;
                for item in items {
                    match item {
                        LirDataItem::Bytes(b) => cursor += u64::try_from(b.len()).unwrap_or(0),
                        LirDataItem::Zero(n) => cursor += *n,
                        LirDataItem::Reloc { width, .. } => {
                            if *width == 8 {
                                data_reloc_locs.push((kind, cursor));
                            }
                            cursor += u64::from(*width);
                        }
                    }
                }
            }
        }
        *cursor_ref += g.size.max(1);
    }
    let has_tls = tdata_len > 0 || tbss_len > 0;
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

    // 2. Emit trampoline placeholder + all defined functions, tracking each function's text offset.
    let trampoline_len: u64 = match exec_target {
        ExecTarget::Aarch64Darwin if !data_reloc_locs.is_empty() => {
            4 * (9 + 5 * u64::try_from(data_reloc_locs.len()).unwrap_or(0))
        }
        ExecTarget::Aarch64Linux if has_tls => 32,
        ExecTarget::Aarch64Darwin | ExecTarget::Aarch64Linux => 12,
        ExecTarget::X86_64SysV if has_tls => 39,
        ExecTarget::X86_64SysV => 14,
    };

    let mut emitted_funcs: Vec<(LirFuncId, u64, EmittedFunc)> = Vec::new();
    let mut emitted_frames: Vec<EmittedFrameInfo> = Vec::new();
    let mut func_text_offs: HashMap<LirFuncId, u64> = HashMap::default();
    let mut text_len = trampoline_len;
    for (fid, func) in module.funcs() {
        let ef = emit_function_for_target(module, fid, 0)?;
        func_text_offs.insert(fid, text_len);
        let len = ef.total_bytes;
        emitted_frames.push(EmittedFrameInfo::from_func(
            fid,
            func,
            text_len,
            len,
            ef.call_sites.clone(),
        ));
        emitted_funcs.push((fid, text_len, ef));
        text_len += len;
    }

    let probe_eh_len = if emitted_frames.is_empty() {
        0
    } else {
        build_eh_frame_linked(target, 0, 0, &emitted_frames).len()
    };
    let probe_stk_len = if emitted_frames.is_empty() {
        0
    } else {
        build_stackmap_linked(target, 0, &emitted_frames).len()
    };

    // 3. Determine exact runtime virtual addresses of text, unwind/stackmap, data, and TLS segments.
    let (text_base, eh_base, data_base, tdata_base, tbss_base, tcb_vaddr) = match exec_target {
        ExecTarget::Aarch64Darwin => {
            let probe_text = vec![0_u8; usize::try_from(text_len).unwrap_or(0)];
            let probe_eh = (probe_eh_len > 0).then(|| vec![0_u8; probe_eh_len]);
            let probe_stk = (probe_stk_len > 0).then(|| vec![0_u8; probe_stk_len]);
            let probe_data =
                (data_len > 0).then(|| vec![0_u8; usize::try_from(data_len).unwrap_or(0)]);
            let probe_tls_data =
                (tdata_len > 0).then(|| vec![0_u8; usize::try_from(tdata_len).unwrap_or(0)]);
            let probe = build_macho_exec(
                probe_text,
                probe_eh,
                probe_stk,
                probe_data,
                probe_tls_data,
                tbss_len,
                tls_align,
                0,
            )?;
            let raw = stratum_macho::write(&probe)?;
            let parsed = stratum_macho::read(&raw)?;
            let mut text_addr = 0_u64;
            let mut eh_addr = 0_u64;
            let mut data_addr = 0_u64;
            let mut tls_data_addr = 0_u64;
            let mut tls_bss_addr = 0_u64;
            for (_, sec) in parsed.sections() {
                let sname = parsed.resolve(sec.name)?;
                match sname {
                    "__text" => text_addr = sec.address,
                    "__eh_frame" => eh_addr = sec.address,
                    "__data" => data_addr = sec.address,
                    "__thread_data" => tls_data_addr = sec.address,
                    "__thread_bss" => tls_bss_addr = sec.address,
                    _ => {}
                }
            }
            (
                text_addr,
                eh_addr,
                data_addr,
                tls_data_addr,
                tls_bss_addr,
                0,
            )
        }
        ExecTarget::Aarch64Linux | ExecTarget::X86_64SysV => {
            let page = ELF_PAGE_SIZE;
            let text_addr = ELF_LOAD_BASE + page;
            let text_aligned = stratum_mir::align_up(text_len.max(1), page);
            let ro_addr = text_addr + text_aligned;
            let ro_total = u64::try_from(probe_eh_len + probe_stk_len).unwrap_or(0);
            let data_addr = if ro_total > 0 {
                ro_addr + stratum_mir::align_up(ro_total, page)
            } else {
                ro_addr
            };
            let tls_addr = if data_len > 0 {
                data_addr + stratum_mir::align_up(data_len, page)
            } else {
                data_addr
            };
            let tls_bss_addr = tls_addr + tbss_rel_off;
            let tcb = match exec_target {
                ExecTarget::X86_64SysV => tls_addr + tls_memsz,
                ExecTarget::Aarch64Linux => tls_addr.wrapping_sub(16),
                ExecTarget::Aarch64Darwin => 0,
            };
            (text_addr, ro_addr, data_addr, tls_addr, tls_bss_addr, tcb)
        }
    };

    let resolve_sym_vaddr = |sym: LirSymbolRef| -> u64 {
        match sym {
            LirSymbolRef::Func(fid) => text_base + func_text_offs[&fid],
            LirSymbolRef::Global(gid) => match global_locs[&gid] {
                (ExecDataKind::Data, off) => data_base + off,
                (ExecDataKind::TData, off) => tdata_base + off,
                (ExecDataKind::TBss, off) => tbss_base + off,
            },
        }
    };

    // 4. Assemble final `.text` bytes with trampoline and patched intra-module fixups.
    let mut text_bytes = Vec::with_capacity(usize::try_from(text_len).unwrap_or(0));
    let entry_vaddr = text_base + func_text_offs[&entry_fid];
    match exec_target {
        ExecTarget::Aarch64Darwin => {
            if !data_reloc_locs.is_empty() {
                text_bytes.extend_from_slice(&0x1000_0010_u32.to_le_bytes());
                let hw0 = (text_base & 0xffff) as u32;
                let hw1 = ((text_base >> 16) & 0xffff) as u32;
                let hw2 = ((text_base >> 32) & 0xffff) as u32;
                let hw3 = ((text_base >> 48) & 0xffff) as u32;
                text_bytes.extend_from_slice(&(0xD280_0011_u32 | (hw0 << 5)).to_le_bytes());
                text_bytes.extend_from_slice(&(0xF2A0_0011_u32 | (hw1 << 5)).to_le_bytes());
                text_bytes.extend_from_slice(&(0xF2C0_0011_u32 | (hw2 << 5)).to_le_bytes());
                text_bytes.extend_from_slice(&(0xF2E0_0011_u32 | (hw3 << 5)).to_le_bytes());
                text_bytes.extend_from_slice(&0xCB11_0211_u32.to_le_bytes());
                for &(dkind, rel_off) in &data_reloc_locs {
                    let slot_vaddr = match dkind {
                        ExecDataKind::Data => data_base + rel_off,
                        ExecDataKind::TData => tdata_base + rel_off,
                        ExecDataKind::TBss => tbss_base + rel_off,
                    };
                    let adrp_pc = text_base + u64::try_from(text_bytes.len()).unwrap_or(0);
                    let page_delta = ((slot_vaddr & !0xfff).wrapping_sub(adrp_pc & !0xfff)) >> 12;
                    let immlo = (page_delta as u32) & 0x3;
                    let immhi = ((page_delta >> 2) as u32) & 0x7_ffff;
                    let adrp = 0x9000_0010_u32 | (immlo << 29) | (immhi << 5);
                    let add = 0x9100_0210_u32 | (((slot_vaddr as u32) & 0xfff) << 10);
                    text_bytes.extend_from_slice(&adrp.to_le_bytes());
                    text_bytes.extend_from_slice(&add.to_le_bytes());
                    text_bytes.extend_from_slice(&0xF940_020F_u32.to_le_bytes());
                    text_bytes.extend_from_slice(&0x8B11_01EF_u32.to_le_bytes());
                    text_bytes.extend_from_slice(&0xF900_020F_u32.to_le_bytes());
                }
            }
            let bl_pc = text_base + u64::try_from(text_bytes.len()).unwrap_or(0);
            let bl_delta = entry_vaddr.wrapping_sub(bl_pc);
            let bl_word = 0x9400_0000_u32 | (((bl_delta >> 2) as u32) & 0x03ff_ffff);
            text_bytes.extend_from_slice(&bl_word.to_le_bytes());
            text_bytes.extend_from_slice(&0xD280_0030_u32.to_le_bytes());
            text_bytes.extend_from_slice(&0xD400_1001_u32.to_le_bytes());
        }
        ExecTarget::Aarch64Linux => {
            if has_tls {
                let hw0 = (tcb_vaddr & 0xffff) as u32;
                let hw1 = ((tcb_vaddr >> 16) & 0xffff) as u32;
                let hw2 = ((tcb_vaddr >> 32) & 0xffff) as u32;
                let hw3 = ((tcb_vaddr >> 48) & 0xffff) as u32;
                text_bytes.extend_from_slice(&(0xD280_0010_u32 | (hw0 << 5)).to_le_bytes());
                text_bytes.extend_from_slice(&(0xF2A0_0010_u32 | (hw1 << 5)).to_le_bytes());
                text_bytes.extend_from_slice(&(0xF2C0_0010_u32 | (hw2 << 5)).to_le_bytes());
                text_bytes.extend_from_slice(&(0xF2E0_0010_u32 | (hw3 << 5)).to_le_bytes());
                // msr tpidr_el0, x16
                text_bytes.extend_from_slice(&0xD51B_D050_u32.to_le_bytes());
            }
            let bl_pc = text_base + u64::try_from(text_bytes.len()).unwrap_or(0);
            let bl_delta = entry_vaddr.wrapping_sub(bl_pc);
            let bl_word = 0x9400_0000_u32 | (((bl_delta >> 2) as u32) & 0x03ff_ffff);
            text_bytes.extend_from_slice(&bl_word.to_le_bytes());
            let movz_x8_93 = 0xD280_0008_u32 | (93 << 5);
            text_bytes.extend_from_slice(&movz_x8_93.to_le_bytes());
            text_bytes.extend_from_slice(&0xD400_0001_u32.to_le_bytes());
        }
        ExecTarget::X86_64SysV => {
            if has_tls {
                // movabs $tcb_vaddr, %rsi
                text_bytes.extend_from_slice(&[0x48, 0xBE]);
                text_bytes.extend_from_slice(&tcb_vaddr.to_le_bytes());
                // movq %rsi, (%rsi)   (self-pointer at %fs:0)
                text_bytes.extend_from_slice(&[0x48, 0x89, 0x36]);
                // movl $0x1002, %edi  (ARCH_SET_FS)
                text_bytes.extend_from_slice(&[0xBF, 0x02, 0x10, 0x00, 0x00]);
                // movl $158, %eax     (SYS_arch_prctl)
                text_bytes.extend_from_slice(&[0xB8, 0x9E, 0x00, 0x00, 0x00]);
                // syscall
                text_bytes.extend_from_slice(&[0x0F, 0x05]);
            }
            let call_next_pc = text_base + u64::try_from(text_bytes.len()).unwrap_or(0) + 5;
            let rel = entry_vaddr.wrapping_sub(call_next_pc);
            let rel32 = rel as u32;
            text_bytes.push(0xE8);
            text_bytes.extend_from_slice(&rel32.to_le_bytes());
            text_bytes.extend_from_slice(&[0x89, 0xC7]);
            text_bytes.extend_from_slice(&[0xB8, 0x3C, 0x00, 0x00, 0x00]);
            text_bytes.extend_from_slice(&[0x0F, 0x05]);
        }
    }

    for (_, fn_off, ef) in emitted_funcs {
        let mut cursor = fn_off;
        for mut einst in ef.insts {
            let inst_vaddr = text_base + cursor;
            for fx in einst.fixups {
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "relocation addend applied with two's-complement wrapping"
                )]
                let sym_vaddr = resolve_sym_vaddr(fx.target).wrapping_add(fx.addend as u64);
                let patch_off = usize::try_from(fx.offset).unwrap_or(0);
                let patch_vaddr = inst_vaddr + fx.offset;
                patch_exec_fixup(
                    target,
                    &mut einst.bytes,
                    patch_off,
                    patch_vaddr,
                    sym_vaddr,
                    tcb_vaddr,
                    fx.kind,
                )?;
            }
            cursor += u64::try_from(einst.bytes.len()).unwrap_or(0);
            text_bytes.extend_from_slice(&einst.bytes);
        }
    }

    // 5. Materialize `.data` and `.tdata` bytes and patch static data relocations.
    let mut data_buf = (data_len > 0).then(|| vec![0_u8; usize::try_from(data_len).unwrap_or(0)]);
    let mut tdata_buf =
        (tdata_len > 0).then(|| vec![0_u8; usize::try_from(tdata_len).unwrap_or(0)]);
    for (gid, g) in module.globals() {
        let (dkind, base_off) = global_locs[&gid];
        let target_buf = match dkind {
            ExecDataKind::Data => data_buf.as_mut(),
            ExecDataKind::TData => tdata_buf.as_mut(),
            ExecDataKind::TBss => None,
        };
        let Some(buf) = target_buf else {
            continue;
        };
        for items in g.items.as_slice() {
            let mut off = usize::try_from(base_off).unwrap_or(0);
            for item in items {
                match item {
                    LirDataItem::Bytes(b) => {
                        buf[off..off + b.len()].copy_from_slice(b);
                        off += b.len();
                    }
                    LirDataItem::Zero(n) => {
                        off += usize::try_from(*n).unwrap_or(0);
                    }
                    LirDataItem::Reloc {
                        target: sym_ref,
                        addend,
                        width,
                    } => {
                        #[expect(
                            clippy::cast_sign_loss,
                            reason = "static pointer addend applied with wrapping arithmetic"
                        )]
                        let addr = resolve_sym_vaddr(*sym_ref).wrapping_add(*addend as u64);
                        let w = usize::from(*width);
                        let raw = addr.to_le_bytes();
                        buf[off..off + w].copy_from_slice(&raw[..w]);
                        off += w;
                    }
                }
            }
        }
    }

    let eh_bytes = if emitted_frames.is_empty() {
        None
    } else {
        Some(build_eh_frame_linked(
            target,
            eh_base,
            text_base,
            &emitted_frames,
        ))
    };
    let stk_bytes = if emitted_frames.is_empty() {
        None
    } else {
        Some(build_stackmap_linked(target, text_base, &emitted_frames))
    };

    // 6. Serialize final executable container.
    match exec_target {
        ExecTarget::Aarch64Darwin => {
            let obj = build_macho_exec(
                text_bytes, eh_bytes, stk_bytes, data_buf, tdata_buf, tbss_len, tls_align,
                text_base,
            )?;
            Ok(stratum_macho::write(&obj)?)
        }
        ExecTarget::Aarch64Linux | ExecTarget::X86_64SysV => {
            let obj = build_elf_exec(
                target,
                text_base,
                text_bytes,
                eh_base,
                eh_bytes,
                stk_bytes,
                data_base,
                data_buf,
                tdata_base,
                tdata_buf,
                tdata_align,
                tbss_base,
                tbss_len,
                tbss_align,
                tls_memsz,
                tls_align,
            )?;
            Ok(stratum_elf::write(&obj)?)
        }
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "hardware relocation bitfields intentionally extract fixed-width subfields"
)]
fn patch_exec_fixup(
    target: LirTarget,
    bytes: &mut [u8],
    patch_off: usize,
    patch_vaddr: u64,
    sym_vaddr: u64,
    tcb_vaddr: u64,
    kind: RelocKind,
) -> Result<()> {
    match (target, kind) {
        (
            LirTarget::X86_64SysV
            | LirTarget::X86_64Darwin
            | LirTarget::X86_64Win64
            | LirTarget::X86Darwin
            | LirTarget::X86Windows,
            RelocKind::PltRelative | RelocKind::Relative32,
        ) => {
            let disp = sym_vaddr.wrapping_sub(patch_vaddr) as u32;
            write_u32_le(bytes, patch_off, disp)?;
        }
        (LirTarget::X86_64SysV, RelocKind::Other(23)) => {
            // R_X86_64_TPOFF32: signed offset from `%fs:0` TCB (`sym_vaddr - tcb_vaddr`)
            let tpoff = sym_vaddr.wrapping_sub(tcb_vaddr) as u32;
            write_u32_le(bytes, patch_off, tpoff)?;
        }
        (LirTarget::X86Darwin | LirTarget::X86Windows, RelocKind::Absolute32) => {
            write_u32_le(bytes, patch_off, sym_vaddr as u32)?;
        }
        (
            LirTarget::Aarch64Darwin | LirTarget::Aarch64Linux | LirTarget::Aarch64Windows,
            RelocKind::Other(282 | 283),
        ) => {
            let mut word = read_u32_le(bytes, patch_off)?;
            let delta = sym_vaddr.wrapping_sub(patch_vaddr);
            word = (word & 0xfc00_0000) | (((delta >> 2) as u32) & 0x03ff_ffff);
            write_u32_le(bytes, patch_off, word)?;
        }
        (
            LirTarget::Aarch64Darwin | LirTarget::Aarch64Linux | LirTarget::Aarch64Windows,
            RelocKind::Other(275),
        ) => {
            let mut word = read_u32_le(bytes, patch_off)?;
            let s_page = sym_vaddr & !0xfff;
            let p_page = patch_vaddr & !0xfff;
            let page_delta = s_page.wrapping_sub(p_page) >> 12;
            let immlo = (page_delta as u32) & 0x3;
            let immhi = ((page_delta >> 2) as u32) & 0x7_ffff;
            word = (word & 0x9f00_001f) | (immlo << 29) | (immhi << 5);
            write_u32_le(bytes, patch_off, word)?;
        }
        (
            LirTarget::Aarch64Darwin | LirTarget::Aarch64Linux | LirTarget::Aarch64Windows,
            RelocKind::Other(277),
        ) => {
            let mut word = read_u32_le(bytes, patch_off)?;
            let lo12 = (sym_vaddr as u32) & 0xfff;
            word = (word & 0xffc0_03ff) | (lo12 << 10);
            write_u32_le(bytes, patch_off, word)?;
        }
        (LirTarget::Aarch64Linux, RelocKind::Other(549)) => {
            // R_AARCH64_TLSLE_ADD_TPREL_HI12
            let mut word = read_u32_le(bytes, patch_off)?;
            let tprel = sym_vaddr.wrapping_sub(tcb_vaddr);
            let hi12 = ((tprel >> 12) as u32) & 0xfff;
            word = (word & 0xffc0_03ff) | (hi12 << 10);
            write_u32_le(bytes, patch_off, word)?;
        }
        (LirTarget::Aarch64Linux, RelocKind::Other(551)) => {
            // R_AARCH64_TLSLE_ADD_TPREL_LO12_NC
            let mut word = read_u32_le(bytes, patch_off)?;
            let tprel = sym_vaddr.wrapping_sub(tcb_vaddr);
            let lo12 = (tprel as u32) & 0xfff;
            word = (word & 0xffc0_03ff) | (lo12 << 10);
            write_u32_le(bytes, patch_off, word)?;
        }
        _ => {
            return Err(Error::Codegen(format!(
                "unsupported freestanding relocation {kind:?} for {target}"
            )));
        }
    }
    Ok(())
}

fn read_u32_le(bytes: &[u8], off: usize) -> Result<u32> {
    let Some(s) = bytes.get(off..off + 4) else {
        return Err(Error::Codegen("fixup patch out of bounds".to_string()));
    };
    #[expect(
        clippy::indexing_slicing,
        reason = "slice length is guaranteed to be 4"
    )]
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn write_u32_le(bytes: &mut [u8], off: usize, word: u32) -> Result<()> {
    let Some(dst) = bytes.get_mut(off..off + 4) else {
        return Err(Error::Codegen("fixup patch out of bounds".to_string()));
    };
    dst.copy_from_slice(&word.to_le_bytes());
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "constructs a Mach-O executable with text, unwind/stackmap, data, and TLS sections"
)]
fn build_macho_exec(
    text: Vec<u8>,
    eh_frame: Option<Vec<u8>>,
    stackmap: Option<Vec<u8>>,
    data: Option<Vec<u8>>,
    tdata: Option<Vec<u8>>,
    tbss_len: u64,
    tls_align: u64,
    entry: u64,
) -> Result<ObjectModule> {
    let mut obj = ObjectModule::new(BinaryFormat::MachO, LirTarget::Aarch64Darwin.oir_target());
    let text_name = obj.intern("__text")?;
    let text_sz = u64::try_from(text.len()).unwrap_or(0);
    obj.add_section(Section {
        name: text_name,
        kind: SectionKind::Text,
        address: entry,
        align: 16,
        flags: SectionFlags::code(),
        data: text,
        size: text_sz,
    })?;
    if let Some(eh) = eh_frame {
        let eh_name = obj.intern("__eh_frame")?;
        let eh_sz = u64::try_from(eh.len()).unwrap_or(0);
        obj.add_section(Section {
            name: eh_name,
            kind: SectionKind::Other,
            address: 0,
            align: 8,
            flags: SectionFlags::read_only(),
            data: eh,
            size: eh_sz,
        })?;
    }
    if let Some(stk) = stackmap {
        let stk_name = obj.intern("__llvm_stackmaps")?;
        let stk_sz = u64::try_from(stk.len()).unwrap_or(0);
        obj.add_section(Section {
            name: stk_name,
            kind: SectionKind::Other,
            address: 0,
            align: 8,
            flags: SectionFlags::read_only(),
            data: stk,
            size: stk_sz,
        })?;
    }
    if let Some(db) = data {
        let data_name = obj.intern("__data")?;
        let data_sz = u64::try_from(db.len()).unwrap_or(0);
        obj.add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: 0,
            align: 16,
            flags: SectionFlags::data(),
            data: db,
            size: data_sz,
        })?;
    }
    if let Some(td) = tdata {
        let td_name = obj.intern("__thread_data")?;
        let td_sz = u64::try_from(td.len()).unwrap_or(0);
        obj.add_section(Section {
            name: td_name,
            kind: SectionKind::Data,
            address: 0,
            align: tls_align.max(16),
            flags: SectionFlags::data().with_tls(),
            data: td,
            size: td_sz,
        })?;
    }
    if tbss_len > 0 {
        let tb_name = obj.intern("__thread_bss")?;
        obj.add_section(Section {
            name: tb_name,
            kind: SectionKind::Bss,
            address: 0,
            align: tls_align.max(16),
            flags: SectionFlags::data().with_tls(),
            data: Vec::new(),
            size: tbss_len,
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
    reason = "constructs an ELF executable with text, unwind/stackmap, data, and PT_TLS segments"
)]
fn build_elf_exec(
    target: LirTarget,
    text_base: u64,
    text: Vec<u8>,
    ro_base: u64,
    eh_frame: Option<Vec<u8>>,
    stackmap: Option<Vec<u8>>,
    data_base: u64,
    data: Option<Vec<u8>>,
    tls_base: u64,
    tdata: Option<Vec<u8>>,
    tdata_align: u64,
    tbss_base: u64,
    tbss_len: u64,
    tbss_align: u64,
    tls_memsz: u64,
    tls_align: u64,
) -> Result<ObjectModule> {
    let page = ELF_PAGE_SIZE;
    let mut obj = ObjectModule::new(BinaryFormat::Elf, target.oir_target());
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
    if eh_frame.is_some() || stackmap.is_some() {
        let mut ro_secs = Vec::new();
        let mut ro_cursor = ro_base;
        if let Some(eh) = eh_frame {
            let eh_name = obj.intern(".eh_frame")?;
            let eh_sz = u64::try_from(eh.len()).unwrap_or(0);
            let eh_sec = obj.add_section(Section {
                name: eh_name,
                kind: SectionKind::ReadOnlyData,
                address: ro_cursor,
                align: page,
                flags: SectionFlags::read_only(),
                data: eh,
                size: eh_sz,
            })?;
            ro_secs.push(eh_sec);
            ro_cursor += eh_sz;
        }
        if let Some(stk) = stackmap {
            let stk_name = obj.intern(".llvm_stackmaps")?;
            let stk_sz = u64::try_from(stk.len()).unwrap_or(0);
            let stk_align = if ro_secs.is_empty() { page } else { 8 };
            let stk_sec = obj.add_section(Section {
                name: stk_name,
                kind: SectionKind::ReadOnlyData,
                address: ro_cursor,
                align: stk_align,
                flags: SectionFlags::read_only(),
                data: stk,
                size: stk_sz,
            })?;
            ro_secs.push(stk_sec);
            ro_cursor += stk_sz;
        }
        obj.add_segment(Segment {
            name: seg_name,
            address: ro_base,
            vm_size: ro_cursor - ro_base,
            flags: SectionFlags::read_only(),
            sections: ro_secs,
        });
    }
    if let Some(db) = data {
        let data_name = obj.intern(".data")?;
        let data_sz = u64::try_from(db.len()).unwrap_or(0);
        let data_sec = obj.add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: data_base,
            align: page,
            flags: SectionFlags::data(),
            data: db,
            size: data_sz,
        })?;
        obj.add_segment(Segment {
            name: seg_name,
            address: data_base,
            vm_size: data_sz,
            flags: SectionFlags::data(),
            sections: vec![data_sec],
        });
    }
    if tls_memsz > 0 {
        let mut tls_secs = Vec::new();
        let tdata_len = tdata
            .as_ref()
            .map_or(0_u64, |b| u64::try_from(b.len()).unwrap_or(0));
        if let Some(td) = tdata {
            let td_name = obj.intern(".tdata")?;
            let td_sec = obj.add_section(Section {
                name: td_name,
                kind: SectionKind::Data,
                address: tls_base,
                align: tdata_align.max(1),
                flags: SectionFlags::data().with_tls(),
                data: td,
                size: tdata_len,
            })?;
            tls_secs.push(td_sec);
        }
        if tbss_len > 0 {
            let tb_name = obj.intern(".tbss")?;
            let tb_sec = obj.add_section(Section {
                name: tb_name,
                kind: SectionKind::Bss,
                address: tbss_base,
                align: tbss_align.max(1),
                flags: SectionFlags::data().with_tls(),
                data: Vec::new(),
                size: tbss_len,
            })?;
            tls_secs.push(tb_sec);
        }
        let mut seg_vm_size = tls_memsz;
        if target == LirTarget::X86_64SysV {
            // Reserve the 16-byte Variant-II TCB slot immediately after the TLS block.
            let bss_name = obj.intern(".bss")?;
            let bss_sec = obj.add_section(Section {
                name: bss_name,
                kind: SectionKind::Bss,
                address: tls_base + tls_memsz,
                align: 16,
                flags: SectionFlags::data(),
                data: Vec::new(),
                size: 16,
            })?;
            tls_secs.push(bss_sec);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[expect(
        clippy::too_many_lines,
        reason = "exercises backend decode errors, fixup errors, and unlowered parallel copy diagnostics"
    )]
    #[test]
    fn backend_encode_decode_and_fixup_errors() {
        for (target, sample) in [
            (LirTarget::X86_64SysV, vec![0x90]),
            (
                LirTarget::Aarch64Linux,
                0xD503_201F_u32.to_le_bytes().to_vec(),
            ),
            (
                LirTarget::Riscv64Linux,
                0x0000_0013_u32.to_le_bytes().to_vec(),
            ),
        ] {
            let backend = backend_for_family(target.isa_family());
            let mut asm = AsmModule::from_target_spec(target.oir_target());
            let decoded = decode_instruction(target, backend, &mut asm, &sample).unwrap();
            let reencoded = backend.encode_instruction(&asm, &decoded).unwrap();
            assert_ne!(reencoded.len(), 0);

            assert!(decode_instruction(target, backend, &mut asm, &[]).is_err());
            if target == LirTarget::X86_64SysV {
                // Two NOP bytes passed as one instruction: consumed 1 != 2 -> error.
                assert!(decode_instruction(target, backend, &mut asm, &[0x90, 0x90]).is_err());
            } else {
                // Truncated 1-byte slice on 4-byte RISC ISA: decoder returns None -> error.
                assert!(decode_instruction(target, backend, &mut asm, &[0xff]).is_err());
            }
        }

        // Exercise backend decode_instruction returning `Err(...)` (target mismatch).
        {
            let dlx_backend = backend_for_family(LirTarget::DlxElf.isa_family());
            let mut wrong_asm = AsmModule::from_target_spec(LirTarget::X86_64SysV.oir_target());
            assert!(
                decode_instruction(
                    LirTarget::DlxElf,
                    dlx_backend,
                    &mut wrong_asm,
                    &[0, 0, 0, 0]
                )
                .is_err()
            );
        }

        let mut buf = [0_u8; 2];
        assert!(read_u32_le(&buf, 0).is_err());
        assert!(write_u32_le(&mut buf, 0, 1).is_err());
        assert!(
            patch_exec_fixup(
                LirTarget::Riscv64Linux,
                &mut [0_u8; 4],
                0,
                0,
                0,
                0,
                RelocKind::Absolute64,
            )
            .is_err()
        );
        assert!(
            patch_flat_fixup(
                LirTarget::Riscv64Linux,
                false,
                &mut [0_u8; 4],
                0,
                0,
                0,
                RelocKind::PltRelative,
                4,
            )
            .is_err()
        );
        // MCS-48 11-bit ROM address overflow and AVR R_AVR_CALL alignment/overflow errors.
        assert!(
            patch_flat_fixup(
                LirTarget::Mcs48Elf,
                false,
                &mut [0x14, 0x00],
                0,
                0,
                0x800,
                RelocKind::Other(30),
                2,
            )
            .is_err()
        );
        assert!(
            patch_flat_fixup(
                LirTarget::AvrElf,
                false,
                &mut [0x0e, 0x94, 0x00, 0x00],
                0,
                0,
                0x101,
                RelocKind::Other(18),
                4,
            )
            .is_err()
        );
        assert!(
            patch_flat_fixup(
                LirTarget::AvrElf,
                false,
                &mut [0x0e, 0x94, 0x00, 0x00],
                0,
                0,
                0x2_0000,
                RelocKind::Other(18),
                4,
            )
            .is_err()
        );
        // AArch64 R_AARCH64_JUMP26 (282) patches `b` displacement cleanly.
        let mut a64_b = 0x1400_0000_u32.to_le_bytes();
        patch_exec_fixup(
            LirTarget::Aarch64Linux,
            &mut a64_b,
            0,
            0x1000,
            0x1010,
            0,
            RelocKind::Other(282),
        )
        .unwrap();
        assert_eq!(u32::from_le_bytes(a64_b), 0x1400_0004);

        // Exercise AbiLocation helpers on both variants.
        let reg_loc = crate::target::AbiLocation::Reg(crate::target::PhysReg::gpr(0));
        let stack_loc = crate::target::AbiLocation::Stack(8);
        assert!(reg_loc.reg_opt().is_some());
        assert!(reg_loc.stack_opt().is_none());
        assert!(stack_loc.reg_opt().is_none());
        assert_eq!(stack_loc.stack_opt(), Some(8));

        // Exercise defensive unlowered ParallelCopy checks directly inside each selector.
        let sp = Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 0);
        for target in [
            LirTarget::ArmLinux,
            LirTarget::X86Linux,
            LirTarget::DlxElf,
            LirTarget::Wasm32,
        ] {
            let mut m = LirModule::new(target);
            let fn_name = m.intern("pc").unwrap();
            let mut f = crate::model::LirFunction::new(fn_name, Linkage::External, sp);
            let v0 = f
                .add_vreg(crate::inst::LirType::I32, crate::target::RegRole::General)
                .unwrap();
            let v1 = f
                .add_vreg(crate::inst::LirType::I32, crate::target::RegRole::General)
                .unwrap();
            #[expect(
                clippy::indexing_slicing,
                reason = "test targets have at least two allocatable GPRs"
            )]
            {
                f.vreg_mut(v0).assigned =
                    Some(crate::inst::Allocation::Reg(target.allocatable_gprs()[0]));
                f.vreg_mut(v1).assigned =
                    Some(crate::inst::Allocation::Reg(target.allocatable_gprs()[1]));
            }
            let bb = f.add_block(None, sp).unwrap();
            f.entry = Some(bb);
            f.append_inst(
                bb,
                crate::inst::LirInstKind::ParallelCopy(vec![(v1, v0)]),
                sp,
            )
            .unwrap();
            f.set_terminator(bb, crate::inst::LirTerm::Return(vec![]));
            let fid = m.add_func(f).unwrap();
            m.set_stage(LirStage::Framed);
            if target == LirTarget::Wasm32 {
                assert!(crate::isel::wasm::emit_wasm_object(&m).is_err());
            } else {
                assert!(emit_function_for_target(&m, fid, 0).is_err());
            }
        }
    }

    #[test]
    fn macho_external_global_handling() {
        let sp = Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 0);
        let mut m = LirModule::new(LirTarget::Aarch64Darwin);
        let ext_n = m.intern("ext_g").unwrap();
        let _unused_ext = m
            .add_global(crate::model::LirGlobal {
                name: ext_n,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 8,
                align: 8,
                items: None,
                span: sp,
            })
            .unwrap();
        let def_n = m.intern("def_g").unwrap();
        let _def_gid = m
            .add_global(crate::model::LirGlobal {
                name: def_n,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 8,
                align: 8,
                items: Some(vec![LirDataItem::Bytes(1_u64.to_le_bytes().to_vec())]),
                span: sp,
            })
            .unwrap();
        let fn_n = m.intern("f").unwrap();
        let mut f = crate::model::LirFunction::new(fn_n, Linkage::External, sp);
        let bb = f.add_block(None, sp).unwrap();
        f.entry = Some(bb);
        f.set_terminator(bb, crate::inst::LirTerm::Return(vec![]));
        let _ = m.add_func(f).unwrap();
        crate::compile_lir(&mut m).unwrap();
        // Relocatable Mach-O preserves both defined and undefined external globals.
        let obj1 = emit_object(&m, BinaryFormat::MachO).unwrap();
        assert_eq!(obj1.kind(), ObjectKind::Relocatable);
        let bytes1 = stratum_macho::write(&obj1).unwrap();
        assert_eq!(
            stratum_macho::read(&bytes1).unwrap().kind(),
            ObjectKind::Relocatable
        );

        // Referencing an external global in code succeeds in relocatable MH_OBJECT with
        // Mach-O PAGE21/PAGEOFF12 relocations, while freestanding executable emission rejects it.
        let mut m2 = LirModule::new(LirTarget::Aarch64Darwin);
        let missing_n = m2.intern("missing_g").unwrap();
        let missing_gid = m2
            .add_global(crate::model::LirGlobal {
                name: missing_n,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 8,
                align: 8,
                items: None,
                span: sp,
            })
            .unwrap();
        let caller_n = m2.intern("g").unwrap();
        let mut f2 = crate::model::LirFunction::new(caller_n, Linkage::External, sp);
        let p = f2
            .add_vreg(crate::inst::LirType::Ptr, crate::target::RegRole::General)
            .unwrap();
        let rloc = crate::target::AbiLocation::Reg(crate::target::PhysReg::gpr(0));
        f2.returns = vec![crate::model::FuncRetSpec {
            ty: crate::inst::LirType::Ptr,
            loc: rloc,
        }];
        let bb2 = f2.add_block(None, sp).unwrap();
        f2.entry = Some(bb2);
        f2.append_inst(
            bb2,
            crate::inst::LirInstKind::GlobalAddr {
                dst: p,
                global: missing_gid,
            },
            sp,
        )
        .unwrap();
        f2.set_terminator(
            bb2,
            crate::inst::LirTerm::Return(vec![crate::inst::CallRet { vreg: p, loc: rloc }]),
        );
        let _ = m2.add_func(f2).unwrap();
        crate::compile_lir(&mut m2).unwrap();
        let obj2 = emit_object(&m2, BinaryFormat::MachO).unwrap();
        assert_eq!(obj2.kind(), ObjectKind::Relocatable);
        assert!(obj2.relocation_count() >= 2);
        let bytes2 = stratum_macho::write(&obj2).unwrap();
        assert_eq!(
            stratum_macho::read(&bytes2).unwrap().relocation_count(),
            obj2.relocation_count()
        );
        assert!(emit_executable_bytes(&m2, "g").is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "verifies TLS emission across ELF, Mach-O, PE, and Wasm for TData, TBss, and declarations"
    )]
    fn native_code_emission_supports_thread_local_globals() {
        let sp = Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 0);
        for (section, items) in [
            (
                LirSection::TData,
                Some(vec![LirDataItem::Bytes(7_u32.to_le_bytes().to_vec())]),
            ),
            (LirSection::TBss, Some(vec![LirDataItem::Zero(4)])),
            (LirSection::TBss, None),
        ] {
            for (target, fmt) in [
                (LirTarget::X86_64SysV, BinaryFormat::Elf),
                (LirTarget::Aarch64Darwin, BinaryFormat::MachO),
                (LirTarget::X86_64Win64, BinaryFormat::Pe),
                (LirTarget::Wasm32, BinaryFormat::Wasm),
            ] {
                let mut m = LirModule::new(target);
                let gname = m.intern("tls_var").unwrap();
                let gid = m
                    .add_global(crate::model::LirGlobal {
                        name: gname,
                        linkage: Linkage::External,
                        section,
                        size: 4,
                        align: 4,
                        items: items.clone(),
                        span: sp,
                    })
                    .unwrap();
                let fname = m.intern("main").unwrap();
                let mut f = crate::model::LirFunction::new(fname, Linkage::External, sp);
                let ptr_v = f
                    .add_vreg(crate::inst::LirType::Ptr, crate::target::RegRole::General)
                    .unwrap();
                let val_v = f
                    .add_vreg(crate::inst::LirType::I32, crate::target::RegRole::General)
                    .unwrap();
                let rloc = target.assign_ret_location(crate::target::RegClass::Gpr);
                f.returns = vec![crate::model::FuncRetSpec {
                    ty: crate::inst::LirType::I32,
                    loc: rloc,
                }];
                let bb = f.add_block(None, sp).unwrap();
                f.entry = Some(bb);
                f.append_inst(
                    bb,
                    crate::inst::LirInstKind::GlobalAddr {
                        dst: ptr_v,
                        global: gid,
                    },
                    sp,
                )
                .unwrap();
                f.append_inst(
                    bb,
                    crate::inst::LirInstKind::Load {
                        dst: val_v,
                        addr: crate::inst::AddrMode::BaseOffset {
                            base: ptr_v,
                            offset: 0,
                        },
                        size: crate::inst::MemSize::B4,
                        volatile: false,
                    },
                    sp,
                )
                .unwrap();
                f.set_terminator(
                    bb,
                    crate::inst::LirTerm::Return(vec![crate::inst::CallRet {
                        vreg: val_v,
                        loc: rloc,
                    }]),
                );
                let _ = m.add_func(f).unwrap();
                crate::compile_lir(&mut m).unwrap();

                let obj = emit_object(&m, fmt).unwrap();
                let native = emit_native_object_bytes(&m).unwrap();
                assert_ne!(native, [] as [u8; 0]);
                if fmt != BinaryFormat::Wasm {
                    assert!(lower_to_asm(&m).is_ok());
                    assert!(emit_elf_bytes(&m).is_ok());
                    if items.is_some() {
                        assert!(
                            obj.sections().any(|(_, s)| s.flags.tls),
                            "{target}: expected TLS section in {fmt:?} object"
                        );
                    }
                }
                if items.is_some() && fmt != BinaryFormat::Pe {
                    let exe = emit_executable_bytes(&m, "main").unwrap();
                    assert_ne!(exe, [] as [u8; 0]);
                    if fmt == BinaryFormat::Elf {
                        let parsed = stratum_elf::read(&exe).unwrap();
                        assert!(parsed.tls_template().is_some());
                    } else if fmt == BinaryFormat::MachO {
                        let parsed = stratum_macho::read(&exe).unwrap();
                        assert!(parsed.tls_template().is_some());
                    }
                }
            }
        }
    }

    fn build_two_fn_flat_module(
        target: LirTarget,
        extras: u64,
        sp: Span,
    ) -> (LirModule, LirFuncId, LirFuncId) {
        let mut m = LirModule::new(target);
        let gname = m.intern("g").unwrap();
        let gid = m
            .add_global(crate::model::LirGlobal {
                name: gname,
                linkage: Linkage::External,
                section: LirSection::Data,
                size: 4,
                align: 4,
                items: Some(vec![LirDataItem::Bytes(vec![1, 2, 3, 4])]),
                span: sp,
            })
            .unwrap();

        let f0_name = m.intern("f0").unwrap();
        let mut f0 = crate::model::LirFunction::new(f0_name, Linkage::External, sp);
        let ret_reg = *target.gpr_ret_regs().first().unwrap();
        f0.returns.push(crate::model::FuncRetSpec {
            ty: crate::inst::LirType::I32,
            loc: crate::target::AbiLocation::Reg(ret_reg),
        });
        let b0 = f0.add_block(None, sp).unwrap();
        f0.entry = Some(b0);
        let mut acc = f0
            .add_vreg(crate::inst::LirType::I32, crate::target::RegRole::General)
            .unwrap();
        f0.append_inst(
            b0,
            crate::inst::LirInstKind::ConstInt { dst: acc, value: 1 },
            sp,
        )
        .unwrap();
        for k in 0..extras {
            let c = f0
                .add_vreg(crate::inst::LirType::I32, crate::target::RegRole::General)
                .unwrap();
            let next = f0
                .add_vreg(crate::inst::LirType::I32, crate::target::RegRole::General)
                .unwrap();
            f0.append_inst(
                b0,
                crate::inst::LirInstKind::ConstInt {
                    dst: c,
                    value: k + 2,
                },
                sp,
            )
            .unwrap();
            f0.append_inst(
                b0,
                crate::inst::LirInstKind::IntBin {
                    op: crate::inst::IntBinOp::Add,
                    width: crate::inst::IntWidth::I32,
                    dst: next,
                    lhs: acc,
                    rhs: c,
                },
                sp,
            )
            .unwrap();
            acc = next;
        }
        f0.set_terminator(
            b0,
            crate::inst::LirTerm::Return(vec![crate::inst::CallRet {
                vreg: acc,
                loc: crate::target::AbiLocation::Reg(ret_reg),
            }]),
        );
        let fid0 = m.add_func(f0).unwrap();

        let f1_name = m.intern("f1").unwrap();
        let mut f1 = crate::model::LirFunction::new(f1_name, Linkage::External, sp);
        f1.returns.push(crate::model::FuncRetSpec {
            ty: crate::inst::LirType::Ptr,
            loc: crate::target::AbiLocation::Reg(ret_reg),
        });
        let b1 = f1.add_block(None, sp).unwrap();
        f1.entry = Some(b1);
        let dst = f1
            .add_vreg(crate::inst::LirType::Ptr, crate::target::RegRole::General)
            .unwrap();
        f1.append_inst(
            b1,
            crate::inst::LirInstKind::GlobalAddr { dst, global: gid },
            sp,
        )
        .unwrap();
        f1.set_terminator(
            b1,
            crate::inst::LirTerm::Return(vec![crate::inst::CallRet {
                vreg: dst,
                loc: crate::target::AbiLocation::Reg(ret_reg),
            }]),
        );
        let fid1 = m.add_func(f1).unwrap();
        crate::compile_lir(&mut m).unwrap();
        (m, fid0, fid1)
    }

    #[test]
    fn flat_image_aligns_functions_and_rejects_unaligned_code_base() {
        let sp = Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 0);
        for target in [LirTarget::McoreElf, LirTarget::SuperHLinux] {
            let mut saw_padded = false;
            // Vary the number of instructions in `f0` so at least one variant yields `len % 4 == 2`.
            for extras in 0_u64..=3 {
                let (m, fid0, fid1) = build_two_fn_flat_module(target, extras, sp);

                // Unaligned code_base must be rejected.
                assert!(matches!(
                    emit_flat_image(&m, 0x1002, 0x2000),
                    Err(Error::Codegen(_))
                ));

                let ef0 = emit_function_for_target(&m, fid0, 0x1000).unwrap();
                let img = emit_flat_image(&m, 0x1000, 0x2000).unwrap();
                assert_eq!(img.func_addrs.get(&fid0).copied(), Some(0x1000));
                let f1_addr = img.func_addrs.get(&fid1).copied().unwrap();
                assert_eq!(
                    f1_addr % 4,
                    0,
                    "{target}: f1 address must be 4-byte aligned"
                );
                let f1_off = usize::try_from(f1_addr - 0x1000).unwrap();
                let f0_len = usize::try_from(ef0.total_bytes).unwrap();
                if f0_len % 4 == 2 {
                    saw_padded = true;
                    assert_eq!(f1_off, f0_len + 2);
                    assert_eq!(img.code.get(f0_len..f1_off), Some(&[0, 0][..]));
                }
                // Verify the 32-bit patched literal-pool word for `&g` (0x2000) resides at a 4-byte aligned offset in f1.
                let g_bytes = 0x2000_u32.to_le_bytes();
                let f1_slice = img.code.get(f1_off..).unwrap();
                let lit_pos = f1_slice
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .position(|w| w == &g_bytes);
                assert!(
                    lit_pos.is_some(),
                    "{target}: expected 4-byte aligned literal pool word for global address"
                );
            }
            assert!(
                saw_padded,
                "{target}: expected at least one function length == 2 (mod 4) to exercise alignment padding"
            );
        }
    }

    #[test]
    fn tic6x_text_section_and_functions_are_32_byte_aligned() {
        let sp = Span::new(stratum_diagnostics::FileId::from_raw(0), 0, 0);
        let (m, _, _) = build_two_fn_flat_module(LirTarget::Tic6xElf, 0, sp);
        let asm = lower_to_asm(&m).unwrap();
        let text_sec = asm
            .sections()
            .find(|(_, s)| s.kind == SectionKind::Text)
            .unwrap()
            .1;
        assert_eq!(text_sec.align, 32);
        let aligns: Vec<u64> = text_sec
            .items
            .iter()
            .filter_map(|item_id| match asm.item(*item_id) {
                AsmItem::Align(a) => Some(a.bytes),
                _ => None,
            })
            .collect();
        assert_eq!(
            aligns,
            vec![32],
            "multi-function TIC6x module must align subsequent functions to 32-byte fetch packets"
        );
        // Unaligned code_base is rejected for TIC6x flat images.
        assert!(matches!(
            emit_flat_image(&m, 0x1004, 0x2000),
            Err(Error::Codegen(_))
        ));
    }
}

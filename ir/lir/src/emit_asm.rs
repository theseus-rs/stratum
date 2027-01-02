//! `LIR -> ASM -> OIR -> Binary` emission pipeline covering all 83 ISA families (103 target
//! profiles): builds structured [`AsmModule`]s with sections, symbols, fixups, and debug
//! provenance, lowers to [`ObjectModule`] / native binary formats (ELF, Mach-O, PE, Wasm), and
//! supports freestanding executable and bare-metal flat-image linking.

use crate::alloc_prelude::*;
use crate::error::{Error, Result};
use crate::inst::{LirDataItem, LirSymbolRef};
use crate::model::{LirFuncId, LirGlobalId, LirModule, LirSection, LirStage};
use crate::target::LirTarget;
use stratum_asm::{
    AsmBridge as _, AsmItem, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmSymbolId, Data,
    DataValue, Expr, Fixup, Instruction, ObjectLowering, TargetBackend as _,
};
use stratum_asm_targets::{AnyTargetBackend, backend_for_family};
use stratum_diagnostics::Span;
use stratum_mir::Linkage;
use stratum_oir::{
    BinaryFormat, Export, FunctionRecord, LineRecord, ObjectKind, ObjectModule, RelocKind, Section,
    SectionFlags, SectionKind, Segment, SymbolBinding, SymbolEntry, SymbolFlags, SymbolKind,
    TargetSpec,
};
use stratum_utils::HashMap;

const ELF_LOAD_BASE: u64 = 0x40_0000;
const ELF_PAGE_SIZE: u64 = 0x1000;
const PE_SECTION_ALIGN: u64 = 0x1000;
const PE_IMAGE_BASE32: u64 = 0x0040_0000;
const PE_IMAGE_BASE64: u64 = 0x1_4000_0000;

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
}

/// Helper for encoding a machine instruction stream in [`EmittedFunc`].
#[derive(Debug, Default)]
pub(crate) struct CodeEmitter {
    pub(crate) insts: Vec<EmittedInst>,
    pub(crate) byte_offset: u64,
    next_local_label: u32,
    first_error: Option<Error>,
}

impl CodeEmitter {
    pub(crate) fn new() -> Self {
        Self::default()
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

/// Rejects modules containing thread-local globals (`LirSection::TData` / `LirSection::TBss`)
/// during native code/object emission instead of silently degrading them to shared `.data`/`.bss`.
pub(crate) fn reject_tls_globals(module: &LirModule) -> Result<()> {
    if module
        .globals()
        .any(|(_, g)| matches!(g.section, LirSection::TData | LirSection::TBss))
    {
        return Err(Error::Unsupported(
            "thread-local globals in native code emission",
        ));
    }
    Ok(())
}

/// Ensures `module` is compiled to [`LirStage::Framed`], passes strict verification, and contains
/// no unsupported thread-local globals for native code/object emission.
fn require_framed(module: &LirModule) -> Result<()> {
    if module.stage() != LirStage::Framed {
        return Err(Error::Codegen(format!(
            "code emission requires framed LIR (run compile_lir first), found stage {}",
            module.stage().name()
        )));
    }
    crate::verify::verify_module(module)?;
    reject_tls_globals(module)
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
        let (section, sym_offset) = if global.is_declaration() {
            flags.undefined = true;
            (None, 0)
        } else if global.linkage == Linkage::Common {
            (None, u64::from(global.align.max(min_global_align)))
        } else {
            // `require_framed` already rejected `LirSection::TData` / `LirSection::TBss`.
            let sec = if global.section == LirSection::RoData {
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
            } else if global.section == LirSection::Bss {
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
            } else if let Some(s) = data_sec {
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
            };
            (Some(sec), 0)
        };
        let sid = asm.add_symbol(AsmSymbol {
            name,
            section,
            offset: sym_offset,
            size: global.size,
            kind: SymbolKind::Object,
            binding,
            flags,
        })?;
        global_syms.insert(gid, sid);
    }

    let func_align = function_text_align(target);
    let mut text_cursor = 0_u64;
    let mut decode_cache: HashMap<Vec<u8>, Instruction> = HashMap::default();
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

        if global.section == LirSection::Bss {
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

    Ok(asm)
}

/// Lowers a framed [`LirModule`] into an [`ObjectModule`] (`stratum_oir`) in `format`.
///
/// - [`BinaryFormat::Wasm`] emits a complete binary WebAssembly module (`type`, `function`,
///   `table`, `memory`, `global`, `export`, `element`, `code`, `data` sections).
/// - [`BinaryFormat::Elf`] lowers through `ASM` to a relocatable ELF `.o` for all 83 ISA families.
/// - [`BinaryFormat::MachO`] and [`BinaryFormat::Pe`] produce loadable Mach-O / PE images with
///   target sections and symbols ready for `stratum_macho` / `stratum_pe`.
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
        BinaryFormat::MachO => build_native_container_object(module, BinaryFormat::MachO),
        BinaryFormat::Pe => build_native_container_object(module, BinaryFormat::Pe),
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
        let mapped = stratum_oir::Relocation {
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

/// Builds a standalone linked Mach-O or PE [`ObjectModule`] containing `.text`, optional `.data`,
/// patched intra-module code fixups & data relocations, and all defined function/global symbols
/// ready for `stratum_macho::write` / `stratum_pe::write`.
#[expect(
    clippy::too_many_lines,
    clippy::indexing_slicing,
    reason = "links intra-module code/data relocations and populates Mach-O/PE section & symbol tables"
)]
fn build_native_container_object(module: &LirModule, format: BinaryFormat) -> Result<ObjectModule> {
    let target = module.target();

    // 1. Emit all defined functions and record their `.text` offsets.
    let mut emitted_funcs: Vec<(LirFuncId, u64, EmittedFunc)> = Vec::new();
    let mut func_offs: HashMap<LirFuncId, u64> = HashMap::default();
    let mut text_len = 0_u64;
    for (fid, f) in module.funcs() {
        if f.is_declaration() {
            continue;
        }
        let ef = emit_function_for_target(module, fid, 0)?;
        func_offs.insert(fid, text_len);
        let len = ef.total_bytes;
        emitted_funcs.push((fid, text_len, ef));
        text_len += len;
    }
    let empty_nop: &[u8] = if text_len == 0 {
        if target.isa_family() == stratum_asm::IsaFamily::Aarch64 {
            &[0x1F, 0x20, 0x03, 0xD5] // AArch64 nop
        } else {
            &[0x90] // x86 / x86_64 nop
        }
    } else {
        &[]
    };
    let final_text_len = text_len + u64::try_from(empty_nop.len()).unwrap_or(0);

    // 2. Lay out all defined globals into `.data` and record their offsets.
    let mut global_offs: HashMap<LirGlobalId, u64> = HashMap::default();
    let mut data_len = 0_u64;
    for (gid, g) in module.globals() {
        if let Some(items) = &g.items {
            let align = u64::from(g.align.max(1));
            let rem = data_len % align;
            if rem != 0 {
                data_len += align - rem;
            }
            global_offs.insert(gid, data_len);
            let mut items_len = 0_u64;
            for item in items {
                items_len += match item {
                    LirDataItem::Bytes(b) => u64::try_from(b.len()).unwrap_or(0),
                    LirDataItem::Zero(n) => *n,
                    LirDataItem::Reloc { width, .. } => u64::from(*width),
                };
            }
            data_len += items_len.max(g.size);
        }
    }

    // 3. Determine exact section addresses and runtime virtual addresses.
    let (text_name_str, data_name_str, text_sec_addr, data_sec_addr, text_vaddr, data_vaddr) =
        if format == BinaryFormat::MachO {
            let (t_addr, d_addr) = probe_macho_section_addrs(target, final_text_len, data_len)?;
            ("__text", "__data", t_addr, d_addr, t_addr, d_addr)
        } else {
            let image_base = if target.ptr_bytes() == 8 {
                PE_IMAGE_BASE64
            } else {
                PE_IMAGE_BASE32
            };
            let t_rva = PE_SECTION_ALIGN;
            let d_rva = PE_SECTION_ALIGN + stratum_mir::align_up(final_text_len, PE_SECTION_ALIGN);
            (
                ".text",
                ".data",
                t_rva,
                d_rva,
                image_base + t_rva,
                image_base + d_rva,
            )
        };

    let resolve_sym_vaddr =
        |sym: LirSymbolRef| -> Result<u64> {
            match sym {
                LirSymbolRef::Func(fid) => func_offs
                    .get(&fid)
                    .map(|&off| text_vaddr + off)
                    .ok_or_else(|| {
                        let name = module.resolve(module.func(fid).name).unwrap_or("?");
                        Error::Codegen(format!(
                            "unresolved external function `@{name}` in {format:?} image"
                        ))
                    }),
                LirSymbolRef::Global(gid) => global_offs
                    .get(&gid)
                    .map(|&off| data_vaddr + off)
                    .ok_or_else(|| {
                        let name = module.resolve(module.global(gid).name).unwrap_or("?");
                        Error::Codegen(format!(
                            "unresolved external global `@{name}` in {format:?} image"
                        ))
                    }),
            }
        };

    // 4. Patch all intra-module code fixups and assemble `.text`.
    let mut text = Vec::with_capacity(usize::try_from(final_text_len).unwrap_or(0));
    text.extend_from_slice(empty_nop);
    for (_, fn_off, ef) in &emitted_funcs {
        let mut cursor = *fn_off;
        for einst in &ef.insts {
            let mut bytes = einst.bytes.clone();
            let inst_vaddr = text_vaddr + cursor;
            for &fx in &einst.fixups {
                #[expect(
                    clippy::cast_sign_loss,
                    reason = "relocation addend applied with wrapping arithmetic"
                )]
                let sym_vaddr = resolve_sym_vaddr(fx.target)?.wrapping_add(fx.addend as u64);
                let patch_off = usize::try_from(fx.offset).unwrap_or(0);
                let patch_vaddr = inst_vaddr + fx.offset;
                patch_exec_fixup(
                    target,
                    &mut bytes,
                    patch_off,
                    patch_vaddr,
                    sym_vaddr,
                    fx.kind,
                )?;
            }
            cursor += u64::try_from(bytes.len()).unwrap_or(0);
            text.extend_from_slice(&bytes);
        }
    }

    // 5. Materialize `.data` and patch all static data relocations.
    let mut data = vec![0_u8; usize::try_from(data_len).unwrap_or(0)];
    for (gid, g) in module.globals() {
        let Some(items) = &g.items else {
            continue;
        };
        let mut off = usize::try_from(global_offs[&gid]).unwrap_or(0);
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
                    #[expect(
                        clippy::cast_sign_loss,
                        reason = "static pointer addend applied with wrapping arithmetic"
                    )]
                    let addr = resolve_sym_vaddr(*sym_ref)?.wrapping_add(*addend as u64);
                    let w = usize::from(*width);
                    let raw = addr.to_le_bytes();
                    data[off..off + w].copy_from_slice(&raw[..w]);
                    off += w;
                }
            }
        }
    }

    // 6. Populate sections, function symbols, and global symbols in the container ObjectModule.
    let mut obj = ObjectModule::new(format, target.oir_target());
    obj.set_kind(ObjectKind::Executable);
    let text_name = obj.intern(text_name_str)?;
    let text_sz = u64::try_from(text.len()).unwrap_or(0);
    let text_sec = obj.add_section(Section {
        name: text_name,
        kind: SectionKind::Text,
        address: text_sec_addr,
        align: 16,
        flags: SectionFlags::code(),
        data: text,
        size: text_sz,
    })?;
    let data_sec = if data.is_empty() {
        None
    } else {
        let data_name = obj.intern(data_name_str)?;
        let data_sz = u64::try_from(data.len()).unwrap_or(0);
        Some(obj.add_section(Section {
            name: data_name,
            kind: SectionKind::Data,
            address: data_sec_addr,
            align: 16,
            flags: SectionFlags::data(),
            data,
            size: data_sz,
        })?)
    };

    let prefix = target.symbol_prefix();
    for &(fid, off, _) in &emitted_funcs {
        let f = module.func(fid);
        let raw = module.resolve(f.name)?;
        let sym_name = obj.intern(&format!("{prefix}{raw}"))?;
        let binding = if f.linkage == Linkage::Internal {
            SymbolBinding::Local
        } else {
            SymbolBinding::Global
        };
        let value = if format == BinaryFormat::Pe {
            off
        } else {
            text_sec_addr + off
        };
        let (kind, mut flags) = if format == BinaryFormat::MachO {
            (SymbolKind::None, SymbolFlags::none())
        } else {
            (SymbolKind::Function, SymbolFlags::none())
        };
        if format == BinaryFormat::MachO && binding != SymbolBinding::Local {
            flags.exported = true;
            obj.add_export(Export {
                name: sym_name,
                address: value,
                ordinal: None,
            });
        }
        let _ = obj.add_symbol(SymbolEntry {
            name: sym_name,
            value,
            size: 0,
            section: Some(text_sec),
            kind,
            binding,
            flags,
        })?;
    }

    if let Some(dsec) = data_sec {
        for (gid, g) in module.globals() {
            let Some(&off) = global_offs.get(&gid) else {
                continue;
            };
            let raw = module.resolve(g.name)?;
            let sym_name = obj.intern(&format!("{prefix}{raw}"))?;
            let binding = if g.linkage == Linkage::Internal {
                SymbolBinding::Local
            } else {
                SymbolBinding::Global
            };
            let value = if format == BinaryFormat::Pe {
                off
            } else {
                data_sec_addr + off
            };
            let (kind, mut flags) = if format == BinaryFormat::MachO {
                (SymbolKind::None, SymbolFlags::none())
            } else {
                (SymbolKind::Object, SymbolFlags::none())
            };
            if format == BinaryFormat::MachO && binding != SymbolBinding::Local {
                flags.exported = true;
                obj.add_export(Export {
                    name: sym_name,
                    address: value,
                    ordinal: None,
                });
            }
            let _ = obj.add_symbol(SymbolEntry {
                name: sym_name,
                value,
                size: 0,
                section: Some(dsec),
                kind,
                binding,
                flags,
            })?;
        }
    }

    obj.set_entry(text_sec_addr);
    Ok(obj)
}

/// Probes `stratum_macho` with placeholder section buffers of the exact final sizes to obtain the
/// exact `__text` and `__data` virtual addresses that `stratum_macho::write` assigns.
fn probe_macho_section_addrs(
    target: LirTarget,
    text_len: u64,
    data_len: u64,
) -> Result<(u64, u64)> {
    let mut probe = ObjectModule::new(BinaryFormat::MachO, target.oir_target());
    probe.set_kind(ObjectKind::Executable);
    let tn = probe.intern("__text")?;
    probe.add_section(Section {
        name: tn,
        kind: SectionKind::Text,
        address: 0,
        align: 16,
        flags: SectionFlags::code(),
        data: vec![0_u8; usize::try_from(text_len).unwrap_or(0)],
        size: text_len,
    })?;
    if data_len > 0 {
        let dn = probe.intern("__data")?;
        probe.add_section(Section {
            name: dn,
            kind: SectionKind::Data,
            address: 0,
            align: 16,
            flags: SectionFlags::data(),
            data: vec![0_u8; usize::try_from(data_len).unwrap_or(0)],
            size: data_len,
        })?;
    }
    let raw = stratum_macho::write(&probe)?;
    let parsed = stratum_macho::read(&raw)?;
    let mut t_addr = 0_u64;
    let mut d_addr = 0_u64;
    for (_, sec) in parsed.sections() {
        if sec.kind == SectionKind::Text {
            t_addr = sec.address;
        } else {
            d_addr = sec.address;
        }
    }
    Ok((t_addr, d_addr))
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

    // 1. Lay out all globals into one contiguous RW data buffer and collect static pointer
    //    relocation offsets (used by the Darwin PIE startup self-relocation trampoline).
    let mut global_data_offs: HashMap<LirGlobalId, u64> = HashMap::default();
    let mut data_reloc_offs: Vec<u64> = Vec::new();
    let mut data_len = 0_u64;
    for (gid, g) in module.globals() {
        let align = u64::from(g.align.max(1));
        let rem = data_len % align;
        if rem != 0 {
            data_len += align - rem;
        }
        global_data_offs.insert(gid, data_len);
        for items in g.items.as_slice() {
            let mut cursor = data_len;
            for item in items {
                match item {
                    LirDataItem::Bytes(b) => cursor += u64::try_from(b.len()).unwrap_or(0),
                    LirDataItem::Zero(n) => cursor += *n,
                    LirDataItem::Reloc { width, .. } => {
                        if *width == 8 {
                            data_reloc_offs.push(cursor);
                        }
                        cursor += u64::from(*width);
                    }
                }
            }
        }
        data_len += g.size.max(1);
    }

    // 2. Emit trampoline placeholder + all defined functions, tracking each function's text offset.
    let trampoline_len: u64 = match exec_target {
        ExecTarget::Aarch64Darwin if !data_reloc_offs.is_empty() => {
            4 * (9 + 5 * u64::try_from(data_reloc_offs.len()).unwrap_or(0))
        }
        ExecTarget::Aarch64Darwin | ExecTarget::Aarch64Linux => 12,
        ExecTarget::X86_64SysV => 14,
    };

    let mut emitted_funcs: Vec<(LirFuncId, u64, EmittedFunc)> = Vec::new();
    let mut func_text_offs: HashMap<LirFuncId, u64> = HashMap::default();
    let mut text_len = trampoline_len;
    for (fid, _) in module.funcs() {
        let ef = emit_function_for_target(module, fid, 0)?;
        func_text_offs.insert(fid, text_len);
        let len = ef.total_bytes;
        emitted_funcs.push((fid, text_len, ef));
        text_len += len;
    }

    // 3. Determine exact runtime virtual addresses of text and data segments.
    let (text_base, data_base) = match exec_target {
        ExecTarget::Aarch64Darwin => {
            let probe_text = vec![0_u8; usize::try_from(text_len).unwrap_or(0)];
            let probe_data = if data_len > 0 {
                Some(vec![0_u8; usize::try_from(data_len).unwrap_or(0)])
            } else {
                None
            };
            let probe = build_macho_exec(probe_text, probe_data, 0)?;
            let raw = stratum_macho::write(&probe)?;
            let parsed = stratum_macho::read(&raw)?;
            let mut t_addr = 0_u64;
            let mut d_addr = 0_u64;
            for (_, sec) in parsed.sections() {
                if sec.kind == SectionKind::Text {
                    t_addr = sec.address;
                } else {
                    d_addr = sec.address;
                }
            }
            (t_addr, d_addr)
        }
        ExecTarget::Aarch64Linux | ExecTarget::X86_64SysV => {
            let page = ELF_PAGE_SIZE;
            let t_addr = ELF_LOAD_BASE + page;
            let t_aligned = stratum_mir::align_up(text_len.max(1), page);
            let d_addr = t_addr + t_aligned;
            (t_addr, d_addr)
        }
    };

    let resolve_sym_vaddr = |sym: LirSymbolRef| -> u64 {
        match sym {
            LirSymbolRef::Func(fid) => text_base + func_text_offs[&fid],
            LirSymbolRef::Global(gid) => data_base + global_data_offs[&gid],
        }
    };

    // 4. Assemble final `.text` bytes with trampoline and patched intra-module fixups.
    let mut text_bytes = Vec::with_capacity(usize::try_from(text_len).unwrap_or(0));
    let entry_vaddr = text_base + func_text_offs[&entry_fid];
    match exec_target {
        ExecTarget::Aarch64Darwin => {
            if !data_reloc_offs.is_empty() {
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
                for &rel_off in &data_reloc_offs {
                    let slot_vaddr = data_base + rel_off;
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
            let bl_delta = entry_vaddr.wrapping_sub(text_base);
            let bl_word = 0x9400_0000_u32 | (((bl_delta >> 2) as u32) & 0x03ff_ffff);
            text_bytes.extend_from_slice(&bl_word.to_le_bytes());
            let movz_x8_93 = 0xD280_0008_u32 | (93 << 5);
            text_bytes.extend_from_slice(&movz_x8_93.to_le_bytes());
            text_bytes.extend_from_slice(&0xD400_0001_u32.to_le_bytes());
        }
        ExecTarget::X86_64SysV => {
            let rel = entry_vaddr.wrapping_sub(text_base + 5);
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
                    fx.kind,
                )?;
            }
            cursor += u64::try_from(einst.bytes.len()).unwrap_or(0);
            text_bytes.extend_from_slice(&einst.bytes);
        }
    }

    // 5. Materialize `.data` bytes and patch static data relocations.
    let data_bytes = if data_len > 0 {
        let mut buf = vec![0_u8; usize::try_from(data_len).unwrap_or(0)];
        for (gid, g) in module.globals() {
            for items in g.items.as_slice() {
                let mut off = usize::try_from(global_data_offs[&gid]).unwrap_or(0);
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
        Some(buf)
    } else {
        None
    };

    // 6. Serialize final executable container.
    match exec_target {
        ExecTarget::Aarch64Darwin => {
            let obj = build_macho_exec(text_bytes, data_bytes, text_base)?;
            Ok(stratum_macho::write(&obj)?)
        }
        ExecTarget::Aarch64Linux | ExecTarget::X86_64SysV => {
            let obj = build_elf_exec(target, text_base, text_bytes, data_base, data_bytes)?;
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

fn build_macho_exec(text: Vec<u8>, data: Option<Vec<u8>>, entry: u64) -> Result<ObjectModule> {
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
    if entry != 0 {
        obj.set_entry(entry);
    }
    Ok(obj)
}

fn build_elf_exec(
    target: LirTarget,
    text_base: u64,
    text: Vec<u8>,
    data_base: u64,
    data: Option<Vec<u8>>,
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
        // Unreferenced external global declaration is skipped cleanly alongside defined data.
        assert!(emit_object(&m, BinaryFormat::MachO).is_ok());

        // Referencing an external global in code must fail cleanly instead of writing zeroes.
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
        assert!(emit_object(&m2, BinaryFormat::MachO).is_err());
    }

    #[test]
    fn native_code_emission_rejects_thread_local_globals() {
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
                let _ = m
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
                let bb = f.add_block(None, sp).unwrap();
                f.entry = Some(bb);
                f.set_terminator(bb, crate::inst::LirTerm::Return(vec![]));
                let _ = m.add_func(f).unwrap();
                crate::compile_lir(&mut m).unwrap();

                assert!(matches!(lower_to_asm(&m), Err(Error::Unsupported(_))));
                assert!(matches!(emit_object(&m, fmt), Err(Error::Unsupported(_))));
                assert!(matches!(emit_elf_bytes(&m), Err(Error::Unsupported(_))));
                assert!(matches!(
                    emit_native_object_bytes(&m),
                    Err(Error::Unsupported(_))
                ));
                assert!(matches!(
                    emit_flat_image(&m, 0x1000, 0x2000),
                    Err(Error::Unsupported(_))
                ));
                assert!(matches!(
                    emit_executable_bytes(&m, "main"),
                    Err(Error::Unsupported(_))
                ));
                if target == LirTarget::Wasm32 {
                    assert!(matches!(
                        crate::isel::wasm::emit_wasm_object(&m),
                        Err(Error::Unsupported(_))
                    ));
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

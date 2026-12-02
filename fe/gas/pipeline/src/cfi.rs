//! Address-aware DWARF call-frame encoding for the composed GAS pipeline.

use crate::alloc_prelude::*;
use alloc::collections::BTreeMap;
use stratum_asm::{
    AsmItem, AsmModule, AsmSection, AsmSectionId, AsmSymbol, AsmSymbolId, Data, Expr, Fixup,
};
use stratum_diagnostics::{FileId, Span};
use stratum_gas_cfi::{CfiEscapeItem, CfiEscapeKind, CfiOp, DebugModel, Fde};
use stratum_gas_directives::syntax_for_target;
use stratum_gas_expr::{FoldValue, parse_one, try_eval_with_location};
use stratum_gas_layout::Layout;
use stratum_gas_lexer::{TokenKind, lex};
use stratum_oir::{
    Architecture, Endianness, PtrWidth, RelocKind, SectionFlags, SectionKind, SymbolBinding,
    SymbolFlags, SymbolKind,
};

const DW_CFA_ADVANCE_LOC1: u8 = 0x02;
const DW_CFA_ADVANCE_LOC2: u8 = 0x03;
const DW_CFA_ADVANCE_LOC4: u8 = 0x04;
const DW_CFA_OFFSET_EXTENDED: u8 = 0x05;
const DW_CFA_RESTORE_EXTENDED: u8 = 0x06;
const DW_CFA_UNDEFINED: u8 = 0x07;
const DW_CFA_SAME_VALUE: u8 = 0x08;
const DW_CFA_REGISTER: u8 = 0x09;
const DW_CFA_REMEMBER_STATE: u8 = 0x0a;
const DW_CFA_RESTORE_STATE: u8 = 0x0b;
const DW_CFA_DEF_CFA: u8 = 0x0c;
const DW_CFA_DEF_CFA_REGISTER: u8 = 0x0d;
const DW_CFA_DEF_CFA_OFFSET: u8 = 0x0e;
const DW_CFA_OFFSET_EXTENDED_SF: u8 = 0x11;
const DW_CFA_DEF_CFA_SF: u8 = 0x12;
const DW_CFA_DEF_CFA_OFFSET_SF: u8 = 0x13;
const DW_CFA_VAL_OFFSET: u8 = 0x14;
const DW_CFA_VAL_OFFSET_SF: u8 = 0x15;
const DW_CFA_GNU_WINDOW_SAVE: u8 = 0x2d;

#[derive(Clone, Copy, Debug)]
struct CfiTarget {
    endian: Endianness,
    address_size: u8,
    entry_alignment: usize,
    section_alignment: u64,
    code_alignment: u64,
    data_alignment: i128,
    return_column: u32,
    initial_instructions: &'static [u8],
    initial_cfa_offset: Option<i128>,
    fde_pointer_encoding: u8,
    fde_relocation: RelocKind,
    pcrel32_relocation: RelocKind,
    address_relocation: RelocKind,
    dwarf_offset_relocation: RelocKind,
    explicit_addend: bool,
}

const X86_64_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 7, 8, 0x90, 1];
const X86_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 4, 4, 0x88, 1];
const AARCH64_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 31, 0];
const ARM_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 13, 0];
const RISCV_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 2, 0];
const MIPS_INITIAL: &[u8] = &[DW_CFA_DEF_CFA_REGISTER, 29, 0];
const POWERPC64_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 0];
const SYSTEMZ_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0xa0, 1];
const SPARC_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 14, 0];
const SPARC64_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 14, 0xff, 0x0f];
const LOONGARCH_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 3, 0];
const ALPHA_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 30, 0];
const PARISC_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 30, 0];
const IA64_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 12, 0];
const M68K_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 4, 0x98, 1];
const SUPERH_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const XTENSA_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 0];
const MICROBLAZE_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 0];
const CSKY_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 14, 0];
const BPF_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 10, 0];
const ARC_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 28, 0];
const BFIN_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 14, 0];
const CR16_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const CRIS_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 14, 0];
const KVX_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 12, 0];
const AVR_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 32, 0];
const MSP430_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 2, 0x80, 1];
const OR1K_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 0];
const NIOS2_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 27, 0];
const NDS32_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 31, 0];
const V850_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 3, 0];
const RX_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 0, 4, 0x90, 1];
const RL78_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 32, 0];
const PRU_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 2, 0];
const LM32_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 28, 0];
const MOXIE_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 0];
const FT32_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 31, 0];
const TILE_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 54, 0];
const H8300_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 7, 0];
const M32R_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const M32C_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 12, 0];
const M68HC11_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 3, 0];
const FR30_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const FRV_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 0];
const MCORE_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 0, 0];
const MN10300_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 9, 0];
const MEP_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const METAG_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 0, 0];
const SPU_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 0];
const TIC6X_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 31, 0];
const VISIUM_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 23, 0];
const XSTORMY16_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const VAX_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 14, 0];
const CRX_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const D10V_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const D30V_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 63, 0];
const DLX_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 29, 0];
const EPIPHANY_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 13, 0];
const IP2K_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 1, 0];
const IQ2000_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 29, 0];
const MN10200_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 7, 0];
const MT_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 13, 0];
const PJ_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 0, 0];
const S12Z_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 15, 0];
const SCORE_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 0, 0];
const XGATE_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 7, 0];
const HEXAGON_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 29, 0];
const Z80_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 4, 0];
const MMIX_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 0xfe, 0x01, 0];
const NS32K_INITIAL: &[u8] = &[DW_CFA_DEF_CFA, 9, 0];

/// A CFI integration failure that is already tied to the source directive responsible for it.
#[derive(Debug)]
pub(crate) struct EmissionError {
    pub(crate) message: String,
    pub(crate) span: Span,
}

impl EmissionError {
    fn new(message: impl Into<String>, span: Span) -> Self {
        Self {
            message: message.into(),
            span,
        }
    }
}

fn map_emission_error<T, E>(
    result: Result<T, E>,
    message: &'static str,
    span: Span,
) -> Result<T, EmissionError> {
    match result {
        Ok(value) => Ok(value),
        Err(_) => Err(EmissionError::new(message, span)),
    }
}

fn require_emission<T>(
    value: Option<T>,
    message: &'static str,
    span: Span,
) -> Result<T, EmissionError> {
    match value {
        Some(value) => Ok(value),
        None => Err(EmissionError::new(message, span)),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PointerSpec {
    encoding: u8,
    expression: String,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct CieConfig {
    simple: bool,
    return_column: u32,
    signal_frame: bool,
    personality: Option<PointerSpec>,
    lsda: Option<PointerSpec>,
}

#[derive(Clone, Debug)]
enum PlannedTarget {
    Section { section: AsmSectionId, offset: u64 },
    Symbol { name: String, addend: i64 },
}

#[derive(Clone, Debug)]
struct PlannedFixup {
    offset: u64,
    width: u8,
    kind: RelocKind,
    target: PlannedTarget,
    span: Span,
}

#[derive(Clone, Copy, Debug)]
struct ProcedureInstruction {
    source_start: u32,
    source_end: u32,
    section: AsmSectionId,
    traversal_order: usize,
    span: Span,
}

#[derive(Debug, Default)]
struct SectionSourceAddresses {
    after_by_source_end: BTreeMap<u32, u64>,
    offset_by_source_start: BTreeMap<u32, u64>,
}

/// Source-position index shared by every CFI procedure and operation in a module.
///
/// A compiler-generated file can contain one CFI operation per instruction. Building this once
/// avoids rescanning every assembly item for every operation while retaining the old tie-breaking
/// behavior (the last item in module traversal order wins for equal source positions).
#[derive(Debug, Default)]
struct CfiAddressIndex {
    instructions: Vec<ProcedureInstruction>,
    prior_label_sections: BTreeMap<u32, AsmSectionId>,
    sections: BTreeMap<AsmSectionId, SectionSourceAddresses>,
}

impl CfiAddressIndex {
    fn new(module: &AsmModule, layout: &Layout) -> Self {
        let mut index = Self::default();
        let mut traversal_order = 0_usize;
        for (section_id, section) in module.sections() {
            let section_size = layout.section_sizes.get(&section_id).copied().unwrap_or(0);
            let addresses = index.sections.entry(section_id).or_default();
            for (item_index, item_id) in section.items.iter().enumerate() {
                let span = module.span(*item_id);
                let offset = layout.item_offsets.get(item_id).copied().unwrap_or(0);
                let after = section
                    .items
                    .get(item_index.saturating_add(1))
                    .and_then(|next| layout.item_offsets.get(next))
                    .copied()
                    .unwrap_or(section_size);
                addresses.after_by_source_end.insert(span.end(), after);
                addresses
                    .offset_by_source_start
                    .insert(span.start(), offset);
                match module.item(*item_id) {
                    AsmItem::Instruction(_) => index.instructions.push(ProcedureInstruction {
                        source_start: span.start(),
                        source_end: span.end(),
                        section: section_id,
                        traversal_order,
                        span,
                    }),
                    AsmItem::Label(_) => {
                        index.prior_label_sections.insert(span.end(), section_id);
                    }
                    _ => {}
                }
                traversal_order = traversal_order.saturating_add(1);
            }
        }
        index
            .instructions
            .sort_by_key(|instruction| (instruction.source_start, instruction.traversal_order));
        index
    }

    fn procedure_section(&self, fde: &Fde) -> Result<AsmSectionId, EmissionError> {
        let start = fde.start_span.end();
        let end = fde.end_span.start();
        let first = self
            .procedure_instructions(start, end)
            .min_by_key(|instruction| instruction.traversal_order);
        if let Some(first) = first {
            if let Some(other) = self
                .procedure_instructions(start, end)
                .filter(|instruction| instruction.section != first.section)
                .min_by_key(|instruction| instruction.traversal_order)
            {
                return Err(EmissionError::new(
                    "a CFI procedure cannot span multiple code sections",
                    other.span,
                ));
            }
            return Ok(first.section);
        }

        self.prior_label_sections
            .range(..=start)
            .next_back()
            .map(|(_, section)| *section)
            .ok_or_else(|| {
                EmissionError::new(
                    "cannot associate CFI procedure with a code section",
                    fde.start_span,
                )
            })
    }

    fn procedure_instructions(
        &self,
        start: u32,
        end: u32,
    ) -> impl Iterator<Item = &ProcedureInstruction> {
        let begin = self
            .instructions
            .partition_point(|instruction| instruction.source_start < start);
        self.instructions
            .get(begin..)
            .unwrap_or_default()
            .iter()
            .take_while(move |instruction| instruction.source_start <= end)
            .filter(move |instruction| instruction.source_end <= end)
    }

    fn location_in_section(&self, section: AsmSectionId, source_position: u32) -> u64 {
        let Some(addresses) = self.sections.get(&section) else {
            return 0;
        };
        addresses
            .after_by_source_end
            .range(..=source_position)
            .next_back()
            .map(|(_, offset)| *offset)
            .or_else(|| {
                addresses
                    .offset_by_source_start
                    .range(source_position..)
                    .next()
                    .map(|(_, offset)| *offset)
            })
            .unwrap_or(0)
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the exhaustive architecture profile table is kept together for ABI auditing"
)]
fn target_profile(module: &AsmModule, span: Span) -> Result<CfiTarget, EmissionError> {
    let fallback = match module.target().family {
        stratum_asm::IsaFamily::X86 => (Architecture::X86_64, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::Aarch64 => {
            (Architecture::Aarch64, Endianness::Little, PtrWidth::W64)
        }
        stratum_asm::IsaFamily::Arm => (Architecture::Arm, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Riscv => (Architecture::Riscv64, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::Mips => (Architecture::Mips, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::PowerPc => (Architecture::PowerPc, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::SystemZ => (Architecture::S390x, Endianness::Big, PtrWidth::W64),
        stratum_asm::IsaFamily::Sparc => (Architecture::Sparc, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::LoongArch => {
            (Architecture::LoongArch64, Endianness::Little, PtrWidth::W64)
        }
        stratum_asm::IsaFamily::Alpha => (Architecture::Alpha, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::PaRisc => (Architecture::PaRisc, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Ia64 => (Architecture::Ia64, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::M68k => (Architecture::M68k, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::SuperH => (Architecture::SuperH, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Xtensa => (Architecture::Xtensa, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Microblaze => {
            (Architecture::Microblaze, Endianness::Big, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Csky => (Architecture::Csky, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Bpf => (Architecture::Bpf, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::Arc => (Architecture::Arc, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Bfin => (Architecture::Bfin, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Cr16 => (Architecture::Cr16, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Cris => (Architecture::Cris, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Kvx => (Architecture::Kvx, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::Avr => (Architecture::Avr, Endianness::Little, PtrWidth::W16),
        stratum_asm::IsaFamily::Msp430 => (Architecture::Msp430, Endianness::Little, PtrWidth::W16),
        stratum_asm::IsaFamily::Or1k => (Architecture::Or1k, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Nios2 => (Architecture::Nios2, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Nds32 => (Architecture::Nds32, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::V850 => (Architecture::V850, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Rx => (Architecture::Rx, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Rl78 => (Architecture::Rl78, Endianness::Little, PtrWidth::W16),
        stratum_asm::IsaFamily::Pru => (Architecture::Pru, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Lm32 => (Architecture::Lm32, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Moxie => (Architecture::Moxie, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Ft32 => (Architecture::Ft32, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::TileGx => (Architecture::TileGx, Endianness::Little, PtrWidth::W64),
        stratum_asm::IsaFamily::TilePro => {
            (Architecture::TilePro, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::H8300 => (Architecture::H8300, Endianness::Big, PtrWidth::W16),
        stratum_asm::IsaFamily::M32r => (Architecture::M32r, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::M32c => (Architecture::M32c, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::M68hc11 => (Architecture::M68hc11, Endianness::Big, PtrWidth::W16),
        stratum_asm::IsaFamily::Fr30 => (Architecture::Fr30, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Frv => (Architecture::Frv, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Mcore => (Architecture::Mcore, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Mn10300 => {
            (Architecture::Mn10300, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Mep => (Architecture::Mep, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Metag => (Architecture::Metag, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Spu => (Architecture::Spu, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Tic6x => (Architecture::Tic6x, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Visium => (Architecture::Visium, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Xstormy16 => {
            (Architecture::Xstormy16, Endianness::Little, PtrWidth::W16)
        }
        stratum_asm::IsaFamily::Vax => (Architecture::Vax, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::Crx => (Architecture::Crx, Endianness::Little, PtrWidth::W32),
        stratum_asm::IsaFamily::D10v => (Architecture::D10v, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::D30v => (Architecture::D30v, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Dlx => (Architecture::Dlx, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Epiphany => {
            (Architecture::Epiphany, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Ip2k => (Architecture::Ip2k, Endianness::Big, PtrWidth::W16),
        stratum_asm::IsaFamily::Iq2000 => (Architecture::Iq2000, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Mn10200 => {
            (Architecture::Mn10200, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Mt => (Architecture::Mt, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Pj => (Architecture::Pj, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::S12z => (Architecture::S12z, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Score => (Architecture::Score, Endianness::Big, PtrWidth::W32),
        stratum_asm::IsaFamily::Xgate => (Architecture::Xgate, Endianness::Big, PtrWidth::W16),
        stratum_asm::IsaFamily::Hexagon => {
            (Architecture::Hexagon, Endianness::Little, PtrWidth::W32)
        }
        stratum_asm::IsaFamily::Z80 => (Architecture::Z80, Endianness::Little, PtrWidth::W16),
        stratum_asm::IsaFamily::Mmix => (Architecture::Mmix, Endianness::Big, PtrWidth::W64),
        stratum_asm::IsaFamily::Ns32k => (Architecture::Ns32k, Endianness::Little, PtrWidth::W32),
        _ => {
            return Err(EmissionError::new(
                "CFI emission is not implemented for this target",
                span,
            ));
        }
    };
    let (arch, endian, ptr_width) = module
        .target()
        .spec
        .map_or(fallback, |spec| (spec.arch, spec.endian, spec.ptr_width));
    let address_size = ptr_width.bytes();
    let default_address_reloc = match (arch, ptr_width) {
        (Architecture::Sparc, PtrWidth::W32) => RelocKind::Other(3),
        (Architecture::Sparc64, PtrWidth::W64) => RelocKind::Other(32),
        (_, PtrWidth::W64) => RelocKind::Absolute64,
        _ => RelocKind::Absolute32,
    };
    let dwarf_offset_relocation = match arch {
        Architecture::Sparc | Architecture::Sparc64 => RelocKind::Other(3),
        _ => RelocKind::Absolute32,
    };
    let common = |data_alignment,
                  return_column,
                  initial_instructions,
                  initial_cfa_offset,
                  fde_pointer_encoding,
                  fde_relocation,
                  pcrel32_relocation,
                  explicit_addend| CfiTarget {
        endian,
        address_size,
        entry_alignment: usize::from(address_size).max(4),
        section_alignment: u64::from(address_size),
        code_alignment: 1,
        data_alignment,
        return_column,
        initial_instructions,
        initial_cfa_offset,
        fde_pointer_encoding,
        fde_relocation,
        pcrel32_relocation,
        address_relocation: default_address_reloc,
        dwarf_offset_relocation,
        explicit_addend,
    };
    match (arch, address_size) {
        (Architecture::X86_64, 8) => Ok(common(
            -8,
            16,
            X86_64_INITIAL,
            Some(8),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::X86, 4) => Ok(common(
            -4,
            8,
            X86_INITIAL,
            Some(4),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            false,
        )),
        (Architecture::Aarch64, 8) => Ok(common(
            -4,
            30,
            AARCH64_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Arm, 4) => Ok(common(
            -4,
            14,
            ARM_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            false,
        )),
        (Architecture::Riscv64, 8) => Ok(common(
            -8,
            1,
            RISCV_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Other(57),
            RelocKind::Other(57),
            true,
        )),
        (Architecture::Riscv32, 4) => Ok(common(
            -4,
            1,
            RISCV_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Other(57),
            RelocKind::Other(57),
            true,
        )),
        (Architecture::Mips, 4) => Ok(common(
            -4,
            31,
            MIPS_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            false,
        )),
        (Architecture::Mips64, 8) => Ok(common(
            -8,
            31,
            MIPS_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Other(248),
            RelocKind::Other(248),
            true,
        )),
        (Architecture::PowerPc64, 8) => {
            let mut target = common(
                -8,
                65,
                POWERPC64_INITIAL,
                Some(0),
                0x1b,
                RelocKind::Relative32,
                RelocKind::Relative32,
                true,
            );
            target.code_alignment = 4;
            Ok(target)
        }
        (Architecture::PowerPc, 4) => {
            let mut target = common(
                -4,
                65,
                POWERPC64_INITIAL,
                Some(0),
                0x1b,
                RelocKind::Relative32,
                RelocKind::Relative32,
                true,
            );
            target.code_alignment = 4;
            Ok(target)
        }
        (Architecture::S390x, 8) => Ok(common(
            -8,
            14,
            SYSTEMZ_INITIAL,
            Some(160),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Sparc64, 8) => Ok(common(
            -8,
            15,
            SPARC64_INITIAL,
            Some(2047),
            0x1b,
            RelocKind::Other(6),
            RelocKind::Other(6),
            true,
        )),
        (Architecture::Sparc, 4) => Ok(common(
            -4,
            15,
            SPARC_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Other(6),
            RelocKind::Other(6),
            true,
        )),
        (Architecture::LoongArch64, 8) => Ok(common(
            -8,
            1,
            LOONGARCH_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::LoongArch32, 4) => Ok(common(
            -4,
            1,
            LOONGARCH_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Alpha, 8) => Ok(common(
            -8,
            26,
            ALPHA_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::PaRisc64, 8) => Ok(common(
            8,
            2,
            PARISC_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::PaRisc, 4) => Ok(common(
            4,
            2,
            PARISC_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Ia64, 8) => Ok(common(
            -8,
            320,
            IA64_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::M68k, 4) => Ok(common(
            -4,
            24,
            M68K_INITIAL,
            Some(4),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::SuperH, 4) => Ok(common(
            -4,
            17,
            SUPERH_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Xtensa, 4) => Ok(common(
            -4,
            0,
            XTENSA_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Microblaze, 4) => Ok(common(
            -4,
            15,
            MICROBLAZE_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Csky, 4) => Ok(common(
            -4,
            15,
            CSKY_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Bpf, 8) => Ok(common(
            -8,
            11,
            BPF_INITIAL,
            Some(0),
            0x04,
            RelocKind::Absolute64,
            RelocKind::Relative32,
            false,
        )),
        (Architecture::Arc, 4) => Ok(common(
            -4,
            31,
            ARC_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Bfin, 4) => Ok(common(
            -4,
            35,
            BFIN_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Cr16, 4) => Ok(common(
            -2,
            14,
            CR16_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Cris, 4) => Ok(common(
            -4,
            16,
            CRIS_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Kvx, 8) => Ok(common(
            -8,
            67,
            KVX_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Avr, 2) => Ok(common(
            -1,
            36,
            AVR_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Msp430, 2) => Ok(common(
            -2,
            0,
            MSP430_INITIAL,
            Some(2),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Or1k, 4) => Ok(common(
            -4,
            9,
            OR1K_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Nios2, 4) => Ok(common(
            -4,
            31,
            NIOS2_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Nds32, 4) => Ok(common(
            -4,
            30,
            NDS32_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::V850, 4) => Ok(common(
            -4,
            31,
            V850_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Rx, 4) => Ok(common(
            -4,
            16,
            RX_INITIAL,
            Some(4),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Rl78, 2) => Ok(common(
            -2,
            34,
            RL78_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Pru, 4) => Ok(common(
            -4,
            3,
            PRU_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Lm32, 4) => Ok(common(
            -4,
            29,
            LM32_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Moxie, 4) => Ok(common(
            -4,
            16,
            MOXIE_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Ft32, 4) => Ok(common(
            -4,
            32,
            FT32_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::TileGx, 8) => Ok(common(
            -8,
            55,
            TILE_INITIAL,
            Some(0),
            0x04,
            RelocKind::Absolute64,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::TilePro, 4) => Ok(common(
            -4,
            55,
            TILE_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::H8300, 2) => Ok(common(
            -2,
            9,
            H8300_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::M32r, 4) => Ok(common(
            -4,
            14,
            M32R_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::M32c, 4) => Ok(common(
            -2,
            13,
            M32C_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::M68hc11, 2) => Ok(common(
            -2,
            4,
            M68HC11_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Fr30, 4) => Ok(common(
            -4,
            18,
            FR30_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Frv, 4) => Ok(common(
            -4,
            129,
            FRV_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Mcore, 4) => Ok(common(
            -4,
            15,
            MCORE_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Mn10300, 4) => Ok(common(
            -4,
            10,
            MN10300_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Mep, 4) => Ok(common(
            -4,
            17,
            MEP_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Metag, 4) => Ok(common(
            -4,
            20,
            METAG_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Spu, 4) => Ok(common(
            -16,
            0,
            SPU_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Tic6x, 4) => Ok(common(
            -4,
            19,
            TIC6X_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Visium, 4) => Ok(common(
            -4,
            21,
            VISIUM_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Xstormy16, 2) => Ok(common(
            2,
            16,
            XSTORMY16_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Vax, 4) => Ok(common(
            -4,
            15,
            VAX_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Crx, 4) => Ok(common(
            -4,
            14,
            CRX_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::D10v, 4) => Ok(common(
            -2,
            13,
            D10V_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::D30v, 4) => Ok(common(
            -4,
            62,
            D30V_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Dlx, 4) => Ok(common(
            -4,
            31,
            DLX_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Epiphany, 4) => Ok(common(
            -4,
            14,
            EPIPHANY_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Ip2k, 2) => Ok(common(
            -1,
            0,
            IP2K_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Iq2000, 4) => Ok(common(
            -4,
            31,
            IQ2000_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Mn10200, 4) => Ok(common(
            -2,
            8,
            MN10200_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Mt, 4) => Ok(common(
            -4,
            14,
            MT_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Pj, 4) => Ok(common(
            -4,
            32,
            PJ_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::S12z, 4) => Ok(common(
            -4,
            16,
            S12Z_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Score, 4) => Ok(common(
            -4,
            3,
            SCORE_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            false,
        )),
        (Architecture::Xgate, 2) => Ok(common(
            -2,
            8,
            XGATE_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Hexagon, 4) => Ok(common(
            -4,
            31,
            HEXAGON_INITIAL,
            Some(0),
            0x1b,
            RelocKind::Relative32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Z80, 2) => Ok(common(
            -2,
            5,
            Z80_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Mmix, 8) => Ok(common(
            -8,
            256,
            MMIX_INITIAL,
            Some(0),
            0x04,
            RelocKind::Absolute64,
            RelocKind::Relative32,
            true,
        )),
        (Architecture::Ns32k, 4) => Ok(common(
            -4,
            8,
            NS32K_INITIAL,
            Some(0),
            0x0b,
            RelocKind::Absolute32,
            RelocKind::Relative32,
            true,
        )),
        _ => Err(EmissionError::new(
            "CFI emission is not implemented for this target configuration",
            span,
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RequestedCfiSections {
    eh_frame: bool,
    debug_frame: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct DebugFrameCieConfig {
    simple: bool,
    return_column: u32,
}

struct CfiSymbolIndex {
    values: BTreeMap<String, FoldValue>,
    syntax: stratum_gas_lexer::Syntax,
}

impl CfiSymbolIndex {
    fn new(module: &AsmModule, layout: &Layout) -> Self {
        let mut values = BTreeMap::new();
        for (id, symbol) in module.symbols() {
            let Ok(name) = module.resolve(symbol.name) else {
                continue;
            };
            if symbol.flags.undefined {
                continue;
            }
            let fold = if let Some(val) = layout.symbol_values.get(&id) {
                FoldValue::SectionRelative {
                    section: val.section,
                    offset: i128::from(val.offset),
                }
            } else {
                match symbol.section {
                    Some(section) => FoldValue::SectionRelative {
                        section,
                        offset: i128::from(symbol.offset),
                    },
                    None => FoldValue::Absolute(i128::from(symbol.offset)),
                }
            };
            values.entry(String::from(name)).or_insert(fold);
        }
        Self {
            values,
            syntax: syntax_for_target(module.target()),
        }
    }

    fn eval_expression(
        &self,
        expression: &str,
        section: AsmSectionId,
        offset: u64,
        span: Span,
    ) -> Result<Option<FoldValue>, EmissionError> {
        let file = FileId::from_raw(0);
        let tokens = lex(expression, file, self.syntax)
            .map_err(|_| EmissionError::new("malformed CFI expression", span))?;
        let (expr, consumed) = parse_one(&tokens, expression, file)
            .map_err(|_| EmissionError::new("malformed CFI expression", span))?;
        if tokens
            .get(consumed..)
            .unwrap_or(&[])
            .iter()
            .any(|token| !matches!(token.kind, TokenKind::Newline | TokenKind::Eof))
        {
            return Err(EmissionError::new(
                "trailing tokens in CFI expression",
                span,
            ));
        }
        try_eval_with_location(&expr, section, offset, &|name| {
            self.values.get(name).copied()
        })
        .map_err(|_| EmissionError::new("CFI expression combines different sections", span))
    }
}

struct EncodedProcedure<'a> {
    section: AsmSectionId,
    start: u64,
    range: u64,
    config: CieConfig,
    program: Vec<u8>,
    program_fixups: Vec<PlannedFixup>,
    fde: &'a Fde,
}

/// Encodes retained CFI into the requested `.eh_frame` and/or `.debug_frame` sections.
///
/// The neutral CFI pass runs before instruction addresses exist. This stage uses the preliminary
/// layout and the original item spans to convert every directive position into a code offset,
/// then adds the resulting bytes and explicit relocations to `module`.
pub(crate) fn attach_eh_frame(
    module: &mut AsmModule,
    layout: &Layout,
    model: &DebugModel,
) -> Result<(), EmissionError> {
    let Some(first_fde) = model.fdes.first() else {
        return Ok(());
    };
    let fallback_span = first_fde.start_span;
    let target = target_profile(module, fallback_span)?;
    let requested = validate_requested_sections(model, fallback_span)?;
    let addresses = CfiAddressIndex::new(module, layout);
    let symbols = CfiSymbolIndex::new(module, layout);

    let mut procedures = Vec::with_capacity(model.fdes.len());
    for fde in &model.fdes {
        let section = addresses.procedure_section(fde)?;
        let start = addresses.location_in_section(section, fde.start_span.end());
        let end = addresses.location_in_section(section, fde.end_span.start());
        if end < start {
            return Err(EmissionError::new(
                "CFI procedure ends before it starts",
                fde.end_span,
            ));
        }
        let config = cie_config(fde, &target)?;
        let (program, program_fixups) =
            encode_program(&addresses, &symbols, section, start, fde, &target)?;
        procedures.push(EncodedProcedure {
            section,
            start,
            range: end - start,
            config,
            program,
            program_fixups,
            fde,
        });
    }

    if requested.eh_frame {
        emit_eh_frame_section(module, &procedures, &symbols, &target, fallback_span)?;
    }

    if requested.debug_frame {
        emit_debug_frame_section(module, &procedures, &target, fallback_span)?;
    }

    Ok(())
}

fn emit_eh_frame_section(
    module: &mut AsmModule,
    procedures: &[EncodedProcedure<'_>],
    symbols: &CfiSymbolIndex,
    target: &CfiTarget,
    fallback_span: Span,
) -> Result<(), EmissionError> {
    let mut bytes = Vec::new();
    let mut fixups = Vec::new();
    let mut cies = BTreeMap::<CieConfig, u64>::new();
    for proc in procedures {
        let cie_offset = if let Some(offset) = cies.get(&proc.config) {
            *offset
        } else {
            let offset = bytes.len() as u64;
            append_cie(
                &mut bytes,
                &mut fixups,
                &proc.config,
                symbols,
                proc.section,
                proc.start,
                target,
                proc.fde.start_span,
            )?;
            cies.insert(proc.config.clone(), offset);
            offset
        };
        append_fde(
            &mut bytes,
            &mut fixups,
            cie_offset,
            proc.section,
            proc.start,
            proc.range,
            &proc.config,
            &proc.program,
            &proc.program_fixups,
            symbols,
            proc.fde,
            target,
        )?;
    }
    add_eh_frame_section(module, bytes, fixups, target, fallback_span)
}

fn emit_debug_frame_section(
    module: &mut AsmModule,
    procedures: &[EncodedProcedure<'_>],
    target: &CfiTarget,
    fallback_span: Span,
) -> Result<(), EmissionError> {
    let debug_frame_section = create_debug_frame_section(module, target, fallback_span)?;
    let mut bytes = Vec::new();
    let mut fixups = Vec::new();
    let mut cies = BTreeMap::<DebugFrameCieConfig, u64>::new();
    for proc in procedures {
        let df_config = DebugFrameCieConfig {
            simple: proc.config.simple,
            return_column: proc.config.return_column,
        };
        let cie_offset = if let Some(offset) = cies.get(&df_config) {
            *offset
        } else {
            let offset = bytes.len() as u64;
            append_debug_frame_cie(&mut bytes, &df_config, target, proc.fde.start_span)?;
            cies.insert(df_config, offset);
            offset
        };
        append_debug_frame_fde(
            &mut bytes,
            &mut fixups,
            debug_frame_section,
            cie_offset,
            proc.section,
            proc.start,
            proc.range,
            &proc.program,
            &proc.program_fixups,
            proc.fde,
            target,
        )?;
    }
    populate_cfi_section(
        module,
        debug_frame_section,
        bytes,
        fixups,
        target,
        fallback_span,
    )
}

fn validate_requested_sections(
    model: &DebugModel,
    span: Span,
) -> Result<RequestedCfiSections, EmissionError> {
    let Some(requested) = &model.cfi_sections else {
        return Ok(RequestedCfiSections {
            eh_frame: true,
            debug_frame: false,
        });
    };
    let mut eh_frame = false;
    let mut debug_frame = false;
    for section in &requested.sections {
        match section.as_str() {
            ".eh_frame" => eh_frame = true,
            ".debug_frame" => debug_frame = true,
            _ => {
                return Err(EmissionError::new(
                    "only `.eh_frame` and `.debug_frame` are currently emittable in `.cfi_sections`",
                    span,
                ));
            }
        }
    }
    if !eh_frame && !debug_frame {
        return Err(EmissionError::new(
            "`.cfi_sections` must specify at least one emittable section",
            span,
        ));
    }
    Ok(RequestedCfiSections {
        eh_frame,
        debug_frame,
    })
}

fn cie_config(fde: &Fde, target: &CfiTarget) -> Result<CieConfig, EmissionError> {
    let mut return_column = target.return_column;
    let mut signal_frame = false;
    let mut personality = None;
    let mut lsda = None;
    for instruction in &fde.instructions {
        match &instruction.op {
            CfiOp::ReturnColumn { register } => return_column = *register,
            CfiOp::SignalFrame => signal_frame = true,
            CfiOp::Personality(value) => {
                personality = pointer_spec(
                    value.encoding,
                    value.expr.as_deref(),
                    target,
                    instruction.span,
                )?;
            }
            CfiOp::Lsda(value) => {
                lsda = pointer_spec(
                    value.encoding,
                    value.expr.as_deref(),
                    target,
                    instruction.span,
                )?;
            }
            _ => {}
        }
    }
    Ok(CieConfig {
        simple: fde.simple,
        return_column,
        signal_frame,
        personality,
        lsda,
    })
}

fn pointer_spec(
    encoding: u8,
    expression: Option<&str>,
    _target: &CfiTarget,
    span: Span,
) -> Result<Option<PointerSpec>, EmissionError> {
    if encoding == 0xff {
        return Ok(None);
    }
    let expression = expression.ok_or_else(|| {
        EmissionError::new("CFI pointer encoding requires a symbol expression", span)
    })?;
    validate_pointer_encoding(encoding, span)?;
    Ok(Some(PointerSpec {
        encoding,
        expression: String::from(expression),
    }))
}

fn validate_pointer_encoding(encoding: u8, span: Span) -> Result<(), EmissionError> {
    let application = encoding & 0x70;
    if !matches!(application, 0x00 | 0x10 | 0x20 | 0x30 | 0x40 | 0x50) {
        return Err(EmissionError::new(
            "unsupported CFI pointer application encoding",
            span,
        ));
    }
    if !matches!(
        encoding & 0x0f,
        0x00 | 0x01 | 0x02 | 0x03 | 0x04 | 0x09 | 0x0a | 0x0b | 0x0c
    ) {
        return Err(EmissionError::new(
            "unsupported CFI pointer format encoding",
            span,
        ));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "CIE encoding needs output buffers, symbol resolution, and the procedure anchor"
)]
fn append_cie(
    bytes: &mut Vec<u8>,
    fixups: &mut Vec<PlannedFixup>,
    config: &CieConfig,
    symbols: &CfiSymbolIndex,
    section: AsmSectionId,
    start_offset: u64,
    target: &CfiTarget,
    span: Span,
) -> Result<(), EmissionError> {
    let start = bytes.len();
    bytes.extend_from_slice(&[0; 4]);
    append_u32(bytes, 0, target.endian);
    bytes.push(1);
    bytes.extend_from_slice(b"z");
    if config.personality.is_some() {
        bytes.push(b'P');
    }
    if config.lsda.is_some() {
        bytes.push(b'L');
    }
    bytes.push(b'R');
    if config.signal_frame {
        bytes.push(b'S');
    }
    bytes.push(0);
    append_uleb(bytes, u128::from(target.code_alignment));
    append_sleb(bytes, target.data_alignment);
    append_uleb(bytes, u128::from(config.return_column));

    let mut aug_bytes = Vec::new();
    let mut aug_fixups = Vec::new();
    let base_before_aug_len = bytes.len();
    if let Some(pointer) = &config.personality {
        aug_bytes.push(pointer.encoding);
        // For DW_EH_PE_aligned we approximate alignment against current offset + 1-byte uleb.
        let approx_base = base_before_aug_len.saturating_add(1);
        append_encoded_pointer(
            &mut aug_bytes,
            &mut aug_fixups,
            approx_base,
            pointer,
            symbols,
            section,
            start_offset,
            target,
            span,
        )?;
    }
    if let Some(pointer) = &config.lsda {
        aug_bytes.push(pointer.encoding);
    }
    aug_bytes.push(target.fde_pointer_encoding);

    append_uleb(bytes, aug_bytes.len() as u128);
    let aug_start = bytes.len() as u64;
    bytes.extend_from_slice(&aug_bytes);
    for mut fixup in aug_fixups {
        fixup.offset = fixup.offset.saturating_add(aug_start);
        fixups.push(fixup);
    }

    if !config.simple {
        bytes.extend_from_slice(target.initial_instructions);
    }
    while !(bytes.len() - start).is_multiple_of(4) {
        bytes.push(0);
    }
    patch_entry_length(bytes, start, target.endian, span)
}

fn append_debug_frame_cie(
    bytes: &mut Vec<u8>,
    config: &DebugFrameCieConfig,
    target: &CfiTarget,
    span: Span,
) -> Result<(), EmissionError> {
    let start = bytes.len();
    bytes.extend_from_slice(&[0; 4]);
    append_u32(bytes, 0xffff_ffff, target.endian);
    bytes.push(3);
    bytes.push(0);
    append_uleb(bytes, u128::from(target.code_alignment));
    append_sleb(bytes, target.data_alignment);
    append_uleb(bytes, u128::from(config.return_column));
    if !config.simple {
        bytes.extend_from_slice(target.initial_instructions);
    }
    while !(bytes.len() - start).is_multiple_of(target.entry_alignment) {
        bytes.push(0);
    }
    patch_entry_length(bytes, start, target.endian, span)
}

#[expect(
    clippy::too_many_arguments,
    reason = "an FDE is defined by its CIE, code range, augmentation, program, fixups, and source owner"
)]
fn append_fde(
    bytes: &mut Vec<u8>,
    fixups: &mut Vec<PlannedFixup>,
    cie_offset: u64,
    section: AsmSectionId,
    start_offset: u64,
    range: u64,
    config: &CieConfig,
    program: &[u8],
    program_fixups: &[PlannedFixup],
    symbols: &CfiSymbolIndex,
    fde: &Fde,
    target: &CfiTarget,
) -> Result<(), EmissionError> {
    let entry_start = bytes.len();
    bytes.extend_from_slice(&[0; 4]);
    let cie_pointer_field = bytes.len() as u64;
    let cie_pointer = cie_pointer_field.checked_sub(cie_offset);
    let message = "invalid backward CIE reference";
    let cie_pointer = require_emission(cie_pointer, message, fde.start_span)?;
    let cie_pointer = u32::try_from(cie_pointer);
    let cie_pointer = map_emission_error(cie_pointer, "CFI section is too large", fde.start_span)?;
    append_u32(bytes, cie_pointer, target.endian);
    let fde_width = pointer_width(target.fde_pointer_encoding, target.address_size);
    let initial_location = bytes.len() as u64;
    bytes.resize(bytes.len().saturating_add(usize::from(fde_width)), 0);
    fixups.push(PlannedFixup {
        offset: initial_location,
        width: fde_width,
        kind: target.fde_relocation,
        target: PlannedTarget::Section {
            section,
            offset: start_offset,
        },
        span: fde.start_span,
    });
    append_sized_u64(bytes, range, fde_width, target.endian, fde.end_span)?;
    if let Some(pointer) = &config.lsda {
        let mut lsda_bytes = Vec::new();
        let mut lsda_fixups = Vec::new();
        let approx_base = bytes.len().saturating_add(1);
        append_encoded_pointer(
            &mut lsda_bytes,
            &mut lsda_fixups,
            approx_base,
            pointer,
            symbols,
            section,
            start_offset,
            target,
            fde.start_span,
        )?;
        append_uleb(bytes, lsda_bytes.len() as u128);
        let lsda_start = bytes.len() as u64;
        bytes.extend_from_slice(&lsda_bytes);
        for mut fixup in lsda_fixups {
            fixup.offset = fixup.offset.saturating_add(lsda_start);
            fixups.push(fixup);
        }
    } else {
        bytes.push(0);
    }
    let program_start = bytes.len() as u64;
    bytes.extend_from_slice(program);
    for fixup in program_fixups {
        let mut rebased = fixup.clone();
        rebased.offset = rebased.offset.saturating_add(program_start);
        fixups.push(rebased);
    }
    while !bytes.len().is_multiple_of(target.entry_alignment) {
        bytes.push(0);
    }
    patch_entry_length(bytes, entry_start, target.endian, fde.start_span)
}

#[expect(
    clippy::too_many_arguments,
    reason = "a .debug_frame FDE is defined by its section, CIE offset, code range, program, and fixups"
)]
fn append_debug_frame_fde(
    bytes: &mut Vec<u8>,
    fixups: &mut Vec<PlannedFixup>,
    debug_frame_section: AsmSectionId,
    cie_offset: u64,
    section: AsmSectionId,
    start_offset: u64,
    range: u64,
    program: &[u8],
    program_fixups: &[PlannedFixup],
    fde: &Fde,
    target: &CfiTarget,
) -> Result<(), EmissionError> {
    let entry_start = bytes.len();
    bytes.extend_from_slice(&[0; 4]);
    let cie_pointer_field = bytes.len() as u64;
    bytes.extend_from_slice(&[0; 4]);
    fixups.push(PlannedFixup {
        offset: cie_pointer_field,
        width: 4,
        kind: target.dwarf_offset_relocation,
        target: PlannedTarget::Section {
            section: debug_frame_section,
            offset: cie_offset,
        },
        span: fde.start_span,
    });
    let initial_location = bytes.len() as u64;
    bytes.resize(
        bytes.len().saturating_add(usize::from(target.address_size)),
        0,
    );
    fixups.push(PlannedFixup {
        offset: initial_location,
        width: target.address_size,
        kind: target.address_relocation,
        target: PlannedTarget::Section {
            section,
            offset: start_offset,
        },
        span: fde.start_span,
    });
    append_sized_u64(
        bytes,
        range,
        target.address_size,
        target.endian,
        fde.end_span,
    )?;
    let program_start = bytes.len() as u64;
    bytes.extend_from_slice(program);
    for fixup in program_fixups {
        let mut rebased = fixup.clone();
        rebased.offset = rebased.offset.saturating_add(program_start);
        fixups.push(rebased);
    }
    while !bytes.len().is_multiple_of(target.entry_alignment) {
        bytes.push(0);
    }
    patch_entry_length(bytes, entry_start, target.endian, fde.start_span)
}

fn patch_entry_length(
    bytes: &mut [u8],
    start: usize,
    endian: Endianness,
    span: Span,
) -> Result<(), EmissionError> {
    let length = bytes
        .len()
        .checked_sub(start.saturating_add(4))
        .and_then(|length| u32::try_from(length).ok());
    let length = require_emission(length, "CFI entry exceeds 32 bits", span)?;
    let field = bytes.get_mut(start..start.saturating_add(4));
    let field = require_emission(field, "malformed CFI entry", span)?;
    let encoded = match endian {
        Endianness::Little => length.to_le_bytes(),
        Endianness::Big => length.to_be_bytes(),
    };
    field.copy_from_slice(&encoded);
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "encoded pointer emission supports aligned, constant, LEB128, and relocatable DWARF encodings"
)]
fn append_encoded_pointer(
    bytes: &mut Vec<u8>,
    fixups: &mut Vec<PlannedFixup>,
    section_base_offset: usize,
    pointer: &PointerSpec,
    symbols: &CfiSymbolIndex,
    section: AsmSectionId,
    start_offset: u64,
    target: &CfiTarget,
    span: Span,
) -> Result<(), EmissionError> {
    validate_pointer_encoding(pointer.encoding, span)?;
    let application = pointer.encoding & 0x70;
    let format = pointer.encoding & 0x0f;
    if application == 0x50 {
        let align = usize::from(target.address_size).max(1);
        let current = section_base_offset.saturating_add(bytes.len());
        let rem = current % align;
        if rem != 0 {
            bytes.resize(bytes.len().saturating_add(align - rem), 0);
        }
    }
    if let Ok(Some(folded)) =
        symbols.eval_expression(&pointer.expression, section, start_offset, span)
    {
        let resolved_const = match (application, folded) {
            (_, FoldValue::Absolute(value)) => Some(value),
            (
                0x40,
                FoldValue::SectionRelative {
                    section: target_sec,
                    offset,
                },
            ) if target_sec == section => offset.checked_sub(i128::from(start_offset)),
            (
                0x20,
                FoldValue::SectionRelative {
                    section: target_sec,
                    offset,
                },
            ) if target_sec == section => Some(offset),
            _ => None,
        };
        if let Some(value) = resolved_const {
            return append_encoded_pointer_constant(bytes, format, value, target, span);
        }
    }
    let (width, kind) = pointer_encoding(pointer.encoding, target, span)?;
    let (name, addend) = parse_symbol_expression(&pointer.expression, span)?;
    let offset = bytes.len() as u64;
    bytes.resize(bytes.len().saturating_add(usize::from(width)), 0);
    fixups.push(PlannedFixup {
        offset,
        width,
        kind,
        target: PlannedTarget::Symbol { name, addend },
        span,
    });
    Ok(())
}

const fn low_u8(value: i128) -> u8 {
    value.to_le_bytes()[0]
}

const fn low_u16(value: i128) -> u16 {
    let bytes = value.to_le_bytes();
    u16::from_le_bytes([bytes[0], bytes[1]])
}

const fn low_u32(value: i128) -> u32 {
    let bytes = value.to_le_bytes();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

const fn low_u64(value: i128) -> u64 {
    let bytes = value.to_le_bytes();
    u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ])
}

fn append_encoded_pointer_constant(
    bytes: &mut Vec<u8>,
    format: u8,
    value: i128,
    target: &CfiTarget,
    span: Span,
) -> Result<(), EmissionError> {
    match format {
        0x01 => {
            let unsigned = u128::try_from(value)
                .map_err(|_| EmissionError::new("ULEB128 CFI pointer cannot be negative", span))?;
            append_uleb(bytes, unsigned);
            Ok(())
        }
        0x09 => {
            append_sleb(bytes, value);
            Ok(())
        }
        0x02 | 0x0a => {
            append_u16(bytes, low_u16(value), target.endian);
            Ok(())
        }
        0x03 | 0x0b => {
            append_u32(bytes, low_u32(value), target.endian);
            Ok(())
        }
        0x04 | 0x0c => {
            append_u64(bytes, low_u64(value), target.endian);
            Ok(())
        }
        0x00 => match target.address_size {
            2 => {
                append_u16(bytes, low_u16(value), target.endian);
                Ok(())
            }
            4 => {
                append_u32(bytes, low_u32(value), target.endian);
                Ok(())
            }
            _ => {
                append_u64(bytes, low_u64(value), target.endian);
                Ok(())
            }
        },
        _ => Err(EmissionError::new(
            "unsupported CFI pointer format encoding",
            span,
        )),
    }
}

fn pointer_encoding(
    encoding: u8,
    target: &CfiTarget,
    span: Span,
) -> Result<(u8, RelocKind), EmissionError> {
    let application = encoding & 0x70;
    if !matches!(application, 0x00 | 0x10 | 0x20 | 0x30 | 0x40 | 0x50) {
        return Err(EmissionError::new(
            "unsupported CFI pointer application encoding",
            span,
        ));
    }
    let width = match encoding & 0x0f {
        0x00 => target.address_size,
        0x04 | 0x0c => 8,
        0x02 | 0x0a => 2,
        0x03 | 0x0b => 4,
        _ => {
            return Err(EmissionError::new(
                "variable-width CFI pointer encoding is not relocatable",
                span,
            ));
        }
    };
    let kind = match application {
        0x10 => {
            if width == 8 {
                RelocKind::Relative64
            } else {
                target.pcrel32_relocation
            }
        }
        0x30 => {
            if width == 8 {
                RelocKind::Absolute64
            } else if width == 4 {
                RelocKind::GotRelative
            } else {
                RelocKind::Absolute32
            }
        }
        _ => {
            if width == 8 {
                RelocKind::Absolute64
            } else {
                RelocKind::Absolute32
            }
        }
    };
    Ok((width, kind))
}

const fn pointer_width(encoding: u8, address_size: u8) -> u8 {
    match encoding & 0x0f {
        0x02 | 0x0a => 2,
        0x03 | 0x0b => 4,
        0x00 => address_size,
        _ => 8,
    }
}

fn parse_symbol_expression(expression: &str, span: Span) -> Result<(String, i64), EmissionError> {
    let compact: String = expression
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    if compact.is_empty() || compact.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return Err(EmissionError::new(
            "CFI pointer must use a symbol expression",
            span,
        ));
    }
    for (index, character) in compact.char_indices().rev() {
        if index == 0 {
            continue;
        }
        if !matches!(character, '+' | '-') {
            continue;
        }
        let tail = compact.get(index.saturating_add(1)..).unwrap_or_default();
        let Some(magnitude) = parse_u64(tail) else {
            continue;
        };
        let magnitude = map_emission_error(
            i64::try_from(magnitude),
            "CFI pointer addend exceeds 64 bits",
            span,
        )?;
        let addend = if character == '-' {
            -magnitude
        } else {
            magnitude
        };
        let name = compact.get(..index).unwrap_or_default();
        return Ok((String::from(name), addend));
    }
    Ok((compact, 0))
}

fn parse_u64(text: &str) -> Option<u64> {
    text.strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .map_or_else(
            || text.parse().ok(),
            |digits| u64::from_str_radix(digits, 16).ok(),
        )
}

#[expect(
    clippy::too_many_lines,
    reason = "the DWARF opcode mapping is intentionally exhaustive in one auditable state machine"
)]
fn encode_program(
    addresses: &CfiAddressIndex,
    symbols: &CfiSymbolIndex,
    section: AsmSectionId,
    start: u64,
    fde: &Fde,
    target: &CfiTarget,
) -> Result<(Vec<u8>, Vec<PlannedFixup>), EmissionError> {
    let mut out = Vec::new();
    let mut fixups = Vec::new();
    let mut location = start;
    let mut cfa_offset = if fde.simple {
        None
    } else {
        target.initial_cfa_offset
    };
    let mut remembered = Vec::new();
    for instruction in &fde.instructions {
        if matches!(
            instruction.op,
            CfiOp::ReturnColumn { .. }
                | CfiOp::SignalFrame
                | CfiOp::Personality(_)
                | CfiOp::Lsda(_)
        ) {
            continue;
        }
        let operation_location = addresses.location_in_section(section, instruction.span.start());
        let advance = operation_location.checked_sub(location).ok_or_else(|| {
            EmissionError::new(
                "CFI directives move backward in the code stream",
                instruction.span,
            )
        })?;
        append_advance(
            &mut out,
            advance,
            target.code_alignment,
            target.endian,
            instruction.span,
        )?;
        location = operation_location;
        match &instruction.op {
            CfiOp::DefCfa { register, offset } => {
                append_def_cfa(
                    &mut out,
                    *register,
                    *offset,
                    target.data_alignment,
                    instruction.span,
                )?;
                cfa_offset = Some(*offset);
            }
            CfiOp::DefCfaRegister { register } => {
                out.push(DW_CFA_DEF_CFA_REGISTER);
                append_uleb(&mut out, u128::from(*register));
            }
            CfiOp::DefCfaOffset { offset } => {
                append_def_cfa_offset(&mut out, *offset, target.data_alignment, instruction.span)?;
                cfa_offset = Some(*offset);
            }
            CfiOp::AdjustCfaOffset { delta } => {
                let prior = cfa_offset.ok_or_else(|| {
                    EmissionError::new("CFI adjustment has no defined CFA", instruction.span)
                })?;
                let offset = prior.checked_add(*delta).ok_or_else(|| {
                    EmissionError::new("CFI CFA offset overflows", instruction.span)
                })?;
                append_def_cfa_offset(&mut out, offset, target.data_alignment, instruction.span)?;
                cfa_offset = Some(offset);
            }
            CfiOp::Offset { register, offset } => {
                append_offset_rule(
                    &mut out,
                    *register,
                    *offset,
                    false,
                    target.data_alignment,
                    instruction.span,
                )?;
            }
            CfiOp::RelOffset { register, offset } => {
                let cfa = cfa_offset.ok_or_else(|| {
                    EmissionError::new("relative CFI offset has no defined CFA", instruction.span)
                })?;
                let offset = offset.checked_sub(cfa).ok_or_else(|| {
                    EmissionError::new("relative CFI offset overflows", instruction.span)
                })?;
                append_offset_rule(
                    &mut out,
                    *register,
                    offset,
                    false,
                    target.data_alignment,
                    instruction.span,
                )?;
            }
            CfiOp::ValOffset { register, offset } => {
                append_offset_rule(
                    &mut out,
                    *register,
                    *offset,
                    true,
                    target.data_alignment,
                    instruction.span,
                )?;
            }
            CfiOp::RegisterIn {
                register,
                in_register,
            } => {
                out.push(DW_CFA_REGISTER);
                append_uleb(&mut out, u128::from(*register));
                append_uleb(&mut out, u128::from(*in_register));
            }
            CfiOp::Restore { register } => append_restore(&mut out, *register),
            CfiOp::Undefined { register } => {
                out.push(DW_CFA_UNDEFINED);
                append_uleb(&mut out, u128::from(*register));
            }
            CfiOp::SameValue { register } => {
                out.push(DW_CFA_SAME_VALUE);
                append_uleb(&mut out, u128::from(*register));
            }
            CfiOp::RememberState => {
                remembered.push(cfa_offset);
                out.push(DW_CFA_REMEMBER_STATE);
            }
            CfiOp::RestoreState => {
                cfa_offset = remembered.pop().ok_or_else(|| {
                    EmissionError::new("CFI restore has no remembered state", instruction.span)
                })?;
                out.push(DW_CFA_RESTORE_STATE);
            }
            CfiOp::Escape { bytes } => out.extend_from_slice(bytes),
            CfiOp::WindowSave => out.push(DW_CFA_GNU_WINDOW_SAVE),
            CfiOp::EscapeExpressions { items } => {
                append_escape_expressions(
                    &mut out,
                    &mut fixups,
                    items,
                    symbols,
                    section,
                    operation_location,
                    target,
                    instruction.span,
                )?;
            }
            _ => {
                return Err(EmissionError::new(
                    "unsupported CFI operation in ELF `.eh_frame`",
                    instruction.span,
                ));
            }
        }
    }
    Ok((out, fixups))
}

#[expect(
    clippy::too_many_arguments,
    reason = "symbolic .cfi_escape lowering needs output buffers, symbol resolution, location, and target ABI"
)]
fn append_escape_expressions(
    out: &mut Vec<u8>,
    fixups: &mut Vec<PlannedFixup>,
    items: &[CfiEscapeItem],
    symbols: &CfiSymbolIndex,
    section: AsmSectionId,
    operation_location: u64,
    target: &CfiTarget,
    span: Span,
) -> Result<(), EmissionError> {
    for item in items {
        let evaluated =
            symbols.eval_expression(&item.expression, section, operation_location, span)?;
        match evaluated {
            Some(FoldValue::Absolute(value)) => match item.kind {
                CfiEscapeKind::Byte => out.push(low_u8(value)),
                CfiEscapeKind::Data2 => append_u16(out, low_u16(value), target.endian),
                CfiEscapeKind::Data4 => {
                    append_u32(out, low_u32(value), target.endian);
                }
                CfiEscapeKind::Data8 => append_u64(out, low_u64(value), target.endian),
                CfiEscapeKind::Addr => match target.address_size {
                    2 => append_u16(out, low_u16(value), target.endian),
                    4 => append_u32(out, low_u32(value), target.endian),
                    _ => append_u64(out, low_u64(value), target.endian),
                },
                CfiEscapeKind::Uleb128 => {
                    let unsigned = u128::try_from(value).map_err(|_| {
                        EmissionError::new("ULEB128 `.cfi_escape` value cannot be negative", span)
                    })?;
                    append_uleb(out, unsigned);
                }
                CfiEscapeKind::Sleb128 => append_sleb(out, value),
            },
            Some(FoldValue::SectionRelative {
                section: target_section,
                offset: target_offset,
            }) => {
                let width = escape_fixed_width(item.kind, target.address_size, span)?;
                let target_offset = u64::try_from(target_offset).map_err(|_| {
                    EmissionError::new("negative section offset in `.cfi_escape`", span)
                })?;
                let offset = out.len() as u64;
                out.resize(out.len().saturating_add(usize::from(width)), 0);
                fixups.push(PlannedFixup {
                    offset,
                    width,
                    kind: escape_relocation_kind(width, target),
                    target: PlannedTarget::Section {
                        section: target_section,
                        offset: target_offset,
                    },
                    span,
                });
            }
            None => {
                let width = escape_fixed_width(item.kind, target.address_size, span)?;
                let (name, addend) = parse_symbol_expression(&item.expression, span)?;
                let offset = out.len() as u64;
                out.resize(out.len().saturating_add(usize::from(width)), 0);
                fixups.push(PlannedFixup {
                    offset,
                    width,
                    kind: escape_relocation_kind(width, target),
                    target: PlannedTarget::Symbol { name, addend },
                    span,
                });
            }
        }
    }
    Ok(())
}

fn escape_fixed_width(
    kind: CfiEscapeKind,
    address_size: u8,
    span: Span,
) -> Result<u8, EmissionError> {
    match kind {
        CfiEscapeKind::Byte => Ok(1),
        CfiEscapeKind::Data2 => Ok(2),
        CfiEscapeKind::Data4 => Ok(4),
        CfiEscapeKind::Data8 => Ok(8),
        CfiEscapeKind::Addr => Ok(address_size),
        CfiEscapeKind::Uleb128 | CfiEscapeKind::Sleb128 => Err(EmissionError::new(
            "variable-width `.cfi_escape` expression is not relocatable",
            span,
        )),
    }
}

const fn escape_relocation_kind(width: u8, target: &CfiTarget) -> RelocKind {
    if width == target.address_size {
        target.address_relocation
    } else if width == 8 {
        RelocKind::Absolute64
    } else {
        RelocKind::Absolute32
    }
}

fn append_advance(
    out: &mut Vec<u8>,
    advance: u64,
    code_alignment: u64,
    endian: Endianness,
    span: Span,
) -> Result<(), EmissionError> {
    if !advance.is_multiple_of(code_alignment) {
        return Err(EmissionError::new(
            "CFI address advance is not a multiple of the target code alignment",
            span,
        ));
    }
    let advance = advance / code_alignment;
    match advance {
        0 => {}
        1..=63 => out.push(0x40 | u8::try_from(advance).unwrap_or(0)),
        64..=0xff => {
            out.push(DW_CFA_ADVANCE_LOC1);
            out.push(u8::try_from(advance).unwrap_or(0));
        }
        0x100..=0xffff => {
            out.push(DW_CFA_ADVANCE_LOC2);
            append_u16(out, u16::try_from(advance).unwrap_or(0), endian);
        }
        0x1_0000..=0xffff_ffff => {
            out.push(DW_CFA_ADVANCE_LOC4);
            append_u32(out, u32::try_from(advance).unwrap_or(0), endian);
        }
        _ => {
            return Err(EmissionError::new(
                "CFI address advance exceeds 32 bits",
                span,
            ));
        }
    }
    Ok(())
}

fn append_def_cfa(
    out: &mut Vec<u8>,
    register: u32,
    offset: i128,
    data_alignment: i128,
    span: Span,
) -> Result<(), EmissionError> {
    if offset >= 0 {
        out.push(DW_CFA_DEF_CFA);
        append_uleb(out, u128::from(register));
        append_uleb(out, u128::try_from(offset).unwrap_or(0));
        return Ok(());
    }
    let factor = factored_offset(offset, data_alignment, span)?;
    out.push(DW_CFA_DEF_CFA_SF);
    append_uleb(out, u128::from(register));
    append_sleb(out, factor);
    Ok(())
}

fn append_def_cfa_offset(
    out: &mut Vec<u8>,
    offset: i128,
    data_alignment: i128,
    span: Span,
) -> Result<(), EmissionError> {
    if offset >= 0 {
        out.push(DW_CFA_DEF_CFA_OFFSET);
        append_uleb(out, u128::try_from(offset).unwrap_or(0));
    } else {
        out.push(DW_CFA_DEF_CFA_OFFSET_SF);
        append_sleb(out, factored_offset(offset, data_alignment, span)?);
    }
    Ok(())
}

fn append_offset_rule(
    out: &mut Vec<u8>,
    register: u32,
    offset: i128,
    value_rule: bool,
    data_alignment: i128,
    span: Span,
) -> Result<(), EmissionError> {
    let factor = factored_offset(offset, data_alignment, span)?;
    if value_rule {
        if factor >= 0 {
            out.push(DW_CFA_VAL_OFFSET);
            append_uleb(out, u128::from(register));
            append_uleb(out, u128::try_from(factor).unwrap_or(0));
        } else {
            out.push(DW_CFA_VAL_OFFSET_SF);
            append_uleb(out, u128::from(register));
            append_sleb(out, factor);
        }
    } else if factor >= 0 && register < 64 {
        out.push(0x80 | u8::try_from(register).unwrap_or(0));
        append_uleb(out, u128::try_from(factor).unwrap_or(0));
    } else if factor >= 0 {
        out.push(DW_CFA_OFFSET_EXTENDED);
        append_uleb(out, u128::from(register));
        append_uleb(out, u128::try_from(factor).unwrap_or(0));
    } else {
        out.push(DW_CFA_OFFSET_EXTENDED_SF);
        append_uleb(out, u128::from(register));
        append_sleb(out, factor);
    }
    Ok(())
}

fn append_restore(out: &mut Vec<u8>, register: u32) {
    if register < 64 {
        out.push(0xc0 | u8::try_from(register).unwrap_or(0));
    } else {
        out.push(DW_CFA_RESTORE_EXTENDED);
        append_uleb(out, u128::from(register));
    }
}

fn factored_offset(offset: i128, data_alignment: i128, span: Span) -> Result<i128, EmissionError> {
    if offset % data_alignment != 0 {
        return Err(EmissionError::new(
            "CFI offset is not a multiple of the target data alignment",
            span,
        ));
    }
    Ok(offset / data_alignment)
}

fn append_u16(out: &mut Vec<u8>, value: u16, endian: Endianness) {
    out.extend_from_slice(&match endian {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    });
}

fn append_u32(out: &mut Vec<u8>, value: u32, endian: Endianness) {
    out.extend_from_slice(&match endian {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    });
}

fn append_u64(out: &mut Vec<u8>, value: u64, endian: Endianness) {
    out.extend_from_slice(&match endian {
        Endianness::Little => value.to_le_bytes(),
        Endianness::Big => value.to_be_bytes(),
    });
}

fn append_sized_u64(
    out: &mut Vec<u8>,
    value: u64,
    width: u8,
    endian: Endianness,
    span: Span,
) -> Result<(), EmissionError> {
    match width {
        2 => {
            let narrow = u16::try_from(value);
            let narrow = map_emission_error(narrow, "CFI code range exceeds 16 bits", span)?;
            append_u16(out, narrow, endian);
            Ok(())
        }
        4 => {
            let narrow = u32::try_from(value);
            let narrow = map_emission_error(narrow, "CFI code range exceeds 32 bits", span)?;
            append_u32(out, narrow, endian);
            Ok(())
        }
        8 => {
            append_u64(out, value, endian);
            Ok(())
        }
        _ => Err(EmissionError::new("unsupported CFI field width", span)),
    }
}

fn append_uleb(out: &mut Vec<u8>, mut value: u128) {
    loop {
        let mut byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn append_sleb(out: &mut Vec<u8>, mut value: i128) {
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
        out.push(if done { byte } else { byte | 0x80 });
        if done {
            break;
        }
    }
}

fn add_eh_frame_section(
    module: &mut AsmModule,
    bytes: Vec<u8>,
    fixups: Vec<PlannedFixup>,
    target: &CfiTarget,
    span: Span,
) -> Result<(), EmissionError> {
    if module
        .sections()
        .any(|(_, section)| module.resolve(section.name).ok() == Some(".eh_frame"))
    {
        return Err(EmissionError::new(
            "source-defined `.eh_frame` conflicts with generated CFI",
            span,
        ));
    }
    let name = module.intern(".eh_frame");
    let name = map_emission_error(name, "cannot intern `.eh_frame`", span)?;
    let section = module.add_section(AsmSection::new(
        name,
        SectionKind::ReadOnlyData,
        target.section_alignment,
        SectionFlags::read_only(),
    ));
    let section = map_emission_error(section, "cannot add `.eh_frame` section", span)?;
    populate_cfi_section(module, section, bytes, fixups, target, span)
}

fn create_debug_frame_section(
    module: &mut AsmModule,
    target: &CfiTarget,
    span: Span,
) -> Result<AsmSectionId, EmissionError> {
    if module
        .sections()
        .any(|(_, section)| module.resolve(section.name).ok() == Some(".debug_frame"))
    {
        return Err(EmissionError::new(
            "source-defined `.debug_frame` conflicts with generated CFI",
            span,
        ));
    }
    let name = module.intern(".debug_frame");
    let name = map_emission_error(name, "cannot intern `.debug_frame`", span)?;
    let section = module.add_section(AsmSection::new(
        name,
        SectionKind::Debug,
        target.section_alignment,
        SectionFlags::none(),
    ));
    map_emission_error(section, "cannot add `.debug_frame` section", span)
}

fn populate_cfi_section(
    module: &mut AsmModule,
    section: AsmSectionId,
    bytes: Vec<u8>,
    fixups: Vec<PlannedFixup>,
    target: &CfiTarget,
    span: Span,
) -> Result<(), EmissionError> {
    let item = module.add_item(section, AsmItem::Data(Data::bytes(bytes)), span);
    let item = map_emission_error(item, "cannot add CFI section data", span)?;
    let mut symbols = symbol_name_index(module);
    for planned in fixups {
        let (fixup_target, symbol, addend) = match planned.target {
            PlannedTarget::Section { section, offset } => {
                (Expr::SectionOffset { section, offset }, None, 0)
            }
            PlannedTarget::Symbol { name, addend } => {
                let symbol = find_or_add_symbol(module, &mut symbols, &name, planned.span)?;
                (
                    Expr::Symbol(module.symbol(symbol).name),
                    Some(symbol),
                    addend,
                )
            }
        };
        let fixup = Fixup {
            section,
            item,
            offset: planned.offset,
            width: planned.width,
            target: fixup_target,
            kind: planned.kind,
            addend,
        };
        let id = if let Some(symbol) = symbol {
            module.add_fixup_for_symbol(fixup, symbol)
        } else {
            module.add_fixup(fixup)
        };
        let id = map_emission_error(id, "cannot add CFI relocation", planned.span)?;
        let tagged = module.set_fixup_explicit_addend(id, target.explicit_addend);
        map_emission_error(tagged, "cannot tag CFI relocation", planned.span)?;
    }
    Ok(())
}

fn symbol_name_index(module: &AsmModule) -> BTreeMap<String, AsmSymbolId> {
    let mut symbols = BTreeMap::new();
    for (id, symbol) in module.symbols() {
        if let Ok(name) = module.resolve(symbol.name) {
            symbols.entry(String::from(name)).or_insert(id);
        }
    }
    symbols
}

fn find_or_add_symbol(
    module: &mut AsmModule,
    symbols: &mut BTreeMap<String, AsmSymbolId>,
    name: &str,
    span: Span,
) -> Result<AsmSymbolId, EmissionError> {
    if let Some(id) = symbols.get(name) {
        return Ok(*id);
    }
    if name.starts_with(".L") {
        return Err(EmissionError::new(
            "CFI references an undefined local symbol",
            span,
        ));
    }
    let interned = map_emission_error(module.intern(name), "cannot intern CFI symbol", span)?;
    let id = module.add_symbol(AsmSymbol {
        name: interned,
        section: None,
        offset: 0,
        size: 0,
        kind: SymbolKind::None,
        binding: SymbolBinding::Global,
        flags: SymbolFlags::undefined(),
    });
    let id = map_emission_error(id, "cannot add CFI symbol", span)?;
    symbols.insert(String::from(name), id);
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::{
        CfiAddressIndex, CfiSymbolIndex, DW_CFA_ADVANCE_LOC1, DW_CFA_ADVANCE_LOC2,
        DW_CFA_ADVANCE_LOC4, PlannedFixup, RequestedCfiSections, SectionSourceAddresses,
        add_eh_frame_section, append_advance, append_def_cfa, append_def_cfa_offset,
        append_offset_rule, append_restore, append_sleb, append_u16, append_uleb, attach_eh_frame,
        cie_config, encode_program, factored_offset, find_or_add_symbol, map_emission_error,
        parse_symbol_expression, parse_u64, pointer_encoding, pointer_spec, pointer_width,
        require_emission, symbol_name_index, target_profile, validate_requested_sections,
    };
    use crate::alloc_prelude::*;
    use alloc::collections::BTreeMap;
    use stratum_asm::{
        AsmItem, AsmModule, AsmSection, AsmSymbol, AsmTarget, Data, Instruction, IsaFamily,
    };
    use stratum_diagnostics::{FileId, Span};
    use stratum_gas_cfi::{
        CfiEscapeItem, CfiEscapeKind, CfiInstruction, CfiOp, CfiSections, DebugModel, Fde, Lsda,
        Personality,
    };
    use stratum_gas_layout::Layout;
    use stratum_oir::{
        Architecture, Endianness, PtrWidth, RelocKind, SectionFlags, SectionKind, SymbolBinding,
        SymbolFlags, SymbolKind, TargetSpec,
    };

    fn span() -> Span {
        Span::new(FileId::from_raw(0), 0, 1)
    }

    fn at(start: u32, end: u32) -> Span {
        Span::new(FileId::from_raw(0), start, end)
    }

    fn layout() -> Layout {
        Layout {
            section_sizes: BTreeMap::new(),
            item_offsets: BTreeMap::new(),
            symbol_values: BTreeMap::new(),
            fixups: Vec::new(),
            materialized_data_values: BTreeMap::new(),
        }
    }

    fn module_with_text(target: TargetSpec) -> (AsmModule, stratum_asm::AsmSectionId) {
        let mut module = AsmModule::from_target_spec(target);
        let name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        (module, section)
    }

    fn instruction(op: CfiOp, at: Span) -> CfiInstruction {
        CfiInstruction {
            advance: at.start(),
            op,
            span: at,
        }
    }

    fn fde(simple: bool, instructions: Vec<CfiInstruction>) -> Fde {
        Fde {
            simple,
            start_span: at(0, 1),
            end_span: at(100, 101),
            instructions,
        }
    }

    #[test]
    fn leb_encoders_cover_boundaries_and_signs() {
        let mut bytes = Vec::new();
        append_uleb(&mut bytes, 0);
        append_uleb(&mut bytes, 0x80);
        append_sleb(&mut bytes, -8);
        append_sleb(&mut bytes, 64);
        assert_eq!(bytes, [0, 0x80, 1, 0x78, 0xc0, 0]);
    }

    #[test]
    fn target_profiles_cover_supported_widths_fallbacks_and_alignment_units() {
        for spec in [
            TargetSpec::x86(),
            TargetSpec::x86_64(),
            TargetSpec::arm(),
            TargetSpec::aarch64(),
            TargetSpec::aarch64_be(),
            TargetSpec::riscv32(),
            TargetSpec::riscv64(),
            TargetSpec::mips(),
            TargetSpec::mipsel(),
            TargetSpec::mips64(),
            TargetSpec::mips64el(),
            TargetSpec::powerpc(),
            TargetSpec::powerpc64(),
            TargetSpec::powerpc64le(),
            TargetSpec::s390x(),
            TargetSpec::sparc(),
            TargetSpec::sparc64(),
        ] {
            let module = AsmModule::from_target_spec(spec);
            let profile = target_profile(&module, span()).unwrap();
            assert_eq!(profile.address_size, spec.ptr_width.bytes());
            assert_eq!(profile.endian, spec.endian);
        }
        for family in [
            IsaFamily::X86,
            IsaFamily::Arm,
            IsaFamily::Aarch64,
            IsaFamily::Riscv,
            IsaFamily::Mips,
            IsaFamily::PowerPc,
            IsaFamily::SystemZ,
            IsaFamily::Sparc,
        ] {
            assert!(target_profile(&AsmModule::new(AsmTarget::new(family)), span()).is_ok());
        }
        let wrong_width = TargetSpec::new(Architecture::Aarch64, Endianness::Little, PtrWidth::W32);
        assert!(target_profile(&AsmModule::from_target_spec(wrong_width), span()).is_err());
        assert!(
            target_profile(
                &AsmModule::new(AsmTarget::new(IsaFamily::Other(0xffff))),
                span(),
            )
            .is_err()
        );

        let mut advance = Vec::new();
        append_advance(&mut advance, 8, 4, Endianness::Big, span()).unwrap();
        append_advance(&mut advance, 0x400, 1, Endianness::Big, span()).unwrap();
        assert_eq!(advance, [0x42, DW_CFA_ADVANCE_LOC2, 4, 0]);
        assert!(append_advance(&mut advance, 2, 4, Endianness::Little, span()).is_err());
    }

    #[test]
    fn pointer_encodings_and_symbol_addends_are_checked() {
        let module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let target = target_profile(&module, span()).unwrap();
        assert_eq!(
            pointer_encoding(0x9b, &target, span()).unwrap(),
            (4, RelocKind::Relative32)
        );
        assert_eq!(
            pointer_encoding(0x00, &target, span()).unwrap(),
            (8, RelocKind::Absolute64)
        );
        assert!(pointer_encoding(0x01, &target, span()).is_err());
        assert_eq!(
            parse_symbol_expression(" symbol + 0x10 ", span()).unwrap(),
            (String::from("symbol"), 16)
        );
        assert_eq!(
            parse_symbol_expression(".Ldata-8", span()).unwrap(),
            (String::from(".Ldata"), -8)
        );
        assert!(parse_symbol_expression("42", span()).is_err());
    }

    #[test]
    fn address_index_rejects_cross_section_and_unassociated_procedures() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let first_name = module.intern(".text.one").unwrap();
        let second_name = module.intern(".text.two").unwrap();
        let first = module
            .add_section(AsmSection::new(
                first_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let second = module
            .add_section(AsmSection::new(
                second_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = module.intern("nop").unwrap();
        let one = module
            .add_item(
                first,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                at(10, 11),
            )
            .unwrap();
        let two = module
            .add_item(
                second,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                at(20, 21),
            )
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(one, 0);
        positions.item_offsets.insert(two, 0);
        positions.section_sizes.insert(first, 1);
        positions.section_sizes.insert(second, 1);
        let index = CfiAddressIndex::new(&module, &positions);
        assert!(index.procedure_section(&fde(false, Vec::new())).is_err());

        let mut outside = fde(false, Vec::new());
        outside.start_span = at(30, 31);
        outside.end_span = at(40, 41);
        assert!(index.procedure_section(&outside).is_err());

        let empty = CfiAddressIndex::default();
        assert_eq!(empty.location_in_section(first, 5), 0);
        let mut future = CfiAddressIndex::default();
        future.sections.insert(
            first,
            SectionSourceAddresses {
                after_by_source_end: BTreeMap::new(),
                offset_by_source_start: BTreeMap::from([(10, 7)]),
            },
        );
        assert_eq!(future.location_in_section(first, 5), 7);
    }

    #[test]
    fn cfi_section_and_pointer_configuration_cover_metadata_variants() {
        let mut model = DebugModel {
            cfi_sections: Some(CfiSections {
                sections: vec![String::from(".eh_frame")],
            }),
            ..DebugModel::default()
        };
        assert_eq!(
            validate_requested_sections(&model, span()).unwrap(),
            RequestedCfiSections {
                eh_frame: true,
                debug_frame: false,
            }
        );
        model.cfi_sections.as_mut().unwrap().sections = vec![String::from(".debug_frame")];
        assert_eq!(
            validate_requested_sections(&model, span()).unwrap(),
            RequestedCfiSections {
                eh_frame: false,
                debug_frame: true,
            }
        );
        model.cfi_sections.as_mut().unwrap().sections =
            vec![String::from(".eh_frame"), String::from(".debug_frame")];
        assert_eq!(
            validate_requested_sections(&model, span()).unwrap(),
            RequestedCfiSections {
                eh_frame: true,
                debug_frame: true,
            }
        );
        model.cfi_sections.as_mut().unwrap().sections = vec![String::from(".sframe")];
        assert!(validate_requested_sections(&model, span()).is_err());
        model.cfi_sections.as_mut().unwrap().sections = Vec::new();
        assert!(validate_requested_sections(&model, span()).is_err());
    }

    #[test]
    fn pointer_configuration_and_cie_metadata_cover_variants() {
        let target =
            target_profile(&AsmModule::from_target_spec(TargetSpec::x86_64()), span()).unwrap();
        assert!(pointer_spec(0xff, None, &target, span()).unwrap().is_none());
        assert!(pointer_spec(0x1b, None, &target, span()).is_err());
        assert!(
            pointer_spec(0x1b, Some("handler"), &target, span())
                .unwrap()
                .is_some()
        );
        assert!(pointer_encoding(0x60, &target, span()).is_err());
        assert_eq!(
            pointer_encoding(0x20, &target, span()).unwrap(),
            (8, RelocKind::Absolute64)
        );
        assert_eq!(
            pointer_encoding(0x3b, &target, span()).unwrap(),
            (4, RelocKind::GotRelative)
        );
        assert_eq!(
            pointer_encoding(0x4b, &target, span()).unwrap(),
            (4, RelocKind::Absolute32)
        );
        assert_eq!(
            pointer_encoding(0x50, &target, span()).unwrap(),
            (8, RelocKind::Absolute64)
        );
        assert_eq!(pointer_width(0x02, 8), 2);
        assert_eq!(pointer_width(0x03, 8), 4);
        assert_eq!(pointer_width(0x00, 4), 4);
        assert_eq!(pointer_width(0x04, 4), 8);
        for (encoding, width, kind) in [
            (0x04, 8, RelocKind::Absolute64),
            (0x02, 2, RelocKind::Absolute32),
            (0x0a, 2, RelocKind::Absolute32),
            (0x03, 4, RelocKind::Absolute32),
            (0x14, 8, RelocKind::Relative64),
        ] {
            assert_eq!(
                pointer_encoding(encoding, &target, span()).unwrap(),
                (width, kind)
            );
        }

        let config = cie_config(
            &fde(
                true,
                vec![
                    instruction(CfiOp::ReturnColumn { register: 9 }, span()),
                    instruction(CfiOp::SignalFrame, span()),
                    instruction(
                        CfiOp::Personality(Personality {
                            encoding: 0xff,
                            expr: None,
                        }),
                        span(),
                    ),
                    instruction(
                        CfiOp::Lsda(Lsda {
                            encoding: 0xff,
                            expr: None,
                        }),
                        span(),
                    ),
                ],
            ),
            &target,
        )
        .unwrap();
        assert_eq!(config.return_column, 9);
        assert!(config.signal_frame);
        assert!(config.personality.is_none());
        assert!(config.lsda.is_none());

        for op in [
            CfiOp::Personality(Personality {
                encoding: 0x60,
                expr: Some(String::from("handler")),
            }),
            CfiOp::Lsda(Lsda {
                encoding: 0x70,
                expr: Some(String::from("table")),
            }),
        ] {
            assert!(cie_config(&fde(true, vec![instruction(op, span())]), &target).is_err());
        }
    }

    #[test]
    fn program_encoder_covers_every_emittable_rule_form() {
        let (module, section) = module_with_text(TargetSpec::x86_64());
        let target = target_profile(&module, span()).unwrap();
        let addresses = CfiAddressIndex::default();
        let program = fde(
            false,
            vec![
                instruction(
                    CfiOp::DefCfa {
                        register: 7,
                        offset: -8,
                    },
                    at(1, 2),
                ),
                instruction(CfiOp::DefCfaRegister { register: 6 }, at(2, 3)),
                instruction(CfiOp::DefCfaOffset { offset: -16 }, at(3, 4)),
                instruction(CfiOp::AdjustCfaOffset { delta: 24 }, at(4, 5)),
                instruction(
                    CfiOp::Offset {
                        register: 1,
                        offset: -8,
                    },
                    at(5, 6),
                ),
                instruction(
                    CfiOp::Offset {
                        register: 70,
                        offset: -8,
                    },
                    at(6, 7),
                ),
                instruction(
                    CfiOp::Offset {
                        register: 2,
                        offset: 8,
                    },
                    at(7, 8),
                ),
                instruction(
                    CfiOp::RelOffset {
                        register: 3,
                        offset: 0,
                    },
                    at(8, 9),
                ),
                instruction(
                    CfiOp::ValOffset {
                        register: 4,
                        offset: -8,
                    },
                    at(9, 10),
                ),
                instruction(
                    CfiOp::ValOffset {
                        register: 5,
                        offset: 8,
                    },
                    at(10, 11),
                ),
                instruction(
                    CfiOp::RegisterIn {
                        register: 1,
                        in_register: 2,
                    },
                    at(11, 12),
                ),
                instruction(CfiOp::Restore { register: 1 }, at(12, 13)),
                instruction(CfiOp::Restore { register: 70 }, at(13, 14)),
                instruction(CfiOp::Undefined { register: 8 }, at(14, 15)),
                instruction(CfiOp::SameValue { register: 9 }, at(15, 16)),
                instruction(CfiOp::RememberState, at(16, 17)),
                instruction(CfiOp::RestoreState, at(17, 18)),
                instruction(
                    CfiOp::Escape {
                        bytes: vec![0xaa, 0xbb],
                    },
                    at(18, 19),
                ),
                instruction(CfiOp::WindowSave, at(19, 20)),
                instruction(CfiOp::SignalFrame, at(20, 21)),
            ],
        );
        let symbols = CfiSymbolIndex::new(&module, &layout());
        let (bytes, _fixups) =
            encode_program(&addresses, &symbols, section, 0, &program, &target).unwrap();
        assert!(bytes.len() > 20);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the error matrix covers each state transition and low-level encoder propagation"
    )]
    fn program_encoder_reports_state_overflow_symbolic_and_compact_errors() {
        let (module, section) = module_with_text(TargetSpec::x86_64());
        let target = target_profile(&module, span()).unwrap();
        let addresses = CfiAddressIndex::default();
        let symbols = CfiSymbolIndex::new(&module, &layout());
        for (index, program) in [
            fde(
                true,
                vec![instruction(CfiOp::AdjustCfaOffset { delta: 1 }, span())],
            ),
            fde(
                false,
                vec![instruction(
                    CfiOp::AdjustCfaOffset { delta: i128::MAX },
                    span(),
                )],
            ),
            fde(
                true,
                vec![instruction(
                    CfiOp::RelOffset {
                        register: 1,
                        offset: 0,
                    },
                    span(),
                )],
            ),
            fde(
                false,
                vec![instruction(
                    CfiOp::RelOffset {
                        register: 1,
                        offset: i128::MIN,
                    },
                    span(),
                )],
            ),
            fde(true, vec![instruction(CfiOp::RestoreState, span())]),
            fde(
                true,
                vec![instruction(
                    CfiOp::EscapeExpressions {
                        items: vec![CfiEscapeItem {
                            kind: CfiEscapeKind::Uleb128,
                            expression: String::from("external_sym"),
                        }],
                    },
                    span(),
                )],
            ),
            fde(
                true,
                vec![instruction(CfiOp::PersonalityId { id: 1 }, span())],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                encode_program(&addresses, &symbols, section, 0, &program, &target).is_err(),
                "error propagation fixture {index} unexpectedly encoded"
            );
        }

        let mut backwards = CfiAddressIndex::default();
        backwards.sections.insert(
            section,
            SectionSourceAddresses {
                after_by_source_end: BTreeMap::from([(1, 0)]),
                offset_by_source_start: BTreeMap::new(),
            },
        );
        let operation = fde(
            false,
            vec![instruction(CfiOp::DefCfaOffset { offset: 8 }, span())],
        );
        assert!(encode_program(&backwards, &symbols, section, 1, &operation, &target).is_err());

        for (index, program) in [
            fde(
                true,
                vec![instruction(
                    CfiOp::DefCfa {
                        register: 1,
                        offset: -1,
                    },
                    span(),
                )],
            ),
            fde(
                true,
                vec![instruction(
                    CfiOp::Offset {
                        register: 1,
                        offset: 1,
                    },
                    span(),
                )],
            ),
            fde(
                false,
                vec![
                    instruction(CfiOp::DefCfaOffset { offset: 0 }, span()),
                    instruction(
                        CfiOp::RelOffset {
                            register: 1,
                            offset: 1,
                        },
                        span(),
                    ),
                ],
            ),
            fde(
                true,
                vec![instruction(
                    CfiOp::ValOffset {
                        register: 1,
                        offset: 1,
                    },
                    span(),
                )],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                encode_program(&addresses, &symbols, section, 0, &program, &target).is_err(),
                "rule propagation fixture {index} unexpectedly encoded"
            );
        }

        let mut distant = CfiAddressIndex::default();
        distant.sections.insert(
            section,
            SectionSourceAddresses {
                after_by_source_end: BTreeMap::new(),
                offset_by_source_start: BTreeMap::from([(0, u64::from(u32::MAX) + 1)]),
            },
        );
        let operation = fde(
            true,
            vec![instruction(CfiOp::DefCfaOffset { offset: 0 }, span())],
        );
        assert!(encode_program(&distant, &symbols, section, 0, &operation, &target).is_err());
    }

    #[test]
    fn low_level_rule_encoders_cover_widths_signs_and_alignment_errors() {
        let mut bytes = Vec::new();
        append_advance(&mut bytes, 64, 1, Endianness::Little, span()).unwrap();
        append_advance(&mut bytes, 0x1_0000, 1, Endianness::Little, span()).unwrap();
        assert_eq!(bytes.first(), Some(&DW_CFA_ADVANCE_LOC1));
        assert!(bytes.contains(&DW_CFA_ADVANCE_LOC4));
        assert!(
            append_advance(
                &mut bytes,
                u64::from(u32::MAX) + 1,
                1,
                Endianness::Little,
                span(),
            )
            .is_err()
        );

        append_def_cfa(&mut bytes, 1, -8, -8, span()).unwrap();
        append_def_cfa_offset(&mut bytes, -8, -8, span()).unwrap();
        append_offset_rule(&mut bytes, 1, -8, true, -8, span()).unwrap();
        append_offset_rule(&mut bytes, 1, 8, true, -8, span()).unwrap();
        append_restore(&mut bytes, 1);
        assert!(factored_offset(1, -8, span()).is_err());

        let mut endian = Vec::new();
        append_u16(&mut endian, 0x1234, Endianness::Little);
        assert_eq!(endian, [0x34, 0x12]);
    }

    #[test]
    fn symbol_expression_and_symbol_creation_cover_edge_cases() {
        assert!(map_emission_error::<(), ()>(Ok(()), "mapped", span()).is_ok());
        assert!(map_emission_error::<(), ()>(Err(()), "mapped", span()).is_err());
        assert!(require_emission(Some(()), "required", span()).is_ok());
        assert!(require_emission::<()>(None, "required", span()).is_err());
        assert_eq!(parse_u64("0X10"), Some(16));
        assert_eq!(parse_u64("19"), Some(19));
        assert_eq!(parse_u64("nope"), None);
        assert_eq!(
            parse_symbol_expression("symbol+not-a-number", span()).unwrap(),
            (String::from("symbol+not-a-number"), 0)
        );
        assert!(parse_symbol_expression("", span()).is_err());
        assert!(parse_symbol_expression("symbol+0x8000000000000000", span()).is_err());

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let name = module.intern("existing").unwrap();
        let existing = module
            .add_symbol(AsmSymbol {
                name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let mut symbols = symbol_name_index(&module);
        assert_eq!(
            find_or_add_symbol(&mut module, &mut symbols, "existing", span()).unwrap(),
            existing
        );
        assert!(find_or_add_symbol(&mut module, &mut symbols, ".Lmissing", span()).is_err());
        assert!(find_or_add_symbol(&mut module, &mut symbols, "external", span()).is_ok());
    }

    #[test]
    fn attachment_rejects_reverse_ranges_and_existing_eh_frame() {
        let (mut module, section) = module_with_text(TargetSpec::x86_64());
        let mnemonic = module.intern("nop").unwrap();
        let first = module
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                at(10, 11),
            )
            .unwrap();
        let second = module
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                at(20, 21),
            )
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(first, 10);
        positions.item_offsets.insert(second, 0);
        positions.section_sizes.insert(section, 0);
        let mut model = DebugModel::default();
        let mut reverse = fde(false, Vec::new());
        reverse.start_span = at(0, 1);
        reverse.end_span = at(30, 31);
        model.fdes.push(reverse);
        assert!(attach_eh_frame(&mut module, &positions, &model).is_err());

        let (mut conflict, _) = module_with_text(TargetSpec::x86_64());
        let name = conflict.intern(".eh_frame").unwrap();
        conflict
            .add_section(AsmSection::new(
                name,
                SectionKind::ReadOnlyData,
                8,
                SectionFlags::read_only(),
            ))
            .unwrap();
        let target = target_profile(&conflict, span()).unwrap();
        assert!(
            add_eh_frame_section(
                &mut conflict,
                Vec::new(),
                Vec::<PlannedFixup>::new(),
                &target,
                span(),
            )
            .is_err()
        );

        let mut empty = AsmModule::from_target_spec(TargetSpec::x86_64());
        assert!(attach_eh_frame(&mut empty, &layout(), &DebugModel::default()).is_ok());
        let name = empty.intern(".data").unwrap();
        let section = empty
            .add_section(AsmSection::new(
                name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        empty
            .add_item(section, AsmItem::Data(Data::bytes(vec![1])), span())
            .unwrap();
    }

    #[test]
    fn attachment_emits_signal_personality_and_lsda_and_bounds_code_ranges() {
        let (mut module, section) = module_with_text(TargetSpec::x86_64());
        let mnemonic = module.intern("nop").unwrap();
        let item = module
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                at(10, 11),
            )
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(item, 0);
        positions.section_sizes.insert(section, 4);
        let mut model = DebugModel::default();
        model.fdes.push(fde(
            true,
            vec![
                instruction(CfiOp::SignalFrame, at(12, 13)),
                instruction(
                    CfiOp::Personality(Personality {
                        encoding: 0x1b,
                        expr: Some(String::from("handler")),
                    }),
                    at(13, 14),
                ),
                instruction(
                    CfiOp::Lsda(Lsda {
                        encoding: 0x1b,
                        expr: Some(String::from("exception_table")),
                    }),
                    at(14, 15),
                ),
            ],
        ));
        attach_eh_frame(&mut module, &positions, &model).unwrap();
        assert!(
            module
                .sections()
                .any(|(_, section)| module.resolve(section.name).ok() == Some(".eh_frame"))
        );

        let (mut oversized, section) = module_with_text(TargetSpec::x86_64());
        let mnemonic = oversized.intern("nop").unwrap();
        let item = oversized
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                at(10, 11),
            )
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(item, 0);
        positions
            .section_sizes
            .insert(section, u64::from(u32::MAX) + 1);
        let mut model = DebugModel::default();
        model.fdes.push(fde(true, Vec::new()));
        assert!(attach_eh_frame(&mut oversized, &positions, &model).is_err());
    }

    #[test]
    fn symbol_index_debug_frame_and_extended_pointer_constants_cover_all_paths() {
        use super::{PointerSpec, append_encoded_pointer};
        use stratum_asm::AsmSymbol;
        use stratum_gas_expr::FoldValue;
        use stratum_oir::{SymbolBinding, SymbolFlags, SymbolKind};

        let (mut module, section) = module_with_text(TargetSpec::x86_64());
        let data_name = module.intern(".data").unwrap();
        let data_sec = module
            .add_section(AsmSection::new(
                data_name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let ok_name = module.intern("local_lbl").unwrap();
        let data_lbl = module.intern("data_lbl").unwrap();
        let undef_name = module.intern("ext_undef").unwrap();
        let mut other_module = AsmModule::from_target_spec(TargetSpec::x86_64());
        for i in 0..8 {
            let _ = other_module.intern(&format!("other_{i}")).unwrap();
        }
        let bogus_name = other_module.intern("foreign_sym").unwrap();
        for (name, sec, off, binding, flags) in [
            (
                ok_name,
                Some(section),
                12,
                SymbolBinding::Local,
                SymbolFlags::default(),
            ),
            (
                data_lbl,
                Some(data_sec),
                4,
                SymbolBinding::Local,
                SymbolFlags::default(),
            ),
            (
                undef_name,
                None,
                0,
                SymbolBinding::Global,
                SymbolFlags::undefined(),
            ),
            (
                bogus_name,
                None,
                0,
                SymbolBinding::Local,
                SymbolFlags::default(),
            ),
        ] {
            let _ = module
                .add_symbol(AsmSymbol {
                    name,
                    section: sec,
                    offset: off,
                    size: 0,
                    kind: SymbolKind::None,
                    binding,
                    flags,
                })
                .unwrap();
        }

        let index = CfiSymbolIndex::new(&module, &layout());
        for bad in ["/*", "+", "1 2", "local_lbl - data_lbl"] {
            assert!(index.eval_expression(bad, section, 0, span()).is_err());
        }
        assert_eq!(
            index
                .eval_expression("local_lbl", section, 0, span())
                .unwrap(),
            Some(FoldValue::SectionRelative {
                section,
                offset: 12,
            })
        );

        let target64 =
            target_profile(&AsmModule::from_target_spec(TargetSpec::x86_64()), span()).unwrap();
        let target32 =
            target_profile(&AsmModule::from_target_spec(TargetSpec::x86()), span()).unwrap();
        let target16 =
            target_profile(&AsmModule::from_target_spec(TargetSpec::avr()), span()).unwrap();

        // funcrel (0x40) and textrel (0x20) with section-relative symbol + constant pointer formats
        for (encoding, tgt) in [
            (0x42, &target64),
            (0x43, &target64),
            (0x44, &target64),
            (0x20, &target16),
            (0x20, &target32),
            (0x20, &target64),
        ] {
            let mut out = Vec::new();
            let mut fixups = Vec::new();
            let ptr = PointerSpec {
                encoding,
                expression: String::from("local_lbl"),
            };
            append_encoded_pointer(
                &mut out,
                &mut fixups,
                0,
                &ptr,
                &index,
                section,
                4,
                tgt,
                span(),
            )
            .unwrap();
            assert_ne!(out.len(), 0);
        }

        // Cross-section funcrel (0x40) and textrel (0x20) symbols cannot fold to constants
        // and fall through to symbolic relocations.
        for encoding in [0x43, 0x20] {
            let mut out = Vec::new();
            let mut fixups = Vec::new();
            let ptr = PointerSpec {
                encoding,
                expression: String::from("data_lbl"),
            };
            append_encoded_pointer(
                &mut out,
                &mut fixups,
                0,
                &ptr,
                &index,
                section,
                4,
                &target64,
                span(),
            )
            .unwrap();
            assert_eq!(fixups.len(), 1);
            assert_ne!(out.len(), 0);
        }
    }

    #[test]
    fn extended_pointer_encodings_and_width_helpers_cover_variants() {
        use super::{
            append_encoded_pointer_constant, append_sized_u64, escape_relocation_kind,
            validate_pointer_encoding,
        };

        let target64 =
            target_profile(&AsmModule::from_target_spec(TargetSpec::x86_64()), span()).unwrap();
        let target32 =
            target_profile(&AsmModule::from_target_spec(TargetSpec::x86()), span()).unwrap();
        let mut bad_out = Vec::new();
        assert!(append_encoded_pointer_constant(&mut bad_out, 0x07, 1, &target64, span()).is_err());
        assert!(validate_pointer_encoding(0x07, span()).is_err());
        assert_eq!(
            pointer_encoding(0x34, &target64, span()).unwrap(),
            (8, RelocKind::Absolute64)
        );
        assert_eq!(
            pointer_encoding(0x32, &target64, span()).unwrap(),
            (2, RelocKind::Absolute32)
        );
        assert!(append_sized_u64(&mut bad_out, 0, 3, Endianness::Little, span()).is_err());
        assert_eq!(escape_relocation_kind(8, &target32), RelocKind::Absolute64);
        assert_eq!(escape_relocation_kind(4, &target64), RelocKind::Absolute32);
    }

    #[test]
    fn escape_expressions_cover_all_widths_and_errors() {
        use super::append_escape_expressions;
        use stratum_asm::AsmSymbol;
        use stratum_gas_cfi::CfiEscapeItem;
        use stratum_oir::{SymbolBinding, SymbolFlags, SymbolKind};

        let (mut module, section) = module_with_text(TargetSpec::x86_64());
        let ok_name = module.intern("local_lbl").unwrap();
        let _ = module
            .add_symbol(AsmSymbol {
                name: ok_name,
                section: Some(section),
                offset: 12,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let index = CfiSymbolIndex::new(&module, &layout());
        let target64 =
            target_profile(&AsmModule::from_target_spec(TargetSpec::x86_64()), span()).unwrap();
        let target32 =
            target_profile(&AsmModule::from_target_spec(TargetSpec::x86()), span()).unwrap();
        let target16 =
            target_profile(&AsmModule::from_target_spec(TargetSpec::avr()), span()).unwrap();

        // Symbolic & section-relative .cfi_escape across widths and errors
        for tgt in [&target16, &target32, &target64] {
            let mut out = Vec::new();
            let mut fixups = Vec::new();
            append_escape_expressions(
                &mut out,
                &mut fixups,
                &[CfiEscapeItem {
                    kind: CfiEscapeKind::Addr,
                    expression: String::from("0x12"),
                }],
                &index,
                section,
                0,
                tgt,
                span(),
            )
            .unwrap();
            assert_eq!(out.len(), usize::from(tgt.address_size));
        }
        let mut esc_out = Vec::new();
        let mut esc_fixups = Vec::new();
        append_escape_expressions(
            &mut esc_out,
            &mut esc_fixups,
            &[
                CfiEscapeItem {
                    kind: CfiEscapeKind::Byte,
                    expression: String::from("local_lbl"),
                },
                CfiEscapeItem {
                    kind: CfiEscapeKind::Data2,
                    expression: String::from("local_lbl"),
                },
                CfiEscapeItem {
                    kind: CfiEscapeKind::Data4,
                    expression: String::from("local_lbl"),
                },
                CfiEscapeItem {
                    kind: CfiEscapeKind::Data8,
                    expression: String::from("local_lbl"),
                },
            ],
            &index,
            section,
            0,
            &target64,
            span(),
        )
        .unwrap();
        assert_eq!(esc_fixups.len(), 4);
        for bad_item in [
            CfiEscapeItem {
                kind: CfiEscapeKind::Uleb128,
                expression: String::from("-1"),
            },
            CfiEscapeItem {
                kind: CfiEscapeKind::Data4,
                expression: String::from("local_lbl - 100"),
            },
        ] {
            assert!(
                append_escape_expressions(
                    &mut Vec::new(),
                    &mut Vec::new(),
                    &[bad_item],
                    &index,
                    section,
                    0,
                    &target64,
                    span(),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn debug_frame_reuses_cie_rebases_program_fixups_and_rejects_conflicts() {
        use stratum_gas_cfi::CfiEscapeItem;

        let (mut module, section) = module_with_text(TargetSpec::x86_64());
        let mnemonic = module.intern("nop").unwrap();
        let i0 = module
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                at(10, 11),
            )
            .unwrap();
        let i1 = module
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                at(20, 21),
            )
            .unwrap();
        let mut positions = layout();
        positions.item_offsets.insert(i0, 0);
        positions.item_offsets.insert(i1, 1);
        positions.section_sizes.insert(section, 4);

        let mut model = DebugModel {
            cfi_sections: Some(CfiSections {
                sections: vec![String::from(".debug_frame")],
            }),
            ..DebugModel::default()
        };
        let esc = instruction(
            CfiOp::EscapeExpressions {
                items: vec![CfiEscapeItem {
                    kind: CfiEscapeKind::Addr,
                    expression: String::from("ext_target"),
                }],
            },
            at(12, 13),
        );
        model.fdes.push(fde(false, vec![esc]));
        model.fdes.push(fde(false, Vec::new()));
        model.fdes.push(fde(true, Vec::new()));
        attach_eh_frame(&mut module, &positions, &model).unwrap();
        // Second call hits existing non-empty `.debug_frame` conflict.
        assert!(attach_eh_frame(&mut module, &positions, &model).is_err());

        // Error propagation in emit_eh_frame_section and emit_debug_frame_section:
        // oversized range (> u32::MAX) fails in append_fde / append_debug_frame_fde,
        // and invalid personality pointer fails in append_cie / append_fde.
        let (mut bad_eh, sec_eh) = module_with_text(TargetSpec::x86_64());
        let mn = bad_eh.intern("nop").unwrap();
        let it = bad_eh
            .add_item(
                sec_eh,
                AsmItem::Instruction(Instruction::new(0, mn)),
                at(10, 11),
            )
            .unwrap();
        let mut pos_eh = layout();
        pos_eh.item_offsets.insert(it, 0);
        pos_eh.section_sizes.insert(sec_eh, 4);
        let mut bad_pers = DebugModel::default();
        bad_pers.fdes.push(fde(
            false,
            vec![instruction(
                CfiOp::Personality(Personality {
                    encoding: 0x01,
                    expr: Some(String::from("-1")),
                }),
                at(12, 13),
            )],
        ));
        assert!(attach_eh_frame(&mut bad_eh, &pos_eh, &bad_pers).is_err());

        let mut bad_lsda = DebugModel::default();
        bad_lsda.fdes.push(fde(
            false,
            vec![instruction(
                CfiOp::Lsda(Lsda {
                    encoding: 0x01,
                    expr: Some(String::from("-1")),
                }),
                at(12, 13),
            )],
        ));
        assert!(attach_eh_frame(&mut bad_eh, &pos_eh, &bad_lsda).is_err());

        let (mut bad_df, sec_df) = module_with_text(TargetSpec::x86());
        let mn_df = bad_df.intern("nop").unwrap();
        let it_df = bad_df
            .add_item(
                sec_df,
                AsmItem::Instruction(Instruction::new(0, mn_df)),
                at(10, 11),
            )
            .unwrap();
        let mut oversized_pos = layout();
        oversized_pos.item_offsets.insert(it_df, 0);
        oversized_pos
            .section_sizes
            .insert(sec_df, u64::from(u32::MAX) + 1);
        let mut df_oversized = DebugModel {
            cfi_sections: Some(CfiSections {
                sections: vec![String::from(".debug_frame")],
            }),
            ..DebugModel::default()
        };
        df_oversized.fdes.push(fde(false, Vec::new()));
        assert!(attach_eh_frame(&mut bad_df, &oversized_pos, &df_oversized).is_err());
    }

    #[test]
    fn aligned_pointer_without_padding_and_unresolvable_symbols() {
        // Aligned pointer encoding (0x50) when already aligned (rem == 0) emits no padding.
        let (mut aligned_mod, aligned_sec) = module_with_text(TargetSpec::x86_64());
        let target = target_profile(&aligned_mod, at(1, 2)).unwrap();
        let symbols = CfiSymbolIndex::new(&aligned_mod, &layout());
        let mut bytes = Vec::new();
        let mut fixups = Vec::new();
        let pointer = super::PointerSpec {
            encoding: 0x50,
            expression: String::from("0"),
        };
        super::append_encoded_pointer(
            &mut bytes,
            &mut fixups,
            0,
            &pointer,
            &symbols,
            aligned_sec,
            0,
            &target,
            at(1, 2),
        )
        .unwrap();
        assert_eq!(bytes.len(), 8);

        // symbol_name_index ignores symbols whose interned name id cannot be resolved.
        let mut other_mod = AsmModule::from_target_spec(TargetSpec::x86_64());
        other_mod.intern("a").unwrap();
        other_mod.intern("b").unwrap();
        let foreign = other_mod.intern("c").unwrap();
        aligned_mod
            .add_symbol(AsmSymbol {
                name: foreign,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        assert!(symbol_name_index(&aligned_mod).is_empty());
    }
}

//! The composed GAS frontend pipeline.
//!
//! Call [`assemble`] for self-contained source strings or [`assemble_with_includes`] when the
//! caller supplies an [`IncludeLoader`] for `.include` and `.incbin` directives. Both return a
//! [`PipelineResult`] containing the laid-out [`AsmModule`], [`Layout`], diagnostics, and any
//! [`IncludedSource`] provenance records.

use crate::alloc_prelude::*;
use crate::cfi::attach_eh_frame;
use crate::line::attach_debug_line;
use crate::options::Options;
use alloc::collections::{BTreeMap, BTreeSet};
use core::{cell::Cell, fmt};
use stratum_asm::{
    AsmItem, AsmItemId, AsmModule, AsmSectionId, AsmSymbolId, AsmTarget, Data, DataValue, Fixup,
    FixupId, InstructionEncoding, IsaFamily, Operand, Symbol,
};
use stratum_diagnostics::{Diagnostic, FileId, Label, Severity, Span};
use stratum_gas_conditionals::{
    Error as ConditionalError, ErrorKind as ConditionalErrorKind, Resolver,
    Warning as ConditionalWarning,
};
use stratum_gas_directives::{
    AssembleResult, BinaryIncludeLoader, EncodedInstruction, InstructionContext,
    InstructionEncoder, InstructionFixup,
    assemble_configured as assemble_directives_with_defines_and_incbin, syntax_for_target,
    target_instruction_head,
};
use stratum_gas_expr::{
    ErrorKind as ExprErrorKind, Expr as GasExpr, FoldValue, parse_one, try_eval_with_location,
};
use stratum_gas_layout::{
    DefaultSizer, Error as LayoutError, Layout, SymbolValue, lay_out, lay_out_and_apply,
};
use stratum_gas_lexer::{Syntax, Token, TokenKind, decode_string, lex, logical_segments};
use stratum_gas_macros::{
    BlockCompleteness, Error as MacroError, ExpandedSource, InjectedSource, MacroBlockTracker,
    MacroWarning, Macros,
};
use stratum_gas_riscv::BranchForm;
use stratum_oir::{Endianness, RelocKind, SectionKind, SymbolBinding, TargetSpec};

/// An [`InstructionEncoder`] that delegates to the byte-identical GAS ISA encoder for `family`.
///
/// A family without a production adapter is classified as unavailable. A registered adapter's
/// rejection is classified separately so the pipeline can report either case as an assembly
/// error without silently omitting instruction bytes.
struct GasEncoder {
    target: AsmTarget,
}

/// Replays x86 shortening or Thumb/RISC-V widening while the directive engine recomputes
/// every location-counter-dependent expression from the selected instruction widths.
struct RelaxedBranchEncoder<'a> {
    delegate: &'a GasEncoder,
    relaxed_branches: &'a [bool],
    riscv_forms: &'a [BranchForm],
    next_instruction: Cell<usize>,
}

impl RelaxedBranchEncoder<'_> {
    fn next_encoding(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
    ) -> Option<EncodedInstruction> {
        self.encode_with_symbols(mnemonic, operands, context, &|_| None)
    }
}

impl InstructionEncoder for RelaxedBranchEncoder<'_> {
    fn encode(&self, mnemonic: &str, operands: &str) -> Option<Vec<u8>> {
        self.next_encoding(mnemonic, operands, InstructionContext::default())
            .map(|encoded| encoded.bytes)
    }

    fn encode_with_fixups(&self, mnemonic: &str, operands: &str) -> Option<EncodedInstruction> {
        self.next_encoding(mnemonic, operands, InstructionContext::default())
    }

    fn encode_with_context(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
    ) -> Option<EncodedInstruction> {
        self.next_encoding(mnemonic, operands, context)
    }

    fn encode_with_symbols(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
        resolve: &dyn Fn(&str) -> Option<i128>,
    ) -> Option<EncodedInstruction> {
        let index = self.next_instruction.get();
        self.next_instruction.set(index.saturating_add(1));
        let relaxed = self.relaxed_branches.get(index).copied().unwrap_or(false);
        if relaxed && self.delegate.target.family == IsaFamily::Arm {
            return self.delegate.encode_with_symbols(
                &format!("{mnemonic}.w"),
                operands,
                context,
                resolve,
            );
        }
        let mut encoded = self
            .delegate
            .encode_with_symbols(mnemonic, operands, context, resolve)?;
        if let Some(&form) = self.riscv_forms.get(index)
            && form != BranchForm::Original
        {
            let fixup = encoded.fixups.first_mut()?;
            let (kind, offset) =
                stratum_gas_riscv::promote_branch(&mut encoded.bytes, form).ok()?;
            fixup.offset = offset;
            fixup.width = 4;
            fixup.kind = RelocKind::Other(kind.elf_type());
        } else if relaxed {
            shorten_x86_encoding(&mut encoded.bytes);
        }
        Some(encoded)
    }

    fn contextual_rejection_reason(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
    ) -> Option<String> {
        self.delegate
            .contextual_rejection_reason(mnemonic, operands, context)
    }

    fn for_each_operand_warning(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
        encoded: bool,
        report: &mut dyn FnMut(&'static str) -> bool,
    ) {
        self.delegate
            .for_each_operand_warning(mnemonic, operands, context, encoded, report);
    }
}

enum EncodingAttempt {
    Encoded(EncodedInstruction),
    Rejected(String),
    Unavailable,
}

const MIPS_REORDER_UNSUPPORTED_MESSAGE: &str =
    "MIPS GAS adapter cannot encode control-transfer instructions while `.set reorder` is active";
const MIPS_ROTR_REQUIRES_R2_MESSAGE: &str =
    "MIPS GAS adapter requires a MIPS32r2-or-later architecture for `rotr`";

macro_rules! relocation_attempt {
    ($result:expr, |$kind:ident| $width:expr, $explicit_addend:expr) => {{
        match $result {
            Ok(encoded) => {
                let fixups = encoded
                    .relocations
                    .into_iter()
                    .map(|reloc| {
                        let $kind = reloc.kind;
                        InstructionFixup {
                            offset: u64::try_from(reloc.offset).unwrap_or(u64::MAX),
                            width: $width,
                            symbol: reloc.symbol,
                            kind: RelocKind::Other($kind.elf_type()),
                            addend: reloc.addend,
                            explicit_addend: Some($explicit_addend),
                        }
                    })
                    .collect();
                EncodingAttempt::Encoded(EncodedInstruction {
                    bytes: encoded.bytes,
                    fixups,
                })
            }
            Err(error) => EncodingAttempt::Rejected(error.to_string()),
        }
    }};
}

impl GasEncoder {
    fn attempt(&self, mnemonic: &str, operands: &str) -> EncodingAttempt {
        self.attempt_with_context(mnemonic, operands, InstructionContext::default())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the centralized dispatch table keeps every registered GAS adapter and its relocation policy auditable in one place"
    )]
    fn attempt_with_context(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
    ) -> EncodingAttempt {
        if adapter_available(self.target.family)
            && let Err(reason) = validate_adapter_target(&self.target)
        {
            return EncodingAttempt::Rejected(String::from(reason));
        }
        if let Err(reason) = validate_instruction_context(self.target.family, context) {
            return EncodingAttempt::Rejected(String::from(reason));
        }
        if self.target.family == IsaFamily::X86 {
            return x86_attempt(mnemonic, operands);
        }
        macro_rules! attempt {
            ($result:expr) => {
                byte_attempt($result)
            };
        }
        match self.target.family {
            IsaFamily::Alpha => attempt!(stratum_gas_alpha::encode(mnemonic, operands)),
            IsaFamily::Arm => {
                let thumb = context
                    .mode
                    .is_some_and(|mode| mode.eq_ignore_ascii_case("thumb"));
                if !thumb
                    && context.architecture == Some("armv7-a")
                    && mnemonic.eq_ignore_ascii_case("nop")
                    && operands.trim().is_empty()
                {
                    return EncodingAttempt::Encoded(EncodedInstruction::bytes(
                        0xe320_f000_u32.to_le_bytes().to_vec(),
                    ));
                }
                let encoded = if thumb {
                    stratum_gas_arm::encode_thumb_with_relocs(mnemonic, operands)
                } else {
                    stratum_gas_arm::encode_with_relocs(mnemonic, operands)
                };
                relocation_attempt!(
                    encoded,
                    |kind| match kind {
                        stratum_gas_arm::RelocKind::ThmJump11
                        | stratum_gas_arm::RelocKind::ThmJump8 => 2,
                        stratum_gas_arm::RelocKind::ThmCall
                        | stratum_gas_arm::RelocKind::ThmJump19
                        | stratum_gas_arm::RelocKind::Call
                        | stratum_gas_arm::RelocKind::Jump24
                        | stratum_gas_arm::RelocKind::ThmJump24 => 4,
                    },
                    false
                )
            }
            IsaFamily::Aarch64 => relocation_attempt!(
                stratum_gas_aarch64::encode_with_relocs(mnemonic, operands),
                |kind| 4,
                true
            ),
            IsaFamily::Avr => relocation_attempt!(
                stratum_gas_avr::encode_for_arch_with_relocs(
                    context.architecture.unwrap_or("avr2"),
                    mnemonic,
                    operands,
                ),
                |kind| if kind == stratum_gas_avr::RelocKind::Call {
                    4
                } else {
                    2
                },
                true
            ),
            IsaFamily::Bpf => attempt!(stratum_gas_bpf::encode(mnemonic, operands)),
            IsaFamily::Csky => {
                let mut encoded = if context.architecture == Some("ck860f") {
                    stratum_gas_csky::encode_ck860f_union(mnemonic, operands)
                } else {
                    stratum_gas_csky::encode(mnemonic, operands)
                };
                if self.target.spec == Some(TargetSpec::csky_be())
                    && let Ok(bytes) = &mut encoded
                {
                    // C-SKY fetch order is fixed; byte order changes within each halfword.
                    for halfword in bytes.as_chunks_mut::<2>().0 {
                        halfword.reverse();
                    }
                }
                attempt!(encoded)
            }
            IsaFamily::Arc => attempt!(stratum_gas_arc::encode(mnemonic, operands)),
            IsaFamily::Bfin => attempt!(stratum_gas_bfin::encode(mnemonic, operands)),
            IsaFamily::Cr16 => attempt!(stratum_gas_cr16::encode(mnemonic, operands)),
            IsaFamily::Cris => attempt!(stratum_gas_cris::encode(mnemonic, operands)),
            IsaFamily::Crx => attempt!(stratum_gas_crx::encode(mnemonic, operands)),
            IsaFamily::D10v => attempt!(stratum_gas_d10v::encode(mnemonic, operands)),
            IsaFamily::D30v => attempt!(stratum_gas_d30v::encode(mnemonic, operands)),
            IsaFamily::Dlx => attempt!(stratum_gas_dlx::encode(mnemonic, operands)),
            IsaFamily::Epiphany => attempt!(stratum_gas_epiphany::encode(mnemonic, operands)),
            IsaFamily::Fr30 => attempt!(stratum_gas_fr30::encode(mnemonic, operands)),
            IsaFamily::Frv => attempt!(stratum_gas_frv::encode(mnemonic, operands)),
            IsaFamily::H8300 => attempt!(stratum_gas_h8300::encode(mnemonic, operands)),
            IsaFamily::Ip2k => attempt!(stratum_gas_ip2k::encode(mnemonic, operands)),
            IsaFamily::Iq2000 => attempt!(stratum_gas_iq2000::encode(mnemonic, operands)),
            IsaFamily::Kvx => attempt!(stratum_gas_kvx::encode(mnemonic, operands)),
            IsaFamily::M32c => attempt!(stratum_gas_m32c::encode(mnemonic, operands)),
            IsaFamily::M32r => attempt!(stratum_gas_m32r::encode(mnemonic, operands)),
            IsaFamily::M68hc11 => attempt!(stratum_gas_m68hc11::encode(mnemonic, operands)),
            IsaFamily::Mcore => attempt!(stratum_gas_mcore::encode(mnemonic, operands)),
            IsaFamily::Mep => attempt!(stratum_gas_mep::encode(mnemonic, operands)),
            IsaFamily::Metag => attempt!(stratum_gas_metag::encode(mnemonic, operands)),
            IsaFamily::Microblaze => attempt!(stratum_gas_microblaze::encode(mnemonic, operands)),
            IsaFamily::Mn10200 => attempt!(stratum_gas_mn10200::encode(mnemonic, operands)),
            IsaFamily::Mn10300 => attempt!(stratum_gas_mn10300::encode(mnemonic, operands)),
            IsaFamily::Mt => attempt!(stratum_gas_mt::encode(mnemonic, operands)),
            IsaFamily::Ft32 => attempt!(stratum_gas_ft32::encode(mnemonic, operands)),
            IsaFamily::Lm32 => attempt!(stratum_gas_lm32::encode(mnemonic, operands)),
            IsaFamily::PaRisc => attempt!(stratum_gas_hppa::encode(mnemonic, operands)),
            IsaFamily::Ia64 => attempt!(stratum_gas_ia64::encode(mnemonic, operands)),
            IsaFamily::Riscv => riscv_attempt(mnemonic, operands, context),
            IsaFamily::LoongArch => attempt!(stratum_gas_loongarch::encode(mnemonic, operands)),
            IsaFamily::M68k => relocation_attempt!(
                stratum_gas_m68k::encode_with_relocs(mnemonic, operands),
                |kind| match kind {
                    stratum_gas_m68k::RelocKind::Abs32 => 4,
                    stratum_gas_m68k::RelocKind::Pc16 => 2,
                },
                true
            ),
            IsaFamily::Mips => mips_attempt(&self.target, mnemonic, operands, context),
            IsaFamily::Mmix => attempt!(stratum_gas_mmix::encode(mnemonic, operands)),
            IsaFamily::Moxie => attempt!(stratum_gas_moxie::encode(mnemonic, operands)),
            IsaFamily::Msp430 => attempt!(stratum_gas_msp430::encode(mnemonic, operands)),
            IsaFamily::Pdp11 => attempt!(stratum_gas_pdp11::encode(mnemonic, operands)),
            IsaFamily::Pj => attempt!(stratum_gas_pj::encode(mnemonic, operands)),
            IsaFamily::PowerPc => powerpc_attempt(&self.target, mnemonic, operands),
            IsaFamily::SystemZ => systemz_attempt(mnemonic, operands),
            IsaFamily::SuperH => {
                let mut encoded = stratum_gas_sh::encode(mnemonic, operands);
                if self.target.spec == Some(TargetSpec::superheb())
                    && let Ok(bytes) = &mut encoded
                {
                    bytes.reverse();
                }
                attempt!(encoded)
            }
            IsaFamily::Sparc => relocation_attempt!(
                stratum_gas_sparc::encode_with_relocs(mnemonic, operands),
                |kind| 4,
                true
            ),
            IsaFamily::Wasm => attempt!(stratum_gas_wasm::encode(mnemonic, operands)),
            IsaFamily::Xtensa => attempt!(stratum_gas_xtensa::encode(mnemonic, operands)),
            IsaFamily::Z80 => attempt!(stratum_gas_z80::encode(mnemonic, operands)),
            IsaFamily::Nds32 => attempt!(stratum_gas_nds32::encode(mnemonic, operands)),
            IsaFamily::Nios2 => attempt!(stratum_gas_nios2::encode(mnemonic, operands)),
            IsaFamily::Ns32k => attempt!(stratum_gas_ns32k::encode(mnemonic, operands)),
            IsaFamily::Or1k => attempt!(stratum_gas_or1k::encode(mnemonic, operands)),
            IsaFamily::Pru => attempt!(stratum_gas_pru::encode(mnemonic, operands)),
            IsaFamily::Rl78 => attempt!(stratum_gas_rl78::encode(mnemonic, operands)),
            IsaFamily::Rx => attempt!(stratum_gas_rx::encode(mnemonic, operands)),
            IsaFamily::S12z => attempt!(stratum_gas_s12z::encode(mnemonic, operands)),
            IsaFamily::Score => attempt!(stratum_gas_score::encode(mnemonic, operands)),
            IsaFamily::Spu => attempt!(stratum_gas_spu::encode(mnemonic, operands)),
            IsaFamily::Tic30 => attempt!(stratum_gas_tic30::encode(mnemonic, operands)),
            IsaFamily::Tic4x => attempt!(stratum_gas_tic4x::encode(mnemonic, operands)),
            IsaFamily::Tic54x => attempt!(stratum_gas_tic54x::encode(mnemonic, operands)),
            IsaFamily::Tic6x => attempt!(stratum_gas_tic6x::encode(mnemonic, operands)),
            IsaFamily::TileGx => attempt!(stratum_gas_tilegx::encode(mnemonic, operands)),
            IsaFamily::TilePro => attempt!(stratum_gas_tilepro::encode(mnemonic, operands)),
            IsaFamily::V850 => attempt!(stratum_gas_v850::encode(mnemonic, operands)),
            IsaFamily::Vax => attempt!(stratum_gas_vax::encode(mnemonic, operands)),
            IsaFamily::Visium => attempt!(stratum_gas_visium::encode(mnemonic, operands)),
            IsaFamily::Xgate => attempt!(stratum_gas_xgate::encode(mnemonic, operands)),
            IsaFamily::Xstormy16 => attempt!(stratum_gas_xstormy16::encode(mnemonic, operands)),
            IsaFamily::Z8k => attempt!(stratum_gas_z8k::encode(mnemonic, operands)),
            _ => EncodingAttempt::Unavailable,
        }
    }
}

fn validate_instruction_context(
    family: IsaFamily,
    context: InstructionContext<'_>,
) -> Result<(), &'static str> {
    match family {
        IsaFamily::Arm => {
            if context
                .mode
                .is_some_and(|mode| !matches!(mode, "arm" | "thumb"))
            {
                return Err("ARM GAS adapter does not support the selected instruction mode");
            }
            if context
                .architecture
                .is_some_and(|architecture| architecture != "armv7-a")
            {
                return Err("ARM GAS adapter does not support the selected architecture");
            }
            if context.extensions.iter().any(|extension| {
                !matches!(extension.as_str(), "fpu=vfpv3-d16" | "fpu=neon" | "unified")
            }) {
                return Err("ARM GAS adapter does not support the selected architecture feature");
            }
        }
        IsaFamily::Aarch64 => {
            if context.mode.is_some() {
                return Err("AArch64 GAS adapter does not support an alternate instruction mode");
            }
            if context
                .architecture
                .is_some_and(|architecture| architecture != "armv8-a")
            {
                return Err("AArch64 GAS adapter does not support the selected architecture");
            }
            if context
                .extensions
                .iter()
                .any(|extension| extension != "crc")
            {
                return Err(
                    "AArch64 GAS adapter does not support the selected architecture extension",
                );
            }
        }
        IsaFamily::Avr => {
            if context.mode.is_some() {
                return Err("AVR GAS adapter does not support a separate instruction mode");
            }
            if context
                .architecture
                .is_some_and(|architecture| !matches!(architecture, "avr2" | "avr3" | "avr5"))
            {
                return Err("AVR GAS adapter does not support the selected architecture");
            }
            if !context.extensions.is_empty() {
                return Err("AVR GAS adapter does not support architecture extensions");
            }
        }
        IsaFamily::Riscv => validate_riscv_instruction_context(context)?,
        IsaFamily::Mips => validate_mips_instruction_context(context)?,
        IsaFamily::PowerPc => {
            if context.mode.is_some() {
                return Err("PowerPC GAS adapter does not support an alternate instruction mode");
            }
            if context.extensions.iter().any(|extension| {
                !matches!(
                    extension.as_str(),
                    "altivec" | "vsx" | "htm" | "crypto" | "mma" | "prefixed"
                )
            }) {
                return Err("PowerPC GAS adapter does not support the selected machine feature");
            }
        }
        IsaFamily::SystemZ => {
            if context
                .mode
                .is_some_and(|mode| !matches!(mode, "esa" | "zarch" | "zarch_nohighgprs"))
            {
                return Err("SystemZ GAS adapter does not support the selected machine mode");
            }
            if context
                .extensions
                .iter()
                .any(|extension| !matches!(extension.as_str(), "htm" | "vx"))
            {
                return Err("SystemZ GAS adapter does not support the selected machine feature");
            }
        }
        _ if adapter_available(family)
            && (context.mode.is_some() || !context.extensions.is_empty()) =>
        {
            return Err("GAS adapter received target state for another architecture");
        }
        _ => {}
    }
    Ok(())
}

fn validate_riscv_instruction_context(context: InstructionContext<'_>) -> Result<(), &'static str> {
    if context.mode.is_some() {
        return Err("RISC-V GAS adapter does not support an alternate instruction mode");
    }
    if context.architecture.is_some_and(|architecture| {
        !(architecture.starts_with("rv32") || architecture.starts_with("rv64"))
    }) {
        return Err("RISC-V GAS adapter does not support the selected architecture");
    }
    if context
        .extensions
        .iter()
        .any(|extension| !matches!(extension.as_str(), "rvc" | "relax" | "pic" | "csr-check"))
    {
        return Err("RISC-V GAS adapter does not support the selected option state");
    }
    Ok(())
}

fn validate_mips_instruction_context(context: InstructionContext<'_>) -> Result<(), &'static str> {
    if context.mode.is_some() {
        return Err("MIPS GAS adapter does not support an alternate instruction mode");
    }
    if context
        .architecture
        .is_some_and(|architecture| !is_supported_mips_architecture(architecture))
    {
        return Err("MIPS GAS adapter does not support the selected architecture");
    }
    if context
        .extensions
        .iter()
        .any(|extension| !matches!(extension.as_str(), "mips-reorder" | "mips-noreorder"))
    {
        return Err("MIPS GAS adapter does not support the selected option state");
    }
    Ok(())
}

fn is_supported_mips_architecture(architecture: &str) -> bool {
    matches!(
        architecture,
        "mips0"
            | "mips1"
            | "mips2"
            | "mips3"
            | "mips4"
            | "mips5"
            | "mips32"
            | "mips32r2"
            | "mips32r3"
            | "mips32r5"
            | "mips32r6"
            | "mips64"
            | "mips64r2"
            | "mips64r3"
            | "mips64r5"
            | "mips64r6"
    )
}

fn mips_architecture_supports_rotr(architecture: Option<&str>) -> bool {
    matches!(
        architecture,
        Some(
            "mips32r2"
                | "mips32r3"
                | "mips32r5"
                | "mips32r6"
                | "mips64r2"
                | "mips64r3"
                | "mips64r5"
                | "mips64r6"
        )
    )
}

fn adapter_available(family: IsaFamily) -> bool {
    family == IsaFamily::Mips || canonical_adapter_spec(family).is_some()
}

fn validate_adapter_target(target: &AsmTarget) -> Result<(), &'static str> {
    if target.mode.is_some() || !target.features.is_empty() {
        return Err("registered GAS adapter does not support requested target mode or features");
    }
    let Some(actual) = target.spec else {
        return Ok(());
    };
    if target.family == IsaFamily::Csky && actual == TargetSpec::csky_be() {
        return Ok(());
    }
    if target.family == IsaFamily::Riscv && actual == TargetSpec::riscv32() {
        return Ok(());
    }
    if target.family == IsaFamily::Mips {
        return if actual == TargetSpec::mips() || actual == TargetSpec::mipsel() {
            Ok(())
        } else {
            Err("registered GAS adapter does not support requested target specification")
        };
    }
    if target.family == IsaFamily::PowerPc {
        return if actual == TargetSpec::powerpc()
            || actual == TargetSpec::powerpc64()
            || actual == TargetSpec::powerpc64le()
        {
            Ok(())
        } else {
            Err("registered GAS adapter does not support requested target specification")
        };
    }
    if target.family == IsaFamily::Sparc {
        return if actual == TargetSpec::sparc() || actual == TargetSpec::sparc64() {
            Ok(())
        } else {
            Err("registered GAS adapter does not support requested target specification")
        };
    }
    if target.family == IsaFamily::SuperH {
        return if actual == TargetSpec::superh() || actual == TargetSpec::superheb() {
            Ok(())
        } else {
            Err("registered GAS adapter does not support requested target specification")
        };
    }
    let Some(expected) = canonical_adapter_spec(target.family) else {
        return Ok(());
    };
    if actual == expected {
        Ok(())
    } else {
        Err("registered GAS adapter does not support requested target specification")
    }
}

fn canonical_adapter_spec(family: IsaFamily) -> Option<TargetSpec> {
    let spec = match family {
        IsaFamily::X86 => TargetSpec::x86_64(),
        IsaFamily::Alpha => TargetSpec::alpha(),
        IsaFamily::Arm => TargetSpec::arm(),
        IsaFamily::Aarch64 => TargetSpec::aarch64(),
        IsaFamily::Avr => TargetSpec::avr(),
        IsaFamily::Bpf => TargetSpec::bpf(),
        IsaFamily::Csky => TargetSpec::csky(),
        IsaFamily::Arc => TargetSpec::arc(),
        IsaFamily::Bfin => TargetSpec::bfin(),
        IsaFamily::Cr16 => TargetSpec::cr16(),
        IsaFamily::Cris => TargetSpec::cris(),
        IsaFamily::Crx => TargetSpec::crx(),
        IsaFamily::D10v => TargetSpec::d10v(),
        IsaFamily::D30v => TargetSpec::d30v(),
        IsaFamily::Dlx => TargetSpec::dlx(),
        IsaFamily::Epiphany => TargetSpec::epiphany(),
        IsaFamily::Fr30 => TargetSpec::fr30(),
        IsaFamily::Frv => TargetSpec::frv(),
        IsaFamily::H8300 => TargetSpec::h8300(),
        IsaFamily::Ip2k => TargetSpec::ip2k(),
        IsaFamily::Iq2000 => TargetSpec::iq2000(),
        IsaFamily::Kvx => TargetSpec::kvx(),
        IsaFamily::M32c => TargetSpec::m32c(),
        IsaFamily::M32r => TargetSpec::m32r(),
        IsaFamily::M68hc11 => TargetSpec::m68hc11(),
        IsaFamily::Mcore => TargetSpec::mcore(),
        IsaFamily::Mep => TargetSpec::mep(),
        IsaFamily::Metag => TargetSpec::metag(),
        IsaFamily::Microblaze => TargetSpec::microblaze(),
        IsaFamily::Mn10200 => TargetSpec::mn10200(),
        IsaFamily::Mn10300 => TargetSpec::mn10300(),
        IsaFamily::Mt => TargetSpec::mt(),
        IsaFamily::Ft32 => TargetSpec::ft32(),
        IsaFamily::Lm32 => TargetSpec::lm32(),
        IsaFamily::PaRisc => TargetSpec::parisc(),
        IsaFamily::Ia64 => TargetSpec::ia64(),
        IsaFamily::Riscv => TargetSpec::riscv64(),
        IsaFamily::LoongArch => TargetSpec::loongarch64(),
        IsaFamily::M68k => TargetSpec::m68k(),
        IsaFamily::Mmix => TargetSpec::mmix(),
        IsaFamily::Moxie => TargetSpec::moxie(),
        IsaFamily::Msp430 => TargetSpec::msp430(),
        IsaFamily::Pdp11 => TargetSpec::pdp11(),
        IsaFamily::Pj => TargetSpec::pj(),
        IsaFamily::PowerPc => TargetSpec::powerpc(),
        IsaFamily::SystemZ => TargetSpec::s390x(),
        IsaFamily::SuperH => TargetSpec::superh(),
        IsaFamily::Sparc => TargetSpec::sparc(),
        IsaFamily::Wasm => TargetSpec::wasm32(),
        IsaFamily::Xtensa => TargetSpec::xtensa(),
        IsaFamily::Z80 => TargetSpec::z80(),
        IsaFamily::Nds32 => TargetSpec::nds32(),
        IsaFamily::Nios2 => TargetSpec::nios2(),
        IsaFamily::Ns32k => TargetSpec::ns32k(),
        IsaFamily::Or1k => TargetSpec::or1k(),
        IsaFamily::Pru => TargetSpec::pru(),
        IsaFamily::Rl78 => TargetSpec::rl78(),
        IsaFamily::Rx => TargetSpec::rx(),
        IsaFamily::S12z => TargetSpec::s12z(),
        IsaFamily::Score => TargetSpec::score(),
        IsaFamily::Spu => TargetSpec::spu(),
        IsaFamily::Tic30 => TargetSpec::tic30(),
        IsaFamily::Tic4x => TargetSpec::tic4x(),
        IsaFamily::Tic54x => TargetSpec::tic54x(),
        IsaFamily::Tic6x => TargetSpec::tic6x(),
        IsaFamily::TileGx => TargetSpec::tilegx(),
        IsaFamily::TilePro => TargetSpec::tilepro(),
        IsaFamily::V850 => TargetSpec::v850(),
        IsaFamily::Vax => TargetSpec::vax(),
        IsaFamily::Visium => TargetSpec::visium(),
        IsaFamily::Xgate => TargetSpec::xgate(),
        IsaFamily::Xstormy16 => TargetSpec::xstormy16(),
        IsaFamily::Z8k => TargetSpec::z8k(),
        IsaFamily::Mips
        | IsaFamily::Hexagon
        | IsaFamily::M6800
        | IsaFamily::M6805
        | IsaFamily::M6809
        | IsaFamily::I8085
        | IsaFamily::Mcs48
        | IsaFamily::Mcs51
        | IsaFamily::Mos6502
        | IsaFamily::Wdc65816
        | IsaFamily::Other(_) => return None,
    };
    Some(spec)
}

impl InstructionEncoder for GasEncoder {
    fn encode(&self, mnemonic: &str, operands: &str) -> Option<Vec<u8>> {
        match self.attempt(mnemonic, operands) {
            EncodingAttempt::Encoded(encoded) => Some(encoded.bytes),
            EncodingAttempt::Rejected(_) | EncodingAttempt::Unavailable => None,
        }
    }

    fn encode_with_fixups(&self, mnemonic: &str, operands: &str) -> Option<EncodedInstruction> {
        match self.attempt(mnemonic, operands) {
            EncodingAttempt::Encoded(encoded) => Some(encoded),
            EncodingAttempt::Rejected(_) | EncodingAttempt::Unavailable => None,
        }
    }

    fn encode_with_context(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
    ) -> Option<EncodedInstruction> {
        match self.attempt_with_context(mnemonic, operands, context) {
            EncodingAttempt::Encoded(encoded) => Some(encoded),
            EncodingAttempt::Rejected(_) | EncodingAttempt::Unavailable => None,
        }
    }

    fn encode_with_symbols(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
        resolve: &dyn Fn(&str) -> Option<i128>,
    ) -> Option<EncodedInstruction> {
        if self.target.family != IsaFamily::X86 {
            return self.encode_with_context(mnemonic, operands, context);
        }
        validate_adapter_target(&self.target).ok()?;
        validate_instruction_context(self.target.family, context).ok()?;
        match x86_attempt_with_symbols(mnemonic, operands, resolve) {
            EncodingAttempt::Encoded(encoded) => Some(encoded),
            EncodingAttempt::Rejected(_) | EncodingAttempt::Unavailable => None,
        }
    }

    fn contextual_rejection_reason(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
    ) -> Option<String> {
        if context.mode.is_none() && context.architecture.is_none() && context.extensions.is_empty()
        {
            return None;
        }
        match self.attempt_with_context(mnemonic, operands, context) {
            EncodingAttempt::Rejected(reason) => Some(reason),
            EncodingAttempt::Unavailable => Some(String::from(
                "no GAS instruction adapter is registered for the selected target state",
            )),
            EncodingAttempt::Encoded(_) => None,
        }
    }

    fn for_each_operand_warning(
        &self,
        mnemonic: &str,
        operands: &str,
        context: InstructionContext<'_>,
        encoded: bool,
        report: &mut dyn FnMut(&'static str) -> bool,
    ) {
        if !encoded
            && !operand_warning_mnemonic_known(self.target.family, mnemonic, operands, context)
        {
            return;
        }
        crate::operand_warnings::for_each(&self.target, operands, report);
    }
}

fn operand_warning_mnemonic_known(
    family: IsaFamily,
    mnemonic: &str,
    operands: &str,
    context: InstructionContext<'_>,
) -> bool {
    macro_rules! known {
        ($result:expr, $unknown:path) => {
            match $result {
                Ok(_) => true,
                Err(error) => !matches!(error.kind(), $unknown),
            }
        };
    }
    match family {
        IsaFamily::X86 => known!(
            stratum_gas_x86::encode_with_relocs(mnemonic, operands),
            stratum_gas_x86::ErrorKind::UnknownMnemonic
        ),
        IsaFamily::Arm => {
            let result = if context
                .mode
                .is_some_and(|mode| mode.eq_ignore_ascii_case("thumb"))
            {
                stratum_gas_arm::encode_thumb_with_relocs(mnemonic, operands)
            } else {
                stratum_gas_arm::encode_with_relocs(mnemonic, operands)
            };
            known!(result, stratum_gas_arm::ErrorKind::UnknownMnemonic)
        }
        IsaFamily::Aarch64 => known!(
            stratum_gas_aarch64::encode_with_relocs(mnemonic, operands),
            stratum_gas_aarch64::ErrorKind::UnknownMnemonic
        ),
        IsaFamily::M68k => known!(
            stratum_gas_m68k::encode_with_relocs(mnemonic, operands),
            stratum_gas_m68k::ErrorKind::UnknownMnemonic
        ),
        IsaFamily::Mips => known!(
            stratum_gas_mips::encode_with_relocs(mnemonic, operands),
            stratum_gas_mips::ErrorKind::UnknownMnemonic
        ),
        IsaFamily::PowerPc => known!(
            stratum_gas_ppc::encode(mnemonic, operands),
            stratum_gas_ppc::ErrorKind::UnknownMnemonic
        ),
        IsaFamily::Riscv => known!(
            stratum_gas_riscv::encode_with_relocs(mnemonic, operands),
            stratum_gas_riscv::ErrorKind::UnknownMnemonic
        ),
        _ => false,
    }
}

fn byte_attempt<E: fmt::Display>(result: Result<Vec<u8>, E>) -> EncodingAttempt {
    match result {
        Ok(bytes) => EncodingAttempt::Encoded(EncodedInstruction::bytes(bytes)),
        Err(error) => EncodingAttempt::Rejected(error.to_string()),
    }
}

fn powerpc_attempt(target: &AsmTarget, mnemonic: &str, operands: &str) -> EncodingAttempt {
    use stratum_gas_ppc::RelocKind as Ppc;
    let mut attempt = relocation_attempt!(
        stratum_gas_ppc::encode_with_relocs(mnemonic, operands),
        |kind| if matches!(kind, Ppc::Rel24 | Ppc::Rel14 | Ppc::PltRel24) {
            4
        } else {
            2
        },
        true
    );
    let little = target
        .spec
        .is_some_and(|spec| spec.endian == Endianness::Little);
    if let EncodingAttempt::Encoded(encoded) = &mut attempt {
        if little {
            encoded.bytes.reverse();
        } else {
            // The adapter reports the instruction address. The 16-bit
            // immediate field occupies its second halfword in big-endian ELF.
            for fixup in &mut encoded.fixups {
                if fixup.width == 2 {
                    fixup.offset += 2;
                }
            }
        }
    }
    attempt
}

fn systemz_attempt(mnemonic: &str, operands: &str) -> EncodingAttempt {
    use stratum_gas_s390::RelocKind as Z;
    let mut attempt = relocation_attempt!(
        stratum_gas_s390::encode_with_relocs(mnemonic, operands),
        |kind| match kind {
            Z::Disp12 | Z::Got12 | Z::Pc16Dbl | Z::Plt16Dbl => 2,
            _ => 4,
        },
        true
    );
    if let EncodingAttempt::Encoded(encoded) = &mut attempt {
        for fixup in &mut encoded.fixups {
            // DBL displacements are relative to byte zero, while the ELF
            // relocation is placed on the field starting at byte two.
            if matches!(fixup.kind, RelocKind::Other(17..=21 | 26)) {
                fixup.addend = fixup.addend.wrapping_add(2);
            }
        }
    }
    attempt
}

fn riscv_attempt(
    mnemonic: &str,
    operands: &str,
    context: InstructionContext<'_>,
) -> EncodingAttempt {
    let rv32 = context
        .architecture
        .is_some_and(|arch| arch.starts_with("rv32"));
    let rvc = context
        .extensions
        .iter()
        .any(|extension| extension == "rvc");
    let mnemonic = if mnemonic.eq_ignore_ascii_case("la")
        && context
            .extensions
            .iter()
            .any(|extension| extension == "pic")
    {
        "lga"
    } else {
        mnemonic
    };
    let mut attempt = relocation_attempt!(
        stratum_gas_riscv::encode_for_target(mnemonic, operands, rv32, rvc),
        |kind| u8::try_from(kind.width()).unwrap_or(4),
        true
    );
    if context
        .extensions
        .iter()
        .any(|extension| extension == "relax")
        && let EncodingAttempt::Encoded(encoded) = &mut attempt
    {
        let paired = encoded.fixups.len() == 2;
        for fixup in core::mem::take(&mut encoded.fixups) {
            let relax = matches!(fixup.kind, RelocKind::Other(19 | 23..=32))
                || (paired && fixup.kind == RelocKind::Other(20));
            let offset = fixup.offset;
            let addend = fixup.addend;
            encoded.fixups.push(fixup);
            if relax {
                encoded.fixups.push(InstructionFixup {
                    offset,
                    width: 4,
                    symbol: String::new(),
                    kind: RelocKind::Other(51),
                    addend,
                    explicit_addend: Some(true),
                });
            }
        }
    }
    attempt
}

fn x86_attempt(mnemonic: &str, operands: &str) -> EncodingAttempt {
    x86_attempt_with_symbols(mnemonic, operands, &|_| None)
}

fn x86_attempt_with_symbols(
    mnemonic: &str,
    operands: &str,
    resolve: &dyn Fn(&str) -> Option<i128>,
) -> EncodingAttempt {
    let encoded = match stratum_gas_x86::encode_with_symbols(mnemonic, operands, resolve) {
        Ok(encoded) => encoded,
        Err(error) => return EncodingAttempt::Rejected(error.to_string()),
    };
    let fixups = encoded
        .relocations
        .into_iter()
        .map(|reloc| InstructionFixup {
            offset: u64::try_from(reloc.offset).unwrap_or(u64::MAX),
            width: reloc.kind.field_width(),
            symbol: reloc.symbol,
            kind: match reloc.kind {
                stratum_gas_x86::RelocKind::Abs64 => RelocKind::Absolute64,
                stratum_gas_x86::RelocKind::Abs32 => RelocKind::Absolute32,
                stratum_gas_x86::RelocKind::Pc32 => RelocKind::Relative32,
                stratum_gas_x86::RelocKind::Plt32 => RelocKind::PltRelative,
                modifier_kind => RelocKind::Other(modifier_kind.elf_type()),
            },
            addend: reloc.addend,
            explicit_addend: Some(true),
        })
        .collect();
    EncodingAttempt::Encoded(EncodedInstruction {
        bytes: encoded.bytes,
        fixups,
    })
}

fn mips_attempt(
    target: &AsmTarget,
    mnemonic: &str,
    operands: &str,
    context: InstructionContext<'_>,
) -> EncodingAttempt {
    if mnemonic.eq_ignore_ascii_case("rotr")
        && !mips_architecture_supports_rotr(context.architecture)
    {
        return EncodingAttempt::Rejected(String::from(MIPS_ROTR_REQUIRES_R2_MESSAGE));
    }
    if mips_control_transfer(mnemonic)
        && context
            .extensions
            .iter()
            .any(|extension| extension == "mips-reorder")
    {
        return EncodingAttempt::Rejected(String::from(MIPS_REORDER_UNSUPPORTED_MESSAGE));
    }
    let attempt = relocation_attempt!(
        stratum_gas_mips::encode_with_relocs(mnemonic, operands),
        |kind| 4,
        false
    );
    finish_mips_attempt(target, attempt)
}

fn mips_control_transfer(mnemonic: &str) -> bool {
    matches!(mnemonic, "j" | "jal" | "jr" | "jalr" | "beq" | "bne")
}

fn finish_mips_attempt(target: &AsmTarget, attempt: EncodingAttempt) -> EncodingAttempt {
    let mut encoded = match attempt {
        EncodingAttempt::Encoded(encoded) => encoded,
        other => return other,
    };
    if let Err(reason) = apply_mips_endianness(target, &mut encoded.bytes) {
        return EncodingAttempt::Rejected(String::from(reason));
    }
    EncodingAttempt::Encoded(encoded)
}

fn apply_mips_endianness(target: &AsmTarget, bytes: &mut [u8]) -> Result<(), &'static str> {
    if target.spec != Some(TargetSpec::mipsel()) {
        return Ok(());
    }
    if !bytes.len().is_multiple_of(4) {
        return Err("MIPS GAS adapter returned a non-word instruction encoding");
    }
    for word in bytes.as_chunks_mut::<4>().0 {
        word.reverse();
    }
    Ok(())
}

/// The outcome of a pipeline run: the assembled module, its layout, and the diagnostics
/// collected while producing them.
///
/// When a stage fails the run stops early: `module` is an empty module for the requested
/// target, `layout` is empty, and `diagnostics` describes what went wrong. Use
/// [`has_errors`](Self::has_errors) to tell success from failure.
#[derive(Debug)]
pub struct PipelineResult {
    /// The assembled, laid-out neutral module.
    pub module: AsmModule,
    /// Section sizes, item offsets, resolved symbol values, and generated fixups.
    pub layout: Layout,
    /// Diagnostics produced across every stage (errors and warnings).
    pub diagnostics: Vec<Diagnostic>,
    /// Files loaded by source-order `.include` expansion, in their assigned [`FileId`] order.
    ///
    /// Diagnostics whose spans use one of these file IDs are relative to that file's `source`,
    /// rather than to the root `source` passed to [`assemble_with_includes`].
    pub included_sources: Vec<IncludedSource>,
}

/// An include file returned by an [`IncludeLoader`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncludeFile {
    /// Stable identity used to detect active include cycles (normally a canonical path).
    pub identity: String,
    /// File name shown in diagnostics.
    pub name: String,
    /// UTF-8 assembly source contained in the file.
    pub source: String,
}

impl IncludeFile {
    /// Creates a loaded include file.
    #[must_use]
    pub fn new(
        identity: impl Into<String>,
        name: impl Into<String>,
        source: impl Into<String>,
    ) -> Self {
        Self {
            identity: identity.into(),
            name: name.into(),
            source: source.into(),
        }
    }
}

/// Loads `.include` and `.incbin` operands for [`assemble_with_includes`].
pub trait IncludeLoader {
    /// Loads `name` while materializing at most `max_bytes` bytes.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the file cannot be found, read, decoded as UTF-8, or
    /// bounded by `max_bytes`.
    fn load(&mut self, name: &str, max_bytes: usize) -> Result<IncludeFile, String>;

    /// Loads raw bytes for `.incbin` while materializing at most `max_bytes` bytes.
    ///
    /// The default implementation delegates to [`Self::load`] and returns the UTF-8 bytes of the
    /// loaded source so existing `IncludeLoader` implementors continue to compile without changes.
    /// Loaders that serve arbitrary binary assets can override this method directly.
    ///
    /// # Errors
    ///
    /// Returns a user-facing message when the file cannot be found, read, or bounded by
    /// `max_bytes`.
    fn load_bytes(&mut self, name: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        self.load(name, max_bytes)
            .map(|file| file.source.into_bytes())
    }
}

/// Bridges [`IncludeLoader`] to the directive engine's [`BinaryIncludeLoader`] while caching
/// loaded `.incbin` blobs across preprocessing, directive assembly, and x86 relaxation replays.
struct PipelineBinaryLoader<'a> {
    loader: &'a mut dyn IncludeLoader,
    cache: &'a mut BTreeMap<String, Result<Vec<u8>, String>>,
}

impl BinaryIncludeLoader for PipelineBinaryLoader<'_> {
    fn load_bytes(&mut self, name: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
        if let Some(cached) = self.cache.get(name) {
            return match cached {
                Ok(bytes) if bytes.len() <= max_bytes => Ok(bytes.clone()),
                Ok(_) => Err(format!(
                    ".incbin file `{name}` exceeds the {max_bytes}-byte resource limit"
                )),
                Err(message) => Err(message.clone()),
            };
        }
        let loaded = self.loader.load_bytes(name, max_bytes);
        if let Ok(bytes) = &loaded
            && bytes.len() > max_bytes
        {
            return Err(format!(
                ".incbin file `{name}` exceeds the {max_bytes}-byte resource limit"
            ));
        }
        self.cache.insert(String::from(name), loaded.clone());
        loaded
    }
}

impl<F> IncludeLoader for F
where
    F: FnMut(&str, usize) -> Result<IncludeFile, String>,
{
    fn load(&mut self, name: &str, max_bytes: usize) -> Result<IncludeFile, String> {
        self(name, max_bytes)
    }
}

/// Source and provenance for one file expanded by [`assemble_with_includes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncludedSource {
    /// File identifier used by diagnostics referring to this source.
    pub file: FileId,
    /// File name shown in diagnostics.
    pub name: String,
    /// UTF-8 source of the included file.
    pub source: String,
    /// File containing the active `.include` directive.
    pub parent: FileId,
}

impl PipelineResult {
    /// Returns `true` if any error-severity diagnostic was produced.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.diagnostics
            .iter()
            .any(|diag| diag.severity() == Severity::Error)
    }

    /// Replaces rejected instructions and unbounded data with empty placeholders, then lays out
    /// the surviving module so a keep-going driver can emit a valid partial object after errors.
    /// A successful result is left untouched, making this safe for `--fatal-warnings -Z`.
    ///
    /// # Errors
    ///
    /// Returns the final layout error if the reduced partial module still cannot be laid out.
    pub fn prepare_partial_emission(&mut self) -> Result<(), LayoutError> {
        if !self.has_errors() {
            return Ok(());
        }
        let encoder = GasEncoder {
            target: self.module.target().clone(),
        };
        make_rejected_instructions_emittable(&mut self.module, &encoder);
        make_partial_writer_compatible(&mut self.module);
        bound_partial_materialization(&mut self.module);
        if let Ok(layout) = lay_out_and_apply(&mut self.module, &DefaultSizer) {
            self.layout = layout;
        } else {
            discard_layout_sensitive_items(&mut self.module);
            let layout = lay_out_and_apply(&mut self.module, &DefaultSizer)?;
            self.layout = layout;
        }
        Ok(())
    }
}

/// Assembles GAS `source` for `target`, seeding conditionals from `options`.
///
/// Macro expansion, conditional filtering, and source-order symbol tracking are interleaved
/// before directive assembly and layout. This lets `.set`/label definitions from earlier active
/// source statements drive later `.if`/`.ifdef` decisions.
#[must_use]
pub fn assemble(source: &str, target: AsmTarget, options: &Options) -> PipelineResult {
    assemble_impl(source, target, options, None)
}

fn assemble_impl(
    source: &str,
    target: AsmTarget,
    options: &Options,
    loader: Option<&mut dyn IncludeLoader>,
) -> PipelineResult {
    assemble_impl_with_layout(
        source,
        target,
        options,
        loader,
        pipeline_resolve_local_control_flow,
        pipeline_lay_out,
        pipeline_lay_out_and_apply,
    )
}

fn pipeline_resolve_local_control_flow(module: &mut AsmModule) -> Result<(), LayoutError> {
    if module.target().family == IsaFamily::X86 {
        resolve_local_control_flow_without_relaxation(module)
    } else {
        resolve_local_control_flow(module)
    }
}

fn pipeline_lay_out(module: &AsmModule) -> Result<Layout, LayoutError> {
    lay_out(module, &DefaultSizer)
}

fn pipeline_lay_out_and_apply(module: &mut AsmModule) -> Result<Layout, LayoutError> {
    lay_out_and_apply(module, &DefaultSizer)
}

#[expect(
    clippy::too_many_lines,
    reason = "the pipeline keeps stage ordering, diagnostics, provenance, and early returns explicit"
)]
fn assemble_impl_with_layout(
    source: &str,
    target: AsmTarget,
    options: &Options,
    mut loader: Option<&mut dyn IncludeLoader>,
    local_resolution: fn(&mut AsmModule) -> Result<(), LayoutError>,
    preliminary_layout: fn(&AsmModule) -> Result<Layout, LayoutError>,
    final_layout: fn(&mut AsmModule) -> Result<Layout, LayoutError>,
) -> PipelineResult {
    let mut diagnostics = Vec::new();
    let mut incbin_cache = BTreeMap::new();

    let syntax = syntax_for_target(&target);
    let interleaved = interleaved_source_for_target(
        source,
        options,
        syntax,
        target.clone(),
        InterleaveLimits::unlimited(),
        loader.as_deref_mut(),
        &mut incbin_cache,
    );
    let preprocessing_failed = interleaved.failed;
    let included_sources = interleaved.included_sources;
    diagnostics.extend(
        interleaved
            .warnings
            .into_iter()
            .map(conditional_warning_diagnostic),
    );
    diagnostics.extend(
        interleaved
            .macro_warnings
            .into_iter()
            .map(macro_warning_diagnostic),
    );
    diagnostics.extend(interleaved.errors.into_iter().map(interleave_diagnostic));
    if preprocessing_failed && !options.keep_going {
        return failed(target, diagnostics, included_sources);
    }
    let resolved = interleaved.resolved;

    let encoder = GasEncoder {
        target: target.clone(),
    };
    let mut binary_loader = loader.map(|loader| PipelineBinaryLoader {
        loader,
        cache: &mut incbin_cache,
    });
    let mut assembled = assemble_directives_with_defines_and_incbin(
        &resolved.text,
        target,
        &encoder,
        &options.defines,
        binary_loader
            .as_mut()
            .map(|loader| loader as &mut dyn BinaryIncludeLoader),
        options.riscv_profile.as_ref(),
    );
    let relaxation_error = if matches!(
        encoder.target.family,
        IsaFamily::X86 | IsaFamily::Arm | IsaFamily::Riscv
    ) {
        converge_branch_layout(
            &resolved.text,
            &encoder,
            options,
            binary_loader
                .as_mut()
                .map(|loader| loader as &mut dyn BinaryIncludeLoader),
            &mut assembled,
        )
        .err()
    } else {
        None
    };
    let encoder_diagnostics = collect_encoder_diagnostics(&assembled.module, &encoder);
    let assembly_failed = preprocessing_failed
        || assembled.has_errors()
        || !encoder_diagnostics.is_empty()
        || relaxation_error.is_some();
    let cfi = assembled.cfi;
    let mut module = assembled.module;
    apply_elf_stt_common(&mut module, options.elf_stt_common);
    let mut assembly_diagnostics = assembled.diagnostics;
    assembly_diagnostics.extend(encoder_diagnostics);
    diagnostics.extend(remap_diagnostics(assembly_diagnostics, &resolved));
    diagnostics.extend(relaxation_error.into_iter().map(layout_diagnostic));
    if assembly_failed {
        return PipelineResult {
            module,
            layout: empty_layout(),
            diagnostics,
            included_sources,
        };
    }

    if let Err(err) = local_resolution(&mut module) {
        diagnostics.push(layout_diagnostic(err));
        return PipelineResult {
            module,
            layout: empty_layout(),
            diagnostics,
            included_sources,
        };
    }

    let preliminary = match preliminary_layout(&module) {
        Ok(layout) => layout,
        Err(err) => {
            diagnostics.push(layout_diagnostic(err));
            return PipelineResult {
                module,
                layout: empty_layout(),
                diagnostics,
                included_sources,
            };
        }
    };
    if let Err(error) = attach_eh_frame(&mut module, &preliminary, &cfi) {
        let diagnostic =
            Diagnostic::error(&error.message).with_label(Label::new(error.span, &error.message));
        diagnostics.extend(remap_diagnostics(vec![diagnostic], &resolved));
        return PipelineResult {
            module,
            layout: empty_layout(),
            diagnostics,
            included_sources,
        };
    }
    if let Err(error) = attach_debug_line(&mut module, &preliminary, &cfi) {
        let diagnostic =
            Diagnostic::error(&error.message).with_label(Label::new(error.span, &error.message));
        diagnostics.extend(remap_diagnostics(vec![diagnostic], &resolved));
        return PipelineResult {
            module,
            layout: empty_layout(),
            diagnostics,
            included_sources,
        };
    }

    match final_layout(&mut module) {
        Ok(layout) => {
            apply_target_relocation_conventions(&mut module);
            PipelineResult {
                module,
                layout,
                diagnostics,
                included_sources,
            }
        }
        Err(err) => {
            diagnostics.push(layout_diagnostic(err));
            PipelineResult {
                module,
                layout: empty_layout(),
                diagnostics,
                included_sources,
            }
        }
    }
}

/// Assembles GAS source with source-order `.include` loading.
///
/// Active include directives are resolved after macro expansion and conditional selection, so a
/// macro may construct `.include` and an inactive branch never performs I/O.
#[must_use]
pub fn assemble_with_includes(
    source: &str,
    target: AsmTarget,
    options: &Options,
    loader: &mut dyn IncludeLoader,
) -> PipelineResult {
    assemble_impl(source, target, options, Some(loader))
}

fn apply_elf_stt_common(module: &mut AsmModule, enabled: bool) {
    if !enabled {
        return;
    }
    let common_symbols = module
        .symbols()
        .filter_map(|(id, symbol)| symbol.flags.common.then_some(id))
        .collect::<Vec<_>>();
    for id in common_symbols {
        module.symbol_mut(id).kind = stratum_oir::SymbolKind::Common;
    }
}

fn apply_target_relocation_conventions(module: &mut AsmModule) {
    if module.target().family != IsaFamily::Mips {
        return;
    }
    let Some(pdr) = module.sections().find_map(|(id, section)| {
        (module.resolve(section.name).ok() == Some(".pdr")).then_some(id)
    }) else {
        return;
    };
    let fixups = module
        .fixups()
        .filter_map(|(id, fixup)| (fixup.section == pdr).then_some(id))
        .collect::<Vec<_>>();
    for fixup in fixups {
        let _ignored = module.set_fixup_explicit_addend(fixup, false);
    }
}

#[derive(Clone)]
struct LocalInstructionFixup {
    id: FixupId,
    fixup: Fixup,
    target: SymbolValue,
}

const X86_DIRECTIVE_RELAXATION_PASSES_PER_INSTRUCTION: usize = 2;

fn x86_directive_relaxation_pass_limit(instruction_count: usize) -> usize {
    instruction_count
        .saturating_mul(X86_DIRECTIVE_RELAXATION_PASSES_PER_INSTRUCTION)
        .saturating_add(1)
}

fn apply_x86_relaxation_pins(plan: &mut [bool], pinned_long: &[bool]) {
    for (short, pinned) in plan.iter_mut().zip(pinned_long) {
        if *pinned {
            *short = false;
        }
    }
}

fn update_x86_relaxation_cycle(
    previous_plan: Option<&[bool]>,
    current_plan: Vec<bool>,
    next_plan: &mut [bool],
    pinned_long: &mut [bool],
) -> Option<Vec<bool>> {
    if previous_plan != Some(next_plan) {
        return Some(current_plan);
    }
    for ((pinned, current), next) in pinned_long
        .iter_mut()
        .zip(&current_plan)
        .zip(next_plan.iter())
    {
        if current != next {
            *pinned = true;
        }
    }
    apply_x86_relaxation_pins(next_plan, pinned_long);
    None
}

fn converge_branch_layout(
    source: &str,
    encoder: &GasEncoder,
    options: &Options,
    incbin_loader: Option<&mut (dyn BinaryIncludeLoader + '_)>,
    assembled: &mut AssembleResult,
) -> Result<(), LayoutError> {
    let instruction_count = source_order_instruction_ids(&assembled.module).len();
    converge_branch_layout_with_incbin_and_limit(
        source,
        encoder,
        options,
        incbin_loader,
        assembled,
        x86_directive_relaxation_pass_limit(instruction_count),
    )
}

#[cfg(test)]
fn converge_branch_layout_with_limit(
    source: &str,
    encoder: &GasEncoder,
    defines: &[(String, i128)],
    assembled: &mut AssembleResult,
    max_passes: usize,
) -> Result<(), LayoutError> {
    converge_branch_layout_with_incbin_and_limit(
        source,
        encoder,
        &Options {
            defines: defines.to_vec(),
            ..Options::new()
        },
        None,
        assembled,
        max_passes,
    )
}

fn converge_branch_layout_with_incbin_and_limit(
    source: &str,
    encoder: &GasEncoder,
    options: &Options,
    mut incbin_loader: Option<&mut (dyn BinaryIncludeLoader + '_)>,
    assembled: &mut AssembleResult,
    max_passes: usize,
) -> Result<(), LayoutError> {
    let instruction_count = source_order_instruction_ids(&assembled.module).len();
    let mut plan = vec![false; instruction_count];
    let mut previous_plan = None;
    let mut pinned_long = vec![false; instruction_count];
    let mut riscv_forms = Vec::new();
    if encoder.target.family == IsaFamily::Riscv {
        riscv_forms.resize(instruction_count, BranchForm::Original);
    }

    for _ in 0..max_passes {
        if encoder.target.family == IsaFamily::Riscv {
            if !promote_riscv_branches(&assembled.module, &mut riscv_forms)? {
                return Ok(());
            }
        } else {
            let mut next_plan = if encoder.target.family == IsaFamily::Arm {
                thumb_relaxation_plan(&assembled.module, &plan)?
            } else {
                x86_relaxation_plan(&assembled.module)?
            };
            if next_plan.len() != plan.len() {
                return Err(LayoutError::NonConvergent);
            }
            apply_x86_relaxation_pins(&mut next_plan, &pinned_long);
            if next_plan == plan {
                return Ok(());
            }

            // Alignment can make a branch alternate between its near and short forms.
            previous_plan = update_x86_relaxation_cycle(
                previous_plan.as_deref(),
                plan,
                &mut next_plan,
                &mut pinned_long,
            );
            plan = next_plan;
        }

        let replay = RelaxedBranchEncoder {
            delegate: encoder,
            relaxed_branches: &plan,
            riscv_forms: &riscv_forms,
            next_instruction: Cell::new(0),
        };
        *assembled = assemble_directives_with_defines_and_incbin(
            source,
            encoder.target.clone(),
            &replay,
            &options.defines,
            incbin_loader.as_deref_mut(),
            options.riscv_profile.as_ref(),
        );
    }
    Err(LayoutError::NonConvergent)
}

// RISC-V can grow twice: C.BEQZ -> BEQ -> inverted condition over JAL.
// Expansion is necessary even under norelax, which controls linker relaxation.
fn promote_riscv_branches(
    module: &AsmModule,
    forms: &mut [BranchForm],
) -> Result<bool, LayoutError> {
    let layout = lay_out(module, &DefaultSizer)?;
    let symbols = local_symbol_index(module);
    let mut promotions = BTreeMap::new();
    for (_, fixup) in module.fixups() {
        if !matches!(fixup.kind, RelocKind::Other(16 | 44 | 45))
            || !matches!(module.get_item(fixup.item), Some(AsmItem::Instruction(_)))
        {
            continue;
        }
        let place = *layout
            .item_offsets
            .get(&fixup.item)
            .ok_or(LayoutError::UnknownItem)?;
        let delta = local_target(module, &layout, &symbols, fixup)
            .map(|target| local_displacement(target.offset, fixup.addend, place));
        let form = match (fixup.kind, delta) {
            (RelocKind::Other(45), Some(-2048..=2046))
            | (RelocKind::Other(44), Some(-256..=254))
            | (RelocKind::Other(16), Some(-4096..=4094)) => continue,
            (RelocKind::Other(45), _) | (RelocKind::Other(44), Some(-4096..=4094)) => {
                BranchForm::Wide
            }
            (RelocKind::Other(44), Some(_)) => BranchForm::FarCompressed,
            _ => BranchForm::Far,
        };
        promotions.insert(fixup.item, form);
    }
    for (item, previous) in source_order_instruction_ids(module).iter().zip(forms) {
        if let Some(&next) = promotions.get(item) {
            // Only a previously local C.BEQZ/C.BNEZ can reach this second
            // promotion. Unresolved branches go straight to the long form.
            *previous = if *previous == BranchForm::Wide {
                BranchForm::FarCompressed
            } else {
                next
            };
        }
    }
    Ok(!promotions.is_empty())
}

fn source_order_instruction_ids(module: &AsmModule) -> Vec<AsmItemId> {
    let mut instructions = module
        .items()
        .filter_map(|(id, item)| matches!(item, AsmItem::Instruction(_)).then_some(id))
        .collect::<Vec<_>>();
    instructions.sort_by_key(|id| {
        let span = module.span(*id);
        (span.start(), span.end())
    });
    instructions
}

// Start with narrow branches and only promote. Each promotion can push
// another branch out of range, but an already promoted branch never shrinks.
fn thumb_relaxation_plan(module: &AsmModule, previous: &[bool]) -> Result<Vec<bool>, LayoutError> {
    let layout = lay_out(module, &DefaultSizer)?;
    let local_symbols = local_symbol_index(module);
    let mut wide = BTreeSet::new();
    for (_, fixup) in module.fixups() {
        let range = match fixup.kind {
            RelocKind::Other(102) => -2048..=2046,
            RelocKind::Other(103) => -256..=254,
            _ => continue,
        };
        let Some(AsmItem::Instruction(instruction)) = module.get_item(fixup.item) else {
            continue;
        };
        if !instruction
            .features
            .iter()
            .any(|feature| module.resolve(*feature).ok() == Some("relax"))
        {
            continue;
        }
        let place = *layout
            .item_offsets
            .get(&fixup.item)
            .ok_or(LayoutError::UnknownItem)?;
        let target = local_target(module, &layout, &local_symbols, fixup);
        if target.is_none_or(|target| {
            let disp = i128::from(target.offset) + i128::from(fixup.addend) - i128::from(place) - 4;
            target.section != fixup.section || !range.contains(&disp)
        }) {
            wide.insert(fixup.item);
        }
    }
    Ok(source_order_instruction_ids(module)
        .iter()
        .enumerate()
        .map(|(index, item)| previous.get(index).copied().unwrap_or(false) || wide.contains(item))
        .collect())
}

fn x86_relaxation_plan(module: &AsmModule) -> Result<Vec<bool>, LayoutError> {
    let instructions = source_order_instruction_ids(module);
    let mut short_items = BTreeMap::new();
    let layout = lay_out(module, &DefaultSizer)?;
    let local_symbols = local_symbol_index(module);
    for (_, fixup) in module.fixups() {
        if !matches!(fixup.kind, RelocKind::PltRelative | RelocKind::Relative32)
            || instruction_uses_explicit_plt(module, fixup.item)
        {
            continue;
        }
        let Some(target) = local_target(module, &layout, &local_symbols, fixup) else {
            continue;
        };
        let item_offset = layout
            .item_offsets
            .get(&fixup.item)
            .copied()
            .ok_or(LayoutError::UnknownItem)?;
        let shrink = if let Some((_, old_len)) = x86_short_form(module, fixup.item) {
            old_len.saturating_sub(2)
        } else if x86_is_short_branch(module, fixup.item) {
            0
        } else {
            continue;
        };
        let adjusted_target = if target.offset > item_offset {
            target.offset.saturating_sub(shrink)
        } else {
            target.offset
        };
        let source_addend = i128::from(fixup.addend) + 4;
        let displacement =
            i128::from(adjusted_target) + source_addend - (i128::from(item_offset) + 2);
        short_items.insert(fixup.item, i8::try_from(displacement).is_ok());
    }
    Ok(instructions
        .iter()
        .map(|id| short_items.get(id).copied().unwrap_or(false))
        .collect())
}

fn shorten_x86_encoding(bytes: &mut Vec<u8>) {
    let replacement = match bytes.as_slice() {
        [0xe9, _, _, _, _] => Some(0xeb),
        [0x0f, opcode @ 0x80..=0x8f, _, _, _, _] => Some(0x70 + (*opcode - 0x80)),
        _ => None,
    };
    if let Some(opcode) = replacement {
        bytes.clear();
        bytes.extend_from_slice(&[opcode, 0]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LocalFixupAction {
    Leave,
    Remove,
    ProjectToSection,
}

/// Resolves the local control-flow references whose target ABI does not require a relocation,
/// while materializing the in-place addends for local MIPS and RISC-V relocations that must stay
/// visible to the linker. MIPS projects its local jump to a section symbol; RISC-V preserves the
/// named symbol identity required by its psABI relocation semantics.
fn resolve_local_control_flow(module: &mut AsmModule) -> Result<(), LayoutError> {
    relax_x86_local_branches(module)?;
    resolve_local_control_flow_without_relaxation(module)
}

fn resolve_local_control_flow_without_relaxation(
    module: &mut AsmModule,
) -> Result<(), LayoutError> {
    let layout = lay_out(module, &DefaultSizer)?;
    let local_symbols = local_symbol_index(module);
    let mut riscv_targets = BTreeMap::new();
    if module.target().family == IsaFamily::Riscv {
        for (id, symbol) in module.symbols() {
            if let Some(value) = layout.symbol_values.get(&id) {
                riscv_targets.insert(symbol.name, *value);
            }
        }
    }
    let local_fixups = module
        .fixups()
        .filter_map(|(id, fixup)| {
            // Even a weak or cross-section JAL has a tentative displacement;
            // only unresolved symbols have S=0. The linker keeps the relocation.
            let target = if module.target().family == IsaFamily::Riscv
                && fixup.kind == RelocKind::Other(17)
                && matches!(module.get_item(fixup.item), Some(AsmItem::Instruction(_)))
                && let stratum_asm::Expr::Symbol(name) = fixup.target
            {
                Some(riscv_targets.get(&name).copied().unwrap_or(SymbolValue {
                    section: fixup.section,
                    offset: 0,
                }))
            } else {
                local_target(module, &layout, &local_symbols, fixup)
            };
            target.map(|target| LocalInstructionFixup {
                id,
                fixup: fixup.clone(),
                target,
            })
        })
        .collect::<Vec<_>>();
    let endian = module.target().spec.map_or_else(
        || default_target_endian(module.target().family),
        |spec| spec.endian,
    );
    let mut removed = BTreeSet::new();
    for local in local_fixups {
        let action = if is_thumb_branch(module, &local.fixup) {
            resolve_thumb_branch(module, &layout, &local)?
        } else if resolve_scaled_branch(module, &layout, &local, endian)? {
            LocalFixupAction::Remove
        } else {
            patch_local_instruction(module, &layout, &local, endian)
        };
        match action {
            LocalFixupAction::Leave => {}
            LocalFixupAction::Remove => {
                removed.insert(local.id);
            }
            LocalFixupAction::ProjectToSection => {
                module
                    .get_fixup_mut(local.id)
                    .ok_or(LayoutError::UnknownItem)?
                    .target = stratum_asm::Expr::SectionOffset {
                    section: local.target.section,
                    offset: local.target.offset,
                };
            }
        }
    }
    module
        .retain_fixups(|id, _| !removed.contains(&id))
        .map_err(LayoutError::from)
}

fn default_target_endian(family: IsaFamily) -> Endianness {
    if matches!(
        family,
        IsaFamily::M68k
            | IsaFamily::Mips
            | IsaFamily::PowerPc
            | IsaFamily::Sparc
            | IsaFamily::SystemZ
    ) {
        Endianness::Big
    } else {
        Endianness::Little
    }
}

fn local_symbol_index(module: &AsmModule) -> BTreeMap<(Symbol, AsmSectionId), AsmSymbolId> {
    let mut symbols = BTreeMap::new();
    for (id, symbol) in module.symbols() {
        let Some(section) = symbol.section else {
            continue;
        };
        if (symbol.binding == SymbolBinding::Local
            || (module.target().family == IsaFamily::Riscv
                && symbol.binding == SymbolBinding::Global))
            && !symbol.flags.undefined
            && !symbol.flags.common
        {
            symbols.entry((symbol.name, section)).or_insert(id);
        }
    }
    symbols
}

fn local_target(
    module: &AsmModule,
    layout: &Layout,
    local_symbols: &BTreeMap<(Symbol, AsmSectionId), AsmSymbolId>,
    fixup: &Fixup,
) -> Option<SymbolValue> {
    if !matches!(module.get_item(fixup.item), Some(AsmItem::Instruction(_))) {
        return None;
    }
    let stratum_asm::Expr::Symbol(name) = fixup.target else {
        return None;
    };
    let symbol = local_symbols
        .get(&(name, fixup.section))
        .or_else(|| {
            if !is_thumb_branch(module, fixup) {
                return None;
            }
            // Cross-section Thumb branches need split immediate fields encoded
            // before projecting their local target onto a section symbol.
            local_symbols
                .range((name, AsmSectionId::from_raw(0))..)
                .next()
                .and_then(|((key, _), id)| (*key == name).then_some(id))
        })
        .copied()
        .or_else(|| x86_global_branch_target(module, name, fixup))?;
    layout.symbol_values.get(&symbol).copied()
}

fn is_thumb_branch(module: &AsmModule, fixup: &Fixup) -> bool {
    module.target().family == IsaFamily::Arm
        && matches!(fixup.kind, RelocKind::Other(10 | 30 | 51 | 102 | 103))
}

fn resolve_thumb_branch(
    module: &mut AsmModule,
    layout: &Layout,
    local: &LocalInstructionFixup,
) -> Result<LocalFixupAction, LayoutError> {
    let item = local.fixup.item;
    let Some(AsmItem::Instruction(instruction)) = module.get_item(item) else {
        return Err(LayoutError::UnknownItem);
    };
    let mnemonic = module
        .resolve(instruction.mnemonic)
        .map_err(LayoutError::from)?;
    let wide;
    let mnemonic =
        if matches!(local.fixup.kind, RelocKind::Other(30 | 51)) && !mnemonic.contains('.') {
            wide = format!("{mnemonic}.w");
            &wide
        } else {
            mnemonic
        };
    let same_section = local.target.section == local.fixup.section;
    let place = if same_section {
        *layout
            .item_offsets
            .get(&item)
            .ok_or(LayoutError::UnknownItem)?
    } else {
        0
    };
    // The encoder applies the Thumb PC bias and splits the displacement into
    // the right halfwords. A width change would invalidate this layout.
    let delta =
        i128::from(local.target.offset) + i128::from(local.fixup.addend) - i128::from(place);
    let encoded = stratum_gas_arm::encode_thumb_with_relocs(mnemonic, &delta.to_string())
        .map_err(|_| LayoutError::FixupRejected)?;
    let bytes = instruction_bytes_mut(module, item).ok_or(LayoutError::UnknownItem)?;
    if encoded.bytes.len() != bytes.len() {
        return Err(LayoutError::FixupRejected);
    }
    *bytes = encoded.bytes;
    Ok(if same_section {
        LocalFixupAction::Remove
    } else {
        LocalFixupAction::ProjectToSection
    })
}

fn x86_global_branch_target(
    module: &AsmModule,
    name: Symbol,
    fixup: &Fixup,
) -> Option<AsmSymbolId> {
    if module.target().family != IsaFamily::X86
        || !matches!(fixup.kind, RelocKind::PltRelative | RelocKind::Relative32)
        || instruction_uses_explicit_plt(module, fixup.item)
        || !(x86_short_form(module, fixup.item).is_some()
            || x86_is_short_branch(module, fixup.item))
    {
        return None;
    }
    module.symbols().find_map(|(id, symbol)| {
        (symbol.name == name
            && symbol.section == Some(fixup.section)
            && symbol.binding == SymbolBinding::Global
            && !symbol.flags.undefined
            && !symbol.flags.common)
            .then_some(id)
    })
}

fn relax_x86_local_branches(module: &mut AsmModule) -> Result<(), LayoutError> {
    if module.target().family != IsaFamily::X86 {
        return Ok(());
    }
    let local_symbols = local_symbol_index(module);
    loop {
        let layout = lay_out(module, &DefaultSizer)?;
        let mut replacements = Vec::new();
        for (_, fixup) in module.fixups() {
            if !matches!(fixup.kind, RelocKind::PltRelative | RelocKind::Relative32)
                || instruction_uses_explicit_plt(module, fixup.item)
            {
                continue;
            }
            let Some(target) = local_target(module, &layout, &local_symbols, fixup) else {
                continue;
            };
            // The layout was computed from this unchanged module, so a missing fixup offset is an
            // internal layout inconsistency rather than a relocation that should be retained.
            let item_offset = layout
                .item_offsets
                .get(&fixup.item)
                .copied()
                .ok_or(LayoutError::UnknownItem)?;
            let Some((short_opcode, old_len)) = x86_short_form(module, fixup.item) else {
                continue;
            };
            let shrink = old_len.saturating_sub(2);
            let adjusted_target = if target.offset > item_offset {
                target.offset.saturating_sub(shrink)
            } else {
                target.offset
            };
            let source_addend = i128::from(fixup.addend) + 4;
            let displacement =
                i128::from(adjusted_target) + source_addend - (i128::from(item_offset) + 2);
            let Ok(displacement) = i8::try_from(displacement) else {
                continue;
            };
            replacements.push((fixup.item, [short_opcode, displacement.to_le_bytes()[0]]));
        }
        if replacements.is_empty() {
            return Ok(());
        }
        apply_x86_short_replacements(module, &replacements);
    }
}

fn apply_x86_short_replacements(module: &mut AsmModule, replacements: &[(AsmItemId, [u8; 2])]) {
    for &(item, bytes) in replacements {
        if let Some(AsmItem::Instruction(instruction)) = module.get_item_mut(item)
            && let Some(encoding) = &mut instruction.encoding
        {
            encoding.bytes = bytes.to_vec();
        }
    }
}

fn instruction_uses_explicit_plt(module: &AsmModule, item: AsmItemId) -> bool {
    let Some(AsmItem::Instruction(instruction)) = module.get_item(item) else {
        return false;
    };
    instruction.operands.iter().any(|operand| match operand {
        Operand::Opaque(text) => module
            .resolve(*text)
            .is_ok_and(|text| text.to_ascii_lowercase().contains("@plt")),
        _ => false,
    })
}

fn x86_short_form(module: &AsmModule, item: AsmItemId) -> Option<(u8, u64)> {
    let Some(AsmItem::Instruction(instruction)) = module.get_item(item) else {
        return None;
    };
    let bytes = &instruction.encoding.as_ref()?.bytes;
    match bytes.as_slice() {
        [0xe9, _, _, _, _] => Some((0xeb, 5)),
        [0x0f, opcode @ 0x80..=0x8f, _, _, _, _] => Some((0x70 + (*opcode - 0x80), 6)),
        _ => None,
    }
}

fn x86_is_short_branch(module: &AsmModule, item: AsmItemId) -> bool {
    let Some(AsmItem::Instruction(instruction)) = module.get_item(item) else {
        return false;
    };
    matches!(
        instruction
            .encoding
            .as_ref()
            .map(|encoding| encoding.bytes.as_slice()),
        Some([0xeb | 0x70..=0x7f, _])
    )
}

fn patch_local_instruction(
    module: &mut AsmModule,
    layout: &Layout,
    local: &LocalInstructionFixup,
    endian: Endianness,
) -> LocalFixupAction {
    let Some(place) = layout.item_offsets.get(&local.fixup.item).copied() else {
        return LocalFixupAction::Leave;
    };
    if module.target().family == IsaFamily::X86 {
        if instruction_uses_explicit_plt(module, local.fixup.item) {
            return LocalFixupAction::Leave;
        }
        return patch_x86_local(module, local, place);
    }
    let family = module.target().family;
    let Some(bytes) = instruction_bytes_mut(module, local.fixup.item) else {
        return LocalFixupAction::Leave;
    };
    match (family, local.fixup.kind) {
        (IsaFamily::Aarch64, RelocKind::Other(274)) => {
            if patch_aarch64_adr(
                bytes,
                local.target.offset,
                local.fixup.addend,
                place,
                endian,
            ) {
                LocalFixupAction::Remove
            } else {
                LocalFixupAction::Leave
            }
        }
        (IsaFamily::Aarch64, RelocKind::Other(282 | 283)) => {
            if patch_aarch64_branch(
                bytes,
                local.target.offset,
                local.fixup.addend,
                place,
                endian,
            ) {
                LocalFixupAction::Remove
            } else {
                LocalFixupAction::Leave
            }
        }
        (IsaFamily::Arm, RelocKind::Other(28 | 29)) => {
            if patch_arm_branch(
                bytes,
                local.target.offset,
                local.fixup.addend,
                place,
                endian,
            ) {
                LocalFixupAction::Remove
            } else {
                LocalFixupAction::Leave
            }
        }
        (IsaFamily::M68k, RelocKind::Other(5)) if local.fixup.width == 2 => {
            if patch_m68k_pc16(
                bytes,
                local.target.offset,
                local.fixup.addend,
                place,
                local.fixup.offset,
                endian,
            ) {
                LocalFixupAction::Remove
            } else {
                LocalFixupAction::Leave
            }
        }
        (IsaFamily::Mips, RelocKind::Other(4)) => {
            if patch_mips_jump(bytes, local.target.offset, local.fixup.addend, endian) {
                LocalFixupAction::ProjectToSection
            } else {
                LocalFixupAction::Leave
            }
        }
        (IsaFamily::Riscv, RelocKind::Other(16 | 17 | 44 | 45)) => {
            let _patched = patch_riscv_transfer(bytes, local, place, endian);
            LocalFixupAction::Leave
        }
        _ => LocalFixupAction::Leave,
    }
}

fn instruction_bytes_mut(module: &mut AsmModule, item: AsmItemId) -> Option<&mut Vec<u8>> {
    let AsmItem::Instruction(instruction) = module.get_item_mut(item)? else {
        return None;
    };
    Some(&mut instruction.encoding.as_mut()?.bytes)
}

fn patch_x86_local(
    module: &mut AsmModule,
    local: &LocalInstructionFixup,
    place: u64,
) -> LocalFixupAction {
    if local.fixup.kind == RelocKind::Relative32
        && local.fixup.width == 4
        && !x86_is_short_branch(module, local.fixup.item)
    {
        let Some(bytes) = instruction_bytes_mut(module, local.fixup.item) else {
            return LocalFixupAction::Leave;
        };
        let field_start = usize::try_from(local.fixup.offset).unwrap_or(usize::MAX);
        let Some(field_end) = field_start.checked_add(4) else {
            return LocalFixupAction::Leave;
        };
        let Some(field) = bytes.get_mut(field_start..field_end) else {
            return LocalFixupAction::Leave;
        };
        let relocation_place = i128::from(place) + i128::from(local.fixup.offset);
        let value =
            i128::from(local.target.offset) + i128::from(local.fixup.addend) - relocation_place;
        let Ok(value) = i32::try_from(value) else {
            return LocalFixupAction::Leave;
        };
        field.copy_from_slice(&value.to_le_bytes());
        return LocalFixupAction::Remove;
    }
    if !matches!(
        local.fixup.kind,
        RelocKind::PltRelative | RelocKind::Relative32
    ) || local.fixup.width != 4
    {
        return LocalFixupAction::Leave;
    }
    let Some(bytes) = instruction_bytes_mut(module, local.fixup.item) else {
        return LocalFixupAction::Leave;
    };
    let source_addend = i128::from(local.fixup.addend) + 4;
    let displacement = i128::from(local.target.offset) + source_addend
        - (i128::from(place) + i128::try_from(bytes.len()).unwrap_or(i128::MAX));
    match bytes.as_mut_slice() {
        [0xeb | 0x70..=0x7f, field] => {
            let Ok(value) = i8::try_from(displacement) else {
                return LocalFixupAction::Leave;
            };
            *field = value.to_le_bytes()[0];
        }
        [0xe8 | 0xe9, field @ ..] | [0x0f, 0x80..=0x8f, field @ ..] => {
            if field.len() != 4 {
                return LocalFixupAction::Leave;
            }
            let Ok(value) = i32::try_from(displacement) else {
                return LocalFixupAction::Leave;
            };
            field.copy_from_slice(&value.to_le_bytes());
        }
        _ => return LocalFixupAction::Leave,
    }
    LocalFixupAction::Remove
}

fn patch_aarch64_adr(
    bytes: &mut [u8],
    target: u64,
    addend: i64,
    place: u64,
    endian: Endianness,
) -> bool {
    const IMMEDIATE_MASK: u32 = (0b11 << 29) | (0x0007_ffff << 5);
    let displacement = local_displacement(target, addend, place);
    if !(-(1_i128 << 20)..=(1_i128 << 20) - 1).contains(&displacement) {
        return false;
    }
    let Some(mut word) = read_word(bytes, endian) else {
        return false;
    };
    let immediate = u32::try_from(displacement & 0x001f_ffff).unwrap_or(0);
    word = (word & !IMMEDIATE_MASK)
        | ((immediate & 0x3) << 29)
        | (((immediate >> 2) & 0x0007_ffff) << 5);
    write_word(bytes, word, endian)
}

fn patch_aarch64_branch(
    bytes: &mut [u8],
    target: u64,
    addend: i64,
    place: u64,
    endian: Endianness,
) -> bool {
    let displacement = local_displacement(target, addend, place);
    if displacement % 4 != 0 || !(-(1_i128 << 27)..=(1_i128 << 27) - 4).contains(&displacement) {
        return false;
    }
    let Some(mut word) = read_word(bytes, endian) else {
        return false;
    };
    let immediate = u32::try_from((displacement / 4) & 0x03ff_ffff).unwrap_or(0);
    word = (word & !0x03ff_ffff) | immediate;
    write_word(bytes, word, endian)
}

fn patch_m68k_pc16(
    bytes: &mut [u8],
    target: u64,
    addend: i64,
    place: u64,
    field_offset: u64,
    endian: Endianness,
) -> bool {
    let field_start = usize::try_from(field_offset).unwrap_or(usize::MAX);
    let Some(field_end) = field_start.checked_add(2) else {
        return false;
    };
    let Some(field) = bytes.get_mut(field_start..field_end) else {
        return false;
    };
    let relocation_place = i128::from(place) + i128::from(field_offset);
    let displacement = i128::from(target) + i128::from(addend) - relocation_place;
    let Ok(displacement) = i16::try_from(displacement) else {
        return false;
    };
    let encoded = match endian {
        Endianness::Little => displacement.to_le_bytes(),
        Endianness::Big => displacement.to_be_bytes(),
    };
    field.copy_from_slice(&encoded);
    true
}

fn patch_arm_branch(
    bytes: &mut [u8],
    target: u64,
    addend: i64,
    place: u64,
    endian: Endianness,
) -> bool {
    let displacement = local_displacement(target, addend, place.saturating_add(8));
    if displacement % 4 != 0 {
        return false;
    }
    let words = displacement / 4;
    if !(-0x80_0000..=0x7f_ffff).contains(&words) {
        return false;
    }
    let Some(mut word) = read_word(bytes, endian) else {
        return false;
    };
    let immediate = u32::try_from(words & 0x00ff_ffff).unwrap_or(0);
    word = (word & 0xff00_0000) | immediate;
    write_word(bytes, word, endian)
}

/// Apply a scaled PC-relative field only to same-section local targets. PLT
/// and GOT references keep their relocations regardless of target binding.
fn resolve_scaled_branch(
    module: &mut AsmModule,
    layout: &Layout,
    local: &LocalInstructionFixup,
    endian: Endianness,
) -> Result<bool, LayoutError> {
    let fixup = &local.fixup;
    let family = module.target().family;
    let (bits, scale, pc_adjustment) = match (family, fixup.kind) {
        (IsaFamily::Mips, RelocKind::Other(10)) => (16, 4, 4),
        (IsaFamily::PowerPc, RelocKind::Other(10)) => (24, 4, 0),
        (IsaFamily::PowerPc, RelocKind::Other(11)) => (14, 4, 0),
        (IsaFamily::Sparc, RelocKind::Other(7)) => (30, 4, 0),
        (IsaFamily::Sparc, RelocKind::Other(8)) => (22, 4, 0),
        (IsaFamily::Sparc, RelocKind::Other(40)) => (16, 4, 0),
        (IsaFamily::Sparc, RelocKind::Other(41)) => (19, 4, 0),
        // The ELF addend already compensates for the field's +2 offset.
        (IsaFamily::SystemZ, RelocKind::Other(17)) => (16, 2, 0),
        (IsaFamily::SystemZ, RelocKind::Other(19)) => (32, 2, 0),
        _ => return Ok(false),
    };
    let start = *layout
        .item_offsets
        .get(&fixup.item)
        .ok_or(LayoutError::UnknownItem)?;
    let displacement = i128::from(local.target.offset) + i128::from(fixup.addend)
        - i128::from(start)
        - i128::from(fixup.offset)
        - pc_adjustment;
    let value = displacement / scale;
    let limit = 1_i128 << (bits - 1);
    if displacement % scale != 0 || !(-limit..limit).contains(&value) {
        return Err(LayoutError::FixupRejected);
    }
    let offset = usize::try_from(fixup.offset).map_err(|_| LayoutError::OffsetOverflow)?;
    let bytes = instruction_bytes_mut(module, fixup.item)
        .and_then(|bytes| bytes.get_mut(offset..))
        .ok_or(LayoutError::UnknownItem)?;
    let mask = u32::MAX >> (32 - bits);
    let field = u32::try_from(value & i128::from(mask)).map_err(|_| LayoutError::FixupRejected)?;
    if family == IsaFamily::SystemZ && bits == 16 {
        let short = u16::try_from(field).map_err(|_| LayoutError::FixupRejected)?;
        bytes
            .get_mut(..2)
            .ok_or(LayoutError::FixupRejected)?
            .copy_from_slice(&short.to_be_bytes());
    } else {
        let word = read_word(bytes, endian).ok_or(LayoutError::FixupRejected)?;
        let patched = match family {
            IsaFamily::PowerPc => (word & !(mask << 2)) | (field << 2),
            // BPr stores d16[15:14] above the prediction and rs1 fields.
            IsaFamily::Sparc if bits == 16 => {
                (word & !0x0030_3fff) | ((field & 0xc000) << 6) | (field & 0x3fff)
            }
            _ => (word & !mask) | field,
        };
        write_word(bytes, patched, endian);
    }
    Ok(true)
}

fn patch_mips_jump(bytes: &mut [u8], target: u64, addend: i64, endian: Endianness) -> bool {
    let address = i128::from(target) + i128::from(addend);
    if address < 0 || address % 4 != 0 {
        return false;
    }
    let Some(mut word) = read_word(bytes, endian) else {
        return false;
    };
    let immediate = u32::try_from((address / 4) & 0x03ff_ffff).unwrap_or(0);
    word = (word & 0xfc00_0000) | immediate;
    write_word(bytes, word, endian)
}

fn patch_riscv_transfer(
    bytes: &mut [u8],
    local: &LocalInstructionFixup,
    place: u64,
    endian: Endianness,
) -> bool {
    let fixup = &local.fixup;
    let target = local.target.offset;
    let offset = usize::try_from(fixup.offset).unwrap_or(usize::MAX);
    let Some(field) = bytes.get_mut(offset..) else {
        return false;
    };
    let pc = place.saturating_add(fixup.offset);
    match fixup.kind {
        RelocKind::Other(16) => patch_riscv_branch(field, target, fixup.addend, pc, endian),
        RelocKind::Other(17) => patch_riscv_jal(field, target, fixup.addend, pc, endian),
        _ => stratum_gas_riscv::patch_compressed_branch(
            field,
            local_displacement(target, fixup.addend, pc),
        )
        .is_ok(),
    }
}

fn patch_riscv_jal(
    bytes: &mut [u8],
    target: u64,
    addend: i64,
    place: u64,
    endian: Endianness,
) -> bool {
    let displacement = local_displacement(target, addend, place);
    if displacement % 2 != 0 || !(-0x10_0000..=0x0f_fffe).contains(&displacement) {
        return false;
    }
    let Some(mut word) = read_word(bytes, endian) else {
        return false;
    };
    let immediate = u32::try_from(displacement & 0x1f_ffff).unwrap_or(0);
    word = (word & 0x0000_0fff)
        | ((immediate >> 20) & 1) << 31
        | ((immediate >> 1) & 0x3ff) << 21
        | ((immediate >> 11) & 1) << 20
        | ((immediate >> 12) & 0xff) << 12;
    write_word(bytes, word, endian)
}

fn patch_riscv_branch(
    bytes: &mut [u8],
    target: u64,
    addend: i64,
    place: u64,
    endian: Endianness,
) -> bool {
    let displacement = local_displacement(target, addend, place);
    if displacement % 2 != 0 || !(-4096..=4094).contains(&displacement) {
        return false;
    }
    let Some(mut word) = read_word(bytes, endian) else {
        return false;
    };
    let immediate = u32::try_from(displacement & 0x1fff).unwrap_or(0);
    word = (word & 0x01ff_f07f)
        | ((immediate >> 12) & 1) << 31
        | ((immediate >> 5) & 0x3f) << 25
        | ((immediate >> 1) & 0xf) << 8
        | ((immediate >> 11) & 1) << 7;
    write_word(bytes, word, endian)
}

fn local_displacement(target: u64, addend: i64, place: u64) -> i128 {
    i128::from(target) + i128::from(addend) - i128::from(place)
}

fn read_word(bytes: &[u8], endian: Endianness) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    Some(match endian {
        Endianness::Little => u32::from_le_bytes(raw),
        Endianness::Big => u32::from_be_bytes(raw),
    })
}

fn write_word(bytes: &mut [u8], word: u32, endian: Endianness) -> bool {
    let Some(field) = bytes.get_mut(..4) else {
        return false;
    };
    let raw = match endian {
        Endianness::Little => word.to_le_bytes(),
        Endianness::Big => word.to_be_bytes(),
    };
    field.copy_from_slice(&raw);
    true
}

enum InterleaveError {
    Macro { error: MacroError, span: Span },
    MacroLimit { span: Span },
    Conditional(ConditionalError),
    OriginLimit,
    InputLimit,
    ErrorLimit,
}

struct InterleavedSource {
    resolved: ResolvedSource,
    included_sources: Vec<IncludedSource>,
    warnings: Vec<ConditionalWarning>,
    macro_warnings: Vec<LocatedMacroWarning>,
    errors: Vec<InterleaveError>,
    failed: bool,
}

#[derive(Clone, Copy)]
struct LocatedMacroWarning {
    warning: MacroWarning,
    span: Span,
}

struct ResolvedSource {
    text: String,
    origins: OriginMap,
    source_len: u32,
}

/// Maximum number of discontinuous source-origin runs retained by one preprocessing stream.
///
/// A run is 16 bytes on 64-bit hosts, so each of the temporary, conditional, and final maps is
/// bounded to roughly 16 MiB even for maximally fragmented generated text.
const MAX_ORIGIN_RUNS: usize = 1_000_000;

/// Maximum source text retained while waiting for a macro/repeat block or block comment closer.
const MAX_PENDING_INPUT_BYTES: usize = 64 * 1024 * 1024;

/// Maximum nesting depth for active source-order `.include` expansion.
const MAX_INCLUDE_DEPTH: usize = 64;

/// Maximum cumulative bytes loaded by source-order `.include` expansion.
const MAX_INCLUDED_SOURCE_BYTES: usize = 64 * 1024 * 1024;

/// Maximum number of source-order `.include` load attempts in one assembly.
///
/// Even an empty file owns source-map metadata, ancestry, names, and one loader operation, while
/// failed loads can perform filesystem work without retaining bytes. This cap keeps both work and
/// metadata finite while remaining far above ordinary compiler-generated include counts.
const MAX_INCLUDED_SOURCE_ENTRIES: usize = 16 * 1024;

/// Maximum preprocessing diagnostics retained before recovery stops.
const MAX_PREPROCESSING_ERRORS: usize = 100;

/// Maximum encoder diagnostics retained for one translation unit, including the terminal
/// truncation marker.
const MAX_ENCODER_DIAGNOSTICS: usize = MAX_PREPROCESSING_ERRORS;
const ENCODER_DIAGNOSTIC_LIMIT_MESSAGE: &str =
    "too many instruction encoder errors; stopping after bounded diagnostics";

struct PreprocessingErrors {
    errors: Vec<InterleaveError>,
    limit: usize,
    failed: bool,
    stopped: bool,
    #[cfg(test)]
    reserve_amount: usize,
}

impl PreprocessingErrors {
    fn new() -> Self {
        Self::with_limit(MAX_PREPROCESSING_ERRORS)
    }

    const fn with_limit(limit: usize) -> Self {
        Self {
            errors: Vec::new(),
            limit,
            failed: false,
            stopped: false,
            #[cfg(test)]
            reserve_amount: 1,
        }
    }

    /// Records one error, returning whether preprocessing may continue.
    fn push(&mut self, error: InterleaveError) -> bool {
        self.failed = true;
        if self.stopped || self.limit == 0 {
            self.stopped = true;
            return false;
        }
        #[cfg(test)]
        let reserve_amount = self.reserve_amount;
        #[cfg(not(test))]
        #[expect(
            clippy::cfg_not_test,
            reason = "test-only reserve override falls back to 1 outside tests"
        )]
        let reserve_amount = 1;
        if self.errors.len().saturating_add(1) >= self.limit {
            if self.errors.try_reserve(reserve_amount).is_ok() {
                self.errors.push(InterleaveError::ErrorLimit);
            }
            self.stopped = true;
            return false;
        }
        if self.errors.try_reserve(reserve_amount).is_err() {
            self.stopped = true;
            return false;
        }
        self.errors.push(error);
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct OriginRun {
    output_end: usize,
    source_file: FileId,
    source_start: u32,
    source_end: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SourceOrigin {
    file: FileId,
    offset: u32,
}

/// A compact piecewise-linear map from generated byte offsets to original byte offsets.
#[derive(Clone, Debug, Default)]
struct OriginMap {
    runs: Vec<OriginRun>,
    len: usize,
    run_limit: usize,
    #[cfg(test)]
    reserve_amount: usize,
}

impl OriginMap {
    fn new() -> Self {
        Self {
            runs: Vec::new(),
            len: 0,
            run_limit: MAX_ORIGIN_RUNS,
            #[cfg(test)]
            reserve_amount: 1,
        }
    }

    fn with_run_limit(run_limit: usize) -> Self {
        Self {
            run_limit,
            ..Self::new()
        }
    }

    #[cfg(test)]
    fn exact(len: usize, source_start: u32, source_end: u32) -> Result<Self, InterleaveError> {
        Self::exact_in_file(len, FileId::from_raw(0), source_start, source_end)
    }

    fn exact_in_file(
        len: usize,
        source_file: FileId,
        source_start: u32,
        source_end: u32,
    ) -> Result<Self, InterleaveError> {
        let mut map = Self::new();
        map.push_in_file(len, source_file, source_start, source_end)?;
        Ok(map)
    }

    #[cfg(test)]
    fn get(&self, index: usize) -> Option<u32> {
        self.get_origin(index).map(|origin| origin.offset)
    }

    fn get_origin(&self, index: usize) -> Option<SourceOrigin> {
        if index >= self.len {
            return None;
        }
        let run_index = self.runs.partition_point(|run| run.output_end <= index);
        let run = self.runs.get(run_index)?;
        let output_start = run_index
            .checked_sub(1)
            .and_then(|previous| self.runs.get(previous))
            .map_or(0, |previous| previous.output_end);
        Some(SourceOrigin {
            file: run.source_file,
            offset: origin_in_run(*run, index.saturating_sub(output_start)),
        })
    }

    #[cfg(test)]
    fn push(
        &mut self,
        len: usize,
        source_start: u32,
        source_end: u32,
    ) -> Result<(), InterleaveError> {
        self.push_in_file(len, FileId::from_raw(0), source_start, source_end)
    }

    fn push_in_file(
        &mut self,
        len: usize,
        source_file: FileId,
        source_start: u32,
        source_end: u32,
    ) -> Result<(), InterleaveError> {
        if len == 0 {
            return Ok(());
        }
        let output_end = self
            .len
            .checked_add(len)
            .ok_or(InterleaveError::OriginLimit)?;
        let previous_output_start = self
            .runs
            .len()
            .checked_sub(2)
            .and_then(|index| self.runs.get(index))
            .map_or(0, |run| run.output_end);
        if let Some(previous) = self.runs.last_mut() {
            let previous_len = self.len.saturating_sub(previous_output_start);
            let previous_next = previous
                .source_start
                .saturating_add(u32::try_from(previous_len).unwrap_or(u32::MAX));
            let same_file = previous.source_file == source_file;
            let both_constant = same_file
                && previous.source_start == previous.source_end
                && source_start == source_end
                && previous.source_start == source_start;
            let appended_last = len
                .checked_sub(1)
                .and_then(|offset| u32::try_from(offset).ok())
                .and_then(|offset| source_start.checked_add(offset));
            let appended_is_linear = appended_last.is_some_and(|last| last <= source_end);
            let linear_continuation = same_file
                && previous_next <= previous.source_end
                && previous_next == source_start
                && appended_is_linear;
            if both_constant || linear_continuation {
                previous.output_end = output_end;
                previous.source_end = previous.source_end.max(source_end);
                self.len = output_end;
                return Ok(());
            }
        }
        if self.runs.len() >= self.run_limit {
            return Err(InterleaveError::OriginLimit);
        }
        #[cfg(test)]
        let reserve_amount = self.reserve_amount;
        #[cfg(not(test))]
        #[expect(
            clippy::cfg_not_test,
            reason = "test-only reserve override falls back to 1 outside tests"
        )]
        let reserve_amount = 1;
        if self.runs.try_reserve(reserve_amount).is_err() {
            return Err(InterleaveError::OriginLimit);
        }
        self.runs.push(OriginRun {
            output_end,
            source_file,
            source_start,
            source_end,
        });
        self.len = output_end;
        Ok(())
    }

    fn append_range(
        &mut self,
        source: &Self,
        start: usize,
        end: usize,
    ) -> Result<(), InterleaveError> {
        if start > end || end > source.len {
            return Err(InterleaveError::OriginLimit);
        }
        let mut run_index = source.runs.partition_point(|run| run.output_end <= start);
        let mut run_start = run_index
            .checked_sub(1)
            .and_then(|previous| source.runs.get(previous))
            .map_or(0, |run| run.output_end);
        while run_start < end {
            let run = *source
                .runs
                .get(run_index)
                .ok_or(InterleaveError::OriginLimit)?;
            let overlap_start = start.max(run_start);
            let overlap_end = end.min(run.output_end);
            debug_assert!(overlap_start < overlap_end);
            let source_start = origin_in_run(run, overlap_start.saturating_sub(run_start));
            self.push_in_file(
                overlap_end.saturating_sub(overlap_start),
                run.source_file,
                source_start,
                run.source_end,
            )?;
            run_start = run.output_end;
            run_index = run_index.saturating_add(1);
        }
        Ok(())
    }
}

fn origin_in_run(run: OriginRun, offset: usize) -> u32 {
    run.source_start
        .saturating_add(u32::try_from(offset).unwrap_or(u32::MAX))
        .min(run.source_end)
}

/// Bounds fallback substring/template comparisons when generated text cannot use an exact run.
struct OriginSearchBudget {
    remaining: usize,
}

impl OriginSearchBudget {
    fn new(input_len: usize, output_len: usize) -> Result<Self, InterleaveError> {
        const MAX_SEARCH_WORK: usize = 256 * 1024 * 1024;
        let proportional = input_len
            .checked_add(output_len)
            .and_then(|bytes| bytes.checked_mul(4))
            .ok_or(InterleaveError::OriginLimit)?;
        Ok(Self {
            remaining: proportional.clamp(4 * 1024, MAX_SEARCH_WORK),
        })
    }

    #[cfg(test)]
    const fn with_limit(remaining: usize) -> Self {
        Self { remaining }
    }

    fn consume(&mut self, amount: usize) -> Result<(), InterleaveError> {
        self.remaining = self
            .remaining
            .checked_sub(amount)
            .ok_or(InterleaveError::OriginLimit)?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct InterleaveLimits {
    pending_input_bytes: usize,
    remaining_transformations: usize,
    remaining_macro_observations: usize,
    remaining_expanded_processing: usize,
    include_depth: usize,
    remaining_include_bytes: usize,
    remaining_include_entries: usize,
}

enum IncludeDirective {
    Other,
    File(String),
    Malformed(String),
}

struct IncludeContext {
    ancestry: Vec<String>,
}

struct IncludeExpansion<'a, 'b> {
    loader: &'a mut (dyn IncludeLoader + 'b),
    syntax: Syntax,
    contexts: Vec<IncludeContext>,
    included_sources: Vec<IncludedSource>,
    remaining_bytes: usize,
    remaining_entries: usize,
    entry_limit: usize,
    entry_limit_reported: bool,
    max_depth: usize,
    #[cfg(test)]
    context_count: Option<usize>,
    #[cfg(test)]
    reserve_amount: usize,
    #[cfg(test)]
    origin_run_limit: Option<usize>,
}

impl<'a, 'b> IncludeExpansion<'a, 'b> {
    fn new(
        loader: &'a mut (dyn IncludeLoader + 'b),
        syntax: Syntax,
        remaining_bytes: usize,
        max_depth: usize,
        remaining_entries: usize,
    ) -> Self {
        Self {
            loader,
            syntax,
            contexts: vec![IncludeContext {
                ancestry: Vec::new(),
            }],
            included_sources: Vec::new(),
            remaining_bytes,
            remaining_entries,
            entry_limit: remaining_entries,
            entry_limit_reported: false,
            max_depth,
            #[cfg(test)]
            context_count: None,
            #[cfg(test)]
            reserve_amount: 1,
            #[cfg(test)]
            origin_run_limit: None,
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "include loading keeps resource checks and every diagnostic exit in source order"
    )]
    fn inject(&mut self, statement: &str, parent_origin: u32) -> Option<InjectedSource> {
        let directive = parse_include(statement, self.syntax);
        let name = match directive {
            IncludeDirective::Other => return None,
            IncludeDirective::Malformed(message) => {
                return Some(include_error_source(&message, parent_origin));
            }
            IncludeDirective::File(name) => name,
        };
        let parent_index = usize::try_from(parent_origin).unwrap_or(usize::MAX);
        let Some(parent) = self.contexts.get(parent_index) else {
            return Some(include_error_source(
                "invalid .include source context",
                parent_origin,
            ));
        };
        if parent.ancestry.len() >= self.max_depth {
            return Some(include_error_source(
                &format!(
                    ".include nesting exceeds {} levels at {name}",
                    self.max_depth
                ),
                parent_origin,
            ));
        }
        if self.remaining_entries == 0 {
            if self.entry_limit_reported {
                return Some(InjectedSource {
                    source: String::new(),
                    origin: parent_origin,
                });
            }
            self.entry_limit_reported = true;
            return Some(include_error_source(
                &format!(
                    ".include expansion exceeds the {}-file resource limit",
                    self.entry_limit
                ),
                parent_origin,
            ));
        }
        self.remaining_entries -= 1;
        let ancestry = parent.ancestry.clone();
        let loaded = match self.loader.load(&name, self.remaining_bytes) {
            Ok(loaded) => loaded,
            Err(message) => return Some(include_error_source(&message, parent_origin)),
        };
        if loaded.source.len() > self.remaining_bytes {
            return Some(include_error_source(
                &format!(
                    "included source exceeds the {MAX_INCLUDED_SOURCE_BYTES}-byte resource limit"
                ),
                parent_origin,
            ));
        }
        if ancestry.iter().any(|identity| identity == &loaded.identity) {
            return Some(include_error_source(
                &format!("cyclic .include reference involving {}", loaded.name),
                parent_origin,
            ));
        }
        #[cfg(test)]
        let context_count = self.context_count.unwrap_or(self.contexts.len());
        #[cfg(not(test))]
        #[expect(
            clippy::cfg_not_test,
            reason = "test-only context count override falls back to actual len outside tests"
        )]
        let context_count = self.contexts.len();
        let Ok(origin) = u32::try_from(context_count) else {
            return Some(include_error_source(
                "included-source registry exceeds resource limit",
                parent_origin,
            ));
        };
        // The source length was bounded against `remaining_bytes` immediately above.
        let remaining_bytes = self.remaining_bytes - loaded.source.len();
        let mut child_ancestry = ancestry;
        child_ancestry.push(loaded.identity);
        #[cfg(test)]
        let reserve_amount = self.reserve_amount;
        #[cfg(not(test))]
        #[expect(
            clippy::cfg_not_test,
            reason = "test-only reserve override falls back to 1 outside tests"
        )]
        let reserve_amount = 1;
        if self
            .contexts
            .try_reserve(reserve_amount)
            .and_then(|()| self.included_sources.try_reserve(reserve_amount))
            .is_err()
        {
            return Some(include_error_source(
                "included-source registry exceeds resource limit",
                parent_origin,
            ));
        }
        self.remaining_bytes = remaining_bytes;
        self.contexts.push(IncludeContext {
            ancestry: child_ancestry,
        });
        let file = FileId::from_raw(origin);
        self.included_sources.push(IncludedSource {
            file,
            name: loaded.name,
            source: loaded.source.clone(),
            parent: FileId::from_raw(parent_origin),
        });
        Some(InjectedSource {
            source: loaded.source,
            origin,
        })
    }

    fn load_incbin_bytes(
        &mut self,
        name: &str,
        cache: &mut BTreeMap<String, Result<Vec<u8>, String>>,
    ) -> Option<usize> {
        if let Some(cached) = cache.get(name) {
            return cached.as_ref().ok().map(Vec::len);
        }
        let max_bytes = self.remaining_bytes.max(1);
        let loaded = self.loader.load_bytes(name, max_bytes);
        let len = loaded.as_ref().ok().map(Vec::len);
        cache.insert(String::from(name), loaded);
        len
    }
}

fn include_error_source(message: &str, origin: u32) -> InjectedSource {
    let mut escaped = String::new();
    for character in message.chars() {
        match character {
            '\\' | '"' => {
                escaped.push('\\');
                escaped.push(character);
            }
            '\n' | '\r' => escaped.push(' '),
            other => escaped.push(other),
        }
    }
    InjectedSource {
        source: format!(".error \"{escaped}\"\n"),
        origin,
    }
}

fn parse_include(segment: &str, syntax: Syntax) -> IncludeDirective {
    let tokens = match lex(segment, FileId::from_raw(0), syntax) {
        Ok(tokens) => tokens,
        Err(_) if segment.trim_start().starts_with(".include") => {
            return IncludeDirective::Malformed(String::from("malformed .include directive"));
        }
        Err(_) => return IncludeDirective::Other,
    };
    if !tokens.first().is_some_and(|directive| {
        directive.kind == TokenKind::Symbol && directive.lexeme(segment) == ".include"
    }) {
        return IncludeDirective::Other;
    }
    let Some(operand) = tokens
        .get(1)
        .filter(|token| !matches!(token.kind, TokenKind::Newline | TokenKind::Eof))
    else {
        return IncludeDirective::Malformed(String::from(".include requires a quoted file name"));
    };
    if operand.kind != TokenKind::String
        || tokens
            .iter()
            .skip(2)
            .any(|token| !matches!(token.kind, TokenKind::Newline | TokenKind::Eof))
    {
        return IncludeDirective::Malformed(String::from(
            ".include requires exactly one quoted file name",
        ));
    }
    let decoded = decode_string(operand.lexeme(segment))
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok());
    match decoded {
        Some(name) if !name.is_empty() => IncludeDirective::File(name),
        _ => {
            IncludeDirective::Malformed(String::from(".include file name must be non-empty UTF-8"))
        }
    }
}

impl InterleaveLimits {
    const fn unlimited() -> Self {
        Self {
            pending_input_bytes: MAX_PENDING_INPUT_BYTES,
            remaining_transformations: usize::MAX,
            remaining_macro_observations: usize::MAX,
            remaining_expanded_processing: usize::MAX,
            include_depth: MAX_INCLUDE_DEPTH,
            remaining_include_bytes: MAX_INCLUDED_SOURCE_BYTES,
            remaining_include_entries: MAX_INCLUDED_SOURCE_ENTRIES,
        }
    }
}

fn take_interleave_budget(remaining: &mut usize) -> bool {
    let Some(next) = remaining.checked_sub(1) else {
        return false;
    };
    *remaining = next;
    true
}

#[cfg(test)]
fn interleaved_source_with_limits(
    source: &str,
    options: &Options,
    syntax: Syntax,
    limits: InterleaveLimits,
) -> InterleavedSource {
    interleaved_source_with_loader_and_limits(source, options, syntax, limits, None)
}

#[cfg(test)]
fn interleaved_source_with_loader_and_limits(
    source: &str,
    options: &Options,
    syntax: Syntax,
    limits: InterleaveLimits,
    loader: Option<&mut dyn IncludeLoader>,
) -> InterleavedSource {
    let mut cache = BTreeMap::new();
    interleaved_source_for_target(
        source,
        options,
        syntax,
        AsmTarget::from_spec(TargetSpec::x86_64()),
        limits,
        loader,
        &mut cache,
    )
}

#[expect(
    clippy::too_many_lines,
    reason = "the streaming preprocessor keeps recovery state and source maps in one state machine"
)]
fn interleaved_source_for_target(
    source: &str,
    options: &Options,
    syntax: Syntax,
    target: AsmTarget,
    mut limits: InterleaveLimits,
    loader: Option<&mut (dyn IncludeLoader + '_)>,
    incbin_cache: &mut BTreeMap<String, Result<Vec<u8>, String>>,
) -> InterleavedSource {
    let mut macros = Macros::new();
    let mut macro_blocks = MacroBlockTracker::new();
    let mut conditionals = Resolver::new();
    let mut environment = PrepassEnvironment::from_options(options, target);
    let mut pending = String::new();
    let mut output = String::new();
    let mut output_origins = OriginMap::new();
    let mut conditional_origins = OriginMap::new();
    let mut macro_warnings = Vec::new();
    let mut pending_start = 0;
    let source_len = u32::try_from(source.len()).unwrap_or(u32::MAX);
    let mut errors = PreprocessingErrors::new();
    let mut includes = loader.map(|loader| {
        IncludeExpansion::new(
            loader,
            syntax,
            limits.remaining_include_bytes,
            limits.include_depth,
            limits.remaining_include_entries,
        )
    });

    'statements: for (statement, start, end) in logical_segments(source, syntax) {
        let start = u32::try_from(start).unwrap_or(u32::MAX);
        let end = u32::try_from(end).unwrap_or(u32::MAX);
        if pending.is_empty() && !conditionals.is_emitting() {
            let origins = match limited_transformed_origins(
                statement,
                statement,
                start,
                end,
                syntax,
                &mut limits.remaining_transformations,
            ) {
                Ok(origins) => origins,
                Err(error) => {
                    let _ = errors.push(error);
                    break;
                }
            };
            match limited_process_expanded(
                statement,
                &origins,
                &mut conditionals,
                &mut environment,
                includes.as_mut(),
                incbin_cache,
                &mut output,
                &mut output_origins,
                &mut conditional_origins,
                source_len,
                syntax,
                options.keep_going,
                &mut errors,
                &mut limits.remaining_expanded_processing,
            ) {
                Ok(true) => {}
                Ok(false) => break,
                Err(error) => {
                    let _ = errors.push(error);
                    break;
                }
            }
            continue;
        }
        if pending.is_empty() {
            pending_start = start;
        }
        if let Err(error) = append_pending(&mut pending, statement, limits.pending_input_bytes) {
            let _ = errors.push(error);
            break;
        }
        let tracker_input = without_line_continuations(statement);
        let complete = match limited_macro_observation(
            &mut macro_blocks,
            &tracker_input,
            syntax,
            original_span(start, end),
            &mut limits.remaining_macro_observations,
        ) {
            Ok(complete) => complete,
            Err(error) => {
                let _ = errors.push(error);
                break;
            }
        };
        if !complete {
            continue;
        }
        let macro_input = without_line_continuations(&pending);
        let (expanded, macro_error) = expand_macros_observing_conditionals(
            &mut macros,
            &macro_input,
            syntax,
            &conditionals,
            &environment,
            includes.as_mut(),
            incbin_cache,
        );
        if let Err(error) = collect_macro_warnings(
            &mut macro_warnings,
            &expanded.warnings,
            &pending,
            &macro_input,
            pending_start,
            end,
            source_len,
            syntax,
            includes.as_ref(),
            &mut limits.remaining_transformations,
        ) {
            let _ = errors.push(error);
            break;
        }
        if let Some(error) = macro_error.as_ref()
            && !options.keep_going
        {
            let _ = errors.push(InterleaveError::Macro {
                error: error.clone(),
                span: original_span(pending_start, end),
            });
            pending.clear();
            break;
        }
        let origins = match limited_expanded_origins(
            &pending,
            &expanded,
            pending_start,
            end,
            syntax,
            includes.as_ref(),
            &mut limits.remaining_transformations,
        ) {
            Ok(origins) => origins,
            Err(error) => {
                let _ = errors.push(error);
                break;
            }
        };
        pending.clear();
        match limited_process_expanded(
            &expanded.text,
            &origins,
            &mut conditionals,
            &mut environment,
            includes.as_mut(),
            incbin_cache,
            &mut output,
            &mut output_origins,
            &mut conditional_origins,
            source_len,
            syntax,
            options.keep_going,
            &mut errors,
            &mut limits.remaining_expanded_processing,
        ) {
            Ok(true) => {}
            Ok(false) => break 'statements,
            Err(error) => {
                let _ = errors.push(error);
                break 'statements;
            }
        }
        if let Some(error) = macro_error
            && !errors.push(InterleaveError::Macro {
                error,
                span: original_span(pending_start, end),
            })
        {
            break;
        }
    }

    if (!errors.failed || options.keep_going) && !errors.stopped && !pending.is_empty() {
        let macro_input = without_line_continuations(&pending);
        let (expanded, macro_error) = expand_macros_observing_conditionals(
            &mut macros,
            &macro_input,
            syntax,
            &conditionals,
            &environment,
            includes.as_mut(),
            incbin_cache,
        );
        if macro_error.is_none() || options.keep_going {
            match limited_expanded_origins(
                &pending,
                &expanded,
                pending_start,
                source_len,
                syntax,
                includes.as_ref(),
                &mut limits.remaining_transformations,
            ) {
                Ok(origins) => match limited_process_expanded(
                    &expanded.text,
                    &origins,
                    &mut conditionals,
                    &mut environment,
                    includes.as_mut(),
                    incbin_cache,
                    &mut output,
                    &mut output_origins,
                    &mut conditional_origins,
                    source_len,
                    syntax,
                    options.keep_going,
                    &mut errors,
                    &mut limits.remaining_expanded_processing,
                ) {
                    Ok(_) => {}
                    Err(error) => {
                        let _ = errors.push(error);
                    }
                },
                Err(error) => {
                    let _ = errors.push(error);
                }
            }
        }
        if let Some(error) = macro_error {
            let _ = errors.push(InterleaveError::Macro {
                error,
                span: original_span(pending_start, source_len),
            });
        }
    }
    if (!errors.failed || options.keep_going)
        && !errors.stopped
        && let Err(mut error) = conditionals.finish()
    {
        error.span = remap_span(error.span, &conditional_origins, source_len);
        let _ = errors.push(InterleaveError::Conditional(error));
    }
    let warnings = conditionals
        .take_warnings()
        .into_iter()
        .map(|mut warning| {
            warning.span = remap_span(warning.span, &conditional_origins, source_len);
            warning
        })
        .collect();
    InterleavedSource {
        resolved: ResolvedSource {
            text: output,
            origins: output_origins,
            source_len,
        },
        included_sources: includes.map_or_else(Vec::new, |includes| includes.included_sources),
        warnings,
        macro_warnings,
        failed: errors.failed,
        errors: errors.errors,
    }
}

fn limited_macro_observation(
    tracker: &mut MacroBlockTracker,
    source: &str,
    syntax: Syntax,
    span: Span,
    remaining: &mut usize,
) -> Result<bool, InterleaveError> {
    if !take_interleave_budget(remaining) {
        return Err(InterleaveError::MacroLimit { span });
    }
    classify_macro_observation(tracker.observe_chunk(source, syntax), span)
}

fn classify_macro_observation(
    observation: Result<BlockCompleteness, MacroError>,
    span: Span,
) -> Result<bool, InterleaveError> {
    match observation {
        Ok(completeness) => Ok(completeness.is_complete()),
        Err(error) => Err(InterleaveError::Macro { error, span }),
    }
}

fn original_span(start: u32, end: u32) -> Span {
    if start >= end {
        Span::point(FileId::from_raw(0), start)
    } else {
        Span::new(FileId::from_raw(0), start, end)
    }
}

fn append_pending(
    pending: &mut String,
    statement: &str,
    limit: usize,
) -> Result<(), InterleaveError> {
    reserve_pending_input(pending, statement.len(), limit)?;
    pending.push_str(statement);
    Ok(())
}

fn reserve_pending_input(
    pending: &mut String,
    additional: usize,
    limit: usize,
) -> Result<(), InterleaveError> {
    let Some(new_len) = pending.len().checked_add(additional) else {
        return Err(InterleaveError::InputLimit);
    };
    if new_len > limit {
        return Err(InterleaveError::InputLimit);
    }
    if pending.try_reserve_exact(additional).is_err() {
        return Err(InterleaveError::InputLimit);
    }
    Ok(())
}

fn expand_macros_observing_conditionals(
    macros: &mut Macros,
    source: &str,
    syntax: Syntax,
    conditionals: &Resolver,
    environment: &PrepassEnvironment,
    includes: Option<&mut IncludeExpansion<'_, '_>>,
    incbin_cache: &BTreeMap<String, Result<Vec<u8>, String>>,
) -> (ExpandedSource, Option<MacroError>) {
    let mut preview_conditionals = conditionals.clone();
    let preview_environment = core::cell::RefCell::new(environment.clone());
    let mut is_active = |statement: &str| {
        let eval_segment = {
            let env = preview_environment.borrow();
            prepare_conditional_segment(statement, &env, syntax)
        };
        let active = match eval_segment {
            ConditionalEval::Passthrough => preview_conditionals.process_segment_with_syntax(
                statement,
                &preview_environment.borrow().environment,
                syntax,
            ),
            ConditionalEval::Rewritten(rewritten) => preview_conditionals
                .process_segment_with_syntax(
                    &rewritten,
                    &preview_environment.borrow().environment,
                    syntax,
                ),
            ConditionalEval::DifferentSections => {
                if preview_conditionals.is_emitting() {
                    return false;
                }
                preview_conditionals.process_segment_with_syntax(
                    statement,
                    &preview_environment.borrow().environment,
                    syntax,
                )
            }
        };
        match active {
            Ok(Some(statement)) => {
                let mut incbin = IncbinSource::ReadOnly(incbin_cache);
                preview_environment
                    .borrow_mut()
                    .update_segment(&statement, syntax, &mut incbin);
                true
            }
            Ok(None) | Err(_) => false,
        }
    };
    let resolve = |name: &str| preview_environment.borrow().resolve_absolute(name);
    if let Some(includes) = includes {
        let mut inject = |statement: &str, origin: u32| includes.inject(statement, origin);
        macros.expand_with_syntax_recovering_resolved(
            source,
            syntax,
            0,
            &mut is_active,
            &mut inject,
            &resolve,
        )
    } else {
        let mut inject = |_statement: &str, _origin: u32| None;
        macros.expand_with_syntax_recovering_resolved(
            source,
            syntax,
            0,
            &mut is_active,
            &mut inject,
            &resolve,
        )
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "preprocessing threads conditional state, include state, and both source-origin maps together"
)]
fn process_expanded(
    expanded: &str,
    expanded_origins: &OriginMap,
    conditionals: &mut Resolver,
    environment: &mut PrepassEnvironment,
    mut includes: Option<&mut IncludeExpansion<'_, '_>>,
    incbin_cache: &mut BTreeMap<String, Result<Vec<u8>, String>>,
    output: &mut String,
    output_origins: &mut OriginMap,
    conditional_origins: &mut OriginMap,
    source_len: u32,
    syntax: Syntax,
    keep_going: bool,
    preprocessing_errors: &mut PreprocessingErrors,
) -> Result<bool, InterleaveError> {
    for (segment, cursor, end) in logical_segments(expanded, syntax) {
        let eval_segment = prepare_conditional_segment(segment, environment, syntax);
        let result = match eval_segment {
            ConditionalEval::Passthrough => {
                conditional_origins.append_range(expanded_origins, cursor, end)?;
                conditionals.process_segment_with_syntax(segment, &environment.environment, syntax)
            }
            ConditionalEval::Rewritten(rewritten) => {
                let origin = expanded_origins.get_origin(cursor).unwrap_or(SourceOrigin {
                    file: FileId::from_raw(0),
                    offset: source_len,
                });
                let end_origin = expanded_origins
                    .get_origin(end.saturating_sub(1))
                    .filter(|candidate| candidate.file == origin.file)
                    .map_or(origin.offset, |candidate| {
                        candidate.offset.saturating_add(1)
                    });
                conditional_origins.push_in_file(
                    rewritten.len(),
                    origin.file,
                    origin.offset,
                    end_origin.max(origin.offset),
                )?;
                conditionals.process_segment_with_syntax(
                    &rewritten,
                    &environment.environment,
                    syntax,
                )
            }
            ConditionalEval::DifferentSections => {
                conditional_origins.append_range(expanded_origins, cursor, end)?;
                if conditionals.is_emitting() {
                    let span_start =
                        u32::try_from(conditional_origins.len.saturating_sub(segment.len()))
                            .unwrap_or(u32::MAX);
                    let span_end = u32::try_from(conditional_origins.len).unwrap_or(u32::MAX);
                    Err(ConditionalError::new(
                        ConditionalErrorKind::DifferentSections,
                        Span::new(FileId::from_raw(0), span_start, span_end),
                    ))
                } else {
                    conditionals.process_segment_with_syntax(
                        segment,
                        &environment.environment,
                        syntax,
                    )
                }
            }
        };
        match result {
            Ok(Some(segment)) => {
                let mut incbin = match includes.as_deref_mut() {
                    Some(includes) => IncbinSource::Mut(includes, incbin_cache),
                    None => IncbinSource::None,
                };
                environment.update_segment(&segment, syntax, &mut incbin);
                output.push_str(&segment);
                output_origins.append_range(expanded_origins, cursor, end)?;
            }
            Ok(None) => {}
            Err(mut error) => {
                error.span = remap_span(error.span, conditional_origins, source_len);
                if !keep_going || error.kind == ConditionalErrorKind::ResourceLimit {
                    return Err(InterleaveError::Conditional(error));
                }
                if !preprocessing_errors.push(InterleaveError::Conditional(error)) {
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the bounded wrapper forwards the streaming preprocessor state"
)]
fn limited_process_expanded(
    expanded: &str,
    expanded_origins: &OriginMap,
    conditionals: &mut Resolver,
    environment: &mut PrepassEnvironment,
    includes: Option<&mut IncludeExpansion<'_, '_>>,
    incbin_cache: &mut BTreeMap<String, Result<Vec<u8>, String>>,
    output: &mut String,
    output_origins: &mut OriginMap,
    conditional_origins: &mut OriginMap,
    source_len: u32,
    syntax: Syntax,
    keep_going: bool,
    preprocessing_errors: &mut PreprocessingErrors,
    remaining: &mut usize,
) -> Result<bool, InterleaveError> {
    if !take_interleave_budget(remaining) {
        return Err(InterleaveError::OriginLimit);
    }
    process_expanded(
        expanded,
        expanded_origins,
        conditionals,
        environment,
        includes,
        incbin_cache,
        output,
        output_origins,
        conditional_origins,
        source_len,
        syntax,
        keep_going,
        preprocessing_errors,
    )
}

fn without_line_continuations(source: &str) -> String {
    let mut output = String::with_capacity(source.len());
    let mut rest = source;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("\\\r\n") {
            rest = after;
        } else if let Some(after) = rest.strip_prefix("\\\n") {
            rest = after;
        } else {
            let mut chars = rest.chars();
            let ch = chars.next().unwrap_or_default();
            output.push(ch);
            rest = chars.as_str();
        }
    }
    output
}

fn transformed_origins(
    input: &str,
    output: &str,
    start: u32,
    end: u32,
    syntax: Syntax,
) -> Result<OriginMap, InterleaveError> {
    transformed_origins_in_file(input, output, FileId::from_raw(0), start, end, syntax)
}

fn transformed_origins_in_file(
    input: &str,
    output: &str,
    file: FileId,
    start: u32,
    end: u32,
    syntax: Syntax,
) -> Result<OriginMap, InterleaveError> {
    transformed_origins_with_run_limit_in_file(
        input,
        output,
        file,
        start,
        end,
        syntax,
        MAX_ORIGIN_RUNS,
    )
}

fn limited_transformed_origins(
    input: &str,
    output: &str,
    start: u32,
    end: u32,
    syntax: Syntax,
    remaining: &mut usize,
) -> Result<OriginMap, InterleaveError> {
    if !take_interleave_budget(remaining) {
        return Err(InterleaveError::OriginLimit);
    }
    transformed_origins(input, output, start, end, syntax)
}

fn limited_expanded_origins(
    input: &str,
    expanded: &ExpandedSource,
    start: u32,
    end: u32,
    syntax: Syntax,
    include_expansion: Option<&IncludeExpansion<'_, '_>>,
    remaining: &mut usize,
) -> Result<OriginMap, InterleaveError> {
    if !take_interleave_budget(remaining) {
        return Err(InterleaveError::OriginLimit);
    }
    let mut combined = OriginMap::new();
    let mut output_start = 0_usize;
    for run in &expanded.origins {
        let output = expanded
            .text
            .get(output_start..run.output_end)
            .ok_or(InterleaveError::OriginLimit)?;
        let origins = if run.origin == 0 {
            transformed_origins_in_file(input, output, FileId::from_raw(0), start, end, syntax)?
        } else {
            let include_index = usize::try_from(run.origin.saturating_sub(1))
                .ok()
                .ok_or(InterleaveError::OriginLimit)?;
            let expanded_include = include_expansion
                .and_then(|expansion| expansion.included_sources.get(include_index))
                .ok_or(InterleaveError::OriginLimit)?;
            #[cfg(test)]
            let run_limit = include_expansion
                .and_then(|expansion| expansion.origin_run_limit)
                .unwrap_or(MAX_ORIGIN_RUNS);
            #[cfg(not(test))]
            #[expect(
                clippy::cfg_not_test,
                reason = "test-only run limit override falls back to MAX_ORIGIN_RUNS outside tests"
            )]
            let run_limit = MAX_ORIGIN_RUNS;
            transformed_origins_with_run_limit_in_file(
                &expanded_include.source,
                output,
                expanded_include.file,
                0,
                u32::try_from(expanded_include.source.len()).unwrap_or(u32::MAX),
                syntax,
                run_limit,
            )?
        };
        combined.append_range(&origins, 0, origins.len)?;
        output_start = run.output_end;
    }
    if output_start != expanded.text.len() {
        return Err(InterleaveError::OriginLimit);
    }
    Ok(combined)
}

#[expect(
    clippy::too_many_arguments,
    reason = "macro warnings retain source origins across line-splice and include expansion"
)]
fn collect_macro_warnings(
    destination: &mut Vec<LocatedMacroWarning>,
    warnings: &[MacroWarning],
    original: &str,
    macro_input: &str,
    start: u32,
    end: u32,
    source_len: u32,
    syntax: Syntax,
    includes: Option<&IncludeExpansion<'_, '_>>,
    remaining_transformations: &mut usize,
) -> Result<(), InterleaveError> {
    collect_macro_warnings_with_reserve(
        destination,
        warnings,
        original,
        macro_input,
        start,
        end,
        source_len,
        syntax,
        includes,
        remaining_transformations,
        warnings.len(),
    )
}

#[expect(
    clippy::too_many_arguments,
    reason = "the testable sink keeps allocation failure explicit without weakening production bounds"
)]
fn collect_macro_warnings_with_reserve(
    destination: &mut Vec<LocatedMacroWarning>,
    warnings: &[MacroWarning],
    original: &str,
    macro_input: &str,
    start: u32,
    end: u32,
    source_len: u32,
    syntax: Syntax,
    includes: Option<&IncludeExpansion<'_, '_>>,
    remaining_transformations: &mut usize,
    reserve_amount: usize,
) -> Result<(), InterleaveError> {
    if warnings.is_empty() {
        return Ok(());
    }
    let _retained = destination
        .len()
        .checked_add(warnings.len())
        .filter(|count| *count < MAX_PREPROCESSING_ERRORS)
        .ok_or_else(|| InterleaveError::MacroLimit {
            span: original_span(start, end),
        })?;
    reserve_located_macro_warnings(destination, reserve_amount, original_span(start, end))?;
    let outer_origins = if warnings.iter().any(|warning| warning.origin == 0) {
        Some(limited_transformed_origins(
            original,
            macro_input,
            start,
            end,
            syntax,
            remaining_transformations,
        )?)
    } else {
        None
    };
    for warning in warnings {
        let span = if warning.origin == 0 {
            let relative =
                bounded_macro_warning_span(*warning, FileId::from_raw(0), macro_input.len());
            remap_span(
                relative,
                outer_origins.as_ref().ok_or(InterleaveError::OriginLimit)?,
                source_len,
            )
        } else {
            let include_index = usize::try_from(warning.origin.saturating_sub(1))
                .ok()
                .ok_or(InterleaveError::OriginLimit)?;
            let included_source = includes
                .and_then(|includes| includes.included_sources.get(include_index))
                .ok_or(InterleaveError::OriginLimit)?;
            bounded_macro_warning_span(*warning, included_source.file, included_source.source.len())
        };
        destination.push(LocatedMacroWarning {
            warning: *warning,
            span,
        });
    }
    Ok(())
}

fn reserve_located_macro_warnings(
    warnings: &mut Vec<LocatedMacroWarning>,
    additional: usize,
    span: Span,
) -> Result<(), InterleaveError> {
    warnings
        .try_reserve(additional)
        .map_err(|_| InterleaveError::MacroLimit { span })
}

fn bounded_macro_warning_span(warning: MacroWarning, file: FileId, source_len: usize) -> Span {
    let start = usize::try_from(warning.start)
        .unwrap_or(usize::MAX)
        .min(source_len);
    let end = usize::try_from(warning.end)
        .unwrap_or(usize::MAX)
        .clamp(start, source_len);
    let start = u32::try_from(start).unwrap_or(u32::MAX);
    let end = u32::try_from(end).unwrap_or(u32::MAX);
    if start == end {
        Span::point(file, start)
    } else {
        Span::new(file, start, end)
    }
}

#[cfg(test)]
fn transformed_origins_with_run_limit(
    input: &str,
    output: &str,
    start: u32,
    end: u32,
    syntax: Syntax,
    run_limit: usize,
) -> Result<OriginMap, InterleaveError> {
    transformed_origins_with_run_limit_in_file(
        input,
        output,
        FileId::from_raw(0),
        start,
        end,
        syntax,
        run_limit,
    )
}

fn transformed_origins_with_run_limit_in_file(
    input: &str,
    output: &str,
    file: FileId,
    start: u32,
    end: u32,
    syntax: Syntax,
    run_limit: usize,
) -> Result<OriginMap, InterleaveError> {
    if input == output {
        return OriginMap::exact_in_file(output.len(), file, start, end);
    }
    let mut origins = OriginMap::with_run_limit(run_limit);
    let mut search_budget = OriginSearchBudget::new(input.len(), output.len())?;
    let mut input_cursor = 0_usize;
    let mut previous_match: Option<(&str, usize, usize)> = None;
    for segment in output.split_inclusive('\n') {
        let body = segment.strip_suffix('\n').unwrap_or(segment);
        let mut matched = find_source_fragment(input, segment, input_cursor, &mut search_budget)?
            .map(|offset| (segment, offset, segment.len()));
        if matched.is_none() && !body.is_empty() {
            matched = find_source_fragment(input, body, input_cursor, &mut search_budget)?
                .map(|offset| (body, offset, body.len()));
        }
        if matched.is_none() {
            matched = previous_match.filter(|(fragment, _, _)| {
                *fragment == segment || (!body.is_empty() && *fragment == body)
            });
        }
        if let Some((fragment, input_offset, matched_len)) = matched {
            origins.push_in_file(
                matched_len,
                file,
                start.saturating_add(u32::try_from(input_offset).unwrap_or(u32::MAX)),
                end,
            )?;
            let line_end = start
                .saturating_add(
                    u32::try_from(input_offset.saturating_add(matched_len)).unwrap_or(u32::MAX),
                )
                .min(end);
            origins.push_in_file(
                segment.len().saturating_sub(matched_len),
                file,
                line_end,
                line_end,
            )?;
            input_cursor = input_cursor.max(input_offset.saturating_add(matched_len));
            previous_match = Some((fragment, input_offset, matched_len));
        } else if let Some((template_offset, prefix_len)) =
            substitution_template(input, body, &mut search_budget)?
        {
            origins.push_in_file(
                prefix_len,
                file,
                start.saturating_add(u32::try_from(template_offset).unwrap_or(u32::MAX)),
                end,
            )?;
            let anchor = start
                .saturating_add(
                    u32::try_from(template_offset.saturating_add(prefix_len)).unwrap_or(u32::MAX),
                )
                .min(end);
            origins.push_in_file(
                segment.len().saturating_sub(prefix_len),
                file,
                anchor,
                anchor,
            )?;
        } else {
            let anchor =
                next_source_anchor(input, input_cursor, start, end, syntax, &mut search_budget)?;
            origins.push_in_file(segment.len(), file, anchor, anchor)?;
        }
    }
    debug_assert_eq!(origins.len, output.len());
    Ok(origins)
}

fn find_source_fragment(
    input: &str,
    fragment: &str,
    cursor: usize,
    budget: &mut OriginSearchBudget,
) -> Result<Option<usize>, InterleaveError> {
    let Some(tail) = input.get(cursor..) else {
        return Ok(None);
    };
    let found = tail.find(fragment);
    let inspected = found.map_or(tail.len(), |offset| offset.saturating_add(fragment.len()));
    budget.consume(inspected)?;
    Ok(found.map(|offset| cursor.saturating_add(offset)))
}

fn substitution_template(
    input: &str,
    output: &str,
    budget: &mut OriginSearchBudget,
) -> Result<Option<(usize, usize)>, InterleaveError> {
    if output.is_empty() {
        return Ok(None);
    }
    let mut line_offset = 0_usize;
    let mut best = None;
    for line in input.split_inclusive('\n') {
        let body = line.strip_suffix('\n').unwrap_or(line);
        budget.consume(body.len())?;
        if !body.contains('\\') {
            line_offset = line_offset.saturating_add(line.len());
            continue;
        }
        let comparison_work = body
            .len()
            .checked_add(body.len().min(output.len()))
            .ok_or(InterleaveError::OriginLimit)?;
        budget.consume(comparison_work)?;
        let prefix = body
            .as_bytes()
            .iter()
            .zip(output.as_bytes())
            .take_while(|(left, right)| left == right)
            .count();
        let content = body
            .as_bytes()
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())
            .unwrap_or(body.len());
        if prefix >= content.saturating_add(2) && best.is_none_or(|(_, previous)| prefix > previous)
        {
            best = Some((line_offset, prefix));
        }
        line_offset = line_offset.saturating_add(line.len());
    }
    Ok(best)
}

fn next_source_anchor(
    input: &str,
    cursor: usize,
    start: u32,
    end: u32,
    syntax: Syntax,
    budget: &mut OriginSearchBudget,
) -> Result<u32, InterleaveError> {
    let offset = input
        .as_bytes()
        .iter()
        .enumerate()
        .skip(cursor)
        .find(|(_, byte)| {
            !byte.is_ascii_whitespace() && !syntax.is_statement_separator(char::from(**byte))
        })
        .map_or(cursor, |(offset, _)| offset);
    budget.consume(offset.saturating_sub(cursor).saturating_add(1))?;
    Ok(start
        .saturating_add(u32::try_from(offset).unwrap_or(u32::MAX))
        .min(end))
}

fn remap_span(span: Span, origins: &OriginMap, source_len: u32) -> Span {
    let start_index = usize::try_from(span.start()).unwrap_or(usize::MAX);
    let start = origins
        .get_origin(start_index)
        .unwrap_or_else(|| SourceOrigin {
            file: span.file(),
            offset: source_len,
        });
    if span.is_empty() {
        return Span::point(start.file, start.offset);
    }
    let end_index = usize::try_from(span.end().saturating_sub(1)).unwrap_or(usize::MAX);
    let end = origins
        .get_origin(end_index)
        .unwrap_or_else(|| SourceOrigin {
            file: span.file(),
            offset: source_len,
        });
    if end.file != start.file {
        return Span::point(start.file, start.offset);
    }
    Span::new(
        start.file,
        start.offset,
        end.offset.saturating_add(1).max(start.offset),
    )
}

fn remap_diagnostics(diagnostics: Vec<Diagnostic>, resolved: &ResolvedSource) -> Vec<Diagnostic> {
    diagnostics
        .into_iter()
        .map(|diagnostic| {
            let mut remapped = Diagnostic::new(diagnostic.severity(), diagnostic.message());
            for label in diagnostic.labels() {
                remapped.push_label(Label::new(
                    remap_span(label.span, &resolved.origins, resolved.source_len),
                    &label.message,
                ));
            }
            remapped
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SectionCursor {
    name: String,
    subsection: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SectionOffsetState {
    epoch: u32,
    offset: u64,
}

#[derive(Clone, Debug)]
struct PrepassEqv {
    expression: GasExpr,
    section_id: AsmSectionId,
    offset: u64,
    absolute: Option<u64>,
}

#[derive(Clone, Debug)]
enum PrepassSymbol {
    Absolute(i128),
    SectionRelative {
        section_name: String,
        section_id: AsmSectionId,
        offset: i128,
    },
    Eqv(PrepassEqv),
    Defined,
}

#[derive(Clone)]
struct PrepassEnvironment {
    environment: stratum_gas_conditionals::Environment,
    current: SectionCursor,
    previous: Option<SectionCursor>,
    section_stack: Vec<(SectionCursor, Option<SectionCursor>)>,
    absolute: Option<u64>,
    section_ids: BTreeMap<(String, u64, u32), AsmSectionId>,
    section_names: BTreeMap<AsmSectionId, String>,
    next_section_id: u32,
    section_offsets: BTreeMap<(String, u64), SectionOffsetState>,
    symbols: BTreeMap<String, PrepassSymbol>,
    local_labels: BTreeMap<u32, PrepassSymbol>,
    target: AsmTarget,
    arm_thumb: bool,
    instruction_architecture: Option<String>,
    riscv_compressed: bool,
    riscv_relax: bool,
    riscv_stack: Vec<(Option<String>, bool, bool)>,
    riscv_code_sections: BTreeSet<String>,
}

enum ConditionalEval {
    Passthrough,
    Rewritten(String),
    DifferentSections,
}

impl PrepassEnvironment {
    fn from_options(options: &Options, target: AsmTarget) -> Self {
        let mut prepass = Self::from_environment(options.environment(), target);
        if let Some(profile) = &options.riscv_profile {
            prepass.riscv_compressed =
                stratum_gas_directives::riscv_arch_uses_compressed(profile.architecture());
            prepass.instruction_architecture = Some(String::from(profile.architecture()));
        }
        for name in &options.defined {
            prepass.symbols.insert(name.clone(), PrepassSymbol::Defined);
        }
        for (name, value) in &options.defines {
            prepass
                .symbols
                .insert(name.clone(), PrepassSymbol::Absolute(*value));
        }
        prepass
    }

    fn from_environment(
        environment: stratum_gas_conditionals::Environment,
        target: AsmTarget,
    ) -> Self {
        let mut prepass = Self {
            environment,
            current: SectionCursor {
                name: String::from(".text"),
                subsection: 0,
            },
            previous: None,
            section_stack: Vec::new(),
            absolute: None,
            section_ids: BTreeMap::new(),
            section_names: BTreeMap::new(),
            next_section_id: 0,
            section_offsets: BTreeMap::new(),
            symbols: BTreeMap::new(),
            local_labels: BTreeMap::new(),
            arm_thumb: false,
            instruction_architecture: (target.family == IsaFamily::Riscv).then(|| {
                String::from(
                    if target
                        .spec
                        .is_some_and(|spec| spec.arch == stratum_oir::Architecture::Riscv32)
                    {
                        "rv32"
                    } else {
                        "rv64"
                    },
                )
            }),
            target,
            riscv_compressed: false,
            riscv_relax: true,
            riscv_stack: Vec::new(),
            riscv_code_sections: BTreeSet::new(),
        };
        let _ = prepass.current_section_coords();
        prepass
    }

    fn current_section_coords(&mut self) -> (AsmSectionId, u64) {
        let key = (self.current.name.clone(), self.current.subsection);
        let state = self
            .section_offsets
            .entry(key)
            .or_insert(SectionOffsetState {
                epoch: 0,
                offset: 0,
            });
        let epoch = state.epoch;
        let offset = state.offset;
        let id = self.section_id_for(&self.current.name.clone(), self.current.subsection, epoch);
        (id, offset)
    }

    fn peek_current_section_coords(&self) -> (AsmSectionId, u64) {
        let key = (self.current.name.clone(), self.current.subsection);
        let state = self.section_offsets.get(&key);
        let epoch = state.map_or(0, |s| s.epoch);
        let offset = state.map_or(0, |s| s.offset);
        let id = self
            .section_ids
            .get(&(self.current.name.clone(), self.current.subsection, epoch))
            .copied()
            .unwrap_or(AsmSectionId::from_raw(u32::MAX));
        (id, offset)
    }

    fn section_id_for(&mut self, name: &str, subsection: u64, epoch: u32) -> AsmSectionId {
        let key = (String::from(name), subsection, epoch);
        if let Some(id) = self.section_ids.get(&key) {
            return *id;
        }
        let id = AsmSectionId::from_raw(self.next_section_id);
        self.next_section_id = self.next_section_id.saturating_add(1);
        self.section_ids.insert(key, id);
        self.section_names.insert(id, String::from(name));
        id
    }

    fn advance_offset(&mut self, bytes: u64) {
        if let Some(abs) = self.absolute {
            self.absolute = Some(abs.saturating_add(bytes));
            return;
        }
        let key = (self.current.name.clone(), self.current.subsection);
        let state = self
            .section_offsets
            .entry(key)
            .or_insert(SectionOffsetState {
                epoch: 0,
                offset: 0,
            });
        state.offset = state.offset.saturating_add(bytes);
    }

    fn set_offset(&mut self, offset: u64) {
        if self.absolute.is_some() {
            self.absolute = Some(offset);
            return;
        }
        let key = (self.current.name.clone(), self.current.subsection);
        let state = self
            .section_offsets
            .entry(key)
            .or_insert(SectionOffsetState {
                epoch: 0,
                offset: 0,
            });
        state.offset = offset;
    }

    fn bump_epoch(&mut self) {
        if self.absolute.is_some() {
            return;
        }
        let key = (self.current.name.clone(), self.current.subsection);
        let state = self
            .section_offsets
            .entry(key)
            .or_insert(SectionOffsetState {
                epoch: 0,
                offset: 0,
            });
        state.epoch = state.epoch.saturating_add(1);
        state.offset = 0;
        let epoch = state.epoch;
        let _ = self.section_id_for(&self.current.name.clone(), self.current.subsection, epoch);
    }

    fn switch_section(&mut self, name: String, subsection: u64) {
        let next = SectionCursor { name, subsection };
        let old = core::mem::replace(&mut self.current, next);
        self.previous = Some(old);
        self.absolute = None;
        self.environment.select_section(self.current.name.clone());
        let _ = self.current_section_coords();
    }

    fn push_section(&mut self, name: String, subsection: u64) {
        let frame = (self.current.clone(), self.previous.clone());
        self.section_stack.push(frame);
        self.switch_section(name, subsection);
    }

    fn pop_section(&mut self) {
        if let Some((saved_current, saved_previous)) = self.section_stack.pop() {
            self.current = saved_current;
            self.previous = saved_previous;
            self.absolute = None;
            self.environment.select_section(self.current.name.clone());
            let _ = self.current_section_coords();
        }
    }

    fn previous_section(&mut self) {
        if let Some(prev) = self.previous.take() {
            let old = core::mem::replace(&mut self.current, prev);
            self.previous = Some(old);
            self.absolute = None;
            self.environment.select_section(self.current.name.clone());
            let _ = self.current_section_coords();
        }
    }

    fn select_subsection(&mut self, subsection: u64) {
        let name = self.current.name.clone();
        self.switch_section(name, subsection);
    }

    fn resolve_fold(&self, name: &str, depth: usize) -> Option<FoldValue> {
        const MAX_DEPTH: usize = 64;
        if depth > MAX_DEPTH {
            return None;
        }
        if let Some(local_num) = parse_local_backward_ref(name) {
            return match self.local_labels.get(&local_num)? {
                PrepassSymbol::Absolute(value) => Some(FoldValue::Absolute(*value)),
                PrepassSymbol::SectionRelative {
                    section_id, offset, ..
                } => Some(FoldValue::SectionRelative {
                    section: *section_id,
                    offset: *offset,
                }),
                PrepassSymbol::Eqv(_) | PrepassSymbol::Defined => None,
            };
        }
        match self.symbols.get(name) {
            Some(PrepassSymbol::Absolute(value)) => Some(FoldValue::Absolute(*value)),
            Some(PrepassSymbol::SectionRelative {
                section_id, offset, ..
            }) => Some(FoldValue::SectionRelative {
                section: *section_id,
                offset: *offset,
            }),
            Some(PrepassSymbol::Eqv(eqv)) => self
                .eval_fold_at(
                    &eqv.expression,
                    eqv.section_id,
                    eqv.offset,
                    eqv.absolute,
                    depth.saturating_add(1),
                )
                .ok()
                .flatten(),
            Some(PrepassSymbol::Defined) => None,
            None => self.environment.value(name).map(FoldValue::Absolute),
        }
    }

    fn resolve_absolute(&self, name: &str) -> Option<i128> {
        match self.resolve_fold(name, 0)? {
            FoldValue::Absolute(value) => Some(value),
            FoldValue::SectionRelative { .. } => None,
        }
    }

    fn symbol_section_name(&self, name: &str) -> Option<&str> {
        if let Some(local_num) = parse_local_backward_ref(name) {
            return match self.local_labels.get(&local_num)? {
                PrepassSymbol::SectionRelative { section_name, .. } => Some(section_name.as_str()),
                _ => None,
            };
        }
        match self.symbols.get(name) {
            Some(PrepassSymbol::SectionRelative { section_name, .. }) => {
                Some(section_name.as_str())
            }
            Some(PrepassSymbol::Eqv(eqv)) => {
                if let Ok(Some(FoldValue::SectionRelative { section, .. })) =
                    self.eval_fold_at(&eqv.expression, eqv.section_id, eqv.offset, eqv.absolute, 1)
                {
                    return self.section_names.get(&section).map(String::as_str);
                }
                None
            }
            Some(PrepassSymbol::Absolute(_) | PrepassSymbol::Defined) => None,
            None => self.environment.symbol_section(name),
        }
    }

    fn eval_fold(&self, expr: &GasExpr) -> Result<Option<FoldValue>, ExprErrorKind> {
        let (section_id, offset) = self.peek_current_section_coords();
        self.eval_fold_at(expr, section_id, offset, self.absolute, 0)
    }

    fn eval_fold_at(
        &self,
        expr: &GasExpr,
        section_id: AsmSectionId,
        offset: u64,
        absolute: Option<u64>,
        depth: usize,
    ) -> Result<Option<FoldValue>, ExprErrorKind> {
        if let Some(abs) = absolute {
            let rewritten = replace_dot_with_integer(expr, i128::from(abs));
            return try_eval_with_location(&rewritten, section_id, offset, &|name| {
                self.resolve_fold(name, depth)
            });
        }
        try_eval_with_location(expr, section_id, offset, &|name| {
            self.resolve_fold(name, depth)
        })
    }

    fn eval_u64_tokens(&self, tokens: &[Token], segment: &str) -> Option<u64> {
        let file = FileId::from_raw(0);
        let (expr, _consumed) = parse_one(tokens, segment, file).ok()?;
        match self.eval_fold(&expr).ok()?? {
            FoldValue::Absolute(value) => u64::try_from(value).ok(),
            FoldValue::SectionRelative { .. } => None,
        }
    }

    fn define_label_symbol(&mut self, name: String) {
        if let Some(abs) = self.absolute {
            let value = i128::from(abs);
            self.symbols
                .insert(name.clone(), PrepassSymbol::Absolute(value));
            self.environment.set_value(name, value);
            return;
        }
        let (section_id, offset) = self.current_section_coords();
        let section_name = self.current.name.clone();
        self.symbols.insert(
            name.clone(),
            PrepassSymbol::SectionRelative {
                section_name,
                section_id,
                offset: i128::from(offset),
            },
        );
        self.environment.define_label(name);
    }

    fn define_local_label(&mut self, number: u32) {
        if let Some(abs) = self.absolute {
            self.local_labels
                .insert(number, PrepassSymbol::Absolute(i128::from(abs)));
            return;
        }
        let (section_id, offset) = self.current_section_coords();
        let section_name = self.current.name.clone();
        self.local_labels.insert(
            number,
            PrepassSymbol::SectionRelative {
                section_name,
                section_id,
                offset: i128::from(offset),
            },
        );
    }

    fn set_symbol_from_tokens(
        &mut self,
        name: &str,
        tokens: &[Token],
        segment: &str,
        protected: bool,
    ) {
        if protected && (self.symbols.contains_key(name) || self.environment.defined(name)) {
            return;
        }
        let file = FileId::from_raw(0);
        let Ok((expr, _consumed)) = parse_one(tokens, segment, file) else {
            return;
        };
        match self.eval_fold(&expr) {
            Ok(Some(FoldValue::Absolute(value))) => {
                self.symbols
                    .insert(String::from(name), PrepassSymbol::Absolute(value));
                self.environment.set_value(String::from(name), value);
            }
            Ok(Some(FoldValue::SectionRelative { section, offset })) => {
                let section_name = self
                    .section_names
                    .get(&section)
                    .unwrap_or(&self.current.name)
                    .clone();
                self.symbols.insert(
                    String::from(name),
                    PrepassSymbol::SectionRelative {
                        section_name: section_name.clone(),
                        section_id: section,
                        offset,
                    },
                );
                if section_name == self.current.name {
                    self.environment.define_label(String::from(name));
                } else {
                    self.environment.define(String::from(name));
                }
            }
            Ok(None) | Err(_) => {}
        }
    }

    fn set_eqv_from_tokens(&mut self, name: &str, tokens: &[Token], segment: &str) {
        if self.symbols.contains_key(name) || self.environment.defined(name) {
            return;
        }
        let file = FileId::from_raw(0);
        let Ok((expr, _consumed)) = parse_one(tokens, segment, file) else {
            return;
        };
        let (section_id, offset) = self.current_section_coords();
        self.symbols.insert(
            String::from(name),
            PrepassSymbol::Eqv(PrepassEqv {
                expression: expr,
                section_id,
                offset,
                absolute: self.absolute,
            }),
        );
        self.environment.define(String::from(name));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the pre-pass dispatcher mirrors active GAS directives in one auditable match"
    )]
    fn update_segment(
        &mut self,
        segment: &str,
        syntax: Syntax,
        incbin: &mut IncbinSource<'_, '_, '_>,
    ) {
        let file = FileId::from_raw(0);
        let Ok(tokens) = lex(segment, file, syntax) else {
            return;
        };
        let statement = tokens
            .iter()
            .take_while(|token| !matches!(token.kind, TokenKind::Newline | TokenKind::Eof))
            .copied()
            .collect::<Vec<_>>();
        let rest = self.define_leading_labels(&statement, segment);
        if let Some((head, args)) = target_instruction_head(&self.target, segment, rest) {
            if self.absolute.is_none() {
                self.advance_instruction(&head, args, segment);
            }
            return;
        }
        let Some((first, args)) = rest.split_first() else {
            return;
        };
        if first.kind != TokenKind::Symbol {
            return;
        }
        if let Some((eq, tail)) = args.split_first()
            && eq.kind == TokenKind::Equal
        {
            self.set_symbol_from_tokens(first.lexeme(segment), tail, segment, false);
            return;
        }
        let directive = first.lexeme(segment);
        if self.target.family == IsaFamily::Riscv
            && matches!(directive, ".section" | ".pushsection")
            && let Some(name) = parse_section_name_token(args.first(), segment)
            && args
                .iter()
                .skip(1)
                .find(|token| token.kind == TokenKind::String)
                .is_some_and(|flags| flags.lexeme(segment).contains('x'))
        {
            self.riscv_code_sections.insert(name);
        }
        match directive {
            ".text" | ".data" | ".bss" | ".rodata" | ".tdata" | ".tbss" | ".sdata" | ".sbss" => {
                let subsection = if args.is_empty() {
                    0
                } else {
                    self.eval_u64_tokens(args, segment).unwrap_or(0)
                };
                self.switch_section(String::from(directive), subsection);
            }
            ".section" => {
                if let Some(name) = parse_section_name_token(args.first(), segment) {
                    self.switch_section(name, 0);
                }
            }
            ".pushsection" => {
                if let Some(name) = parse_section_name_token(args.first(), segment) {
                    let subsection = parse_pushsection_subsection(args, segment, self);
                    self.push_section(name, subsection);
                }
            }
            ".popsection" => self.pop_section(),
            ".previous" => self.previous_section(),
            ".subsection" => {
                if let Some(subsection) = self.eval_u64_tokens(args, segment) {
                    self.select_subsection(subsection);
                }
            }
            ".struct" | ".offset" => {
                if let Some(value) = self.eval_u64_tokens(args, segment) {
                    self.absolute = Some(value);
                }
            }
            ".set" | ".equ" => {
                if matches!(
                    self.target.family,
                    IsaFamily::Alpha | IsaFamily::Iq2000 | IsaFamily::Mips
                ) && !args.iter().any(|token| token.kind == TokenKind::Comma)
                {
                    return;
                }
                if let Some((name, tail)) = split_name_and_args(args, segment) {
                    self.set_symbol_from_tokens(name, tail, segment, false);
                }
            }
            ".equiv" => {
                if let Some((name, tail)) = split_name_and_args(args, segment) {
                    self.set_symbol_from_tokens(name, tail, segment, true);
                }
            }
            ".eqv" => {
                if let Some((name, tail)) = split_name_and_args(args, segment) {
                    self.set_eqv_from_tokens(name, tail, segment);
                }
            }
            ".comm" | ".lcomm" => {
                if let Some((name, _tail)) = split_name_and_args(args, segment) {
                    self.symbols
                        .insert(String::from(name), PrepassSymbol::Defined);
                    self.environment.define(String::from(name));
                }
            }
            ".cpu" | ".arch" => {
                if self.target.family == IsaFamily::Csky
                    || (directive == ".arch" && self.target.family == IsaFamily::Avr)
                {
                    self.instruction_architecture = args
                        .first()
                        .map(|arg| arg.lexeme(segment).to_ascii_lowercase());
                }
            }
            ".option" | ".attribute" => {
                if self.target.family == IsaFamily::Riscv {
                    let option = args
                        .iter()
                        .map(|t| t.lexeme(segment))
                        .collect::<String>()
                        .to_ascii_lowercase();
                    match option.as_str() {
                        "push" => self.riscv_stack.push((
                            self.instruction_architecture.clone(),
                            self.riscv_compressed,
                            self.riscv_relax,
                        )),
                        "pop" => {
                            if let Some((arch, compressed, relax)) = self.riscv_stack.pop() {
                                self.instruction_architecture = arch;
                                self.riscv_compressed = compressed;
                                self.riscv_relax = relax;
                            }
                        }
                        "relax" => self.riscv_relax = true,
                        "norelax" => self.riscv_relax = false,
                        "rvc" | "arch,+c" => self.riscv_compressed = true,
                        "norvc" => self.riscv_compressed = false,
                        _ => {
                            if let Some(arch) = option
                                .strip_prefix("arch,")
                                .or_else(|| option.strip_prefix("5,"))
                            {
                                let arch = arch.trim_matches('"');
                                self.riscv_compressed =
                                    stratum_gas_directives::riscv_arch_uses_compressed(arch);
                                self.instruction_architecture = Some(String::from(arch));
                            }
                        }
                    }
                }
            }
            ".thumb" | ".thumb_func" => {
                if self.target.family == IsaFamily::Arm {
                    self.arm_thumb = true;
                }
            }
            ".arm" => {
                if self.target.family == IsaFamily::Arm {
                    self.arm_thumb = false;
                }
            }
            ".code" if self.target.family == IsaFamily::Arm => {
                if let Some(bits) = self.eval_u64_tokens(args, segment) {
                    self.arm_thumb = bits == 16;
                }
            }
            ".byte" | ".dc.b" => self.advance_comma_data(args, 1),
            ".2byte" | ".short" | ".hword" | ".value" | ".dc.w" => self.advance_comma_data(args, 2),
            ".word" | ".dc" => {
                let width = u64::from(prepass_word_width(&self.target));
                self.advance_comma_data(args, width);
            }
            ".4byte" | ".int" | ".long" | ".single" | ".float" | ".dc.l" | ".dc.s" => {
                self.advance_comma_data(args, 4);
            }
            ".8byte" | ".quad" | ".double" | ".dc.d" => self.advance_comma_data(args, 8),
            ".dc.a" => {
                let width = u64::from(prepass_address_width(&self.target));
                self.advance_comma_data(args, width);
            }
            ".octa" => self.advance_comma_data(args, 16),
            ".ascii" => self.advance_strings(args, segment, false, 1),
            ".asciz" | ".string" | ".string8" | ".asciiz" => {
                self.advance_strings(args, segment, true, 1);
            }
            ".string16" => self.advance_strings(args, segment, true, 2),
            ".string32" => self.advance_strings(args, segment, true, 4),
            ".string64" => self.advance_strings(args, segment, true, 8),
            ".space" | ".skip" | ".zero" | ".ds.b" => self.advance_space(args, segment, 1),
            ".ds" => {
                let width = if self.target.family == IsaFamily::Z80 {
                    1
                } else {
                    2
                };
                self.advance_space(args, segment, width);
            }
            ".ds.w" => self.advance_space(args, segment, 2),
            ".ds.l" | ".ds.s" => self.advance_space(args, segment, 4),
            ".ds.d" => self.advance_space(args, segment, 8),
            ".ds.x" | ".ds.p" => self.advance_space(args, segment, 12),
            ".fill" => self.advance_fill(args, segment),
            ".dcb.b" => self.advance_dcb(args, segment, 1),
            ".dcb" | ".dcb.w" => self.advance_dcb(args, segment, 2),
            ".dcb.l" | ".dcb.s" => self.advance_dcb(args, segment, 4),
            ".dcb.d" => self.advance_dcb(args, segment, 8),
            ".dcb.x" => self.advance_dcb(args, segment, 12),
            ".uleb128" => self.advance_leb128(args, segment, false),
            ".sleb128" => self.advance_leb128(args, segment, true),
            ".balign" | ".balignw" | ".balignl" => self.advance_align(args, segment, false),
            ".p2align" | ".p2alignw" | ".p2alignl" => self.advance_align(args, segment, true),
            ".align" => {
                let power_of_two = prepass_align_is_power_of_two(&self.target);
                self.advance_align(args, segment, power_of_two);
            }
            ".org" => self.advance_org(args, segment),
            ".incbin" => {
                self.advance_incbin(args, segment, incbin);
            }
            name if name.starts_with('.') => {}
            _ => {
                if self.absolute.is_none() {
                    self.advance_instruction(first, args, segment);
                }
            }
        }
    }

    fn define_leading_labels<'a>(&mut self, statement: &'a [Token], segment: &str) -> &'a [Token] {
        let mut rest = statement;
        loop {
            // MMIX allows ':' inside symbol names, so a trailing colon is
            // part of the label token rather than a separate delimiter.
            if self.target.family == IsaFamily::Mmix
                && let Some((token, tail)) = rest.split_first()
                && token.kind == TokenKind::Symbol
                && let Some(name) = token.lexeme(segment).strip_suffix(':')
                && !name.is_empty()
            {
                self.define_label_symbol(String::from(name.strip_prefix(':').unwrap_or(name)));
                rest = tail;
                continue;
            }
            match (rest.first(), rest.get(1)) {
                (Some(name), Some(colon))
                    if name.kind == TokenKind::Symbol
                        && colon.kind == TokenKind::Colon
                        && target_instruction_head(&self.target, segment, rest).is_none() =>
                {
                    self.define_label_symbol(String::from(name.lexeme(segment)));
                    rest = rest.get(2..).unwrap_or(&[]);
                }
                (Some(number), Some(colon))
                    if number.kind == TokenKind::Integer
                        && (colon.kind == TokenKind::Colon
                            || (self.target.family == IsaFamily::Mmix
                                && colon.lexeme(segment) == ":")) =>
                {
                    if let Ok(local_num) = number.lexeme(segment).parse::<u32>() {
                        self.define_local_label(local_num);
                    }
                    rest = rest.get(2..).unwrap_or(&[]);
                }
                _ => return rest,
            }
        }
    }

    fn advance_comma_data(&mut self, args: &[Token], element_width: u64) {
        if args.is_empty() {
            return;
        }
        let count = count_comma_fields(args);
        self.advance_offset(count.saturating_mul(element_width));
    }

    fn advance_strings(&mut self, args: &[Token], segment: &str, terminate: bool, char_width: u64) {
        let mut total = 0_u64;
        for token in args {
            if token.kind == TokenKind::String
                && let Ok(bytes) = decode_string(token.lexeme(segment))
            {
                let chars = u64::try_from(bytes.len())
                    .unwrap_or(u64::MAX)
                    .saturating_add(u64::from(terminate));
                total = total.saturating_add(chars.saturating_mul(char_width));
            }
        }
        self.advance_offset(total);
    }

    fn advance_space(&mut self, args: &[Token], segment: &str, element_width: u64) {
        let first_field = split_comma_fields(args).into_iter().next().unwrap_or(&[]);
        if first_field.is_empty() {
            return;
        }
        if let Some(count) = self.eval_u64_tokens(first_field, segment) {
            self.advance_offset(count.saturating_mul(element_width));
        } else {
            self.bump_epoch();
        }
    }

    fn advance_fill(&mut self, args: &[Token], segment: &str) {
        let fields = split_comma_fields(args);
        let Some(repeat_field) = fields.first().filter(|f| !f.is_empty()) else {
            return;
        };
        let Some(repeat) = self.eval_u64_tokens(repeat_field, segment) else {
            self.bump_epoch();
            return;
        };
        let size = if let Some(field) = fields.get(1).filter(|f| !f.is_empty()) {
            let Some(v) = self.eval_u64_tokens(field, segment) else {
                self.bump_epoch();
                return;
            };
            v.min(8)
        } else {
            1
        };
        self.advance_offset(repeat.saturating_mul(size));
    }

    fn advance_dcb(&mut self, args: &[Token], segment: &str, element_width: u64) {
        let fields = split_comma_fields(args);
        let Some(count_field) = fields.first().filter(|f| !f.is_empty()) else {
            return;
        };
        if let Some(count) = self.eval_u64_tokens(count_field, segment) {
            self.advance_offset(count.saturating_mul(element_width));
        } else {
            self.bump_epoch();
        }
    }

    fn advance_leb128(&mut self, args: &[Token], segment: &str, signed: bool) {
        let file = FileId::from_raw(0);
        let mut total = 0_u64;
        for field in split_comma_fields(args) {
            if field.is_empty() {
                continue;
            }
            let Ok((expr, _)) = parse_one(field, segment, file) else {
                self.bump_epoch();
                return;
            };
            let Ok(Some(FoldValue::Absolute(value))) = self.eval_fold(&expr) else {
                self.bump_epoch();
                return;
            };
            let len = if signed {
                sleb128_len(value)
            } else if let Ok(unsigned) = u128::try_from(value) {
                uleb128_len(unsigned)
            } else {
                self.bump_epoch();
                return;
            };
            total = total.saturating_add(len as u64);
        }
        self.advance_offset(total);
    }

    fn advance_align(&mut self, args: &[Token], segment: &str, power_of_two: bool) {
        let fields = split_comma_fields(args);
        let Some(align_field) = fields.first().filter(|f| !f.is_empty()) else {
            return;
        };
        let Some(raw) = self.eval_u64_tokens(align_field, segment) else {
            self.bump_epoch();
            return;
        };
        let boundary = if power_of_two {
            if raw >= 64 {
                self.bump_epoch();
                return;
            }
            1_u64 << raw
        } else {
            raw
        };
        if boundary <= 1 || !boundary.is_power_of_two() {
            return;
        }
        if self.target.family == IsaFamily::Riscv
            && self.riscv_relax
            && self.absolute.is_none()
            && (self.current.name == ".text"
                || self.riscv_code_sections.contains(&self.current.name))
            && fields.get(1).is_none_or(|fill| fill.is_empty())
            && let Some(size) =
                stratum_gas_directives::riscv_relax_padding(boundary, self.riscv_compressed)
        {
            self.advance_offset(size);
            return;
        }
        let max_skip = if let Some(field) = fields.get(2).filter(|f| !f.is_empty()) {
            let Some(v) = self.eval_u64_tokens(field, segment) else {
                self.bump_epoch();
                return;
            };
            Some(v)
        } else {
            None
        };
        let current = self
            .absolute
            .unwrap_or_else(|| self.peek_current_section_coords().1);
        let rem = current % boundary;
        let pad = if rem == 0 { 0 } else { boundary - rem };
        if max_skip.is_none_or(|limit| pad <= limit) {
            self.advance_offset(pad);
        }
    }

    fn advance_org(&mut self, args: &[Token], segment: &str) {
        let fields = split_comma_fields(args);
        let Some(target_field) = fields.first().filter(|f| !f.is_empty()) else {
            return;
        };
        let file = FileId::from_raw(0);
        let Ok((expr, _)) = parse_one(target_field, segment, file) else {
            self.bump_epoch();
            return;
        };
        let (section_id, current_offset) = self.current_section_coords();
        let target = match self.eval_fold(&expr) {
            Ok(Some(FoldValue::Absolute(v))) => u64::try_from(v).ok(),
            Ok(Some(FoldValue::SectionRelative { section, offset })) if section == section_id => {
                u64::try_from(offset).ok()
            }
            _ => None,
        };
        if let Some(target) = target
            && target >= self.absolute.unwrap_or(current_offset)
        {
            self.set_offset(target);
        } else {
            self.bump_epoch();
        }
    }

    fn advance_incbin(
        &mut self,
        args: &[Token],
        segment: &str,
        incbin: &mut IncbinSource<'_, '_, '_>,
    ) {
        let Some(name) = args
            .first()
            .filter(|t| t.kind == TokenKind::String)
            .and_then(|first| decode_string(first.lexeme(segment)).ok())
            .and_then(|decoded| String::from_utf8(decoded).ok())
        else {
            self.bump_epoch();
            return;
        };
        let fields = split_comma_fields(args);
        let skip = match fields.get(1).filter(|f| !f.is_empty()) {
            Some(field) => match self.eval_u64_tokens(field, segment) {
                Some(v) => usize::try_from(v).ok(),
                None => None,
            },
            None => Some(0),
        };
        let count = match fields.get(2).filter(|f| !f.is_empty()) {
            Some(field) => match self.eval_u64_tokens(field, segment) {
                Some(v) => Some(usize::try_from(v).ok()),
                None => Some(None),
            },
            None => None,
        };
        let Some(skip) = skip else {
            self.bump_epoch();
            return;
        };
        let file_len = match incbin {
            IncbinSource::Mut(includes, cache) => includes.load_incbin_bytes(&name, cache),
            IncbinSource::ReadOnly(cache) => cache
                .get(&name)
                .and_then(|res| res.as_ref().ok().map(Vec::len)),
            IncbinSource::None => None,
        };
        let Some(file_len) = file_len else {
            self.bump_epoch();
            return;
        };
        if skip > file_len {
            self.bump_epoch();
            return;
        }
        let available = file_len - skip;
        let take = match count {
            Some(Some(requested)) => requested.min(available),
            Some(None) => {
                self.bump_epoch();
                return;
            }
            None => available,
        };
        self.advance_offset(u64::try_from(take).unwrap_or(u64::MAX));
    }

    fn advance_instruction(&mut self, first: &Token, args: &[Token], segment: &str) {
        let mnemonic = first.lexeme(segment);
        let operands = match (args.first(), args.last()) {
            (Some(start), Some(end)) => {
                let s = usize::try_from(start.span.start()).unwrap_or(0);
                let e = usize::try_from(end.span.end()).unwrap_or(s);
                segment.get(s..e).unwrap_or("").trim()
            }
            _ => "",
        };
        let encoder = GasEncoder {
            target: self.target.clone(),
        };
        let context = InstructionContext {
            mode: (self.target.family == IsaFamily::Arm && self.arm_thumb).then_some("thumb"),
            architecture: self.instruction_architecture.as_deref(),
            extensions: if self.riscv_compressed {
                &[String::from("rvc")]
            } else {
                &[]
            },
        };
        let resolve = |name: &str| self.resolve_absolute(name);
        if let Some(encoded) = encoder.encode_with_symbols(mnemonic, operands, context, &resolve) {
            self.advance_offset(u64::try_from(encoded.bytes.len()).unwrap_or(0));
        } else {
            self.bump_epoch();
        }
    }
}

fn replace_dot_with_integer(expr: &GasExpr, value: i128) -> GasExpr {
    match expr {
        GasExpr::Dot(_) => GasExpr::Integer(value),
        GasExpr::Unary { op, expr } => GasExpr::Unary {
            op: *op,
            expr: alloc::boxed::Box::new(replace_dot_with_integer(expr, value)),
        },
        GasExpr::Binary { op, lhs, rhs } => GasExpr::Binary {
            op: *op,
            lhs: alloc::boxed::Box::new(replace_dot_with_integer(lhs, value)),
            rhs: alloc::boxed::Box::new(replace_dot_with_integer(rhs, value)),
        },
        GasExpr::Reloc {
            modifier,
            expr,
            span,
        } => GasExpr::Reloc {
            modifier: modifier.clone(),
            expr: alloc::boxed::Box::new(replace_dot_with_integer(expr, value)),
            span: *span,
        },
        GasExpr::Integer(_) | GasExpr::BigInteger(_) | GasExpr::Symbol { .. } => expr.clone(),
    }
}

fn parse_local_backward_ref(name: &str) -> Option<u32> {
    let digits = name.strip_suffix('b').or_else(|| name.strip_suffix('B'))?;
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn expr_needs_prepass_fold(expr: &GasExpr, prepass: &PrepassEnvironment) -> bool {
    match expr {
        GasExpr::Dot(_) => true,
        GasExpr::Symbol { name, .. } => {
            parse_local_backward_ref(name).is_some()
                || matches!(
                    prepass.symbols.get(name),
                    Some(PrepassSymbol::Eqv(_) | PrepassSymbol::SectionRelative { .. })
                )
        }
        GasExpr::Unary { expr, .. } | GasExpr::Reloc { expr, .. } => {
            expr_needs_prepass_fold(expr, prepass)
        }
        GasExpr::Binary { lhs, rhs, .. } => {
            expr_needs_prepass_fold(lhs, prepass) || expr_needs_prepass_fold(rhs, prepass)
        }
        GasExpr::Integer(_) | GasExpr::BigInteger(_) => false,
    }
}

fn expr_combines_different_section_names(expr: &GasExpr, prepass: &PrepassEnvironment) -> bool {
    use stratum_gas_expr::{BinaryOp, UnaryOp};
    fn side_section<'a>(expr: &'a GasExpr, prepass: &'a PrepassEnvironment) -> Option<&'a str> {
        match expr {
            GasExpr::Dot(_) if prepass.absolute.is_none() => Some(prepass.current.name.as_str()),
            GasExpr::Symbol { name, .. } => prepass.symbol_section_name(name),
            GasExpr::Unary {
                op: UnaryOp::Pos,
                expr,
            } => side_section(expr, prepass),
            _ => None,
        }
    }
    match expr {
        GasExpr::Binary { op, lhs, rhs } => {
            let crosses = matches!(
                op,
                BinaryOp::Sub
                    | BinaryOp::Eq
                    | BinaryOp::Ne
                    | BinaryOp::Lt
                    | BinaryOp::Gt
                    | BinaryOp::Le
                    | BinaryOp::Ge
            ) && side_section(lhs, prepass)
                .zip(side_section(rhs, prepass))
                .is_some_and(|(left, right)| left != right);
            crosses
                || expr_combines_different_section_names(lhs, prepass)
                || expr_combines_different_section_names(rhs, prepass)
        }
        GasExpr::Unary { expr, .. } | GasExpr::Reloc { expr, .. } => {
            expr_combines_different_section_names(expr, prepass)
        }
        GasExpr::Integer(_) | GasExpr::BigInteger(_) | GasExpr::Symbol { .. } | GasExpr::Dot(_) => {
            false
        }
    }
}

fn is_numeric_conditional_keyword(keyword: &str) -> bool {
    keyword.eq_ignore_ascii_case(".if")
        || keyword.eq_ignore_ascii_case(".ifne")
        || keyword.eq_ignore_ascii_case(".ifeq")
        || keyword.eq_ignore_ascii_case(".ifgt")
        || keyword.eq_ignore_ascii_case(".ifge")
        || keyword.eq_ignore_ascii_case(".iflt")
        || keyword.eq_ignore_ascii_case(".ifle")
        || keyword.eq_ignore_ascii_case(".elseif")
}

fn segment_terminator(segment: &str, syntax: Syntax) -> &str {
    if segment.ends_with("\r\n") {
        "\r\n"
    } else if segment.ends_with('\n') {
        "\n"
    } else if let Some(last) = segment.chars().next_back()
        && syntax.is_statement_separator(last)
    {
        segment
            .get(segment.len().saturating_sub(last.len_utf8())..)
            .unwrap_or("")
    } else {
        ""
    }
}

fn prepare_conditional_segment(
    segment: &str,
    prepass: &PrepassEnvironment,
    syntax: Syntax,
) -> ConditionalEval {
    let file = FileId::from_raw(0);
    let Ok(tokens) = lex(segment, file, syntax) else {
        return ConditionalEval::Passthrough;
    };
    let Some(first) = tokens.first().filter(|t| t.kind == TokenKind::Symbol) else {
        return ConditionalEval::Passthrough;
    };
    let rest = tokens.get(1..).unwrap_or(&[]);
    let keyword = first.lexeme(segment);
    if !is_numeric_conditional_keyword(keyword) {
        return ConditionalEval::Passthrough;
    }
    let Ok((expr, consumed)) = parse_one(rest, segment, file) else {
        return ConditionalEval::Passthrough;
    };
    if rest
        .get(consumed..)
        .unwrap_or(&[])
        .iter()
        .any(|token| !matches!(token.kind, TokenKind::Newline | TokenKind::Eof))
    {
        return ConditionalEval::Passthrough;
    }
    if !expr_needs_prepass_fold(&expr, prepass) {
        return ConditionalEval::Passthrough;
    }
    if expr_combines_different_section_names(&expr, prepass) {
        return ConditionalEval::DifferentSections;
    }
    match prepass.eval_fold(&expr) {
        Ok(Some(FoldValue::Absolute(value))) => {
            let ending = segment_terminator(segment, syntax);
            ConditionalEval::Rewritten(format!("{keyword} {value}{ending}"))
        }
        Ok(Some(FoldValue::SectionRelative { .. }) | None) | Err(_) => ConditionalEval::Passthrough,
    }
}

fn parse_section_name_token(token: Option<&Token>, segment: &str) -> Option<String> {
    let token = token?;
    match token.kind {
        TokenKind::Symbol => Some(String::from(token.lexeme(segment))),
        TokenKind::String => decode_string(token.lexeme(segment))
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok()),
        _ => None,
    }
}

fn parse_pushsection_subsection(
    args: &[Token],
    segment: &str,
    prepass: &PrepassEnvironment,
) -> u64 {
    let fields = split_comma_fields(args);
    let Some(second) = fields.get(1).filter(|f| !f.is_empty()) else {
        return 0;
    };
    if second.first().is_some_and(|t| t.kind == TokenKind::String) {
        return 0;
    }
    prepass.eval_u64_tokens(second, segment).unwrap_or(0)
}

fn split_comma_fields(tokens: &[Token]) -> Vec<&[Token]> {
    let mut fields = Vec::new();
    let mut start = 0_usize;
    for (index, token) in tokens.iter().enumerate() {
        if token.kind == TokenKind::Comma {
            fields.push(tokens.get(start..index).unwrap_or(&[]));
            start = index.saturating_add(1);
        }
    }
    fields.push(tokens.get(start..).unwrap_or(&[]));
    fields
}

fn count_comma_fields(tokens: &[Token]) -> u64 {
    tokens
        .iter()
        .filter(|token| token.kind == TokenKind::Comma)
        .count()
        .saturating_add(1) as u64
}

fn uleb128_len(mut value: u128) -> usize {
    let mut len = 1_usize;
    while value > 0x7f {
        value >>= 7;
        len = len.saturating_add(1);
    }
    len
}

fn sleb128_len(mut value: i128) -> usize {
    let mut len = 0_usize;
    loop {
        let byte = value.to_le_bytes()[0] & 0x7f;
        value >>= 7;
        len = len.saturating_add(1);
        if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
            return len;
        }
    }
}

const fn prepass_word_width(target: &AsmTarget) -> u8 {
    match target.family {
        IsaFamily::Arm
        | IsaFamily::Aarch64
        | IsaFamily::Arc
        | IsaFamily::Bpf
        | IsaFamily::Csky
        | IsaFamily::D30v
        | IsaFamily::Dlx
        | IsaFamily::Epiphany
        | IsaFamily::Fr30
        | IsaFamily::Frv
        | IsaFamily::Hexagon
        | IsaFamily::Iq2000
        | IsaFamily::Kvx
        | IsaFamily::Lm32
        | IsaFamily::LoongArch
        | IsaFamily::M32c
        | IsaFamily::M32r
        | IsaFamily::Mep
        | IsaFamily::Mips
        | IsaFamily::Microblaze
        | IsaFamily::Mt
        | IsaFamily::PaRisc
        | IsaFamily::Riscv
        | IsaFamily::Sparc
        | IsaFamily::Xtensa => 4,
        _ => 2,
    }
}

const fn prepass_address_width(target: &AsmTarget) -> u8 {
    if let Some(spec) = target.spec {
        return spec.ptr_width.bytes();
    }
    match target.family {
        IsaFamily::Aarch64
        | IsaFamily::Alpha
        | IsaFamily::Bpf
        | IsaFamily::Ia64
        | IsaFamily::Kvx
        | IsaFamily::LoongArch
        | IsaFamily::Mmix
        | IsaFamily::SystemZ => 8,
        IsaFamily::Avr
        | IsaFamily::H8300
        | IsaFamily::I8085
        | IsaFamily::Ip2k
        | IsaFamily::M6800
        | IsaFamily::M6805
        | IsaFamily::M6809
        | IsaFamily::M68hc11
        | IsaFamily::Mcs48
        | IsaFamily::Mcs51
        | IsaFamily::Mos6502
        | IsaFamily::Msp430
        | IsaFamily::Pdp11
        | IsaFamily::Z80 => 2,
        _ => 4,
    }
}

const fn prepass_align_is_power_of_two(target: &AsmTarget) -> bool {
    !matches!(
        target.family,
        IsaFamily::X86
            | IsaFamily::Arc
            | IsaFamily::Bfin
            | IsaFamily::Cr16
            | IsaFamily::Crx
            | IsaFamily::Ia64
            | IsaFamily::Iq2000
            | IsaFamily::Kvx
            | IsaFamily::Lm32
            | IsaFamily::M68k
            | IsaFamily::PaRisc
            | IsaFamily::Sparc
            | IsaFamily::SystemZ
            | IsaFamily::Xtensa
            | IsaFamily::Other(_)
    )
}

type IncbinCache = BTreeMap<String, Result<Vec<u8>, String>>;

enum IncbinSource<'a, 'b, 'c> {
    Mut(&'a mut IncludeExpansion<'b, 'c>, &'a mut IncbinCache),
    ReadOnly(&'a IncbinCache),
    None,
}

#[cfg(test)]
fn update_environment(segment: &str, environment: &mut stratum_gas_conditionals::Environment) {
    let mut prepass = PrepassEnvironment::from_environment(
        environment.clone(),
        AsmTarget::from_spec(TargetSpec::x86_64()),
    );
    let mut incbin = IncbinSource::None;
    prepass.update_segment(segment, Syntax::gnu_default(), &mut incbin);
    *environment = prepass.environment;
}

fn split_name_and_args<'a>(args: &'a [Token], segment: &'a str) -> Option<(&'a str, &'a [Token])> {
    let (first, rest) = args.split_first()?;
    if first.kind != TokenKind::Symbol {
        return None;
    }
    let tail = match rest.split_first() {
        None => &[][..],
        Some((sep, tail)) if sep.kind == TokenKind::Comma => tail,
        Some(_) => return None,
    };
    Some((first.lexeme(segment), tail))
}

fn failed(
    target: AsmTarget,
    diagnostics: Vec<Diagnostic>,
    included_sources: Vec<IncludedSource>,
) -> PipelineResult {
    PipelineResult {
        module: AsmModule::new(target),
        layout: empty_layout(),
        diagnostics,
        included_sources,
    }
}

fn empty_layout() -> Layout {
    Layout {
        section_sizes: BTreeMap::new(),
        item_offsets: BTreeMap::new(),
        symbol_values: BTreeMap::new(),
        fixups: Vec::new(),
        materialized_data_values: BTreeMap::new(),
    }
}

#[derive(Debug)]
struct EncoderDiagnosticSink {
    entries: Vec<Diagnostic>,
    remaining: usize,
    truncated: bool,
    reserve_amount: usize,
    terminal_reserve_amount: usize,
}

impl EncoderDiagnosticSink {
    const fn with_limit(limit: usize) -> Self {
        Self {
            entries: Vec::new(),
            remaining: limit.saturating_sub(1),
            truncated: false,
            reserve_amount: 1,
            terminal_reserve_amount: 1,
        }
    }

    fn push(&mut self, span: Span, build: impl FnOnce() -> Diagnostic) -> bool {
        if self.truncated {
            return false;
        }
        if self.remaining == 0 {
            self.truncate(span);
            return false;
        }
        let reserve_amount = self.reserve_amount;
        if self.entries.try_reserve(reserve_amount).is_err() {
            self.truncate(span);
            return false;
        }
        self.entries.push(build());
        self.remaining -= 1;
        true
    }

    fn truncate(&mut self, span: Span) {
        if self.truncated {
            return;
        }
        self.truncated = true;
        let marker = || {
            Diagnostic::error(ENCODER_DIAGNOSTIC_LIMIT_MESSAGE)
                .with_label(Label::new(span, "further encoder errors suppressed"))
        };
        let reserve_amount = self.terminal_reserve_amount;
        if self.entries.try_reserve(reserve_amount).is_ok() {
            self.entries.push(marker());
        } else if let Some(last) = self.entries.last_mut() {
            // Reuse an already allocated vector slot if the terminal reserve itself fails.
            *last = marker();
        }
    }

    fn into_vec(self) -> Vec<Diagnostic> {
        self.entries
    }
}

fn collect_encoder_diagnostics(module: &AsmModule, encoder: &GasEncoder) -> Vec<Diagnostic> {
    collect_encoder_diagnostics_with_limit(module, encoder, MAX_ENCODER_DIAGNOSTICS)
}

fn collect_encoder_diagnostics_with_limit(
    module: &AsmModule,
    encoder: &GasEncoder,
    limit: usize,
) -> Vec<Diagnostic> {
    let mut diagnostics = EncoderDiagnosticSink::with_limit(limit);
    for (item_id, item) in module.items() {
        let AsmItem::Instruction(instruction) = item else {
            continue;
        };
        if instruction.encoding.is_some() {
            continue;
        }
        let mnemonic = module.resolve(instruction.mnemonic).unwrap_or("<invalid>");
        let operands = instruction
            .operands
            .first()
            .and_then(|operand| match operand {
                Operand::Opaque(text) => module.resolve(*text).ok(),
                _ => None,
            })
            .unwrap_or("");
        let (reason, label) = match encoder.attempt(mnemonic, operands) {
            EncodingAttempt::Rejected(reason) => {
                (reason, "registered encoder rejected this instruction")
            }
            EncodingAttempt::Unavailable => (
                format!(
                    "no production GAS instruction adapter is registered for target `{}`",
                    encoder.target.family.name()
                ),
                "no production encoder is registered for this target",
            ),
            EncodingAttempt::Encoded(_) => continue,
        };
        let spelling = if operands.is_empty() {
            String::from(mnemonic)
        } else {
            format!("{mnemonic} {operands}")
        };
        let span = module.span(item_id);
        if !diagnostics.push(span, || {
            Diagnostic::error(format!(
                "instruction encoder rejected `{spelling}`: {reason}"
            ))
            .with_label(Label::new(span, label))
        }) {
            break;
        }
    }
    diagnostics.into_vec()
}

fn make_rejected_instructions_emittable(module: &mut AsmModule, encoder: &GasEncoder) {
    let rejected = module
        .items()
        .filter_map(|(item_id, item)| {
            let AsmItem::Instruction(instruction) = item else {
                return None;
            };
            if instruction.encoding.is_some() {
                return None;
            }
            let mnemonic = module.resolve(instruction.mnemonic).ok()?;
            let operands = instruction
                .operands
                .first()
                .and_then(|operand| match operand {
                    Operand::Opaque(text) => module.resolve(*text).ok(),
                    _ => None,
                })
                .unwrap_or("");
            matches!(
                encoder.attempt(mnemonic, operands),
                EncodingAttempt::Rejected(_)
            )
            .then_some(item_id)
        })
        .collect::<Vec<_>>();
    clear_rejected_instruction_encodings(module, &rejected);
}

fn clear_rejected_instruction_encodings(module: &mut AsmModule, item_ids: &[AsmItemId]) {
    for &item_id in item_ids {
        if let Some(AsmItem::Instruction(instruction)) = module.get_item_mut(item_id) {
            instruction.encoding = Some(InstructionEncoding {
                bytes: Vec::new(),
                canonical: false,
            });
        }
    }
}

fn make_partial_writer_compatible(module: &mut AsmModule) {
    let sections = module
        .sections()
        .map(|(_, section)| (section.kind == SectionKind::Bss, section.items.clone()))
        .collect::<Vec<_>>();
    make_partial_writer_items_compatible(module, sections);
}

fn make_partial_writer_items_compatible(
    module: &mut AsmModule,
    sections: Vec<(bool, Vec<AsmItemId>)>,
) {
    for (nobits, item_ids) in sections {
        for item_id in item_ids {
            if let Some(item) = module.get_item_mut(item_id) {
                if nobits {
                    match item {
                        AsmItem::Label(_) | AsmItem::FileLine(_) => {}
                        AsmItem::Align(align) => align.fill = None,
                        _ => {
                            let size = partial_item_size(item).unwrap_or(0);
                            *item = AsmItem::Data(Data {
                                values: vec![DataValue::ZeroFill(size)],
                            });
                        }
                    }
                    continue;
                }
                match item {
                    AsmItem::Instruction(instruction) if instruction.encoding.is_none() => {
                        instruction.encoding = Some(InstructionEncoding {
                            bytes: Vec::new(),
                            canonical: false,
                        });
                    }
                    AsmItem::Directive(_) => {
                        *item = AsmItem::Data(Data { values: Vec::new() });
                    }
                    AsmItem::OpaqueBytes(bytes) => {
                        *item = AsmItem::Data(Data::bytes(core::mem::take(bytes)));
                    }
                    _ => {}
                }
            }
        }
    }
}

fn partial_item_size(item: &AsmItem) -> Option<u64> {
    match item {
        AsmItem::Data(data) => data.values.iter().try_fold(0_u64, |total, value| {
            let size = match value {
                DataValue::Bytes(bytes) => u64::try_from(bytes.len()).ok()?,
                DataValue::Integer { width, .. } => u64::from(*width),
                DataValue::ZeroFill(count) => *count,
            };
            total.checked_add(size)
        }),
        AsmItem::Instruction(instruction) => instruction
            .encoding
            .as_ref()
            .and_then(|encoding| u64::try_from(encoding.bytes.len()).ok()),
        AsmItem::OpaqueBytes(bytes) => u64::try_from(bytes.len()).ok(),
        AsmItem::Label(_) | AsmItem::Align(_) | AsmItem::Directive(_) | AsmItem::FileLine(_) => {
            Some(0)
        }
    }
}

/// Keep enough headroom for encoded instructions and ELF metadata under the emitter's 64 MiB
/// file-image limit. Partial output intentionally prioritizes a valid diagnostic artifact over
/// retaining an unbounded source-controlled data item.
const MAX_PARTIAL_DATA_BYTES: u64 = 32 * 1024 * 1024;

fn bound_partial_materialization(module: &mut AsmModule) {
    let item_ids = module.items().map(|(id, _)| id).collect::<Vec<_>>();
    bound_partial_items(module, &item_ids);
}

fn bound_partial_items(module: &mut AsmModule, item_ids: &[AsmItemId]) {
    let mut remaining = MAX_PARTIAL_DATA_BYTES;
    for &item_id in item_ids {
        if let Some(item) = module.get_item_mut(item_id) {
            let upper_bound = match item {
                AsmItem::Data(_) => partial_item_size(item),
                AsmItem::Align(align) => Some(align.bytes.saturating_sub(1)),
                _ => continue,
            };
            match upper_bound {
                Some(size) if size <= remaining => remaining -= size,
                _ => discard_partial_item(item),
            }
        }
    }
}

fn discard_layout_sensitive_items(module: &mut AsmModule) {
    let item_ids = module.items().map(|(id, _)| id).collect::<Vec<_>>();
    for item_id in item_ids {
        if let Some(item @ (AsmItem::Data(_) | AsmItem::Align(_))) = module.get_item_mut(item_id) {
            discard_partial_item(item);
        }
    }
}

fn discard_partial_item(item: &mut AsmItem) {
    if let AsmItem::Data(data) = item {
        data.values.clear();
    } else if let AsmItem::Align(align) = item {
        align.bytes = 1;
        align.fill = None;
    }
}

fn macro_diagnostic(err: &MacroError) -> Diagnostic {
    Diagnostic::error(format!("macro expansion failed: {err}"))
}

fn interleave_diagnostic(error: InterleaveError) -> Diagnostic {
    match error {
        InterleaveError::Macro { error, span } => macro_diagnostic(&error).with_label(Label::new(
            span,
            "macro expansion failed while processing this source",
        )),
        InterleaveError::MacroLimit { span } => {
            Diagnostic::error("macro preprocessing exceeds resource limit").with_label(Label::new(
                span,
                "macro preprocessing stopped while processing this source",
            ))
        }
        InterleaveError::Conditional(error) => conditional_diagnostic(error),
        InterleaveError::OriginLimit => {
            Diagnostic::error("preprocessing source map exceeds resource limit")
        }
        InterleaveError::InputLimit => {
            Diagnostic::error("buffered preprocessing input exceeds resource limit")
        }
        InterleaveError::ErrorLimit => {
            Diagnostic::error("too many preprocessing errors; stopping after bounded recovery")
        }
    }
}

fn conditional_diagnostic(err: ConditionalError) -> Diagnostic {
    Diagnostic::error(format!("conditional assembly failed: {err}"))
        .with_label(Label::new(err.span, err.kind.message()))
}

fn conditional_warning_diagnostic(warning: ConditionalWarning) -> Diagnostic {
    Diagnostic::warning(warning.kind.message())
        .with_label(Label::new(warning.span, warning.kind.message()))
}

fn macro_warning_diagnostic(warning: LocatedMacroWarning) -> Diagnostic {
    Diagnostic::warning(warning.warning.kind.message())
        .with_label(Label::new(warning.span, warning.warning.kind.message()))
}

fn layout_diagnostic(err: LayoutError) -> Diagnostic {
    Diagnostic::error(format!("layout failed: {}", err.message()))
}

#[cfg(test)]
mod tests {
    use super::{
        ENCODER_DIAGNOSTIC_LIMIT_MESSAGE, EncodedInstruction, EncoderDiagnosticSink,
        EncodingAttempt, GasEncoder, IncludeDirective, IncludeExpansion, IncludeFile,
        InterleaveError, InterleaveLimits, LocalFixupAction, LocalInstructionFixup,
        MAX_ENCODER_DIAGNOSTICS, MAX_PREPROCESSING_ERRORS, MIPS_REORDER_UNSUPPORTED_MESSAGE,
        MIPS_ROTR_REQUIRES_R2_MESSAGE, OriginMap, OriginSearchBudget, PreprocessingErrors,
        RelaxedBranchEncoder, Syntax, append_pending, apply_mips_endianness,
        apply_target_relocation_conventions, assemble, assemble_impl_with_layout,
        assemble_with_includes, bound_partial_items, bound_partial_materialization,
        bounded_macro_warning_span, canonical_adapter_spec, classify_macro_observation,
        collect_encoder_diagnostics, collect_encoder_diagnostics_with_limit,
        collect_macro_warnings, collect_macro_warnings_with_reserve,
        converge_branch_layout_with_limit, find_source_fragment, finish_mips_attempt,
        include_error_source, instruction_bytes_mut, instruction_uses_explicit_plt,
        interleave_diagnostic, interleaved_source_with_limits,
        interleaved_source_with_loader_and_limits, limited_expanded_origins, local_symbol_index,
        local_target, logical_segments, make_partial_writer_compatible,
        make_partial_writer_items_compatible, make_rejected_instructions_emittable,
        mips_architecture_supports_rotr, operand_warning_mnemonic_known, original_span,
        parse_include, patch_aarch64_adr, patch_aarch64_branch, patch_arm_branch,
        patch_local_instruction, patch_m68k_pc16, patch_mips_jump, patch_riscv_branch,
        patch_riscv_jal, patch_x86_local, pipeline_lay_out, pipeline_lay_out_and_apply,
        pipeline_resolve_local_control_flow, read_word, relax_x86_local_branches, remap_span,
        reserve_located_macro_warnings, reserve_pending_input, resolve_local_control_flow,
        shorten_x86_encoding, substitution_template, syntax_for_target,
        transformed_origins_with_run_limit, update_environment, validate_adapter_target,
        validate_instruction_context, without_line_continuations, write_word,
        x86_directive_relaxation_pass_limit, x86_is_short_branch, x86_short_form,
    };
    use crate::Options;
    use crate::alloc_prelude::*;
    use alloc::collections::BTreeMap;
    use core::cell::Cell;
    use core::fmt::Write;
    use stratum_asm::{
        Align, AsmBridge, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSymbol, AsmTarget, Data,
        DataValue, Directive, Expr, FileLine, Fixup, Instruction, InstructionEncoding, IsaFamily,
        ObjectLowering, Operand,
    };
    use stratum_asm_targets::backend_for_family;
    use stratum_diagnostics::{Diagnostic, FileId, Span};
    use stratum_elf::{ElfFile, ElfRelocationType, ElfSectionType};
    use stratum_gas_expr::EvalWarning;
    use stratum_gas_layout::{Error as LayoutError, Layout};
    use stratum_gas_macros::{ExpansionOriginRun, MacroWarning, Macros};
    use stratum_oir::{
        Architecture, BinaryFormat, ELF_EF_KVX_KV3_V2_64, Endianness, RelocKind, SectionFlags,
        SectionKind, SymbolBinding, SymbolFlags, SymbolKind, TargetSpec,
    };

    fn target() -> AsmTarget {
        AsmTarget::new(IsaFamily::X86)
    }

    fn item_instruction_bytes(item: &AsmItem) -> Option<&[u8]> {
        match item {
            AsmItem::Instruction(instruction) => instruction
                .encoding
                .as_ref()
                .map(|encoding| encoding.bytes.as_slice()),
            _ => None,
        }
    }

    fn encoding_attempt_bytes(attempt: EncodingAttempt) -> Option<Result<Vec<u8>, String>> {
        match attempt {
            EncodingAttempt::Encoded(encoded) => Some(Ok(encoded.bytes)),
            EncodingAttempt::Rejected(reason) => Some(Err(reason)),
            EncodingAttempt::Unavailable => None,
        }
    }

    fn local_fixup_fixture(
        family: IsaFamily,
        bytes: Option<Vec<u8>>,
        kind: RelocKind,
        target_offset: u64,
        addend: i64,
    ) -> (AsmModule, Layout, LocalInstructionFixup) {
        let mut module = AsmModule::new(AsmTarget::new(family));
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = module.intern("branch").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = bytes.map(|bytes| InstructionEncoding {
            bytes,
            canonical: true,
        });
        let item = module
            .add_item(
                section,
                AsmItem::Instruction(instruction),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let fixup = Fixup {
            section,
            item,
            offset: 0,
            width: 4,
            target: Expr::Integer(0),
            kind,
            addend,
        };
        let id = module.add_fixup(fixup.clone()).unwrap();
        let layout = Layout {
            section_sizes: BTreeMap::from([(section, 4)]),
            item_offsets: BTreeMap::from([(item, 0)]),
            symbol_values: BTreeMap::new(),
            fixups: Vec::new(),
            materialized_data_values: BTreeMap::new(),
        };
        let local = LocalInstructionFixup {
            id,
            fixup,
            target: stratum_gas_layout::SymbolValue {
                section,
                offset: target_offset,
            },
        };
        (module, layout, local)
    }

    fn local_resolution_fixture(
        family: IsaFamily,
        bytes: Vec<u8>,
        kind: RelocKind,
        target_before: bool,
        padding: u64,
    ) -> (AsmModule, stratum_asm::FixupId, AsmItemId) {
        let mut module = AsmModule::new(AsmTarget::new(family));
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        if target_before && padding != 0 {
            module
                .add_item(
                    section,
                    AsmItem::Data(Data {
                        values: vec![DataValue::ZeroFill(padding)],
                    }),
                    Span::point(FileId::from_raw(0), 0),
                )
                .unwrap();
        }
        let target_name = module.intern(".Ltarget").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name: target_name,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        if target_before {
            module
                .add_item(
                    section,
                    AsmItem::Label(symbol),
                    Span::point(FileId::from_raw(0), 1),
                )
                .unwrap();
        }
        let mnemonic = module.intern("branch").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes,
            canonical: true,
        });
        let item = module
            .add_item(
                section,
                AsmItem::Instruction(instruction),
                Span::point(FileId::from_raw(0), 2),
            )
            .unwrap();
        if !target_before {
            if padding != 0 {
                module
                    .add_item(
                        section,
                        AsmItem::Data(Data {
                            values: vec![DataValue::ZeroFill(padding)],
                        }),
                        Span::point(FileId::from_raw(0), 3),
                    )
                    .unwrap();
            }
            module
                .add_item(
                    section,
                    AsmItem::Label(symbol),
                    Span::point(FileId::from_raw(0), 4),
                )
                .unwrap();
        }
        let fixup = module
            .add_fixup(Fixup {
                section,
                item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(target_name),
                kind,
                addend: if family == IsaFamily::X86 { -4 } else { 0 },
            })
            .unwrap();
        (module, fixup, item)
    }

    #[test]
    fn aarch64_adr_and_m68k_pc16_patchers_cover_bounds_and_byte_orders() {
        assert_eq!(
            super::default_target_endian(IsaFamily::M68k),
            Endianness::Big
        );
        let mut adr = 0x1000_0000_u32.to_le_bytes();
        assert!(patch_aarch64_adr(&mut adr, 8, 0, 0, Endianness::Little));
        assert_eq!(adr, 0x1000_0040_u32.to_le_bytes());
        let mut adr = 0x1000_0000_u32.to_be_bytes();
        assert!(patch_aarch64_adr(&mut adr, 0, 0, 4, Endianness::Big));
        assert_eq!(adr, 0x10ff_ffe0_u32.to_be_bytes());
        assert!(!patch_aarch64_adr(
            &mut adr,
            1_u64 << 20,
            0,
            0,
            Endianness::Big
        ));
        assert!(!patch_aarch64_adr(&mut [0; 3], 0, 0, 0, Endianness::Little));

        let mut m68k = [0x60, 0, 0, 0];
        assert!(patch_m68k_pc16(&mut m68k, 6, 0, 0, 2, Endianness::Big));
        assert_eq!(m68k, [0x60, 0, 0, 4]);
        let mut m68k = [0; 2];
        assert!(patch_m68k_pc16(&mut m68k, 0, 0, 0, 0, Endianness::Little));
        assert_eq!(m68k, [0, 0]);
        assert!(!patch_m68k_pc16(
            &mut m68k,
            0,
            0,
            0,
            u64::MAX,
            Endianness::Big
        ));
        assert!(!patch_m68k_pc16(&mut m68k, 0, 0, 0, 1, Endianness::Big));
        assert!(!patch_m68k_pc16(
            &mut m68k,
            u64::MAX,
            0,
            0,
            0,
            Endianness::Big
        ));
    }

    #[test]
    fn local_control_flow_patchers_cover_success_bounds_and_byte_orders() {
        assert_eq!(
            super::default_target_endian(IsaFamily::Mips),
            Endianness::Big
        );
        assert_eq!(
            super::default_target_endian(IsaFamily::X86),
            Endianness::Little
        );
        assert_eq!(
            read_word(&[0x78, 0x56, 0x34, 0x12], Endianness::Little),
            Some(0x1234_5678)
        );
        assert_eq!(
            read_word(&[0x12, 0x34, 0x56, 0x78], Endianness::Big),
            Some(0x1234_5678)
        );
        assert_eq!(read_word(&[0; 3], Endianness::Little), None);
        let mut word = [0; 4];
        assert!(write_word(&mut word, 0x1234_5678, Endianness::Big));
        assert_eq!(word, [0x12, 0x34, 0x56, 0x78]);
        assert!(!write_word(&mut [0; 3], 1, Endianness::Little));

        let mut bytes = [0; 4];
        assert!(patch_aarch64_branch(
            &mut bytes,
            4,
            0,
            0,
            Endianness::Little
        ));
        assert!(!patch_aarch64_branch(
            &mut bytes,
            1,
            0,
            0,
            Endianness::Little
        ));
        assert!(!patch_aarch64_branch(
            &mut bytes,
            1_u64 << 28,
            0,
            0,
            Endianness::Little
        ));
        assert!(!patch_aarch64_branch(
            &mut [0; 3],
            4,
            0,
            0,
            Endianness::Little
        ));

        let mut bytes = [0; 4];
        assert!(patch_arm_branch(&mut bytes, 8, 0, 0, Endianness::Little));
        assert!(!patch_arm_branch(&mut bytes, 9, 0, 0, Endianness::Little));
        assert!(!patch_arm_branch(
            &mut bytes,
            0x200_0008,
            0,
            0,
            Endianness::Little
        ));
        assert!(!patch_arm_branch(&mut [0; 3], 8, 0, 0, Endianness::Little));

        let mut bytes = [0; 4];
        assert!(patch_mips_jump(&mut bytes, 4, 0, Endianness::Big));
        assert!(!patch_mips_jump(&mut bytes, 0, -1, Endianness::Big));
        assert!(!patch_mips_jump(&mut bytes, 2, 0, Endianness::Big));
        assert!(!patch_mips_jump(&mut [0; 3], 4, 0, Endianness::Big));

        let mut bytes = [0; 4];
        assert!(patch_riscv_jal(&mut bytes, 2, 0, 0, Endianness::Little));
        assert!(!patch_riscv_jal(&mut bytes, 1, 0, 0, Endianness::Little));
        assert!(!patch_riscv_jal(
            &mut bytes,
            0x10_0000,
            0,
            0,
            Endianness::Little
        ));
        assert!(!patch_riscv_jal(&mut [0; 3], 2, 0, 0, Endianness::Little));

        let mut bytes = [0; 4];
        assert!(patch_riscv_branch(&mut bytes, 2, 0, 0, Endianness::Little));
        assert!(!patch_riscv_branch(&mut bytes, 1, 0, 0, Endianness::Little));
        assert!(!patch_riscv_branch(
            &mut bytes,
            4096,
            0,
            0,
            Endianness::Little
        ));
        assert!(!patch_riscv_branch(
            &mut [0; 3],
            2,
            0,
            0,
            Endianness::Little
        ));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one warning-sink test covers allocation bounds and both source-origin modes"
    )]
    fn macro_warning_collection_is_bounded_and_maps_outer_and_included_sources() {
        let outer = MacroWarning {
            kind: EvalWarning::DivideByZero,
            origin: 0,
            start: 1,
            end: 4,
        };
        let mut destination = Vec::new();
        let mut remaining = 2;
        assert!(
            collect_macro_warnings(
                &mut destination,
                &[outer],
                "x1/0",
                "x1/0",
                9,
                13,
                13,
                Syntax::gnu_default(),
                None,
                &mut remaining,
            )
            .is_ok()
        );
        let outer_warning = destination.first().copied().unwrap();
        let outer_span = outer_warning.span;
        assert_eq!(outer_span, Span::new(FileId::from_raw(0), 10, 13));
        let diagnostic = super::macro_warning_diagnostic(outer_warning);
        assert!(diagnostic.message().contains("division"));

        let mut loader = |name: &str, _max_bytes: usize| Ok(IncludeFile::new(name, name, "abc"));
        let mut includes =
            IncludeExpansion::new(&mut loader, Syntax::gnu_default(), usize::MAX, 8, 8);
        assert!(includes.inject(".include \"one.s\"\n", 0).is_some());
        let included_warning = MacroWarning {
            kind: EvalWarning::RemainderByZero,
            origin: 1,
            start: 1,
            end: 2,
        };
        assert!(
            collect_macro_warnings(
                &mut destination,
                &[included_warning],
                "",
                "",
                0,
                0,
                0,
                Syntax::gnu_default(),
                Some(&includes),
                &mut remaining,
            )
            .is_ok()
        );
        let included_span = destination.last().map(|warning| warning.span).unwrap();
        assert_eq!(included_span, Span::new(FileId::from_raw(1), 1, 2));

        let mut unchanged = Vec::new();
        assert!(
            collect_macro_warnings(
                &mut unchanged,
                &[],
                "",
                "",
                0,
                0,
                0,
                Syntax::gnu_default(),
                None,
                &mut remaining,
            )
            .is_ok()
        );
        assert!(unchanged.is_empty());

        let mut no_transformations = 0;
        assert!(matches!(
            collect_macro_warnings(
                &mut unchanged,
                &[outer],
                "x1/0",
                "x1/0",
                0,
                4,
                4,
                Syntax::gnu_default(),
                None,
                &mut no_transformations,
            ),
            Err(InterleaveError::OriginLimit)
        ));
        assert!(matches!(
            collect_macro_warnings(
                &mut unchanged,
                &[MacroWarning {
                    origin: 2,
                    ..included_warning
                }],
                "",
                "",
                0,
                0,
                0,
                Syntax::gnu_default(),
                Some(&includes),
                &mut remaining,
            ),
            Err(InterleaveError::OriginLimit)
        ));
        assert!(matches!(
            collect_macro_warnings(
                &mut unchanged,
                &[outer; MAX_PREPROCESSING_ERRORS],
                "",
                "",
                0,
                0,
                0,
                Syntax::gnu_default(),
                None,
                &mut remaining,
            ),
            Err(InterleaveError::MacroLimit { .. })
        ));
        assert!(matches!(
            reserve_located_macro_warnings(
                &mut unchanged,
                usize::MAX,
                Span::point(FileId::from_raw(0), 0),
            ),
            Err(InterleaveError::MacroLimit { .. })
        ));
        assert!(matches!(
            collect_macro_warnings_with_reserve(
                &mut unchanged,
                &[outer],
                "x1/0",
                "x1/0",
                0,
                4,
                4,
                Syntax::gnu_default(),
                None,
                &mut remaining,
                usize::MAX,
            ),
            Err(InterleaveError::MacroLimit { .. })
        ));
        assert_eq!(
            bounded_macro_warning_span(
                MacroWarning {
                    start: u32::MAX,
                    end: 0,
                    ..outer
                },
                FileId::from_raw(3),
                4,
            ),
            Span::point(FileId::from_raw(3), 4)
        );
    }

    #[test]
    fn macro_warning_origin_limit_stops_streaming_preprocessing() {
        let mut limits = InterleaveLimits::unlimited();
        limits.remaining_transformations = 0;
        let interleaved = interleaved_source_with_limits(
            ".rept 1/0\nnop\n.endr\n",
            &Options::new(),
            Syntax::gnu_default(),
            limits,
        );
        assert!(interleaved.failed);
        assert!(
            interleaved
                .errors
                .iter()
                .any(|error| matches!(error, InterleaveError::OriginLimit))
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table-driven test exercises every supported local relocation family"
    )]
    fn local_fixup_dispatch_and_x86_relaxation_cover_every_supported_family() {
        for (family, kind, bytes, target, expected) in [
            (
                IsaFamily::Aarch64,
                RelocKind::Other(274),
                vec![0; 4],
                4,
                LocalFixupAction::Remove,
            ),
            (
                IsaFamily::Aarch64,
                RelocKind::Other(282),
                vec![0; 4],
                4,
                LocalFixupAction::Remove,
            ),
            (
                IsaFamily::Arm,
                RelocKind::Other(28),
                vec![0; 4],
                8,
                LocalFixupAction::Remove,
            ),
            (
                IsaFamily::Mips,
                RelocKind::Other(4),
                vec![0; 4],
                4,
                LocalFixupAction::ProjectToSection,
            ),
            (
                IsaFamily::Riscv,
                RelocKind::Other(16),
                vec![0; 4],
                2,
                LocalFixupAction::Leave,
            ),
            (
                IsaFamily::Riscv,
                RelocKind::Other(17),
                vec![0; 4],
                2,
                LocalFixupAction::Leave,
            ),
        ] {
            let (mut module, layout, local) =
                local_fixup_fixture(family, Some(bytes), kind, target, 0);
            assert_eq!(
                patch_local_instruction(&mut module, &layout, &local, Endianness::Little),
                expected
            );
        }

        let (mut m68k, layout, mut local) = local_fixup_fixture(
            IsaFamily::M68k,
            Some(vec![0x60, 0, 0, 0]),
            RelocKind::Other(5),
            6,
            0,
        );
        local.fixup.offset = 2;
        local.fixup.width = 2;
        assert_eq!(
            patch_local_instruction(&mut m68k, &layout, &local, Endianness::Big),
            LocalFixupAction::Remove
        );
        assert_eq!(
            item_instruction_bytes(m68k.item(local.fixup.item)),
            Some(&[0x60, 0, 0, 4][..])
        );
        local.target.offset = u64::MAX;
        assert_eq!(
            patch_local_instruction(&mut m68k, &layout, &local, Endianness::Big),
            LocalFixupAction::Leave
        );
        local.fixup.width = 4;
        assert_eq!(
            patch_local_instruction(&mut m68k, &layout, &local, Endianness::Big),
            LocalFixupAction::Leave
        );

        for (kind, target) in [(RelocKind::Other(274), 1 << 20), (RelocKind::Other(282), 1)] {
            let (mut module, layout, local) =
                local_fixup_fixture(IsaFamily::Aarch64, Some(vec![0; 4]), kind, target, 0);
            assert_eq!(
                patch_local_instruction(&mut module, &layout, &local, Endianness::Little),
                LocalFixupAction::Leave
            );
        }
        for (family, kind, target) in [
            (IsaFamily::Arm, RelocKind::Other(28), 9),
            (IsaFamily::Mips, RelocKind::Other(4), 2),
        ] {
            let (mut module, layout, local) =
                local_fixup_fixture(family, Some(vec![0; 4]), kind, target, 0);
            assert_eq!(
                patch_local_instruction(&mut module, &layout, &local, Endianness::Little),
                LocalFixupAction::Leave
            );
        }
        let (mut module, _, local) =
            local_fixup_fixture(IsaFamily::Arm, Some(vec![0; 4]), RelocKind::Other(28), 8, 0);
        assert_eq!(
            patch_local_instruction(
                &mut module,
                &super::empty_layout(),
                &local,
                Endianness::Little
            ),
            LocalFixupAction::Leave
        );
        let (mut module, layout, local) =
            local_fixup_fixture(IsaFamily::Alpha, None, RelocKind::Other(1), 0, 0);
        assert_eq!(
            patch_local_instruction(&mut module, &layout, &local, Endianness::Little),
            LocalFixupAction::Leave
        );
        let (mut module, layout, local) = local_fixup_fixture(
            IsaFamily::Alpha,
            Some(vec![0; 4]),
            RelocKind::Other(1),
            0,
            0,
        );
        assert_eq!(
            patch_local_instruction(&mut module, &layout, &local, Endianness::Little),
            LocalFixupAction::Leave
        );

        let (mut short, layout, local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xeb, 0]),
            RelocKind::PltRelative,
            10,
            -4,
        );
        assert_eq!(
            patch_x86_local(&mut short, &local, 0),
            LocalFixupAction::Remove
        );
        assert_eq!(
            patch_local_instruction(&mut short, &layout, &local, Endianness::Little),
            LocalFixupAction::Remove
        );
        let (mut long, _, local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xe9, 0, 0, 0, 0]),
            RelocKind::PltRelative,
            10,
            -4,
        );
        assert_eq!(
            patch_x86_local(&mut long, &local, 0),
            LocalFixupAction::Remove
        );
        let (mut conditional, _, local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0x0f, 0x85, 0, 0, 0, 0]),
            RelocKind::PltRelative,
            10,
            -4,
        );
        assert_eq!(
            patch_x86_local(&mut conditional, &local, 0),
            LocalFixupAction::Remove
        );
        let (mut overflow, _, local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xeb, 0]),
            RelocKind::PltRelative,
            u64::MAX,
            -4,
        );
        assert_eq!(
            patch_x86_local(&mut overflow, &local, 0),
            LocalFixupAction::Leave
        );
        let (mut long_overflow, _, local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xe9, 0, 0, 0, 0]),
            RelocKind::PltRelative,
            u64::MAX,
            -4,
        );
        assert_eq!(
            patch_x86_local(&mut long_overflow, &local, 0),
            LocalFixupAction::Leave
        );
        let (mut unencoded, _, local) =
            local_fixup_fixture(IsaFamily::X86, None, RelocKind::PltRelative, 0, -4);
        assert_eq!(
            patch_x86_local(&mut unencoded, &local, 0),
            LocalFixupAction::Leave
        );
        let (mut unsupported, _, local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0x90]),
            RelocKind::PltRelative,
            0,
            -4,
        );
        assert_eq!(
            patch_x86_local(&mut unsupported, &local, 0),
            LocalFixupAction::Leave
        );
        let (mut pc_relative, _, mut local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xe9, 0, 0, 0, 0]),
            RelocKind::Relative32,
            0,
            -4,
        );
        local.fixup.offset = 1;
        assert_eq!(
            patch_x86_local(&mut pc_relative, &local, 0),
            LocalFixupAction::Remove
        );
        assert_eq!(
            item_instruction_bytes(pc_relative.item(local.fixup.item)),
            Some(&[0xe9, 0xfb, 0xff, 0xff, 0xff][..])
        );

        let mut absolute = local.clone();
        absolute.fixup.kind = RelocKind::Absolute32;
        assert_eq!(
            patch_x86_local(&mut pc_relative, &absolute, 0),
            LocalFixupAction::Leave
        );

        let mut wrong_width = local.clone();
        wrong_width.fixup.width = 2;
        assert_eq!(
            patch_x86_local(&mut pc_relative, &wrong_width, 0),
            LocalFixupAction::Leave
        );

        let (mut unencoded_pc, _, local) =
            local_fixup_fixture(IsaFamily::X86, None, RelocKind::Relative32, 0, 0);
        assert_eq!(
            patch_x86_local(&mut unencoded_pc, &local, 0),
            LocalFixupAction::Leave
        );

        let (mut invalid_field, _, mut local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0; 4]),
            RelocKind::Relative32,
            0,
            0,
        );
        local.fixup.offset = u64::MAX;
        assert_eq!(
            patch_x86_local(&mut invalid_field, &local, 0),
            LocalFixupAction::Leave
        );
        local.fixup.offset = 1;
        assert_eq!(
            patch_x86_local(&mut invalid_field, &local, 0),
            LocalFixupAction::Leave
        );
        local.fixup.offset = 0;
        local.target.offset = u64::MAX;
        assert_eq!(
            patch_x86_local(&mut invalid_field, &local, 0),
            LocalFixupAction::Leave
        );

        let (mut explicit, layout, local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xe9, 0, 0, 0, 0]),
            RelocKind::PltRelative,
            0,
            -4,
        );
        let plt = explicit.intern("target@PLT").unwrap();
        let instruction = test_instruction_mut(&mut explicit, local.fixup.item).unwrap();
        instruction
            .operands
            .push(Operand::Immediate(Expr::Integer(0)));
        instruction.operands.push(Operand::Opaque(plt));
        assert!(instruction_uses_explicit_plt(&explicit, local.fixup.item));
        assert_eq!(
            patch_local_instruction(&mut explicit, &layout, &local, Endianness::Little),
            LocalFixupAction::Leave
        );
    }

    #[test]
    fn local_symbol_lookup_and_x86_short_forms_are_precise() {
        let (mut module, _, mut local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xe9, 0, 0, 0, 0]),
            RelocKind::PltRelative,
            0,
            -4,
        );
        let section = local.fixup.section;
        let symbol_name = module.intern("local").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name: symbol_name,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let symbols = local_symbol_index(&module);
        local.fixup.target = Expr::Symbol(symbol_name);
        let mut positions = super::empty_layout();
        positions.symbol_values.insert(
            symbol,
            stratum_gas_layout::SymbolValue { section, offset: 5 },
        );
        assert_eq!(
            local_target(&module, &positions, &symbols, &local.fixup),
            Some(stratum_gas_layout::SymbolValue { section, offset: 5 })
        );
        let mut non_symbol = local.fixup.clone();
        non_symbol.target = Expr::Integer(0);
        assert!(local_target(&module, &positions, &symbols, &non_symbol).is_none());
        assert!(local_target(&module, &super::empty_layout(), &symbols, &local.fixup).is_none());

        assert_eq!(x86_short_form(&module, local.fixup.item), Some((0xeb, 5)));
        assert!(!x86_is_short_branch(&module, local.fixup.item));
        test_instruction_mut(&mut module, local.fixup.item)
            .unwrap()
            .encoding
            .as_mut()
            .unwrap()
            .bytes = vec![0x0f, 0x85, 0, 0, 0, 0];
        assert_eq!(x86_short_form(&module, local.fixup.item), Some((0x75, 6)));
        test_instruction_mut(&mut module, local.fixup.item)
            .unwrap()
            .encoding
            .as_mut()
            .unwrap()
            .bytes = vec![0x75, 0];
        assert!(x86_is_short_branch(&module, local.fixup.item));
        test_instruction_mut(&mut module, local.fixup.item)
            .unwrap()
            .encoding
            .as_mut()
            .unwrap()
            .bytes = vec![0x90];
        assert_eq!(x86_short_form(&module, local.fixup.item), None);
        assert!(!instruction_uses_explicit_plt(&module, local.fixup.item));

        let data = module
            .add_item(
                section,
                AsmItem::Data(Data::bytes(vec![0])),
                Span::point(FileId::from_raw(0), 1),
            )
            .unwrap();
        assert!(test_instruction_mut(&mut module, data).is_none());
        let mut data_fixup = local.fixup;
        data_fixup.item = data;
        assert!(local_target(&module, &positions, &symbols, &data_fixup).is_none());
        assert_eq!(x86_short_form(&module, data), None);
        assert!(!x86_is_short_branch(&module, data));
        assert!(!instruction_uses_explicit_plt(&module, data));
        assert!(instruction_bytes_mut(&mut module, data).is_none());
    }

    #[test]
    fn thumb_relaxation_ignores_non_instruction_fixups() {
        let (mut module, layout, local) = local_fixup_fixture(
            IsaFamily::Arm,
            Some(vec![0xfe, 0xe7]),
            RelocKind::Other(102),
            2,
            0,
        );
        *module.get_item_mut(local.fixup.item).unwrap() = AsmItem::Data(Data::bytes(vec![0; 4]));
        assert_eq!(super::thumb_relaxation_plan(&module, &[]), Ok(Vec::new()));
        assert_eq!(
            super::resolve_thumb_branch(&mut module, &layout, &local),
            Err(LayoutError::UnknownItem)
        );
    }

    #[test]
    fn relaxed_x86_encoder_entrypoints_and_convergence_failures_are_bounded() {
        use stratum_gas_directives::{
            InstructionContext, InstructionEncoder, assemble_with_defines,
        };

        let encoder = GasEncoder {
            target: AsmTarget::from_spec(TargetSpec::x86_64()),
        };
        let decisions = [true, true, false];
        let replay = RelaxedBranchEncoder {
            delegate: &encoder,
            relaxed_branches: &decisions,
            riscv_forms: &[],
            next_instruction: Cell::new(0),
        };
        assert_eq!(replay.encode("jmp", "target"), Some(vec![0xeb, 0]));
        assert_eq!(
            replay
                .encode_with_fixups("je", "target")
                .map(|encoded| encoded.bytes),
            Some(vec![0x74, 0])
        );
        assert_eq!(
            replay
                .encode_with_context("nop", "", InstructionContext::default())
                .map(|encoded| encoded.bytes),
            Some(vec![0x90])
        );
        assert!(
            replay
                .encode_with_context("not_an_instruction", "", InstructionContext::default())
                .is_none()
        );

        let mut unchanged = vec![0x90];
        shorten_x86_encoding(&mut unchanged);
        assert_eq!(unchanged, [0x90]);

        let source = ".text\njmp target\ntarget:\nret\n";
        let mut assembled = assemble_with_defines(source, encoder.target.clone(), &encoder, &[]);
        assert_eq!(
            converge_branch_layout_with_limit(source, &encoder, &[], &mut assembled, 0,),
            Err(LayoutError::NonConvergent)
        );
        assert_eq!(x86_directive_relaxation_pass_limit(0), 1);
        assert_eq!(x86_directive_relaxation_pass_limit(71), 143);
        assert_eq!(x86_directive_relaxation_pass_limit(usize::MAX), usize::MAX);

        let mut pinned_plan = vec![true, true, false];
        super::apply_x86_relaxation_pins(&mut pinned_plan, &[true, false, true]);
        assert_eq!(pinned_plan, [false, true, false]);
        let mut next_plan = vec![true, false, true];
        let previous_plan = next_plan.clone();
        let mut pinned_long = vec![false; 3];
        assert_eq!(
            super::update_x86_relaxation_cycle(
                Some(&previous_plan),
                vec![false, false, false],
                &mut next_plan,
                &mut pinned_long,
            ),
            None
        );
        assert_eq!(pinned_long, [true, false, true]);
        assert_eq!(next_plan, [false, false, false]);
        assert_eq!(
            super::update_x86_relaxation_cycle(
                None,
                vec![true, false],
                &mut [false, true],
                &mut [false, false],
            ),
            Some(vec![true, false])
        );

        let cascading = ".text\njmp L0\njmp L1\n.space 124\nL0:\nL1:\nret\n";
        let mut limited = assemble_with_defines(cascading, encoder.target.clone(), &encoder, &[]);
        assert_eq!(
            converge_branch_layout_with_limit(cascading, &encoder, &[], &mut limited, 2,),
            Err(LayoutError::NonConvergent)
        );
        let mut converged = assemble_with_defines(cascading, encoder.target.clone(), &encoder, &[]);
        assert_eq!(
            converge_branch_layout_with_limit(cascading, &encoder, &[], &mut converged, 3,),
            Ok(())
        );
        assert_eq!(
            converge_branch_layout_with_limit(
                "",
                &encoder,
                &[],
                &mut assembled,
                x86_directive_relaxation_pass_limit(1),
            ),
            Err(LayoutError::NonConvergent)
        );
    }

    #[test]
    fn x86_local_branch_relaxes_and_removes_its_relocation_end_to_end() {
        for kind in [RelocKind::Absolute32, RelocKind::PltRelative] {
            let (mut ignored, _, _) =
                local_fixup_fixture(IsaFamily::X86, Some(vec![0xe9, 0, 0, 0, 0]), kind, 0, -4);
            relax_x86_local_branches(&mut ignored).unwrap();
            assert_eq!(
                ignored
                    .items()
                    .next()
                    .and_then(|(_, item)| item_instruction_bytes(item)),
                Some(&[0xe9, 0, 0, 0, 0][..])
            );
        }

        let mut module = AsmModule::new(target());
        let section_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                section_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = module.intern("jmp").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.encoding = Some(InstructionEncoding {
            bytes: vec![0xe9, 0, 0, 0, 0],
            canonical: true,
        });
        let item = module
            .add_item(
                section,
                AsmItem::Instruction(instruction),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let target_name = module.intern(".Ltarget").unwrap();
        let symbol = module
            .add_symbol(AsmSymbol {
                name: target_name,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Label(symbol),
                Span::point(FileId::from_raw(0), 1),
            )
            .unwrap();
        module
            .add_fixup(Fixup {
                section,
                item,
                offset: 1,
                width: 4,
                target: Expr::Symbol(target_name),
                kind: RelocKind::PltRelative,
                addend: -4,
            })
            .unwrap();

        resolve_local_control_flow(&mut module).unwrap();
        assert_eq!(module.fixups().count(), 0);
        assert_eq!(
            item_instruction_bytes(module.item(item)),
            Some(&[0xeb, 0][..])
        );

        let mut non_x86 = AsmModule::new(AsmTarget::new(IsaFamily::Alpha));
        resolve_local_control_flow(&mut non_x86).unwrap();
    }

    #[test]
    fn local_resolution_retains_projects_and_handles_backward_and_far_x86_targets() {
        let (mut retained, fixup, _) =
            local_resolution_fixture(IsaFamily::Alpha, vec![0; 4], RelocKind::Other(1), false, 0);
        resolve_local_control_flow(&mut retained).unwrap();
        assert!(retained.fixups().any(|(id, _)| id == fixup));

        let (mut projected, fixup, _) =
            local_resolution_fixture(IsaFamily::Mips, vec![0; 4], RelocKind::Other(4), false, 0);
        resolve_local_control_flow(&mut projected).unwrap();
        assert!(matches!(
            projected
                .fixups()
                .find_map(|(id, fixup_value)| (id == fixup).then_some(&fixup_value.target)),
            Some(Expr::SectionOffset { offset: 4, .. })
        ));

        let (mut backward, _, item) = local_resolution_fixture(
            IsaFamily::X86,
            vec![0xe9, 0, 0, 0, 0],
            RelocKind::PltRelative,
            true,
            8,
        );
        assert_eq!(super::x86_relaxation_plan(&backward).unwrap(), [true]);
        resolve_local_control_flow(&mut backward).unwrap();
        assert_eq!(
            item_instruction_bytes(backward.item(item)).and_then(<[u8]>::first),
            Some(&0xeb)
        );

        let (mut backward_zero_pad, _, zero_item) = local_resolution_fixture(
            IsaFamily::X86,
            vec![0xe9, 0, 0, 0, 0],
            RelocKind::PltRelative,
            true,
            0,
        );
        resolve_local_control_flow(&mut backward_zero_pad).unwrap();
        assert_eq!(
            item_instruction_bytes(backward_zero_pad.item(zero_item)).and_then(<[u8]>::first),
            Some(&0xeb)
        );

        let (mut far, _, item) = local_resolution_fixture(
            IsaFamily::X86,
            vec![0xe9, 0, 0, 0, 0],
            RelocKind::PltRelative,
            false,
            256,
        );
        resolve_local_control_flow(&mut far).unwrap();
        assert_eq!(
            item_instruction_bytes(far.item(item)).and_then(<[u8]>::first),
            Some(&0xe9)
        );

        let (unsupported, _, _) =
            local_resolution_fixture(IsaFamily::X86, vec![0x90], RelocKind::PltRelative, false, 0);
        assert_eq!(super::x86_relaxation_plan(&unsupported).unwrap(), [false]);

        let (mut global, _, _) = local_resolution_fixture(
            IsaFamily::X86,
            vec![0xe9, 0, 0, 0, 0],
            RelocKind::PltRelative,
            false,
            0,
        );
        let global_symbol = global
            .symbols()
            .find_map(|(id, symbol)| {
                (global.resolve(symbol.name).ok() == Some(".Ltarget")).then_some(id)
            })
            .unwrap();
        global.symbol_mut(global_symbol).binding = SymbolBinding::Global;
        assert_eq!(super::x86_relaxation_plan(&global).unwrap(), [true]);
    }

    #[test]
    fn elf_stt_common_policy_is_explicit_in_the_neutral_symbol_kind() {
        for (options, expected) in [
            (Options::new(), SymbolKind::Object),
            (Options::new().with_elf_stt_common(), SymbolKind::Common),
        ] {
            let result = assemble(".comm shared,16\n", target(), &options);
            assert!(!result.has_errors(), "{:?}", result.diagnostics);
            let (_, symbol) = result
                .module
                .symbols()
                .find(|(_, symbol)| result.module.resolve(symbol.name).ok() == Some("shared"))
                .unwrap();
            assert_eq!(symbol.kind, expected);
            assert!(symbol.flags.common);
        }
    }

    #[test]
    fn source_origins_are_compact_and_run_bounded() {
        let exact = OriginMap::exact(64 * 1024 * 1024, 7, u32::MAX)
            .ok()
            .unwrap();
        assert_eq!(exact.runs.len(), 1);
        assert_eq!(exact.get(0), Some(7));
        assert_eq!(exact.get(64 * 1024 * 1024 - 1), Some(64 * 1024 * 1024 + 6));
        assert_eq!(exact.get(64 * 1024 * 1024), None);
        assert!(OriginMap::new().append_range(&exact, 2, 1).is_err());
        assert!(
            OriginMap::new()
                .append_range(&exact, 0, exact.len + 1)
                .is_err()
        );

        let mut no_runs = OriginMap::with_run_limit(0);
        assert!(no_runs.append_range(&exact, 0, 1).is_err());

        let mut bounded = OriginMap::with_run_limit(2);
        assert!(bounded.push(1, 1, 1).is_ok());
        assert!(bounded.push(1, 2, 2).is_ok());
        assert!(bounded.push(1, 3, 3).is_err());

        let mut allocation_failure = OriginMap::new();
        allocation_failure.reserve_amount = usize::MAX;
        assert!(allocation_failure.push(1, 0, 0).is_err());

        let mut constant_tail = OriginMap::new();
        assert!(constant_tail.push(3, 10, 100).is_ok());
        assert!(constant_tail.push(3, 13, 13).is_ok());
        assert_eq!(
            (0..6)
                .map(|index| constant_tail.get(index))
                .collect::<Vec<_>>(),
            [Some(10), Some(11), Some(12), Some(13), Some(13), Some(13)]
        );

        let mut search = OriginSearchBudget::with_limit(1);
        assert!(search.consume(1).is_ok());
        assert!(search.consume(1).is_err());

        let mut no_template_search = OriginSearchBudget::with_limit(2);
        assert!(
            substitution_template("ordinary line\n", "generated", &mut no_template_search).is_err()
        );

        assert!(OriginSearchBudget::new(usize::MAX, 1).is_err());
        let mut search = OriginSearchBudget::with_limit(32);
        assert_eq!(
            find_source_fragment("abc", "a", 4, &mut search).ok(),
            Some(None)
        );
        assert_eq!(
            substitution_template("abc", "", &mut search).ok(),
            Some(None)
        );

        let mut repeated_templates = OriginSearchBudget::with_limit(1_000);
        assert!(
            substitution_template(
                "  \\vfirst\n  \\vsecond\n",
                "  \\vgenerated",
                &mut repeated_templates,
            )
            .ok()
            .flatten()
            .is_some()
        );

        assert!(
            transformed_origins_with_run_limit("abc", "abc\n", 0, 3, Syntax::gnu_default(), 0,)
                .is_err()
        );
        assert!(
            transformed_origins_with_run_limit("abc", "abc\n", 10, 5, Syntax::gnu_default(), 1,)
                .is_err()
        );
        assert!(
            transformed_origins_with_run_limit(
                ".byte \\value\n",
                ".byte 1\n",
                0,
                14,
                Syntax::gnu_default(),
                0,
            )
            .is_err()
        );
        assert!(
            transformed_origins_with_run_limit(
                ".byte \\value\n",
                ".byte 1\n",
                0,
                14,
                Syntax::gnu_default(),
                1,
            )
            .is_err()
        );

        assert!(original_span(3, 3).is_empty());
        let point_origins = OriginMap::exact(1, 9, 9).ok().unwrap_or_default();
        let point = remap_span(Span::point(FileId::from_raw(0), 0), &point_origins, 10);
        assert!(point.is_empty());
        assert_eq!(point.start(), 9);

        let mut pending = String::from("x");
        assert!(reserve_pending_input(&mut pending, usize::MAX, usize::MAX).is_err());
        let mut pending = String::new();
        assert!(reserve_pending_input(&mut pending, usize::MAX, usize::MAX).is_err());
    }

    fn data_values(module: &AsmModule) -> Vec<DataValue> {
        module
            .items()
            .filter_map(|(_, item)| match item {
                AsmItem::Data(data) => Some(data.values.clone()),
                _ => None,
            })
            .flatten()
            .collect()
    }

    fn instruction_bytes(module: &AsmModule) -> Vec<Vec<u8>> {
        module
            .items()
            .filter_map(|(_, item)| match item {
                AsmItem::Instruction(instruction) => instruction
                    .encoding
                    .as_ref()
                    .map(|encoding| encoding.bytes.clone()),
                _ => None,
            })
            .collect()
    }

    fn section_bytes(module: &AsmModule, name: &str) -> Vec<u8> {
        let (_, section) = module
            .sections()
            .find(|(_, section)| module.resolve(section.name).ok() == Some(name))
            .unwrap();
        section
            .items
            .iter()
            .filter_map(|item| match module.item(*item) {
                AsmItem::Data(data) => Some(&data.values),
                _ => None,
            })
            .flatten()
            .filter_map(|value| match value {
                DataValue::Bytes(bytes) => Some(bytes.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    #[test]
    fn section_byte_projection_ignores_typed_values_and_non_data_items() {
        let mut module = AsmModule::new(target());
        let name = module.intern(".data").unwrap();
        let section = module
            .add_section(AsmSection::new(
                name,
                SectionKind::Data,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        let mnemonic = module.intern("marker").unwrap();
        module
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        module
            .add_item(
                section,
                AsmItem::Data(Data {
                    values: vec![
                        DataValue::Integer {
                            value: Expr::Integer(9),
                            width: 1,
                        },
                        DataValue::Bytes(vec![7]),
                    ],
                }),
                Span::point(FileId::from_raw(0), 1),
            )
            .unwrap();
        assert_eq!(section_bytes(&module, ".data"), [7]);
    }

    fn section_name(module: &AsmModule, index: usize) -> String {
        let (_, section) = module.sections().nth(index).unwrap();
        module.resolve(section.name).unwrap().to_string()
    }

    fn label_offset(module: &AsmModule, layout: &Layout, name: &str) -> u64 {
        let (id, _) = module
            .symbols()
            .find(|(_, symbol)| module.resolve(symbol.name).ok() == Some(name))
            .unwrap();
        layout.symbol_values.get(&id).unwrap().offset
    }

    #[test]
    fn end_to_end_macro_rept_conditionals_data_labels_and_set() {
        let source = concat!(
            ".macro emit val\n",
            ".long \\val\n",
            ".endm\n",
            ".data\n",
            "start:\n",
            ".set size, 4\n",
            "emit 0x11\n",
            ".rept 2\n",
            ".byte 0xaa\n",
            ".endr\n",
            ".ifdef FEATURE\n",
            ".byte 0x01\n",
            ".endif\n",
            ".if VERSION\n",
            ".byte 0x02\n",
            ".endif\n",
            "end:\n",
        );
        let options = Options::new()
            .with_defined("FEATURE")
            .with_define("VERSION", 2);

        let result = assemble(source, target(), &options);
        assert!(
            !result.has_errors(),
            "diagnostics: {:?}",
            result.diagnostics
        );

        assert_eq!(section_name(&result.module, 0), ".data");

        let values = data_values(&result.module);
        // .long 0x11 (one Integer) + four .byte values (0xaa, 0xaa, 0x01, 0x02).
        assert_eq!(values.len(), 5);
        assert!(matches!(
            values.first(),
            Some(DataValue::Integer { width: 4, .. })
        ));
        let byte_count = values
            .iter()
            .filter(|value| matches!(value, DataValue::Integer { width: 1, .. }))
            .count();
        assert_eq!(byte_count, 4);

        assert_eq!(label_offset(&result.module, &result.layout, "start"), 0);
        // .long is 4 bytes, then four single bytes -> end sits at offset 8.
        assert_eq!(label_offset(&result.module, &result.layout, "end"), 8);

        let (section_id, _) = result.module.sections().next().unwrap();
        assert_eq!(result.layout.section_sizes.get(&section_id), Some(&8));

        assert!(format!("{result:?}").contains("PipelineResult"));
    }

    #[test]
    fn macro_invocation_accepts_an_escaped_physical_newline() {
        let source = ".macro m a,b\n.byte \\a+\\b\n.endm\nm \\\n1,2\n";
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        let bytes = stratum_gas_emit::write_elf(&result.module, &result.layout).unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        let data_header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".text"))
            .unwrap();
        let data = elf
            .sections
            .iter()
            .find(|section| section.header_index == data_header.index)
            .unwrap();
        assert_eq!(data.data, [3]);

        let statements = logical_segments(
            "m \\\r\n1,2\r\nnext\n",
            syntax_for_target(&AsmTarget::from_spec(TargetSpec::x86_64())),
        )
        .collect::<Vec<_>>();
        assert_eq!(statements.len(), 2);
        assert_eq!(statements.first(), Some(&("m \\\r\n1,2\r\n", 0, 10)));
        assert_eq!(
            statements
                .first()
                .map(|(statement, _, _)| without_line_continuations(statement)),
            Some("m 1,2\r\n".to_string())
        );
    }

    #[test]
    fn logical_segments_stream_borrowed_lines() {
        let source = "\n".repeat(100_000);
        let mut statements = logical_segments(&source, Syntax::gnu_default());
        assert_eq!(statements.size_hint().0, 0);
        assert!(statements.all(|(statement, _, _)| statement == "\n"));
    }

    #[test]
    fn incomplete_block_buffering_does_not_mutate_macro_state() {
        let source = concat!(
            ".macro tick\n",
            ".byte \\@\n",
            ".endm\n",
            "tick; .macro empty\n",
            ".endm\n",
            "tick\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [
                DataValue::Integer {
                    value: Expr::Integer(0),
                    width: 1,
                },
                DataValue::Integer {
                    value: Expr::Integer(1),
                    width: 1,
                },
            ]
        ));
    }

    #[test]
    fn multiline_block_comments_preserve_macro_lexical_context() {
        let source = concat!(
            ".if 0\n",
            "/*\n",
            ".endif\n",
            "*/\n",
            ".byte 9\n",
            ".endif\n",
            "/*\n",
            ".macro hidden\n",
            "*/\n",
            ".data\n",
            ".byte 1\n",
            ".macro live\n",
            "/*\n",
            ".endm\n",
            "*/\n",
            ".byte 2\n",
            ".endm\n",
            "live\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [
                DataValue::Integer {
                    value: Expr::Integer(1),
                    width: 1,
                },
                DataValue::Integer {
                    value: Expr::Integer(2),
                    width: 1,
                },
            ]
        ));
    }

    #[test]
    fn leading_block_comments_expose_macro_directives_end_to_end() {
        let source = concat!(
            "/* same-line opener */ .macro emit\n",
            ".byte 7\n",
            "/* multiline closer\n",
            "continued */ .endm\n",
            ".data\n",
            "/* invocation */ emit\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(7),
                width: 1,
            }]
        ));
    }

    #[test]
    fn pending_preprocessing_input_is_bounded_before_append() {
        let mut pending = String::new();
        assert!(append_pending(&mut pending, "abc", 3).is_ok());
        assert_eq!(pending, "abc");
        assert!(append_pending(&mut pending, "", 3).is_ok());
        assert!(matches!(
            append_pending(&mut pending, "d", 3),
            Err(InterleaveError::InputLimit)
        ));
        assert_eq!(pending, "abc");
    }

    #[test]
    fn continued_block_directive_mnemonics_are_tracked_after_splicing() {
        let source = concat!(
            ".mac\\\n",
            "ro emit\n",
            ".byte 1\n",
            ".endm\n",
            "emit\n",
            ".re\\\n",
            "pt 2\n",
            ".byte 2\n",
            ".endr\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [
                DataValue::Integer {
                    value: Expr::Integer(1),
                    width: 1,
                },
                DataValue::Integer {
                    value: Expr::Integer(2),
                    width: 1,
                },
                DataValue::Integer {
                    value: Expr::Integer(2),
                    width: 1,
                },
            ]
        ));
    }

    #[test]
    fn continued_macro_diagnostics_retain_the_invocation_origin() {
        let source = ".macro bad a,b\n.bogus_\\a\n.endm\nbad \\\none,two\n";
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let label = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .next()
            .unwrap();
        assert_eq!(
            label.span.start(),
            u32::try_from(source.find("bad \\").unwrap()).unwrap()
        );
    }

    #[test]
    fn apostrophe_character_constants_survive_macro_preprocessing() {
        let result = assemble(".data\n.byte ';\n.byte '#\n", target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [
                DataValue::Integer {
                    value: Expr::Integer(59),
                    width: 1,
                },
                DataValue::Integer {
                    value: Expr::Integer(35),
                    width: 1,
                },
            ]
        ));
    }

    #[test]
    fn predefined_values_seed_the_assembled_symbol_table() {
        let result = assemble(
            ".data\n.long FOO\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new().with_define("FOO", 42),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        let symbol = result
            .module
            .symbols()
            .find_map(|(_, symbol)| {
                (result.module.resolve(symbol.name).ok() == Some("FOO")).then_some(symbol)
            })
            .unwrap();
        assert_eq!(symbol.section, None);
        assert_eq!(symbol.offset, 42);
        assert!(!symbol.flags.undefined);
        assert_eq!(result.layout.fixups, [] as [Fixup; 0]);
    }

    #[test]
    fn compound_location_counter_expressions_emit_gnu_relocations() {
        let result = assemble(
            ".data\n.quad .+4\n.long ext-.\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(result.layout.fixups.len(), 2);
        let section_fixup = result.layout.fixups.first().unwrap();
        assert_eq!(section_fixup.offset, 0);
        assert_eq!(section_fixup.kind, RelocKind::Absolute64);
        assert_eq!(section_fixup.addend, 4);
        assert!(matches!(
            section_fixup.target,
            Expr::SectionOffset { offset: 0, .. }
        ));
        let relative_fixup = result.layout.fixups.get(1).unwrap();
        assert_eq!(relative_fixup.offset, 0);
        assert_eq!(
            result.layout.item_offsets.get(&relative_fixup.item),
            Some(&8)
        );
        assert_eq!(relative_fixup.kind, RelocKind::Relative32);
        assert_eq!(relative_fixup.addend, 0);

        let bytes = stratum_gas_emit::write_elf(&result.module, &result.layout).unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        assert_eq!(elf.relocations.len(), 2);
        let section_relocation = elf.relocations.first().unwrap();
        assert_eq!(section_relocation.offset, 0);
        assert_eq!(
            section_relocation.relocation_type,
            ElfRelocationType::RX866464
        );
        assert_eq!(section_relocation.addend, Some(4));
        let relative_relocation = elf.relocations.get(1).unwrap();
        assert_eq!(relative_relocation.offset, 8);
        assert_eq!(
            relative_relocation.relocation_type,
            ElfRelocationType::RX8664Pc32
        );
        assert_eq!(relative_relocation.addend, Some(0));

        let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        let (data_section, _) = object
            .sections()
            .find(|(_, section)| object.resolve(section.name).ok() == Some(".data"))
            .unwrap();
        let (_, section_relative) = object.relocations().next().unwrap();
        assert_eq!(section_relative.section, data_section);
        assert_eq!(section_relative.kind, RelocKind::Absolute64);
        assert_eq!(section_relative.addend, 4);
        let section_symbol = object.symbol(section_relative.symbol);
        assert_eq!(section_symbol.section, Some(data_section));
        assert_eq!(section_symbol.value, 0);
    }

    #[test]
    fn partial_preparation_is_a_noop_for_successful_warning_results() {
        let mut result = assemble(
            ".data\n.quad external\n.warning \"careful\"\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(result.module.fixup_count(), 1);
        result.prepare_partial_emission().unwrap();
        assert_eq!(result.module.fixup_count(), 1);
        let bytes = stratum_gas_emit::write_elf(&result.module, &result.layout).unwrap();
        let elf = ElfFile::parse(&bytes).unwrap();
        assert_eq!(elf.relocations.len(), 1);
    }

    #[test]
    fn keep_going_preserves_source_around_preprocessing_errors() {
        let cases = [
            (
                ".data\n.byte 1\n.ascii \"x\"\n.macro x\n.byte 2\n",
                vec![1_u64],
                2_u64,
            ),
            (".data\n.byte 1\n.endif\n.byte 2\n", vec![1_u64, 2], 2_u64),
        ];
        for (source, expected, expected_size) in cases {
            let mut result = assemble(source, target(), &Options::new().with_keep_going());
            assert!(result.has_errors());
            let actual = data_values(&result.module)
                .into_iter()
                .filter_map(|value| match value {
                    DataValue::Integer {
                        value: Expr::Integer(value),
                        width: 1,
                    } => u64::try_from(value).ok(),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(actual, expected);
            result.prepare_partial_emission().unwrap();
            assert_eq!(
                result.layout.section_sizes.values().copied().sum::<u64>(),
                expected_size
            );
        }
    }

    #[test]
    fn inactive_branch_semicolon_directives_resume_the_same_line() {
        let source = ".data\n.if 0\n.byte 1; .endif; .byte 2\n";
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(2),
                width: 1,
            }]
        ));
    }

    #[test]
    fn active_tail_after_same_line_endif_runs_macro_preprocessing() {
        let source = concat!(
            ".data\n",
            ".if 0\n",
            ".byte 1; .endif; .macro emit; .byte 7; .endm; emit\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(7),
                width: 1,
            }]
        ));
    }

    #[test]
    fn inactive_same_line_macro_definitions_never_leak() {
        let source = concat!(
            ".data\n",
            ".if 0; .macro hidden; .byte 9; .endm; .endif\n",
            ".macro hidden; .byte 2; .endm\n",
            "hidden\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(2),
                width: 1,
            }]
        ));
    }

    #[test]
    fn inactive_generated_macro_definitions_and_invocations_never_leak() {
        let source = concat!(
            ".data\n",
            ".macro outer\n",
            ".if 0\n",
            ".macro hidden\n",
            ".byte 9\n",
            ".endm\n",
            "hidden\n",
            ".endif\n",
            ".endm\n",
            "outer\n",
            ".macro hidden\n",
            ".byte 2\n",
            ".endm\n",
            "hidden\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(2),
                width: 1,
            }]
        ));
    }

    #[test]
    fn active_generated_macro_definitions_remain_visible() {
        let source = concat!(
            ".data\n",
            ".macro outer\n",
            ".if 1\n",
            ".macro generated\n",
            ".byte 4\n",
            ".endm\n",
            ".endif\n",
            ".endm\n",
            "outer\n",
            "generated\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(4),
                width: 1,
            }]
        ));
    }

    #[test]
    fn generated_ifc_resumes_macro_expansion_after_a_semicolon() {
        let source = concat!(
            ".macro emit value\n",
            ".byte \\value\n",
            ".endm\n",
            ".macro outer\n",
            ".ifc x,x; emit 7\n",
            ".endif\n",
            ".ifc x,y; emit 9\n",
            ".endif\n",
            ".endm\n",
            ".data\n",
            "outer\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(7),
                width: 1,
            }]
        ));
    }

    #[test]
    fn generated_assignments_drive_observed_conditional_macro_activity() {
        let source = concat!(
            ".data\n",
            ".macro outer\n",
            ".set generated_flag, 0\n",
            ".if generated_flag\n",
            ".macro selected\n",
            ".byte 9\n",
            ".endm\n",
            ".endif\n",
            ".endm\n",
            "outer\n",
            ".macro selected\n",
            ".byte 3\n",
            ".endm\n",
            "selected\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(3),
                width: 1,
            }]
        ));
    }

    #[test]
    fn macro_invocation_labels_seed_generated_conditional_activity() {
        let source = concat!(
            ".data\n",
            ".macro outer\n",
            ".ifdef invocation_label\n",
            ".macro selected\n",
            ".byte 5\n",
            ".endm\n",
            ".endif\n",
            ".endm\n",
            "invocation_label: outer\n",
            "selected\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [DataValue::Integer {
                value: Expr::Integer(5),
                width: 1,
            }]
        ));
    }

    #[test]
    fn generated_conditional_filtering_retains_following_source_spans() {
        let source = concat!(
            ".macro outer\n",
            ".if 0\n",
            ".macro hidden\n",
            ".endm\n",
            ".endif\n",
            ".endm\n",
            "outer\n",
            ".bogus_after_outer\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let expected = u32::try_from(source.find(".bogus_after_outer").unwrap()).unwrap();
        assert!(
            result
                .diagnostics
                .iter()
                .flat_map(Diagnostic::labels)
                .any(|label| label.span.start() == expected)
        );
    }

    #[test]
    fn same_line_conditional_transitions_keep_original_error_spans() {
        let source = ".if 0; skipped; .endif; .bogus_directive\n";
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let label = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .find(|label| label.span.start() as usize == source.find(".bogus_directive").unwrap())
            .unwrap();
        assert_eq!(
            label.span.start(),
            u32::try_from(source.find(".bogus_directive").unwrap()).unwrap()
        );
    }

    #[test]
    fn keep_going_commits_macro_prefix_and_matching_state() {
        let source = concat!(
            ".data\n",
            ".macro tick\n",
            ".byte \\@\n",
            ".endm\n",
            "tick; tick unexpected\n",
            "tick\n",
        );
        let result = assemble(source, target(), &Options::new().with_keep_going());
        assert!(result.has_errors());
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [
                DataValue::Integer {
                    value: Expr::Integer(0),
                    width: 1,
                },
                DataValue::Integer {
                    value: Expr::Integer(1),
                    width: 1,
                },
            ]
        ));
        let label = result
            .diagnostics
            .iter()
            .find(|diagnostic| diagnostic.message().contains("macro expansion failed"))
            .and_then(|diagnostic| diagnostic.labels().first())
            .unwrap();
        assert_eq!(
            label.span.start(),
            u32::try_from(source.find(" tick unexpected").unwrap()).unwrap()
        );
    }

    #[test]
    fn recovered_conditional_errors_advance_original_offsets() {
        let source = ".endif\n.else\n.elseif 1\n";
        let result = assemble(source, target(), &Options::new().with_keep_going());
        let starts = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .map(|label| label.span.start())
            .collect::<Vec<_>>();
        assert_eq!(starts, [0, 7, 13]);
    }

    #[test]
    fn preprocessing_error_sink_stops_at_its_exact_budget() {
        let mut errors = PreprocessingErrors::with_limit(3);
        assert!(errors.push(InterleaveError::OriginLimit));
        assert!(errors.push(InterleaveError::InputLimit));
        assert!(!errors.push(InterleaveError::OriginLimit));
        assert_eq!(errors.errors.len(), 3);
        assert!(matches!(
            errors.errors.last(),
            Some(InterleaveError::ErrorLimit)
        ));
        assert!(!errors.push(InterleaveError::InputLimit));
        assert_eq!(errors.errors.len(), 3);

        let mut disabled = PreprocessingErrors::with_limit(0);
        assert!(!disabled.push(InterleaveError::OriginLimit));
        assert!(disabled.failed);
        assert!(disabled.errors.is_empty());

        let mut allocation_failure = PreprocessingErrors::with_limit(3);
        allocation_failure.reserve_amount = usize::MAX;
        assert!(!allocation_failure.push(InterleaveError::OriginLimit));
        assert!(allocation_failure.stopped);
        assert!(allocation_failure.errors.is_empty());
    }

    #[test]
    fn resource_limit_diagnostics_name_the_bounded_resource() {
        assert!(
            interleave_diagnostic(InterleaveError::OriginLimit)
                .message()
                .contains("source map")
        );
        assert!(
            interleave_diagnostic(InterleaveError::InputLimit)
                .message()
                .contains("buffered preprocessing input")
        );
    }

    #[test]
    fn include_injection_enforces_exact_byte_and_depth_limits_before_recursing() {
        let mut calls = 0;
        let mut loader = |name: &str, max_bytes: usize| {
            calls += 1;
            match name {
                "exact.s" => {
                    assert_eq!(max_bytes, 3);
                    Ok(IncludeFile::new(name, name, "abc"))
                }
                "oversized.s" => {
                    assert_eq!(max_bytes, 0);
                    Ok(IncludeFile::new(name, name, "x"))
                }
                _ => Err(format!("unexpected include load: {name}")),
            }
        };
        let syntax = Syntax::gnu_default();
        let mut includes = IncludeExpansion::new(&mut loader, syntax, 3, 1, 3);

        let malformed = includes.inject(".include\n", 0).unwrap();
        assert!(malformed.source.starts_with(".error \".include requires"));
        assert_eq!(malformed.origin, 0);

        let missing = includes.inject(".include \"missing.s\"\n", 0).unwrap();
        assert!(
            missing
                .source
                .contains("unexpected include load: missing.s")
        );

        let exact = includes.inject(".include \"exact.s\"\n", 0).unwrap();
        assert_eq!(exact.source, "abc");
        assert_eq!(exact.origin, 1);
        assert_eq!(includes.remaining_bytes, 0);

        let oversized = includes.inject(".include \"oversized.s\"\n", 0).unwrap();
        assert!(oversized.source.contains("resource limit"));
        assert_eq!(oversized.origin, 0);

        let too_deep = includes.inject(".include \"never.s\"\n", 1).unwrap();
        assert!(too_deep.source.contains("nesting exceeds 1 levels"));
        assert_eq!(too_deep.origin, 1);
        drop(includes);
        assert_eq!(calls, 3);
    }

    #[test]
    fn empty_include_entries_stop_at_the_exact_metadata_budget() {
        let mut calls = 0;
        let mut loader = |name: &str, _max_bytes: usize| {
            calls += 1;
            Ok(IncludeFile::new(name, name, ""))
        };
        let syntax = Syntax::gnu_default();
        let mut includes = IncludeExpansion::new(&mut loader, syntax, usize::MAX, 64, 2);

        let first = includes.inject(".include \"empty.s\"\n", 0).unwrap();
        let second = includes.inject(".include \"empty.s\"\n", 0).unwrap();
        assert_eq!((first.origin, second.origin), (1, 2));
        assert_eq!(first.source, "");
        assert_eq!(second.source, "");
        assert_eq!(includes.remaining_entries, 0);

        let limited = includes.inject(".include \"empty.s\"\n", 0).unwrap();
        assert!(limited.source.contains("2-file resource limit"));
        let already_reported = includes.inject(".include \"empty.s\"\n", 0).unwrap();
        assert_eq!(already_reported.source, "");
        assert_eq!(includes.included_sources.len(), 2);
        drop(includes);
        assert_eq!(calls, 2);
    }

    #[test]
    fn failed_include_loads_share_the_exact_attempt_budget() {
        let mut calls = 0;
        let mut loader = |_name: &str, _max_bytes: usize| {
            calls += 1;
            Err(String::from("missing include"))
        };
        let syntax = Syntax::gnu_default();
        let mut includes = IncludeExpansion::new(&mut loader, syntax, usize::MAX, 64, 2);

        for _ in 0..2 {
            let missing = includes.inject(".include \"missing.s\"\n", 0).unwrap();
            assert!(missing.source.contains("missing include"));
        }
        let limited = includes.inject(".include \"missing.s\"\n", 0).unwrap();
        assert!(limited.source.contains("2-file resource limit"));
        let already_reported = includes.inject(".include \"missing.s\"\n", 0).unwrap();
        assert_eq!(already_reported.source, "");
        drop(includes);
        assert_eq!(calls, 2);
    }

    #[test]
    fn include_parser_escaping_cycles_and_registry_limits_are_diagnostic() {
        assert!(matches!(
            parse_include("nop\n", Syntax::gnu_default()),
            IncludeDirective::Other
        ));
        assert!(matches!(
            parse_include("\"unterminated", Syntax::gnu_default()),
            IncludeDirective::Other
        ));
        for source in [
            ".include\n",
            ".include \"\n",
            ".include \"\"\n",
            ".include bare_ident\n",
            ".include \"one.s\" extra\n",
        ] {
            assert!(matches!(
                parse_include(source, Syntax::gnu_default()),
                IncludeDirective::Malformed(_)
            ));
        }
        assert!(matches!(
            parse_include("1:\n", Syntax::gnu_default()),
            IncludeDirective::Other
        ));
        let include_file_name = |directive| match directive {
            IncludeDirective::File(name) => Some(name),
            IncludeDirective::Other | IncludeDirective::Malformed(_) => None,
        };
        assert_eq!(
            include_file_name(parse_include("nop\n", Syntax::gnu_default())),
            None
        );
        assert_eq!(
            include_file_name(parse_include(".include \"one.s\"\n", Syntax::gnu_default()))
                .as_deref(),
            Some("one.s")
        );
        let escaped = include_error_source("quote \" slash \\ and\nline\r", 7);
        assert_eq!(escaped.origin, 7);
        assert_eq!(
            escaped.source,
            ".error \"quote \\\" slash \\\\ and line \"\n"
        );

        let mut loader = |name: &str, _max_bytes: usize| Ok(IncludeFile::new(name, name, ""));
        let mut includes =
            IncludeExpansion::new(&mut loader, Syntax::gnu_default(), usize::MAX, 8, 8);
        assert!(includes.inject("nop\n", 0).is_none());
        let invalid = includes.inject(".include \"one.s\"\n", u32::MAX).unwrap();
        assert!(invalid.source.contains("invalid .include source context"));
        let first = includes.inject(".include \"one.s\"\n", 0).unwrap();
        assert_eq!(first.origin, 1);
        let cycle = includes
            .inject(".include \"one.s\"\n", first.origin)
            .unwrap();
        assert!(cycle.source.contains("cyclic .include reference"));

        let mut loader = |name: &str, _max_bytes: usize| Ok(IncludeFile::new(name, name, ""));
        let mut too_many =
            IncludeExpansion::new(&mut loader, Syntax::gnu_default(), usize::MAX, 8, 8);
        too_many.context_count = Some(usize::MAX);
        assert!(
            too_many
                .inject(".include \"one.s\"\n", 0)
                .unwrap()
                .source
                .contains("registry exceeds resource limit")
        );

        let mut loader = |name: &str, _max_bytes: usize| Ok(IncludeFile::new(name, name, ""));
        let mut allocation_failure =
            IncludeExpansion::new(&mut loader, Syntax::gnu_default(), usize::MAX, 8, 8);
        allocation_failure.reserve_amount = usize::MAX;
        assert!(
            allocation_failure
                .inject(".include \"one.s\"\n", 0)
                .unwrap()
                .source
                .contains("registry exceeds resource limit")
        );

        let mut loader = |name: &str, _max_bytes: usize| {
            assert_eq!(name, "public.s");
            Ok(IncludeFile::new(name, name, ".data\n.byte 7\n"))
        };
        let result = assemble_with_includes(
            ".include \"public.s\"\n",
            target(),
            &Options::new(),
            &mut loader,
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(result.included_sources.len(), 1);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one source-map scenario covers included runs, malformed runs, and cross-file spans"
    )]
    fn expanded_include_origins_and_cross_file_spans_remain_exact() {
        let mut loader = |name: &str, _max_bytes: usize| Ok(IncludeFile::new(name, name, "abc"));
        let mut includes =
            IncludeExpansion::new(&mut loader, Syntax::gnu_default(), usize::MAX, 8, 8);
        assert_eq!(
            includes.inject(".include \"one.s\"\n", 0).unwrap().origin,
            1
        );
        let expanded = stratum_gas_macros::ExpandedSource {
            text: String::from("abc"),
            origins: vec![ExpansionOriginRun {
                output_end: 3,
                origin: 1,
            }],
            warnings: Vec::new(),
        };
        let mut remaining = 8;
        let origins = limited_expanded_origins(
            "",
            &expanded,
            0,
            0,
            Syntax::gnu_default(),
            Some(&includes),
            &mut remaining,
        );
        assert_eq!(
            origins
                .as_ref()
                .ok()
                .and_then(|origins| origins.get_origin(0))
                .map(|origin| origin.file),
            Some(FileId::from_raw(1))
        );

        includes.origin_run_limit = Some(0);
        let generated = stratum_gas_macros::ExpandedSource {
            text: String::from("abd"),
            origins: vec![ExpansionOriginRun {
                output_end: 3,
                origin: 1,
            }],
            warnings: Vec::new(),
        };
        assert!(
            limited_expanded_origins(
                "",
                &generated,
                0,
                0,
                Syntax::gnu_default(),
                Some(&includes),
                &mut remaining,
            )
            .is_err()
        );

        let incomplete = stratum_gas_macros::ExpandedSource {
            text: String::from("ab"),
            origins: vec![ExpansionOriginRun {
                output_end: 1,
                origin: 0,
            }],
            warnings: Vec::new(),
        };
        assert!(
            limited_expanded_origins(
                "a",
                &incomplete,
                0,
                1,
                Syntax::gnu_default(),
                None,
                &mut remaining,
            )
            .is_err()
        );
        let missing_include = stratum_gas_macros::ExpandedSource {
            text: String::from("x"),
            origins: vec![ExpansionOriginRun {
                output_end: 1,
                origin: 2,
            }],
            warnings: Vec::new(),
        };
        assert!(
            limited_expanded_origins(
                "",
                &missing_include,
                0,
                0,
                Syntax::gnu_default(),
                Some(&includes),
                &mut remaining,
            )
            .is_err()
        );

        let mut cross_file = OriginMap::new();
        assert!(
            cross_file
                .push_in_file(1, FileId::from_raw(0), 4, 4)
                .is_ok()
        );
        assert!(
            cross_file
                .push_in_file(1, FileId::from_raw(1), 9, 9)
                .is_ok()
        );
        assert_eq!(
            remap_span(Span::new(FileId::from_raw(0), 0, 2), &cross_file, 20,),
            Span::point(FileId::from_raw(0), 4)
        );
    }

    #[test]
    fn macro_generated_empty_includes_share_the_entry_budget() {
        let mut calls = 0;
        let mut loader = |name: &str, _max_bytes: usize| {
            calls += 1;
            Ok(IncludeFile::new(name, name, ""))
        };
        let mut limits = InterleaveLimits::unlimited();
        limits.remaining_include_entries = 2;
        let interleaved = interleaved_source_with_loader_and_limits(
            ".rept 4\n.include \"empty.s\"\n.endr\n.text\nnop\n",
            &Options::new(),
            Syntax::gnu_default(),
            limits,
            Some(&mut loader),
        );
        assert_eq!(calls, 2);
        assert_eq!(interleaved.included_sources.len(), 2);
        assert_eq!(
            interleaved
                .resolved
                .text
                .matches(".include expansion exceeds")
                .count(),
            1
        );
        assert!(interleaved.resolved.text.contains(".text\nnop"));
    }

    #[test]
    fn interleaved_preprocessing_limits_fail_safely_in_every_streaming_state() {
        let syntax = Syntax::gnu_default();
        let options = Options::new();

        let mut limits = InterleaveLimits::unlimited();
        limits.pending_input_bytes = 0;
        let pending = interleaved_source_with_limits(".data\n", &options, syntax, limits);
        assert!(matches!(
            pending.errors.first(),
            Some(InterleaveError::InputLimit)
        ));

        let mut limits = InterleaveLimits::unlimited();
        limits.remaining_macro_observations = 0;
        let tracker = interleaved_source_with_limits(".data\n", &options, syntax, limits);
        assert!(matches!(
            tracker.errors.first(),
            Some(InterleaveError::MacroLimit { .. })
        ));
        assert!(
            interleave_diagnostic(InterleaveError::MacroLimit {
                span: original_span(0, 1),
            })
            .message()
            .contains("macro preprocessing")
        );

        let mut limits = InterleaveLimits::unlimited();
        limits.remaining_transformations = 0;
        let expanded_origins = interleaved_source_with_limits(".data\n", &options, syntax, limits);
        assert!(matches!(
            expanded_origins.errors.first(),
            Some(InterleaveError::OriginLimit)
        ));

        let mut limits = InterleaveLimits::unlimited();
        limits.remaining_transformations = 1;
        let inactive_origins =
            interleaved_source_with_limits(".if 0\nnop\n", &options, syntax, limits);
        assert!(matches!(
            inactive_origins.errors.first(),
            Some(InterleaveError::OriginLimit)
        ));

        let mut limits = InterleaveLimits::unlimited();
        limits.remaining_expanded_processing = 0;
        let expanded_processing =
            interleaved_source_with_limits(".data\n", &options, syntax, limits);
        assert!(matches!(
            expanded_processing.errors.first(),
            Some(InterleaveError::OriginLimit)
        ));

        let eof =
            interleaved_source_with_limits("/*", &options, syntax, InterleaveLimits::unlimited());
        assert!(eof.errors.is_empty());

        let mut limits = InterleaveLimits::unlimited();
        limits.remaining_transformations = 0;
        let eof_origins = interleaved_source_with_limits("/*", &options, syntax, limits);
        assert!(matches!(
            eof_origins.errors.first(),
            Some(InterleaveError::OriginLimit)
        ));

        let mut limits = InterleaveLimits::unlimited();
        limits.remaining_expanded_processing = 0;
        let eof_processing = interleaved_source_with_limits("/*", &options, syntax, limits);
        assert!(matches!(
            eof_processing.errors.first(),
            Some(InterleaveError::OriginLimit)
        ));
    }

    #[test]
    fn keep_going_caps_preprocessing_diagnostics() {
        for erroneous_statement in [".endif\n", ".endm\n"] {
            let source = erroneous_statement.repeat(MAX_PREPROCESSING_ERRORS.saturating_add(50));
            let result = assemble(&source, target(), &Options::new().with_keep_going());
            assert_eq!(result.diagnostics.len(), MAX_PREPROCESSING_ERRORS);
            assert!(
                result
                    .diagnostics
                    .last()
                    .unwrap()
                    .message()
                    .contains("too many preprocessing errors")
            );
        }
    }

    #[test]
    fn conditional_warnings_share_the_preprocessing_diagnostic_cap() {
        let warning = concat!(
            ".if 340282366920938463463374607431768211455 == 0\n",
            ".endif\n",
        );
        let accepted = assemble(
            &warning.repeat(MAX_PREPROCESSING_ERRORS - 1),
            target(),
            &Options::new(),
        );
        assert!(!accepted.has_errors(), "{:?}", accepted.diagnostics);
        assert_eq!(accepted.diagnostics.len(), MAX_PREPROCESSING_ERRORS - 1);

        let bounded = assemble(
            &warning.repeat(MAX_PREPROCESSING_ERRORS.saturating_add(50)),
            target(),
            &Options::new(),
        );
        assert!(bounded.has_errors());
        assert_eq!(bounded.diagnostics.len(), MAX_PREPROCESSING_ERRORS);
        assert_eq!(
            bounded
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.severity() == stratum_diagnostics::Severity::Warning)
                .count(),
            MAX_PREPROCESSING_ERRORS - 1
        );
        assert!(
            bounded
                .diagnostics
                .last()
                .unwrap()
                .message()
                .contains("conditional preprocessing exceeds resource limit")
        );
    }

    #[test]
    fn keep_going_streams_deep_valid_conditionals() {
        const DEPTH: usize = 10_000;
        let mut source = ".if 1\n".repeat(DEPTH);
        source.push_str(&".endif\n".repeat(DEPTH));
        let result = assemble(&source, target(), &Options::new().with_keep_going());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
    }

    #[test]
    fn deep_active_conditionals_with_many_observed_macros_scale_linearly() {
        const DEPTH: usize = 10_000;
        const INVOCATIONS: usize = 10_000;
        let mut source = String::from(concat!(
            ".data\n",
            ".macro guarded\n",
            ".if 1\n",
            ".byte 0\n",
            ".endif\n",
            ".endm\n",
        ));
        source.push_str(&".if 1\n".repeat(DEPTH));
        source.push_str(&"guarded\n".repeat(INVOCATIONS));
        source.push_str(&".endif\n".repeat(DEPTH));

        let result = assemble(&source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(data_values(&result.module).len(), INVOCATIONS);
    }

    #[test]
    fn large_symbol_environments_with_generated_assignments_scale_linearly() {
        const SYMBOLS: usize = 5_000;
        const INVOCATIONS: usize = 5_000;
        let mut source = String::from(concat!(
            ".data\n",
            ".macro guarded flag\n",
            ".set generated_\\flag, 0\n",
            ".if generated_\\flag\n",
            ".byte 9\n",
            ".endif\n",
            ".byte 1\n",
            ".endm\n",
        ));
        for index in 0..SYMBOLS {
            assert!(writeln!(&mut source, ".set base_{index}, {index}").is_ok());
        }
        for index in 0..INVOCATIONS {
            assert!(writeln!(&mut source, "guarded {index}").is_ok());
        }

        let result = assemble(&source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(data_values(&result.module).len(), INVOCATIONS);
    }

    #[test]
    fn logical_statement_stream_ignores_quoted_and_commented_separators() {
        let syntax = syntax_for_target(&target());
        let source = ".ascii \"a;b\"; .byte '; # ;\n.byte 2\n";
        let segments = logical_segments(source, syntax).collect::<Vec<_>>();
        assert_eq!(
            segments
                .iter()
                .map(|(segment, _, _)| *segment)
                .collect::<Vec<_>>(),
            vec![".ascii \"a;b\";", " .byte '; # ;\n", ".byte 2\n"]
        );
        assert_eq!(segments.first().map(|(_, start, _)| *start), Some(0));
        assert_eq!(segments.last().map(|(_, _, end)| *end), Some(source.len()));

        let continued_character = ".byte '\\\r\n\\\n;; .byte 2\n";
        let continued = logical_segments(continued_character, syntax).collect::<Vec<_>>();
        assert_eq!(
            continued
                .iter()
                .map(|(segment, _, _)| *segment)
                .collect::<Vec<_>>(),
            vec![".byte '\\\r\n\\\n;;", " .byte 2\n"]
        );
    }

    #[test]
    fn arm_immediate_markers_survive_the_full_preprocessing_pipeline() {
        let cases = [
            (
                AsmTarget::from_spec(TargetSpec::aarch64()),
                ".text\nmov x1, #1\n",
                stratum_gas_aarch64::encode("mov", "x1, #1").unwrap(),
            ),
            (
                AsmTarget::from_spec(TargetSpec::arm()),
                ".text\nmov r1, #1\n",
                stratum_gas_arm::encode("mov", "r1, #1").unwrap(),
            ),
        ];
        for (target, source, expected) in cases {
            let result = assemble(source, target, &Options::new());
            assert!(!result.has_errors(), "{:?}", result.diagnostics);
            assert_eq!(instruction_bytes(&result.module), [expected]);
        }
    }

    #[test]
    fn hash_immediates_survive_non_arm_target_comment_policies() {
        let cases = [
            (
                TargetSpec::m68k(),
                "# whole-line comment\n.text\nmove.l #1,%d0 | trailing comment\n",
                vec![0x70, 0x01],
            ),
            (
                TargetSpec::msp430(),
                "# whole-line comment\n.text\nmov #0x1234,r6 ; trailing comment\n",
                vec![0x36, 0x40, 0x34, 0x12],
            ),
            (
                TargetSpec::superh(),
                "# whole-line comment\n.text\nmov #5,r1 ! trailing comment\n",
                vec![0x05, 0xe1],
            ),
        ];
        for (spec, source, expected) in cases {
            let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
            assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
            assert_eq!(instruction_bytes(&result.module), [expected], "{spec:?}");
        }
    }

    #[test]
    fn seeded_target_comments_and_separators_survive_full_preprocessing() {
        let cases = [
            (
                IsaFamily::Avr,
                concat!(
                    "  # whole-line comment\n",
                    ".text\n",
                    ".macro emit\n",
                    "nop ; macro-body comment\n",
                    ".endm\n",
                    ".if 1 ; conditional comment\n",
                    "emit ; invocation comment\n",
                    ".endif\n",
                    "nop $ nop ; separator then comment\n",
                ),
                vec![0x00, 0x00],
                3,
            ),
            (
                IsaFamily::PaRisc,
                concat!(
                    "  # whole-line comment\n",
                    ".text\n",
                    ".macro emit\n",
                    "nop ; macro-body comment\n",
                    ".endm\n",
                    ".set flag$one, 1 ; dollar symbol\n",
                    ".if flag$one ; conditional comment\n",
                    "emit ; invocation comment\n",
                    ".endif\n",
                    "nop ! nop ; separator then comment\n",
                ),
                vec![0x08, 0x00, 0x02, 0x40],
                3,
            ),
            (
                IsaFamily::Sparc,
                concat!(
                    "  # whole-line comment\n",
                    "  ! whole-line comment\n",
                    ".text\n",
                    ".macro emit\n",
                    "nop ! macro-body comment\n",
                    ".endm\n",
                    ".if 1 ! conditional comment\n",
                    "emit ! invocation comment\n",
                    ".endif\n",
                    "nop; nop ! separator then comment\n",
                ),
                vec![0x01, 0x00, 0x00, 0x00],
                3,
            ),
            (
                IsaFamily::Z80,
                concat!(
                    "  # whole-line comment\n",
                    ".text\n",
                    ".macro emit\n",
                    "nop ; macro-body comment\n",
                    ".endm\n",
                    ".if 1 ; conditional comment\n",
                    "emit ; invocation comment\n",
                    ".endif\n",
                    "nop ; semicolon is a comment, not a separator; nop\n",
                ),
                vec![0x00],
                2,
            ),
        ];

        for (family, source, expected, count) in cases {
            let result = assemble(source, AsmTarget::new(family), &Options::new());
            assert!(!result.has_errors(), "{family:?}: {:?}", result.diagnostics);
            assert_eq!(
                instruction_bytes(&result.module),
                vec![expected; count],
                "{family:?}"
            );
        }
    }

    #[test]
    fn bpf_ia64_pdp11_pj_and_mmix_syntax_survives_full_preprocessing() {
        let cases = [
            (
                IsaFamily::Bpf,
                concat!(
                    "# whole-line comment\n",
                    ".text\n",
                    ".macro emit\n",
                    "exit # macro-body comment\n",
                    ".endm\n",
                    ".if 1 // conditional comment\n",
                    "emit // invocation comment\n",
                    ".endif\n",
                    "exit`exit;exit # both separators\n",
                ),
                vec![0x95, 0, 0, 0, 0, 0, 0, 0],
                4,
            ),
            (
                IsaFamily::Ia64,
                concat!(
                    "# whole-line comment\n",
                    ".text\n",
                    ".macro emit\n",
                    "nop.m 0 // macro-body comment\n",
                    ".endm\n",
                    ".if 1 // conditional comment\n",
                    "emit // invocation comment\n",
                    ".endif\n",
                    "nop.m 0;nop.m 0{nop.m 0}nop.m 0\n",
                ),
                vec![0x01, 0, 0, 0, 0x01, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 0x04, 0],
                5,
            ),
            (
                IsaFamily::Pdp11,
                concat!(
                    "/ whole-line comment\n",
                    "# whole-line comment\n",
                    ".text\n",
                    ".macro emit\n",
                    "nop / macro-body comment\n",
                    ".endm\n",
                    ".if 1 # conditional comment\n",
                    "emit / invocation comment\n",
                    ".endif\n",
                    "nop;nop # separator and trailing comment\n",
                ),
                vec![0xa0, 0x00],
                3,
            ),
            (
                IsaFamily::Pj,
                concat!(
                    "/ whole-line comment\n",
                    "! whole-line comment\n",
                    "# whole-line comment\n",
                    ".text\n",
                    ".macro emit\n",
                    "nop ! macro-body comment\n",
                    ".endm\n",
                    ".if 1 / conditional comment\n",
                    "emit ! invocation comment\n",
                    ".endif\n",
                    "nop;nop / separator and trailing comment\n",
                ),
                vec![0x00],
                3,
            ),
            (
                IsaFamily::Mmix,
                concat!(
                    "* whole-line comment\n",
                    "# whole-line comment\n",
                    ".text\n",
                    ".macro emit value\n",
                    "set $4,\\value % macro-body comment\n",
                    ".endm\n",
                    ".if 1 ! conditional comment\n",
                    "emit #1234 % invocation comment\n",
                    ".endif\n",
                    "set $4,#1234;set $4,#1234 ! separator and trailing comment\n",
                ),
                vec![0xe3, 0x04, 0x12, 0x34],
                3,
            ),
        ];

        for (family, source, expected, count) in cases {
            let result = assemble(source, AsmTarget::new(family), &Options::new());
            assert!(!result.has_errors(), "{family:?}: {:?}", result.diagnostics);
            assert_eq!(
                instruction_bytes(&result.module),
                vec![expected; count],
                "{family:?}"
            );
        }
    }

    #[test]
    fn d10v_and_d30v_comments_symbols_and_parallel_operands_survive_preprocessing() {
        for family in [IsaFamily::D10v, IsaFamily::D30v] {
            let result = assemble(
                concat!(
                    "# whole-line comment\n",
                    ".data\n",
                    ".macro emit value\n",
                    ".byte \\value ; macro-body comment\n",
                    ".endm\n",
                    ".set $enabled, 1 ; dollar symbol\n",
                    ".if $enabled ; conditional comment\n",
                    "emit 7 ; invocation comment\n",
                    ".endif\n",
                    ".text\n",
                    "nop || nop ; parallel pair\n",
                    "nop <- nop ; reverse pair\n",
                ),
                AsmTarget::new(family),
                &Options::new(),
            );
            assert!(!result.has_errors(), "{family:?}: {:?}", result.diagnostics);
            assert_eq!(data_values(&result.module).len(), 1, "{family:?}");
            let encoded = instruction_bytes(&result.module);
            assert_eq!(encoded.len(), 2, "{family:?}");
            let operands = result
                .module
                .items()
                .filter_map(|(_, item)| match item {
                    AsmItem::Instruction(instruction) => instruction.operands.first(),
                    _ => None,
                })
                .chain(core::iter::once(&Operand::Immediate(Expr::Integer(0))))
                .filter_map(|operand| match operand {
                    Operand::Opaque(text) => result.module.resolve(*text).ok(),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(operands, ["|| nop", "<- nop"], "{family:?}");
        }
    }

    #[test]
    fn remaining_nondefault_seeded_syntax_reaches_macros_and_conditionals() {
        let cases = [
            (
                IsaFamily::X86,
                "/ whole-line comment\n.data\n.macro emit\n.byte 1 # macro\n.endm\n.if 1 # condition\nemit # invoke\n.endif\n.byte 2;.byte 3\n",
                vec![1, 2, 3],
            ),
            (
                IsaFamily::Csky,
                ".data\n.macro emit\n.byte 1 // macro\n.endm\n.if 1 // condition\nemit // invoke\n.endif\n.byte 2;.byte 3\n",
                vec![1, 2, 3],
            ),
            (
                IsaFamily::Dlx,
                ".data\n.macro emit\n.byte 1 ; macro\n.endm\n.if 1 ; condition\nemit ; invoke\n.endif\n.byte 2@.byte 3 ; separator\n",
                vec![1, 2, 3],
            ),
            (
                IsaFamily::Epiphany,
                ".data\n.macro emit\n.byte 1 // macro\n.endm\n.if 1 ; condition\nemit // invoke\n.endif\n.byte 2`.byte 3 ; separator\n",
                vec![1, 2, 3],
            ),
            (
                IsaFamily::Ip2k,
                ".data\n.macro emit\n.byte 1 // macro\n.endm\n.if 1 ; condition\nemit // invoke\n.endif\n.byte 2 ; semicolon is a comment\n",
                vec![1, 2],
            ),
            (
                IsaFamily::Kvx,
                ".data\n.set $enabled,1\n.macro emit\n.byte 1\n.endm\n.if $enabled\nemit\n.endif\n.byte 2;.byte 3\n",
                vec![1, 2, 3],
            ),
            (
                IsaFamily::Mcore,
                "/ whole-line comment\n.data\n.macro emit\n.byte 1 / macro\n.endm\n.if 1 # condition\nemit / invoke\n.endif\n.byte 2;.byte 3\n",
                vec![1, 2, 3],
            ),
            (
                IsaFamily::Wasm,
                "; whole-line comment\n.data\n.macro emit\n.byte 1 ; macro\n.endm\n.if 1 # condition\nemit ; invoke\n.endif\n.byte 2;.byte 3\n",
                vec![1, 2],
            ),
            (
                IsaFamily::Xtensa,
                ".data\n.macro emit\n.byte 1 // macro\n.endm\n.if 1 // condition\nemit // invoke\n.endif\n.byte 2;.byte 3\n",
                vec![1, 2, 3],
            ),
        ];

        for (family, source, expected) in cases {
            let result = assemble(source, AsmTarget::new(family), &Options::new());
            assert!(!result.has_errors(), "{family:?}: {:?}", result.diagnostics);
            let values = data_values(&result.module)
                .into_iter()
                .chain([DataValue::Bytes(Vec::new())])
                .filter_map(|value| match value {
                    DataValue::Integer {
                        value: Expr::Integer(value),
                        ..
                    } => Some(value),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(values, expected, "{family:?}");
        }
    }

    #[test]
    fn arm_family_comments_survive_conditionals_rept_and_macro_expressions() {
        let cases = [
            (
                TargetSpec::arm(),
                ".if 1 @ condition\n.altmacro // mode\n.macro emit value @ definition\n.byte \\value\n.endm\nemit %1+2 // invocation\n.endif @ close\n.rept 2 // repeat\n.byte 9\n.endr\n",
            ),
            (
                TargetSpec::aarch64(),
                ".if 1 // condition\n.altmacro // mode\n.macro emit value // definition\n.byte \\value\n.endm\nemit %1+2 // invocation\n.endif // close\n.rept 2 // repeat\n.byte 9\n.endr\n",
            ),
        ];
        for (spec, source) in cases {
            let result = assemble(source, AsmTarget::from_spec(spec), &Options::new());
            assert!(!result.has_errors(), "{spec:?}: {:?}", result.diagnostics);
            let source_values = data_values(&result.module)
                .into_iter()
                .filter_map(|value| match value {
                    DataValue::Integer {
                        value: Expr::Integer(value),
                        width: 1,
                    } => Some(value),
                    _ => None,
                })
                .collect::<Vec<_>>();
            assert_eq!(source_values, [3, 9, 9], "{spec:?}");
        }
    }

    #[test]
    fn same_section_difference_is_materialized_before_emission() {
        let result = assemble(
            ".data\nstart:\n.zero 12\nend:\n.quad end - start\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(
            !result.has_errors(),
            "diagnostics: {:?}",
            result.diagnostics
        );
        assert_eq!(result.layout.fixups, [] as [Fixup; 0]);
        assert!(matches!(
            data_values(&result.module).last(),
            Some(DataValue::Integer {
                value: Expr::Integer(12),
                width: 8
            })
        ));
    }

    #[test]
    fn location_counter_difference_is_materialized_before_emission() {
        let result = assemble(
            ".data\nstart:\n.zero 12\n.quad . - start\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(result.layout.fixups, [] as [Fixup; 0]);
        assert!(matches!(
            data_values(&result.module).last(),
            Some(DataValue::Integer {
                value: Expr::Integer(12),
                width: 8
            })
        ));
    }

    #[test]
    fn same_section_set_alias_minus_location_folds_for_every_data_width() {
        for (directive, width) in [(".byte", 1), (".word", 2), (".long", 4), (".quad", 8)] {
            let source = format!(".data\n.set here,.\n{directive} here-.\n");
            let result = assemble(
                &source,
                AsmTarget::from_spec(TargetSpec::x86_64()),
                &Options::new(),
            );
            assert!(!result.has_errors(), "{source}: {:?}", result.diagnostics);
            assert!(result.layout.fixups.is_empty(), "{source}");
            assert!(result.module.fixups().next().is_none(), "{source}");
            assert_eq!(
                data_values(&result.module).last(),
                Some(&DataValue::Integer {
                    value: Expr::Integer(0),
                    width,
                })
            );
        }
    }

    #[test]
    fn conditionals_exclude_unseeded_branches() {
        let source = concat!(".data\n", ".ifdef FEATURE\n", ".byte 0x01\n", ".endif\n",);
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors());
        assert_eq!(data_values(&result.module), [] as [DataValue; 0]);
    }

    #[test]
    fn conditional_bignums_warn_and_select_gnu_substituted_branches() {
        let source = concat!(
            ".data\n",
            ".if 340282366920938463463374607431768211455 == 0\n",
            ".byte 1\n",
            ".endif\n",
            ".if 1 << 340282366920938463463374607431768211455\n",
            ".byte 2\n",
            ".endif\n",
            ".if 0 && 340282366920938463463374607431768211455\n",
            ".byte 0\n",
            ".else\n",
            ".byte 3\n",
            ".endif\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert!(matches!(
            data_values(&result.module).as_slice(),
            [
                DataValue::Integer {
                    value: Expr::Integer(1),
                    width: 1,
                },
                DataValue::Integer {
                    value: Expr::Integer(2),
                    width: 1,
                },
                DataValue::Integer {
                    value: Expr::Integer(3),
                    width: 1,
                },
            ]
        ));

        let warnings = result
            .diagnostics
            .iter()
            .filter(|diagnostic| diagnostic.severity() == stratum_diagnostics::Severity::Warning)
            .collect::<Vec<_>>();
        assert_eq!(
            warnings
                .iter()
                .map(|diagnostic| diagnostic.message())
                .collect::<Vec<_>>(),
            [
                "left operand is a bignum; integer 0 assumed",
                "right operand is a bignum; integer 0 assumed",
                "right operand is a bignum; integer 0 assumed",
            ]
        );
        let conditional_starts = source
            .match_indices(".if")
            .map(|(offset, _)| u32::try_from(offset).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            warnings
                .iter()
                .flat_map(|diagnostic| diagnostic.labels())
                .map(|label| label.span.start())
                .collect::<Vec<_>>(),
            conditional_starts,
        );
    }

    #[test]
    fn set_symbol_is_visible_to_later_ifdef_and_if() {
        let source = concat!(
            ".data\n",
            ".set X, 1\n",
            ".ifdef X\n",
            ".byte 0x01\n",
            ".endif\n",
            ".if X\n",
            ".byte 0x02\n",
            ".endif\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(data_values(&result.module).len(), 2);
    }

    #[test]
    fn macro_defined_symbol_is_visible_to_later_if() {
        let source = concat!(
            ".macro define_flag\n",
            ".set FLAG, 1\n",
            ".endm\n",
            ".data\n",
            "define_flag\n",
            ".if FLAG\n",
            ".byte 0x7f\n",
            ".endif\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(data_values(&result.module).len(), 1);
    }

    #[test]
    fn active_labels_assignments_and_common_update_conditionals() {
        let source = concat!(
            ".data\n",
            "known:\n",
            "Y = 2\n",
            ".comm COMMON, 4\n",
            ".ifdef known\n",
            ".byte 1\n",
            ".endif\n",
            ".if Y - 1\n",
            ".byte 2\n",
            ".endif\n",
            ".ifdef COMMON\n",
            ".byte 3\n",
            ".endif\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(data_values(&result.module).len(), 3);
    }

    #[test]
    fn inactive_symbol_definitions_do_not_update_conditionals() {
        let source = concat!(
            ".data\n",
            ".if 0\n",
            ".set HIDDEN, 1\n",
            ".endif\n",
            ".ifdef HIDDEN\n",
            ".byte 1\n",
            ".endif\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(data_values(&result.module), [] as [DataValue; 0]);
    }

    #[test]
    fn inactive_macro_definitions_do_not_update_later_conditionals() {
        let source = concat!(
            ".data\n",
            ".if 0\n",
            ".macro define_flag\n",
            ".set FLAG, 1\n",
            ".endm\n",
            ".endif\n",
            "define_flag\n",
            ".ifdef FLAG\n",
            ".byte 1\n",
            ".endif\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains("define_flag"))
        );
        assert_eq!(data_values(&result.module), [] as [DataValue; 0]);
    }

    #[test]
    fn environment_update_ignores_non_defining_or_malformed_statements() {
        let mut env = Options::new().environment();
        update_environment("\"unterminated\n", &mut env);
        update_environment("123\n", &mut env);
        update_environment(".set\n", &mut env);
        update_environment(".set 1, 2\n", &mut env);
        update_environment(".set EMPTY\n", &mut env);
        update_environment(".set BAD BAD\n", &mut env);
        update_environment(".set BAD,\n", &mut env);
        update_environment(".set UNKNOWN, MISSING\n", &mut env);
        update_environment(".comm\n", &mut env);
        assert!(!env.defined("BAD"));
        assert!(!env.defined("UNKNOWN"));
    }

    #[test]
    fn environment_update_tracks_label_sections_for_conditionals() {
        let mut env = Options::new().environment();
        for statement in [".text\n", "text:\n", ".data\n", "data:\n"] {
            update_environment(statement, &mut env);
        }
        assert_eq!(env.symbol_section("text"), Some(".text"));
        assert_eq!(env.symbol_section("data"), Some(".data"));
    }

    #[test]
    fn macro_emits_data() {
        let source = ".macro emit val\n.long \\val\n.endm\n.data\nemit 0x2a\n";
        let result = assemble(source, target(), &Options::new());
        assert!(!result.has_errors());
        let values = data_values(&result.module);
        assert_eq!(values.len(), 1);
        assert!(matches!(
            values.first(),
            Some(DataValue::Integer { width: 4, .. })
        ));
    }

    #[test]
    fn macro_stage_error_propagates() {
        let result = assemble(".endm\n", target(), &Options::new());
        assert!(result.has_errors());
        assert_eq!(result.module.section_count(), 0);
        assert!(result.layout.section_sizes.is_empty());
        let message = result.diagnostics.first().unwrap().message();
        assert!(message.contains("macro expansion failed"), "{message}");
    }

    #[test]
    fn macro_observation_errors_retain_the_observed_source_span() {
        let error = Macros::new().expand(".endm\n").unwrap_err();
        let span = Span::new(FileId::from_raw(0), 7, 13);
        let macro_error_span = |res| match res {
            Err(InterleaveError::Macro { span, .. }) => Some(span),
            _ => None,
        };
        assert_eq!(
            macro_error_span(classify_macro_observation(
                Ok(stratum_gas_macros::BlockCompleteness::Complete),
                span
            )),
            None
        );
        assert_eq!(
            macro_error_span(classify_macro_observation(Err(error), span)),
            Some(span)
        );
    }

    #[test]
    fn unterminated_macro_stage_error_propagates_at_eof() {
        let result = assemble(".macro m\n", target(), &Options::new());
        assert!(result.has_errors());
        let message = result.diagnostics.first().unwrap().message();
        assert!(message.contains("macro expansion failed"), "{message}");
    }

    #[test]
    fn conditional_stage_error_propagates() {
        let result = assemble(".if 1\n.byte 1\n", target(), &Options::new());
        assert!(result.has_errors());
        assert_eq!(result.module.section_count(), 0);
        let diagnostic = result.diagnostics.first().unwrap();
        assert!(diagnostic.message().contains("conditional assembly failed"));
        assert_eq!(diagnostic.labels().len(), 1);

        let direct = assemble(".endif\n", target(), &Options::new());
        assert!(direct.has_errors());
        assert!(
            direct
                .diagnostics
                .first()
                .unwrap()
                .message()
                .contains("conditional assembly failed")
        );

        let inactive = assemble(".if 1\n.else\n.elseif 1\n", target(), &Options::new());
        assert!(inactive.has_errors());
        assert!(
            inactive
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains("conditional assembly failed"))
        );

        let mut bounded_source = String::from(".if 1\n.else\n");
        bounded_source.push_str(&".elseif 1\n".repeat(MAX_PREPROCESSING_ERRORS.saturating_add(1)));
        let bounded = assemble(&bounded_source, target(), &Options::new().with_keep_going());
        assert_eq!(bounded.diagnostics.len(), MAX_PREPROCESSING_ERRORS);
    }

    #[test]
    fn directive_stage_error_stops_before_layout() {
        let result = assemble(".text\n.bogus_directive\n", target(), &Options::new());
        assert!(result.has_errors());
        assert!(result.layout.section_sizes.is_empty());
    }

    #[test]
    fn diagnostics_retain_original_offsets_after_preprocessing() {
        let source = concat!(
            ".if 0\n",
            ".byte 1\n",
            ".endif\n",
            ".macro emit value\n",
            ".byte \\value\n",
            ".endm\n",
            "emit 7\n",
            ".bogus_directive\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let label = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .next()
            .unwrap();
        assert_eq!(
            label.span.start(),
            u32::try_from(source.find(".bogus_directive").unwrap()).unwrap()
        );
    }

    #[test]
    fn diagnostics_from_macro_expansions_point_to_the_invocation() {
        let source = ".macro bad\n.bogus_directive\n.endm\n  bad\n";
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let label = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .next()
            .unwrap();
        assert_eq!(
            label.span.start(),
            u32::try_from(source.rfind("bad\n").unwrap()).unwrap()
        );
    }

    #[test]
    fn leading_block_comments_do_not_move_macro_diagnostic_origins() {
        let source = concat!(
            "/* definition */ .macro bad\n",
            ".bogus_directive\n",
            "/* closer */ .endm\n",
            "/* invocation */ bad\n",
        );
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let label = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .next()
            .unwrap();
        assert_eq!(
            label.span.start(),
            u32::try_from(source.rfind("bad\n").unwrap()).unwrap()
        );
    }

    #[test]
    fn generated_macro_diagnostics_anchor_after_labels_and_separators() {
        for invocation in ["label: bad", ".text; bad"] {
            let source = format!(".macro bad\n.bogus_directive\n.endm\n{invocation}\n");
            let result = assemble(&source, target(), &Options::new());
            assert!(result.has_errors());
            let label = result
                .diagnostics
                .iter()
                .flat_map(Diagnostic::labels)
                .next()
                .unwrap();
            assert_eq!(
                label.span.start(),
                u32::try_from(source.rfind("bad\n").unwrap()).unwrap(),
                "{invocation}"
            );
        }
    }

    #[test]
    fn transformed_statement_diagnostics_retain_columns() {
        let source = ".data;    .bogus_directive\n";
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let label = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .next()
            .unwrap();
        assert_eq!(
            label.span.start(),
            u32::try_from(source.find(".bogus_directive").unwrap()).unwrap()
        );
    }

    #[test]
    fn target_syntax_diagnostics_retain_macro_invocation_origins() {
        for (family, source) in [
            (
                IsaFamily::Bpf,
                "# whole line\n.if 0 // hidden\n.byte 1\n.endif\n.macro bad\n.bogus_directive\n.endm\n.data` bad // tail\n",
            ),
            (
                IsaFamily::Ia64,
                "# whole line\n.if 0 // hidden\n.byte 1\n.endif\n.macro bad\n.bogus_directive\n.endm\n.data} bad // tail\n",
            ),
            (
                IsaFamily::D10v,
                "# whole line\n.if 0 ; hidden\n.byte 1\n.endif\n.macro bad\n.bogus_directive\n.endm\n.data\nbad ; tail\n",
            ),
            (
                IsaFamily::D30v,
                "# whole line\n.if 0 ; hidden\n.byte 1\n.endif\n.macro bad\n.bogus_directive\n.endm\n.data\nbad ; tail\n",
            ),
            (
                IsaFamily::Pdp11,
                "/ whole line\n.if 0 # hidden\n.byte 1\n.endif\n.macro bad\n.bogus_directive\n.endm\n.data; bad / tail\n",
            ),
            (
                IsaFamily::Pj,
                "! whole line\n.if 0 / hidden\n.byte 1\n.endif\n.macro bad\n.bogus_directive\n.endm\n.data; bad ! tail\n",
            ),
            (
                IsaFamily::Mmix,
                "* whole line\n.if 0 ! hidden\n.byte 1\n.endif\n.macro bad\n.bogus_directive\n.endm\n.data; bad % tail\n",
            ),
        ] {
            let result = assemble(source, AsmTarget::new(family), &Options::new());
            assert!(result.has_errors(), "{family:?}");
            let label = result
                .diagnostics
                .iter()
                .flat_map(Diagnostic::labels)
                .next()
                .unwrap();
            assert_eq!(
                label.span.start(),
                u32::try_from(source.rfind("bad").unwrap()).unwrap(),
                "{family:?}"
            );
        }
    }

    #[test]
    fn repeated_block_diagnostics_point_to_the_body() {
        let source = ".rept 2\n    .bogus_directive\n.endr\n";
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let labels = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .collect::<Vec<_>>();
        assert_eq!(labels.len(), 2);
        let expected = u32::try_from(source.find(".bogus_directive").unwrap()).unwrap();
        assert!(labels.iter().all(|label| label.span.start() == expected));
    }

    #[test]
    fn substituted_iteration_diagnostics_point_to_the_body_template() {
        let source = ".irp x,one,two\n    .bogus_\\x\n.endr\n";
        let result = assemble(source, target(), &Options::new());
        assert!(result.has_errors());
        let labels = result
            .diagnostics
            .iter()
            .flat_map(Diagnostic::labels)
            .collect::<Vec<_>>();
        assert_eq!(labels.len(), 2);
        let expected = u32::try_from(source.find(".bogus_\\x").unwrap()).unwrap();
        assert!(labels.iter().all(|label| label.span.start() == expected));
    }

    #[test]
    fn oversized_location_counter_is_rejected_before_layout() {
        let source = ".data\n.skip 0xffffffffffffffff\n.skip 0xffffffffffffffff\n";
        let mut result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(result.has_errors());
        assert!(result.layout.section_sizes.is_empty());
        assert_eq!(
            result.diagnostics.last().map(Diagnostic::message),
            Some("invalid directive argument")
        );
        result.prepare_partial_emission().unwrap();
        assert_eq!(
            result
                .layout
                .section_sizes
                .values()
                .copied()
                .collect::<Vec<_>>(),
            [0]
        );
        let bytes = stratum_gas_emit::write_elf(&result.module, &result.layout).unwrap();
        assert!(bytes.starts_with(b"\x7fELF"));
    }

    #[test]
    fn partial_preparation_discards_data_that_cannot_be_laid_out() {
        let mut result = assemble(".data\n.quad left+right\n", target(), &Options::new());
        assert!(
            result.has_errors(),
            "diagnostics={:?}, layout={:?}, module={:?}",
            result.diagnostics,
            result.layout,
            result.module
        );
        assert!(result.layout.section_sizes.is_empty());
        result.prepare_partial_emission().unwrap();
        assert_eq!(
            result
                .layout
                .section_sizes
                .values()
                .copied()
                .collect::<Vec<_>>(),
            [0]
        );
    }

    #[test]
    fn partial_preparation_bounds_oversized_alignment() {
        let mut result = assemble(
            ".data\n.align 67108864\n.bogus_directive\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(result.has_errors());
        result.prepare_partial_emission().unwrap();
        assert!(result.module.items().any(|(_, item)| {
            matches!(
                item,
                AsmItem::Align(Align {
                    bytes: 1,
                    fill: None
                })
            )
        }));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one fixture covers every partial-emission normalization shape"
    )]
    fn partial_writer_compatibility_normalizes_every_unsupported_item_shape() {
        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let span = Span::point(FileId::from_raw(0), 0);
        let mnemonic = module.intern("unknown").unwrap();
        module
            .add_item(
                text,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                span,
            )
            .unwrap();
        let mut structured = Instruction::new(0, mnemonic);
        structured
            .operands
            .push(Operand::Immediate(Expr::Integer(0)));
        module
            .add_item(text, AsmItem::Instruction(structured), span)
            .unwrap();
        let directive = module.intern(".unsupported").unwrap();
        module
            .add_item(
                text,
                AsmItem::Directive(Directive {
                    name: directive,
                    args: Vec::new(),
                }),
                span,
            )
            .unwrap();
        module
            .add_item(text, AsmItem::OpaqueBytes(vec![1, 2]), span)
            .unwrap();

        let bss_name = module.intern(".bss").unwrap();
        let bss = module
            .add_section(AsmSection::new(
                bss_name,
                SectionKind::Bss,
                1,
                SectionFlags::data(),
            ))
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::FileLine(FileLine {
                    file: 0,
                    line: 1,
                    column: 1,
                }),
                span,
            )
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Align(Align {
                    bytes: 4,
                    fill: Some(1),
                }),
                span,
            )
            .unwrap();
        module
            .add_item(bss, AsmItem::Data(Data::bytes(vec![1, 2, 3])), span)
            .unwrap();
        let mut encoded = Instruction::new(0, mnemonic);
        encoded.encoding = Some(InstructionEncoding {
            bytes: vec![0xaa, 0xbb],
            canonical: true,
        });
        module
            .add_item(bss, AsmItem::Instruction(encoded), span)
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                span,
            )
            .unwrap();
        module
            .add_item(bss, AsmItem::OpaqueBytes(vec![9]), span)
            .unwrap();
        module
            .add_item(
                bss,
                AsmItem::Directive(Directive {
                    name: directive,
                    args: Vec::new(),
                }),
                span,
            )
            .unwrap();

        make_rejected_instructions_emittable(
            &mut module,
            &GasEncoder {
                target: AsmTarget::new(IsaFamily::Other(0)),
            },
        );
        make_rejected_instructions_emittable(
            &mut module,
            &GasEncoder {
                target: AsmTarget::new(IsaFamily::X86),
            },
        );
        module
            .add_item(
                text,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                span,
            )
            .unwrap();
        let missing = AsmItemId::from_raw(u32::MAX);
        make_partial_writer_items_compatible(&mut module, vec![(false, vec![missing])]);
        bound_partial_items(&mut module, &[missing]);
        make_partial_writer_compatible(&mut module);
        bound_partial_materialization(&mut module);
        let layout =
            stratum_gas_layout::lay_out_and_apply(&mut module, &stratum_gas_layout::DefaultSizer)
                .unwrap();
        let bytes = stratum_gas_emit::write_elf(&module, &layout).unwrap();
        assert!(bytes.starts_with(b"\x7fELF"));
    }

    #[test]
    fn empty_source_succeeds_without_errors() {
        let result = assemble("", target(), &Options::new());
        assert!(!result.has_errors());
        assert!(result.diagnostics.is_empty());
    }

    #[test]
    fn preliminary_and_final_layout_failures_are_reported() {
        fn fail_local_resolution(_: &mut AsmModule) -> Result<(), LayoutError> {
            Err(LayoutError::UnknownItem)
        }

        fn fail_preliminary(_: &AsmModule) -> Result<Layout, LayoutError> {
            Err(LayoutError::OffsetOverflow)
        }

        fn fail_final(_: &mut AsmModule) -> Result<Layout, LayoutError> {
            Err(LayoutError::FixupRejected)
        }

        let options = Options::new();
        let local_resolution = assemble_impl_with_layout(
            "",
            target(),
            &options,
            None,
            fail_local_resolution,
            pipeline_lay_out,
            pipeline_lay_out_and_apply,
        );
        assert!(local_resolution.has_errors());
        assert!(
            local_resolution
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains("unknown item"))
        );

        let preliminary = assemble_impl_with_layout(
            "",
            target(),
            &options,
            None,
            pipeline_resolve_local_control_flow,
            fail_preliminary,
            pipeline_lay_out_and_apply,
        );
        assert!(preliminary.has_errors());
        assert!(preliminary.layout.section_sizes.is_empty());
        assert!(
            preliminary
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains("offset overflowed"))
        );

        let final_layout = assemble_impl_with_layout(
            "",
            target(),
            &options,
            None,
            pipeline_resolve_local_control_flow,
            pipeline_lay_out,
            fail_final,
        );
        assert!(final_layout.has_errors());
        assert!(final_layout.layout.section_sizes.is_empty());
        assert!(
            final_layout
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains("rejected a generated fixup"))
        );
    }

    #[test]
    fn an_existing_nonempty_debug_line_section_is_reported_by_the_pipeline() {
        let result = assemble(
            concat!(
                ".file 1 \"main.c\"\n",
                ".text\n",
                ".loc 1 1 0\n",
                "nop\n",
                ".section .debug_line,\"\",@progbits\n",
                ".byte 1\n",
            ),
            target(),
            &Options::new(),
        );
        assert!(result.has_errors());
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains(".debug_line"))
        );
        assert!(result.layout.section_sizes.is_empty());
    }

    #[test]
    fn normal_compiler_cfi_emits_exact_eh_frame_bytes_and_relocation() {
        let source = concat!(
            ".text\n",
            ".globl foo\n",
            ".type foo,@function\n",
            "foo:\n",
            ".cfi_startproc\n",
            "ret\n",
            ".cfi_endproc\n",
            ".size foo,.-foo\n",
        );
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(
            section_bytes(&result.module, ".eh_frame"),
            [
                0x14, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 0x10, 1, 0x1b, 0x0c, 7, 8,
                0x90, 1, 0, 0, 0x14, 0, 0, 0, 0x1c, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0,
            ]
        );
        let (eh_frame, _) = result
            .module
            .sections()
            .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".eh_frame"))
            .unwrap();
        assert_eq!(result.layout.section_sizes.get(&eh_frame), Some(&48));
        let (_, relocation) = result
            .module
            .fixups()
            .find(|(_, fixup)| fixup.section == eh_frame)
            .unwrap();
        assert_eq!(relocation.offset, 32);
        assert_eq!(relocation.width, 4);
        assert_eq!(relocation.kind, RelocKind::Relative32);
        assert!(matches!(
            relocation.target,
            Expr::SectionOffset { offset: 0, .. }
        ));

        let object = stratum_gas_emit::write_elf(&result.module, &result.layout).unwrap();
        let elf = ElfFile::parse(&object).unwrap();
        let header = elf
            .section_headers
            .iter()
            .find(|header| header.name.as_deref() == Some(b".eh_frame"))
            .unwrap();
        let section = elf
            .sections
            .iter()
            .find(|section| section.header_index == header.index)
            .unwrap();
        assert_eq!(section.data, section_bytes(&result.module, ".eh_frame"));
        assert_eq!(elf.relocations.len(), 1);
        assert_eq!(elf.relocations.first().unwrap().offset, 32);
        assert_eq!(
            elf.relocations.first().unwrap().relocation_type,
            ElfRelocationType::RX8664Pc32
        );
    }

    #[test]
    fn multi_section_cfi_keeps_exact_cie_identity_order_and_targets() {
        let result = assemble(
            concat!(
                ".section .text.first,\"ax\",@progbits\n",
                "first:\n.cfi_startproc\nnop\n.cfi_endproc\n",
                ".section .text.second,\"ax\",@progbits\n",
                "second:\n.cfi_startproc\n.cfi_return_column 15\nnop\n.cfi_endproc\n",
                ".section .text.third,\"ax\",@progbits\n",
                "third:\n.cfi_startproc\nnop\n.cfi_endproc\n",
            ),
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(
            section_bytes(&result.module, ".eh_frame"),
            [
                0x14, 0, 0, 0, // first CIE length
                0, 0, 0, 0, // CIE id
                1, b'z', b'R', 0, // version and augmentation
                1, 0x78, 0x10, 1, // alignments, return column, augmentation length
                0x1b, 0x0c, 7, 8, // pointer encoding and initial CFA
                0x90, 1, 0, 0, // initial return-address rule and padding
                0x14, 0, 0, 0, // first FDE length
                0x1c, 0, 0, 0, // first CIE pointer
                0, 0, 0, 0, // relocated first initial location
                1, 0, 0, 0, // first code range
                0, 0, 0, 0, // augmentation and padding
                0, 0, 0, 0, // FDE padding
                0x14, 0, 0, 0, // distinct second CIE length
                0, 0, 0, 0, // CIE id
                1, b'z', b'R', 0, // version and augmentation
                1, 0x78, 0x0f, 1, // distinct return column
                0x1b, 0x0c, 7, 8, // pointer encoding and initial CFA
                0x90, 1, 0, 0, // initial return-address rule and padding
                0x14, 0, 0, 0, // second FDE length
                0x1c, 0, 0, 0, // second CIE pointer
                0, 0, 0, 0, // relocated second initial location
                1, 0, 0, 0, // second code range
                0, 0, 0, 0, // augmentation and padding
                0, 0, 0, 0, // FDE padding
                0x14, 0, 0, 0, // third FDE length, reusing the first CIE
                0x64, 0, 0, 0, // backward pointer to the first CIE
                0, 0, 0, 0, // relocated third initial location
                1, 0, 0, 0, // third code range
                0, 0, 0, 0, // augmentation and padding
                0, 0, 0, 0, // FDE padding
            ]
        );

        let (eh_frame, _) = result
            .module
            .sections()
            .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".eh_frame"))
            .unwrap();
        let mut relocations = result
            .module
            .fixups()
            .filter(|(_, fixup)| fixup.section == eh_frame)
            .map(|(_, fixup)| (fixup.offset, fixup.target.clone()))
            .chain([(u64::MAX, Expr::Integer(0))])
            .map(|(fixup_offset, target)| {
                if let Expr::SectionOffset { section, offset } = target {
                    (
                        fixup_offset,
                        result
                            .module
                            .resolve(result.module.section(section).name)
                            .unwrap(),
                        offset,
                    )
                } else {
                    (fixup_offset, "<not-section-relative>", u64::MAX)
                }
            })
            .collect::<Vec<_>>();
        assert_eq!(
            relocations.pop(),
            Some((u64::MAX, "<not-section-relative>", u64::MAX))
        );
        assert_eq!(
            relocations,
            [
                (32, ".text.first", 0),
                (80, ".text.second", 0),
                (104, ".text.third", 0),
            ]
        );
    }

    #[test]
    fn thousands_of_cfi_procedures_share_the_source_address_index() {
        const PROCEDURE_COUNT: usize = 4_096;
        let mut source = String::from(".text\n");
        for procedure in 0..PROCEDURE_COUNT {
            assert!(
                writeln!(
                    source,
                    ".Lcfi_{procedure}:\n.cfi_startproc\n.cfi_personality 0x9b,personality_{procedure}\nnop\n.cfi_def_cfa_offset 8\n.cfi_endproc"
                )
                .is_ok()
            );
        }

        let result = assemble(
            &source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        let (eh_frame, section) = result
            .module
            .sections()
            .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".eh_frame"))
            .unwrap();
        assert_eq!(section.items.len(), 1);
        assert_eq!(
            result
                .module
                .fixups()
                .filter(|(_, fixup)| fixup.section == eh_frame)
                .count(),
            PROCEDURE_COUNT * 2
        );
        assert_eq!(
            result
                .module
                .symbols()
                .filter(|(_, symbol)| {
                    symbol.flags.undefined
                        && result
                            .module
                            .resolve(symbol.name)
                            .is_ok_and(|name| name.starts_with("personality_"))
                })
                .count(),
            PROCEDURE_COUNT
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the table-driven test verifies each target's full CFI object contract"
    )]
    fn target_cfi_matches_gnu_frame_bytes_relocations_and_addend_style() {
        type CfiFixture = (
            TargetSpec,
            &'static [u8],
            RelocKind,
            bool,
            ElfRelocationType,
            u64,
            u64,
        );
        let fixtures: &[CfiFixture] = &[
            (
                TargetSpec::aarch64(),
                &[
                    0x10, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x7c, 0x1e, 1, 0x1b, 0x0c,
                    0x1f, 0, 0x10, 0, 0, 0, 0x18, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
                ],
                RelocKind::Relative32,
                true,
                ElfRelocationType::RAarch64Prel32,
                28,
                8,
            ),
            (
                TargetSpec::arm(),
                &[
                    0x10, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x7c, 0x0e, 1, 0x1b, 0x0c,
                    0x0d, 0, 0x10, 0, 0, 0, 0x18, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
                ],
                RelocKind::Relative32,
                false,
                ElfRelocationType::RArmRel32,
                28,
                4,
            ),
            (
                TargetSpec::riscv64(),
                &[
                    0x10, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 1, 1, 0x1b, 0x0c, 2, 0,
                    0x10, 0, 0, 0, 0x18, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
                ],
                RelocKind::Other(57),
                true,
                ElfRelocationType::RRiscv32Pcrel,
                28,
                8,
            ),
            (
                TargetSpec::mips(),
                &[
                    0, 0, 0, 0x10, // CIE length
                    0, 0, 0, 0, // CIE id
                    1, b'z', b'R', 0, // version and augmentation
                    1, 0x7c, 0x1f, 1, // code/data align, return column, aug length
                    0x0b, 0x0d, 0x1d, 0, // absolute sdata4 and initial CFA
                    0, 0, 0, 0x10, // FDE length
                    0, 0, 0, 0x18, // CIE pointer
                    0, 0, 0, 0, // relocated initial location
                    0, 0, 0, 4, // code range
                    0, 0, 0, 0, // augmentation length and padding
                ],
                RelocKind::Absolute32,
                false,
                ElfRelocationType::RMips32,
                28,
                4,
            ),
            (
                TargetSpec::powerpc(),
                &[
                    0, 0, 0, 0x10, 0, 0, 0, 0, 1, b'z', b'R', 0, 4, 0x7c, 0x41, 1, 0x1b, 0x0c, 1,
                    0, 0, 0, 0, 0x10, 0, 0, 0, 0x18, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0,
                ],
                RelocKind::Relative32,
                true,
                ElfRelocationType::RPpcRel32,
                28,
                4,
            ),
            (
                TargetSpec::s390x(),
                &[
                    0, 0, 0, 0x14, // CIE length
                    0, 0, 0, 0, // CIE id
                    1, b'z', b'R', 0, // version and augmentation
                    1, 0x78, 0x0e, 1, // code/data align, return column, aug length
                    0x1b, 0x0c, 0x0f, 0xa0, // pcrel sdata4 and CFA prefix
                    1, 0, 0, 0, // CFA offset tail and CIE padding
                    0, 0, 0, 0x14, // FDE length
                    0, 0, 0, 0x1c, // CIE pointer
                    0, 0, 0, 0, // relocated initial location
                    0, 0, 0, 4, // code range
                    0, 0, 0, 0, // augmentation length and padding
                    0, 0, 0, 0, // FDE padding
                ],
                RelocKind::Relative32,
                true,
                ElfRelocationType::R390Pc32,
                32,
                8,
            ),
            (
                TargetSpec::sparc(),
                &[
                    0, 0, 0, 0x10, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x7c, 0x0f, 1, 0x1b, 0x0c,
                    0x0e, 0, 0, 0, 0, 0x10, 0, 0, 0, 0x18, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0,
                ],
                RelocKind::Other(6),
                true,
                ElfRelocationType::RSparcDisp32,
                28,
                4,
            ),
        ];
        for (
            target,
            expected,
            kind,
            explicit_addend,
            relocation_type,
            relocation_offset,
            alignment,
        ) in fixtures
        {
            let type_marker = if matches!(
                target.arch,
                Architecture::Arm
                    | Architecture::Aarch64
                    | Architecture::PowerPc
                    | Architecture::Sparc
            ) {
                '%'
            } else {
                '@'
            };
            let source = format!(
                ".text\n.globl foo\n.type foo,{type_marker}function\nfoo:\n.cfi_startproc\nnop\n.cfi_endproc\n.size foo,.-foo\n"
            );
            let result = assemble(&source, AsmTarget::from_spec(*target), &Options::new());
            assert!(!result.has_errors(), "{target:?}: {:?}", result.diagnostics);
            assert_eq!(section_bytes(&result.module, ".eh_frame"), *expected);
            let (eh_frame, section) = result
                .module
                .sections()
                .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".eh_frame"))
                .unwrap();
            assert_eq!(section.align, *alignment);
            let (fixup_id, fixup) = result
                .module
                .fixups()
                .find(|(_, fixup)| fixup.section == eh_frame)
                .unwrap();
            assert_eq!(fixup.offset, *relocation_offset);
            assert_eq!(fixup.kind, *kind);
            assert_eq!(
                result.module.fixup_explicit_addend(fixup_id),
                Some(*explicit_addend)
            );

            let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
            let lowered = bridge
                .lower_to_oir(&result.module, BinaryFormat::Elf)
                .unwrap();
            let object = stratum_elf::write(&lowered).unwrap();
            let elf = ElfFile::parse(&object).unwrap();
            let header = elf
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".eh_frame"))
                .unwrap();
            assert_eq!(header.address_align, *alignment);
            let relocation = elf
                .relocations
                .iter()
                .find(|relocation| relocation.offset == *relocation_offset)
                .unwrap();
            assert_eq!(relocation.relocation_type, *relocation_type);
            assert_eq!(relocation.addend.is_some(), *explicit_addend);
        }
    }

    #[test]
    fn cfi_prologue_address_advances_match_gnu_as() {
        let result = assemble(
            concat!(
                ".text\n",
                "foo:\n",
                ".cfi_startproc\n",
                "pushq %rbp\n",
                ".cfi_def_cfa_offset 16\n",
                ".cfi_offset 6,-16\n",
                "movq %rsp,%rbp\n",
                ".cfi_def_cfa_register 6\n",
                "popq %rbp\n",
                ".cfi_def_cfa 7,8\n",
                "ret\n",
                ".cfi_endproc\n",
            ),
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(
            section_bytes(&result.module, ".eh_frame"),
            [
                0x14, 0, 0, 0, 0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 0x10, 1, 0x1b, 0x0c, 7, 8,
                0x90, 1, 0, 0, 0x1c, 0, 0, 0, 0x1c, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0x41, 0x0e,
                0x10, 0x86, 2, 0x43, 0x0d, 6, 0x41, 0x0c, 7, 8, 0, 0, 0,
            ]
        );
    }

    #[test]
    fn cfi_personality_and_lsda_emit_their_augmentation_relocations() {
        let result = assemble(
            concat!(
                ".text\n",
                "foo:\n",
                ".cfi_startproc\n",
                ".cfi_personality 0x9b,personality\n",
                ".cfi_lsda 0x1b,.LLSDA0\n",
                "ret\n",
                ".cfi_endproc\n",
                ".section .gcc_except_table,\"a\",@progbits\n",
                ".LLSDA0:\n",
                ".byte 0xff\n",
            ),
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        let bytes = section_bytes(&result.module, ".eh_frame");
        assert_eq!(bytes.get(9..14), Some(b"zPLR\0".as_slice()));
        let (eh_frame, _) = result
            .module
            .sections()
            .find(|(_, section)| result.module.resolve(section.name).ok() == Some(".eh_frame"))
            .unwrap();
        let relocations = result
            .module
            .fixups()
            .filter(|(_, fixup)| fixup.section == eh_frame)
            .map(|(_, fixup)| (fixup.offset, fixup.kind, fixup.width))
            .collect::<Vec<_>>();
        assert_eq!(
            relocations,
            [
                (19, RelocKind::Relative32, 4),
                (40, RelocKind::Relative32, 4),
                (49, RelocKind::Relative32, 4),
            ]
        );
        assert!(result.module.symbols().any(|(_, symbol)| {
            result.module.resolve(symbol.name).ok() == Some("personality") && symbol.flags.undefined
        }));
    }

    #[test]
    fn malformed_or_unemittable_cfi_is_never_silently_discarded() {
        for source in [
            ".text\nfoo:\n.cfi_startproc\nret\n",
            ".text\nfoo:\n.cfi_startproc\n.cfi_restore_state\nret\n.cfi_endproc\n",
            ".text\nfoo:\n.cfi_startproc\n.cfi_escape uleb128(symbol)\nret\n.cfi_endproc\n",
            ".cfi_sections .eh_frame_entry\n.text\nfoo:\n.cfi_startproc\nret\n.cfi_endproc\n",
        ] {
            let result = assemble(
                source,
                AsmTarget::from_spec(TargetSpec::x86_64()),
                &Options::new(),
            );
            assert!(result.has_errors(), "{source}");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|diagnostic| diagnostic.message().to_ascii_lowercase().contains("cfi")),
                "{:?}",
                result.diagnostics
            );
        }

        let other_target = assemble(
            ".text\nfoo:\n.cfi_startproc\n.cfi_endproc\n",
            AsmTarget::new(IsaFamily::Other(0xffff)),
            &Options::new(),
        );
        assert!(other_target.has_errors());
        assert!(other_target.diagnostics.iter().any(|diagnostic| {
            diagnostic
                .message()
                .contains("CFI emission is not implemented")
        }));
    }

    #[test]
    fn non_encoded_target_reports_instruction_without_silently_omitting_bytes() {
        let result = assemble(
            ".text\nnot_an_instruction\n",
            AsmTarget::new(IsaFamily::Other(0)),
            &Options::new(),
        );
        assert!(result.has_errors());
        assert_eq!(instruction_bytes(&result.module), [] as [Vec<u8>; 0]);
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.message().contains("no production GAS"))
        );
    }

    #[test]
    fn unavailable_adapter_reports_instructions_with_mode_and_features() {
        let mut names = AsmModule::new(AsmTarget::new(IsaFamily::Mos6502));
        let mode = names.intern("compact").unwrap();
        let feature = names.intern("extension").unwrap();
        let mut target = AsmTarget::new(IsaFamily::Mos6502).with_mode(mode);
        target.add_feature(feature);

        let result = assemble(".text\nnop\n", target, &Options::new());
        assert!(result.has_errors());
        assert_eq!(instruction_bytes(&result.module), [] as [Vec<u8>; 0]);
    }

    #[test]
    fn unregistered_production_adapters_never_succeed_with_zero_byte_instructions() {
        for family in [
            IsaFamily::Mos6502,
            IsaFamily::Wdc65816,
            IsaFamily::I8085,
            IsaFamily::M6800,
        ] {
            let mut result = assemble(".text\nnop\n", AsmTarget::new(family), &Options::new());
            assert!(result.has_errors(), "{family:?}");
            assert!(instruction_bytes(&result.module).is_empty(), "{family:?}");
            assert!(
                result.diagnostics.iter().any(|diagnostic| diagnostic
                    .message()
                    .contains("no production GAS instruction adapter")),
                "{family:?}: {:?}",
                result.diagnostics
            );
            result.prepare_partial_emission().unwrap();
            assert_eq!(instruction_bytes(&result.module), [Vec::<u8>::new()]);
        }
    }

    #[test]
    fn registered_encoder_rejection_is_an_assembly_error() {
        let mut result = assemble(
            ".text\nnot_an_instruction %g1\n",
            AsmTarget::new(IsaFamily::Sparc),
            &Options::new(),
        );
        assert!(result.has_errors());
        assert!(result.layout.section_sizes.is_empty());
        assert_eq!(instruction_bytes(&result.module), [] as [Vec<u8>; 0]);
        let diagnostic = result.diagnostics.last().unwrap();
        assert!(
            diagnostic
                .message()
                .contains("instruction encoder rejected")
        );
        assert!(
            diagnostic
                .message()
                .contains("unknown or unsupported mnemonic")
        );
        assert_eq!(diagnostic.labels().len(), 1);

        result.prepare_partial_emission().unwrap();
        assert_eq!(result.layout.section_sizes.len(), 1);
        assert_eq!(instruction_bytes(&result.module), [Vec::<u8>::new()]);

        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Sparc));
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = module.intern("not_an_instruction").unwrap();
        let mut instruction = Instruction::new(0, mnemonic);
        instruction.operands = vec![Operand::Immediate(Expr::Integer(0))];
        module
            .add_item(
                text,
                AsmItem::Instruction(instruction),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let diagnostics = collect_encoder_diagnostics(
            &module,
            &GasEncoder {
                target: AsmTarget::new(IsaFamily::Sparc),
            },
        );
        assert_eq!(diagnostics.len(), 1);
    }

    #[test]
    fn encoder_diagnostics_keep_a_bounded_prefix_and_one_truncation_marker() {
        let mut module = AsmModule::new(AsmTarget::new(IsaFamily::Sparc));
        let text_name = module.intern(".text").unwrap();
        let text = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = module.intern("not_an_instruction").unwrap();
        let span = Span::point(FileId::from_raw(0), 0);
        for _ in 0..10_000 {
            module
                .add_item(
                    text,
                    AsmItem::Instruction(Instruction::new(0, mnemonic)),
                    span,
                )
                .unwrap();
        }
        let encoder = GasEncoder {
            target: AsmTarget::new(IsaFamily::Sparc),
        };

        let exact = collect_encoder_diagnostics_with_limit(&module, &encoder, 4);
        assert_eq!(exact.len(), 4);
        assert!(exact.iter().take(3).all(|diagnostic| {
            diagnostic
                .message()
                .contains("instruction encoder rejected")
        }));
        assert_eq!(
            exact.last().unwrap().message(),
            ENCODER_DIAGNOSTIC_LIMIT_MESSAGE
        );

        let production = collect_encoder_diagnostics(&module, &encoder);
        assert_eq!(production.len(), MAX_ENCODER_DIAGNOSTICS);
        assert_eq!(
            production
                .iter()
                .filter(|diagnostic| { diagnostic.message() == ENCODER_DIAGNOSTIC_LIMIT_MESSAGE })
                .count(),
            1
        );
        assert_eq!(
            production.last().unwrap().message(),
            ENCODER_DIAGNOSTIC_LIMIT_MESSAGE
        );

        let mut accepted = AsmModule::new(AsmTarget::new(IsaFamily::Sparc));
        let name = accepted.intern(".text").unwrap();
        let section = accepted
            .add_section(AsmSection::new(
                name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let mnemonic = accepted.intern("nop").unwrap();
        accepted
            .add_item(
                section,
                AsmItem::Instruction(Instruction::new(0, mnemonic)),
                span,
            )
            .unwrap();
        assert!(collect_encoder_diagnostics(&accepted, &encoder).is_empty());
    }

    #[test]
    fn encoder_diagnostic_reservation_failure_uses_the_terminal_marker_slot() {
        fn not_retained() -> Diagnostic {
            Diagnostic::error("not retained")
        }

        let span = Span::point(FileId::from_raw(0), 0);
        let diagnostic_factory: fn() -> Diagnostic = not_retained;
        let mut successful = EncoderDiagnosticSink::with_limit(2);
        assert!(successful.push(span, diagnostic_factory));

        let mut diagnostics = EncoderDiagnosticSink::with_limit(2);
        diagnostics.reserve_amount = usize::MAX;
        assert!(!diagnostics.push(span, diagnostic_factory));
        assert!(diagnostics.truncated);
        assert_eq!(diagnostics.entries.len(), 1);
        assert_eq!(
            diagnostics.entries.first().map(Diagnostic::message),
            Some(ENCODER_DIAGNOSTIC_LIMIT_MESSAGE)
        );
        assert!(!diagnostics.push(span, diagnostic_factory));
        diagnostics.truncate(span);

        let mut terminal_failure = EncoderDiagnosticSink::with_limit(3);
        assert!(terminal_failure.push(span, || Diagnostic::error("replace me")));
        terminal_failure.terminal_reserve_amount = usize::MAX;
        terminal_failure.truncate(span);
        assert_eq!(terminal_failure.entries.len(), 1);
        assert_eq!(
            terminal_failure.entries.first().map(Diagnostic::message),
            Some(ENCODER_DIAGNOSTIC_LIMIT_MESSAGE)
        );
    }

    #[test]
    fn mips_encoding_honours_target_endianness_and_rejects_other_widths() {
        let source = ".text\nadd $t0,$t1,$t2\n";
        let big = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::mips()),
            &Options::new(),
        );
        assert!(!big.has_errors(), "{:?}", big.diagnostics);
        assert_eq!(
            instruction_bytes(&big.module),
            [vec![0x01, 0x2a, 0x40, 0x20]]
        );

        let little = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::mipsel()),
            &Options::new(),
        );
        assert!(!little.has_errors(), "{:?}", little.diagnostics);
        assert_eq!(
            instruction_bytes(&little.module),
            [vec![0x20, 0x40, 0x2a, 0x01]]
        );

        let unsupported = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::mips64()),
            &Options::new(),
        );
        assert!(
            unsupported.has_errors(),
            "diagnostics: {:?}, module: {:?}",
            unsupported.diagnostics,
            unsupported.module
        );
        assert_eq!(instruction_bytes(&unsupported.module), [] as [Vec<u8>; 0]);

        let rejected = assemble(
            ".text\nnot_an_instruction\n",
            AsmTarget::from_spec(TargetSpec::mips()),
            &Options::new(),
        );
        assert!(rejected.has_errors());
        assert_eq!(instruction_bytes(&rejected.module), [] as [Vec<u8>; 0]);

        let mut malformed = vec![0, 1, 2];
        assert!(
            apply_mips_endianness(&AsmTarget::from_spec(TargetSpec::mipsel()), &mut malformed)
                .is_err()
        );
        assert_eq!(
            encoding_attempt_bytes(finish_mips_attempt(
                &AsmTarget::from_spec(TargetSpec::mipsel()),
                EncodingAttempt::Encoded(EncodedInstruction::bytes(vec![0, 1, 2])),
            )),
            Some(Err(String::from(
                "MIPS GAS adapter returned a non-word instruction encoding"
            )))
        );
    }

    #[test]
    fn mips_pdr_relocations_use_implicit_addends() {
        let mut without_pdr = AsmModule::from_target_spec(TargetSpec::mips());
        apply_target_relocation_conventions(&mut without_pdr);
        assert_eq!(without_pdr.fixup_count(), 0);

        let mut module = AsmModule::from_target_spec(TargetSpec::mips());
        let name = module.intern(".pdr").unwrap();
        let section = module
            .add_section(AsmSection::new(
                name,
                SectionKind::Data,
                4,
                SectionFlags::data(),
            ))
            .unwrap();
        let item = module
            .add_item(
                section,
                AsmItem::Data(Data::bytes(vec![0; 4])),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        let fixup = module
            .add_fixup(Fixup {
                section,
                item,
                offset: 0,
                width: 4,
                target: Expr::Integer(0),
                kind: RelocKind::Absolute32,
                addend: 0,
            })
            .unwrap();
        module.set_fixup_explicit_addend(fixup, true).unwrap();
        apply_target_relocation_conventions(&mut module);
        assert_eq!(module.fixup_explicit_addend(fixup), Some(false));
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one relocation adapter matrix verifies every target end to end"
    )]
    fn relocation_aware_adapters_preserve_fixups_end_to_end() {
        for (target, source, raw_kind, width, offset, addend, explicit_addend) in [
            (TargetSpec::arm(), ".text\nb ext+4\n", 29, 4, 0, 4, false),
            (TargetSpec::arm(), ".text\nbl ext-4\n", 28, 4, 0, -4, false),
            (
                TargetSpec::aarch64(),
                ".text\nb ext+8\n",
                282,
                4,
                0,
                8,
                true,
            ),
            (
                TargetSpec::aarch64(),
                ".text\nbl ext-8\n",
                283,
                4,
                0,
                -8,
                true,
            ),
            (
                TargetSpec::aarch64(),
                ".text\nadr x0,ext+12\n",
                274,
                4,
                0,
                12,
                true,
            ),
            (
                TargetSpec::mipsel(),
                ".set noreorder\n.text\njal ext+4\n",
                4,
                4,
                0,
                4,
                false,
            ),
            (
                TargetSpec::riscv64(),
                ".text\nbeq a0,a1,ext-8\n",
                17,
                4,
                4,
                -8,
                true,
            ),
            (
                TargetSpec::riscv64(),
                ".text\njal ext+4\n",
                17,
                4,
                0,
                4,
                true,
            ),
            (
                TargetSpec::riscv64(),
                ".text\ncall ext\n",
                19,
                8,
                0,
                0,
                true,
            ),
            (TargetSpec::m68k(), ".text\nbra ext+4\n", 5, 2, 2, 4, true),
            (TargetSpec::m68k(), ".text\njsr ext-2\n", 1, 4, 2, -2, true),
            (
                TargetSpec::m68k(),
                ".text\nmove.l #ext,%d0\n",
                1,
                4,
                2,
                0,
                true,
            ),
        ] {
            let result = assemble(source, AsmTarget::from_spec(target), &Options::new());
            assert!(!result.has_errors(), "{:?}", result.diagnostics);
            let expected_count = 1 + usize::from(raw_kind == 19);
            assert_eq!(result.module.fixups().count(), expected_count, "{source}");
            let (fixup_id, fixup) = result
                .module
                .fixups()
                .find(|(_, fixup)| fixup.kind == RelocKind::Other(raw_kind))
                .unwrap();
            assert_eq!(fixup.kind, RelocKind::Other(raw_kind));
            assert_eq!(fixup.width, width);
            assert_eq!(fixup.offset, offset);
            assert_eq!(fixup.addend, addend);
            assert_eq!(
                result.module.fixup_explicit_addend(fixup_id),
                Some(explicit_addend)
            );
            let ext_symbol = result
                .module
                .symbols()
                .find_map(|(_, symbol)| {
                    (result.module.resolve(symbol.name).ok() == Some("ext")).then_some(symbol.name)
                })
                .unwrap();
            assert_eq!(fixup.target, Expr::Symbol(ext_symbol));
            if raw_kind == 19 {
                let (relaxation_id, relaxation) = result
                    .module
                    .fixups()
                    .find(|(_, fixup)| fixup.kind == RelocKind::Other(51))
                    .unwrap();
                assert_eq!((relaxation.offset, relaxation.width), (0, 4));
                assert_eq!(relaxation.addend, 0);
                assert_eq!(
                    result.module.fixup_explicit_addend(relaxation_id),
                    Some(true)
                );
            }
        }

        let x86 = assemble(
            ".text\nmov ext(%rip),%rax\n",
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(!x86.has_errors(), "{:?}", x86.diagnostics);
        let (fixup_id, _) = x86.module.fixups().next().unwrap();
        assert_eq!(x86.module.fixup_explicit_addend(fixup_id), Some(true));
    }

    #[test]
    fn relocation_addend_style_survives_pipeline_bridge_and_elf_round_trip() {
        for (target, source, explicit_addend, expected_entry_size) in [
            (TargetSpec::arm(), ".text\nb ext+4\n", false, 8),
            (
                TargetSpec::mipsel(),
                ".set noreorder\n.text\njal ext-4\n",
                false,
                8,
            ),
            (TargetSpec::m68k(), ".text\nbra ext+4\n", true, 12),
            (TargetSpec::m68k(), ".text\njsr ext-2\n", true, 12),
            (TargetSpec::m68k(), ".text\nmove.l #ext,%d0\n", true, 12),
            (TargetSpec::aarch64(), ".text\nbl ext-8\n", true, 24),
            (TargetSpec::aarch64(), ".text\nadr x0,ext+12\n", true, 24),
            (TargetSpec::riscv64(), ".text\njal ext+4\n", true, 24),
            (TargetSpec::riscv64(), ".text\ncall ext\n", true, 24),
            (
                TargetSpec::x86_64(),
                ".text\nmov ext(%rip),%rax\n",
                true,
                24,
            ),
        ] {
            let result = assemble(source, AsmTarget::from_spec(target), &Options::new());
            assert!(!result.has_errors(), "{target:?}: {:?}", result.diagnostics);
            let encoded = instruction_bytes(&result.module)
                .into_iter()
                .flatten()
                .collect::<Vec<_>>();
            let (fixup_id, fixup) = result.module.fixups().next().unwrap();
            let addend = fixup.addend;
            assert_eq!(
                result.module.fixup_explicit_addend(fixup_id),
                Some(explicit_addend)
            );

            let bridge = ObjectLowering::new(backend_for_family(result.module.target().family));
            let object = bridge
                .lower_to_oir(&result.module, BinaryFormat::Elf)
                .unwrap();
            let (_, text) = object
                .sections()
                .find(|(_, section)| object.resolve(section.name).ok() == Some(".text"))
                .unwrap();
            assert_eq!(text.data, encoded, "{target:?}");
            let (relocation_id, relocation) = object.relocations().next().unwrap();
            assert_eq!(relocation.addend, if explicit_addend { addend } else { 0 });
            assert_eq!(
                object.relocation_explicit_addend(relocation_id),
                Some(explicit_addend)
            );

            let bytes = stratum_elf::write(&object).unwrap();
            let native = ElfFile::parse(&bytes).unwrap();
            assert_eq!(
                native.relocations.first().unwrap().addend,
                explicit_addend.then_some(addend),
                "{target:?}"
            );
            let prefix = if explicit_addend { ".rela" } else { ".rel" };
            let name = format!("{prefix}.text");
            let header = native
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(name.as_bytes()))
                .unwrap();
            assert_eq!(
                header.section_type,
                if explicit_addend {
                    ElfSectionType::Rela
                } else {
                    ElfSectionType::Rel
                }
            );
            assert_eq!(header.entry_size, expected_entry_size);

            let reparsed = stratum_elf::read(&bytes).unwrap();
            let (_, text) = reparsed
                .sections()
                .find(|(_, section)| reparsed.resolve(section.name).ok() == Some(".text"))
                .unwrap();
            assert_eq!(text.data, encoded, "{target:?}");
            let (relocation_id, relocation) = reparsed.relocations().next().unwrap();
            assert_eq!(
                reparsed.relocation_explicit_addend(relocation_id),
                Some(explicit_addend)
            );
            assert_eq!(relocation.addend, if explicit_addend { addend } else { 0 });
            assert_eq!(stratum_elf::write(&reparsed).unwrap(), bytes);
        }
    }

    #[test]
    fn relocation_aware_adapters_reject_unrepresentable_unresolved_expressions() {
        for (target, source) in [
            (TargetSpec::arm(), ".text\nb left+right\n"),
            (TargetSpec::aarch64(), ".text\nb left+right\n"),
            (TargetSpec::aarch64(), ".text\nadr x0,left+right\n"),
            (TargetSpec::m68k(), ".text\nmove.l #left+right,%d0\n"),
        ] {
            let result = assemble(source, AsmTarget::from_spec(target), &Options::new());
            assert!(result.has_errors(), "{target:?}: {:?}", result.diagnostics);
            assert_eq!(result.module.fixup_count(), 0, "{target:?}");
        }
    }

    #[test]
    fn riscv_call_plt_relocation_owns_the_complete_auipc_jalr_pair() {
        let result = assemble(
            ".text\ncall ext\n",
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(
            instruction_bytes(&result.module)
                .into_iter()
                .flatten()
                .collect::<Vec<_>>(),
            [0x97, 0, 0, 0, 0xe7, 0x80, 0, 0]
        );
        let (_, fixup) = result.module.fixups().next().unwrap();
        assert_eq!(fixup.kind, RelocKind::Other(19));
        assert_eq!(fixup.offset, 0);
        assert_eq!(fixup.width, 8);

        let bridge = ObjectLowering::new(backend_for_family(IsaFamily::Riscv));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        let (relocation_id, relocation) = object.relocations().next().unwrap();
        assert_eq!(relocation.kind, RelocKind::Other(19));
        assert_eq!(object.relocation_width(relocation_id), Some(8));

        let bytes = stratum_elf::write(&object).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(
            native.relocations.first().unwrap().relocation_type,
            ElfRelocationType::RRiscvCallPlt
        );
        let reparsed = stratum_elf::read(&bytes).unwrap();
        let (relocation_id, relocation) = reparsed.relocations().next().unwrap();
        assert_eq!(relocation.kind, RelocKind::Other(19));
        assert_eq!(reparsed.relocation_width(relocation_id), Some(8));

        let raised = bridge.raise_from_oir(&reparsed).unwrap();
        let (_, raised_text) = raised
            .sections()
            .find(|(_, section)| raised.resolve(section.name).ok() == Some(".text"))
            .unwrap();
        let raised_items = raised_text
            .items
            .iter()
            .map(|item| (*item, raised.item(*item)))
            .collect::<Vec<_>>();
        assert!(
            raised_items
                .iter()
                .all(|(_, item)| matches!(item, AsmItem::Label(_) | AsmItem::OpaqueBytes(_))),
            "unexpected raised items: {raised_items:?}"
        );
        let opaque_items = raised_items
            .iter()
            .filter(|(_, item)| matches!(item, AsmItem::OpaqueBytes(_)))
            .collect::<Vec<_>>();
        assert_eq!(opaque_items.len(), 1, "raised items: {raised_items:?}");
        let (owner, item) = *opaque_items.first().copied().unwrap();
        assert_eq!(
            item,
            &AsmItem::OpaqueBytes(vec![0x97, 0, 0, 0, 0xe7, 0x80, 0, 0])
        );
        let mapping_names = raised_items
            .iter()
            .filter_map(|(_, item)| match item {
                AsmItem::Label(symbol) => raised.resolve(raised.symbol(*symbol).name).ok(),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(mapping_names.iter().any(|name| name.starts_with("$x")));
        let (_, raised_fixup) = raised.fixups().next().unwrap();
        assert_eq!(raised_fixup.item, owner);
        assert_eq!(raised_fixup.offset, 0);
        assert_eq!(raised_fixup.width, 8);
        assert_eq!(raised_fixup.kind, RelocKind::Other(19));

        let lowered = bridge.lower_to_oir(&raised, BinaryFormat::Elf).unwrap();
        let (_, text) = lowered
            .sections()
            .find(|(_, section)| lowered.resolve(section.name).ok() == Some(".text"))
            .unwrap();
        assert_eq!(text.data, [0x97, 0, 0, 0, 0xe7, 0x80, 0, 0]);
        let (relocation_id, relocation) = lowered.relocations().next().unwrap();
        assert_eq!(relocation.kind, RelocKind::Other(19));
        assert_eq!(lowered.relocation_width(relocation_id), Some(8));
    }

    #[test]
    fn riscv_symbol_minus_location_emits_the_gnu_add_sub_pair() {
        let result = assemble(
            ".data\n.word ext-.\n",
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        let (_, fixup) = result.module.fixups().next().unwrap();
        assert_eq!(fixup.kind, RelocKind::Relative32);

        let bridge = ObjectLowering::new(backend_for_family(IsaFamily::Riscv));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        let relocations = object
            .relocations()
            .map(|(id, relocation)| {
                (
                    relocation.kind,
                    object.relocation_width(id),
                    object.relocation_explicit_addend(id),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            relocations,
            [
                (RelocKind::Other(35), Some(4), Some(true)),
                (RelocKind::Other(39), Some(4), Some(true)),
            ]
        );

        let bytes = stratum_elf::write(&object).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(
            native
                .relocations
                .iter()
                .map(|relocation| relocation.relocation_type)
                .collect::<Vec<_>>(),
            [
                ElfRelocationType::RRiscvAdd32,
                ElfRelocationType::RRiscvSub32,
            ]
        );
    }

    #[test]
    fn narrow_x86_64_data_relocations_survive_pipeline_bridge_and_elf_emission() {
        for (source, raw_kind, width, pc_relative, native_kind) in [
            (
                ".data\n.byte ext\n",
                14,
                1,
                false,
                ElfRelocationType::RX86648,
            ),
            (
                ".data\n.word ext\n",
                12,
                2,
                false,
                ElfRelocationType::RX866416,
            ),
            (
                ".data\n.byte ext-.\n",
                15,
                1,
                true,
                ElfRelocationType::RX8664Pc8,
            ),
            (
                ".data\n.word ext-.\n",
                13,
                2,
                true,
                ElfRelocationType::RX8664Pc16,
            ),
        ] {
            let result = assemble(
                source,
                AsmTarget::from_spec(TargetSpec::x86_64()),
                &Options::new(),
            );
            assert!(!result.has_errors(), "{source}: {:?}", result.diagnostics);

            let bridge = ObjectLowering::new(backend_for_family(IsaFamily::X86));
            let object = bridge
                .lower_to_oir(&result.module, BinaryFormat::Elf)
                .unwrap();
            let (relocation_id, relocation) = object.relocations().next().unwrap();
            assert_eq!(relocation.kind, RelocKind::Other(raw_kind), "{source}");
            assert_eq!(object.relocation_width(relocation_id), Some(width));
            assert_eq!(
                object.relocation_pc_relative(relocation_id),
                Some(pc_relative)
            );

            let bytes = stratum_elf::write(&object).unwrap();
            let native = ElfFile::parse(&bytes).unwrap();
            assert_eq!(
                native.relocations.first().unwrap().relocation_type,
                native_kind,
                "{source}"
            );
        }
    }

    #[test]
    fn adapters_reject_ignored_target_variants_modes_and_features() {
        assert!(validate_adapter_target(&AsmTarget::from_spec(TargetSpec::arc())).is_ok());
        assert!(validate_adapter_target(&AsmTarget::from_spec(TargetSpec::hexagon())).is_ok());
        for (source, target) in [
            (
                ".text\nnop\n",
                AsmTarget::from_spec(TargetSpec::aarch64_be()),
            ),
            (".text\nnop\n", AsmTarget::from_spec(TargetSpec::x86())),
        ] {
            let result = assemble(source, target, &Options::new());
            assert!(result.has_errors());
            assert_eq!(instruction_bytes(&result.module), [] as [Vec<u8>; 0]);
        }

        let mut names = AsmModule::new(AsmTarget::new(IsaFamily::Mips));
        let mode = names.intern("mips16").unwrap();
        let mode_target = AsmTarget::new(IsaFamily::Mips).with_mode(mode);
        assert!(assemble(".text\nnop\n", mode_target, &Options::new()).has_errors());

        let feature = names.intern("dsp").unwrap();
        let mut feature_target = AsmTarget::new(IsaFamily::Mips);
        feature_target.add_feature(feature);
        assert!(assemble(".text\nnop\n", feature_target, &Options::new()).has_errors());

        let mut mismatched_superh = AsmTarget::from_spec(TargetSpec::x86_64());
        mismatched_superh.family = IsaFamily::SuperH;
        assert!(validate_adapter_target(&mismatched_superh).is_err());
    }

    #[test]
    fn powerpc_and_sparc_adapters_accept_their_64_bit_object_variants() {
        for (spec, expected) in [
            (TargetSpec::powerpc64(), vec![0x60, 0x00, 0x00, 0x00]),
            (TargetSpec::powerpc64le(), vec![0x00, 0x00, 0x00, 0x60]),
        ] {
            let result = assemble(
                ".machine power8\n.text\nnop\n",
                AsmTarget::from_spec(spec),
                &Options::new(),
            );
            assert!(!result.has_errors(), "{:?}", result.diagnostics);
            assert_eq!(instruction_bytes(&result.module), [expected]);
        }

        let sparc = assemble(
            ".text\nnop\n",
            AsmTarget::from_spec(TargetSpec::sparc64()),
            &Options::new(),
        );
        assert!(!sparc.has_errors(), "{:?}", sparc.diagnostics);
        assert_eq!(
            instruction_bytes(&sparc.module),
            [vec![0x01, 0x00, 0x00, 0x00]]
        );

        let mut mismatched_powerpc = AsmTarget::new(IsaFamily::PowerPc);
        mismatched_powerpc.spec = Some(TargetSpec::x86_64());
        assert!(validate_adapter_target(&mismatched_powerpc).is_err());
        let mut mismatched_sparc = AsmTarget::new(IsaFamily::Sparc);
        mismatched_sparc.spec = Some(TargetSpec::x86_64());
        assert!(validate_adapter_target(&mismatched_sparc).is_err());
    }

    #[test]
    fn avr_object_profiles_gate_machine_specific_instructions() {
        use stratum_gas_directives::InstructionContext;

        let avr = GasEncoder {
            target: AsmTarget::from_spec(TargetSpec::avr()),
        };
        assert!(matches!(
            avr.attempt_with_context("jmp", "0", InstructionContext::default()),
            EncodingAttempt::Rejected(_)
        ));
        assert_eq!(
            encoding_attempt_bytes(avr.attempt_with_context(
                "jmp",
                "0",
                InstructionContext {
                    architecture: Some("avr3"),
                    ..InstructionContext::default()
                },
            )),
            Some(Ok(vec![0x0c, 0x94, 0x00, 0x00]))
        );
        for context in [
            InstructionContext {
                mode: Some("avr3"),
                ..InstructionContext::default()
            },
            InstructionContext {
                architecture: Some("avr6"),
                ..InstructionContext::default()
            },
            InstructionContext {
                extensions: &[String::from("xmega")],
                ..InstructionContext::default()
            },
        ] {
            assert!(validate_instruction_context(IsaFamily::Avr, context).is_err());
        }
    }

    #[test]
    fn powerpc_and_systemz_instruction_contexts_are_strictly_target_checked() {
        let ppc_features = [String::from("vsx"), String::from("prefixed")];
        assert!(
            validate_instruction_context(
                IsaFamily::PowerPc,
                stratum_gas_directives::InstructionContext {
                    architecture: Some("power10"),
                    extensions: &ppc_features,
                    ..stratum_gas_directives::InstructionContext::default()
                }
            )
            .is_ok()
        );
        assert!(
            validate_instruction_context(
                IsaFamily::PowerPc,
                stratum_gas_directives::InstructionContext {
                    mode: Some("unexpected"),
                    ..stratum_gas_directives::InstructionContext::default()
                }
            )
            .is_err()
        );
        for architecture in [
            "mips32r2", "mips32r3", "mips32r5", "mips32r6", "mips64r2", "mips64r3", "mips64r5",
            "mips64r6",
        ] {
            assert!(mips_architecture_supports_rotr(Some(architecture)));
        }
        for architecture in [None, Some("mips32"), Some("mips64"), Some("unsupported")] {
            assert!(!mips_architecture_supports_rotr(architecture));
        }
        let bad_ppc_feature = [String::from("unexpected")];
        assert!(
            validate_instruction_context(
                IsaFamily::PowerPc,
                stratum_gas_directives::InstructionContext {
                    extensions: &bad_ppc_feature,
                    ..stratum_gas_directives::InstructionContext::default()
                }
            )
            .is_err()
        );

        let systemz_features = [String::from("htm"), String::from("vx")];
        assert!(
            validate_instruction_context(
                IsaFamily::SystemZ,
                stratum_gas_directives::InstructionContext {
                    mode: Some("zarch"),
                    architecture: Some("z13"),
                    extensions: &systemz_features,
                }
            )
            .is_ok()
        );
        assert!(
            validate_instruction_context(
                IsaFamily::SystemZ,
                stratum_gas_directives::InstructionContext {
                    mode: Some("unexpected"),
                    ..stratum_gas_directives::InstructionContext::default()
                }
            )
            .is_err()
        );
        let bad_systemz_feature = [String::from("unexpected")];
        assert!(
            validate_instruction_context(
                IsaFamily::SystemZ,
                stratum_gas_directives::InstructionContext {
                    extensions: &bad_systemz_feature,
                    ..stratum_gas_directives::InstructionContext::default()
                }
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one target-state matrix keeps the related encoder classifications together"
    )]
    fn arm_aarch64_riscv_and_generic_contexts_cover_encoder_classification() {
        use stratum_gas_directives::{InstructionContext, InstructionEncoder};

        let valid_arm_features = [String::from("fpu=neon")];
        assert!(
            validate_instruction_context(
                IsaFamily::Arm,
                InstructionContext {
                    mode: Some("thumb"),
                    architecture: Some("armv7-a"),
                    extensions: &valid_arm_features,
                },
            )
            .is_ok()
        );
        for context in [
            InstructionContext {
                mode: Some("invalid"),
                ..InstructionContext::default()
            },
            InstructionContext {
                architecture: Some("armv8-a"),
                ..InstructionContext::default()
            },
            InstructionContext {
                extensions: &[String::from("invalid")],
                ..InstructionContext::default()
            },
        ] {
            assert!(validate_instruction_context(IsaFamily::Arm, context).is_err());
        }

        for context in [
            InstructionContext {
                mode: Some("alternate"),
                ..InstructionContext::default()
            },
            InstructionContext {
                architecture: Some("armv9-a"),
                ..InstructionContext::default()
            },
            InstructionContext {
                extensions: &[String::from("sve")],
                ..InstructionContext::default()
            },
        ] {
            assert!(validate_instruction_context(IsaFamily::Aarch64, context).is_err());
        }

        for context in [
            InstructionContext {
                mode: Some("alternate"),
                ..InstructionContext::default()
            },
            InstructionContext {
                architecture: Some("mips64"),
                ..InstructionContext::default()
            },
            InstructionContext {
                extensions: &[String::from("invalid")],
                ..InstructionContext::default()
            },
        ] {
            assert!(validate_instruction_context(IsaFamily::Riscv, context).is_err());
        }
        let riscv_features = [String::from("relax")];
        assert!(
            validate_instruction_context(
                IsaFamily::Riscv,
                InstructionContext {
                    architecture: Some("rv64gc"),
                    extensions: &riscv_features,
                    ..InstructionContext::default()
                },
            )
            .is_ok()
        );
        let rvc_features = [String::from("rvc"), String::from("relax")];
        assert_eq!(
            validate_instruction_context(
                IsaFamily::Riscv,
                InstructionContext {
                    architecture: Some("rv64gc"),
                    extensions: &rvc_features,
                    ..InstructionContext::default()
                },
            ),
            Ok(())
        );
        assert!(
            validate_instruction_context(
                IsaFamily::Alpha,
                InstructionContext {
                    mode: Some("foreign"),
                    ..InstructionContext::default()
                },
            )
            .is_err()
        );
        assert!(
            validate_instruction_context(
                IsaFamily::Other(0),
                InstructionContext {
                    mode: Some("opaque"),
                    ..InstructionContext::default()
                },
            )
            .is_ok()
        );

        let arm = GasEncoder {
            target: AsmTarget::new(IsaFamily::Arm),
        };
        assert!(matches!(
            arm.attempt_with_context(
                "nop",
                "",
                InstructionContext {
                    mode: Some("invalid"),
                    ..InstructionContext::default()
                }
            ),
            EncodingAttempt::Rejected(_)
        ));
        assert!(
            arm.encode_with_context(
                "nop",
                "",
                InstructionContext {
                    mode: Some("thumb"),
                    ..InstructionContext::default()
                },
            )
            .is_some()
        );
        assert!(
            arm.contextual_rejection_reason(
                "nop",
                "",
                InstructionContext {
                    mode: Some("thumb"),
                    ..InstructionContext::default()
                },
            )
            .is_none()
        );
        assert_eq!(
            arm.encode_with_context(
                "nop",
                "",
                InstructionContext {
                    architecture: Some("armv7-a"),
                    ..InstructionContext::default()
                },
            )
            .unwrap()
            .bytes,
            [0x00, 0xf0, 0x20, 0xe3]
        );

        let x86 = GasEncoder { target: target() };
        assert!(x86.encode("nop", "").is_some());
        assert!(x86.encode("not_an_instruction", "").is_none());
        assert!(x86.encode_with_fixups("call", "external").is_some());
        assert!(x86.encode_with_fixups("movl", "$symbol,%eax").is_some());
        assert!(x86.encode_with_fixups("movabsq", "$symbol,%rax").is_some());
        assert!(
            x86.encode_with_fixups("leaq", "symbol@GOTPCREL(%rip),%rax")
                .is_some()
        );
        assert!(x86.encode_with_fixups("not_an_instruction", "").is_none());
        assert!(
            x86.contextual_rejection_reason("nop", "", InstructionContext::default())
                .is_none()
        );

        let unavailable = GasEncoder {
            target: AsmTarget::new(IsaFamily::Other(0)),
        };
        let foreign_context = InstructionContext {
            mode: Some("opaque"),
            ..InstructionContext::default()
        };
        assert!(unavailable.encode("nop", "").is_none());
        assert!(
            unavailable
                .encode_with_context("nop", "", foreign_context)
                .is_none()
        );
        assert!(
            unavailable
                .contextual_rejection_reason("nop", "", foreign_context)
                .unwrap()
                .contains("no GAS instruction adapter")
        );
        assert!(
            arm.contextual_rejection_reason(
                "nop",
                "",
                InstructionContext {
                    mode: Some("invalid"),
                    ..InstructionContext::default()
                }
            )
            .is_some()
        );

        assert!(operand_warning_mnemonic_known(
            IsaFamily::PowerPc,
            "nop",
            "",
            InstructionContext::default()
        ));
        assert!(!operand_warning_mnemonic_known(
            IsaFamily::PowerPc,
            "not_an_instruction",
            "",
            InstructionContext::default()
        ));
        assert!(operand_warning_mnemonic_known(
            IsaFamily::Riscv,
            "nop",
            "",
            InstructionContext::default()
        ));
        assert!(!operand_warning_mnemonic_known(
            IsaFamily::Riscv,
            "not_an_instruction",
            "",
            InstructionContext::default()
        ));
        assert!(operand_warning_mnemonic_known(
            IsaFamily::Arm,
            "nop",
            "",
            InstructionContext {
                mode: Some("thumb"),
                ..InstructionContext::default()
            }
        ));

        let reports = Cell::new(0);
        let mut report = |_| {
            reports.set(reports.get() + 1);
            true
        };
        x86.for_each_operand_warning(
            "not_an_instruction",
            "1/0",
            InstructionContext::default(),
            false,
            &mut report,
        );
        assert_eq!(reports.get(), 0);
        x86.for_each_operand_warning(
            "nop",
            "1/0",
            InstructionContext::default(),
            true,
            &mut report,
        );
        assert_eq!(reports.get(), 1);
    }

    #[test]
    fn riscv_branch_promotion_rechecks_expanded_layout() {
        let (mut module, _, fixup) = local_fixup_fixture(
            IsaFamily::Riscv,
            Some(vec![0; 4]),
            RelocKind::Other(16),
            2,
            0,
        );
        *module.get_item_mut(fixup.fixup.item).unwrap() = AsmItem::Data(Data::bytes(vec![0; 4]));
        assert_eq!(super::promote_riscv_branches(&module, &mut []), Ok(false));
        let weak = assemble(
            ".weak dest\n.text\nbeqz a0,dest\ndest:\nret\n",
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::new(),
        );
        assert!(!weak.has_errors(), "{:?}", weak.diagnostics);
        assert_eq!(
            instruction_bytes(&weak.module).first(),
            Some(&vec![0x63, 0x14, 5, 0, 0x6f, 0, 0x40, 0])
        );
        let cross = assemble(
            ".option rvc\n.text\nnop\nj label\nbeq a0,a1,label\n.section .text.foo,\"ax\",@progbits\nnop\nnop\nlabel:\nret\n",
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::new(),
        );
        assert!(!cross.has_errors(), "{:?}", cross.diagnostics);
        let instructions = instruction_bytes(&cross.module);
        assert_eq!(instructions.get(1), Some(&vec![0x6f, 0, 0x20, 0]));
        assert_eq!(
            instructions.get(2),
            Some(&vec![0x63, 0x14, 0xb5, 0, 0x6f, 0xf0, 0xbf, 0xff])
        );
        let src = ".option rvc\n.text\nbeqz a0,far\nbeq a0,a1,external\n.space 4088\nfar:\nret\n";
        let result = assemble(
            src,
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        let widths: Vec<_> = instruction_bytes(&result.module)
            .iter()
            .map(Vec::len)
            .collect();
        assert_eq!(widths, [6, 8, 2]);
        let (mut module, _, mut local) = local_fixup_fixture(
            IsaFamily::Riscv,
            Some(vec![0; 4]),
            RelocKind::Other(17),
            2,
            0,
        );
        super::resolve_local_control_flow_without_relaxation(&mut module).unwrap();
        assert_eq!(instruction_bytes(&module), [vec![0; 4]]);
        local.fixup.offset = 6;
        assert!(!super::patch_riscv_transfer(
            &mut [0; 4],
            &local,
            0,
            Endianness::Little
        ));
    }

    #[test]
    fn riscv_alignment_prepass_tracks_code_sections_and_scoped_options() {
        let source = concat!(
            ".text\n.option rvc\nbase: .p2align 4\n.option push\n.option norelax\n",
            ".p2align 4\n.option pop\n.align 2\nfinish: ret\n",
            ".if finish-base != 18\n.error \"wrong .text alignment\"\n.endif\n",
            ".pushsection custom,\"ax\"\n.option relax\nbegin: .balign 8\nend: nop\n",
            ".if end-begin != 6\n.error \"wrong custom alignment\"\n.endif\n.popsection\n",
            ".section .rodata,\"a\"\ndata: .align 3\nvalue: .byte 1\n",
            ".if value-data\n.error \"relaxed non-code\"\n.endif\n",
            ".section custom\n.word 0\n.p2align 3,0\n",
            ".struct 0\n.align 3\n",
        );
        let result = assemble(
            source,
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        let markers = result
            .module
            .fixups()
            .map(|(_, f)| (f.kind, f.addend))
            .collect::<Vec<_>>();
        assert_eq!(
            markers,
            [
                (RelocKind::Other(43), 14),
                (RelocKind::Other(43), 2),
                (RelocKind::Other(43), 6)
            ]
        );
    }

    #[test]
    fn riscv_option_scopes_preserve_prepass_distances_and_check_xlen() {
        let src = concat!(
            ".text\n.option push\n.option arch,+c\n",
            "start:\nnop\n.option push\n.option norvc\nnop\n.option pop\nret\nend:\n",
            ".if end-start != 8\n.error \"bad compressed length\"\n.endif\n",
            ".option pop\nret\n",
            ".attribute 5,\"rv64gc\"\nnop\n.option arch,rv64i\nret\n",
        );
        let result = assemble(
            src,
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::new(),
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(
            instruction_bytes(&result.module),
            [
                vec![1, 0],
                vec![0x13, 0, 0, 0],
                vec![0x82, 0x80],
                vec![0x67, 0x80, 0, 0],
                vec![1, 0],
                vec![0x67, 0x80, 0, 0]
            ]
        );
        for (target, source) in [
            (TargetSpec::x86_64(), ".option rvc\n"),
            (TargetSpec::riscv64(), ".option rvc\nc.jal foo\n"),
            (TargetSpec::riscv32(), ".option rvc\nc.addiw a0,1\n"),
            (TargetSpec::riscv64(), ".option norvc\nc.nop\n"),
            (TargetSpec::riscv64(), ".option rvc\nc.flw fa0,0(a0)\n"),
            (TargetSpec::riscv32(), ".option rvc\nc.ld a0,0(a0)\n"),
            (TargetSpec::riscv32(), ".option rvc\nslli a0,a0,32\n"),
            (TargetSpec::riscv32(), ".option rvc\nc.slli a0,63\n"),
            (TargetSpec::riscv32(), ".option pop\n"),
        ] {
            let result = assemble(source, AsmTarget::from_spec(target), &Options::new());
            assert!(result.has_errors(), "{source}");
        }
    }

    #[test]
    fn rvc_encodes_and_mips_reorder_has_exact_diagnostics() {
        use stratum_gas_directives::InstructionContext;

        let rvc = assemble(
            ".option rvc\n.text\nnop\nret\n",
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::new(),
        );
        assert!(!rvc.has_errors(), "{:?}", rvc.diagnostics);
        assert_eq!(
            instruction_bytes(&rvc.module),
            [vec![1, 0], vec![0x82, 0x80]]
        );

        let reorder = assemble(
            ".text\nj target\ntarget:\nnop\n",
            AsmTarget::from_spec(TargetSpec::mips()),
            &Options::new(),
        );
        assert_eq!(
            reorder
                .diagnostics
                .iter()
                .map(Diagnostic::message)
                .collect::<Vec<_>>(),
            [MIPS_REORDER_UNSUPPORTED_MESSAGE]
        );

        let noreorder = assemble(
            ".set noreorder\n.text\nj target\ntarget:\nnop\n",
            AsmTarget::from_spec(TargetSpec::mips()),
            &Options::new(),
        );
        assert!(!noreorder.has_errors(), "{:?}", noreorder.diagnostics);
        assert_eq!(
            instruction_bytes(&noreorder.module),
            [vec![0x08, 0, 0, 1], vec![0, 0, 0, 0]]
        );

        for context in [
            InstructionContext {
                mode: Some("alternate"),
                ..InstructionContext::default()
            },
            InstructionContext {
                extensions: &[String::from("invalid")],
                ..InstructionContext::default()
            },
        ] {
            assert!(validate_instruction_context(IsaFamily::Mips, context).is_err());
        }
        for extension in ["mips-reorder", "mips-noreorder"] {
            assert!(
                validate_instruction_context(
                    IsaFamily::Mips,
                    InstructionContext {
                        extensions: &[String::from(extension)],
                        ..InstructionContext::default()
                    },
                )
                .is_ok()
            );
        }

        let mips = GasEncoder {
            target: AsmTarget::from_spec(TargetSpec::mips()),
        };
        let r2_ctx = InstructionContext {
            architecture: Some("mips32r2"),
            ..InstructionContext::default()
        };
        assert_eq!(
            encoding_attempt_bytes(mips.attempt_with_context(
                "rotr",
                "$2,$3,1",
                InstructionContext::default()
            )),
            Some(Err(String::from(MIPS_ROTR_REQUIRES_R2_MESSAGE)))
        );
        assert_eq!(
            encoding_attempt_bytes(mips.attempt_with_context("rotr", "$2,$3,1", r2_ctx)),
            Some(Ok(vec![0x00, 0x23, 0x10, 0x42]))
        );
        assert!(validate_instruction_context(IsaFamily::Mips, r2_ctx).is_ok());
        assert!(
            validate_instruction_context(
                IsaFamily::Mips,
                InstructionContext {
                    architecture: Some("unsupported"),
                    ..InstructionContext::default()
                },
            )
            .is_err()
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "seeded ISA smoke table intentionally lists every adapter"
    )]
    fn gas_encoder_adapter_some_and_none() {
        use super::GasEncoder;
        use stratum_gas_directives::InstructionEncoder;
        let encoder = |family| GasEncoder {
            target: AsmTarget::new(family),
        };
        let x86 = encoder(IsaFamily::X86);
        let alpha = encoder(IsaFamily::Alpha);
        let arm = encoder(IsaFamily::Arm);
        let aarch64 = encoder(IsaFamily::Aarch64);
        let avr = encoder(IsaFamily::Avr);
        let bpf = encoder(IsaFamily::Bpf);
        let csky = encoder(IsaFamily::Csky);
        let arc = encoder(IsaFamily::Arc);
        let bfin = encoder(IsaFamily::Bfin);
        let cr16 = encoder(IsaFamily::Cr16);
        let cris = encoder(IsaFamily::Cris);
        let crx = encoder(IsaFamily::Crx);
        let d10v = encoder(IsaFamily::D10v);
        let d30v = encoder(IsaFamily::D30v);
        let dlx = encoder(IsaFamily::Dlx);
        let epiphany = encoder(IsaFamily::Epiphany);
        let fujitsu_fr30 = encoder(IsaFamily::Fr30);
        let fujitsu_frv = encoder(IsaFamily::Frv);
        let h8300 = encoder(IsaFamily::H8300);
        let ip2k = encoder(IsaFamily::Ip2k);
        let iq2000 = encoder(IsaFamily::Iq2000);
        let kvx = encoder(IsaFamily::Kvx);
        let m32c_encoder = encoder(IsaFamily::M32c);
        let renesas_m32r = encoder(IsaFamily::M32r);
        let motorola_m68hc11 = encoder(IsaFamily::M68hc11);
        let motorola_mcore = encoder(IsaFamily::Mcore);
        let toshiba_mep = encoder(IsaFamily::Mep);
        let metag = encoder(IsaFamily::Metag);
        let microblaze = encoder(IsaFamily::Microblaze);
        let mn10200 = encoder(IsaFamily::Mn10200);
        let mn10300 = encoder(IsaFamily::Mn10300);
        let mt = encoder(IsaFamily::Mt);
        let hppa = encoder(IsaFamily::PaRisc);
        let ia64 = encoder(IsaFamily::Ia64);
        let loongarch = encoder(IsaFamily::LoongArch);
        let mips = encoder(IsaFamily::Mips);
        let m68k = encoder(IsaFamily::M68k);
        let ft32 = encoder(IsaFamily::Ft32);
        let lm32 = encoder(IsaFamily::Lm32);
        let mmix = encoder(IsaFamily::Mmix);
        let moxie = encoder(IsaFamily::Moxie);
        let msp430 = encoder(IsaFamily::Msp430);
        let pdp11 = encoder(IsaFamily::Pdp11);
        let pj = encoder(IsaFamily::Pj);
        let ppc = encoder(IsaFamily::PowerPc);
        let riscv = encoder(IsaFamily::Riscv);
        let sparc = encoder(IsaFamily::Sparc);
        let systemz = encoder(IsaFamily::SystemZ);
        let superh = encoder(IsaFamily::SuperH);
        let wasm = encoder(IsaFamily::Wasm);
        let xtensa = encoder(IsaFamily::Xtensa);
        let z80 = encoder(IsaFamily::Z80);
        let nds32 = encoder(IsaFamily::Nds32);
        let nios2 = encoder(IsaFamily::Nios2);
        let ns32k = encoder(IsaFamily::Ns32k);
        let or1k = encoder(IsaFamily::Or1k);
        let pru = encoder(IsaFamily::Pru);
        let rl78 = encoder(IsaFamily::Rl78);
        let rx = encoder(IsaFamily::Rx);
        let s12z = encoder(IsaFamily::S12z);
        let score = encoder(IsaFamily::Score);
        let spu = encoder(IsaFamily::Spu);
        let tms_c30 = encoder(IsaFamily::Tic30);
        let ti_c4x = encoder(IsaFamily::Tic4x);
        let dsp_c54x = encoder(IsaFamily::Tic54x);
        let c6000 = encoder(IsaFamily::Tic6x);
        let tilegx = encoder(IsaFamily::TileGx);
        let tilepro = encoder(IsaFamily::TilePro);
        let v850 = encoder(IsaFamily::V850);
        let vax = encoder(IsaFamily::Vax);
        let visium = encoder(IsaFamily::Visium);
        let xgate = encoder(IsaFamily::Xgate);
        let xstormy16 = encoder(IsaFamily::Xstormy16);
        let z8k = encoder(IsaFamily::Z8k);
        let other = encoder(IsaFamily::Other(0));
        assert_eq!(x86.encode("nop", ""), Some(vec![0x90]));
        let relocated = x86.encode_with_fixups("mov", "sym(%rip),%rax").unwrap();
        assert_eq!(relocated.bytes, vec![0x48, 0x8b, 0x05, 0, 0, 0, 0]);
        assert_eq!(
            relocated.fixups.first().unwrap().kind,
            RelocKind::Relative32
        );
        assert_eq!(
            relocated.fixups.first().unwrap().explicit_addend,
            Some(true)
        );
        assert_eq!(alpha.encode("nop", ""), Some(vec![0x1f, 0x04, 0xff, 0x47]));
        assert_eq!(arm.encode("nop", ""), Some(vec![0x00, 0x00, 0xa0, 0xe1]));
        assert_eq!(
            aarch64.encode("nop", ""),
            Some(vec![0x1f, 0x20, 0x03, 0xd5])
        );
        assert_eq!(avr.encode("nop", ""), Some(vec![0x00, 0x00]));
        assert_eq!(
            bpf.encode("exit", ""),
            Some(vec![0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        );
        assert_eq!(csky.encode("nop", ""), Some(vec![0x03, 0x6c]));
        assert_eq!(arc.encode("nop", ""), Some(vec![0x4a, 0x26, 0x00, 0x70]));
        assert_eq!(bfin.encode("nop", ""), Some(vec![0x00, 0x00]));
        assert_eq!(cr16.encode("nop", ""), Some(vec![0x00, 0x2c]));
        assert_eq!(cris.encode("nop", ""), Some(vec![0x0f, 0x05]));
        assert_eq!(crx.encode("nop", ""), Some(vec![0x02, 0x30]));
        assert_eq!(d10v.encode("nop", ""), Some(vec![0x2f, 0x00, 0x5e, 0x00]));
        assert_eq!(
            d30v.encode("nop", ""),
            Some(vec![0x00, 0xf0, 0x00, 0x00, 0x00, 0xf0, 0x00, 0x00])
        );
        assert_eq!(dlx.encode("rfe", ""), Some(vec![0x40, 0x00, 0x00, 0x00]));
        assert_eq!(epiphany.encode("nop", ""), Some(vec![0xa2, 0x01]));
        assert_eq!(fujitsu_fr30.encode("nop", ""), Some(vec![0x9f, 0xa0]));
        assert_eq!(
            fujitsu_frv.encode("nop", ""),
            Some(vec![0x80, 0x88, 0x00, 0x00])
        );
        assert_eq!(h8300.encode("nop", ""), Some(vec![0x00, 0x00]));
        assert_eq!(ip2k.encode("nop", ""), Some(vec![0x00, 0x00]));
        assert_eq!(iq2000.encode("nop", ""), Some(vec![0x00, 0x00, 0x00, 0x00]));
        assert_eq!(kvx.encode("await", ""), Some(vec![0x00, 0x00, 0xa0, 0x0f]));
        assert_eq!(m32c_encoder.encode("nop", ""), Some(vec![0xde]));
        assert_eq!(
            renesas_m32r.encode("nop", ""),
            Some(vec![0x70, 0x00, 0xf0, 0x00])
        );
        assert_eq!(motorola_m68hc11.encode("nop", ""), Some(vec![0xa7]));
        assert_eq!(motorola_mcore.encode("nop", ""), Some(vec![0x00, 0x12]));
        assert_eq!(toshiba_mep.encode("ret", ""), Some(vec![0x02, 0x70]));
        assert_eq!(metag.encode("NOP", ""), Some(vec![0xfe, 0xff, 0xff, 0xa0]));
        assert_eq!(
            microblaze.encode("add", "r5,r6,r7"),
            Some(vec![0x00, 0xa6, 0x38, 0x00])
        );
        assert_eq!(mn10200.encode("nop", ""), Some(vec![0xf6]));
        assert_eq!(mn10300.encode("nop", ""), Some(vec![0xcb]));
        assert_eq!(mt.encode("nop", ""), Some(vec![0x12, 0x00, 0x00, 0x00]));
        assert_eq!(hppa.encode("nop", ""), Some(vec![0x08, 0x00, 0x02, 0x40]));
        assert_eq!(
            ia64.encode("nop.m", "0"),
            Some(vec![
                0x01, 0, 0, 0, 0x01, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 0x04, 0
            ])
        );
        assert_eq!(
            loongarch.encode("nop", ""),
            Some(vec![0x00, 0x00, 0x40, 0x03])
        );
        assert_eq!(mips.encode("nop", ""), Some(vec![0x00, 0x00, 0x00, 0x00]));
        assert_eq!(m68k.encode("nop", ""), Some(vec![0x4e, 0x71]));
        assert_eq!(ft32.encode("nop", ""), Some(vec![0x00, 0x40, 0x00, 0x40]));
        assert_eq!(lm32.encode("nop", ""), Some(vec![0x34, 0x00, 0x00, 0x00]));
        assert_eq!(
            mmix.encode("swym", "1,2,3"),
            Some(vec![0xfd, 0x01, 0x02, 0x03])
        );
        assert_eq!(moxie.encode("nop", ""), Some(vec![0x0f, 0x00]));
        assert_eq!(msp430.encode("nop", ""), Some(vec![0x03, 0x43]));
        assert_eq!(pdp11.encode("nop", ""), Some(vec![0xa0, 0x00]));
        assert_eq!(pj.encode("nop", ""), Some(vec![0x00]));
        assert_eq!(ppc.encode("nop", ""), Some(vec![0x60, 0x00, 0x00, 0x00]));
        assert_eq!(riscv.encode("nop", ""), Some(vec![0x13, 0x00, 0x00, 0x00]));
        assert_eq!(
            systemz.encode("nop", ""),
            Some(vec![0x47, 0x00, 0x00, 0x00])
        );
        assert_eq!(superh.encode("nop", ""), Some(vec![0x09, 0x00]));
        let superheb = GasEncoder {
            target: AsmTarget::from_spec(TargetSpec::superheb()),
        };
        assert_eq!(superheb.encode("nop", ""), Some(vec![0x00, 0x09]));
        assert_eq!(sparc.encode("nop", ""), Some(vec![0x01, 0x00, 0x00, 0x00]));
        assert_eq!(wasm.encode("nop", ""), Some(vec![0x01]));
        assert_eq!(xtensa.encode("nop", ""), Some(vec![0xf0, 0x20, 0x00]));
        assert_eq!(z80.encode("nop", ""), Some(vec![0x00]));
        assert_eq!(nds32.encode("nop", ""), Some(vec![0x40, 0x00, 0x00, 0x09]));
        assert_eq!(nios2.encode("nop", ""), Some(vec![0x3a, 0x88, 0x01, 0x00]));
        assert_eq!(ns32k.encode("movd", "r0, r1"), Some(vec![0x57, 0x00]));
        assert_eq!(or1k.encode("l.nop", ""), Some(vec![0x15, 0x00, 0x00, 0x00]));
        assert_eq!(pru.encode("nop", ""), Some(vec![0xe0, 0xe0, 0xe0, 0x12]));
        assert_eq!(rl78.encode("nop", ""), Some(vec![0x00]));
        assert_eq!(rx.encode("nop", ""), Some(vec![0x03]));
        assert_eq!(s12z.encode("nop", ""), Some(vec![0x01]));
        assert_eq!(score.encode("nop", ""), Some(vec![0x80, 0x00, 0x80, 0x00]));
        assert_eq!(spu.encode("nop", ""), Some(vec![0x40, 0x20, 0x00, 0x00]));
        assert_eq!(
            tms_c30.encode("nop", ""),
            Some(vec![0x0c, 0x80, 0x00, 0x00])
        );
        assert_eq!(ti_c4x.encode("nop", ""), Some(vec![0x00, 0x00, 0x80, 0x0c]));
        assert_eq!(dsp_c54x.encode("nop", ""), Some(vec![0x95, 0xf4]));
        assert_eq!(c6000.encode("nop", ""), Some(vec![0x00, 0x00, 0x00, 0x00]));
        assert_eq!(
            tilegx.encode("nop", ""),
            Some(vec![0x00, 0x30, 0x48, 0x51, 0x00, 0x08, 0x6b, 0x28])
        );
        assert_eq!(
            tilepro.encode("nop", ""),
            Some(vec![0x00, 0x50, 0x16, 0x70, 0x00, 0x88, 0x0b, 0x40])
        );
        assert_eq!(v850.encode("nop", ""), Some(vec![0x00, 0x00]));
        assert_eq!(vax.encode("nop", ""), Some(vec![0x01]));
        assert_eq!(visium.encode("nop", ""), Some(vec![0x00, 0x00, 0x00, 0x00]));
        assert_eq!(xgate.encode("nop", ""), Some(vec![0x01, 0x00]));
        assert_eq!(xstormy16.encode("nop", ""), Some(vec![0x00, 0x00]));
        assert_eq!(z8k.encode("nop", ""), Some(vec![0x8d, 0x07]));
        assert_eq!(x86.encode("not_an_instruction", ""), None);
        assert_eq!(arm.encode("not_an_instruction", ""), None);
        assert_eq!(aarch64.encode("not_an_instruction", ""), None);
        assert_eq!(riscv.encode("not_an_instruction", ""), None);
        assert_eq!(m68k.encode("not_an_instruction", ""), None);
        assert_eq!(sparc.encode("not_an_instruction", ""), None);
        assert_eq!(other.encode("nop", ""), None);
        let data = assemble(".data\n.byte 1\n", target(), &Options::new());
        assert_eq!(instruction_bytes(&data.module), [] as [Vec<u8>; 0]);
    }

    #[test]
    fn canonical_kvx_target_defaults_to_kv3_v2_and_emits_elf() {
        let result = assemble(
            ".text\nawait\n",
            AsmTarget::from_spec(TargetSpec::kvx()),
            &Options::new(),
        );
        assert!(
            !result.has_errors(),
            "diagnostics: {:?}",
            result.diagnostics
        );
        assert_eq!(
            result
                .module
                .target()
                .mode
                .and_then(|mode| result.module.resolve(mode).ok()),
            Some("kv3-v2")
        );
        assert_eq!(result.module.elf_header_flags(), ELF_EF_KVX_KV3_V2_64);
        assert_eq!(
            instruction_bytes(&result.module),
            [vec![0x00, 0x00, 0xa0, 0x0f]]
        );

        let bridge = ObjectLowering::new(backend_for_family(IsaFamily::Kvx));
        let object = bridge
            .lower_to_oir(&result.module, BinaryFormat::Elf)
            .unwrap();
        assert_eq!(
            object.elf().map(|facts| facts.header_flags),
            Some(ELF_EF_KVX_KV3_V2_64)
        );
        let bytes = stratum_elf::write(&object).unwrap();
        let native = ElfFile::parse(&bytes).unwrap();
        assert_eq!(native.header.flags, ELF_EF_KVX_KV3_V2_64);
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "single table-style GAS ISA smoke test keeps seeded pipeline coverage visible"
    )]
    fn pipeline_encodes_seeded_gas_isa_families() {
        for (family, source, expected) in [
            (IsaFamily::X86, ".text\nnop\n", vec![0x90]),
            (
                IsaFamily::Alpha,
                ".text\nnop\n",
                vec![0x1f, 0x04, 0xff, 0x47],
            ),
            (IsaFamily::Arm, ".text\nnop\n", vec![0x00, 0x00, 0xa0, 0xe1]),
            (
                IsaFamily::Aarch64,
                ".text\nnop\n",
                vec![0x1f, 0x20, 0x03, 0xd5],
            ),
            (IsaFamily::Avr, ".text\nnop\n", vec![0x00, 0x00]),
            (
                IsaFamily::Bpf,
                ".text\nexit\n",
                vec![0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
            ),
            (IsaFamily::Csky, ".text\nnop\n", vec![0x03, 0x6c]),
            (IsaFamily::Arc, ".text\nnop\n", vec![0x4a, 0x26, 0x00, 0x70]),
            (IsaFamily::Bfin, ".text\nnop\n", vec![0x00, 0x00]),
            (IsaFamily::Cr16, ".text\nnop\n", vec![0x00, 0x2c]),
            (IsaFamily::Cris, ".text\nnop\n", vec![0x0f, 0x05]),
            (IsaFamily::Crx, ".text\nnop\n", vec![0x02, 0x30]),
            (
                IsaFamily::D10v,
                ".text\nnop\n",
                vec![0x2f, 0x00, 0x5e, 0x00],
            ),
            (
                IsaFamily::D30v,
                ".text\nnop\n",
                vec![0x00, 0xf0, 0x00, 0x00, 0x00, 0xf0, 0x00, 0x00],
            ),
            (IsaFamily::Dlx, ".text\nrfe\n", vec![0x40, 0x00, 0x00, 0x00]),
            (IsaFamily::Epiphany, ".text\nnop\n", vec![0xa2, 0x01]),
            (IsaFamily::Fr30, ".text\nnop\n", vec![0x9f, 0xa0]),
            (IsaFamily::Frv, ".text\nnop\n", vec![0x80, 0x88, 0x00, 0x00]),
            (IsaFamily::H8300, ".text\nnop\n", vec![0x00, 0x00]),
            (IsaFamily::Ip2k, ".text\nnop\n", vec![0x00, 0x00]),
            (
                IsaFamily::Iq2000,
                ".text\nnop\n",
                vec![0x00, 0x00, 0x00, 0x00],
            ),
            (
                IsaFamily::Kvx,
                ".text\nawait\n",
                vec![0x00, 0x00, 0xa0, 0x0f],
            ),
            (IsaFamily::M32c, ".text\nnop\n", vec![0xde]),
            (
                IsaFamily::M32r,
                ".text\nnop\n",
                vec![0x70, 0x00, 0xf0, 0x00],
            ),
            (IsaFamily::M68hc11, ".text\nnop\n", vec![0xa7]),
            (IsaFamily::Mcore, ".text\nnop\n", vec![0x00, 0x12]),
            (IsaFamily::Mep, ".text\nret\n", vec![0x02, 0x70]),
            (
                IsaFamily::Metag,
                ".text\nNOP\n",
                vec![0xfe, 0xff, 0xff, 0xa0],
            ),
            (
                IsaFamily::Microblaze,
                ".text\nadd r5,r6,r7\n",
                vec![0x00, 0xa6, 0x38, 0x00],
            ),
            (IsaFamily::Mn10200, ".text\nnop\n", vec![0xf6]),
            (IsaFamily::Mn10300, ".text\nnop\n", vec![0xcb]),
            (IsaFamily::Mos6502, ".text\nnop\n", vec![]),
            (IsaFamily::Mt, ".text\nnop\n", vec![0x12, 0x00, 0x00, 0x00]),
            (
                IsaFamily::PaRisc,
                ".text\nnop\n",
                vec![0x08, 0x00, 0x02, 0x40],
            ),
            (
                IsaFamily::Ia64,
                ".text\nnop.m 0\n",
                vec![0x01, 0, 0, 0, 0x01, 0, 0, 0, 0, 0x02, 0, 0, 0, 0, 0x04, 0],
            ),
            (
                IsaFamily::Ft32,
                ".text\nnop\n",
                vec![0x00, 0x40, 0x00, 0x40],
            ),
            (
                IsaFamily::Lm32,
                ".text\nnop\n",
                vec![0x34, 0x00, 0x00, 0x00],
            ),
            (
                IsaFamily::LoongArch,
                ".text\nnop\n",
                vec![0x00, 0x00, 0x40, 0x03],
            ),
            (
                IsaFamily::Mips,
                ".text\nnop\n",
                vec![0x00, 0x00, 0x00, 0x00],
            ),
            (IsaFamily::M68k, ".text\nnop\n", vec![0x4e, 0x71]),
            (IsaFamily::Moxie, ".text\nnop\n", vec![0x0f, 0x00]),
            (IsaFamily::Msp430, ".text\nnop\n", vec![0x03, 0x43]),
            (IsaFamily::Pdp11, ".text\nnop\n", vec![0xa0, 0x00]),
            (IsaFamily::Pj, ".text\nnop\n", vec![0x00]),
            (
                IsaFamily::PowerPc,
                ".text\nnop\n",
                vec![0x60, 0x00, 0x00, 0x00],
            ),
            (
                IsaFamily::Riscv,
                ".text\nnop\n",
                vec![0x13, 0x00, 0x00, 0x00],
            ),
            (
                IsaFamily::SystemZ,
                ".text\nnop\n",
                vec![0x47, 0x00, 0x00, 0x00],
            ),
            (IsaFamily::SuperH, ".text\nnop\n", vec![0x09, 0x00]),
            (
                IsaFamily::Sparc,
                ".text\nnop\n",
                vec![0x01, 0x00, 0x00, 0x00],
            ),
            (IsaFamily::Wasm, ".text\nnop\n", vec![0x01]),
            (IsaFamily::Xtensa, ".text\nnop\n", vec![0xf0, 0x20, 0x00]),
            (IsaFamily::Z80, ".text\nnop\n", vec![0x00]),
            (
                IsaFamily::Nds32,
                ".text\nnop\n",
                vec![0x40, 0x00, 0x00, 0x09],
            ),
            (
                IsaFamily::Nios2,
                ".text\nnop\n",
                vec![0x3a, 0x88, 0x01, 0x00],
            ),
            (IsaFamily::Ns32k, ".text\nmovd r0, r1\n", vec![0x57, 0x00]),
            (
                IsaFamily::Or1k,
                ".text\nl.nop\n",
                vec![0x15, 0x00, 0x00, 0x00],
            ),
            (IsaFamily::Pru, ".text\nnop\n", vec![0xe0, 0xe0, 0xe0, 0x12]),
            (IsaFamily::Rl78, ".text\nnop\n", vec![0x00]),
            (IsaFamily::Rx, ".text\nnop\n", vec![0x03]),
            (IsaFamily::S12z, ".text\nnop\n", vec![0x01]),
            (
                IsaFamily::Score,
                ".text\nnop\n",
                vec![0x80, 0x00, 0x80, 0x00],
            ),
            (IsaFamily::Spu, ".text\nnop\n", vec![0x40, 0x20, 0x00, 0x00]),
            (
                IsaFamily::Tic30,
                ".text\nnop\n",
                vec![0x0c, 0x80, 0x00, 0x00],
            ),
            (
                IsaFamily::Tic4x,
                ".text\nnop\n",
                vec![0x00, 0x00, 0x80, 0x0c],
            ),
            (IsaFamily::Tic54x, ".text\nnop\n", vec![0x95, 0xf4]),
            (
                IsaFamily::Tic6x,
                ".text\nnop\n",
                vec![0x00, 0x00, 0x00, 0x00],
            ),
            (
                IsaFamily::TileGx,
                ".text\nnop\n",
                vec![0x00, 0x30, 0x48, 0x51, 0x00, 0x08, 0x6b, 0x28],
            ),
            (
                IsaFamily::TilePro,
                ".text\nnop\n",
                vec![0x00, 0x50, 0x16, 0x70, 0x00, 0x88, 0x0b, 0x40],
            ),
            (IsaFamily::V850, ".text\nnop\n", vec![0x00, 0x00]),
            (IsaFamily::Vax, ".text\nnop\n", vec![0x01]),
            (
                IsaFamily::Visium,
                ".text\nnop\n",
                vec![0x00, 0x00, 0x00, 0x00],
            ),
            (IsaFamily::Xgate, ".text\nnop\n", vec![0x01, 0x00]),
            (IsaFamily::Xstormy16, ".text\nnop\n", vec![0x00, 0x00]),
            (IsaFamily::Z8k, ".text\nnop\n", vec![0x8d, 0x07]),
        ] {
            let target = canonical_adapter_spec(family)
                .map_or_else(|| AsmTarget::new(family), AsmTarget::from_spec);
            let result = assemble(source, target, &Options::new());
            if expected.is_empty() {
                assert_eq!(instruction_bytes(&result.module), [] as [Vec<u8>; 0]);
                assert!(
                    result.has_errors(),
                    "adapter silently accepted an unencoded {family:?} instruction"
                );
            } else {
                assert!(
                    !result.has_errors(),
                    "{family:?} diagnostics: {:?}",
                    result.diagnostics
                );
                assert_eq!(instruction_bytes(&result.module), vec![expected]);
            }
        }
    }

    #[test]
    fn text_program_is_byte_identical_to_gnu_as() {
        use stratum_oir::TargetSpec;
        for stem in ["text_program", "call_program"] {
            let source = match stem {
                "text_program" => include_str!(concat!(
                    "../../../../fixtures/gas/x86_64-linux-gnu/emit/text_program.s"
                )),
                _ => include_str!(concat!(
                    "../../../../fixtures/gas/x86_64-linux-gnu/emit/call_program.s"
                )),
            };
            let reference: &[u8] = match stem {
                "text_program" => include_bytes!(concat!(
                    "../../../../fixtures/gas/x86_64-linux-gnu/emit/text_program.o"
                )),
                _ => include_bytes!(concat!(
                    "../../../../fixtures/gas/x86_64-linux-gnu/emit/call_program.o"
                )),
            };
            let result = assemble(
                source,
                AsmTarget::from_spec(TargetSpec::x86_64()),
                &Options::new(),
            );
            assert!(
                !result.has_errors(),
                "diagnostics: {:?}",
                result.diagnostics
            );
            let produced = stratum_gas_emit::write_elf(&result.module, &result.layout).unwrap();
            assert_eq!(
                produced.as_slice(),
                reference,
                "{stem}: byte mismatch vs GNU as reference"
            );
        }
    }

    fn assert_elf_matches_gnu_as_reference(
        label: &str,
        produced_bytes: &[u8],
        reference_bytes: &[u8],
    ) {
        use stratum_elf::ElfSectionHeader;

        fn section_header<'a>(elf: &'a ElfFile<'_>, name: &[u8]) -> &'a ElfSectionHeader {
            elf.section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(name))
                .unwrap()
        }
        fn section_bytes<'a>(elf: &'a ElfFile<'_>, name: &[u8]) -> &'a [u8] {
            let header = section_header(elf, name);
            elf.sections
                .iter()
                .find(|section| section.header_index == header.index)
                .unwrap()
                .data
                .as_slice()
        }
        let user_symbols = |elf: &ElfFile<'_>| {
            let mut out = BTreeMap::new();
            for sym in &elf.symbols {
                let name = sym.name.as_deref().unwrap_or(&[]);
                if name.is_empty() || name.starts_with(b"$") {
                    continue;
                }
                let sec = elf
                    .section_headers
                    .iter()
                    .find(|header| header.index == sym.section_index)
                    .and_then(|header| header.name.clone());
                out.insert(
                    name.to_vec(),
                    (sym.bind, sym.symbol_type, sec, sym.value, sym.size),
                );
            }
            out
        };
        let relocations = |elf: &ElfFile<'_>| {
            let mut out: Vec<_> = elf
                .relocations
                .iter()
                .map(|reloc| {
                    let sym_name = elf
                        .symbols
                        .get(usize::try_from(reloc.symbol).unwrap())
                        .and_then(|sym| sym.name.clone())
                        .unwrap_or_default();
                    (
                        reloc.offset,
                        reloc.relocation_type,
                        sym_name,
                        reloc.addend.unwrap_or(0),
                    )
                })
                .collect();
            out.sort();
            out
        };

        let produced = ElfFile::parse(produced_bytes).unwrap();
        let reference = ElfFile::parse(reference_bytes).unwrap();
        assert_eq!(produced.ident.class, reference.ident.class, "{label}");
        assert_eq!(produced.ident.endian, reference.ident.endian, "{label}");
        assert_eq!(
            produced.header.file_type, reference.header.file_type,
            "{label}"
        );
        assert_eq!(produced.header.machine, reference.header.machine, "{label}");
        assert_eq!(produced.header.flags, reference.header.flags, "{label}");

        for sec_name in [b".text".as_slice(), b".data".as_slice()] {
            let prod_hdr = section_header(&produced, sec_name);
            let ref_hdr = section_header(&reference, sec_name);
            assert_eq!(prod_hdr.section_type, ref_hdr.section_type, "{label}");
            assert_eq!(prod_hdr.flags, ref_hdr.flags, "{label}");
            assert_eq!(
                section_bytes(&produced, sec_name),
                section_bytes(&reference, sec_name),
                "{label}: section bytes mismatch"
            );
        }
        let prod_bss = section_header(&produced, b".bss");
        let ref_bss = section_header(&reference, b".bss");
        assert_eq!(prod_bss.section_type, ref_bss.section_type, "{label}");
        assert_eq!(prod_bss.flags, ref_bss.flags, "{label}");
        assert_eq!(prod_bss.size, ref_bss.size, "{label}");
        assert_eq!(user_symbols(&produced), user_symbols(&reference), "{label}");
        assert_eq!(relocations(&produced), relocations(&reference), "{label}");
    }

    #[test]
    fn multi_arch_smoke_objects_match_gnu_as() {
        use stratum_oir::TargetSpec;

        macro_rules! object {
            ($target:ident, $stem:literal) => {
                (
                    $stem,
                    TargetSpec::$target(),
                    include_str!(concat!("../../../../fixtures/gas/", $stem, ".s")),
                    include_bytes!(concat!("../../../../fixtures/gas/", $stem, ".o")),
                )
            };
        }
        let cases: &[(&str, TargetSpec, &str, &[u8])] = &[
            object!(aarch64, "aarch64/emit/smoke"),
            object!(arm, "arm/emit/smoke"),
            object!(arm, "arm/emit/thumb_branches"),
            object!(arm, "arm/emit/thumb_relax"),
            object!(m68k, "m68k/emit/smoke"),
            object!(mips, "mips/emit/smoke"),
            object!(mips, "mips/emit/split"),
            object!(mipsel, "mips/emit/split_le"),
            object!(mips, "mips/emit/branches"),
            object!(riscv64, "riscv/emit/smoke"),
            object!(riscv64, "riscv/emit/compressed"),
            object!(riscv32, "riscv/emit/compressed32"),
            object!(riscv64, "riscv/emit/branches"),
            object!(riscv32, "riscv/emit/branches32"),
            object!(riscv64, "riscv/emit/far"),
            object!(riscv64, "riscv/emit/rv64gc"),
            object!(riscv32, "riscv/emit/rv32imac"),
            object!(riscv64, "riscv/emit/addresses"),
            object!(riscv64, "riscv/emit/alignment"),
            object!(riscv64, "riscv/emit/alignment_fill"),
            object!(riscv64, "riscv/emit/modifiers"),
            object!(riscv32, "riscv/emit/pic32"),
        ];

        for (label, spec, source, reference_bytes) in cases {
            let mut options = Options::new();
            options.riscv_profile = match *label {
                "riscv/emit/rv64gc" => crate::RiscvProfile::new("rv64gc", Some("lp64d")),
                "riscv/emit/rv32imac" => crate::RiscvProfile::new("rv32imac", Some("ilp32")),
                _ => None,
            };
            let result = assemble(source, AsmTarget::from_spec(*spec), &options);
            assert!(
                !result.has_errors(),
                "{label}: diagnostics: {:?}",
                result.diagnostics
            );
            let produced_bytes =
                stratum_gas_emit::write_elf(&result.module, &result.layout).unwrap();
            assert_elf_matches_gnu_as_reference(label, &produced_bytes, reference_bytes);
            assert_eq!(
                &produced_bytes, reference_bytes,
                "{label}: ELF object bytes"
            );
        }
    }

    #[test]
    fn pipeline_binary_loader_covers_cache_and_fallback_paths() {
        use super::{IncbinCache, PipelineBinaryLoader};
        use stratum_gas_directives::BinaryIncludeLoader;

        let mut cache = IncbinCache::new();
        cache.insert(String::from("big.bin"), Ok(vec![0; 10]));
        cache.insert(String::from("err.bin"), Err(String::from("boom")));
        let mut raw_loader = |name: &str, _max: usize| -> Result<IncludeFile, String> {
            if name == "fresh.bin" {
                Ok(IncludeFile::new(name, name, "hi"))
            } else {
                Err(String::from("missing"))
            }
        };
        let mut binary_loader = PipelineBinaryLoader {
            loader: &mut raw_loader,
            cache: &mut cache,
        };
        assert!(binary_loader.load_bytes("big.bin", 4).is_err());
        assert!(binary_loader.load_bytes("err.bin", 16).is_err());
        assert!(binary_loader.load_bytes("fresh.bin", 1).is_err());
        assert_eq!(binary_loader.load_bytes("fresh.bin", 16).unwrap(), b"hi");
        assert!(binary_loader.load_bytes("nope.bin", 16).is_err());
    }

    #[test]
    fn prepass_environment_and_incbin_helpers_cover_edge_branches() {
        use super::{IncbinCache, IncbinSource, PrepassEnvironment, PrepassSymbol};

        // PrepassEnvironment direct coverage across directives, absolute mode, cycles, & errors.
        let mut env = PrepassEnvironment::from_environment(
            stratum_gas_conditionals::Environment::new(),
            AsmTarget::from_spec(TargetSpec::x86_64()),
        );
        let mut ro_cache = IncbinCache::new();
        ro_cache.insert(String::from("ok.bin"), Ok(vec![1, 2, 3, 4]));
        let mut ro = IncbinSource::ReadOnly(&ro_cache);
        let mut none = IncbinSource::None;
        let syntax = Syntax::gnu_default();
        for seg in [
            ".struct 0\n",
            "0:\n",
            ".org 8\n",
            ".space unknown_sym\n",
            ".if . == 8\n",
            ".text 1\n",
            ".section 123\n",
            ".data\n",
            "lbl:\n",
            ".org lbl + 100\n",
            ".eqv cyc1, cyc2\n",
            ".eqv cyc2, cyc1\n",
            ".eqv lbl_eqv, lbl\n",
            ".eqv bad_empty,\n",
            ".eqv bad_parse, +\n",
            ".comm csym, 4, 4\n",
            ".set bad_empty,\n",
            ".set bad_expr, +\n",
            ".set undef_set, nope + 1\n",
            ".equiv undef_equiv, nope + 1\n",
            ".set sec_set, lbl + 2\n",
            ".set abs_set, 5\n",
            ".equiv abs_set, 99\n",
            ".eqv abs_set, 99\n",
            ".text\n",
            ".set cross_sec_set, lbl + 1\n",
            ".data\n",
            ".pushsection .rodata, \"a\"\n",
            ".popsection\n",
            ".pushsection .text, 2\n",
            ".popsection\n",
            ".dc.a 0\n",
            ".ds 2\n",
            ".byte\n",
            ".ascii \"ok\", 1\n",
            ".space\n",
            ".fill\n",
            ".fill unknown_sym\n",
            ".fill 2, unknown_sym\n",
            ".fill 2\n",
            ".fill 2, 4\n",
            ".dcb.b\n",
            ".dcb.b unknown_sym\n",
            ".dcb.b 3\n",
            ".uleb128 +\n",
            ".uleb128 unknown_sym\n",
            ".uleb128 -1\n",
            ".uleb128 , 300\n",
            ".sleb128 -1000\n",
            ".balign\n",
            ".balign unknown_sym\n",
            ".p2align 64\n",
            ".balign 3\n",
            ".balign 4, 0, unknown_sym\n",
            ".balign 4, 0, 2\n",
            ".org\n",
            ".org +\n",
            ".org unknown_sym\n",
            ".incbin\n",
            ".incbin \"\\xff\"\n",
            ".incbin \"ok.bin\", unknown_sym\n",
            ".incbin \"ok.bin\", 0, unknown_sym\n",
            ".incbin \"ok.bin\", 99\n",
            ".incbin \"ok.bin\"\n",
            ".incbin \"missing.bin\"\n",
        ] {
            env.update_segment(seg, syntax, &mut ro);
        }
        env.update_segment(".incbin \"ok.bin\"\n", syntax, &mut none);
        env.local_labels.insert(9, PrepassSymbol::Defined);
        assert_eq!(
            env.resolve_fold("0b", 0),
            Some(stratum_gas_expr::FoldValue::Absolute(0))
        );
        assert_eq!(env.resolve_fold("9b", 0), None);
        assert_eq!(env.resolve_fold("cyc1", 0), None);
        assert_eq!(env.resolve_fold("csym", 0), None);
        assert_eq!(env.symbol_section_name("cyc1"), None);
        assert_eq!(env.symbol_section_name("9b"), None);
        assert_eq!(env.symbol_section_name("lbl_eqv"), Some(".data"));
        assert_eq!(env.symbol_section_name("csym"), None);
        assert_eq!(env.symbol_section_name("not_in_map"), None);
        let lbl_tokens = stratum_gas_lexer::lex("lbl", FileId::from_raw(0), syntax).unwrap();
        assert_eq!(
            env.eval_u64_tokens(lbl_tokens.get(..1).unwrap(), "lbl"),
            None
        );
    }

    #[test]
    fn prepass_width_dot_and_conditional_helpers_cover_edge_branches() {
        use super::{
            ConditionalEval, IncbinSource, PrepassEnvironment, parse_local_backward_ref,
            prepare_conditional_segment, prepass_address_width, replace_dot_with_integer,
            sleb128_len, uleb128_len,
        };
        use stratum_gas_expr::{BinaryOp, Expr as GasExpr, UnaryOp};

        let syntax = Syntax::gnu_default();
        let mut env = PrepassEnvironment::from_environment(
            stratum_gas_conditionals::Environment::new(),
            AsmTarget::from_spec(TargetSpec::x86_64()),
        );
        let mut none = IncbinSource::None;
        env.update_segment(".data\n", syntax, &mut none);
        env.update_segment("lbl:\n", syntax, &mut none);

        // Z80 `.ds` width and prepass_address_width across family-only targets.
        let mut z80_env = PrepassEnvironment::from_environment(
            stratum_gas_conditionals::Environment::new(),
            AsmTarget::new(IsaFamily::Z80),
        );
        z80_env.update_segment(".ds 2\n", syntax, &mut none);
        assert_eq!(
            prepass_address_width(&AsmTarget::new(IsaFamily::SystemZ)),
            8
        );
        assert_eq!(prepass_address_width(&AsmTarget::new(IsaFamily::Z80)), 2);
        assert_eq!(prepass_address_width(&AsmTarget::new(IsaFamily::X86)), 4);

        // Helper edge branches: replace_dot_with_integer, parse_local_backward_ref, LEB lengths,
        // and prepare_conditional_segment line endings/passthroughs.
        let dot_ast = GasExpr::Reloc {
            modifier: String::from("m"),
            expr: alloc::boxed::Box::new(GasExpr::Unary {
                op: UnaryOp::Neg,
                expr: alloc::boxed::Box::new(GasExpr::Binary {
                    op: BinaryOp::Add,
                    lhs: alloc::boxed::Box::new(GasExpr::Dot(Span::new(FileId::from_raw(0), 0, 1))),
                    rhs: alloc::boxed::Box::new(GasExpr::Integer(1)),
                }),
            }),
            span: Span::new(FileId::from_raw(0), 0, 1),
        };
        let _ = replace_dot_with_integer(&dot_ast, 4);
        assert_eq!(parse_local_backward_ref("ab"), None);
        assert_eq!(uleb128_len(300), 2);
        assert_eq!(sleb128_len(-1000), 2);
        assert!(matches!(
            prepare_conditional_segment(".if lbl - lbl == 0\r\n", &env, syntax),
            ConditionalEval::Rewritten(_)
        ));
        assert!(matches!(
            prepare_conditional_segment(".if lbl - lbl == 0;", &env, syntax),
            ConditionalEval::Rewritten(_)
        ));
        assert!(matches!(
            prepare_conditional_segment(".if lbl - lbl == 0", &env, syntax),
            ConditionalEval::Rewritten(_)
        ));
        let fresh_env = PrepassEnvironment::from_environment(
            stratum_gas_conditionals::Environment::new(),
            AsmTarget::from_spec(TargetSpec::x86_64()),
        );
        assert!(matches!(
            prepare_conditional_segment(".if . == 0\n", &fresh_env, syntax),
            ConditionalEval::Rewritten(_)
        ));
        assert!(matches!(
            prepare_conditional_segment(".if 1 2\n", &env, syntax),
            ConditionalEval::Passthrough
        ));
        assert!(matches!(
            prepare_conditional_segment("\n", &env, syntax),
            ConditionalEval::Passthrough
        ));
        assert!(matches!(
            prepare_conditional_segment(".if\n", &env, syntax),
            ConditionalEval::Passthrough
        ));
        assert!(matches!(
            prepare_conditional_segment(".ifdef foo\n", &env, syntax),
            ConditionalEval::Passthrough
        ));
        assert!(matches!(
            prepare_conditional_segment(".if +\n", &env, syntax),
            ConditionalEval::Passthrough
        ));
        assert!(matches!(
            prepare_conditional_segment(".if /*\n", &env, syntax),
            ConditionalEval::Passthrough
        ));
    }

    #[test]
    fn preview_macro_conditionals_and_cached_incbin_cover_interleaved_paths() {
        let mut calls = 0_usize;
        let mut loader = |name: &str, _max: usize| -> Result<IncludeFile, String> {
            calls += 1;
            Ok(IncludeFile::new(name, name, "ABCD"))
        };
        let source = concat!(
            ".text\n",
            "t_lbl:\n",
            ".data\n",
            "d_lbl:\n",
            ".macro nop_m\n",
            ".byte 0\n",
            ".endm\n",
            ".if 0\n",
            ".if t_lbl - d_lbl == 0\n",
            "nop_m\n",
            ".endif\n",
            ".endif\n",
            ".macro emit_if_diff\n",
            ".if . - d_lbl == 4\n",
            ".byte 0x42\n",
            ".endif\n",
            ".endm\n",
            ".incbin \"dup.bin\"\n",
            "emit_if_diff\n",
            ".incbin \"dup.bin\", 0, 2\n",
        );
        let result = assemble_with_includes(
            source,
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
            &mut loader,
        );
        assert!(!result.has_errors(), "{:?}", result.diagnostics);
        assert_eq!(calls, 1);

        // Active and inactive cross-section conditionals inside macro preview trigger both
        // DifferentSections preview branches.
        let cross_preview = assemble(
            concat!(
                ".text\n",
                "t0:\n",
                ".data\n",
                "d0:\n",
                ".macro trigger\n",
                ".if 0\n",
                ".if t0 - d0 == 0\n",
                ".byte 0\n",
                ".endif\n",
                ".endif\n",
                ".if t0 - d0 == 0\n",
                ".byte 1\n",
                ".endif\n",
                ".endm\n",
                "trigger\n",
            ),
            AsmTarget::from_spec(TargetSpec::x86_64()),
            &Options::new(),
        );
        assert!(cross_preview.has_errors());

        // Tight origin limit inside process_expanded exercises Rewritten origin error propagation.
        let mut conditionals = stratum_gas_conditionals::Resolver::new();
        let mut env = super::PrepassEnvironment::from_environment(
            stratum_gas_conditionals::Environment::new(),
            AsmTarget::from_spec(TargetSpec::x86_64()),
        );
        let syntax = Syntax::gnu_default();
        let mut none = super::IncbinSource::None;
        env.update_segment(".data\n", syntax, &mut none);
        env.update_segment("lbl:\n", syntax, &mut none);
        let expanded_origins = OriginMap::exact(19, 0, 19).ok().unwrap();
        let mut incbin_cache = super::IncbinCache::new();
        let mut output = String::new();
        let mut output_origins = OriginMap::new();
        let mut conditional_origins = OriginMap::with_run_limit(0);
        let mut errors = PreprocessingErrors::new();
        assert!(
            super::process_expanded(
                ".if lbl - lbl == 0\n",
                &expanded_origins,
                &mut conditionals,
                &mut env,
                None,
                &mut incbin_cache,
                &mut output,
                &mut output_origins,
                &mut conditional_origins,
                19,
                syntax,
                false,
                &mut errors,
            )
            .is_err()
        );
    }

    #[test]
    fn riscv_full_relocs_relax_undef_and_thumb16_width_are_preserved() {
        let riscv = assemble(
            ".text\nlui a0, %hi(foo)\naddi a0, a0, %lo(foo)\n",
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::default(),
        );
        assert!(!riscv.has_errors(), "{:?}", riscv.diagnostics);
        let kinds: Vec<RelocKind> = riscv.module.fixups().map(|(_, fixup)| fixup.kind).collect();
        assert_eq!(kinds, [26, 51, 27, 51].map(RelocKind::Other));

        let relax_src = ".text\n.option relax\ncall foo\n";
        let relaxed = assemble(
            relax_src,
            AsmTarget::from_spec(TargetSpec::riscv64()),
            &Options::default(),
        );
        assert!(!relaxed.has_errors(), "{:?}", relaxed.diagnostics);
        let relax_fixup = relaxed
            .module
            .fixups()
            .find(|(_, fixup)| fixup.kind == RelocKind::Other(51))
            .map(|(_, fixup)| fixup)
            .unwrap();
        assert_eq!(relax_fixup.target, Expr::Integer(0));

        let thumb = assemble(
            ".text\n.thumb\nb target\nbeq target\n",
            AsmTarget::from_spec(TargetSpec::arm()),
            &Options::default(),
        );
        assert!(!thumb.has_errors(), "{:?}", thumb.diagnostics);
        let widths: Vec<u8> = thumb
            .module
            .fixups()
            .map(|(_, fixup)| fixup.width)
            .collect();
        assert_eq!(widths, vec![2, 2]);
    }

    fn test_instruction_mut(module: &mut AsmModule, item: AsmItemId) -> Option<&mut Instruction> {
        match module.get_item_mut(item) {
            Some(AsmItem::Instruction(instruction)) => Some(instruction),
            _ => None,
        }
    }

    #[test]
    fn pipeline_edge_cases_remap_prepass_and_partial_helpers() {
        // remap_span out-of-bounds start and end fall back to source_len.
        let empty_origins = OriginMap::new();
        let file = FileId::from_raw(0);
        assert_eq!(
            remap_span(Span::point(file, 5), &empty_origins, 42),
            Span::point(file, 42)
        );
        let one_origin = OriginMap::exact(1, 0, 1).ok().unwrap();
        assert_eq!(
            remap_span(Span::new(file, 0, 5), &one_origin, 42),
            Span::new(file, 0, 43)
        );

        // PreprocessingErrors::push handles reserve failure when recording ErrorLimit.
        let mut errors = PreprocessingErrors::with_limit(1);
        errors.reserve_amount = usize::MAX;
        assert!(!errors.push(InterleaveError::OriginLimit));
        assert!(errors.errors.is_empty());

        // EncoderDiagnosticSink::truncate handles terminal reserve failure on an empty sink.
        let mut sink = EncoderDiagnosticSink::with_limit(1);
        sink.terminal_reserve_amount = usize::MAX;
        sink.truncate(Span::point(file, 0));
        assert!(sink.into_vec().is_empty());

        // Defensive item helpers ignore non-instruction / unencoded / non-data items.
        let (mut module, _, local) =
            local_fixup_fixture(IsaFamily::X86, None, RelocKind::Relative32, 0, -4);
        let sym_name = module.intern("L").unwrap();
        let sym_id = module
            .add_symbol(AsmSymbol {
                name: sym_name,
                section: Some(local.fixup.section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::default(),
            })
            .unwrap();
        let label = module
            .add_item(
                local.fixup.section,
                AsmItem::Label(sym_id),
                Span::point(file, 2),
            )
            .unwrap();
        super::apply_x86_short_replacements(
            &mut module,
            &[(local.fixup.item, [0xeb, 0]), (label, [0xeb, 0])],
        );
        super::clear_rejected_instruction_encodings(&mut module, &[label]);
        super::discard_layout_sensitive_items(&mut module);
        let mut label_item = AsmItem::Label(sym_id);
        super::discard_partial_item(&mut label_item);

        // Prepass directives edge cases (non-ARM, missing args, string/ds/dcb widths,
        // absolute mode instruction, oversized numeric label, max_skip exceeded, empty stacks).
        let syntax = Syntax::gnu_default();
        let mut none = super::IncbinSource::None;
        let mut env = super::PrepassEnvironment::from_environment(
            stratum_gas_conditionals::Environment::new(),
            AsmTarget::from_spec(TargetSpec::x86_64()),
        );
        for line in [
            ".popsection\n",
            ".previous\n",
            ".pushsection\n",
            ".subsection bad_expr\n",
            ".struct bad_expr\n",
            ".equiv\n",
            ".eqv\n",
            ".thumb\n",
            ".arm\n",
            ".string16 \"a\"\n",
            ".string32 \"b\"\n",
            ".string64 \"c\"\n",
            ".ds.w 2\n",
            ".ds.l 2\n",
            ".ds.d 2\n",
            ".ds.x 2\n",
            ".dcb.w 2, 1\n",
            ".dcb.l 2, 1\n",
            ".dcb.d 2, 1\n",
            ".dcb.x 2, 1\n",
            "999999999999999999999999999:\n",
            ".byte 1\n",
            ".balign 16, 0, 2\n",
            ".struct 0\n",
            "nop\n",
        ] {
            env.update_segment(line, syntax, &mut none);
        }
        let mut arm_env = super::PrepassEnvironment::from_environment(
            stratum_gas_conditionals::Environment::new(),
            AsmTarget::from_spec(TargetSpec::arm()),
        );
        arm_env.update_segment(".code bad_expr\n", syntax, &mut none);
        assert_eq!(item_instruction_bytes(&label_item), None);
        assert_eq!(encoding_attempt_bytes(EncodingAttempt::Unavailable), None);
    }

    #[test]
    fn remaining_adapter_and_context_branches() {
        use stratum_gas_directives::InstructionContext;

        // ARM armv7-a non-nop and nop-with-operands paths.
        let arm = GasEncoder {
            target: AsmTarget::from_spec(TargetSpec::arm()),
        };
        let armv7 = InstructionContext {
            architecture: Some("armv7-a"),
            ..InstructionContext::default()
        };
        assert!(
            encoding_attempt_bytes(arm.attempt_with_context("add", "r0, r0, r0", armv7))
                .unwrap()
                .is_ok()
        );
        assert!(
            encoding_attempt_bytes(arm.attempt_with_context("nop", "r0", armv7))
                .unwrap()
                .is_err()
        );

        // SuperH big-endian, PowerPC little-endian, and RISC-V relax rejection paths.
        let superheb = GasEncoder {
            target: AsmTarget::from_spec(TargetSpec::superheb()),
        };
        assert!(
            encoding_attempt_bytes(superheb.attempt("not_an_sh_insn", ""))
                .unwrap()
                .is_err()
        );
        let ppc64le = GasEncoder {
            target: AsmTarget::from_spec(TargetSpec::powerpc64le()),
        };
        assert!(
            encoding_attempt_bytes(ppc64le.attempt("not_a_ppc_insn", ""))
                .unwrap()
                .is_err()
        );
        let riscv = GasEncoder {
            target: AsmTarget::from_spec(TargetSpec::riscv64()),
        };
        let relax_exts = [String::from("relax")];
        assert!(
            encoding_attempt_bytes(riscv.attempt_with_context(
                "not_a_riscv_insn",
                "",
                InstructionContext {
                    extensions: &relax_exts,
                    ..InstructionContext::default()
                },
            ))
            .unwrap()
            .is_err()
        );

        // validate_instruction_context: generic adapter rejects extensions; RISC-V accepts rv32*.
        let ext = [String::from("ext")];
        assert!(
            validate_instruction_context(
                IsaFamily::Alpha,
                InstructionContext {
                    extensions: &ext,
                    ..InstructionContext::default()
                },
            )
            .is_err()
        );
        assert!(
            validate_instruction_context(
                IsaFamily::Riscv,
                InstructionContext {
                    architecture: Some("rv32i"),
                    ..InstructionContext::default()
                },
            )
            .is_ok()
        );
    }

    #[test]
    fn remaining_relaxation_and_local_symbol_branches() {
        // local_symbol_index skips local undefined and common symbols; patch_x86_local leaves
        // non-4-byte rel32 jump encodings untouched.
        let (mut sym_mod, _, local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xe9, 0, 0]),
            RelocKind::PltRelative,
            0,
            -4,
        );
        let section = local.fixup.section;
        let local_undef = sym_mod.intern("local_undef").unwrap();
        sym_mod
            .add_symbol(AsmSymbol {
                name: local_undef,
                section: Some(section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let local_common = sym_mod.intern("local_common").unwrap();
        let common_flags = SymbolFlags {
            common: true,
            ..SymbolFlags::default()
        };
        sym_mod
            .add_symbol(AsmSymbol {
                name: local_common,
                section: Some(section),
                offset: 0,
                size: 4,
                kind: SymbolKind::None,
                binding: SymbolBinding::Local,
                flags: common_flags,
            })
            .unwrap();
        assert!(local_symbol_index(&sym_mod).is_empty());

        assert_eq!(
            patch_x86_local(&mut sym_mod, &local, 0),
            LocalFixupAction::Leave
        );
    }

    #[test]
    fn remaining_x86_global_and_plt_relaxation_branches() {
        // x86_global_branch_target skips global undefined symbols; relax_x86_local_branches skips
        // explicit @PLT jumps.
        let (mut undef_mod, _, undef_local) = local_fixup_fixture(
            IsaFamily::X86,
            Some(vec![0xe9, 0, 0, 0, 0]),
            RelocKind::PltRelative,
            0,
            -4,
        );
        let global_undef_name = undef_mod.intern("global_undef").unwrap();
        undef_mod
            .add_symbol(AsmSymbol {
                name: global_undef_name,
                section: Some(undef_local.fixup.section),
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::undefined(),
            })
            .unwrap();
        let mut undef_fixup = undef_local.fixup;
        undef_fixup.target = Expr::Symbol(global_undef_name);
        assert_eq!(
            super::x86_global_branch_target(&undef_mod, global_undef_name, &undef_fixup),
            None
        );

        let mut plt_mod = AsmModule::new(AsmTarget::new(IsaFamily::X86));
        let plt_sec_name = plt_mod.intern(".text").unwrap();
        let plt_sec = plt_mod
            .add_section(AsmSection::new(
                plt_sec_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let plt_mnem = plt_mod.intern("jmp").unwrap();
        let plt_op = plt_mod.intern("foo@PLT").unwrap();
        let mut plt_insn = Instruction::new(0, plt_mnem);
        plt_insn.operands.push(Operand::Opaque(plt_op));
        plt_insn.encoding = Some(InstructionEncoding {
            bytes: vec![0xe9, 0, 0, 0, 0],
            canonical: true,
        });
        let plt_item = plt_mod
            .add_item(
                plt_sec,
                AsmItem::Instruction(plt_insn),
                Span::point(FileId::from_raw(0), 0),
            )
            .unwrap();
        plt_mod
            .add_fixup(Fixup {
                section: plt_sec,
                item: plt_item,
                offset: 1,
                width: 4,
                target: Expr::Symbol(plt_op),
                kind: RelocKind::PltRelative,
                addend: -4,
            })
            .unwrap();
        relax_x86_local_branches(&mut plt_mod).unwrap();
    }

    #[test]
    fn remaining_prepass_and_origin_branches() {
        use stratum_gas_lexer::{Token, TokenKind};

        // Conditional ResourceLimit stops recovery even under keep_going.
        let warn_flood = ".if 1/0\n.endif\n".repeat(101);
        let flood_result = assemble(&warn_flood, target(), &Options::new().with_keep_going());
        assert!(flood_result.has_errors());

        // transformed_origins_with_run_limit with a trailing empty newline segment not in input.
        let origins =
            transformed_origins_with_run_limit("foo", "foo\n\n", 0, 3, Syntax::gnu_default(), 64)
                .ok()
                .unwrap();
        assert_eq!(origins.len, 5);

        // PrepassEnvironment edge branches: environment-defined protected symbols, non-ARM .code,
        // non-label leading integer, malformed string token, boundary <= 1 align, cross-section
        // .org, bare "b" local ref, Dot inside .struct, numeric conditional aliases, empty segment
        // terminator, and SLEB128 sign-extension lengths.
        let syntax = Syntax::gnu_default();
        let mut none = super::IncbinSource::None;
        let mut seeded_cond = stratum_gas_conditionals::Environment::new();
        seeded_cond.define(String::from("seeded"));
        let mut env = super::PrepassEnvironment::from_environment(
            seeded_cond,
            AsmTarget::from_spec(TargetSpec::x86_64()),
        );
        for line in [
            ".equiv seeded, 1\n",
            ".eqv seeded, 2\n",
            ".code 16\n",
            "1 + 2\n",
            ".balign 1\n",
            ".data\n",
            "data_lbl:\n",
            ".text\n",
            ".org data_lbl\n",
            ".sleb128 0, 64, -1, -65, 1000\n",
            ".struct 0\n",
            ".cpu generic\n",
            ".attribute 5, 1\n",
        ] {
            env.update_segment(line, syntax, &mut none);
        }
        let mut rv_env = super::PrepassEnvironment::from_environment(
            stratum_gas_conditionals::Environment::new(),
            AsmTarget::from_spec(TargetSpec::from_triple("riscv64-linux-gnu").unwrap()),
        );
        rv_env.update_segment(".section\n", syntax, &mut none);
        let bad_str = Token::new(TokenKind::String, Span::new(FileId::from_raw(0), 0, 3));
        env.advance_strings(&[bad_str], "abc", false, 1);
        assert_eq!(super::parse_local_backward_ref("b"), None);
        assert!(matches!(
            super::prepare_conditional_segment(".if . - data_lbl\n", &env, syntax),
            super::ConditionalEval::Passthrough
        ));
        for keyword in [".ifne", ".ifeq", ".ifgt", ".ifge", ".iflt", ".ifle"] {
            assert!(super::is_numeric_conditional_keyword(keyword));
        }
        assert_eq!(super::segment_terminator("", syntax), "");
        assert_eq!(super::sleb128_len(0), 1);
        assert_eq!(super::sleb128_len(64), 2);
        assert_eq!(super::sleb128_len(-1), 1);
        assert_eq!(super::sleb128_len(-65), 2);
    }
}

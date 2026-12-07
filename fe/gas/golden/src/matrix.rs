//! Machine-readable GNU `as` (GAS) compatibility matrices for the shared frontend surfaces.
//!
//! Where [`isa`](crate::isa) tracks per-CPU-family Definition-of-Done progress, this module
//! enumerates the *target-independent* GAS surfaces that every family shares: machine-independent
//! pseudo-ops, expression operators, lexer syntax, macro features, conditional assembly, symbol
//! attributes, CFI directives, generic driver options, and native object formats.
//!
//! Each [`CompatFeature`] records a [`CompatSurface`], a stable `name`, an [`AxisState`] support
//! status, and a short `note`. Every feature starts at [`AxisState::NotStarted`]: like the ISA
//! rubric, nothing is *claimed* compatible until a committed golden corpus and 100% coverage
//! *prove* it. The audit and per-phase work flip states to [`AxisState::Partial`] and
//! [`AxisState::Complete`]; tests assert the registry never drifts ahead of proven reality.

use crate::isa::AxisState;

/// A target-independent GAS compatibility surface, aligned with the owning frontend crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompatSurface {
    /// Machine-independent pseudo-ops owned by `stratum_gas_directives`.
    PseudoOp,
    /// Expression operators and precedence owned by `stratum_gas_expr`.
    ExprOperator,
    /// Lexical syntax owned by `stratum_gas_lexer`.
    LexerSyntax,
    /// Macro and repetition features owned by `stratum_gas_macros`.
    MacroFeature,
    /// Conditional-assembly directives owned by `stratum_gas_conditionals`.
    Conditional,
    /// Symbol-defining and symbol-attribute directives owned by `stratum_gas_symbols`.
    SymbolAttribute,
    /// Call-frame-information directives owned by `stratum_gas_cfi`.
    CfiDirective,
    /// Generic (target-independent) `as` command-line options owned by the driver.
    DriverOption,
    /// Native object-container formats owned by `stratum_gas_emit` and the object codecs.
    ObjectFormat,
}

/// Every compatibility surface, in declaration order, for exhaustive iteration.
pub const COMPAT_SURFACES: &[CompatSurface] = &[
    CompatSurface::PseudoOp,
    CompatSurface::ExprOperator,
    CompatSurface::LexerSyntax,
    CompatSurface::MacroFeature,
    CompatSurface::Conditional,
    CompatSurface::SymbolAttribute,
    CompatSurface::CfiDirective,
    CompatSurface::DriverOption,
    CompatSurface::ObjectFormat,
];

/// The number of distinct compatibility surfaces.
pub const COMPAT_SURFACE_COUNT: usize = COMPAT_SURFACES.len();

impl CompatSurface {
    /// Returns a stable, lowercase identifier for the surface.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PseudoOp => "pseudo-op",
            Self::ExprOperator => "expr-operator",
            Self::LexerSyntax => "lexer-syntax",
            Self::MacroFeature => "macro-feature",
            Self::Conditional => "conditional",
            Self::SymbolAttribute => "symbol-attribute",
            Self::CfiDirective => "cfi-directive",
            Self::DriverOption => "driver-option",
            Self::ObjectFormat => "object-format",
        }
    }
}

/// One enumerated GAS compatibility feature and its proven-compatibility status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompatFeature {
    /// The surface this feature belongs to.
    pub surface: CompatSurface,
    /// A stable feature key (the directive, operator, option, or format name).
    pub name: &'static str,
    /// Proven compatibility status; starts at [`AxisState::NotStarted`].
    pub state: AxisState,
    /// A short, human-readable description of the feature.
    pub note: &'static str,
}

const fn feature(surface: CompatSurface, name: &'static str, note: &'static str) -> CompatFeature {
    CompatFeature {
        surface,
        name,
        state: AxisState::NotStarted,
        note,
    }
}

macro_rules! pseudo_op {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::PseudoOp, $name, $note)
    };
}

macro_rules! expr_operator {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::ExprOperator, $name, $note)
    };
}

macro_rules! lexer_syntax {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::LexerSyntax, $name, $note)
    };
}

macro_rules! macro_feature {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::MacroFeature, $name, $note)
    };
}

macro_rules! conditional {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::Conditional, $name, $note)
    };
}

macro_rules! symbol_attribute {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::SymbolAttribute, $name, $note)
    };
}

macro_rules! cfi_directive {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::CfiDirective, $name, $note)
    };
}

macro_rules! driver_option {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::DriverOption, $name, $note)
    };
}

macro_rules! object_format {
    ($name:literal, $note:literal $(,)?) => {
        feature(CompatSurface::ObjectFormat, $name, $note)
    };
}

#[rustfmt::skip]
const GAS_COMPAT_FEATURES_ARRAY: &[CompatFeature] = &[
    // -- Machine-independent pseudo-ops (`stratum_gas_directives`) ----------------------------
    pseudo_op!(".byte", "8-bit integer data"),
    pseudo_op!(".hword", "16-bit integer data (a.k.a. .short)"),
    pseudo_op!(".short", "16-bit integer data"),
    pseudo_op!(".word", "target-word integer data"),
    pseudo_op!(".int", "target-int integer data"),
    pseudo_op!(".long", "32-bit integer data"),
    pseudo_op!(".quad", "64-bit integer data"),
    pseudo_op!(".octa", "128-bit integer data"),
    pseudo_op!(".2byte", "2-byte integer data"),
    pseudo_op!(".4byte", "4-byte integer data"),
    pseudo_op!(".8byte", "8-byte integer data"),
    pseudo_op!(".float", "single-precision float data (a.k.a. .single)"),
    pseudo_op!(".single", "single-precision float data"),
    pseudo_op!(".double", "double-precision float data"),
    pseudo_op!(".ascii", "string data, not NUL-terminated"),
    pseudo_op!(".asciz", "string data, NUL-terminated (a.k.a. .string)"),
    pseudo_op!(".string", "string data, NUL-terminated"),
    pseudo_op!(".string8", "8-bit-unit string data"),
    pseudo_op!(".string16", "16-bit-unit string data"),
    pseudo_op!(".string32", "32-bit-unit string data"),
    pseudo_op!(".string64", "64-bit-unit string data"),
    pseudo_op!(".dc", "generic constant data"),
    pseudo_op!(".dcb", "generic constant block fill"),
    pseudo_op!(".ds", "generic storage reservation"),
    pseudo_op!(".sleb128", "signed little-endian base-128 data"),
    pseudo_op!(".uleb128", "unsigned little-endian base-128 data"),
    pseudo_op!(".fill", "repeat-count sized fill"),
    pseudo_op!(".skip", "reserve bytes with fill (a.k.a. .space)"),
    pseudo_op!(".space", "reserve bytes with fill"),
    pseudo_op!(".zero", "reserve zero bytes"),
    pseudo_op!(".nops", "fill with no-ops"),
    pseudo_op!(".incbin", "include raw binary file contents"),
    pseudo_op!(".align", "align location counter, target-defined units"),
    pseudo_op!(".balign", "byte-granular alignment"),
    pseudo_op!(".balignw", "byte alignment, 2-byte fill pattern"),
    pseudo_op!(".balignl", "byte alignment, 4-byte fill pattern"),
    pseudo_op!(".p2align", "power-of-two alignment"),
    pseudo_op!(".p2alignw", "power-of-two alignment, 2-byte fill"),
    pseudo_op!(".p2alignl", "power-of-two alignment, 4-byte fill"),
    pseudo_op!(".org", "advance location counter to an offset"),
    pseudo_op!(".text", "switch to the .text section"),
    pseudo_op!(".data", "switch to the .data section"),
    pseudo_op!(".bss", "switch to the .bss section"),
    pseudo_op!(".section", "switch to or declare a named section"),
    pseudo_op!(".subsection", "switch to a numbered subsection"),
    pseudo_op!(".pushsection", "push and switch sections"),
    pseudo_op!(".popsection", "pop the section stack"),
    pseudo_op!(".previous", "switch to the previous section"),
    pseudo_op!(".linkonce", "mark a section as link-once"),
    pseudo_op!(".struct", "absolute structure layout counter"),
    pseudo_op!(".offset", "set the absolute layout counter"),
    pseudo_op!(".bundle_align_mode", "set instruction bundle alignment"),
    pseudo_op!(".bundle_lock", "begin a locked instruction bundle"),
    pseudo_op!(".bundle_unlock", "end a locked instruction bundle"),
    pseudo_op!(".reloc", "emit an explicit relocation"),
    pseudo_op!(".file", "set the logical source file name"),
    pseudo_op!(".line", "set the logical source line number"),
    pseudo_op!(".ln", "set the logical source line number"),
    pseudo_op!(".loc", "emit a DWARF line-table row"),
    pseudo_op!(".loc_mark_labels", "mark labels in the DWARF line table"),
    pseudo_op!(".def", "begin a COFF symbol definition"),
    pseudo_op!(".endef", "end a COFF symbol definition"),
    pseudo_op!(".dim", "COFF auxiliary dimension entry"),
    pseudo_op!(".scl", "COFF storage class"),
    pseudo_op!(".tag", "COFF structure tag"),
    pseudo_op!(".val", "COFF symbol value"),
    pseudo_op!(".desc", "set a symbol descriptor word"),
    pseudo_op!(".stabd", "emit a dot stab debug entry"),
    pseudo_op!(".stabn", "emit a numbered stab debug entry"),
    pseudo_op!(".stabs", "emit a string stab debug entry"),
    pseudo_op!(".gnu_attribute", "emit a GNU object attribute"),
    pseudo_op!(".vtable_entry", "record a virtual table entry"),
    pseudo_op!(".vtable_inherit", "record virtual table inheritance"),
    pseudo_op!(".list", "enable assembly listing"),
    pseudo_op!(".nolist", "disable assembly listing"),
    pseudo_op!(".eject", "force a listing page break"),
    pseudo_op!(".psize", "set listing page size"),
    pseudo_op!(".sbttl", "set the listing subtitle"),
    pseudo_op!(".title", "set the listing title"),
    pseudo_op!(".lflags", "ignored listing-flags compatibility no-op"),
    pseudo_op!(".abort", "abort the assembly immediately"),
    pseudo_op!(".end", "stop processing the input"),
    pseudo_op!(".fail", "emit a numbered diagnostic"),
    pseudo_op!(".err", "force an assembly error"),
    pseudo_op!(".error", "emit a custom error message"),
    pseudo_op!(".warning", "emit a custom warning message"),
    pseudo_op!(".print", "print a message to standard output"),
    pseudo_op!(".mri", "toggle MRI compatibility mode"),
    pseudo_op!(".include", "include another source file"),
    pseudo_op!(".func", "begin a function for debug info"),
    pseudo_op!(".endfunc", "end a function for debug info"),
    pseudo_op!(".attach_to_group", "attach a section to a group"),

    // -- Expression operators (`stratum_gas_expr`) --------------------------------------------
    expr_operator!("unary-minus", "arithmetic negation prefix"),
    expr_operator!("unary-complement", "bitwise complement (~) prefix"),
    expr_operator!("unary-logical-not", "logical not (!) prefix"),
    expr_operator!("*", "multiplication"),
    expr_operator!("/", "integer division"),
    expr_operator!("%", "remainder"),
    expr_operator!("<<", "arithmetic shift left"),
    expr_operator!(">>", "arithmetic shift right"),
    expr_operator!("|", "bitwise inclusive or"),
    expr_operator!("&", "bitwise and"),
    expr_operator!("^", "bitwise exclusive or"),
    expr_operator!("!", "bitwise or-not (infix)"),
    expr_operator!("+", "addition"),
    expr_operator!("-", "subtraction"),
    expr_operator!("==", "equality comparison"),
    expr_operator!("<>", "inequality comparison (a.k.a. !=)"),
    expr_operator!("<", "less-than comparison"),
    expr_operator!(">", "greater-than comparison"),
    expr_operator!(">=", "greater-or-equal comparison"),
    expr_operator!("<=", "less-or-equal comparison"),
    expr_operator!("&&", "logical and"),
    expr_operator!("||", "logical or"),

    // -- Lexical syntax (`stratum_gas_lexer`) -------------------------------------------------
    lexer_syntax!("block-comment", "/* ... */ block comments"),
    lexer_syntax!("line-comment", "target line-comment character"),
    lexer_syntax!("hash-line-comment", "# whole-line comments"),
    lexer_syntax!("preprocessor-line", "# <line> \"file\" line markers"),
    lexer_syntax!("statement-separator", "; statement separator"),
    lexer_syntax!("line-continuation", "backslash-newline continuation"),
    lexer_syntax!("symbol-names", "symbol name character set"),
    lexer_syntax!("local-labels", "numeric local labels with f/b suffixes"),
    lexer_syntax!("dollar-local-labels", "$ local-label dialect"),
    lexer_syntax!("integer-bases", "decimal, 0x, 0b, and octal integers"),
    lexer_syntax!("float-constants", "0f/0d/0e floating-point constants"),
    lexer_syntax!("char-constants", "'c single-character constants"),
    lexer_syntax!("string-escapes", "C-style escapes inside strings"),
    lexer_syntax!("current-location", "the . location-counter symbol"),
    lexer_syntax!("app-markers", "#APP / #NO_APP raw-text markers"),

    // -- Macro features (`stratum_gas_macros`) ------------------------------------------------
    macro_feature!(".macro", "define a macro"),
    macro_feature!(".endm", "end a macro definition"),
    macro_feature!(".exitm", "exit a macro early"),
    macro_feature!(".purgem", "undefine a macro"),
    macro_feature!("macro-params", "positional and named parameters"),
    macro_feature!("macro-default-args", "parameter default values"),
    macro_feature!("macro-req-args", ":req required parameters"),
    macro_feature!("macro-vararg", ":vararg trailing parameters"),
    macro_feature!("macro-count", "the \\@ macro invocation counter"),
    macro_feature!(".altmacro", "enable alternate macro syntax"),
    macro_feature!(".noaltmacro", "disable alternate macro syntax"),
    macro_feature!("altmacro-local", "LOCAL alternate-syntax locals"),
    macro_feature!("altmacro-expr", "%expr alternate-syntax evaluation"),
    macro_feature!("altmacro-string", "<...> alternate-syntax string args"),
    macro_feature!(".rept", "repeat a block a fixed number of times"),
    macro_feature!(".irp", "iterate over an argument list"),
    macro_feature!(".irpc", "iterate over the characters of a string"),
    macro_feature!(".endr", "end a repetition block"),

    // -- Conditional assembly (`stratum_gas_conditionals`) ------------------------------------
    conditional!(".if", "conditional on an expression"),
    conditional!(".ifdef", "conditional on a defined symbol"),
    conditional!(".ifndef", "conditional on an undefined symbol"),
    conditional!(".ifb", "conditional on a blank argument"),
    conditional!(".ifnb", "conditional on a non-blank argument"),
    conditional!(".ifc", "conditional on equal strings"),
    conditional!(".ifnc", "conditional on unequal strings"),
    conditional!(".ifeq", "conditional on a zero expression"),
    conditional!(".ifne", "conditional on a non-zero expression"),
    conditional!(".ifeqs", "conditional on equal quoted strings"),
    conditional!(".ifnes", "conditional on unequal quoted strings"),
    conditional!(".ifge", "conditional on >= zero"),
    conditional!(".ifgt", "conditional on > zero"),
    conditional!(".ifle", "conditional on <= zero"),
    conditional!(".iflt", "conditional on < zero"),
    conditional!(".elseif", "alternate conditional branch"),
    conditional!(".else", "fallback conditional branch"),
    conditional!(".endif", "end a conditional block"),

    // -- Symbol attributes (`stratum_gas_symbols`) --------------------------------------------
    symbol_attribute!(".set", "assign a symbol value (a.k.a. =)"),
    symbol_attribute!(".equ", "assign a symbol value"),
    symbol_attribute!(".equiv", "assign a symbol value, error on redefine"),
    symbol_attribute!(".eqv", "assign a lazily-evaluated symbol value"),
    symbol_attribute!(".global", "mark a symbol global (a.k.a. .globl)"),
    symbol_attribute!(".globl", "mark a symbol global"),
    symbol_attribute!(".local", "mark a symbol local"),
    symbol_attribute!(".weak", "mark a symbol weak"),
    symbol_attribute!(".weakref", "define a weak alias symbol"),
    symbol_attribute!(".hidden", "set ELF hidden visibility"),
    symbol_attribute!(".protected", "set ELF protected visibility"),
    symbol_attribute!(".internal", "set ELF internal visibility"),
    symbol_attribute!(".size", "set a symbol size"),
    symbol_attribute!(".type", "set a symbol type"),
    symbol_attribute!(".comm", "declare a common symbol"),
    symbol_attribute!(".lcomm", "declare a local common symbol"),
    symbol_attribute!(".symver", "define a symbol version alias"),
    symbol_attribute!(".ident", "emit a .comment identifier string"),
    symbol_attribute!(".extern", "ignored external-declaration no-op"),

    // -- CFI directives (`stratum_gas_cfi`) ---------------------------------------------------
    cfi_directive!(".cfi_sections", "select CFI output sections"),
    cfi_directive!(".cfi_startproc", "begin a CFI frame"),
    cfi_directive!(".cfi_endproc", "end a CFI frame"),
    cfi_directive!(".cfi_personality", "set the personality routine"),
    cfi_directive!(".cfi_personality_id", "set the personality by id"),
    cfi_directive!(".cfi_fde_data", "supply compact-unwind FDE data"),
    cfi_directive!(".cfi_lsda", "set the language-specific data area"),
    cfi_directive!(".cfi_inline_lsda", "inline the LSDA data"),
    cfi_directive!(".cfi_def_cfa", "define the CFA register and offset"),
    cfi_directive!(".cfi_def_cfa_register", "define the CFA register"),
    cfi_directive!(".cfi_def_cfa_offset", "define the CFA offset"),
    cfi_directive!(".cfi_adjust_cfa_offset", "adjust the CFA offset"),
    cfi_directive!(".cfi_offset", "save a register at a CFA offset"),
    cfi_directive!(".cfi_val_offset", "record a register value offset"),
    cfi_directive!(".cfi_rel_offset", "save a register relative to the CFA"),
    cfi_directive!(".cfi_register", "record a register saved in another"),
    cfi_directive!(".cfi_restore", "restore a register rule"),
    cfi_directive!(".cfi_undefined", "mark a register undefined"),
    cfi_directive!(".cfi_same_value", "mark a register unchanged"),
    cfi_directive!(".cfi_remember_state", "push the CFI state"),
    cfi_directive!(".cfi_restore_state", "pop the CFI state"),
    cfi_directive!(".cfi_return_column", "set the return-address column"),
    cfi_directive!(".cfi_signal_frame", "mark a signal-trampoline frame"),
    cfi_directive!(".cfi_window_save", "record a SPARC register window save"),
    cfi_directive!(".cfi_escape", "emit raw CFI bytes"),
    cfi_directive!(".cfi_val_encoded_addr", "record an encoded address value"),
    cfi_directive!(".cfi_label", "place a label in the CFI tables"),

    // -- Generic driver options (the `as` command line) ---------------------------------------
    driver_option!("-o", "set the output object file name"),
    driver_option!("-I", "add an include search directory"),
    driver_option!("--defsym", "predefine a symbol value"),
    driver_option!("-a", "control assembly listings"),
    driver_option!("-D", "accepted for compatibility, ignored"),
    driver_option!("-f", "skip preprocessing of the input"),
    driver_option!("-g", "generate debugging information"),
    driver_option!("--gstabs", "generate stabs debugging information"),
    driver_option!("--gstabs+", "generate GDB-extended stabs"),
    driver_option!("--gdwarf-2", "generate DWARF v2 debug info"),
    driver_option!("--gdwarf-3", "generate DWARF v3 debug info"),
    driver_option!("--gdwarf-4", "generate DWARF v4 debug info"),
    driver_option!("--gdwarf-5", "generate DWARF v5 debug info"),
    driver_option!("--gdwarf-sections", "emit per-function debug line sections"),
    driver_option!("--gdwarf-cie-version", "select the DWARF CIE version"),
    driver_option!("-J", "do not warn on signed overflow"),
    driver_option!("-K", "warn on altered difference tables"),
    driver_option!("-L", "keep local (L-prefixed) symbols"),
    driver_option!("--listing-lhs-width", "listing output column width"),
    driver_option!("--listing-lhs-width2", "listing continuation width"),
    driver_option!("--listing-rhs-width", "listing source column width"),
    driver_option!("--listing-cont-lines", "listing continuation line count"),
    driver_option!("--no-pad-sections", "do not pad sections to alignment"),
    driver_option!("-R", "fold the data section into text"),
    driver_option!("--statistics", "print assembly resource statistics"),
    driver_option!("-v", "print the assembler version"),
    driver_option!("--version", "print version and exit"),
    driver_option!("--help", "print usage and exit"),
    driver_option!("--target-help", "print target option help and exit"),
    driver_option!("-W", "suppress warnings (a.k.a. --no-warn)"),
    driver_option!("--warn", "enable warnings"),
    driver_option!("--fatal-warnings", "treat warnings as errors"),
    driver_option!("-w", "ignored compatibility no-op"),
    driver_option!("-x", "ignored compatibility no-op"),
    driver_option!("-Z", "produce the object even after errors"),
    driver_option!("--size-check", "select ELF size-check strictness"),
    driver_option!("--elf-stt-common", "emit STT_COMMON common symbols"),
    driver_option!("--sectname-subst", "enable %-substitution in section names"),
    driver_option!("--alternate", "start in alternate-macro mode"),
    driver_option!("--compress-debug-sections", "compress debug sections"),
    driver_option!("--nocompress-debug-sections", "do not compress debug sections"),
    driver_option!("--reduce-memory-overheads", "accepted for compatibility"),
    driver_option!("--MD", "write make-style dependency output"),
    driver_option!("@file", "read further options from a file"),
    driver_option!("-", "read the assembly source from standard input"),

    // -- Native object formats (`stratum_gas_emit` and object codecs) --------------------------
    object_format!("elf32", "32-bit ELF object container"),
    object_format!("elf64", "64-bit ELF object container"),
    object_format!("coff", "COFF object container"),
    object_format!("pe", "PE/COFF object container"),
    object_format!("mach-o", "Mach-O object container"),
    object_format!("a.out", "a.out object container"),
    object_format!("som", "HP SOM object container"),
    object_format!("ecoff", "ECOFF object container"),
    object_format!("xcoff", "XCOFF object container"),
    object_format!("wasm", "WebAssembly object container"),
];

/// Every enumerated GAS compatibility feature across all shared surfaces.
///
/// Pending and unimplemented features are intentionally included so tests can distinguish
/// "tracked but not yet proven" from "forgotten by the registry".
pub const GAS_COMPAT_FEATURES: &[CompatFeature] = GAS_COMPAT_FEATURES_ARRAY;

/// The total number of enumerated compatibility features.
pub const GAS_COMPAT_FEATURE_COUNT: usize = GAS_COMPAT_FEATURES_ARRAY.len();

/// Returns the registry entry for `name` within `surface`, if present.
///
/// Some names (for example `.string`) appear in more than one surface, so the surface must be
/// supplied to disambiguate.
#[must_use]
#[inline(never)]
pub fn compat_feature(surface: CompatSurface, name: &str) -> Option<&'static CompatFeature> {
    GAS_COMPAT_FEATURES
        .iter()
        .find(|entry| entry.surface == surface && entry.name == name)
}

/// Returns the number of features belonging to `surface`.
#[must_use]
#[inline(never)]
pub fn surface_feature_count(surface: CompatSurface) -> usize {
    GAS_COMPAT_FEATURES
        .iter()
        .filter(|entry| entry.surface == surface)
        .count()
}

/// Returns the number of features with `state`, across every surface.
#[must_use]
#[inline(never)]
pub fn feature_state_count(state: AxisState) -> usize {
    GAS_COMPAT_FEATURES
        .iter()
        .filter(|entry| entry.state == state)
        .count()
}

/// Returns the number of features in `surface` with `state`.
#[must_use]
#[inline(never)]
pub fn surface_state_count(surface: CompatSurface, state: AxisState) -> usize {
    GAS_COMPAT_FEATURES
        .iter()
        .filter(|entry| entry.surface == surface && entry.state == state)
        .count()
}

/// Returns `true` when every feature in `surface` is [`AxisState::Complete`].
///
/// An empty surface is not considered complete, mirroring the ISA rubric's "must be proven".
#[must_use]
pub fn surface_is_complete(surface: CompatSurface) -> bool {
    counts_complete(
        surface_state_count(surface, AxisState::Complete),
        surface_feature_count(surface),
    )
}

const fn counts_complete(complete: usize, total: usize) -> bool {
    total != 0 && complete == total
}

/// Returns the number of surfaces whose every feature is [`AxisState::Complete`].
#[must_use]
pub fn fully_compatible_surface_count() -> usize {
    COMPAT_SURFACES
        .iter()
        .filter(|surface| surface_is_complete(**surface))
        .count()
}

#[cfg(test)]
mod tests {
    use super::{
        COMPAT_SURFACE_COUNT, COMPAT_SURFACES, CompatFeature, CompatSurface,
        GAS_COMPAT_FEATURE_COUNT, GAS_COMPAT_FEATURES, compat_feature, counts_complete, feature,
        feature_state_count, fully_compatible_surface_count, surface_feature_count,
        surface_is_complete, surface_state_count,
    };
    use crate::alloc_prelude::*;
    use crate::isa::AxisState;
    use core::hint::black_box;

    #[test]
    fn surface_list_is_complete_and_distinctly_named() {
        assert_eq!(COMPAT_SURFACES.len(), COMPAT_SURFACE_COUNT);
        let mut names: Vec<&str> = COMPAT_SURFACES
            .iter()
            .map(|surface| surface.as_str())
            .collect();
        names.sort_unstable();
        let unique = names.len();
        names.dedup();
        assert_eq!(names.len(), unique);
        // Every surface string is non-empty and lowercase-stable.
        for surface in COMPAT_SURFACES {
            let label = black_box(surface.as_str());
            assert_ne!(label, "");
        }
    }

    #[test]
    fn surface_debug_and_equality_are_usable() {
        for surface in COMPAT_SURFACES {
            let copied = *surface;
            assert_eq!(copied, *surface);
            let debug = format!("{surface:?}");
            assert_ne!(debug, "");
        }
        assert_ne!(CompatSurface::PseudoOp, CompatSurface::ObjectFormat);
    }

    #[test]
    fn every_feature_is_well_formed_and_tracked_under_a_known_surface() {
        assert_eq!(GAS_COMPAT_FEATURES.len(), GAS_COMPAT_FEATURE_COUNT);
        for entry in GAS_COMPAT_FEATURES {
            assert_ne!(entry.name, "");
            assert_ne!(entry.note, "");
            assert!(COMPAT_SURFACES.contains(&entry.surface));
            // A clone equals the original, exercising the derived impls.
            let clone: CompatFeature = *entry;
            assert_eq!(clone, *entry);
        }
    }

    #[test]
    fn surface_counts_partition_the_registry() {
        let summed: usize = COMPAT_SURFACES
            .iter()
            .map(|surface| surface_feature_count(*surface))
            .sum();
        assert_eq!(summed, GAS_COMPAT_FEATURE_COUNT);
    }

    #[test]
    fn registry_starts_with_nothing_proven_compatible() {
        assert_eq!(
            feature_state_count(AxisState::NotStarted),
            GAS_COMPAT_FEATURE_COUNT
        );
        assert_eq!(feature_state_count(AxisState::Partial), 0);
        assert_eq!(feature_state_count(AxisState::Complete), 0);
        assert_eq!(fully_compatible_surface_count(), 0);
        for surface in COMPAT_SURFACES {
            assert!(!surface_is_complete(*surface));
            assert_eq!(
                surface_state_count(*surface, AxisState::NotStarted),
                surface_feature_count(*surface)
            );
            assert_eq!(surface_state_count(*surface, AxisState::Complete), 0);
        }
    }

    #[test]
    fn lookup_finds_known_features_and_disambiguates_by_surface() {
        let directive = compat_feature(CompatSurface::PseudoOp, ".byte").unwrap();
        assert_eq!(directive.surface, CompatSurface::PseudoOp);
        assert_eq!(directive.note, "8-bit integer data");
        assert_eq!(directive.state, AxisState::NotStarted);

        // `.string` is tracked as a pseudo-op, not as a symbol attribute.
        assert!(compat_feature(CompatSurface::PseudoOp, ".string").is_some());
        assert!(compat_feature(CompatSurface::SymbolAttribute, ".string").is_none());

        // A symbol attribute shares no entry with the pseudo-op surface.
        assert!(compat_feature(CompatSurface::SymbolAttribute, ".weak").is_some());
        assert!(compat_feature(CompatSurface::PseudoOp, ".weak").is_none());

        let cfi = compat_feature(CompatSurface::CfiDirective, ".cfi_startproc").unwrap();
        assert_eq!(cfi.surface, CompatSurface::CfiDirective);

        let format = compat_feature(CompatSurface::ObjectFormat, black_box("elf64")).unwrap();
        assert_eq!(format.note, "64-bit ELF object container");

        assert!(compat_feature(CompatSurface::DriverOption, "--no-such-flag").is_none());
    }

    #[test]
    fn each_surface_has_at_least_one_tracked_feature() {
        for surface in COMPAT_SURFACES {
            let label = surface.as_str();
            assert!(
                surface_feature_count(*surface) > 0,
                "surface {label} has no tracked features"
            );
        }
    }

    #[test]
    fn feature_constructor_builds_a_not_started_entry_at_runtime() {
        // The published table builds at compile time; call the constructor at runtime so its
        // body is exercised and proven to default new entries to `NotStarted`.
        let built = feature(CompatSurface::PseudoOp, ".byte", "8-bit integer data");
        assert_eq!(built.state, AxisState::NotStarted);
        assert_eq!(
            built,
            *compat_feature(CompatSurface::PseudoOp, ".byte").unwrap()
        );
    }

    #[test]
    fn empty_surface_counts_are_not_complete() {
        assert!(!counts_complete(0, 0));
        assert!(!counts_complete(1, 3));
        assert!(counts_complete(3, 3));
    }
}

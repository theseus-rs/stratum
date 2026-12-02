//! Target-neutral semantic validation for assembly modules.

use crate::alloc_prelude::*;
use stratum_arena::Symbol;
use stratum_asm::{
    Align, AsmItem, AsmItemId, AsmModule, AsmSectionId, AsmSymbol, AsmSymbolId, BinaryOp, Data,
    DataValue, Directive, Expr, Fixup, Instruction, MemoryOperand, Operand, UnaryOp,
};
use stratum_diagnostics::{Diagnostic, FileId, Label, Span};
use stratum_oir::SymbolBinding;

/// The result of analyzing an assembly module via [`analyze`].
#[derive(Debug)]
pub struct SemaResult {
    /// [`Diagnostic`]s produced during analysis.
    pub diagnostics: Vec<Diagnostic>,
}

impl SemaResult {
    /// Returns `true` if any diagnostics were produced.
    #[must_use]
    pub fn has_errors(&self) -> bool {
        !self.diagnostics.is_empty()
    }
}

/// Analyzes `module` ([`AsmModule`]), reporting target-neutral assembly semantic errors in the
/// returned [`SemaResult`].
///
/// This pass intentionally does not validate per-ISA instruction forms, operand classes, or
/// feature availability; those checks require backend target data and happen during lowering.
///
/// # Examples
///
/// ```
/// use stratum_asm::AsmTarget;
/// use stratum_asm_parser::parse;
/// use stratum_asm_sema::analyze;
/// use stratum_oir::TargetSpec;
///
/// let module = parse(".text\n_start:\nnop\n", AsmTarget::from_spec(TargetSpec::x86_64())).unwrap();
/// let sema = analyze(&module);
/// assert!(!sema.has_errors());
/// ```
#[must_use]
pub fn analyze(module: &AsmModule) -> SemaResult {
    let mut analyzer = Analyzer {
        module,
        diagnostics: Vec::new(),
        known_symbols: Vec::new(),
        label_symbols: Vec::new(),
        defined_names: Vec::new(),
        fallback_span: fallback_span(module),
    };
    analyzer.collect_known_symbols();
    analyzer.walk_sections();
    analyzer.walk_non_label_symbols();
    analyzer.walk_fixups();
    SemaResult {
        diagnostics: analyzer.diagnostics,
    }
}

struct Analyzer<'a> {
    module: &'a AsmModule,
    diagnostics: Vec<Diagnostic>,
    known_symbols: Vec<Symbol>,
    label_symbols: Vec<AsmSymbolId>,
    defined_names: Vec<Symbol>,
    fallback_span: Span,
}

impl Analyzer<'_> {
    fn collect_known_symbols(&mut self) {
        for (_, symbol) in self.module.symbols() {
            if !self.known_symbols.contains(&symbol.name) {
                self.known_symbols.push(symbol.name);
            }
        }
    }

    fn walk_sections(&mut self) {
        for (section_id, section) in self.module.sections() {
            self.check_section_alignment(section_id, section.align);
            for item_id in &section.items {
                let Some(item) = self.find_item(*item_id).cloned() else {
                    self.push_error(
                        self.section_span(section_id),
                        "section contains an unknown item",
                        "unknown item referenced here",
                    );
                    continue;
                };
                let span = self.module.span(*item_id);
                self.walk_item(section_id, &item, span);
            }
        }
    }

    fn walk_item(&mut self, section_id: AsmSectionId, item: &AsmItem, span: Span) {
        match item {
            AsmItem::Label(symbol_id) => self.walk_label(section_id, *symbol_id, span),
            AsmItem::Instruction(instruction) => self.walk_instruction(instruction, span),
            AsmItem::Data(data) => self.walk_data(data, span),
            AsmItem::Align(align) => self.walk_align(align, span),
            AsmItem::Directive(directive) => self.walk_directive(directive, span),
            AsmItem::FileLine(_) | AsmItem::OpaqueBytes(_) => {}
        }
    }

    fn walk_label(&mut self, section_id: AsmSectionId, symbol_id: AsmSymbolId, span: Span) {
        let already_labeled = self.label_symbols.contains(&symbol_id);
        self.label_symbols.push(symbol_id);
        let Some(symbol) = self.find_symbol(symbol_id).cloned() else {
            self.push_error(
                span,
                "label refers to an unknown symbol",
                "unknown symbol here",
            );
            return;
        };

        if let Some(symbol_section) = symbol.section {
            if !self.section_exists(symbol_section) {
                self.push_error(
                    span,
                    "symbol definition refers to an unknown section",
                    "unknown section referenced by this symbol",
                );
            } else if symbol_section != section_id {
                self.push_error(
                    span,
                    "label section does not match its symbol definition",
                    "label is placed in a different section",
                );
            }
        }

        if already_labeled {
            let name = self.symbol_name(symbol.name);
            self.push_error(
                span,
                format!("duplicate symbol definition `{name}`"),
                "redefined here",
            );
            return;
        }

        if symbol.binding == SymbolBinding::Local {
            return;
        }

        match self.defined_names.binary_search(&symbol.name) {
            Ok(_) => {
                let name = self.symbol_name(symbol.name);
                self.push_error(
                    span,
                    format!("duplicate symbol definition `{name}`"),
                    "redefined here",
                );
            }
            Err(position) => self.defined_names.insert(position, symbol.name),
        }
    }

    fn walk_instruction(&mut self, instruction: &Instruction, span: Span) {
        for operand in &instruction.operands {
            self.walk_operand(operand, span);
        }
    }

    fn walk_operand(&mut self, operand: &Operand, span: Span) {
        match operand {
            Operand::Immediate(expr) | Operand::Expression(expr) => self.walk_expr(expr, span),
            Operand::Memory(memory) => self.walk_memory(memory, span),
            Operand::TargetSpecific { fields, .. } => {
                for field in fields {
                    self.walk_operand(field, span);
                }
            }
            Operand::Register(_)
            | Operand::VectorLane(_)
            | Operand::Predicate(_)
            | Operand::Mask(_)
            | Operand::ConditionCode(_)
            | Operand::Opaque(_) => {}
        }
    }

    fn walk_memory(&mut self, memory: &MemoryOperand, span: Span) {
        if let Some(displacement) = &memory.displacement {
            self.walk_expr(displacement, span);
        }
    }

    fn walk_data(&mut self, data: &Data, span: Span) {
        for value in &data.values {
            if let DataValue::Integer { value, .. } = value {
                self.walk_expr(value, span);
                if let Err(error) = eval_const(value) {
                    if error == ConstError::NonConstant {
                        continue;
                    }
                    self.push_error(span, error.message(), "invalid constant expression");
                }
            }
        }
    }

    fn walk_align(&mut self, align: &Align, span: Span) {
        if !valid_alignment(align.bytes) {
            self.push_error(
                span,
                "alignment must be a non-zero power of two",
                "invalid alignment",
            );
        }
    }

    fn walk_directive(&mut self, directive: &Directive, span: Span) {
        for arg in &directive.args {
            self.walk_expr(arg, span);
        }
    }

    fn walk_expr(&mut self, expr: &Expr, span: Span) {
        match expr {
            Expr::Integer(_) | Expr::SectionOffset { .. } => {}
            Expr::Symbol(symbol) => self.check_symbol_reference(*symbol, span),
            Expr::Unary { expr, .. } | Expr::RelocModifier { expr, .. } => {
                self.walk_expr(expr, span);
            }
            Expr::Binary { lhs, rhs, .. } => {
                self.walk_expr(lhs, span);
                self.walk_expr(rhs, span);
            }
        }
    }

    fn walk_non_label_symbols(&mut self) {
        self.label_symbols.sort_unstable();
        let mut definitions = self.defined_names.clone();
        for (symbol_id, symbol) in self.module.symbols() {
            self.check_symbol_section(symbol);
            if self.label_symbols.binary_search(&symbol_id).is_ok() || !is_definition(symbol) {
                continue;
            }
            if symbol.binding == SymbolBinding::Local {
                continue;
            }
            match definitions.binary_search(&symbol.name) {
                Ok(_) => {
                    let name = self.symbol_name(symbol.name);
                    self.push_error(
                        self.fallback_span,
                        format!("duplicate symbol definition `{name}`"),
                        "symbol is redefined here",
                    );
                }
                Err(position) => definitions.insert(position, symbol.name),
            }
        }
    }

    fn walk_fixups(&mut self) {
        for (_, fixup) in self.module.fixups() {
            let span = self.fixup_span(fixup);
            self.check_fixup_ownership(fixup, span);
            self.walk_expr(&fixup.target, span);
        }
    }

    fn check_symbol_reference(&mut self, symbol: Symbol, span: Span) {
        if self.known_symbols.contains(&symbol) {
            return;
        }
        let name = self.symbol_name(symbol);
        self.push_error(
            span,
            format!("undefined symbol reference `{name}`"),
            "referenced here",
        );
    }

    fn check_section_alignment(&mut self, section_id: AsmSectionId, bytes: u64) {
        if !valid_alignment(bytes) {
            self.push_error(
                self.section_span(section_id),
                "section alignment must be a non-zero power of two",
                "invalid section alignment",
            );
        }
    }

    fn check_symbol_section(&mut self, symbol: &AsmSymbol) {
        let Some(section) = symbol.section else {
            return;
        };
        if !self.section_exists(section) {
            let name = self.symbol_name(symbol.name);
            self.push_error(
                self.fallback_span,
                format!("symbol `{name}` refers to an unknown section"),
                "unknown section referenced here",
            );
        }
    }

    fn check_fixup_ownership(&mut self, fixup: &Fixup, span: Span) {
        if self
            .find_section(fixup.section)
            .is_some_and(|section| !section.items.contains(&fixup.item))
        {
            self.push_error(
                span,
                "fixup item is not in its section",
                "inconsistent fixup owner",
            );
        }
    }

    fn find_section(&self, id: AsmSectionId) -> Option<&stratum_asm::AsmSection> {
        self.module.get_section(id)
    }

    fn find_item(&self, id: AsmItemId) -> Option<&AsmItem> {
        self.module.get_item(id)
    }

    fn find_symbol(&self, id: AsmSymbolId) -> Option<&AsmSymbol> {
        self.module.get_symbol(id)
    }

    fn section_exists(&self, id: AsmSectionId) -> bool {
        self.module.get_section(id).is_some()
    }

    fn section_span(&self, section_id: AsmSectionId) -> Span {
        self.find_section(section_id)
            .and_then(|section| {
                section.items.iter().find_map(|item_id| {
                    self.find_item(*item_id).map(|_| self.module.span(*item_id))
                })
            })
            .unwrap_or(self.fallback_span)
    }

    fn fixup_span(&self, fixup: &Fixup) -> Span {
        self.find_item(fixup.item)
            .map_or(self.fallback_span, |_| self.module.span(fixup.item))
    }

    fn symbol_name(&self, symbol: Symbol) -> String {
        match self.module.resolve(symbol) {
            Ok(name) => name.to_string(),
            Err(_) => "<invalid>".to_string(),
        }
    }

    fn push_error(&mut self, span: Span, message: impl Into<String>, label: impl Into<String>) {
        self.diagnostics
            .push(Diagnostic::error(message).with_label(Label::new(span, label)));
    }
}

fn fallback_span(module: &AsmModule) -> Span {
    module.items().next().map_or_else(
        || Span::point(FileId::from_raw(0), 0),
        |(id, _)| module.span(id),
    )
}

fn is_definition(symbol: &AsmSymbol) -> bool {
    !symbol.flags.undefined && !symbol.flags.imported
}

fn valid_alignment(bytes: u64) -> bool {
    bytes != 0 && bytes.is_power_of_two()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConstError {
    NonConstant,
    Overflow,
    DivisionByZero,
}

impl ConstError {
    const fn message(self) -> &'static str {
        match self {
            Self::NonConstant => "expression is not constant",
            Self::Overflow => "integer overflow in constant expression",
            Self::DivisionByZero => "division or remainder by zero in constant expression",
        }
    }
}

fn eval_const(expr: &Expr) -> Result<i128, ConstError> {
    match expr {
        Expr::Integer(value) => Ok(*value),
        Expr::SectionOffset { offset, .. } => Ok(i128::from(*offset)),
        Expr::Symbol(_) | Expr::RelocModifier { .. } => Err(ConstError::NonConstant),
        Expr::Unary { op, expr } => eval_unary(*op, eval_const(expr)?),
        Expr::Binary { op, lhs, rhs } => eval_binary(*op, eval_const(lhs)?, eval_const(rhs)?),
    }
}

fn eval_unary(op: UnaryOp, value: i128) -> Result<i128, ConstError> {
    match op {
        UnaryOp::Neg => value.checked_neg().ok_or(ConstError::Overflow),
        UnaryOp::BitNot => Ok(!value),
        UnaryOp::LogicalNot => Ok(i128::from(value == 0)),
    }
}

fn eval_binary(op: BinaryOp, lhs: i128, rhs: i128) -> Result<i128, ConstError> {
    match op {
        BinaryOp::Add => lhs.checked_add(rhs),
        BinaryOp::Sub => lhs.checked_sub(rhs),
        BinaryOp::Mul => lhs.checked_mul(rhs),
        BinaryOp::Div => {
            if rhs == 0 {
                return Err(ConstError::DivisionByZero);
            }
            lhs.checked_div(rhs)
        }
        BinaryOp::Rem => {
            if rhs == 0 {
                return Err(ConstError::DivisionByZero);
            }
            lhs.checked_rem(rhs)
        }
        BinaryOp::BitAnd => return Ok(lhs & rhs),
        BinaryOp::BitOr => return Ok(lhs | rhs),
        BinaryOp::BitXor => return Ok(lhs ^ rhs),
        BinaryOp::Shl => lhs.checked_shl(shift_count(rhs)?),
        BinaryOp::Shr => lhs.checked_shr(shift_count(rhs)?),
        BinaryOp::Eq => return Ok(if lhs == rhs { -1 } else { 0 }),
        BinaryOp::Ne => return Ok(if lhs == rhs { 0 } else { -1 }),
        BinaryOp::Lt => return Ok(if lhs < rhs { -1 } else { 0 }),
        BinaryOp::Gt => return Ok(if lhs > rhs { -1 } else { 0 }),
        BinaryOp::Le => return Ok(if lhs <= rhs { -1 } else { 0 }),
        BinaryOp::Ge => return Ok(if lhs >= rhs { -1 } else { 0 }),
    }
    .ok_or(ConstError::Overflow)
}

fn shift_count(value: i128) -> Result<u32, ConstError> {
    u32::try_from(value).map_err(|_| ConstError::Overflow)
}

#[cfg(test)]
mod tests {
    use super::{ConstError, eval_const, valid_alignment};
    use stratum_asm::{AsmSectionId, BinaryOp, Expr, UnaryOp};

    #[test]
    fn alignment_predicate_requires_power_of_two() {
        assert!(valid_alignment(1));
        assert!(valid_alignment(16));
        assert!(!valid_alignment(0));
        assert!(!valid_alignment(3));
    }

    #[test]
    fn constant_eval_reports_errors_without_panicking() {
        assert_eq!(eval_const(&Expr::Integer(7)), Ok(7));
        assert_eq!(
            eval_const(&Expr::SectionOffset {
                section: AsmSectionId::from_raw(1),
                offset: 7,
            }),
            Ok(7)
        );
        assert_eq!(
            eval_const(&Expr::unary(UnaryOp::Neg, Expr::Integer(7))),
            Ok(-7)
        );
        assert_eq!(
            eval_const(&Expr::unary(UnaryOp::BitNot, Expr::Integer(0))),
            Ok(!0)
        );
        assert_eq!(
            eval_const(&Expr::unary(UnaryOp::LogicalNot, Expr::Integer(0))),
            Ok(1)
        );
        assert!(eval_const(&Expr::unary(UnaryOp::Neg, Expr::Integer(i128::MIN))).is_err());
        assert_eq!(
            ConstError::NonConstant.message(),
            "expression is not constant"
        );
        assert!(
            eval_const(&Expr::binary(
                BinaryOp::Add,
                Expr::Integer(i128::MAX),
                Expr::Integer(1)
            ))
            .is_err()
        );
        assert!(
            eval_const(&Expr::binary(
                BinaryOp::Sub,
                Expr::Integer(i128::MIN),
                Expr::Integer(1)
            ))
            .is_err()
        );
        assert!(
            eval_const(&Expr::binary(
                BinaryOp::Mul,
                Expr::Integer(i128::MAX),
                Expr::Integer(2)
            ))
            .is_err()
        );
        assert!(
            eval_const(&Expr::binary(
                BinaryOp::Div,
                Expr::Integer(1),
                Expr::Integer(0)
            ))
            .is_err()
        );
        assert!(
            eval_const(&Expr::binary(
                BinaryOp::Rem,
                Expr::Integer(1),
                Expr::Integer(0)
            ))
            .is_err()
        );
        for (op, expected) in [
            (BinaryOp::Sub, 3),
            (BinaryOp::Mul, 10),
            (BinaryOp::Div, 2),
            (BinaryOp::Rem, 1),
            (BinaryOp::BitAnd, 0),
            (BinaryOp::BitOr, 7),
            (BinaryOp::BitXor, 7),
            (BinaryOp::Shl, 20),
            (BinaryOp::Shr, 1),
            (BinaryOp::Eq, 0),
            (BinaryOp::Ne, -1),
            (BinaryOp::Lt, 0),
            (BinaryOp::Gt, -1),
            (BinaryOp::Le, 0),
            (BinaryOp::Ge, -1),
        ] {
            assert_eq!(
                eval_const(&Expr::binary(op, Expr::Integer(5), Expr::Integer(2))),
                Ok(expected)
            );
        }
        assert!(
            eval_const(&Expr::binary(
                BinaryOp::Shl,
                Expr::Integer(1),
                Expr::Integer(-1)
            ))
            .is_err()
        );
    }

    #[test]
    fn constant_eval_comparisons_cover_both_outcomes() {
        for (op, lhs, rhs, expected) in [
            (BinaryOp::Eq, 2, 2, -1),
            (BinaryOp::Eq, 5, 2, 0),
            (BinaryOp::Ne, 2, 2, 0),
            (BinaryOp::Ne, 5, 2, -1),
            (BinaryOp::Lt, 2, 5, -1),
            (BinaryOp::Lt, 5, 2, 0),
            (BinaryOp::Gt, 5, 2, -1),
            (BinaryOp::Gt, 2, 5, 0),
            (BinaryOp::Le, 2, 5, -1),
            (BinaryOp::Le, 5, 2, 0),
            (BinaryOp::Ge, 5, 2, -1),
            (BinaryOp::Ge, 2, 5, 0),
        ] {
            assert_eq!(
                eval_const(&Expr::binary(op, Expr::Integer(lhs), Expr::Integer(rhs))),
                Ok(expected)
            );
        }
    }

    #[test]
    fn analyzes_memory_without_displacement_and_valid_fixup() {
        use stratum_asm::{
            AsmItem, AsmModule, AsmSection, AsmSymbol, Fixup, Instruction, MemoryOperand, Operand,
        };
        use stratum_diagnostics::{FileId, Span};
        use stratum_oir::{
            RelocKind, SectionFlags, SectionKind, SymbolBinding, SymbolFlags, SymbolKind,
            TargetSpec,
        };

        let mut module = AsmModule::from_target_spec(TargetSpec::x86_64());
        let text_name = module.intern(".text").unwrap();
        let section = module
            .add_section(AsmSection::new(
                text_name,
                SectionKind::Text,
                1,
                SectionFlags::code(),
            ))
            .unwrap();
        let span = Span::point(FileId::from_raw(0), 0);
        let mov = module.intern("mov").unwrap();
        let mut insn = Instruction::new(1, mov);
        insn.operands.push(Operand::Memory(MemoryOperand::new()));
        let item = module
            .add_item(section, AsmItem::Instruction(insn), span)
            .unwrap();
        let sym_name = module.intern("target").unwrap();
        let _sym = module
            .add_symbol(AsmSymbol {
                name: sym_name,
                section: None,
                offset: 0,
                size: 0,
                kind: SymbolKind::None,
                binding: SymbolBinding::Global,
                flags: SymbolFlags::none(),
            })
            .unwrap();
        module
            .add_fixup(Fixup {
                section,
                item,
                offset: 0,
                width: 4,
                target: Expr::Symbol(sym_name),
                kind: RelocKind::Relative32,
                addend: 0,
            })
            .unwrap();

        let result = super::analyze(&module);
        assert!(!result.has_errors());
    }
}

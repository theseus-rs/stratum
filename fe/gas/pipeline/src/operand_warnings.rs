//! Recoverable expression warnings in target-specific instruction operands.

use stratum_asm::{AsmTarget, IsaFamily};
use stratum_gas_expr::{Expr, eval_with_warnings};

/// Parses only the operand grammars that consume [`stratum_gas_expr`] trees and reports the
/// recoverable GNU arithmetic operations observed while folding those trees.
pub(crate) fn for_each(
    target: &AsmTarget,
    operands: &str,
    report: &mut dyn FnMut(&'static str) -> bool,
) {
    let mut reporter = Reporter {
        report,
        stopped: false,
    };
    match target.family {
        IsaFamily::X86 => x86(operands, &mut reporter),
        IsaFamily::Arm => arm(operands, &mut reporter),
        IsaFamily::Aarch64 => aarch64(operands, &mut reporter),
        IsaFamily::M68k => m68k(operands, &mut reporter),
        IsaFamily::Mips => mips(operands, &mut reporter),
        IsaFamily::PowerPc => powerpc(operands, &mut reporter),
        IsaFamily::Riscv => riscv(operands, &mut reporter),
        _ => {}
    }
}

struct Reporter<'a> {
    report: &'a mut dyn FnMut(&'static str) -> bool,
    stopped: bool,
}

impl Reporter<'_> {
    fn expression(&mut self, expression: &Expr) {
        if self.stopped {
            return;
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "evaluated value is ignored; only evaluation warnings are reported"
        )]
        let _ = eval_with_warnings(expression, &|_| None, &mut |warning| {
            if !self.stopped && !(self.report)(warning.message()) {
                self.stopped = true;
            }
        });
    }
}

fn x86(operands: &str, reporter: &mut Reporter<'_>) {
    let Ok(operands) = stratum_gas_x86::parse_operands(operands) else {
        return;
    };
    for operand in &operands {
        use stratum_gas_x86::Operand;
        match operand {
            Operand::Immediate(expression) | Operand::Target(expression) => {
                reporter.expression(expression);
            }
            Operand::Memory(memory) => {
                if let Some(expression) = memory.disp() {
                    reporter.expression(expression);
                }
            }
            Operand::Register(_) => {}
        }
        if reporter.stopped {
            break;
        }
    }
}

fn arm(operands: &str, reporter: &mut Reporter<'_>) {
    let Ok(operands) = stratum_gas_arm::parse_operands(operands) else {
        return;
    };
    for operand in &operands {
        use stratum_gas_arm::Operand;
        match operand {
            Operand::Immediate(expression) | Operand::Target(expression) => {
                reporter.expression(expression);
            }
            Operand::Memory(memory) => {
                if let Some(expression) = memory.offset() {
                    reporter.expression(expression);
                }
            }
            Operand::Register(_) | Operand::List(_) => {}
        }
        if reporter.stopped {
            break;
        }
    }
}

fn aarch64(operands: &str, reporter: &mut Reporter<'_>) {
    let Ok(operands) = stratum_gas_aarch64::parse_operands(operands) else {
        return;
    };
    for operand in &operands {
        use stratum_gas_aarch64::Operand;
        match operand {
            Operand::Register { shift, .. } => {
                if let Some(shift) = shift {
                    reporter.expression(shift.amount());
                }
            }
            Operand::Immediate { expr, shift } => {
                reporter.expression(expr);
                if let Some(shift) = shift {
                    reporter.expression(shift.amount());
                }
            }
            Operand::Memory(memory) => {
                if let Some(expression) = memory.offset() {
                    reporter.expression(expression);
                }
            }
        }
        if reporter.stopped {
            break;
        }
    }
}

fn m68k(operands: &str, reporter: &mut Reporter<'_>) {
    let Ok(operands) = stratum_gas_m68k::parse_operands(operands) else {
        return;
    };
    for operand in &operands {
        use stratum_gas_m68k::Operand;
        match operand {
            Operand::Immediate(expression)
            | Operand::Absolute(expression, _)
            | Operand::Target(expression) => reporter.expression(expression),
            Operand::Memory(memory) => {
                if let Some(expression) = memory.displacement() {
                    reporter.expression(expression);
                }
            }
            Operand::Register(_) => {}
        }
        if reporter.stopped {
            break;
        }
    }
}

fn mips(operands: &str, reporter: &mut Reporter<'_>) {
    let Ok(operands) = stratum_gas_mips::parse_operands(operands) else {
        return;
    };
    for operand in &operands {
        use stratum_gas_mips::Operand;
        match operand {
            Operand::Immediate(expression) => reporter.expression(expression),
            Operand::Memory(memory) => {
                if let Some(expression) = memory.offset() {
                    reporter.expression(expression);
                }
            }
            Operand::Register(_) => {}
        }
        if reporter.stopped {
            break;
        }
    }
}

fn powerpc(operands: &str, reporter: &mut Reporter<'_>) {
    let Ok(operands) = stratum_gas_ppc::parse_operands(operands) else {
        return;
    };
    for operand in &operands {
        use stratum_gas_ppc::Operand;
        match operand {
            Operand::Immediate(expression) => reporter.expression(expression),
            Operand::Memory(memory) => {
                if let Some(expression) = memory.offset() {
                    reporter.expression(expression);
                }
            }
            Operand::Register(_) => {}
        }
        if reporter.stopped {
            break;
        }
    }
}

fn riscv(operands: &str, reporter: &mut Reporter<'_>) {
    let Ok(operands) = stratum_gas_riscv::parse_operands(operands) else {
        return;
    };
    for operand in &operands {
        use stratum_gas_riscv::Operand;
        match operand {
            Operand::Immediate(expression) => reporter.expression(expression),
            Operand::Memory(memory) => {
                if let Some(expression) = memory.offset() {
                    reporter.expression(expression);
                }
            }
            Operand::Register(_) => {}
        }
        if reporter.stopped {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Reporter, for_each};
    use crate::alloc_prelude::*;
    use stratum_asm::AsmTarget;
    use stratum_oir::TargetSpec;

    fn warnings(target: TargetSpec, operands: &str) -> Vec<&'static str> {
        let mut warnings = Vec::new();
        for_each(&AsmTarget::from_spec(target), operands, &mut |warning| {
            warnings.push(warning);
            true
        });
        warnings
    }

    #[test]
    fn typed_target_operands_report_exceptional_arithmetic_once() {
        for (target, operands) in [
            (TargetSpec::x86_64(), "$7/0,%eax"),
            (TargetSpec::arm(), "r0, #7/0"),
            (TargetSpec::aarch64(), "x0, #7/0"),
            (TargetSpec::m68k(), "#7/0,%d0"),
            (TargetSpec::mips(), "$t0,$t1,7/0"),
            (TargetSpec::powerpc(), "3,4,7/0"),
            (TargetSpec::riscv64(), "a0,a1,7/0"),
        ] {
            assert_eq!(
                warnings(target, operands),
                ["division by zero"],
                "{target:?}: {operands}"
            );
        }
    }

    #[test]
    fn reporting_stops_at_the_callback_boundary() {
        let mut warnings = Vec::new();
        for_each(
            &AsmTarget::from_spec(TargetSpec::x86_64()),
            "$1/0+2/0+3/0,%eax",
            &mut |warning| {
                warnings.push(warning);
                false
            },
        );
        assert_eq!(warnings, ["division by zero"]);
    }

    #[test]
    fn memory_and_shift_expressions_report_for_every_typed_grammar() {
        for (target, operands) in [
            (TargetSpec::arm(), "r0, [r1, #7/0]"),
            (TargetSpec::aarch64(), "x0, [x1, #7/0]"),
            (TargetSpec::m68k(), "%a0@(7/0),%d0"),
            (TargetSpec::mips(), "$t0,7/0($t1)"),
            (TargetSpec::powerpc(), "3,7/0(4)"),
            (TargetSpec::riscv64(), "a0,7/0(a1)"),
        ] {
            assert_eq!(
                warnings(target, operands),
                ["division by zero"],
                "{target:?}: {operands}"
            );
        }

        assert_eq!(
            warnings(TargetSpec::aarch64(), "x0, x1, x2, lsl #7/0"),
            ["division by zero"]
        );
        assert_eq!(
            warnings(TargetSpec::aarch64(), "x0, x1, #1, lsl #7/0"),
            ["division by zero"]
        );
    }

    #[test]
    fn malformed_and_expression_free_operands_are_warning_free() {
        for (target, malformed, expression_free) in [
            (TargetSpec::x86_64(), "\"", "%eax"),
            (TargetSpec::arm(), "[r1", "r0, {r1, r2}"),
            (TargetSpec::arm(), "[r1", "r0, [r1]"),
            (TargetSpec::aarch64(), "[x1", "x0, x1"),
            (TargetSpec::aarch64(), "[x1", "x0, [x1]"),
            (TargetSpec::m68k(), "%a0@(4", "%d0"),
            (TargetSpec::m68k(), "%a0@(4", "(%a0),%d0"),
            (TargetSpec::mips(), "8($t0", "$t0"),
            (TargetSpec::mips(), "8($t0", "$t0,($t1)"),
            (TargetSpec::powerpc(), "8(1", "3"),
            (TargetSpec::powerpc(), "8(1", "3,(4)"),
            (TargetSpec::riscv64(), "8(a0", "a0"),
            (TargetSpec::riscv64(), "8(a0", "a0,(a1)"),
        ] {
            assert!(warnings(target, malformed).is_empty(), "{malformed}");
            assert!(
                warnings(target, expression_free).is_empty(),
                "{expression_free}"
            );
        }
        assert_eq!(warnings(TargetSpec::alpha(), "7/0"), [] as [&str; 0]);
    }

    #[test]
    fn every_typed_grammar_honours_callback_backpressure() {
        for (target, operands) in [
            (TargetSpec::arm(), "#1/0, #2/0"),
            (TargetSpec::aarch64(), "#1/0, #2/0"),
            (TargetSpec::m68k(), "#1/0,#2/0"),
            (TargetSpec::mips(), "1/0,2/0"),
            (TargetSpec::powerpc(), "1/0,2/0"),
            (TargetSpec::riscv64(), "1/0,2/0"),
        ] {
            let mut reported = Vec::new();
            for_each(&AsmTarget::from_spec(target), operands, &mut |warning| {
                reported.push(warning);
                false
            });
            assert_eq!(reported, ["division by zero"], "{target:?}: {operands}");
        }

        let mut callback = |_| true;
        let mut reporter = Reporter {
            report: &mut callback,
            stopped: true,
        };
        reporter.expression(&stratum_gas_expr::Expr::Integer(1));
        assert!(reporter.stopped);

        assert_eq!(warnings(TargetSpec::m68k(), "7/0:l"), ["division by zero"]);
    }
}

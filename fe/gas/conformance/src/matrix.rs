//! Cartesian operand-form expansion for offline oracle input generation.

use crate::alloc_prelude::*;

/// A mnemonic plus operand alternatives for exhaustive assembly-line generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperandMatrix {
    /// Instruction mnemonic, emitted verbatim at the start of every generated line.
    pub mnemonic: String,
    /// Operand positions, each containing alternatives emitted in declaration order.
    pub operands: Vec<Vec<String>>,
}

impl OperandMatrix {
    /// Creates a matrix for a zero-operand mnemonic.
    #[must_use]
    pub fn new(mnemonic: impl Into<String>) -> Self {
        Self {
            mnemonic: mnemonic.into(),
            operands: Vec::new(),
        }
    }

    /// Creates a matrix from a mnemonic and explicit operand alternatives.
    #[must_use]
    pub fn with_operands(mnemonic: impl Into<String>, operands: Vec<Vec<String>>) -> Self {
        Self {
            mnemonic: mnemonic.into(),
            operands,
        }
    }

    /// Expands the cartesian product into canonical assembly lines.
    #[must_use]
    pub fn assembly_lines(&self) -> Vec<String> {
        if self.operands.is_empty() {
            return vec![self.mnemonic.clone()];
        }

        let mut rows = vec![Vec::<String>::new()];
        for alternatives in &self.operands {
            if alternatives.is_empty() {
                return Vec::new();
            }
            let mut next = Vec::new();
            for prefix in &rows {
                for alternative in alternatives {
                    let mut row = prefix.clone();
                    row.push(alternative.clone());
                    next.push(row);
                }
            }
            rows = next;
        }

        rows.into_iter()
            .map(|operands| render_line(&self.mnemonic, &operands))
            .collect()
    }
}

fn render_line(mnemonic: &str, operands: &[String]) -> String {
    let mut line = String::from(mnemonic);
    let mut first = true;
    for operand in operands {
        if first {
            line.push(' ');
            first = false;
        } else {
            line.push_str(", ");
        }
        line.push_str(operand);
    }
    line
}

#[cfg(test)]
mod tests {
    use super::OperandMatrix;
    use crate::alloc_prelude::*;

    #[test]
    fn zero_operand_matrix_emits_only_the_mnemonic() {
        assert_eq!(OperandMatrix::new("nop").assembly_lines(), vec!["nop"]);
    }

    #[test]
    fn cartesian_expansion_preserves_declaration_order() {
        let matrix = OperandMatrix::with_operands(
            "add",
            vec![
                vec![String::from("%rax"), String::from("%rbx")],
                vec![String::from("%rcx"), String::from("%rdx")],
            ],
        );
        assert_eq!(
            matrix.assembly_lines(),
            vec![
                "add %rax, %rcx",
                "add %rax, %rdx",
                "add %rbx, %rcx",
                "add %rbx, %rdx",
            ]
        );
    }

    #[test]
    fn single_operand_matrix_emits_one_line_per_alternative() {
        let matrix = OperandMatrix::with_operands(
            "push",
            vec![vec![String::from("%rax"), String::from("%rbx")]],
        );
        assert_eq!(matrix.assembly_lines(), vec!["push %rax", "push %rbx"]);
    }

    #[test]
    fn empty_alternatives_emit_no_lines() {
        let matrix =
            OperandMatrix::with_operands("add", vec![vec![String::from("%rax")], Vec::new()]);
        assert_eq!(matrix.assembly_lines(), Vec::<String>::new());
    }
}

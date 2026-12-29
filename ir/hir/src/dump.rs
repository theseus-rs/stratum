//! Deterministic textual rendering of the HIR, for debugging and snapshot tests.

use crate::alloc_prelude::*;
use crate::context::{HirContext, HirNodeId, HirTypeId};
use crate::node::{
    DeclFlags, Designator, EnumVariant, Field, GenericAssociation, HirInit, HirNode, InitEntry,
};
use crate::types::HirType;
use core::fmt::Write as _;
use stratum_utils::HashSet;

enum DumpWork<'a> {
    Node {
        id: HirNodeId,
        depth: usize,
    },
    LeaveNode(HirNodeId),
    Init {
        init: &'a HirInit,
        depth: usize,
    },
    InitEntry {
        entry: &'a InitEntry,
        depth: usize,
    },
    Designator {
        designator: Designator,
        depth: usize,
    },
    LiteralLine {
        depth: usize,
        text: &'static str,
    },
    RecordField {
        field: &'a Field,
        depth: usize,
    },
    FinishBitWidth(usize),
    EnumVariant {
        variant: &'a EnumVariant,
        depth: usize,
    },
    GenericAssoc {
        index: usize,
        assoc: &'a GenericAssociation,
        depth: usize,
    },
}

enum TypeWork {
    Ty(HirTypeId),
    LeaveTy(HirTypeId),
    Str(&'static str),
    ArrayClose(Option<u64>),
}

impl HirContext {
    /// Renders the program rooted at [`root`](HirContext::root) to a stable, indented form.
    ///
    /// Returns `"<empty>\n"` when no root has been set. The output format is deliberately
    /// simple and deterministic so it can be compared against committed snapshot files.
    #[must_use]
    pub fn dump_root(&self) -> String {
        match self.root() {
            Some(root) => self.dump(root),
            None => "<empty>\n".to_string(),
        }
    }

    /// Renders the subtree rooted at `id` to a stable, indented string.
    #[must_use]
    pub fn dump(&self, id: HirNodeId) -> String {
        let mut out = String::new();
        self.dump_node_iterative(id, &mut out);
        out
    }

    fn indent(out: &mut String, depth: usize) {
        for _ in 0..depth {
            out.push_str("  ");
        }
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "iterative worklist handles all HIR nodes, initializers, and cycle guards without call-stack recursion"
    )]
    fn dump_node_iterative(&self, root: HirNodeId, out: &mut String) {
        let mut stack: Vec<DumpWork<'_>> = vec![DumpWork::Node { id: root, depth: 0 }];
        let mut active_nodes: HashSet<HirNodeId> = HashSet::default();
        while let Some(work) = stack.pop() {
            match work {
                DumpWork::LeaveNode(id) => {
                    let _ = active_nodes.remove(&id);
                }
                DumpWork::LiteralLine { depth, text } => {
                    Self::indent(out, depth);
                    out.push_str(text);
                    out.push('\n');
                }
                DumpWork::FinishBitWidth(start_len) => {
                    if let Some(trimmed_len) =
                        out.get(start_len..).map(|s| start_len + s.trim_end().len())
                    {
                        out.truncate(trimmed_len);
                    }
                    out.push('\n');
                }
                DumpWork::RecordField { field, depth } => {
                    Self::indent(out, depth);
                    let fname = field
                        .name
                        .map_or("<unnamed>", |n| self.resolve(n).unwrap_or("<invalid>"));
                    let _ = write!(out, "field {fname}: {}", self.type_to_string(field.ty));
                    if let Some(width) = field.bit_width {
                        out.push_str(" : ");
                        let start_len = out.len();
                        stack.push(DumpWork::FinishBitWidth(start_len));
                        stack.push(DumpWork::Node {
                            id: width,
                            depth: 0,
                        });
                    } else {
                        out.push('\n');
                    }
                }
                DumpWork::EnumVariant { variant, depth } => {
                    Self::indent(out, depth);
                    let _ = writeln!(
                        out,
                        "variant {}",
                        self.resolve(variant.name).unwrap_or("<invalid>")
                    );
                    if let Some(value) = variant.value {
                        stack.push(DumpWork::Node {
                            id: value,
                            depth: depth + 1,
                        });
                    }
                }
                DumpWork::GenericAssoc {
                    index,
                    assoc,
                    depth,
                } => {
                    Self::indent(out, depth);
                    match assoc.ty {
                        Some(ty) => {
                            let _ =
                                writeln!(out, "association {index} {}", self.type_to_string(ty));
                        }
                        None => {
                            let _ = writeln!(out, "association {index} default");
                        }
                    }
                    stack.push(DumpWork::Node {
                        id: assoc.expr,
                        depth: depth + 1,
                    });
                }
                DumpWork::Init { init, depth } => match init {
                    HirInit::Expr(expr) => {
                        stack.push(DumpWork::Node { id: *expr, depth });
                    }
                    HirInit::List(entries) => {
                        Self::indent(out, depth);
                        out.push_str("init-list\n");
                        for entry in entries.iter().rev() {
                            stack.push(DumpWork::InitEntry {
                                entry,
                                depth: depth + 1,
                            });
                        }
                    }
                },
                DumpWork::InitEntry { entry, depth } => {
                    stack.push(DumpWork::Init {
                        init: &entry.value,
                        depth,
                    });
                    for &designator in entry.designators.iter().rev() {
                        stack.push(DumpWork::Designator { designator, depth });
                    }
                }
                DumpWork::Designator { designator, depth } => {
                    Self::indent(out, depth);
                    match designator {
                        Designator::Field(field) => {
                            let _ = writeln!(
                                out,
                                "designator .{}",
                                self.resolve(field).unwrap_or("<invalid>")
                            );
                        }
                        Designator::Index(index) => {
                            out.push_str("designator []\n");
                            stack.push(DumpWork::Node {
                                id: index,
                                depth: depth + 1,
                            });
                        }
                    }
                }
                DumpWork::Node { id, depth } => {
                    if !active_nodes.insert(id) {
                        Self::indent(out, depth);
                        let _ = writeln!(out, "<cycle node #{}>", id.raw());
                        continue;
                    }
                    stack.push(DumpWork::LeaveNode(id));
                    match self.node(id) {
                        HirNode::Module(_)
                        | HirNode::Function { .. }
                        | HirNode::Var { .. }
                        | HirNode::TypeAlias { .. }
                        | HirNode::Record { .. }
                        | HirNode::ForwardRecord { .. }
                        | HirNode::Enumeration { .. }
                        | HirNode::StaticAssert { .. } => {
                            self.dump_item_step(id, depth, out, &mut stack);
                        }
                        HirNode::Block(_)
                        | HirNode::Conditional { .. }
                        | HirNode::While { .. }
                        | HirNode::DoWhile { .. }
                        | HirNode::For { .. }
                        | HirNode::Switch { .. }
                        | HirNode::Case { .. }
                        | HirNode::Default { .. }
                        | HirNode::Label { .. }
                        | HirNode::Goto(_)
                        | HirNode::Break
                        | HirNode::Continue
                        | HirNode::Return(_)
                        | HirNode::ExprStmt(_) => {
                            self.dump_stmt_step(id, depth, out, &mut stack);
                        }
                        _ => self.dump_expr_step(id, depth, out, &mut stack),
                    }
                }
            }
        }
    }

    fn push_children(children: &[HirNodeId], depth: usize, stack: &mut Vec<DumpWork<'_>>) {
        for &child in children.iter().rev() {
            stack.push(DumpWork::Node { id: child, depth });
        }
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_item_step<'a>(
        &'a self,
        id: HirNodeId,
        depth: usize,
        out: &mut String,
        stack: &mut Vec<DumpWork<'a>>,
    ) {
        Self::indent(out, depth);
        match self.node(id) {
            HirNode::Module(items) => {
                out.push_str("module\n");
                Self::push_children(items, depth + 1, stack);
            }
            HirNode::Function { .. } => self.dump_function_step(id, depth, out, stack),
            HirNode::Var {
                name,
                ty,
                flags,
                init,
            } => {
                let _ = writeln!(
                    out,
                    "{}var {}: {}",
                    flags_prefix(*flags),
                    self.resolve(*name).unwrap_or("<invalid>"),
                    self.type_to_string(*ty)
                );
                if let Some(init) = init {
                    stack.push(DumpWork::Init {
                        init,
                        depth: depth + 1,
                    });
                }
            }
            HirNode::TypeAlias { name, ty } => {
                let _ = writeln!(
                    out,
                    "typedef {} = {}",
                    self.resolve(*name).unwrap_or("<invalid>"),
                    self.type_to_string(*ty)
                );
            }
            HirNode::Record { kind, tag, fields } => {
                let tag = tag.map_or("<anonymous>", |t| self.resolve(t).unwrap_or("<invalid>"));
                let _ = writeln!(out, "{} {tag}", kind.spelling());
                for field in fields.iter().rev() {
                    stack.push(DumpWork::RecordField {
                        field,
                        depth: depth + 1,
                    });
                }
            }
            HirNode::ForwardRecord { kind, tag } => {
                let tag = self.resolve(*tag).unwrap_or("<invalid>");
                let _ = writeln!(out, "forward {} {tag}", kind.spelling());
            }
            HirNode::Enumeration { tag, variants } => {
                let tag = tag.map_or("<anonymous>", |t| self.resolve(t).unwrap_or("<invalid>"));
                let _ = writeln!(out, "enum {tag}");
                for variant in variants.iter().rev() {
                    stack.push(DumpWork::EnumVariant {
                        variant,
                        depth: depth + 1,
                    });
                }
            }
            HirNode::StaticAssert { cond, message } => {
                if let Some(msg) = message {
                    let msg = self.resolve(*msg).unwrap_or("<invalid>");
                    let _ = writeln!(out, "static-assert \"{msg}\"");
                } else {
                    out.push_str("static-assert\n");
                }
                stack.push(DumpWork::Node {
                    id: *cond,
                    depth: depth + 1,
                });
            }
            _ => out.push_str("<invalid-item>\n"),
        }
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "renders every HIR statement variant iteratively onto the worklist"
    )]
    fn dump_stmt_step<'a>(
        &'a self,
        id: HirNodeId,
        depth: usize,
        out: &mut String,
        stack: &mut Vec<DumpWork<'a>>,
    ) {
        Self::indent(out, depth);
        match self.node(id) {
            HirNode::Block(stmts) => {
                out.push_str("block\n");
                Self::push_children(stmts, depth + 1, stack);
            }
            HirNode::Conditional {
                cond,
                then_block,
                else_block,
            } => {
                out.push_str("if\n");
                if let Some(else_block) = else_block {
                    stack.push(DumpWork::Node {
                        id: *else_block,
                        depth: depth + 1,
                    });
                    stack.push(DumpWork::LiteralLine {
                        depth,
                        text: "else",
                    });
                }
                stack.push(DumpWork::Node {
                    id: *then_block,
                    depth: depth + 1,
                });
                stack.push(DumpWork::LiteralLine {
                    depth,
                    text: "then",
                });
                stack.push(DumpWork::Node {
                    id: *cond,
                    depth: depth + 1,
                });
            }
            HirNode::While { cond, body } => {
                out.push_str("while\n");
                stack.push(DumpWork::Node {
                    id: *body,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *cond,
                    depth: depth + 1,
                });
            }
            HirNode::DoWhile { body, cond } => {
                out.push_str("do-while\n");
                stack.push(DumpWork::Node {
                    id: *cond,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *body,
                    depth: depth + 1,
                });
            }
            HirNode::For {
                init,
                cond,
                step,
                body,
            } => {
                out.push_str("for\n");
                stack.push(DumpWork::Node {
                    id: *body,
                    depth: depth + 2,
                });
                stack.push(DumpWork::LiteralLine {
                    depth: depth + 1,
                    text: "body",
                });
                if let Some(step) = step {
                    stack.push(DumpWork::Node {
                        id: *step,
                        depth: depth + 2,
                    });
                }
                stack.push(DumpWork::LiteralLine {
                    depth: depth + 1,
                    text: "step",
                });
                if let Some(cond) = cond {
                    stack.push(DumpWork::Node {
                        id: *cond,
                        depth: depth + 2,
                    });
                }
                stack.push(DumpWork::LiteralLine {
                    depth: depth + 1,
                    text: "cond",
                });
                if let Some(init) = init {
                    stack.push(DumpWork::Node {
                        id: *init,
                        depth: depth + 2,
                    });
                }
                stack.push(DumpWork::LiteralLine {
                    depth: depth + 1,
                    text: "init",
                });
            }
            HirNode::Switch { scrutinee, body } => {
                out.push_str("switch\n");
                stack.push(DumpWork::Node {
                    id: *body,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *scrutinee,
                    depth: depth + 1,
                });
            }
            HirNode::Case { value, body } => {
                out.push_str("case\n");
                stack.push(DumpWork::Node {
                    id: *body,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *value,
                    depth: depth + 1,
                });
            }
            HirNode::Default { body } => {
                out.push_str("default\n");
                stack.push(DumpWork::Node {
                    id: *body,
                    depth: depth + 1,
                });
            }
            HirNode::Label { name, body } => {
                let _ = writeln!(out, "label {}", self.resolve(*name).unwrap_or("<invalid>"));
                stack.push(DumpWork::Node {
                    id: *body,
                    depth: depth + 1,
                });
            }
            HirNode::Goto(name) => {
                let _ = writeln!(out, "goto {}", self.resolve(*name).unwrap_or("<invalid>"));
            }
            HirNode::Break => out.push_str("break\n"),
            HirNode::Continue => out.push_str("continue\n"),
            HirNode::Return(value) => {
                out.push_str("return\n");
                if let Some(value) = value {
                    stack.push(DumpWork::Node {
                        id: *value,
                        depth: depth + 1,
                    });
                }
            }
            HirNode::ExprStmt(None) => out.push_str("empty-stmt\n"),
            HirNode::ExprStmt(Some(expr)) => {
                out.push_str("expr-stmt\n");
                stack.push(DumpWork::Node {
                    id: *expr,
                    depth: depth + 1,
                });
            }
            _ => out.push_str("<invalid-stmt>\n"),
        }
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    #[expect(
        clippy::too_many_lines,
        reason = "renders every HIR expression variant in one flat match"
    )]
    fn dump_expr_step<'a>(
        &'a self,
        id: HirNodeId,
        depth: usize,
        out: &mut String,
        stack: &mut Vec<DumpWork<'a>>,
    ) {
        Self::indent(out, depth);
        match self.node(id) {
            HirNode::Assign { op, target, value } => {
                match op {
                    Some(op) => {
                        let _ = writeln!(out, "assign `{}=`", op.symbol());
                    }
                    None => out.push_str("assign\n"),
                }
                stack.push(DumpWork::Node {
                    id: *value,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *target,
                    depth: depth + 1,
                });
            }
            HirNode::Binary { op, lhs, rhs } => {
                let _ = writeln!(out, "binary `{}`", op.symbol());
                stack.push(DumpWork::Node {
                    id: *rhs,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *lhs,
                    depth: depth + 1,
                });
            }
            HirNode::Unary { op, operand } => {
                let _ = writeln!(out, "unary `{}`", op.symbol());
                stack.push(DumpWork::Node {
                    id: *operand,
                    depth: depth + 1,
                });
            }
            HirNode::Postfix { op, operand } => {
                let _ = writeln!(out, "postfix `{}`", op.symbol());
                stack.push(DumpWork::Node {
                    id: *operand,
                    depth: depth + 1,
                });
            }
            HirNode::Ternary {
                cond,
                then_expr,
                else_expr,
            } => {
                out.push_str("ternary\n");
                stack.push(DumpWork::Node {
                    id: *else_expr,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *then_expr,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *cond,
                    depth: depth + 1,
                });
            }
            HirNode::Call { callee, args } => {
                out.push_str("call\n");
                Self::push_children(args, depth + 1, stack);
                stack.push(DumpWork::Node {
                    id: *callee,
                    depth: depth + 1,
                });
            }
            HirNode::Member { base, field, arrow } => {
                let arrow = if *arrow { "->" } else { "." };
                let _ = writeln!(
                    out,
                    "member {arrow}{}",
                    self.resolve(*field).unwrap_or("<invalid>")
                );
                stack.push(DumpWork::Node {
                    id: *base,
                    depth: depth + 1,
                });
            }
            HirNode::Index { base, index } => {
                out.push_str("index\n");
                stack.push(DumpWork::Node {
                    id: *index,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *base,
                    depth: depth + 1,
                });
            }
            HirNode::Cast { ty, operand } => {
                let _ = writeln!(out, "cast {}", self.type_to_string(*ty));
                stack.push(DumpWork::Node {
                    id: *operand,
                    depth: depth + 1,
                });
            }
            HirNode::Comma { lhs, rhs } => {
                out.push_str("comma\n");
                stack.push(DumpWork::Node {
                    id: *rhs,
                    depth: depth + 1,
                });
                stack.push(DumpWork::Node {
                    id: *lhs,
                    depth: depth + 1,
                });
            }
            HirNode::SizeofExpr(operand) => {
                out.push_str("sizeof-expr\n");
                stack.push(DumpWork::Node {
                    id: *operand,
                    depth: depth + 1,
                });
            }
            HirNode::SizeofType(ty) => {
                let _ = writeln!(out, "sizeof-type {}", self.type_to_string(*ty));
            }
            HirNode::AlignofExpr(operand) => {
                out.push_str("alignof-expr\n");
                stack.push(DumpWork::Node {
                    id: *operand,
                    depth: depth + 1,
                });
            }
            HirNode::AlignofType(ty) => {
                let _ = writeln!(out, "alignof-type {}", self.type_to_string(*ty));
            }
            HirNode::GenericSelection {
                controlling,
                associations,
                selected,
            } => {
                match selected {
                    Some(index) => {
                        let _ = writeln!(out, "generic-selection selected {index}");
                    }
                    None => out.push_str("generic-selection\n"),
                }
                for (index, assoc) in associations.iter().enumerate().rev() {
                    stack.push(DumpWork::GenericAssoc {
                        index,
                        assoc,
                        depth: depth + 1,
                    });
                }
                stack.push(DumpWork::Node {
                    id: *controlling,
                    depth: depth + 2,
                });
                stack.push(DumpWork::LiteralLine {
                    depth: depth + 1,
                    text: "controlling",
                });
            }
            HirNode::CompoundLiteral { ty, init } => {
                let _ = writeln!(out, "compound-literal {}", self.type_to_string(*ty));
                stack.push(DumpWork::Init {
                    init,
                    depth: depth + 1,
                });
            }
            HirNode::Name(_)
            | HirNode::IntLiteral(_)
            | HirNode::BoolLiteral(_)
            | HirNode::Nullptr
            | HirNode::FloatLiteral(_)
            | HirNode::StringLiteral(_)
            | HirNode::CharLiteral { .. } => self.dump_leaf_expr(id, out),
            _ => out.push_str("<invalid-expr>\n"),
        }
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_leaf_expr(&self, id: HirNodeId, out: &mut String) {
        match self.node(id) {
            HirNode::Name(symbol) => {
                let _ = writeln!(
                    out,
                    "name `{}`",
                    self.resolve(*symbol).unwrap_or("<invalid>")
                );
            }
            HirNode::IntLiteral(value) => {
                let _ = writeln!(out, "int {value}");
            }
            HirNode::BoolLiteral(value) => {
                let _ = writeln!(out, "bool {value}");
            }
            HirNode::Nullptr => out.push_str("nullptr\n"),
            HirNode::FloatLiteral(symbol) => {
                let _ = writeln!(
                    out,
                    "float {}",
                    self.resolve(*symbol).unwrap_or("<invalid>")
                );
            }
            HirNode::StringLiteral(symbol) => {
                let prefix = self.string_literal_encoding(id).prefix();
                let _ = writeln!(
                    out,
                    "string {prefix}{:?}",
                    self.resolve(*symbol).unwrap_or("<invalid>")
                );
            }
            HirNode::CharLiteral { value, encoding } => {
                let prefix = encoding.prefix();
                let _ = writeln!(out, "char {prefix}{value}");
            }
            _ => out.push_str("<invalid-expr>\n"),
        }
    }

    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    fn dump_function_step<'a>(
        &'a self,
        id: HirNodeId,
        depth: usize,
        out: &mut String,
        stack: &mut Vec<DumpWork<'a>>,
    ) {
        let HirNode::Function {
            name,
            params,
            ret,
            variadic,
            flags,
            body,
        } = self.node(id)
        else {
            return;
        };
        let _ = write!(
            out,
            "{}function {}(",
            flags_prefix(*flags),
            self.resolve(*name).unwrap_or("<invalid>")
        );
        for (index, param) in params.iter().enumerate() {
            if index > 0 {
                out.push_str(", ");
            }
            match param.name {
                Some(pname) => {
                    let _ = write!(
                        out,
                        "{}: {}",
                        self.resolve(pname).unwrap_or("<invalid>"),
                        self.type_to_string(param.ty)
                    );
                }
                None => out.push_str(&self.type_to_string(param.ty)),
            }
        }
        if *variadic {
            if params.is_empty() {
                out.push_str("...");
            } else {
                out.push_str(", ...");
            }
        }
        let _ = writeln!(out, ") -> {}", self.type_to_string(*ret));
        if let Some(body) = body {
            stack.push(DumpWork::Node {
                id: *body,
                depth: depth + 1,
            });
        }
    }

    /// Formats a type to a stable single-line string.
    #[must_use]
    #[expect(
        clippy::let_underscore_must_use,
        reason = "fmt::Write for String is infallible"
    )]
    pub fn type_to_string(&self, id: HirTypeId) -> String {
        let mut out = String::new();
        let mut stack: Vec<TypeWork> = vec![TypeWork::Ty(id)];
        let mut active: HashSet<HirTypeId> = HashSet::default();
        while let Some(work) = stack.pop() {
            match work {
                TypeWork::Str(s) => out.push_str(s),
                TypeWork::ArrayClose(Some(length)) => {
                    let _ = write!(out, "; {length}]");
                }
                TypeWork::ArrayClose(None) => out.push(']'),
                TypeWork::LeaveTy(tid) => {
                    let _ = active.remove(&tid);
                }
                TypeWork::Ty(tid) => {
                    if !active.insert(tid) {
                        let _ = write!(out, "<cycle type #{}>", tid.raw());
                        continue;
                    }
                    stack.push(TypeWork::LeaveTy(tid));
                    match self.ty(tid) {
                        HirType::Void => out.push_str("void"),
                        HirType::Bool => out.push_str("bool"),
                        HirType::Int { signed, width } => {
                            let _ =
                                write!(out, "{}{}", if *signed { "i" } else { "u" }, width.bits());
                        }
                        HirType::Float { bits } => {
                            let _ = write!(out, "f{bits}");
                        }
                        HirType::Pointer(inner) => {
                            out.push('*');
                            stack.push(TypeWork::Ty(*inner));
                        }
                        HirType::Array { element, length } => {
                            out.push('[');
                            stack.push(TypeWork::ArrayClose(*length));
                            stack.push(TypeWork::Ty(*element));
                        }
                        HirType::Function {
                            params,
                            ret,
                            variadic,
                        } => {
                            out.push_str("fn(");
                            stack.push(TypeWork::Ty(*ret));
                            stack.push(TypeWork::Str(") -> "));
                            if *variadic {
                                stack.push(TypeWork::Str(if params.is_empty() {
                                    "..."
                                } else {
                                    ", ..."
                                }));
                            }
                            for (index, &param) in params.iter().enumerate().rev() {
                                stack.push(TypeWork::Ty(param));
                                if index > 0 {
                                    stack.push(TypeWork::Str(", "));
                                }
                            }
                        }
                        HirType::Qualified { inner, qualifiers } => {
                            if qualifiers.is_const {
                                out.push_str("const ");
                            }
                            if qualifiers.is_volatile {
                                out.push_str("volatile ");
                            }
                            if qualifiers.is_restrict {
                                out.push_str("restrict ");
                            }
                            if qualifiers.is_atomic {
                                out.push_str("_Atomic ");
                            }
                            stack.push(TypeWork::Ty(*inner));
                        }
                        HirType::Tag { kind, name } => {
                            let name = name
                                .map_or("<anonymous>", |n| self.resolve(n).unwrap_or("<invalid>"));
                            let _ = write!(out, "{} {name}", kind.spelling());
                        }
                        HirType::Named(symbol) => {
                            out.push_str(self.resolve(*symbol).unwrap_or("<invalid>"));
                        }
                    }
                }
            }
        }
        out
    }
}

/// Renders declaration flags as a trailing-space prefix (e.g. `"static "`).
fn flags_prefix(flags: DeclFlags) -> String {
    let mut prefix = String::new();
    if let Some(storage) = flags.storage {
        prefix.push_str(storage.spelling());
        prefix.push(' ');
    }
    if flags.thread_local && flags.storage != Some(crate::node::StorageClass::ThreadLocal) {
        prefix.push_str("_Thread_local ");
    }
    if flags.constexpr && flags.storage != Some(crate::node::StorageClass::Constexpr) {
        prefix.push_str("constexpr ");
    }
    if flags.inline {
        prefix.push_str("inline ");
    }
    if flags.noreturn {
        prefix.push_str("_Noreturn ");
    }
    prefix
}

#[cfg(test)]
mod tests {
    use crate::alloc_prelude::*;
    use crate::context::HirContext;
    use crate::node::{
        BinaryOp, DeclFlags, Designator, EnumVariant, Field, GenericAssociation, HirInit, HirNode,
        InitEntry, Param, PostfixOp, RecordKind, StorageClass, UnaryOp,
    };
    use crate::types::{HirType, IntWidth, Qualifiers, TagKind};
    use stratum_diagnostics::{SourceMap, Span};

    fn span() -> Span {
        let mut map = SourceMap::new();
        let file = map.add_root("t.c", "int main(void){return 0;}").unwrap();
        Span::new(file, 0, 1)
    }

    #[test]
    fn dumps_binary_operator() {
        let s = span();
        let mut hir = HirContext::new();
        let one = hir.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = hir.alloc(HirNode::IntLiteral(2), s).unwrap();
        let add = hir
            .alloc(
                HirNode::Binary {
                    op: BinaryOp::Add,
                    lhs: one,
                    rhs: two,
                },
                s,
            )
            .unwrap();
        assert_eq!(hir.dump(add), "binary `+`\n  int 1\n  int 2\n");
    }

    #[test]
    fn dumps_function_with_root() {
        let s = span();
        let mut hir = HirContext::new();
        let i32_ty = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let zero = hir.alloc(HirNode::IntLiteral(0), s).unwrap();
        let ret = hir.alloc(HirNode::Return(Some(zero)), s).unwrap();
        let body = hir.alloc(HirNode::Block(vec![ret]), s).unwrap();
        let name = hir.intern("main").unwrap();
        let func = hir
            .alloc(
                HirNode::Function {
                    name,
                    params: Vec::<Param>::new(),
                    ret: i32_ty,
                    variadic: false,
                    flags: DeclFlags::default(),
                    body: Some(body),
                },
                s,
            )
            .unwrap();
        let module = hir.alloc(HirNode::Module(vec![func]), s).unwrap();
        hir.set_root(module);
        let expected = "\
module
  function main() -> i32
    block
      return
        int 0
";
        assert_eq!(hir.dump_root(), expected);
    }

    #[test]
    fn empty_context_dump() {
        let hir = HirContext::new();
        assert_eq!(hir.dump_root(), "<empty>\n");
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "coverage fixture intentionally constructs every HIR node and type shape"
    )]
    fn dumps_all_node_families_and_type_shapes() {
        let s = span();
        let mut hir = HirContext::new();
        let name = hir.intern("name").unwrap();
        let field = hir.intern("field").unwrap();
        let alias = hir.intern("Alias").unwrap();

        let void = hir.alloc_type(HirType::Void).unwrap();
        let bool_ty = hir.alloc_type(HirType::Bool).unwrap();
        let i32_ty = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let u16_ty = hir
            .alloc_type(HirType::Int {
                signed: false,
                width: IntWidth::W16,
            })
            .unwrap();
        let f32_ty = hir.alloc_type(HirType::Float { bits: 32 }).unwrap();
        let ptr_ty = hir.alloc_type(HirType::Pointer(i32_ty)).unwrap();
        let array_ty = hir
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: Some(3),
            })
            .unwrap();
        let unsized_array_ty = hir
            .alloc_type(HirType::Array {
                element: i32_ty,
                length: None,
            })
            .unwrap();
        let fn_ty = hir
            .alloc_type(HirType::Function {
                params: vec![i32_ty, ptr_ty],
                ret: void,
                variadic: true,
            })
            .unwrap();
        let empty_variadic_fn_ty = hir
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: void,
                variadic: true,
            })
            .unwrap();
        let plain_fn_ty = hir
            .alloc_type(HirType::Function {
                params: Vec::new(),
                ret: void,
                variadic: false,
            })
            .unwrap();
        let qualified_ty = hir
            .alloc_type(HirType::Qualified {
                inner: ptr_ty,
                qualifiers: Qualifiers {
                    is_const: true,
                    is_volatile: true,
                    is_restrict: true,
                    is_atomic: true,
                },
            })
            .unwrap();
        let tag_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Struct,
                name: Some(name),
            })
            .unwrap();
        let anon_tag_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Union,
                name: None,
            })
            .unwrap();
        let enum_tag_ty = hir
            .alloc_type(HirType::Tag {
                kind: TagKind::Enum,
                name: Some(name),
            })
            .unwrap();
        let named_ty = hir.alloc_type(HirType::Named(alias)).unwrap();

        assert_eq!(hir.type_to_string(bool_ty), "bool");
        assert_eq!(hir.type_to_string(u16_ty), "u16");
        assert_eq!(hir.type_to_string(f32_ty), "f32");
        assert_eq!(hir.type_to_string(array_ty), "[i32; 3]");
        assert_eq!(hir.type_to_string(unsized_array_ty), "[i32]");
        assert_eq!(hir.type_to_string(fn_ty), "fn(i32, *i32, ...) -> void");
        assert_eq!(hir.type_to_string(empty_variadic_fn_ty), "fn(...) -> void");
        assert_eq!(hir.type_to_string(plain_fn_ty), "fn() -> void");
        assert_eq!(
            hir.type_to_string(qualified_ty),
            "const volatile restrict _Atomic *i32"
        );
        assert_eq!(hir.type_to_string(tag_ty), "struct name");
        assert_eq!(hir.type_to_string(anon_tag_ty), "union <anonymous>");
        assert_eq!(hir.type_to_string(enum_tag_ty), "enum name");
        assert_eq!(hir.type_to_string(named_ty), "Alias");

        let one = hir.alloc(HirNode::IntLiteral(1), s).unwrap();
        let two = hir.alloc(HirNode::IntLiteral(2), s).unwrap();
        let flt = hir.alloc(HirNode::FloatLiteral(name), s).unwrap();
        let string = hir.alloc(HirNode::StringLiteral(name), s).unwrap();
        let ch = hir
            .alloc(
                HirNode::CharLiteral {
                    value: 65,
                    encoding: crate::CharEncoding::Narrow,
                },
                s,
            )
            .unwrap();
        let var_init = HirInit::List(vec![InitEntry {
            designators: vec![Designator::Field(field), Designator::Index(one)],
            value: HirInit::Expr(two),
        }]);

        let var = hir
            .alloc(
                HirNode::Var {
                    name,
                    ty: qualified_ty,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Static),
                        thread_local: false,
                        constexpr: false,
                        inline: true,
                        noreturn: true,
                    },
                    init: Some(var_init.clone()),
                },
                s,
            )
            .unwrap();
        let type_alias = hir
            .alloc(
                HirNode::TypeAlias {
                    name: alias,
                    ty: named_ty,
                },
                s,
            )
            .unwrap();
        let record = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Struct,
                    tag: Some(name),
                    fields: vec![Field {
                        name: Some(field),
                        ty: i32_ty,
                        bit_width: Some(one),
                    }],
                },
                s,
            )
            .unwrap();
        let union = hir
            .alloc(
                HirNode::Record {
                    kind: RecordKind::Union,
                    tag: None,
                    fields: vec![Field {
                        name: None,
                        ty: i32_ty,
                        bit_width: None,
                    }],
                },
                s,
            )
            .unwrap();
        let enumeration = hir
            .alloc(
                HirNode::Enumeration {
                    tag: Some(name),
                    variants: vec![EnumVariant {
                        name,
                        value: Some(two),
                    }],
                },
                s,
            )
            .unwrap();
        let empty = hir.alloc(HirNode::ExprStmt(None), s).unwrap();
        let ret = hir.alloc(HirNode::Return(None), s).unwrap();
        let block = hir.alloc(HirNode::Block(vec![empty, ret]), s).unwrap();
        let cond = hir
            .alloc(
                HirNode::Conditional {
                    cond: one,
                    then_block: block,
                    else_block: Some(block),
                },
                s,
            )
            .unwrap();
        let while_node = hir
            .alloc(
                HirNode::While {
                    cond: one,
                    body: block,
                },
                s,
            )
            .unwrap();
        let do_node = hir
            .alloc(
                HirNode::DoWhile {
                    body: block,
                    cond: one,
                },
                s,
            )
            .unwrap();
        let for_node = hir
            .alloc(
                HirNode::For {
                    init: Some(empty),
                    cond: Some(one),
                    step: Some(two),
                    body: block,
                },
                s,
            )
            .unwrap();
        let case = hir
            .alloc(
                HirNode::Case {
                    value: one,
                    body: empty,
                },
                s,
            )
            .unwrap();
        let default = hir.alloc(HirNode::Default { body: empty }, s).unwrap();
        let label = hir.alloc(HirNode::Label { name, body: empty }, s).unwrap();
        let switch_body = hir
            .alloc(HirNode::Block(vec![case, default, label]), s)
            .unwrap();
        let switch = hir
            .alloc(
                HirNode::Switch {
                    scrutinee: one,
                    body: switch_body,
                },
                s,
            )
            .unwrap();
        let goto = hir.alloc(HirNode::Goto(name), s).unwrap();
        let break_node = hir.alloc(HirNode::Break, s).unwrap();
        let continue_node = hir.alloc(HirNode::Continue, s).unwrap();

        let assign = hir
            .alloc(
                HirNode::Assign {
                    op: Some(BinaryOp::Add),
                    target: one,
                    value: two,
                },
                s,
            )
            .unwrap();
        let plain_assign = hir
            .alloc(
                HirNode::Assign {
                    op: None,
                    target: one,
                    value: two,
                },
                s,
            )
            .unwrap();
        let unary = hir
            .alloc(
                HirNode::Unary {
                    op: UnaryOp::Not,
                    operand: one,
                },
                s,
            )
            .unwrap();
        let postfix = hir
            .alloc(
                HirNode::Postfix {
                    op: PostfixOp::Dec,
                    operand: one,
                },
                s,
            )
            .unwrap();
        let ternary = hir
            .alloc(
                HirNode::Ternary {
                    cond: one,
                    then_expr: two,
                    else_expr: ch,
                },
                s,
            )
            .unwrap();
        let callee = hir.alloc(HirNode::Name(name), s).unwrap();
        let call = hir
            .alloc(
                HirNode::Call {
                    callee,
                    args: vec![one, two],
                },
                s,
            )
            .unwrap();
        let member = hir
            .alloc(
                HirNode::Member {
                    base: one,
                    field,
                    arrow: true,
                },
                s,
            )
            .unwrap();
        let dot_member = hir
            .alloc(
                HirNode::Member {
                    base: one,
                    field,
                    arrow: false,
                },
                s,
            )
            .unwrap();
        let index = hir
            .alloc(
                HirNode::Index {
                    base: one,
                    index: two,
                },
                s,
            )
            .unwrap();
        let cast_node = hir
            .alloc(
                HirNode::Cast {
                    ty: i32_ty,
                    operand: one,
                },
                s,
            )
            .unwrap();
        let comma = hir.alloc(HirNode::Comma { lhs: one, rhs: two }, s).unwrap();
        let sizeof_expr = hir.alloc(HirNode::SizeofExpr(one), s).unwrap();
        let sizeof_type = hir.alloc(HirNode::SizeofType(ptr_ty), s).unwrap();
        let alignof_expr = hir.alloc(HirNode::AlignofExpr(one), s).unwrap();
        let alignof_type = hir.alloc(HirNode::AlignofType(ptr_ty), s).unwrap();
        let generic = hir
            .alloc(
                HirNode::GenericSelection {
                    controlling: one,
                    associations: vec![
                        GenericAssociation {
                            ty: Some(i32_ty),
                            expr: two,
                        },
                        GenericAssociation {
                            ty: None,
                            expr: one,
                        },
                    ],
                    selected: None,
                },
                s,
            )
            .unwrap();
        let compound = hir
            .alloc(
                HirNode::CompoundLiteral {
                    ty: array_ty,
                    init: var_init,
                },
                s,
            )
            .unwrap();
        let bool_lit = hir.alloc(HirNode::BoolLiteral(true), s).unwrap();
        let nullptr = hir.alloc(HirNode::Nullptr, s).unwrap();
        let expr_stmt = hir.alloc(HirNode::ExprStmt(Some(assign)), s).unwrap();
        let func = hir
            .alloc(
                HirNode::Function {
                    name,
                    params: vec![
                        Param {
                            name: Some(name),
                            ty: i32_ty,
                        },
                        Param {
                            name: None,
                            ty: ptr_ty,
                        },
                    ],
                    ret: void,
                    variadic: true,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Extern),
                        thread_local: false,
                        constexpr: false,
                        inline: false,
                        noreturn: false,
                    },
                    body: None,
                },
                s,
            )
            .unwrap();
        let variadic_no_params = hir
            .alloc(
                HirNode::Function {
                    name,
                    params: Vec::new(),
                    ret: void,
                    variadic: true,
                    flags: DeclFlags {
                        storage: Some(StorageClass::Auto),
                        thread_local: false,
                        constexpr: false,
                        inline: false,
                        noreturn: false,
                    },
                    body: None,
                },
                s,
            )
            .unwrap();
        let module = hir
            .alloc(
                HirNode::Module(vec![
                    var,
                    type_alias,
                    record,
                    union,
                    enumeration,
                    func,
                    variadic_no_params,
                    cond,
                    while_node,
                    do_node,
                    for_node,
                    switch,
                    goto,
                    break_node,
                    continue_node,
                    expr_stmt,
                    plain_assign,
                    unary,
                    postfix,
                    ternary,
                    call,
                    member,
                    dot_member,
                    index,
                    cast_node,
                    comma,
                    sizeof_expr,
                    sizeof_type,
                    alignof_expr,
                    alignof_type,
                    generic,
                    compound,
                    bool_lit,
                    nullptr,
                    flt,
                    string,
                ]),
                s,
            )
            .unwrap();

        let dump = hir.dump(module);
        assert!(dump.contains("static inline _Noreturn var name"));
        assert!(dump.contains("extern function name"));
        assert!(dump.contains("auto function name(...)"));
        assert!(dump.contains("member ->field"));
        assert!(dump.contains("member .field"));
        assert!(dump.contains("alignof-expr"));
        assert!(dump.contains("alignof-type *i32"));
        assert!(dump.contains("generic-selection"));
        assert!(dump.contains("association 1 default"));
        assert!(dump.contains("bool true"));
        assert!(dump.contains("nullptr"));
        assert!(dump.contains("compound-literal [i32; 3]"));
    }

    #[test]
    fn invalid_private_dump_entry_points_are_labelled() {
        let s = span();
        let mut hir = HirContext::new();
        let lit = hir.alloc(HirNode::IntLiteral(1), s).unwrap();
        let module = hir.alloc(HirNode::Module(Vec::new()), s).unwrap();
        let mut out = String::new();
        let mut stack = Vec::new();

        hir.dump_item_step(lit, 0, &mut out, &mut stack);
        hir.dump_stmt_step(lit, 0, &mut out, &mut stack);
        hir.dump_expr_step(module, 0, &mut out, &mut stack);
        hir.dump_leaf_expr(module, &mut out);
        hir.dump_function_step(lit, 0, &mut out, &mut stack);

        assert!(out.contains("<invalid-item>"));
        assert!(out.contains("<invalid-stmt>"));
        assert!(out.contains("<invalid-expr>"));
    }

    #[test]
    fn dumps_optional_clauses_selected_generic_and_empty_qualifiers() {
        let s = span();
        let mut hir = HirContext::new();
        let name = hir.intern("x").unwrap();
        let i32_ty = hir
            .alloc_type(HirType::Int {
                signed: true,
                width: IntWidth::W32,
            })
            .unwrap();
        let unqualified_ty = hir
            .alloc_type(HirType::Qualified {
                inner: i32_ty,
                qualifiers: Qualifiers::default(),
            })
            .unwrap();
        assert_eq!(hir.type_to_string(unqualified_ty), "i32");

        let var = hir
            .alloc(
                HirNode::Var {
                    name,
                    ty: unqualified_ty,
                    flags: DeclFlags::default(),
                    init: None,
                },
                s,
            )
            .unwrap();
        assert_eq!(hir.dump(var), "var x: i32\n");

        let enumeration = hir
            .alloc(
                HirNode::Enumeration {
                    tag: None,
                    variants: vec![EnumVariant { name, value: None }],
                },
                s,
            )
            .unwrap();
        assert_eq!(hir.dump(enumeration), "enum <anonymous>\n  variant x\n");

        let one = hir.alloc(HirNode::IntLiteral(1), s).unwrap();
        let empty_block = hir.alloc(HirNode::Block(Vec::new()), s).unwrap();
        let cond = hir
            .alloc(
                HirNode::Conditional {
                    cond: one,
                    then_block: empty_block,
                    else_block: None,
                },
                s,
            )
            .unwrap();
        assert_eq!(hir.dump(cond), "if\n  int 1\nthen\n  block\n");

        let for_node = hir
            .alloc(
                HirNode::For {
                    init: None,
                    cond: None,
                    step: None,
                    body: empty_block,
                },
                s,
            )
            .unwrap();
        assert_eq!(
            hir.dump(for_node),
            "for\n  init\n  cond\n  step\n  body\n    block\n"
        );

        let generic = hir
            .alloc(
                HirNode::GenericSelection {
                    controlling: one,
                    associations: vec![GenericAssociation {
                        ty: Some(i32_ty),
                        expr: one,
                    }],
                    selected: Some(0),
                },
                s,
            )
            .unwrap();
        assert_eq!(
            hir.dump(generic),
            "generic-selection selected 0\n  controlling\n    int 1\n  association 0 i32\n    int 1\n"
        );
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercises 50,000-deep HirInit/HirNode/HirType chains, cycle markers, and shared DAG nodes"
    )]
    fn review_batch8_round4_r11_iterative_dump_and_cycle_guards() {
        use crate::context::{HirNodeId, HirTypeId};

        let s = span();

        // 1. 50,000-deep `HirInit::List` dumps iteratively without stack overflow.
        {
            let mut hir = HirContext::new();
            let i32_ty = hir
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let x_sym = hir.intern("x").unwrap();
            let zero = hir.alloc(HirNode::IntLiteral(0), s).unwrap();
            let mut init = HirInit::Expr(zero);
            for _ in 0..50_000 {
                init = HirInit::List(vec![InitEntry {
                    designators: Vec::new(),
                    value: init,
                }]);
            }
            let var = hir
                .alloc(
                    HirNode::Var {
                        name: x_sym,
                        ty: i32_ty,
                        flags: DeclFlags::default(),
                        init: Some(init),
                    },
                    s,
                )
                .unwrap();
            let root = hir.alloc(HirNode::Module(vec![var]), s).unwrap();
            hir.set_root(root);
            let out = hir.dump_root();
            assert!(out.contains("int 0\n"));
        }

        // 2. 50,000-deep `HirNode::Unary` expression chain dumps iteratively without stack overflow.
        {
            let mut hir = HirContext::new();
            let mut cur = hir.alloc(HirNode::IntLiteral(7), s).unwrap();
            for _ in 0..50_000 {
                cur = hir
                    .alloc(
                        HirNode::Unary {
                            op: UnaryOp::Plus,
                            operand: cur,
                        },
                        s,
                    )
                    .unwrap();
            }
            hir.set_root(cur);
            let out = hir.dump_root();
            assert!(out.starts_with("unary `+`\n"));
            assert!(out.contains("int 7\n"));
        }

        // 3. 50,000-deep `HirType::Pointer` chain formats iteratively without stack overflow.
        {
            let mut hir = HirContext::new();
            let mut ty = hir
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            for _ in 0..50_000 {
                ty = hir.alloc_type(HirType::Pointer(ty)).unwrap();
            }
            let text = hir.type_to_string(ty);
            assert_eq!(text.len(), 50_003);
            assert!(text.ends_with("i32"));
        }

        // 4. Cyclic `HirNode` (self-referencing unary and bit-field width) terminates cleanly with
        // cycle markers, while non-cyclic shared DAG children still render completely.
        {
            let mut hir = HirContext::new();
            let cyc_expr = hir
                .alloc(
                    HirNode::Unary {
                        op: UnaryOp::Neg,
                        operand: HirNodeId::from_raw(0),
                    },
                    s,
                )
                .unwrap();
            assert_eq!(cyc_expr.raw(), 0);
            let out = hir.dump(cyc_expr);
            assert_eq!(out, "unary `-`\n  <cycle node #0>\n");

            let shared_lit = hir.alloc(HirNode::IntLiteral(42), s).unwrap();
            let dag = hir
                .alloc(
                    HirNode::Binary {
                        op: BinaryOp::Add,
                        lhs: shared_lit,
                        rhs: shared_lit,
                    },
                    s,
                )
                .unwrap();
            assert_eq!(hir.dump(dag), "binary `+`\n  int 42\n  int 42\n");
        }

        // 5. Cyclic `HirType` terminates cleanly with cycle marker, while shared DAG types still
        // render completely.
        {
            let mut hir = HirContext::new();
            let cyc_ty = hir
                .alloc_type(HirType::Pointer(HirTypeId::from_raw(0)))
                .unwrap();
            assert_eq!(cyc_ty.raw(), 0);
            assert_eq!(hir.type_to_string(cyc_ty), "*<cycle type #0>");

            let i32_ty = hir
                .alloc_type(HirType::Int {
                    signed: true,
                    width: IntWidth::W32,
                })
                .unwrap();
            let fn_ty = hir
                .alloc_type(HirType::Function {
                    params: vec![i32_ty, i32_ty],
                    ret: i32_ty,
                    variadic: false,
                })
                .unwrap();
            assert_eq!(hir.type_to_string(fn_ty), "fn(i32, i32) -> i32");
        }
    }
}

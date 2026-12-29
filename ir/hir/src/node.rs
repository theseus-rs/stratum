//! HIR node definitions.
//!
//! The HIR is rich enough to represent the currently modeled C core faithfully: control flow
//! keeps its original `while`/`do`/`for`/`switch` shapes, expressions retain casts,
//! `sizeof`, `alignof`, member access, subscripting, the conditional and comma operators,
//! compound assignment, pre/post increment, generic selections, and declarations carry storage
//! classes, qualifiers, aggregates, enumerations, and `typedef`s.

use crate::alloc_prelude::*;
use crate::context::{CharEncoding, HirNodeId, HirTypeId};
use crate::types::Qualifiers;
use stratum_arena::Symbol;

/// A binary operator, normalized across source languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinaryOp {
    /// `a + b`
    Add,
    /// `a - b`
    Sub,
    /// `a * b`
    Mul,
    /// `a / b`
    Div,
    /// `a % b`
    Rem,
    /// `a == b`
    Eq,
    /// `a != b`
    Ne,
    /// `a < b`
    Lt,
    /// `a <= b`
    Le,
    /// `a > b`
    Gt,
    /// `a >= b`
    Ge,
    /// `a && b`
    LogicalAnd,
    /// `a || b`
    LogicalOr,
    /// `a & b`
    BitAnd,
    /// `a | b`
    BitOr,
    /// `a ^ b`
    BitXor,
    /// `a << b`
    Shl,
    /// `a >> b`
    Shr,
}

impl BinaryOp {
    /// Returns a stable textual symbol for the operator, used by the HIR dumper.
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Add => "+",
            Self::Sub => "-",
            Self::Mul => "*",
            Self::Div => "/",
            Self::Rem => "%",
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::LogicalAnd => "&&",
            Self::LogicalOr => "||",
            Self::BitAnd => "&",
            Self::BitOr => "|",
            Self::BitXor => "^",
            Self::Shl => "<<",
            Self::Shr => ">>",
        }
    }
}

/// A prefix unary operator, normalized across source languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnaryOp {
    /// Unary plus `+a` (an identity kept for faithful round-tripping).
    Plus,
    /// Arithmetic negation `-a`.
    Neg,
    /// Logical negation `!a`.
    Not,
    /// Bitwise complement `~a`.
    BitNot,
    /// Address-of `&a`.
    AddressOf,
    /// Pointer dereference `*a`.
    Deref,
    /// Pre-increment `++a`.
    PreInc,
    /// Pre-decrement `--a`.
    PreDec,
}

impl UnaryOp {
    /// Returns a stable textual symbol for the operator, used by the HIR dumper.
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Plus => "+",
            Self::Neg => "-",
            Self::Not => "!",
            Self::BitNot => "~",
            Self::AddressOf => "&",
            Self::Deref => "*",
            Self::PreInc => "++",
            Self::PreDec => "--",
        }
    }
}

/// A postfix `++`/`--` operator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PostfixOp {
    /// Post-increment `a++`.
    Inc,
    /// Post-decrement `a--`.
    Dec,
}

impl PostfixOp {
    /// Returns a stable textual symbol for the operator, used by the HIR dumper.
    #[must_use]
    pub const fn symbol(self) -> &'static str {
        match self {
            Self::Inc => "++",
            Self::Dec => "--",
        }
    }
}

/// A storage-class specifier carried on a declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StorageClass {
    /// `extern`
    Extern,
    /// `static`
    Static,
    /// `auto`
    Auto,
    /// `register`
    Register,
    /// `_Thread_local` / `thread_local`
    ThreadLocal,
    /// `constexpr`
    Constexpr,
}

impl StorageClass {
    /// Returns the C keyword spelling.
    #[must_use]
    pub const fn spelling(self) -> &'static str {
        match self {
            Self::Extern => "extern",
            Self::Static => "static",
            Self::Auto => "auto",
            Self::Register => "register",
            Self::ThreadLocal => "_Thread_local",
            Self::Constexpr => "constexpr",
        }
    }
}

/// Declaration-level flags preserved from the source: storage class, thread-local storage
/// duration, C23 `constexpr`, `inline`, and `_Noreturn`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "C declaration flags are independent specifiers"
)]
pub struct DeclFlags {
    /// The storage-class specifier, if any.
    pub storage: Option<StorageClass>,
    /// Whether `_Thread_local` / `thread_local` was present (may combine with `extern` or `static`).
    pub thread_local: bool,
    /// Whether the C23 `constexpr` specifier was present (may combine with `static`, `auto`, or `register`).
    pub constexpr: bool,
    /// Whether the `inline` function specifier was present.
    pub inline: bool,
    /// Whether the C11 `_Noreturn` function specifier was present.
    pub noreturn: bool,
}

impl DeclFlags {
    /// Returns `true` if no flags are set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.storage.is_none()
            && !self.thread_local
            && !self.constexpr
            && !self.inline
            && !self.noreturn
    }

    /// Returns `true` if this declaration has thread-local storage duration (either via
    /// [`Self::thread_local`] or [`StorageClass::ThreadLocal`]).
    #[must_use]
    pub const fn is_thread_local(self) -> bool {
        self.thread_local || matches!(self.storage, Some(StorageClass::ThreadLocal))
    }

    /// Returns `true` if this declaration has the C23 `constexpr` specifier (either via
    /// [`Self::constexpr`] or [`StorageClass::Constexpr`]).
    #[must_use]
    pub const fn is_constexpr(self) -> bool {
        self.constexpr || matches!(self.storage, Some(StorageClass::Constexpr))
    }
}

/// Whether an aggregate is a `struct` or a `union`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordKind {
    /// `struct`
    Struct,
    /// `union`
    Union,
}

impl RecordKind {
    /// Returns the C keyword spelling.
    #[must_use]
    pub const fn spelling(self) -> &'static str {
        match self {
            Self::Struct => "struct",
            Self::Union => "union",
        }
    }
}

/// A named, typed function parameter. The name is absent for unnamed prototype parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Param {
    /// The parameter name, if given.
    pub name: Option<Symbol>,
    /// The parameter type.
    pub ty: HirTypeId,
}

/// A field (member) of a `struct` or `union`, possibly an unnamed bit-field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// The member name, or `None` for an unnamed (e.g. padding) bit-field.
    pub name: Option<Symbol>,
    /// The member type.
    pub ty: HirTypeId,
    /// The bit-field width expression, if this member is a bit-field.
    pub bit_width: Option<HirNodeId>,
}

/// A single enumeration constant with an optional explicit value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumVariant {
    /// The constant's name.
    pub name: Symbol,
    /// The explicit value expression, if specified.
    pub value: Option<HirNodeId>,
}

/// A C initializer: either a scalar expression or a (possibly designated) braced list.
///
/// initializers form their own small tree rather than living in the expression node space,
/// mirroring the C grammar where an initializer is not an ordinary expression.
#[derive(Debug, Clone, PartialEq)]
pub enum HirInit {
    /// A scalar initializer: a single assignment-expression.
    Expr(HirNodeId),
    /// A braced initializer list, each entry with zero or more designators.
    List(Vec<InitEntry>),
}

impl Drop for HirInit {
    fn drop(&mut self) {
        let mut stack: Vec<InitEntry> = Vec::new();
        if let Self::List(entries) = self {
            stack.extend(core::mem::take(entries));
        }
        while let Some(mut entry) = stack.pop() {
            if let Self::List(entries) = &mut entry.value {
                stack.extend(core::mem::take(entries));
            }
        }
    }
}

/// One entry in a braced initializer list.
#[derive(Debug, Clone, PartialEq)]
pub struct InitEntry {
    /// The designators selecting where this value goes (empty for positional entries).
    pub designators: Vec<Designator>,
    /// The initializer value.
    pub value: HirInit,
}

/// One `_Generic` association.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericAssociation {
    /// The association type, or `None` for `default`.
    pub ty: Option<HirTypeId>,
    /// The expression selected when the association matches.
    pub expr: HirNodeId,
}

/// A C99 designator selecting a sub-object within an aggregate initialiser.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Designator {
    /// `.field`
    Field(Symbol),
    /// `[index]`
    Index(HirNodeId),
}

/// A node in the HIR.
///
/// Items, statements, and expressions share one node space so they can all be addressed by
/// [`HirNodeId`] and stored in a single arena. Unlike a fully normalised IR, control flow
/// keeps its original C shapes (`while`/`do`/`for`/`switch`) so that lowering preserves the
/// source structure exactly.
#[derive(Debug, Clone, PartialEq)]
pub enum HirNode {
    /// A translation unit: an ordered list of top-level items.
    Module(Vec<HirNodeId>),
    /// A function definition or prototype.
    Function {
        /// The function name.
        name: Symbol,
        /// The parameters, in order.
        params: Vec<Param>,
        /// The return type.
        ret: HirTypeId,
        /// Whether the parameter list ends with `, ...`.
        variadic: bool,
        /// Storage class and `inline` flags.
        flags: DeclFlags,
        /// The function body block, if the function is defined (not just declared).
        body: Option<HirNodeId>,
    },
    /// A variable declaration, at module or block scope.
    Var {
        /// The variable name.
        name: Symbol,
        /// The declared type.
        ty: HirTypeId,
        /// Storage class and `inline` flags.
        flags: DeclFlags,
        /// The initialiser, if any.
        init: Option<HirInit>,
    },
    /// A `typedef`: a name introduced as an alias for a type.
    TypeAlias {
        /// The alias name.
        name: Symbol,
        /// The aliased type.
        ty: HirTypeId,
    },
    /// A `struct` or `union` definition.
    Record {
        /// Whether this is a `struct` or a `union`.
        kind: RecordKind,
        /// The tag name, if present.
        tag: Option<Symbol>,
        /// The fields, in order.
        fields: Vec<Field>,
    },
    /// A forward declaration of a `struct` or `union` tag without a body (e.g. `struct S;`),
    /// declaring an incomplete record tag in the current scope per ISO C11 §6.7.2.3p7.
    ForwardRecord {
        /// Whether this is a `struct` or a `union`.
        kind: RecordKind,
        /// The declared tag name.
        tag: Symbol,
    },
    /// An `enum` definition.
    Enumeration {
        /// The tag name, if present.
        tag: Option<Symbol>,
        /// The enumerators, in order.
        variants: Vec<EnumVariant>,
    },
    /// A compile-time static assertion (`_Static_assert` / `static_assert`).
    StaticAssert {
        /// The integer constant condition expression.
        cond: HirNodeId,
        /// Optional diagnostic message string.
        message: Option<Symbol>,
    },
    /// A lexically scoped sequence of statements.
    Block(Vec<HirNodeId>),
    /// A two-way (or one-way) conditional statement.
    Conditional {
        /// The condition expression.
        cond: HirNodeId,
        /// The block taken when the condition is true.
        then_block: HirNodeId,
        /// The block taken otherwise, if present.
        else_block: Option<HirNodeId>,
    },
    /// A `while` loop.
    While {
        /// The controlling condition.
        cond: HirNodeId,
        /// The loop body.
        body: HirNodeId,
    },
    /// A `do`/`while` loop.
    DoWhile {
        /// The loop body.
        body: HirNodeId,
        /// The controlling condition.
        cond: HirNodeId,
    },
    /// A `for` loop. Each clause is optional, mirroring C.
    For {
        /// The initialisation clause (an expression statement, declaration, or block).
        init: Option<HirNodeId>,
        /// The controlling condition.
        cond: Option<HirNodeId>,
        /// The iteration (step) expression.
        step: Option<HirNodeId>,
        /// The loop body.
        body: HirNodeId,
    },
    /// A `switch` statement. The body is a block whose [`Case`](HirNode::Case) and
    /// [`Default`](HirNode::Default) labels mark positions in a fall-through stream.
    Switch {
        /// The controlling expression.
        scrutinee: HirNodeId,
        /// The switch body.
        body: HirNodeId,
    },
    /// A `case` label attached to the following statement.
    Case {
        /// The case constant expression.
        value: HirNodeId,
        /// The labelled statement.
        body: HirNodeId,
    },
    /// A `default` label attached to the following statement.
    Default {
        /// The labelled statement.
        body: HirNodeId,
    },
    /// A labelled statement (the target of a `goto`).
    Label {
        /// The label name.
        name: Symbol,
        /// The labelled statement.
        body: HirNodeId,
    },
    /// A `goto` to a label.
    Goto(Symbol),
    /// Exit the nearest enclosing loop or `switch`.
    Break,
    /// Continue the nearest enclosing loop.
    Continue,
    /// Return from the current function, optionally with a value.
    Return(Option<HirNodeId>),
    /// An expression evaluated for its side effects (or an empty statement when `None`).
    ExprStmt(Option<HirNodeId>),
    /// A simple or compound assignment `target op= value`.
    Assign {
        /// The compound operator, or `None` for a plain `=`.
        op: Option<BinaryOp>,
        /// The assignment target (an lvalue expression).
        target: HirNodeId,
        /// The value to assign.
        value: HirNodeId,
    },
    /// A binary operation.
    Binary {
        /// The operator.
        op: BinaryOp,
        /// The left operand.
        lhs: HirNodeId,
        /// The right operand.
        rhs: HirNodeId,
    },
    /// A prefix unary operation.
    Unary {
        /// The operator.
        op: UnaryOp,
        /// The operand.
        operand: HirNodeId,
    },
    /// A postfix `++`/`--` operation.
    Postfix {
        /// The operator.
        op: PostfixOp,
        /// The operand.
        operand: HirNodeId,
    },
    /// A conditional `cond ? then : else` expression.
    Ternary {
        /// The condition.
        cond: HirNodeId,
        /// The value when the condition holds.
        then_expr: HirNodeId,
        /// The value otherwise.
        else_expr: HirNodeId,
    },
    /// A function call.
    Call {
        /// The callee expression.
        callee: HirNodeId,
        /// The argument expressions, in order.
        args: Vec<HirNodeId>,
    },
    /// A member access `base.field` or `base->field`.
    Member {
        /// The aggregate expression.
        base: HirNodeId,
        /// The member name.
        field: Symbol,
        /// Whether the access used `->` (true) or `.` (false).
        arrow: bool,
    },
    /// An array subscript `base[index]`.
    Index {
        /// The array (or pointer) expression.
        base: HirNodeId,
        /// The index expression.
        index: HirNodeId,
    },
    /// A cast `(ty)operand`.
    Cast {
        /// The target type.
        ty: HirTypeId,
        /// The operand.
        operand: HirNodeId,
    },
    /// A comma expression `lhs, rhs`.
    Comma {
        /// The left operand, evaluated for its side effects.
        lhs: HirNodeId,
        /// The right operand, whose value is the result.
        rhs: HirNodeId,
    },
    /// `sizeof expr`.
    SizeofExpr(HirNodeId),
    /// `sizeof(type)`.
    SizeofType(HirTypeId),
    /// `_Alignof expr` / C23 `alignof expr`.
    AlignofExpr(HirNodeId),
    /// `_Alignof(type)` / C23 `alignof(type)`.
    AlignofType(HirTypeId),
    /// A C11 `_Generic` selection. `selected` stores the matched association index when the
    /// lowering pass could determine it.
    GenericSelection {
        /// The controlling expression.
        controlling: HirNodeId,
        /// Associations in source order.
        associations: Vec<GenericAssociation>,
        /// The matched association index, if known.
        selected: Option<usize>,
    },
    /// A compound literal `(ty){ init }`.
    CompoundLiteral {
        /// The literal's type.
        ty: HirTypeId,
        /// The initialiser.
        init: HirInit,
    },
    /// An unresolved reference to a name. Resolution happens in a later stage.
    Name(Symbol),
    /// An integer literal.
    IntLiteral(i128),
    /// A boolean literal.
    BoolLiteral(bool),
    /// A C23 `nullptr` literal.
    Nullptr,
    /// A floating-point literal, stored as its interned textual form for determinism.
    FloatLiteral(Symbol),
    /// A string literal, interned.
    StringLiteral(Symbol),
    /// A character literal, stored as its decoded code point and encoding prefix.
    CharLiteral {
        /// Decoded character code point.
        value: u32,
        /// Encoding prefix (`Narrow`, `Utf8`, `Wide`, `Utf16`, `Utf32`).
        encoding: CharEncoding,
    },
}

/// A qualified type reference used where a node needs both a type and its qualifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QualifiedType {
    /// The underlying type.
    pub ty: HirTypeId,
    /// The qualifiers applied to it.
    pub qualifiers: Qualifiers,
}

#[cfg(test)]
mod tests {
    use super::{BinaryOp, DeclFlags, PostfixOp, RecordKind, StorageClass, UnaryOp};

    #[test]
    fn operator_symbols_cover_all_variants() {
        assert_eq!(BinaryOp::Add.symbol(), "+");
        assert_eq!(BinaryOp::Sub.symbol(), "-");
        assert_eq!(BinaryOp::Mul.symbol(), "*");
        assert_eq!(BinaryOp::Div.symbol(), "/");
        assert_eq!(BinaryOp::Rem.symbol(), "%");
        assert_eq!(BinaryOp::Eq.symbol(), "==");
        assert_eq!(BinaryOp::Ne.symbol(), "!=");
        assert_eq!(BinaryOp::Lt.symbol(), "<");
        assert_eq!(BinaryOp::Le.symbol(), "<=");
        assert_eq!(BinaryOp::Gt.symbol(), ">");
        assert_eq!(BinaryOp::Ge.symbol(), ">=");
        assert_eq!(BinaryOp::LogicalAnd.symbol(), "&&");
        assert_eq!(BinaryOp::LogicalOr.symbol(), "||");
        assert_eq!(BinaryOp::BitAnd.symbol(), "&");
        assert_eq!(BinaryOp::BitOr.symbol(), "|");
        assert_eq!(BinaryOp::BitXor.symbol(), "^");
        assert_eq!(BinaryOp::Shl.symbol(), "<<");
        assert_eq!(BinaryOp::Shr.symbol(), ">>");

        assert_eq!(UnaryOp::Plus.symbol(), "+");
        assert_eq!(UnaryOp::Neg.symbol(), "-");
        assert_eq!(UnaryOp::Not.symbol(), "!");
        assert_eq!(UnaryOp::BitNot.symbol(), "~");
        assert_eq!(UnaryOp::AddressOf.symbol(), "&");
        assert_eq!(UnaryOp::Deref.symbol(), "*");
        assert_eq!(UnaryOp::PreInc.symbol(), "++");
        assert_eq!(UnaryOp::PreDec.symbol(), "--");

        assert_eq!(PostfixOp::Inc.symbol(), "++");
        assert_eq!(PostfixOp::Dec.symbol(), "--");
    }

    #[test]
    fn flags_and_kind_spellings_are_stable() {
        assert_eq!(StorageClass::Extern.spelling(), "extern");
        assert_eq!(StorageClass::Static.spelling(), "static");
        assert_eq!(StorageClass::Auto.spelling(), "auto");
        assert_eq!(StorageClass::Register.spelling(), "register");
        assert_eq!(StorageClass::ThreadLocal.spelling(), "_Thread_local");
        assert_eq!(StorageClass::Constexpr.spelling(), "constexpr");
        assert_eq!(RecordKind::Struct.spelling(), "struct");
        assert_eq!(RecordKind::Union.spelling(), "union");
        assert!(DeclFlags::default().is_empty());
        assert!(
            !DeclFlags {
                storage: Some(StorageClass::Static),
                thread_local: false,
                constexpr: false,
                inline: false,
                noreturn: false,
            }
            .is_empty()
        );
        assert!(
            !DeclFlags {
                storage: None,
                thread_local: true,
                constexpr: false,
                inline: false,
                noreturn: false,
            }
            .is_empty()
        );
        assert!(
            !DeclFlags {
                storage: None,
                thread_local: false,
                constexpr: true,
                inline: false,
                noreturn: false,
            }
            .is_empty()
        );
        assert!(
            DeclFlags {
                storage: Some(StorageClass::Static),
                thread_local: false,
                constexpr: true,
                inline: false,
                noreturn: false,
            }
            .is_constexpr()
        );
        assert!(
            !DeclFlags {
                storage: None,
                thread_local: false,
                constexpr: false,
                inline: true,
                noreturn: false,
            }
            .is_empty()
        );
        assert!(
            !DeclFlags {
                storage: None,
                thread_local: false,
                constexpr: false,
                inline: false,
                noreturn: true,
            }
            .is_empty()
        );
    }
}

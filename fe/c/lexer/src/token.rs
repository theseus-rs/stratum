//! Token and punctuator definitions shared by the C lexer, preprocessor, and parser.

use stratum_arena::Symbol;
use stratum_diagnostics::Span;

/// A supported ISO C language dialect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Dialect {
    /// ISO C90, commonly called C89.
    C89,
    /// ISO C99.
    C99,
    /// ISO C11.
    C11,
    /// ISO C17/C18.
    C17,
    /// ISO C23.
    C23,
}

impl Dialect {
    /// The default dialect used by convenience APIs.
    pub const DEFAULT: Self = Self::C23;

    /// Returns the canonical command-line spelling.
    #[must_use]
    pub const fn spelling(self) -> &'static str {
        match self {
            Self::C89 => "c89",
            Self::C99 => "c99",
            Self::C11 => "c11",
            Self::C17 => "c17",
            Self::C23 => "c23",
        }
    }

    /// Returns `true` if this dialect includes a feature introduced in `minimum`.
    #[must_use]
    pub const fn supports(self, minimum: Self) -> bool {
        self as u8 >= minimum as u8
    }
}

impl core::str::FromStr for Dialect {
    type Err = ();

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "c89" | "c90" | "iso9899:1990" => Ok(Self::C89),
            "c99" | "iso9899:1999" => Ok(Self::C99),
            "c11" | "iso9899:2011" => Ok(Self::C11),
            "c17" | "c18" | "iso9899:2017" | "iso9899:2018" => Ok(Self::C17),
            "c23" | "c2x" | "iso9899:2024" => Ok(Self::C23),
            _ => Err(()),
        }
    }
}

impl Default for Dialect {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A C punctuator (operator or separator).
///
/// Digraphs (`<:`, `:>`, `<%`, `%>`, `%:`, `%:%:`) are normalized to their canonical
/// punctuator during lexing, so consumers never need to special-case them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Punctuator {
    /// `[`
    LBracket,
    /// `]`
    RBracket,
    /// `(`
    LParen,
    /// `)`
    RParen,
    /// `{`
    LBrace,
    /// `}`
    RBrace,
    /// `.`
    Dot,
    /// `->`
    Arrow,
    /// `++`
    PlusPlus,
    /// `--`
    MinusMinus,
    /// `&`
    Amp,
    /// `*`
    Star,
    /// `+`
    Plus,
    /// `-`
    Minus,
    /// `~`
    Tilde,
    /// `!`
    Bang,
    /// `/`
    Slash,
    /// `%`
    Percent,
    /// `<<`
    Shl,
    /// `>>`
    Shr,
    /// `<`
    Lt,
    /// `>`
    Gt,
    /// `<=`
    Le,
    /// `>=`
    Ge,
    /// `==`
    EqEq,
    /// `!=`
    Ne,
    /// `^`
    Caret,
    /// `|`
    Pipe,
    /// `&&`
    AmpAmp,
    /// `||`
    PipePipe,
    /// `?`
    Question,
    /// `:`
    Colon,
    /// `;`
    Semicolon,
    /// `...`
    Ellipsis,
    /// `=`
    Assign,
    /// `*=`
    StarAssign,
    /// `/=`
    SlashAssign,
    /// `%=`
    PercentAssign,
    /// `+=`
    PlusAssign,
    /// `-=`
    MinusAssign,
    /// `<<=`
    ShlAssign,
    /// `>>=`
    ShrAssign,
    /// `&=`
    AmpAssign,
    /// `^=`
    CaretAssign,
    /// `|=`
    PipeAssign,
    /// `,`
    Comma,
    /// `#`
    Hash,
    /// `##`
    HashHash,
}

impl Punctuator {
    /// Returns the canonical spelling of this punctuator.
    #[must_use]
    pub const fn spelling(self) -> &'static str {
        match self {
            Self::LBracket => "[",
            Self::RBracket => "]",
            Self::LParen => "(",
            Self::RParen => ")",
            Self::LBrace => "{",
            Self::RBrace => "}",
            Self::Dot => ".",
            Self::Arrow => "->",
            Self::PlusPlus => "++",
            Self::MinusMinus => "--",
            Self::Amp => "&",
            Self::Star => "*",
            Self::Plus => "+",
            Self::Minus => "-",
            Self::Tilde => "~",
            Self::Bang => "!",
            Self::Slash => "/",
            Self::Percent => "%",
            Self::Shl => "<<",
            Self::Shr => ">>",
            Self::Lt => "<",
            Self::Gt => ">",
            Self::Le => "<=",
            Self::Ge => ">=",
            Self::EqEq => "==",
            Self::Ne => "!=",
            Self::Caret => "^",
            Self::Pipe => "|",
            Self::AmpAmp => "&&",
            Self::PipePipe => "||",
            Self::Question => "?",
            Self::Colon => ":",
            Self::Semicolon => ";",
            Self::Ellipsis => "...",
            Self::Assign => "=",
            Self::StarAssign => "*=",
            Self::SlashAssign => "/=",
            Self::PercentAssign => "%=",
            Self::PlusAssign => "+=",
            Self::MinusAssign => "-=",
            Self::ShlAssign => "<<=",
            Self::ShrAssign => ">>=",
            Self::AmpAssign => "&=",
            Self::CaretAssign => "^=",
            Self::PipeAssign => "|=",
            Self::Comma => ",",
            Self::Hash => "#",
            Self::HashHash => "##",
        }
    }
}

/// A C keyword, recognized when preprocessing tokens are converted to final tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Keyword {
    /// `auto` storage-class specifier.
    Auto,
    /// `break` jump statement keyword.
    Break,
    /// `case` switch-label keyword.
    Case,
    /// `char` character type specifier.
    Char,
    /// `const` type qualifier.
    Const,
    /// `continue` jump statement keyword.
    Continue,
    /// `default` switch-label keyword.
    Default,
    /// `do` iteration statement keyword.
    Do,
    /// `double` floating-point type specifier.
    Double,
    /// `else` selection statement keyword.
    Else,
    /// `enum` enumeration specifier.
    Enum,
    /// `extern` storage-class specifier.
    Extern,
    /// `float` floating-point type specifier.
    Float,
    /// `for` iteration statement keyword.
    For,
    /// `goto` jump statement keyword.
    Goto,
    /// `if` selection statement keyword.
    If,
    /// `inline` function specifier.
    Inline,
    /// `int` integer type specifier.
    Int,
    /// `long` integer/floating type specifier.
    Long,
    /// `register` storage-class specifier.
    Register,
    /// `restrict` pointer type qualifier (C99).
    Restrict,
    /// `return` jump statement keyword.
    Return,
    /// `short` integer type specifier.
    Short,
    /// `signed` integer type specifier.
    Signed,
    /// `sizeof` operator keyword.
    Sizeof,
    /// `static` storage-class specifier.
    Static,
    /// `struct` aggregate type specifier.
    Struct,
    /// `switch` selection statement keyword.
    Switch,
    /// `typedef` storage-class specifier.
    Typedef,
    /// `union` aggregate type specifier.
    Union,
    /// `unsigned` integer type specifier.
    Unsigned,
    /// `void` type specifier.
    Void,
    /// `volatile` type qualifier.
    Volatile,
    /// `while` iteration statement keyword.
    While,
    /// C99 `_Bool`.
    Bool,
    /// C99 `_Complex`.
    Complex,
    /// C99 `_Imaginary`.
    Imaginary,
    /// C11 `_Alignas`.
    Alignas,
    /// C11 `_Alignof`.
    Alignof,
    /// C11 `_Atomic`.
    Atomic,
    /// C11 `_Generic`.
    Generic,
    /// C11 `_Noreturn`.
    Noreturn,
    /// C11 `_Static_assert`.
    StaticAssert,
    /// C11 `_Thread_local`.
    ThreadLocal,
    /// C23 `_BitInt`.
    BitInt,
    /// C23 `_Decimal32`.
    Decimal32,
    /// C23 `_Decimal64`.
    Decimal64,
    /// C23 `_Decimal128`.
    Decimal128,
    /// C23 `alignas`.
    C23Alignas,
    /// C23 `alignof`.
    C23Alignof,
    /// C23 `bool`.
    C23Bool,
    /// C23 `constexpr`.
    Constexpr,
    /// C23 `false`.
    False,
    /// C23 `nullptr`.
    Nullptr,
    /// C23 `static_assert`.
    C23StaticAssert,
    /// C23 `thread_local`.
    C23ThreadLocal,
    /// C23 `true`.
    True,
    /// C23 `typeof`.
    Typeof,
    /// C23 `typeof_unqual`.
    TypeofUnqual,
}

impl Keyword {
    /// Returns the keyword matching `text`, if any.
    #[must_use]
    pub fn from_identifier(text: &str) -> Option<Self> {
        Self::from_identifier_in(text, Dialect::DEFAULT)
    }

    /// Returns the keyword matching `text` in `dialect`, if any.
    #[must_use]
    pub fn from_identifier_in(text: &str, dialect: Dialect) -> Option<Self> {
        let keyword = match text {
            "auto" => Self::Auto,
            "break" => Self::Break,
            "case" => Self::Case,
            "char" => Self::Char,
            "const" => Self::Const,
            "continue" => Self::Continue,
            "default" => Self::Default,
            "do" => Self::Do,
            "double" => Self::Double,
            "else" => Self::Else,
            "enum" => Self::Enum,
            "extern" => Self::Extern,
            "float" => Self::Float,
            "for" => Self::For,
            "goto" => Self::Goto,
            "if" => Self::If,
            "int" => Self::Int,
            "long" => Self::Long,
            "register" => Self::Register,
            "return" => Self::Return,
            "short" => Self::Short,
            "signed" => Self::Signed,
            "sizeof" => Self::Sizeof,
            "static" => Self::Static,
            "struct" => Self::Struct,
            "switch" => Self::Switch,
            "typedef" => Self::Typedef,
            "union" => Self::Union,
            "unsigned" => Self::Unsigned,
            "void" => Self::Void,
            "volatile" => Self::Volatile,
            "while" => Self::While,
            "inline" if dialect.supports(Dialect::C99) => Self::Inline,
            "restrict" if dialect.supports(Dialect::C99) => Self::Restrict,
            "_Bool" if dialect.supports(Dialect::C99) => Self::Bool,
            "_Complex" if dialect.supports(Dialect::C99) => Self::Complex,
            "_Imaginary" if dialect.supports(Dialect::C99) => Self::Imaginary,
            "_Alignas" if dialect.supports(Dialect::C11) => Self::Alignas,
            "_Alignof" if dialect.supports(Dialect::C11) => Self::Alignof,
            "_Atomic" if dialect.supports(Dialect::C11) => Self::Atomic,
            "_Generic" if dialect.supports(Dialect::C11) => Self::Generic,
            "_Noreturn" if dialect.supports(Dialect::C11) => Self::Noreturn,
            "_Static_assert" if dialect.supports(Dialect::C11) => Self::StaticAssert,
            "_Thread_local" if dialect.supports(Dialect::C11) => Self::ThreadLocal,
            "_BitInt" if dialect.supports(Dialect::C23) => Self::BitInt,
            "_Decimal32" if dialect.supports(Dialect::C23) => Self::Decimal32,
            "_Decimal64" if dialect.supports(Dialect::C23) => Self::Decimal64,
            "_Decimal128" if dialect.supports(Dialect::C23) => Self::Decimal128,
            "alignas" if dialect.supports(Dialect::C23) => Self::C23Alignas,
            "alignof" if dialect.supports(Dialect::C23) => Self::C23Alignof,
            "bool" if dialect.supports(Dialect::C23) => Self::C23Bool,
            "constexpr" if dialect.supports(Dialect::C23) => Self::Constexpr,
            "false" if dialect.supports(Dialect::C23) => Self::False,
            "nullptr" if dialect.supports(Dialect::C23) => Self::Nullptr,
            "static_assert" if dialect.supports(Dialect::C23) => Self::C23StaticAssert,
            "thread_local" if dialect.supports(Dialect::C23) => Self::C23ThreadLocal,
            "true" if dialect.supports(Dialect::C23) => Self::True,
            "typeof" if dialect.supports(Dialect::C23) => Self::Typeof,
            "typeof_unqual" if dialect.supports(Dialect::C23) => Self::TypeofUnqual,
            _ => return None,
        };
        Some(keyword)
    }

    /// Returns the canonical spelling of this keyword.
    #[must_use]
    pub const fn spelling(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Break => "break",
            Self::Case => "case",
            Self::Char => "char",
            Self::Const => "const",
            Self::Continue => "continue",
            Self::Default => "default",
            Self::Do => "do",
            Self::Double => "double",
            Self::Else => "else",
            Self::Enum => "enum",
            Self::Extern => "extern",
            Self::Float => "float",
            Self::For => "for",
            Self::Goto => "goto",
            Self::If => "if",
            Self::Inline => "inline",
            Self::Int => "int",
            Self::Long => "long",
            Self::Register => "register",
            Self::Restrict => "restrict",
            Self::Return => "return",
            Self::Short => "short",
            Self::Signed => "signed",
            Self::Sizeof => "sizeof",
            Self::Static => "static",
            Self::Struct => "struct",
            Self::Switch => "switch",
            Self::Typedef => "typedef",
            Self::Union => "union",
            Self::Unsigned => "unsigned",
            Self::Void => "void",
            Self::Volatile => "volatile",
            Self::While => "while",
            Self::Bool => "_Bool",
            Self::Complex => "_Complex",
            Self::Imaginary => "_Imaginary",
            Self::Alignas => "_Alignas",
            Self::Alignof => "_Alignof",
            Self::Atomic => "_Atomic",
            Self::Generic => "_Generic",
            Self::Noreturn => "_Noreturn",
            Self::StaticAssert => "_Static_assert",
            Self::ThreadLocal => "_Thread_local",
            Self::BitInt => "_BitInt",
            Self::Decimal32 => "_Decimal32",
            Self::Decimal64 => "_Decimal64",
            Self::Decimal128 => "_Decimal128",
            Self::C23Alignas => "alignas",
            Self::C23Alignof => "alignof",
            Self::C23Bool => "bool",
            Self::Constexpr => "constexpr",
            Self::False => "false",
            Self::Nullptr => "nullptr",
            Self::C23StaticAssert => "static_assert",
            Self::C23ThreadLocal => "thread_local",
            Self::True => "true",
            Self::Typeof => "typeof",
            Self::TypeofUnqual => "typeof_unqual",
        }
    }
}

/// The kind of a preprocessing token.
///
/// Preprocessing tokens are the output of [phase 3][crate] of translation: the source has
/// been split into the coarse categories the preprocessor operates on, but keywords are not
/// yet distinguished from identifiers and numbers are not yet parsed into values. That
/// refinement happens later, during token finalisation in the parser.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PpTokenKind {
    /// An identifier (or, before finalisation, a keyword).
    Identifier(Symbol),
    /// A preprocessing number: its raw spelling is interned for later parsing.
    Number(Symbol),
    /// A character constant, stored as its raw spelling including quotes and any prefix.
    CharConst(Symbol),
    /// A string literal, stored as its raw spelling including quotes and any prefix.
    StringLit(Symbol),
    /// A punctuator.
    Punct(Punctuator),
    /// A newline. Retained because the preprocessor is line-oriented.
    Newline,
    /// Any single character that does not form a valid preprocessing token.
    Other(char),
}

/// A single preprocessing token with its source span and whitespace context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PpToken {
    /// What kind of token this is.
    pub kind: PpTokenKind,
    /// The source location of the token.
    pub span: Span,
    /// Whether whitespace (or a comment) immediately preceded this token.
    pub leading_whitespace: bool,
    /// Whether this token is the first token on its logical source line.
    pub at_bol: bool,
}

/// Encoding prefix carried by a C character constant token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum CharEncoding {
    /// Ordinary narrow character constant (`'a'`).
    #[default]
    Narrow,
    /// UTF-8 character constant (`u8'a'`).
    Utf8,
    /// Wide character constant (`L'a'`).
    Wide,
    /// UTF-16 character constant (`u'a'`).
    Utf16,
    /// UTF-32 character constant (`U'a'`).
    Utf32,
}

impl CharEncoding {
    /// Returns the source-language prefix spelling (empty for [`Self::Narrow`]).
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Narrow => "",
            Self::Utf8 => "u8",
            Self::Wide => "L",
            Self::Utf16 => "u",
            Self::Utf32 => "U",
        }
    }
}

/// Encoding prefix carried by a C string literal token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StringEncoding {
    /// Ordinary narrow string literal (`"..."`).
    Narrow,
    /// UTF-8 string literal (`u8"..."`).
    Utf8,
    /// Wide string literal (`L"..."`).
    Wide,
    /// UTF-16 string literal (`u"..."`).
    Utf16,
    /// UTF-32 string literal (`U"..."`).
    Utf32,
}

/// The kind of a *finalized* token.
///
/// Finalized tokens are produced after preprocessing, during token finalization in the
/// parser: keywords are distinguished from identifiers, numeric spellings are parsed into
/// values, and adjacent string literals are concatenated. This vocabulary is defined here,
/// alongside [`PpTokenKind`], so the lexer remains the single owner of the token model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenKind {
    /// A keyword.
    Keyword(Keyword),
    /// An identifier.
    Identifier(Symbol),
    /// An integer constant, whether it carried an unsigned suffix, and its optional raw spelling.
    Integer {
        /// The parsed value.
        value: i128,
        /// Whether an unsigned suffix (`u`/`U`) was present.
        unsigned: bool,
        /// The original interned source spelling (e.g. `"0xffffffff"`, `"1UL"`), if preserved.
        spelling: Option<Symbol>,
    },
    /// A floating constant, kept as its interned spelling for now.
    Float(Symbol),
    /// A character constant's decoded code value and encoding prefix.
    Char {
        /// Decoded character code value.
        value: u32,
        /// Encoding prefix (`Narrow`, `Utf8`, `Wide`, `Utf16`, `Utf32`).
        encoding: CharEncoding,
    },
    /// An ordinary narrow string literal's interned contents (after concatenation) whose raw
    /// bytes match its UTF-8 encoding.
    String(Symbol),
    /// A string literal carrying an explicit encoding prefix (`u8`, `L`, `u`, `U`) or exact
    /// raw byte/code-unit data that differs from the UTF-8 encoding of `text` (e.g. `"\xff"`,
    /// `U"\x100"`).
    ByteString {
        /// Encoding prefix of the concatenated string literal.
        encoding: StringEncoding,
        /// Decoded text symbol for human-readable display and compatibility.
        text: Symbol,
        /// Lowercase hex encoding of raw bytes (`Narrow`/`Utf8`: 2 hex digits per byte) or
        /// `u32` code units (`Wide`/`Utf16`/`Utf32`: 8 big-endian hex digits per code unit).
        hex: Symbol,
    },
    /// A punctuator.
    Punct(Punctuator),
    /// The end of the token stream.
    Eof,
}

/// A finalized token with its source span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    /// What kind of token this is.
    pub kind: TokenKind,
    /// The source location of the token.
    pub span: Span,
}

#[cfg(test)]
mod tests {
    use super::Dialect;

    #[test]
    fn dialect_from_str_parses_all_standard_spellings() {
        assert_eq!("c89".parse(), Ok(Dialect::C89));
        assert_eq!("c99".parse(), Ok(Dialect::C99));
        assert_eq!("iso9899:1999".parse(), Ok(Dialect::C99));
        assert_eq!("c11".parse(), Ok(Dialect::C11));
        assert_eq!("iso9899:2011".parse(), Ok(Dialect::C11));
        assert_eq!("c17".parse(), Ok(Dialect::C17));
        assert_eq!("c23".parse(), Ok(Dialect::C23));
        assert!("c999".parse::<Dialect>().is_err());
    }
}

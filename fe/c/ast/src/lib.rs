#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::boxed::Box;
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

mod dump;
mod error;
mod literal;
mod node;
mod ops;
mod tree;

pub use error::{Error, Result};
pub use literal::{
    CharEncoding, FloatLiteralInfo, FloatSuffix, StringEncoding, char_literal_encoding,
    decode_bytes_hex, decode_char_literal, decode_string_literal, decode_string_literal_bytes,
    decode_string_literal_units, decode_string_literal_units_tagged, decode_tagged_units_hex,
    decode_units_hex, encode_bytes_hex, encode_tagged_units_hex, encode_units_hex,
    parse_float_literal, parse_integer, parse_integer_suffix, string_literal_encoding,
};
pub use node::{
    AlignmentSpecifier, CNode, DeclSpecifiers, Declarator, Derivation, Designator, Enumerator,
    FieldDecl, GenericAssociation, InitDeclarator, InitItem, ParamDecl, StorageClass, TypeName,
    TypeQualifier, TypeSpecifier, TypeofOperand,
};
pub use ops::{AssignOp, BinaryOp, PostfixOp, UnaryOp};
pub use tree::{CAst, CNodeId};

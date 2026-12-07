#![doc = include_str!("../README.md")]
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

#[doc(hidden)]
pub mod alloc_prelude {
    pub use alloc::format;
    pub use alloc::string::{String, ToString};
    pub use alloc::vec;
    pub use alloc::vec::Vec;
}

mod error;
mod lexer;
mod syntax;
mod token;
mod value;

pub use error::{Error, ErrorKind, Result};
pub use lexer::{
    DEFAULT_TOKEN_LIMIT, Lexer, LogicalSegments, lex, lex_with_token_limit, logical_segments,
};
pub use syntax::Syntax;
pub use token::{Token, TokenKind};
pub use value::{
    MAX_LOCAL_LABEL_NUMBER, decode_char, decode_integer, decode_local_label_number, decode_string,
};

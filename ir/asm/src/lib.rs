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

mod backend;
mod bridge;
mod codec;
mod dump;
mod error;
mod expr;
mod model;
mod padding;
mod target;

pub use backend::{
    FamilyMetadata, OperandKind, RawByteTargetBackend, StaticInstructionDef, StaticTargetBackend,
    TableProvenance,
};
pub use bridge::{AsmBridge, ObjectLowering, TargetBackend, default_elf_header_flags};
pub use codec::{
    BitSlice, CodecEndianness, CodecInstructionDef, OperandCodec, TableCodecBackend, ValueCodec,
};
pub use dump::parse_dump;
pub use error::{Error, Result};
pub use expr::{BinaryOp, Expr, UnaryOp};
pub use model::{
    AddressPolicy, Align, AsmItem, AsmItemId, AsmModule, AsmSection, AsmSectionId, AsmSegment,
    AsmSymbol, AsmSymbolId, Data, DataValue, Directive, ElfSectionAttributes, ElfSectionGroup,
    ElfSectionType, FileLine, Fixup, FixupId, Instruction, InstructionEncoding, MemoryOperand,
    Operand, Register,
};
pub use padding::append_x86_gnu_nops;
pub use target::{AsmTarget, IsaFamily};

pub use stratum_arena::Symbol;

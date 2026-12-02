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

mod bridge;
mod bytes;
mod debug;
mod dump;
mod error;
mod linkage;
mod model;
mod reloc;
mod target;

pub use bridge::OirBridge;
pub use bytes::{ByteReader, ByteWriter};
pub use debug::{
    CompileUnitRecord, DebugField, DebugFileFormat, DebugInfo, DebugSymbolKind, DebugSymbolRecord,
    DebugTypeId, DebugTypeKind, DebugTypeRecord, DebugVariableRecord, ExternalDebugFile,
    FunctionRecord, LexicalScopeRecord, LineRecord, SourceFileRecord,
};
pub use error::{Error, Result};
pub use linkage::{Export, Import};
pub use model::{
    ElfFacts, ElfSectionAttributesFact, ElfSectionGroupFact, ElfSectionTypeFact, FormatFacts,
    ObjectKind, ObjectModule, RelocationId, Section, SectionFlags, SectionId, SectionKind, Segment,
    SymbolBinding, SymbolEntry, SymbolFlags, SymbolId, SymbolKind, SymbolVisibility, TlsTemplate,
    WasmFacts, WasmSection,
};
pub use reloc::{RelocKind, Relocation};
pub use target::{
    Architecture, BinaryFormat, ELF_EF_ARC_CPU_ARCV2HS, ELF_EF_AVR_ARCH_AVR2, ELF_EF_AVR_ARCH_AVR3,
    ELF_EF_AVR_ARCH_AVR5, ELF_EF_KVX_KV3_V1_64, ELF_EF_KVX_KV3_V2_64, Endianness, PtrWidth,
    TargetSpec,
};

pub use stratum_arena::Symbol;

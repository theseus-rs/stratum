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

mod bridge;
mod builder;
mod cfg;
mod const_eval;
mod debug;
mod dump;
mod error;
mod inst;
mod interp;
mod interp_mem;
mod layout;
mod lower_hir;
mod model;
mod opt;
mod opt_analysis;
mod opt_cfg;
mod opt_mem;
mod opt_scalar;
mod parse;
mod raise_hir;
mod types;
#[cfg(test)]
mod unit_tests;
mod value;
mod verify;

pub use bridge::{HirMirBridge, LowerOptions, MirBridge};

pub use builder::{FuncBuilder, const_value_type, default_span};
pub use cfg::{CfgAnalysis, NaturalLoop};
pub use debug::{
    DebugBinding, DebugLocation, DebugScope, DebugVar, DebugVarId, MirDebugInfo, ScopeId,
    SourceTypeHint,
};
pub use error::{Error, Result};
pub use inst::{
    AtomicOrdering, AtomicRmwOp, BinOp, BlockTarget, Callee, CastOp, CmpOp, InstKind, Intrinsic,
    MemFlags, Terminator, UnOp,
};
pub use interp::{
    ExternCallHandler, InterpConfig, InterpResult, MirInterpreter, NoopExternHandler, interpret,
    interpret_with_handler,
};
pub use interp_mem::{AllocId, ByteProv, InterpMemory, InterpValue, PointerVal};
pub use layout::{BitFieldLayout, DataLayout, Endian, align_up, checked_align_up};
pub use model::{
    BasicBlock, BlockId, FuncAttrs, FuncId, GlobalId, GlobalVar, InlineHint, InstData, InstId,
    Linkage, MirFunction, MirModule, StackSlot, StackSlotId, ValueData, ValueDef, ValueId,
    synthetic_span,
};
pub use opt::{OptLevel, PassId, PassManager, optimize, parse_pass_list, run_pass};
pub use opt_analysis::{AliasResult, EscapeAnalysis, PointerBase, alias_query, compute_use_counts};
pub use parse::parse_module;
pub use types::{FloatKind, IntBits, MirType, MirTypeId, StructField};
pub use value::ConstValue;
pub use verify::{verify_function, verify_module};

pub use stratum_arena::Symbol;

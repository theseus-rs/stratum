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
mod debug;
mod dump;
mod emit_asm;
mod error;
mod frame;
mod inst;
mod interp;
mod isel;
mod linker;
mod lower_helpers;
mod lower_mir;
mod lower_mir_ext;
mod lower_wide;
mod model;
mod parse;
mod peephole;
mod raise_mir;
mod regalloc;
mod target;
mod target_profiles;
mod unwind_emit;
mod verify;

pub use bridge::{LirBridge, MirLirBridge};
pub use debug::{
    LirDebugBinding, LirDebugInfo, LirDebugLocation, LirDebugScope, LirDebugVar, LirDebugVarId,
    LirScopeId,
};
pub use emit_asm::{
    FlatImage, emit_elf_bytes, emit_executable_bytes, emit_flat_image, emit_native_object_bytes,
    emit_object, lower_to_asm,
};
pub use error::{Error, Result};
pub use frame::{FrameSlot, FrameSlotId, FrameSlotRole, StackFrame, align_up_u32};
pub use inst::{
    AddrMode, Allocation, CallArg, CallRet, FloatBinOp, FloatPred, FloatUnOp, IntBinOp, IntPred,
    IntUnOp, IntWidth, LirCallee, LirDataItem, LirFloatKind, LirInstData, LirInstKind,
    LirSymbolRef, LirTerm, LirType, MemSize, VReg, VRegData,
};
pub use interp::{
    LirExternHandler, LirInterpConfig, LirInterpMem, LirInterpResult, LirInterpreter, LirVal,
    NoopLirExternHandler, interpret, interpret_with_handler,
};
pub use linker::{
    ExternImport, LinkOptions, emit_linked_executable_bytes, link_lir_modules,
    link_objects_to_executable,
};
pub use model::{
    FuncRetSpec, LirBlock, LirBlockId, LirFuncId, LirFunction, LirGlobal, LirGlobalId, LirInstId,
    LirModule, LirSection, LirStage, synthetic_span,
};
pub use parse::parse_module;
pub use peephole::peephole_optimize;
pub use regalloc::{allocate_registers, compile_lir, finalize_frames};
pub use target::{AbiLocation, LirTarget, PhysReg, RegClass, RegRole};
pub use unwind_emit::{
    DW_EH_PE_ABSPTR, DW_EH_PE_PCREL_SDATA4, DW_EH_PE_UDATA2, DW_EH_PE_UDATA4, DW_EH_PE_UDATA8,
    EhFrameEntry, STACKMAP_VERSION, StackMapCallRecord, StackMapFuncRecord, StackMapLocation,
    StackMapTable, parse_eh_frame, parse_stackmap,
};
pub use verify::{verify_function, verify_module};

pub use stratum_arena::Symbol;

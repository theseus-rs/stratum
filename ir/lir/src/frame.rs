//! Explicit stack-frame layout: frame slots, roles, byte offsets, and saved registers.

use crate::alloc_prelude::*;
use crate::target::PhysReg;
use stratum_arena::{Arena, Id, Symbol};
use stratum_diagnostics::Span;

/// Identifies a [`FrameSlot`] within a [`StackFrame`].
pub type FrameSlotId = Id<FrameSlot>;

/// Semantic role of a slot within a function's stack frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameSlotRole {
    /// Local variable or lowered aggregate storage from MIR `StackSlot`.
    Local,
    /// Register allocator spill home.
    Spill,
    /// Saved callee-saved register home.
    CalleeSave,
    /// Outgoing call stack argument / shadow area.
    OutgoingArg,
    /// Incoming stack argument slot owned by the caller's frame (positive offset from FP).
    IncomingArg,
    /// Dynamic `alloca` watermark save slot.
    AllocaSave,
}

impl FrameSlotRole {
    /// Returns the canonical textual spelling.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Spill => "spill",
            Self::CalleeSave => "callee_save",
            Self::OutgoingArg => "outgoing_arg",
            Self::IncomingArg => "incoming_arg",
            Self::AllocaSave => "alloca_save",
        }
    }

    /// Parses a frame slot role from its canonical spelling.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "local" => Some(Self::Local),
            "spill" => Some(Self::Spill),
            "callee_save" => Some(Self::CalleeSave),
            "outgoing_arg" => Some(Self::OutgoingArg),
            "incoming_arg" => Some(Self::IncomingArg),
            "alloca_save" => Some(Self::AllocaSave),
            _ => None,
        }
    }
}

/// One committed slot in a function's stack frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameSlot {
    /// Optional source/debug name hint.
    pub name: Option<Symbol>,
    /// Storage size in bytes (`>= 1`).
    pub size: u32,
    /// Required power-of-two alignment in bytes (`>= 1`).
    pub align: u32,
    /// Byte offset relative to the function's frame pointer (`None` before frame finalization,
    /// negative for locals/spills/callee-saves below FP, positive for incoming stack args).
    pub fp_offset: Option<i32>,
    /// Slot semantic role.
    pub role: FrameSlotRole,
    /// Originating source span.
    pub span: Span,
}

/// Stack-frame descriptor owned by one [`LirFunction`](crate::LirFunction).
#[derive(Debug, Default)]
pub struct StackFrame {
    /// Arena of stack slots in allocation order.
    pub slots: Arena<FrameSlot>,
    /// Total aligned frame allocation size in bytes (excluding incoming caller args).
    pub total_size: u32,
    /// Maximum outgoing call-argument area in bytes (including Win64 shadow space).
    pub outgoing_arg_size: u32,
    /// Callee-saved physical registers preserved by prologue/epilogue in deterministic order.
    pub saved_regs: Vec<PhysReg>,
    /// Whether this function executes any dynamic `DynAlloca` instructions.
    pub has_dynamic_alloca: bool,
    /// Whether this function makes any non-tail calls (determines leaf vs non-leaf frame).
    pub has_calls: bool,
}

impl StackFrame {
    /// Creates an empty stack frame.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Allocates a new [`FrameSlot`] and returns its id.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Arena`](crate::Error::Arena) if the slot arena is full.
    pub fn add_slot(&mut self, slot: FrameSlot) -> crate::Result<FrameSlotId> {
        Ok(self.slots.alloc(slot)?)
    }

    /// Returns the [`FrameSlot`] for `id`.
    #[must_use]
    pub fn slot(&self, id: FrameSlotId) -> &FrameSlot {
        core::ops::Index::index(&self.slots, id)
    }

    /// Returns a mutable reference to the [`FrameSlot`] for `id`.
    #[must_use]
    pub fn slot_mut(&mut self, id: FrameSlotId) -> &mut FrameSlot {
        core::ops::IndexMut::index_mut(&mut self.slots, id)
    }

    /// Returns `Some(&FrameSlot)` if `id` is within bounds.
    #[must_use]
    pub fn get_slot(&self, id: FrameSlotId) -> Option<&FrameSlot> {
        self.slots.get(id)
    }

    /// Iterates over all frame slots in allocation order.
    pub fn iter(&self) -> impl Iterator<Item = (FrameSlotId, &FrameSlot)> {
        self.slots.iter()
    }

    /// Computes concrete negative `fp_offset` values for all frame-owned slots, aligns
    /// [`Self::total_size`] to `stack_align`, and returns the finalized total frame size.
    ///
    /// Incoming argument slots retain their caller-provided positive `fp_offset`s.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RegAlloc`](crate::Error::RegAlloc) if frame size overflows `i32`.
    pub fn finalize(&mut self, stack_align: u32) -> crate::Result<u32> {
        let align = stack_align.max(1);
        let mut cursor = 0_u32;
        let ids: Vec<FrameSlotId> = self.slots.iter().map(|(id, _)| id).collect();
        for id in ids {
            let slot = self.slot(id);
            if slot.role == FrameSlotRole::IncomingArg {
                continue;
            }
            let slot_align = slot.align.max(1);
            let slot_size = slot.size.max(1);
            cursor = cursor
                .checked_add(slot_size)
                .ok_or_else(|| crate::Error::RegAlloc("stack frame size overflow".to_string()))?;
            cursor = align_up_u32(cursor, slot_align)
                .ok_or_else(|| crate::Error::RegAlloc("stack frame align overflow".to_string()))?;
            let off_i32 = i32::try_from(cursor).map_err(|_| {
                crate::Error::RegAlloc("stack frame offset exceeds i32".to_string())
            })?;
            self.slot_mut(id).fp_offset = Some(-off_i32);
        }
        let with_outgoing = cursor
            .checked_add(self.outgoing_arg_size)
            .ok_or_else(|| crate::Error::RegAlloc("stack frame outgoing overflow".to_string()))?;
        let total = align_up_u32(with_outgoing, align).ok_or_else(|| {
            crate::Error::RegAlloc("stack frame final align overflow".to_string())
        })?;
        self.total_size = total;
        Ok(total)
    }
}

/// Rounds `value` up to a multiple of `align` (`align >= 1`), returning `None` on overflow.
#[must_use]
pub const fn align_up_u32(value: u32, align: u32) -> Option<u32> {
    if align <= 1 {
        Some(value)
    } else {
        let rem = value % align;
        if rem == 0 {
            Some(value)
        } else {
            value.checked_add(align - rem)
        }
    }
}

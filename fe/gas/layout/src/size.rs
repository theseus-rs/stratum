//! The per-ISA instruction-sizing seam used by the layout engine.

use crate::engine::LayoutContext;
use stratum_asm::Instruction;

/// Reports the encoded byte size of an instruction during layout.
///
/// The layout engine asks an `InstructionSizer` for every instruction's size on every pass, so a
/// per-ISA relaxer can shrink or grow an instruction as the surrounding offsets settle. The
/// supplied [`LayoutContext`] exposes the offsets and symbol values resolved by the *previous*
/// pass, which is what makes forward-branch relaxation possible.
///
/// Real branch relaxation lives with the per-ISA encoders that implement this trait; this crate
/// only defines the seam and ships [`DefaultSizer`].
pub trait InstructionSizer {
    /// Returns the size, in bytes, that `instruction` will occupy in this pass.
    fn size(&self, instruction: &Instruction, ctx: &LayoutContext<'_>) -> u64;
}

/// A fixed-size sizer that reports the length of an instruction's preserved encoding.
///
/// An instruction that carries an [`encoding`](Instruction::encoding) contributes the length of
/// those bytes; an instruction without one contributes `0`. Because the size never depends on the
/// surrounding layout, the relaxation loop converges in a single pass.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultSizer;

impl InstructionSizer for DefaultSizer {
    fn size(&self, instruction: &Instruction, _ctx: &LayoutContext<'_>) -> u64 {
        match &instruction.encoding {
            Some(encoding) => u64::try_from(encoding.bytes.len()).unwrap_or(u64::MAX),
            None => 0,
        }
    }
}

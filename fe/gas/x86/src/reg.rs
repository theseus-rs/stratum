//! The x86-64 general-purpose register model and name lookup.
//!
//! The model covers the 8/16/32/64-bit general-purpose registers, `%rip` as a memory base,
//! and the 128/256-bit vector registers needed by the SSE/AVX encoder slice. The legacy
//! high-byte registers `%ah`/`%bh`/`%ch`/`%dh` are deliberately excluded: they cannot coexist
//! with a REX prefix, and omitting them keeps the byte-identity rules simple.

/// The register class of a [`Register`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegClass {
    /// A general-purpose register (`%al` .. `%r15`).
    Gpr,
    /// The instruction pointer `%rip`, usable only as a RIP-relative memory base.
    Ip,
    /// A 128-bit SSE/AVX vector register (`%xmm0` .. `%xmm15`).
    Xmm,
    /// A 256-bit AVX vector register (`%ymm0` .. `%ymm15`).
    Ymm,
}

/// A decoded x86-64 register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    name: &'static str,
    class: RegClass,
    low3: u8,
    extended: bool,
    width: u16,
}

impl Register {
    /// Returns the canonical lower-case spelling of the register, without the leading `%`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// Returns the register class.
    #[must_use]
    pub const fn class(self) -> RegClass {
        self.class
    }

    /// Returns the operand width of the register in bits (`8`, `16`, `32`, or `64`).
    #[must_use]
    pub const fn width(self) -> u16 {
        self.width
    }

    /// Returns the low three bits of the register's encoding (its ModRM/SIB field value).
    #[must_use]
    pub(crate) const fn low3(self) -> u8 {
        self.low3
    }

    /// Returns `true` if the register requires a REX extension bit (`%r8` .. `%r15` family).
    #[must_use]
    pub(crate) const fn extended(self) -> bool {
        self.extended
    }

    /// Returns `true` if this is a general-purpose register.
    #[must_use]
    pub(crate) const fn is_gpr(self) -> bool {
        matches!(self.class, RegClass::Gpr)
    }

    /// Returns `true` if this is a 128-bit vector register.
    #[must_use]
    pub const fn is_xmm(self) -> bool {
        matches!(self.class, RegClass::Xmm)
    }

    /// Returns `true` if this is a 256-bit vector register.
    #[must_use]
    pub const fn is_ymm(self) -> bool {
        matches!(self.class, RegClass::Ymm)
    }

    /// Returns `true` if this is an XMM or YMM vector register.
    #[must_use]
    pub const fn is_vector(self) -> bool {
        matches!(self.class, RegClass::Xmm | RegClass::Ymm)
    }

    /// Returns this vector register's four-bit VEX/ModRM index.
    #[must_use]
    pub const fn vector_index(self) -> u8 {
        self.low3 | ((if self.extended { 1 } else { 0 }) << 3)
    }

    /// Returns `true` if this is the size-appropriate accumulator (`%al`/`%ax`/`%eax`/`%rax`).
    #[must_use]
    pub(crate) const fn is_accumulator(self) -> bool {
        self.is_gpr() && self.low3 == 0 && !self.extended
    }

    /// Returns `true` if this is the stack pointer (`%spl`/`%sp`/`%esp`/`%rsp`), which cannot be
    /// used as a SIB index register.
    #[must_use]
    pub(crate) const fn is_stack_pointer(self) -> bool {
        self.is_gpr() && self.low3 == 4 && !self.extended
    }

    /// Returns `true` if the 8-bit register requires a mandatory REX prefix
    /// (`%spl`/`%bpl`/`%sil`/`%dil`).
    #[must_use]
    pub(crate) const fn needs_rex_byte(self) -> bool {
        self.is_gpr() && self.width == 8 && !self.extended && self.low3 >= 4
    }
}

macro_rules! reg {
    ($name:literal, $class:ident, $low3:expr, $extended:expr, $width:expr) => {
        Register {
            name: $name,
            class: RegClass::$class,
            low3: $low3,
            extended: $extended,
            width: $width,
        }
    };
}

const TABLE: &[Register] = &[
    reg!("al", Gpr, 0, false, 8),
    reg!("cl", Gpr, 1, false, 8),
    reg!("dl", Gpr, 2, false, 8),
    reg!("bl", Gpr, 3, false, 8),
    reg!("spl", Gpr, 4, false, 8),
    reg!("bpl", Gpr, 5, false, 8),
    reg!("sil", Gpr, 6, false, 8),
    reg!("dil", Gpr, 7, false, 8),
    reg!("r8b", Gpr, 0, true, 8),
    reg!("r9b", Gpr, 1, true, 8),
    reg!("r10b", Gpr, 2, true, 8),
    reg!("r11b", Gpr, 3, true, 8),
    reg!("r12b", Gpr, 4, true, 8),
    reg!("r13b", Gpr, 5, true, 8),
    reg!("r14b", Gpr, 6, true, 8),
    reg!("r15b", Gpr, 7, true, 8),
    reg!("ax", Gpr, 0, false, 16),
    reg!("cx", Gpr, 1, false, 16),
    reg!("dx", Gpr, 2, false, 16),
    reg!("bx", Gpr, 3, false, 16),
    reg!("sp", Gpr, 4, false, 16),
    reg!("bp", Gpr, 5, false, 16),
    reg!("si", Gpr, 6, false, 16),
    reg!("di", Gpr, 7, false, 16),
    reg!("r8w", Gpr, 0, true, 16),
    reg!("r9w", Gpr, 1, true, 16),
    reg!("r10w", Gpr, 2, true, 16),
    reg!("r11w", Gpr, 3, true, 16),
    reg!("r12w", Gpr, 4, true, 16),
    reg!("r13w", Gpr, 5, true, 16),
    reg!("r14w", Gpr, 6, true, 16),
    reg!("r15w", Gpr, 7, true, 16),
    reg!("eax", Gpr, 0, false, 32),
    reg!("ecx", Gpr, 1, false, 32),
    reg!("edx", Gpr, 2, false, 32),
    reg!("ebx", Gpr, 3, false, 32),
    reg!("esp", Gpr, 4, false, 32),
    reg!("ebp", Gpr, 5, false, 32),
    reg!("esi", Gpr, 6, false, 32),
    reg!("edi", Gpr, 7, false, 32),
    reg!("r8d", Gpr, 0, true, 32),
    reg!("r9d", Gpr, 1, true, 32),
    reg!("r10d", Gpr, 2, true, 32),
    reg!("r11d", Gpr, 3, true, 32),
    reg!("r12d", Gpr, 4, true, 32),
    reg!("r13d", Gpr, 5, true, 32),
    reg!("r14d", Gpr, 6, true, 32),
    reg!("r15d", Gpr, 7, true, 32),
    reg!("rax", Gpr, 0, false, 64),
    reg!("rcx", Gpr, 1, false, 64),
    reg!("rdx", Gpr, 2, false, 64),
    reg!("rbx", Gpr, 3, false, 64),
    reg!("rsp", Gpr, 4, false, 64),
    reg!("rbp", Gpr, 5, false, 64),
    reg!("rsi", Gpr, 6, false, 64),
    reg!("rdi", Gpr, 7, false, 64),
    reg!("r8", Gpr, 0, true, 64),
    reg!("r9", Gpr, 1, true, 64),
    reg!("r10", Gpr, 2, true, 64),
    reg!("r11", Gpr, 3, true, 64),
    reg!("r12", Gpr, 4, true, 64),
    reg!("r13", Gpr, 5, true, 64),
    reg!("r14", Gpr, 6, true, 64),
    reg!("r15", Gpr, 7, true, 64),
    reg!("rip", Ip, 0, false, 64),
    reg!("xmm0", Xmm, 0, false, 128),
    reg!("xmm1", Xmm, 1, false, 128),
    reg!("xmm2", Xmm, 2, false, 128),
    reg!("xmm3", Xmm, 3, false, 128),
    reg!("xmm4", Xmm, 4, false, 128),
    reg!("xmm5", Xmm, 5, false, 128),
    reg!("xmm6", Xmm, 6, false, 128),
    reg!("xmm7", Xmm, 7, false, 128),
    reg!("xmm8", Xmm, 0, true, 128),
    reg!("xmm9", Xmm, 1, true, 128),
    reg!("xmm10", Xmm, 2, true, 128),
    reg!("xmm11", Xmm, 3, true, 128),
    reg!("xmm12", Xmm, 4, true, 128),
    reg!("xmm13", Xmm, 5, true, 128),
    reg!("xmm14", Xmm, 6, true, 128),
    reg!("xmm15", Xmm, 7, true, 128),
    reg!("ymm0", Ymm, 0, false, 256),
    reg!("ymm1", Ymm, 1, false, 256),
    reg!("ymm2", Ymm, 2, false, 256),
    reg!("ymm3", Ymm, 3, false, 256),
    reg!("ymm4", Ymm, 4, false, 256),
    reg!("ymm5", Ymm, 5, false, 256),
    reg!("ymm6", Ymm, 6, false, 256),
    reg!("ymm7", Ymm, 7, false, 256),
    reg!("ymm8", Ymm, 0, true, 256),
    reg!("ymm9", Ymm, 1, true, 256),
    reg!("ymm10", Ymm, 2, true, 256),
    reg!("ymm11", Ymm, 3, true, 256),
    reg!("ymm12", Ymm, 4, true, 256),
    reg!("ymm13", Ymm, 5, true, 256),
    reg!("ymm14", Ymm, 6, true, 256),
    reg!("ymm15", Ymm, 7, true, 256),
];

/// Looks up a register by its lower-case spelling (without the leading `%`).
///
/// Returns `None` if `name` is not a register this encoder models.
#[must_use]
pub(crate) fn lookup(name: &str) -> Option<Register> {
    TABLE.iter().copied().find(|register| register.name == name)
}

#[cfg(test)]
mod tests {
    use super::{RegClass, lookup};
    use crate::alloc_prelude::*;

    #[test]
    fn known_registers_resolve() {
        let rax = lookup("rax").unwrap();
        assert_eq!(rax.name(), "rax");
        assert_eq!(rax.width(), 64);
        assert_eq!(rax.class(), RegClass::Gpr);
        assert_eq!(rax.low3(), 0);
        assert!(!rax.extended());
        assert!(rax.is_accumulator());
        assert!(rax.is_gpr());
        assert_ne!(format!("{rax:?}"), "");
        assert_ne!(format!("{:?}", rax.class()), "");
    }

    #[test]
    fn extended_and_special_registers() {
        assert!(lookup("r15").unwrap().extended());
        assert!(lookup("rsp").unwrap().is_stack_pointer());
        assert!(!lookup("rax").unwrap().is_stack_pointer());
        assert!(lookup("sil").unwrap().needs_rex_byte());
        assert!(!lookup("al").unwrap().needs_rex_byte());
        assert!(!lookup("r8b").unwrap().needs_rex_byte());
        let rip = lookup("rip").unwrap();
        assert_eq!(rip.class(), RegClass::Ip);
        assert!(!rip.is_gpr());
        assert!(!rip.is_accumulator());
        assert!(!rip.is_stack_pointer());
        assert!(!rip.needs_rex_byte());
    }

    #[test]
    fn vector_registers_resolve() {
        let xmm9 = lookup("xmm9").unwrap();
        assert_eq!(xmm9.class(), RegClass::Xmm);
        assert!(xmm9.is_xmm());
        assert!(!xmm9.is_ymm());
        assert!(xmm9.is_vector());
        assert_eq!(xmm9.vector_index(), 9);

        let ymm15 = lookup("ymm15").unwrap();
        assert_eq!(ymm15.class(), RegClass::Ymm);
        assert!(ymm15.is_ymm());
        assert!(ymm15.is_vector());
        assert_eq!(ymm15.vector_index(), 15);
    }

    #[test]
    fn unknown_register_is_none() {
        assert!(lookup("zmm0").is_none());
        assert!(lookup("nope").is_none());
    }
}

//! The RISC-V register model (GPR, FPR, vector, and vector mask) and GAS name lookup.

/// The architectural register bank of a decoded RISC-V [`Register`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegClass {
    /// General-purpose integer register (`x0`..`x31` and ABI names).
    Gpr,
    /// Floating-point register (`f0`..`f31` and ABI names).
    Fpr,
    /// Vector register (`v0`..`v31`).
    Vec,
    /// Vector mask operand (`v0.t`).
    VecMask,
}

/// A decoded RISC-V register across GPR, FPR, vector, and vector-mask banks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    number: u8,
    class: RegClass,
}

impl Register {
    pub(crate) const RA: Self = Self {
        number: 1,
        class: RegClass::Gpr,
    };
    pub(crate) const T1: Self = Self {
        number: 6,
        class: RegClass::Gpr,
    };

    pub(crate) const fn with_class(number: u8, class: RegClass) -> Option<Self> {
        if number <= 31 {
            Some(Self { number, class })
        } else {
            None
        }
    }

    /// Returns the 5-bit hardware number of the register (`0`..`31`).
    #[must_use]
    pub const fn number(self) -> u8 {
        self.number
    }

    /// Returns the architectural register bank.
    #[must_use]
    pub const fn class(self) -> RegClass {
        self.class
    }

    /// Returns `true` if this is a general-purpose integer register.
    #[must_use]
    pub const fn is_gpr(self) -> bool {
        matches!(self.class, RegClass::Gpr)
    }

    /// Returns `true` if this is a floating-point register.
    #[must_use]
    pub const fn is_fpr(self) -> bool {
        matches!(self.class, RegClass::Fpr)
    }

    /// Returns `true` if this is a vector data register (`v0`..`v31`).
    #[must_use]
    pub const fn is_vec(self) -> bool {
        matches!(self.class, RegClass::Vec)
    }

    /// Returns `true` if this is the vector mask operand (`v0.t`).
    #[must_use]
    pub const fn is_vec_mask(self) -> bool {
        matches!(self.class, RegClass::VecMask)
    }
}

/// Builds a GPR from its hardware number, rejecting numbers above 31.
#[cfg(test)]
#[must_use]
pub(crate) const fn from_number(number: u8) -> Option<Register> {
    Register::with_class(number, RegClass::Gpr)
}

const GPR_ABI_NAMES: &[(&str, u8)] = &[
    ("zero", 0),
    ("ra", 1),
    ("sp", 2),
    ("gp", 3),
    ("tp", 4),
    ("t0", 5),
    ("t1", 6),
    ("t2", 7),
    ("s0", 8),
    ("fp", 8),
    ("s1", 9),
    ("a0", 10),
    ("a1", 11),
    ("a2", 12),
    ("a3", 13),
    ("a4", 14),
    ("a5", 15),
    ("a6", 16),
    ("a7", 17),
    ("s2", 18),
    ("s3", 19),
    ("s4", 20),
    ("s5", 21),
    ("s6", 22),
    ("s7", 23),
    ("s8", 24),
    ("s9", 25),
    ("s10", 26),
    ("s11", 27),
    ("t3", 28),
    ("t4", 29),
    ("t5", 30),
    ("t6", 31),
];

const FPR_ABI_NAMES: &[(&str, u8)] = &[
    ("ft0", 0),
    ("ft1", 1),
    ("ft2", 2),
    ("ft3", 3),
    ("ft4", 4),
    ("ft5", 5),
    ("ft6", 6),
    ("ft7", 7),
    ("fs0", 8),
    ("fs1", 9),
    ("fa0", 10),
    ("fa1", 11),
    ("fa2", 12),
    ("fa3", 13),
    ("fa4", 14),
    ("fa5", 15),
    ("fa6", 16),
    ("fa7", 17),
    ("fs2", 18),
    ("fs3", 19),
    ("fs4", 20),
    ("fs5", 21),
    ("fs6", 22),
    ("fs7", 23),
    ("fs8", 24),
    ("fs9", 25),
    ("fs10", 26),
    ("fs11", 27),
    ("ft8", 28),
    ("ft9", 29),
    ("ft10", 30),
    ("ft11", 31),
];

fn parse_numbered(name: &str, prefix: char, class: RegClass) -> Option<Register> {
    let raw = name.strip_prefix(prefix)?;
    if raw.is_empty() || (raw.len() > 1 && raw.starts_with('0')) {
        return None;
    }
    let number = raw.parse::<u8>().ok()?;
    Register::with_class(number, class)
}

fn lookup_table(table: &[(&str, u8)], name: &str, class: RegClass) -> Option<Register> {
    for &(spelling, number) in table {
        if spelling == name {
            return Register::with_class(number, class);
        }
    }
    None
}

/// Looks up a register by GAS spelling (`xN`/`fN`/`vN`, `v0.t`, or ABI name).
#[must_use]
pub(crate) fn lookup(name: &str) -> Option<Register> {
    if name == "v0.t" {
        return Some(Register {
            number: 0,
            class: RegClass::VecMask,
        });
    }
    if let Some(reg) = parse_numbered(name, 'x', RegClass::Gpr)
        .or_else(|| parse_numbered(name, 'f', RegClass::Fpr))
        .or_else(|| parse_numbered(name, 'v', RegClass::Vec))
    {
        return Some(reg);
    }
    lookup_table(GPR_ABI_NAMES, name, RegClass::Gpr)
        .or_else(|| lookup_table(FPR_ABI_NAMES, name, RegClass::Fpr))
}

/// Looks up strictly a general-purpose integer register (`xN` or GPR ABI name).
#[must_use]
pub(crate) fn lookup_gpr(name: &str) -> Option<Register> {
    lookup(name).filter(|reg| reg.is_gpr())
}

#[cfg(test)]
mod tests {
    use super::{FPR_ABI_NAMES, GPR_ABI_NAMES, RegClass, from_number, lookup, lookup_gpr};
    use crate::alloc_prelude::*;

    #[test]
    fn abi_and_numeric_names_resolve_across_all_banks() {
        assert_eq!(lookup("x0").unwrap().number(), 0);
        assert_eq!(lookup("x31").unwrap().number(), 31);
        let zero = lookup("zero").unwrap();
        assert!(zero.is_gpr());
        assert!(!zero.is_fpr());
        assert!(!zero.is_vec());
        assert!(!zero.is_vec_mask());
        assert_eq!(lookup("ra").unwrap().number(), 1);
        assert_eq!(lookup("sp").unwrap().number(), 2);
        assert_eq!(lookup("fp").unwrap().number(), 8);
        assert_eq!(lookup("s0").unwrap().number(), 8);

        assert!(lookup("f0").unwrap().is_fpr());
        assert_eq!(lookup("f31").unwrap().number(), 31);
        assert_eq!(lookup("fa0").unwrap().number(), 10);
        assert_eq!(lookup("fa0").unwrap().class(), RegClass::Fpr);

        assert!(lookup("v0").unwrap().is_vec());
        assert_eq!(lookup("v31").unwrap().number(), 31);
        assert_eq!(lookup("v15").unwrap().class(), RegClass::Vec);

        let mask = lookup("v0.t").unwrap();
        assert!(mask.is_vec_mask());
        assert_eq!(mask.number(), 0);
        assert_eq!(mask.class(), RegClass::VecMask);
        assert_ne!(format!("{mask:?}"), "");
    }

    #[test]
    fn every_abi_name_is_in_range() {
        for (name, number) in GPR_ABI_NAMES {
            assert!(*number <= 31);
            let reg = lookup(name).unwrap();
            assert_eq!(reg.number(), *number);
            assert!(reg.is_gpr());
            assert_eq!(lookup_gpr(name), Some(reg));
        }
        for (name, number) in FPR_ABI_NAMES {
            assert!(*number <= 31);
            let reg = lookup(name).unwrap();
            assert_eq!(reg.number(), *number);
            assert!(reg.is_fpr());
            assert!(lookup_gpr(name).is_none());
        }
    }

    #[test]
    fn numeric_construction_checks_range() {
        assert_eq!(from_number(0).unwrap().number(), 0);
        assert_eq!(from_number(31).unwrap().number(), 31);
        assert!(from_number(32).is_none());
    }

    #[test]
    fn unknown_registers_are_rejected() {
        for bad in [
            "x32", "x01", "f32", "v32", "v1.t", "r0", "nope", "x", "f", "v",
        ] {
            assert!(lookup(bad).is_none(), "{bad}");
        }
    }
}

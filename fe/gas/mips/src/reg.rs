//! The MIPS register model (GPR `$0`..`$31` / ABI names and FPR `$f0`..`$f31`).

/// The register class of a [`Register`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegClass {
    /// A general-purpose register (`$0`..`$31`, `$zero`..`$ra`).
    Gpr,
    /// A COP1 floating-point register (`$f0`..`$f31`).
    Fpr,
}

/// A decoded MIPS register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    number: u8,
    class: RegClass,
}

impl Register {
    /// Returns the 5-bit hardware number of the register (`0`..`31`).
    #[must_use]
    pub const fn number(self) -> u8 {
        self.number
    }

    /// Returns the register class.
    #[must_use]
    pub const fn class(self) -> RegClass {
        self.class
    }
}

/// Builds a general-purpose register from its hardware number, rejecting numbers above 31.
#[must_use]
pub(crate) const fn from_number(number: u8) -> Option<Register> {
    if number <= 31 {
        Some(Register {
            number,
            class: RegClass::Gpr,
        })
    } else {
        None
    }
}

/// Builds a floating-point register (`$f0`..`$f31`) from its hardware number.
#[must_use]
const fn fpr_from_number(number: u8) -> Option<Register> {
    if number <= 31 {
        Some(Register {
            number,
            class: RegClass::Fpr,
        })
    } else {
        None
    }
}

const ABI_NAMES: &[(&str, u8)] = &[
    ("zero", 0),
    ("at", 1),
    ("v0", 2),
    ("v1", 3),
    ("a0", 4),
    ("a1", 5),
    ("a2", 6),
    ("a3", 7),
    ("t0", 8),
    ("t1", 9),
    ("t2", 10),
    ("t3", 11),
    ("t4", 12),
    ("t5", 13),
    ("t6", 14),
    ("t7", 15),
    ("s0", 16),
    ("s1", 17),
    ("s2", 18),
    ("s3", 19),
    ("s4", 20),
    ("s5", 21),
    ("s6", 22),
    ("s7", 23),
    ("t8", 24),
    ("t9", 25),
    ("k0", 26),
    ("k1", 27),
    ("gp", 28),
    ("sp", 29),
    ("fp", 30),
    ("s8", 30),
    ("ra", 31),
];

/// Looks up a register by its ABI or FP name (without the leading `$`).
///
/// Returns `None` if `name` is not a recognized MIPS GPR ABI name or `$f0`..`$f31`.
#[must_use]
pub(crate) fn lookup(name: &str) -> Option<Register> {
    if let Some(raw) = name.strip_prefix('f')
        && !raw.is_empty()
        && let Ok(num) = raw.parse::<u8>()
    {
        return fpr_from_number(num);
    }
    for &(spelling, number) in ABI_NAMES {
        if spelling == name {
            return from_number(number);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{ABI_NAMES, RegClass, from_number, lookup};
    use crate::alloc_prelude::*;

    #[test]
    fn abi_and_fp_names_resolve_to_numbers() {
        assert_eq!(lookup("zero").unwrap().number(), 0);
        assert_eq!(lookup("ra").unwrap().number(), 31);
        assert_eq!(lookup("sp").unwrap().number(), 29);
        assert_eq!(lookup("fp").unwrap().number(), 30);
        assert_eq!(lookup("s8").unwrap().number(), 30);
        assert_eq!(lookup("t9").unwrap().number(), 25);
        let zero = lookup("zero").unwrap();
        assert_eq!(zero.class(), RegClass::Gpr);
        let f0 = lookup("f0").unwrap();
        assert_eq!(f0.class(), RegClass::Fpr);
        assert_eq!(f0.number(), 0);
        let f31 = lookup("f31").unwrap();
        assert_eq!(f31.class(), RegClass::Fpr);
        assert_eq!(f31.number(), 31);
        assert_ne!(format!("{zero:?}"), "");
        assert_ne!(format!("{:?}", zero.class()), "");
    }

    #[test]
    fn every_abi_name_is_in_range() {
        for (name, number) in ABI_NAMES {
            assert!(*number <= 31);
            assert_eq!(lookup(name).unwrap().number(), *number);
        }
    }

    #[test]
    fn numeric_construction_checks_range() {
        assert_eq!(from_number(0).unwrap().number(), 0);
        assert_eq!(from_number(31).unwrap().number(), 31);
        assert!(from_number(32).is_none());
    }

    #[test]
    fn unknown_register_is_none() {
        assert!(lookup("r0").is_none());
        assert!(lookup("f32").is_none());
        assert!(lookup("f").is_none());
        assert!(lookup("nope").is_none());
        assert!(lookup("").is_none());
    }
}

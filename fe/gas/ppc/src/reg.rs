//! The PowerPC register model (GPR, CR field, and FPR).

/// The register class of a PowerPC [`Register`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegClass {
    /// A general-purpose register (`0`..`31`, `r0`..`r31`, `%r0`..`%r31`).
    Gpr,
    /// A condition-register field (`cr0`..`cr7`, `%cr0`..`%cr7`).
    Cr,
    /// A floating-point register (`f0`..`f31`, `%f0`..`%f31`).
    Fpr,
}

/// A decoded PowerPC register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    number: u8,
    class: RegClass,
}

impl Register {
    /// Returns the hardware number of the register (`0`..`31` for GPR/FPR, `0`..`7` for CR).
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

/// Builds a condition-register field (`0`..`7`).
#[must_use]
const fn cr_from_number(number: u8) -> Option<Register> {
    if number <= 7 {
        Some(Register {
            number,
            class: RegClass::Cr,
        })
    } else {
        None
    }
}

/// Builds a floating-point register (`0`..`31`).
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

/// Looks up a register by GAS spelling (`N`, `rN`, `crN`, `fN`, with optional leading `%`).
#[must_use]
pub(crate) fn lookup(name: &str) -> Option<Register> {
    if let Ok(number) = name.parse::<u8>() {
        return from_number(number);
    }
    lookup_named(name.strip_prefix('%').unwrap_or(name))
}

/// Looks up a named register without a leading `%` (`rN`, `crN`, `fN`, case-insensitive).
#[must_use]
pub(crate) fn lookup_named(name: &str) -> Option<Register> {
    if let Some(raw) = name
        .strip_prefix("cr")
        .or_else(|| name.strip_prefix("CR"))
        .or_else(|| name.strip_prefix("Cr"))
        .or_else(|| name.strip_prefix("cR"))
    {
        return raw.parse::<u8>().ok().and_then(cr_from_number);
    }
    if let Some(raw) = name.strip_prefix(['r', 'R']) {
        return raw.parse::<u8>().ok().and_then(from_number);
    }
    if let Some(raw) = name.strip_prefix(['f', 'F']) {
        return raw.parse::<u8>().ok().and_then(fpr_from_number);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{RegClass, from_number, lookup};
    use crate::alloc_prelude::*;

    #[test]
    fn names_resolve_to_numbers() {
        assert_eq!(lookup("0").unwrap().number(), 0);
        assert_eq!(lookup("31").unwrap().number(), 31);
        assert_eq!(lookup("r3").unwrap().number(), 3);
        assert_eq!(lookup("R4").unwrap().number(), 4);
        assert_eq!(lookup("%r5").unwrap().number(), 5);
        assert_eq!(lookup("%r5").unwrap().class(), RegClass::Gpr);
        let cr = lookup("cr7").unwrap();
        assert_eq!(cr.number(), 7);
        assert_eq!(cr.class(), RegClass::Cr);
        assert_eq!(lookup("%CR2").unwrap().number(), 2);
        let fpr = lookup("%f31").unwrap();
        assert_eq!(fpr.number(), 31);
        assert_eq!(fpr.class(), RegClass::Fpr);
        assert_eq!(lookup("F0").unwrap().number(), 0);
        let reg = lookup("7").unwrap();
        assert_ne!(format!("{reg:?}"), "");
    }

    #[test]
    fn construction_checks_range() {
        assert_eq!(from_number(0).unwrap().number(), 0);
        assert_eq!(from_number(31).unwrap().number(), 31);
        assert!(from_number(32).is_none());
    }

    #[test]
    fn unknown_register_is_none() {
        assert!(lookup("32").is_none());
        assert!(lookup("r32").is_none());
        assert!(lookup("r").is_none());
        assert!(lookup("cr8").is_none());
        assert!(lookup("f32").is_none());
        assert!(lookup("sp").is_none());
    }
}

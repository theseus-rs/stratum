//! The M68K register model and GAS name lookup.

/// The M68K register class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegClass {
    /// A data register `%d0`..`%d7`.
    Data,
    /// An address register `%a0`..`%a7` (including `%fp` = `%a6` and `%sp` = `%a7`).
    Address,
    /// A special/control register (`%sr`, `%ccr`, `%usp`, `%pc`, `%vbr`, etc.).
    Special,
    /// A 68881/68882 floating-point data register `%fp0`..`%fp7`.
    Fp,
}

/// Well-known special register numbers stored in [`Register::number`] when
/// [`Register::class`] is [`RegClass::Special`].
pub(crate) const SPECIAL_CCR: u8 = 0;
pub(crate) const SPECIAL_SR: u8 = 1;
pub(crate) const SPECIAL_USP: u8 = 2;
pub(crate) const SPECIAL_PC: u8 = 3;

/// A decoded M68K register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    number: u8,
    class: RegClass,
}

impl Register {
    /// Returns the register number (`0`..`7` for data/address/FP registers, or a special ID).
    #[must_use]
    pub const fn number(self) -> u8 {
        self.number
    }

    /// Returns the register class.
    #[must_use]
    pub const fn class(self) -> RegClass {
        self.class
    }

    /// Returns `true` if this register is the program counter `%pc`.
    #[must_use]
    pub const fn is_pc(self) -> bool {
        matches!(self.class, RegClass::Special) && self.number == SPECIAL_PC
    }
}

/// Builds a register from its class and number.
#[must_use]
pub(crate) const fn from_parts(class: RegClass, number: u8) -> Option<Register> {
    match class {
        RegClass::Data | RegClass::Address | RegClass::Fp => {
            if number <= 7 {
                Some(Register { number, class })
            } else {
                None
            }
        }
        RegClass::Special => {
            if number <= SPECIAL_PC {
                Some(Register { number, class })
            } else {
                None
            }
        }
    }
}

/// Looks up a GAS register spelling without the leading `%`.
#[must_use]
pub(crate) fn lookup(name: &str) -> Option<Register> {
    if name.eq_ignore_ascii_case("sp") {
        return from_parts(RegClass::Address, 7);
    }
    if name.eq_ignore_ascii_case("fp") {
        return from_parts(RegClass::Address, 6);
    }
    if name.eq_ignore_ascii_case("ccr") {
        return from_parts(RegClass::Special, SPECIAL_CCR);
    }
    if name.eq_ignore_ascii_case("sr") {
        return from_parts(RegClass::Special, SPECIAL_SR);
    }
    if name.eq_ignore_ascii_case("usp") {
        return from_parts(RegClass::Special, SPECIAL_USP);
    }
    if name.eq_ignore_ascii_case("pc") {
        return from_parts(RegClass::Special, SPECIAL_PC);
    }
    if let Some(rest) = name
        .strip_prefix("fp")
        .or_else(|| name.strip_prefix("FP"))
        .or_else(|| name.strip_prefix("Fp"))
        .or_else(|| name.strip_prefix("fP"))
    {
        let number = rest.parse::<u8>().ok()?;
        return from_parts(RegClass::Fp, number);
    }
    let mut chars = name.chars();
    let class = match chars.next()? {
        'd' | 'D' => RegClass::Data,
        'a' | 'A' => RegClass::Address,
        _ => return None,
    };
    let number = chars.as_str().parse::<u8>().ok()?;
    from_parts(class, number)
}

#[cfg(test)]
mod tests {
    use super::{RegClass, SPECIAL_CCR, SPECIAL_PC, SPECIAL_SR, SPECIAL_USP, from_parts, lookup};
    use crate::alloc_prelude::*;

    #[test]
    fn names_resolve_to_registers() {
        let d0 = lookup("d0").unwrap();
        assert_eq!(d0.number(), 0);
        assert_eq!(d0.class(), RegClass::Data);
        assert!(!d0.is_pc());
        assert_eq!(lookup("D7").unwrap().number(), 7);
        assert_eq!(lookup("a6").unwrap().class(), RegClass::Address);
        assert_eq!(lookup("fp").unwrap().number(), 6);
        assert_eq!(lookup("sp").unwrap().number(), 7);
        assert_eq!(lookup("ccr").unwrap().number(), SPECIAL_CCR);
        assert_eq!(lookup("sr").unwrap().number(), SPECIAL_SR);
        assert_eq!(lookup("usp").unwrap().number(), SPECIAL_USP);
        assert_eq!(lookup("pc").unwrap().number(), SPECIAL_PC);
        assert!(lookup("pc").unwrap().is_pc());
        assert_eq!(lookup("fp0").unwrap().class(), RegClass::Fp);
        assert_eq!(lookup("FP7").unwrap().number(), 7);
        assert_ne!(format!("{d0:?}"), "");
        assert_ne!(format!("{:?}", RegClass::Address), "");
    }

    #[test]
    fn construction_checks_range() {
        assert_eq!(from_parts(RegClass::Data, 0).unwrap().number(), 0);
        assert_eq!(from_parts(RegClass::Address, 7).unwrap().number(), 7);
        assert_eq!(from_parts(RegClass::Fp, 7).unwrap().number(), 7);
        assert!(from_parts(RegClass::Data, 8).is_none());
        assert!(from_parts(RegClass::Fp, 8).is_none());
        assert!(from_parts(RegClass::Special, 9).is_none());
    }

    #[test]
    fn unknown_register_is_none() {
        assert!(lookup("d8").is_none());
        assert!(lookup("fp8").is_none());
        assert!(lookup("r0").is_none());
        assert!(lookup("").is_none());
        assert!(lookup("a").is_none());
    }
}

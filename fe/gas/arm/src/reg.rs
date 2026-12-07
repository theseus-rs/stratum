//! The ARM (A32/T32) register model and name lookup.
//!
//! Models the 16 general-purpose registers (`r0`..`r15` plus aliases `sp`, `lr`, `pc`, `ip`,
//! `fp`, `sl`, `sb`) as well as VFP/NEON registers (`s0`..`s31`, `d0`..`d31`, `q0`..`q15`).

/// The architectural register bank of a [`Register`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RegBank {
    Gpr,
    FpS,
    FpD,
    FpQ,
}

/// A decoded ARM register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    name: &'static str,
    number: u8,
    bank: RegBank,
    writeback: bool,
}

impl Register {
    /// Returns the canonical spelling of the register.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// Returns the register's architectural number.
    #[must_use]
    pub const fn number(self) -> u8 {
        self.number
    }

    /// Returns `true` if this is the stack pointer `r13`/`sp`.
    #[must_use]
    pub const fn is_stack_pointer(self) -> bool {
        matches!(self.bank, RegBank::Gpr) && self.number == 13
    }

    pub(crate) const fn bank(self) -> RegBank {
        self.bank
    }

    pub(crate) const fn is_gpr(self) -> bool {
        matches!(self.bank, RegBank::Gpr)
    }

    pub(crate) const fn writeback(self) -> bool {
        self.writeback
    }

    pub(crate) const fn with_writeback(mut self) -> Self {
        self.writeback = true;
        self
    }
}

const fn make(name: &'static str, number: u8, bank: RegBank) -> Register {
    Register {
        name,
        number,
        bank,
        writeback: false,
    }
}

const R_NAMES: [&str; 16] = [
    "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
    "r15",
];
const S_NAMES: [&str; 32] = [
    "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "s12", "s13", "s14",
    "s15", "s16", "s17", "s18", "s19", "s20", "s21", "s22", "s23", "s24", "s25", "s26", "s27",
    "s28", "s29", "s30", "s31",
];
const D_NAMES: [&str; 32] = [
    "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14",
    "d15", "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23", "d24", "d25", "d26", "d27",
    "d28", "d29", "d30", "d31",
];
const Q_NAMES: [&str; 16] = [
    "q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q9", "q10", "q11", "q12", "q13", "q14",
    "q15",
];

fn parse_index(digits: &str, max: usize) -> Option<u8> {
    if digits.is_empty() || (digits.len() > 1 && digits.starts_with('0')) {
        return None;
    }
    let idx: usize = digits.parse().ok()?;
    if idx <= max {
        u8::try_from(idx).ok()
    } else {
        None
    }
}

/// Looks up a register by its spelling (case-insensitive).
#[must_use]
pub(crate) fn lookup(name: &str) -> Option<Register> {
    if name.eq_ignore_ascii_case("sp") {
        return Some(make("sp", 13, RegBank::Gpr));
    }
    if name.eq_ignore_ascii_case("lr") {
        return Some(make("lr", 14, RegBank::Gpr));
    }
    if name.eq_ignore_ascii_case("pc") {
        return Some(make("pc", 15, RegBank::Gpr));
    }
    if name.eq_ignore_ascii_case("ip") {
        return Some(make("ip", 12, RegBank::Gpr));
    }
    if name.eq_ignore_ascii_case("fp") {
        return Some(make("fp", 11, RegBank::Gpr));
    }
    if name.eq_ignore_ascii_case("sl") {
        return Some(make("sl", 10, RegBank::Gpr));
    }
    if name.eq_ignore_ascii_case("sb") {
        return Some(make("sb", 9, RegBank::Gpr));
    }
    let mut chars = name.chars();
    let prefix = chars.next()?.to_ascii_lowercase();
    let rest = chars.as_str();
    match prefix {
        'r' => {
            let idx = parse_index(rest, 15)?;
            Some(make(R_NAMES.get(usize::from(idx))?, idx, RegBank::Gpr))
        }
        's' => {
            let idx = parse_index(rest, 31)?;
            Some(make(S_NAMES.get(usize::from(idx))?, idx, RegBank::FpS))
        }
        'd' => {
            let idx = parse_index(rest, 31)?;
            Some(make(D_NAMES.get(usize::from(idx))?, idx, RegBank::FpD))
        }
        'q' => {
            let idx = parse_index(rest, 15)?;
            Some(make(Q_NAMES.get(usize::from(idx))?, idx, RegBank::FpQ))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{RegBank, lookup};
    use crate::alloc_prelude::*;

    #[test]
    fn known_registers_resolve() {
        let r0 = lookup("r0").unwrap();
        assert_eq!(r0.name(), "r0");
        assert_eq!(r0.number(), 0);
        assert!(r0.is_gpr());
        assert_eq!(r0.bank(), RegBank::Gpr);
        assert!(!r0.is_stack_pointer());
        assert!(!r0.writeback());
        assert!(r0.with_writeback().writeback());
        assert_ne!(format!("{r0:?}"), "");
    }

    #[test]
    fn aliases_and_vfp_resolve() {
        assert_eq!(lookup("sp").unwrap().number(), 13);
        assert_eq!(lookup("lr").unwrap().number(), 14);
        assert_eq!(lookup("pc").unwrap().number(), 15);
        assert_eq!(lookup("ip").unwrap().number(), 12);
        assert_eq!(lookup("fp").unwrap().number(), 11);
        assert_eq!(lookup("sl").unwrap().number(), 10);
        assert_eq!(lookup("sb").unwrap().number(), 9);
        assert!(lookup("sp").unwrap().is_stack_pointer());
        assert!(lookup("r13").unwrap().is_stack_pointer());
        assert_eq!(lookup("s15").unwrap().bank(), RegBank::FpS);
        assert_eq!(lookup("d7").unwrap().bank(), RegBank::FpD);
        assert_eq!(lookup("q3").unwrap().bank(), RegBank::FpQ);
    }

    #[test]
    fn unknown_register_is_none() {
        assert!(lookup("r").is_none());
        assert!(lookup("r16").is_none());
        assert!(lookup("r00").is_none());
        assert!(lookup("s32").is_none());
        assert!(lookup("d32").is_none());
        assert!(lookup("q16").is_none());
        assert!(lookup("nope").is_none());
        assert!(lookup("").is_none());
    }
}

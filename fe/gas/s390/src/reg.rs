//! IBM z/Architecture register parsing.

/// Architectural register class in s390 / s390x GAS syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegClass {
    /// General-purpose register (`%r0..%r15`, `r0..r15`).
    Gpr,
    /// Floating-point register (`%f0..%f15`).
    Fpr,
    /// Vector register (`%v0..%v31`).
    Vr,
    /// Access register (`%a0..%a15`).
    Ar,
    /// Control register (`%c0..%c15`).
    Cr,
}

/// A parsed z/Architecture register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    /// Register bank/class.
    pub class: RegClass,
    /// Architectural register number (`0..=15`, or `0..=31` for vector registers).
    pub index: u8,
}

impl Register {
    /// Creates a new register descriptor.
    #[must_use]
    pub const fn new(class: RegClass, index: u8) -> Self {
        Self { class, index }
    }
}

/// Parses an s390 / s390x register name.
///
/// Accepts `%r0..%r15` (or bare `r0..r15`), `%f0..%f15`, `%v0..%v31`, `%a0..%a15`, `%c0..%c15`.
#[must_use]
pub fn parse(text: &str) -> Option<Register> {
    let trimmed = text.trim();
    let has_percent = trimmed.starts_with('%');
    let lower = trimmed.trim_start_matches('%').to_ascii_lowercase();
    let mut chars = lower.chars();
    let prefix = chars.next()?;
    let index = chars.as_str().parse::<u8>().ok()?;
    match prefix {
        'r' if index < 16 => Some(Register::new(RegClass::Gpr, index)),
        'f' if has_percent && index < 16 => Some(Register::new(RegClass::Fpr, index)),
        'v' if has_percent && index < 32 => Some(Register::new(RegClass::Vr, index)),
        'a' if has_percent && index < 16 => Some(Register::new(RegClass::Ar, index)),
        'c' if has_percent && index < 16 => Some(Register::new(RegClass::Cr, index)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{RegClass, Register, parse};

    #[test]
    fn parses_all_s390_register_classes() {
        for (name, expected) in [
            ("%r0", Register::new(RegClass::Gpr, 0)),
            ("R15", Register::new(RegClass::Gpr, 15)),
            ("%f0", Register::new(RegClass::Fpr, 0)),
            ("%f15", Register::new(RegClass::Fpr, 15)),
            ("%v0", Register::new(RegClass::Vr, 0)),
            ("%v31", Register::new(RegClass::Vr, 31)),
            ("%a0", Register::new(RegClass::Ar, 0)),
            ("%a15", Register::new(RegClass::Ar, 15)),
            ("%c0", Register::new(RegClass::Cr, 0)),
            ("%c15", Register::new(RegClass::Cr, 15)),
        ] {
            assert_eq!(parse(name), Some(expected), "{name}");
        }
        for bad in [
            "", "%", "r", "rx", "r16", "%r16", "f0", "%f16", "v0", "%v32", "a0", "%a16", "c0",
            "%c16", "%x0",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}

//! SPARC V8/V9 register parsing and architectural encoding helpers.

/// Architectural register class in SPARC GAS syntax.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegClass {
    /// Integer general-purpose register (`%g0..%g7`, `%o0..%o7`, `%l0..%l7`, `%i0..%i7`, `%sp`, `%fp`, `%r0..%r31`).
    Gpr,
    /// Floating-point register (`%f0..%f63`).
    Fpr,
    /// Integer condition-code register (`%icc` = 0, `%xcc` = 2).
    Icc,
    /// Floating-point condition-code register (`%fcc0..%fcc3`).
    Fcc,
    /// Ancillary state register (`%y`, `%ccr`, `%asi`, `%tick`, `%pc`, `%fprs`, `%asr0..%asr31`).
    Asr,
    /// Floating-point state register (`%fsr`).
    Fsr,
    /// Privileged register (`%tpc`..`%ver`, `%pr0..%pr14`).
    Pr,
}

/// A parsed SPARC register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    /// Register bank/class.
    pub class: RegClass,
    /// Architectural register number within `class`.
    pub index: u8,
}

impl Register {
    /// Creates a new parsed register.
    #[must_use]
    pub const fn new(class: RegClass, index: u8) -> Self {
        Self { class, index }
    }

    /// Encodes a SPARC double/quad floating-point register number (`0..=62`, even)
    /// into its 5-bit architectural field (`((n & 0x1e) | ((n >> 5) & 1))`).
    #[must_use]
    pub const fn fp_double_bits(self) -> Option<u8> {
        if matches!(self.class, RegClass::Fpr) && self.index < 64 && self.index.is_multiple_of(2) {
            Some((self.index & 0x1e) | ((self.index >> 5) & 1))
        } else {
            None
        }
    }

    /// Encodes a SPARC quad floating-point register number (`0..=60`, multiple of 4)
    /// into its 5-bit architectural field.
    #[must_use]
    pub const fn fp_quad_bits(self) -> Option<u8> {
        if matches!(self.class, RegClass::Fpr) && self.index < 64 && self.index.is_multiple_of(4) {
            Some((self.index & 0x1c) | ((self.index >> 5) & 1))
        } else {
            None
        }
    }
}

/// Parses a SPARC V8/V9 register name.
///
/// Accepts `%` or `$` prefixed names for all classes, and bare GPR names (`g0..g7`,
/// `o0..o7`, `l0..l7`, `i0..i7`, `r0..r31`, `sp`, `fp`) for backwards compatibility.
#[must_use]
pub fn parse(text: &str) -> Option<Register> {
    let trimmed = text.trim();
    let has_sigil = trimmed.starts_with(['%', '$']);
    let lower = trimmed.trim_start_matches(['%', '$']).to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }

    if let Some(gpr) = parse_gpr(&lower) {
        return Some(Register::new(RegClass::Gpr, gpr));
    }

    if !has_sigil {
        return None;
    }

    parse_prefixed(&lower)
}

fn parse_gpr(lower: &str) -> Option<u8> {
    match lower {
        "sp" => return Some(14),
        "fp" => return Some(30),
        _ => {}
    }
    if let Some(raw) = lower.strip_prefix('r') {
        let value = raw.parse::<u8>().ok()?;
        return (value < 32).then_some(value);
    }
    let mut chars = lower.chars();
    let prefix = chars.next()?;
    let value = chars.as_str().parse::<u8>().ok()?;
    let base = match prefix {
        'g' if value < 8 => 0,
        'o' if value < 8 => 8,
        'l' if value < 8 => 16,
        'i' if value < 8 => 24,
        _ => return None,
    };
    Some(base + value)
}

fn parse_prefixed(lower: &str) -> Option<Register> {
    if let Some(raw) = lower.strip_prefix("fcc") {
        let index = raw.parse::<u8>().ok()?;
        return (index < 4).then_some(Register::new(RegClass::Fcc, index));
    }
    if let Some(raw) = lower.strip_prefix('f')
        && raw != "sr"
        && raw != "prs"
        && raw != "q"
    {
        let index = raw.parse::<u8>().ok()?;
        return (index < 64).then_some(Register::new(RegClass::Fpr, index));
    }
    if let Some(raw) = lower.strip_prefix("asr") {
        let index = raw.parse::<u8>().ok()?;
        return (index < 32).then_some(Register::new(RegClass::Asr, index));
    }
    if let Some(raw) = lower.strip_prefix("pr") {
        let index = raw.parse::<u8>().ok()?;
        return (index <= 14).then_some(Register::new(RegClass::Pr, index));
    }
    match lower {
        "icc" => Some(Register::new(RegClass::Icc, 0)),
        "xcc" => Some(Register::new(RegClass::Icc, 2)),
        "y" => Some(Register::new(RegClass::Asr, 0)),
        "ccr" => Some(Register::new(RegClass::Asr, 2)),
        "asi" => Some(Register::new(RegClass::Asr, 3)),
        "tick" => Some(Register::new(RegClass::Asr, 4)),
        "pc" => Some(Register::new(RegClass::Asr, 5)),
        "fprs" => Some(Register::new(RegClass::Asr, 6)),
        "fsr" => Some(Register::new(RegClass::Fsr, 0)),
        "tpc" => Some(Register::new(RegClass::Pr, 0)),
        "tnpc" => Some(Register::new(RegClass::Pr, 1)),
        "tstate" => Some(Register::new(RegClass::Pr, 2)),
        "tt" => Some(Register::new(RegClass::Pr, 3)),
        "tba" => Some(Register::new(RegClass::Pr, 5)),
        "pstate" => Some(Register::new(RegClass::Pr, 6)),
        "tl" => Some(Register::new(RegClass::Pr, 7)),
        "pil" => Some(Register::new(RegClass::Pr, 8)),
        "cwp" => Some(Register::new(RegClass::Pr, 9)),
        "cansave" => Some(Register::new(RegClass::Pr, 10)),
        "canrestore" => Some(Register::new(RegClass::Pr, 11)),
        "cleanwin" => Some(Register::new(RegClass::Pr, 12)),
        "otherwin" => Some(Register::new(RegClass::Pr, 13)),
        "wstate" => Some(Register::new(RegClass::Pr, 14)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{RegClass, Register, parse};

    #[test]
    fn parses_all_sparc_register_classes() {
        for (name, expected) in [
            ("%g0", Register::new(RegClass::Gpr, 0)),
            ("%g7", Register::new(RegClass::Gpr, 7)),
            ("%o0", Register::new(RegClass::Gpr, 8)),
            ("%o7", Register::new(RegClass::Gpr, 15)),
            ("%sp", Register::new(RegClass::Gpr, 14)),
            ("%l0", Register::new(RegClass::Gpr, 16)),
            ("%l7", Register::new(RegClass::Gpr, 23)),
            ("%i0", Register::new(RegClass::Gpr, 24)),
            ("%i7", Register::new(RegClass::Gpr, 31)),
            ("$FP", Register::new(RegClass::Gpr, 30)),
            ("r31", Register::new(RegClass::Gpr, 31)),
            ("g7", Register::new(RegClass::Gpr, 7)),
            ("%f0", Register::new(RegClass::Fpr, 0)),
            ("%f31", Register::new(RegClass::Fpr, 31)),
            ("%f62", Register::new(RegClass::Fpr, 62)),
            ("%icc", Register::new(RegClass::Icc, 0)),
            ("%xcc", Register::new(RegClass::Icc, 2)),
            ("%fcc0", Register::new(RegClass::Fcc, 0)),
            ("%fcc3", Register::new(RegClass::Fcc, 3)),
            ("%y", Register::new(RegClass::Asr, 0)),
            ("%ccr", Register::new(RegClass::Asr, 2)),
            ("%asi", Register::new(RegClass::Asr, 3)),
            ("%tick", Register::new(RegClass::Asr, 4)),
            ("%pc", Register::new(RegClass::Asr, 5)),
            ("%fprs", Register::new(RegClass::Asr, 6)),
            ("%asr16", Register::new(RegClass::Asr, 16)),
            ("%fsr", Register::new(RegClass::Fsr, 0)),
            ("%tpc", Register::new(RegClass::Pr, 0)),
            ("%tnpc", Register::new(RegClass::Pr, 1)),
            ("%tstate", Register::new(RegClass::Pr, 2)),
            ("%tt", Register::new(RegClass::Pr, 3)),
            ("%tba", Register::new(RegClass::Pr, 5)),
            ("%pstate", Register::new(RegClass::Pr, 6)),
            ("%tl", Register::new(RegClass::Pr, 7)),
            ("%pil", Register::new(RegClass::Pr, 8)),
            ("%cwp", Register::new(RegClass::Pr, 9)),
            ("%cansave", Register::new(RegClass::Pr, 10)),
            ("%canrestore", Register::new(RegClass::Pr, 11)),
            ("%cleanwin", Register::new(RegClass::Pr, 12)),
            ("%otherwin", Register::new(RegClass::Pr, 13)),
            ("%wstate", Register::new(RegClass::Pr, 14)),
            ("%pr14", Register::new(RegClass::Pr, 14)),
        ] {
            assert_eq!(parse(name), Some(expected), "{name}");
        }

        for invalid in [
            "", "%", "r32", "rno", "g8", "o8", "l8", "i8", "x0", "g", "icc", "f0", "%f64", "%fcc4",
            "%asr32", "%pr15", "%fq", "%bogus",
        ] {
            assert_eq!(parse(invalid), None, "{invalid}");
        }

        assert_eq!(Register::new(RegClass::Fpr, 0).fp_double_bits(), Some(0));
        assert_eq!(Register::new(RegClass::Fpr, 32).fp_double_bits(), Some(1));
        assert_eq!(Register::new(RegClass::Fpr, 62).fp_double_bits(), Some(31));
        assert_eq!(Register::new(RegClass::Fpr, 3).fp_double_bits(), None);
        assert_eq!(Register::new(RegClass::Fpr, 64).fp_double_bits(), None);
        assert_eq!(Register::new(RegClass::Gpr, 0).fp_double_bits(), None);
        assert_eq!(Register::new(RegClass::Fpr, 36).fp_quad_bits(), Some(5));
        assert_eq!(Register::new(RegClass::Fpr, 2).fp_quad_bits(), None);
        assert_eq!(Register::new(RegClass::Fpr, 64).fp_quad_bits(), None);
    }
}

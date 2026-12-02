//! The `AArch64` register model and name lookup.
//!
//! Models general-purpose registers (`x0..x30`, `w0..w30`, `lr`, `fp`, `sp`, `wsp`, `xzr`,
//! `wzr`), scalar FP/SIMD registers (`b0..b31`, `h0..h31`, `s0..s31`, `d0..d31`, `q0..q31`),
//! vector registers (`v0..v31` with optional arrangement such as `.8b`/`.16b`/`.4h`/`.8h`/`.2s`/
//! `.4s`/`.2d`), and SVE vector/predicate registers (`z0..z31`, `p0..p15`).

/// The role and bank a [`Register`] belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegKind {
    /// A general-purpose register (`x0`/`w0` .. `x30`/`w30`).
    Gpr,
    /// The stack pointer (`sp`/`wsp`), encoded as register number `31`.
    Sp,
    /// The zero register (`xzr`/`wzr`), encoded as register number `31`.
    Zr,
    /// An 8-bit scalar FP/SIMD register (`b0`..`b31`).
    FpB,
    /// A 16-bit scalar FP/SIMD register (`h0`..`h31`).
    FpH,
    /// A 32-bit scalar FP/SIMD register (`s0`..`s31`).
    FpS,
    /// A 64-bit scalar FP/SIMD register (`d0`..`d31`).
    FpD,
    /// A 128-bit scalar FP/SIMD register (`q0`..`q31`).
    FpQ,
    /// An Advanced SIMD vector register (`v0`..`v31`).
    Vec,
    /// An SVE scalable vector register (`z0`..`z31`).
    SveZ,
    /// An SVE predicate register (`p0`..`p15`).
    SveP,
}

/// Vector lane arrangement specifier (e.g. `.16b`, `.4s`, `.2d`, or SVE `.s`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Arrangement {
    B8,
    B16,
    H4,
    H8,
    S2,
    S4,
    D1,
    D2,
    B,
    H,
    S,
    D,
}

impl Arrangement {
    pub(crate) fn parse(s: &str) -> Option<Self> {
        match s {
            "8b" | "8B" => Some(Self::B8),
            "16b" | "16B" => Some(Self::B16),
            "4h" | "4H" => Some(Self::H4),
            "8h" | "8H" => Some(Self::H8),
            "2s" | "2S" => Some(Self::S2),
            "4s" | "4S" => Some(Self::S4),
            "1d" | "1D" => Some(Self::D1),
            "2d" | "2D" => Some(Self::D2),
            "b" | "B" => Some(Self::B),
            "h" | "H" => Some(Self::H),
            "s" | "S" => Some(Self::S),
            "d" | "D" => Some(Self::D),
            _ => None,
        }
    }

    /// Returns `(Q, size)` bits for standard NEON vector arrangements.
    pub(crate) const fn q_size(self) -> Option<(u32, u32)> {
        match self {
            Self::B8 => Some((0, 0)),
            Self::B16 => Some((1, 0)),
            Self::H4 => Some((0, 1)),
            Self::H8 => Some((1, 1)),
            Self::S2 => Some((0, 2)),
            Self::S4 => Some((1, 2)),
            Self::D1 => Some((0, 3)),
            Self::D2 => Some((1, 3)),
            Self::B | Self::H | Self::S | Self::D => None,
        }
    }
}

/// A decoded `AArch64` register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Register {
    name: &'static str,
    enc: u8,
    is64: bool,
    kind: RegKind,
    arrangement: Option<Arrangement>,
    list_len: u8,
}

impl Register {
    /// Returns the canonical lower-case spelling of the register.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// Returns the 5-bit encoding value of the register (`0` .. `31`).
    #[must_use]
    pub const fn enc(self) -> u8 {
        self.enc
    }

    /// Returns `true` for a 64-bit (`x`-form) register, `false` for a 32-bit (`w`-form) one.
    #[must_use]
    pub const fn is64(self) -> bool {
        self.is64
    }

    /// Returns the operand width of the register in bits.
    #[must_use]
    pub const fn width(self) -> u16 {
        match self.kind {
            RegKind::Gpr | RegKind::Sp | RegKind::Zr => {
                if self.is64 {
                    64
                } else {
                    32
                }
            }
            RegKind::FpB => 8,
            RegKind::FpH | RegKind::SveP => 16,
            RegKind::FpS => 32,
            RegKind::FpD => 64,
            RegKind::FpQ | RegKind::Vec | RegKind::SveZ => 128,
        }
    }

    /// Returns the register's role kind.
    #[must_use]
    pub const fn kind(self) -> RegKind {
        self.kind
    }

    /// Returns `true` for a general-purpose register (`x0`/`w0` .. `x30`/`w30`).
    #[must_use]
    pub const fn is_gpr(self) -> bool {
        matches!(self.kind, RegKind::Gpr)
    }

    /// Returns `true` for the stack pointer (`sp`/`wsp`).
    #[must_use]
    pub const fn is_sp(self) -> bool {
        matches!(self.kind, RegKind::Sp)
    }

    /// Returns `true` for the zero register (`xzr`/`wzr`).
    #[must_use]
    pub const fn is_zr(self) -> bool {
        matches!(self.kind, RegKind::Zr)
    }

    pub(crate) const fn is_int_reg(self) -> bool {
        matches!(self.kind, RegKind::Gpr | RegKind::Sp | RegKind::Zr)
    }

    pub(crate) const fn is_fp_scalar(self) -> bool {
        matches!(
            self.kind,
            RegKind::FpB | RegKind::FpH | RegKind::FpS | RegKind::FpD | RegKind::FpQ
        )
    }

    pub(crate) const fn arrangement(self) -> Option<Arrangement> {
        self.arrangement
    }

    pub(crate) const fn with_arrangement(mut self, arrangement: Arrangement) -> Self {
        self.arrangement = Some(arrangement);
        self
    }

    pub(crate) const fn list_len(self) -> u8 {
        self.list_len
    }

    pub(crate) const fn with_list_len(mut self, list_len: u8) -> Self {
        self.list_len = list_len;
        self
    }
}

const fn make_reg(name: &'static str, enc: u8, is64: bool, kind: RegKind) -> Register {
    Register {
        name,
        enc,
        is64,
        kind,
        arrangement: None,
        list_len: 0,
    }
}

const X_NAMES: [&str; 31] = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30",
];
const W_NAMES: [&str; 31] = [
    "w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7", "w8", "w9", "w10", "w11", "w12", "w13", "w14",
    "w15", "w16", "w17", "w18", "w19", "w20", "w21", "w22", "w23", "w24", "w25", "w26", "w27",
    "w28", "w29", "w30",
];
const B_NAMES: [&str; 32] = [
    "b0", "b1", "b2", "b3", "b4", "b5", "b6", "b7", "b8", "b9", "b10", "b11", "b12", "b13", "b14",
    "b15", "b16", "b17", "b18", "b19", "b20", "b21", "b22", "b23", "b24", "b25", "b26", "b27",
    "b28", "b29", "b30", "b31",
];
const H_NAMES: [&str; 32] = [
    "h0", "h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9", "h10", "h11", "h12", "h13", "h14",
    "h15", "h16", "h17", "h18", "h19", "h20", "h21", "h22", "h23", "h24", "h25", "h26", "h27",
    "h28", "h29", "h30", "h31",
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
const Q_NAMES: [&str; 32] = [
    "q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7", "q8", "q9", "q10", "q11", "q12", "q13", "q14",
    "q15", "q16", "q17", "q18", "q19", "q20", "q21", "q22", "q23", "q24", "q25", "q26", "q27",
    "q28", "q29", "q30", "q31",
];
const V_NAMES: [&str; 32] = [
    "v0", "v1", "v2", "v3", "v4", "v5", "v6", "v7", "v8", "v9", "v10", "v11", "v12", "v13", "v14",
    "v15", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26", "v27",
    "v28", "v29", "v30", "v31",
];
const Z_NAMES: [&str; 32] = [
    "z0", "z1", "z2", "z3", "z4", "z5", "z6", "z7", "z8", "z9", "z10", "z11", "z12", "z13", "z14",
    "z15", "z16", "z17", "z18", "z19", "z20", "z21", "z22", "z23", "z24", "z25", "z26", "z27",
    "z28", "z29", "z30", "z31",
];
const P_NAMES: [&str; 16] = [
    "p0", "p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10", "p11", "p12", "p13", "p14",
    "p15",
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

/// Looks up a register by spelling (including optional `.arrangement` on `v`/`z` registers).
#[must_use]
pub(crate) fn lookup(name: &str) -> Option<Register> {
    if let Some((base, suffix)) = name.split_once('.') {
        let reg = lookup_plain(base)?;
        if !matches!(reg.kind, RegKind::Vec | RegKind::SveZ) {
            return None;
        }
        let arr = Arrangement::parse(suffix)?;
        return Some(reg.with_arrangement(arr));
    }
    lookup_plain(name)
}

fn lookup_bank(rest: &str, names: &[&'static str], is64: bool, kind: RegKind) -> Option<Register> {
    let idx = parse_index(rest, names.len() - 1)?;
    Some(make_reg(names.get(usize::from(idx))?, idx, is64, kind))
}

fn lookup_plain(name: &str) -> Option<Register> {
    if name.eq_ignore_ascii_case("sp") {
        return Some(make_reg("sp", 31, true, RegKind::Sp));
    }
    if name.eq_ignore_ascii_case("wsp") {
        return Some(make_reg("wsp", 31, false, RegKind::Sp));
    }
    if name.eq_ignore_ascii_case("xzr") {
        return Some(make_reg("xzr", 31, true, RegKind::Zr));
    }
    if name.eq_ignore_ascii_case("wzr") {
        return Some(make_reg("wzr", 31, false, RegKind::Zr));
    }
    if name.eq_ignore_ascii_case("lr") {
        return Some(make_reg("lr", 30, true, RegKind::Gpr));
    }
    if name.eq_ignore_ascii_case("fp") {
        return Some(make_reg("fp", 29, true, RegKind::Gpr));
    }
    let mut chars = name.chars();
    let prefix = chars.next()?.to_ascii_lowercase();
    let rest = chars.as_str();
    match prefix {
        'x' => lookup_bank(rest, &X_NAMES, true, RegKind::Gpr),
        'w' => lookup_bank(rest, &W_NAMES, false, RegKind::Gpr),
        'b' => lookup_bank(rest, &B_NAMES, false, RegKind::FpB),
        'h' => lookup_bank(rest, &H_NAMES, false, RegKind::FpH),
        's' => lookup_bank(rest, &S_NAMES, false, RegKind::FpS),
        'd' => lookup_bank(rest, &D_NAMES, true, RegKind::FpD),
        'q' => lookup_bank(rest, &Q_NAMES, true, RegKind::FpQ),
        'v' => lookup_bank(rest, &V_NAMES, true, RegKind::Vec),
        'z' => lookup_bank(rest, &Z_NAMES, true, RegKind::SveZ),
        'p' => lookup_bank(rest, &P_NAMES, false, RegKind::SveP),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Arrangement, RegKind, lookup};
    use crate::alloc_prelude::*;

    #[test]
    fn known_registers_resolve() {
        let x0 = lookup("x0").unwrap();
        assert_eq!(x0.name(), "x0");
        assert_eq!(x0.enc(), 0);
        assert!(x0.is64());
        assert_eq!(x0.width(), 64);
        assert_eq!(x0.kind(), RegKind::Gpr);
        assert!(x0.is_gpr());
        assert!(x0.is_int_reg());
        assert!(!x0.is_sp());
        assert!(!x0.is_zr());
        assert!(!x0.is_fp_scalar());
        assert_ne!(format!("{x0:?}"), "");
        assert_ne!(format!("{:?}", x0.kind()), "");

        let w5 = lookup("w5").unwrap();
        assert!(!w5.is64());
        assert_eq!(w5.width(), 32);
        assert_eq!(w5.enc(), 5);
    }

    #[test]
    fn fp_simd_and_sve_registers_resolve() {
        assert_eq!(lookup("b0").unwrap().width(), 8);
        assert!(lookup("b0").unwrap().is_fp_scalar());
        assert_eq!(lookup("h1").unwrap().width(), 16);
        assert_eq!(lookup("s2").unwrap().width(), 32);
        assert_eq!(lookup("d3").unwrap().width(), 64);
        assert_eq!(lookup("q4").unwrap().width(), 128);
        let v0 = lookup("v0.16b").unwrap();
        assert_eq!(v0.kind(), RegKind::Vec);
        assert_eq!(v0.width(), 128);
        assert_eq!(v0.arrangement(), Some(Arrangement::B16));
        assert_eq!(Arrangement::B16.q_size(), Some((1, 0)));
        assert_eq!(Arrangement::B8.q_size(), Some((0, 0)));
        assert_eq!(Arrangement::H4.q_size(), Some((0, 1)));
        assert_eq!(Arrangement::H8.q_size(), Some((1, 1)));
        assert_eq!(Arrangement::S2.q_size(), Some((0, 2)));
        assert_eq!(Arrangement::S4.q_size(), Some((1, 2)));
        assert_eq!(Arrangement::D1.q_size(), Some((0, 3)));
        assert_eq!(Arrangement::D2.q_size(), Some((1, 3)));
        assert_eq!(Arrangement::S.q_size(), None);
        for spec in [
            "8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d", "b", "h", "s", "d",
        ] {
            assert!(Arrangement::parse(spec).is_some(), "{spec}");
        }
        assert!(Arrangement::parse("bad").is_none());
        let z7 = lookup("z7.s").unwrap();
        assert_eq!(z7.kind(), RegKind::SveZ);
        assert_eq!(z7.enc(), 7);
        assert_eq!(z7.arrangement(), Some(Arrangement::S));
        let p3 = lookup("p3").unwrap();
        assert_eq!(p3.kind(), RegKind::SveP);
        assert_eq!(p3.width(), 16);
        assert_eq!(p3.enc(), 3);
        let listed = v0.with_list_len(2);
        assert_eq!(listed.list_len(), 2);
    }

    #[test]
    fn special_registers_share_encoding_31() {
        let sp = lookup("sp").unwrap();
        assert_eq!(sp.enc(), 31);
        assert!(sp.is_sp());
        assert!(!sp.is_gpr());
        assert!(sp.is64());

        let wsp = lookup("wsp").unwrap();
        assert_eq!(wsp.enc(), 31);
        assert!(wsp.is_sp());
        assert!(!wsp.is64());

        let xzr = lookup("xzr").unwrap();
        assert_eq!(xzr.enc(), 31);
        assert!(xzr.is_zr());
        assert!(!xzr.is_gpr());

        let wzr = lookup("wzr").unwrap();
        assert!(wzr.is_zr());
        assert!(!wzr.is64());
    }

    #[test]
    fn aliases_and_unknowns() {
        let lr = lookup("lr").unwrap();
        assert_eq!(lr.enc(), 30);
        assert!(lr.is_gpr());
        let fp = lookup("fp").unwrap();
        assert_eq!(fp.enc(), 29);
        assert!(lookup("x").is_none());
        assert!(lookup("x31").is_none());
        assert!(lookup("x00").is_none());
        assert!(lookup("x0.16b").is_none());
        assert!(lookup("v0.bad").is_none());
        assert!(lookup("p16").is_none());
        assert!(lookup("nope").is_none());
        assert!(lookup("").is_none());
    }
}

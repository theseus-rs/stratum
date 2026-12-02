use alloc::format;
use alloc::string::String;
use stratum_asm::{AsmModule, Register, Result};

/// 4-bit architectural register unit identifiers.
pub const UNIT_CT: u8 = 0;
pub const UNIT_D0: u8 = 1;
pub const UNIT_D1: u8 = 2;
pub const UNIT_A0: u8 = 3;
pub const UNIT_A1: u8 = 4;
pub const UNIT_PC: u8 = 5;
pub const UNIT_PORT: u8 = 6;
pub const UNIT_TR: u8 = 7;
pub const UNIT_TT: u8 = 8;
pub const UNIT_FX: u8 = 9;

/// Parsed standard architectural register (4-bit unit + 5-bit register index).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ArchReg {
    pub unit: u8,
    pub index: u8,
}

/// Parsed DSP RAM pointer (`D0/D1` `AW/BW/AR/BR` `.0/.1`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DspRamPtr {
    pub du: u8,
    pub is_write: bool,
    pub sel: u8,
}

/// Parsed DSP accumulator (`AC0.0..3`, `AC1.0..3`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DspAcc {
    pub du: u8,
    pub index: u8,
}

/// Parsed DSP pointer or increment register (`D0/D1` `AR/AW/BR/BW/ARI/AWI/BRI/BWI` `.0/.1`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DspCtrlReg {
    pub du: u8,
    pub code: u8,
}

/// Returns the 64-bit partner unit for `D0`/`D1`/`A0`/`A1`.
pub const fn partner_unit(unit: u8) -> Option<u8> {
    match unit {
        UNIT_D0 => Some(UNIT_D1),
        UNIT_D1 => Some(UNIT_D0),
        UNIT_A0 => Some(UNIT_A1),
        UNIT_A1 => Some(UNIT_A0),
        _ => None,
    }
}

/// Checks whether `(first, second)` is a valid 64-bit partner register pair.
pub const fn is_partner_pair(first: ArchReg, second: ArchReg) -> bool {
    if let Some(pu) = partner_unit(first.unit) {
        let valid_idx = match first.unit {
            UNIT_A0 | UNIT_A1 => first.index <= 15,
            _ => first.index <= 31,
        };
        return valid_idx && second.unit == pu && second.index == first.index;
    }
    first.unit == UNIT_FX
        && second.unit == UNIT_FX
        && first.index < 15
        && second.index == first.index + 1
}

/// Condition code table `(primary, alias, code)`.
pub const CONDITIONS: &[(&str, Option<&str>, u8)] = &[
    ("a", None, 0x0),
    ("eq", Some("z"), 0x1),
    ("ne", Some("nz"), 0x2),
    ("cs", Some("lo"), 0x3),
    ("cc", Some("hs"), 0x4),
    ("mi", Some("n"), 0x5),
    ("pl", Some("nc"), 0x6),
    ("vs", None, 0x7),
    ("vc", None, 0x8),
    ("hi", None, 0x9),
    ("ls", None, 0xA),
    ("ge", None, 0xB),
    ("lt", None, 0xC),
    ("gt", None, 0xD),
    ("le", None, 0xE),
    ("nv", None, 0xF),
];

/// Parses a condition code suffix (primary or alias, lowercase).
pub fn parse_cond(text: &str) -> Option<u8> {
    for &(primary, alias, code) in CONDITIONS {
        if text == primary || alias == Some(text) {
            return Some(code);
        }
    }
    None
}

/// Returns the canonical lowercase condition suffix for a 4-bit code.
pub fn cond_name(code: u8) -> &'static str {
    CONDITIONS
        .get(usize::from(code))
        .map_or("a", |&(primary, _, _)| primary)
}

/// Converts a 4-bit unit (`A1`/`D0`/`D1`/`A0`) to its compact 2-bit `BU2`/`DU2` code.
pub const fn unit_to_bu2(unit: u8) -> Option<u8> {
    match unit {
        UNIT_A1 => Some(0),
        UNIT_D0 => Some(1),
        UNIT_D1 => Some(2),
        UNIT_A0 => Some(3),
        _ => None,
    }
}

/// Converts a compact 2-bit `BU2`/`DU2` code back to a 4-bit unit.
pub const fn bu2_to_unit(bu2: u8) -> u8 {
    match bu2 & 3 {
        0 => UNIT_A1,
        1 => UNIT_D0,
        2 => UNIT_D1,
        _ => UNIT_A0,
    }
}

/// Encodes a cross-unit `O2R` 2-bit selector for `src_unit` executing on `exec_unit`.
pub const fn encode_o2r(exec_unit: u8, src_unit: u8) -> Option<u8> {
    match (exec_unit, src_unit) {
        (UNIT_D0 | UNIT_D1 | UNIT_A0, UNIT_A1) | (UNIT_A1, UNIT_D1) => Some(0),
        (UNIT_D0, UNIT_D1) | (UNIT_D1 | UNIT_A0 | UNIT_A1, UNIT_D0) => Some(1),
        (UNIT_D0 | UNIT_D1 | UNIT_A0 | UNIT_A1, UNIT_PORT) => Some(2),
        (UNIT_D0 | UNIT_D1 | UNIT_A1, UNIT_A0) | (UNIT_A0, UNIT_D1) => Some(3),
        _ => None,
    }
}

/// Decodes a 2-bit `O2R` selector for `exec_unit` back to the source 4-bit unit.
pub const fn decode_o2r(exec_unit: u8, o2r: u8) -> u8 {
    match (exec_unit, o2r & 3) {
        (UNIT_A1, 0) | (UNIT_D0, 1) | (UNIT_A0, 3) => UNIT_D1,
        (_, 0) => UNIT_A1,
        (_, 1) => UNIT_D0,
        (_, 2) => UNIT_PORT,
        (_, _) => UNIT_A0,
    }
}

const CT_REGS: &[(u8, &str)] = &[
    (0, "txenable"),
    (1, "txmode"),
    (2, "txstatus"),
    (3, "txrpt"),
    (4, "txtimer"),
    (5, "txl1start"),
    (6, "txl1end"),
    (7, "txl1count"),
    (8, "txl2start"),
    (9, "txl2end"),
    (10, "txl2count"),
    (11, "txbpobits"),
    (12, "txmrsize"),
    (13, "txtimeri"),
    (14, "txdrctrl"),
    (15, "txdrsize"),
    (16, "txcatch0"),
    (17, "txcatch1"),
    (18, "txcatch2"),
    (19, "txcatch3"),
    (20, "txdefr"),
    (21, "txcprs"),
    (23, "txintern0"),
    (28, "txdivtime"),
    (29, "txprivext"),
    (30, "txactcyc"),
    (31, "txidlecyc"),
];

const PORT_REGS: &[(u8, &str)] = &[
    (0, "rd"),
    (16, "ra"),
    (22, "ram8x32"),
    (23, "ram8x"),
    (24, "rabz"),
    (25, "rawz"),
    (26, "radz"),
    (28, "rabx"),
    (29, "rawx"),
    (30, "radx"),
    (31, "ramx"),
];

const TR_REGS: &[(u8, &str)] = &[
    (0, "txstat"),
    (1, "txmask"),
    (2, "txstati"),
    (3, "txmaski"),
    (4, "txpoll"),
    (5, "txgpioi"),
    (6, "txpolli"),
    (7, "txgpioo"),
];

const TT_REGS: &[(u8, &str)] = &[
    (0, "ttexec"),
    (1, "ttctrl"),
    (2, "ttmark"),
    (3, "ttrec"),
    (4, "gtexec"),
];

const NAMED_ALIASES: &[(&str, u8, u8)] = &[
    ("d0re0", UNIT_D0, 0),
    ("d0ar6", UNIT_D0, 1),
    ("d0ar4", UNIT_D0, 2),
    ("d0ar2", UNIT_D0, 3),
    ("d0frt", UNIT_D0, 4),
    ("d1re0", UNIT_D1, 0),
    ("d1ar5", UNIT_D1, 1),
    ("d1ar3", UNIT_D1, 2),
    ("d1ar1", UNIT_D1, 3),
    ("d1rtp", UNIT_D1, 4),
    ("a0stp", UNIT_A0, 0),
    ("a0frp", UNIT_A0, 1),
    ("cpc0", UNIT_A0, 16),
    ("a1gbp", UNIT_A1, 0),
    ("a1lbp", UNIT_A1, 1),
    ("cpc1", UNIT_A1, 16),
    ("pc", UNIT_PC, 0),
    ("pcx", UNIT_PC, 1),
    ("ram16x", UNIT_PORT, 31),
];

fn parse_numbered(text: &str, prefix: &str, max_inclusive: u8) -> Option<u8> {
    let digits = text.strip_prefix(prefix)?;
    let idx: u8 = digits.parse().ok()?;
    (idx <= max_inclusive).then_some(idx)
}

/// Parses a standard architectural register name (case-insensitive).
pub fn parse_arch_reg(name: &str) -> Option<ArchReg> {
    let lower = name.trim().to_ascii_lowercase();
    let s = lower.as_str();
    if let Some(idx) = parse_numbered(s, "d0.", 31) {
        return Some(ArchReg {
            unit: UNIT_D0,
            index: idx,
        });
    }
    if let Some(idx) = parse_numbered(s, "d1.", 31) {
        return Some(ArchReg {
            unit: UNIT_D1,
            index: idx,
        });
    }
    if let Some(idx) = parse_numbered(s, "a0.", 15) {
        return Some(ArchReg {
            unit: UNIT_A0,
            index: idx,
        });
    }
    if let Some(idx) = parse_numbered(s, "a1.", 15) {
        return Some(ArchReg {
            unit: UNIT_A1,
            index: idx,
        });
    }
    if let Some(idx) = parse_numbered(s, "fx.", 15) {
        return Some(ArchReg {
            unit: UNIT_FX,
            index: idx,
        });
    }
    for &(alias, unit, index) in NAMED_ALIASES {
        if s == alias {
            return Some(ArchReg { unit, index });
        }
    }
    for &(index, reg) in CT_REGS {
        if s == reg {
            return Some(ArchReg {
                unit: UNIT_CT,
                index,
            });
        }
    }
    for &(index, reg) in PORT_REGS {
        if s == reg {
            return Some(ArchReg {
                unit: UNIT_PORT,
                index,
            });
        }
    }
    for &(index, reg) in TR_REGS {
        if s == reg {
            return Some(ArchReg {
                unit: UNIT_TR,
                index,
            });
        }
    }
    for &(index, reg) in TT_REGS {
        if s == reg {
            return Some(ArchReg {
                unit: UNIT_TT,
                index,
            });
        }
    }
    None
}

/// Formats a canonical architectural register name if `(unit, index)` is architectural.
///
/// Callers pass 5-bit architectural register indices (`0..=31`).
pub fn format_arch_reg(unit: u8, index: u8) -> Option<String> {
    match unit {
        UNIT_CT => CT_REGS
            .iter()
            .find(|&&(i, _)| i == index)
            .map(|&(_, n)| String::from(n)),
        UNIT_D0 => Some(format!("d0.{index}")),
        UNIT_D1 => Some(format!("d1.{index}")),
        UNIT_A0 if index <= 15 => Some(format!("a0.{index}")),
        UNIT_A0 if index == 16 => Some(String::from("cpc0")),
        UNIT_A1 if index <= 15 => Some(format!("a1.{index}")),
        UNIT_A1 if index == 16 => Some(String::from("cpc1")),
        UNIT_PC if index == 0 => Some(String::from("pc")),
        UNIT_PC if index == 1 => Some(String::from("pcx")),
        UNIT_PORT => PORT_REGS
            .iter()
            .find(|&&(i, _)| i == index)
            .map(|&(_, n)| String::from(n)),
        UNIT_TR => TR_REGS
            .iter()
            .find(|&&(i, _)| i == index)
            .map(|&(_, n)| String::from(n)),
        UNIT_TT => TT_REGS
            .iter()
            .find(|&&(i, _)| i == index)
            .map(|&(_, n)| String::from(n)),
        UNIT_FX if index <= 15 => Some(format!("fx.{index}")),
        _ => None,
    }
}

/// Interns an architectural register into `module`.
pub fn make_arch_reg(module: &mut AsmModule, unit: u8, index: u8) -> Result<Option<Register>> {
    let Some(name) = format_arch_reg(unit, index) else {
        return Ok(None);
    };
    Ok(Some(Register {
        name: module.intern(&name)?,
        class: None,
        index: Some(u16::from(index)),
    }))
}

/// Interns an arbitrary register name into `module`.
pub fn make_named_reg(module: &mut AsmModule, name: &str, index: u8) -> Result<Register> {
    Ok(Register {
        name: module.intern(name)?,
        class: None,
        index: Some(u16::from(index)),
    })
}

/// Interns a register whose `(unit, index)` is already guaranteed valid (`D0/D1`, `A0/A1`, `FX`).
pub fn make_known_reg(module: &mut AsmModule, unit: u8, index: u8) -> Result<Register> {
    let prefix = match unit {
        UNIT_D0 => "d0",
        UNIT_D1 => "d1",
        UNIT_A0 => "a0",
        UNIT_A1 => "a1",
        _ => "fx",
    };
    make_named_reg(module, &format!("{prefix}.{index}"), index)
}

/// Parses a DSP accumulator (`AC0.0..3`, `AC1.0..3`, `AC0`, `AC1`).
pub fn parse_dsp_acc(name: &str) -> Option<DspAcc> {
    let lower = name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "ac0" => Some(DspAcc { du: 0, index: 0 }),
        "ac1" => Some(DspAcc { du: 1, index: 0 }),
        s => {
            if let Some(idx) = parse_numbered(s, "ac0.", 3) {
                Some(DspAcc { du: 0, index: idx })
            } else {
                parse_numbered(s, "ac1.", 3).map(|index| DspAcc { du: 1, index })
            }
        }
    }
}

/// Formats a canonical DSP accumulator name.
pub fn format_dsp_acc(du: u8, index: u8) -> String {
    format!("ac{du}.{index}")
}

/// Parses a DSP template register `T0..T9`, `TA..TF` (`0..=15`).
pub fn parse_template_reg(name: &str) -> Option<u8> {
    let lower = name.trim().to_ascii_lowercase();
    let digit = lower.strip_prefix('t')?;
    let [b] = digit.as_bytes() else {
        return None;
    };
    match *b {
        b'0'..=b'9' => Some(*b - b'0'),
        b'a'..=b'f' => Some(*b - b'a' + 10),
        _ => None,
    }
}

/// Formats a DSP template register `t0..t9`, `ta..tf`.
pub fn format_template_reg(idx: u8) -> String {
    let n = idx & 0xF;
    format!("t{n:x}")
}

/// Parses a DSP pointer or increment register (`D0/D1` `AR/AW/BR/BW/ARI/AWI/BRI/BWI` `.0/.1`).
pub fn parse_dsp_ctrl_reg(name: &str) -> Option<DspCtrlReg> {
    let lower = name.trim().to_ascii_lowercase();
    let (du, rest) = if let Some(r) = lower.strip_prefix("d0") {
        (0, r)
    } else {
        (1, lower.strip_prefix("d1")?)
    };
    let code = match rest {
        "ar.0" => 0x00,
        "ar.1" => 0x01,
        "aw.0" => 0x02,
        "aw.1" => 0x03,
        "br.0" => 0x04,
        "br.1" => 0x05,
        "bw.0" => 0x06,
        "bw.1" => 0x07,
        "ari.0" => 0x08,
        "ari.1" => 0x09,
        "awi.0" => 0x0A,
        "awi.1" => 0x0B,
        "bri.0" => 0x0C,
        "bri.1" => 0x0D,
        "bwi.0" => 0x0E,
        "bwi.1" => 0x0F,
        _ => return None,
    };
    Some(DspCtrlReg { du, code })
}

/// Formats a canonical DSP pointer or increment register (`code` in `0..=15`).
pub fn format_dsp_ctrl_reg(du: u8, code: u8) -> String {
    let kind = match code & 0x0F {
        0x00 => "ar.0",
        0x01 => "ar.1",
        0x02 => "aw.0",
        0x03 => "aw.1",
        0x04 => "br.0",
        0x05 => "br.1",
        0x06 => "bw.0",
        0x07 => "bw.1",
        0x08 => "ari.0",
        0x09 => "ari.1",
        0x0A => "awi.0",
        0x0B => "awi.1",
        0x0C => "bri.0",
        0x0D => "bri.1",
        0x0E => "bwi.0",
        _ => "bwi.1",
    };
    format!("d{du}{kind}")
}

/// Parses a DSP RAM pointer name (`D0AW.0`, `D0AW.1`, `D0BW.0`, `D0BW.1`, `D0AR.0`, ...).
pub fn parse_dsp_ram_ptr(name: &str) -> Option<DspRamPtr> {
    let lower = name.trim().to_ascii_lowercase();
    let (du, rest) = if let Some(r) = lower.strip_prefix("d0") {
        (0, r)
    } else {
        (1, lower.strip_prefix("d1")?)
    };
    match rest {
        "aw.0" => Some(DspRamPtr {
            du,
            is_write: true,
            sel: 0,
        }),
        "aw.1" => Some(DspRamPtr {
            du,
            is_write: true,
            sel: 1,
        }),
        "bw.0" => Some(DspRamPtr {
            du,
            is_write: true,
            sel: 2,
        }),
        "bw.1" => Some(DspRamPtr {
            du,
            is_write: true,
            sel: 3,
        }),
        "ar.0" => Some(DspRamPtr {
            du,
            is_write: false,
            sel: 0,
        }),
        "ar.1" => Some(DspRamPtr {
            du,
            is_write: false,
            sel: 1,
        }),
        "br.0" => Some(DspRamPtr {
            du,
            is_write: false,
            sel: 2,
        }),
        "br.1" => Some(DspRamPtr {
            du,
            is_write: false,
            sel: 3,
        }),
        _ => None,
    }
}

/// Formats a canonical DSP RAM pointer name.
pub fn format_dsp_ram_ptr(du: u8, is_write: bool, sel: u8) -> String {
    let kind = match (is_write, sel & 3) {
        (true, 0) => "aw.0",
        (true, 1) => "aw.1",
        (true, 2) => "bw.0",
        (true, _) => "bw.1",
        (false, 0) => "ar.0",
        (false, 1) => "ar.1",
        (false, 2) => "br.0",
        (false, _) => "br.1",
    };
    format!("d{du}{kind}")
}

/// Extracts a bitfield of up to 8 bits from `word` without truncating casts.
pub const fn bits_u8(word: u32, shift: u32, mask: u32) -> u8 {
    let [low, ..] = ((word >> shift) & mask).to_le_bytes();
    low
}

/// Sign-extends the low `bits` (in `1..=31`) of `val` into an `i32`.
pub const fn sign_extend(val: u32, bits: u32) -> i32 {
    let shift = 32 - bits;
    i32::from_le_bytes((val << shift).to_le_bytes()) >> shift
}

/// Masks a signed value to its low `bits` (in `1..=31`) bits.
pub const fn mask_signed(val: i32, bits: u32) -> u32 {
    u32::from_le_bytes(val.to_le_bytes()) & ((1_u32 << bits) - 1)
}

/// Checks if a name is the FPU accumulator `ACF.0`.
pub fn is_acf0(name: &str) -> bool {
    name.trim().eq_ignore_ascii_case("acf.0")
}

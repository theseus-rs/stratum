pub(crate) const CST4_VALUES: [i128; 14] = [0, 1, 2, 3, 4, -4, -1, 7, 8, 16, 32, 20, 12, 48];

pub(crate) fn encode_cst4(val: i128) -> Option<u16> {
    for (idx, &v) in CST4_VALUES.iter().enumerate() {
        if v == val {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "CST4_VALUES has 14 entries"
            )]
            return Some(idx as u16);
        }
    }
    None
}

pub(crate) const fn decode_cst4(code: u16) -> Option<i128> {
    match code {
        0 => Some(0),
        1 => Some(1),
        2 => Some(2),
        3 => Some(3),
        4 => Some(4),
        5 => Some(-4),
        6 => Some(-1),
        7 => Some(7),
        8 => Some(8),
        9 => Some(16),
        10 => Some(32),
        11 => Some(20),
        12 => Some(12),
        13 => Some(48),
        _ => None,
    }
}

pub(crate) const CC_NAMES: [&str; 14] = [
    "eq", "ne", "cs", "cc", "hi", "ls", "gt", "le", "fs", "fc", "lo", "hs", "lt", "ge",
];

pub(crate) const CMPB_CCS: &[u16] = &[0, 1, 4, 5, 6, 7, 10, 11, 12, 13];

pub(crate) const ZERO_OPS: &[(&str, u16)] = &[
    ("nop", 0x3002),
    ("retx", 0x3003),
    ("di", 0x3004),
    ("ei", 0x3005),
    ("wait", 0x3006),
    ("eiwait", 0x3007),
];

pub(crate) const ALU_OPS: &[(&str, u16)] = &[
    ("addu", 0x0),
    ("add", 0x1),
    ("addc", 0x2),
    ("and", 0x3),
    ("cmp", 0x4),
    ("mov", 0x5),
    ("or", 0x6),
    ("sub", 0x7),
    ("subc", 0x8),
    ("xor", 0x9),
    ("mul", 0xA),
];

pub(crate) const PREG_TABLE: &[(&str, u16)] = &[
    ("hi", 0x10),
    ("lo", 0x11),
    ("psr", 0x12),
    ("intbase", 0x13),
    ("isp", 0x14),
    ("cfg", 0x15),
    ("usp", 0x8F),
    ("uhi", 0x90),
    ("ulo", 0x91),
];

pub(crate) const EXCP_VECS: &[(&str, u16)] = &[
    ("nmi", 1),
    ("svc", 5),
    ("dvz", 6),
    ("flg", 7),
    ("bpt", 8),
    ("und", 10),
];

pub(crate) const EXT3008_OPS: &[(&str, u16)] = &[
    ("sextbw", 0x30),
    ("sextbd", 0x31),
    ("sextwd", 0x32),
    ("zextbw", 0x34),
    ("zextbd", 0x35),
    ("zextwd", 0x36),
    ("mulsbw", 0x3B),
    ("mulubw", 0x3C),
    ("mulswd", 0x3D),
    ("muluwd", 0x3E),
    ("bswap", 0x3F),
    ("macsb", 0x40),
    ("macub", 0x41),
    ("macqb", 0x42),
    ("macsw", 0x50),
    ("macuw", 0x51),
    ("macqw", 0x52),
    ("macsd", 0x60),
    ("macud", 0x61),
    ("macqd", 0x62),
    ("mullsd", 0x65),
    ("mullud", 0x66),
    ("maxsb", 0x80),
    ("minsb", 0x81),
    ("maxub", 0x82),
    ("minub", 0x83),
    ("absb", 0x84),
    ("negb", 0x85),
    ("cntl0b", 0x86),
    ("cntl1b", 0x87),
    ("popcntb", 0x88),
    ("rotlb", 0x89),
    ("rotrb", 0x8A),
    ("mulqb", 0x8B),
    ("addqb", 0x8C),
    ("subqb", 0x8D),
    ("cntlsb", 0x8E),
    ("maxsw", 0x90),
    ("minsw", 0x91),
    ("maxuw", 0x92),
    ("minuw", 0x93),
    ("absw", 0x94),
    ("negw", 0x95),
    ("cntl0w", 0x96),
    ("cntl1w", 0x97),
    ("popcntw", 0x98),
    ("rotlw", 0x99),
    ("rotrw", 0x9A),
    ("mulqw", 0x9B),
    ("addqw", 0x9C),
    ("subqw", 0x9D),
    ("cntlsw", 0x9E),
    ("maxsd", 0xA0),
    ("minsd", 0xA1),
    ("maxud", 0xA2),
    ("minud", 0xA3),
    ("absd", 0xA4),
    ("negd", 0xA5),
    ("cntl0d", 0xA6),
    ("cntl1d", 0xA7),
    ("popcntd", 0xA8),
    ("rotld", 0xA9),
    ("rotrd", 0xAA),
    ("mulqd", 0xAB),
    ("addqd", 0xAC),
    ("subqd", 0xAD),
    ("cntlsd", 0xAE),
];

pub(crate) fn parse_cc(suffix: &str) -> Option<u16> {
    for (idx, &name) in CC_NAMES.iter().enumerate() {
        if suffix.eq_ignore_ascii_case(name) {
            #[expect(clippy::cast_possible_truncation, reason = "CC_NAMES has 14 entries")]
            return Some(idx as u16);
        }
    }
    None
}

pub(crate) fn cc_name(cc: u16) -> Option<&'static str> {
    CC_NAMES.get(usize::from(cc)).copied()
}

pub(crate) fn parse_size_suffix(mnem: &str) -> Option<(&str, u16)> {
    let bytes = mnem.as_bytes();
    let &last = bytes.last()?;
    let sz = match last.to_ascii_lowercase() {
        b'b' => 0,
        b'w' => 1,
        b'd' => 2,
        _ => return None,
    };
    let head = mnem.get(..bytes.len() - 1)?;
    Some((head, sz))
}

pub(crate) fn hw1_le(hw0: u16) -> alloc::vec::Vec<u8> {
    hw0.to_le_bytes().to_vec()
}

pub(crate) fn hw2_le(hw0: u16, hw1: u16) -> alloc::vec::Vec<u8> {
    let a = hw0.to_le_bytes();
    let b = hw1.to_le_bytes();
    alloc::vec![a[0], a[1], b[0], b[1]]
}

pub(crate) fn hw3_le(hw0: u16, hw1: u16, hw2: u16) -> alloc::vec::Vec<u8> {
    let a = hw0.to_le_bytes();
    let b = hw1.to_le_bytes();
    let c = hw2.to_le_bytes();
    alloc::vec![a[0], a[1], b[0], b[1], c[0], c[1]]
}

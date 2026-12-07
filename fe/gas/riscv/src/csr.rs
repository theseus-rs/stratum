//! RISC-V Control and Status Register (CSR) architectural address lookup.

const CSR_NAMES: &[(&str, u16)] = &[
    // Unprivileged FP & Vector CSRs
    ("fflags", 0x001),
    ("frm", 0x002),
    ("fcsr", 0x003),
    ("vstart", 0x008),
    ("vxsat", 0x009),
    ("vxrm", 0x00a),
    ("vcsr", 0x00f),
    ("vl", 0xc20),
    ("vtype", 0xc21),
    ("vlenb", 0xc22),
    // Unprivileged Counters/Timers
    ("cycle", 0xc00),
    ("time", 0xc01),
    ("instret", 0xc02),
    ("cycleh", 0xc80),
    ("timeh", 0xc81),
    ("instreth", 0xc82),
    // Supervisor CSRs
    ("sstatus", 0x100),
    ("sie", 0x104),
    ("stvec", 0x105),
    ("scounteren", 0x106),
    ("senvcfg", 0x10a),
    ("sscratch", 0x140),
    ("sepc", 0x141),
    ("scause", 0x142),
    ("stval", 0x143),
    ("sip", 0x144),
    ("satp", 0x180),
    // Machine CSRs
    ("mstatus", 0x300),
    ("misa", 0x301),
    ("medeleg", 0x302),
    ("mideleg", 0x303),
    ("mie", 0x304),
    ("mtvec", 0x305),
    ("mcounteren", 0x306),
    ("mstatush", 0x310),
    ("mscratch", 0x340),
    ("mepc", 0x341),
    ("mcause", 0x342),
    ("mtval", 0x343),
    ("mip", 0x344),
    ("mvendorid", 0xf11),
    ("marchid", 0xf12),
    ("mimpid", 0xf13),
    ("mhartid", 0xf14),
    ("mconfigptr", 0xf15),
];

/// Resolves an architectural CSR name (case-insensitive) to its 12-bit address.
#[must_use]
pub(crate) fn lookup_csr(name: &str) -> Option<u16> {
    let lower = name.to_ascii_lowercase();
    for &(csr_name, addr) in CSR_NAMES {
        if csr_name == lower {
            return Some(addr);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{CSR_NAMES, lookup_csr};

    #[test]
    fn named_csrs_resolve() {
        for &(name, addr) in CSR_NAMES {
            assert!(addr <= 0x0fff);
            assert_eq!(lookup_csr(name), Some(addr));
        }
        assert_eq!(lookup_csr("MSTATUS"), Some(0x300));
        assert_eq!(lookup_csr("satp"), Some(0x180));
        assert_eq!(lookup_csr("vlenb"), Some(0xc22));
        assert!(lookup_csr("not_a_csr").is_none());
    }
}

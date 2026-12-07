//! Integration tests (`registry`) for `stratum_asm`.

use std::path::Path;
use stratum_asm::IsaFamily;

fn load_registry() -> Option<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../targets/isa-support.toml");
    std::fs::read_to_string(path).ok()
}

#[test]
fn registry_lists_every_named_isa_family() {
    let Some(registry) = load_registry() else {
        return;
    };
    for family in [
        IsaFamily::X86,
        IsaFamily::Arm,
        IsaFamily::Aarch64,
        IsaFamily::Alpha,
        IsaFamily::Ia64,
        IsaFamily::Riscv,
        IsaFamily::PowerPc,
        IsaFamily::PaRisc,
        IsaFamily::Mips,
        IsaFamily::Sparc,
        IsaFamily::SystemZ,
        IsaFamily::LoongArch,
        IsaFamily::Wasm,
        IsaFamily::Avr,
        IsaFamily::Bpf,
        IsaFamily::Csky,
        IsaFamily::Arc,
        IsaFamily::Bfin,
        IsaFamily::Cr16,
        IsaFamily::Cris,
        IsaFamily::Crx,
        IsaFamily::D10v,
        IsaFamily::D30v,
        IsaFamily::Dlx,
        IsaFamily::Epiphany,
        IsaFamily::Fr30,
        IsaFamily::Frv,
        IsaFamily::H8300,
        IsaFamily::Ip2k,
        IsaFamily::Iq2000,
        IsaFamily::Kvx,
        IsaFamily::M32c,
        IsaFamily::M32r,
        IsaFamily::M68hc11,
        IsaFamily::Mcore,
        IsaFamily::Mep,
        IsaFamily::Metag,
        IsaFamily::Microblaze,
        IsaFamily::Mn10200,
        IsaFamily::Mn10300,
        IsaFamily::Mt,
        IsaFamily::Hexagon,
        IsaFamily::Msp430,
        IsaFamily::M6800,
        IsaFamily::M6805,
        IsaFamily::M6809,
        IsaFamily::M68k,
        IsaFamily::Ft32,
        IsaFamily::Lm32,
        IsaFamily::Mmix,
        IsaFamily::Moxie,
        IsaFamily::Pj,
        IsaFamily::I8085,
        IsaFamily::Mcs48,
        IsaFamily::Mcs51,
        IsaFamily::Mos6502,
        IsaFamily::Wdc65816,
        IsaFamily::Pdp11,
        IsaFamily::Z80,
        IsaFamily::Xtensa,
        IsaFamily::SuperH,
    ] {
        let name = family.name();
        assert!(
            registry.contains(&format!("name = \"{name}\"")),
            "missing registry entry for {name}"
        );
    }
}

#[test]
fn gas_only_isa_families_have_stable_distinct_names() {
    let registry = load_registry();
    for (family, expected) in [
        (IsaFamily::Nds32, "nds32"),
        (IsaFamily::Nios2, "nios2"),
        (IsaFamily::Ns32k, "ns32k"),
        (IsaFamily::Or1k, "or1k"),
        (IsaFamily::Pru, "pru"),
        (IsaFamily::Rl78, "rl78"),
        (IsaFamily::Rx, "rx"),
        (IsaFamily::S12z, "s12z"),
        (IsaFamily::Score, "score"),
        (IsaFamily::Spu, "spu"),
        (IsaFamily::Tic30, "tic30"),
        (IsaFamily::Tic4x, "tic4x"),
        (IsaFamily::Tic54x, "tic54x"),
        (IsaFamily::Tic6x, "tic6x"),
        (IsaFamily::TileGx, "tilegx"),
        (IsaFamily::TilePro, "tilepro"),
        (IsaFamily::V850, "v850"),
        (IsaFamily::Vax, "vax"),
        (IsaFamily::Visium, "visium"),
        (IsaFamily::Xgate, "xgate"),
        (IsaFamily::Xstormy16, "xstormy16"),
        (IsaFamily::Z8k, "z8k"),
    ] {
        assert_eq!(family.name(), expected);
        if let Some(registry) = registry.as_deref() {
            assert!(
                registry.contains(&format!("name = \"{expected}\"")),
                "registry is missing entry for {expected}"
            );
        }
    }
}

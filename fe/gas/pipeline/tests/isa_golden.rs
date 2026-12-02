//! Integration tests (`isa_golden`) for `stratum_gas`.

use stratum_gas_golden::{Coverage, GAS_ISA_FAMILIES, GAS_ISA_FAMILY_COUNT};

const AARCH64_CORE: &str = include_str!("../../../../fixtures/gas/aarch64/insn/core.txt");
const ALPHA_CORE: &str = include_str!("../../../../fixtures/gas/alpha/insn/core.txt");
const ARC_CORE: &str = include_str!("../../../../fixtures/gas/arc/insn/core.txt");
const ARM_CORE: &str = include_str!("../../../../fixtures/gas/arm/insn/core.txt");
const AVR_CORE: &str = include_str!("../../../../fixtures/gas/avr/insn/core.txt");
const BFIN_CORE: &str = include_str!("../../../../fixtures/gas/bfin/insn/core.txt");
const BPF_CORE: &str = include_str!("../../../../fixtures/gas/bpf/insn/core.txt");
const CR16_CORE: &str = include_str!("../../../../fixtures/gas/cr16/insn/core.txt");
const CRIS_CORE: &str = include_str!("../../../../fixtures/gas/cris/insn/core.txt");
const CRX_CORE: &str = include_str!("../../../../fixtures/gas/crx/insn/core.txt");
const CSKY_CORE: &str = include_str!("../../../../fixtures/gas/csky/insn/core.txt");
const D10V_CORE: &str = include_str!("../../../../fixtures/gas/d10v/insn/core.txt");
const D30V_CORE: &str = include_str!("../../../../fixtures/gas/d30v/insn/core.txt");
const DLX_CORE: &str = include_str!("../../../../fixtures/gas/dlx/insn/core.txt");
const EPIPHANY_CORE: &str = include_str!("../../../../fixtures/gas/epiphany/insn/core.txt");
const FR30_CORE: &str = include_str!("../../../../fixtures/gas/fr30/insn/core.txt");
const FRV_CORE: &str = include_str!("../../../../fixtures/gas/frv/insn/core.txt");
const FT32_CORE: &str = include_str!("../../../../fixtures/gas/ft32/insn/core.txt");
const H8300_CORE: &str = include_str!("../../../../fixtures/gas/h8300/insn/core.txt");
const HPPA_CORE: &str = include_str!("../../../../fixtures/gas/hppa/insn/core.txt");
const IA64_CORE: &str = include_str!("../../../../fixtures/gas/ia64/insn/core.txt");
const I386_CORE: &str = include_str!("../../../../fixtures/gas/x86_64-linux-gnu/insn/core.txt");
const IP2K_CORE: &str = include_str!("../../../../fixtures/gas/ip2k/insn/core.txt");
const IQ2000_CORE: &str = include_str!("../../../../fixtures/gas/iq2000/insn/core.txt");
const KVX_CORE: &str = include_str!("../../../../fixtures/gas/kvx/insn/core.txt");
const M32C_CORE: &str = include_str!("../../../../fixtures/gas/m32c/insn/core.txt");
const M32R_CORE: &str = include_str!("../../../../fixtures/gas/m32r/insn/core.txt");
const M68HC11_CORE: &str = include_str!("../../../../fixtures/gas/m68hc11/insn/core.txt");
const MCORE_CORE: &str = include_str!("../../../../fixtures/gas/mcore/insn/core.txt");
const MEP_CORE: &str = include_str!("../../../../fixtures/gas/mep/insn/core.txt");
const METAG_CORE: &str = include_str!("../../../../fixtures/gas/metag/insn/core.txt");
const MICROBLAZE_CORE: &str = include_str!("../../../../fixtures/gas/microblaze/insn/core.txt");
const MN10200_CORE: &str = include_str!("../../../../fixtures/gas/mn10200/insn/core.txt");
const MN10300_CORE: &str = include_str!("../../../../fixtures/gas/mn10300/insn/core.txt");
const MT_CORE: &str = include_str!("../../../../fixtures/gas/mt/insn/core.txt");
const LM32_CORE: &str = include_str!("../../../../fixtures/gas/lm32/insn/core.txt");
const LOONGARCH_CORE: &str = include_str!("../../../../fixtures/gas/loongarch/insn/core.txt");
const M68K_CORE: &str = include_str!("../../../../fixtures/gas/m68k/insn/core.txt");
const MIPS_CORE: &str = include_str!("../../../../fixtures/gas/mips/insn/core.txt");
const MMIX_CORE: &str = include_str!("../../../../fixtures/gas/mmix/insn/core.txt");
const MOXIE_CORE: &str = include_str!("../../../../fixtures/gas/moxie/insn/core.txt");
const MSP430_CORE: &str = include_str!("../../../../fixtures/gas/msp430/insn/core.txt");
const PDP11_CORE: &str = include_str!("../../../../fixtures/gas/pdp11/insn/core.txt");
const PJ_CORE: &str = include_str!("../../../../fixtures/gas/pj/insn/core.txt");
const PPC_CORE: &str = include_str!("../../../../fixtures/gas/ppc/insn/core.txt");
const RISCV_CORE: &str = include_str!("../../../../fixtures/gas/riscv/insn/core.txt");
const S390_CORE: &str = include_str!("../../../../fixtures/gas/s390/insn/core.txt");
const SH_CORE: &str = include_str!("../../../../fixtures/gas/sh/insn/core.txt");
const SPARC_CORE: &str = include_str!("../../../../fixtures/gas/sparc/insn/core.txt");
const WASM_CORE: &str = include_str!("../../../../fixtures/gas/wasm32/insn/core.txt");
const XTENSA_CORE: &str = include_str!("../../../../fixtures/gas/xtensa/insn/core.txt");
const Z80_CORE: &str = include_str!("../../../../fixtures/gas/z80/insn/core.txt");
const V850_CORE: &str = include_str!("../../../../fixtures/gas/v850/insn/core.txt");
const OR1K_CORE: &str = include_str!("../../../../fixtures/gas/or1k/insn/core.txt");
const PRU_CORE: &str = include_str!("../../../../fixtures/gas/pru/insn/core.txt");
const VISIUM_CORE: &str = include_str!("../../../../fixtures/gas/visium/insn/core.txt");
const SCORE_CORE: &str = include_str!("../../../../fixtures/gas/score/insn/core.txt");
const SPU_CORE: &str = include_str!("../../../../fixtures/gas/spu/insn/core.txt");
const XGATE_CORE: &str = include_str!("../../../../fixtures/gas/xgate/insn/core.txt");
const XSTORMY16_CORE: &str = include_str!("../../../../fixtures/gas/xstormy16/insn/core.txt");
const NDS32_CORE: &str = include_str!("../../../../fixtures/gas/nds32/insn/core.txt");
const TIC6X_CORE: &str = include_str!("../../../../fixtures/gas/tic6x/insn/core.txt");
const TILEGX_CORE: &str = include_str!("../../../../fixtures/gas/tilegx/insn/core.txt");
const TILEPRO_CORE: &str = include_str!("../../../../fixtures/gas/tilepro/insn/core.txt");
const RX_CORE: &str = include_str!("../../../../fixtures/gas/rx/insn/core.txt");
const S12Z_CORE: &str = include_str!("../../../../fixtures/gas/s12z/insn/core.txt");
const VAX_CORE: &str = include_str!("../../../../fixtures/gas/vax/insn/core.txt");
const Z8K_CORE: &str = include_str!("../../../../fixtures/gas/z8k/insn/core.txt");
const NS32K_CORE: &str = include_str!("../../../../fixtures/gas/ns32k/insn/core.txt");
const TIC30_CORE: &str = include_str!("../../../../fixtures/gas/tic30/insn/core.txt");
const TIC4X_CORE: &str = include_str!("../../../../fixtures/gas/tic4x/insn/core.txt");
const TIC54X_CORE: &str = include_str!("../../../../fixtures/gas/tic54x/insn/core.txt");
const RL78_CORE: &str = include_str!("../../../../fixtures/gas/rl78/insn/core.txt");
const NIOS2_CORE: &str = include_str!("../../../../fixtures/gas/nios2/insn/core.txt");

#[derive(Clone, Copy, Debug)]
struct SeededFixture {
    family: &'static str,
    root: &'static str,
    text: &'static str,
    encode: fn(&str, &str) -> Result<Vec<u8>, String>,
}

// This is the complete committed fixture inventory. The registry decides whether a fixture is
// production-replayed (`SeededCore`) or retained only as isolated oracle evidence
// (`OracleCaptured`).
const GOLDEN_FIXTURES: &[SeededFixture] = &[
    SeededFixture {
        family: "aarch64",
        root: "aarch64",
        text: AARCH64_CORE,
        encode: encode_aarch64,
    },
    SeededFixture {
        family: "alpha",
        root: "alpha",
        text: ALPHA_CORE,
        encode: encode_alpha,
    },
    SeededFixture {
        family: "arc",
        root: "arc",
        text: ARC_CORE,
        encode: encode_arc,
    },
    SeededFixture {
        family: "arm",
        root: "arm",
        text: ARM_CORE,
        encode: encode_arm,
    },
    SeededFixture {
        family: "avr",
        root: "avr",
        text: AVR_CORE,
        encode: encode_avr,
    },
    SeededFixture {
        family: "bfin",
        root: "bfin",
        text: BFIN_CORE,
        encode: encode_bfin,
    },
    SeededFixture {
        family: "bpf",
        root: "bpf",
        text: BPF_CORE,
        encode: encode_bpf,
    },
    SeededFixture {
        family: "cr16",
        root: "cr16",
        text: CR16_CORE,
        encode: encode_cr16,
    },
    SeededFixture {
        family: "cris",
        root: "cris",
        text: CRIS_CORE,
        encode: encode_cris,
    },
    SeededFixture {
        family: "crx",
        root: "crx",
        text: CRX_CORE,
        encode: encode_crx,
    },
    SeededFixture {
        family: "d10v",
        root: "d10v",
        text: D10V_CORE,
        encode: encode_d10v,
    },
    SeededFixture {
        family: "d30v",
        root: "d30v",
        text: D30V_CORE,
        encode: encode_d30v,
    },
    SeededFixture {
        family: "dlx",
        root: "dlx",
        text: DLX_CORE,
        encode: encode_dlx,
    },
    SeededFixture {
        family: "epiphany",
        root: "epiphany",
        text: EPIPHANY_CORE,
        encode: encode_epiphany,
    },
    SeededFixture {
        family: "fr30",
        root: "fr30",
        text: FR30_CORE,
        encode: encode_fr30,
    },
    SeededFixture {
        family: "frv",
        root: "frv",
        text: FRV_CORE,
        encode: encode_frv,
    },
    SeededFixture {
        family: "h8300",
        root: "h8300",
        text: H8300_CORE,
        encode: encode_h8300,
    },
    SeededFixture {
        family: "ip2k",
        root: "ip2k",
        text: IP2K_CORE,
        encode: encode_ip2k,
    },
    SeededFixture {
        family: "iq2000",
        root: "iq2000",
        text: IQ2000_CORE,
        encode: encode_iq2000,
    },
    SeededFixture {
        family: "kvx",
        root: "kvx",
        text: KVX_CORE,
        encode: encode_kvx,
    },
    SeededFixture {
        family: "m32c",
        root: "m32c",
        text: M32C_CORE,
        encode: encode_m32c,
    },
    SeededFixture {
        family: "m32r",
        root: "m32r",
        text: M32R_CORE,
        encode: encode_m32r,
    },
    SeededFixture {
        family: "m68hc11",
        root: "m68hc11",
        text: M68HC11_CORE,
        encode: encode_m68hc11,
    },
    SeededFixture {
        family: "mcore",
        root: "mcore",
        text: MCORE_CORE,
        encode: encode_mcore,
    },
    SeededFixture {
        family: "mep",
        root: "mep",
        text: MEP_CORE,
        encode: encode_mep,
    },
    SeededFixture {
        family: "metag",
        root: "metag",
        text: METAG_CORE,
        encode: encode_metag,
    },
    SeededFixture {
        family: "microblaze",
        root: "microblaze",
        text: MICROBLAZE_CORE,
        encode: encode_microblaze,
    },
    SeededFixture {
        family: "mn10200",
        root: "mn10200",
        text: MN10200_CORE,
        encode: encode_mn10200,
    },
    SeededFixture {
        family: "mn10300",
        root: "mn10300",
        text: MN10300_CORE,
        encode: encode_mn10300,
    },
    SeededFixture {
        family: "mt",
        root: "mt",
        text: MT_CORE,
        encode: encode_mt,
    },
    SeededFixture {
        family: "csky",
        root: "csky",
        text: CSKY_CORE,
        encode: encode_csky,
    },
    SeededFixture {
        family: "ft32",
        root: "ft32",
        text: FT32_CORE,
        encode: encode_ft32,
    },
    SeededFixture {
        family: "hppa",
        root: "hppa",
        text: HPPA_CORE,
        encode: encode_hppa,
    },
    SeededFixture {
        family: "ia64",
        root: "ia64",
        text: IA64_CORE,
        encode: encode_ia64,
    },
    SeededFixture {
        family: "i386",
        root: "x86_64-linux-gnu",
        text: I386_CORE,
        encode: encode_i386,
    },
    SeededFixture {
        family: "lm32",
        root: "lm32",
        text: LM32_CORE,
        encode: encode_lm32,
    },
    SeededFixture {
        family: "loongarch",
        root: "loongarch",
        text: LOONGARCH_CORE,
        encode: encode_loongarch,
    },
    SeededFixture {
        family: "m68k",
        root: "m68k",
        text: M68K_CORE,
        encode: encode_m68k,
    },
    SeededFixture {
        family: "mips",
        root: "mips",
        text: MIPS_CORE,
        encode: encode_mips,
    },
    SeededFixture {
        family: "mmix",
        root: "mmix",
        text: MMIX_CORE,
        encode: encode_mmix,
    },
    SeededFixture {
        family: "moxie",
        root: "moxie",
        text: MOXIE_CORE,
        encode: encode_moxie,
    },
    SeededFixture {
        family: "msp430",
        root: "msp430",
        text: MSP430_CORE,
        encode: encode_msp430,
    },
    SeededFixture {
        family: "pdp11",
        root: "pdp11",
        text: PDP11_CORE,
        encode: encode_pdp11,
    },
    SeededFixture {
        family: "pj",
        root: "pj",
        text: PJ_CORE,
        encode: encode_pj,
    },
    SeededFixture {
        family: "ppc",
        root: "ppc",
        text: PPC_CORE,
        encode: encode_ppc,
    },
    SeededFixture {
        family: "riscv",
        root: "riscv",
        text: RISCV_CORE,
        encode: encode_riscv,
    },
    SeededFixture {
        family: "s390",
        root: "s390",
        text: S390_CORE,
        encode: encode_s390,
    },
    SeededFixture {
        family: "sh",
        root: "sh",
        text: SH_CORE,
        encode: encode_sh,
    },
    SeededFixture {
        family: "sparc",
        root: "sparc",
        text: SPARC_CORE,
        encode: encode_sparc,
    },
    SeededFixture {
        family: "wasm32",
        root: "wasm32",
        text: WASM_CORE,
        encode: encode_wasm32,
    },
    SeededFixture {
        family: "xtensa",
        root: "xtensa",
        text: XTENSA_CORE,
        encode: encode_xtensa,
    },
    SeededFixture {
        family: "z80",
        root: "z80",
        text: Z80_CORE,
        encode: encode_z80,
    },
    SeededFixture {
        family: "v850",
        root: "v850",
        text: V850_CORE,
        encode: encode_v850,
    },
    SeededFixture {
        family: "or1k",
        root: "or1k",
        text: OR1K_CORE,
        encode: encode_or1k,
    },
    SeededFixture {
        family: "pru",
        root: "pru",
        text: PRU_CORE,
        encode: encode_pru,
    },
    SeededFixture {
        family: "visium",
        root: "visium",
        text: VISIUM_CORE,
        encode: encode_visium,
    },
    SeededFixture {
        family: "score",
        root: "score",
        text: SCORE_CORE,
        encode: encode_score,
    },
    SeededFixture {
        family: "spu",
        root: "spu",
        text: SPU_CORE,
        encode: encode_spu,
    },
    SeededFixture {
        family: "xgate",
        root: "xgate",
        text: XGATE_CORE,
        encode: encode_xgate,
    },
    SeededFixture {
        family: "xstormy16",
        root: "xstormy16",
        text: XSTORMY16_CORE,
        encode: encode_xstormy16,
    },
    SeededFixture {
        family: "nds32",
        root: "nds32",
        text: NDS32_CORE,
        encode: encode_nds32,
    },
    SeededFixture {
        family: "tic6x",
        root: "tic6x",
        text: TIC6X_CORE,
        encode: encode_tic6x,
    },
    SeededFixture {
        family: "tilegx",
        root: "tilegx",
        text: TILEGX_CORE,
        encode: encode_tilegx,
    },
    SeededFixture {
        family: "tilepro",
        root: "tilepro",
        text: TILEPRO_CORE,
        encode: encode_tilepro,
    },
    SeededFixture {
        family: "rx",
        root: "rx",
        text: RX_CORE,
        encode: encode_rx,
    },
    SeededFixture {
        family: "s12z",
        root: "s12z",
        text: S12Z_CORE,
        encode: encode_s12z,
    },
    SeededFixture {
        family: "vax",
        root: "vax",
        text: VAX_CORE,
        encode: encode_vax,
    },
    SeededFixture {
        family: "z8k",
        root: "z8k",
        text: Z8K_CORE,
        encode: encode_z8k,
    },
    SeededFixture {
        family: "ns32k",
        root: "ns32k",
        text: NS32K_CORE,
        encode: encode_ns32k,
    },
    SeededFixture {
        family: "tic30",
        root: "tic30",
        text: TIC30_CORE,
        encode: encode_tic30,
    },
    SeededFixture {
        family: "tic4x",
        root: "tic4x",
        text: TIC4X_CORE,
        encode: encode_tic4x,
    },
    SeededFixture {
        family: "tic54x",
        root: "tic54x",
        text: TIC54X_CORE,
        encode: encode_tic54x,
    },
    SeededFixture {
        family: "rl78",
        root: "rl78",
        text: RL78_CORE,
        encode: encode_rl78,
    },
    SeededFixture {
        family: "nios2",
        root: "nios2",
        text: NIOS2_CORE,
        encode: encode_nios2,
    },
];

#[test]
fn all_gnu_as_families_have_explicit_golden_status() {
    assert_eq!(GAS_ISA_FAMILIES.len(), GAS_ISA_FAMILY_COUNT);

    let mut seeded = 0;
    let mut captured = 0;
    let mut pending = 0;
    for family in GAS_ISA_FAMILIES {
        assert_ne!(family.name, "");
        assert_ne!(family.fixture_root, "");
        assert_ne!(family.note, "");
        match family.coverage {
            Coverage::SeededCore => {
                seeded += 1;
                assert!(
                    GOLDEN_FIXTURES.iter().any(|fixture| {
                        fixture.family == family.name && fixture.root == family.fixture_root
                    }),
                    "seeded registry entry lacks an integration fixture: {}",
                    family.name
                );
            }
            Coverage::OracleCaptured => {
                captured += 1;
                assert!(
                    GOLDEN_FIXTURES.iter().any(|fixture| {
                        fixture.family == family.name && fixture.root == family.fixture_root
                    }),
                    "oracle-captured registry entry lacks a committed fixture: {}",
                    family.name
                );
            }
            Coverage::Pending => {
                pending += 1;
            }
        }
    }
    assert_eq!(seeded, GAS_ISA_FAMILY_COUNT);
    assert_eq!(captured, 0);
    assert_eq!(pending, 0);
    assert_eq!(seeded + captured, GOLDEN_FIXTURES.len());

    for (index, fixture) in GOLDEN_FIXTURES.iter().enumerate() {
        assert!(
            GOLDEN_FIXTURES
                .iter()
                .take(index)
                .all(|prior| prior.family != fixture.family),
            "duplicate fixture for {}",
            fixture.family
        );
        let registry = GAS_ISA_FAMILIES
            .iter()
            .find(|family| family.name == fixture.family);
        assert!(
            registry.is_some(),
            "fixture lacks registry entry: {}",
            fixture.family
        );
        if let Some(registry) = registry {
            assert_ne!(registry.coverage, Coverage::Pending);
        }
    }
}

#[test]
fn seeded_core_cases_match_stratum_encoders() -> Result<(), String> {
    let mut failures = Vec::new();
    for fixture in GOLDEN_FIXTURES {
        let coverage = GAS_ISA_FAMILIES
            .iter()
            .find(|family| family.name == fixture.family)
            .ok_or_else(|| format!("{} fixture lacks a registry entry", fixture.family))?
            .coverage;
        if coverage != Coverage::SeededCore {
            continue;
        }
        let mut cases = 0;
        for (line_number, line) in fixture.text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (expected_hex, instruction) = trimmed.split_once('\t').ok_or_else(|| {
                format!(
                    "{}:{}: expected HEXBYTES<TAB>INSTRUCTION",
                    fixture.family,
                    line_number + 1
                )
            })?;
            let expected = decode_hex(expected_hex)
                .map_err(|message| format!("{}:{}: {message}", fixture.family, line_number + 1))?;
            let (mnemonic, operands) = split_instruction(instruction);
            let actual = match (fixture.encode)(mnemonic, operands) {
                Ok(actual) => actual,
                Err(message) => {
                    failures.push(format!(
                        "{}:{}: production encoder rejected seeded case `{instruction}`: {message}",
                        fixture.family,
                        line_number + 1
                    ));
                    continue;
                }
            };
            if actual != expected {
                failures.push(format!(
                    "{}:{}: byte mismatch for `{}`: expected {}, got {}",
                    fixture.family,
                    line_number + 1,
                    instruction,
                    encode_hex(&expected),
                    encode_hex(&actual)
                ));
                continue;
            }
            cases += 1;
        }
        if cases == 0 {
            failures.push(format!("{} fixture has no matching cases", fixture.family));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

#[test]
fn oracle_captures_are_well_formed_without_production_replay() -> Result<(), String> {
    for fixture in GOLDEN_FIXTURES {
        let coverage = GAS_ISA_FAMILIES
            .iter()
            .find(|family| family.name == fixture.family)
            .ok_or_else(|| format!("{} fixture lacks a registry entry", fixture.family))?
            .coverage;
        if coverage != Coverage::OracleCaptured {
            continue;
        }
        let mut cases = 0;
        for (line_number, line) in fixture.text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (expected_hex, instruction) = trimmed.split_once('\t').ok_or_else(|| {
                format!(
                    "{}:{}: expected HEXBYTES<TAB>INSTRUCTION",
                    fixture.family,
                    line_number + 1
                )
            })?;
            decode_hex(expected_hex)
                .map_err(|message| format!("{}:{}: {message}", fixture.family, line_number + 1))?;
            if instruction.trim().is_empty() {
                return Err(format!(
                    "{}:{}: missing captured instruction",
                    fixture.family,
                    line_number + 1
                ));
            }
            cases += 1;
        }
        if cases == 0 {
            return Err(format!(
                "{} oracle capture has no instruction cases",
                fixture.family
            ));
        }
    }
    Ok(())
}

fn split_instruction(instruction: &str) -> (&str, &str) {
    let mut parts = instruction.splitn(2, char::is_whitespace);
    let mnemonic = parts.next().unwrap_or("");
    let operands = parts.next().unwrap_or("").trim();
    (mnemonic, operands)
}

fn decode_hex(text: &str) -> Result<Vec<u8>, String> {
    if !text.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string `{text}`"));
    }
    let mut bytes = Vec::with_capacity(text.len() / 2);
    let mut chars = text.bytes();
    while let Some(high) = chars.next() {
        let Some(low) = chars.next() else {
            return Err(format!("odd-length hex string `{text}`"));
        };
        bytes.push((decode_nibble(high)? << 4) | decode_nibble(low)?);
    }
    Ok(bytes)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(encode_nibble(byte >> 4));
        text.push(encode_nibble(byte & 0x0f));
    }
    text
}

fn encode_nibble(nibble: u8) -> char {
    match nibble {
        0..=9 => char::from(b'0' + nibble),
        10..=15 => char::from(b'a' + (nibble - 10)),
        _ => '?',
    }
}

fn decode_nibble(byte: u8) -> Result<u8, String> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => {
            let character = char::from(byte);
            Err(format!("invalid hex digit `{character}`"))
        }
    }
}

fn encode_aarch64(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_aarch64::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_alpha(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_alpha::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_arc(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_arc::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_arm(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_arm::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_avr(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_avr::encode_for_arch("avr5", mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_bfin(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_bfin::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_bpf(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_bpf::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_cr16(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_cr16::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_cris(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_cris::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_crx(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_crx::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_d10v(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_d10v::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_d30v(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_d30v::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_dlx(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_dlx::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_epiphany(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_epiphany::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_fr30(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_fr30::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_frv(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_frv::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_h8300(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_h8300::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_ip2k(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_ip2k::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_iq2000(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_iq2000::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_kvx(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_kvx::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_m32c(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_m32c::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_m32r(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_m32r::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_m68hc11(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_m68hc11::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_mcore(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_mcore::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_mep(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_mep::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_metag(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_metag::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_microblaze(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_microblaze::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_mn10200(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_mn10200::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_mn10300(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_mn10300::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_mt(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_mt::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_csky(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_csky::encode_ck860f_union(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_ft32(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_ft32::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_hppa(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_hppa::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_ia64(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_ia64::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_i386(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_x86::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_lm32(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_lm32::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_loongarch(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_loongarch::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_m68k(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_m68k::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_mips(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_mips::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_mmix(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_mmix::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_moxie(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_moxie::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_msp430(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_msp430::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_pdp11(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_pdp11::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_pj(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_pj::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_ppc(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_ppc::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_riscv(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_riscv::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_s390(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_s390::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_sh(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_sh::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_sparc(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_sparc::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_wasm32(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_wasm::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_xtensa(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_xtensa::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_z80(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_z80::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_v850(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_v850::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_or1k(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_or1k::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_pru(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_pru::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_visium(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_visium::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_score(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_score::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_spu(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_spu::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_xgate(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_xgate::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_xstormy16(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_xstormy16::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_nds32(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_nds32::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_tic6x(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_tic6x::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_tilegx(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_tilegx::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_tilepro(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_tilepro::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_rx(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_rx::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_s12z(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_s12z::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_vax(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_vax::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_z8k(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_z8k::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_ns32k(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_ns32k::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_tic30(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_tic30::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_tic4x(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_tic4x::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_tic54x(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_tic54x::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_rl78(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_rl78::encode(mnemonic, operands).map_err(|error| error.to_string())
}

fn encode_nios2(mnemonic: &str, operands: &str) -> Result<Vec<u8>, String> {
    stratum_gas_nios2::encode(mnemonic, operands).map_err(|error| error.to_string())
}

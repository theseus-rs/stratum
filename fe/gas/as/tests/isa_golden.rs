//! Exercise every seeded GNU as instruction through the command-line driver,
//! including the real target triple, input reader and object container.
#![cfg(feature = "std")]

use core::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};
use stratum_elf::ElfFile;
use stratum_gas_golden::{Coverage, GAS_ISA_FAMILIES, GAS_ISA_FAMILY_COUNT, target_triple};
use stratum_oir::{Architecture, TargetSpec};

#[test]
fn seeded_core_cases_match_emitted_text() -> Result<(), Box<dyn core::error::Error>> {
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let dir = std::env::temp_dir().join(format!("stratum-gas-isa-{}-{nonce}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let input = dir.join("case.s");
    let output = dir.join("case.o");
    let mut failures = Vec::new();
    let mut tested = 0;
    for family in GAS_ISA_FAMILIES {
        if family.coverage != Coverage::SeededCore {
            return Err(format!("{} is not seeded", family.name).into());
        }
        let triple = target_triple(family.name).ok_or("missing GNU as target triple")?;
        let arch = TargetSpec::from_triple(triple)
            .ok_or_else(|| format!("unknown target {triple}"))?
            .arch;
        let mut args = vec![format!("--target={triple}")];
        match arch {
            Architecture::Avr => args.push("-mmcu=avr5".into()),
            Architecture::Csky => {
                args.extend(["-mcpu=ck860f".into(), "-mhard-float".into(), "-EL".into()]);
            }
            _ => {}
        }
        args.extend([
            "-o".into(),
            output.display().to_string(),
            input.display().to_string(),
        ]);
        let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../fixtures/gas")
            .join(family.fixture_root)
            .join("insn/core.txt");
        let text = std::fs::read_to_string(fixture)?;
        let mut cases = 0;
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (hex, instruction) = line.split_once('\t').ok_or("missing instruction")?;
            let location = format!("{triple}:{}: `{instruction}`", index + 1);
            std::fs::write(&input, source_for(arch, instruction))?;
            if stratum_gas_as::run_args(&args) != 0 {
                failures.push(format!("{location}: assembly failed"));
                continue;
            }
            let object = std::fs::read(&output)?;
            std::fs::remove_file(&output)?;
            let bytes =
                object_text(arch, &object).map_err(|error| format!("{location}: {error}"))?;
            let mut actual = String::with_capacity(bytes.len() * 2);
            for byte in bytes {
                write!(actual, "{byte:02x}")?;
            }
            let mut expected = hex.to_owned();
            if arch == Architecture::Mips {
                // The instruction fixtures omit GNU MIPS's 16-byte section padding.
                let padding = (32 - expected.len() % 32) % 32;
                expected.push_str(&"0".repeat(padding));
            }
            if !actual.eq_ignore_ascii_case(&expected) {
                failures.push(format!("{location}: expected {expected}, got {actual}"));
            }
            cases += 1;
        }
        if cases > 0 {
            tested += 1;
        }
    }
    std::fs::remove_dir_all(dir)?;
    if !failures.is_empty() {
        return Err(failures.join("\n").into());
    }
    if tested != GAS_ISA_FAMILY_COUNT {
        return Err(format!("only {tested} families emitted instructions").into());
    }
    Ok(())
}

fn source_for(arch: Architecture, instruction: &str) -> String {
    // Match the oracle's normalized C-SKY instruction-word notation:
    // GNU as receives two fetch-order halfwords, not a data word.
    if arch == Architecture::Csky
        && let Some(word) = instruction.strip_prefix(".word 0x")
        && word.len() == 8
        && let Some((high, low)) = word.split_at_checked(4)
    {
        return format!(".text\n\t.short 0x{high}, 0x{low}\n");
    }
    let preamble = if arch == Architecture::Mips {
        ".set noreorder\n.set nomacro\n.set noat\n"
    } else {
        ""
    };
    format!(".text\n{preamble}\t{instruction}\n")
}

fn object_text(arch: Architecture, object: &[u8]) -> Result<Vec<u8>, String> {
    match arch {
        Architecture::Pdp11 | Architecture::Ns32k => {
            let (offset, size) = if arch == Architecture::Pdp11 {
                let [_, _, lo, hi] = *object.first_chunk::<4>().ok_or("short a.out header")?;
                (16, usize::from(u16::from_le_bytes([lo, hi])))
            } else {
                (32, read_u32(object, 4, false)?)
            };
            section_bytes(object, offset, size)
        }
        Architecture::Tic30 | Architecture::Tic4x | Architecture::Tic54x | Architecture::Z8k => {
            let big = arch == Architecture::Z8k;
            let (offset, unit) = match arch {
                Architecture::Tic4x => (22, 4),
                Architecture::Tic54x => (22, 2),
                _ => (20, 1),
            };
            if object.get(offset..offset + 8) != Some(b".text\0\0\0") {
                return Err("expected .text as first COFF section".into());
            }
            let size = read_u32(object, offset + 16, big)? * unit;
            section_bytes(object, read_u32(object, offset + 20, big)?, size)
        }
        _ => {
            let elf = ElfFile::parse(object).map_err(|error| error.to_string())?;
            let header = elf
                .section_headers
                .iter()
                .find(|header| header.name.as_deref() == Some(b".text"))
                .ok_or("missing ELF .text header")?;
            let section = elf
                .sections
                .into_iter()
                .find(|section| section.header_index == header.index)
                .ok_or("missing ELF .text section")?;
            Ok(section.data)
        }
    }
}

fn read_u32(object: &[u8], offset: usize, big: bool) -> Result<usize, String> {
    let bytes = *object
        .get(offset..)
        .and_then(<[u8]>::first_chunk::<4>)
        .ok_or("truncated header")?;
    let word = if big {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    };
    usize::try_from(word).map_err(|error| error.to_string())
}

fn section_bytes(object: &[u8], offset: usize, size: usize) -> Result<Vec<u8>, String> {
    object
        .get(offset..)
        .and_then(|data| data.get(..size))
        .map(<[u8]>::to_vec)
        .ok_or_else(|| String::from("truncated section"))
}

//! Integration tests (`oracle_and_qemu`) for `stratum_gas_m68k`.

use std::path::Path;
use std::process::Command;
use stratum_gas_m68k::encode;

const ORACLE_INSTRUCTIONS: &[(&str, &str)] = &[
    ("move.l", "(%a0), %d0"),
    ("move.l", "(%a0)+, %d0"),
    ("move.l", "-(%a0), %d0"),
    ("move.l", "16(%a0), %d0"),
    ("move.l", "8(%a0,%d1.w), %d0"),
    ("move.l", "8(%a0,%d1.l*4), %d0"),
    ("move.l", "(%a0,%a1.l*2), %d0"),
    ("move.l", "16(%pc), %d0"),
    ("move.l", "8(%pc,%d2.w*2), %d0"),
    ("move.l", "%a0@+, %d0"),
    ("move.l", "%a0@-, %d0"),
    ("move.l", "%a0@(8,%d1:l:4), %d0"),
    ("move.l", "%pc@(16), %d0"),
    ("move.l", "%pc@(8,%d2:w:2), %d0"),
    ("move.l", "%fp, %sp"),
    ("move.w", "%sr, %d0"),
    ("move.w", "%d0, %sr"),
    ("move.w", "%d0, %ccr"),
    ("move.l", "%usp, %a0"),
    ("move.l", "%a0, %usp"),
    ("ori.b", "#0x1f, %ccr"),
    ("ori.w", "#0x2700, %sr"),
    ("andi.b", "#0x1f, %ccr"),
    ("andi.w", "#0x2700, %sr"),
    ("eori.b", "#0x1f, %ccr"),
    ("eori.w", "#0x2700, %sr"),
    ("movem.l", "%d0-%d3/%a0-%a2, -(%sp)"),
    ("movem.l", "(%sp)+, %d0-%d3/%a0-%a2"),
    ("movep.w", "4(%a0), %d0"),
    ("movep.l", "%d1, 8(%a1)"),
    ("pea", "12(%a6)"),
    ("exg", "%d0, %d1"),
    ("exg", "%a0, %a1"),
    ("exg", "%d0, %a1"),
    ("extb.l", "%d0"),
    ("btst", "%d1, %d0"),
    ("btst", "#5, %d0"),
    ("bchg", "#3, (%a0)"),
    ("bclr", "%d2, 4(%a1)"),
    ("bset", "#7, (%a2)+"),
    ("abcd", "%d0, %d1"),
    ("abcd", "-(%a0), -(%a1)"),
    ("sbcd", "%d0, %d1"),
    ("sbcd", "-(%a0), -(%a1)"),
    ("nbcd", "%d0"),
    ("addx.l", "%d0, %d1"),
    ("addx.w", "-(%a0), -(%a1)"),
    ("subx.b", "%d2, %d3"),
    ("negx.l", "%d0"),
    ("adda.l", "%d0, %a1"),
    ("suba.w", "#16, %a2"),
    ("cmpa.l", "%a0, %a1"),
    ("cmpm.l", "(%a0)+, (%a1)+"),
    ("mulu.w", "%d1, %d0"),
    ("muls.w", "%d1, %d0"),
    ("divu.w", "%d1, %d0"),
    ("divs.w", "%d1, %d0"),
    ("mulu.l", "%d1, %d0"),
    ("muls.l", "%d1, %d2:%d0"),
    ("divu.l", "%d1, %d0"),
    ("divs.l", "%d1, %d2:%d0"),
    ("chk.w", "%d1, %d0"),
    ("tas", "(%a0)"),
    ("cas.l", "%d0, %d1, (%a0)"),
    ("moves.l", "%d0, (%a0)"),
    ("moves.w", "(%a0), %d1"),
    ("rtd", "#8"),
    ("jmp", "(%a0)"),
    ("dbra", "%d0, .+4"),
    ("dbeq", "%d1, .+4"),
    ("seq", "%d0"),
    ("sne", "(%a0)"),
    ("roxl.w", "#2, %d0"),
    ("roxr.l", "%d1, %d2"),
    ("asl.w", "(%a0)"),
    ("lsr.w", "(%a0)"),
    ("rol.w", "(%a0)"),
    ("ror.w", "(%a0)"),
    ("roxl.w", "(%a0)"),
    ("roxr.w", "(%a0)"),
    ("bra.s", ".+6"),
    ("bra.w", ".+6"),
    ("bra.l", ".+6"),
    ("beq.s", ".+6"),
    ("beq.l", ".+6"),
    ("bsr.s", ".+6"),
    ("bsr.l", ".+6"),
];

#[test]
fn assembled_text_is_byte_identical_to_m68k_elf_as() -> Result<(), String> {
    let as_bin = Path::new("/opt/homebrew/bin/m68k-elf-as");
    let objcopy_bin = Path::new("/opt/homebrew/bin/m68k-elf-objcopy");
    if !as_bin.exists() || !objcopy_bin.exists() {
        return Ok(());
    }

    let mut stratum_bytes = Vec::new();
    let mut asm_source = String::from(".text\n");
    for &(mnemonic, operands) in ORACLE_INSTRUCTIONS {
        let bytes = encode(mnemonic, operands)
            .map_err(|err| format!("stratum failed on `{mnemonic} {operands}`: {err}"))?;
        stratum_bytes.extend_from_slice(&bytes);
        asm_source.push_str("  ");
        asm_source.push_str(mnemonic);
        if !operands.is_empty() {
            asm_source.push(' ');
            asm_source.push_str(operands);
        }
        asm_source.push('\n');
    }

    let pid = std::process::id();
    let s_path = std::env::temp_dir().join(format!("stratum_m68k_oracle_{pid}.s"));
    let o_path = std::env::temp_dir().join(format!("stratum_m68k_oracle_{pid}.o"));
    let bin_path = std::env::temp_dir().join(format!("stratum_m68k_oracle_{pid}.bin"));
    std::fs::write(&s_path, &asm_source).map_err(|err| err.to_string())?;

    let status = Command::new(as_bin)
        .args(["-mcpu=68020"])
        .arg(&s_path)
        .arg("-o")
        .arg(&o_path)
        .status()
        .map_err(|err| err.to_string())?;
    if !status.success() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temporary file cleanup"
        )]
        let _ = std::fs::remove_file(&s_path);
        return Err(String::from("m68k-elf-as failed"));
    }

    let status = Command::new(objcopy_bin)
        .args(["-O", "binary", "-j", ".text"])
        .arg(&o_path)
        .arg(&bin_path)
        .status()
        .map_err(|err| err.to_string())?;
    if !status.success() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temporary file cleanup"
        )]
        let _ = std::fs::remove_file(&s_path);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort temporary file cleanup"
        )]
        let _ = std::fs::remove_file(&o_path);
        return Err(String::from("m68k-elf-objcopy failed"));
    }

    let oracle_bytes = std::fs::read(&bin_path).map_err(|err| err.to_string())?;
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort temporary file cleanup"
    )]
    let _ = std::fs::remove_file(&s_path);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort temporary file cleanup"
    )]
    let _ = std::fs::remove_file(&o_path);
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort temporary file cleanup"
    )]
    let _ = std::fs::remove_file(&bin_path);

    if stratum_bytes != oracle_bytes {
        return Err(format!(
            "m68k .text mismatch vs m68k-elf-as:\n  stratum ({} B): {stratum_bytes:02x?}\n  oracle  ({} B): {oracle_bytes:02x?}",
            stratum_bytes.len(),
            oracle_bytes.len(),
        ));
    }
    Ok(())
}

#[test]
fn assembled_m68k_fib10_matches_qemu_verified_program() -> Result<(), String> {
    let program = [
        ("moveq", "#9, %d0"),
        ("moveq", "#0, %d1"),
        ("moveq", "#1, %d2"),
        // loop:
        ("move.l", "%d1, %d3"),
        ("add.l", "%d2, %d3"),
        ("move.l", "%d2, %d1"),
        ("move.l", "%d3, %d2"),
        ("dbf", "%d0, .-8"),
        ("moveq", "#1, %d0"),
        ("trap", "#0"),
    ];

    let mut code = Vec::new();
    for (mnemonic, operands) in program {
        let bytes = encode(mnemonic, operands)
            .map_err(|err| format!("failed on `{mnemonic} {operands}`: {err}"))?;
        code.extend_from_slice(&bytes);
    }

    let expected: [u8; 22] = [
        0x70, 0x09, // moveq #9, %d0
        0x72, 0x00, // moveq #0, %d1
        0x74, 0x01, // moveq #1, %d2
        0x26, 0x01, // move.l %d1, %d3
        0xd6, 0x82, // add.l %d2, %d3
        0x22, 0x02, // move.l %d2, %d1
        0x24, 0x03, // move.l %d3, %d2
        0x51, 0xc8, 0xff, 0xf6, // dbf %d0, loop (-10 from extension word)
        0x70, 0x01, // moveq #1, %d0 (__NR_exit)
        0x4e, 0x40, // trap #0
    ];

    if code != expected {
        return Err(format!(
            "M68K fib(10) mismatch:\n  actual:   {code:02x?}\n  expected: {expected:02x?}"
        ));
    }

    Ok(())
}

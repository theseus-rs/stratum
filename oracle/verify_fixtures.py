#!/usr/bin/env python3
"""Black-box verifier for Stratum instruction fixtures and vintage targets.

Runs strictly against compiled `*-as` (GNU Binutils 2.47) and vintage assembler
(`asl`, `p2bin`, `ca65`, `ld65`, `lwasm`) executables on PATH (never reading
upstream assembler source). Parses ELF32/ELF64, standard/TI COFF, a.out, and
raw binary files emitted by each assembler to extract machine-code bytes.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import NamedTuple

# Map oracle/targets.tsv family name -> fixtures/gas/<dir>
FIXTURE_DIR_OVERRIDES: dict[str, str] = {
    "x86": "x86_64-linux-gnu",
    "powerpc": "ppc",
    "parisc": "hppa",
    "systemz": "s390",
    "wasm": "wasm32",
    "superh": "sh",
}


class Profile(NamedTuple):
    flags: tuple[str, ...] = ()
    preamble: str = ""
    indent: str = "\t"
    line_suffix: str = ""
    # Optional alternative profiles tried on per-line fallback
    alt_profiles: tuple[tuple[tuple[str, ...], str], ...] = ()
    # Whether to match prefix (e.g. a.out 4/8-byte section padding)
    allow_trailing_zero_pad: bool = False
    # Force per-line mode (e.g. targets whose sections pad per-object or inject delay slots)
    per_line_only: bool = False


PROFILES: dict[str, Profile] = {
    "alpha": Profile(preamble="\t.arch ev6\n"),
    "arc": Profile(flags=("-mcpu=hs38_linux",)),
    "arm": Profile(
        flags=("-march=armv7-a",),
        alt_profiles=(
            (("-march=armv8-a",), ""),
            (("-mthumb", "-march=armv7-a"), "\t.syntax unified\n"),
            ((), "\t.syntax unified\n"),
        ),
    ),
    "avr": Profile(flags=("-mmcu=avr5",)),
    "bfin": Profile(flags=("-mno-fdpic",), allow_trailing_zero_pad=True),
    "cris": Profile(
        flags=("--emulation=criself", "--underscore"),
        alt_profiles=(
            (("--emulation=criself", "--underscore", "--march=v32"), ""),
            (("--emulation=criself", "--no-underscore"), ""),
        ),
        allow_trailing_zero_pad=True,
        per_line_only=True,
    ),
    "csky": Profile(flags=("-mcpu=ck860f", "-mhard-float", "-EL")),
    "ft32": Profile(flags=("--no-relax",)),
    "h8300": Profile(flags=("-mach=h8300sx",)),
    "ip2k": Profile(allow_trailing_zero_pad=True),
    "kvx": Profile(
        flags=("-march=kv3-1",),
        line_suffix="\n\t;;",
        alt_profiles=((("-march=kv3-2",), ""),),
    ),
    "m32c": Profile(
        flags=("--m32c",),
        alt_profiles=((("--m16c",), ""),),
    ),
    "m32r": Profile(flags=("-m32r2", "--hidden", "--float", "-O")),
    "m68hc11": Profile(
        flags=("-mm9s12x",),
        alt_profiles=(
            (("-m68hc11",), ""),
            (("-m68hc12",), ""),
        ),
    ),
    "mcore": Profile(flags=("-EL",)),
    "mep": Profile(flags=("-EL",)),
    "metag": Profile(
        flags=("-mcpu=metac21", "-mfpu=metac21", "-mdsp=metac21"),
        alt_profiles=(
            (("-mcpu=metac12",), ""),
            (("-mcpu=metac21",), ""),
            (("-mdsp=metac21",), ""),
        ),
    ),
    "mips": Profile(
        flags=("-EB",),
        preamble="\t.set noreorder\n\t.set nomacro\n\t.set noat\n",
        alt_profiles=(
            (("-EB", "-march=mips32r2"), "\t.set noreorder\n\t.set nomacro\n\t.set noat\n"),
            (("-EB", "-march=mips64r2"), "\t.set noreorder\n\t.set nomacro\n\t.set noat\n"),
        ),
        allow_trailing_zero_pad=True,
    ),
    "mmix": Profile(flags=("--gnu-syntax", "--no-expand")),
    "mn10300": Profile(
        preamble="\t.am33_2\n",
        alt_profiles=(
            ((), "\t.am30\n"),
            ((), "\t.am33\n"),
            ((), ""),
        ),
    ),
    "msp430": Profile(
        flags=("-mcpu=msp430x",),
        alt_profiles=((("-mcpu=msp430",), ""),),
    ),
    "mt": Profile(
        alt_profiles=(
            (("-march=ms1-16-003",), ""),
            (("-march=ms2",), ""),
        ),
    ),
    "ns32k": Profile(allow_trailing_zero_pad=True, per_line_only=True),
    "parisc": Profile(),
    "pdp11": Profile(allow_trailing_zero_pad=True),
    "riscv": Profile(
        flags=("-march=rv64gc", "-mabi=lp64d"),
        alt_profiles=(
            (("-march=rv64i", "-mabi=lp64"), ""),
            (("-march=rv64imafdc_zba_zbb_zbc_zbs", "-mabi=lp64d"), ""),
        ),
    ),
    "rx": Profile(preamble="\t.text\n"),
    "superh": Profile(flags=("-little", "--isa=sh4")),
    "tic30": Profile(preamble="\t.text\n"),
    "tic4x": Profile(preamble="\t.text\n"),
    "tic54x": Profile(preamble="\t.text\n"),
    "tic6x": Profile(allow_trailing_zero_pad=True),
    "visium": Profile(flags=("-mtune=gr6",), allow_trailing_zero_pad=True, per_line_only=True),
    "x86": Profile(flags=("--64",)),
    "xtensa": Profile(flags=("--no-transform",)),
}


def extract_text_bytes(family: str, data: bytes) -> bytes:
    """Extract raw `.text` section bytes from ELF, COFF, or a.out object data."""
    if data[:4] == b"\x7fELF":
        return _extract_elf_text(data)
    if family == "pdp11":
        # PDP-11 a.out: 16-byte little-endian header; text size at offset 2 (u16).
        if len(data) < 16:
            raise ValueError("pdp11 a.out too short")
        text_size = struct.unpack_from("<H", data, 2)[0]
        return data[16 : 16 + text_size]
    if family == "ns32k":
        # BSD/Mach a.out (ns32k-pc532-mach): 32-byte LE header; a_text at offset 4 (u32).
        if len(data) < 32:
            raise ValueError("ns32k a.out too short")
        text_size = struct.unpack_from("<I", data, 4)[0]
        return data[32 : 32 + text_size]
    if family in ("tic30", "tic4x", "tic54x", "z8k"):
        return _extract_coff_text(family, data)
    raise ValueError(f"unsupported object format for {family} (magic={data[:4].hex()})")


def _extract_elf_text(data: bytes) -> bytes:
    ei_class = data[4]
    ei_data = data[5]
    endian = "<" if ei_data == 1 else ">"
    if ei_class == 1:
        e_shoff = struct.unpack_from(f"{endian}I", data, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 46)
        sh_fmt = f"{endian}IIIIIIIIII"
    elif ei_class == 2:
        e_shoff = struct.unpack_from(f"{endian}Q", data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 58)
        sh_fmt = f"{endian}IIQQQQIIQQ"
    else:
        raise ValueError(f"invalid ELF class {ei_class}")

    if e_shnum == 0 or e_shoff == 0:
        return b""
    shstr_hdr = struct.unpack_from(sh_fmt, data, e_shoff + e_shstrndx * e_shentsize)
    shstr_off, shstr_size = shstr_hdr[4], shstr_hdr[5]
    shstr = data[shstr_off : shstr_off + shstr_size]

    fallback = b""
    for i in range(e_shnum):
        hdr = struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize)
        name_off = hdr[0]
        end = shstr.find(b"\x00", name_off)
        name = shstr[name_off:end].decode("ascii", errors="replace")
        if name == ".text":
            sh_offset, sh_size = hdr[4], hdr[5]
            return data[sh_offset : sh_offset + sh_size]
        if name == "P":
            sh_offset, sh_size = hdr[4], hdr[5]
            fallback = data[sh_offset : sh_offset + sh_size]
    return fallback


def _extract_coff_text(family: str, data: bytes) -> bytes:
    if family == "z8k":
        endian = ">"
        hdr_size = 20
        sh_size = 40
        word_bytes = 1
        nscns = struct.unpack_from(">H", data, 2)[0]
        opthdr = struct.unpack_from(">H", data, 16)[0]
    elif family == "tic30":
        endian = "<"
        hdr_size = 20
        sh_size = 40
        word_bytes = 1
        nscns = struct.unpack_from("<H", data, 2)[0]
        opthdr = struct.unpack_from("<H", data, 16)[0]
    else:
        # TI COFF1 (0x00c1, tic54x) / TI COFF2 (0x00c2, tic4x): 22-byte header
        endian = "<"
        magic, nscns = struct.unpack_from("<HH", data, 0)
        opthdr = struct.unpack_from("<H", data, 16)[0]
        hdr_size = 22
        sh_size = 48 if magic == 0x00C2 else 40
        word_bytes = 4 if family == "tic4x" else 2

    off = hdr_size + opthdr
    for _ in range(nscns):
        name = data[off : off + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
        size, scnptr = struct.unpack_from(f"{endian}II", data, off + 16)
        if name == ".text":
            byte_len = size * word_bytes
            return data[scnptr : scnptr + byte_len]
        off += sh_size
    return b""


def assemble_snippet(
    as_bin: str,
    family: str,
    source: str,
    flags: tuple[str, ...],
    work_dir: Path,
    tag: str,
) -> tuple[bool, bytes, str]:
    src_path = work_dir / f"{tag}.s"
    obj_path = work_dir / f"{tag}.o"
    src_path.write_text(source, encoding="utf-8")
    proc = subprocess.run(
        [as_bin, *flags, "-o", str(obj_path), str(src_path)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0 or not obj_path.exists():
        return False, b"", proc.stderr.strip()
    raw = obj_path.read_bytes()
    return True, extract_text_bytes(family, raw), proc.stderr.strip()


def parse_fixture(path: Path) -> list[tuple[int, bytes, str]]:
    rows: list[tuple[int, bytes, str]] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "\t" not in raw_line:
            raise ValueError(f"{path}:{lineno}: missing tab separator")
        hex_part, insn = raw_line.split("\t", 1)
        rows.append((lineno, bytes.fromhex(hex_part.strip()), insn.strip()))
    return rows


def bytes_match(expected: bytes, actual: bytes, allow_trailing_zero_pad: bool) -> bool:
    if actual == expected:
        return True
    if allow_trailing_zero_pad and len(actual) >= len(expected):
        if actual[: len(expected)] == expected and all(b == 0 for b in actual[len(expected) :]):
            return True
    return False


class FamilyResult(NamedTuple):
    family: str
    target: str
    version: str
    total: int
    matched: int
    diffs: list[tuple[int, str, str, str]]
    unparsed: list[tuple[int, str, str]]


def normalized_candidates(family: str, insn: str) -> list[tuple[str, slice | None]]:
    """Return `(asm_snippet, byte_slice)` candidates for fixture lines that encode
    normalized branch/PC-relative operands or target-specific register prefixes."""
    cands: list[tuple[str, slice | None]] = [(f"\t{insn}", None)]
    if family == "parisc":
        prefixed = re.sub(r"\b(r\d+|sp|sar)\b", r"%\1", insn)
        if prefixed != insn:
            cands.insert(0, (f"\t{prefixed}", None))
    elif family == "ip2k" and insn.startswith(".byte "):
        cands.append((f"\t{insn}\n\t.balign 2", None))
    elif family == "riscv" and insn.endswith(", 0"):
        cands.append((f"\t{insn[:-1]}.", None))
    elif family == "pdp11":
        m = re.match(r"^sob\s+(r\d+),(\d+)$", insn)
        if m:
            disp = int(m.group(2))
            cands.append((f"1:\t.space {disp * 2}\n\tsob {m.group(1)}, 1b+2", slice(-2, None)))
        elif re.match(r"^(b[a-z]+)\s+(-?\d+)$", insn):
            mnem, disp_s = insn.split()
            disp = int(disp_s)
            cands.append((f"\t.space 32\n1:\t{mnem} 1b+({2 + 2 * disp})", slice(32, 34)))
    elif family == "superh":
        if re.match(r"^(bf|bt|bf/s|bt/s|bra|bsr)\s+-4$", insn):
            mnem = insn.split()[0]
            cands.append((f"1:\t{mnem} 1b", slice(0, 2)))
        elif "@(0,pc)" in insn:
            src = "\t" + insn.replace("@(0,pc)", "1f") + "\n\tnop\n1:\t.long 0"
            cands.append((src, slice(0, 2)))
    elif family == "csky":
        m_br = re.match(r"^(br16|bt16|bf16|br32|bt32|bf32)\s+(-?\d+)$", insn)
        if m_br:
            cands.append((f"1:\t{m_br.group(1)} 1b+{m_br.group(2)}", None))
        m_movih = re.match(r"^movih32\s+(r\d+),\s*0x([0-9a-fA-F]+)0000$", insn)
        if m_movih:
            cands.append((f"\tmovih32 {m_movih.group(1)}, 0x{m_movih.group(2)}", None))
        m_word = re.match(r"^\.word\s+0x([0-9a-fA-F]{4})([0-9a-fA-F]{4})$", insn)
        if m_word:
            cands.append((f"\t.short 0x{m_word.group(1)}, 0x{m_word.group(2)}", None))
    return cands


def verify_family(repo_root: Path, family: str, target: str) -> FamilyResult:
    as_bin = f"{target}-as"
    ver_proc = subprocess.run([as_bin, "--version"], capture_output=True, text=True, check=True)
    version = ver_proc.stdout.splitlines()[0].strip()

    fixture_dir = FIXTURE_DIR_OVERRIDES.get(family, family)
    fixture_path = repo_root / "fixtures" / "gas" / fixture_dir / "insn" / "core.txt"
    rows = parse_fixture(fixture_path)
    profile = PROFILES.get(family, Profile())

    with tempfile.TemporaryDirectory(prefix=f"stratum-verify-{family}-") as td:
        work_dir = Path(td)

        # Fast path: assemble the entire fixture in one invocation.
        if not profile.per_line_only and rows:
            batch_src = profile.preamble + "".join(
                f"{profile.indent}{insn}{profile.line_suffix}\n" for _, _, insn in rows
            )
            ok, got, _ = assemble_snippet(as_bin, family, batch_src, profile.flags, work_dir, "batch")
            want_all = b"".join(exp for _, exp, _ in rows)
            if ok and bytes_match(want_all, got, profile.allow_trailing_zero_pad):
                return FamilyResult(family, target, version, len(rows), len(rows), [], [])

        # Per-line verification with primary + alternative profiles.
        matched = 0
        diffs: list[tuple[int, str, str, str]] = []
        unparsed: list[tuple[int, str, str]] = []

        attempts = [(profile.flags, profile.preamble), *profile.alt_profiles]
        for idx, (lineno, expected, insn) in enumerate(rows):
            line_matched = False
            first_diff: tuple[str, str] | None = None
            last_err = ""
            for cand_src, byte_slice in normalized_candidates(family, insn):
                for flags, preamble in attempts:
                    src = f"{preamble}{cand_src}{profile.line_suffix}\n"
                    ok, got, err = assemble_snippet(as_bin, family, src, flags, work_dir, f"l{idx}")
                    if not ok:
                        last_err = err
                        continue
                    sliced = got[byte_slice] if byte_slice is not None else got
                    if bytes_match(expected, sliced, profile.allow_trailing_zero_pad):
                        line_matched = True
                        break
                    # CRIS emits trailing delay-slot nop (0f05) plus optional zero pad for branches.
                    if family == "cris" and bytes_match(expected + b"\x0f\x05", sliced, True):
                        line_matched = True
                        break
                    if first_diff is None:
                        first_diff = (expected.hex(), sliced.hex())
                if line_matched:
                    break
            if line_matched:
                matched += 1
            elif first_diff is not None:
                diffs.append((lineno, insn, first_diff[0], first_diff[1]))
            else:
                unparsed.append((lineno, insn, last_err.splitlines()[0] if last_err else "as failed"))

        return FamilyResult(family, target, version, len(rows), matched, diffs, unparsed)


def load_targets(targets_file: Path) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for raw in targets_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fam, target = line.split("\t", 1)
        out.append((fam.strip(), target.strip()))
    return out


class VintageTarget(NamedTuple):
    family: str
    assembler: str
    cpu: str
    simulator: str
    extra_tools: tuple[str, ...]


VINTAGE_SMOKE_PROBES: dict[str, tuple[str, bytes]] = {
    "m6800": ("LDAA #$42\n\tADDA #$01\n\tNOP", bytes.fromhex("86428b0101")),
    "m6805": ("LDA #$42\n\tADD #$01\n\tNOP", bytes.fromhex("a642ab019d")),
    "m6809": ("LDA #$42\n\tADDA #$01\n\tNOP", bytes.fromhex("86428b0112")),
    "mos6502": ("LDA #$42\n\tADC #$01\n\tNOP", bytes.fromhex("a9426901ea")),
    "mcs51": ("MOV A,#42H\n\tADD A,R1\n\tRET", bytes.fromhex("74422922")),
    "mcs48": ("MOV A,#42H\n\tADD A,R1\n\tRET", bytes.fromhex("23426983")),
    "i8085": ("MVI A,42H\n\tADI 01H\n\tRIM\n\tSIM\n\tRET", bytes.fromhex("3e42c6012030c9")),
}


def load_vintage_targets(vintage_file: Path) -> list[VintageTarget]:
    out: list[VintageTarget] = []
    for raw in vintage_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in raw.split("\t")]
        if len(parts) != 5:
            raise ValueError(f"{vintage_file}: expected 5 tab-separated fields, got {raw!r}")
        extras = tuple(t.strip() for t in parts[4].split(",") if t.strip())
        out.append(VintageTarget(parts[0], parts[1], parts[2], parts[3], extras))
    return out


def assemble_asl_raw(cpu: str, body: str, work_dir: Path, tag: str) -> bytes:
    asm_path = work_dir / f"{tag}.asm"
    p_path = work_dir / f"{tag}.p"
    bin_path = work_dir / f"{tag}.bin"
    asm_path.write_text(f"\tCPU {cpu}\n\tORG 0\n\t{body}\n", encoding="utf-8")
    subprocess.run(["asl", "-q", str(asm_path), "-o", str(p_path)], check=True, capture_output=True, text=True)
    subprocess.run(["p2bin", str(p_path), str(bin_path)], check=True, capture_output=True, text=True)
    return bin_path.read_bytes()


def assemble_lwasm_raw(body: str, work_dir: Path, tag: str) -> bytes:
    asm_path = work_dir / f"{tag}_lw.asm"
    bin_path = work_dir / f"{tag}_lw.bin"
    asm_path.write_text(f"\tORG 0\n\t{body}\n", encoding="utf-8")
    subprocess.run(
        ["lwasm", "-f", "raw", "-o", str(bin_path), str(asm_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return bin_path.read_bytes()


def assemble_ca65_raw(body: str, work_dir: Path, tag: str) -> bytes:
    asm_path = work_dir / f"{tag}_ca65.s"
    obj_path = work_dir / f"{tag}_ca65.o"
    cfg_path = work_dir / f"{tag}_ca65.cfg"
    bin_path = work_dir / f"{tag}_ca65.bin"
    asm_path.write_text(f'.segment "CODE"\n\t{body}\n', encoding="utf-8")
    cfg_path.write_text(
        "MEMORY { ROM: start = $0000, size = $1000, file = %O; }\n"
        "SEGMENTS { CODE: load = ROM, type = ro; }\n",
        encoding="utf-8",
    )
    subprocess.run(["ca65", "-o", str(obj_path), str(asm_path)], check=True, capture_output=True, text=True)
    subprocess.run(
        ["ld65", "-C", str(cfg_path), "-o", str(bin_path), str(obj_path)],
        check=True,
        capture_output=True,
        text=True,
    )
    return bin_path.read_bytes()


def verify_vintage_targets(repo_root: Path, targets: list[VintageTarget], strict: bool) -> int:
    failures = 0
    with tempfile.TemporaryDirectory(prefix="stratum-verify-vintage-") as td:
        work_dir = Path(td)
        for vt in targets:
            required_bins = [vt.assembler] + [
                t for t in vt.extra_tools if not t.startswith("ucsim_")
            ]
            missing_bins = [b for b in required_bins if shutil.which(b) is None]
            if missing_bins:
                print(
                    f"MISSING {vt.family:12s} ({vt.assembler} cpu={vt.cpu}): missing on PATH: {', '.join(missing_bins)}"
                )
                failures += 1
                continue

            if vt.family not in VINTAGE_SMOKE_PROBES:
                print(f"ERROR   {vt.family:12s}: no vintage smoke probe defined")
                failures += 1
                continue

            snippet, expected = VINTAGE_SMOKE_PROBES[vt.family]
            got = assemble_asl_raw(vt.cpu, snippet, work_dir, vt.family)
            extras_ok = True
            extra_notes: list[str] = []
            if "lwasm" in vt.extra_tools:
                lw_got = assemble_lwasm_raw(snippet, work_dir, vt.family)
                if lw_got != expected:
                    extras_ok = False
                    extra_notes.append(f"lwasm={lw_got.hex()}")
                else:
                    extra_notes.append("lwasm=ok")
            if "ca65" in vt.extra_tools:
                ca_got = assemble_ca65_raw(snippet, work_dir, vt.family)
                if ca_got != expected:
                    extras_ok = False
                    extra_notes.append(f"ca65={ca_got.hex()}")
                else:
                    extra_notes.append("ca65=ok")

            if got == expected and extras_ok:
                note = f" [{', '.join(extra_notes)}]" if extra_notes else ""
                print(
                    f"OK      {vt.family:12s} ({vt.assembler} cpu={vt.cpu:5s} sim={vt.simulator:14s}) "
                    f"bytes={got.hex()}{note}"
                )
            else:
                failures += 1
                note = f" ({', '.join(extra_notes)})" if extra_notes else ""
                print(
                    f"DIFF    {vt.family:12s} ({vt.assembler} cpu={vt.cpu:5s}) "
                    f"expected={expected.hex()} actual={got.hex()}{note}"
                )

            # Verify checked-in vintage fixtures if present.
            for candidate in (
                repo_root / "fixtures" / "vintage" / vt.family / "insn" / "core.txt",
                repo_root / "fixtures" / "gas" / vt.family / "insn" / "core.txt",
            ):
                if candidate.is_file():
                    rows = parse_fixture(candidate)
                    for lineno, exp, insn in rows:
                        row_got = assemble_asl_raw(vt.cpu, insn, work_dir, f"{vt.family}_{lineno}")
                        if row_got != exp:
                            failures += 1
                            print(
                                f"    DIFF {candidate}:{lineno}: {insn!r} expected={exp.hex()} actual={row_got.hex()}"
                            )

    print("-" * 88)
    print(f"VINTAGE TOTAL across {len(targets)} targets: {len(targets) - failures}/{len(targets)} passed")
    if strict and failures > 0:
        return 1
    return 1 if failures > 0 else 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify Stratum GAS fixtures against GNU as and/or vintage black-box assemblers."
    )
    parser.add_argument("--repo", default="/work", help="Repository root containing fixtures/ and oracle/")
    parser.add_argument("--jobs", type=int, default=os.cpu_count() or 4, help="Parallel worker threads")
    parser.add_argument("--show-diffs", type=int, default=5, help="Max diffs/unparsed lines to print per family")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero on any byte diff")
    parser.add_argument(
        "--vintage",
        "--smoke-vintage",
        dest="vintage",
        action="store_true",
        help="Verify vintage non-binutils targets from oracle/vintage-targets.tsv",
    )
    parser.add_argument(
        "--all",
        dest="verify_all",
        action="store_true",
        help="Verify both GNU as targets and vintage targets",
    )
    parser.add_argument(
        "families",
        nargs="*",
        help="Subset of oracle/targets.tsv (or oracle/vintage-targets.tsv with --vintage) family names",
    )
    args = parser.parse_args()

    repo_root = Path(args.repo)
    if args.vintage and not args.verify_all:
        vintage_targets = load_vintage_targets(repo_root / "oracle" / "vintage-targets.tsv")
        if args.families:
            wanted = set(args.families)
            vintage_targets = [vt for vt in vintage_targets if vt.family in wanted]
            missing = wanted - {vt.family for vt in vintage_targets}
            if missing:
                print(f"error: unknown vintage oracle families: {', '.join(sorted(missing))}", file=sys.stderr)
                return 2
        return verify_vintage_targets(repo_root, vintage_targets, args.strict)

    targets = load_targets(repo_root / "oracle" / "targets.tsv")
    vintage_targets = load_vintage_targets(repo_root / "oracle" / "vintage-targets.tsv")
    if args.families:
        wanted = set(args.families)
        targets = [(f, t) for f, t in targets if f in wanted]
        vintage_targets = [vt for vt in vintage_targets if vt.family in wanted]
        found = {f for f, _ in targets} | ({vt.family for vt in vintage_targets} if args.verify_all else set())
        missing = wanted - found
        if missing:
            print(f"error: unknown oracle families: {', '.join(sorted(missing))}", file=sys.stderr)
            return 2

    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(lambda pair: verify_family(repo_root, pair[0], pair[1]), targets))

    total_rows = 0
    total_matched = 0
    total_diffs = 0
    total_unparsed = 0
    versions: set[str] = set()

    for res in results:
        total_rows += res.total
        total_matched += res.matched
        total_diffs += len(res.diffs)
        total_unparsed += len(res.unparsed)
        versions.add(res.version)
        status = "OK" if not res.diffs and not res.unparsed else ("DIFF" if res.diffs else "PARTIAL")
        print(
            f"{status:7s} {res.family:12s} ({res.target:22s}) "
            f"{res.matched:5d}/{res.total:<5d} matched, {len(res.diffs):3d} diffs, {len(res.unparsed):3d} unparsed"
        )
        for lineno, insn, exp, got in res.diffs[: args.show_diffs]:
            print(f"    DIFF    L{lineno}: {insn!r} expected={exp} actual={got}")
        for lineno, insn, err in res.unparsed[: args.show_diffs]:
            print(f"    UNPARSE L{lineno}: {insn!r} ({err})")

    print("-" * 88)
    print(f"Oracle versions: {', '.join(sorted(versions))}")
    print(
        f"TOTAL across {len(results)} active targets: "
        f"{total_matched}/{total_rows} matched, {total_diffs} byte diffs, {total_unparsed} unparsed"
    )
    rc = 1 if args.strict and (total_diffs > 0 or total_unparsed > 0) else 0
    if args.verify_all and vintage_targets:
        print()
        v_rc = verify_vintage_targets(repo_root, vintage_targets, args.strict)
        rc = rc or v_rc
    return rc


if __name__ == "__main__":
    raise SystemExit(main())

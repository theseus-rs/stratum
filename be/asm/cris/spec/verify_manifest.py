#!/usr/bin/env python3
"""Verify the declared CRIS v32 selector manifest and optional public PDF."""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import NoReturn


CRATE = Path(__file__).resolve().parents[1]
MANIFEST = Path(__file__).with_name("cris-v32-scope.tsv")
RUST_SOURCE = CRATE / "src" / "lib.rs"
MANIFEST_SHA256 = "dae52ad7e25dbf9c5266385b20c85166802858923545961870e51cd0d533129c"
PDF_SHA256 = "6bb9cb0d1c67c66f83129b2e33fc199f83074de435e3cc98c75ff5af91e3e88e"
PDF_SIZE = 8_069_357
PDF_PAGES = 1_598
HEADER = [
    "source_row",
    "mnemonic",
    "pattern",
    "size_rule",
    "field_order",
    "immediate_rule",
    "operand_contract",
    "source_pages",
]
SOURCE_ROWS = (
    "BCC", "ADDOQ", "BREAK", "ADDQ", "MOVEQ", "SUBQ", "CMPQ", "ANDQ",
    "ORQ", "BTSTQ", "ASRQ", "LSLQ", "LSRQ", "ADDU", "ADDS", "MOVU",
    "MOVS", "SUBU", "SUBS", "LSL", "ADDI", "MULU", "MULS", "ADDI_ACR",
    "NEG", "BOUND", "ADD", "MOVE", "SUB", "CMP", "AND", "OR", "ASR",
    "LSR", "SETF", "CLEARF",
)


def fail(message: str) -> NoReturn:
    print(f"CRIS manifest verification failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pattern_bits(pattern: str) -> tuple[int, int]:
    if re.fullmatch(r"[01x]{16}", pattern) is None:
        fail(f"invalid 16-bit selector pattern {pattern!r}")
    mask = 0
    value = 0
    for character in pattern:
        mask <<= 1
        value <<= 1
        if character != "x":
            mask |= 1
            value |= int(character)
    return mask, value


def read_manifest() -> list[dict[str, str]]:
    digest = sha256(MANIFEST)
    if digest != MANIFEST_SHA256:
        fail(f"manifest SHA-256 {digest}, expected {MANIFEST_SHA256}")
    with MANIFEST.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != HEADER:
            fail(f"unexpected manifest header: {reader.fieldnames!r}")
        rows = list(reader)
    if tuple(row["source_row"] for row in rows) != SOURCE_ROWS:
        fail("manifest does not contain the exact ordered 36-row source inventory")
    for index, row in enumerate(rows, 1):
        if set(row) != set(HEADER) or any(not row[field] for field in HEADER):
            fail(f"row {index} is missing a required field")
        pattern_bits(row["pattern"])
        if row["size_rule"] not in {"none", "z", "m"}:
            fail(f"{row['source_row']}: invalid size rule {row['size_rule']!r}")
        if row["field_order"] not in {
            "bcc", "addoq", "break", "quick6", "quick5", "rd_rs", "rs_rd",
            "rs_rd_acr", "flags",
        }:
            fail(f"{row['source_row']}: invalid field-order contract")
        if row["immediate_rule"] not in {
            "none", "branch-even-9", "simm8", "uimm4", "uimm6", "simm6",
            "uimm5", "flags8",
        }:
            fail(f"{row['source_row']}: invalid immediate rule")
        if re.fullmatch(r"[0-9]+(?:,[0-9]+)*", row["source_pages"]) is None:
            fail(f"{row['source_row']}: malformed source-page list")
    return rows


def rust_selectors(source: str) -> list[tuple[str, str, int, int, str]]:
    block = re.search(
        r"const SELECTORS:.*?= &\[(.*?)\n\];\n\nfn selector_is_legal",
        source,
        re.DOTALL,
    )
    if block is None:
        fail("cannot locate production SELECTORS table")
    expression = re.compile(
        r"selector\(\s*SelectorKind::[A-Za-z0-9_]+,\s*"
        r'"([^"]+)",\s*"([^"]+)",\s*'
        r"(0x[0-9a-fA-F_]+),\s*(0x[0-9a-fA-F_]+),\s*"
        r"SizeRule::(None|Z|M),?\s*\)",
        re.DOTALL,
    )
    selectors = [
        (row, mnemonic, int(mask.replace("_", ""), 16),
         int(value.replace("_", ""), 16), size.lower())
        for row, mnemonic, mask, value, size in expression.findall(block.group(1))
    ]
    if len(selectors) != 36:
        fail(f"production SELECTORS table contains {len(selectors)} entries, expected 36")
    return selectors


def verify_production(rows: list[dict[str, str]]) -> None:
    source = RUST_SOURCE.read_text(encoding="utf-8")
    digest_match = re.search(
        r'pub const MANIFEST_SHA256: &str\s*=\s*"([0-9a-f]{64})";', source
    )
    if digest_match is None or digest_match.group(1) != MANIFEST_SHA256:
        fail("production MANIFEST_SHA256 does not pin the checked manifest")
    selectors = rust_selectors(source)
    expected = []
    for row in rows:
        mask, value = pattern_bits(row["pattern"])
        expected.append((row["source_row"], row["mnemonic"], mask, value, row["size_rule"]))
    if selectors != expected:
        for index, (actual, wanted) in enumerate(zip(selectors, expected, strict=True), 1):
            if actual != wanted:
                fail(f"production selector {index} differs: {actual!r} != {wanted!r}")
        fail("production selector table differs from the manifest")


def verify_selector_partition(rows: list[dict[str, str]]) -> None:
    selectors = []
    counts: Counter[str] = Counter()
    for row in rows:
        mask, value = pattern_bits(row["pattern"])
        selectors.append((row["source_row"], mask, value, row["size_rule"]))
    structured = 0
    for word in range(1 << 16):
        matches = [
            source_row
            for source_row, mask, value, size_rule in selectors
            if word & mask == value
            and (size_rule != "m" or ((word >> 4) & 0x3) != 0x3)
        ]
        if len(matches) > 1:
            fail(f"word 0x{word:04x} overlaps selectors {matches}")
        if matches:
            structured += 1
            counts[matches[0]] += 1
    if structured != 31_504 or (1 << 16) - structured != 34_032:
        fail(f"selector partition is {structured}/{(1 << 16) - structured}, expected 31504/34032")
    expected_counts = {
        "BCC": 4096, "ADDOQ": 4096, "BREAK": 16, "SETF": 256, "CLEARF": 256,
    }
    for row in rows:
        source_row = row["source_row"]
        expected = expected_counts.get(source_row)
        if expected is None:
            if source_row in {"ADDQ", "MOVEQ", "SUBQ", "CMPQ", "ANDQ", "ORQ"}:
                expected = 1024
            elif source_row in {
                "BTSTQ", "ASRQ", "LSLQ", "LSRQ", "ADDU", "ADDS", "MOVU", "MOVS",
                "SUBU", "SUBS",
            }:
                expected = 512
            else:
                expected = 768
        if counts[source_row] != expected:
            fail(f"{source_row}: selector cardinality {counts[source_row]}, expected {expected}")


def extract_pdf_pages(path: Path, first: int, last: int) -> str:
    if shutil.which("pdftotext") is None:
        fail("pdftotext is required for PDF verification")
    try:
        return subprocess.run(
            ["pdftotext", "-f", str(first), "-l", str(last), "-layout", str(path), "-"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        fail(f"cannot extract reviewed PDF pages: {error}")


def verify_pdf(path: Path) -> None:
    if not path.is_file():
        fail(f"missing reviewed PDF: {path}")
    if path.stat().st_size != PDF_SIZE:
        fail(f"PDF size {path.stat().st_size}, expected {PDF_SIZE}")
    digest = sha256(path)
    if digest != PDF_SHA256:
        fail(f"PDF SHA-256 {digest}, expected {PDF_SHA256}")
    if shutil.which("pdfinfo") is None:
        fail("pdfinfo is required for PDF verification")
    info = subprocess.run(
        ["pdfinfo", str(path)], check=True, capture_output=True, text=True
    ).stdout
    pages = re.search(r"(?m)^Pages:\s+([0-9]+)\s*$", info)
    if pages is None or int(pages.group(1)) != PDF_PAGES:
        fail(f"PDF page count is not {PDF_PAGES}")
    reviewed = (
        (53, 55, ("General instruction format", "Quick immediate addressing mode", "Table 2.9")),
        (96, 97, ("Table 2.32: Quick immediate mode instructions", "Table 2.34: Register instructions with variable size", "CLEARF <list>")),
        (179, 179, ("NOP - No Operation", "alias for SETF")),
        (191, 191, ("SETF - Set Flags", "Instruction format: SETF")),
    )
    for first, last, anchors in reviewed:
        text = extract_pdf_pages(path, first, last)
        for anchor in anchors:
            if anchor not in text:
                fail(f"reviewed PDF pages {first}-{last} are missing {anchor!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdf", type=Path, nargs="?", help="pinned ETRAX FS Designer's Reference")
    args = parser.parse_args()
    rows = read_manifest()
    verify_production(rows)
    verify_selector_partition(rows)
    status = "manifest/code checks only"
    if args.pdf is not None:
        verify_pdf(args.pdf)
        status = "pinned PDF verified"
    print(
        "CRIS manifest verification: ok "
        f"(36 selectors; 31,504 structured + 34,032 raw words; {status}; "
        f"SHA-256 {MANIFEST_SHA256})"
    )


if __name__ == "__main__":
    main()

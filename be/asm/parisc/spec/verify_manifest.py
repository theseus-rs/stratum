#!/usr/bin/env python3
"""Verify the PA-RISC 1.1 declared manifest and optional reviewed manual."""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import NoReturn


CRATE = Path(__file__).resolve().parents[1]
MANIFEST = Path(__file__).with_name("pa11-declared.tsv")
RUST_SOURCE = CRATE / "src" / "lib.rs"
MANIFEST_SHA256 = "ed323b3ac320f6a45ce0430cc7432417f018dcb2d3c2b32f7ac39ef6606dd7c0"
PDF_SHA256 = "9ebb5eb9a178202027f26d415ade387710f0800fa10aa932662227f8b0510949"
PDF_SIZE = 1_379_453
PDF_PAGES = 424
HEADER = [
    "source_row", "mnemonic", "mask", "value", "form", "variables", "feature",
    "pdf_page", "source_scope", "priority",
]
SOURCE_ROWS = (
    "NOP", "SYNC", "COPY", "AND", "OR", "XOR", "ADD", "SUB", "LDBX", "LDHX",
    "LDWX", "MTCTL", "MFCTL", "LDSID",
)
VARIABLE_BITS = {
    "fixed": 0,
    "gpr2": 10,
    "gpr3": 15,
    "control-to": 10,
    "control-from": 10,
    "ldsid": 10,
}


def fail(message: str) -> NoReturn:
    print(f"PA-RISC manifest verification failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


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
        fail("manifest does not contain the exact ordered 14-row inventory")
    for index, row in enumerate(rows, 1):
        if set(row) != set(HEADER) or any(not row[field] for field in HEADER):
            fail(f"row {index} is missing a required field")
        if row["priority"] != str(index):
            fail(f"{row['source_row']}: priority is not sequential")
        if row["form"] not in VARIABLE_BITS:
            fail(f"{row['source_row']}: unknown form {row['form']!r}")
        if re.fullmatch(r"[0-9a-f]{8}", row["mask"]) is None:
            fail(f"{row['source_row']}: malformed mask")
        if re.fullmatch(r"[0-9a-f]{8}", row["value"]) is None:
            fail(f"{row['source_row']}: malformed value")
        mask = int(row["mask"], 16)
        value = int(row["value"], 16)
        if value & ~mask:
            fail(f"{row['source_row']}: value sets a non-mask bit")
        if 32 - mask.bit_count() != VARIABLE_BITS[row["form"]]:
            fail(f"{row['source_row']}: mask does not match its form's variable width")
        if row["variables"] == "none" and row["form"] != "fixed":
            fail(f"{row['source_row']}: parameterized form has no named variables")
        if row["variables"] != "none" and row["form"] == "fixed":
            fail(f"{row['source_row']}: fixed form unexpectedly names variables")
        if re.fullmatch(r"[0-9]+", row["pdf_page"]) is None:
            fail(f"{row['source_row']}: malformed PDF page")
    return rows


def rust_integer(token: str, constants: dict[str, int]) -> int:
    token = token.strip()
    if token == "u32::MAX":
        return 0xFFFF_FFFF
    if token in constants:
        return constants[token]
    if re.fullmatch(r"0x[0-9a-fA-F_]+", token):
        return int(token.replace("_", ""), 16)
    fail(f"unsupported Rust integer expression {token!r}")


def rust_definitions(source: str) -> list[tuple[str, int, int, str, str]]:
    constants: dict[str, int] = {}
    for name in ("NOP_WORD", "SYNC_WORD"):
        match = re.search(rf"const {name}: u32 = (0x[0-9a-fA-F_]+);", source)
        if match is None:
            fail(f"cannot locate production constant {name}")
        constants[name] = int(match.group(1).replace("_", ""), 16)
    table = re.search(
        r"const FIXED_DEFS:.*?= &\[(.*?)\n\];\n\nfn encode_preserved",
        source,
        re.DOTALL,
    )
    if table is None:
        fail("cannot locate production PA-RISC definition tables")
    expression = re.compile(
        r'Def::new\(\s*"([^"]+)",\s*([^,]+),\s*([^,]+),\s*'
        r"(Form::(?:Fixed|Gpr2|Gpr3)|Form::ControlMove\(ControlKind::(\w+)\))\s*,?\s*\)"
        r'(?:\s*\.feature\("([^"]+)"\))?',
        re.DOTALL,
    )
    forms = {
        "Form::Fixed": "fixed",
        "Form::Gpr2": "gpr2",
        "Form::Gpr3": "gpr3",
        "ToControl": "control-to",
        "FromControl": "control-from",
        "LoadSpaceId": "ldsid",
    }
    definitions = []
    for mnemonic, value, mask, form, control, feature in expression.findall(table.group(1)):
        form_name = forms[control or form]
        definitions.append(
            (
                mnemonic,
                rust_integer(mask, constants),
                rust_integer(value, constants),
                form_name,
                feature or "base",
            )
        )
    if len(definitions) != 14:
        fail(f"production tables contain {len(definitions)} entries, expected 14")
    return definitions


def verify_production(rows: list[dict[str, str]]) -> None:
    source = RUST_SOURCE.read_text(encoding="utf-8")
    digest = re.search(
        r'pub const MANIFEST_SHA256: &str\s*=\s*"([0-9a-f]{64})";', source
    )
    if digest is None or digest.group(1) != MANIFEST_SHA256:
        fail("production MANIFEST_SHA256 does not pin the checked manifest")
    actual = rust_definitions(source)
    expected = [
        (
            row["mnemonic"], int(row["mask"], 16), int(row["value"], 16),
            row["form"], row["feature"],
        )
        for row in rows
    ]
    if actual != expected:
        for index, (found, wanted) in enumerate(zip(actual, expected, strict=True), 1):
            if found != wanted:
                fail(f"production definition {index} differs: {found!r} != {wanted!r}")
        fail("production definition table differs from the manifest")


def verify_intersections_and_union(rows: list[dict[str, str]]) -> None:
    selectors = [
        (row["source_row"], int(row["mask"], 16), int(row["value"], 16))
        for row in rows
    ]
    intersections: set[frozenset[str]] = set()
    for index, (left_name, left_mask, left_value) in enumerate(selectors):
        for right_name, right_mask, right_value in selectors[index + 1:]:
            if (left_value ^ right_value) & left_mask & right_mask == 0:
                intersections.add(frozenset((left_name, right_name)))
    expected = {
        frozenset(("NOP", "COPY")),
        frozenset(("NOP", "OR")),
        frozenset(("COPY", "OR")),
    }
    if intersections != expected:
        fail(f"unexpected selector intersections: {sorted(map(sorted, intersections))}")

    words: set[int] = set()
    for _name, mask, value in selectors:
        positions = [bit for bit in range(32) if mask & (1 << bit) == 0]
        for assignment in range(1 << len(positions)):
            word = value
            for selector, position in enumerate(positions):
                if assignment & (1 << selector):
                    word |= 1 << position
            words.add(word)
    if len(words) != 265_217:
        fail(f"structured union contains {len(words)} words, expected 265217")
    if (1 << 32) - len(words) != 4_294_702_079:
        fail("raw complement cardinality differs from the declared audit")


def pdf_text(path: Path, page: int) -> str:
    if shutil.which("pdftotext") is None:
        fail("pdftotext is required for PDF verification")
    try:
        return subprocess.run(
            ["pdftotext", "-f", str(page), "-l", str(page), "-layout", str(path), "-"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        fail(f"cannot extract PDF page {page}: {error}")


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
    anchors = {
        124: "LOAD WORD INDEXED",
        125: "LOAD HALFWORD INDEXED",
        126: "LOAD BYTE INDEXED",
        171: "ADD,cond",
        185: "SUB,cond",
        193: "The COPY pseudo-operation",
        194: "XOR,cond",
        195: "AND,cond",
        234: "LOAD SPACE IDENTIFIER",
        236: "MOVE TO CONTROL REGISTER",
        239: "MOVE FROM CONTROL REGISTER",
        240: "SYNCHRONIZE CACHES",
    }
    for page, anchor in anchors.items():
        if anchor not in pdf_text(path, page):
            fail(f"reviewed PDF page {page} is missing {anchor!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pdf", type=Path, nargs="?", help="pinned PA-RISC 1.1 manual")
    args = parser.parse_args()
    rows = read_manifest()
    verify_production(rows)
    verify_intersections_and_union(rows)
    status = "manifest/code checks only"
    if args.pdf is not None:
        verify_pdf(args.pdf)
        status = "pinned PDF verified"
    print(
        "PA-RISC manifest verification: ok "
        f"(14 rows; 265,217 structured + 4,294,702,079 raw words; {status}; "
        f"SHA-256 {MANIFEST_SHA256})"
    )


if __name__ == "__main__":
    main()

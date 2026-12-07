#!/usr/bin/env python3
"""Reconstruct and verify the exact SPARC V8/V9 public signature inventory."""

from __future__ import annotations

import argparse
import csv
import hashlib
import re
import sys
from collections import Counter
from pathlib import Path
from typing import NoReturn


CRATE = Path(__file__).resolve().parents[1]
MANIFEST = Path(__file__).with_name("sparc-v8-v9-declared.tsv")
RUST_SOURCE = CRATE / "src" / "lib.rs"
MANIFEST_SHA256 = "feb3cca65c4816a4f66b909d5359941df0c81de8cc365658f11c3b10d0cfceb5"
V8_PDF_SHA256 = "af9b4db1d2d4a2eb5678694fe415ff7eed64964af0bb3ba2b36f6af3f2817c38"
V9_PDF_SHA256 = "72cd5534f2c5826cea3afa5a1b778ea289a0a7e3386f4f2cf0c3169714740d62"
HEADER = ["group", "mnemonic", "selector", "kind", "availability", "source"]
EXPECTED_GROUPS = Counter(
    {
        "fixed": 6,
        "branch": 19,
        "fp-branch": 16,
        "trap": 16,
        "int": 41,
        "load-store": 21,
        "fp": 35,
        "adapter": 11,
        "raw": 1,
    }
)


def fail(message: str) -> NoReturn:
    print(f"SPARC manifest verification failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read_manifest() -> list[tuple[str, str, str, str, str, str]]:
    digest = sha256(MANIFEST)
    if digest != MANIFEST_SHA256:
        fail(f"manifest SHA-256 {digest}, expected {MANIFEST_SHA256}")
    with MANIFEST.open(encoding="utf-8", newline="") as stream:
        reader = csv.DictReader(stream, delimiter="\t")
        if reader.fieldnames != HEADER:
            fail(f"unexpected manifest header: {reader.fieldnames!r}")
        dictionaries = list(reader)
    if len(dictionaries) != 166:
        fail(f"manifest contains {len(dictionaries)} signatures, expected 166")
    if Counter(row["group"] for row in dictionaries) != EXPECTED_GROUPS:
        fail("manifest signature groups differ from the declared 6/19/16/16/41/21/35/11/1 partition")
    rows = []
    for index, row in enumerate(dictionaries, 1):
        if set(row) != set(HEADER) or any(not row[field] for field in HEADER):
            fail(f"row {index} is missing a required field")
        if row["availability"] not in {"v8-v9", "v9"}:
            fail(f"row {index}: invalid availability {row['availability']!r}")
        rows.append(tuple(row[field] for field in HEADER))
    if len(rows) != len(set(rows)):
        fail("manifest contains a duplicate complete signature")
    return rows


def array_block(source: str, name: str) -> str:
    match = re.search(rf"const {name}:.*?= &\[(.*?)\n\];", source, re.DOTALL)
    if match is None:
        fail(f"cannot locate production Rust array {name}")
    return match.group(1)


def rust_constants(source: str) -> dict[str, int]:
    constants: dict[str, int] = {}
    for name in ("NOP_WORD", "RETL_WORD", "RET_WORD", "RESTORE_WORD", "DONE_WORD", "RETRY_WORD"):
        match = re.search(rf"const {name}: u32 = (0x[0-9a-fA-F_]+);", source)
        if match is None:
            fail(f"cannot locate production constant {name}")
        constants[name] = int(match.group(1).replace("_", ""), 16)
    return constants


def grouped_word(word: int) -> str:
    raw = f"{word:08x}"
    return f"0x{raw[:4]}_{raw[4:]}"


def fixed_rows(source: str) -> list[tuple[str, str, str, str, str, str]]:
    constants = rust_constants(source)
    pattern = re.compile(
        r'FixedDef\s*\{\s*mnemonic:\s*"([^"]+)",\s*word:\s*([A-Z_]+),\s*\}',
        re.DOTALL,
    )
    rows = []
    for mnemonic, constant in pattern.findall(array_block(source, "FIXED_DEFS")):
        if constant not in constants:
            fail(f"fixed definition {mnemonic} uses unknown constant {constant}")
        availability = "v9" if mnemonic in {"done", "retry"} else "v8-v9"
        rows.append(("fixed", mnemonic, grouped_word(constants[constant]), "none", availability, "manual-fixed"))
    return rows


def condition_rows(
    source: str, array: str, group: str,
) -> list[tuple[str, str, str, str, str, str]]:
    pattern = re.compile(
        r'CondDef\s*\{\s*mnemonic:\s*"([^"]+)",\s*cond:\s*(0x[0-9a-fA-F]+),\s*\}',
        re.DOTALL,
    )
    return [
        (group, mnemonic, f"0x{int(condition, 16):x}", "cond4", "v8-v9", "condition-table")
        for mnemonic, condition in pattern.findall(array_block(source, array))
    ]


def integer_rows(source: str) -> list[tuple[str, str, str, str, str, str]]:
    pattern = re.compile(
        r'IntDef\s*\{\s*mnemonic:\s*"([^"]+)",\s*op3:\s*(0x[0-9a-fA-F]+),\s*'
        r"kind:\s*IntKind::(Alu|Shift32|Shift64),\s*\}",
        re.DOTALL,
    )
    rows = []
    for mnemonic, op3, kind in pattern.findall(array_block(source, "INT_DEFS")):
        rows.append(
            (
                "int", mnemonic, f"0x{int(op3, 16):02x}", kind.lower(),
                "v9" if kind == "Shift64" else "v8-v9", "op3-table",
            )
        )
    return rows


def load_store_rows(source: str) -> list[tuple[str, str, str, str, str, str]]:
    pattern = re.compile(
        r'LoadStoreDef\s*\{\s*mnemonic:\s*"([^"]+)",\s*op3:\s*(0x[0-9a-fA-F]+),\s*'
        r"kind:\s*MemoryKind::(Load|Store)\(RegisterClass::(Gpr|Fpr)\),\s*\}",
        re.DOTALL,
    )
    rows = []
    for mnemonic, op3_raw, operation, register in pattern.findall(array_block(source, "LOAD_STORE_DEFS")):
        op3 = int(op3_raw, 16)
        rows.append(
            (
                "load-store", mnemonic, f"0x{op3:02x}",
                f"{operation.lower()}-{register.lower()}",
                "v9" if op3 in {0x08, 0x0B, 0x0E} else "v8-v9", "op3-table",
            )
        )
    return rows


def floating_rows(source: str) -> list[tuple[str, str, str, str, str, str]]:
    pattern = re.compile(
        r'FpOpDef\s*\{\s*mnemonic:\s*"([^"]+)",\s*op3:\s*(0x[0-9a-fA-F]+),\s*'
        r"opf:\s*(0x[0-9a-fA-F]+),\s*kind:\s*FpKind::(Unary|Binary|Compare),\s*\}",
        re.DOTALL,
    )
    v9_only = {0x002, 0x003, 0x006, 0x007, 0x00A, 0x00B}
    rows = []
    for mnemonic, op3, opf, kind in pattern.findall(array_block(source, "FP_OP_DEFS")):
        opf_value = int(opf, 16)
        rows.append(
            (
                "fp", mnemonic, f"0x{int(op3, 16):02x}/0x{opf_value:03x}", kind.lower(),
                "v9" if opf_value in v9_only else "v8-v9", "opf-table",
            )
        )
    return rows


ADAPTER_ROWS = [
    ("adapter", "sethi", "op2=0x4", "imm22-gpr", "v8-v9", "format2"),
    ("adapter", "call", "op=0x1", "disp30", "v8-v9", "format1"),
    ("adapter", "jmpl", "op3=0x38", "address-gpr", "v8-v9", "op3-table"),
    ("adapter", "flush", "op3=0x3b", "address", "v8-v9", "op3-table"),
    ("adapter", "membar", "op3=0x28", "mask7", "v9", "v9-op3-table"),
    ("adapter", "rd", "op3=0x28", "asr-gpr", "v8-v9", "op3-table"),
    ("adapter", "wr", "op3=0x30", "gpr-op2-asr", "v8-v9", "op3-table"),
    ("adapter", "rdpr", "op3=0x2a", "pr-gpr", "v9", "v9-op3-table"),
    ("adapter", "wrpr", "op3=0x32", "gpr-op2-pr", "v9", "v9-op3-table"),
    ("adapter", "mov", "op3=0x02", "op2-gpr-alias", "v8-v9", "or-alias"),
    ("adapter", "cmp", "op3=0x14", "gpr-op2-alias", "v8-v9", "subcc-alias"),
]


def require_source_pattern(source: str, pattern: str, description: str) -> None:
    if re.search(pattern, source, re.DOTALL) is None:
        fail(f"production source no longer establishes {description}")


def verify_adapter_sources(source: str) -> None:
    requirements = (
        (r"fn encode_sethi\b.*?\(0x4 << 22\)", "sethi op2=4"),
        (r"fn encode_call\b.*?\(0x1 << 30\)", "call op=1"),
        (r"fn encode_jmpl\b.*?format3\(0x2, rd, 0x38", "jmpl op3=0x38"),
        (r"fn encode_flush\b.*?format3\(0x2, 0, 0x3b", "flush op3=0x3b"),
        (r"fn encode_membar\b.*?\(0x28 << 19\)", "membar op3=0x28"),
        (r'if mnemonic == "rd".*?encode_read_state\(module, 0x28, RegisterClass::Asr', "rd op3=0x28"),
        (r'if mnemonic == "wr".*?encode_write_state\(module, 0x30, RegisterClass::Asr', "wr op3=0x30"),
        (r'if mnemonic == "rdpr".*?encode_read_state\(module, 0x2a, RegisterClass::Pr', "rdpr op3=0x2a"),
        (r'if mnemonic == "wrpr".*?encode_write_state\(module, 0x32, RegisterClass::Pr', "wrpr op3=0x32"),
        (r"fn encode_mov\b.*?format3\(0x2, rd, 0x02", "mov OR alias"),
        (r"fn encode_cmp\b.*?format3\(0x2, 0, 0x14", "cmp SUBcc alias"),
        (r'matches!\(mnemonic, "insn" \| "\.word" \| "\.inst"\)', "raw spelling aliases"),
    )
    for pattern, description in requirements:
        require_source_pattern(source, pattern, description)


def production_rows(source: str) -> list[tuple[str, str, str, str, str, str]]:
    verify_adapter_sources(source)
    rows = fixed_rows(source)
    rows.extend(condition_rows(source, "BRANCH_DEFS", "branch"))
    rows.extend(condition_rows(source, "FP_BRANCH_DEFS", "fp-branch"))
    rows.extend(condition_rows(source, "TRAP_DEFS", "trap"))
    rows.extend(integer_rows(source))
    rows.extend(load_store_rows(source))
    rows.extend(floating_rows(source))
    rows.extend(ADAPTER_ROWS)
    rows.append(("raw", "insn", "32-bit", "u32", "v8-v9", "width-rule"))
    return rows


def verify_production(expected: list[tuple[str, str, str, str, str, str]]) -> None:
    source = RUST_SOURCE.read_text(encoding="utf-8")
    digest = re.search(
        r'pub const MANIFEST_SHA256: &str\s*=\s*"([0-9a-f]{64})";', source
    )
    if digest is None or digest.group(1) != MANIFEST_SHA256:
        fail("production MANIFEST_SHA256 does not pin the checked manifest")
    actual = production_rows(source)
    if len(actual) != 166:
        fail(f"production reconstruction yielded {len(actual)} signatures, expected 166")
    if actual != expected:
        for index, (found, wanted) in enumerate(zip(actual, expected, strict=True), 1):
            if found != wanted:
                fail(f"production signature {index} differs: {found!r} != {wanted!r}")
        fail("production signature count differs from the manifest")


def verify_optional_pdf(path: Path, expected: str, label: str) -> None:
    if not path.is_file():
        fail(f"missing reviewed {label} PDF: {path}")
    actual = sha256(path)
    if actual != expected:
        fail(f"{label} PDF SHA-256 {actual}, expected {expected}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--v8-pdf", type=Path, help="optional reviewed SPARC V8 PDF")
    parser.add_argument("--v9-pdf", type=Path, help="optional reviewed SPARC V9 PDF")
    args = parser.parse_args()
    if (args.v8_pdf is None) != (args.v9_pdf is None):
        fail("--v8-pdf and --v9-pdf must be supplied together")
    rows = read_manifest()
    verify_production(rows)
    status = "manifest/code checks only"
    if args.v8_pdf is not None and args.v9_pdf is not None:
        verify_optional_pdf(args.v8_pdf, V8_PDF_SHA256, "SPARC V8")
        verify_optional_pdf(args.v9_pdf, V9_PDF_SHA256, "SPARC V9")
        status = "pinned V8/V9 PDFs verified"
    print(
        "SPARC manifest verification: ok "
        f"(166 public signatures; {status}; SHA-256 {MANIFEST_SHA256})"
    )


if __name__ == "__main__":
    main()

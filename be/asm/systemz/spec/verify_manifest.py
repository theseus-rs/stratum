#!/usr/bin/env python3
"""Verify the exact declared IBM z/Architecture instruction inventory."""

from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src" / "lib.rs"
MANIFEST = ROOT / "spec" / "zarchitecture-sa22-7832-13-declared.tsv"
PDF_SHA256 = "87ca981964864012417fd6e259024f03bb3ba18b4d0309fdded7c74e6ded0d9a"
HEADER = "group\tmnemonic\tformat\tselector\toperand_rule\tsource"


def array_block(source: str, name: str) -> str:
    match = re.search(rf"const {name}:.*?= &\[(.*?)\n\];", source, re.DOTALL)
    if match is None:
        raise SystemExit(f"missing Rust array {name}")
    return match.group(1)


def definitions(source: str) -> list[tuple[str, str, str, str, str, str]]:
    rows: list[tuple[str, str, str, str, str, str]] = []

    for match in re.finditer(
        r'RrDef\s*\{\s*mnemonic: "([^"]+)",\s*opcode: (0x[0-9a-f]+),'
        r"\s*kind: RrKind::(\w+),\s*\}",
        array_block(source, "RR_DEFS"),
        re.DOTALL,
    ):
        mnemonic, opcode, kind = match.groups()
        value = int(opcode, 16)
        instruction_format = "I" if kind == "Imm8" else "RR"
        rows.append(
            (
                "manual",
                mnemonic,
                instruction_format,
                f"{value:02X}",
                kind.lower(),
                "Appendix-B/mnemonic-summary",
            )
        )

    groups = (
        ("RRE_DEFS", "RreDef", "RRE", "B9", "regreg"),
        ("RI_DEFS", "RiDef", "RI", "A7x", None),
        ("RIL_DEFS", "RilDef", "RIL", None, None),
        ("RX_DEFS", "RxDef", "RX", "", "reg-or-mask-memory12"),
        ("RS_DEFS", "RsDef", "RS", "", "reg-reg-memory12"),
        ("SI_DEFS", "SiDef", "SI", "", "memory12-uimm8"),
        ("RXY_DEFS", "RxyDef", "RXY", "E3", "reg-memory20"),
        ("RSY_DEFS", "RsyDef", "RSY", "EB", "reg-reg-memory20"),
        ("SIY_DEFS", "SiyDef", "SIY", "EB", "memory20-uimm8"),
    )
    for array_name, rust_name, instruction_format, prefix, fixed_kind in groups:
        block = array_block(source, array_name)
        if array_name == "RRE_DEFS":
            pattern = rf'{rust_name}\s*\{{\s*mnemonic: "([^"]+)",\s*opcode: (0x[0-9a-f]+),\s*\}}'
        elif array_name in {"RI_DEFS", "RIL_DEFS"}:
            opcode_field = (
                r"opcode_low: (0x[0-9a-f]+)"
                if array_name == "RI_DEFS"
                else r"opcode: (0x[0-9a-f]+),\s*opcode_low: (0x[0-9a-f]+)"
            )
            pattern = (
                rf'{rust_name}\s*\{{\s*mnemonic: "([^"]+)",\s*{opcode_field},'
                r"\s*kind: \w+::(\w+),\s*\}"
            )
        elif array_name in {"RX_DEFS", "RS_DEFS", "SI_DEFS"}:
            pattern = rf'{rust_name}\s*\{{\s*mnemonic: "([^"]+)",\s*opcode: (0x[0-9a-f]+),\s*\}}'
        else:
            pattern = rf'{rust_name}\s*\{{\s*mnemonic: "([^"]+)",\s*opcode_low: (0x[0-9a-f]+),\s*\}}'

        for match in re.finditer(pattern, block, re.DOTALL):
            values = match.groups()
            mnemonic = values[0]
            if array_name == "RIL_DEFS":
                opcode, opcode_low, kind = values[1:]
                selector = f"{int(opcode, 16):02X}x{int(opcode_low, 16):X}"
                operand_rule = kind.lower()
            else:
                opcode_low = values[1]
                selector = f"{prefix}{int(opcode_low, 16):0{2 if instruction_format in {'RRE', 'RXY', 'RSY', 'SIY'} else 1}X}"
                operand_rule = values[2].lower() if array_name == "RI_DEFS" else fixed_kind
            rows.append(
                (
                    "manual",
                    mnemonic,
                    instruction_format,
                    selector,
                    str(operand_rule),
                    "Appendix-B/mnemonic-summary",
                )
            )

    adapters = [
        ("nop", "RX", "47000000", "none"),
        ("br", "RR", "07/F", "reg"),
        ("nopr", "RR", "07/0", "zero-or-one-reg"),
        ("brc", "RI-c", "A7x4", "mask-rel16"),
        ("brcl", "RIL-c", "C0x4", "mask-rel32"),
        ("jg", "RIL-c", "C0F4", "rel32"),
    ]
    rows.extend(
        ("adapter", mnemonic, fmt, selector, operands, "first-party-alias")
        for mnemonic, fmt, selector, operands in adapters
    )
    for match in re.finditer(
        r'BranchAlias\s*\{\s*mnemonic: "([^"]+)",\s*mask: (0x[0-9a-f]+),\s*\}',
        array_block(source, "SHORT_BRANCH_ALIASES"),
        re.DOTALL,
    ):
        mnemonic, mask = match.groups()
        rows.append(
            (
                "adapter",
                mnemonic,
                "RI-c",
                f"A7{int(mask, 16):X}4",
                "rel16",
                "first-party-condition-alias",
            )
        )

    rows.extend(
        [
            ("raw", "insn", "raw16", "first-bits-00", "u16", "architectural-length-rule"),
            ("raw", "insn", "raw32", "first-bits-01-or-10", "u32", "architectural-length-rule"),
            ("raw", "insn", "raw48", "first-bits-11", "u48", "architectural-length-rule"),
        ]
    )
    return rows


def lines(source: str) -> list[str]:
    return [HEADER, *("\t".join(row) for row in definitions(source))]


def manual_opcode(selector: str) -> str:
    return selector.replace("x", "")


def verify_pdf(path: Path, rows: list[tuple[str, str, str, str, str, str]]) -> None:
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != PDF_SHA256:
        raise SystemExit(f"unexpected IBM manual SHA-256: {digest}")
    pdftotext = shutil.which("pdftotext")
    if pdftotext is None:
        raise SystemExit("pdftotext is required to verify the IBM manual")
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "manual.txt"
        subprocess.run(
            [pdftotext, "-layout", str(path), str(output)],
            check=True,
        )
        text = output.read_text(encoding="utf-8", errors="replace")
    for needle in (
        "IBM z/Architecture Principles of Operation",
        "Fourteenth Edition (May, 2022)",
        "SA22-7832-13",
        "Instructions Arranged by Mnemonic",
        "Figure B-2. Instructions Arranged by Mnemonic",
    ):
        if needle not in text:
            raise SystemExit(f"manual is missing required text: {needle!r}")

    appendix_marker = "\fInstructions Arranged by Mnemonic"
    appendix_start = text.find(appendix_marker)
    if appendix_start < 0:
        raise SystemExit("manual is missing the Appendix B mnemonic table")
    appendix = text[appendix_start:]

    for group, mnemonic, _fmt, selector, _operands, _source in rows:
        if group != "manual":
            continue
        opcode = manual_opcode(selector)
        pattern = re.compile(
            rf"(?mi)^\s*{re.escape(mnemonic)}\s+.*\b{re.escape(opcode)}\s+\d+-\d+\s*$"
        )
        if pattern.search(appendix) is None:
            raise SystemExit(
                f"manual Appendix B does not contain {mnemonic.upper()} opcode {opcode}"
            )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("pdf", type=Path, nargs="?")
    parser.add_argument("--emit", action="store_true")
    args = parser.parse_args()

    source = SOURCE.read_text(encoding="utf-8")
    rows = definitions(source)
    expected = lines(source)
    if len(rows) != 153:
        raise SystemExit(f"expected 153 declared forms, found {len(rows)}")
    if sum(row[0] == "manual" for row in rows) != 130:
        raise SystemExit("expected exactly 130 manual-listed assignments")
    if args.emit:
        print("\n".join(expected))
        return

    payload = MANIFEST.read_text(encoding="utf-8")
    actual = payload.splitlines()
    if actual != expected:
        for index, (checked, generated) in enumerate(zip(actual, expected), 1):
            if checked != generated:
                raise SystemExit(
                    f"manifest differs at line {index}: {checked!r} != {generated!r}"
                )
        raise SystemExit(
            f"manifest line count differs: checked {len(actual)}, expected {len(expected)}"
        )
    if args.pdf is not None:
        verify_pdf(args.pdf, rows)
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    print(f"SystemZ manifest: ok (153 forms, SHA-256 {digest})")


if __name__ == "__main__":
    main()

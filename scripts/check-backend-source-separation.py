#!/usr/bin/env python3
"""Require source rights, first-party licensing, and validation to stay separate."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
INVENTORY = ROOT / "docs/provenance/backends/families.json"
DUAL_LICENSE = "Apache-2.0 OR MIT"
RECORD = re.compile(r"TableProvenance\s*\{(?P<body>.*?)\}", re.DOTALL)
FIELD = re.compile(r'(?P<name>source|license|baseline):\s*"(?P<value>(?:[^"\\]|\\.)*)"')
PROVENANCE_CONST = re.compile(
    r"(?:pub\s+)?const\s+(?P<name>[A-Z0-9_]*PROVENANCE):\s*&\[TableProvenance\]\s*="
    r"\s*&\[(?P<body>.*?)\];",
    re.DOTALL,
)
METADATA = re.compile(
    r"pub\s+const\s+METADATA:\s*FamilyMetadata\s*=\s*FamilyMetadata\s*\{"
    r"(?P<body>.*?)\};",
    re.DOTALL,
)
PROVENANCE_FIELD = re.compile(r"\bprovenance:\s*(?P<name>[A-Z0-9_]*PROVENANCE)\s*,")
CLEANROOM_VENDOR_MANUAL_SOURCE = re.compile(
    r"\b(?:manual|handbook|reference|guide|spru\d+|ug10\d+|u10243\w*|architecture specification)\b",
    re.IGNORECASE,
)
CLEANROOM_VENDOR_MANUAL_README = re.compile(
    r"derived from the publicly available|from the [^\n]*\b(?:manual|handbook|reference|block guide)\b",
    re.IGNORECASE,
)


def fields(body: str) -> dict[str, str]:
    return {match["name"]: match["value"] for match in FIELD.finditer(body)}


def without_comments(text: str) -> str:
    """Remove Rust comments while preserving strings and source positions."""
    output = list(text)
    index = 0
    length = len(text)
    while index < length:
        if text[index] == "'":
            if index + 2 < length and text[index + 1] == "\\" and index + 3 < length and text[index + 3] == "'":
                index += 4
                continue
            if index + 2 < length and text[index + 1] != "'" and text[index + 2] == "'":
                index += 3
                continue
            index += 1
            continue
        if text[index] == '"':
            index += 1
            while index < length:
                if text[index] == "\\":
                    index += 2
                elif index < length and text[index] == '"':
                    index += 1
                    break
                else:
                    index += 1
            continue
        if text[index] == "r":
            marker = index + 1
            while marker < length and text[marker] == "#":
                marker += 1
            if marker < length and text[marker] == '"':
                hashes = text[index + 1 : marker]
                terminator = '"' + hashes
                end = text.find(terminator, marker + 1)
                index = length if end < 0 else end + len(terminator)
                continue
        if text.startswith("//", index):
            end = text.find("\n", index + 2)
            end = length if end < 0 else end
            for offset in range(index, end):
                output[offset] = " "
            index = end
            continue
        if text.startswith("/*", index):
            depth = 1
            end = index + 2
            while end < length and depth:
                if text.startswith("/*", end):
                    depth += 1
                    end += 2
                elif text.startswith("*/", end):
                    depth -= 1
                    end += 2
                else:
                    end += 1
            for offset in range(index, end):
                if output[offset] != "\n":
                    output[offset] = " "
            index = end
            continue
        index += 1
    return "".join(output)


def main() -> int:
    inventory = json.loads(INVENTORY.read_text(encoding="utf-8"))
    errors: list[str] = []
    checked = 0
    for family in inventory["families"]:
        name = family["name"]
        path = ROOT / "be/asm" / name / "src/lib.rs"
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            errors.append(f"{name}: cannot read {path.relative_to(ROOT)}: {error}")
            continue
        checked += 1
        text = without_comments(text)
        constants = {
            match["name"]: match["body"] for match in PROVENANCE_CONST.finditer(text)
        }
        metadata = METADATA.search(text)
        binding = PROVENANCE_FIELD.search(metadata["body"]) if metadata else None
        if metadata is None or binding is None:
            errors.append(f"{name}: exported METADATA does not bind a provenance constant")
            continue
        bound_name = binding["name"]
        bound_body = constants.get(bound_name)
        if bound_body is None:
            errors.append(f"{name}: METADATA references missing provenance constant {bound_name}")
            continue
        bound_matches = list(RECORD.finditer(bound_body))
        all_matches = list(RECORD.finditer(text))
        if len(bound_matches) != len(all_matches):
            errors.append(
                f"{name}: every literal TableProvenance record must be bound to exported METADATA"
            )
        records = [fields(match["body"]) for match in bound_matches]
        if not records:
            errors.append(f"{name}: no literal TableProvenance records")
            continue

        implementations = [
            record
            for record in records
            if record.get("license") == DUAL_LICENSE
            and "stratum" in record.get("source", "").lower()
        ]
        if not implementations:
            errors.append(
                f"{name}: missing a distinct Stratum first-party {DUAL_LICENSE} provenance record"
            )
        for index, record in enumerate(records):
            license_text = record.get("license", "")
            if DUAL_LICENSE in license_text and license_text != DUAL_LICENSE:
                errors.append(
                    f"{name}: provenance record {index + 1} conflates source rights with "
                    f"the implementation license: {license_text!r}"
                )
            if family.get("source_basis") == "cleanroom-black-box" and license_text != DUAL_LICENSE:
                lowered = license_text.lower()
                if any(
                    phrase in lowered
                    for phrase in (
                        "public specification",
                        "vendor copyright",
                        "public vendor",
                        "from vendor manual",
                    )
                ):
                    errors.append(
                        f"{name}: cleanroom-black-box family provenance record {index + 1} "
                        f"must not claim vendor/public-specification basis: {license_text!r}"
                    )
                if "cleanroom-black-box" not in lowered:
                    errors.append(
                        f"{name}: cleanroom-black-box family provenance record {index + 1} "
                        f"must explicitly record cleanroom-black-box: {license_text!r}"
                    )
                source_text = record.get("source", "")
                if CLEANROOM_VENDOR_MANUAL_SOURCE.search(source_text):
                    errors.append(
                        f"{name}: cleanroom-black-box family provenance record {index + 1} "
                        f"source must not cite an unpinned vendor manual: {source_text!r}"
                    )
                if "audit.md" not in source_text.lower():
                    errors.append(
                        f"{name}: cleanroom-black-box family provenance record {index + 1} "
                        f"source must reference AUDIT.md: {source_text!r}"
                    )
        if family.get("source_basis") == "cleanroom-black-box":
            readme_path = ROOT / "be/asm" / name / "README.md"
            if readme_path.is_file():
                readme_text = readme_path.read_text(encoding="utf-8")
                if CLEANROOM_VENDOR_MANUAL_README.search(readme_text):
                    errors.append(
                        f"{name}: cleanroom-black-box README.md must not claim derivation "
                        "from an unpinned public vendor manual"
                    )
                if "clean-room" not in readme_text.lower() and "cleanroom" not in readme_text.lower():
                    errors.append(
                        f"{name}: cleanroom-black-box README.md must disclose its clean-room basis"
                    )
        for src_file in sorted((ROOT / "be/asm" / name / "src").rglob("*.rs")):
            src_cleaned = without_comments(src_file.read_text(encoding="utf-8"))
            if "fixtures/gas" in src_cleaned:
                errors.append(
                    f"{name}: production source {src_file.relative_to(ROOT)} names a compatibility-capture path"
                )

    if errors:
        for error in errors:
            print(f"backend source separation: {error}", file=sys.stderr)
        return 1
    print(f"backend source separation: ok ({checked} families)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

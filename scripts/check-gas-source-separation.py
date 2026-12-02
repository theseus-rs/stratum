#!/usr/bin/env python3
"""Reject production GAS source dependencies on captured oracle fixtures."""

from __future__ import annotations

import re
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
GAS_ROOT = ROOT / "fe" / "gas"
MARKER = "fixtures/gas"


def strip_comments(text: str) -> str:
    """Remove Rust // and nested /* */ comments while preserving strings, chars, and newlines."""
    output = list(text)
    index = 0
    length = len(text)
    while index < length:
        if text[index] == "'":
            if index + 3 < length and text[index + 1] == "\\" and text[index + 3] == "'":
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
                elif text[index] == '"':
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
                terminator = '"' + text[index + 1 : marker]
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


def without_literals(line: str) -> str:
    """Remove Rust char and string literals before counting structural braces."""
    line = re.sub(r"b?'(?:\\.|[^'\\])'", " ", line)
    output: list[str] = []
    index = 0
    length = len(line)
    while index < length:
        if line[index] == "r":
            marker = index + 1
            while marker < length and line[marker] == "#":
                marker += 1
            if marker < length and line[marker] == '"':
                terminator = '"' + line[index + 1 : marker]
                end = line.find(terminator, marker + 1)
                end = length if end < 0 else end + len(terminator)
                output.extend(" " * (end - index))
                index = end
                continue
        if line[index] == '"':
            output.append(" ")
            index += 1
            while index < length:
                if line[index] == "\\":
                    output.append(" ")
                    index += 2
                elif line[index] == '"':
                    output.append(" ")
                    index += 1
                    break
                else:
                    output.append(" ")
                    index += 1
            continue
        output.append(line[index])
        index += 1
    return "".join(output)


def fixture_violations(path: Path) -> list[int]:
    """Return fixture-reference lines that are not clearly test-only."""

    rel = path.relative_to(GAS_ROOT)
    # Only skip Cargo integration-test directories (`<crate>/tests/...`), not `src/tests/...`.
    if len(rel.parts) >= 2 and rel.parts[1] == "tests":
        return []
    cleaned = strip_comments(path.read_text(encoding="utf-8"))
    lines = cleaned.splitlines()
    if any(line.strip() == "#![cfg(test)]" for line in lines):
        return []

    violations: list[int] = []
    depth = 0
    test_depths: list[int] = []
    pending_test_item = False
    for line_number, code in enumerate(lines, 1):
        stripped = code.strip()
        inside_test_item = bool(test_depths) or pending_test_item
        if MARKER in code and not inside_test_item:
            violations.append(line_number)

        if stripped == "#[cfg(test)]" or stripped.startswith("#[cfg(all(test,"):
            pending_test_item = True
            continue

        structural = without_literals(code)
        opens = structural.count("{")
        closes = structural.count("}")
        if pending_test_item and stripped and not stripped.startswith("#["):
            if opens:
                test_depths.append(depth + 1)
                pending_test_item = False
            elif ";" in structural:
                pending_test_item = False

        depth += opens - closes
        if depth < 0:
            depth = 0
        test_depths = [test_depth for test_depth in test_depths if test_depth <= depth]

    return violations


def main() -> int:
    failures: list[str] = []
    for path in sorted(GAS_ROOT.rglob("*.rs")):
        for line_number in fixture_violations(path):
            failures.append(f"{path.relative_to(ROOT)}:{line_number}")
    if failures:
        for failure in failures:
            print(
                "GAS fixture source separation failed: production source references "
                f"captured oracle data: {failure}",
                file=sys.stderr,
            )
        return 1
    print("GAS fixture source separation: ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

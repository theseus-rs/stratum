#!/usr/bin/env python3
"""Require 100% aggregate source-line and branch coverage in an LLVM LCOV export.

LLVM's instantiation-group summaries in JSON/text reports count each generic or
binary instantiation independently, so their line and branch totals do not match
merged physical source coverage. LCOV ``DA`` and ``BRDA`` records exported by
``cargo +nightly llvm-cov --branch --lcov`` are LLVM's merged physical source
view used by coverage consumers. This gate combines duplicate records by source
path and location, then requires every mapped source line and every branch
outcome to have a nonzero execution count. Function coverage remains enforced
directly by ``cargo +nightly llvm-cov --fail-under-functions 100``.
"""

from __future__ import annotations

import argparse
import sys
from collections import defaultdict
from pathlib import Path


LineKey = tuple[str, int]
BranchKey = tuple[str, int, str, str]


def aggregate_lcov_counts(
    text: str,
) -> tuple[set[str], dict[LineKey, int], dict[BranchKey, int]]:
    """Parse an LCOV trace and aggregate duplicate ``DA`` and ``BRDA`` execution counts."""
    source: str | None = None
    sources: set[str] = set()
    line_counts: defaultdict[LineKey, int] = defaultdict(int)
    branch_counts: defaultdict[BranchKey, int] = defaultdict(int)

    for input_line, raw_line in enumerate(text.splitlines(), start=1):
        if raw_line.startswith("SF:"):
            source = raw_line[3:]
            if not source:
                raise ValueError(f"LCOV input line {input_line}: empty SF record")
            sources.add(source)
            continue
        if raw_line == "end_of_record":
            source = None
            continue
        if raw_line.startswith("DA:"):
            if source is None:
                raise ValueError(
                    f"LCOV input line {input_line}: DA record is outside an SF record"
                )
            fields = raw_line[3:].split(",", maxsplit=2)
            if len(fields) < 2:
                raise ValueError(f"LCOV input line {input_line}: malformed DA record")
            try:
                source_line = int(fields[0])
                execution_count = int(fields[1])
            except ValueError as error:
                raise ValueError(
                    f"LCOV input line {input_line}: non-integer DA record"
                ) from error
            if source_line < 1 or execution_count < 0:
                raise ValueError(
                    f"LCOV input line {input_line}: invalid DA line or count"
                )
            line_counts[(source, source_line)] += execution_count
            continue
        if raw_line.startswith("BRDA:"):
            if source is None:
                raise ValueError(
                    f"LCOV input line {input_line}: BRDA record is outside an SF record"
                )
            fields = raw_line[5:].split(",")
            if len(fields) != 4:
                raise ValueError(f"LCOV input line {input_line}: malformed BRDA record")
            try:
                source_line = int(fields[0])
            except ValueError as error:
                raise ValueError(
                    f"LCOV input line {input_line}: non-integer BRDA line"
                ) from error
            block_id, branch_id, taken = fields[1], fields[2], fields[3]
            if source_line < 1 or not block_id or not branch_id:
                raise ValueError(
                    f"LCOV input line {input_line}: invalid BRDA line or identifiers"
                )
            if taken == "-":
                execution_count = 0
            else:
                try:
                    execution_count = int(taken)
                except ValueError as error:
                    raise ValueError(
                        f"LCOV input line {input_line}: non-integer BRDA count"
                    ) from error
                if execution_count < 0:
                    raise ValueError(
                        f"LCOV input line {input_line}: negative BRDA count"
                    )
            branch_counts[(source, source_line, block_id, branch_id)] += execution_count

    return sources, dict(line_counts), dict(branch_counts)


def check_complete_coverage(path: Path) -> None:
    """Exit unsuccessfully unless every LLVM-mapped source line and branch was executed."""
    try:
        text = path.read_text(encoding="utf-8")
        sources, line_counts, branch_counts = aggregate_lcov_counts(text)
    except (OSError, UnicodeError, ValueError) as error:
        print(f"llvm-cov gate: {error}", file=sys.stderr)
        raise SystemExit(2) from error

    if not sources or not line_counts:
        print("llvm-cov gate: LCOV report contains no source lines", file=sys.stderr)
        raise SystemExit(2)
    if not branch_counts:
        print(
            "llvm-cov gate: LCOV report contains no branch records "
            "(run cargo +nightly llvm-cov with --branch)",
            file=sys.stderr,
        )
        raise SystemExit(2)

    uncovered_lines = sorted(key for key, count in line_counts.items() if count == 0)
    uncovered_branches = sorted(
        key for key, count in branch_counts.items() if count == 0
    )

    if uncovered_lines or uncovered_branches:
        for source, line in uncovered_lines[:50]:
            print(f"llvm-cov gate: uncovered line {source}:{line}", file=sys.stderr)
        if len(uncovered_lines) > 50:
            print(
                f"llvm-cov gate: and {len(uncovered_lines) - 50} more uncovered lines",
                file=sys.stderr,
            )
        for source, line, block_id, branch_id in uncovered_branches[:50]:
            print(
                f"llvm-cov gate: uncovered branch {source}:{line} (block {block_id}, branch {branch_id})",
                file=sys.stderr,
            )
        if len(uncovered_branches) > 50:
            print(
                f"llvm-cov gate: and {len(uncovered_branches) - 50} more uncovered branches",
                file=sys.stderr,
            )
        print(
            f"llvm-cov aggregate source lines: {len(line_counts) - len(uncovered_lines)}/"
            f"{len(line_counts)}",
            file=sys.stderr,
        )
        print(
            f"llvm-cov aggregate source branches: {len(branch_counts) - len(uncovered_branches)}/"
            f"{len(branch_counts)}",
            file=sys.stderr,
        )
        raise SystemExit(1)

    print(
        f"llvm-cov aggregate source lines: {len(line_counts)}/{len(line_counts)} (100.00%)"
    )
    print(
        f"llvm-cov aggregate source branches: {len(branch_counts)}/{len(branch_counts)} (100.00%)"
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="require 100% aggregate source-line and branch coverage in LLVM LCOV"
    )
    parser.add_argument("lcov", type=Path, help="path to llvm-cov's LCOV export")
    args = parser.parse_args()
    check_complete_coverage(args.lcov)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Self-tests for the aggregate LLVM LCOV source-line and branch gate."""

from __future__ import annotations

import importlib.util
import tempfile
from pathlib import Path
from types import ModuleType


ROOT = Path(__file__).resolve().parents[1]


def load_checker() -> ModuleType:
    path = ROOT / "scripts/check-llvm-cov-lcov.py"
    spec = importlib.util.spec_from_file_location("check_llvm_cov_lcov", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def expect_invalid(checker: ModuleType, text: str) -> None:
    try:
        checker.aggregate_lcov_counts(text)
    except ValueError:
        return
    raise AssertionError(f"invalid LCOV was accepted: {text!r}")


def expect_exit(checker: ModuleType, text: str, expected_code: int) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "lcov.info"
        path.write_text(text, encoding="utf-8")
        try:
            checker.check_complete_coverage(path)
        except SystemExit as exc:
            if exc.code != expected_code:
                raise AssertionError(
                    f"expected exit {expected_code}, got {exc.code} for {text!r}"
                ) from exc
            return
    raise AssertionError(f"expected exit {expected_code}, succeeded for {text!r}")


def main() -> None:
    checker = load_checker()
    sources, line_counts, branch_counts = checker.aggregate_lcov_counts(
        "\n".join(
            (
                "TN:",
                "SF:/workspace/src/lib.rs",
                "DA:10,0",
                "DA:10,3,checksum",
                "DA:11,1",
                "BRDA:11,0,0,0",
                "BRDA:11,0,0,2",
                "BRDA:11,0,1,-",
                "end_of_record",
                "SF:/workspace/src/other.rs",
                "DA:4,0",
                "BRDA:4,0,0,1",
                "end_of_record",
            )
        )
    )
    if sources != {"/workspace/src/lib.rs", "/workspace/src/other.rs"}:
        raise AssertionError(f"unexpected sources: {sources}")
    if line_counts != {
        ("/workspace/src/lib.rs", 10): 3,
        ("/workspace/src/lib.rs", 11): 1,
        ("/workspace/src/other.rs", 4): 0,
    }:
        raise AssertionError(f"unexpected aggregate line counts: {line_counts}")
    if branch_counts != {
        ("/workspace/src/lib.rs", 11, "0", "0"): 2,
        ("/workspace/src/lib.rs", 11, "0", "1"): 0,
        ("/workspace/src/other.rs", 4, "0", "0"): 1,
    }:
        raise AssertionError(f"unexpected aggregate branch counts: {branch_counts}")

    for invalid in (
        "DA:1,1",
        "BRDA:1,0,0,1",
        "SF:\nDA:1,1",
        "SF:file.rs\nDA:zero,1",
        "SF:file.rs\nDA:1,negative",
        "SF:file.rs\nDA:0,1",
        "SF:file.rs\nDA:1,-1",
        "SF:file.rs\nBRDA:1,0,0",
        "SF:file.rs\nBRDA:zero,0,0,1",
        "SF:file.rs\nBRDA:0,0,0,1",
        "SF:file.rs\nBRDA:1,,0,1",
        "SF:file.rs\nBRDA:1,0,0,nope",
        "SF:file.rs\nBRDA:1,0,0,-1",
    ):
        expect_invalid(checker, invalid)

    with tempfile.TemporaryDirectory() as tmp:
        ok_path = Path(tmp) / "ok.info"
        ok_path.write_text(
            "SF:a.rs\nDA:1,1\nBRDA:1,0,0,1\nBRDA:1,0,1,2\nend_of_record\n",
            encoding="utf-8",
        )
        checker.check_complete_coverage(ok_path)

    # Missing branch data is rejected with exit code 2.
    expect_exit(checker, "SF:a.rs\nDA:1,1\nend_of_record\n", 2)
    # Uncovered branch outcome (0 or -) is rejected with exit code 1.
    expect_exit(checker, "SF:a.rs\nDA:1,1\nBRDA:1,0,0,1\nBRDA:1,0,1,0\nend_of_record\n", 1)
    expect_exit(checker, "SF:a.rs\nDA:1,1\nBRDA:1,0,0,-\nend_of_record\n", 1)
    # Uncovered line is rejected with exit code 1.
    expect_exit(checker, "SF:a.rs\nDA:1,0\nBRDA:1,0,0,1\nend_of_record\n", 1)

    print("llvm-cov LCOV gate self-test: ok")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Verify that the reviewed ARC manifest reproduces the production table."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[4]
GENERATOR = ROOT / "be/asm/arc/generate_codec_data.py"
ARTIFACT = ROOT / "be/asm/arc/src/generated.rs"


def fail(message: str) -> None:
    raise SystemExit(f"ARC manifest verification: {message}")


def main() -> None:
    result = subprocess.run(
        [sys.executable, str(GENERATOR)],
        cwd=ROOT,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        details = result.stderr.decode("utf-8", errors="replace").strip()
        fail(f"generator exited {result.returncode}: {details}")
    try:
        expected = ARTIFACT.read_bytes()
    except OSError as error:
        fail(str(error))
    if result.stdout != expected:
        fail("generate_codec_data.py does not reproduce src/generated.rs")
    print("ARC manifest verification: ok (generated table is byte-for-byte reproducible)")


if __name__ == "__main__":
    main()

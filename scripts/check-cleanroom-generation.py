#!/usr/bin/env python3
"""Reproduce every clean-room artifact that claims generated maintenance."""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC_DIR = ROOT / "docs/provenance/cleanroom"
GENERATED_KINDS = {"generated", "hybrid"}


def fail(message: str) -> None:
    print(f"cleanroom generation check: {message}", file=sys.stderr)
    raise SystemExit(1)


def repository_path(value: object, where: str) -> Path:
    if not isinstance(value, str) or not value:
        fail(f"{where}: expected a non-empty repository-relative path")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        fail(f"{where}: expected a repository-relative path")
    resolved = (ROOT / path).resolve()
    if not resolved.is_relative_to(ROOT.resolve()):
        fail(f"{where}: path escapes the repository")
    return resolved


def main() -> None:
    checked = 0
    for path in sorted(SPEC_DIR.glob("*.toml")):
        try:
            spec = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            fail(f"{path.relative_to(ROOT)}: {error}")
        if spec.get("status") != "approved":
            continue
        family = spec.get("family", path.stem)
        implementation = spec.get("implementation")
        generation = spec.get("generation")
        if implementation not in GENERATED_KINDS:
            if generation is not None:
                fail(f"{family}: non-generated implementation must not declare [generation]")
            continue
        if not isinstance(generation, dict):
            fail(f"{family}: {implementation} implementation requires [generation]")
        command = generation.get("command")
        if (
            not isinstance(command, list)
            or not command
            or not all(isinstance(argument, str) and argument for argument in command)
        ):
            fail(f"{family}.generation.command: expected a non-empty string array")
        scope = generation.get("scope")
        if not isinstance(scope, str) or not scope:
            fail(f"{family}.generation.scope: expected a non-empty description")
        artifact = repository_path(
            generation.get("stdout_artifact"), f"{family}.generation.stdout_artifact"
        )
        if not artifact.is_file():
            fail(f"{family}: generated artifact does not exist: {artifact.relative_to(ROOT)}")
        result = subprocess.run(
            command,
            cwd=ROOT,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if result.returncode != 0:
            details = result.stderr.decode("utf-8", errors="replace").strip()
            fail(f"{family}: generator exited {result.returncode}: {details}")
        expected = artifact.read_bytes()
        if result.stdout != expected:
            fail(
                f"{family}: generator output differs from "
                f"{artifact.relative_to(ROOT)}"
            )
        checked += 1

    extra_generators = (
        ("bfin", ["python3", "be/asm/bfin/generate_codec_data.py"], "be/asm/bfin/src/generated.rs"),
    )
    for family, command, artifact_rel in extra_generators:
        artifact = repository_path(artifact_rel, f"{family}.extra_generator.stdout_artifact")
        if not artifact.is_file():
            fail(f"{family}: generated artifact does not exist: {artifact.relative_to(ROOT)}")
        result = subprocess.run(
            command,
            cwd=ROOT,
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if result.returncode != 0:
            details = result.stderr.decode("utf-8", errors="replace").strip()
            fail(f"{family}: generator exited {result.returncode}: {details}")
        if result.stdout != artifact.read_bytes():
            fail(
                f"{family}: generator output differs from "
                f"{artifact.relative_to(ROOT)}"
            )
        checked += 1

    print(f"cleanroom generation check: ok ({checked} reproducible artifact sets)")


if __name__ == "__main__":
    main()

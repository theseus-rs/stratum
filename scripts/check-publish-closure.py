#!/usr/bin/env python3
"""Reject publishable workspace packages with unpublished local dependencies."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def workspace_packages(metadata: dict[str, Any]) -> list[dict[str, Any]]:
    """Return only packages Cargo identifies as members of this workspace."""
    members = set(metadata.get("workspace_members", []))
    return [package for package in metadata.get("packages", []) if package.get("id") in members]


def is_publishable(package: dict[str, Any]) -> bool:
    """Cargo represents `publish = false` as an empty registry list."""
    return package.get("publish") != []


def publication_blockers(metadata: dict[str, Any]) -> list[str]:
    """Describe normal/build workspace edges that cannot be published."""
    packages = workspace_packages(metadata)
    by_name = {package.get("name"): package for package in packages}
    blockers: list[str] = []

    for package in sorted(packages, key=lambda item: str(item.get("name", ""))):
        if not is_publishable(package):
            continue
        owner = str(package.get("name", "<unnamed>"))
        for dependency in package.get("dependencies", []):
            kind = dependency.get("kind")
            if dependency.get("path") is None:
                continue
            # Cargo strips path-only dev-dependencies (req == "*") on publish, but retains
            # versioned dev-dependencies (including `.workspace = true` entries with a version).
            if kind == "dev" and dependency.get("req") in (None, "*"):
                continue
            target = by_name.get(dependency.get("name"))
            if target is None or is_publishable(target):
                continue
            dependency_kind = (
                "build"
                if kind == "build"
                else "versioned dev"
                if kind == "dev"
                else "normal"
            )
            blockers.append(
                f"{owner} is publishable but its {dependency_kind} workspace dependency "
                f"{target['name']} is publish = false"
            )

    return blockers


def fail(message: str) -> None:
    print(f"publish closure: {message}", file=sys.stderr)


def main() -> None:
    if len(sys.argv) != 2:
        fail("usage: check-publish-closure.py <cargo-metadata.json>")
        raise SystemExit(2)

    metadata_path = Path(sys.argv[1])
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        fail(str(error))
        raise SystemExit(2) from error

    blockers = publication_blockers(metadata)
    if blockers:
        for blocker in blockers:
            fail(blocker)
        raise SystemExit(1)

    publishable = sum(is_publishable(package) for package in workspace_packages(metadata))
    print(f"publish closure: ok ({publishable} publishable workspace packages)")


if __name__ == "__main__":
    main()

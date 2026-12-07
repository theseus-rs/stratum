#!/usr/bin/env python3
"""Verify that publishing retains the strict provenance and closure gates."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DIST_WORKFLOW = ROOT / ".github/workflows/release.yml"
WEB_WORKFLOW = ROOT / ".github/workflows/web.yml"
POST_ANNOUNCE_WORKFLOW = ROOT / ".github/workflows/release-post-announce.yml"
DIST_CONFIG = ROOT / "dist-workspace.toml"
RELEASE_PLZ_CONFIG = ROOT / "release-plz.toml"
RELEASE_PLZ_WORKFLOW = ROOT / ".github/workflows/release-plz.yml"
AUDIT_SCRIPT = ROOT / "scripts/audit-licenses.sh"


def strip_yaml_comments(text: str) -> str:
    """Drop full-line YAML comments so commented-out commands cannot satisfy gates."""
    return "\n".join(
        "" if line.lstrip().startswith("#") else line for line in text.splitlines()
    ) + "\n"


def fail(message: str) -> None:
    print(f"release provenance gate: {message}", file=sys.stderr)
    raise SystemExit(1)


def require_before(text: str, required: str, boundary: str, where: str) -> None:
    required_at = text.find(required)
    boundary_at = text.find(boundary)
    if required_at < 0:
        fail(f"{where}: missing {required!r}")
    if boundary_at < 0:
        fail(f"{where}: missing publishing boundary {boundary!r}")
    if required_at > boundary_at:
        fail(f"{where}: {required!r} must run before {boundary!r}")


def validate_axodotdev_header(raw_text: str, expected_years: str, where: str) -> None:
    for required in (
        f"Copyright (c) {expected_years} axodotdev",
        "SPDX-License-Identifier: MIT OR Apache-2.0",
        "Modified by Stratum contributors (Apache-2.0 §4(b))",
    ):
        if required not in raw_text:
            fail(f"{where}: missing required axodotdev attribution/modification header {required!r}")


def validate_web_workflow(raw_text: str, where: str = ".github/workflows/web.yml") -> None:
    validate_axodotdev_header(raw_text, "2023-2024", where)
    web = strip_yaml_comments(raw_text)
    if "RELEASE_ISA_PROVENANCE=1" not in web:
        fail(f"{where}: missing 'RELEASE_ISA_PROVENANCE=1'")
    require_before(
        web,
        "run: cargo deny check",
        "scripts/audit-licenses.sh",
        where,
    )
    require_before(
        web,
        "RELEASE_ISA_PROVENANCE=1",
        "oranda build",
        where,
    )
    require_before(
        web,
        "scripts/audit-licenses.sh",
        "oranda build",
        where,
    )
    require_before(
        web,
        "cp LICENSE-APACHE LICENSE-MIT THIRD_PARTY_NOTICES.md public/",
        "JamesIves/github-pages-deploy-action",
        where,
    )
    require_before(
        web,
        "oranda build",
        "cp LICENSE-APACHE LICENSE-MIT THIRD_PARTY_NOTICES.md public/",
        where,
    )


def main() -> None:
    try:
        dist_raw = DIST_WORKFLOW.read_text(encoding="utf-8")
        dist = strip_yaml_comments(dist_raw)
        web_raw = WEB_WORKFLOW.read_text(encoding="utf-8")
        post_announce = strip_yaml_comments(
            POST_ANNOUNCE_WORKFLOW.read_text(encoding="utf-8")
        )
        dist_config = DIST_CONFIG.read_text(encoding="utf-8")
        dist_config_data = tomllib.loads(dist_config)
        release_plz = strip_yaml_comments(
            RELEASE_PLZ_WORKFLOW.read_text(encoding="utf-8")
        )
        audit = AUDIT_SCRIPT.read_text(encoding="utf-8")
    except (OSError, tomllib.TOMLDecodeError) as error:
        fail(str(error))

    validate_axodotdev_header(dist_raw, "2022-2024", str(DIST_WORKFLOW.relative_to(ROOT)))
    validate_web_workflow(web_raw, str(WEB_WORKFLOW.relative_to(ROOT)))

    expected_dist_ver = dist_config_data.get("dist", {}).get("cargo-dist-version")
    if isinstance(expected_dist_ver, str) and expected_dist_ver:
        expected_installer = f"cargo-dist/releases/download/v{expected_dist_ver}/"
        if expected_installer not in dist:
            fail(
                f"{DIST_WORKFLOW.relative_to(ROOT)}: cargo-dist installer does not match "
                f"dist-workspace.toml version {expected_dist_ver!r}"
            )
    if "steps.cargo-cyclonedx.output.paths" in dist:
        fail(
            f"{DIST_WORKFLOW.relative_to(ROOT)}: typo steps.cargo-cyclonedx.output.paths "
            "(must be steps.cargo-cyclonedx.outputs.paths)"
        )
    if "include: LICENSE-APACHE,LICENSE-MIT,THIRD_PARTY_NOTICES.md" not in post_announce:
        fail(
            f"{POST_ANNOUNCE_WORKFLOW.relative_to(ROOT)}: missing required license/notice bundle"
        )

    for required in (
        "  provenance:\n",
        "RELEASE_ISA_PROVENANCE: '1'",
        "      - provenance\n",
        "needs.provenance.result == 'success'",
    ):
        if required not in dist:
            fail(f"{DIST_WORKFLOW.relative_to(ROOT)}: missing {required!r}")
    dist_allow_dirty = dist_config_data.get("dist", {}).get("allow-dirty", [])
    if not isinstance(dist_allow_dirty, list) or "ci" not in dist_allow_dirty:
        fail(
            f"{DIST_CONFIG.relative_to(ROOT)}: the intentional pre-plan release gate "
            "requires cargo-dist's CI allow-dirty setting"
        )
    require_before(
        dist,
        "run: cargo deny check",
        "run: scripts/audit-licenses.sh",
        str(DIST_WORKFLOW.relative_to(ROOT)),
    )
    require_before(
        dist,
        "run: scripts/audit-licenses.sh",
        "dist ${{",
        str(DIST_WORKFLOW.relative_to(ROOT)),
    )

    release_job, separator, release_pr_job = release_plz.partition("  release-plz-pr:\n")
    if not separator:
        fail(f"{RELEASE_PLZ_WORKFLOW.relative_to(ROOT)}: missing release-plz-pr job")
    for required in (
        "RELEASE_ISA_PROVENANCE: '1'",
        "run: cargo deny check",
        "run: scripts/audit-licenses.sh",
    ):
        if required not in release_job:
            fail(f"{RELEASE_PLZ_WORKFLOW.relative_to(ROOT)} release job: missing {required!r}")
    require_before(
        release_job,
        "run: cargo deny check",
        "command: release\n",
        f"{RELEASE_PLZ_WORKFLOW.relative_to(ROOT)} release job",
    )
    require_before(
        release_job,
        "run: scripts/audit-licenses.sh",
        "command: release\n",
        f"{RELEASE_PLZ_WORKFLOW.relative_to(ROOT)} release job",
    )
    if "CARGO_REGISTRY_TOKEN" in release_pr_job:
        fail(
            f"{RELEASE_PLZ_WORKFLOW.relative_to(ROOT)} release-pr job must not receive "
            "the publishing token"
        )

    for required in (
        'python3 scripts/check-publish-closure.py "$metadata"',
    ):
        if required not in audit:
            fail(f"{AUDIT_SCRIPT.relative_to(ROOT)}: missing {required!r}")

    try:
        release_plz_config = tomllib.loads(
            RELEASE_PLZ_CONFIG.read_text(encoding="utf-8")
        )
        cargo_meta = json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
                cwd=ROOT,
                text=True,
            )
        )
    except (OSError, tomllib.TOMLDecodeError, subprocess.CalledProcessError, json.JSONDecodeError) as error:
        fail(str(error))

    configured_packages = {
        pkg.get("name")
        for pkg in release_plz_config.get("package", [])
        if isinstance(pkg, dict) and isinstance(pkg.get("name"), str)
    }
    publishable_packages = {
        pkg["name"]
        for pkg in cargo_meta.get("packages", [])
        if pkg.get("source") is None and pkg.get("publish") != []
    }
    unconfigured = sorted(publishable_packages - configured_packages)
    if unconfigured:
        fail(
            f"{RELEASE_PLZ_CONFIG.relative_to(ROOT)}: publishable workspace packages missing "
            f"explicit [[package]] entries: {', '.join(unconfigured)}"
        )

    print("release provenance gate: ok")


if __name__ == "__main__":
    main()

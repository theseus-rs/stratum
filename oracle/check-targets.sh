#!/usr/bin/env bash
# Verify oracle/targets.tsv mirrors non-empty registry binutils targets.
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
cd "$repo_root"

expected="$(mktemp)"
actual="$(mktemp)"
trap 'rm -f "$expected" "$actual"' EXIT

awk '
    /^\[\[families\]\]/ {
        if (name != "" && target != "") print name "\t" target
        name = ""
        target = ""
    }
    /^name = / {
        name = $0
        sub(/^name = "/, "", name)
        sub(/".*/, "", name)
    }
    /^binutils_target = / {
        target = $0
        sub(/^binutils_target = "/, "", target)
        sub(/".*/, "", target)
    }
    END {
        if (name != "" && target != "") print name "\t" target
    }
' targets/isa-support.toml >"$expected"

awk -F '\t' '!/^#/ && NF { print $1 "\t" $2 }' oracle/targets.tsv >"$actual"

if ! diff -u "$expected" "$actual"; then
    printf 'oracle targets: oracle/targets.tsv is out of sync with targets/isa-support.toml\n' >&2
    exit 1
fi

printf 'oracle targets: ok (%s targets)\n' "$(wc -l <"$actual" | tr -d ' ')"

if [[ ! -f oracle/vintage-targets.tsv ]]; then
    printf 'oracle targets: missing oracle/vintage-targets.tsv\n' >&2
    exit 1
fi

python3 - <<'PY'
import pathlib, sys, tomllib

root = pathlib.Path(".")
isa_data = tomllib.loads((root / "targets/isa-support.toml").read_text(encoding="utf-8"))
isa_families = {fam["name"]: fam for fam in isa_data.get("families", [])}
binutils_families = {
    line.split("\t", 1)[0].strip()
    for line in (root / "oracle/targets.tsv").read_text(encoding="utf-8").splitlines()
    if line.strip() and not line.lstrip().startswith("#")
}

vintage_seen = set()
vintage_count = 0
for lineno, raw in enumerate(
    (root / "oracle/vintage-targets.tsv").read_text(encoding="utf-8").splitlines(),
    start=1,
):
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    parts = raw.split("\t")
    if len(parts) != 5 or any(not p.strip() for p in parts):
        print(
            f"oracle/vintage-targets.tsv:{lineno}: expected 5 non-empty tab-separated fields",
            file=sys.stderr,
        )
        raise SystemExit(1)
    family = parts[0].strip()
    if family in vintage_seen:
        print(f"oracle/vintage-targets.tsv:{lineno}: duplicate family {family!r}", file=sys.stderr)
        raise SystemExit(1)
    vintage_seen.add(family)
    vintage_count += 1
    if family not in isa_families:
        print(
            f"oracle/vintage-targets.tsv:{lineno}: unknown family {family!r} (not in targets/isa-support.toml)",
            file=sys.stderr,
        )
        raise SystemExit(1)
    if isa_families[family].get("binutils_target", ""):
        print(
            f"oracle/vintage-targets.tsv:{lineno}: {family!r} has a non-empty binutils_target in targets/isa-support.toml",
            file=sys.stderr,
        )
        raise SystemExit(1)
    if family in binutils_families:
        print(
            f"oracle/vintage-targets.tsv:{lineno}: {family!r} overlaps oracle/targets.tsv",
            file=sys.stderr,
        )
        raise SystemExit(1)

expected_vintage = {"m6800", "m6805", "m6809", "mos6502", "mcs51", "mcs48", "i8085"}
if vintage_seen != expected_vintage:
    print(
        f"oracle/vintage-targets.tsv: family set mismatch: got {sorted(vintage_seen)}, expected {sorted(expected_vintage)}",
        file=sys.stderr,
    )
    raise SystemExit(1)

print(f"oracle vintage targets: ok ({vintage_count} targets)")
PY

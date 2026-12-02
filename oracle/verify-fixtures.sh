#!/usr/bin/env bash
# Black-box verification helper for Stratum GAS and vintage instruction fixtures
# against the source-stripped Docker oracle image.
set -euo pipefail

repo_root="$(cd "$(dirname "$0")/.." && pwd)"
oracle_image="${ORACLE_IMAGE:-stratum-gas-oracle:2.47}"

if { [[ -d /opt/oracle/toolchains/bin ]] || [[ -d /opt/oracle/vintage/bin ]]; } && command -v python3 >/dev/null 2>&1; then
    exec python3 "$repo_root/oracle/verify_fixtures.py" --repo "$repo_root" "$@"
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "error: docker is required to run $oracle_image" >&2
    exit 1
fi

exec docker run --rm \
    -v "$repo_root:/work:ro" \
    "$oracle_image" \
    python3 /work/oracle/verify_fixtures.py --repo /work "$@"

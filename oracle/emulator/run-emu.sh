#!/usr/bin/env bash
# Run a linked executable or simulator input under the Stratum Docker multi-arch emulator image.
set -euo pipefail

mode="direct"
if [[ $# -gt 0 && "$1" == "--kernel" ]]; then
    mode="kernel"
    shift
fi

if [[ $# -lt 2 ]]; then
    printf 'usage: %s [--kernel] <emulator-binary> <host-artifact-path> [args...]\n' "$0" >&2
    exit 2
fi

emulator="$1"
artifact="$2"
shift 2

abs_dir="$(cd "$(dirname "$artifact")" && pwd)"
base_name="$(basename "$artifact")"
image="${STRATUM_EMULATOR_IMAGE:-stratum-emulator:latest}"

if [[ "$mode" == "kernel" ]]; then
    exec docker run --rm \
        -v "$abs_dir:/work:ro" \
        -w /work \
        "$image" \
        "$emulator" "$@" -kernel "/work/$base_name"
fi

exec docker run --rm \
    -v "$abs_dir:/work:ro" \
    -w /work \
    "$image" \
    "$emulator" "/work/$base_name" "$@"

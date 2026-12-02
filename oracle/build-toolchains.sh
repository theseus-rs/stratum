#!/usr/bin/env bash
# Build isolated GNU as binaries used only as black-box validation oracles.
set -euo pipefail

: "${BINUTILS_SRC:?BINUTILS_SRC must point to an unpacked binutils source tree}"

script_dir="$(cd "$(dirname "$0")" && pwd)"
targets_file="$script_dir/targets.tsv"
jobs="${JOBS:-1}"
target_jobs="${TARGET_JOBS:-1}"
requested=" ${ORACLE_FAMILIES:-all} "
install_root="${ORACLE_INSTALL_ROOT:-$script_dir/toolchains}"
build_root="${ORACLE_BUILD_ROOT:-$script_dir/build}"

mkdir -p "$install_root/bin" "$build_root" "$build_root/manifests"
: >"$install_root/manifest.tsv"

selected() {
    local family="$1"
    [[ "$requested" == *" all "* || "$requested" == *" $family "* ]]
}

per_target_jobs=$(( jobs / target_jobs ))
if (( per_target_jobs < 1 )); then
    per_target_jobs=1
fi

build_one() {
    local order="$1"
    local family="$2"
    local target="$3"
    local build_dir="$build_root/$family"
    local prefix="$install_root/$family"
    rm -rf "$build_dir" "$prefix"
    mkdir -p "$build_dir"

    printf 'oracle build: configuring %s (%s)\n' "$family" "$target" >&2
    (
        cd "$build_dir"
        "$BINUTILS_SRC/configure" \
            --target="$target" \
            --prefix="$prefix" \
            --disable-binutils \
            --disable-gdb \
            --disable-gdbserver \
            --disable-gprof \
            --disable-gprofng \
            --disable-ld \
            --disable-libctf \
            --disable-nls \
            --disable-shared \
            --disable-sim \
            --disable-werror \
            --enable-gas >/dev/null
        make -j "$per_target_jobs" all-gas >/dev/null
        make install-gas >/dev/null
    )
    rm -rf "$build_dir"

    local assembler=""
    while IFS= read -r candidate; do
        assembler="$candidate"
        break
    done < <(find "$prefix/bin" -maxdepth 1 -type f -perm -111 -name '*-as' -print | sort)
    if [[ -z "$assembler" ]]; then
        printf 'oracle build: no assembler installed for %s (%s)\n' "$family" "$target" >&2
        exit 1
    fi

    ln -sf "$assembler" "$install_root/bin/$target-as"
    if [[ "$family-as" != "$target-as" ]]; then
        ln -sf "$assembler" "$install_root/bin/$family-as"
    fi
    local version
    version="$($assembler --version | head -n 1)"
    printf '%04d\t%s\t%s\t%s\t%s\n' "$order" "$family" "$target" "$assembler" "$version" \
        >"$build_root/manifests/${order}_${family}.tsv"
    printf 'oracle build: installed %s (%s)\n' "$family" "$version" >&2
}

pids=()
families_running=()
order=0

wait_one_batch() {
    local failed=0
    local i
    for i in "${!pids[@]}"; do
        if ! wait "${pids[$i]}"; then
            printf 'oracle build: FAILED for %s\n' "${families_running[$i]}" >&2
            failed=1
        fi
    done
    pids=()
    families_running=()
    if (( failed != 0 )); then
        exit 1
    fi
}

while IFS=$'\t' read -r family target extra; do
    [[ -n "$family" ]] || continue
    [[ "$family" == \#* ]] && continue
    if [[ -n "${extra:-}" || ! "$family" =~ ^[a-z0-9]+$ || ! "$target" =~ ^[A-Za-z0-9_.+-]+$ ]]; then
        printf 'oracle build: malformed targets row: %s\t%s\t%s\n' \
            "$family" "$target" "${extra:-}" >&2
        exit 1
    fi
    selected "$family" || continue
    order=$((order + 1))

    if (( target_jobs <= 1 )); then
        build_one "$order" "$family" "$target"
    else
        build_one "$order" "$family" "$target" &
        pids+=("$!")
        families_running+=("$family")
        if (( ${#pids[@]} >= target_jobs )); then
            wait_one_batch
        fi
    fi
done <"$targets_file"

if (( ${#pids[@]} > 0 )); then
    wait_one_batch
fi

if ls "$build_root/manifests/"*.tsv >/dev/null 2>&1; then
    sort "$build_root/manifests/"*.tsv | cut -f2- >"$install_root/manifest.tsv"
fi

if [[ ! -s "$install_root/manifest.tsv" ]]; then
    printf 'oracle build: ORACLE_FAMILIES selected no targets: %s\n' "$requested" >&2
    exit 1
fi

printf 'oracle build: installed %s assembler(s)\n' \
    "$(wc -l <"$install_root/manifest.tsv" | tr -d ' ')" >&2

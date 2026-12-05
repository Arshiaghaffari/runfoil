#!/usr/bin/env bash
# Builds the release binaries that get packaged (runfoil and runfoil-acceptance) with
# build-host paths remapped, so the binaries do not embed the builder's home directory,
# Cargo registry location, checkout location or toolchain location.
#
# Usage: scripts/build-release.sh [--target-dir DIR] [--target TRIPLE]
#
#   --target-dir DIR  Cargo target directory (default: <repo>/target). The binaries land in
#                     DIR/release/ (or DIR/TRIPLE/release/ with --target). A relative DIR is
#                     resolved against the current directory before anything is built, so
#                     the build, the check and the printed digests use the same files.
#   --target TRIPLE   Cross-compile. For *-linux-musl targets the bundled rust-lld is used as
#                     the linker unless CARGO_TARGET_<TRIPLE>_LINKER is already set. A cross
#                     build supports a compile claim only; run the result on the target.
#
# Remapping: --remap-path-prefix maps CARGO_HOME to /cargo, the repository root to
# /runfoil and the toolchain sysroot to /rust. Cargo's trim-paths is not stable on the
# pinned toolchain, so the flags are passed through CARGO_ENCODED_RUSTFLAGS (which keeps
# paths containing spaces intact). Any RUSTFLAGS or CARGO_ENCODED_RUSTFLAGS already set in
# the environment are refused, so the build inputs stay explicit.
#
# Apple targets: the linker computes LC_UUID (and with it the ad-hoc code signature) over
# the debug map, whose OSO entries name the object files in the target directory by
# absolute path. The entries are stripped afterwards, but the UUID stays, so the same
# source built in two target directories gave different binaries. -oso_prefix removes the
# target directory from those paths before the UUID is computed. A target directory whose
# path contains a comma is refused, because -Wl, splits its argument at commas.
#
# Reproducibility holds per build host: Cargo mixes the host triple into the metadata hash
# of everything built for the host (build scripts, proc macros) and of every crate that
# depends on them, and each host's rust-lld records its own version string. The same
# target built on another host type therefore gives other bytes.
#
# Host-path check: scripts/secret-scan.py (python3) looks for the cargo home, the checkout,
# the sysroot and HOME in each binary as whole path prefixes, so the remapped /cargo/...,
# /rust/... and crate src/ paths do not match a short checkout such as /src. A prefix that
# is the root directory (HOME=/) is skipped with a note.
#
# Exit status: 0 built and checked; 1 a binary still contains a build-host path; 2 usage
# or build error.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
target_dir="${repo_root}/target"
triple=""

while [ $# -gt 0 ]; do
    case "$1" in
        --target-dir) [ $# -ge 2 ] || { echo "build-release: --target-dir needs a value" >&2; exit 2; }; target_dir="$2"; shift 2 ;;
        --target) [ $# -ge 2 ] || { echo "build-release: --target needs a value" >&2; exit 2; }; triple="$2"; shift 2 ;;
        -h|--help) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 0 ;;
        *) echo "build-release: unknown argument: $1" >&2; exit 2 ;;
    esac
done

if ! command -v python3 >/dev/null 2>&1; then
    echo "build-release: python3 is required for the host-path check" >&2
    exit 2
fi

# Cargo runs in the repository root, so a relative directory would be resolved there while
# the checks below would read it relative to the caller's directory: make it absolute now.
mkdir -p -- "$target_dir" || { echo "build-release: cannot create the target directory" >&2; exit 2; }
target_dir="$(cd -- "$target_dir" && pwd -P)"

if [ -n "${RUSTFLAGS:-}" ] || [ -n "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
    echo "build-release: unset RUSTFLAGS/CARGO_ENCODED_RUSTFLAGS first; this script sets them" >&2
    exit 2
fi

cargo_home="${CARGO_HOME:-$HOME/.cargo}"
cargo_home="$(cd "$cargo_home" && pwd -P)"
sysroot="$(cd "$repo_root" && rustc --print sysroot)"
sysroot="$(cd "$sysroot" && pwd -P)"

sep=$'\x1f'
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=${cargo_home}=/cargo${sep}--remap-path-prefix=${repo_root}=/runfoil${sep}--remap-path-prefix=${sysroot}=/rust"
case "${triple:-$(cd "$repo_root" && rustc -vV | sed -n 's/^host: //p')}" in
    *-apple-darwin)
        case "$target_dir" in
            *,*) echo "build-release: the target directory path contains a comma, which -oso_prefix cannot take" >&2; exit 2 ;;
        esac
        CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS}${sep}-Clink-arg=-Wl,-oso_prefix,${target_dir}/"
        ;;
esac
export CARGO_ENCODED_RUSTFLAGS
export CARGO_TARGET_DIR="$target_dir"

args=(build --release --locked -p runfoil -p runfoil-acceptance)
out_dir="${target_dir}/release"
if [ -n "$triple" ]; then
    args+=(--target "$triple")
    out_dir="${target_dir}/${triple}/release"
    case "$triple" in
        *-linux-musl*)
            var="CARGO_TARGET_$(printf '%s' "$triple" | tr '[:lower:]-' '[:upper:]_')_LINKER"
            if [ -z "${!var:-}" ]; then
                export "$var=rust-lld"
            fi
            ;;
    esac
fi

(cd "$repo_root" && cargo "${args[@]}") || exit 2

status=0
for bin in runfoil runfoil-acceptance; do
    path="${out_dir}/${bin}"
    if [ ! -x "$path" ]; then
        echo "build-release: missing ${bin} in the target directory" >&2
        exit 2
    fi
    scan_rc=0
    python3 -I -B "${repo_root}/scripts/secret-scan.py" --quiet --only forbidden-literal \
        --root "$out_dir" --forbid "$cargo_home" --forbid "$repo_root" --forbid "$sysroot" \
        --forbid "${HOME:-/}" "$path" >/dev/null || scan_rc=$?
    case $scan_rc in
        0) ;;
        1)
            echo "build-release: ${bin} still contains a build-host path prefix" >&2
            status=1
            ;;
        *)
            echo "build-release: the host-path check of ${bin} could not run" >&2
            exit 2
            ;;
    esac
    if command -v shasum >/dev/null 2>&1; then
        sum="$(shasum -a 256 "$path" | cut -d' ' -f1)"
    else
        sum="$(sha256sum "$path" | cut -d' ' -f1)"
    fi
    echo "build-release: ${bin} sha256 ${sum}"
done
exit "$status"

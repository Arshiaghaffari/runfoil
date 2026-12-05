#!/usr/bin/env bash
# Generate CycloneDX SBOMs (JSON, spec 1.5) for the two shipped packages, runfoil and
# runfoil-acceptance, with cargo-cyclonedx, then validate them.
#
# Usage: scripts/sbom.sh [--out DIR] [--target TRIPLE|all]
#
#   --out DIR         output directory (default: ${CARGO_TARGET_DIR:-<repo>/target}/sbom);
#                     existing SBOM files there are never overwritten
#   --target TRIPLE   dependency platform (default: host of `rustc -vV`; `all` = every target)
#
# Writes DIR/runfoil.cdx.json and DIR/runfoil-acceptance.cdx.json.
#
# cargo-cyclonedx writes its output next to every workspace member's Cargo.toml, so it runs
# on a temporary copy of the manifests and crate sources (nothing is written into the
# source tree). It runs offline (CARGO_NET_OFFLINE=true) and the copied Cargo.lock must be
# unchanged afterwards (the equivalent of --locked). Absolute paths of the temporary copy in
# bom-ref and purl values are rewritten to /runfoil-src, and the metadata timestamp comes
# from SOURCE_DATE_EPOCH (default 1796342400 = 2026-12-04T00:00:00Z), so the output is
# reproducible.
#
# Validation (packaging/sbom_check.py): the JSON parses; bomFormat CycloneDX, spec 1.5; the
# described component is the package; every component has a pkg:cargo purl; every
# crates.io component has a license; the component set equals the normal and build
# dependency closure from `cargo metadata --filter-platform`; every dependency reference
# resolves; no host path remains. Workspace crates without a license are reported, not
# failed (the workspace declares MIT OR Apache-2.0, so none is expected).
#
# The Rust standard library (std, core, alloc, their runtime crates and the crates std
# vendors; plus musl libc and libunwind for *-linux-musl) is linked statically into both
# binaries but is not in cargo's dependency graph. For one --target it is added to each SBOM
# as components of the package, read from the toolchain by
# `packaging/runfoil_archive.py std-components` (the same list as part 2 of
# THIRD_PARTY_LICENSES.txt). With --target all it is not added (it differs per target), and
# a note says so.
#
# Tested with cargo-cyclonedx 0.5.10. Exit status: 0 written and valid; 1 validation
# failed; 2 usage or environment error.
set -euo pipefail

PROG=$(basename "$0")
REPO=$(cd "$(dirname "$0")/.." && pwd -P)
OUT=""
TARGET=""
while [ "$#" -gt 0 ]; do
    case $1 in
        --out)
            [ "$#" -ge 2 ] || { printf '%s: --out needs a value\n' "$PROG" >&2; exit 2; }
            OUT=$2
            shift 2
            ;;
        --target)
            [ "$#" -ge 2 ] || { printf '%s: --target needs a value\n' "$PROG" >&2; exit 2; }
            TARGET=$2
            shift 2
            ;;
        -h | --help)
            sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            printf '%s: unknown argument: %s\n' "$PROG" "$1" >&2
            exit 2
            ;;
    esac
done

for tool in cargo rustc python3; do
    command -v "$tool" >/dev/null 2>&1 || { printf '%s: %s is required\n' "$PROG" "$tool" >&2; exit 2; }
done
if ! version=$(cd "$REPO" && cargo cyclonedx --version 2>/dev/null); then
    printf '%s: cargo-cyclonedx is not installed (cargo install --locked cargo-cyclonedx@0.5.10)\n' "$PROG" >&2
    exit 2
fi
printf '%s: %s\n' "$PROG" "$version"
if [ -z "$TARGET" ]; then
    TARGET=$(cd "$REPO" && rustc -vV | sed -n 's/^host: //p')
fi
case $TARGET in
    *[!A-Za-z0-9_.-]* | "") printf '%s: invalid target: %s\n' "$PROG" "$TARGET" >&2; exit 2 ;;
esac
if [ -z "$OUT" ]; then
    OUT=${CARGO_TARGET_DIR:-$REPO/target}/sbom
fi
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd -P)
for pkg in runfoil runfoil-acceptance; do
    if [ -e "$OUT/$pkg.cdx.json" ]; then
        printf '%s: %s already exists; refusing to overwrite it\n' "$PROG" "$OUT/$pkg.cdx.json" >&2
        exit 2
    fi
done

WORK=$(mktemp -d "${TMPDIR:-/tmp}/runfoil-sbom.XXXXXX")
WORK=$(cd "$WORK" && pwd -P)
trap 'rm -rf "$WORK"' EXIT

# Copy the manifests and crate sources only (no target directories, caches or VCS data).
mkdir "$WORK/src"
cp "$REPO/Cargo.toml" "$REPO/Cargo.lock" "$REPO/rust-toolchain.toml" "$WORK/src/"
(cd "$REPO" && find crates -type d \( -name target -o -name __pycache__ -o -name .git \) -prune \
    -o -type f ! -name .DS_Store -print) | while IFS= read -r f; do
    mkdir -p "$WORK/src/$(dirname "$f")"
    cp "$REPO/$f" "$WORK/src/$f"
done
lock_before=$(python3 -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$WORK/src/Cargo.lock")

export SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-1796342400}
printf '%s: cargo cyclonedx --format json --spec-version 1.5 --target %s (offline, temporary copy)\n' "$PROG" "$TARGET"
(cd "$WORK/src" && CARGO_NET_OFFLINE=true CARGO_TARGET_DIR="$WORK/target" \
    cargo cyclonedx --manifest-path "$WORK/src/Cargo.toml" --format json --spec-version 1.5 \
    --target "$TARGET" --override-filename sbom.cdx -q) || {
    printf '%s: cargo cyclonedx failed\n' "$PROG" >&2
    exit 2
}
lock_after=$(python3 -I -B -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$WORK/src/Cargo.lock")
if [ "$lock_before" != "$lock_after" ]; then
    printf '%s: cargo-cyclonedx changed Cargo.lock (the lock file is out of date)\n' "$PROG" >&2
    exit 1
fi

(cd "$REPO" && CARGO_NET_OFFLINE=true cargo metadata --format-version 1 --locked --offline \
    $([ "$TARGET" = all ] || printf -- '--filter-platform %s' "$TARGET")) >"$WORK/metadata.json"

std_args=()
if [ "$TARGET" != all ]; then
    python3 -I -B "$REPO/packaging/runfoil_archive.py" std-components --repo "$REPO" \
        --target "$TARGET" >"$WORK/rust-std.json" || {
        printf '%s: cannot list the Rust standard library components for %s\n' "$PROG" "$TARGET" >&2
        exit 2
    }
    std_args=(--rust-std "$WORK/rust-std.json")
else
    printf '%s: note: --target all: the Rust standard library components are not added\n' "$PROG" >&2
fi

status=0
for pkg in runfoil runfoil-acceptance; do
    case $pkg in
        runfoil) dir=runfoil-cli ;;
        *) dir=$pkg ;;
    esac
    python3 -I -B "$REPO/packaging/sbom_check.py" \
        --sbom "$WORK/src/crates/$dir/sbom.cdx.json" --package "$pkg" \
        --metadata "$WORK/metadata.json" --tmp-root "$WORK/src" --home "${HOME:-}" \
        --out "$OUT/$pkg.cdx.json" ${std_args[@]+"${std_args[@]}"} || status=1
done
if [ "$status" -eq 0 ]; then
    printf '%s: wrote %s and %s\n' "$PROG" "$OUT/runfoil.cdx.json" "$OUT/runfoil-acceptance.cdx.json"
fi
exit "$status"

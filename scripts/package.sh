#!/usr/bin/env bash
# Package the built, tested Runfoil binaries into a reproducible candidate archive.
#
# Usage:
#   scripts/package.sh --target-dir DIR --out DIR [--local-unlicensed]
#                      [--target TRIPLE] [--source-id GIT-TREE-HASH] [--strict]
#
#   --target-dir DIR     cargo target directory holding release/runfoil and
#                        release/runfoil-acceptance (TRIPLE/release/... with --target; for a
#                        --target other than the host only TRIPLE/release/... is used, and a
#                        *-linux-musl binary must be static: no program interpreter)
#   --out DIR            output directory (created if missing); existing outputs are never
#                        overwritten
#   --local-unlicensed   allow packing without a license: the archive gets NOTICE.txt
#                        (no redistribution permission) and the name suffix -local-unlicensed.
#                        A license counts only as an exact, non-empty LICENSE, LICENCE or
#                        COPYING (optionally .md/.txt) or LICENSE-<ID> for an ID of the license
#                        that Cargo.toml [workspace.package] declares; LICENSE-TODO.md and the
#                        like are ignored with a warning, an empty license file is refused.
#                        A licensed build also needs a license text for every third-party
#                        component (packaging/third-party-licenses/NAME-VERSION/ supplies one
#                        that a crate does not ship).
#   --target TRIPLE      target triple of the binaries (default: host of `rustc -vV`)
#   --source-id HASH     tested-source identity: the git tree that was built and tested
#                        (`git rev-parse 'HEAD^{tree}'` on a clean checkout, or `git write-tree`
#                        when the index holds every change). The packer refuses (exit 1)
#                        unless the working tree is exactly that tree: no tracked file differs
#                        from it, no untracked non-ignored file exists, and every packed
#                        repository file is a blob of it. Default: recorded as "unrecorded"
#   --strict             treat a missing optional document as an error (use for releases)
#
# Writes into --out:
#   runfoil-VERSION-TARGET[-local-unlicensed].tar.gz   the archive
#   runfoil-VERSION-TARGET[-local-unlicensed].tar.gz.sha256   "HASH  NAME" checksum line
#   receipt.json                                        package receipt (members, digests,
#                                                       source identity, toolchain)
# The checksum and the receipt are never inside the archive they describe.
#
# The archive (ustar, gzip) packs exactly the entries of packaging/archive-allowlist.txt
# under one root directory runfoil-VERSION-TARGET[-local-unlicensed]/, with sorted members,
# every mtime set to SOURCE_DATE_EPOCH (default 1796342400 = 2026-12-04T00:00:00Z),
# uid/gid 0, empty owner names, modes 0755 (bin/*, scripts/*.sh, scripts/*.py,
# directories) or 0644, and a gzip header with mtime 0 and no file name. The same inputs, SOURCE_DATE_EPOCH, Python
# and zlib give byte-identical archives. Before writing, the staged bytes are scanned with
# scripts/secret-scan.py; binaries that embed host paths are refused (build them with
# scripts/build-release.sh).
#
# Exit status:
#   0  archive, checksum and receipt written
#   1  refused: a required file is missing, the content scan found something, the
#      binaries do not match the target, the release notes do not match the binary, the
#      working tree is not the --source-id tree, a license file is empty or undeclared, or
#      a licensed build lacks a third-party license text
#   2  usage or environment error (missing build, tools or inputs; outputs already exist)
#   3  BLOCKED: no accepted license (no permission to redistribute) and no --local-unlicensed
set -euo pipefail

PROG=$(basename "$0")
REPO=$(cd "$(dirname "$0")/.." && pwd -P)

usage() {
    sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'
}

die_usage() {
    printf '%s: %s\n' "$PROG" "$1" >&2
    printf 'usage: %s --target-dir DIR --out DIR [--local-unlicensed] [--target TRIPLE] [--source-id HASH] [--strict]\n' "$PROG" >&2
    exit 2
}

TARGET_DIR=""
OUT=""
EXTRA=()
while [ "$#" -gt 0 ]; do
    case $1 in
        --target-dir)
            [ "$#" -ge 2 ] || die_usage "--target-dir needs a value"
            TARGET_DIR=$2
            shift 2
            ;;
        --out)
            [ "$#" -ge 2 ] || die_usage "--out needs a value"
            OUT=$2
            shift 2
            ;;
        --target | --source-id)
            [ "$#" -ge 2 ] || die_usage "$1 needs a value"
            EXTRA+=("$1" "$2")
            shift 2
            ;;
        --local-unlicensed | --strict)
            EXTRA+=("$1")
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            die_usage "unknown argument: $1"
            ;;
    esac
done
[ -n "$TARGET_DIR" ] || die_usage "--target-dir is required"
[ -n "$OUT" ] || die_usage "--out is required"
[ -d "$TARGET_DIR" ] || die_usage "target directory does not exist: $TARGET_DIR"

for tool in python3 rustc cargo; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf '%s: %s is required but not on PATH\n' "$PROG" "$tool" >&2
        exit 2
    fi
done
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
    printf '%s: python3 3.11 or later is required (tomllib)\n' "$PROG" >&2
    exit 2
fi

# -I: ignore the environment and the current directory; -B: write no bytecode.
exec python3 -I -B "$REPO/packaging/runfoil_archive.py" build \
    --repo "$REPO" --target-dir "$TARGET_DIR" --out "$OUT" ${EXTRA[@]+"${EXTRA[@]}"}

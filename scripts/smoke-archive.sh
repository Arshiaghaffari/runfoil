#!/usr/bin/env bash
# Smoke-test a packaged Runfoil candidate archive the way a user would receive it.
#
# Usage: scripts/smoke-archive.sh [--keep] DIST_DIR
#
#   DIST_DIR   directory written by scripts/package.sh: exactly one runfoil-*.tar.gz, its
#              NAME.sha256 checksum file and receipt.json
#   --keep     keep the temporary extraction directory and print its path
#
# Steps (a failed step 1-4 stops the run; steps 5-10 always run once extraction worked):
#   1. regular user     refuses to run as root
#   2. checksum         checksum line format, then `sha256sum -c` (Linux) or
#                       `shasum -a 256 -c` (macOS) on the distributed bytes
#   3. members          lists every member with mode, owner, size and digest without
#                       extracting; fails on a member outside packaging/archive-allowlist.txt,
#                       an absolute path, "..", a link or special file, setuid/setgid/sticky
#                       bits, group/world-writable modes, unnormalized owners or times, and
#                       any difference from receipt.json
#   4. extract          `tar -xzf` into a fresh `mktemp -d` directory as the current user
#                       (umask 022), prints the extracted tree with modes, and checks it
#                       against the receipt (no extra or missing entries, modes, SHA-256)
#   5. quickstart text  extracts the README quickstart region (sh blocks between
#                       <!-- quickstart:begin --> and <!-- quickstart:end -->)
#   6. content scan     scripts/secret-scan.py over the extracted tree
#   7. links            packaging/check_links.py over every packed Markdown file: each
#                       relative link (and #fragment) must resolve inside the archive
#   8. acceptance       bin/runfoil-acceptance --cli bin/runfoil --fixtures fixtures/acceptance
#                       --schemas schemas, from the extracted root
#   9. quickstart run   the extracted quickstart verbatim with `bash -eu` from the extracted
#                       root
#  10. post-run         the packaged files still match the receipt after steps 8 and 9
# Steps 8 and 9 run with a clean environment (PATH=/usr/bin:/bin:/usr/sbin:/sbin, a fresh
# HOME and TMPDIR inside the temporary directory, LC_ALL=C) and a timeout, so nothing from
# the build environment is used.
#
# The checking code (this script, packaging/runfoil_archive.py, packaging/check_links.py,
# scripts/secret-scan.py and the allowlists) comes from the source tree, never from the
# archive under test.
#
# Exit status: 0 every step passed; 1 a step failed; 2 usage error.
set -euo pipefail

PROG=$(basename "$0")
REPO=$(cd "$(dirname "$0")/.." && pwd -P)
TOOL=("python3" "-I" "-B" "$REPO/packaging/runfoil_archive.py")
SCAN=("python3" "-I" "-B" "$REPO/scripts/secret-scan.py")
LINKS=("python3" "-I" "-B" "$REPO/packaging/check_links.py")
ALLOWLIST=$REPO/packaging/archive-allowlist.txt
SCAN_ALLOWLIST=$REPO/packaging/secret-scan-allowlist.txt
ACCEPTANCE_TIMEOUT=${SMOKE_ACCEPTANCE_TIMEOUT:-900}
QUICKSTART_TIMEOUT=${SMOKE_QUICKSTART_TIMEOUT:-900}

usage() {
    printf 'usage: %s [--keep] DIST_DIR\n' "$PROG" >&2
    exit 2
}

KEEP=no
DIST=""
while [ "$#" -gt 0 ]; do
    case $1 in
        --keep) KEEP=yes; shift ;;
        -h | --help) sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) usage ;;
        *) [ -z "$DIST" ] || usage; DIST=$1; shift ;;
    esac
done
[ -n "$DIST" ] || usage
[ -d "$DIST" ] || { printf '%s: not a directory: %s\n' "$PROG" "$DIST" >&2; exit 2; }
DIST=$(cd "$DIST" && pwd -P)
command -v python3 >/dev/null 2>&1 || { printf '%s: python3 is required\n' "$PROG" >&2; exit 2; }
command -v tar >/dev/null 2>&1 || { printf '%s: tar is required\n' "$PROG" >&2; exit 2; }

RESULTS=()
FAILED=0
pass() { RESULTS+=("PASS $1"); printf 'PASS %s\n' "$1"; }
fail() { RESULTS+=("FAIL $1: $2"); FAILED=$((FAILED + 1)); printf 'FAIL %s: %s\n' "$1" "$2"; }
skip() { RESULTS+=("SKIP $1: $2"); printf 'SKIP %s: %s\n' "$1" "$2"; }
section() { printf '\n== %s\n' "$1"; }

WORK=""
cleanup() {
    if [ -n "$WORK" ] && [ -d "$WORK" ]; then
        if [ "$KEEP" = yes ]; then
            printf 'kept work directory: %s\n' "$WORK"
        else
            chmod -R u+w "$WORK" 2>/dev/null || true
            rm -rf "$WORK"
        fi
    fi
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

finish() {
    printf '\n== summary\n'
    for r in "${RESULTS[@]}"; do
        printf '%s\n' "$r"
    done
    if [ "$FAILED" -eq 0 ]; then
        printf 'RESULT: PASS (%d steps)\n' "${#RESULTS[@]}"
        exit 0
    fi
    printf 'RESULT: FAIL (%d of %d steps failed)\n' "$FAILED" "${#RESULTS[@]}"
    exit 1
}

stop_remaining() {
    for s in "$@"; do
        skip "$s" "not run because an earlier step failed"
    done
    finish
}

ALL_STEPS=(regular-user checksum members extract quickstart-text content-scan links acceptance quickstart-run post-run)

# --- locate the distribution files ----------------------------------------------------
shopt -s nullglob
archives=("$DIST"/runfoil-*.tar.gz)
shopt -u nullglob
printf 'Runfoil archive smoke test\n'
printf 'dist: %s\n' "$(basename "$DIST")"
if [ "${#archives[@]}" -ne 1 ]; then
    printf '%s: expected exactly one runfoil-*.tar.gz in DIST_DIR, found %d\n' \
        "$PROG" "${#archives[@]}" >&2
    exit 2
fi
ARCHIVE=${archives[0]}
NAME=$(basename "$ARCHIVE")
SUMFILE=$ARCHIVE.sha256
RECEIPT=$DIST/receipt.json
for f in "$SUMFILE" "$RECEIPT"; do
    if [ ! -f "$f" ]; then
        printf '%s: missing %s next to the archive\n' "$PROG" "$(basename "$f")" >&2
        exit 2
    fi
done
printf 'archive: %s\n' "$NAME"

# --- 1. regular user ------------------------------------------------------------------
section "1. regular user"
uid=$(id -u)
if [ "$uid" -eq 0 ]; then
    fail regular-user "running as root; run the smoke test as a regular user"
    stop_remaining "${ALL_STEPS[@]:1}"
fi
printf 'uid %s (not root)\n' "$uid"
pass regular-user

# --- 2. checksum ----------------------------------------------------------------------
section "2. checksum"
sumline=$(cat "$SUMFILE")
sumhash=${sumline%%  *}
sumname=${sumline#*  }
if [ "$(wc -l <"$SUMFILE" | tr -d ' ')" -ne 1 ] || [ "$sumname" != "$NAME" ] \
    || ! printf '%s\n' "$sumhash" | grep -Eq '^[0-9a-f]{64}$'; then
    fail checksum "$(basename "$SUMFILE") is not one 'HASH  $NAME' line"
    stop_remaining "${ALL_STEPS[@]:2}"
fi
if [ "$(uname -s)" = Darwin ]; then
    checker=(shasum -a 256 -c)
else
    checker=(sha256sum -c)
fi
if ! command -v "${checker[0]}" >/dev/null 2>&1; then
    fail checksum "${checker[0]} is not available"
    stop_remaining "${ALL_STEPS[@]:2}"
fi
printf '$ %s %s\n' "${checker[*]}" "$(basename "$SUMFILE")"
if (cd "$DIST" && "${checker[@]}" "$(basename "$SUMFILE")"); then
    pass checksum
else
    fail checksum "the archive bytes do not match $(basename "$SUMFILE")"
    stop_remaining "${ALL_STEPS[@]:2}"
fi

# --- 3. members (no extraction) -------------------------------------------------------
section "3. members, modes and allowlist (not extracted yet)"
if "${TOOL[@]}" inspect --archive "$ARCHIVE" --receipt "$RECEIPT" --allowlist "$ALLOWLIST"; then
    pass members
else
    fail members "unsafe, unexpected or unlisted members (see above)"
    stop_remaining "${ALL_STEPS[@]:3}"
fi

# --- 4. extract into a fresh directory ------------------------------------------------
section "4. extract into a fresh directory"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/runfoil-smoke.XXXXXX")
mkdir "$WORK/extract" "$WORK/home" "$WORK/tmp"
printf 'work directory: private mktemp -d directory%s\n' \
    "$([ "$KEEP" = yes ] && printf ' (kept: %s)' "$WORK" || printf ' (removed on exit)')"
printf '$ tar -tvzf %s\n' "$NAME"
tar -tvzf "$ARCHIVE"
printf '$ tar -xzf %s -C <fresh directory>   (umask 022, uid %s)\n' "$NAME" "$uid"
if (umask 022 && tar -xzf "$ARCHIVE" -C "$WORK/extract"); then
    if "${TOOL[@]}" verify-tree --dir "$WORK/extract" --receipt "$RECEIPT"; then
        pass extract
    else
        fail extract "the extracted tree does not match the receipt"
        stop_remaining "${ALL_STEPS[@]:4}"
    fi
else
    fail extract "tar -xzf failed"
    stop_remaining "${ALL_STEPS[@]:4}"
fi
ROOT=$WORK/extract/${NAME%.tar.gz}

# --- 5. quickstart text ---------------------------------------------------------------
section "5. README quickstart region"
QS=$WORK/quickstart.sh
if "${TOOL[@]}" quickstart --readme "$ROOT/README.md" --out "$QS"; then
    pass quickstart-text
    HAVE_QS=yes
else
    fail quickstart-text "README.md has no usable quickstart region (see above)"
    HAVE_QS=no
fi

# --- 6. content scan ------------------------------------------------------------------
section "6. content scan of the extracted tree"
scan_args=(--root "$ROOT" --allowlist "$SCAN_ALLOWLIST" --forbid "$REPO" --forbid-env HOME)
if [ -n "${CARGO_TARGET_DIR:-}" ]; then
    scan_args+=(--forbid "$CARGO_TARGET_DIR")
fi
if "${SCAN[@]}" "${scan_args[@]}" "$ROOT"; then
    pass content-scan
else
    fail content-scan "credentials, private paths, caches or metadata found (see above)"
fi

# --- 7. links ------------------------------------------------------------------------
section "7. relative links in the packed Markdown files"
if "${LINKS[@]}" --root "$ROOT" "$ROOT"; then
    pass links
else
    fail links "a packed document links to a file or anchor that is not in the archive (see above)"
fi

# --- 8. acceptance runner -------------------------------------------------------------
section "8. offline acceptance runner"
printf '$ bin/runfoil-acceptance --cli bin/runfoil --fixtures fixtures/acceptance --schemas schemas\n'
rc=0
"${TOOL[@]}" run --cwd "$ROOT" --home "$WORK/home" --tmpdir "$WORK/tmp" \
    --timeout "$ACCEPTANCE_TIMEOUT" -- \
    bin/runfoil-acceptance --cli bin/runfoil --fixtures fixtures/acceptance --schemas schemas || rc=$?
printf '(exit %s)\n' "$rc"
case $rc in
    0) pass acceptance ;;
    1) fail acceptance "at least one acceptance check failed (exit 1)" ;;
    2) fail acceptance "usage or environment error (exit 2)" ;;
    124) fail acceptance "timed out after ${ACCEPTANCE_TIMEOUT}s" ;;
    *) fail acceptance "unexpected exit status $rc" ;;
esac

# --- 9. quickstart run ----------------------------------------------------------------
section "9. README quickstart, verbatim, with bash -eu from the extracted root"
if [ "$HAVE_QS" = yes ]; then
    rc=0
    "${TOOL[@]}" run --cwd "$ROOT" --home "$WORK/home" --tmpdir "$WORK/tmp" \
        --timeout "$QUICKSTART_TIMEOUT" -- bash -eu "$QS" || rc=$?
    printf '(exit %s)\n' "$rc"
    if [ "$rc" -eq 0 ]; then
        pass quickstart-run
    elif [ "$rc" -eq 124 ]; then
        fail quickstart-run "timed out after ${QUICKSTART_TIMEOUT}s"
    else
        fail quickstart-run "bash -eu exited $rc"
    fi
else
    fail quickstart-run "no quickstart to run"
fi

# --- 10. post-run --------------------------------------------------------------------
# The runs must not have modified the packaged files.
section "10. post-run check of packaged files"
if "${TOOL[@]}" verify-tree --dir "$WORK/extract" --receipt "$RECEIPT" --allow-extra >/dev/null; then
    printf 'packaged files unchanged after the runs\n'
    pass post-run
else
    "${TOOL[@]}" verify-tree --dir "$WORK/extract" --receipt "$RECEIPT" --allow-extra | grep '^FAIL' || true
    fail post-run "the acceptance runner or the quickstart modified packaged files"
fi

finish

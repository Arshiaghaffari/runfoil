#!/usr/bin/env bash
# Regenerates the committed fuzz seeds (fuzz/seeds/TARGET/) and the JSON dictionaries
# (fuzz/dicts/*.dict) from the synthetic fixtures, the lab scenario inputs and documents
# written by a release `runfoil` binary.
#
# Usage: fuzz/make-seeds.sh --cli PATH
#
# Run from anywhere; paths are resolved relative to this script. The output is
# deterministic for a given CLI build (SOURCE_DATE_EPOCH is fixed). Only small inputs are
# used: strace files larger than 8 KiB are skipped, except the malformed-input scenario,
# whose oversized line is cut to 5000 bytes (still longer than the fuzz targets'
# 4096-byte line limit).
set -euo pipefail

usage() { echo "usage: $0 --cli PATH" >&2; exit 2; }

cli=""
while [ $# -gt 0 ]; do
    case "$1" in
        --cli) [ $# -ge 2 ] || usage; cli="$2"; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$cli" ] || usage
[ -x "$cli" ] || { echo "error: $cli is not an executable file" >&2; exit 2; }

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
seeds="$here/seeds"
work="$(mktemp -d "${TMPDIR:-/tmp}/runfoil-fuzz-seeds.XXXXXX")"
trap 'rm -rf "$work"' EXIT

export SOURCE_DATE_EPOCH=1764806400   # 2025-12-04T00:00:00Z, fixed for reproducibility

for t in strace_import evidence_parse manifest_parse baseline_parse fingerprint_parse; do
    rm -rf "${seeds:?}/$t"
    mkdir -p "$seeds/$t"
done

# 1. strace text (strace_import; the pipeline target reuses this directory).
for f in "$repo"/fixtures/acceptance/*.strace; do
    cp "$f" "$seeds/strace_import/$(basename "$f")"
done
for f in "$repo"/research/lab/scenarios/*/*.strace; do
    scenario="$(basename "$(dirname "$f")")"
    size="$(wc -c < "$f" | tr -d ' ')"
    if [ "$size" -le 8192 ]; then
        cp "$f" "$seeds/strace_import/$scenario--$(basename "$f")"
    fi
done
python3 -I - "$repo/research/lab/scenarios/15-malformed-input/input.strace" \
    "$seeds/strace_import/15-malformed-input--input-cut.strace" <<'PY'
import sys
src, dst = sys.argv[1], sys.argv[2]
data = open(src, "rb").read()
lines = [l[:5000] for l in data.split(b"\n")]
open(dst, "wb").write(b"\n".join(lines))
PY
# A trace that reaches the fuzz targets' 1 MiB evidence budget (FUZZ_MAX_EVIDENCE_BYTES in
# src/lib.rs) within the 16 KiB fuzzing length bound: every call has 32 arguments, each a
# chain of nested arrays ending in 32 integers, so each input byte becomes dozens of bytes
# of pretty JSON. The import stops with limit_max_evidence_bytes (checked by src/tests.rs).
python3 -I - "$seeds/strace_import/evidence-budget.strace" <<'PY'
import sys
chain = "[" * 7 + ",".join(["0"] * 32) + "]" * 7
call = "1000 poll(" + ",".join([chain] * 32) + ") = 0\n"
lines = ['1000 execve("/usr/bin/demo-app", ["demo-app"], 0x7ffd0000 /* 0 vars */) = 0\n']
lines += [call] * 6
lines += ["1000 exit_group(0) = ?\n", "1000 +++ exited with 0 +++\n"]
data = "".join(lines).encode()
assert len(data) <= 16384, len(data)
open(sys.argv[1], "wb").write(data)
PY

# 2. Evidence bundles written by the CLI (evidence_parse, manifest_parse).
import_one() { # name input
    "$cli" import strace --output "$work/$1.json" "$2" >/dev/null 2>"$work/$1.stderr"
    cp "$work/$1.json" "$seeds/evidence_parse/$1.json"
    cp "$work/$1.json.manifest.json" "$seeds/manifest_parse/$1.json.manifest.json"
}
import_one notewell-good "$repo/fixtures/acceptance/notewell-good.strace"
import_one notewell-good-renumbered "$repo/fixtures/acceptance/notewell-good-renumbered.strace"
import_one notewell-changed "$repo/fixtures/acceptance/notewell-changed.strace"
import_one incomplete-observed "$repo/research/lab/scenarios/11-incomplete-input/observed.strace"
import_one expected-child "$repo/research/lab/scenarios/07-expected-child/input.strace"
import_one dummy-credential "$repo/research/lab/scenarios/13-dummy-credential/input.strace"
import_one malformed-cut "$seeds/strace_import/15-malformed-input--input-cut.strace"
cp "$repo/schemas/examples/evidence.v1.example.json" "$seeds/evidence_parse/schema-example.json"
cp "$repo/schemas/examples/manifest.v1.example.json" "$seeds/manifest_parse/schema-example.json"
# The schema example with one argument just past a hard ceiling of the evidence parser
# (runfoil_evidence::MAX_ARG_ELEMENTS = 65,536 array elements, MAX_ARG_STRING_BYTES =
# 1 MiB decoded bytes per string): parse_evidence must reject each as schema_violation,
# while the same document one element or byte shorter passes the ceiling (src/tests.rs).
# The elements seed records limits.max_elements = 65,536 (the most a document may record),
# so that the shorter document also agrees with its own persisted limits, which the parser
# checks before building the document. Written as compact JSON to keep the files small.
python3 -I - "$repo/schemas/examples/evidence.v1.example.json" "$seeds/evidence_parse" <<'PY'
import copy, json, os, sys
src, out = sys.argv[1], sys.argv[2]
base = json.load(open(src, "rb"))
def first_arg(t):
    for e in base["events"]:
        for i, a in enumerate(e["args"]):
            if a["t"] == t:
                return base["events"].index(e), i
    raise SystemExit("no %s argument in %s" % (t, src))
def write(name, ev, arg, field, value, limits=None):
    doc = copy.deepcopy(base)
    doc["events"][ev]["args"][arg][field] = value
    doc["limits"].update(limits or {})
    text = json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n"
    open(os.path.join(out, name), "wb").write(text.encode("utf-8"))
ev, arg = first_arg("flags")
write("arg-elements-65537.json", ev, arg, "v", ["A"] * 65537, {"max_elements": 65536})
ev, arg = first_arg("str")
# 1,048,577 ASCII bytes.
write("arg-string-1mib-plus-1.json", ev, arg, "v", "a" * (1024 * 1024 + 1))
# 1,048,577 UTF-8 bytes in 524,289 characters: past the ceiling only if bytes are counted.
write("arg-string-utf8-1mib-plus-1.json", ev, arg, "v", "\u00e9" * (512 * 1024) + "a")
PY

# 3. Baselines (baseline_parse).
"$cli" baseline create --output "$work/notewell.baseline.json" \
    "$work/notewell-good.json" "$work/notewell-good-renumbered.json" >/dev/null 2>&1
"$cli" baseline create --count-multiplicity --keep-temp-paths \
    --output "$work/changed-counted.baseline.json" "$work/notewell-changed.json" >/dev/null 2>&1
"$cli" baseline create --output "$work/incomplete.baseline.json" \
    "$work/incomplete-observed.json" >/dev/null 2>&1
for b in notewell changed-counted incomplete; do
    cp "$work/$b.baseline.json" "$seeds/baseline_parse/$b.baseline.json"
done
cp "$repo/schemas/examples/baseline.v1.example.json" "$seeds/baseline_parse/schema-example.json"

# 4. Fingerprints (fingerprint_parse).
for e in notewell-good notewell-changed incomplete-observed; do
    "$cli" fingerprint --format json "$work/$e.json" > "$seeds/fingerprint_parse/$e.fp.json"
done
"$cli" fingerprint --format json --count-multiplicity "$work/notewell-good.json" \
    > "$seeds/fingerprint_parse/notewell-good-counted.fp.json"
cp "$repo/schemas/examples/fingerprint.v1.example.json" "$seeds/fingerprint_parse/schema-example.json"

# 5. Dictionaries: every JSON object key and short token-like string value in the seeds.
python3 -I - "$seeds" "$here/dicts" <<'PY'
import json, os, re, sys
seeds, dicts = sys.argv[1], sys.argv[2]
token = re.compile(r"^[a-z][a-z0-9_.-]{0,39}$")
def walk(v, out):
    if isinstance(v, dict):
        for k, x in v.items():
            out.add(k)
            walk(x, out)
    elif isinstance(v, list):
        for x in v:
            walk(x, out)
    elif isinstance(v, str) and token.match(v):
        out.add(v)
for target in ("evidence_parse", "manifest_parse", "baseline_parse", "fingerprint_parse"):
    words = set()
    d = os.path.join(seeds, target)
    for name in sorted(os.listdir(d)):
        with open(os.path.join(d, name), "rb") as f:
            walk(json.loads(f.read()), words)
    with open(os.path.join(dicts, target + ".dict"), "w") as f:
        f.write("# Generated by fuzz/make-seeds.sh from fuzz/seeds/%s.\n" % target)
        for w in sorted(words):
            f.write(json.dumps('"%s"' % w) + "\n")
PY

echo "seeds written under $seeds"

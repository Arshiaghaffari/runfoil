# Quickstart: an offline investigation, step by step

This page expands the five-minute investigation in the
[README](../README.md#five-minute-offline-investigation). The README section is the
canonical, executable version: its `sh` blocks are run verbatim by the archive smoke test
and were run verbatim for this candidate
([engineering/QUICKSTART_RUN.md](engineering/QUICKSTART_RUN.md)). This page explains what
each step shows, which output to look at, and where the full contract is documented. All
output below was recorded from the candidate binary (Runfoil 0.1.0, built and run on macOS
arm64); lines that are not needed are elided with `…`.

Nothing here runs a tracer. The inputs are text files, so the same steps work on any
platform where Runfoil builds. Live capture on Linux is a separate topic, see
[CAPTURE.md](CAPTURE.md) and the README section
[Live capture on Linux](../README.md#live-capture-on-linux-not-yet-executed).

## Contents

* [The inputs](#the-inputs)
* [Where to run it](#where-to-run-it)
* [Step by step](#step-by-step)
* [Going further](#going-further)
* [Run the README quickstart verbatim](#run-the-readme-quickstart-verbatim)
* [Troubleshooting](#troubleshooting)

## The inputs

`fixtures/acceptance/` contains three traces and a label file. All of them are synthetic:
they were hand-written in the output syntax of `strace -f -ttt -T -y` (strace 6.x style) for
a small program called `notewell`. None of them was recorded on a real host.

| File | Lines | Content |
| --- | --- | --- |
| `notewell-good.strace` | 33 | Known-good run. The program reads `/etc/notewell/notewell.conf`, probes an optional per-user file `/home/alice/.notewell.local.conf` (absent, `ENOENT`), writes 29 bytes to `/var/lib/notewell/daily.db`, connects to `127.0.0.1:7070` and sends a request, spawns `gzip` which creates `daily.db.gz`, and exits 0. |
| `notewell-good-renumbered.strace` | 33 | The same run with other PIDs (7001/7002), timestamps shifted by 86400.5 s, renumbered descriptors, other pointers and another ephemeral port. |
| `notewell-changed.strace` | 25 | Failing run. The configuration open fails with `ENOENT`, the program runs `logger` (which sends to `/dev/log`), writes an error message to standard error and exits 78. |
| `labels.json` | | Hand-written labels and expected results for the acceptance tests. |

The good trace contains a planted dummy credential on lines 1 (a `--password=` argument),
12 (a configuration file read) and 20 (an `Authorization:` header in a request); the
changed trace contains it on line 1. The marker string is recorded in `labels.json`.

## Where to run it

* **From an extracted candidate archive:** run the commands from the archive root, the
  directory that contains `bin/`, `fixtures/` and `README.md`. The first command puts
  `bin/` on `PATH`.
* **From a source checkout:** build the binary
  (`cargo build --release --locked -p runfoil`), put it on `PATH`
  (`export PATH="$PWD/target/release:$PATH"`, or your `CARGO_TARGET_DIR`), and run the
  commands from the checkout root.

The commands read only `fixtures/acceptance/` and write only into a new directory
`investigation/`. `mkdir investigation` fails if it already exists; remove it to start
again. No command needs network access, root or a tracer.

## Step by step

### 1. Set up

```sh
export PATH="$PWD/bin:$PATH"
runfoil --version
mkdir investigation && cd investigation
```

`runfoil --version` prints `runfoil 0.1.0`. `runfoil version` prints every format,
profile and algorithm version as well (see [CLI_REFERENCE.md#version](CLI_REFERENCE.md#version)).

### 2. Import

```sh
runfoil import strace ../fixtures/acceptance/notewell-good.strace -o good.json
runfoil import strace ../fixtures/acceptance/notewell-changed.strace -o changed.json
```

```text
runfoil: imported notewell-good.strace: 32 events, 2 processes from 33 lines (3672 bytes read)
runfoil: coverage: capture complete, parse complete
runfoil: wrote evidence good.json and manifest good.json.manifest.json (capture cap-5677e84b8e513a70, sha256 …)
runfoil: imported notewell-changed.strace: 24 events, 2 processes from 25 lines (2797 bytes read)
runfoil: coverage: capture complete, parse complete
runfoil: wrote evidence changed.json and manifest changed.json.manifest.json (capture cap-2a4c8e813ee28385, sha256 …)
```

What happened:

* Every input line was classified (parsed, blank, tracer message, malformed or dropped) and
  counted; the counts are in the evidence `accounting` and satisfy the identity that
  `verify` checks ([EVIDENCE_MODEL.md#accounting](EVIDENCE_MODEL.md#accounting)).
* An unfinished `wait4` and its resumed line became one event with two source spans, which
  is why 33 lines give 32 events.
* Payloads, environment values and the secret-looking argument were redacted before the
  file was written ([PRIVACY.md](PRIVACY.md)).
* The manifest was written last, as the commit point
  ([INTEGRITY.md#4-writing-a-bundle-commit-protocol](INTEGRITY.md#4-writing-a-bundle-commit-protocol)).
  Both files have mode `0600`, and an existing file is never overwritten without `--force`.
* The input is named by its base name, as recorded in `capture.source.name`, never by the
  path you typed.
* The capture ID is `cap-` plus the first 16 hex digits of a SHA-256 over the input's
  digest, every parse limit and the redaction policy (`runfoil-capture-id/1`), so it is
  stable across machines for the same input and options, and `verify` recomputes it. The
  same input imported with other limits or another redaction policy gets another ID. The
  evidence digest also covers `capture.created_at`; set `SOURCE_DATE_EPOCH` for
  byte-identical evidence.

To see what was imported, without the trace:

```sh
runfoil inspect changed.json
```

```text
capture    cap-2a4c8e813ee28385  VERIFIED (integrity pass, structure pass)
…
source     strace_import notewell-changed.strace (input sha256 947d6f661c695f12c0f8ab5072b30176933fefd6fe36b640dd11cd15f2736595, 2797 bytes)
producer   runfoil 0.1.0; timestamps epoch; redaction runfoil-redact/1 (4 values)
coverage   capture complete, parse complete
…
processes (2)
  p1     pid 4310 gen 0 parent - (unknown)  exited 78  /usr/local/bin/notewell  events e1..e24
  p2     pid 4311 gen 0 parent p1 (direct)  exited 0  /usr/bin/logger  events e15..e20
```

`parent - (unknown)` for `p1` is deliberate: the trace starts at the program's own `execve`,
so its parent is not in the evidence.

### 3. Verify

```sh
runfoil verify changed.json
```

```text
verify       PASS (runfoil-verify/1)
evidence     changed.json sha256 … (29668 bytes, format_version 1)
manifest     changed.json.manifest.json (present)
capture      cap-2a4c8e813ee28385
integrity    pass (expected sha256 …, 29668 bytes; file name matches yes)
structure    pass (24 events, 2 processes)
completeness complete (capture complete, parse complete)
provenance   not_established (unkeyed_sha256_manifest)
```

The four results are independent: integrity (digest and length), structure (schema and
every declared relationship), completeness (copied from the document) and provenance
(always `not_established` in version 1). `--format json` writes `runfoil-verify/1`.
Exit code 0. See [INTEGRITY.md#5-what-verify-does](INTEGRITY.md#5-what-verify-does) and
[INTEGRITY.md#6-what-a-passing-verification-proves--and-what-it-does-not](INTEGRITY.md#6-what-a-passing-verification-proves--and-what-it-does-not).

### 4. Diagnose

```sh
runfoil diagnose changed.json
```

```text
Runfoil diagnosis (runfoil-diagnosis/1) capture cap-2a4c8e813ee28385
coverage   capture complete, parse complete
ruleset    2; 2 findings

#1 RF-D002@e11 [diagnosis] severity high, observation verified, root cause correlated
    Missing configuration file: /etc/notewell/notewell.conf
    observation: p1 (pid 4310, /usr/local/bin/notewell): openat of /etc/notewell/notewell.conf failed with ENOENT (e11). …
    target: /etc/notewell/notewell.conf
    outcome: failed (ENOENT)
    root cause (correlated): The missing file /etc/notewell/notewell.conf is the likely cause of the abnormal termination of p1, which exited with status 78 (e24). …
    why it matters: A required file or configuration that cannot be opened usually stops the program or makes it fall back to unintended defaults.
    evidence (3 cited): cap-2a4c8e813ee28385:e11, cap-2a4c8e813ee28385:e22, cap-2a4c8e813ee28385:e24
    symptom: p1 wrote to standard error (fd 2) 1 time after the failure and before terminating; the message text is not recorded (payloads are redacted). [cap-2a4c8e813ee28385:e22]
    symptom: p1 exited with status 78. By convention, status 78 is EX_CONFIG in sysexits.h (configuration error); this is a hint, not evidence. [cap-2a4c8e813ee28385:e24]
    …
#2 RF-D002@e12 [observation] severity info, confidence verified
    File probe failed: /home/alice/.notewell.local.conf
    …
```

How to read a finding ([DETECTION_ENGINE.md](DETECTION_ENGINE.md)):

* The ID `RF-D002@e11` is the rule ID plus the anchor event.
* **Severity** (how much it matters if true) and **confidence** (how strongly the trace
  supports the statement) are separate. The header of a diagnosis names both confidences:
  the observation (the failed open) is `verified`, because it is literally in the trace.
* The **root cause** has its own confidence. It is `correlated` here because there is exactly
  one unresolved strong failure, no unexplained failed call before the termination, and a
  standard-error write and a non-zero exit after it. A root cause is never `verified`,
  because a trace does not record causality.
* **Symptoms** (the error write and the exit 78) are grouped under the cause instead of being
  reported again as separate findings.
* Each finding also lists assumptions, alternative explanations (always including benign
  ones), missing context and next steps. The full text is in the command output and in
  the report.
* The failed probe of the optional per-user file is an `info` observation. The known-good
  run has the same failed probe and exits 0, so the probe alone is not treated as a fault.

`runfoil diagnose changed.json --format json` writes `runfoil-diagnosis/1`. For example,
with `jq`:

```sh
runfoil diagnose changed.json --format json > diagnosis.json
jq -r '.findings[] | [.rank, .id, .kind, .severity, .confidence, .outcome, .errno] | @tsv' diagnosis.json
```

```text
1	RF-D002@e11	diagnosis	high	verified	failed	ENOENT
2	RF-D002@e12	observation	info	verified	failed	ENOENT
```

Do not print free-text fields of decoded JSON straight to a terminal; they are untrusted
(see [INTEGRATIONS.md](INTEGRATIONS.md)).

### 5. Check the claim against the raw line

```sh
runfoil inspect changed.json --event e11 --source ../fixtures/acceptance/notewell-changed.strace
```

```text
runfoil: warning: --source prints raw input lines as recorded; they are not redacted
capture    cap-2a4c8e813ee28385  VERIFIED (integrity pass, structure pass)
event      e11 (cap-2a4c8e813ee28385:e11)
process    p1 (pid 4310)  task 4310
seq        11
kind       syscall  family file
name       openat
outcome    failed  errno ENOENT (No such file or directory)
args       AT_FDCWD, "/etc/notewell/notewell.conf", O_RDONLY|O_CLOEXEC
return     -1
timestamp  1733390000.202000 (epoch)
duration   18 us
quality    parse complete, confidence verified, redacted no
source     11:1198-1340
raw input  ../fixtures/acceptance/notewell-changed.strace (sha256 matches capture.source.sha256)
  line 11: 4310  1733390000.202000 openat(AT_FDCWD, "/etc/notewell/notewell.conf", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000018>
```

Every event records its source spans (`line:byte_start-byte_end`). Without `--source`,
`inspect --event` prints the event from the evidence only. With `--source`, Runfoil first
hashes the first `capture.source.bytes` bytes of the raw file (here the whole file) and
compares them with `capture.source.sha256`; a different or shorter file, or a longer one
when the import read its whole input, is refused with `error[source_mismatch]` (exit 3).
Only when the import stopped early is a longer file accepted, and the output then says that
only the recorded prefix matched
([CLI_REFERENCE.md#inspect](CLI_REFERENCE.md#inspect)). The raw line is printed as recorded,
without redaction. Runfoil never stores the raw trace itself; you keep it, and you decide who sees it.

### 6. Diff against the known-good run

```sh
runfoil diff good.json changed.json || test $? -eq 1
```

```text
diff runfoil-norm/1 (keep_temp_paths=false count_multiplicity=false)
left : cap-5677e84b8e513a70 (32 events, 17 behaviors, complete)
right: cap-2a4c8e813ee28385 (24 events, 14 behaviors, complete)
added 6, removed 9, modified 1, unchanged 7, coverage-limited 0
+ exec exec /usr/bin/logger by /usr/local/bin/notewell: completed [cap-2a4c8e813ee28385:e15]
+ network connect unix:/dev/log by /usr/local/bin/notewell>/usr/bin/logger: completed [cap-2a4c8e813ee28385:e17]
…
- exec exec /usr/bin/gzip by /usr/local/bin/notewell: completed [cap-5677e84b8e513a70:e24]
- file create_or_truncate /var/lib/notewell/daily.db by /usr/local/bin/notewell: completed [cap-5677e84b8e513a70:e15]
- file write /var/lib/notewell/daily.db by /usr/local/bin/notewell: completed [cap-5677e84b8e513a70:e16]
- network connect inet:127.0.0.1:7070 by /usr/local/bin/notewell: completed [cap-5677e84b8e513a70:e19]
…
~ file open_read /etc/notewell/notewell.conf by /usr/local/bin/notewell: completed [cap-5677e84b8e513a70:e11] -> failed ENOENT [cap-2a4c8e813ee28385:e11]
exit /usr/local/bin/notewell: exited 0 -> exited 78
exit /usr/local/bin/notewell>/usr/bin/gzip: exited 0 -> (none)
exit /usr/local/bin/notewell>/usr/bin/logger: (none) -> exited 0
```

The exit status is 1: differences were found. Exit status 1 is never used for an error, so
`|| test $? -eq 1` lets a `bash -e` script continue while any other status still stops it.

Runfoil compares **behaviors** `(kind, actor, op, target)`, not raw events. The actor is
the role of the process (its executable chain, such as
`/usr/local/bin/notewell>/usr/bin/logger`), not its PID. The configuration open is the same
behavior in both runs with another outcome, so it is one `~` (modified) entry. The rules
are in [BASELINES.md](BASELINES.md); `--format json` writes `runfoil-diff/1`.

### 7. Fingerprints and a baseline

```sh
runfoil import strace ../fixtures/acceptance/notewell-good-renumbered.strace -o renumbered.json
runfoil fingerprint good.json --compare renumbered.json
runfoil fingerprint good.json --compare changed.json || test $? -eq 1
runfoil baseline create -o known-good.json good.json renumbered.json
runfoil baseline compare known-good.json changed.json || test $? -eq 1
```

```text
left   runfoil-fp/1 9125d5e8a46ce021793423d8ec2494040fd7b3e188909f1377f65188d152b114 (17 behaviors, keep_temp_paths=false count_multiplicity=false, complete)
right  runfoil-fp/1 9125d5e8a46ce021793423d8ec2494040fd7b3e188909f1377f65188d152b114 (17 behaviors, keep_temp_paths=false count_multiplicity=false, complete)
result EQUAL
left   runfoil-fp/1 9125d5e8a46ce021793423d8ec2494040fd7b3e188909f1377f65188d152b114 (17 behaviors, keep_temp_paths=false count_multiplicity=false, complete)
right  runfoil-fp/1 152773fead505dfe42a2dcdb451020c882cf76c8da78d172aca5a2db4f6315da (14 behaviors, keep_temp_paths=false count_multiplicity=false, complete)
result DIFFERENT
runfoil: wrote baseline known-good.json (known-good): 2 sources, 17 behavior entries, content sha256 ddf8a3d6fc0d730fe2756b1802c30018a4152363a100baff006609266180bca6
runfoil: a baseline records what its sources showed; review it before relying on it
baseline known-good (content ddf8a3d6fc0d730fe2756b1802c30018a4152363a100baff006609266180bca6, 2 sources)
observed: cap-2a4c8e813ee28385 (24 events, 14 behaviors, complete)
deviations 16 (coverage-limited 0)
new_execution exec exec /usr/bin/logger by /usr/local/bin/notewell: observed completed [cap-2a4c8e813ee28385:e15]
new_destination network connect unix:/dev/log by /usr/local/bin/notewell>/usr/bin/logger: observed completed [cap-2a4c8e813ee28385:e17]
new_destination network send unix:/dev/log by /usr/local/bin/notewell>/usr/bin/logger: observed completed [cap-2a4c8e813ee28385:e18]
new_behavior process exit 78 by /usr/local/bin/notewell: observed completed [cap-2a4c8e813ee28385:e24]
…
outcome_changed file open_read /etc/notewell/notewell.conf by /usr/local/bin/notewell: baseline completed -> observed failed ENOENT [cap-2a4c8e813ee28385:e11]
missing_behavior exec exec /usr/bin/gzip by /usr/local/bin/notewell: baseline completed
…
```

* The fingerprint `runfoil-fp/1` is a SHA-256 over the sorted, normalized behavior lines.
  It does not depend on PIDs, timestamps, descriptors, ordering or the creation time, so the
  values above are the same on every machine. The renumbered run is `EQUAL` (exit 0); the
  failing run is `DIFFERENT` (exit 1).
* A baseline is created only from evidence files you name explicitly, and every one of them
  must verify. `baseline compare` exits 1 when there are deviations. There is no update
  operation; to change what is expected, create a new baseline and review it with
  `runfoil baseline inspect known-good.json`.
* A baseline records what its sources showed. It is not proof that they were good, and its
  content digest is unkeyed ([BASELINES.md#6-integrity-is-not-trust](BASELINES.md#6-integrity-is-not-trust)).

To compare later runs without keeping the known-good evidence, save its fingerprint:

```sh
runfoil fingerprint good.json --format json > good.fp.json
runfoil fingerprint renumbered.json --compare good.fp.json
```

```text
…
result EQUAL
```

### 8. Report

```sh
runfoil report changed.json --baseline known-good.json -o report.md
```

`report.md` has these sections in this order: Scope, Environment, Verification status,
Parser coverage, Process summary, Ranked diagnoses and observations, Alternatives and
missing context, Baseline comparison, Graph summary, Fingerprint, Limitations, Recommended
checks. Section titles and order are stable within a major version; the prose is not
([OUTPUTS.md#3-markdown-report](OUTPUTS.md#3-markdown-report)). All untrusted text in it is
escaped, so a hostile path cannot inject Markdown structure.

Other formats of the same report:

```sh
runfoil report changed.json --format html -o report.html   # static, no scripts, no remote assets
runfoil report changed.json --format text                   # terminal view
runfoil report changed.json --format json -o report.json    # runfoil-report/1
```

### 9. Tampering

```sh
mkdir tampered
cp changed.json changed.json.manifest.json tampered/
printf ' ' >> tampered/changed.json
runfoil verify tampered/changed.json || test $? -eq 3
runfoil diagnose tampered/changed.json || test $? -eq 3
```

```text
verify       FAIL (runfoil-verify/1)
…
integrity    fail (expected sha256 …, 29668 bytes; file name matches yes)
structure    pass (24 events, 2 processes)
…
errors       2
  error[length_mismatch]: evidence is 29669 bytes but the manifest records 29668 bytes (at manifest:/evidence/bytes)
  error[hash_mismatch]: SHA-256 of the evidence bytes differs from the manifest digest (at manifest:/evidence/sha256)
…
runfoil: verification failed: tampered/changed.json
runfoil: error[length_mismatch]: evidence tampered/changed.json failed verification; refusing to analyze it: length_mismatch: evidence is 29669 bytes but the manifest records 29668 bytes (at manifest:/evidence/bytes)
runfoil:   error[hash_mismatch]: SHA-256 of the evidence bytes differs from the manifest digest (at manifest:/evidence/sha256)
```

Both commands exit 3. The copy keeps its original file name because the manifest records
the evidence base name and `verify` compares it. Every analysis command reads the evidence
bytes once, verifies those bytes and parses the same bytes, so what is analyzed is always
what was verified.

Remember the limit of this check: someone who can replace the evidence can also write a
matching manifest. To detect that, keep the manifest's `evidence.sha256` somewhere the
evidence's holder cannot change (a ticket, a signed message, write-once storage).

### 10. Redaction

```sh
grep -c DUMMY_SECRET ../fixtures/acceptance/notewell-good.strace ../fixtures/acceptance/notewell-changed.strace
if grep -l -e DUMMY_SECRET -e 'DUMMY\\_SECRET' good.json changed.json renumbered.json known-good.json report.md; then exit 1; fi
```

```text
../fixtures/acceptance/notewell-good.strace:3
../fixtures/acceptance/notewell-changed.strace:1
```

The second command prints nothing: no file Runfoil wrote contains the marker. Its second
pattern matches `DUMMY\_SECRET`, the form the marker would take in `report.md`, because
Markdown backslash-escapes punctuation ([OUTPUTS.md#privacy](OUTPUTS.md#privacy)). In the
evidence, the argument became `--password=[REDACTED]`, and the configuration read and the
HTTP request became `[REDACTED:payload len=58]` and `[REDACTED:payload len=76]`
(`runfoil inspect good.json --event e12`). Paths are not redacted: `/home/alice/…` stays
visible unless you import with `--redact-home`. See [PRIVACY.md](PRIVACY.md) for what is and
is not redacted.

## Going further

These commands were also run on the files above (see
[engineering/QUICKSTART_RUN.md](engineering/QUICKSTART_RUN.md)):

```sh
runfoil graph changed.json --format dot -o graph.dot        # render with: dot -Tsvg graph.dot -o graph.svg
runfoil export changed.json -o changed.jsonl                 # runfoil-export/1, one JSON record per line
python3 -I ../scripts/check-export.py --forbid DUMMY_SECRET changed.jsonl
runfoil baseline inspect known-good.json
runfoil rules                                               # the rule catalog
runfoil doctor                                              # live-capture readiness of this host
```

`check-export.py` prints
`ok: 31 records (2 process, 24 event, 2 finding) for cap-2a4c8e813ee28385, verification verified`
and exits 0. Ingestion recipes for Splunk, Elasticsearch/OpenSearch, `jq` and Python are in
[INTEGRATIONS.md](INTEGRATIONS.md).

To investigate a trace of your own program, record it on Linux with
`strace -f -ttt -T -y -s 256 -o trace.txt -- ./your-program` (or use `runfoil capture`) and
start again at step 2. A trace of a real program can contain personal data and secrets in
shapes the redactor does not recognize; read [PRIVACY.md](PRIVACY.md) first.

## Run the README quickstart verbatim

The README contains exactly one quickstart region, between two HTML comment markers. Only
the fenced code blocks tagged `sh` inside it are executed, in order, concatenated, with
`bash -eu`, from the root of an extracted archive. The `text` blocks are expected output.
The archive smoke test (`scripts/smoke-archive.sh`) does this; to do it yourself:

```sh
awk '/^<!-- quickstart:begin -->$/ {r=1; next} /^<!-- quickstart:end -->$/ {r=0; next}
     r && !b && /^```sh$/ {b=1; next} r && b && /^```$/ {b=0; next} r && b' \
    README.md > /tmp/runfoil-quickstart.sh
bash -eu /tmp/runfoil-quickstart.sh
echo "quickstart exit status: $?"
```

Run it from the archive root (or from a checkout root with `runfoil` on `PATH`). The
recorded run for this candidate, with every command's exit status, is in
[engineering/QUICKSTART_RUN.md](engineering/QUICKSTART_RUN.md). When you change the README
quickstart, run it this way again and update that record (see
[CONTRIBUTING.md](../CONTRIBUTING.md)).

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `mkdir` reports that `investigation` exists | A previous run left `investigation/`. Remove it. |
| `runfoil: command not found` | The binary is not on `PATH`. From an archive, run from its root; from a checkout, add your build directory to `PATH`. |
| `error[output_exists]` (exit 2) | An output file already exists. Runfoil never overwrites without `--force`. |
| `error[missing_manifest]` (exit 3) | The evidence was copied or renamed without its `.manifest.json`. Copy both, keeping the names. |
| `error[source_mismatch]` (exit 3) | `inspect --source` was given another file than the one imported. |

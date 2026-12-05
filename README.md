<h1 align="center">
  <img src="docs/assets/banner.svg" alt="Runfoil: evidence-first Linux runtime diagnostics. strace in, redacted and verified evidence out; every finding cites the events and raw lines behind it." width="100%">
</h1>

<p align="center">
  <a href="https://github.com/Arshiaghaffari/runfoil/actions/workflows/ci.yml?query=branch%3Amain"><img alt="CI" src="https://github.com/Arshiaghaffari/runfoil/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/Arshiaghaffari/runfoil/releases/tag/v0.1.0"><img alt="Release 0.1.0" src="https://img.shields.io/badge/release-0.1.0-f5b942"></a>
  <a href="#license"><img alt="License: MIT OR Apache-2.0" src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-5eda9a"></a>
  <a href="#platforms-and-versions"><img alt="Minimum supported Rust version 1.88" src="https://img.shields.io/badge/MSRV-1.88-6cc6ff?logo=rust&logoColor=white"></a>
  <a href="#platforms-and-versions"><img alt="Platforms: Linux x86_64, macOS arm64" src="https://img.shields.io/badge/platforms-Linux%20x86__64%20%C2%B7%20macOS%20arm64-94a3b8"></a>
</p>

<p align="center">
  <a href="#install"><b>Install</b></a> ·
  <a href="#five-minute-offline-investigation"><b>Five-minute investigation</b></a> ·
  <a href="docs/CLI_REFERENCE.md"><b>CLI reference</b></a> ·
  <a href="#architecture"><b>Architecture</b></a> ·
  <a href="#limitations"><b>Limitations</b></a>
</p>

Runfoil is an evidence-first Linux runtime diagnostics and defensive investigation
command-line tool. It turns `strace` output, either an existing trace file or a live capture
on Linux, into versioned, redacted evidence with a detached SHA-256 manifest. It verifies that
evidence before every analysis and derives findings, diagnoses, process and resource graphs,
semantic diffs, behavioral fingerprints, explicit baselines, reports and a JSONL export.
Every statement it makes cites the events, and through them the raw input lines, that
support it.

<p align="center">
  <img src="docs/assets/demo.svg" alt="Animated terminal session: runfoil imports a synthetic strace file, verifies the evidence, diagnoses a missing configuration file citing events e11, e22 and e24, and diffs the failing run against a known-good run." width="100%">
</p>
<p align="center"><sub>Output recorded from a real run on the bundled synthetic fixtures; colored and shortened (<code>…</code>) for display. The full session is the <a href="#five-minute-offline-investigation">five-minute offline investigation</a>.</sub></p>

* **Status:** 0.1.0, released on 2026-12-05 ([GitHub release `v0.1.0`](https://github.com/Arshiaghaffari/runfoil/releases/tag/v0.1.0),
  with archives for Linux x86_64 and macOS arm64).
* **For:** Linux administrators, incident responders, detection engineers and security
  researchers who work from `strace` output and need conclusions they can check.
* **License:** MIT OR Apache-2.0, at your option. See [License](#license).
* **Evidence for this README's claims:** [verification results](#verification-results),
  [research methodology](#research-methodology) and the
  [supporting evidence](https://github.com/Arshiaghaffari/runfoil/blob/main/SUPPORTING_EVIDENCE.md).

Contents: [What it does](#what-runfoil-does-and-does-not-do) · [Use cases](#use-cases) ·
[Architecture](#architecture) ·
[Platforms and versions](#platforms-and-versions) · [Install](#install) ·
[Five-minute offline investigation](#five-minute-offline-investigation) ·
[Live capture on Linux](#live-capture-on-linux) ·
[Exit codes](#exit-codes) · [Formats and migration](#formats-and-migration) ·
[Reproduction](#reproduction) · [Verification results](#verification-results) ·
[Research methodology](#research-methodology) ·
[AI-assisted engineering](#ai-assisted-engineering) · [Limitations](#limitations) ·
[Documentation](#documentation) · [Contributing](#contributing) ·
[Security and privacy](#security-and-privacy) · [License](#license)

## What Runfoil does and does not do

Runfoil does:

* import `strace` text output (ideally `strace -f -ttt -T -y`) into evidence
  (`runfoil-evidence/1`) and account for every input line: parsed, blank, tracer message,
  malformed or dropped;
* redact I/O payloads, environment values and secret-looking arguments **before** anything
  is written, so the manifest digest covers only redacted bytes;
* verify evidence against its manifest before any analysis, and refuse altered or invalid
  evidence (exit code 3);
* report failures (missing files and configuration, permission errors, missing shared
  libraries, failed connections, resource exhaustion, abnormal exits, children that failed
  to start) and security-relevant behavior, with severity and confidence kept separate;
* compare runs by normalized behavior, so that different PIDs, descriptors, timestamps and
  temporary names are not reported as changes;
* write reports for people (terminal text, Markdown, static HTML) and for programs (JSON,
  JSONL with published schemas).

Runfoil does not:

* prove causality. A system call trace records what the kernel returned, not why a program
  failed. Root-cause statements are at most `correlated`, never `verified`;
* establish who produced a piece of evidence. The manifest digest is unkeyed; a passing
  verification proves consistency with the supplied manifest only;
* block, prevent or contain anything. It is not a sandbox, an endpoint agent or a malware
  detector, and a baseline deviation is not by itself evidence of compromise;
* run a daemon, open network connections or send telemetry. Every command works offline.

## Use cases

Use Runfoil only on hosts you are authorized to use and on programs you are allowed to
trace.

| Who | Task | Commands |
| --- | --- | --- |
| Linux administrator | Find out why a service fails to start: a missing configuration file, a permission denial, a missing shared library, a refused connection, resource exhaustion or a child that never started, each with the trace line behind it. | `capture` or `import strace`, then `diagnose`, `inspect --source` |
| Incident responder | Turn a trace collected during an investigation into redacted evidence with a manifest, refuse it if it was altered later, and write a report whose every statement cites events. | `import strace`, `verify`, `report`, `export` |
| Detection engineer | Record the behavior of a known-good run and review what a new version or a suspicious run does differently: new executions, new network destinations, changed outcomes, missing behavior. Feed the JSONL export into a SIEM ([docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)). | `baseline create`, `baseline compare`, `diff`, `fingerprint`, `export` |
| Security researcher | Inspect a program in a lab for security-relevant behavior: execution from temporary directories, access to credential files, configuration changes, credential changes, writable and executable memory, each with rule ID, severity and confidence. | `diagnose`, `graph`, `rules` |

Runfoil explains a trace; it does not decide whether a host is compromised.

## Architecture

<p align="center">
  <img src="docs/assets/architecture.svg" alt="Runfoil architecture: capture and import feed the strace parser, redaction, evidence.json and its manifest; load_for_analysis verifies the evidence; runtime reconstruction feeds graph, rules and diagnosis, and normalization with diff, fingerprint and baseline; all of them feed the reports and the JSONL export." width="100%">
</p>

<details>
<summary>The same diagram as text</summary>

```text
capture ─┐
         ├─► strace parser ─► redaction ─► evidence.json ─► manifest (commit point)
import ──┘                                     │
                                               ▼
                       load_for_analysis (read once, verify the same bytes, parse)
                                               │
                                               ▼
                                    runtime reconstruction (Ops)
                     ┌──────────────┬──────────┴───────┬───────────────────┐
                     ▼              ▼                  ▼                   ▼
                   graph     rules/diagnosis   normalization ─► diff / fingerprint / baseline
                     └──────────────┴──────────┬───────┴───────────────────┘
                                               ▼
                         reports (text, Markdown, HTML, JSON) and JSONL export
```

</details>

Runfoil is one binary built from library crates: `runfoil-strace` (parsing, accounting,
redaction), `runfoil-evidence` (manifest, commit protocol, verification), `runfoil-runtime`
(descriptor, directory and process state), `runfoil-analysis` (graph, 15 rules,
diagnosis), `runfoil-compare` (normalization, diff, fingerprints, baselines),
`runfoil-report` (reports and export) and `runfoil-capture` (live capture through an
`strace` subprocess). Observations are stored once; everything else is derived on demand
and cites event IDs. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md) and the design decisions in
[docs/adr/](docs/adr/).

## Platforms and versions

| Platform | Status in 0.1.0 |
| --- | --- |
| Linux x86_64 | **Primary target.** Built and tested by the CI workflow (`.github/workflows/ci.yml`) on GitHub-hosted `ubuntu-24.04` x86_64 runners (Ubuntu 24.04.5 LTS, kernel 7.0.0-1018-aws): `x86_64-unknown-linux-gnu` and static `x86_64-unknown-linux-musl` builds, 1145 tests passed, and both licensed archives passed the archive smoke test, including offline acceptance and this README's quickstart with the extracted binary (run 47531918371, 2026-12-05; [record](docs/engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)). Other distributions and kernels are not tested. |
| Linux live capture (`runfoil capture`) | Implemented. The live gate `scripts/live-gate.sh` passed 27 of 27 checks against strace 6.8 on the same runners (Yama `ptrace_scope` 1), with a binary built in CI and with the `bin/runfoil` of each Linux archive. Containers and seccomp, AppArmor or SELinux restrictions are not tested. The test suite also exercises capture with fake tracers (small POSIX `sh` scripts). |
| macOS arm64 | Built and executed locally: test suite, offline import, verification and analysis. `runfoil doctor` reports live capture as `UNAVAILABLE`, and `runfoil capture` exits 5 with `error[tracer_not_found]`. |
| Anything else (Linux aarch64, other Unix systems, Windows) | Not built and not tested. |

| Component | Version |
| --- | --- |
| Runfoil | 0.1.0 |
| Rust toolchain used for the release builds | 1.99.1, pinned in `rust-toolchain.toml` |
| Minimum supported Rust version | 1.88, declared in `Cargo.toml`; the CI `msrv` job passed the test suite with Rust 1.88.0 on a GitHub-hosted `ubuntu-24.04` runner (1145 tests) |
| Rust edition | 2024 |
| Trace syntax | `strace` text output with `-f -ttt -T -y` (other timestamp options and unprefixed traces are accepted). The packaged fixtures are written in strace 6.x output syntax. Live capture has been tested only with strace 6.8 (Ubuntu 24.04). |
| Formats | Listed by `runfoil version` and in [CHANGELOG.md](CHANGELOG.md) |

## Install

**From the release.** Pick the archive for your platform: `x86_64-unknown-linux-musl`
(static, any x86_64 Linux), `x86_64-unknown-linux-gnu` or `aarch64-apple-darwin`.

```sh
T=x86_64-unknown-linux-musl
U=https://github.com/Arshiaghaffari/runfoil/releases/download/v0.1.0
curl -fL -O "$U/runfoil-0.1.0-$T.tar.gz" -O "$U/runfoil-0.1.0-$T.tar.gz.sha256"
shasum -a 256 -c "runfoil-0.1.0-$T.tar.gz.sha256"   # or: sha256sum -c
tar -xzf "runfoil-0.1.0-$T.tar.gz"
"runfoil-0.1.0-$T/bin/runfoil" version
```

Each archive holds `bin/runfoil`, `bin/runfoil-acceptance`, the documentation, schemas,
fixtures, both license files and `THIRD_PARTY_LICENSES.txt`. The release also has a
`receipt-<target>.json` per archive (every member with its SHA-256 and mode),
`SHA256SUMS` and CycloneDX SBOMs.

**From source,** with the pinned Rust toolchain:

```sh
cargo build --release --locked -p runfoil
./target/release/runfoil version
```

The result is a single binary with no runtime files, configuration or state. Prerequisites,
the archive layout, shell completions and the requirements for live capture are in
[docs/INSTALLATION.md](docs/INSTALLATION.md).

## Five-minute offline investigation

The candidate archive ships three small **synthetic** traces of a program called `notewell`.
They are hand-written in strace output syntax; none of them comes from a real host.

| File | What it is |
| --- | --- |
| `fixtures/acceptance/notewell-good.strace` | A known-good run: reads its configuration, writes a note, notifies a loopback service, runs `gzip`, exits 0. |
| `fixtures/acceptance/notewell-good-renumbered.strace` | The same run with different PIDs, timestamps, descriptors and pointers. |
| `fixtures/acceptance/notewell-changed.strace` | A failing run: it exits with status 78. |

You will find out why the failing run failed, check that claim against the raw trace line,
compare the run with the known-good behavior, write a report, and see what happens when
evidence is altered. Nothing runs under a tracer, so this works on any platform where
Runfoil builds.

Run the commands from the root of an extracted candidate archive (the directory that holds
`bin/`, `fixtures/` and `README.md`). From a source checkout, put the built binary on your
`PATH` first, for example `export PATH="$PWD/target/release:$PATH"`, and run them from the
checkout root. The commands read only `fixtures/acceptance/` and write only into a new
directory `investigation/`; remove it to run them again. The expected output shown below was
recorded from an actual run, see
[docs/engineering/QUICKSTART_RUN.md](docs/engineering/QUICKSTART_RUN.md). A longer walkthrough
is in [docs/QUICKSTART.md](docs/QUICKSTART.md).

<!-- quickstart:begin -->

### 1. Set up a working directory

```sh
export PATH="$PWD/bin:$PATH"
runfoil --version
mkdir investigation && cd investigation
```

```text
runfoil 0.1.0
```

### 2. Import the known-good run and the failing run

```sh
runfoil import strace ../fixtures/acceptance/notewell-good.strace -o good.json
runfoil import strace ../fixtures/acceptance/notewell-changed.strace -o changed.json
```

Each import writes an evidence file and its manifest (`good.json.manifest.json`), both with
mode `0600`. Standard output stays empty; the summary goes to standard error:

```text
runfoil: imported notewell-good.strace: 32 events, 2 processes from 33 lines (3672 bytes read)
runfoil: coverage: capture complete, parse complete
runfoil: imported notewell-changed.strace: 24 events, 2 processes from 25 lines (2797 bytes read)
```

The capture IDs `cap-5677e84b8e513a70` and `cap-2a4c8e813ee28385` are derived from the input
bytes, the parse limits and the redaction policy (`runfoil-capture-id/1`), so they are the
same on every machine for the same options. The evidence digest also covers the creation
time, so it differs between runs unless `SOURCE_DATE_EPOCH` is set.

### 3. Verify the evidence

```sh
runfoil verify changed.json
```

```text
verify       PASS (runfoil-verify/1)
...
structure    pass (24 events, 2 processes)
completeness complete (capture complete, parse complete)
provenance   not_established (unkeyed_sha256_manifest)
```

Integrity, structure, completeness and provenance are reported separately. Provenance is
always `not_established`: an unkeyed digest shows that the file matches the manifest, not who
wrote either of them.

### 4. Diagnose the failing run

```sh
runfoil diagnose changed.json
```

```text
#1 RF-D002@e11 [diagnosis] severity high, observation verified, root cause correlated
    Missing configuration file: /etc/notewell/notewell.conf
...
    outcome: failed (ENOENT)
    root cause (correlated): The missing file /etc/notewell/notewell.conf is the likely cause of the abnormal termination of p1, which exited with status 78 (e24). It is the only unresolved failure of its kind before the termination, no later successful alternative was observed, no failed call that no rule explains, exec of another program or abnormal termination of a child came between it and the termination, and the process wrote to standard error after it. The trace does not record causality, so the link is correlated, not verified.
...
#2 RF-D002@e12 [observation] severity info, confidence verified
    File probe failed: /home/alice/.notewell.local.conf
```

The failed `openat` is a **verified** observation (it is literally in the trace). The link
to the exit status is only **correlated**. The failed probe of an optional per-user file is
reported at severity `info`; the known-good run has the same failed probe and still exits 0.

### 5. Check the claim against the raw trace line

```sh
runfoil inspect changed.json --event e11 --source ../fixtures/acceptance/notewell-changed.strace
```

```text
runfoil: warning: --source prints raw input lines as recorded; they are not redacted
...
outcome    failed  errno ENOENT (No such file or directory)
...
source     11:1198-1340
raw input  ../fixtures/acceptance/notewell-changed.strace (sha256 matches capture.source.sha256)
  line 11: 4310  1733390000.202000 openat(AT_FDCWD, "/etc/notewell/notewell.conf", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000018>
```

Runfoil prints a raw line only after the file's SHA-256 matches the digest recorded at
import, so a line is never shown from the wrong file. Raw lines are not redacted, which is
why the warning appears.

### 6. Compare with the known-good run

```sh
runfoil diff good.json changed.json || test $? -eq 1
```

Exit status 1 means "differences found"; it is not an error. `|| test $? -eq 1` lets a
`bash -e` script continue.

```text
added 6, removed 9, modified 1, unchanged 7, coverage-limited 0
+ exec exec /usr/bin/logger by /usr/local/bin/notewell: completed [cap-2a4c8e813ee28385:e15]
...
~ file open_read /etc/notewell/notewell.conf by /usr/local/bin/notewell: completed [cap-5677e84b8e513a70:e11] -> failed ENOENT [cap-2a4c8e813ee28385:e11]
exit /usr/local/bin/notewell: exited 0 -> exited 78
```

The same configuration open is one behavior whose outcome changed (`~`), not an unrelated
removal and addition. Every entry cites qualified event references for both runs.

### 7. Tell noise from change: fingerprints and a baseline

```sh
runfoil import strace ../fixtures/acceptance/notewell-good-renumbered.strace -o renumbered.json
runfoil fingerprint good.json --compare renumbered.json
runfoil fingerprint good.json --compare changed.json || test $? -eq 1
runfoil baseline create -o known-good.json good.json renumbered.json
runfoil baseline compare known-good.json changed.json || test $? -eq 1
```

```text
result EQUAL
...
result DIFFERENT
...
runfoil: a baseline records what its sources showed; review it before relying on it
...
deviations 16 (coverage-limited 0)
new_execution exec exec /usr/bin/logger by /usr/local/bin/notewell: observed completed [cap-2a4c8e813ee28385:e15]
new_destination network connect unix:/dev/log by /usr/local/bin/notewell>/usr/bin/logger: observed completed [cap-2a4c8e813ee28385:e17]
...
outcome_changed file open_read /etc/notewell/notewell.conf by /usr/local/bin/notewell: baseline completed -> observed failed ENOENT [cap-2a4c8e813ee28385:e11]
missing_behavior exec exec /usr/bin/gzip by /usr/local/bin/notewell: baseline completed
```

The renumbered run has the same fingerprint (exit 0) even though every PID, timestamp and
descriptor differs. The failing run has a different fingerprint (exit 1) and 16 deviations
from the baseline (exit 1), in the categories `new_execution`, `new_destination`,
`new_behavior`, `outcome_changed` and `missing_behavior`. A deviation is a difference from
the baseline you chose, not by itself evidence of a fault or of compromise.

### 8. Write the investigation report

```sh
runfoil report changed.json --baseline known-good.json -o report.md
```

```text
runfoil: wrote report.md
```

`report.md` contains, in order: scope, environment, verification status, parser coverage,
process summary, ranked diagnoses and observations, alternatives and missing context, the
baseline comparison, graph summary, fingerprint, limitations and recommended checks.
`--format html`, `--format text` and `--format json` (`runfoil-report/1`) are also available.

### 9. Alter the evidence and watch it being refused

```sh
mkdir tampered
cp changed.json changed.json.manifest.json tampered/
printf ' ' >> tampered/changed.json
runfoil verify tampered/changed.json || test $? -eq 3
runfoil diagnose tampered/changed.json || test $? -eq 3
```

```text
verify       FAIL (runfoil-verify/1)
...
runfoil: error[length_mismatch]: evidence is 29669 bytes but the manifest records 29668 bytes (at manifest:/evidence/bytes)
runfoil: error[hash_mismatch]: SHA-256 of the evidence bytes differs from the manifest digest (at manifest:/evidence/sha256)
...
runfoil: error[length_mismatch]: evidence tampered/changed.json failed verification; refusing to analyze it: length_mismatch: evidence is 29669 bytes but the manifest records 29668 bytes (at manifest:/evidence/bytes)
```

One appended byte is enough: `verify` exits 3, and `diagnose` refuses to analyze the file
(exit 3). `--allow-unverified` never overrides a mismatch; it only permits evidence that has
no manifest at all.

### 10. Confirm that the planted credential was redacted

The fixtures contain a dummy credential marker (in an argument, a configuration file read
and an HTTP header). The first command counts the lines that contain it in the raw traces.
The second lists any file Runfoil wrote that contains it; it lists none. Markdown
backslash-escapes punctuation, so the second pattern finds an escaped copy
([docs/OUTPUTS.md](docs/OUTPUTS.md#privacy), Privacy).

```sh
grep -c DUMMY_SECRET ../fixtures/acceptance/notewell-good.strace ../fixtures/acceptance/notewell-changed.strace
if grep -l -e DUMMY_SECRET -e 'DUMMY\\_SECRET' good.json changed.json renumbered.json known-good.json report.md; then exit 1; fi
```

```text
../fixtures/acceptance/notewell-good.strace:3
../fixtures/acceptance/notewell-changed.strace:1
```

<!-- quickstart:end -->

What you have now in `investigation/`: three evidence bundles (evidence plus manifest), a
baseline `known-good.json`, the report `report.md`, and the altered copy in `tampered/`. Next
steps: [docs/QUICKSTART.md](docs/QUICKSTART.md) shows the JSON outputs, the HTML report, the
graph and the JSONL export for the same files.

## Live capture on Linux

> **Executed on Linux in CI; run `scripts/live-gate.sh` on your own host before relying on
> it there.** On 2026-12-05 the live gate passed 27 of 27 checks against strace 6.8 on
> GitHub-hosted `ubuntu-24.04` x86_64 runners, with a binary built in CI and with the
> `bin/runfoil` of each Linux archive ([record](docs/engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).
> Other distributions, kernels and confinement (containers, seccomp, AppArmor, SELinux) were
> not tested. The commands below use the documented interface (`runfoil capture --help`,
> [docs/CAPTURE.md](docs/CAPTURE.md)). The comments give the documented behavior, which the
> live gate checks for the same cases; no output is reproduced here.

Requirements: Linux, `strace` in an absolute `PATH` entry (or `--strace PATH`), and a host
policy that lets an unprivileged user trace a program the tracer starts itself (for example
Yama `ptrace_scope` 0 or 1). Runfoil runs as the invoking user, needs no root, and never
changes `ptrace_scope`, seccomp, SELinux, AppArmor or container settings. Run it only on
hosts you are authorized to use, and only on programs you are allowed to trace.

```sh
# Readiness: tracer, --kill-on-exit support, Yama ptrace_scope, seccomp. Always exits 0.
runfoil doctor

# Capture: documented exit 0, completion child_exited, child_exit {kind: exited, code: 0}.
runfoil capture -o true.json -- /usr/bin/true

# Non-zero exit of the traced program: Runfoil still exits 0; the program's status 7 is in
# capture.live.child_exit and in the summary line on standard error.
runfoil capture -o exit7.json -- sh -c 'exit 7'

# Timeout: documented exit 4, completion timeout, partial evidence written and committed.
runfoil capture -o timeout.json --timeout 2 -- sh -c 'sleep 60 & sleep 60' || test $? -eq 4

# Verification, diagnosis, comparison and report work exactly as for imported evidence.
runfoil verify true.json
runfoil verify timeout.json
runfoil diagnose exit7.json
runfoil diff true.json exit7.json || test $? -eq 1
runfoil inspect exit7.json --format json
runfoil report timeout.json -o timeout-report.md

# The separate live gate runs doctor, the three captures above, a capture interrupted with
# SIGQUIT (handled like Ctrl-C) and one whose Runfoil process is killed with SIGKILL (the
# tracer must die with it; the next capture removes the stale spool), and checks after
# every case that the private TMPDIR holds no spool directory.
scripts/live-gate.sh "$(command -v runfoil)"
```

Programs that read from the terminal stop under capture (the capture's process group is not
the terminal's foreground group); redirect their standard input, for example `< /dev/null`.
Completion reasons, error classes (`tracer_not_found`, `tracer_unusable`, `ptrace_denied`,
`launch_failed`), cleanup scope and the private spool are described in
[docs/CAPTURE.md](docs/CAPTURE.md).

## Exit codes

Every command uses one table ([docs/CLI_REFERENCE.md#exit-codes](docs/CLI_REFERENCE.md#exit-codes)
has the per-command matrix and the error classes):

| Code | Meaning |
| --- | --- |
| 0 | Success; no differences; verification passed |
| 1 | Differences or baseline deviations found (`diff`, `baseline compare`, `fingerprint --compare`) |
| 2 | Usage or operational error (bad arguments, unreadable input, refused overwrite) |
| 3 | Verification failed, or analysis refused unverified or invalid evidence |
| 4 | Capture stopped early (timeout, output limit, interrupt) or the tracer failed; partial evidence written |
| 5 | Tracer unavailable, ptrace denied, or launch failed; no evidence written |

The traced program's own exit status is never Runfoil's exit code. Standard output carries
only the result; every message goes to standard error with the prefix `runfoil: ` and, for
errors, a stable class such as `error[hash_mismatch]`.

## Formats and migration

`runfoil version` prints every format, profile and algorithm version the binary reads and
writes. The persisted and machine-readable formats are:

| Format | Purpose | Schema |
| --- | --- | --- |
| `runfoil-evidence/1` | Evidence document | `schemas/evidence.v1.schema.json` |
| `runfoil-manifest/1` | Detached manifest (SHA-256 over the exact file bytes) | `schemas/manifest.v1.schema.json` |
| `runfoil-verify/1` | Verification report | `schemas/verify.v1.schema.json` |
| `runfoil-diagnosis/1`, `runfoil-rules/1` | Findings and the rule catalog | `schemas/diagnosis.v1.schema.json`, `schemas/rules.v1.schema.json` |
| `runfoil-graph/1` | Process and resource graph | `schemas/graph.v1.schema.json` |
| `runfoil-diff/1` | Semantic diff | `schemas/diff.v1.schema.json` |
| `runfoil-fingerprint/1` (algorithm `runfoil-fp/1`) | Behavioral fingerprint | `schemas/fingerprint.v1.schema.json` |
| `runfoil-baseline/1` | Baseline | `schemas/baseline.v1.schema.json` |
| `runfoil-report/1` | Report JSON | `schemas/report.v1.schema.json` |
| `runfoil-export/1` | JSONL export | `schemas/export.v1.schema.json` |
| `runfoil-inspect/1` | Inspection JSON | documented in [docs/OUTPUTS.md](docs/OUTPUTS.md) |

Profiles: normalization `runfoil-norm/1` and redaction `runfoil-redact/1`. The CLI also
defines `runfoil-doctor/1`, `runfoil-version/1`, `runfoil-fingerprint-comparison/1`,
`runfoil-baseline-comparison/1` and `runfoil-baseline-inspection/1`
([docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md)).

**Migration.** 0.1.0 is the first release. No earlier Runfoil format exists, so there is
nothing to migrate. Readers accept exactly version 1 and reject any other format name or
version with a typed error (for example `unsupported_evidence_version`), never by silently
reinterpreting it. A future change to a persisted format gets a new version, a schema, a
migration note in [CHANGELOG.md](CHANGELOG.md) and tests for both versions
([CONTRIBUTING.md](CONTRIBUTING.md)). Baselines and fingerprints made with a different
normalization profile or options are refused for comparison; re-create them from the
retained evidence files.

## Reproduction

* **Build and test** with the pinned toolchain (the same commands CI runs):
  [CONTRIBUTING.md#development-checks](CONTRIBUTING.md#development-checks). The recorded
  results are in [docs/engineering/VERIFICATION.md](docs/engineering/VERIFICATION.md).
* **Quickstart, verbatim:** [docs/QUICKSTART.md#run-the-readme-quickstart-verbatim](docs/QUICKSTART.md#run-the-readme-quickstart-verbatim)
  extracts the `sh` blocks of the section above and runs them with `bash -eu`. The recorded
  run is [docs/engineering/QUICKSTART_RUN.md](docs/engineering/QUICKSTART_RUN.md).
* **Byte-identical outputs:** set `SOURCE_DATE_EPOCH` (for example
  `SOURCE_DATE_EPOCH=1733300000`). The same input, options and value give the same evidence,
  manifest and baseline bytes; analysis outputs never depend on the clock.
* **Acceptance:** `runfoil-acceptance --cli PATH --fixtures fixtures/acceptance --schemas schemas`
  drives a given `runfoil` binary through the offline acceptance checks (exit 0 all passed,
  1 a check failed, 2 usage or environment error). See [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md).
* **Lab and benchmarks:** `research/run-lab.sh --cli PATH [--out DIR]` runs the 15 synthetic
  lab scenarios in `research/lab/scenarios/`; `research/bench/run-bench.sh --cli PATH
  [--out DIR] [--quick]` runs the benchmarks. Both need only `bash` and `python3` (standard
  library).
* **Live capture:** `scripts/live-gate.sh /path/to/runfoil` on an authorized Linux host.

## Verification results

Recorded results, not estimates. Each row cites its record; the commands are in
[docs/engineering/VERIFICATION.md](docs/engineering/VERIFICATION.md), which also lists every
gate that was not run.

| Gate | Result | Where |
| --- | --- | --- |
| Tests (Rust 1.99.1 and MSRV 1.88.0) | 1145 passed, 0 failed, 0 ignored, each | Linux x86_64, CI [run 47531918371](https://github.com/Arshiaghaffari/runfoil/actions/runs/47531918371) |
| Line coverage | 95.51 % (regions 95.12 %, functions 93.77 %) | same run |
| Release archives (`gnu`, static `musl`) | archive smoke test 10 of 10 steps each, including 61 of 61 acceptance checks and this README's quickstart | same run |
| Live capture gate | 27 of 27 checks with each archive's `bin/runfoil` (strace 6.8, `ptrace_scope` 1) | same run |
| Lab | 15 of 15 synthetic scenarios pass | same run, and macOS arm64 |
| `cargo audit`, `cargo deny`, SBOM | no warning; advisories, bans, licenses, sources ok; CycloneDX valid | same run |
| Secret scan | 0 findings in tracked files and in every commit of the history | CI `source-scan`, [SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md#6-secret-and-history-scan) |
| Fuzzing (AddressSanitizer) | 6 targets: 14,904,806 executions at 300 s each on Linux CI, 8,495,389 at 120 s each on macOS; 0 crashes, 0 timeouts | CI [run 47552079047](https://github.com/Arshiaghaffari/runfoil/actions/runs/47552079047), [VERIFICATION.md](docs/engineering/VERIFICATION.md) rows 25 and 82 |
| Security review | 155 findings; no critical, high or medium finding open | [SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md#2-summary) |
| macOS arm64 | 1143 tests, acceptance 61 of 61, binaries byte-identical across build directories | local, [VERIFICATION.md](docs/engineering/VERIFICATION.md) rows 63 to 67 |

Release verdict: **LOCAL CANDIDATE VERIFIED**, the project's own verdict as defined in
VERIFICATION.md, not an independent audit. The release notes of `v0.1.0` name
the CI run that built and tested the published Linux archives.

## Research methodology

The [technical evaluation report](https://github.com/Arshiaghaffari/runfoil/blob/main/research/REPORT.md) states the research
questions, the method and every result with its provenance. The lab runs 15 synthetic
scenarios with predeclared labels (missing configuration, permission denied, missing
dependency, failed connection, unexpected child, configuration change, altered evidence, a
planted dummy credential, a large trace, malformed input and others) against a given
binary in a minimal, network-free environment, and judges mandatory and advisory checks.
Diagnosis results are counted against the labels (true and false positives and negatives,
abstentions); integrity, privacy and robustness are pass/fail; performance is measured by a
separate benchmark harness. All results are sanitized and scanned before they are
committed.

What it does not show: accuracy on real incidents or on traces of real applications. The
labels were written by the same authors as the tool (next section), so the lab measures
agreement with project-authored labels. The
[supporting evidence](https://github.com/Arshiaghaffari/runfoil/blob/main/SUPPORTING_EVIDENCE.md) summarizes the problem,
the contributions, the experiments, the security findings and these limits in one place.

## AI-assisted engineering

Runfoil's code, tests, fixtures, lab, benchmarks and documentation were produced by AI
coding agents (Anthropic's Claude, running as Claude Code), following the maintainer's
written mission; the security review and its fixes were also done by AI agents. The
maintainer made the release decisions. No human code review is recorded. Treat the
recorded, reproducible gates, not the authorship, as the evidence for any claim, and rerun
them before relying on a result.

## Limitations

The most important ones: root causes are correlations, never proof; evidence provenance is
not established; redaction is pattern-based; live capture is Linux-only and has been tested
only on GitHub-hosted Ubuntu 24.04 x86_64 runners; the parser has been validated only on
synthetic, hand-written traces and the live gate's captures of small programs; paths are
resolved lexically, without the filesystem. The full list, with the reasons and the affected
outputs, is in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## Documentation

| Document | Contents |
| --- | --- |
| [docs/INSTALLATION.md](docs/INSTALLATION.md) | Prerequisites, building, the candidate archive, completions, live-capture requirements |
| [docs/QUICKSTART.md](docs/QUICKSTART.md) | The offline investigation in more depth, and how to run it verbatim |
| [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md) | Every command and flag (generated from `--help`), exit codes, error classes |
| [docs/CAPTURE.md](docs/CAPTURE.md) | Live capture: tracer options, supervision, completion reasons, cleanup, spool |
| [docs/EVIDENCE_MODEL.md](docs/EVIDENCE_MODEL.md) | The evidence document field by field, outcome semantics, accounting, completeness |
| [docs/INTEGRITY.md](docs/INTEGRITY.md) | Manifest, commit protocol, what `verify` checks and what it does not prove |
| [docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md) | Graph, rule catalog, confidence classes, root-cause and ranking policy |
| [docs/BASELINES.md](docs/BASELINES.md) | Normalization, diff, fingerprint and baselines |
| [docs/OUTPUTS.md](docs/OUTPUTS.md) | Reports, inspection, JSONL export and their stability |
| [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md) | Splunk, Elasticsearch/OpenSearch, jq and Python recipes |
| [docs/ACCEPTANCE.md](docs/ACCEPTANCE.md) | The offline acceptance runner |
| [docs/PRIVACY.md](docs/PRIVACY.md) | What is captured, what is redacted and when, residual risk |
| [docs/LIMITATIONS.md](docs/LIMITATIONS.md) | Known limits and gaps |
| [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md) | Assets, trust boundaries, attackers, mitigations, out of scope |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Proposals for later work (no dates, no commitments) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/adr/](docs/adr/) | Crates, evidence path and design decisions |
| [docs/engineering/](docs/engineering/) | Internal contracts and verification records for maintainers |
| [research/REPORT.md](https://github.com/Arshiaghaffari/runfoil/blob/main/research/REPORT.md) | Technical evaluation report: method, lab, accuracy, performance (in the repository, not in the archive) |
| [SUPPORTING_EVIDENCE.md](https://github.com/Arshiaghaffari/runfoil/blob/main/SUPPORTING_EVIDENCE.md) | Problem, contributions, methodology, results, security findings, limits and AI-assisted engineering in one place (in the repository) |
| [CHANGELOG.md](CHANGELOG.md) | Changes and migration notes |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development checks, the rules for changes,
and how to keep the documentation and this quickstart accurate. Use only benign, synthetic
inputs in issues, tests and fixtures. Contributions are licensed as described in
[CONTRIBUTING.md](CONTRIBUTING.md#licensing).

## Security and privacy

What Runfoil guarantees, by design and by test:

* Redaction happens before evidence is written; the manifest digest covers only redacted
  bytes, and the default outputs never contain I/O payloads or environment values.
* Every analysis command verifies the evidence first and refuses altered or invalid
  evidence (exit 3); `--allow-unverified` never overrides a mismatch.
* Output files are created with mode `0600`, written atomically, and never replace an
  existing file without `--force`.
* No daemon, no network connections, no telemetry. Live capture runs as the invoking user,
  needs no root and changes no host security setting.

What it does not guarantee: who produced a piece of evidence (the digest is unkeyed); that
redaction catches every secret (it is pattern-based); that evidence is free of sensitive
paths, endpoints and program names. Details are in the documents below.

* Reporting vulnerabilities and supported versions: [SECURITY.md](SECURITY.md). Report
  vulnerabilities privately through GitHub's private vulnerability reporting, never in a
  public issue.
* Threat model: [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md).
* Privacy and redaction: [docs/PRIVACY.md](docs/PRIVACY.md). Evidence, baselines and reports
  can still contain paths, endpoints and program names from the traced run. Treat them as
  sensitive and share them only with people who may see that information.
* Conduct: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## License

Runfoil is licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
* MIT license ([LICENSE-MIT](LICENSE-MIT)),

at your option. This applies to the code, the documentation and the fixtures alike.

Unless you explicitly state otherwise, any contribution intentionally submitted for
inclusion in Runfoil by you, as defined in the Apache-2.0 license, shall be dual licensed as
above, without any additional terms or conditions.

A candidate archive carries both license files and `THIRD_PARTY_LICENSES.txt`, the license
texts of the third-party crates, the Rust standard library and (for `*-linux-musl`) the C
runtime compiled into its binaries. Archives built before the license was added carry
`-local-unlicensed` in their name and a `NOTICE.txt`; they were for local verification only
and must not be redistributed.

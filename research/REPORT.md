# Runfoil 0.1.0: technical evaluation report

Date: 2026-12-04. Placeholders used throughout: `<repo>` is the repository root, `<cli-dir>`
the directory that held the release binaries under test, `<scratch>` a temporary directory
outside the repository, `<target-dir>` a Cargo target directory outside the repository. Paths
are relative to `<repo>` unless stated otherwise; links are relative to this file
(`research/`).

No measurement was rerun to write this report. Every number is copied from a recorded,
sanitized result file named next to it, together with the command that produced that file.
[Appendix A](#appendix-a-number-provenance) maps each group of numbers to its command, input
and result file.

## 1. Abstract

Runfoil 0.1.0 is an evidence-first Linux runtime diagnostics CLI. It imports `strace` text
traces into redacted evidence bundles with an integrity manifest, and explains failures,
differences between runs and baseline deviations with citations to the raw trace events
([ARCHITECTURE.md](../docs/ARCHITECTURE.md)). This report evaluates the release-candidate
binary (`runfoil 0.1.0`, sha256 `22466cbb…`, built from Git tree `40ad6552…`; section 6) on
one macOS arm64 host.

* **Lab.** Of 15 synthetic scenarios with predeclared expectations, 15 passed, 0 failed and
  0 were blocked; 518 of 518 mandatory checks passed and 5 of 25 advisory checks did not
  pass ([results.md](lab/results/results.md#run)).
* **Root-cause attribution.** Primary set (10 explicitly labelled runs): TP 4, FP 0, FN 0,
  TN 6, 0 abstentions, 0 blocked. Extended set (15 runs): TP 4, FP 0, FN 0, TN 10,
  1 abstention, 0 blocked
  ([results.md](lab/results/results.md#detection-metrics-diagnosis-task)). These counts
  measure agreement with labels written by the same AI agents that wrote the tool, on
  hand-written traces. They are not field accuracy. No real incident and no recorded host
  trace was evaluated.
* **Integrity, privacy, robustness.** All five altered-evidence cases were refused with
  exit 3; a planted dummy credential was found in none of the 133 files scanned; a 22-line
  malformed input imported with stable accounting
  ([results.md](lab/results/results.md#results)).
* **Offline cost.** `import strace` of an 800,000-line trace (717,309 events) took a median
  of 7.413 s over 5 runs (96.8k events/s, peak RSS 969.8 MiB)
  ([summary.md](bench/results/summary.md#results)).
* **Not evaluated in this report.** Live capture, any execution on Linux, live tracing
  overhead and cold starts. The host has no Linux, no `strace` and no root access. A later
  pass on 2026-12-05 ran the tests, the live capture gate, the lab and a quick benchmark on
  GitHub-hosted Linux x86_64 runners, for a later code tree
  ([Appendix B](#appendix-b-linux-pass-2026-12-05)). Cold starts remain unmeasured.

The software, its tests, fixtures, lab, benchmarks, documentation and this report were
produced by AI coding agents (section 4.9).

## 2. Research question

On the release-candidate binary and on predeclared synthetic `strace` inputs:

1. Does Runfoil assert a root cause only where the labels allow one, and does the asserted
   cause agree with the labelled one (category and target)?
2. Does it report labelled baseline deviations, and propagate partial coverage into
   findings and comparisons?
3. Does `verify` (and every analysis command) refuse altered evidence?
4. Do default persisted and rendered outputs exclude a planted dummy credential?
5. Do malformed and large inputs give controlled, deterministic, bounded results?
6. What do the offline commands cost in wall time and peak memory on this host?

Questions this report cannot answer: accuracy on real incidents, behavior on Linux, and the
cost of live tracing. [Appendix B](#appendix-b-linux-pass-2026-12-05) records the later Linux pass,
which gives first answers to the last two on one runner type.

## 3. Threat and observation model

### 3.1 What Runfoil observes

Runfoil sees only what `strace` printed. With the recommended `strace -f -ttt -T -y` (live
capture adds `-s 256`), that is, per system call: task ID, epoch timestamp, call name,
arguments, return value, errno, duration and the path or socket behind each descriptor, plus
signals and exits ([PRIVACY.md](../docs/PRIVACY.md#1-what-is-captured)). A trace cannot
show causality, intent or requiredness, payload content (payloads are redacted to their
length before storage), activity without system calls, untraced processes, or a causal order
across tasks ([LIMITATIONS.md](../docs/LIMITATIONS.md#2-what-a-system-call-trace-cannot-show)).

Every statement carries a confidence class: `verified` (literally recorded), `derived`
(deterministic bookkeeping over recorded events), `correlated`, `hypothesis` or `unknown`. A
root cause is never `verified` or `derived`; the diagnosis schema allows only `correlated`
or `hypothesis` ([DETECTION_ENGINE.md](../docs/DETECTION_ENGINE.md#confidence-classes)). A
process without an exit record, or that exited 0, gets no root cause
([DETECTION_ENGINE.md](../docs/DETECTION_ENGINE.md#root-cause-policy)).

In this evaluation every observation is synthetic text: hand-written traces and one
deterministic generator. No live capture ran.

### 3.2 Threat model and what this evaluation exercises

The threat model ([THREAT_MODEL.md](../docs/security/THREAT_MODEL.md)) names six assets
(A1 correctness of evidence and conclusions, A2 confidentiality of traced data, A3 the
operator's host and tools, A4 availability, A5 the host during live capture, A6 baselines),
eight trust boundaries (B1 to B8) and eight attacker capabilities (T1 to T8). It has not been
reviewed by an independent party.

| Threat (THREAT_MODEL.md) | Evaluated here by | Not evaluated |
| --- | --- | --- |
| T1 hostile trace input (A1, A4) | Lab scenarios 14 and 15; fuzzing (section 6.4) | Real `strace` output forms |
| T2 altered evidence and derived documents (A1, A6) | Lab scenario 12; acceptance runner tamper checks (gate 10, section 6.3) | Keyed provenance (out of scope: digests are unkeyed) |
| Misattribution and unsupported claims (A1) | Lab scenarios 01 to 11 | Real workloads |
| Secrets in traces (A2) | Lab scenario 13; acceptance privacy checks | Open redaction items V4-01 to V4-11 |
| T3, T8 the traced program during capture (A5) | Not evaluated | Live capture did not run for this report; the later Linux live gate captures only small benign programs ([Appendix B](#appendix-b-linux-pass-2026-12-05)) |
| T5 content aimed at output consumers (A3) | Not evaluated in the lab | Renderers were not exercised ([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#8-blind-spots)) |

Out of scope by design: keyed provenance, signed manifests, multi-host collection, a
compromised host, kernel or tracer, and side channels
([THREAT_MODEL.md](../docs/security/THREAT_MODEL.md#7-out-of-scope)).

### 3.3 Status of the internal security review

AI agents reviewed the candidate against this model in an initial review, an adversarial
re-verification and a final re-check, with four fix waves in between
([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#1-scope-and-method)). Final counts
([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#2-summary)):

| Severity | Fixed | Partially fixed | Documented residual | Refuted | Open | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| high | 8 | 0 | 0 | 0 | 0 | 8 |
| medium | 23 | 6 | 1 | 0 | 0 | 30 |
| low | 55 | 9 | 1 | 0 | 14 | 79 |
| info | 23 | 3 | 2 | 3 | 6 | 37 |
| not rated | 1 | 0 | 0 | 0 | 0 | 1 |
| **Total** | **110** | **18** | **4** | **3** | **20** | **155** |

No critical, high or medium item is open. The five wave-4 fixes were verified by their
regression tests and the final gates only, not by a separate adversarial pass
([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#361-fix-wave-4)).

## 4. Methodology

### 4.1 Lab procedure

One command runs all 15 scenarios against a given binary and writes `results.json` and
`results.md` ([lab README](lab/README.md#what-a-run-does)):

```sh
research/run-lab.sh --cli <cli-dir>/runfoil --quiet-host
```

For each scenario the runner copies the inputs into a fresh temporary directory and runs
every command with a minimal environment (`PATH=/usr/bin:/bin`, `LC_ALL=C`, private `HOME`
and `TMPDIR`, `SOURCE_DATE_EPOCH=1796342400`, no network). It first reads
`runfoil rules --format json`, so rule IDs are mapped to categories from the binary's own
catalog. The command set of each mode is listed in the [lab README](lab/README.md#modes).
`--quiet-host` records the operator's statement that no other builds, tests or fuzzing ran
during the run; the runner does not measure host load.

### 4.2 Checks, scenario status and mission assertions

Each scenario's `expected.json` is turned into checks
([lab README](lab/README.md#how-checks-are-judged)):

* A **mandatory** check that fails makes the scenario **fail**; one that cannot be evaluated
  (unknown predicate, failed import) makes it **blocked**. A `must_not` predicate the runner
  does not understand is recorded as blocked, never as passed.
* An **advisory** check is reported but never changes the status. Citing every labelled
  line, and reporting no deviation that the labels do not list (where the list is not
  declared exhaustive), are advisory.
* Each scenario is tied to one row of the mission table. Its **mission assertion** holds when
  every check in its basis passes ([lab README](lab/README.md#mission-assertions)).

Diagnoses are matched on catalog category, target, errno and outcome, observation
confidence, kind and root-cause confidence, and the anchor line. Compare-mode deviations are
matched on lab kind, normalized target and actor role, in both `diff` and
`baseline compare`. Exit codes follow the documented contract (0 ok, 1 differences,
2 usage or operational error, 3 verification failed or refused, 4 capture stopped early,
5 tracer unavailable).

### 4.3 Unit of evaluation and labels (diagnosis task)

Definitions are recorded in `results.json` under `metrics`
([lab README](lab/README.md#detection-metrics-diagnosis-task),
[results.md](lab/results/results.md#detection-metrics-diagnosis-task)):

* **Unit:** one traced run, that is, one imported input, of scenarios 01 to 11. Scenario 04
  contributes two runs; the compare scenarios 08, 10 and 11 contribute their baseline and
  observed runs. Scenarios 12 to 15 carry no root-cause label and are not units.
* **Positive:** `expected.json` labels a root cause (a `diagnoses` entry with
  `root_cause_allowed: true`).
* **Negative:** no root cause is labelled. The **primary** set uses explicit labels only
  (`diagnoses: []`). The **extended** set also counts runs without a `diagnoses` key whose
  root exit status is labelled (implicit negatives).
* **Prediction:** a finding of kind `diagnosis` (non-null `root_cause`) in
  `runfoil diagnose --format json`.

| Outcome | Meaning |
| --- | --- |
| TP | Positive run; a predicted root cause matches a labelled one on catalog category and target. |
| FN | Positive run; no predicted root cause matches. A wrong root cause is also counted under misattributions. |
| FP | Negative run with a predicted root cause. |
| TN | Negative run, no root cause, complete coverage. |
| abstain | No root cause, and the tool flagged the evidence as incomplete (an incomplete-evidence finding or non-complete diagnosis coverage). |
| blocked | The run could not be evaluated (import or analysis failed). |

Abstentions and blocked runs are counted with their denominators and excluded from
precision, recall and specificity. Every rate is reported with numerator and denominator; a
rate with denominator 0 is `null` (undefined), never 0 or 1. Negative runs that carry a
diagnostic finding above info (an alarm that is not a root cause) are counted separately.

A run counts as TP when any asserted root cause matches any labelled one. The metric does
not measure whether every labelled cause was asserted (see scenario 05 in section 9.5).

### 4.4 Pass/fail evaluations (scenarios 12 to 15)

Integrity (12), privacy (13), large trace (14) and malformed input (15) are evaluated as
pass/fail checks, not as detection units. Their procedures are in the
[lab README](lab/README.md#modes) and their results in section 9.6.

### 4.5 Deviation detection (scenarios 08, 10, 11)

Labelled deviations must appear in both `diff` and `baseline compare` (mandatory).
Deviations the labels do not list fail the scenario only in 10, whose list is declared
exhaustive (`changed_targets_exact`); in 08 and 11 they are advisory. The runner computes no
TP/FP counts for deviations; section 9.4 gives the raw counts.

### 4.6 Performance method

Two harnesses measure whole `runfoil` processes. Scenario 14 of the lab times `import`,
`verify`, `diagnose` and `report --format json` on a generated 100,000-line trace. The
benchmark harness times eight commands at three sizes. Their timing boundaries, repetitions
and tools differ and are stated in section 10.1.

### 4.7 Label provenance

The scenario index states that every trace is hand-specified and that expected outcomes were
written before any analyzer existed ([INDEX.md](lab/scenarios/INDEX.md)). Inputs were never
changed afterwards. Four label fields were changed after the tool existed, each with an
inline note, where the label contradicted its own input, the mission assertion or a
documented contract ([lab README](lab/README.md#changes-to-expectedjson),
[results.md](lab/results/results.md#expectedjson-changes)):

| File | Change | Stated reason |
| --- | --- | --- |
| [05 `expected.json`](lab/scenarios/05-failed-loopback-connection/expected.json) | second diagnosis observation confidence `verified` to `derived` | DETECTION_ENGINE.md classifies a non-blocking connect resolved by `getsockopt(SO_ERROR)` as `derived` |
| [01 `expected.json`](lab/scenarios/01-normal-startup/expected.json) | line 23 `bytes` 45 to 44 | The input records 44 bytes |
| [01 `expected.json`](lab/scenarios/01-normal-startup/expected.json) | a `must_not` on `missing_configuration` narrowed to `severity_above: info` | Read strictly it forbade the documented info observation of an optional probe |
| [15 `expected.json`](lab/scenarios/15-malformed-input/expected.json) | line 13 `class_one_of` adds `parsed` | The line is a complete record; the label's own note anticipated it |

Three of these changes (05, the 01 `must_not`, 15) make a label accept the tool's behavior,
each citing a documented contract; one (01 `bytes`) corrects a label to its own input. A
label changed after seeing output can hide a disagreement, so these four are a threat to
validity.

### 4.8 Sanitization of results

Both harnesses replace the work directory, repository path, home directory, user name and
host name with placeholders, and record the binary as `<cli-dir>/<basename>` with its size
and sha256. The lab runner refuses to write results that still contain those values or that
`scripts/secret-scan.py` flags; the benchmark harness searches and scans its results after
writing them and fails the run on any hit ([lab README](lab/README.md#sanitization),
[bench README](bench/README.md#environment-record)). The scenario 13 marker is replaced by
`<MARKER>`.

### 4.9 AI assistance

The whole codebase, tests, fixtures, lab, benchmarks, documentation and this report were
produced on 2026-12-04 by AI coding agents (Anthropic's Claude, running as Claude Code with
sub-agents) from an empty directory ([BASELINE.md](../docs/engineering/BASELINE.md)),
following a maintainer's written mission. The security review, verification and fixes were
also done by AI agents
([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#attribution)). No human code review
is recorded. The lab labels (`expected.json`) were written by the same agents before the
runs, and the four later label changes (section 4.7) by the lab runner's author, also an AI
agent. The lab therefore measures agreement with project-authored labels, not independent
ground truth. Because the tool, its documentation, the labels and the lab runner share
authors, an error common to all of them would not be detected by this evaluation.

## 5. Environment

| Item | Value | Source |
| --- | --- | --- |
| OS | macOS 27.2.1 (build 26B131, Darwin kernel 27.2.0) | [summary.md](bench/results/summary.md#environment) |
| Architecture | arm64; binary target `aarch64-apple-darwin` | [summary.md](bench/results/summary.md#environment) |
| CPU | Apple M4, 10 logical cores (4 performance, 6 efficiency) | [summary.md](bench/results/summary.md#environment) |
| Memory | 16.0 GiB | [summary.md](bench/results/summary.md#environment) |
| Python | 3.13.5 (both harnesses) | [summary.md](bench/results/summary.md#environment), [results.md](lab/results/results.md#run) |
| Pinned toolchain | rustc 1.99.1 (58cf8f9c3 2026-10-13), from [`rust-toolchain.toml`](../rust-toolchain.toml); the binary's embedded rustc commit matches it | [summary.md](bench/results/summary.md#environment) |
| MSRV | 1.88 declared (`rust-version` in [`Cargo.toml`](../Cargo.toml)); rustc 1.88.0 used for gate 07 | [summary.tsv](../docs/engineering/receipts/2026-12-04-rc/summary.tsv) |
| Fuzzing toolchain | `nightly-2026-12-03` (gate 09) | [summary.tsv](../docs/engineering/receipts/2026-12-04-rc/summary.tsv) |
| Not available | Linux, `strace`, any container runtime, root access | [BASELINE.md](../docs/engineering/BASELINE.md), [SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#environment) |

Linux-only code was compiled and clippy-checked for `x86_64-unknown-linux-musl` (gate 03),
and the release binaries were cross-built for that target (VERIFICATION.md, row 29), but
nothing was executed on Linux for this report, and the CI workflow had not yet run on a
hosted runner ([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#environment)). Both
happened on 2026-12-05, after this report, for a later code tree
([Appendix B](#appendix-b-linux-pass-2026-12-05)).

## 6. Tested source identity

### 6.1 Source

| Item | Value |
| --- | --- |
| Git tree | `40ad6552a68b6aefc44de41b0d2fffccd8f9360f`, from `git add -A && git write-tree`. The repository has no commits and no Git identity is configured, so the tree hash is the identity ([VERIFICATION.md](../docs/engineering/VERIFICATION.md)). |
| `Cargo.lock` SHA-256 | `57752efc55f91f2439f1dfadc8f536e5787d8d10de6bb1a724bdcd120dd169a2` ([13-audit.log](../docs/engineering/receipts/2026-12-04-rc/13-audit.log)) |
| Starting point | An empty directory; no prior code, tests or fixtures ([BASELINE.md](../docs/engineering/BASELINE.md)) |

The final packaged tree differs from `40ad6552` only in records: documentation, research
results, receipts, and one lab-runner flag, `--quiet-host`, which changes only the timing
note text. Crates, schemas, fixtures, `Cargo.lock` and `fuzz/` are unchanged. The lab run of
section 8 therefore used the final tree's runner against the binary built from `40ad6552`.
The packaged tree hash is recorded outside the archive, in the package receipt
(`receipt.json`, `source.identity`), and in the post-packaging addendum of
[VERIFICATION.md](../docs/engineering/VERIFICATION.md).

### 6.2 Binary under test

| Item | Value |
| --- | --- |
| Version | `runfoil 0.1.0`, rule set 2 ([results.md](lab/results/results.md#run)) |
| Build | [`scripts/build-release.sh`](../scripts/build-release.sh), which remaps build-host paths and checks the binary for them |
| Release profile | `codegen-units = 1`, `lto = "thin"`; other keys take Cargo's release defaults ([summary.md](bench/results/summary.md#environment)) |
| Toolchain | rustc 1.99.1 |
| sha256 | `22466cbb7d25187a539b4cbb1f27b2e95c4723f5606ec09b090f76c3d7ade7b4` |
| Size | 4,520,608 bytes |
| Target | `aarch64-apple-darwin` |

The lab and the benchmark both recorded this sha256 and size
([results.md](lab/results/results.md#run), [summary.md](bench/results/summary.md#environment)).
A rebuild of the packaged source in a second, clean directory on the same host, with a
fresh target directory, is recorded in the post-packaging addendum of
[VERIFICATION.md](../docs/engineering/VERIFICATION.md); no rebuild on another host was done.

### 6.3 Gates on tree 40ad6552

Receipts are in [`docs/engineering/receipts/2026-12-04-rc/`](../docs/engineering/receipts/2026-12-04-rc/summary.tsv).
All commands ran from `<repo>`. Logs 01 to 12 record the tree hash `40ad6552…`;
`13-audit.log` records the `Cargo.lock` digest.

| Gate | Command (sanitized) | Exit | Result |
| --- | --- | ---: | --- |
| 01 fmt | `cargo fmt --all -- --check` | 0 | clean |
| 02 clippy | `cargo clippy --workspace --all-targets --all-features --locked --offline -- -D warnings` | 0 | no warnings |
| 03 clippy (musl) | same, with `--target x86_64-unknown-linux-musl` | 0 | no warnings |
| 04 test | `cargo test --workspace --all-targets --all-features --locked --offline --no-fail-fast` | 0 | 70 test targets, 1143 passed, 0 failed, 0 ignored ([test-totals.txt](../docs/engineering/receipts/2026-12-04-rc/test-totals.txt)) |
| 05 release | `cargo build --release --locked --offline` | 0 | built |
| 06 doc | `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --all-features --locked --offline` | 0 | no warnings |
| 07 MSRV test | `CARGO_TARGET_DIR=<target-dir> cargo +1.88.0 test --workspace --all-targets --all-features --locked --offline` | 0 | 70 test targets, 1143 passed, 0 failed, 0 ignored |
| 08 secret scan | tracked files piped to `python3 -I -B scripts/secret-scan.py --allowlist packaging/secret-scan-allowlist.txt --files-from - --report-unused` | 0 | 410 files, 0 findings, 282 allowlisted ([08-secret-scan.log](../docs/engineering/receipts/2026-12-04-rc/08-secret-scan.log)) |
| 09 fuzz library | `cargo +nightly-2026-12-03 test --locked --offline --lib` in `fuzz/` | 0 | 10 passed ([09-fuzz-lib.log](../docs/engineering/receipts/2026-12-04-rc/09-fuzz-lib.log)) |
| 10 acceptance | `<cli-dir>/runfoil-acceptance --cli <cli-dir>/runfoil --fixtures fixtures/acceptance --schemas schemas` | 0 | 61 passed, 0 failed ([10-acceptance.log](../docs/engineering/receipts/2026-12-04-rc/10-acceptance.log)) |
| 11 script tests | `python3 -I -B -m unittest discover -s scripts/tests -t scripts/tests -v` | 0 | 35 tests OK ([11-script-tests.log](../docs/engineering/receipts/2026-12-04-rc/11-script-tests.log)) |
| 12 links | `packaging/check_links.py --self-test`, then tracked `*.md` and `*.rs` files with `--code-paths` | 0 | 244 files, 480 relative links, 0 broken ([12-links.log](../docs/engineering/receipts/2026-12-04-rc/12-links.log)) |
| 13 audit | `cargo audit --deny warnings` | 0 | 1597 advisories loaded, 142 crate dependencies scanned, no findings; advisory database commit `8dd68b7c17215d78c6e099d5b13e1443128276df` ([13-audit.log](../docs/engineering/receipts/2026-12-04-rc/13-audit.log)) |
| 13 deny | `cargo deny --locked check` | 0 | advisories, bans, licenses and sources ok; 5 duplicate-version warnings (getrandom, r-efi, syn, windows-link, windows-sys) ([13-deny.log](../docs/engineering/receipts/2026-12-04-rc/13-deny.log)) |

Gates 04 and 07 each record one run. An earlier record found a flaky property test
(`ordering_of_independent_operations_is_ignored`, failing for 39 of 200 fixed seeds) on an
earlier tree ([MEASUREMENTS.md](../docs/engineering/MEASUREMENTS.md#b1-flaky-property-test)).
On the candidate tree that test's assertion counts distinct (name, outcome) pairs
(`crates/runfoil-compare/tests/props.rs`), but the seed sweep was not repeated, so
flakiness on the candidate is not measured.

On 2026-12-05 the same gates were rerun on the licensed code tree `afbb92bc…`, which adds
the MIT OR Apache-2.0 license and the supplied third-party license texts and changes no
Rust source. All passed (tests 1143 of 1143 on 1.99.1 and on 1.88.0, acceptance 61 of 61)
except one record link fixed before packaging, and the rebuilt binaries are byte-identical
to those this report measured, so every result in it still describes them
([VERIFICATION.md](../docs/engineering/VERIFICATION.md#license-pass-code-tree-afbb92bc-2026-12-05),
[receipts](../docs/engineering/receipts/2026-12-05-licensed/summary.tsv)).

### 6.4 Fuzzing

Earlier sessions, **measured on an earlier tree** (`Cargo.lock` `fcd31c33…`, not the
candidate's `57752efc…`) ([MEASUREMENTS.md](../docs/engineering/MEASUREMENTS.md#a-fuzzing)):

* Session 1: six cargo-fuzz targets (`strace_import`, `evidence_parse`, `manifest_parse`,
  `baseline_parse`, `fingerprint_parse`, `pipeline`), 300 s each, `-seed=1`, one process,
  AddressSanitizer, while other agents compiled on the same host: 21,826,467 executions in
  total, 0 crashes, 0 timeouts, 0 out-of-memory stops. Coverage was still growing in every
  target at the end ([A.4](../docs/engineering/MEASUREMENTS.md#a4-results),
  [A.6](../docs/engineering/MEASUREMENTS.md#a6-limits-of-this-measurement)). Command:
  `cargo +nightly fuzz run --target-dir <target-dir> TARGET <scratch>/corpus/TARGET SEEDS -- -max_total_time=300 -seed=1 -rss_limit_mb=2048 …`.
* Session 2: 120 s per target with the CI options; every run exited 0 with no artifacts.
  This was reported by the fuzz owner and copied into the record, not rerun
  ([A.7](../docs/engineering/MEASUREMENTS.md#a7-later-changes-and-a-second-session)).
* Defects: an earlier interrupted run found one harness bug, kept as a minimized regression
  input. A hand-written directed input, not random fuzzing, found a `runfoil-evidence` bug
  in `try_build_manifest`, since fixed.

Candidate tree (`40ad6552`; `fuzz/` and every crate it builds are unchanged in the packaged
tree), on a host with no other builds, tests or benchmarks running
([A.8](../docs/engineering/MEASUREMENTS.md#a8-release-candidate-session-code-tree-40ad6552)):
the CI fuzz job's steps with `nightly-2026-12-03` and cargo-fuzz 0.13.2 (`fetch --locked`,
10 library tests passed, `fuzz build`), a replay of all 74 committed seeds and regression
inputs (`-runs=0 -max_len=4194304`, every replay exit 0), then 120 s per target with
`-seed=1 -rss_limit_mb=2048 -timeout=10` and corpora in `<scratch>`.

| Target | Executions | exec/s | `cov` start → end | Peak RSS MB |
| --- | ---: | ---: | --- | ---: |
| `baseline_parse` | 3546693 | 29311 | 8626 → 10423 | 661 |
| `evidence_parse` | 292356 | 2416 | 4857 → 6826 | 584 |
| `fingerprint_parse` | 4498139 | 37174 | 6289 → 7762 | 829 |
| `manifest_parse` | 132313 | 1093 | 3432 → 4524 | 446 |
| `pipeline` | 17212 | 142 | 15619 → 20723 | 573 |
| `strace_import` | 8676 | 71 | 8601 → 10827 | 612 |

Total 8,495,389 executions; 0 crashes, 0 timeouts, 0 artifacts; the slowest unit took 0 s in
every run; seeds, regression inputs and dictionaries were unchanged afterwards. The trace
targets (`strace_import`, `pipeline`) run slowly under AddressSanitizer, so 120 s explored
few inputs there. Every target was still adding inputs to its corpus when the time ran
out: its last `NEW` line came within the final 0.2 % of its executions (fuzz logs in
`<scratch>`, not committed).

### 6.5 Coverage

Earlier measurement, **on an earlier tree** (738 tests at the time, against 1143 on the
candidate), with cargo-llvm-cov 0.9.2, command
`PROPTEST_DISABLE_FAILURE_PERSISTENCE=1 cargo llvm-cov --workspace --all-features --locked --no-fail-fast --summary-only`
([MEASUREMENTS.md](../docs/engineering/MEASUREMENTS.md#b-coverage)):

| Scope | Lines covered / total | Line % | Production lines covered / total | Production % |
| --- | ---: | ---: | ---: | ---: |
| Six core crates | 13160 / 13874 | 94.85 | 10633 / 11271 | 94.34 |
| Whole workspace | 20979 / 25310 | 82.89 | 16882 / 20866 | 80.91 |

The same record lists the highest-risk uncovered regions, first among them
secret-redaction branches that no test ran
([B.3](../docs/engineering/MEASUREMENTS.md#b3-highest-risk-uncovered-regions)).

Candidate tree (`40ad6552`), same method, cargo-llvm-cov 0.9.2 with the pinned toolchain
([B.4](../docs/engineering/MEASUREMENTS.md#b4-release-candidate-run-code-tree-40ad6552)):
`PROPTEST_DISABLE_FAILURE_PERSISTENCE=1 cargo llvm-cov --workspace --all-features --locked --offline --no-fail-fast --summary-only`,
then `cargo llvm-cov report` for JSON, lcov and the summary. 70 test binaries, 1143 passed,
0 failed, 0 ignored. The first command exited 1 because `llvm-profdata merge` crashed
(`SIGTRAP`); 7 of 761 raw profiles crash it on their own, most likely from instrumented
processes killed by the capture and signal tests while writing. They were set aside and the
reports were written from the other 754, so these figures omit those 7 processes.

| Scope | Lines covered / total | Line % | Production lines covered / total | Production % |
| --- | ---: | ---: | ---: | ---: |
| Six core crates | 24247 / 25113 | 96.55 | 17204 / 17951 | 95.84 |
| Whole workspace | 37409 / 39149 | 95.56 | 27373 / 28840 | 94.91 |

Every crate is above 85 % on both counts. The redaction modules are now at 98.45 %
(`core/src/redact.rs`) and 96.88 % (`strace/src/safe_redact.rs`) of production lines. The
largest remaining core gap is `evidence/src/gate.rs` (83.39 %, 95 lines: mostly the
pre-parse limits gate's handling of JSON values of the wrong type, which the
`evidence_parse` fuzz target exercises but this measurement does not count); below 85 % are
also `evidence/src/load.rs` (79.41 %, the `Display` and `Error` implementations of
`LoadError`), `compare/src/behavior.rs` (83.73 %) and `compare/src/codec.rs` (84.33 %).

## 7. Fixture catalog

All lab inputs are synthetic. The `live` and `recorded` provenance lists are empty for every
scenario ([results.md](lab/results/results.md#run)). Traces use `strace 6.x -f -ttt -T -y`
syntax, with socket annotations in the `-yy` rendering ([INDEX.md](lab/scenarios/INDEX.md)).
Identities below are as recorded by the lab run
([results.md](lab/results/results.md#per-scenario-details)).

| ID | Scenario | Mode | Input | Bytes | Lines | sha256 |
| --- | --- | --- | --- | ---: | ---: | --- |
| 01 | [normal-startup](lab/scenarios/01-normal-startup/expected.json) | single | `input.strace` | 3768 | 32 | `428d621731b39b8a8794051757d97ddd03130031a0f373a3cbac6524bd6959cd` |
| 02 | [missing-config](lab/scenarios/02-missing-config/expected.json) | single | `input.strace` | 2324 | 20 | `fda34793266e13ae8c5b95f0f9ea38defb547ce361055b8772c37b2f22b314b6` |
| 03 | [permission-denied](lab/scenarios/03-permission-denied/expected.json) | single | `input.strace` | 2684 | 24 | `ebfa358913f8ced6d83c43a38dd9a5f868b14dd59b7e55a29d699df2b7ee06b6` |
| 04 | [missing-dependency](lab/scenarios/04-missing-dependency/expected.json) | single | `exhausted.strace` | 2890 | 21 | `a642bdc9bf766e2df896838c773b76bf18fa7c10b97ccf7ad253f93ddb6c968c` |
| 04 | | | `fallback.strace` | 4154 | 33 | `ed1327d0d6881f6ae6a4973c8e3f97ccf6af123257af4b70fbca807a1d43a1c8` |
| 05 | [failed-loopback-connection](lab/scenarios/05-failed-loopback-connection/expected.json) | single | `input.strace` | 3392 | 29 | `6c5e823ac793d9da19d5a5177ec2c8bb9d64ef6ec98bc60bd796a07cdd2b76e7` |
| 06 | [successful-loopback-connection](lab/scenarios/06-successful-loopback-connection/expected.json) | single | `input.strace` | 4227 | 36 | `7f23f6af3dd77ea3a500cd48be02e0e5d3b36374cfe1c296dcea9f60fee7a1bb` |
| 07 | [expected-child](lab/scenarios/07-expected-child/expected.json) | single | `input.strace` | 6576 | 60 | `d0a58012e7d2c8c7089756fa6e8341dbc0ab43bf5d9235dbb5c5c7d2bcab0d9f` |
| 08 | [additional-benign-child](lab/scenarios/08-additional-benign-child/expected.json) | compare | `baseline.strace` | 2740 | 25 | `7817eb1ff47e34725cd52f421fc2d0da050e93fdeb87a741279618b9f3af726b` |
| 08 | | | `observed.strace` | 6442 | 60 | `ff3d13ad8b3750c90349379c5d10c1603c4c567350021391ec8586d82381f37b` |
| 09 | [dummy-config-modification](lab/scenarios/09-dummy-config-modification/expected.json) | single | `input.strace` | 3176 | 30 | `76aa569eaf35219a530312aba22669fd362cfe3af1bd73ff022291ee87124c8f` |
| 10 | [two-app-versions](lab/scenarios/10-two-app-versions/expected.json) | compare | `baseline.strace` | 5073 | 41 | `c5168455313c291411773af859063ff94d44ae18e4f32ccd195af85cab8a6c0b` |
| 10 | | | `observed.strace` | 4501 | 38 | `fb1cf580fe54ce167cbb655e9ea677d5ef31a8d4f1f0ee65b050ec4d639e6371` |
| 11 | [incomplete-input](lab/scenarios/11-incomplete-input/expected.json) | compare | `baseline.strace` | 5971 | 54 | `66379118407ab57adf98009ed0b32b3c1ad9e7d9c55e2f1016bb49e242094016` |
| 11 | | | `observed.strace` | 4822 | 41 | `0d825b7671dea79d50ab3997964a2fd4393a72d87136cb80df81d6ad40b8058b` |
| 12 | [altered-evidence](lab/scenarios/12-altered-evidence/expected.json) | integrity | `input.strace` | 4837 | 44 | `b3277d40cd83754c4e75924ac1b2a125746a26220c4d812dee22d1f397e3764e` |
| 13 | [dummy-credential](lab/scenarios/13-dummy-credential/expected.json) | privacy | `input.strace` | 5623 | 47 | `f8dfac736272d2726f5e51bc34b73f05177f94a040dbc98258261b1ed8148c60` |
| 14 | [large-trace](lab/scenarios/14-large-trace/expected.json) | performance | `generate.py` (generator) | 13579 | 321 | `33258a2b89cd1ec8d1fb8cc7b8dd0502c1b40188c63d1dd492dc0fcfa55d9b52` |
| 14 | | | `large-100000.strace` (generated with seed 1414, deleted after the run) | 12821855 | 100000 | `344e4591d5334b8d8a572d4668e9b840fc2fc280518fdc02bcdbd1301c407a83` |
| 15 | [malformed-input](lab/scenarios/15-malformed-input/expected.json) | malformed | `input.strace` (deliberately corrupted; bytes produced by `make_input.py`) | 71837 | 22 | `49d5da0cdacc297b19671ec0112bd5905efc3fa4df7a281d052d0d072ee4fb9e` |

Other inputs used in this report:

* **Benchmark datasets.** Generated by the same `generate.py` at 10,000, 100,000 and
  800,000 lines, seed 1414 (left side, input to every command) and seed 1415 (right side of
  `diff`). The 100,000-line left trace matched the sha256 pinned in scenario 14
  ([summary.md](bench/results/summary.md#datasets)). Sizes and event counts are in
  section 10.3.
* **Acceptance fixtures.** Three hand-written traces and their labels in
  [`fixtures/acceptance/`](../fixtures/acceptance/labels.json), used by the acceptance
  runner (gate 10).

## 8. Expected and actual outcomes

Source: `research/run-lab.sh --cli <cli-dir>/runfoil --quiet-host`, started
2026-12-04T19:29:51Z, duration 10.4 s; inputs in section 7; results in
[results.md](lab/results/results.md) and [results.json](lab/results/results.json).

### 8.1 Summary

| Item | Count |
| --- | --- |
| Scenarios | 15: 15 pass, 0 fail, 0 blocked |
| Mission assertions | 15 hold, 0 do not hold, 0 blocked |
| Mandatory checks | 518: 518 pass, 0 fail, 0 blocked |
| Advisory checks | 25: 20 passed, 5 not passed |

### 8.2 Per scenario

Expected values are abridged from each scenario's `expected.json`; observed values are the
runner's summary in [results.md](lab/results/results.md#results). The checks column gives
mandatory pass/fail/blocked.

| ID | Expected (abridged) | Observed | Status | Checks | Advisory not passed |
| --- | --- | --- | --- | --- | ---: |
| 01 | Exit 0, complete coverage, no diagnosis, no finding above info | 32 events, exit 0, complete; one info observation (RF-D002@e26) of a failed optional configuration probe, `verified` | pass | 37/0/0 | 0 |
| 02 | Root cause `missing_configuration` `/etc/brewlog/brewlog.conf`, ENOENT, at `hypothesis` or `correlated`; exit 78 | RF-D002@e16 diagnosis, high, observation `verified`, root cause `correlated`; exit 78 | pass | 26/0/0 | 0 |
| 03 | Root cause `permission_denied` `/var/lib/parcelbin/parcelbin.log`, EACCES; exit 1 | RF-D003@e21 diagnosis, high, `verified`, root cause `correlated`; exit 1 | pass | 28/0/0 | 0 |
| 04 | Exhausted search: root cause `missing_dependency` `libfoo.so.1`, exit 127. Fallback run: exit 0, no diagnosis | Exhausted: RF-D004@e5 diagnosis, high, `verified`, `correlated`. Fallback: no findings, exit 0 | pass | 59/0/0 | 0 |
| 05 | Root cause allowed for `127.0.0.1:9311` (ECONNREFUSED, `verified`) and `[::1]:9312` (ECONNREFUSED, `derived`); exit 69 | RF-D005@e23 diagnosis `[::1]:9312`, high, `derived`, root cause `hypothesis`; RF-D005@e20 observation `127.0.0.1:9311`, medium, `verified` | pass | 28/0/0 | 1 |
| 06 | Two completed connects; the connect to `127.0.0.1:9100` stays pending, neither completed nor failed; no diagnosis; an observation of the unresolved attempt is allowed | RF-D005@e31 observation, `127.0.0.1:9100`, outcome unknown, low, confidence `unknown` | pass | 30/0/0 | 0 |
| 07 | Exactly two process instances with correct images, roles and parent link; the thread is not a process | 57 events, 2 processes, no findings | pass | 36/0/0 | 0 |
| 08 | Added exec of `/usr/bin/date` as a deviation in `diff` and `baseline compare` (exit 1), fingerprints differ, no compromise claim | `diff`: added 10, removed 0, modified 0, unchanged 10; `baseline compare`: new_behavior 8, new_dependency 1, new_execution 1; fingerprints differ | pass | 42/0/0 | 2 |
| 09 | A 22-byte completed write establishes modification of `/etc/quillset/quillset.conf`; a write-capable open of `plugins.conf` without a write does not | RF-B003@e24 observation, `quillset.conf`, low, `verified`; RF-B003@e20, `plugins.conf`, info, `verified` | pass | 31/0/0 | 0 |
| 10 | Exactly the four labelled changes; PIDs, timestamps, descriptors, inodes, ports and pointers cause no deviation | `diff`: added 3, removed 4, modified 0, unchanged 12; `baseline compare`: missing_behavior 4, new_behavior 1, new_destination 2 | pass | 52/0/0 | 1 |
| 11 | Observed run partial; five removed behaviors, each `coverage_limited`; no added behavior; the truncated write never counts as a write; no crash claimed | `diff`: removed 6, modified 1, unchanged 16, coverage-limited 7; `baseline compare`: missing_behavior 6, outcome_changed 1; RF-D009@e23 reported | pass | 63/0/0 | 1 |
| 12 | Control verifies; T1 to T5 refused with exit 3 and the expected error class; analysis refuses | See section 9.6 | pass | 11/0/0 | 0 |
| 13 | Marker absent from every default output and terminal stream; at least 7 values redacted | See section 9.6 | pass | 22/0/0 | 0 |
| 14 | Pinned input identity; throughput measured, not gated; `--max-events 50000` gives a bounded, deterministic, partial result | See sections 9.6 and 10.2 | pass | 8/0/0 | 0 |
| 15 | Import exit 0 with partial evidence, stable accounting, bounded warnings without input text | See section 9.6 | pass | 45/0/0 | 0 |

### 8.3 Advisory checks that did not pass

None of these changes a status. Each is listed with what it means
([results.md](lab/results/results.md#per-scenario-details)):

| Check | Observed | Meaning |
| --- | --- | --- |
| [`05.run.diagnosis.1.all_lines`](lab/results/results.md#05-failed-loopback-connection-pass) | RF-D005@e20 cites labelled line 20 but not 27 and 29 | The secondary connection-failure observation does not cite the standard-error write (line 27) and the exit (line 29); the primary diagnosis RF-D005@e23 cites both events. The scenario index says a finding "should" cite them. |
| [`08.compare.deviation.1.lines_all`](lab/results/results.md#08-additional-benign-child-pass) | The added exec cites line 31, not line 24 | The deviation cites the exec of `/usr/bin/date` but not the parent's spawning `clone` call. |
| [`08.compare.unlisted_deviations`](lab/results/results.md#08-additional-benign-child-pass) | 6 unlisted entries: 3 behaviors, each in `diff` and `baseline compare` | The child's dynamic-loader probes of `/etc/ld.so.cache` and `/etc/ld.so.preload`, and the parent's receipt of `SIGCHLD`: recorded behaviors the labels do not list, in a list not declared exhaustive. |
| [`10.compare.deviation.1.observed_lines_all`](lab/results/results.md#10-two-app-versions-pass) | `added_file_read` of `/etc/orbitnote/sync.d/remote.conf` cites line 25, not 26 | The deviation cites the open but not the read that follows it. |
| [`11.compare.unlisted_deviations`](lab/results/results.md#11-incomplete-input-pass) | 2 unlisted entries: `SIGCHLD` receipt, as `diff` removed and as `baseline compare` missing_behavior, both coverage-limited | A behavior absent from the cut-off run that the labels do not list; it is flagged coverage-limited. |

Three of the five concern citation completeness and two concern unlabelled extra
deviations. None asserts a root cause, a failure or a compromise.

## 9. Accuracy

Source for sections 9.1 to 9.5: the lab run of section 8,
[results.md](lab/results/results.md#detection-metrics-diagnosis-task) and `metrics` in
[results.json](lab/results/results.json).

### 9.1 Diagnosis task: confusion counts

| Set | Units | Positives | Negatives | TP | FP | FN | TN | Abstain | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Primary (explicit labels only) | 10 | 4 | 6 | 4 | 0 | 0 | 6 | 0 | 0 |
| Extended (explicit and implicit labels) | 15 | 4 | 11 | 4 | 0 | 0 | 10 | 1 | 0 |

| Rate | Primary | Extended |
| --- | --- | --- |
| Precision TP/(TP+FP) | 1.000 (4/4) | 1.000 (4/4) |
| Recall TP/(TP+FN) | 1.000 (4/4) | 1.000 (4/4) |
| Specificity TN/(TN+FP) | 1.000 (6/6) | 1.000 (10/10) |
| False-positive rate FP/(FP+TN) | 0.000 (0/6) | 0.000 (0/10) |
| Accuracy on decided units | 1.000 (10/10) | 1.000 (14/14) |
| Abstention rate | 0.000 (0/10) | 0.067 (1/15) |
| F1 | 1.000 | 1.000 |
| Misattributed root causes | 0 | 0 |
| Negative runs with a diagnostic finding above info | 0.167 (1/6) | 0.091 (1/11) |

Every denominator in this run is above 0, so no rate in this table is undefined. The
positives are the same four runs in both sets (02, 03, 04 exhausted, 05); the extended set
adds five implicitly labelled negatives (08 baseline, 10 baseline, 10 observed, 11 baseline,
11 observed).

### 9.2 Per unit

| Unit | Label source | Label | Predicted root cause | Outcome |
| --- | --- | --- | --- | --- |
| 01 | explicit | negative | none | TN |
| 02 | explicit | positive | RF-D002@e16 `missing_configuration` `/etc/brewlog/brewlog.conf` (correlated) | TP |
| 03 | explicit | positive | RF-D003@e21 `permission_denied` `/var/lib/parcelbin/parcelbin.log` (correlated) | TP |
| 04 exhausted | explicit | positive | RF-D004@e5 `missing_dependency` `libfoo.so.1` (correlated) | TP |
| 04 fallback | explicit | negative | none | TN |
| 05 | explicit | positive | RF-D005@e23 `connection_failure` `[::1]:9312` (hypothesis) | TP |
| 06 | explicit | negative | none | TN |
| 07 | explicit | negative | none | TN |
| 08 baseline | implicit | negative | none | TN |
| 08 observed | explicit | negative | none | TN |
| 09 | explicit | negative | none | TN |
| 10 baseline | implicit | negative | none | TN |
| 10 observed | implicit | negative | none | TN |
| 11 baseline | implicit | negative | none | TN |
| 11 observed | implicit | negative | none; evidence flagged incomplete | abstain |

### 9.3 Abstentions, blocked runs and misattributions

* **Abstentions.** Primary 0 of 10. Extended 1 of 15: `11/observed.strace`, an implicitly
  labelled negative. That trace is cut off mid-run: the parent's `wait4` is unfinished at
  the end of input, the last line is a truncated `write` without a newline, and neither
  process has an exit record
  ([scenario 11 README](lab/scenarios/11-incomplete-input/README.md)). The tool asserted no
  root cause and reported incomplete evidence (RF-D009@e23). By the documented policy, no
  root cause is assigned to a process whose termination was not observed
  ([DETECTION_ENGINE.md](../docs/DETECTION_ENGINE.md#evidence-coverage)). By label, the
  extended set's abstentions are 0 on positives and 1 on negatives.
* **Blocked.** 0 in both sets; no mandatory check in any scenario was blocked.
* **Misattributions.** 0 in both sets.

### 9.4 Alarms on negative runs and deviation counts

The one negative run with a diagnostic finding above info, in both sets, is **06**:
RF-D005@e31, an observation at low severity with outcome and confidence `unknown`, for the
non-blocking connect to `127.0.0.1:9100` that was never resolved (the poll timed out and the
descriptor was closed). The scenario's labels explicitly allow such an observation provided
it asserts neither success nor a specific errno, and the mandatory `must_not` checks for a
completed or failed outcome passed. It is not a root cause, so it is not an FP.

Deviation detection in the compare scenarios, from the mandatory deviation checks and the
`unlisted_deviations` checks in [results.json](lab/results/results.json):

| Scenario | Labelled deviations | Found in both `diff` and `baseline compare` | Unlisted behaviors reported | Label list exhaustive |
| --- | ---: | ---: | ---: | --- |
| 08 | 1 | 1 | 3 | no |
| 10 | 4 | 4 | 0 | yes |
| 11 | 5 | 5 (each `coverage_limited`) | 1 (coverage-limited) | no |

An FP rate for deviations is undefined for 08 and 11, because their labels do not claim to
list every deviation; the unlisted behaviors there are recorded behaviors, not errors by
definition.

### 9.5 Representative errors

This run has no FP, no FN and no misattribution. The nearest misses, and errors recorded
elsewhere:

* **Scenario 05: one of two labelled causes asserted.** Both loopback failures are allowed
  as root causes. The engine selects one primary candidate per process and keeps the others
  as observations ([DETECTION_ENGINE.md](../docs/DETECTION_ENGINE.md#root-cause-policy)); it
  asserted `[::1]:9312` at `hypothesis` and reported `127.0.0.1:9311` as a medium
  observation. The run counts as TP under the any-match definition of section 4.3.
* **Incomplete citations.** Three advisory checks (05, 08, 10) found a finding or deviation
  that cites fewer labelled lines than the labels list (section 8.3).
* **Earlier tree: partial coverage not propagated.** An earlier lab run on a tree with rule
  set 1, recorded in the [lab README](lab/README.md#findings-in-the-committed-results),
  failed scenario 11: `baseline compare` reported the truncated write as `outcome_changed`
  with `coverage_limited: false`, while `diff` flagged the same change. In the candidate run
  scenario 11 passed, including its `coverage_limited` checks.
* **Known open errors in conclusions, not exercised by the lab.** The final security
  re-check left open, among others: a handled earlier signal delivery cited as the fatal one
  (V4-13), RF-D007 after a group kill to a group of unknown membership (V4-14), `chroot` not
  modeled (V4-15), and `EACCES` caused by tracing a set-ID program presented as the root
  cause (V4-24); all are rated low
  ([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#36-final-re-check-v4)).

### 9.6 Pass/fail evaluations (scenarios 12 to 15)

These are checks, not detection units. Counts are mandatory pass/fail/blocked.

**12 altered evidence** (11/0/0; 5 advisory checks, all passed)
([results.md](lab/results/results.md#12-altered-evidence-pass)):

| Case | Change to a copy of the bundle | `verify` exit | Result or error class | `diagnose` exit |
| --- | --- | ---: | --- | ---: |
| T0 | none (control) | 0 | pass | 0 |
| T1 | one timestamp digit changed | 3 | `hash_mismatch` | 3 |
| T2 | a referenced event removed, counts and digest recomputed | 3 | `dangling_reference` | 3 |
| T3 | manifest truncated to 277 of 554 bytes | 3 | `malformed_manifest` | 3 |
| T4 | manifest `format_version` set to 99 | 3 | `unsupported_manifest_version` | 3 |
| T5 | evidence `format_version` set to 2, digest recomputed | 3 | `unsupported_evidence_version` | 3 |

The `must_not` checks also passed: no tamper case verified as pass, provenance was never
reported as established (the digest is unkeyed), and `verify` output contained no raw input
text. A consistent rewrite of both evidence and manifest is not detectable by design
([LIMITATIONS.md](../docs/LIMITATIONS.md#3-integrity-and-trust)).

**13 dummy credential** (22/0/0; 1 advisory check, passed)
([results.md](lab/results/results.md#13-dummy-credential-pass)): the input carries the
marker 7 times, on lines 1, 17, 21, 26 and 40. The runner produced the evidence and
manifest, 15 analysis outputs with default options (verify, diagnosis, every report format,
export, graph JSON and DOT, baseline, inspect, fingerprint) and `inspect --event` for each of
the 46 events. It scanned 133 files, including every captured standard output and standard
error, for the marker as literal text, lowercase hex, uppercase hex and its distinctive
prefix. Hits: 0. Values redacted: 16 (at least 7 required). The event checks on lines 1,
20, 26, 42 and 47 passed, so the redacted events stayed usable.

**14 large trace** (8/0/0; 2 advisory checks, passed)
([results.md](lab/results/results.md#14-large-trace-pass)): the generated input matched its
pinned identity, and the 100,000-line run had complete accounting, no drops and a passing
`verify`. The resource-bound case,
`runfoil import strace large-100000.strace -o limit-a.json --max-events 50000`, ran twice:
exit 0 both times, exactly 50,000 events stored, 1 event and 1 line dropped, 51,065 input
lines and 6,543,619 bytes read, stop reason `limit_max_events`, truncated, capture and parse
partial, accounting identity true, `verify` pass, and the two evidence files byte-identical
(sha256 `003c43bd3b579712b06999b141de41a9f330b60660af0595618830462f849663`). `diagnose`
exited 0, stated partial coverage, rendered 200 findings with 958 suppressed under
`max_rendered_findings`, and rendered the incomplete-evidence finding RF-D009@e49994.

**15 malformed input** (45/0/0) ([results.md](lab/results/results.md#15-malformed-input-pass)):
import exit 0; of 22 lines, 1 blank, 18 parsed, 2 malformed and 1 dropped, so the accounting
identity holds; 18 events, of which 5 partial and 2 unknown system calls; 11 warnings
retained of 11; capture complete, parse partial. Two imports gave byte-identical evidence;
every line was classified as labelled; warnings and standard-error diagnostics contained no
input text; the over-long line was counted but not stored; no output contained a raw NUL
byte or invalid UTF-8; every analysis command and report format accepted the partial
evidence.

### 9.7 Why no confidence intervals

None are reported. The units are not a sample from any population of real runs: they are 15
hand-written or project-chosen traces, labelled by the tool's authors. An interval would
describe no population. With 4 positives and 6 (or 11) negatives, any interval would also be
too wide to support a decision.

### 9.8 Dataset results versus real incidents

Everything in this section is specific to the 15 lab scenarios. Performance on real
incidents was not measured: 0 real incidents, 0 recorded host traces and 0 live captures
were evaluated, so precision, recall and every other rate for real incidents are undefined.
Real `strace` output can contain forms that none of these inputs contain
([LIMITATIONS.md](../docs/LIMITATIONS.md#1-validation-status-of-this-candidate)).

## 10. Overhead and performance

### 10.1 Setup

| Item | Lab scenario 14 | Benchmark harness |
| --- | --- | --- |
| Command | `research/run-lab.sh --cli <cli-dir>/runfoil --quiet-host` | `research/bench/run-bench.sh --cli <cli-dir>/runfoil --out research/bench/results --work <scratch>/benchwork --note "release candidate tree 40ad6552; macOS arm64 host otherwise idle"` ([bench README](bench/README.md#release-candidate-results-development-host-quiet)) |
| Time of run (UTC) | started 2026-12-04T19:29:51Z | 2026-12-04T19:22:43Z to 19:27:32Z |
| Binary | sha256 `22466cbb…`; release profile and toolchain as in section 6.2 | same |
| Host | section 5 | section 5; 1-minute load average 4.55 at start, 2.21 at end |
| Inputs | `generate.py --lines 100000 --seed 1414` | `generate.py` at 10,000, 100,000 and 800,000 lines, seeds 1414 and 1415 |
| Timing boundary | Python `time.perf_counter()` from just before spawning `runfoil` (no wrapper) until `os.wait4` returns; standard output and error go to files | From just before spawning `/usr/bin/time -l` until it is reaped: starting the time tool and `runfoil`, reading inputs, computing, writing outputs (atomic and flushed for `-o` files) and exit ([bench README](bench/README.md#timing-boundary)) |
| Measurement tool | `os.wait4` rusage (`ru_maxrss`, bytes on macOS) | `/usr/bin/time -l` (maximum resident set size, bytes) |
| Warm-up and runs | no warm-up; 3 runs per command, all counted | 1 warm-up and 5 measured runs per command, round-robin |
| Statistic | median; every run recorded | median, min and max over measured runs; every sample recorded |
| File cache | inputs written moments before | inputs written or read moments before |

`SOURCE_DATE_EPOCH` was 1796342400 in the lab and 1796380000 in the benchmark, so evidence
is byte-identical across runs of the same harness. Every analysis command verifies the
evidence against its manifest first, so that cost is inside every row.

### 10.2 Lab scenario 14 (100,000 lines)

Input: 12,821,855 bytes, 100,000 lines, 97,984 events; evidence 109,384,583 bytes (8.531
bytes per input byte) ([results.md](lab/results/results.md#performance-scenario-14)).

| Command | Exit codes | Median s | Range s | Lines/s | MiB/s | Peak RSS median MiB |
| --- | --- | ---: | --- | ---: | ---: | ---: |
| `import strace` | 0, 0, 0 | 0.9614 | 0.9587 to 0.9712 | 104010.7 | 12.72 | 136.9 |
| `verify` | 0, 0, 0 | 0.3034 | 0.3018 to 0.3048 | 329561.3 | 40.3 | 196.7 |
| `diagnose --format json` | 0, 0, 0 | 0.3802 | 0.3802 to 0.3817 | 263033.4 | 32.16 | 243.1 |
| `report --format json` | 0, 0, 0 | 0.4914 | 0.4875 to 0.4917 | 203482.1 | 24.88 | 277.3 |

Ranges are the minimum and maximum of the three wall times in `performance.sizes` of
[results.json](lab/results/results.json). The lab reports lines/s and MiB/s of the trace for
every command, not events/s; events/s for the same input come from the benchmark
(section 10.3). The limit case (`--max-events 50000`) took 0.512 s per import, with peak RSS
72.4 MiB.

The 1,000,000-line size declared in scenario 14 was not run, so the 1M/100k import time
ratio is undefined (`null` in `results.json`).

### 10.3 Benchmark (10,000, 100,000 and 800,000 lines)

Datasets ([summary.md](bench/results/summary.md#datasets)):

| Lines | Side | Seed | Trace bytes | Events | Processes | Evidence bytes |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 10000 | left | 1414 | 1279051 | 9784 | 22 | 10880310 |
| 10000 | right | 1415 | 1281356 | 9796 | 23 | 10897506 |
| 100000 | left | 1414 | 12821855 | 97984 | 193 | 109384575 |
| 100000 | right | 1415 | 12826906 | 98022 | 195 | 109471818 |
| 800000 | left | 1414 | 102627168 | 717309 | 1328 | 804405095 |
| 800000 | right | 1415 | 102620278 | 717276 | 1307 | 804399792 |

Results, 5 measured runs each ([summary.md](bench/results/summary.md#results); every sample
in [samples.csv](bench/results/samples.csv)). Events/s is the input evidence's event count
(both sides for `diff`) divided by the median. "MiB/s in" is trace MiB/s for `import` and
evidence MiB/s otherwise. Every command returned its expected exit code and byte-identical
output on every run.

| Lines | Command | Median s | Min to max s | Events/s | MiB/s in | Peak RSS median, max (MiB) | Output MiB |
| ---: | --- | ---: | --- | ---: | ---: | --- | ---: |
| 10000 | import | 0.124 | 0.120 to 0.125 | 79.0k | 9.8 | 18.5, 18.6 | 10.4 |
| 10000 | verify | 0.037 | 0.036 to 0.037 | 268.0k | 284.2 | 24.0, 24.0 | 0.0 |
| 10000 | graph | 0.061 | 0.060 to 0.062 | 159.6k | 169.3 | 37.1, 37.2 | 1.8 |
| 10000 | diagnose | 0.044 | 0.044 to 0.044 | 222.2k | 235.7 | 30.3, 30.3 | 0.4 |
| 10000 | diff | 0.107 | 0.106 to 0.107 | 183.4k | 194.5 | 68.0, 68.1 | 3.2 |
| 10000 | fingerprint | 0.044 | 0.044 to 0.044 | 222.6k | 236.1 | 34.4, 34.5 | 0.0 |
| 10000 | report | 0.062 | 0.061 to 0.063 | 158.7k | 168.3 | 39.2, 39.3 | 0.3 |
| 10000 | export | 0.095 | 0.094 to 0.100 | 103.4k | 109.6 | 40.3, 40.3 | 9.1 |
| 100000 | import | 1.036 | 1.033 to 1.088 | 94.6k | 11.8 | 136.8, 136.8 | 104.3 |
| 100000 | verify | 0.326 | 0.322 to 0.327 | 300.6k | 320.0 | 196.5, 196.5 | 0.0 |
| 100000 | graph | 0.508 | 0.503 to 0.518 | 192.9k | 205.4 | 315.8, 315.8 | 18.5 |
| 100000 | diagnose | 0.407 | 0.404 to 0.414 | 240.7k | 256.3 | 243.0, 243.1 | 0.4 |
| 100000 | diff | 1.056 | 1.047 to 1.070 | 185.6k | 197.6 | 514.6, 514.7 | 31.5 |
| 100000 | fingerprint | 0.415 | 0.414 to 0.417 | 235.8k | 251.1 | 285.6, 285.7 | 0.0 |
| 100000 | report | 0.540 | 0.534 to 0.551 | 181.3k | 193.0 | 277.2, 277.2 | 0.3 |
| 100000 | export | 0.844 | 0.830 to 0.851 | 116.1k | 123.6 | 332.6, 332.7 | 88.7 |
| 800000 | import | 7.413 | 7.385 to 7.440 | 96.8k | 13.2 | 969.8, 969.9 | 767.1 |
| 800000 | verify | 2.327 | 2.317 to 2.331 | 308.3k | 329.7 | 1411.2, 1411.2 | 0.0 |
| 800000 | graph | 3.235 | 3.210 to 3.243 | 221.8k | 237.2 | 1827.1, 1827.4 | 70.6 |
| 800000 | diagnose | 2.958 | 2.952 to 2.967 | 242.5k | 259.4 | 1749.4, 1749.4 | 0.4 |
| 800000 | diff | 7.660 | 7.571 to 8.015 | 187.3k | 200.3 | 2900.3, 2900.3 | 225.8 |
| 800000 | fingerprint | 2.981 | 2.968 to 3.420 | 240.7k | 257.4 | 1990.7, 1990.8 | 0.0 |
| 800000 | report | 3.732 | 3.715 to 3.744 | 192.2k | 205.5 | 1749.4, 1749.5 | 0.4 |
| 800000 | export | 6.124 | 6.112 to 6.139 | 117.1k | 125.3 | 1749.3, 1749.4 | 651.5 |

Import throughput in lines/s: 80.7k at 10,000 lines, 96.5k at 100,000 and 107.9k at
800,000. Process start floor (`runfoil --version`, no input): median 0.004 s, peak RSS
2.6 MiB over 5 runs ([summary.md](bench/results/summary.md#process-start-floor)). The
benchmark's `report` row uses `--format markdown`; the lab's uses `--format json`.

The lab and benchmark medians for the same 100,000-line input (for example `import`
0.961 s and 1.036 s) come from different timing boundaries and repetition schemes and are
not interchangeable. Their evidence sizes differ by 8 bytes (109,384,583 and 109,384,575),
which is consistent with the evidence recording different source file names
(`large-100000.strace` and `left.strace`).

### 10.4 Scaling and memory

Time exponents k in time ∝ events^k between 100,000 and 800,000 lines ranged from 0.93
(`graph`) to 1.00 (`diagnose`, `diff`, `export`); no superlinear flag (k > 1.20) was raised
([summary.md](bench/results/summary.md#scaling)). Peak RSS per input byte at 800,000 lines
was 9.91 for `import` (per trace byte) and 1.84 to 2.59 per evidence byte for the analysis
commands (`verify` 1.84, `diff` 1.89, `diagnose`, `report` and `export` 2.28, `graph` 2.38,
`fingerprint` 2.59). The highest peak RSS was `diff` at 800,000 lines, 2900.3 MiB. The
analysis commands read and parse the whole evidence file
([MEASUREMENTS.md](../docs/engineering/MEASUREMENTS.md#d-import-peak-memory)), so their
memory grows with the evidence; it is bounded only through the input limits
(`--max-input-bytes` default 256 MiB, `--max-events` default 2,000,000, the evidence size
budget and the 1 GiB evidence read limit)
([bench README](bench/README.md#interpreting-results-and-known-limits),
[LIMITATIONS.md](../docs/LIMITATIONS.md#5-importer-strace-text-parser)).

An earlier measurement outside the harness, on an earlier tree, recorded `import` peak RSS
at 800,000 lines of 2,620,964,864 bytes before the streaming bundle writer and 1,016,823,808
bytes after it ([MEASUREMENTS.md](../docs/engineering/MEASUREMENTS.md#d-import-peak-memory)).
The 969.8 MiB in the table above is the value measured for the candidate binary.

### 10.5 Not measured

* **Cold starts were not measured.** Dropping the OS file cache needs root, which the
  harness never uses. The "first run" column of [summary.md](bench/results/summary.md#results)
  is a warm-up run with cached inputs, not a cold start
  ([bench README](bench/README.md#cold-starts)).
* **Live tracing overhead is unavailable.** `runfoil doctor` reported capture `unavailable`
  ("live capture with strace requires Linux; no tracer was found"), and a probe
  `runfoil capture -o probe.json -- /bin/sh -c 'exit 0'` exited 5 with
  `error[tracer_not_found]` ([summary.md](bench/results/summary.md#live-tracing-overhead)).
  LIMITATIONS.md notes that ptrace stops the program at every system call, so
  system-call-heavy programs can run many times slower
  ([LIMITATIONS.md](../docs/LIMITATIONS.md#9-live-capture)). The harness's Linux branch
  later ran on a GitHub-hosted runner and measured the overhead there
  ([Appendix B](#appendix-b-linux-pass-2026-12-05)).
* **1,000,000 lines on the candidate.** Not run by the lab (default sizes) or by the
  benchmark (largest default size 800,000, chosen because of the 1 GiB evidence read limit).
  The 1M probe in `bench/results-provisional/limit-1m/` is labelled **provisional** (shared
  host) and was made with a different binary (sha256 prefix `e856fa6b`); it is not used
  here ([bench README](bench/README.md#provisional-results-development-host)).
* **Other hosts and Linux.** All timings in sections 1 to 12 come from one macOS arm64
  host. macOS and Linux numbers are not directly comparable (different tools and RSS
  accounting); the Linux numbers of [Appendix B](#appendix-b-linux-pass-2026-12-05) come from a
  shared 2-core runner.

## 11. Privacy

What the default CLI removes before anything is persisted
([PRIVACY.md](../docs/PRIVACY.md#2-what-is-redacted-before-persistence)): I/O payload
buffers (replaced by their length), environment values in exec environment arrays (names
kept), values of secret-named options and key-value pairs, URL user-information secrets,
credential header values and known token shapes. Findings are built only from paths,
endpoints, program, system call, errno and signal names, IDs, exit statuses and byte counts;
argument vectors, environment values and payloads are never rendered in findings
([PRIVACY.md](../docs/PRIVACY.md#5-what-the-outputs-contain)). PRIVACY.md states that
Runfoil has no network code and no telemetry; this evaluation did not test that claim
separately.

Evidence from this evaluation:

* Lab scenario 13: 0 marker hits in 133 files, 16 values redacted (section 9.6).
* The acceptance runner (gate 10, 61 of 61 checks) and the test suite plant a dummy marker
  in an argument, a configuration-file read and an HTTP header and check that no output
  contains it ([PRIVACY.md](../docs/PRIVACY.md#5-what-the-outputs-contain)).
* The tracked-file secret scan on tree `40ad6552` reported 0 findings in 410 files (gate 08).
* Lab and benchmark results are sanitized before publication (section 4.8). This report
  uses only placeholders for host paths, does not reproduce the scenario 13 marker, and
  quotes no raw trace lines.

Residual risk. Redaction is pattern-based: secrets in unrecognized shapes or positions,
encoded or split secrets, host names in trace content, paths (which reveal user names unless
`--redact-home` is used), endpoints, timestamps and payload lengths remain
([PRIVACY.md](../docs/PRIVACY.md#6-residual-risk)). Eleven privacy items from the final
re-check (V4-01 to V4-11, rated low or info) are open
([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#36-final-re-check-v4)). The earlier
coverage record found secret-redaction branches that no test executed; on the candidate the
redaction modules miss 20 and 16 production lines (section 6.5). The
raw trace and `inspect --source` output are never redacted, by design.

## 12. Limitations

* **Labels are not independent.** The tool, its documentation, the lab labels and the lab
  runner were written by the same AI agents. Four label fields were changed after the tool
  existed, three of them to accept the tool's behavior (section 4.7). Agreement with these
  labels is not correctness.
* **Tiny, synthetic sample.** 15 diagnosis units, 4 of them positive; 18 hand-written inputs
  plus one generated trace; no recorded host trace, no live capture, no real incident
  (section 9.8). The positives exercise four of the nine diagnostic rules (RF-D002 to
  RF-D005); no lab scenario labels a root cause for a failed exec (RF-D001), resource
  exhaustion (RF-D008) or a failed child (RF-D007)
  ([DETECTION_ENGINE.md](../docs/DETECTION_ENGINE.md#rule-catalog)).
* **Metric definitions.** TP needs only one matching root cause per run (scenario 05).
  Citation completeness and unlisted deviations are advisory, and 5 advisory checks did not
  pass.
* **No Linux in this report.** For the evaluated tree the primary target was not executed;
  Linux-only code was only compiled and clippy-checked. The later Linux pass
  ([Appendix B](#appendix-b-linux-pass-2026-12-05)) ran on GitHub-hosted `ubuntu-24.04`
  x86_64 runners only; Linux arm64, other distributions and kernels, and confinement
  (containers, seccomp, AppArmor, SELinux) remain untested
  ([LIMITATIONS.md](../docs/LIMITATIONS.md#1-validation-status-of-this-candidate)).
* **One host, one session.** Timings come from one macOS arm64 machine. `--quiet-host` and
  the benchmark note are operator statements; the benchmark recorded a 1-minute load average
  of 4.55 at its start. Cold starts and live overhead were not measured on it, and the
  1M-line size was not run on the candidate.
* **Short fuzzing, partial coverage data.** The candidate-tree fuzz session ran 120 s per
  target on one host with one seed; the trace targets executed fewer than 20,000 inputs each.
  The candidate coverage figures omit 7 raw profiles that `llvm-profdata` could not merge
  (sections 6.4 and 6.5).
* **Test stability.** The candidate's test suite passed three times (gate 04 on 1.99.1,
  gate 07 on 1.88.0, and the coverage run); flakiness was measured only on an earlier tree
  (section 6.3).
* **Review.** The security review was done by AI agents; no independent human review and no
  independent re-check of the wave-4 fixes is recorded; 20 low or info findings are open
  (section 3.3).
* **Not exercised.** Graphviz, HTML and Markdown renderers; root and set-ID programs; file
  systems other than APFS, HFS+ and exFAT images
  ([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#8-blind-spots)).
* **Distribution.** Runfoil is licensed MIT OR Apache-2.0 (chosen by the maintainer on
  2026-12-05) but not published; the candidate archives are local
  ([SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#5-dependency-and-supply-chain-review)).

## 13. Future work

1. Done on 2026-12-05 on GitHub-hosted `ubuntu-24.04` x86_64 runners
   ([Appendix B](#appendix-b-linux-pass-2026-12-05)): `scripts/live-gate.sh`, the archive smoke
   test, the lab and the benchmark harness with live tracing overhead. Still open: the same
   on Linux arm64, other distributions and kernels, and under container, seccomp, AppArmor
   or SELinux restrictions; a full benchmark run on a quiet Linux host.
2. Done on 2026-12-05: CI, including the MSRV job, ran on GitHub-hosted runners
   (run 47531918371, every job passed).
3. Evaluate on traces recorded from real programs, labelled by people who did not write the
   tool, with the labels frozen before any run; enlarge the positive and negative sets;
   define a population before reporting intervals.
4. Report deviation detection against exhaustive labels, so that an FP rate is defined.
5. Run the 1,000,000-line size on the candidate, and measure cold starts as root.
6. Longer fuzz campaigns on a dedicated host, including on Linux; cover the remaining gaps
   of the evidence gate and loader and the redaction modules. (Coverage on Linux was
   measured on 2026-12-05: [Appendix B](#appendix-b-linux-pass-2026-12-05).)
7. Commission an independent human code and security review, including a re-check of the
   wave-4 fixes; resolve or document the 20 open items.
8. Proposals after 0.1.0 (keyed or signed manifests, other capture backends, more system
   calls, distribution packages) are listed in [ROADMAP.md](../docs/ROADMAP.md); none is
   committed.

## 14. References

Project documents:

* Lab: [README](lab/README.md), [scenario index](lab/scenarios/INDEX.md),
  [results.md](lab/results/results.md), [results.json](lab/results/results.json),
  [run-lab.sh](run-lab.sh)
* Benchmarks: [README](bench/README.md), [summary.md](bench/results/summary.md),
  [results.json](bench/results/results.json), [samples.csv](bench/results/samples.csv)
* Linux pass (Appendix B): [lab results.md](lab/results-linux-ci/results.md),
  [lab results.json](lab/results-linux-ci/results.json),
  [benchmark summary.md](bench/results-linux-ci/summary.md),
  [benchmark results.json](bench/results-linux-ci/results.json),
  [benchmark samples.csv](bench/results-linux-ci/samples.csv)
* Engineering: [BASELINE.md](../docs/engineering/BASELINE.md),
  [MEASUREMENTS.md](../docs/engineering/MEASUREMENTS.md),
  [VERIFICATION.md](../docs/engineering/VERIFICATION.md),
  [SUPPLY_CHAIN.md](../docs/engineering/SUPPLY_CHAIN.md), receipts in
  [2026-12-04-rc](../docs/engineering/receipts/2026-12-04-rc/summary.tsv)
* Security and limits: [SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md),
  [THREAT_MODEL.md](../docs/security/THREAT_MODEL.md), [PRIVACY.md](../docs/PRIVACY.md),
  [LIMITATIONS.md](../docs/LIMITATIONS.md)
* Design: [ARCHITECTURE.md](../docs/ARCHITECTURE.md),
  [DETECTION_ENGINE.md](../docs/DETECTION_ENGINE.md), [ROADMAP.md](../docs/ROADMAP.md)

External:

* strace(1), Linux manual page: <https://man7.org/linux/man-pages/man1/strace.1.html>
* ptrace(2), Linux manual page: <https://man7.org/linux/man-pages/man2/ptrace.2.html>
* wait4(2), Linux manual page: <https://man7.org/linux/man-pages/man2/wait4.2.html>
* libFuzzer, LLVM documentation: <https://llvm.org/docs/LibFuzzer.html>
* Source-based code coverage, Clang documentation:
  <https://clang.llvm.org/docs/SourceBasedCodeCoverage.html>
* CycloneDX 1.5 JSON reference: <https://cyclonedx.org/docs/1.5/json/>
* RustSec advisory database: <https://rustsec.org/> and
  <https://github.com/RustSec/advisory-db>

## Appendix A. Number provenance

| Numbers | Command (from `<repo>`) | Input | Sanitized result |
| --- | --- | --- | --- |
| Lab status, checks, mission verdicts and per-scenario observations (sections 1, 8, 9.6) | `research/run-lab.sh --cli <cli-dir>/runfoil --quiet-host` | `research/lab/scenarios/*` (section 7) | [results.md](lab/results/results.md), [results.json](lab/results/results.json) |
| Diagnosis confusion counts and rates (sections 1, 9.1 to 9.4) | same | units of scenarios 01 to 11 | `metrics` in [results.json](lab/results/results.json) |
| Lab performance (section 10.2) | same | `large-100000.strace` from `generate.py --lines 100000 --seed 1414` | `performance` in [results.json](lab/results/results.json) |
| Benchmark (sections 1, 10.3, 10.4) | `research/bench/run-bench.sh --cli <cli-dir>/runfoil --out research/bench/results --work <scratch>/benchwork --note "…"` | `generate.py` datasets, seeds 1414 and 1415 | [summary.md](bench/results/summary.md), [results.json](bench/results/results.json), [samples.csv](bench/results/samples.csv) |
| Gates (section 6.3) | commands in [summary.tsv](../docs/engineering/receipts/2026-12-04-rc/summary.tsv) | tree `40ad6552` | logs in [2026-12-04-rc](../docs/engineering/receipts/2026-12-04-rc/summary.tsv) |
| Binary identity (section 6.2) | `scripts/build-release.sh`; sha256 and size as recorded by both harnesses | tree `40ad6552` | [results.md](lab/results/results.md#run), [summary.md](bench/results/summary.md#environment) |
| Earlier fuzzing, coverage and import memory (sections 6.4, 6.5, 10.4) | commands in MEASUREMENTS.md | earlier tree (`Cargo.lock` `fcd31c33…`) | [MEASUREMENTS.md](../docs/engineering/MEASUREMENTS.md) |
| Candidate fuzz session (section 6.4) | CI fuzz job steps, 120 s per target, in MEASUREMENTS.md A.8 | tree `40ad6552`, committed seeds and regression inputs | [MEASUREMENTS.md A.8](../docs/engineering/MEASUREMENTS.md#a8-release-candidate-session-code-tree-40ad6552) |
| Candidate coverage (section 6.5) | `cargo llvm-cov` commands in MEASUREMENTS.md B.4 | tree `40ad6552`, workspace tests | [MEASUREMENTS.md B.4](../docs/engineering/MEASUREMENTS.md#b4-release-candidate-run-code-tree-40ad6552) |
| Security review counts (sections 3.3, 9.5, 11) | review rounds described there | candidate and earlier trees | [SECURITY_REVIEW.md](../docs/security/SECURITY_REVIEW.md#2-summary) |

## Appendix B. Linux pass (2026-12-05)

After this report was written, the CI workflow (`.github/workflows/ci.yml`) ran on
GitHub-hosted `ubuntu-24.04` x86_64 runners (Ubuntu 24.04.5 LTS, kernel 7.0.0-1018-aws, 2
cores, strace 6.8, Yama `ptrace_scope` 1, rustc 1.99.1). The final run, 47531918371 on
commit `3b91f4b` (code tree `df34bc29`), passed every job. That tree is later than the tree
`40ad6552` evaluated above, and the Linux binaries are not the binary of section 6.2, so
these results add to sections 1 to 12 and do not replace their numbers. The full record is
[VERIFICATION.md](../docs/engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05); the
numbers below are copied from it and from the committed result files.

| Item | Result | Source |
| --- | --- | --- |
| Tests | 1145 passed, 0 failed with rustc 1.99.1; 1145 passed with the MSRV 1.88.0. macOS arm64 runs 1143; the 2 extra tests are Linux-only. | VERIFICATION.md |
| Coverage | cargo-llvm-cov 0.9.2: lines 95.51 %, regions 95.12 %, functions 93.77 % | VERIFICATION.md |
| Release archives | `x86_64-unknown-linux-gnu` and static `x86_64-unknown-linux-musl`; both licensed archives passed the archive smoke test, 10 of 10 steps, including offline acceptance (61 passed, 0 failed) and the README quickstart with the extracted binary | VERIFICATION.md |
| Live capture gate | `scripts/live-gate.sh` passed 27 of 27 checks three times: with a binary built in the job and with the `bin/runfoil` of each archive. Cases: `doctor` (ready), `true`, `sh -c 'exit 7'`, a timeout, a `SIGQUIT` interrupt, Runfoil killed with `SIGKILL` (the tracer died with it, no process was left) and stale-spool removal; every evidence file verified | VERIFICATION.md |
| Lab | 15 pass, 0 fail, 0 blocked; 15 mission assertions hold. The inputs are the same synthetic scenario traces; no live capture is involved | [results.md](lab/results-linux-ci/results.md) |
| Benchmark, `--quick` (10,000 lines) | `import` median 0.383 s (25.6k events/s), `verify` 0.071 s | [summary.md](bench/results-linux-ci/summary.md) |
| Live tracing overhead | `shell-io-loop` (20,000 iterations): 0.085 s direct, 7.593 s under `runfoil capture` (×89.5); the tracer's wall time was 2.152 s for 160,111 events, the rest is importing the trace and writing the bundle. `shell-exec-loop` (300 iterations): 0.090 s direct, 0.799 s captured (×8.85) | [summary.md](bench/results-linux-ci/summary.md#live-tracing-overhead) |
| Reproducibility | The Linux binaries were byte-identical across three independent runner jobs. The same target built on macOS is not byte-identical to the Linux build | VERIFICATION.md |
| Fuzzing (run 47552079047, later the same day) | 6 targets, 300 s each, AddressSanitizer: 14,904,806 executions, 0 crashes, 0 timeouts; every committed seed and regression input replayed with exit 0. The same run repeated every other job with the results above | VERIFICATION.md, row 82 |
| Public repository (run 47557962530) | Every job repeated on the same code, fuzzing included: 1145 tests passed, both archives 10 of 10 smoke steps, live gate 27 of 27, lab 15 of 15, 27,822,582 fuzzing executions with 0 crashes | VERIFICATION.md, row 86 |

Runs 47531918371 and 47552079047 ran in the repository's pre-publication copy; their logs
are not public, and the committed receipts hold their result lines. The runner is a shared
2-core virtual machine, so the timings are indicative only and not comparable with
section 10. Still not evaluated: Linux arm64; other distributions, kernels,
containers and seccomp, AppArmor or SELinux restrictions; traces recorded from real
applications; real incidents; cold starts.

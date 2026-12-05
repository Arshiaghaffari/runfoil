# Runfoil: supporting evidence

This document gathers, in one place, what Runfoil 0.1.0 is, what was built, how it was
evaluated, what the evaluation found and what it does not show. It adds no new
measurements: every number is copied from a committed record that is linked next to it,
and each of those records names the command, the source tree and the receipt behind it.

| | |
| --- | --- |
| Repository | <https://github.com/Arshiaghaffari/runfoil> |
| Release | [`v0.1.0`](https://github.com/Arshiaghaffari/runfoil/releases/tag/v0.1.0) (archives for Linux x86_64 and macOS arm64, with SHA-256 checksums, package receipts and SBOMs) |
| CI workflow | [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [runs](https://github.com/Arshiaghaffari/runfoil/actions/workflows/ci.yml) |
| Verification record | [docs/engineering/VERIFICATION.md](docs/engineering/VERIFICATION.md) |
| Technical evaluation report | [research/REPORT.md](research/REPORT.md) |
| Security review | [docs/security/SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md) |
| Threat model | [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md) |
| License | MIT OR Apache-2.0 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)) |

## 1. The defensive problem

When a program fails or behaves unexpectedly on a Linux host, a system call trace is often
the most direct record of what it did: which files it tried to open, which programs it
started, where it connected, and what the kernel answered. In practice such traces are
handled as loose text files. They are hard to read at scale, easy to alter without
anyone noticing, and they routinely contain secrets: command-line tokens, environment
values, file contents and HTTP headers. Conclusions drawn from them ("the service failed
because the configuration was missing", "this run behaved differently from last week's")
are usually not tied back to the lines that support them.

Runfoil addresses that gap for administrators, incident responders and detection
engineers who work from `strace` output:

* evidence is redacted **before** it is written, so secrets in the trace do not reach the
  evidence, reports or exports;
* evidence carries a detached SHA-256 manifest and is verified before every analysis, so an
  altered file is refused instead of analyzed;
* every finding, diagnosis, difference and baseline deviation cites the events, and through
  them the raw input lines, that support it;
* a root cause is never stated as more than `correlated`, because a trace records what the
  kernel returned, not why a program failed.

Runfoil is an investigation aid. It does not block, contain or detect malware, it is not an
endpoint agent, and a deviation from a baseline is not by itself evidence of compromise
([README](README.md#what-runfoil-does-and-does-not-do)).

## 2. Technical contributions

What 0.1.0 implements, with the document that specifies each part:

| Part | What it does | Specification |
| --- | --- | --- |
| strace importer | Parses `strace` text output (ideally `-f -ttt -T -y`) into a versioned evidence document (`runfoil-evidence/1`) and accounts for every input line: parsed, blank, tracer message, malformed or dropped. Bounded by documented limits. | [EVIDENCE_MODEL.md](docs/EVIDENCE_MODEL.md) |
| Redaction before write | Removes I/O payloads, environment values and secret-looking arguments (profile `runfoil-redact/1`) before anything is written, so the manifest digest covers only redacted bytes. | [PRIVACY.md](docs/PRIVACY.md) |
| Integrity | Detached manifest (`runfoil-manifest/1`) with SHA-256, length and counts, written as the commit point of a bundle. Analysis reads the file once and verifies and parses the same bytes. Integrity, structure, completeness and provenance are reported separately; provenance is always `not_established`. | [INTEGRITY.md](docs/INTEGRITY.md) |
| Derived identity | Capture IDs are derived from the input digest, the parse limits and the redaction policy (`runfoil-capture-id/1`), so the same input and options give the same ID on every machine. | [ARCHITECTURE.md](docs/ARCHITECTURE.md#design-rules) |
| Runtime reconstruction | Descriptor tables, working directories, path resolution, endpoints and process roles, turned into semantic operations. | [ARCHITECTURE.md](docs/ARCHITECTURE.md) |
| Rules and diagnosis | A catalog of 15 rules: 9 failure diagnoses (missing files, permission denials, missing libraries, failed connections, resource exhaustion, abnormal exits, children that failed to start, incomplete evidence) and 6 security-relevant behaviors (execution from temporary directories, sensitive file access, configuration changes, new files, credential changes, writable and executable memory). Severity and confidence are kept separate; root causes are at most `correlated`. | [DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md) |
| Comparison | A normalization profile (`runfoil-norm/1`) under which different PIDs, descriptors, timestamps and temporary names are not changes; semantic diff, behavioral fingerprints and explicit baselines with typed deviations. | [BASELINES.md](docs/BASELINES.md) |
| Live capture (Linux) | Runs a program under an `strace` subprocess in its own process group, with a private spool, timeouts, output limits, interrupt handling and cleanup; the result is ordinary evidence. Needs no root and changes no host policy. | [CAPTURE.md](docs/CAPTURE.md) |
| Outputs | Terminal, Markdown, static HTML and JSON reports, a JSONL export, and published JSON Schemas for every machine-readable format. | [OUTPUTS.md](docs/OUTPUTS.md), [`schemas/`](schemas/) |
| Acceptance runner | `runfoil-acceptance` drives a given `runfoil` binary through 61 offline checks against the packaged fixtures and schemas. | [ACCEPTANCE.md](docs/ACCEPTANCE.md) |
| Release engineering | Archives with an allowlist of members, normalized metadata, package receipts and third-party license texts; binaries reproducible byte for byte per build-host type. | [RELEASING.md](docs/engineering/RELEASING.md), [SUPPLY_CHAIN.md](docs/engineering/SUPPLY_CHAIN.md) |

No claim of novelty is made. Each part is an engineering choice documented with its
reasons in [docs/adr/](docs/adr/).

## 3. Research methodology

The full method is in [research/REPORT.md](research/REPORT.md), section 4. In short:

* **Lab.** 15 synthetic scenarios ([research/lab/scenarios/](research/lab/scenarios/)), each
  with a hand-written trace and an `expected.json` of predeclared labels: normal startup,
  missing configuration, permission denied, missing dependency, failed and successful
  loopback connections, expected and additional children, a configuration modification, two
  application versions, incomplete input, altered evidence, a planted dummy credential, a
  large trace and malformed input. One command runs every scenario against a given binary
  in a minimal, network-free environment and judges mandatory and advisory checks
  ([lab README](research/lab/README.md)).
* **Diagnosis accuracy.** Root-cause assertions are compared with the labels (category,
  target, errno, confidence and anchor line) and counted as true and false positives and
  negatives, with abstentions and blocked runs reported separately.
* **Pass/fail properties.** Altered evidence must be refused (exit 3), the planted
  credential must appear in no output, malformed and large inputs must give bounded,
  deterministic results.
* **Performance.** A benchmark harness ([research/bench/](research/bench/)) measures
  import, verification and analysis on generated traces of 10,000 to 800,000 lines, and
  live tracing overhead on Linux.
* **Gates.** Format, lint, tests (also with the MSRV), coverage, documentation, advisory and
  license checks, SBOMs, secret scanning, fuzzing, archive smoke tests and the live capture
  gate, each recorded with its command and receipt in
  [VERIFICATION.md](docs/engineering/VERIFICATION.md).
* **Sanitization.** Every committed result replaces paths, user and host names with
  placeholders and is checked by `scripts/secret-scan.py` before it is written.

**Validity limits.** The labels were written by the same AI agents that wrote the tool
(section 9), on hand-written traces. The lab measures agreement with project-authored labels,
not accuracy on real incidents. No real incident and no trace recorded from a production
host was evaluated.

## 4. Reproducible experiments

Every experiment can be rerun from a source checkout or an extracted release archive:

```sh
# Offline acceptance (61 checks) against a built binary
runfoil-acceptance --cli "$(command -v runfoil)" --fixtures fixtures/acceptance --schemas schemas

# The README quickstart, verbatim (see docs/QUICKSTART.md)
# Lab: 15 synthetic scenarios, results.json and results.md in DIR
research/run-lab.sh --cli "$(command -v runfoil)" --out DIR

# Benchmarks (add --quick for the short Linux run)
research/bench/run-bench.sh --cli "$(command -v runfoil)" --out DIR

# Live capture gate (Linux, authorized host, strace installed)
scripts/live-gate.sh "$(command -v runfoil)"

# Rebuild a release archive and compare it with the published one
scripts/build-release.sh --target-dir "$W/target"
scripts/package.sh --target-dir "$W/target" --out "$W/dist" --source-id "$(git rev-parse 'v0.1.0^{tree}')" --strict
```

The lab and benchmark harnesses need only `bash` and `python3` (standard library). Rebuilding
an archive needs the pinned toolchain (`rust-toolchain.toml`) and reproduces the binaries
byte for byte on the same kind of build host ([RELEASING.md](docs/engineering/RELEASING.md#reproducing-an-archive)).

## 5. Results

### 5.1 Tests and CI (Linux x86_64, primary target)

GitHub-hosted `ubuntu-24.04` x86_64 runners (Ubuntu 24.04.5 LTS, strace 6.8, Yama
`ptrace_scope` 1). Run [47531918371](https://github.com/Arshiaghaffari/runfoil/actions/runs/47531918371)
on code tree `df34bc29`, rows 68 to 80 of
[VERIFICATION.md](docs/engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05):

| Gate | Result |
| --- | --- |
| Tests, Rust 1.99.1 | 70 test targets, 1145 passed, 0 failed, 0 ignored |
| Tests, MSRV 1.88.0 | 1145 passed, 0 failed |
| Coverage (`cargo llvm-cov`) | lines 95.51 %, regions 95.12 %, functions 93.77 % |
| `cargo audit`, `cargo deny` | 1617 advisories checked, 142 crates, no warning; advisories, bans, licenses and sources ok |
| SBOM (CycloneDX) | valid; `runfoil` 66 components, `runfoil-acceptance` 95; every component licensed |
| Secret scan of tracked files | 0 findings |
| Archives (`x86_64-unknown-linux-gnu`, static `x86_64-unknown-linux-musl`) | archive smoke test 10 of 10 steps each, including offline acceptance (61 passed, 0 failed) and the README quickstart with the extracted binary |
| Live capture gate | 27 of 27 checks, with a binary built in CI and with the `bin/runfoil` of each archive |
| Lab (static binary) | 15 pass, 0 fail, 0 blocked |
| Reproducibility | Linux binaries byte-identical across three independent runner jobs |

Fuzzing: CI run [47552079047](https://github.com/Arshiaghaffari/runfoil/actions/runs/47552079047) (manual dispatch on the release branch, which also repeated every
other job with the same results) fuzzed all 6 targets for 300 s each with AddressSanitizer:
14,904,806 executions, 0 crashes, 0 timeouts, and every committed seed and regression input
replayed with exit 0 (row 82). Earlier, on macOS, 120 s per target gave 8,495,389
executions and 0 crashes (row 25).

The release commit is tested again by the CI run of the `main` branch that built the
published Linux archives; the release notes name that run.

### 5.2 macOS arm64

The full local gate set passed on code tree `df34bc29` (rows 63 to 67): 1143 tests (the two
Linux-only tests do not apply), acceptance 61 of 61, secret scan 0 findings, audit and deny
clean, and binaries byte-identical across build directories. Live capture is not available
on macOS; `runfoil capture` exits 5 with `error[tracer_not_found]`.

### 5.3 Lab and accuracy (macOS arm64, release-candidate tree `40ad6552`)

From [research/REPORT.md](research/REPORT.md#1-abstract): 15 of 15 scenarios passed; 518 of
518 mandatory checks passed and 5 of 25 advisory checks did not. Root-cause attribution on
the primary set of 10 labelled runs: TP 4, FP 0, FN 0, TN 6, no abstention. All five
altered-evidence cases were refused with exit 3; the planted dummy credential was found in
none of the 133 output files scanned. Importing an 800,000-line trace took a median of
7.413 s (96.8k events/s, peak RSS 969.8 MiB). These counts measure agreement with the
project's own labels on synthetic traces, not field accuracy.

### 5.4 Live tracing overhead (Linux, indicative)

From [Appendix B](research/REPORT.md#appendix-b-linux-pass-2026-12-05) on a shared 2-core
runner: a shell I/O loop took 0.085 s directly and 7.593 s under `runfoil capture` (the
tracer itself took 2.152 s for 160,111 events; the rest is importing and writing the
evidence); an exec loop took 0.090 s and 0.799 s. Live capture is for diagnosis runs, not
for production hot paths.

## 6. Security findings and remediation

The security review ([SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md)) ran in four
rounds against the threat model: an initial review through four lenses (resource use and
input handling, file system and process lifecycle, redaction and privacy, conclusions), an
adversarial re-verification with regression hunters, a final re-check, and four fix waves
with regression tests.

| Severity | Fixed | Partially fixed | Documented residual | Refuted | Open | Total |
| --- | --- | --- | --- | --- | --- | --- |
| high | 8 | 0 | 0 | 0 | 0 | 8 |
| medium | 23 | 6 | 1 | 0 | 0 | 30 |
| low | 55 | 9 | 1 | 0 | 14 | 79 |
| info | 23 | 3 | 2 | 3 | 6 | 37 |
| not rated | 1 | 0 | 0 | 0 | 0 | 1 |
| **Total** | **110** | **18** | **4** | **3** | **20** | **155** |

No critical, high or medium finding is open. The 20 open items are low or informational
risks accepted for 0.1.0 and listed with their reasons in section 3.6 of the review. These
are findings of the project's own review of its own code; none was assigned a CVE, none
concerns a third-party product, and no vulnerability report has been received. The review
also records one incident during development, a `kill` sent to a PID that was not spawned
by the agent (nothing was signalled; section 7), and its blind spots (section 8).

Supply chain: dependencies are locked, checked by `cargo audit` and `cargo deny`, and the
CI action pins were resolved against their upstream tags
([SUPPLY_CHAIN.md](docs/engineering/SUPPLY_CHAIN.md)). Before publication the whole Git
history (every commit tree, commit message and pull request text) was scanned for
credentials, private paths, host names and personal data with no finding
([SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md#6-secret-and-history-scan)).

Vulnerabilities in Runfoil are reported privately through GitHub's private vulnerability
reporting ([SECURITY.md](SECURITY.md)).

## 7. Evidence integrity and privacy controls

In the tool:

* Redaction runs before evidence is written; the manifest digest covers only redacted bytes.
  Raw input lines are shown only on request (`inspect --source`), only after the input
  file's SHA-256 matches the digest recorded at import, and with a warning that they are
  not redacted.
* Every analysis command verifies evidence against its manifest first and refuses altered
  or invalid evidence with exit 3. `--allow-unverified` never overrides a mismatch.
* Output files are created with mode `0600` whatever the umask, published atomically
  through a temporary file (except on file systems without hard links, where creation is
  exclusive but not atomic), and an existing file is never replaced without `--force`
  ([CLI_REFERENCE.md](docs/CLI_REFERENCE.md#output-files)).
* Runfoil runs no daemon, opens no network connection and sends no telemetry.
* Live capture runs as the invoking user, needs no root, and never changes `ptrace_scope`,
  seccomp, SELinux, AppArmor or container settings.

Limits of these controls: the manifest digest is unkeyed, so verification shows consistency
with the supplied manifest, not who produced it; redaction is pattern-based and can miss a
secret in an unexpected form; evidence still contains paths, endpoints and program names and
must be handled as sensitive ([PRIVACY.md](docs/PRIVACY.md), [LIMITATIONS.md](docs/LIMITATIONS.md)).

In the project's own records: committed receipts and results are sanitized (no home paths,
user names or host names), and the same scanner that guards the source tree checks them.

## 8. Known limitations

* Live capture is Linux-only and was tested only on GitHub-hosted Ubuntu 24.04 x86_64
  runners with strace 6.8. Other distributions, kernels, Linux arm64, containers and
  seccomp, AppArmor or SELinux confinement are untested.
* The parser is validated on synthetic, hand-written traces and on the live gate's captures
  of small programs, not on traces of real applications or real incidents.
* Root causes are correlations, never proof.
* Provenance is not established (unkeyed digests, no signatures).
* Redaction is pattern-based.
* Paths are resolved lexically, without the file system.
* Builds reproduce byte for byte only on the same kind of build host.
* The release archives are not signed.

The full list, with reasons and affected outputs: [LIMITATIONS.md](docs/LIMITATIONS.md).

## 9. AI-assisted engineering

The codebase, tests, fixtures, lab, benchmarks, documentation and reports were produced by
AI coding agents (Anthropic's Claude, running as Claude Code with sub-agents) from an empty
directory, following a maintainer's written mission, starting on 2026-12-04
([BASELINE.md](docs/engineering/BASELINE.md), [research/REPORT.md](research/REPORT.md#49-ai-assistance)).
The security review, its verification and the fixes were also performed by AI agents
([SECURITY_REVIEW.md](docs/security/SECURITY_REVIEW.md#attribution)). The maintainer set the
mission and made the release decisions: the license, publishing the repository, the release
form and the security reporting channel. No human code review is recorded.

Consequences for readers:

* Because the tool, its documentation, the lab labels and the lab runner share authors, an
  error common to all of them would not be detected by the evaluation.
* The evidence for each claim is the recorded, reproducible gate, not authorship. Rerun the
  gates in section 4 before relying on a result.
* An independent review would add confidence; none has been done.

## 10. What this document does not claim

No CVE was assigned to or found by this work. There is no independent audit, endorsement,
certification or external recognition. The project has one maintainer and no other
contributors to date. No adoption or field use is claimed. Every number above is a recorded
measurement on the named source tree and platform; nothing was estimated or extrapolated.

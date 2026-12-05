# Changelog

All notable changes to Runfoil are recorded here. Every change to a persisted or
machine-readable format must add a migration note to the entry that introduces it
([CONTRIBUTING.md](CONTRIBUTING.md)).

## [0.1.0] — 2026-12-05

First release. Licensed under MIT OR Apache-2.0 (`LICENSE-MIT`, `LICENSE-APACHE`).
Verified on Linux x86_64 (GitHub-hosted `ubuntu-24.04` runners, live capture included) and
macOS arm64 ([docs/engineering/VERIFICATION.md](docs/engineering/VERIFICATION.md)).

### Added

**Commands** (`runfoil`, see [docs/CLI_REFERENCE.md](docs/CLI_REFERENCE.md)):

| Command | Purpose |
| --- | --- |
| `capture` | Run a program under `strace` (Linux) and write redacted evidence plus its manifest. Executed against strace 6.8 by the live gate (`scripts/live-gate.sh`) on Linux x86_64. |
| `import strace` | Import existing `strace` text output as evidence plus manifest |
| `inspect` | Capture summary, accounting and processes, or one event with its raw source lines (`--source`) |
| `verify` | Verify evidence against its detached manifest: integrity, structure, completeness, provenance |
| `diagnose` | Ranked rule-based findings and diagnoses with supporting events |
| `report` | Investigation report as Markdown, terminal text, static HTML or JSON, optionally with a baseline comparison |
| `export` | Native JSONL export |
| `graph` | Process and resource graph as JSON or Graphviz DOT |
| `diff` | Behavior-by-behavior comparison of two captures |
| `fingerprint` | Behavioral fingerprint, optionally compared with another capture or a saved fingerprint |
| `baseline create`, `baseline inspect`, `baseline compare` | Explicit baselines from chosen, verified evidence |
| `rules` | The rule catalog |
| `doctor` | Platform and live-capture readiness (read-only) |
| `version` | Tool version and every format, profile and algorithm version |
| `completions` | Shell completion scripts for bash, zsh and fish |

Exit codes: 0 success; 1 differences or deviations found; 2 usage or operational error;
3 verification failed or evidence refused; 4 capture stopped early or the tracer failed
(partial evidence); 5 tracer unavailable, ptrace denied or launch failed. The traced
program's exit status is never Runfoil's exit code.

**Formats** (all version 1; JSON Schemas, draft 2020-12, in `schemas/` with examples in
`schemas/examples/`):

| Format | Description | Schema |
| --- | --- | --- |
| `runfoil-evidence/1` | Evidence document | `evidence.v1.schema.json` |
| `runfoil-manifest/1` | Detached manifest, SHA-256 over the exact evidence file bytes | `manifest.v1.schema.json` |
| `runfoil-verify/1` | Verification report | `verify.v1.schema.json` |
| `runfoil-diagnosis/1` | Ranked findings and diagnoses | `diagnosis.v1.schema.json` |
| `runfoil-rules/1` | Rule catalog | `rules.v1.schema.json` |
| `runfoil-graph/1` | Process and resource graph | `graph.v1.schema.json` |
| `runfoil-diff/1` | Semantic diff | `diff.v1.schema.json` |
| `runfoil-fingerprint/1` | Fingerprint document, algorithm `runfoil-fp/1` | `fingerprint.v1.schema.json` |
| `runfoil-baseline/1` | Baseline, content digest `runfoil-baseline-content/1` | `baseline.v1.schema.json` |
| `runfoil-report/1` | Report JSON | `report.v1.schema.json` |
| `runfoil-export/1` | JSONL export (one record per line) | `export.v1.schema.json` |
| `runfoil-inspect/1` | Inspection JSON | documented in `docs/OUTPUTS.md` |

Defined by the CLI and documented in `docs/CLI_REFERENCE.md`: `runfoil-doctor/1`,
`runfoil-version/1`, `runfoil-fingerprint-comparison/1`, `runfoil-baseline-comparison/1`,
`runfoil-baseline-inspection/1`.

**Profiles and algorithms:** normalization profile `runfoil-norm/1`
([docs/BASELINES.md](docs/BASELINES.md), [ADR 0003](docs/adr/0003-normalization-profile.md)),
redaction profile `runfoil-redact/1` ([docs/PRIVACY.md](docs/PRIVACY.md)), capture-ID
derivation `runfoil-capture-id/1` ([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md),
[ADR 0001](docs/adr/0001-evidence-identity.md)), fingerprint algorithm `runfoil-fp/1`,
manifest digest SHA-256 over the exact file bytes, rule set version 2 with 15 rules
(RF-D001 to RF-D009, RF-B001 to RF-B006,
[docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md)).

**Libraries:** `runfoil-core`, `runfoil-strace`, `runfoil-evidence`, `runfoil-runtime`,
`runfoil-analysis`, `runfoil-compare`, `runfoil-report` and `runfoil-capture`
([docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)). They are not published to crates.io
(`publish = false`).

**Tooling and test material:**

* Offline acceptance runner `runfoil-acceptance` (`crates/runfoil-acceptance`), which drives
  a given `runfoil` binary over the packaged fixtures ([docs/ACCEPTANCE.md](docs/ACCEPTANCE.md)).
* Synthetic acceptance fixtures with hand-written labels (`fixtures/acceptance/`) and 15
  synthetic lab scenarios (`research/lab/scenarios/`). None of them is a real host trace.
* `scripts/check-export.py` (export validation and `_bulk` body), `scripts/live-gate.sh`
  (Linux live gate).
* Packaging: `scripts/build-release.sh` (release build with build-host paths remapped),
  `scripts/package.sh` (allowlisted, reproducible candidate archive with checksum and
  receipt; refuses without a license unless `--local-unlicensed`, and refuses a licensed
  build while any linked component lacks a license text; texts that a component does not
  ship are supplied under `packaging/third-party-licenses/`),
  `scripts/smoke-archive.sh` (checksum, members, extraction, content scan, acceptance and
  quickstart from the extracted archive) and `scripts/secret-scan.py` (content scanner with
  an allowlist for synthetic data).
* `research/run-lab.sh` (lab scenarios) and `research/bench/run-bench.sh` (benchmarks),
  both `bash` and the Python 3 standard library only.
* CI workflow (`.github/workflows/ci.yml`): formatting, lints, tests, documentation, MSRV,
  dependency audit and license policy, coverage, SBOM, content scan, release builds and
  archives for `x86_64-unknown-linux-gnu` and `x86_64-unknown-linux-musl` with acceptance,
  smoke test, live gate, lab and benchmark, and a live gate job. The runs for this release
  are recorded in `docs/engineering/VERIFICATION.md`.

**Documentation:** README with use cases, an architecture overview, a quickstart that is
run verbatim, the recorded verification results, the research methodology and a statement
on AI-assisted engineering; installation, quickstart, CLI reference, capture, evidence
model, integrity, detection engine, baselines, outputs, integrations, privacy, limitations,
threat model, roadmap, architecture and four ADRs. The source repository also has
`SUPPORTING_EVIDENCE.md` (problem, contributions, method, results, security findings,
limits and AI assistance in one place) and the technical evaluation report
`research/REPORT.md`; neither is packed into the archives.

**Release assets:** one archive per target (`x86_64-unknown-linux-gnu`, static
`x86_64-unknown-linux-musl`, `aarch64-apple-darwin`) with its `.sha256` file and package
receipt, `SHA256SUMS`, CycloneDX SBOMs per target, both license files and the third-party
license texts of each archive.

### Changes since earlier development builds

Nothing has been released, but evidence, baselines and fingerprints written by earlier
development builds of this candidate may exist. These changes affect them.

**Evidence and core**

* The capture ID is derived from the input digest, every parse limit and the redaction
  policy (`runfoil-capture-id/1`), and `verify` recomputes it. Evidence from builds that
  used the digest-only ID fails with `inconsistent_metadata`; re-import it.
* Every JSON document Runfoil writes or prints (evidence, manifest, verification report,
  baselines, fingerprints, diffs, reports, export) is hardened JSON: DEL, C1 controls,
  line and paragraph separators and every Unicode format character are written as
  `\uXXXX` escapes. Decoded values, and therefore baseline `content_sha256`, are unchanged.
* Argument vectors have hard ceilings of 65,536 elements and 1 MiB per string
  (`schema_violation` beyond them), and `verify` checks that every argument stays within the
  parse limits the evidence records (`inconsistent_metadata` otherwise).
* `verify` rejects evidence whose process records are not numbered `p1`, `p2`, … in
  document order (`schema_violation`). Evidence written by `runfoil import strace` or
  `runfoil capture` is unaffected; hand-edited files may not be.
* The bundle writer streams the evidence into a temporary file instead of holding its text
  in memory. The evidence owner measured `import` peak RSS on an 800,000-line synthetic
  trace (about 800 MB of evidence) at about 2.6 GB before and 1.0 GB after
  (`docs/engineering/MEASUREMENTS.md`, section D).
* The writer refuses evidence larger than 1 GiB, the read limit of `verify` and the
  analysis commands, while writing it (`evidence_too_large`; the message gives a lower
  bound of the size). It checks its own commit (`concurrent_writer`); racing `--force`
  writers may all fail.
* With `--force`, an import or capture that fails while writing the evidence
  (`evidence_too_large`, `write_failed`, or a directory at the output path) no longer
  uncommits the existing bundle.
* On file systems without hard links (exFAT, FAT, some network shares), writes without
  `--force` fall back to exclusive creation at the final name, which is exclusive but not
  atomic ([docs/INTEGRITY.md](docs/INTEGRITY.md)).
* `try_build_manifest` refuses a manifest larger than 64 KiB (`malformed_manifest`), as
  `parse_manifest` does.
* `verify` checks event notes (only the 18 codes of `EVENT_NOTE_CODES`, sorted and unique),
  `exec_events`, `tasks` and source spans (at most two per event) against the evidence
  model, and requires `accounting.truncated`, `stop_reason` and completeness to agree
  (`truncated` exactly when `stop_reason` is not `eof`). Event notes (18 per event),
  completeness reasons (64), live argument vectors (4,096 elements), live tracer options
  (256) and the counts bounded by the persisted limits are checked before the document is
  parsed into memory. Hand-edited evidence that breaks these rules now fails `verify`
  ([docs/INTEGRITY.md](docs/INTEGRITY.md) sections 5 and 11).
* The bundle writer refuses an evidence path that does not end in a literal file name
  (`x/`, `x/.`, `//`, `/./`) with `invalid_output` before anything is staged or removed.
* Output files (evidence, manifest, and every `-o` output) get mode `0600`, and the capture
  spool directory `0700` with its file `0600`, whatever the umask: when the umask removed
  bits, even the owner's, Runfoil sets them again (`fchmod` on the new file, `chmod` on the
  new directory). Under a umask that removes the owner's bits (such as `0400`, `0700` or
  `0777`), earlier builds wrote files their owner could not read; `import` then failed with
  a false `concurrent_writer` but left a bundle that verified once made readable, and
  `capture` failed with `spool_error` and left a spool directory that neither cleanup nor
  the stale-spool sweep could remove.
* The bundle writer reports `concurrent_writer` only for a change it observed: another file
  (by device and inode), or none, at the manifest path, or evidence that is gone or has
  other content. Device and inode tell apart only files that exist at the same time: a
  replacement created after the original was deleted can reuse its inode (Linux file
  systems do so at once). The byte comparison still detects a replacement with other
  content; one with identical bytes is not detected, and a withdrawn manifest can then take
  that replacement with it. This needs two writers racing on the same output path
  ([docs/INTEGRITY.md](docs/INTEGRITY.md), step 4). When it cannot read back its own manifest or evidence to check the commit
  (a permission or I/O error), it removes its manifest and fails with `write_failed`
  ("cannot read back … to check the bundle just written: …; its manifest was removed, so
  this bundle was not committed").
* `verify` checks that a `limit_*` stop reason agrees with the evidence's own limits and
  accounting (`inconsistent_metadata` otherwise): `limit_max_events` requires
  `events_total` equal to `limits.max_events` and at least one dropped line and dropped
  event; `limit_max_input_bytes` requires `bytes_read` equal to `limits.max_input_bytes`;
  `limit_max_evidence_bytes` requires at least one dropped line. Evidence written by
  `import strace` or `capture` is unaffected; hand-edited evidence that relabels a complete
  import as stopped by a limit now fails.

**strace import and capture**

* Import keeps every argument within the parse limits it records. Evidence that failed
  `verify` with `inconsistent_metadata` because of redaction growth, flag sets over
  `max_elements`, long flag tokens or symbols, or non-UTF-8 strings near the cap verifies
  after re-import. Limits above 65,536 elements or 1 MiB strings are lowered and recorded
  lowered.
* Orphaned or mismatched resumes of extended-attribute calls get payload redaction.
* Live-capture argument elements cut at 4096 bytes get the URL and token tail rules.
* Under `--redact-home`, non-UTF-8 path arguments are home-redacted and stay bytes.
* Import no longer writes evidence whose parent links form a cycle: a
  `superseded by execve` line or a late clone return that contradicts the recorded process
  tree is not applied and raises the warning and completeness reason `identity_conflict`
  (`completeness.parse` is then `partial`). Instances folded into another one no longer
  count toward `max_processes`.
* More redaction (profile `runfoil-redact/1`, [docs/PRIVACY.md](docs/PRIVACY.md)
  section 2): program output interleaved into a payload record of the trace stream,
  socket option values of `setsockopt`/`getsockopt` printed as text, orphaned
  `<... execve resumed>` fragments, secret pairs nested in another option value
  (`--set=password=VALUE`), credential options between the shell words of command strings
  (`sh -c`), header values inside quoted strings, `keytool`/`jarsigner` and `openssl`
  password options, and stricter `key=value`, URL user-information and cut-string rules.
* The import truncation warning now says `input was read up to byte N (the line that
  reached the limit is included in that count but was not stored)` (after a read error:
  `input was read up to byte N`), instead of `the evidence covers the first N bytes`.
* Live capture handles every catchable signal whose default action would end Runfoil
  (`SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`, `SIGUSR1`, `SIGUSR2`, `SIGALRM`, `SIGVTALRM`,
  `SIGPROF`, `SIGXCPU`, `SIGXFSZ`, and on Linux `SIGIO` and `SIGPWR`) as an interrupt
  (completion `interrupted`, exit 4); a signal ignored at startup stays ignored. On
  `Ctrl-Z` Runfoil stops itself with the default `SIGTSTP` action instead of `SIGSTOP`.
* Live capture imports the spool through its own read descriptor, opened before the tracer
  starts (`O_NOFOLLOW | O_NONBLOCK | O_NOCTTY`), so a spool swapped for a FIFO or link
  cannot hang or redirect the import. A tracer message that follows a partial line of the
  traced program on standard error is recognized and never forwarded.

**Runtime, analysis and graph**

* Library and file keys for opens through a symbolic link are the kernel-resolved path
  (for example `/usr/lib/x86_64-linux-gnu/libc.so.6` instead of
  `/lib/x86_64-linux-gnu/libc.so.6`), so baselines from earlier builds show
  `missing_behavior` and `new_dependency` for such loads. Library probes are satisfied by a
  load through a symbolic-link soname.
* A pending non-blocking connect followed by `connect(...) = -1 EISCONN` on the same
  descriptor is now completed instead of pending, so fingerprints and baselines change for
  such traces and baselines from earlier builds report a changed outcome.
* Graph: a connect edge whose outcome was resolved by a later `getsockopt(SO_ERROR)` or
  `EISCONN` connect has relation `derived` (was `direct`).
* Records that are ambiguous after PID reuse are left unattributed: RF-D009 (rule version
  2) cites them, and graph edges anchored on them have relation `unknown`.
* Findings show the recorded path argument next to derived or `-y`-resolved paths, name
  unknown exec images in statements and labels, and no longer read an inherited image
  across an elided executable-chain entry.
* A pending non-blocking connect is resolved by `getsockopt(SO_ERROR)` reporting an error,
  by `SO_ERROR` 0 only after the descriptor was recorded writable (`poll`, `select` or
  `epoll` readiness) or carried data, or by a later `EISCONN` connect. RF-D005 treats an
  established connection to another address of the same host on the same port as an
  address fallback, and one to another host only as a possible fallback; a connect that
  returns `EISCONN` never counts as a connection to the address it names.
* `pidfd_send_signal` senders: the runtime names the PID behind the descriptor
  (`Op::pidfd_target`, from a `pid:N` annotation or the descriptor table), and RF-D006
  and the graph use it.
* RF-D006 senders: a group kill (`kill(-N)`, `kill(0)`) reaches the instances that the
  recorded `setsid`/`setpgid`/`setpgrp` calls and spawns place in that group; a kill sent
  to a child before its first record counts (the instance is alive from the clone or fork
  that returned its PID); a call counts only after the delivery of the same signal before
  the last one (an earlier, handled delivery consumed it). A signal the kernel sent
  (`SI_KERNEL`, `POLL_*`, `SI_TIMER`) is stated as sent by the kernel, never as a fault.
  The graph draws no `signaled` edge for a group kill.
* Reflink clones (`ioctl` `FICLONE`, `FICLONERANGE`, `BTRFS_IOC_CLONE`,
  `BTRFS_IOC_CLONE_RANGE`) are reads of unknown size: RF-B002 reports a completed clone of
  a sensitive file (its prerequisites now include `syscall:ioctl`), RF-D007 counts it as
  work, and the graph has a read edge for it.
* RF-B003 (rule version 2) counts as a confirmed configuration modification, each at
  confidence at most `derived`: a completed open with `O_TRUNC` and without `O_CREAT` (any
  access mode; not `O_PATH` or `O_TMPFILE`), "O_TRUNC truncation"; a creating `O_TRUNC`
  open (`creat`, or `O_CREAT` without `O_EXCL`) of a path the trace shows existing just
  before it; and a completed reflink clone (`FICLONE`, `FICLONERANGE`, `BTRFS_IOC_CLONE`,
  `BTRFS_IOC_CLONE_RANGE`) into the file ("reflink clone of unknown size", whether or not
  the source resolved). They were reported as "write-capable open (no write observed)",
  not a modification (info), although the graph drew a `wrote` edge for the clone. A
  recorded change (write, truncate, rename onto, unlink, chmod, chown) keeps its confidence
  next to them. A creating `O_TRUNC` open of a path the trace does not show existing before
  is reported as "created or truncated (unknown which)" (info) instead of "not a
  modification". The modification statement lists only change kinds (no longer
  `write-capable open` or `created-or-truncated open`). Finding text names an in-kernel
  transfer's or clone's destination and source
  (`copy_file_range of 100 bytes to /etc/x from /tmp/y (fd 4)`), where it read
  `to /etc/x -> /tmp/y`. Migration: diagnoses and reports of traces with such opens or
  clones of configuration files show a changed RF-B003 severity, confidence, title and
  statement.
* RF-B002 classifies a sensitive recorded path argument behind a `chroot` (an open of
  `/etc/shadow` that resolves to `/srv/jail/etc/shadow`) at confidence at most `derived`,
  shown as `(<category>; path argument <arg>)`.
* A root cause is at most a `hypothesis` when a successful exec of another program or an
  abnormal termination of a child came between the failure and the termination, or when
  the failing path has a `..` that was resolved lexically; each is listed under
  `alternatives` ([docs/DETECTION_ENGINE.md](docs/DETECTION_ENGINE.md#root-cause-policy)).
  The `correlated` root-cause sentence and its assumption say so. A connection failure
  with a possible fallback is a weak candidate; one with an address fallback on the same
  host is never a root cause.
* RF-D007 counts input under `/dev` and from other processes' `/proc` entries as work.

**Reports and CLI**

* Diagnosis headers in text, Markdown and HTML reports and in `runfoil diagnose` state the
  observation and root-cause confidence separately
  (`severity high, observation verified, root cause correlated`).
* Process tables show `? (image unknown)` for a successful exec whose image is not known.
* `--redact-home` also hides home user names in export event arguments and process
  executables when the runtime resolved them.
* `scripts/check-export.py` uses a fixed dangerous-character table (`DANGEROUS_RANGES`)
  instead of Python's `unicodedata`.
* `runfoil diff` refuses capture ID collisions (`capture_id_collision`, exit 3).
* An unreadable or non-regular manifest is exit 2 (`unreadable_input`) for every analysis
  command, not exit 3.
* `import strace` and `capture` refuse evidence file names over 241 bytes (manifest name
  over 255 bytes) before doing any work.
* `fingerprint --compare` decides whether its argument is a saved fingerprint by examining
  only the top-level `format` member of a JSON object. A file larger than 1 MiB that starts
  as a saved fingerprint is refused with `too_large` (exit 2) instead of being read as
  evidence without a manifest.
* `baseline create` refuses a baseline that would be larger than 64 MiB, the most
  `baseline inspect` and `baseline compare` read (`limit_exceeded`, exit 2), before
  anything is written. `baseline inspect` labels the source count
  `(not covered by the content digest)`.
* `inspect --source` accepts a longer raw input (prefix match) only when the evidence is
  both truncated and stopped before `eof`.
* `export --redact-home` also rewrites an AF_UNIX `sun_path` (of `connect`, `bind`,
  `sendto`, and `msg_name` of `sendmsg`/`recvmsg`), including a relative one, against the
  resolved endpoint, so a home user name never appears in it.
* Analysis commands name the refused file: `error[<code>]: evidence <path> failed
  verification; refusing to analyze it: ...`, followed by one indented line per further
  error.
* `scripts/check-export.py` checks `finding_id` (form `<rule_id>@<event_id>` or
  `<rule_id>@capture`, optionally `#<n>`; its own `rule_id`; unique) and the schema types
  of `rule_version`, `kind`, `severity`, `confidence`, `title`, `statement` and
  `coverage_limited`. It does not hold records in memory, and streams `--bulk` to a private
  temporary file that becomes the output only when the whole export is valid.
* The `invalid_output` message for an output that is one of the command's inputs no longer
  contains a run of 22 spaces.

**Packaging, scripts and research tools**

* `scripts/package.sh --source-id` verifies that every packed file is byte-identical to the
  recorded git tree ([docs/engineering/SUPPLY_CHAIN.md](docs/engineering/SUPPLY_CHAIN.md)).
* License detection is stricter and tied to the license declared in `Cargo.toml`: an
  archive is redistributable only with a non-empty `LICENSE`, `LICENCE` or `COPYING`
  (optionally `.md` or `.txt`) at the repository root, or a `LICENSE-<ID>` for an ID of the
  declared license.
* `THIRD_PARTY_LICENSES.txt` has a second part, and the SBOM has entries, for the Rust
  standard library components (and, for `*-linux-musl`, the C runtime) that the toolchain
  links into the binary.
* With `--target`, `package.sh` packs `TARGET-DIR/<target>/release/runfoil` and falls back
  to the host build in `TARGET-DIR/release` only when the target is the host; a
  `*-linux-musl` binary must be static (no program interpreter).
* `scripts/build-release.sh` resolves a relative `--target-dir` against the current
  directory and checks the binary for build-host paths with
  `scripts/secret-scan.py --only forbidden-literal` (python3 is required); an absolute
  `--forbid` value matches only as a whole path prefix.
* `scripts/live-gate.sh` inspects and signals only its own sleep processes (a 60-second
  sleep with an argument unique to the run), and the CI `live-gate` job builds and tests
  its own binary.
* `scripts/live-gate.sh` kills a leftover tracer (a process whose command line names a file
  in the gate's private spool parent) only if the invoking user owns it
  (`[ -O /proc/PID ]`); processes of other users are never listed, so never killed.
* `packaging/secret-scan-allowlist.txt` has reasoned entries for two documented synthetic
  examples, the URL user-information shape in `docs/PRIVACY.md` and the `--redact-home` join
  example's user in `docs/OUTPUTS.md`, so the scan of the tracked files is clean.
* The lab and bench runners record the binary under test as `<cli-dir>/<basename>` with
  its size and SHA-256, never by its absolute path, and scan rendered results with
  `scripts/secret-scan.py`; `research/run-lab.sh` creates `--work` if it is missing.
* `packaging/runfoil_archive.py` reports a malformed archive or receipt as a failure
  message instead of a Python traceback.
* `runfoil-acceptance` refuses fixtures, schemas, raw inputs and `--cli` that are not
  regular files or exceed the limit (64 MiB for inputs, 1 GiB for the binary), with exit 2.
* `scripts/build-release.sh` passes `-oso_prefix <target dir>` to the linker for Apple
  targets, so the macOS binaries no longer depend on the build directory: the linker
  computed `LC_UUID`, and with it the ad-hoc code signature, over object-file paths in the
  target directory. It refuses a target directory whose path contains a comma.
  Reproducibility holds per build-host type: a `x86_64-unknown-linux-musl` build on macOS
  and one on Linux differ, because Cargo mixes the host triple into the metadata of build
  scripts, proc macros and every crate that depends on them, and each host's `rust-lld`
  records its own version string.
* `scripts/live-gate.sh` starts each background capture with `SIGINT` and `SIGQUIT` reset
  to their default actions (`env --default-signal`, or `python3` when that option is
  missing). A non-interactive shell starts background jobs with both ignored, and Runfoil
  keeps a signal ignored at startup ignored, so the `quit` case could not interrupt the
  capture; without either launcher the case is reported as not run.
* CI: the release-candidate job also builds, packages and smoke-tests the static
  `x86_64-unknown-linux-musl` archive, and runs the live gate with the binary from each
  archive, the lab with the static binary and a quick benchmark that includes the live
  tracing overhead. The test, MSRV and coverage jobs use `--no-fail-fast`. The coverage job
  makes raw profiles that tests wrote under a restrictive umask readable before merging
  them.

**Profile identifiers.** The redaction rules and the capture-ID preimage changed during
development, but the identifiers stay `runfoil-redact/1` and `runfoil-capture-id/1`.
Nothing has been released, so these are kept as the first published definitions. This
includes the redaction rule extensions listed above: evidence imported by an earlier
development build carries the same profile identifier but may hold values the current
rules redact, so re-import it. Any change to the rules after the first release gets a new
identifier ([docs/PRIVACY.md](docs/PRIVACY.md) section 2).

### Migration notes

* This is the first release. No earlier released Runfoil format exists, so there are no
  legacy readers. Re-create evidence, baselines and fingerprints written by development
  builds (see above).
* Readers accept exactly version 1 of each format. Any other format name or version is
  rejected with a typed error (`unsupported_evidence_version`,
  `unsupported_manifest_version`, `unsupported_version`, `unknown_profile`,
  `incompatible`), never reinterpreted or upgraded.
* Fingerprints and baselines record their normalization profile and options; comparisons
  with different options or profiles are refused (`options_mismatch`, `unknown_profile`,
  `incompatible`). A future profile will require re-creating baselines from retained evidence
  files ([ADR 0003](docs/adr/0003-normalization-profile.md#migration-cost)).

### Known limitations

* Live capture was executed only on GitHub-hosted `ubuntu-24.04` x86_64 runners (strace
  6.8, Yama `ptrace_scope` 1). Other distributions, kernels, Linux arm64 and confined
  environments (containers, seccomp, LSM policies) are untested.
* The parser has been validated on synthetic, hand-written traces and on the live gate's
  captures of small programs; no recorded trace of a real application was imported in
  testing.
* Byte-for-byte reproducibility holds per build-host type: the same target built on
  another kind of host gives other bytes.
* Provenance is not established (unkeyed digests); redaction is pattern-based.

The complete list is in [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

# Limitations

This page collects the known limits of Runfoil 0.1.0 in one place: what a trace cannot show,
what the parser and the runtime reconstruction approximate, what the comparison and capture
features do not cover, and how far this candidate has been validated. Each item links to the
document that specifies the behavior. Where a limit is reached at run time, Runfoil reports
it (completeness reasons, `coverage_limited` flags, "N more not shown", runtime notes)
instead of hiding it.

Items marked with an HTML comment `<!-- verify-after-fix: ID -->` describe behavior added for
a finding of the internal review (IDs as in
[security/THREAT_MODEL.md](security/THREAT_MODEL.md)). They describe the code as written and
must be re-checked against the release binary before a release.

## 1. Validation status of this candidate

| Item | Status |
| --- | --- |
| Platforms executed | Linux x86_64, on GitHub-hosted `ubuntu-24.04` runners in CI (run 47557962530, 2026-12-05, the same code as tree `df34bc29`; [record](engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)), and macOS arm64, locally: build, test suite, offline import, verification and analysis on both; live capture on Linux only. Linux arm64 and other systems: not built and not tested. |
| Linux x86_64 (primary target) | Built natively by the CI workflow (`.github/workflows/ci.yml`) on GitHub-hosted `ubuntu-24.04` x86_64 runners (Ubuntu 24.04.5 LTS, kernel 7.0.0-1018-aws, 2 cores) for `x86_64-unknown-linux-gnu` and the static `x86_64-unknown-linux-musl`, with rustc 1.99.1. There 1145 tests passed, 0 failed; line coverage was 95.51 % (regions 95.12 %, functions 93.77 %); both licensed archives passed the archive smoke test (10 of 10 steps, including offline acceptance, 61 passed, 0 failed, and the README quickstart with the extracted binary); and the 15 lab scenarios passed. Only that runner type was tested: other distributions and kernels were not. |
| Live capture | `scripts/live-gate.sh` passed 27 of 27 checks against strace 6.8 on those runners (Yama `ptrace_scope` 1), three times in the final run: with a binary built in CI and with the `bin/runfoil` of each Linux archive. It covers `runfoil doctor`, a clean exit, a non-zero exit of the traced program, a timeout, an interrupt with `SIGQUIT`, Runfoil killed with `SIGKILL` (the tracer dies with it) and removal of the stale spool by the next capture. Not tested: containers, seccomp, AppArmor or SELinux restrictions, other `ptrace_scope` values, and programs other than `true`, `sh` and `sleep`. The test suite also exercises capture with fake tracers (POSIX `sh` scripts). |
| Parser input | Validated on synthetic, hand-written traces (the acceptance fixtures in `fixtures/acceptance/`, the 15 lab scenarios in `research/lab/scenarios/` and test inputs) and on the live gate's strace 6.8 captures of small programs (`true`, `sh`, `sleep`). No trace recorded from a real application has been imported in testing. Real strace output can contain forms these inputs do not. |
| Minimum Rust version | 1.88 is declared. Rust 1.88.0 built the whole workspace from an empty target directory and passed the test suite in a local run on macOS arm64, on an earlier state of this tree (`docs/engineering/MEASUREMENTS.md`, section C, in the source repository), and again on the release candidate (1143 tests passed, 0 failed; `docs/engineering/VERIFICATION.md`, row 13). The CI `msrv` job repeats the check on Linux: on a GitHub-hosted `ubuntu-24.04` runner it passed with Rust 1.88.0 (1145 tests passed, 0 failed; row 70). The candidate was built with 1.99.1. |
| Integrations | The Splunk and Elasticsearch/OpenSearch recipes were checked only as local transformations of sample records; nothing was ingested into a live instance ([INTEGRATIONS.md](INTEGRATIONS.md)). |
| Reproducible builds | Byte-identical per build-host type only. The Linux binaries were identical across three independent CI runner jobs; the macOS binaries are identical across build directories (`scripts/build-release.sh` passes `-oso_prefix` to the linker). Builds of the same target on different host types (for example the musl binary built on macOS and on Linux) differ: Cargo mixes the host triple into the metadata of build scripts, proc macros and their dependents, and each host's `rust-lld` records its own version string. |
| Distribution | Licensed MIT OR Apache-2.0. Version 0.1.0 is published as the GitHub release `v0.1.0`: archives with SHA-256 checksum files, package receipts, CycloneDX SBOMs and the license texts, but no signatures (a checksum shows that a download matches the published file, not who built it), no distribution packages and no crates.io packages. |

## 2. What a system call trace cannot show

* **Causality.** A trace records what the kernel returned, not why a program behaved as it
  did. Root-cause statements are at most `correlated`, often `hypothesis`, never `verified`
  ([DETECTION_ENGINE.md#confidence-classes](DETECTION_ENGINE.md#confidence-classes)).
* **Intent and requiredness.** Whether a missing file was required, whether an error was
  expected, and what a program meant to do are not in the trace.
* **Content.** Payloads are redacted to their length before storage, so file contents, error
  message texts and network data are not available to analysis.
* **Activity without system calls.** Memory-mapped I/O, computation, and anything done by
  processes the tracer never attached to leave no evidence. `capture: complete` means every
  observed process has a recorded termination, not that every descendant was traced
  ([EVIDENCE_MODEL.md#completeness](EVIDENCE_MODEL.md#completeness)).
* **Order across tasks.** Event order is source order; it is not a causal order across tasks,
  and wall-clock order needs timestamps.
* **Absence in partial evidence.** In a capture that is not complete, a missing event is not
  evidence that the behavior did not happen. Findings and comparisons mark such cases
  `coverage_limited`.

## 3. Integrity and trust

* **Provenance is not established.** The manifest digest is an unkeyed SHA-256. Anyone who can
  replace the evidence file can also write a matching manifest. There are no signatures or
  keyed digests in version 1 ([INTEGRITY.md#6-what-a-passing-verification-proves--and-what-it-does-not](INTEGRITY.md#6-what-a-passing-verification-proves--and-what-it-does-not)).
* **Baselines are not trust.** A baseline's content digest is unkeyed too. A baseline built
  from a compromised or misconfigured run treats that behavior as expected
  ([BASELINES.md#6-integrity-is-not-trust](BASELINES.md#6-integrity-is-not-trust)).
* **Fingerprints are digests, not signatures.** Equal fingerprints mean equal normalized
  behavior sets under one profile, nothing about who produced either run.
* **Consistency checks are not authentication.** `verify` checks that a `limit_*` stop
  reason agrees with the evidence's recorded limits and accounting, but anyone who rewrites
  both the evidence and its unkeyed manifest can make them agree.
  `accounting.input_bytes` (the input size taken before reading) is not compared with
  `bytes_read`: an input that grows while it is imported legitimately ends with
  `input_bytes` below `bytes_read`.

## 4. Redaction

Redaction (`runfoil-redact/1`) is pattern-based. Secrets in unrecognized shapes or positions,
personal data in paths (home-directory user names are kept by default), endpoints, payload
lengths and timestamps remain. `inspect --source` prints raw lines unredacted. Details and
recommendations: [PRIVACY.md#6-residual-risk](PRIVACY.md#6-residual-risk).

* **Encoded and split secrets.** A secret in Base64, hex or URL-encoded form is replaced
  only when its surrounding text matches a rule, and a secret split across system calls or
  arguments is not recognized.
* **Host names in trace content** stay: the `nodename` of a `uname` result,
  `sethostname`/`setdomainname` arguments, and host names in paths and addresses (RP-M5).
* **`--redact-home` and relative components.** `--redact-home` works on the recorded text.
  A user name recorded only as a relative path component stays in the evidence as recorded:
  after `chdir("/home")` then `chdir("alice")`, in `openat(AT_FDCWD, "../alice/x", …)` from
  a directory under `/home`, or in `openat` on a `/home` descriptor with `alice/x`. The
  importer does not guess. The trace does not record the starting working directory, and a
  `..` taken after a symbolic link can lead outside `/home`, so treating such a component
  as a user name could replace names that are not user names. When the working directory
  or descriptor path is known, every path the runtime derives is redacted. Diagnoses,
  reports, graphs and the export then show `[USER]`, including the export's event arguments
  and process executables, where exactly the components the runtime path shows as `[USER]`
  are replaced. Only the evidence file and `runfoil inspect --event` still show the
  recorded argument. While the working directory is still unknown, the runtime keeps the
  path relative (`./../alice/x`), and diagnoses, reports, graphs and exports show it as
  recorded (RP-M1).
  <!-- verify-after-fix: RP-M1 -->

## 5. Importer (strace text parser)

Specified in [EVIDENCE_MODEL.md#importer-limitations](EVIDENCE_MODEL.md#importer-limitations).

* **Unprefixed, then prefixed lines.** A trace whose first lines have no task prefix and whose
  later lines use `[pid N]` prefixes keeps the unprefixed lines on task `0`; they are not
  merged with the later task IDs. Such traces arise, for example, when strace adds
  `[pid N]` prefixes only once a second process is traced.
* **Thread exec.** When a non-leader thread calls `execve`, the kernel gives it the leader's
  task ID. The importer pairs the thread's `execve` with the leader's resumed line through
  strace's `+++ superseded by execve in pid N +++` line, so the exec is one completed event
  of the same instance ([EVIDENCE_MODEL.md](EVIDENCE_MODEL.md#process-identity-rules),
  identity rule 7). Without that line (for example when it was filtered out), the thread's
  exec stays an `attempted` partial event and the leader's resumed line becomes an
  `orphan_resume` event, which the runtime treats as an exec of an unknown image (`?`).
* **PID reuse around a late clone return** is flagged, not resolved. Records of a task ID
  printed after a clone started and before it returned that ID, while an older instance
  with that ID was still tracked, stay on the older instance with the note
  `ambiguous_pid_reuse` (partial, confidence `unknown`), so that instance's `exec_events`
  and `executable` can include an exec the new child made. Analysis treats such records as
  unattributed ([DETECTION_ENGINE.md](DETECTION_ENGINE.md)).
* **Unmatched square brackets in annotations.** A `-y` annotation inside an argument list
  whose path has an unmatched square bracket (`read(3</tmp/a]b>, …)`) is not recognized;
  the record is then usually stored as `partial` (`truncated_record`).
* **Annotated symbolic descriptors** such as `AT_FDCWD</path>` are kept as unmodeled
  expressions.
* **Fixed syscall table.** Families are assigned from a fixed table of common x86_64 and
  aarch64 names. Other system calls are kept in bounded form as `unknown_syscall` with family
  `other`, and get no specific runtime interpretation.
* **Socket annotations** (`-y`/`-yy` renderings such as `TCP:[…]` or `socket:[…]`) are never
  used as paths or endpoints; endpoints come from `connect`, `bind` and `accept` addresses.
* **Import never fails on content**: malformed lines are counted and the evidence is marked
  partial. A trace that is mostly unparseable therefore still imports, with low coverage
  that every output reports.

### Input limits (defaults; only `--max-input-bytes`, `--max-events`, `--max-line-bytes` and `--max-evidence-bytes` are configurable, on `import strace`)

| Limit | Default | When reached |
| --- | --- | --- |
| Input bytes | 256 MiB (`--max-input-bytes`, up to 64 GiB) | Import stops; `truncated`, partial |
| Line length | 64 KiB (`--max-line-bytes`) | Line dropped and counted |
| Events | 2,000,000 (`--max-events`) | Import stops; `truncated`, partial. The warning says `input was read up to byte N (the line that reached the limit is included in that count but was not stored)` |
| Evidence size | 768 MiB (`--max-evidence-bytes`, 1 B to 1 GiB minus 1 MiB) | Import stops storing events before the evidence would exceed the budget; `stop_reason = limit_max_evidence_bytes`, `truncated`, partial. Evidence over 1 GiB is never committed: the bundle writer stops at the first write past 1 GiB, removes its temporary file and refuses with `evidence_too_large`, so Runfoil can always read back what it wrote (RI-M1) <!-- verify-after-fix: RI-M1 --> |
| Pending unfinished calls | 65,536 | Oldest finalized as `attempted` |
| Processes | 65,536 | Further tasks' lines dropped |
| Nesting, elements, string bytes | 16 (hard cap 30), 64, 4,096 | Content cut and noted. Elements above 65,536 and string bytes above 1,048,576 are lowered to those ceilings and recorded lowered |
| Retained warnings | 100 | Further warnings counted only |

The full table is in [EVIDENCE_MODEL.md#limits](EVIDENCE_MODEL.md#limits).

## 6. Runtime reconstruction

Specified in `crates/runfoil-runtime/src/lib.rs` and
[engineering/CONTRACTS.md](engineering/CONTRACTS.md#runfoil-runtime--derived-state).

* **Lexical path resolution.** Paths are normalized lexically (`.`, `..` and duplicate `/`
  removed) without touching any filesystem. Symbolic links are not resolved, so
  `/a/link/../b` may name a different file than the kernel opened, and two names of one file
  are two targets. An absolute path whose `..` cancelled a preceding component is therefore
  recorded as `derived`, not `direct`, with the recorded text kept as `literal`. A strace
  `-y` annotation on the descriptor an `open` returned shows the kernel's resolved path;
  when present, it is used as the opened path, as `direct` (RC-6). Findings show the
  recorded text next to a derived path (`/tmp/shadow (recorded as /tmp/d/../shadow)`), and
  next to a `-y` path that differs from the argument
  (`/etc/shadow (path argument /tmp/d/../shadow)`).
  <!-- verify-after-fix: RC-6 -->
* **In-kernel transfers.** `sendfile`, `sendfile64`, `copy_file_range`, `splice` and `tee`
  are recorded on the destination descriptor, with the source file as the second path when
  the source descriptor resolves. Analysis treats a completed transfer with a positive count
  as a read of the source ([DETECTION_ENGINE.md#transfers](DETECTION_ENGINE.md#transfers)).
  When the source descriptor does not resolve, the read is not attributed to a file (RC-M4).
  A reflink clone (`ioctl(dst, FICLONE, src)`, `FICLONERANGE`, and the btrfs names of the
  same requests) is recorded the same way, with no byte count; analysis treats a completed
  clone whose source resolves as a read of the source of unknown size. A completed clone
  into a file is a change to that file of unknown size (a `wrote` edge in the graph, an
  RF-B003 modification of a configuration file), whether or not its source resolved; a
  clone may cover an empty range. `FIDEDUPERANGE` is not a transfer.
  <!-- verify-after-fix: RC-M4 -->
* **Truncating opens.** The trace does not record a file's type. RF-B003 treats an open
  with `O_TRUNC` that succeeded without `O_CREAT` as truncating the file (`derived`),
  although the kernel ignores `O_TRUNC` on a FIFO or a device. Whether a creating open with
  `O_TRUNC` truncated an existing file is known only when the trace shows an earlier access
  to the path; otherwise the finding is "created or truncated (unknown which)". The graph
  keeps the open's `opened`, `opened_writable` or `created_or_truncated` edge and draws no
  `truncated` edge for it.
* **Unknown working directory.** The working directory is unknown until a successful
  `chdir`/`fchdir` to a known path. Relative paths before that are kept as `./rel` with
  relation `unknown`.
* **`CLONE_FILES` is not shared.** A child created with a shared descriptor table gets a copy
  of the parent's table at the clone. Descriptors opened or closed later by one side are not
  reflected in the other side's table, so their paths can be unknown or stale.
* **Close-on-exec.** Descriptors whose close-on-exec state is not established are dropped at a
  successful exec, which can make later descriptor paths unknown.
* **Pending connects.** A non-blocking `connect` (`EINPROGRESS` or `EALREADY`) is resolved
  only by a later completed `getsockopt(fd, SOL_SOCKET, SO_ERROR, …)` reporting an error, by
  one reporting 0 after `poll`, `select` or `epoll` reported the socket writable (or after
  data was transferred on it), or by a later `connect` on the same descriptor returning
  `EISCONN` (completed), in the same process and before the descriptor is closed or reused.
  Readiness alone, `SO_ERROR` 0 without recorded readiness (`SO_ERROR` is 0 while the
  handshake is still in progress, for example after a `poll` timeout), an `epoll` event
  whose `epoll_ctl` registration was not traced, or a later `connect` returning 0 or another
  errno does not resolve it; the outcome stays `pending` and findings report it as
  `unknown`.
* **Incomplete ancestry.** A process whose parent is not in the capture gets an executable
  chain starting with `?`, which becomes part of its role in comparisons.
* **Analysis limits are fixed in the CLI**: 65,536 descriptors per process, 100,000 graph
  nodes, 500,000 graph edges, 200 rendered findings, 50 references per finding, 200,000
  normalized behaviors. Reaching one is reported (runtime notes, `truncated`,
  "N more not shown"); none can be raised from the command line.
* **Size limits on input documents**: evidence files over 1 GiB are refused for analysis;
  manifests over 64 KiB, baselines over 64 MiB and fingerprint documents over 1 MiB are
  rejected. `baseline create` refuses to write a baseline over 64 MiB (`limit_exceeded`), so
  it never produces one the readers reject.
* **Regular files only.** Evidence, manifests, baselines, fingerprints and the raw file of
  `inspect --source` must be regular files; a FIFO, socket or device is refused at once with
  `unreadable_input` (FS-1, FS-M3). `import strace` is the exception: it reads pipes and
  character devices on purpose, so a FIFO without a writer blocks it until a writer appears
  or it is interrupted.
  <!-- verify-after-fix: FS-1 --> <!-- verify-after-fix: FS-M3 -->

## 7. Detection

Specified in [DETECTION_ENGINE.md#limitations](DETECTION_ENGINE.md#limitations).

* Fallback detection matches file names and related names (a prefix or an extension at a dot)
  only; an unrelated file with such a name counts as a fallback.
* An address fallback for RF-D005 is established only between two addresses of the same host
  (loopback in both families, or one IPv4 address in IPv4 and IPv4-mapped IPv6 form); a
  later connection to another host on the same port is reported only as a possible
  fallback, because the trace does not record which name an address was resolved from.
* A signal sent to a process group (`kill(-N)`, `kill(0)`) is attributed only to instances
  whose group the recorded `setsid`/`setpgid`/`setpgrp` calls and spawns establish. The
  graph draws no `signaled` edge for a group kill or `kill(-1)` (a target PID of 0 or less).
* Classification lists (sensitive files, configuration paths, temporary directories) are
  conservative path rules, not content inspection.
* RF-D007 (child failed to initialize) looks at the first 256 operations of a child only.
* There are 15 rules (9 diagnostic, 6 behavioral). No ATT&CK mappings are provided, on
  purpose: they cannot be verified offline.
* Findings are deterministic for a given `ruleset_version`; a new rule set can produce
  different findings for the same trace.

## 8. Comparison: normalization, diff, fingerprint, baselines

Specified in [BASELINES.md](BASELINES.md) and
[adr/0003-normalization-profile.md](adr/0003-normalization-profile.md).

* **Blind spots.** Anything the profile drops cannot cause a difference: data contents, reads,
  non-exec arguments, ordering and concurrency, and by default counts and random-looking
  temporary names.
* **Roles, not processes.** Two processes with the same executable chain are one actor;
  sibling processes are not distinguished.
* **Temporary-name heuristic.** Lowercase-only random names (`/tmp/qzxkfw`) are not detected,
  and a CamelCase word with three case changes can be replaced. `--keep-temp-paths` keeps
  exact names.
* **Rename and link targets** are written as `<from> -> <to>`; a path that contains ` -> `
  makes the target ambiguous (still deterministic).
* **Options must match.** Fingerprints and baselines made with other normalization options or
  another profile are refused for comparison.
* **No baseline updates.** There is no update, merge or "accept deviation" operation; a new
  baseline is created from a new, explicit set of evidence files.

## 9. Live capture

Specified in [CAPTURE.md#limitations](CAPTURE.md#limitations). Executed only on GitHub-hosted
`ubuntu-24.04` x86_64 runners, by the live gate with strace 6.8 (section 1).

* **Supported only on Linux**, through an `strace` subprocess (`runfoil doctor` reports live
  capture as unavailable elsewhere; Runfoil does not refuse to start it, which its tests use
  with stand-in tracers). No native ptrace, eBPF or seccomp-notify backend exists.
* **Interactive programs** stop with `SIGTTIN` when they read from the terminal, because the
  capture group is not the terminal's foreground group. Redirect standard input.
* **Escapes from cleanup.** Descendants that leave the capture's process group (`setsid`,
  `setpgid`, daemons) are not signalled; they are killed by the kernel only when the tracer
  supports `--kill-on-exit` and was still tracing them.
* **Overhead.** ptrace stops the program at every system call; system-call-heavy programs can
  run many times slower, timing-sensitive behavior can change, and durations include tracing
  overhead.
* **Shared standard error.** A traced program can print lines that look like tracer messages.
  This affects failure classification only when the program never started.
* **Lost final lines.** A tracer stopped with `SIGKILL` can lose buffered lines; this shows as
  partial completeness, never as invented events.
* **Interrupt handlers.** `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` (`Ctrl-\`), `SIGUSR1`,
  `SIGUSR2`, `SIGALRM`, `SIGVTALRM`, `SIGPROF`, `SIGXCPU`, `SIGXFSZ`, and on Linux `SIGIO`
  and `SIGPWR` stop the capture and write partial evidence (exit 4). A signal ignored when
  Runfoil starts stays ignored. If the signal handlers cannot be registered, an interrupt
  ends Runfoil without partial evidence (a warning says so).
* **Runfoil killed by a signal it cannot or does not handle** (`SIGKILL`, a fault signal
  such as `SIGSEGV` or `SIGABRT`, and on Linux `SIGSTKFLT` or a real-time signal). No
  evidence is written. The spool directory, with the
  raw trace, stays until the next capture in the same spool parent removes it as stale. On
  Linux the tracer is tied to Runfoil's lifetime (`PR_SET_PDEATHSIG`) and dies with it (the
  live gate's `SIGKILL` case checks this and the stale-spool removal); the traced program
  dies too only when the tracer supports `--kill-on-exit`, and otherwise keeps running
  untraced. A set-user-ID, set-group-ID or file-capability tracer binary is
  not covered (FS-2) ([CAPTURE.md#limitations](CAPTURE.md#limitations)).
  <!-- verify-after-fix: FS-2 -->
* **Suspend.** `Ctrl-Z` (`SIGTSTP`) pauses the tracer, so every tracee waits at its next
  system call, and stops Runfoil; continuing Runfoil continues the tracer. In an orphaned
  process group the kernel discards the stop, as for any program, and the capture
  continues; a `SIGTSTP` ignored at startup stays ignored. Wall time keeps
  counting toward `--timeout`. `SIGSTOP` sent to Runfoil, or `SIGTTIN`/`SIGTTOU` from the
  terminal, cannot be intercepted: the capture then runs unsupervised until Runfoil is
  continued (FS-M4).
  <!-- verify-after-fix: FS-M4 -->
* **Process-group race.** There is a theoretical race in the final `SIGKILL` to the group after
  the tracer has been reaped ([CAPTURE.md#cleanup-scope](CAPTURE.md#cleanup-scope)).

## 10. Outputs

* Terminal text, Markdown and HTML are for people; their wording and layout are not stable
  interfaces. Programs should use the JSON formats ([OUTPUTS.md#8-stability-guarantees](OUTPUTS.md#8-stability-guarantees)).
* Outputs are bounded (findings, references per finding, process rows, list items, text
  fields); cut content is counted and reported.
* `time` in the export is set only for epoch timestamps (`strace -ttt`); other timestamp forms
  keep only the raw text.
* After decoding JSON (for example with `jq -r`), untrusted strings contain their original
  control characters again; escape them before printing or embedding.
* File modes (`0600` for files, `0700` for the capture spool directory) are enforced
  whatever the umask. On a file system that does not store Unix permissions (exFAT, FAT,
  some network shares) they come from the mount options.

## 11. Not provided

Runfoil 0.1.0 does not provide: signed or keyed manifests, multi-host or fleet collection,
a daemon or service mode, real-time alerting, blocking or enforcement, SARIF output, Windows
or macOS live capture, or distribution packages. Some of these are proposals in
[ROADMAP.md](ROADMAP.md); none is committed.

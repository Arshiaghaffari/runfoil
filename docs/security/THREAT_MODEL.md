# Threat model

This document describes what Runfoil 0.1.0 protects, which inputs and parties it does not
trust, what an attacker at each boundary can do, how the code responds (with pointers to the
implementation), and what is out of scope. It is written for reviewers and for operators who
decide how to deploy Runfoil. Reporting a vulnerability is covered in
[SECURITY.md](../../SECURITY.md); privacy and redaction in [PRIVACY.md](../PRIVACY.md).

This model has not been reviewed by an independent party.

An internal review of this candidate, summarized in [SECURITY_REVIEW.md](SECURITY_REVIEW.md),
found the issues this document cites by ID: `RI-` (resource use and input handling), `FS-`
(file system and process lifecycle), `RP-` (redaction and privacy) and `RC-` (runtime
reconstruction and conclusions). An ID with an `M`, such as `FS-M4`, names an item that the
review's verification pass added to that section, numbered in the order the items appear
there; tests cite these IDs in lower case, such as `fs-M4`.

Every statement below that describes a mitigation added for a finding names the finding and
carries an HTML comment `<!-- verify-after-fix: ID -->`, which renderers hide. Such a
statement describes the code as written for the fix. It is not a measured result until the
finding's reproduction has been rerun against the release binary, which must happen before
a release. To list them, run `grep -rn 'verify-after-fix' docs SECURITY.md`.

## 1. System overview

Runfoil is a single command-line binary that runs as the invoking user. It has no daemon, no
network code, no configuration files and no persistent state.

```
 trace text ─────┐                                      ┌─► terminal (stdout/stderr)
 (import FILE)   │                                      ├─► Markdown / HTML / DOT files
                 ├─► parse ─► redact ─► evidence.json ──┼─► JSON / JSONL files ─► SIEM, scripts
 strace spool ───┘            (+ manifest, commit)      └─► baselines, fingerprints
 (capture, Linux)                    │
                                     ▼
 evidence, manifest, baseline,  ─► verify / load (read once, verify, parse) ─► analysis
 fingerprint files from disk
```

`runfoil capture` additionally starts `strace` and the requested program as child processes
in their own process group ([CAPTURE.md](../CAPTURE.md)).

## 2. Assets

| ID | Asset | Why it matters |
| --- | --- | --- |
| A1 | Correctness of evidence and conclusions | Operators act on findings, diffs and verification results. Misattributed events, fabricated success, or analysis of bytes other than the verified ones would mislead an investigation. |
| A2 | Confidentiality of traced data | Traces contain secrets and personal data (arguments, payloads, environment, paths). |
| A3 | The operator's host and tools | Output files, terminals, Markdown renderers, browsers, Graphviz and log platforms must not be made to execute, overwrite or display something other than what Runfoil intends. |
| A4 | Availability of Runfoil | Hostile input must not crash or hang Runfoil or exhaust memory or disk, and evidence Runfoil writes must stay readable by Runfoil. |
| A5 | The host during live capture | A capture must not leave traced processes or raw trace files behind, signal unrelated processes, or change host security policy. Section 6 lists the cases where Runfoil cannot guarantee the first part. |
| A6 | Baselines as reviewed records | A baseline is an operator decision about expected behavior; silent modification would hide deviations. |

## 3. Trust boundaries

| ID | Boundary | Trust |
| --- | --- | --- |
| B1 | Trace text: an imported file, or the spool written by `strace` during capture | **Untrusted.** Its content is controlled by whoever wrote the file, or by the traced program (paths, arguments, data). |
| B2 | Evidence, manifest, baseline and fingerprint documents read from disk | **Untrusted.** They may have been modified, truncated, swapped or crafted. |
| B3 | The traced program and its descendants (capture) | **Untrusted.** It runs with the operator's privileges, shares Runfoil's standard error, and can create processes, sessions and files. |
| B4 | The tracer binary (`strace`) | Trusted to the same degree as the `PATH` entries or the explicit `--strace PATH` the operator chose. |
| B5 | Output consumers: terminals, Markdown renderers, browsers, Graphviz, SIEMs and log platforms, scripts | **Receive untrusted strings.** Runfoil escapes for each consumer; once a consumer decodes a string, re-escaping is its job. |
| B6 | Output destinations on the file system | Directories may be shared with other local users who can plant symbolic links or race writers. |
| B7 | The raw file passed to `inspect --source` | **Untrusted**; it may not be the file the evidence was imported from. |
| B8 | Input paths on the file system | **Untrusted.** A path may name a FIFO, socket or device instead of a regular file, or be replaced between two reads. |

## 4. Attacker capabilities

| ID | Attacker | Can |
| --- | --- | --- |
| T1 | Author of a trace file (B1) | Supply arbitrary bytes: invalid UTF-8, very long lines, deep nesting, huge numbers of events, processes or unfinished calls, control and bidirectional characters, text that imitates tracer messages, PID reuse, inconsistent clone returns. |
| T2 | Anyone who can write evidence or derived documents (B2) | Alter, truncate or swap evidence and manifests; craft documents with unknown versions, unknown fields, dangling references or extreme sizes; edit a baseline's behavior list; replace both evidence and manifest with a consistent pair. |
| T3 | The traced program (B3) | Print lines that look like tracer messages; ignore `SIGTERM`; spawn descendants that call `setsid` or daemonize; read from the terminal; generate very large traces; use file names containing control characters, Markdown, HTML or DOT syntax; pass secrets in unusual shapes. |
| T4 | Another local user with write access to an output directory (B6) | Pre-create files or symbolic links at output paths; race two writers. |
| T5 | Content aimed at consumers (B5) | Smuggle terminal escape sequences, bidirectional overrides, Markdown or HTML structure, DOT syntax or JSON-breaking characters through any string that originates in a trace. |
| T6 | Whoever supplies the raw file to `inspect --source` (B7) | Offer a different file to make Runfoil show lines that are not the evidence's source. |
| T7 | Anyone who can create files at an input path (B8) | Put a FIFO without a writer or a blocking device where Runfoil expects evidence, a manifest, a baseline, a fingerprint or a raw source file. |
| T8 | The traced program, or another process of the same user (B3) | Kill or stop Runfoil (`SIGKILL`, `SIGSTOP`) or suspend it from the terminal (`Ctrl-Z`) while a capture runs. |

## 5. Threats and mitigations

### 5.1 Hostile trace input (T1 → A1, A4)

| Threat | Mitigation | Code |
| --- | --- | --- |
| Memory exhaustion through long lines or large input | Chunked reading; a line longer than `max_line_bytes` is never buffered beyond `max_line_bytes + 1` bytes; input, event, process, pending-call, warning, nesting, element and string limits, all recorded in the evidence | `crates/runfoil-strace/src/reader.rs`, `crates/runfoil-core/src/limits.rs` |
| Evidence too large to store or to read back (each argument element costs far more JSON than input bytes, so a small trace could produce evidence over the 1 GiB analysis read limit) | Evidence size budget (RI-M1): the importer keeps an upper bound of the persisted size and stops storing events before it would exceed `max_evidence_bytes` (default 768 MiB; `--max-evidence-bytes` accepts 1 B to 1 GiB minus 1 MiB), with `stop_reason = limit_max_evidence_bytes` and `truncated`; the budget is recorded in `limits`. As a backstop, the bundle writer refuses serialized evidence over the 1 GiB analysis read limit while streaming it to a temporary file, which is removed (`evidence_too_large`), so Runfoil never commits evidence it cannot read | `crates/runfoil-strace/src/budget.rs`, `crates/runfoil-evidence/src/bundle.rs` <!-- verify-after-fix: RI-M1 --> |
| CPU or memory blow-up through crafted structure | Descriptor-annotation scanning is linear in the line length: a scan gives up beyond 8 nested `<` or 8 nested `[` (RI-1). Folding thread-group instances uses union-find, so nested thread-clone merges are not quadratic (RI-2). Comparison interns executable-chain prefixes in a trie instead of building every prefix string per process (RI-4) | `crates/runfoil-strace/src/scan.rs`, `crates/runfoil-strace/src/builder.rs`, `crates/runfoil-compare/src/normalize.rs` <!-- verify-after-fix: RI-1 --> <!-- verify-after-fix: RI-2 --> <!-- verify-after-fix: RI-4 --> |
| Stack exhaustion through deep nesting | Effective nesting capped at `min(max_nesting, 30)`; deeper content becomes `omitted` | `crates/runfoil-strace/src/args.rs` (`HARD_MAX_NESTING`) |
| Crash on malformed content | Import never fails on content; malformed lines become accounting, warnings and partial events. No `unwrap`/`expect`/`panic!` on input-dependent paths (clippy `unwrap_used`, `expect_used` with `-D warnings`) | `crates/runfoil-strace/src/lib.rs`, workspace lints in `Cargo.toml` |
| Misattribution (events assigned to the wrong process, silent success) | Capture-scoped process instances with generations for PID reuse; outcome is an observation (`attempted`, `pending`, `unknown` are never upgraded); every event keeps source spans to the raw bytes | `crates/runfoil-strace/src/builder.rs`, [EVIDENCE_MODEL.md](../EVIDENCE_MODEL.md) |
| A path made to look like another file through `..` and a symbolic link (`/tmp/link/../shadow`) | An absolute path whose normalization cancelled a `..` against a preceding component is a lexical guess: it is recorded as `derived` (not `direct`), with the recorded text kept as `literal`. An `open` with a strace `-y` annotation on the returned descriptor uses the kernel-resolved path, as `direct` (RC-6) | `crates/runfoil-runtime/src/path.rs`, `crates/runfoil-runtime/src/engine.rs` <!-- verify-after-fix: RC-6 --> |
| A sensitive file read without `read`: copied in the kernel with `sendfile`, `sendfile64`, `copy_file_range`, `splice`, `tee` or a reflink clone ioctl (`FICLONE`, `FICLONERANGE`) | The runtime records the transfer's source file as the op's second path; analysis counts a completed transfer with a positive count as a read of that file (RF-B002 read level, RF-D007 work, a `read` edge in the graph) (RC-M4). A reflink clone (`ioctl(dst, FICLONE, src)`, `FICLONERANGE`, and the btrfs names of the same requests) is recorded the same way, with no byte count; analysis treats a completed clone whose source resolves as a read of the source of unknown size. `FIDEDUPERANGE` is not a transfer | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-analysis/src/diagnosis/behavior.rs`, [DETECTION_ENGINE.md#transfers](../DETECTION_ENGINE.md#transfers) <!-- verify-after-fix: RC-M4 --> |
| Hidden loss of input | Every consumed line is classified once; the accounting identity and completeness reasons are checked by `verify` | `crates/runfoil-evidence/src/structure.rs` |
| Secrets persisted | Redaction of every event, the source name and live argv before serialization | `crates/runfoil-core/src/redact.rs`, `crates/runfoil-strace/src/safe_redact.rs`, [PRIVACY.md](../PRIVACY.md) |
| User names rebuilt from relative path components (`chdir("/home")` then `chdir("alice")`, `openat(3</Users>, "alice/x")`) despite `--redact-home` | When the evidence records `capture.redaction.home_paths`, every path the runtime produces (joined, normalized or taken from an annotation) passes `redact_home_paths`: once the working directory or descriptor path is known, diagnoses, reports, graphs and the export (including its event arguments and process executables) show `[USER]` (including relative `AF_UNIX` socket paths, and without repeating a relative argument next to a known `-y` annotation while the working directory is unknown). The evidence and `runfoil inspect --event` keep the relative components as recorded. While the working directory is still unknown, the runtime keeps the path relative (`./../alice/x`) and every output shows it as recorded; the importer does not guess (RP-M1, see section 6) | `crates/runfoil-runtime/src/engine.rs`, `crates/runfoil-core/src/redact.rs` <!-- verify-after-fix: RP-M1 --> |

### 5.2 Hostile evidence and derived documents (T2 → A1, A4, A6)

| Threat | Mitigation | Code |
| --- | --- | --- |
| Altered or truncated evidence analyzed as genuine | Analysis reads the evidence bytes once, verifies those bytes against the manifest (SHA-256 and length) and parses the same buffer; any integrity or structure failure is refused with exit 3; `--allow-unverified` only permits a missing manifest | `crates/runfoil-evidence/src/load.rs`, `crates/runfoil-evidence/src/verify.rs` |
| Crafted documents exploiting the parser | Size checked before allocation (evidence 1 GiB in the CLI, manifest 64 KiB); JSON nesting over 128 levels rejected; format/version gate before typed parsing; unknown fields and duplicate keys rejected; all declared relationships validated | `crates/runfoil-core/src/io.rs` (`read_bounded`), `crates/runfoil-evidence/src/codec.rs`, `crates/runfoil-evidence/src/structure.rs` |
| Memory amplification while loading (JSON values cost many times their bytes) | The version gate is one streaming pass that builds nothing of unbounded size: `format` and `format_version` are classified by a small visitor, other fields are skipped (`IgnoredAny`), and every array inside event arguments is checked against hard ceilings (65,536 elements, 1 MiB per string) before typed parsing, as are event notes (18), completeness reasons (64), live argv (4,096) and tracer options (256); a document over its own `max_events`, `max_processes`, `max_warnings` or `max_elements`, or with more `exec_events` entries than events, is refused in the same pass. Baselines and fingerprints have the same kind of gate. `verify` checks every argument against the document's own persisted `max_elements`, `max_string_bytes` and `max_nesting` (RI-5) | `crates/runfoil-evidence/src/gate.rs`, `crates/runfoil-compare/src/codec.rs`, `crates/runfoil-evidence/src/structure.rs` <!-- verify-after-fix: RI-5 --> |
| A FIFO or device at an input path hanging `verify` or an analysis command (T7) | Inputs are opened with `O_NONBLOCK \| O_NOCTTY` and refused unless `fstat` on the open descriptor shows a regular file (`unreadable_input`, exit 2), so a FIFO without a writer, a socket or a device cannot block a command. This covers evidence, manifests, baselines, fingerprints (FS-1, RI-6) and the raw file of `inspect --source` (FS-M3). A manifest that exists but is not a regular file gives exit 2 `unreadable_input` for `verify` and for every analysis command, also with `--allow-unverified` (RI-6). `import strace` deliberately still reads pipes and character devices (see section 6) | `crates/runfoil-core/src/io.rs` (`read_bounded`, `open_regular`), `crates/runfoil-cli/src/commands/inspect.rs` <!-- verify-after-fix: FS-1 --> <!-- verify-after-fix: RI-6 --> <!-- verify-after-fix: FS-M3 --> |
| Manifest pointing elsewhere | `verify` never opens a path taken from a manifest; the recorded file name is compared with the actual base name | `crates/runfoil-evidence/src/verify.rs`, [INTEGRITY.md](../INTEGRITY.md) |
| Unknown or future versions silently reinterpreted | Any other format name or version is `unsupported_*_version`, never coerced | `crates/runfoil-evidence/src/codec.rs` |
| Edited baseline | Content digest recomputed and derived sections cross-checked on every `inspect`, `compare` and `report --baseline`; size limit 64 MiB; profile and options must match; the digest covers the behavior list only, and the source records (the capture ID collision check's input) are not covered, which `baseline inspect` states | `crates/runfoil-compare/src/baseline.rs`, `crates/runfoil-compare/src/codec.rs` |
| Interrupted or concurrent writers leaving a bundle that looks committed | The evidence is staged in a temporary file first; manifest written last with exclusive creation; `--force` uncommits only after the new evidence is staged, so a failure while writing the evidence leaves the old bundle committed | `crates/runfoil-evidence/src/bundle.rs` |
| A writer reporting success for a bundle another writer changed under it | After creating its manifest, the writer re-reads the manifest and the evidence through the bounded regular-file reader. If either is no longer exactly what it committed, it withdraws its manifest (only if that file is still the one it created) and fails with `concurrent_writer` (FS-3). A file of its own that it cannot read back is not taken for another writer: it withdraws its manifest the same way and fails with `write_failed` | `crates/runfoil-evidence/src/bundle.rs` (step 4 of the commit protocol) <!-- verify-after-fix: FS-3 --> |
| Two documents with the same capture ID but different events, making `<capture_id>:e<N>` references name different events (a forged ID, or the same bytes imported with other limits or redaction options) | The capture ID is derived, never chosen: `derive_capture_id` hashes the source digest, every parse limit and the redaction policy (profile `runfoil-capture-id/1`). `verify` recomputes it from the document's own fields and reports a mismatch as `inconsistent_metadata` (RI-7). `runfoil diff`, `baseline create`, `baseline compare` and `report --baseline` refuse two inputs that share a capture ID but record different events (`capture_id_collision`, exit 3); against a baseline this uses the source records, which `content_sha256` does not cover, so it holds only while the baseline file is unmodified ([BASELINES.md section 5.3](../BASELINES.md#53-content-digest-runfoil-baseline-content1)); `runfoil diff` calls the library's checked entry point `diff_checked` (RI-M2) | `crates/runfoil-core/src/ids.rs`, `crates/runfoil-evidence/src/structure.rs`, `crates/runfoil-compare/src/diff.rs`, `crates/runfoil-compare/src/baseline.rs`, `crates/runfoil-cli/src/commands/diff.rs` <!-- verify-after-fix: RI-7 --> <!-- verify-after-fix: RI-M2 --> |
| Consistent replacement of evidence and manifest | **Not mitigated** (unkeyed digest). Reported honestly: `provenance` is always `not_established`. Keep the expected digest out of band. | see section 7 |

### 5.3 The traced program during capture (T3 → A1, A2, A5)

| Threat | Mitigation | Code |
| --- | --- | --- |
| Shell injection through program arguments | No shell anywhere; program and arguments are separate process arguments after `--` | `crates/runfoil-capture/src/run.rs` |
| Tracer substitution through relative `PATH` entries | The tracer is an explicit path or found only in absolute `PATH` entries; it must be an executable regular file that answers `-V` | `crates/runfoil-capture/src/tracer.rs` |
| Tracer output redirected to a command | The spool path given to `strace -o` is absolute and canonical, so it can never start with `\|` or `!` | `crates/runfoil-capture/src/spool.rs` |
| Raw trace readable by others or left behind | Spool directory `0700`, file `0600`, removed after import and on every error path; its path is reported if removal fails. A spool left by a Runfoil process that died without cleanup is removed by the next capture in the same parent, conservatively: only exact spool names, real directories owned by the user with no group or other permissions, holding nothing but the spool file, whose embedded process ID no longer exists; at most 64 per capture (FS-2) | `crates/runfoil-capture/src/spool.rs`, [CAPTURE.md#spool](../CAPTURE.md#spool) <!-- verify-after-fix: FS-2 --> |
| Program prints fake tracer messages to steer the result | Tracer-message classification is used only when the trace shows that the root process never executed the program; the evidence itself is never affected | `crates/runfoil-capture/src/run.rs`, `crates/runfoil-capture/src/stderr.rs` |
| Unbounded or hostile tracer diagnostics | At most 32 tracer messages of at most 512 bytes are kept, redacted and sanitized | `crates/runfoil-capture/src/stderr.rs` |
| Program ignores `SIGTERM` or never ends | `--timeout` and `--max-trace-bytes` stop the capture; `SIGTERM` to the group, a grace period, then `SIGKILL`; exit 4 with partial evidence | `crates/runfoil-capture/src/run.rs` |
| Descendants outliving the capture | Group signals reach every member that stayed in the group; `--kill-on-exit` (when the tracer supports it) makes the kernel kill traced descendants that left it | `crates/runfoil-capture/src/group.rs`, [CAPTURE.md#cleanup-scope](../CAPTURE.md#cleanup-scope) |
| Signalling unrelated processes | Only the capture's own process group is signalled; group IDs 0, 1 and Runfoil's own ID are refused. Every `kill(2)` goes through one validated wrapper, which also stops and continues the unreaped tracer and probes stale spool owners with signal `0` | `crates/runfoil-capture/src/group.rs` (`kill_checked`) |
| Interrupt during a write | `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` (`Ctrl-\`) and every other catchable terminating signal (`SIGUSR1`, `SIGUSR2`, `SIGALRM`, `SIGVTALRM`, `SIGPROF`, `SIGXCPU`, `SIGXFSZ`, Linux `SIGIO`/`SIGPWR`) only set a flag (signal-hook); signals ignored at startup stay ignored; the supervisor stops the group, imports the partial spool and writes committed evidence (FS-2). When the same signal also ended the tracer, the completion is `interrupted`, not `tracer_failed` (FS-6). `SIGTSTP` (`Ctrl-Z`) does not stop the capture: it suspends it (see the `Ctrl-Z` row) | `crates/runfoil-capture/src/group.rs`, `crates/runfoil-capture/src/run.rs` <!-- verify-after-fix: FS-2 --> <!-- verify-after-fix: FS-6 --> |
| Runfoil killed (`SIGKILL`) leaving an unsupervised tracer and program (T8) | On Linux the tracer is started with `prctl(PR_SET_PDEATHSIG, SIGKILL)` in a `pre_exec` hook, so the kernel kills it when Runfoil dies; with `--kill-on-exit` the kernel then kills every tracee. If Runfoil died between `fork` and `prctl`, the hook sees another parent and the tracer never starts (FS-2). What remains is in section 6 | `crates/runfoil-capture/src/group.rs` (`die_with_parent`), [CAPTURE.md#signal-handling](../CAPTURE.md#signal-handling) <!-- verify-after-fix: FS-2 --> |
| `Ctrl-Z` stopping only Runfoil while the capture keeps running unsupervised past `--timeout` and `--max-trace-bytes` (T8) | `SIGTSTP` sets a flag: the supervisor pauses the tracer with `SIGSTOP` (so every tracee waits at its next system call), stops Runfoil itself with the default `SIGTSTP` action (discarded by the kernel in an orphaned process group, in which case the capture continues), and continues the tracer when Runfoil is continued. Wall time keeps counting toward `--timeout` (FS-M4) | `crates/runfoil-capture/src/group.rs` (`SuspendHandler`), `crates/runfoil-capture/src/run.rs` <!-- verify-after-fix: FS-M4 --> |
| A traced program swapping the live spool file for a FIFO, symbolic link or other file to hang or redirect the import (T8) | Runfoil opens its own read descriptor to the spool (`O_NOFOLLOW \| O_NONBLOCK \| O_NOCTTY`, regular file only) before the tracer starts; size checks and the import use that descriptor and never reopen the path | `crates/runfoil-capture/src/spool.rs` |
| Program status mistaken for Runfoil's result | The traced program's exit status is recorded in `capture.live.child_exit` and never becomes Runfoil's exit code | `crates/runfoil-cli/src/commands/capture.rs` |
| The program runs, then the evidence cannot be written (missing or unwritable output directory, a directory at the output path, a name too long for its temporary file) | Before the tracer starts, also with `--force`, Runfoil checks that the output directory exists, is a directory and accepts new files, and that neither the evidence nor the manifest path is a directory (FS-M1). Only "not found" counts as absent; any other lookup error is reported (FS-5) | `crates/runfoil-cli/src/output.rs`, `crates/runfoil-cli/src/commands/capture.rs` <!-- verify-after-fix: FS-M1 --> <!-- verify-after-fix: FS-5 --> |
| Changing host security policy | Runfoil and `doctor` only read Yama and seccomp state; nothing is ever written | `crates/runfoil-capture/src/tracer.rs`, `crates/runfoil-cli/src/commands/doctor.rs` |

### 5.4 Output files (T4 → A3)

| Threat | Mitigation | Code |
| --- | --- | --- |
| Overwriting an existing file, or writing through a planted symbolic link | Default refuse mode publishes with a hard link, which fails if anything exists at the path (including a dangling symlink); `--force` replaces the directory entry with `rename` and never follows a link; directories are never replaced | `crates/runfoil-core/src/io.rs` (`write_file`) |
| Partial files under the final name | Temporary file in the destination directory, `fsync`, then publish. The temporary name is cut so that it never exceeds 255 bytes (FS-5) | `crates/runfoil-core/src/io.rs` <!-- verify-after-fix: FS-5 --> |
| Exclusive publication failing on file systems without hard links (exFAT, FAT, some network shares) | When the hard link fails with `ENOTSUP`, `EOPNOTSUPP`, `EPERM`, `EMLINK` or `ENOSYS`, the file is created with `O_CREAT \| O_EXCL` and written in place; an interrupted write leaves a file that does not parse (for a manifest, the bundle stays uncommitted) (FS-4, FS-M2) | `crates/runfoil-core/src/io.rs` (`write_file`) <!-- verify-after-fix: FS-4 --> <!-- verify-after-fix: FS-M2 --> |
| Other users reading outputs | Every file is created with mode `0600`, whatever the umask (set again with `fchmod` when the umask removed bits) | `crates/runfoil-core/src/io.rs` |

### 5.5 Output consumers (T5 → A3)

| Consumer | Mitigation | Code |
| --- | --- | --- |
| Terminals | No colors or escape sequences are ever emitted; control, C1, bidirectional and zero-width characters in untrusted text become visible `\u{…}` escapes | `crates/runfoil-core/src/text.rs` (`sanitize_terminal`) |
| Markdown renderers | Untrusted text has every ASCII punctuation character escaped and never appears in code fences, code spans, links, images or raw HTML | `crates/runfoil-core/src/text.rs` (`escape_markdown`), `crates/runfoil-report/src/markdown.rs` |
| Browsers | HTML escaping of text and attributes; no scripts, no external URLs or assets, no forms; restrictive Content-Security-Policy (`default-src 'none'`) | `crates/runfoil-core/src/text.rs` (`escape_html`), `crates/runfoil-report/src/html.rs` |
| Graphviz | Every DOT identifier and label escaped | `crates/runfoil-core/src/text.rs` (`escape_dot`) |
| JSON consumers, SIEMs and scripts | Every JSON document Runfoil writes or prints, including the persisted evidence, manifest, baseline and fingerprint files, is encoded by `runfoil_core::json`, which escapes DEL, C1 controls, U+2028/U+2029 and every Unicode format character (bidirectional overrides, zero-width characters, tag characters, U+FEFF) as `\uXXXX`, so a JSON file or line is safe to print and decodes to the same values (RP-6); closed schemas; header and trailer records let consumers detect truncation | `crates/runfoil-core/src/json.rs`, `crates/runfoil-cli/src/output.rs`, `schemas/`, `scripts/check-export.py` <!-- verify-after-fix: RP-6 --> |
| Finding text | Findings render only paths, endpoints, program, syscall, errno and signal names, IDs, PIDs, exit statuses and byte counts; never argument vectors, environment values or payloads | `crates/runfoil-analysis/src/diagnosis/text.rs` |
| Error messages | Verification messages use fixed templates and contain no text from the evidence or manifest other than identifiers that passed strict syntax checks | `crates/runfoil-evidence/src/verify.rs` |

### 5.6 Raw source lines (T6 → A1, A2)

`inspect --event ID --source FILE` refuses a FILE that is not a regular file without
blocking (FS-M3). It hashes the first `capture.source.bytes` bytes and compares them with
`capture.source.sha256` before printing anything, then probes for one more byte: a file with
bytes appended is refused unless the evidence records that the import stopped early
(`accounting.truncated`, with a `stop_reason` other than `eof`), in which case a warning
says that only the first `capture.source.bytes` bytes were checked (RP-7). A mismatch is
`error[source_mismatch]` (exit 3). At most 16 spans of at most 1 MiB are printed, sanitized
for the terminal. The lines are not redacted, and a warning says so
(`crates/runfoil-cli/src/commands/inspect.rs`).
<!-- verify-after-fix: FS-M3 --> <!-- verify-after-fix: RP-7 -->

### 5.7 Engineering controls

* `#![forbid(unsafe_code)]` in every other library and binary crate root; in
  `runfoil-capture`, `unsafe` exists only in the private `group` module: the validated
  `kill(2)` wrapper, the `sigaction(2)` query for signals ignored at startup, the
  `sigaction(2)`/`raise(3)` default-action `SIGTSTP` stop, and, on Linux, the `pre_exec`
  hook that sets `PR_SET_PDEATHSIG`, each with its safety conditions documented. The only
  other `unsafe` is in test-only counting allocators (`crates/*/tests/alloc.rs`), which no
  shipped binary contains (FS-2).
  <!-- verify-after-fix: FS-2 -->
* Clippy `unwrap_used`, `expect_used`, `dbg_macro` and `todo` warn, and CI runs clippy with
  `-D warnings`.
* Tests include hostile strings (terminal escapes, OSC 8 links, bidirectional overrides,
  Markdown, HTML and table injection) in the text, Markdown, HTML and JSON renderers
  (`crates/runfoil-report/tests/hostile.rs`); a planted dummy credential checked across
  outputs (`crates/runfoil-analysis/tests/limits_privacy.rs`,
  `crates/runfoil-evidence/tests/privacy.rs`, `crates/runfoil-capture/tests/privacy.rs`);
  altered and crafted evidence (`crates/runfoil-evidence/tests/verify.rs`); capture error
  paths with fake tracers (`crates/runfoil-capture/tests/`); and property tests. Product
  code is checked not to contain fixture names (`crates/*/tests/hygiene.rs`).
* CI uses least-privilege permissions (`contents: read`), pins third-party actions to
  commit hashes, never persists checkout credentials, uses no secrets and has no
  `pull_request_target` trigger (`.github/workflows/ci.yml`). It runs on GitHub-hosted
  `ubuntu-24.04` runners; run 47531918371 (2026-12-05) passed every job, including the
  live gate ([engineering/SUPPLY_CHAIN.md](../engineering/SUPPLY_CHAIN.md),
  [engineering/VERIFICATION.md](../engineering/VERIFICATION.md#linux-and-reproducibility-pass-code-tree-df34bc29-2026-12-05)).
* A scheduled and manually started CI job builds the fuzz targets with a pinned nightly
  toolchain, replays every seed and regression input, and fuzzes each target for a bounded
  time (`fuzz/`).
* A link check (`packaging/check_links.py`) fails CI and the archive smoke test when a
  relative Markdown link, or a backticked `docs/` path in Markdown or Rust sources, does not
  resolve, so the security policy cannot point to a missing document unnoticed (FS-8).
  <!-- verify-after-fix: FS-8 -->

## 6. Residual risks

* **Redaction misses** secrets in unrecognized shapes or positions; paths, endpoints and
  metadata remain ([PRIVACY.md#6-residual-risk](../PRIVACY.md#6-residual-risk)). Not
  covered in particular: secrets in Base64, hex or URL-encoded form (`password%3Dhunter2`)
  unless the surrounding text matches a rule; secrets split across system calls or
  arguments; and host names and other identifiers in trace content, such as the `nodename`
  of a `uname` result or `sethostname` arguments (RP-M5). With `--redact-home`, user names
  recorded only as relative path components stay in the evidence (and in
  `runfoil inspect --event`) as recorded; paths the runtime derives from a known working
  directory or descriptor are redacted in every other output, but a path relative to an
  unknown working directory (`../alice/x` before any `chdir`) is shown as recorded
  everywhere (RP-M1).
  <!-- verify-after-fix: RP-M1 -->
* **Decoded strings.** After a consumer decodes JSON, untrusted strings contain their original
  characters again; consumers that print or embed them must escape them
  ([INTEGRATIONS.md](../INTEGRATIONS.md)).
* **Escapes from capture cleanup** without `--kill-on-exit`, and a theoretical process-group
  ID reuse race in the final `SIGKILL` ([CAPTURE.md#cleanup-scope](../CAPTURE.md#cleanup-scope)).
* **Runfoil killed by a signal it cannot or does not handle** (`SIGKILL`, fault signals,
  Linux `SIGSTKFLT` and real-time signals; FS-2, residual). No evidence is written, and the
  spool directory with the raw trace stays behind until the next capture in the same spool
  parent removes it; nothing removes it if no further capture runs there. On Linux the
  tracer dies with Runfoil, but the tracees die with the tracer only when `--kill-on-exit`
  is available; without it they are detached and keep running untraced. The kernel clears
  the parent-death signal for a set-user-ID, set-group-ID or file-capability tracer binary.
  On other systems nothing ties the tracer to Runfoil, so the tracer and the program keep
  running and the spool keeps growing. A traced program running as the same user can trigger
  this by killing Runfoil. A Runfoil process in another PID namespace that shares the spool
  parent and user is invisible to the stale-spool liveness check
  ([CAPTURE.md#limitations](../CAPTURE.md#limitations)).
  <!-- verify-after-fix: FS-2 -->
* **Stopping Runfoil without `Ctrl-Z`** (FS-M4, residual). `SIGSTOP` sent to Runfoil, and
  `SIGTTIN` or `SIGTTOU` from the terminal, cannot be intercepted: the capture keeps running
  unsupervised, and `--timeout` and `--max-trace-bytes` are not enforced, until Runfoil is
  continued. After `Ctrl-Z`, a tracee that computes without system calls keeps running
  until its next system call.
  <!-- verify-after-fix: FS-M4 -->
* **Blocking import input.** `import strace` reads pipes and character devices on purpose,
  so a FIFO without a writer blocks the import until a writer appears or the user
  interrupts it. Every other input is refused unless it is a regular file.
* **Lexical paths.** Symbolic links are never resolved. A path whose `..` cancelled a
  component is marked `derived`, not corrected; without a `-y` annotation the file the
  kernel opened is unknown (RC-6).
  <!-- verify-after-fix: RC-6 -->
* **Resource use within limits.** The default limits allow large inputs (256 MiB of trace,
  2,000,000 events, a 768 MiB evidence budget, 1 GiB evidence for analysis). Processing such
  inputs takes time and memory that grow with them. The bundle writer streams the evidence
  to disk, so an import of about 800 MB of evidence peaked at about 1.0 GB resident memory
  on macOS arm64 (`docs/engineering/MEASUREMENTS.md`, section D);
  the analysis commands parse the whole evidence, so their peak memory can be a multiple of
  the evidence size and has not been re-measured since the evidence budget was added (RI-M1).
  The review's quadratic cases RI-3 (processes with very many children) and RI-8 (long
  token-shaped strings in redaction) are not covered by this document; see
  [SECURITY_REVIEW.md](SECURITY_REVIEW.md) for their status.
* **Capture IDs are unkeyed.** Someone who can rewrite evidence and its manifest can also
  write a self-consistent document whose capture ID matches another capture's inputs but
  whose events differ. Every comparison command (`diff`, `baseline create`,
  `baseline compare`, `report --baseline`) refuses such a collision when both documents are
  given to it together (`capture_id_collision`, exit 3); a library caller of the unchecked
  `runfoil_compare::diff` entry point, or a consumer that merges outputs of separate runs,
  is not protected (RI-M2).
* **Baseline poisoning.** A baseline built from a bad run hides that behavior in later
  comparisons ([BASELINES.md#6-integrity-is-not-trust](../BASELINES.md#6-integrity-is-not-trust)).
* **Baseline source records are not integrity-protected.** `content_sha256` covers the
  behavior list only; editing `sources[]` (for example removing `events_sha256`) changes or
  weakens the capture ID collision check without failing `inspect`.
* **Unvalidated environments.** Live capture has been executed only on GitHub-hosted
  `ubuntu-24.04` x86_64 runners (strace 6.8, Yama `ptrace_scope` 1) by the live gate; other
  distributions, kernels, Linux arm64, containers and seccomp, AppArmor or SELinux policies
  are untested. The parser has been validated only on synthetic traces and the live gate's
  captures of small programs (`true`, `sh`, `sleep`), not on traces of real applications
  ([LIMITATIONS.md](../LIMITATIONS.md#1-validation-status-of-this-candidate)).

## 7. Out of scope

* **Keyed provenance.** Establishing who produced a piece of evidence. The manifest and
  baseline digests are unkeyed; an attacker who can replace both evidence and manifest (or a
  baseline and its digest) produces a consistent pair that passes verification.
* **Signed manifests and signed releases.** Not part of version 1; a proposal in
  [ROADMAP.md](../ROADMAP.md).
* **Multi-host collection.** Runfoil handles one capture at a time on one host; there is no
  transport, aggregation or fleet trust model.
* **A compromised host, kernel or tracer.** If the kernel, `strace` or the operator's account
  is compromised, the trace itself cannot be trusted.
* **Vulnerabilities of the traced program**, and anything it does outside system calls.
* **Consumers that ignore the escaping contract**, for example by rendering decoded export
  strings as HTML without escaping.
* **Side channels** such as timing or file sizes, and physical access to the host.

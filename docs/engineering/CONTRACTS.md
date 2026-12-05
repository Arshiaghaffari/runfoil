# Module contracts

Internal API contracts between Runfoil crates. Public user-facing contracts (file formats,
CLI, exit codes) are documented under `docs/`; this file is for maintainers and is the
reference every crate is implemented against. `runfoil-core` (`crates/runfoil-core`) is the
source of truth for the persisted evidence model — read `model.rs`, `ids.rs`, `limits.rs`,
`redact.rs`, `io.rs`, `text.rs`, `version.rs` before changing any crate.

## Crate graph

```
runfoil-core ─┬─ runfoil-strace ── runfoil-capture ─┐
              ├─ runfoil-evidence ──────────────────┤
              ├─ runfoil-runtime ─┬─ runfoil-analysis ─┐
              │                   └─ runfoil-compare ──┤
              └──────────────────────── runfoil-report ┴─ runfoil (CLI binary)
```

* Every crate except `runfoil-capture` has `#![forbid(unsafe_code)]`. `runfoil-capture` denies
  it crate-wide; the only `unsafe` code is in its private `group` module (the validated
  `kill(2)` wrapper, the `sigaction(2)`/`raise(3)` signal-disposition helpers and the Linux
  `PR_SET_PDEATHSIG` `pre_exec` hook). Test-only counting allocators
  (`crates/*/tests/alloc.rs`) are the only other `unsafe`.
* No production `unwrap`/`expect`/`panic!` on input-dependent paths (clippy `unwrap_used`
  and `expect_used` warn; CI runs with `-D warnings`). Tests may unwrap.
* No recursion on input-controlled depth without an explicit depth bound.
* Every public item is documented (`missing_docs` warns).
* All maps that are serialized use `BTreeMap` (stable ordering). Output ordering must be
  deterministic for identical input.
* Untrusted text (anything from a trace, file name, manifest) is rendered only through
  `runfoil_core::text` helpers.
* Files are written only through `runfoil_core::io::write_file` or `io::stage_file` +
  `StagedFile::publish` (0600, exclusive by default).

## Common semantics

* **Outcome** (`model::Outcome`): `attempted` (entry seen, no result: unfinished at EOF,
  `ERESTART*` interruption, non-returning `exit_group`/`exit`), `completed` (return ≥ 0 or a
  non-error token), `failed` (errno recorded), `pending` (`EINPROGRESS`/`EALREADY`/`EAGAIN` on
  `connect`; final outcome needs later evidence), `unknown` (record does not establish it,
  e.g. orphan resume without a parseable return).
* **Inference is never an outcome.** A successful `open` with `O_WRONLY|O_CREAT` establishes
  a *write-capable descriptor*, not a write and not a new file. A write is established only by
  a successful `write`-family call with a positive return on a descriptor resolved to the
  path. A new file is established only by `O_CREAT|O_EXCL` success, `mkdir`, `link`/`symlink`,
  `mknod`, or `rename` onto a path. `creat`/`O_CREAT` without `O_EXCL` → "created or truncated
  (unknown which)".
* **Process identity** is capture-scoped (`p<N>`). Identical PIDs in two captures are
  unrelated. Cross-capture matching uses only the normalized behavior keys defined below.
* **JSON output**: every persisted or printed JSON document (evidence, manifest, baseline,
  reports, export records, command JSON) is produced by `runfoil_core::json` (`to_pretty_bytes`
  two-space pretty with one trailing `\n`, or `to_compact_string` for JSONL), which escapes
  every character `text::is_dangerous` flags (controls, separators, Unicode format characters)
  as `\uXXXX`; parsing yields the same values. `to_pretty_writer` streams the same bytes as
  `to_pretty_bytes` to a writer (the bundle writer uses it for the evidence file).
* **Relations**: `direct` (literally recorded), `derived` (documented deterministic
  transformation of cited events, e.g. fd → path via the `openat` that returned it, relative
  path + known cwd), `correlated` (related, causality open), `unknown`.

## runfoil-core — shared limits

```rust
// runfoil_core::limits
pub const MAX_ARG_ELEMENTS: u32 = 65_536;        // hard ceiling on ParseLimits::max_elements
pub const MAX_ARG_STRING_BYTES: u32 = 1_048_576; // hard ceiling on ParseLimits::max_string_bytes
impl ParseLimits { pub fn clamped(&self) -> Self; }   // lowers only max_elements and max_string_bytes
```

* The two constants are the format's argument ceilings: no evidence may hold an argument
  list or container with more elements, or an argument string with more bytes, whatever
  its own limits say. `runfoil_evidence::MAX_ARG_ELEMENTS` and `MAX_ARG_STRING_BYTES` are
  these values as `usize`, and `verify` enforces them as a schema rule.
* `ParseLimits::clamped()` lowers `max_elements` and `max_string_bytes` to the ceilings when
  they exceed them; every other field is unchanged. Every import entry point (and the CLI's
  `import` limit parsing, and capture) uses the clamped limits, so import, capture, the CLI
  and `verify` share one value.

## runfoil-strace — import

```rust
pub struct ImportOptions {
    pub limits: ParseLimits,
    pub redaction: RedactionPolicy,
    pub source_kind: SourceKind,          // StraceImport or LiveCapture
    pub source_name: Option<String>,      // base name only; redacted+sanitized before storing
    pub created_at: Option<String>,       // RFC 3339; None for reproducible output
    pub live: Option<LiveCaptureInfo>,    // set by runfoil-capture
}
impl Default for ImportOptions { .. }     // default limits/policy, StraceImport, None, None, None

pub fn import_reader<R: std::io::Read>(reader: R, input_len: Option<u64>, opts: &ImportOptions)
    -> Result<EvidenceDocument, ImportError>;
pub fn import_live_reader<R: std::io::Read>(reader: R, input_len: Option<u64>, opts: &ImportOptions,
    argv_cut: &[bool]) -> Result<EvidenceDocument, ImportError>;
    // used by runfoil-capture; argv_cut marks the live argv elements that capture cut at
    // its element bound (4096 bytes), so the redactor applies its tail rules to the cut end
pub fn import_bytes(bytes: &[u8], opts: &ImportOptions) -> EvidenceDocument;
pub enum ImportError { Read(std::io::Error) }   // only when nothing could be read at all;
                                                // a read error after some input → partial doc
pub fn syscall_family(name: &str) -> Option<Family>;   // None = unknown syscall
```

* Every import entry point parses with, and records, `opts.limits.clamped()` (see
  runfoil-core above), so the persisted `max_elements` and `max_string_bytes` never exceed
  the format's argument ceilings.
* Malformed input never returns an error. It becomes accounting, warnings and partial events.
* Reading is chunked; a line longer than `max_line_bytes` is discarded **without** buffering
  it entirely (bytes are still hashed and counted); `lines_dropped += 1`, warning
  `line_too_long`.
* Every consumed byte is hashed into `capture.source.sha256`/`bytes`. For a truncated read
  the digest covers the consumed prefix and `accounting.truncated = true`.
* `capture_id = ids::derive_capture_id(source.sha256, limits, redaction)`: `cap-` plus the
  first 16 hex digits of the SHA-256 of a fixed text preimage (profile
  `runfoil-capture-id/1`) that binds the input digest, every `ParseLimits` field and the
  redaction policy (not the redaction count). Equal capture IDs therefore mean equal consumed
  bytes parsed under equal options, so their `e<seq>` numbering is identical; re-importing the
  same bytes with other limits or redaction gives a different ID. `verify` recomputes it
  (mismatch → `inconsistent_metadata`). See ADR 0001.
* Evidence budget: `ParseLimits::max_evidence_bytes` (default 768 MiB) bounds the serialized
  evidence (`runfoil_core::json::to_pretty_bytes`). Parsing stops before the event that would
  exceed it (stop reason `limit_max_evidence_bytes`, completeness reason and warning of the
  same name), so import never writes evidence above the 1 GiB analysis read limit;
  `write_bundle` refuses larger documents as a backstop while streaming them
  (`evidence_too_large`, exit 2).
* Grammar: optional task prefix (`1234  ` or `[pid 1234] `; absent → `task: 0`, meaning
  "single unnamed task"), optional timestamp (`HH:MM:SS`,
  `HH:MM:SS.ffffff`, `sssssssss.ffffff` epoch, or relative `s.ffffff` — epoch if ≥ 1e8),
  then one of: syscall line `name(args) = ret [errno (text)] [(annotation)] [<dur>]`,
  `name(args <unfinished ...>`, `<... name resumed>args) = ret ...`, signal
  `--- SIGX {…} ---`, `+++ exited with N +++`, `+++ killed by SIGX [(core dumped)] +++`,
  tracer messages (`strace: …`, `+++ superseded by execve in pid N +++`, `Process N attached`,
  `Process N detached`) and `syscall_0x…`/unknown names.
* Unfinished/resumed: state keyed by task id. The event slot (ID and `seq`) is reserved at
  the unfinished line; the resumed line adds a second `SourceSpan`. Name mismatch → the
  unfinished call is finalized as `attempted`/`partial` (note `mismatched_resume`) and the
  resume becomes its own partial event (note `orphan_resume`). Unfinished calls still open at
  EOF → `attempted`, `partial`, note `unfinished_at_eof`. Exceeding `max_pending_calls`
  finalizes the oldest pending call as partial (note `pending_limit`).
* Arguments → `model::Arg` with depth ≤ `max_nesting`, elements ≤ `max_elements`, decoded
  strings ≤ `max_string_bytes` (beyond → `truncated: true`, note `string_truncated`). Strings
  are decoded from strace escapes (`\n \t \r \v \f \\ \" \xHH \NNN octal`); valid UTF-8 → `Str`,
  else `Bytes` (hex). `"..."...` (trailing dots after the quote) → `truncated: true`. The
  bounds hold for the stored, redacted arguments (`verify` checks them against the recorded
  limits): a string that redaction lengthened is cut again, a flag set keeps its first
  `max_elements` tokens, over-long symbol/number/expression text becomes `omitted`, and a
  `Bytes` value keeps at most `min(max_string_bytes, 524288)` bytes
  (`docs/EVIDENCE_MODEL.md#limits`).
* Process identity (in the parser): a new task id that a known task's `clone`/`fork`/`vfork`/
  `clone3` returned becomes a child process instance with `parent.relation = direct` and
  `parent.event` = that clone event — unless the clone flags include `CLONE_THREAD`, in which
  case the task is added to the parent's `tasks`. A task with no known spawner gets a new
  instance with `parent = {process: None, relation: unknown}`. After `+++ exited/killed +++`
  for a process leader, a later appearance of the same PID starts a new instance
  (`generation + 1`, warning `pid_reuse`). Clone return arriving after the child's first line
  (common with `-f`) must still link: keep a table of "child task seen before parent's clone
  returned" and patch the parent link when the clone returns.
* `executable` = path argument of the last successful `execve`/`execveat` in that instance.
* Completeness: `parse = partial` if any malformed line, dropped line, partial event or
  dropped event; `capture = partial` if truncated, a limit stopped processing, an unfinished
  call at EOF, or any process instance without an exit record; else `complete`. Reason codes
  are listed in `completeness.reasons` (sorted, unique).
* Redaction: every event passes through `Redactor::redact_event` before being stored;
  `capture.redaction = redactor.info()` at the end; `source.name` passes `redact_text` and is
  reduced to its base name.
* Line accounting identity (checked by `verify`): every consumed line is exactly one of
  blank, parsed (contributed to an event; a resumed line counts as parsed), tracer message,
  malformed, or dropped, so `input_lines == blank_lines + lines_parsed +
  tracer_message_lines + lines_malformed + lines_dropped`.
* Warnings: never contain input text; fixed messages; at most `max_warnings` retained,
  `warnings_total` counts all.

## runfoil-evidence — bundle, manifest, verify

```rust
pub fn serialize_evidence(doc: &EvidenceDocument) -> Vec<u8>;      // pretty JSON + "\n"
pub fn parse_evidence(bytes: &[u8]) -> Result<EvidenceDocument, VerifyError>;
    // 1) JSON syntax → MalformedEvidence; 2) format/format_version gate → UnsupportedEvidenceVersion
    //    (also when format_version is missing/not an integer → MalformedEvidence);
    // 3) typed deserialization (deny_unknown_fields) → SchemaViolation
pub struct Manifest { .. }                    // format runfoil-manifest/1, see below
pub fn manifest_path_for(evidence: &Path) -> PathBuf;   // <evidence file name>.manifest.json
pub fn build_manifest(evidence_bytes: &[u8], doc: &EvidenceDocument, evidence_file_name: &str) -> Manifest;
pub fn try_build_manifest(evidence_bytes: &[u8], doc: &EvidenceDocument, evidence_file_name: &str)
    -> Result<Manifest, VerifyError>;
    // refuses exactly what parse_manifest would reject: a serialized manifest over
    // MAX_MANIFEST_BYTES (64 KiB; malformed_manifest at "manifest:", checked first), then
    // the field rules
pub fn write_bundle(evidence_path: &Path, doc: &EvidenceDocument, overwrite: Overwrite)
    -> Result<BundleInfo, BundleError>;
impl BundleError { pub fn class(&self) -> &'static str; pub fn exit_code(&self) -> i32; }
    // class(): invalid_output, output_exists, write_failed, concurrent_writer,
    // serialize_failed, evidence_too_large — the source of the CLI's writer error classes
pub const MAX_ARG_ELEMENTS: usize;       // runfoil_core::limits::MAX_ARG_ELEMENTS as usize
pub const MAX_ARG_STRING_BYTES: usize;   // runfoil_core::limits::MAX_ARG_STRING_BYTES as usize
pub const EVENT_NOTE_CODES: [&str; 18];  // every event note code (EVIDENCE_MODEL.md, Event notes)
pub const MAX_EVENT_NOTES: usize;        // EVENT_NOTE_CODES.len(); each note at most 64 bytes
pub const MAX_COMPLETENESS_REASONS: usize; // 64, each at most 64 bytes
pub const MAX_LIVE_ARGV_ELEMENTS: usize;   // 4096
pub const MAX_LIVE_TRACER_OPTIONS: usize;  // 256
pub fn stop_reason_code(stop: StopReason) -> Option<&'static str>; // None for eof
pub fn verify_paths(evidence: &Path, manifest: Option<&Path>, max_bytes: u64) -> VerifyReport;
pub fn verify_bytes(evidence_bytes: &[u8], evidence_name: &str, manifest_bytes: Option<&[u8]>, manifest_name: Option<&str>) -> VerifyReport;
pub fn validate_structure(doc: &EvidenceDocument) -> Vec<VerifyError>;
pub fn load_for_analysis(evidence: &Path, manifest: Option<&Path>, allow_unverified: bool, max_bytes: u64)
    -> Result<LoadedEvidence, LoadError>;   // reads bytes ONCE, verifies those bytes, parses those bytes
pub struct LoadedEvidence { pub doc: EvidenceDocument, pub sha256: String, pub bytes: u64,
                            pub report: VerifyReport, pub status: VerificationStatus }
pub enum VerificationStatus { Verified, Unverified /* no manifest, allowed explicitly */ }
```

**Manifest v1** (`<evidence>.manifest.json`):

```json
{ "format": "runfoil-manifest", "format_version": 1,
  "evidence": { "file": "evidence.json", "sha256": "<64 hex>", "bytes": 1234,
                "format": "runfoil-evidence", "format_version": 1 },
  "capture_id": "cap-…", "event_count": 31, "process_count": 2,
  "completeness": { "capture": "complete", "parse": "complete", "reasons": [] },
  "producer": { "name": "runfoil", "version": "0.1.0" },
  "digest_preimage": "exact-file-bytes" }
```

* Preimage: the exact bytes of the evidence file as persisted (UTF-8 JSON, LF newlines,
  trailing LF). No canonicalization.
* `evidence.file` is data. `verify` never opens a path taken from a manifest; it compares the
  recorded name with the actual base name (`InconsistentMetadata` warning-level error if they
  differ — reported as an error, status fail).
* Commit protocol for `write_bundle`: first, an evidence path that does not end in a literal
  UTF-8 file name (`x/`, `x/.`, `x/..`, `//`, `/./`; `Path::file_name` would read some of
  them as `x`) is refused with `invalid_output` before anything is staged or removed; (0)
  with `Refuse`, refuse an existing evidence or manifest path; then stream the evidence into
  a temporary file via `io::stage_file` and `json::to_pretty_writer` through
  `digest::DigestWriter` (SHA-256, length, 1 GiB limit; over it, `evidence_too_large`, the
  temporary file is removed and nothing under a final name changes); (1) `Replace`: remove
  an existing manifest (uncommit); (2) publish the staged evidence (`StagedFile::publish`);
  (3) write the manifest via `io::write_file` (exclusive); (4) check the commit (the
  manifest is still this writer's and the evidence on disk has its digest and length;
  otherwise `concurrent_writer`). The manifest is the commit point. An evidence file without
  a manifest is "not committed" (`verify` → `MissingManifest`). See
  `docs/INTEGRITY.md#4-writing-a-bundle-commit-protocol` for the concurrent-writer
  guarantees and the residual window without a lock.
* `write_bundle` does not validate the document: a document that fails structural
  validation, or whose manifest `parse_manifest` would reject (invalid capture-ID syntax,
  unsorted or invalid reason codes, a manifest over 64 KiB), is committed as given, and
  `verify` then fails it. Documents from the strace importer always meet the manifest rules.
* `VerifyReport` (`runfoil-verify/1`) keeps four results separate: `integrity`
  (digest+length vs manifest), `structure` (schema + relationships), `completeness`
  (capture/parse, copied from the document with reasons), `provenance` (always
  `not_established`: an unkeyed digest only proves consistency with the supplied manifest).
  `status` is `pass` only if integrity and structure pass. `errors[]` each have `class`
  (snake_case `ErrorClass`), `message` (no raw untrusted text except sanitized IDs), and an
  optional `location` (event/process ID or JSON pointer).
* Error classes: `unreadable_input`, `missing_manifest`, `malformed_manifest`,
  `unsupported_manifest_version`, `malformed_evidence`, `unsupported_evidence_version`,
  `hash_mismatch`, `length_mismatch`, `schema_violation`, `duplicate_event_id`,
  `duplicate_process_id`, `dangling_reference`, `foreign_reference`, `inconsistent_metadata`.
* Structural validation (all declared relationships): event IDs = `e<seq>`, unique, `seq`
  strictly increasing; ≥ 1 source span per event, spans well-formed and lines increasing within
  an event; `event.process` exists; process IDs are `p<N>`, unique, and numbered `p1`, `p2`,
  … in document order (`processes[i].id == p{i+1}`; another order or a gap is
  `schema_violation`); `first_event`,
  `last_event`, `exec_events[]`, `exit.event`, `parent.event` exist; exit/exec events belong to
  that process; `parent.process` exists and differs; parent.event belongs to the parent;
  qualified refs (`cap-…:eN`) with another capture ID → `foreign_reference`; same capture ID →
  resolved like local; accounting (`events_total == events.len()`,
  `events_complete + events_partial + events_unknown_syscall == events_total`,
  `warnings_retained == warnings.len() <= warnings_total`, the line accounting identity); manifest counts and completeness
  equal the document's; `live` present iff `source.kind == live_capture`; `capture_id`
  syntax and derivation (`derive_capture_id`); `failed` events carry an errno; event notes
  are known codes (`EVENT_NOTE_CODES`), sorted and unique; ≤ 2 source spans per event;
  `tasks` unique; `exec_events` = the process's execve/execveat syscall records in seq
  order; `accounting.truncated` ⇔ `stop_reason != eof`, truncated ⇒ capture partial,
  reasons hold exactly the stop reason's code; every argument within the document's
  persisted `max_elements`, `max_string_bytes` and effective nesting
  (`inconsistent_metadata`). Before the typed parse, a streaming pass refuses any argument
  list or container over `MAX_ARG_ELEMENTS` elements, any argument string over
  `MAX_ARG_STRING_BYTES` bytes, more than `MAX_EVENT_NOTES` notes, `MAX_COMPLETENESS_REASONS`
  reasons, `MAX_LIVE_ARGV_ELEMENTS` argv or `MAX_LIVE_TRACER_OPTIONS` tracer options
  (`schema_violation`), and documents over their own
  max_events/max_processes/max_warnings/max_elements or with more exec_events entries than
  events (`inconsistent_metadata`).
* JSON Schemas: `schemas/evidence.v1.schema.json`, `schemas/manifest.v1.schema.json`,
  `schemas/verify.v1.schema.json` (draft 2020-12) with examples in `schemas/examples/`
  validated by tests.

## runfoil-runtime — derived state

```rust
pub fn reconstruct(doc: &EvidenceDocument, limits: &AnalysisLimits) -> Runtime;
pub struct Runtime { pub capture_id: String, pub ops: Vec<Op>, pub processes: Vec<ProcInfo>, pub notes: Vec<String>, pub truncated: bool }
pub struct Op {
    pub event: String, pub event_index: usize, pub process: String,
    pub kind: OpKind, pub outcome: Outcome, pub errno: Option<String>,
    pub path: Option<ResolvedPath>, pub path2: Option<ResolvedPath>,
    pub endpoint: Option<Endpoint>, pub fd: Option<i64>, pub bytes: Option<i64>,
    pub flags: Vec<String>, pub child: Option<String>, pub exec: Option<ExecInfo>,
    pub pidfd_target: Option<i64>, // pidfd_send_signal: PID behind the descriptor; omitted when None
    pub supporting: Vec<String>,   // other event IDs a derivation relied on
}
pub struct ResolvedPath { pub path: String, pub relation: Relation, pub via: Vec<String>,
                          pub literal: Option<String> /* omitted from JSON when None */ }
pub struct Endpoint { pub family: String /* inet|inet6|unix|netlink|other */, pub address: String, pub port: Option<u16> }
pub struct ExecInfo { pub path: String, pub argv: Vec<String> }
pub struct ProcInfo { pub id: String, pub parent: Option<String>, pub exe_chain: Vec<String>,
                      pub role: String, pub exit: Option<ProcessExit>, pub children: Vec<String> }
pub enum OpKind { Exec, Spawn, Exit, Killed, OpenRead, OpenWriteCapable, CreateNew, CreateOrTruncate,
    Read, Write, Probe /* stat/access/readlink */, Unlink, Rename, Link, Mkdir, Rmdir, Chmod, Chown,
    Truncate, Chdir, Socket, Connect, Bind, Listen, Accept, Send, Recv, SockOptResult,
    MapLibrary, MapExecWritable, ProtectExecWritable, Signal, SetCredentials, Ptrace, Other }
```

* One `Op` per event with semantic meaning, in event order (events like `brk` get no op).
* fd table per process instance: from successful open/openat/creat/socket/accept/dup*/fcntl
  (`F_DUPFD*`)/pipe; close removes; `O_CLOEXEC`/`FD_CLOEXEC` entries dropped at successful
  exec; child inherits a copy on spawn (shared table with `CLONE_FILES` treated as copy —
  documented approximation). `-y` annotations (`Arg::Fd.path`, `ret.fd_path`) are `direct`
  path evidence; table lookups are `derived` with `via` = the establishing event.
  `pidfd_open(N)` and `clone`/`clone3` with `CLONE_PIDFD` (`parent_tid=[fd]`, `clone3`'s
  `pidfd=>[fd]`) register a close-on-exec pidfd for that process; `pidfd_send_signal`
  reports the PID behind its descriptor as `Op::pidfd_target` (a `pid:N` annotation
  first), following close, `close_range`, `dup2`/`dup3`, reuse and exec; the establishing
  events are in its `supporting`.
* cwd per process: unknown at start unless a successful `chdir` absolute path is seen;
  inherited by children; `fchdir` via fd table. Relative path + known cwd → derived;
  relative + unknown cwd → path kept as `./rel`, relation `unknown`. dirfd ≠ `AT_FDCWD`
  resolved through the fd table.
* Paths are lexically normalized (`.`/`..`/duplicate `/` removed) without touching the
  filesystem. A path whose normalization cancelled a `..` against a preceding component is
  not `direct` (a symlink can change its meaning): it is `derived` (with no `via` when the
  lexical step is its only derivation). A `..` at the root cancels nothing and stays
  `direct`.
* Opens (`open`, `openat`, `openat2`, `creat`): a completed open whose returned descriptor
  carries a path-like `-y` annotation (`ret.fd_path`, the kernel-resolved path) uses that
  annotation as `op.path`, relation `direct`. Annotation escapes are decoded like string
  arguments, so an annotation and an argument naming the same file give the same path.
* `ResolvedPath.literal` (optional, omitted when `None`) holds the path argument as
  recorded when `path` is not simply its normalization: a `..` cancelled a preceding
  component, or an open's `-y` annotation differs from what the argument resolves to. It is
  suppressed when `--redact-home` redaction changed the produced path, because the recorded
  text could name the user. Findings display it next to the path.
* Transfer syscalls (`sendfile`, `sendfile64`, `copy_file_range`, `splice`, `tee`): one op on
  the destination descriptor: `Send` to a socket, `Write` to another known descriptor, and
  `Other` only when the destination is unresolved. `path2` = the resolved source path,
  `bytes` = the returned count of a completed call; consumers treat it as a confirmed read
  of `bytes` from `path2`. A reflink clone `ioctl` (`FICLONE`, `FICLONERANGE`,
  `BTRFS_IOC_CLONE`, `BTRFS_IOC_CLONE_RANGE`; source in argument 2 or its `src_fd`) is the
  same op with the request names as `flags` and no `bytes` (the call returns 0); consumers
  treat a completed one with `path2` as a read of `path2` of unknown size.
  `FIDEDUPERANGE` is not a transfer.
* When the evidence was imported with `--redact-home`, every path the runtime produces
  (joined, normalized or taken from an annotation: `path`, `path2`, exec paths, cwd and
  executable-chain entries) passes `redact::redact_home_paths` too, so a user name that only
  a cwd or dirfd join reveals becomes `[USER]`. A path that stays relative to an unknown
  cwd (`./../alice/x`) is not changed.
* `connect` returning `EINPROGRESS` or `EALREADY` → outcome `pending` unless a later
  resolver on the same descriptor in the same process, before the descriptor is closed or
  reused (`close`, `close_range`, `dup2`/`dup3` onto it, a new descriptor with that number,
  a successful exec that drops it), resolves it: a completed
  `getsockopt(fd, SOL_SOCKET, SO_ERROR, …)` reporting `[ECONN…]`/non-zero (→ failed, errno
  set) or `[0]` after the descriptor was shown writable or connected (→ completed), or a
  later `connect` on that descriptor failing with `EISCONN` (→ completed). Writable or
  connected means, recorded after the connect in the same process: `poll`/`ppoll` returning
  `POLLOUT` or `POLLWRNORM` for it, `select`/`pselect6` returning it in the out set,
  `epoll_wait`/`epoll_pwait`/`epoll_pwait2` returning `EPOLLOUT` for user data that a
  recorded `epoll_ctl` registered for it, or a completed read/write/send/recv of at least
  one byte on it; that event is added to `supporting`. `SO_ERROR` is also 0 while the
  handshake is in progress, so `[0]` without it leaves the connect `pending`. The resolver
  event goes into the resolved connect's `supporting` and the resolved connect events into
  the resolver's; the `EISCONN` op keeps its own outcome (`failed`, `EISCONN`). Each pending
  connect is resolved once, by the first resolver. `poll`/`select`/`epoll` readiness or a
  later data transfer alone, or a later connect returning 0 or another errno, is not enough
  → stays `pending`.
* `MapLibrary`: successful `mmap` with `PROT_EXEC` (or `MAP_DENYWRITE`) of an fd resolved to a
  path, or successful open of a path matching `*.so` / `*.so.*`. Failed opens of `*.so*`
  paths are `Probe` ops with the path (loader search). `Runtime::library_probe_fallbacks`
  and `probe_satisfied_by` match a later load in the same process by the file name of its
  `path` or of its `ResolvedPath.literal`, so a soname opened through a symlink
  (`openat(…/libfoo.so.1) = 3</…/libfoo.so.1.4.2>`) satisfies the `libfoo.so.1` probes.
* `exe_chain`: executables from the root to this process (inherited from parent until own
  exec); `role` = `exe_chain` joined with `>` (`/usr/local/bin/app>/usr/bin/gzip`), or
  `?` segments when unknown. A completed exec with the importer note `orphan_resume` and a
  `fexecve` (`execveat(fd, "", …, AT_EMPTY_PATH)`) on an unknown descriptor append `?`.
  An exec of `/proc/self/fd/N` (glibc's `fexecve` fallback; also `/proc/thread-self/fd/N`,
  `/dev/fd/N`, `/proc/<own PID or task>/fd/N`) names the file behind descriptor N when the
  table knows it as a path (`derived`, the recorded text as `literal`); otherwise the
  recorded text.
  Each chain is bounded (32 entries, 4096 bytes; middle entries become `...`). The chains
  and roles copied into the `ProcInfo`s share a global budget of 64 MiB; a process whose
  chain does not fit gets `["...", newest]` (role `...>newest`) or `["..."]` (role `...`)
  when the newest entry is longer than 256 bytes, note `exe_chain_limit`, and
  `Runtime::truncated = true`. Roles are the cross-capture process identity used by compare.
* `Runtime::process(id)` indexes `pN` directly; verified evidence guarantees
  `processes[i].id == p{i+1}`, so its fallback scan is reached only for unverified
  documents.
* Bounded by `AnalysisLimits::max_fds_per_process`; on overflow note `fd_limit` and treat
  further fds as unknown.

## runfoil-analysis — graph, rules, diagnosis

```rust
pub mod graph { pub fn build(doc: &EvidenceDocument, rt: &Runtime, limits: &AnalysisLimits) -> Graph;
                impl Graph { pub fn to_json(&self) -> serde_json::Value; pub fn to_dot(&self) -> String; } }
pub mod rules { pub fn catalog() -> Vec<RuleMeta>; }                 // export: runfoil-rules/1
pub mod diagnosis { pub fn diagnose(doc: &EvidenceDocument, rt: &Runtime, limits: &AnalysisLimits) -> Diagnosis; }
```

* Graph (`runfoil-graph/1`): nodes `{id, kind: process|executable|file|endpoint|library, label}`
  with deterministic IDs (`proc:p1`, `file:/etc/x`, `ep:inet:127.0.0.1:7070`, …); edges
  `{id, from, to, kind, relation, outcome, events[]}` sorted; each edge anchored to ≥ 1 event
  ID; `truncated` flag and limits. DOT output escapes every label with `text::escape_dot`.
* Graph relations: a `connected` edge is `derived` when the runtime resolved a pending
  non-blocking connect's outcome from a later event (`getsockopt(SO_ERROR)` reporting an
  error, or 0 after recorded writable readiness, or a later connect on the same descriptor
  failing with `EISCONN`); its outcome is the resolved one,
  it is anchored to the connect event, and the resolver is in `op.supporting`, not in the
  edge's events. The resolving `EISCONN` connect has its own `direct` `failed` edge, and an
  unresolved pending connect stays `direct` `pending`. An edge anchored on a record with the
  importer note `ambiguous_pid_reuse` has relation `unknown`.
* Process labels: an exec recorded as ambiguous after PID reuse is not used as the
  instance's image (`<image> (a later exec record is ambiguous)`); the next instance of that
  PID is `? (image unknown)` until its own exec; a process whose newest `exe_chain` entry is
  `?` is `? (image unknown)` even when its record's `executable` names an earlier program.
* Findings treat records with the note `ambiguous_pid_reuse` as unattributed: they are named
  `pid N (pA or pB, image unknown: …)`, an exec among them belongs to neither instance's
  image, and RF-D009 cites them. A path the runtime derived from its argument, or took from
  a `-y` annotation that differs from it, is shown with the recorded argument
  (`… (recorded as …)`, `… (path argument …)`).
* Rules have stable IDs (`RF-D###` diagnostic, `RF-B###` behavioral), `version`, `title`,
  `kind`, `prerequisites` (op kinds/syscalls), `outcome_requirements`, `severity`,
  `confidence` (statement default), `benign_explanations[]`, `limitations[]`,
  `next_steps[]`. No ATT&CK mappings (not verifiable offline — omitted deliberately).
* Finding: `{id, rule_id, rule_version, kind: observation|diagnosis, title, statement,
  target, outcome, errno, why_it_matters, severity, confidence, supporting_events[],
  assumptions[], alternatives[], missing_context[], next_steps[], symptoms[{statement,
  events[]}], coverage_limited, rank}`. `id` = `<rule_id>@<first supporting event>`.
* Diagnosis (`runfoil-diagnosis/1`): `{format, format_version, capture_id, ruleset_version,
  ranking_policy, coverage {capture, parse, reasons}, findings[], suppressed{count, reason}}`.
* Ranking: category order (missing executable/config/dependency → permission/resource →
  failed child initialization → connection failure → abnormal termination → behavioral) then
  severity desc, confidence (verified first), first event seq, rule ID.
* Root-cause language only when evidence supports it (see `docs/DETECTION_ENGINE.md`).

## runfoil-compare — normalization, diff, fingerprint, baseline

* Normalization profile `runfoil-norm/1`; behaviors keyed by `(kind, actor role, op class,
  normalized target)`; attributes `outcome`, `errno`, `count`, `events[]`. PIDs/TIDs → roles;
  timestamps dropped; fds resolved to paths/endpoints; addresses dropped; temp paths
  (`/tmp/`, `/var/tmp/`, `/dev/shm/`, `/run/user/N/`) with random-looking components → `<tmp>`
  unless `keep_temp_paths`; multiplicity ignored unless `count_multiplicity`; ordering and
  concurrency ignored. Loader probes (failed `*.so*` opens followed by a successful load of the
  same base name, matched by the file name of the load's path or of its
  `ResolvedPath.literal`, so a soname opened through a symlink counts) are folded.
* Actor roles: a role chain containing `...` anywhere, including the runtime's budget forms
  `["...", newest]` and `["..."]`, is inexact and gives every operation of the process its
  final role. Library and file keys for opens with a `-y` annotation are the
  kernel-resolved path (for example `/usr/lib/x86_64-linux-gnu/libc.so.6` for an argument
  `/lib/x86_64-linux-gnu/libc.so.6` that names a symlink).
* Comparison inputs that carry the same capture ID but record different events are refused
  with `CompareError::Incompatible`, class `capture_id_collision` (CLI exit 3): `diff_checked`
  (used by `runfoil diff`), `diff_normalized`, baseline create, baseline compare and
  `report --baseline`. The same capture on both sides is not a collision. The unchecked
  `diff` entry point does not check capture IDs; use it only for inputs known to be
  distinct captures.
* `diff` (`runfoil-diff/1`), `fingerprint` (`runfoil-fingerprint/1`, algorithm `runfoil-fp/1`:
  SHA-256 over sorted unique canonical lines `kind\tactor\top\ttarget\toutcome\terrno\n`),
  baseline (`runfoil-baseline/1`) — see `docs/BASELINES.md`.

## runfoil-report

Terminal text, Markdown, static HTML (no scripts, no remote assets), report JSON, native
JSONL export (`runfoil-export/1`, one record per line: `header`, `process`, `event`,
`finding`, `accounting`, `trailer`). Every untrusted string goes through `text::*`.

## runfoil-capture

`strace -f -ttt -T -y -s 256 -o <spool> [--kill-on-exit] -- PROGRAM ARGS…` launched in its own
process group with a private spool directory (0700) and spool file (0600). See
`docs/CLI_REFERENCE.md#capture` for completion reasons, error classes and cleanup scope.

## Exit codes (all commands)

| Code | Meaning |
| --- | --- |
| 0 | Success; no differences; verification passed |
| 1 | Differences or baseline deviations found (`diff`, `baseline compare`, `fingerprint --compare`) |
| 2 | Usage or operational error (bad arguments, unreadable input, refused overwrite) |
| 3 | Verification failed, or analysis refused unverified/invalid evidence |
| 4 | Capture stopped early (timeout, output limit, interrupt) or the tracer failed; partial evidence written |
| 5 | Tracer unavailable, ptrace denied, or launch failed; no evidence written |

The traced program's own exit status is never mapped onto Runfoil's exit code; it is in
`capture.live.child_exit` and in the capture summary on stderr.

//! Persisted evidence model (`runfoil-evidence` format, version 1).
//!
//! The evidence document is the single source of truth for every later command. It holds
//! *observations* (events) parsed from a trace, the capture-scoped process identities the
//! parser assigned, and the accounting that tells a consumer how much of the input was
//! understood. Analysis results (graphs, findings, diffs) are derived from it and are never
//! stored inside it.
//!
//! Field availability and the meaning of absent values are documented in
//! `docs/EVIDENCE_MODEL.md`. In short: an absent (`null`) optional field means "the source
//! did not provide this", never "zero" or "success".

use serde::{Deserialize, Serialize};

use crate::limits::ParseLimits;

/// Top-level persisted evidence document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceDocument {
    /// Always [`crate::version::EVIDENCE_FORMAT`].
    pub format: String,
    /// Always [`crate::version::EVIDENCE_FORMAT_VERSION`] for documents written by this build.
    pub format_version: u32,
    /// Capture-level metadata: identity, source, completeness, redaction, live-capture details.
    pub capture: CaptureInfo,
    /// Input and parser accounting.
    pub accounting: Accounting,
    /// Parser limits that were in force while this document was produced.
    pub limits: ParseLimits,
    /// Bounded parser warnings. `accounting.warnings_total` counts all warnings, including
    /// those not retained here.
    pub warnings: Vec<Warning>,
    /// Capture-scoped process instances, in order of first appearance and numbered in that
    /// order: `processes[i].id` is `p{i+1}` (structural verification enforces it).
    pub processes: Vec<ProcessRecord>,
    /// Observations, in source order (`seq` ascending).
    pub events: Vec<Event>,
}

/// Capture-level metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureInfo {
    /// Capture identifier: `cap-` followed by 16 lowercase hex digits. Unique per distinct
    /// raw input; never meaningful across captures as a behavioral identity.
    pub capture_id: String,
    /// Where the raw observations came from.
    pub source: SourceInfo,
    /// RFC 3339 UTC creation time of this document, or `None` when suppressed for
    /// reproducible output.
    pub created_at: Option<String>,
    /// Tool that wrote the document.
    pub producer: Producer,
    /// Timestamp syntax detected in the input.
    pub timestamp_format: TimestampFormat,
    /// What redaction was applied before persistence.
    pub redaction: RedactionInfo,
    /// Capture and parse completeness, kept separate.
    pub completeness: Completeness,
    /// Present only for live captures.
    pub live: Option<LiveCaptureInfo>,
}

/// Origin of the raw observations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceInfo {
    /// Import of an existing strace text file, or a live capture.
    pub kind: SourceKind,
    /// Base name of the imported file (redacted, sanitized), if any. Directory components
    /// are never stored.
    pub name: Option<String>,
    /// SHA-256 (lowercase hex) of the raw input bytes that were read. For a live capture this
    /// is the digest of the tracer spool file. The raw input itself is never persisted.
    pub sha256: String,
    /// Number of raw input bytes the digest covers.
    pub bytes: u64,
}

/// Kind of observation source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// `runfoil import strace`.
    StraceImport,
    /// `runfoil capture`.
    LiveCapture,
}

/// Name and version of the producing tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    /// Tool name, `runfoil`.
    pub name: String,
    /// Tool version (crate version).
    pub version: String,
}

/// Timestamp syntax detected across the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampFormat {
    /// No timestamps on any line.
    None,
    /// `HH:MM:SS` (strace `-t`).
    TimeOfDay,
    /// `HH:MM:SS.ffffff` (strace `-tt`).
    TimeOfDayFraction,
    /// `seconds.ffffff` since the epoch (strace `-ttt`).
    Epoch,
    /// Seconds relative to the previous line (strace `-r`).
    Relative,
    /// More than one syntax, or timestamps on only some lines.
    Mixed,
}

/// Redaction applied before persistence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedactionInfo {
    /// Redaction profile identifier, e.g. `runfoil-redact/1`.
    pub profile: String,
    /// I/O payload buffers (read/write/send/recv data) replaced by their length.
    pub payloads: bool,
    /// Environment variable values dropped (names kept).
    pub env_values: bool,
    /// Home-directory user names replaced in paths.
    pub home_paths: bool,
    /// Number of individual values replaced.
    pub redacted_values: u64,
}

/// Completeness, with capture coverage kept separate from parser coverage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Completeness {
    /// Whether the trace appears to cover the observed processes' lifetimes.
    pub capture: CaptureCompleteness,
    /// Whether every consumed input line was understood.
    pub parse: ParseCompleteness,
    /// Machine-readable reason codes (e.g. `unfinished_at_eof`, `limit_max_events`,
    /// `process_without_exit`, `malformed_lines`).
    pub reasons: Vec<String>,
}

/// Capture coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureCompleteness {
    /// Every observed process has a recorded termination and no input was truncated.
    Complete,
    /// Some lifetime or input is demonstrably missing.
    Partial,
    /// Coverage cannot be judged from the input.
    Unknown,
}

/// Parser coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseCompleteness {
    /// Every consumed line produced a complete event or a recognized tracer message.
    Complete,
    /// Some lines were malformed, dropped, or produced partial events.
    Partial,
}

/// Live-capture details.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiveCaptureInfo {
    /// Program and arguments as launched, after redaction.
    pub argv: Vec<String>,
    /// Why the capture ended.
    pub completion: CompletionReason,
    /// Exit semantics of the traced root process, from the trace itself.
    pub child_exit: Option<ChildExit>,
    /// Wall time from launch to tracer exit, in milliseconds.
    pub wall_time_ms: u64,
    /// Configured wall-time limit, in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Configured limit on raw trace bytes.
    pub max_trace_bytes: u64,
    /// Tracer version string as reported by the tracer, bounded.
    pub tracer_version: Option<String>,
    /// Exact tracer options used (no program arguments).
    pub tracer_options: Vec<String>,
    /// Operating system and architecture of the capture host (`std::env::consts`).
    pub platform: Platform,
}

/// Host platform identity (no host names or user names).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    /// e.g. `linux`.
    pub os: String,
    /// e.g. `x86_64`.
    pub arch: String,
}

/// Why a live capture ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletionReason {
    /// The tracer exited after the traced root process ended.
    ChildExited,
    /// The wall-time limit was reached and the capture group was stopped.
    Timeout,
    /// The raw trace size limit was reached and the capture group was stopped.
    OutputLimit,
    /// Runfoil received SIGINT, SIGTERM, SIGHUP or SIGQUIT (or its caller set the interrupt
    /// flag) and stopped the capture group. Also recorded when the interrupt flag was set
    /// by the time the tracer had already exited by itself (for example because the same
    /// SIGTERM reached both Runfoil and the tracer) and the trace is incomplete, that is,
    /// the capture would otherwise be `tracer_failed` (no root process with a successful
    /// exec and an exit record) or `output_limit` (the raw-trace limit or a parser limit
    /// was reached). A complete trace then stays `child_exited`. SIGTSTP suspends a
    /// capture and does not interrupt it.
    Interrupted,
    /// The tracer exited without a usable trace of the root process.
    TracerFailed,
}

/// Exit semantics of a traced process.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildExit {
    /// How the process ended.
    pub kind: ExitKind,
    /// Exit code for `exited`.
    pub code: Option<i32>,
    /// Signal name for `killed`.
    pub signal: Option<String>,
    /// Event that records the termination, if observed.
    pub event: Option<String>,
}

/// Termination kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExitKind {
    /// Normal exit with a status code.
    Exited,
    /// Terminated by a signal.
    Killed,
    /// No termination record was observed.
    Unknown,
}

/// Input and parser accounting. Units are stated in each field name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Accounting {
    /// Size of the input in bytes, when known before reading (file size).
    pub input_bytes: Option<u64>,
    /// Bytes actually consumed by the parser.
    pub bytes_read: u64,
    /// Lines consumed (a final line without a newline counts).
    pub input_lines: u64,
    /// Empty or whitespace-only lines.
    pub blank_lines: u64,
    /// Lines that contributed to a complete or partial event.
    pub lines_parsed: u64,
    /// Lines recognized as tracer messages (`strace: Process N attached`, etc.).
    pub tracer_message_lines: u64,
    /// Lines that could not be parsed at all (no event produced).
    pub lines_malformed: u64,
    /// Lines skipped because of limits (oversized lines, or lines after the stop point if
    /// they were counted). Unit: lines.
    pub lines_dropped: u64,
    /// Events stored in `events`.
    pub events_total: u64,
    /// Stored events whose record was complete.
    pub events_complete: u64,
    /// Stored events with partial evidence (unfinished at EOF, orphan resume, truncated).
    pub events_partial: u64,
    /// Stored events for syscalls unknown to this parser (kept in bounded form).
    pub events_unknown_syscall: u64,
    /// Events not stored because a limit was reached. Unit: events.
    pub events_dropped: u64,
    /// Unfinished/resumed line pairs merged into a single event.
    pub resumed_pairs: u64,
    /// All warnings raised, including those not retained.
    pub warnings_total: u64,
    /// Warnings retained in `warnings`.
    pub warnings_retained: u64,
    /// True when processing stopped before the end of the input.
    pub truncated: bool,
    /// Why processing stopped.
    pub stop_reason: StopReason,
}

/// Why the parser stopped consuming input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StopReason {
    /// End of input.
    #[default]
    Eof,
    /// `max_input_bytes` reached.
    LimitMaxInputBytes,
    /// `max_events` reached.
    LimitMaxEvents,
    /// `max_evidence_bytes` reached: storing more events would exceed the evidence budget.
    LimitMaxEvidenceBytes,
    /// Reading the input failed part-way.
    ReadError,
}

/// Bounded parser warning. Never contains raw input text.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warning {
    /// Stable snake_case code, e.g. `malformed_line`, `orphan_resume`.
    pub code: String,
    /// 1-based input line, when the warning concerns one line.
    pub line: Option<u64>,
    /// Fixed-template description (no input text).
    pub message: String,
}

/// A capture-scoped process instance. A PID that exits and reappears gets a new instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessRecord {
    /// `p<N>`, assigned in order of first appearance: the record at index N-1 of
    /// [`EvidenceDocument::processes`].
    pub id: String,
    /// Process ID (thread-group leader task ID) as observed.
    pub pid: u32,
    /// 0 for the first instance of `pid` in this capture, incremented on reuse.
    pub generation: u32,
    /// Task IDs observed for this instance (the leader first, then threads in order).
    pub tasks: Vec<u32>,
    /// Link to the parent instance.
    pub parent: ParentLink,
    /// First event attributed to this instance.
    pub first_event: String,
    /// Last event attributed to this instance.
    pub last_event: String,
    /// `execve`/`execveat` events of this instance, successful or not, in order.
    pub exec_events: Vec<String>,
    /// Path of the last successful exec, after redaction. `None` when no successful exec was
    /// observed (the program image is then unknown, not "none").
    pub executable: Option<String>,
    /// Termination, when observed.
    pub exit: Option<ProcessExit>,
}

/// How a process instance relates to its parent.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParentLink {
    /// Parent process instance ID, if known.
    pub process: Option<String>,
    /// Evidence strength of the link.
    pub relation: Relation,
    /// The clone/fork/vfork event in the parent that returned this PID, if observed.
    pub event: Option<String>,
}

/// Strength of a relationship.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// Directly recorded (e.g. clone returned this child's PID).
    Direct,
    /// Deterministically derived from cited observations (e.g. fd → path via open return).
    Derived,
    /// Related observations; causality unresolved.
    Correlated,
    /// Not established by the input.
    Unknown,
}

/// Observed termination of a process instance.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessExit {
    /// `exited` or `killed`.
    pub kind: ExitKind,
    /// Exit code for `exited`.
    pub code: Option<i32>,
    /// Signal name for `killed`.
    pub signal: Option<String>,
    /// Whether the tracer reported a core dump.
    pub core_dumped: bool,
    /// The `+++ exited/killed +++` event.
    pub event: String,
}

/// One observation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Capture-scoped stable ID `e<seq>`.
    pub id: String,
    /// 1-based position in source order. Source order resolves display ties only; it is not
    /// a causal order across tasks.
    pub seq: u64,
    /// Input locations. One span for a complete line, two for an unfinished/resumed pair.
    pub source: Vec<SourceSpan>,
    /// Task ID from the line prefix (or the single traced task when no prefix exists).
    pub task: u32,
    /// Process instance (`p<N>`) this task belonged to at this point.
    pub process: String,
    /// Timestamp as recorded, if any.
    pub timestamp: Option<Timestamp>,
    /// Record kind.
    pub kind: EventKind,
    /// Behavioral family.
    pub family: Family,
    /// Syscall name, signal name (for `signal`), or `exit`/`killed`.
    pub name: String,
    /// Structured arguments (redacted).
    pub args: Vec<Arg>,
    /// Return value, when one was recorded.
    pub ret: Option<ReturnValue>,
    /// Observation outcome (not an inference about intent).
    pub outcome: Outcome,
    /// Syscall duration in microseconds (strace `-T`), if recorded.
    pub duration_us: Option<u64>,
    /// Parsing quality.
    pub parse: ParseQuality,
    /// Confidence in the event's own fields (`verified` for a complete record).
    pub confidence: Confidence,
    /// True when at least one value in this event was redacted.
    pub redacted: bool,
    /// Machine-readable notes, e.g. `unfinished_at_eof`, `orphan_resume`, `interrupted`,
    /// `args_truncated`, `string_truncated`.
    pub notes: Vec<String>,
}

/// Location of an observation in the raw input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceSpan {
    /// 1-based line number.
    pub line: u64,
    /// Byte offset of the first byte of the line in the input.
    pub byte_start: u64,
    /// Byte offset one past the last byte of the line, excluding the line terminator.
    pub byte_end: u64,
}

/// Recorded timestamp.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timestamp {
    /// Timestamp text exactly as recorded (digits, `:` and `.` only).
    pub raw: String,
    /// Syntax of this timestamp.
    pub kind: TimestampKind,
    /// Microseconds: since the epoch (`epoch`), since midnight (`time_of_day*`), or since the
    /// previous line (`relative`). `None` if the value did not fit.
    pub micros: Option<i64>,
}

/// Per-line timestamp syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimestampKind {
    /// `HH:MM:SS`.
    TimeOfDay,
    /// `HH:MM:SS.ffffff`.
    TimeOfDayFraction,
    /// `seconds.ffffff` since the epoch.
    Epoch,
    /// Relative seconds.
    Relative,
}

/// Record kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A system call.
    Syscall,
    /// A signal delivery (`--- SIGxxx {...} ---`).
    Signal,
    /// `+++ exited with N +++`.
    Exit,
    /// `+++ killed by SIGxxx +++`.
    Killed,
}

/// Behavioral family used for grouping and rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// Process creation, execution, termination, waiting, identity.
    Process,
    /// File and directory activity.
    File,
    /// Descriptor operations (dup, close, fcntl, pipe, ...).
    Descriptor,
    /// Sockets and connections.
    Network,
    /// Memory mapping and protection.
    Memory,
    /// Credentials, capabilities, permission changes.
    Permission,
    /// Signal delivery and signal-handling syscalls.
    Signal,
    /// Other inter-process communication.
    Ipc,
    /// Clocks and sleeping.
    Time,
    /// Anything else, including unknown syscalls.
    Other,
}

/// Observation outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Entry was observed but no result (unfinished at end of input, interrupted for
    /// restart, or a call that does not return such as `exit_group`).
    Attempted,
    /// The call returned a non-error result (or a signal/exit record was observed).
    Completed,
    /// The call returned an error (errno recorded).
    Failed,
    /// The call reported an in-progress state (e.g. `connect` → `EINPROGRESS`); later
    /// evidence is required to establish the final outcome.
    Pending,
    /// The record does not establish an outcome.
    Unknown,
}

/// Parsing quality.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseQuality {
    /// Every part of the record was parsed.
    Complete,
    /// Part of the record is missing (orphan resume, unfinished at EOF, truncated line).
    Partial,
    /// Structurally a syscall line, but the syscall is unknown to this parser.
    UnknownSyscall,
}

/// Confidence classes for statements. See `docs/DETECTION_ENGINE.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// A directly recorded observation supports the precise assertion.
    Verified,
    /// A documented deterministic transformation of cited observations supports it.
    Derived,
    /// The observations are related; causality is unresolved.
    Correlated,
    /// An explanation fits the evidence and needs an independent check.
    Hypothesis,
    /// The available observations cannot settle the question.
    Unknown,
}

/// Severity, independent of confidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Context only.
    Info,
    /// Minor.
    Low,
    /// Warrants review.
    Medium,
    /// Likely to break the workload or indicates risky behavior.
    High,
}

/// Recorded return value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReturnValue {
    /// Return token as printed (`-1`, `0`, `0x7f...`, `?`), bounded.
    pub raw: String,
    /// Numeric value when the token is a decimal or hex integer that fits in i64.
    pub value: Option<i64>,
    /// Symbolic errno name (`ENOENT`) when an error was reported.
    pub errno: Option<String>,
    /// Errno description from the tracer, bounded.
    pub errno_text: Option<String>,
    /// Path annotation of a returned descriptor (strace `-y`: `= 3</etc/hosts>`), redacted.
    pub fd_path: Option<String>,
    /// Any other parenthesized annotation (e.g. `(flags O_RDWR)`, `(Timeout)`), bounded.
    pub annotation: Option<String>,
}

/// Structured syscall argument.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case", deny_unknown_fields)]
pub enum Arg {
    /// Decimal integer.
    Int {
        /// Value.
        v: i64,
    },
    /// Integer literal that does not fit in i64, or an octal literal, kept as text.
    Num {
        /// Literal text.
        v: String,
    },
    /// Hexadecimal literal (addresses, masks).
    Hex {
        /// Literal text including `0x`.
        v: String,
    },
    /// Decoded string that is valid UTF-8.
    Str {
        /// Decoded value.
        v: String,
        /// True when the tracer truncated the string (`"..."...`).
        truncated: bool,
    },
    /// Decoded string that is not valid UTF-8, as lowercase hex.
    Bytes {
        /// Hex-encoded bytes.
        hex: String,
        /// True when the tracer truncated the string.
        truncated: bool,
    },
    /// `|`-separated flag set.
    Flags {
        /// Flag names and numeric parts in recorded order.
        v: Vec<String>,
    },
    /// Bare symbolic constant (`AT_FDCWD`, `NULL`, `SIGCHLD`).
    Sym {
        /// Symbol.
        v: String,
    },
    /// Descriptor annotated with a path (strace `-y`: `3</etc/hosts>`).
    Fd {
        /// Descriptor number.
        v: i64,
        /// Annotated path or socket description, redacted.
        path: String,
    },
    /// `[...]` array.
    Array {
        /// Elements.
        v: Vec<Arg>,
        /// True when elements were omitted (by the tracer or by a limit).
        truncated: bool,
    },
    /// `{...}` structure.
    Struct {
        /// Fields in recorded order.
        v: Vec<Field>,
        /// True when fields were omitted (by the tracer or by a limit).
        truncated: bool,
    },
    /// Function-like form (`htons(80)`, `inet_addr("127.0.0.1")`, `makedev(0x1, 0x3)`).
    Call {
        /// Function name.
        name: String,
        /// Arguments.
        args: Vec<Arg>,
    },
    /// Value changed by the call (`[1] => [2]`).
    InOut {
        /// Value on entry.
        before: Box<Arg>,
        /// Value on exit.
        after: Box<Arg>,
    },
    /// Elided content (`...` or `/* 23 vars */`).
    Omitted {
        /// Comment text, if any (bounded).
        note: Option<String>,
    },
    /// Expression the parser does not model, bounded and redacted.
    Expr {
        /// Text.
        v: String,
    },
    /// Value removed by redaction.
    Redacted {
        /// Reason code (`payload`, `secret_pattern`, `env_value`, `argv_secret`, ...).
        reason: String,
        /// Length in bytes of the removed value, when known.
        len: Option<u64>,
    },
}

/// Structure field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    /// Field name, or `None` for positional members.
    pub k: Option<String>,
    /// Field value.
    pub v: Arg,
}

impl Arg {
    /// Returns the string value of a `Str` argument.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Arg::Str { v, .. } => Some(v),
            _ => None,
        }
    }

    /// Returns the integer value of an `Int` or `Fd` argument, or of a hex literal that fits.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Arg::Int { v } | Arg::Fd { v, .. } => Some(*v),
            Arg::Hex { v } => {
                let digits = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X"))?;
                i64::from_str_radix(digits, 16).ok()
            }
            _ => None,
        }
    }

    /// Returns flag names for `Flags`, or a single-element list for `Sym`.
    pub fn flag_names(&self) -> Vec<&str> {
        match self {
            Arg::Flags { v } => v.iter().map(String::as_str).collect(),
            Arg::Sym { v } => vec![v.as_str()],
            _ => Vec::new(),
        }
    }

    /// True when this argument is a flag set (or symbol) containing `name`.
    pub fn has_flag(&self, name: &str) -> bool {
        self.flag_names().contains(&name)
    }
}

impl Event {
    /// Returns argument `i`, if present.
    pub fn arg(&self, i: usize) -> Option<&Arg> {
        self.args.get(i)
    }

    /// Returns the errno name for a failed call.
    pub fn errno(&self) -> Option<&str> {
        self.ret.as_ref().and_then(|r| r.errno.as_deref())
    }

    /// Returns the numeric return value, if recorded.
    pub fn ret_value(&self) -> Option<i64> {
        self.ret.as_ref().and_then(|r| r.value)
    }

    /// First source line, for display.
    pub fn first_line(&self) -> Option<u64> {
        self.source.first().map(|s| s.line)
    }
}

impl EvidenceDocument {
    /// Looks up an event by capture-scoped ID. Linear in the worst case; IDs are `e<seq>`,
    /// so the common case is a direct index.
    pub fn event(&self, id: &str) -> Option<&Event> {
        if let Some(seq) = crate::ids::parse_event_id(id)
            && let Some(idx) = usize::try_from(seq).ok().and_then(|s| s.checked_sub(1))
            && let Some(ev) = self.events.get(idx)
            && ev.id == id
        {
            return Some(ev);
        }
        self.events.iter().find(|e| e.id == id)
    }

    /// Looks up a process instance by ID. Process records are numbered `p1`, `p2`, ... in
    /// document order, so `pN` is at index N-1 in every document that passes structural
    /// verification (`runfoil-evidence` rejects other orders); for an unverified document
    /// whose records are out of order, this falls back to a linear scan.
    pub fn process(&self, id: &str) -> Option<&ProcessRecord> {
        if let Some(n) = crate::ids::parse_process_id(id)
            && let Some(idx) = usize::try_from(n).ok().and_then(|s| s.checked_sub(1))
            && let Some(p) = self.processes.get(idx)
            && p.id == id
        {
            return Some(p);
        }
        self.processes.iter().find(|p| p.id == id)
    }
}

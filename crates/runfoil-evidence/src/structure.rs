//! Structural validation: identifiers, every declared relationship, accounting identities,
//! and manifest/document consistency.
//!
//! Every loop is bounded by the length of a document collection; nothing recurses; the
//! error list is capped by [`crate::MAX_REPORTED_ERRORS`].

use std::collections::{HashMap, HashSet};

use runfoil_core::digest;
use runfoil_core::ids;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{
    Arg, CaptureCompleteness, EventKind, EvidenceDocument, ExitKind, Outcome, ProcessRecord,
    SourceKind, StopReason,
};
use runfoil_core::version::{EVIDENCE_FORMAT, EVIDENCE_FORMAT_VERSION};

use crate::error::{ErrorClass, ErrorSink, VerifyError, safe_id};
use crate::gate::MAX_ARG_NESTING;
use crate::manifest::{Manifest, len_u64};

/// Every event note code `runfoil-evidence/1` defines (`docs/EVIDENCE_MODEL.md`, "Event
/// notes"), in sorted order. Structural verification rejects any other note as
/// `schema_violation`; an event lists each note at most once, so it carries at most
/// `EVENT_NOTE_CODES.len()` notes (the streaming gate enforces that count before the typed
/// parse).
pub const EVENT_NOTE_CODES: [&str; 18] = [
    "ambiguous_pid_reuse",
    "args_truncated",
    "core_dumped",
    "interrupted",
    "malformed_return",
    "mismatched_resume",
    "missing_return",
    "no_return",
    "orphan_resume",
    "pending_limit",
    "restarted",
    "stopped",
    "string_truncated",
    "truncated_record",
    "unfinished_at_eof",
    "unfinished_at_exit",
    "unfinished_superseded",
    "unknown_syscall",
];

/// Most source spans an event has: one line, or the two lines of an unfinished/resumed pair.
pub(crate) const MAX_SOURCE_SPANS: usize = 2;

/// The completeness reason code that names `stop` (`None` for `eof`). The importer adds
/// exactly this code when processing stops early, and no other stop code.
pub fn stop_reason_code(stop: StopReason) -> Option<&'static str> {
    match stop {
        StopReason::Eof => None,
        StopReason::LimitMaxInputBytes => Some("limit_max_input_bytes"),
        StopReason::LimitMaxEvents => Some("limit_max_events"),
        StopReason::LimitMaxEvidenceBytes => Some("limit_max_evidence_bytes"),
        StopReason::ReadError => Some("read_error"),
    }
}

/// Every stop reason that is not `eof`, so its code can be checked against the reasons.
const EARLY_STOPS: [StopReason; 4] = [
    StopReason::LimitMaxInputBytes,
    StopReason::LimitMaxEvents,
    StopReason::LimitMaxEvidenceBytes,
    StopReason::ReadError,
];

/// True for the syscall names whose records a process lists in `exec_events`.
fn is_exec_name(name: &str) -> bool {
    matches!(name, "execve" | "execveat")
}

/// Validates every structural rule of a `runfoil-evidence/1` document and returns the
/// errors found (at most [`crate::MAX_REPORTED_ERRORS`]; an empty vector means valid).
///
/// Checked: format/version; capture ID and digest syntax; event IDs `e<seq>`, unique, `seq`
/// strictly increasing; at least one well-formed source span per event, lines increasing
/// within an event and inside the consumed input; `event.process` exists; process IDs
/// `p<N>`, unique and numbered `p1`, `p2`, ... in document order (`processes[i].id` is
/// `p{i+1}`); `(pid, generation)` unique; `first_event`, `last_event`,
/// `exec_events[]`, `exit.event`, `parent.event`, `live.child_exit.event` exist; first,
/// last, exec and exit events belong to their process; exit events are exit/killed records;
/// `parent.process` exists, differs from the process and forms no cycle; `parent.event`
/// belongs to the parent; qualified references (`cap-…:eN`) to another capture are foreign,
/// to this capture resolve like local ones; accounting identities; retained warnings,
/// events and processes within the persisted limits; `live` present iff the source is a
/// live capture; failed events carry an errno; reason/warning/note codes are snake_case;
/// event notes are codes from [`EVENT_NOTE_CODES`], sorted and unique; an event has one or
/// two source spans; a process's `tasks` are unique; `exec_events` lists exactly the
/// `execve`/`execveat` syscall records of its process, in `seq` order; `accounting.truncated`
/// is true exactly when `stop_reason` is not `eof`, a truncated document has
/// `completeness.capture = partial`, and the reasons name the stop reason's code
/// ([`stop_reason_code`]) and no other stop code; a `limit_*` stop reason agrees with the
/// document's limits and accounting (`limit_max_events`: `events_total` reaches
/// `limits.max_events` and a line and an event were dropped; `limit_max_input_bytes`:
/// `bytes_read` equals `limits.max_input_bytes`; `limit_max_evidence_bytes`: a line was
/// dropped); `bytes` arguments hold lowercase hex; the capture ID equals
/// [`ids::derive_capture_id`]`(source.sha256, limits, redaction)`; every argument obeys the
/// document's own limits (at most `limits.max_elements` arguments per event and elements
/// per `array`, `struct`, `call` and `flags`; at most `limits.max_string_bytes` bytes per
/// string value, decoded bytes for `bytes`; containers nested at most
/// `min(limits.max_nesting, MAX_ARG_NESTING)` deep).
pub fn validate_structure(doc: &EvidenceDocument) -> Vec<VerifyError> {
    let mut sink = ErrorSink::new();
    validate_into(doc, &mut sink);
    sink.into_parts().0
}

/// True for a machine-readable code: `^[a-z][a-z0-9_]{0,63}$`.
pub(crate) fn is_code(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(c) if c.is_ascii_lowercase())
        && b.len() <= 64
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// RFC 3339 date-time syntax (`YYYY-MM-DDTHH:MM:SS[.frac](Z|±HH:MM)`), digits only checked.
pub(crate) fn is_rfc3339(s: &str) -> bool {
    let b = s.as_bytes();
    let digit = |i: usize| b.get(i).is_some_and(u8::is_ascii_digit);
    let is = |i: usize, c: u8| b.get(i) == Some(&c);
    let date = (0..4).all(digit)
        && is(4, b'-')
        && digit(5)
        && digit(6)
        && is(7, b'-')
        && digit(8)
        && digit(9);
    let sep = matches!(b.get(10), Some(b'T' | b't'));
    let time = digit(11)
        && digit(12)
        && is(13, b':')
        && digit(14)
        && digit(15)
        && is(16, b':')
        && digit(17)
        && digit(18);
    if !(date && sep && time) {
        return false;
    }
    let mut i = 19;
    if is(i, b'.') {
        i += 1;
        let start = i;
        while digit(i) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    match b.get(i..) {
        Some([b'Z' | b'z']) => true,
        Some([b'+' | b'-', h1, h2, b':', m1, m2]) => {
            [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit())
        }
        _ => false,
    }
}

#[derive(Clone, Copy)]
enum RefKind {
    Event,
    Process,
}

impl RefKind {
    fn noun(self) -> &'static str {
        match self {
            RefKind::Event => "event",
            RefKind::Process => "process",
        }
    }
}

enum Resolved<'a> {
    Local(&'a str),
    Foreign,
    Invalid,
}

fn resolve<'a>(r: &'a str, own_capture: &str, kind: RefKind) -> Resolved<'a> {
    let reference = ids::parse_reference(r);
    let local_ok = match kind {
        RefKind::Event => ids::parse_event_id(reference.local).is_some(),
        RefKind::Process => ids::parse_process_id(reference.local).is_some(),
    };
    match reference.capture {
        Some(cap) if !ids::is_capture_id(cap) => Resolved::Invalid,
        _ if !local_ok => Resolved::Invalid,
        Some(cap) if cap != own_capture => Resolved::Foreign,
        _ => Resolved::Local(reference.local),
    }
}

fn err(class: ErrorClass, msg: impl Into<String>, loc: impl Into<String>) -> VerifyError {
    VerifyError::at(class, msg, loc)
}

struct Index<'a> {
    doc: &'a EvidenceDocument,
    events: HashMap<&'a str, usize>,
    processes: HashMap<&'a str, usize>,
}

impl<'a> Index<'a> {
    /// Checks a reference and returns the index of its target in the document collection.
    fn check_ref(
        &self,
        r: &str,
        kind: RefKind,
        field: &str,
        ptr: &str,
        sink: &mut ErrorSink,
    ) -> Option<usize> {
        match resolve(r, &self.doc.capture.capture_id, kind) {
            Resolved::Invalid => {
                sink.push(err(
                    ErrorClass::SchemaViolation,
                    format!("{field} is not a valid {} reference", kind.noun()),
                    ptr,
                ));
                None
            }
            Resolved::Foreign => {
                sink.push(err(
                    ErrorClass::ForeignReference,
                    format!(
                        "{field} references {} {} from another capture",
                        kind.noun(),
                        safe_id(r)
                    ),
                    ptr,
                ));
                None
            }
            Resolved::Local(local) => {
                let map = match kind {
                    RefKind::Event => &self.events,
                    RefKind::Process => &self.processes,
                };
                let found = map.get(local).copied();
                if found.is_none() {
                    sink.push(err(
                        ErrorClass::DanglingReference,
                        format!(
                            "{field} references {} {}, which does not exist",
                            kind.noun(),
                            safe_id(r)
                        ),
                        ptr,
                    ));
                }
                found
            }
        }
    }

    /// Local process ID the event at `idx` is attributed to, when its reference resolves.
    fn owner(&self, idx: usize) -> Option<&'a str> {
        let ev = self.doc.events.get(idx)?;
        match resolve(&ev.process, &self.doc.capture.capture_id, RefKind::Process) {
            Resolved::Local(l) => Some(l),
            _ => None,
        }
    }

    /// Checks that the event at `idx` is attributed to `process_id`.
    fn check_belongs(
        &self,
        idx: usize,
        process_id: &str,
        field: &str,
        ptr: &str,
        sink: &mut ErrorSink,
    ) {
        if let Some(owner) = self.owner(idx)
            && owner != process_id
        {
            sink.push(err(
                ErrorClass::InconsistentMetadata,
                format!(
                    "{field} names an event attributed to process {}, not {}",
                    safe_id(owner),
                    safe_id(process_id)
                ),
                ptr,
            ));
        }
    }
}

pub(crate) fn validate_into(doc: &EvidenceDocument, sink: &mut ErrorSink) {
    check_header(doc, sink);
    check_accounting(doc, sink);
    check_warnings(doc, sink);
    let index = build_index(doc, sink);
    check_events(doc, &index, sink);
    check_processes(doc, &index, sink);
    check_live(doc, &index, sink);
}

fn check_header(doc: &EvidenceDocument, sink: &mut ErrorSink) {
    if doc.format != EVIDENCE_FORMAT || doc.format_version != EVIDENCE_FORMAT_VERSION {
        sink.push(err(
            ErrorClass::UnsupportedEvidenceVersion,
            format!("document is not {EVIDENCE_FORMAT}/{EVIDENCE_FORMAT_VERSION}"),
            "/format_version",
        ));
    }
    let cap = &doc.capture;
    if !ids::is_capture_id(&cap.capture_id) {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "capture_id does not have capture ID syntax (cap- and 16 lowercase hex digits)",
            "/capture/capture_id",
        ));
    }
    if !digest::is_sha256_hex(&cap.source.sha256) {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "source.sha256 is not 64 lowercase hex digits",
            "/capture/source/sha256",
        ));
    }
    // The capture ID is derived from the input digest, the parse limits and the redaction
    // policy (`runfoil-capture-id/1`, ADR 0001), so equal IDs mean equal event numbering.
    // Only checked when both fields have valid syntax (otherwise that is reported above).
    if ids::is_capture_id(&cap.capture_id)
        && let Some(expected) =
            ids::derive_capture_id(&cap.source.sha256, &doc.limits, &cap.redaction)
        && expected != cap.capture_id
    {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            "capture_id is not the ID derived from source.sha256, limits and the redaction \
             policy (runfoil-capture-id/1)",
            "/capture/capture_id",
        ));
    }
    if let Some(name) = &cap.source.name
        && (name.contains('/') || name.contains('\0'))
    {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "source.name must be a base name without directory components",
            "/capture/source/name",
        ));
    }
    if let Some(ts) = &cap.created_at
        && !is_rfc3339(ts)
    {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "created_at is not an RFC 3339 date-time",
            "/capture/created_at",
        ));
    }
    if cap.producer.name.is_empty() || cap.producer.version.is_empty() {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "producer name and version must be non-empty",
            "/capture/producer",
        ));
    }
    if cap.redaction.profile.is_empty() {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "redaction profile must be non-empty",
            "/capture/redaction/profile",
        ));
    }
    let reasons = &cap.completeness.reasons;
    for (i, r) in reasons.iter().enumerate() {
        if !is_code(r) {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "completeness reason is not a snake_case code",
                format!("/capture/completeness/reasons/{i}"),
            ));
        }
    }
    if !reasons.windows(2).all(|w| matches!(w, [a, b] if a < b)) {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "completeness reasons must be sorted and unique",
            "/capture/completeness/reasons",
        ));
    }
    let is_live = cap.source.kind == SourceKind::LiveCapture;
    if cap.live.is_some() != is_live {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            if is_live {
                "source.kind is live_capture but live details are absent"
            } else {
                "live details are present but source.kind is not live_capture"
            },
            "/capture/live",
        ));
    }
}

fn check_accounting(doc: &EvidenceDocument, sink: &mut ErrorSink) {
    let a = &doc.accounting;
    let n_events = len_u64(doc.events.len());
    let n_warnings = len_u64(doc.warnings.len());
    let n_processes = len_u64(doc.processes.len());
    let bad = |sink: &mut ErrorSink, msg: String, field: &str| {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            msg,
            format!("/accounting/{field}"),
        ));
    };
    if a.events_total != n_events {
        bad(
            sink,
            format!(
                "accounting.events_total is {} but the document holds {n_events} events",
                a.events_total
            ),
            "events_total",
        );
    }
    let quality_sum = a
        .events_complete
        .checked_add(a.events_partial)
        .and_then(|s| s.checked_add(a.events_unknown_syscall));
    if quality_sum != Some(a.events_total) {
        bad(
            sink,
            "events_complete + events_partial + events_unknown_syscall does not equal events_total"
                .to_string(),
            "events_total",
        );
    }
    if a.warnings_retained != n_warnings {
        bad(
            sink,
            format!(
                "accounting.warnings_retained is {} but the document holds {n_warnings} warnings",
                a.warnings_retained
            ),
            "warnings_retained",
        );
    }
    if a.warnings_retained > a.warnings_total {
        bad(
            sink,
            "warnings_retained exceeds warnings_total".to_string(),
            "warnings_total",
        );
    }
    let line_sum = a
        .blank_lines
        .checked_add(a.lines_parsed)
        .and_then(|s| s.checked_add(a.tracer_message_lines))
        .and_then(|s| s.checked_add(a.lines_malformed))
        .and_then(|s| s.checked_add(a.lines_dropped));
    if line_sum != Some(a.input_lines) {
        bad(
            sink,
            "input_lines does not equal blank + parsed + tracer message + malformed + dropped lines"
                .to_string(),
            "input_lines",
        );
    }
    let l = &doc.limits;
    if n_events > l.max_events {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            "the document holds more events than limits.max_events",
            "/limits/max_events",
        ));
    }
    if n_processes > l.max_processes {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            "the document holds more processes than limits.max_processes",
            "/limits/max_processes",
        ));
    }
    if n_warnings > u64::from(l.max_warnings) {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            "the document retains more warnings than limits.max_warnings",
            "/limits/max_warnings",
        ));
    }
    check_stop(doc, sink);
}

/// `accounting.truncated`, `accounting.stop_reason` and the completeness statement describe
/// one stop: truncated exactly when the stop reason is not `eof`, a truncated capture is
/// `partial`, and the reasons hold the stop reason's code and no other stop code. A limit
/// stop must also be borne out by the document's own limits and accounting
/// ([`check_limit_stop`]).
fn check_stop(doc: &EvidenceDocument, sink: &mut ErrorSink) {
    let a = &doc.accounting;
    let c = &doc.capture.completeness;
    let stop_code = stop_reason_code(a.stop_reason);
    if a.truncated != stop_code.is_some() {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            if a.truncated {
                "accounting.truncated is true but stop_reason is eof (processing reached the \
                 end of the input)"
            } else {
                "accounting.truncated is false but stop_reason says processing stopped before \
                 the end of the input"
            },
            "/accounting/truncated",
        ));
    }
    if a.truncated && c.capture != CaptureCompleteness::Partial {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            "accounting.truncated is true but completeness.capture is not partial",
            "/capture/completeness/capture",
        ));
    }
    for stop in EARLY_STOPS {
        let Some(code) = stop_reason_code(stop) else {
            continue;
        };
        let expected = stop == a.stop_reason;
        if c.reasons.iter().any(|r| r == code) != expected {
            sink.push(err(
                ErrorClass::InconsistentMetadata,
                if expected {
                    format!("completeness reasons lack {code}, the code of stop_reason")
                } else {
                    format!("completeness reasons name {code}, which is not the stop_reason")
                },
                "/capture/completeness/reasons",
            ));
        }
    }
    check_limit_stop(doc, sink);
}

/// A `limit_*` stop reason agrees with the limits and the accounting the way the strace
/// importer writes them (`docs/EVIDENCE_MODEL.md`, Limits), where that relation is exact:
///
/// * `limit_max_events`: the import stops at the line that would store one event more than
///   `limits.max_events`, so `events_total` equals `limits.max_events` (a larger count is
///   reported by the accounting checks) and that line and its event were dropped
///   (`lines_dropped` and `events_dropped` at least 1).
/// * `limit_max_input_bytes`: the import stops after consuming exactly
///   `limits.max_input_bytes` bytes with more input left, so `bytes_read` equals it. (An
///   input that grew after its size was taken can make `input_bytes` smaller than
///   `bytes_read`, so `input_bytes` is not compared.)
/// * `limit_max_evidence_bytes`: the line whose record would exceed the budget was dropped
///   (`lines_dropped` at least 1). The budget itself cannot be checked without that record.
///
/// `read_error` and `eof` name no limit.
fn check_limit_stop(doc: &EvidenceDocument, sink: &mut ErrorSink) {
    let a = &doc.accounting;
    let l = &doc.limits;
    let mut contradicted = |msg: String, field: &str| {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            msg,
            format!("/accounting/{field}"),
        ));
    };
    match a.stop_reason {
        StopReason::LimitMaxEvents => {
            if a.events_total < l.max_events {
                contradicted(
                    format!(
                        "stop_reason is limit_max_events but events_total {} does not reach \
                         limits.max_events {}",
                        a.events_total, l.max_events
                    ),
                    "events_total",
                );
            }
            if a.events_dropped == 0 || a.lines_dropped == 0 {
                contradicted(
                    "stop_reason is limit_max_events but no line and event were dropped (the \
                     line that reaches the limit is dropped with its event)"
                        .to_string(),
                    "events_dropped",
                );
            }
        }
        StopReason::LimitMaxInputBytes => {
            if a.bytes_read != l.max_input_bytes {
                contradicted(
                    format!(
                        "stop_reason is limit_max_input_bytes but bytes_read {} is not \
                         limits.max_input_bytes {}",
                        a.bytes_read, l.max_input_bytes
                    ),
                    "bytes_read",
                );
            }
        }
        StopReason::LimitMaxEvidenceBytes => {
            if a.lines_dropped == 0 {
                contradicted(
                    "stop_reason is limit_max_evidence_bytes but no line was dropped (the line \
                     whose record would exceed the budget is dropped)"
                        .to_string(),
                    "lines_dropped",
                );
            }
        }
        StopReason::Eof | StopReason::ReadError => {}
    }
}

fn check_warnings(doc: &EvidenceDocument, sink: &mut ErrorSink) {
    for (i, w) in doc.warnings.iter().enumerate() {
        if !is_code(&w.code) {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "warning code is not a snake_case code",
                format!("/warnings/{i}/code"),
            ));
        }
        if w.line == Some(0) {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "warning line numbers are 1-based",
                format!("/warnings/{i}/line"),
            ));
        }
    }
}

fn build_index<'a>(doc: &'a EvidenceDocument, sink: &mut ErrorSink) -> Index<'a> {
    let mut events: HashMap<&str, usize> = HashMap::with_capacity(doc.events.len());
    let mut prev_seq: Option<u64> = None;
    for (i, ev) in doc.events.iter().enumerate() {
        match ids::parse_event_id(&ev.id) {
            None => sink.push(err(
                ErrorClass::SchemaViolation,
                "event ID does not have e<seq> syntax",
                format!("/events/{i}/id"),
            )),
            Some(n) if n != ev.seq => sink.push(err(
                ErrorClass::SchemaViolation,
                format!(
                    "event ID {} does not equal e<seq> for seq {}",
                    safe_id(&ev.id),
                    ev.seq
                ),
                format!("/events/{i}/id"),
            )),
            Some(_) => {}
        }
        if events.contains_key(ev.id.as_str()) {
            sink.push(err(
                ErrorClass::DuplicateEventId,
                format!("event ID {} appears more than once", safe_id(&ev.id)),
                format!("/events/{i}/id"),
            ));
            continue;
        }
        events.insert(ev.id.as_str(), i);
        if ev.seq == 0 {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "event seq is 1-based",
                format!("/events/{i}/seq"),
            ));
        }
        if let Some(p) = prev_seq
            && ev.seq <= p
        {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "event seq is not strictly increasing in document order",
                format!("/events/{i}/seq"),
            ));
        }
        prev_seq = Some(ev.seq);
    }

    let mut processes: HashMap<&str, usize> = HashMap::with_capacity(doc.processes.len());
    let mut identities: HashSet<(u32, u32)> = HashSet::with_capacity(doc.processes.len());
    for (i, p) in doc.processes.iter().enumerate() {
        let number = ids::parse_process_id(&p.id);
        if number.is_none() {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "process ID does not have p<N> syntax",
                format!("/processes/{i}/id"),
            ));
        }
        if processes.contains_key(p.id.as_str()) {
            sink.push(err(
                ErrorClass::DuplicateProcessId,
                format!("process ID {} appears more than once", safe_id(&p.id)),
                format!("/processes/{i}/id"),
            ));
        } else {
            processes.insert(p.id.as_str(), i);
            // Process records are numbered p1, p2, ... in document order, so `pN` is the
            // record at index N-1 (the importer assigns them in order of first event; the
            // lookups in the model and the runtime rely on it). Like `e<seq>` for events, a
            // well-formed ID out of that order is a schema violation.
            if let Some(n) = number
                && usize::try_from(n).ok() != i.checked_add(1)
            {
                sink.push(err(
                    ErrorClass::SchemaViolation,
                    format!(
                        "process ID {} is out of order: process records are numbered p1, p2, \
                         ... in document order, so this record must be p{}",
                        safe_id(&p.id),
                        i.saturating_add(1)
                    ),
                    format!("/processes/{i}/id"),
                ));
            }
        }
        if !identities.insert((p.pid, p.generation)) {
            sink.push(err(
                ErrorClass::InconsistentMetadata,
                format!(
                    "pid {} generation {} is recorded for more than one process instance",
                    p.pid, p.generation
                ),
                format!("/processes/{i}/generation"),
            ));
        }
    }
    Index {
        doc,
        events,
        processes,
    }
}

fn check_events(doc: &EvidenceDocument, index: &Index<'_>, sink: &mut ErrorSink) {
    let acc = &doc.accounting;
    let lim = ArgBounds::from_limits(&doc.limits);
    for (i, ev) in doc.events.iter().enumerate() {
        let base = format!("/events/{i}");
        if ev.source.is_empty() {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "event has no source span",
                format!("{base}/source"),
            ));
        }
        if ev.source.len() > MAX_SOURCE_SPANS {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "event has more than two source spans (one line, or an unfinished/resumed pair)",
                format!("{base}/source"),
            ));
        }
        let mut prev: Option<&runfoil_core::model::SourceSpan> = None;
        for (j, s) in ev.source.iter().enumerate() {
            let ptr = format!("{base}/source/{j}");
            if s.line == 0 {
                sink.push(err(
                    ErrorClass::SchemaViolation,
                    "source span line numbers are 1-based",
                    ptr.clone(),
                ));
            }
            if s.byte_start > s.byte_end {
                sink.push(err(
                    ErrorClass::SchemaViolation,
                    "source span byte_start is after byte_end",
                    ptr.clone(),
                ));
            }
            if s.line > acc.input_lines || s.byte_end > acc.bytes_read {
                sink.push(err(
                    ErrorClass::InconsistentMetadata,
                    "source span lies outside the consumed input recorded in accounting",
                    ptr.clone(),
                ));
            }
            if let Some(p) = prev
                && (s.line <= p.line || s.byte_start < p.byte_end)
            {
                sink.push(err(
                    ErrorClass::SchemaViolation,
                    "source spans of one event must be in increasing line order without overlap",
                    ptr.clone(),
                ));
            }
            prev = Some(s);
        }
        index.check_ref(
            &ev.process,
            RefKind::Process,
            "event.process",
            &format!("{base}/process"),
            sink,
        );
        if ev.outcome == Outcome::Failed && ev.errno().is_none_or(str::is_empty) {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "failed event carries no errno",
                format!("{base}/ret"),
            ));
        }
        check_args(&ev.args, &lim, &base, sink);
        check_notes(&ev.notes, &base, sink);
    }
}

/// Event notes are codes the format defines, sorted and unique (at most one error per kind
/// and event, so the error count does not grow with the list).
fn check_notes(notes: &[String], base: &str, sink: &mut ErrorSink) {
    if let Some(k) = notes.iter().position(|n| !is_code(n)) {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "event note is not a snake_case code",
            format!("{base}/notes/{k}"),
        ));
    } else if let Some(k) = notes
        .iter()
        .position(|n| !EVENT_NOTE_CODES.contains(&n.as_str()))
    {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "event note is not a note code defined by runfoil-evidence/1",
            format!("{base}/notes/{k}"),
        ));
    }
    if !notes.windows(2).all(|w| matches!(w, [a, b] if a < b)) {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "event notes must be sorted and unique",
            format!("{base}/notes"),
        ));
    }
}

/// The argument bounds a document declares through its persisted limits.
#[derive(Debug, Clone, Copy)]
struct ArgBounds {
    /// Arguments per event and elements per `array`, `struct`, `call` and `flags`.
    max_elements: usize,
    /// Bytes per string value (decoded bytes for `bytes`).
    max_string_bytes: usize,
    /// Field names and call names keep at least one byte, as the parser does.
    max_name_bytes: usize,
    /// Effective container nesting: `min(max_nesting, MAX_ARG_NESTING)`.
    max_nesting: u32,
}

impl ArgBounds {
    fn from_limits(l: &ParseLimits) -> Self {
        let max_string_bytes = usize::try_from(l.max_string_bytes).unwrap_or(usize::MAX);
        Self {
            max_elements: usize::try_from(l.max_elements).unwrap_or(usize::MAX),
            max_string_bytes,
            max_name_bytes: max_string_bytes.max(1),
            max_nesting: l.max_nesting.min(MAX_ARG_NESTING),
        }
    }
}

/// What [`scan_args`] found, each as the index of the first top-level argument concerned.
#[derive(Debug, Default, PartialEq, Eq)]
struct ArgFindings {
    /// A `bytes` argument that is not lowercase hex pairs.
    bad_hex: Option<usize>,
    /// More arguments, or more container elements, than `max_elements`.
    elements: Option<usize>,
    /// A string value longer than `max_string_bytes`.
    string_bytes: Option<usize>,
    /// Containers nested deeper than the effective nesting limit.
    nesting: Option<usize>,
}

/// Walks every argument node once. Iterative: the explicit stack holds each node at most
/// once, so no recursion depends on input. A node's depth is the number of `array`,
/// `struct` and `call` containers enclosing it (an `in_out` wrapper adds none), exactly as
/// the strace parser counts it: a container at depth `d` is allowed when
/// `d < max_nesting`.
fn scan_args(args: &[Arg], b: &ArgBounds) -> ArgFindings {
    let mut f = ArgFindings::default();
    let note = |slot: &mut Option<usize>, top: usize| {
        slot.get_or_insert(top);
    };
    if args.len() > b.max_elements {
        f.elements = Some(0);
    }
    let mut stack: Vec<(&Arg, u32, usize)> =
        args.iter().enumerate().map(|(i, a)| (a, 0, i)).collect();
    while let Some((a, depth, top)) = stack.pop() {
        let container = |len: usize, f: &mut ArgFindings| {
            if len > b.max_elements {
                note(&mut f.elements, top);
            }
            if depth >= b.max_nesting {
                note(&mut f.nesting, top);
            }
        };
        match a {
            Arg::Int { .. } | Arg::Omitted { .. } | Arg::Redacted { .. } => {}
            Arg::Num { v }
            | Arg::Hex { v }
            | Arg::Sym { v }
            | Arg::Expr { v }
            | Arg::Str { v, .. }
            | Arg::Fd { path: v, .. } => {
                if v.len() > b.max_string_bytes {
                    note(&mut f.string_bytes, top);
                }
            }
            Arg::Bytes { hex, .. } => {
                let ok = hex.len() % 2 == 0
                    && hex
                        .bytes()
                        .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
                if !ok {
                    note(&mut f.bad_hex, top);
                }
                if hex.len() / 2 > b.max_string_bytes {
                    note(&mut f.string_bytes, top);
                }
            }
            Arg::Flags { v } => {
                if v.len() > b.max_elements {
                    note(&mut f.elements, top);
                }
                if v.iter().any(|t| t.len() > b.max_string_bytes) {
                    note(&mut f.string_bytes, top);
                }
            }
            Arg::Array { v, .. } => {
                container(v.len(), &mut f);
                stack.extend(v.iter().map(|c| (c, depth.saturating_add(1), top)));
            }
            Arg::Struct { v, .. } => {
                container(v.len(), &mut f);
                if v.iter()
                    .any(|fl| fl.k.as_ref().is_some_and(|k| k.len() > b.max_name_bytes))
                {
                    note(&mut f.string_bytes, top);
                }
                stack.extend(v.iter().map(|fl| (&fl.v, depth.saturating_add(1), top)));
            }
            Arg::Call { name, args } => {
                container(args.len(), &mut f);
                if name.len() > b.max_name_bytes {
                    note(&mut f.string_bytes, top);
                }
                stack.extend(args.iter().map(|c| (c, depth.saturating_add(1), top)));
            }
            Arg::InOut { before, after } => {
                stack.push((before, depth, top));
                stack.push((after, depth, top));
            }
        }
    }
    f
}

/// Reports what [`scan_args`] found for one event (at most one error per kind, located at
/// the first top-level argument concerned).
fn check_args(args: &[Arg], b: &ArgBounds, base: &str, sink: &mut ErrorSink) {
    let f = scan_args(args, b);
    let at = |top: usize| format!("{base}/args/{top}");
    if let Some(top) = f.bad_hex {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "a bytes argument is not lowercase hex",
            at(top),
        ));
    }
    if let Some(top) = f.elements {
        let loc = if args.len() > b.max_elements {
            format!("{base}/args")
        } else {
            at(top)
        };
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            "an argument list or container holds more elements than limits.max_elements",
            loc,
        ));
    }
    if let Some(top) = f.string_bytes {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            "an argument string is longer than limits.max_string_bytes",
            at(top),
        ));
    }
    if let Some(top) = f.nesting {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            format!(
                "argument containers are nested deeper than min(limits.max_nesting, \
                 {MAX_ARG_NESTING})"
            ),
            at(top),
        ));
    }
}

fn check_processes(doc: &EvidenceDocument, index: &Index<'_>, sink: &mut ErrorSink) {
    let mut parents: Vec<Option<usize>> = Vec::with_capacity(doc.processes.len());
    let mut listed_execs: HashSet<usize> = HashSet::new();
    for (i, p) in doc.processes.iter().enumerate() {
        parents.push(check_process(doc, index, i, p, &mut listed_execs, sink));
    }
    check_parent_cycles(&parents, sink);
    check_unlisted_execs(doc, index, &listed_execs, sink);
}

/// Every `execve`/`execveat` syscall record is listed in the `exec_events` of the process it
/// is attributed to (the importer lists all of them). `listed` holds the indices of the
/// events listed by their own process.
fn check_unlisted_execs(
    doc: &EvidenceDocument,
    index: &Index<'_>,
    listed: &HashSet<usize>,
    sink: &mut ErrorSink,
) {
    for (i, ev) in doc.events.iter().enumerate() {
        if ev.kind != EventKind::Syscall || !is_exec_name(&ev.name) || listed.contains(&i) {
            continue;
        }
        // Only for an event that resolves to the record at its own index and to an existing
        // process; other cases are reported as duplicate or dangling elsewhere.
        if index.events.get(ev.id.as_str()) != Some(&i) {
            continue;
        }
        let Some(pi) = index.owner(i).and_then(|o| index.processes.get(o).copied()) else {
            continue;
        };
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            format!(
                "event {} is an {} record of this process but exec_events does not list it",
                safe_id(&ev.id),
                if ev.name == "execveat" {
                    "execveat"
                } else {
                    "execve"
                }
            ),
            format!("/processes/{pi}/exec_events"),
        ));
    }
}

/// Checks one process record; returns the index of its parent when it resolves to another
/// process.
fn check_process(
    doc: &EvidenceDocument,
    index: &Index<'_>,
    i: usize,
    p: &ProcessRecord,
    listed_execs: &mut HashSet<usize>,
    sink: &mut ErrorSink,
) -> Option<usize> {
    let base = format!("/processes/{i}");
    // Ownership checks only make sense for a well-formed, unique ID.
    let own_id = (ids::parse_process_id(&p.id).is_some()
        && index.processes.get(p.id.as_str()) == Some(&i))
    .then_some(p.id.as_str());

    let first = index.check_ref(
        &p.first_event,
        RefKind::Event,
        "first_event",
        &format!("{base}/first_event"),
        sink,
    );
    let last = index.check_ref(
        &p.last_event,
        RefKind::Event,
        "last_event",
        &format!("{base}/last_event"),
        sink,
    );
    if let Some(own) = own_id {
        if let Some(f) = first {
            index.check_belongs(f, own, "first_event", &format!("{base}/first_event"), sink);
        }
        if let Some(l) = last {
            index.check_belongs(l, own, "last_event", &format!("{base}/last_event"), sink);
        }
    }
    if let (Some(f), Some(l)) = (first, last)
        && let (Some(fe), Some(le)) = (doc.events.get(f), doc.events.get(l))
        && fe.seq > le.seq
    {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            "first_event comes after last_event",
            format!("{base}/first_event"),
        ));
    }

    let mut tasks_seen: HashSet<u32> = HashSet::with_capacity(p.tasks.len());
    if let Some(k) = p.tasks.iter().position(|t| !tasks_seen.insert(*t)) {
        sink.push(err(
            ErrorClass::SchemaViolation,
            "tasks lists a task ID more than once",
            format!("{base}/tasks/{k}"),
        ));
    }

    check_exec_events(doc, index, &base, p, own_id, listed_execs, sink);

    if let Some(exit) = &p.exit {
        let ptr = format!("{base}/exit/event");
        if exit.kind == ExitKind::Unknown {
            sink.push(err(
                ErrorClass::SchemaViolation,
                "a recorded process exit must be exited or killed",
                format!("{base}/exit/kind"),
            ));
        }
        if let Some(idx) = index.check_ref(&exit.event, RefKind::Event, "exit.event", &ptr, sink) {
            if let Some(own) = own_id {
                index.check_belongs(idx, own, "exit.event", &ptr, sink);
            }
            if let Some(ev) = doc.events.get(idx) {
                let matches = matches!(
                    (exit.kind, ev.kind),
                    (ExitKind::Exited, EventKind::Exit) | (ExitKind::Killed, EventKind::Killed)
                );
                if !matches && exit.kind != ExitKind::Unknown {
                    sink.push(err(
                        ErrorClass::InconsistentMetadata,
                        format!(
                            "exit.event {} is not an exit/killed record matching exit.kind",
                            safe_id(&exit.event)
                        ),
                        ptr,
                    ));
                }
            }
        }
    }

    let mut parent_idx = None;
    match &p.parent.process {
        Some(pp) => {
            let ptr = format!("{base}/parent/process");
            if let Some(pi) = index.check_ref(pp, RefKind::Process, "parent.process", &ptr, sink) {
                if pi == i {
                    sink.push(err(
                        ErrorClass::InconsistentMetadata,
                        "parent.process names the process itself",
                        ptr,
                    ));
                } else {
                    parent_idx = Some(pi);
                }
            }
            if let Some(pe) = &p.parent.event {
                let eptr = format!("{base}/parent/event");
                if let Some(ei) = index.check_ref(pe, RefKind::Event, "parent.event", &eptr, sink)
                    && let Some(parent) = parent_idx.and_then(|x| doc.processes.get(x))
                {
                    index.check_belongs(ei, &parent.id, "parent.event", &eptr, sink);
                }
            }
        }
        None => {
            if let Some(pe) = &p.parent.event {
                let eptr = format!("{base}/parent/event");
                index.check_ref(pe, RefKind::Event, "parent.event", &eptr, sink);
                sink.push(err(
                    ErrorClass::InconsistentMetadata,
                    "parent.event is set but parent.process is unknown",
                    eptr,
                ));
            }
        }
    }
    parent_idx
}

/// `exec_events`: each entry resolves to an `execve`/`execveat` syscall record of this
/// process, in strictly increasing `seq` order (so no record is listed twice). The indices
/// of the records listed by their own process are added to `listed`.
fn check_exec_events(
    doc: &EvidenceDocument,
    index: &Index<'_>,
    base: &str,
    p: &ProcessRecord,
    own_id: Option<&str>,
    listed: &mut HashSet<usize>,
    sink: &mut ErrorSink,
) {
    let mut prev_seq: Option<u64> = None;
    let mut order_reported = false;
    for (k, e) in p.exec_events.iter().enumerate() {
        let ptr = format!("{base}/exec_events/{k}");
        let Some(idx) = index.check_ref(e, RefKind::Event, "exec_events[]", &ptr, sink) else {
            continue;
        };
        if let Some(own) = own_id {
            index.check_belongs(idx, own, "exec_events[]", &ptr, sink);
            if index.owner(idx) == Some(own) {
                listed.insert(idx);
            }
        }
        let Some(ev) = doc.events.get(idx) else {
            continue;
        };
        if ev.kind != EventKind::Syscall || !is_exec_name(&ev.name) {
            sink.push(err(
                ErrorClass::InconsistentMetadata,
                format!(
                    "exec_events[] names event {}, which is not an execve/execveat record",
                    safe_id(e)
                ),
                ptr.clone(),
            ));
        }
        if !order_reported && prev_seq.is_some_and(|s| ev.seq <= s) {
            order_reported = true;
            sink.push(err(
                ErrorClass::SchemaViolation,
                "exec_events must list each exec record once, in seq order",
                ptr,
            ));
        }
        prev_seq = Some(ev.seq);
    }
}

/// Reports parent chains that loop back on themselves. Each process is visited once.
fn check_parent_cycles(parents: &[Option<usize>], sink: &mut ErrorSink) {
    const UNSEEN: u8 = 0;
    const ON_PATH: u8 = 1;
    const DONE: u8 = 2;
    let mut state = vec![UNSEEN; parents.len()];
    for start in 0..parents.len() {
        let mut path = Vec::new();
        let mut cur = Some(start);
        while let Some(c) = cur {
            match state.get(c).copied() {
                Some(UNSEEN) => {
                    if let Some(s) = state.get_mut(c) {
                        *s = ON_PATH;
                    }
                    path.push(c);
                    cur = parents.get(c).copied().flatten();
                }
                Some(ON_PATH) => {
                    sink.push(err(
                        ErrorClass::InconsistentMetadata,
                        "parent.process links form a cycle",
                        format!("/processes/{c}/parent/process"),
                    ));
                    cur = None;
                }
                _ => cur = None,
            }
        }
        for c in path {
            if let Some(s) = state.get_mut(c) {
                *s = DONE;
            }
        }
    }
}

fn check_live(doc: &EvidenceDocument, index: &Index<'_>, sink: &mut ErrorSink) {
    if let Some(live) = &doc.capture.live
        && let Some(ce) = &live.child_exit
        && let Some(e) = &ce.event
    {
        index.check_ref(
            e,
            RefKind::Event,
            "live.child_exit.event",
            "/capture/live/child_exit/event",
            sink,
        );
    }
}

/// Checks that the manifest describes this document: capture ID, counts, completeness and
/// evidence format/version.
pub(crate) fn check_manifest_consistency(
    m: &Manifest,
    doc: &EvidenceDocument,
    sink: &mut ErrorSink,
) {
    let bad = |sink: &mut ErrorSink, msg: String, ptr: &str| {
        sink.push(err(
            ErrorClass::InconsistentMetadata,
            msg,
            format!("manifest:{ptr}"),
        ));
    };
    if m.capture_id != doc.capture.capture_id {
        bad(
            sink,
            "manifest capture_id differs from the document's capture ID".to_string(),
            "/capture_id",
        );
    }
    let n_events = len_u64(doc.events.len());
    if m.event_count != n_events {
        bad(
            sink,
            format!(
                "manifest event_count is {} but the document holds {n_events} events",
                m.event_count
            ),
            "/event_count",
        );
    }
    let n_processes = len_u64(doc.processes.len());
    if m.process_count != n_processes {
        bad(
            sink,
            format!(
                "manifest process_count is {} but the document holds {n_processes} processes",
                m.process_count
            ),
            "/process_count",
        );
    }
    if m.completeness != doc.capture.completeness {
        bad(
            sink,
            "manifest completeness differs from the document's completeness".to_string(),
            "/completeness",
        );
    }
    if m.evidence.format != doc.format || m.evidence.format_version != doc.format_version {
        bad(
            sink,
            "manifest evidence format/version differs from the document's".to_string(),
            "/evidence/format_version",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        assert!(is_code("unfinished_at_eof"));
        assert!(is_code("a1"));
        assert!(!is_code(""));
        assert!(!is_code("1a"));
        assert!(!is_code("Upper"));
        assert!(!is_code("has space"));
        assert!(is_code(&"a".repeat(64)));
        assert!(!is_code(&"a".repeat(65)));
    }

    #[test]
    fn rfc3339() {
        assert!(is_rfc3339("2026-12-04T10:11:12Z"));
        assert!(is_rfc3339("2026-12-04T10:11:12.123456Z"));
        assert!(is_rfc3339("2026-12-04T10:11:12+01:00"));
        assert!(!is_rfc3339("2026-12-04 10:11:12Z"));
        assert!(!is_rfc3339("2026-12-04T10:11:12."));
        assert!(!is_rfc3339("2026-12-04T10:11:12"));
        assert!(!is_rfc3339("2026-12-04T10:11:12Zjunk"));
        assert!(!is_rfc3339(""));
    }

    #[test]
    fn reference_resolution() {
        let own = "cap-0123456789abcdef";
        assert!(matches!(
            resolve("e1", own, RefKind::Event),
            Resolved::Local("e1")
        ));
        assert!(matches!(
            resolve("cap-0123456789abcdef:e1", own, RefKind::Event),
            Resolved::Local("e1")
        ));
        assert!(matches!(
            resolve("cap-fedcba9876543210:e1", own, RefKind::Event),
            Resolved::Foreign
        ));
        assert!(matches!(
            resolve("p1", own, RefKind::Event),
            Resolved::Invalid
        ));
        assert!(matches!(
            resolve("cap-x:e1", own, RefKind::Event),
            Resolved::Invalid
        ));
        assert!(matches!(
            resolve("cap-0123456789abcdef:e1:e2", own, RefKind::Event),
            Resolved::Invalid
        ));
    }

    fn bounds(max_elements: u32, max_string_bytes: u32, max_nesting: u32) -> ArgBounds {
        ArgBounds::from_limits(&ParseLimits {
            max_elements,
            max_string_bytes,
            max_nesting,
            ..ParseLimits::default()
        })
    }

    fn s(v: &str) -> Arg {
        Arg::Str {
            v: v.into(),
            truncated: false,
        }
    }

    fn array(v: Vec<Arg>) -> Arg {
        Arg::Array {
            v,
            truncated: false,
        }
    }

    #[test]
    fn nested_bytes_args_are_checked_without_recursion() {
        let bad = Arg::Bytes {
            hex: "zz".into(),
            truncated: false,
        };
        let good = Arg::Bytes {
            hex: "00ff".into(),
            truncated: false,
        };
        let wide = bounds(u32::MAX, u32::MAX, u32::MAX);
        assert_eq!(
            scan_args(std::slice::from_ref(&good), &wide),
            ArgFindings::default()
        );
        // Deep nesting: built and checked without recursion.
        let mut deep = bad;
        for _ in 0..10_000 {
            deep = array(vec![deep]);
        }
        let f = scan_args(std::slice::from_ref(&deep), &wide);
        assert_eq!(f.bad_hex, Some(0));
        // 10,000 levels exceed the hard ceiling of 30 whatever max_nesting says.
        assert_eq!(f.nesting, Some(0));
        let inout = Arg::InOut {
            before: Box::new(good.clone()),
            after: Box::new(Arg::Bytes {
                hex: "abc".into(),
                truncated: false,
            }),
        };
        assert_eq!(scan_args(&[good, inout], &wide).bad_hex, Some(1));
        // Drop the deep value iteratively to keep the test's stack small.
        let mut cur = Some(deep);
        while let Some(Arg::Array { mut v, .. }) = cur {
            cur = v.pop();
        }
    }

    #[test]
    fn element_bounds_cover_every_container_and_the_argument_list() {
        let b = bounds(2, 4096, 16);
        let three = || vec![Arg::Int { v: 1 }, Arg::Int { v: 2 }, Arg::Int { v: 3 }];
        let two = || vec![Arg::Int { v: 1 }, Arg::Int { v: 2 }];
        assert_eq!(scan_args(&two(), &b), ArgFindings::default());
        assert_eq!(scan_args(&three(), &b).elements, Some(0));
        let field = |v: Arg| runfoil_core::model::Field { k: None, v };
        let cases = [
            array(three()),
            Arg::Struct {
                v: three().into_iter().map(field).collect(),
                truncated: false,
            },
            Arg::Call {
                name: "f".into(),
                args: three(),
            },
            Arg::Flags {
                v: vec!["A".into(), "B".into(), "C".into()],
            },
        ];
        for c in cases {
            let f = scan_args(&[Arg::Int { v: 0 }, c.clone()], &b);
            assert_eq!(f.elements, Some(1), "{c:?}");
        }
        // Exactly at the bound passes.
        let at_bound = [
            array(two()),
            Arg::Flags {
                v: vec!["A".into(), "B".into()],
            },
        ];
        assert_eq!(scan_args(&at_bound, &b), ArgFindings::default());
    }

    #[test]
    fn string_bounds_cover_every_string_value() {
        let b = bounds(64, 4, 16);
        let long = "abcde";
        let field = |k: Option<&str>, v: Arg| runfoil_core::model::Field {
            k: k.map(str::to_string),
            v,
        };
        let over = [
            s(long),
            Arg::Num { v: long.into() },
            Arg::Hex { v: long.into() },
            Arg::Sym { v: long.into() },
            Arg::Expr { v: long.into() },
            Arg::Fd {
                v: 3,
                path: long.into(),
            },
            Arg::Bytes {
                hex: "0102030405".into(),
                truncated: true,
            },
            Arg::Flags {
                v: vec!["A".into(), long.into()],
            },
            Arg::Call {
                name: long.into(),
                args: vec![],
            },
            Arg::Struct {
                v: vec![field(Some(long), Arg::Int { v: 1 })],
                truncated: false,
            },
            array(vec![s(long)]),
            Arg::InOut {
                before: Box::new(Arg::Int { v: 1 }),
                after: Box::new(s(long)),
            },
        ];
        for a in over {
            assert_eq!(
                scan_args(std::slice::from_ref(&a), &b).string_bytes,
                Some(0),
                "{a:?}"
            );
        }
        // At the bound, multi-byte characters counted in bytes, decoded bytes for `bytes`.
        let ok = [
            s("abcd"),
            s("\u{e9}\u{e9}"),
            Arg::Bytes {
                hex: "01020304".into(),
                truncated: false,
            },
            Arg::Omitted {
                note: Some("a note longer than the bound".into()),
            },
            Arg::Redacted {
                reason: "secret_pattern".into(),
                len: Some(100),
            },
        ];
        assert_eq!(scan_args(&ok, &b), ArgFindings::default());
        assert_eq!(
            scan_args(&[s("\u{e9}\u{e9}\u{e9}")], &b).string_bytes,
            Some(0)
        );
        // Field and call names keep at least one byte, as the parser does.
        let zero = bounds(64, 0, 16);
        let named = [
            Arg::Call {
                name: "f".into(),
                args: vec![],
            },
            Arg::Struct {
                v: vec![field(Some("k"), Arg::Int { v: 1 })],
                truncated: false,
            },
        ];
        assert_eq!(scan_args(&named, &zero), ArgFindings::default());
    }

    #[test]
    fn nesting_counts_containers_like_the_parser() {
        let nest = |levels: usize| {
            let mut a = Arg::Int { v: 1 };
            for i in 0..levels {
                a = match i % 3 {
                    0 => array(vec![a]),
                    1 => Arg::Struct {
                        v: vec![runfoil_core::model::Field { k: None, v: a }],
                        truncated: false,
                    },
                    _ => Arg::Call {
                        name: "f".into(),
                        args: vec![Arg::InOut {
                            before: Box::new(Arg::Int { v: 0 }),
                            after: Box::new(a),
                        }],
                    },
                };
            }
            a
        };
        // max_nesting 2: two container levels pass, three fail.
        let b = bounds(64, 4096, 2);
        assert_eq!(scan_args(&[nest(2)], &b).nesting, None);
        assert_eq!(
            scan_args(&[Arg::Int { v: 0 }, nest(3)], &b).nesting,
            Some(1)
        );
        // max_nesting 0: no containers at all.
        assert_eq!(
            scan_args(&[array(vec![])], &bounds(64, 4096, 0)).nesting,
            Some(0)
        );
        // The effective limit is capped at MAX_ARG_NESTING.
        let huge = bounds(64, 4096, u32::MAX);
        assert_eq!(scan_args(&[nest(30)], &huge).nesting, None);
        assert_eq!(scan_args(&[nest(31)], &huge).nesting, Some(0));
    }

    #[test]
    fn cycles_detected_once_per_cycle() {
        let mut sink = ErrorSink::new();
        // 0 -> 1 -> 2 -> 0, 3 -> 0 (tail into cycle), 4 root.
        check_parent_cycles(&[Some(1), Some(2), Some(0), Some(0), None], &mut sink);
        let (list, total) = sink.into_parts();
        assert_eq!(total, 1, "{list:?}");
        let mut sink = ErrorSink::new();
        check_parent_cycles(&[None, Some(0), Some(1)], &mut sink);
        assert_eq!(sink.total(), 0);
    }
}

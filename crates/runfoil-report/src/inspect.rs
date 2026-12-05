//! `runfoil inspect`: capture summary, accounting and processes, or one event by ID.

use std::fmt::Write as _;

use runfoil_core::ids::{is_capture_id, parse_event_id, parse_reference, qualify};
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::text::sanitize_terminal;
use runfoil_core::{
    Accounting, Completeness, Confidence, Event, EventKind, EvidenceDocument, Family, Outcome,
    ParseQuality, Producer, RedactionInfo, SourceKind, SourceSpan, Timestamp, TimestampFormat,
    Warning,
};
use runfoil_evidence::{CheckStatus, VerificationStatus, VerifyStatus};
use serde::Serialize;

use crate::common::{
    check_text, executable_text, exit_text, opt_text, spans_text, status_word, yes_no,
};
use crate::context::EvidenceInput;
use crate::error::ReportError;
use crate::model::{ProcessRow, executable_needs_runtime, processes};
use crate::util::{args_summary, bounded, bounded_list, json_pretty, name};
use crate::{MAX_ARGS_SUMMARY_CHARS, MAX_LIST_ITEMS};

/// Inspect output format name.
pub const INSPECT_FORMAT: &str = "runfoil-inspect";
/// Inspect output format version.
pub const INSPECT_FORMAT_VERSION: u32 = 1;

/// Process table of an inspection.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessList {
    /// Process instances in the evidence.
    pub total: u64,
    /// At most [`crate::MAX_PROCESS_ROWS`] rows, document order.
    pub rows: Vec<ProcessRow>,
    /// Rows not shown.
    pub not_shown: u64,
}

/// One event, as printed by `runfoil inspect --event eN`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EventView {
    /// Local event ID (`e<N>`).
    pub id: String,
    /// Qualified reference (`<capture_id>:e<N>`).
    #[serde(rename = "ref")]
    pub reference: String,
    /// 1-based source-order position.
    pub seq: u64,
    /// Process instance.
    pub process: String,
    /// PID of that instance, when the process record exists.
    pub pid: Option<u32>,
    /// Task ID.
    pub task: u32,
    /// Record kind.
    pub kind: EventKind,
    /// Behavioral family.
    pub family: Family,
    /// Syscall, signal or exit name.
    pub name: String,
    /// Observation outcome.
    pub outcome: Outcome,
    /// Errno name, when an error was reported.
    pub errno: Option<String>,
    /// Errno description from the tracer.
    pub errno_text: Option<String>,
    /// Return token as recorded.
    pub ret: Option<String>,
    /// Bounded, strace-like summary of the (redacted) arguments.
    pub args_summary: String,
    /// True when the summary was cut.
    pub args_truncated: bool,
    /// Timestamp as recorded.
    pub timestamp: Option<Timestamp>,
    /// Duration in microseconds, when recorded.
    pub duration_us: Option<u64>,
    /// Parsing quality.
    pub parse: ParseQuality,
    /// Confidence in the event's own fields.
    pub confidence: Confidence,
    /// True when a value in this event was redacted.
    pub redacted: bool,
    /// Machine-readable notes.
    pub notes: Vec<String>,
    /// Source spans (`line`, `byte_start`, `byte_end`).
    pub source: Vec<SourceSpan>,
}

/// The `runfoil-inspect/1` document: a capture summary (accounting and processes), or one
/// event.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Inspection {
    /// Always [`INSPECT_FORMAT`].
    pub format: String,
    /// Always [`INSPECT_FORMAT_VERSION`].
    pub format_version: u32,
    /// `summary` or `event`.
    pub view: String,
    /// Capture ID.
    pub capture_id: String,
    /// SHA-256 of the evidence bytes inspected.
    pub evidence_sha256: String,
    /// Length of those bytes.
    pub evidence_bytes: u64,
    /// `verified` or `unverified`.
    pub verification: VerificationStatus,
    /// Overall verification status.
    pub verify_status: VerifyStatus,
    /// Integrity check result.
    pub integrity: CheckStatus,
    /// Structure check result.
    pub structure: CheckStatus,
    /// Source kind.
    pub source_kind: SourceKind,
    /// Source file base name (redacted).
    pub source_name: Option<String>,
    /// Raw input digest.
    pub input_sha256: String,
    /// Raw input size.
    pub input_bytes: u64,
    /// Producer.
    pub producer: Producer,
    /// Timestamp format.
    pub timestamp_format: TimestampFormat,
    /// Redaction applied.
    pub redaction: RedactionInfo,
    /// Capture and parse completeness.
    pub completeness: Completeness,
    /// Accounting (summary view only).
    pub accounting: Option<Accounting>,
    /// Retained warnings (summary view only; at most [`MAX_LIST_ITEMS`]).
    pub warnings: Option<Vec<Warning>>,
    /// Processes (summary view only).
    pub processes: Option<ProcessList>,
    /// The requested event (event view only).
    pub event: Option<EventView>,
}

/// Looks up an event by `e<N>` or `<capture_id>:e<N>`.
///
/// # Errors
///
/// [`ReportError::InvalidEventReference`] for any other syntax,
/// [`ReportError::ForeignEventReference`] for a qualified reference to another capture, and
/// [`ReportError::EventNotFound`] when the event does not exist.
pub fn find_event<'d>(
    doc: &'d EvidenceDocument,
    reference: &str,
) -> Result<&'d Event, ReportError> {
    let r = parse_reference(reference);
    if let Some(c) = r.capture {
        if !is_capture_id(c) {
            return Err(ReportError::InvalidEventReference {
                reference: ReportError::quoted(reference),
            });
        }
        if c != doc.capture.capture_id {
            return Err(ReportError::ForeignEventReference {
                reference: ReportError::quoted(reference),
            });
        }
    }
    if parse_event_id(r.local).is_none() {
        return Err(ReportError::InvalidEventReference {
            reference: ReportError::quoted(reference),
        });
    }
    doc.event(r.local)
        .ok_or_else(|| ReportError::EventNotFound {
            event: r.local.to_string(),
        })
}

/// Builds the view of one event.
pub fn event_view(doc: &EvidenceDocument, ev: &Event) -> EventView {
    let (args, args_truncated) = args_summary(&ev.args, MAX_ARGS_SUMMARY_CHARS);
    EventView {
        id: bounded(&ev.id),
        reference: bounded(&qualify(&doc.capture.capture_id, &ev.id)),
        seq: ev.seq,
        process: bounded(&ev.process),
        pid: doc.process(&ev.process).map(|p| p.pid),
        task: ev.task,
        kind: ev.kind,
        family: ev.family,
        name: bounded(&ev.name),
        outcome: ev.outcome,
        errno: ev.errno().map(bounded),
        errno_text: ev
            .ret
            .as_ref()
            .and_then(|r| r.errno_text.as_deref())
            .map(bounded),
        ret: ev.ret.as_ref().map(|r| bounded(&r.raw)),
        args_summary: args,
        args_truncated,
        timestamp: ev.timestamp.as_ref().map(|t| Timestamp {
            raw: bounded(&t.raw),
            ..t.clone()
        }),
        duration_us: ev.duration_us,
        parse: ev.parse,
        confidence: ev.confidence,
        redacted: ev.redacted,
        notes: bounded_list(&ev.notes).0,
        source: ev.source.iter().take(MAX_LIST_ITEMS).copied().collect(),
    }
}

/// Builds an inspection: the capture summary when `event` is `None`, else the view of that
/// event (`e<N>` or `<capture_id>:e<N>`).
///
/// # Errors
///
/// The errors of [`EvidenceInput::validate`] and of [`find_event`].
pub fn inspect(
    evidence: &EvidenceInput<'_>,
    event: Option<&str>,
) -> Result<Inspection, ReportError> {
    evidence.validate()?;
    let doc = evidence.doc;
    let c = &doc.capture;
    let v = evidence.verify;
    let mut out = Inspection {
        format: INSPECT_FORMAT.to_string(),
        format_version: INSPECT_FORMAT_VERSION,
        view: "summary".to_string(),
        capture_id: c.capture_id.clone(),
        evidence_sha256: evidence.evidence_sha256.to_string(),
        evidence_bytes: evidence.evidence_bytes,
        verification: evidence.status,
        verify_status: v.status,
        integrity: v.integrity.status,
        structure: v.structure.status,
        source_kind: c.source.kind,
        source_name: c.source.name.as_deref().map(bounded),
        input_sha256: c.source.sha256.clone(),
        input_bytes: c.source.bytes,
        producer: Producer {
            name: bounded(&c.producer.name),
            version: bounded(&c.producer.version),
        },
        timestamp_format: c.timestamp_format,
        redaction: RedactionInfo {
            profile: bounded(&c.redaction.profile),
            ..c.redaction.clone()
        },
        completeness: Completeness {
            reasons: bounded_list(&c.completeness.reasons).0,
            ..c.completeness.clone()
        },
        accounting: None,
        warnings: None,
        processes: None,
        event: None,
    };
    match event {
        Some(reference) => {
            let ev = find_event(doc, reference)?;
            out.view = "event".to_string();
            out.event = Some(event_view(doc, ev));
        }
        None => {
            out.accounting = Some(doc.accounting.clone());
            out.warnings = Some(
                doc.warnings
                    .iter()
                    .take(MAX_LIST_ITEMS)
                    .map(|w| Warning {
                        code: bounded(&w.code),
                        line: w.line,
                        message: bounded(&w.message),
                    })
                    .collect(),
            );
            // Runtime state is reconstructed only to name the image of an exec whose
            // program path the evidence records as empty (`execveat` with
            // `AT_EMPTY_PATH`), and under `--redact-home` to hide a home user name that a
            // relative program path reveals once joined; the summary shows no roles.
            let home_paths = doc.capture.redaction.home_paths;
            let images = doc
                .processes
                .iter()
                .any(|p| executable_needs_runtime(p, home_paths))
                .then(|| runfoil_runtime::reconstruct(doc, &AnalysisLimits::default()));
            let p = processes(doc, None, images.as_ref());
            out.processes = Some(ProcessList {
                total: p.total,
                rows: p.rows,
                not_shown: p.not_shown,
            });
        }
    }
    Ok(out)
}

/// Pretty `runfoil-inspect/1` JSON plus a trailing newline (hardened).
pub fn inspect_json(i: &Inspection) -> String {
    json_pretty(i)
}

fn t(s: &str) -> String {
    sanitize_terminal(s)
}

/// Renders one event view for a terminal.
pub fn render_event_text(e: &EventView) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "event      {} ({})", t(&e.id), t(&e.reference));
    let _ = writeln!(
        o,
        "process    {}{}  task {}",
        t(&e.process),
        e.pid.map(|p| format!(" (pid {p})")).unwrap_or_default(),
        e.task
    );
    let _ = writeln!(o, "seq        {}", e.seq);
    let _ = writeln!(
        o,
        "kind       {}  family {}",
        name(&e.kind),
        name(&e.family)
    );
    let _ = writeln!(o, "name       {}", t(&e.name));
    let _ = writeln!(
        o,
        "outcome    {}{}{}",
        name(&e.outcome),
        e.errno
            .as_deref()
            .map(|x| format!("  errno {}", t(x)))
            .unwrap_or_default(),
        e.errno_text
            .as_deref()
            .map(|x| format!(" ({})", t(x)))
            .unwrap_or_default()
    );
    let _ = writeln!(
        o,
        "args       {}{}",
        t(&e.args_summary),
        if e.args_truncated { " (cut)" } else { "" }
    );
    let _ = writeln!(o, "return     {}", opt_text(e.ret.as_deref(), t));
    let _ = writeln!(
        o,
        "timestamp  {}",
        e.timestamp
            .as_ref()
            .map(|ts| format!("{} ({})", t(&ts.raw), name(&ts.kind)))
            .unwrap_or_else(|| "-".to_string())
    );
    let _ = writeln!(
        o,
        "duration   {}",
        e.duration_us
            .map(|d| format!("{d} us"))
            .unwrap_or_else(|| "-".to_string())
    );
    let _ = writeln!(
        o,
        "quality    parse {}, confidence {}, redacted {}",
        name(&e.parse),
        name(&e.confidence),
        yes_no(e.redacted)
    );
    if !e.notes.is_empty() {
        let _ = writeln!(o, "notes      {}", t(&e.notes.join(", ")));
    }
    let _ = writeln!(o, "source     {}", spans_text(&e.source));
    o
}

/// Renders an inspection for a terminal (no colors; every untrusted string sanitized).
pub fn render_inspect_text(i: &Inspection) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "capture    {}  {} (integrity {}, structure {})",
        t(&i.capture_id),
        status_word(i.verification),
        check_text(i.integrity),
        check_text(i.structure)
    );
    if let Some(e) = &i.event {
        o.push_str(&render_event_text(e));
        return o;
    }
    let _ = writeln!(
        o,
        "evidence   sha256 {} ({} bytes)",
        t(&i.evidence_sha256),
        i.evidence_bytes
    );
    let _ = writeln!(
        o,
        "source     {} {} (input sha256 {}, {} bytes)",
        name(&i.source_kind),
        opt_text(i.source_name.as_deref(), t),
        t(&i.input_sha256),
        i.input_bytes
    );
    let _ = writeln!(
        o,
        "producer   {} {}; timestamps {}; redaction {} ({} values)",
        t(&i.producer.name),
        t(&i.producer.version),
        name(&i.timestamp_format),
        t(&i.redaction.profile),
        i.redaction.redacted_values
    );
    let _ = writeln!(
        o,
        "coverage   capture {}, parse {}{}",
        name(&i.completeness.capture),
        name(&i.completeness.parse),
        if i.completeness.reasons.is_empty() {
            String::new()
        } else {
            format!(" (reasons: {})", t(&i.completeness.reasons.join(", ")))
        }
    );
    if let Some(a) = &i.accounting {
        let _ = writeln!(o, "\naccounting");
        let rows: [(&str, u64, &str); 16] = [
            ("bytes read", a.bytes_read, "bytes"),
            ("input lines", a.input_lines, "lines"),
            ("blank lines", a.blank_lines, "lines"),
            ("lines parsed", a.lines_parsed, "lines"),
            ("tracer message lines", a.tracer_message_lines, "lines"),
            ("malformed lines", a.lines_malformed, "lines"),
            ("dropped lines", a.lines_dropped, "lines"),
            ("events stored", a.events_total, "events"),
            ("complete events", a.events_complete, "events"),
            ("partial events", a.events_partial, "events"),
            ("unknown-syscall events", a.events_unknown_syscall, "events"),
            ("dropped events", a.events_dropped, "events"),
            ("resumed pairs", a.resumed_pairs, "line pairs"),
            ("warnings raised", a.warnings_total, "warnings"),
            ("warnings retained", a.warnings_retained, "warnings"),
            (
                "input size",
                a.input_bytes.unwrap_or(0),
                if a.input_bytes.is_some() {
                    "bytes"
                } else {
                    "bytes (unknown)"
                },
            ),
        ];
        for (label, value, unit) in rows {
            let _ = writeln!(o, "  {label:<24} {value} {unit}");
        }
        let _ = writeln!(
            o,
            "  {:<24} {}{}",
            "stop reason",
            name(&a.stop_reason),
            if a.truncated { " (truncated)" } else { "" }
        );
    }
    if let Some(ws) = &i.warnings
        && !ws.is_empty()
    {
        let _ = writeln!(o, "\nwarnings");
        for w in ws {
            let _ = writeln!(
                o,
                "  {}{}: {}",
                t(&w.code),
                w.line.map(|l| format!(" (line {l})")).unwrap_or_default(),
                t(&w.message)
            );
        }
    }
    if let Some(p) = &i.processes {
        let _ = writeln!(o, "\nprocesses ({})", p.total);
        for r in &p.rows {
            let _ = writeln!(
                o,
                "  {:<6} pid {} gen {} parent {} ({})  {}  {}  events {}..{}",
                t(&r.id),
                r.pid,
                r.generation,
                opt_text(r.parent.as_deref(), t),
                name(&r.parent_relation),
                exit_text(r.exit.as_ref(), t),
                executable_text(r, t),
                t(&r.first_event),
                t(&r.last_event)
            );
        }
        if p.not_shown > 0 {
            let _ = writeln!(o, "  ... {} more not shown", p.not_shown);
        }
    }
    o
}

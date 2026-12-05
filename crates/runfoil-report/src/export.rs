//! Native JSONL export (`runfoil-export/1`).
//!
//! One JSON object per line, LF-terminated, UTF-8. Every record starts with
//! `"schema":"runfoil-export/1","record":"<type>","capture_id":"cap-…"`, then the
//! type-specific fields in a fixed order (struct declaration order; never hash-map order).
//! Records appear in this order: one `header`, every `process` (document order), every
//! `event` (source order), the `finding`s (rank order, at most `max_rendered_findings`), one
//! `accounting`, one `trailer` with the record counts. Each line is self-contained: it
//! carries the capture ID and every reference in it is qualified (`<capture_id>:e<N>`) or
//! accompanied by the capture ID.
//!
//! The export contains only what the evidence document already holds (redacted before
//! persistence) and analysis derived from it: no raw input line, no unredacted value. Lines
//! are hardened like every JSON output of this crate (no raw control or bidirectional
//! characters).
//!
//! Recorded path arguments are the one exception. When the evidence was imported with
//! `--redact-home` (`capture.redaction.home_paths`), a path argument whose user name the
//! import could not see, because the argument is relative (`../alice/x` with the cwd
//! `/home/bob`, `alice` with the cwd `/home`) or because a `..` moved a component under
//! `/home/`, is exported with exactly the components that the runtime's resolved path
//! (`op.path`, `op.path2` or the exec path of the same event) shows as the redacted home user
//! name replaced by `[USER]`; the event's `redacted` flag is then `true`. A process record's
//! `executable`, a copy of its last exec's program path, gets the same treatment against the
//! runtime's resolved image. A relative `AF_UNIX` socket path (the `sun_path` field of a
//! socket address, also inside `msg_name`) is a path argument too: it is checked against the
//! socket path the runtime joined onto the cwd and redacted (`op.endpoint.address` of a
//! `unix` endpoint). Every other component is kept as recorded. The evidence itself keeps the
//! argument as recorded.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::{self, Write};

use runfoil_analysis::diagnosis::{FindingKind, RootCause};
use runfoil_core::ids::qualify;
use runfoil_core::version::{EXPORT_SCHEMA, TOOL_NAME, TOOL_VERSION};
use runfoil_core::{
    Accounting, Arg, ChildExit, Completeness, CompletionReason, Confidence, Event, EventKind,
    Family, Outcome, ParentLink, ParseQuality, Platform, ProcessExit, Producer, RedactionInfo,
    Relation, ReturnValue, Severity, SourceKind, SourceSpan, Timestamp, TimestampFormat,
    TimestampKind,
};
use runfoil_evidence::{CheckStatus, ProvenanceStatus, VerificationStatus, VerifyStatus};
use runfoil_runtime::{Op, OpKind};
use serde::Serialize;

use crate::context::ReportContext;
use crate::home::{HOME_USER, hide_home_users};
use crate::model::shown_executable;
use crate::util::{json_compact, limit_usize, to_u64};

/// Record counts written by an export (the trailer's `counts`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ExportCounts {
    /// `header` records (always 1).
    pub header: u64,
    /// `process` records.
    pub process: u64,
    /// `event` records.
    pub event: u64,
    /// `finding` records.
    pub finding: u64,
    /// `accounting` records (always 1).
    pub accounting: u64,
}

impl ExportCounts {
    /// Records before the trailer.
    pub fn before_trailer(&self) -> u64 {
        self.header
            .saturating_add(self.process)
            .saturating_add(self.event)
            .saturating_add(self.finding)
            .saturating_add(self.accounting)
    }
}

#[derive(Serialize)]
struct Tool {
    name: &'static str,
    version: &'static str,
}

#[derive(Serialize)]
struct VerificationRecord {
    status: VerificationStatus,
    overall: VerifyStatus,
    integrity: CheckStatus,
    structure: CheckStatus,
    provenance: ProvenanceStatus,
}

#[derive(Serialize)]
struct LiveRecord<'a> {
    platform: &'a Platform,
    completion: CompletionReason,
    child_exit: Option<&'a ChildExit>,
    wall_time_ms: u64,
}

#[derive(Serialize)]
struct ExportLimits {
    max_rendered_findings: u32,
    max_refs_per_finding: u32,
}

#[derive(Serialize)]
struct Header<'a> {
    schema: &'static str,
    record: &'static str,
    capture_id: &'a str,
    tool: Tool,
    evidence_sha256: &'a str,
    evidence_bytes: u64,
    input_sha256: &'a str,
    input_bytes: u64,
    source_kind: SourceKind,
    source_name: Option<&'a str>,
    producer: &'a Producer,
    created_at: Option<&'a str>,
    timestamp_format: TimestampFormat,
    verification: VerificationRecord,
    completeness: &'a Completeness,
    redaction: &'a RedactionInfo,
    live: Option<LiveRecord<'a>>,
    event_count: u64,
    process_count: u64,
    limits: ExportLimits,
}

#[derive(Serialize)]
struct ProcessRecord<'a> {
    schema: &'static str,
    record: &'static str,
    capture_id: &'a str,
    process_id: &'a str,
    #[serde(rename = "ref")]
    reference: String,
    pid: u32,
    generation: u32,
    tasks: &'a [u32],
    parent: &'a ParentLink,
    executable: Option<Cow<'a, str>>,
    role: Option<&'a str>,
    first_event: &'a str,
    last_event: &'a str,
    exec_events: &'a [String],
    exit: Option<&'a ProcessExit>,
}

#[derive(Serialize)]
struct OpRecord<'a> {
    kind: OpKind,
    outcome: Outcome,
    errno: Option<&'a str>,
    path: Option<&'a str>,
    path_relation: Option<Relation>,
    path2: Option<&'a str>,
    path2_relation: Option<Relation>,
    endpoint: Option<String>,
    fd: Option<i64>,
    bytes: Option<i64>,
    child: Option<&'a str>,
}

impl<'a> OpRecord<'a> {
    fn new(op: &'a Op) -> Self {
        Self {
            kind: op.kind,
            outcome: op.outcome,
            errno: op.errno.as_deref(),
            path: op.path.as_ref().map(|p| p.path.as_str()),
            path_relation: op.path.as_ref().map(|p| p.relation),
            path2: op.path2.as_ref().map(|p| p.path.as_str()),
            path2_relation: op.path2.as_ref().map(|p| p.relation),
            endpoint: op.endpoint.as_ref().map(|e| e.key()),
            fd: op.fd,
            bytes: op.bytes,
            child: op.child.as_deref(),
        }
    }
}

#[derive(Serialize)]
struct EventRecord<'a> {
    schema: &'static str,
    record: &'static str,
    capture_id: &'a str,
    event_id: &'a str,
    #[serde(rename = "ref")]
    reference: String,
    seq: u64,
    process_id: &'a str,
    task: u32,
    source: &'a [SourceSpan],
    timestamp: Option<&'a Timestamp>,
    time: Option<String>,
    kind: EventKind,
    family: Family,
    name: &'a str,
    outcome: Outcome,
    errno: Option<&'a str>,
    ret: Option<&'a ReturnValue>,
    args: Cow<'a, [Arg]>,
    duration_us: Option<u64>,
    parse: ParseQuality,
    confidence: Confidence,
    redacted: bool,
    notes: &'a [String],
    op: Option<OpRecord<'a>>,
}

#[derive(Serialize)]
struct SymptomRecord<'a> {
    statement: &'a str,
    events: Vec<String>,
    events_total: u64,
}

#[derive(Serialize)]
struct FindingRecord<'a> {
    schema: &'static str,
    record: &'static str,
    capture_id: &'a str,
    finding_id: &'a str,
    rank: u32,
    rule_id: &'a str,
    rule_version: u32,
    kind: FindingKind,
    severity: Severity,
    confidence: Confidence,
    outcome: Option<Outcome>,
    errno: Option<&'a str>,
    title: &'a str,
    statement: &'a str,
    target: &'a str,
    why_it_matters: &'a str,
    root_cause: Option<&'a RootCause>,
    supporting_events: Vec<String>,
    supporting_events_total: u64,
    symptoms: Vec<SymptomRecord<'a>>,
    assumptions: &'a [String],
    alternatives: &'a [String],
    missing_context: &'a [String],
    next_steps: &'a [String],
    coverage_limited: bool,
}

#[derive(Serialize)]
struct AccountingRecord<'a> {
    schema: &'static str,
    record: &'static str,
    capture_id: &'a str,
    accounting: &'a Accounting,
    line_identity_holds: bool,
    warning_codes: BTreeMap<&'a str, u64>,
    runtime_notes: &'a [String],
    runtime_truncated: bool,
}

#[derive(Serialize)]
struct Trailer<'a> {
    schema: &'static str,
    record: &'static str,
    capture_id: &'a str,
    counts: ExportCounts,
    records_total: u64,
    findings_total: u64,
    findings_not_exported: u64,
}

struct Sink<'w, W: Write> {
    w: &'w mut W,
}

impl<W: Write> Sink<'_, W> {
    fn line<T: Serialize>(&mut self, rec: &T) -> io::Result<()> {
        let mut s = json_compact(rec);
        s.push('\n');
        self.w.write_all(s.as_bytes())
    }
}

/// The arguments of `e` as exported, and whether the export replaced a home user name in
/// them. Without `home_paths` (`--redact-home` at import), or when no path the runtime
/// produced for the event (`op`) contains a redacted user name, these are the recorded
/// arguments, unchanged. Otherwise each top-level string argument passes
/// [`hide_home_users`] against those paths, and each `sun_path` field of a socket address
/// (see [`hide_sun_paths`]) against the `unix` socket path the runtime produced.
fn exported_args<'e>(home_paths: bool, e: &'e Event, op: Option<&Op>) -> (Cow<'e, [Arg]>, bool) {
    let unchanged = (Cow::Borrowed(e.args.as_slice()), false);
    let Some(op) = op.filter(|_| home_paths) else {
        return unchanged;
    };
    let produced: Vec<&str> = [
        op.path.as_ref().map(|p| p.path.as_str()),
        op.path2.as_ref().map(|p| p.path.as_str()),
        op.exec.as_ref().map(|x| x.path.as_str()),
    ]
    .into_iter()
    .flatten()
    .filter(|p| p.contains(HOME_USER))
    .collect();
    let socket: Option<&str> = op
        .endpoint
        .as_ref()
        .filter(|ep| ep.family == "unix" && ep.address.contains(HOME_USER))
        .map(|ep| ep.address.as_str());
    if produced.is_empty() && socket.is_none() {
        return unchanged;
    }
    let mut out: Option<Vec<Arg>> = None;
    for (i, a) in e.args.iter().enumerate() {
        let new =
            match a {
                Arg::Str { v, truncated } => produced
                    .iter()
                    .find_map(|p| hide_home_users(v, p))
                    .map(|hidden| Arg::Str {
                        v: hidden,
                        truncated: *truncated,
                    }),
                _ => socket.and_then(|s| hide_sun_paths(a, s, SOCKADDR_DEPTH)),
            };
        if let Some(new) = new {
            let args = out.get_or_insert_with(|| e.args.clone());
            if let Some(slot) = args.get_mut(i) {
                *slot = new;
            }
        }
    }
    match out {
        Some(args) => (Cow::Owned(args), true),
        None => unchanged,
    }
}

/// How deep [`hide_sun_paths`] looks for a socket address: the address itself
/// (`connect`, `bind`, `sendto`), `msg_name` inside a `msghdr` (`sendmsg`, `recvmsg`), and
/// that inside an array element or an in/out value.
const SOCKADDR_DEPTH: usize = 4;

/// `arg` with every `sun_path` string field (at most `depth` structure, array or in/out
/// levels down) passed through [`hide_home_users`] against `socket`, the `unix` socket path
/// the runtime produced for the event; `None` when nothing is replaced.
fn hide_sun_paths(arg: &Arg, socket: &str, depth: usize) -> Option<Arg> {
    let depth = depth.checked_sub(1)?;
    match arg {
        Arg::Struct { v, truncated } => {
            let mut out: Option<Vec<runfoil_core::Field>> = None;
            for (i, f) in v.iter().enumerate() {
                let new = match (f.k.as_deref(), &f.v) {
                    (Some("sun_path"), Arg::Str { v: path, truncated }) => {
                        hide_home_users(path, socket).map(|hidden| Arg::Str {
                            v: hidden,
                            truncated: *truncated,
                        })
                    }
                    (_, inner) => hide_sun_paths(inner, socket, depth),
                };
                if let Some(new) = new {
                    let fields = out.get_or_insert_with(|| v.clone());
                    if let Some(slot) = fields.get_mut(i) {
                        slot.v = new;
                    }
                }
            }
            out.map(|v| Arg::Struct {
                v,
                truncated: *truncated,
            })
        }
        Arg::Array { v, truncated } => {
            let mut out: Option<Vec<Arg>> = None;
            for (i, a) in v.iter().enumerate() {
                if let Some(new) = hide_sun_paths(a, socket, depth) {
                    let items = out.get_or_insert_with(|| v.clone());
                    if let Some(slot) = items.get_mut(i) {
                        *slot = new;
                    }
                }
            }
            out.map(|v| Arg::Array {
                v,
                truncated: *truncated,
            })
        }
        Arg::InOut { before, after } => {
            let b = hide_sun_paths(before, socket, depth);
            let a = hide_sun_paths(after, socket, depth);
            if b.is_none() && a.is_none() {
                return None;
            }
            Some(Arg::InOut {
                before: Box::new(b.unwrap_or_else(|| (**before).clone())),
                after: Box::new(a.unwrap_or_else(|| (**after).clone())),
            })
        }
        _ => None,
    }
}

fn qualify_all(cap: &str, ids: &[String], max: usize) -> Vec<String> {
    ids.iter()
        .take(max)
        .map(|id| {
            if id.contains(':') {
                id.clone()
            } else {
                qualify(cap, id)
            }
        })
        .collect()
}

/// Streams the JSONL export of `ctx` into `w`. Returns the record counts written before the
/// trailer.
///
/// # Errors
///
/// Only errors of `w` itself.
pub fn write_export_jsonl<W: Write>(
    ctx: &ReportContext<'_>,
    w: &mut W,
) -> io::Result<ExportCounts> {
    let input = ctx.input();
    let ev = &input.evidence;
    let doc = ev.doc;
    let c = &doc.capture;
    let cap = c.capture_id.as_str();
    let rt = input.runtime;
    let limits = &input.limits;
    let mut sink = Sink { w };
    let mut counts = ExportCounts::default();

    sink.line(&Header {
        schema: EXPORT_SCHEMA,
        record: "header",
        capture_id: cap,
        tool: Tool {
            name: TOOL_NAME,
            version: TOOL_VERSION,
        },
        evidence_sha256: ev.evidence_sha256,
        evidence_bytes: ev.evidence_bytes,
        input_sha256: &c.source.sha256,
        input_bytes: c.source.bytes,
        source_kind: c.source.kind,
        source_name: c.source.name.as_deref(),
        producer: &c.producer,
        created_at: c.created_at.as_deref(),
        timestamp_format: c.timestamp_format,
        verification: VerificationRecord {
            status: ev.status,
            overall: ev.verify.status,
            integrity: ev.verify.integrity.status,
            structure: ev.verify.structure.status,
            provenance: ev.verify.provenance.status,
        },
        completeness: &c.completeness,
        redaction: &c.redaction,
        live: c.live.as_ref().map(|l| LiveRecord {
            platform: &l.platform,
            completion: l.completion,
            child_exit: l.child_exit.as_ref(),
            wall_time_ms: l.wall_time_ms,
        }),
        event_count: to_u64(doc.events.len()),
        process_count: to_u64(doc.processes.len()),
        limits: ExportLimits {
            max_rendered_findings: limits.max_rendered_findings,
            max_refs_per_finding: limits.max_refs_per_finding,
        },
    })?;
    counts.header = 1;

    for p in &doc.processes {
        sink.line(&ProcessRecord {
            schema: EXPORT_SCHEMA,
            record: "process",
            capture_id: cap,
            process_id: &p.id,
            reference: qualify(cap, &p.id),
            pid: p.pid,
            generation: p.generation,
            tasks: &p.tasks,
            parent: &p.parent,
            executable: shown_executable(p, Some(rt), c.redaction.home_paths),
            role: rt.process(&p.id).map(|pi| pi.role.as_str()),
            first_event: &p.first_event,
            last_event: &p.last_event,
            exec_events: &p.exec_events,
            exit: p.exit.as_ref(),
        })?;
        counts.process = counts.process.saturating_add(1);
    }

    let home_paths = c.redaction.home_paths;
    for (i, e) in doc.events.iter().enumerate() {
        let op = rt.op_at_event_index(i);
        let (args, hidden) = exported_args(home_paths, e, op);
        let time = e
            .timestamp
            .as_ref()
            .filter(|t| t.kind == TimestampKind::Epoch)
            .and_then(|t| t.micros)
            .and_then(crate::util::epoch_micros_to_rfc3339);
        sink.line(&EventRecord {
            schema: EXPORT_SCHEMA,
            record: "event",
            capture_id: cap,
            event_id: &e.id,
            reference: qualify(cap, &e.id),
            seq: e.seq,
            process_id: &e.process,
            task: e.task,
            source: &e.source,
            timestamp: e.timestamp.as_ref(),
            time,
            kind: e.kind,
            family: e.family,
            name: &e.name,
            outcome: e.outcome,
            errno: e.errno(),
            ret: e.ret.as_ref(),
            args,
            duration_us: e.duration_us,
            parse: e.parse,
            confidence: e.confidence,
            redacted: e.redacted || hidden,
            notes: &e.notes,
            op: op.map(OpRecord::new),
        })?;
        counts.event = counts.event.saturating_add(1);
    }

    let d = input.diagnosis;
    let max = limit_usize(limits.max_rendered_findings);
    let max_refs = limit_usize(limits.max_refs_per_finding);
    for f in d.findings.iter().take(max) {
        sink.line(&FindingRecord {
            schema: EXPORT_SCHEMA,
            record: "finding",
            capture_id: cap,
            finding_id: &f.id,
            rank: f.rank,
            rule_id: &f.rule_id,
            rule_version: f.rule_version,
            kind: f.kind,
            severity: f.severity,
            confidence: f.confidence,
            outcome: f.outcome,
            errno: f.errno.as_deref(),
            title: &f.title,
            statement: &f.statement,
            target: &f.target,
            why_it_matters: &f.why_it_matters,
            root_cause: f.root_cause.as_ref(),
            supporting_events: qualify_all(cap, &f.supporting_events, max_refs),
            supporting_events_total: f
                .supporting_events_total
                .max(to_u64(f.supporting_events.len())),
            symptoms: f
                .symptoms
                .iter()
                .take(crate::MAX_LIST_ITEMS)
                .map(|s| SymptomRecord {
                    statement: &s.statement,
                    events: qualify_all(cap, &s.events, max_refs),
                    events_total: to_u64(s.events.len()),
                })
                .collect(),
            assumptions: &f.assumptions,
            alternatives: &f.alternatives,
            missing_context: &f.missing_context,
            next_steps: &f.next_steps,
            coverage_limited: f.coverage_limited,
        })?;
        counts.finding = counts.finding.saturating_add(1);
    }

    let cov = &ctx.report().coverage;
    let mut warning_codes: BTreeMap<&str, u64> = BTreeMap::new();
    for w in &doc.warnings {
        let n = warning_codes.entry(w.code.as_str()).or_default();
        *n = n.saturating_add(1);
    }
    sink.line(&AccountingRecord {
        schema: EXPORT_SCHEMA,
        record: "accounting",
        capture_id: cap,
        accounting: &doc.accounting,
        line_identity_holds: cov.line_identity_holds,
        warning_codes,
        runtime_notes: &rt.notes,
        runtime_truncated: rt.truncated,
    })?;
    counts.accounting = 1;

    let findings_total = to_u64(d.findings.len()).saturating_add(d.suppressed.count);
    sink.line(&Trailer {
        schema: EXPORT_SCHEMA,
        record: "trailer",
        capture_id: cap,
        counts,
        records_total: counts.before_trailer().saturating_add(1),
        findings_total,
        findings_not_exported: findings_total.saturating_sub(counts.finding),
    })?;
    Ok(counts)
}

/// The JSONL export of `ctx` as one string (every line LF-terminated).
pub fn export_jsonl(ctx: &ReportContext<'_>) -> String {
    let mut buf: Vec<u8> = Vec::new();
    // Writing into a Vec cannot fail.
    let _ = write_export_jsonl(ctx, &mut buf);
    match String::from_utf8(buf) {
        Ok(s) => s,
        // Unreachable: every line is serialized from Rust strings.
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    }
}

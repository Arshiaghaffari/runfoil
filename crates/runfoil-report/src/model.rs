//! The report model (`runfoil-report/1`): one bounded, deterministic view of the evidence,
//! its verification and its analysis, shared by the text, Markdown, HTML and JSON outputs.
//!
//! Strings in the model are raw data (untrusted text included); each renderer escapes them
//! for its output format.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use runfoil_analysis::diagnosis::{Finding, FindingKind, RootCause};
use runfoil_compare::{
    BaselineComparison, BaselineVariant, BehaviorKind, Change, DeviationCategory, Diff, DiffSide,
    DiffSummary, ExitComparison, ExitDeviation, Fingerprint, OpClass, TRUST_STATEMENT, VariantRef,
};
use runfoil_core::ids::{parse_reference, qualify};
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::text::truncate_chars;
use runfoil_core::version::{TOOL_NAME, TOOL_VERSION};
use runfoil_core::{
    Accounting, CaptureCompleteness, ChildExit, CompletionReason, Confidence, EvidenceDocument,
    Outcome, ParseCompleteness, Platform, ProcessExit, ProcessRecord, Producer, RedactionInfo,
    Relation, Severity, SourceKind, SourceSpan, TimestampFormat,
};
use runfoil_evidence::{
    CompletenessResult, EvidenceSubject, IntegrityResult, ManifestSubject, PROVENANCE_NOTE,
    ProvenanceResult, StructureResult, VerificationStatus, VerifyError, VerifyStatus,
};
use serde::Serialize;

use crate::context::{GraphSummary, ReportContext, ReportInput};
use crate::home::hide_home_users;
use crate::util::{bounded, bounded_list, json_pretty, limit_usize, name, to_u64};
use crate::{
    MAX_FIELD_CHARS, MAX_LIST_ITEMS, MAX_PROCESS_ROWS, MAX_RECOMMENDED_CHECKS,
    MAX_VERIFY_ERRORS_SHOWN, REPORT_FORMAT, REPORT_FORMAT_VERSION,
};

/// Fixed scope statement.
pub(crate) const SCOPE_STATEMENT: &str = "This report covers only the processes and system \
calls recorded in this capture. It describes what the trace shows; it is not a statement about \
the host, about other processes, or about activity outside the capture window.";

/// Fixed verification statement for verified evidence.
pub(crate) const VERIFIED_STATEMENT: &str = "Integrity passed: the evidence bytes match the \
digest and length recorded in the detached manifest, and the structure is valid. The digest is \
an unkeyed SHA-256, so this proves consistency with the supplied manifest only. It does not \
prove who produced the evidence, and anyone able to replace both files can produce another \
consistent pair. Provenance is not established.";

/// Fixed verification statement for explicitly allowed unverified evidence.
pub(crate) const UNVERIFIED_STATEMENT: &str = "UNVERIFIED: no manifest exists for this \
evidence, so integrity was not checked; only the structure of the evidence was validated. \
Everything below was derived from evidence whose integrity is unknown. Even a matching \
unkeyed digest would prove consistency with a manifest only, not provenance.";

/// Tool name and version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolInfo {
    /// Always `runfoil`.
    pub name: String,
    /// Tool version.
    pub version: String,
}

/// What the report covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Scope {
    /// Capture ID; every local event or process ID in the report is scoped to it.
    pub capture_id: String,
    /// SHA-256 of the evidence bytes analysed.
    pub evidence_sha256: String,
    /// Length of those bytes.
    pub evidence_bytes: u64,
    /// SHA-256 of the raw trace input the evidence was parsed from.
    pub input_sha256: String,
    /// Raw input bytes covered by `input_sha256`.
    pub input_bytes: u64,
    /// Events in the evidence.
    pub events: u64,
    /// Process instances in the evidence.
    pub processes: u64,
    /// First recorded timestamp text, if any.
    pub first_timestamp: Option<String>,
    /// Last recorded timestamp text, if any.
    pub last_timestamp: Option<String>,
    /// Fixed statement of what the report does and does not cover.
    pub statement: String,
}

/// Live-capture details.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LiveSummary {
    /// Capture host OS and architecture.
    pub platform: Platform,
    /// Why the capture ended.
    pub completion: CompletionReason,
    /// Exit semantics of the traced root process.
    pub child_exit: Option<ChildExit>,
    /// Wall time in milliseconds.
    pub wall_time_ms: u64,
    /// Configured wall-time limit in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Configured raw trace byte limit.
    pub max_trace_bytes: u64,
    /// Tracer version string (bounded).
    pub tracer_version: Option<String>,
    /// Tracer options used (bounded list).
    pub tracer_options: Vec<String>,
    /// Program and arguments as launched, after redaction (bounded list).
    pub argv: Vec<String>,
}

/// Where the evidence came from and how it was produced.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Environment {
    /// `strace_import` or `live_capture`.
    pub source_kind: SourceKind,
    /// Base name of the imported file (redacted), if any.
    pub source_name: Option<String>,
    /// Tool that wrote the evidence.
    pub producer: Producer,
    /// Creation time of the evidence, when recorded.
    pub created_at: Option<String>,
    /// Timestamp syntax detected in the input.
    pub timestamp_format: TimestampFormat,
    /// Redaction applied before persistence.
    pub redaction: RedactionInfo,
    /// Live-capture details (platform, completion, child exit), for live captures only.
    pub live: Option<LiveSummary>,
}

/// Verification, with integrity, structure, completeness and provenance kept separate.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerificationSection {
    /// `verified`, or `unverified` (no manifest, explicitly allowed).
    pub status: VerificationStatus,
    /// Overall `runfoil-verify/1` status (`fail` for unverified evidence: no manifest).
    pub overall: VerifyStatus,
    /// The evidence bytes that were verified.
    pub evidence: EvidenceSubject,
    /// The manifest used.
    pub manifest: ManifestSubject,
    /// Byte integrity against the manifest.
    pub integrity: IntegrityResult,
    /// Structural validity.
    pub structure: StructureResult,
    /// Completeness declared by the document.
    pub completeness: CompletenessResult,
    /// Provenance (never established by an unkeyed digest).
    pub provenance: ProvenanceResult,
    /// Plain statement of what the verification does and does not prove.
    pub statement: String,
    /// Verification errors counted (including those not retained).
    pub errors_total: u64,
    /// At most [`MAX_VERIFY_ERRORS_SHOWN`] errors.
    pub errors: Vec<VerifyError>,
    /// Errors not listed here.
    pub errors_not_shown: u64,
}

/// Parser coverage and accounting.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CoverageSection {
    /// Capture coverage.
    pub capture: CaptureCompleteness,
    /// Parser coverage.
    pub parse: ParseCompleteness,
    /// Completeness reason codes.
    pub reasons: Vec<String>,
    /// Full input and parser accounting (units in field names).
    pub accounting: Accounting,
    /// True when `input_lines == blank_lines + lines_parsed + tracer_message_lines +
    /// lines_malformed + lines_dropped`.
    pub line_identity_holds: bool,
    /// Retained warnings per code.
    pub warning_codes: BTreeMap<String, u64>,
    /// Runtime reconstruction note codes.
    pub runtime_notes: Vec<String>,
    /// True when runtime reconstruction hit an analysis limit.
    pub runtime_truncated: bool,
}

/// One process instance.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessRow {
    /// Capture-scoped instance ID (`p<N>`).
    pub id: String,
    /// Observed PID.
    pub pid: u32,
    /// PID reuse generation.
    pub generation: u32,
    /// Number of tasks (threads) observed.
    pub tasks: u64,
    /// Parent instance, when known.
    pub parent: Option<String>,
    /// Evidence strength of the parent link.
    pub parent_relation: Relation,
    /// The spawning event in the parent, when observed.
    pub parent_event: Option<String>,
    /// Program of the last successful exec, when observed: the whole-lifetime image, not the
    /// image at any one event (`role` lists the images in order). When the evidence records
    /// an empty program path (`execveat` with `AT_EMPTY_PATH`), the image the runtime
    /// resolved for it; `None` when that is unknown (see [`Self::image_unknown`]). Never an
    /// empty string.
    pub executable: Option<String>,
    /// True when the process ran a successful exec whose image is not known: an empty
    /// program path the runtime could not resolve to an absolute path, or a completed exec
    /// whose path the evidence does not record (an orphaned resumed `execve`). `executable`
    /// is then `None`, and the text, Markdown and HTML tables show `? (image unknown)`
    /// instead of `-` (no successful exec of its own observed). Not part of the JSON
    /// formats, where `executable` is `null` in both cases.
    #[serde(skip)]
    pub image_unknown: bool,
    /// Executable chain role (`a>b`), when runtime state is available.
    pub role: Option<String>,
    /// Termination, when observed.
    pub exit: Option<ProcessExit>,
    /// First event of the instance.
    pub first_event: String,
    /// Last event of the instance.
    pub last_event: String,
    /// Number of exec attempts.
    pub exec_events: u64,
}

/// Process table.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProcessSection {
    /// Process instances in the evidence.
    pub total: u64,
    /// At most [`MAX_PROCESS_ROWS`] rows, in document order.
    pub rows: Vec<ProcessRow>,
    /// Rows not shown.
    pub not_shown: u64,
}

/// A supporting evidence reference, resolved to its source location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvidenceRef {
    /// Qualified reference `<capture_id>:e<N>`.
    #[serde(rename = "ref")]
    pub reference: String,
    /// Local event ID.
    pub event: String,
    /// True when the event exists in this evidence document.
    pub resolved: bool,
    /// Source spans of the event (one line, or two for an unfinished/resumed pair).
    pub source: Vec<SourceSpan>,
}

/// A grouped cascading symptom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReportSymptom {
    /// What was observed.
    pub statement: String,
    /// Events that show it (at most `max_refs_per_finding`).
    pub refs: Vec<EvidenceRef>,
    /// Events not listed.
    pub refs_not_shown: u64,
}

/// One ranked finding.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReportFinding {
    /// 1-based rank.
    pub rank: u32,
    /// Finding ID (`RF-D002@e11`).
    pub id: String,
    /// Rule ID.
    pub rule_id: String,
    /// Rule version.
    pub rule_version: u32,
    /// `observation` or `diagnosis`.
    pub kind: FindingKind,
    /// Short title.
    pub title: String,
    /// The exact observation and its outcome.
    pub statement: String,
    /// What the finding is about.
    pub target: String,
    /// Outcome of the primary observation.
    pub outcome: Option<Outcome>,
    /// Errno of the primary observation.
    pub errno: Option<String>,
    /// Severity (independent of confidence).
    pub severity: Severity,
    /// Confidence class of `statement`.
    pub confidence: Confidence,
    /// Root-cause statement (diagnosis findings only).
    pub root_cause: Option<RootCause>,
    /// Why the observation matters.
    pub why_it_matters: String,
    /// Supporting events (at most `max_refs_per_finding`).
    pub supporting: Vec<EvidenceRef>,
    /// Events cited by the finding, including those not listed.
    pub supporting_total: u64,
    /// Cited events not listed here.
    pub supporting_not_shown: u64,
    /// Grouped cascading symptoms.
    pub symptoms: Vec<ReportSymptom>,
    /// Assumptions the statement relies on.
    pub assumptions: Vec<String>,
    /// Plausible alternative explanations.
    pub alternatives: Vec<String>,
    /// What the trace does not show.
    pub missing_context: Vec<String>,
    /// Specific verification or remediation steps.
    pub next_steps: Vec<String>,
    /// True when incomplete evidence weakens the finding.
    pub coverage_limited: bool,
    /// True when a list of this finding was cut to [`MAX_LIST_ITEMS`] items or one of its text
    /// fields to [`MAX_FIELD_CHARS`] characters (marked with `…`).
    pub truncated: bool,
}

/// Ranked findings.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FindingSection {
    /// Rule set version.
    pub ruleset_version: String,
    /// Ranking policy text.
    pub ranking_policy: String,
    /// Findings in the diagnosis plus those it suppressed.
    pub total: u64,
    /// At most `max_rendered_findings` findings, rank order.
    pub items: Vec<ReportFinding>,
    /// Findings not shown (report rendering limit plus analysis suppression).
    pub not_shown: u64,
    /// Findings the analysis itself did not render.
    pub suppressed_by_analysis: u64,
    /// Why the analysis suppressed findings, if it did.
    pub suppressed_reason: Option<String>,
    /// `max_rendered_findings` in force.
    pub max_rendered_findings: u32,
    /// `max_refs_per_finding` in force.
    pub max_refs_per_finding: u32,
}

/// One outcome of a compared behavior, with bounded qualified references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VariantRow {
    /// Observation outcome.
    pub outcome: Outcome,
    /// Errno, when recorded.
    pub errno: Option<String>,
    /// Number of operations.
    pub count: u64,
    /// Qualified event references (at most `max_refs_per_finding`).
    pub refs: Vec<String>,
    /// References not listed.
    pub refs_not_shown: u64,
}

/// Kind of a diff change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeType {
    /// Only on the right side.
    Added,
    /// Only on the left side.
    Removed,
    /// On both sides with different outcomes.
    Modified,
}

/// One diff change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangeRow {
    /// Added, removed or modified.
    pub change: ChangeType,
    /// Behavior kind.
    pub kind: BehaviorKind,
    /// Actor role (empty: the traced root's launcher).
    pub actor: String,
    /// Operation class.
    pub op: OpClass,
    /// Normalized target.
    pub target: String,
    /// Left-side outcomes (`None` when absent there).
    pub left: Option<Vec<VariantRow>>,
    /// Right-side outcomes (`None` when absent there).
    pub right: Option<Vec<VariantRow>>,
    /// Exec argv (redacted, bounded).
    pub argv: Option<Vec<String>>,
    /// True when missing coverage may explain the change.
    pub coverage_limited: bool,
    /// Fixed explanation when coverage-limited.
    pub explanation: Option<String>,
}

/// Summary of one diff input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SideView {
    /// Capture ID.
    pub capture_id: String,
    /// Events in that capture.
    pub event_count: u64,
    /// Distinct behaviors.
    pub behavior_count: u64,
    /// True when absences on that side are coverage-limited.
    pub partial: bool,
    /// Coverage note codes.
    pub notes: Vec<String>,
}

/// Semantic diff in which this capture is one side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffSection {
    /// Normalization profile.
    pub profile: String,
    /// Normalization options (`keep_temp_paths=… count_multiplicity=…`).
    pub options: String,
    /// `left` or `right`: the side this report's capture is.
    pub this_capture: String,
    /// Left input.
    pub left: SideView,
    /// Right input.
    pub right: SideView,
    /// Counts.
    pub summary: DiffSummary,
    /// Changes (added, then removed, then modified), at most `max_rendered_findings`.
    pub changes: Vec<ChangeRow>,
    /// All changes.
    pub changes_total: u64,
    /// Changes not shown.
    pub changes_not_shown: u64,
    /// Roles whose exit statuses changed (at most [`MAX_LIST_ITEMS`]).
    pub exits: Vec<ExitComparison>,
    /// Changed exit rows not shown.
    pub exits_not_shown: u64,
}

/// One baseline deviation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviationRow {
    /// Category.
    pub category: DeviationCategory,
    /// Behavior kind.
    pub kind: BehaviorKind,
    /// Actor role (empty: the traced root's launcher).
    pub actor: String,
    /// Operation class.
    pub op: OpClass,
    /// Normalized target.
    pub target: String,
    /// Outcomes recorded in the baseline (`None` for a new key).
    pub baseline: Option<Vec<BaselineVariant>>,
    /// Observed outcomes (`None` for a missing key).
    pub observed: Option<Vec<VariantRow>>,
    /// Exec argv of the observed run (redacted, bounded).
    pub argv: Option<Vec<String>>,
    /// True when missing coverage may explain the deviation.
    pub coverage_limited: bool,
    /// Fixed explanation when coverage-limited.
    pub explanation: Option<String>,
}

/// Comparison of this capture with an explicit baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BaselineSection {
    /// Baseline name.
    pub name: String,
    /// Verified content digest of the baseline.
    pub content_sha256: String,
    /// Number of baseline sources.
    pub source_count: u64,
    /// True when the baseline itself has coverage limitations.
    pub baseline_coverage_limited: bool,
    /// Normalization profile.
    pub profile: String,
    /// Normalization options.
    pub options: String,
    /// Total deviations.
    pub deviations_total: u64,
    /// Deviations flagged coverage-limited.
    pub coverage_limited: u64,
    /// Deviations per category.
    pub by_category: BTreeMap<String, u64>,
    /// Deviations in category order, at most `max_rendered_findings`.
    pub deviations: Vec<DeviationRow>,
    /// Deviations not shown.
    pub deviations_not_shown: u64,
    /// Roles with exit statuses absent from the baseline (at most [`MAX_LIST_ITEMS`]).
    pub exits: Vec<ExitDeviation>,
    /// Exit rows not shown.
    pub exits_not_shown: u64,
    /// Fixed statement: baseline integrity is not operator trust.
    pub trust: String,
}

/// Fingerprint of this capture.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FingerprintSection {
    /// Algorithm (`runfoil-fp/1`).
    pub algorithm: String,
    /// Normalization profile.
    pub profile: String,
    /// Normalization options.
    pub options: String,
    /// Fingerprint value.
    pub fingerprint: String,
    /// Behaviors hashed.
    pub behavior_count: u64,
    /// True when the capture is coverage-limited.
    pub partial: bool,
    /// Coverage note codes.
    pub notes: Vec<String>,
}

/// A limitation of the evidence or of the analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Limitation {
    /// Stable snake_case code.
    pub code: String,
    /// Plain statement (may quote finding IDs and reason codes).
    pub statement: String,
}

/// Recommended checks, most specific first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecommendedChecks {
    /// At most [`MAX_RECOMMENDED_CHECKS`] unique checks: the verification check when the
    /// evidence is unverified, then the next steps of the rendered findings in rank order, then
    /// the general checks. The general checks are always kept; finding steps fill the rest.
    pub items: Vec<String>,
    /// Finding steps not shown. Past four times [`MAX_RECOMMENDED_CHECKS`] distinct checks,
    /// duplicates are no longer recognized,
    /// so the count can include repeats.
    pub not_shown: u64,
}

/// The `runfoil-report/1` document.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    /// Always `runfoil-report`.
    pub format: String,
    /// Always 1.
    pub format_version: u32,
    /// Tool that rendered the report.
    pub tool: ToolInfo,
    /// What the report covers.
    pub scope: Scope,
    /// Where the evidence came from.
    pub environment: Environment,
    /// Verification status.
    pub verification: VerificationSection,
    /// Parser coverage.
    pub coverage: CoverageSection,
    /// Process summary.
    pub processes: ProcessSection,
    /// Ranked diagnoses and observations.
    pub findings: FindingSection,
    /// Graph summary, if supplied.
    pub graph: Option<GraphSummary>,
    /// Baseline comparison, if supplied.
    pub baseline: Option<BaselineSection>,
    /// Semantic diff, if supplied.
    pub diff: Option<DiffSection>,
    /// Fingerprint, if supplied.
    pub fingerprint: Option<FingerprintSection>,
    /// Limitations of the evidence and analysis.
    pub limitations: Vec<Limitation>,
    /// Recommended checks.
    pub recommended_checks: RecommendedChecks,
}

/// Pretty `runfoil-report/1` JSON plus a trailing newline (hardened: no raw control or
/// bidirectional characters).
pub fn report_json(ctx: &ReportContext<'_>) -> String {
    json_pretty(ctx.report())
}

/// Builds the report model from an input. [`ReportContext::new`] validates the input first
/// and calls this; calling it directly skips that validation.
pub fn build_report(input: &ReportInput<'_>) -> Report {
    let doc = input.evidence.doc;
    let cap = doc.capture.capture_id.as_str();
    let findings = finding_section(doc, input.diagnosis, &input.limits);
    let baseline = input.baseline.map(|b| baseline_section(b, &input.limits));
    let diff = input.diff.map(|d| diff_section(d, cap, &input.limits));
    let mut report = Report {
        format: REPORT_FORMAT.to_string(),
        format_version: REPORT_FORMAT_VERSION,
        tool: ToolInfo {
            name: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
        },
        scope: scope(input),
        environment: environment(doc),
        verification: verification(input),
        coverage: coverage(input),
        processes: processes(doc, Some(input.runtime), Some(input.runtime)),
        findings,
        graph: input.graph.clone(),
        baseline,
        diff,
        fingerprint: input.fingerprint.map(fingerprint_section),
        limitations: Vec::new(),
        recommended_checks: RecommendedChecks {
            items: Vec::new(),
            not_shown: 0,
        },
    };
    report.limitations = limitations(&report, doc);
    report.recommended_checks = recommended_checks(&report);
    report
}

fn scope(input: &ReportInput<'_>) -> Scope {
    let doc = input.evidence.doc;
    let raw = |e: &runfoil_core::Event| e.timestamp.as_ref().map(|t| bounded(&t.raw));
    Scope {
        capture_id: doc.capture.capture_id.clone(),
        evidence_sha256: input.evidence.evidence_sha256.to_string(),
        evidence_bytes: input.evidence.evidence_bytes,
        input_sha256: doc.capture.source.sha256.clone(),
        input_bytes: doc.capture.source.bytes,
        events: to_u64(doc.events.len()),
        processes: to_u64(doc.processes.len()),
        first_timestamp: doc.events.iter().find_map(raw),
        last_timestamp: doc.events.iter().rev().find_map(raw),
        statement: SCOPE_STATEMENT.to_string(),
    }
}

fn environment(doc: &EvidenceDocument) -> Environment {
    let c = &doc.capture;
    Environment {
        source_kind: c.source.kind,
        source_name: c.source.name.as_deref().map(bounded),
        producer: Producer {
            name: bounded(&c.producer.name),
            version: bounded(&c.producer.version),
        },
        created_at: c.created_at.as_deref().map(bounded),
        timestamp_format: c.timestamp_format,
        redaction: RedactionInfo {
            profile: bounded(&c.redaction.profile),
            ..c.redaction.clone()
        },
        live: c.live.as_ref().map(|l| LiveSummary {
            platform: Platform {
                os: bounded(&l.platform.os),
                arch: bounded(&l.platform.arch),
            },
            completion: l.completion,
            child_exit: l.child_exit.clone(),
            wall_time_ms: l.wall_time_ms,
            timeout_ms: l.timeout_ms,
            max_trace_bytes: l.max_trace_bytes,
            tracer_version: l.tracer_version.as_deref().map(bounded),
            tracer_options: bounded_list(&l.tracer_options).0,
            argv: bounded_list(&l.argv).0,
        }),
    }
}

fn verification(input: &ReportInput<'_>) -> VerificationSection {
    let v = input.evidence.verify;
    let shown: Vec<VerifyError> = v
        .errors
        .iter()
        .take(MAX_VERIFY_ERRORS_SHOWN)
        .map(|e| VerifyError {
            class: e.class,
            message: bounded(&e.message),
            location: e.location.as_deref().map(bounded),
        })
        .collect();
    let errors_not_shown = v
        .errors_total
        .max(to_u64(v.errors.len()))
        .saturating_sub(to_u64(shown.len()));
    VerificationSection {
        status: input.evidence.status,
        overall: v.status,
        evidence: v.evidence.clone(),
        manifest: v.manifest.clone(),
        integrity: v.integrity.clone(),
        structure: v.structure.clone(),
        completeness: v.completeness.clone(),
        provenance: v.provenance.clone(),
        statement: match input.evidence.status {
            VerificationStatus::Verified => VERIFIED_STATEMENT,
            VerificationStatus::Unverified => UNVERIFIED_STATEMENT,
        }
        .to_string(),
        errors_total: v.errors_total,
        errors: shown,
        errors_not_shown,
    }
}

fn coverage(input: &ReportInput<'_>) -> CoverageSection {
    let doc = input.evidence.doc;
    let a = &doc.accounting;
    let sum = a
        .blank_lines
        .checked_add(a.lines_parsed)
        .and_then(|s| s.checked_add(a.tracer_message_lines))
        .and_then(|s| s.checked_add(a.lines_malformed))
        .and_then(|s| s.checked_add(a.lines_dropped));
    let mut warning_codes: BTreeMap<String, u64> = BTreeMap::new();
    for w in &doc.warnings {
        let e = warning_codes.entry(bounded(&w.code)).or_default();
        *e = e.saturating_add(1);
    }
    CoverageSection {
        capture: doc.capture.completeness.capture,
        parse: doc.capture.completeness.parse,
        reasons: bounded_list(&doc.capture.completeness.reasons).0,
        accounting: a.clone(),
        line_identity_holds: sum == Some(a.input_lines),
        warning_codes,
        runtime_notes: bounded_list(&input.runtime.notes).0,
        runtime_truncated: input.runtime.truncated,
    }
}

/// The executable shown for process record `p`: the program of its last successful exec as
/// the evidence records it. When the evidence records an empty program path (an
/// `execveat(fd, "", ..., AT_EMPTY_PATH)` runs the file behind a descriptor), the image the
/// runtime resolved for that exec, which is the last entry of the process's executable
/// chain, when that is an absolute path. `None` when no successful exec was observed, or when
/// the image of an empty-path exec is unknown (no runtime state, or the descriptor was not
/// resolved to an absolute path). Never empty.
///
/// With `home_paths` (the evidence was imported with `--redact-home`), a recorded program
/// path that names a home user only after the runtime joined it (`../alice/bin/tool` under
/// the cwd `/home/bob`) has exactly the components that the runtime's resolved image shows
/// as `[USER]` replaced (see [`hide_home_users`]); every other component is kept.
pub(crate) fn shown_executable<'a>(
    p: &'a ProcessRecord,
    runtime: Option<&'a runfoil_runtime::Runtime>,
    home_paths: bool,
) -> Option<Cow<'a, str>> {
    let image = || {
        runtime
            .and_then(|rt| rt.process(&p.id))
            .and_then(|pi| pi.exe_chain.last())
            .map(String::as_str)
    };
    match p.executable.as_deref() {
        // Only an established image: an absolute path, not `?` (unknown), `...` (elided) or
        // a path relative to an unknown directory.
        Some("") => image()
            .filter(|image| image.starts_with('/'))
            .map(Cow::Borrowed),
        Some(recorded) if home_paths => Some(
            image()
                .and_then(|image| hide_home_users(recorded, image))
                .map_or(Cow::Borrowed(recorded), Cow::Owned),
        ),
        other => other.map(Cow::Borrowed),
    }
}

/// True when [`shown_executable`] needs runtime state for `p`: its recorded program path is
/// empty, or, with `home_paths`, it is relative or contains a `..` component (the runtime's
/// join can show a home user name in it).
pub(crate) fn executable_needs_runtime(p: &ProcessRecord, home_paths: bool) -> bool {
    match p.executable.as_deref() {
        Some("") => true,
        Some(x) => home_paths && (!x.starts_with('/') || x.split('/').any(|c| c == "..")),
        None => false,
    }
}

/// True when `p` ran a successful exec whose image [`shown_executable`] cannot name: the
/// evidence records an empty program path that `runtime` does not resolve, or the last
/// completed exec has no recorded path at all (the record's `executable` is `None` although
/// an exec of the process completed).
pub(crate) fn image_unknown(
    doc: &EvidenceDocument,
    p: &ProcessRecord,
    runtime: Option<&runfoil_runtime::Runtime>,
) -> bool {
    if shown_executable(p, runtime, false).is_some() {
        return false;
    }
    p.executable.is_some()
        || p.exec_events
            .iter()
            .rev()
            .filter_map(|id| doc.event(id))
            .any(|e| e.outcome == Outcome::Completed)
}

/// Process table of `doc`. `roles` fills the role column; `images` resolves executables that
/// the evidence records as empty, and hides home user names in relative ones under
/// `--redact-home` (see [`shown_executable`]).
pub(crate) fn processes(
    doc: &EvidenceDocument,
    roles: Option<&runfoil_runtime::Runtime>,
    images: Option<&runfoil_runtime::Runtime>,
) -> ProcessSection {
    let home_paths = doc.capture.redaction.home_paths;
    let rows: Vec<ProcessRow> = doc
        .processes
        .iter()
        .take(MAX_PROCESS_ROWS)
        .map(|p| ProcessRow {
            id: bounded(&p.id),
            pid: p.pid,
            generation: p.generation,
            tasks: to_u64(p.tasks.len()),
            parent: p.parent.process.as_deref().map(bounded),
            parent_relation: p.parent.relation,
            parent_event: p.parent.event.as_deref().map(bounded),
            executable: shown_executable(p, images, home_paths).map(|x| bounded(&x)),
            image_unknown: image_unknown(doc, p, images),
            role: roles
                .and_then(|rt| rt.process(&p.id))
                .map(|pi| bounded(&pi.role)),
            exit: p.exit.as_ref().map(|x| ProcessExit {
                signal: x.signal.as_deref().map(bounded),
                event: bounded(&x.event),
                ..x.clone()
            }),
            first_event: bounded(&p.first_event),
            last_event: bounded(&p.last_event),
            exec_events: to_u64(p.exec_events.len()),
        })
        .collect();
    ProcessSection {
        total: to_u64(doc.processes.len()),
        not_shown: to_u64(doc.processes.len().saturating_sub(rows.len())),
        rows,
    }
}

/// Resolves a finding's event reference (`e<N>` or `<capture_id>:e<N>`) in `doc`.
pub(crate) fn evidence_ref(doc: &EvidenceDocument, reference: &str) -> EvidenceRef {
    let cap = doc.capture.capture_id.as_str();
    let r = parse_reference(reference);
    let local = match r.capture {
        Some(c) if c != cap => None,
        _ => Some(r.local),
    };
    match local.and_then(|l| doc.event(l)) {
        Some(ev) => EvidenceRef {
            reference: qualify(cap, &ev.id),
            event: bounded(&ev.id),
            resolved: true,
            source: ev.source.clone(),
        },
        None => EvidenceRef {
            reference: bounded(&match r.capture {
                Some(_) => reference.to_string(),
                None => qualify(cap, reference),
            }),
            event: bounded(r.local),
            resolved: false,
            source: Vec::new(),
        },
    }
}

fn refs(doc: &EvidenceDocument, ids: &[String], max: usize) -> Vec<EvidenceRef> {
    ids.iter()
        .take(max)
        .map(|id| evidence_ref(doc, id))
        .collect()
}

fn report_finding(doc: &EvidenceDocument, f: &Finding, max_refs: usize) -> ReportFinding {
    let supporting = refs(doc, &f.supporting_events, max_refs);
    let supporting_total = f
        .supporting_events_total
        .max(to_u64(f.supporting_events.len()));
    let mut cut = false;
    let mut list = |v: &[String]| {
        let (l, c) = bounded_list(v);
        cut |= c;
        l
    };
    let assumptions = list(&f.assumptions);
    let alternatives = list(&f.alternatives);
    let missing_context = list(&f.missing_context);
    let next_steps = list(&f.next_steps);
    if f.symptoms.len() > MAX_LIST_ITEMS {
        cut = true;
    }
    let mut field = |s: &str| {
        let (t, c) = truncate_chars(s, MAX_FIELD_CHARS);
        cut |= c;
        t
    };
    let symptoms = f
        .symptoms
        .iter()
        .take(MAX_LIST_ITEMS)
        .map(|s| {
            let r = refs(doc, &s.events, max_refs);
            ReportSymptom {
                statement: field(&s.statement),
                refs_not_shown: to_u64(s.events.len().saturating_sub(r.len())),
                refs: r,
            }
        })
        .collect();
    let id = field(&f.id);
    let rule_id = field(&f.rule_id);
    let title = field(&f.title);
    let statement = field(&f.statement);
    let target = field(&f.target);
    let errno = f.errno.as_deref().map(&mut field);
    let root_cause = f.root_cause.as_ref().map(|r| RootCause {
        statement: field(&r.statement),
        confidence: r.confidence,
    });
    let why_it_matters = field(&f.why_it_matters);
    ReportFinding {
        rank: f.rank,
        id,
        rule_id,
        rule_version: f.rule_version,
        kind: f.kind,
        title,
        statement,
        target,
        outcome: f.outcome,
        errno,
        severity: f.severity,
        confidence: f.confidence,
        root_cause,
        why_it_matters,
        supporting_not_shown: supporting_total.saturating_sub(to_u64(supporting.len())),
        supporting,
        supporting_total,
        symptoms,
        assumptions,
        alternatives,
        missing_context,
        next_steps,
        coverage_limited: f.coverage_limited,
        truncated: cut,
    }
}

fn finding_section(
    doc: &EvidenceDocument,
    d: &runfoil_analysis::Diagnosis,
    limits: &AnalysisLimits,
) -> FindingSection {
    let max = limit_usize(limits.max_rendered_findings);
    let max_refs = limit_usize(limits.max_refs_per_finding);
    let items: Vec<ReportFinding> = d
        .findings
        .iter()
        .take(max)
        .map(|f| report_finding(doc, f, max_refs))
        .collect();
    let total = to_u64(d.findings.len()).saturating_add(d.suppressed.count);
    FindingSection {
        ruleset_version: bounded(&d.ruleset_version),
        ranking_policy: bounded(&d.ranking_policy),
        total,
        not_shown: total.saturating_sub(to_u64(items.len())),
        items,
        suppressed_by_analysis: d.suppressed.count,
        suppressed_reason: d.suppressed.reason.as_deref().map(bounded),
        max_rendered_findings: limits.max_rendered_findings,
        max_refs_per_finding: limits.max_refs_per_finding,
    }
}

fn variant_rows(v: &[VariantRef], max_refs: usize) -> Vec<VariantRow> {
    v.iter()
        .take(MAX_LIST_ITEMS)
        .map(|r| {
            let shown: Vec<String> = r.events.iter().take(max_refs).map(|e| bounded(e)).collect();
            VariantRow {
                outcome: r.outcome,
                errno: r.errno.as_deref().map(bounded),
                count: r.count,
                refs_not_shown: to_u64(r.events.len().saturating_sub(shown.len()))
                    .saturating_add(r.events_omitted),
                refs: shown,
            }
        })
        .collect()
}

fn side_view(s: &DiffSide) -> SideView {
    SideView {
        capture_id: bounded(&s.capture_id),
        event_count: s.event_count,
        behavior_count: s.behavior_count,
        partial: s.partial,
        notes: s.notes.iter().map(|n| bounded(&n.code)).collect(),
    }
}

fn change_row(change: ChangeType, c: &Change, max_refs: usize) -> ChangeRow {
    ChangeRow {
        change,
        kind: c.kind,
        actor: bounded(&c.actor),
        op: c.op,
        target: bounded(&c.target),
        left: c.left.as_deref().map(|v| variant_rows(v, max_refs)),
        right: c.right.as_deref().map(|v| variant_rows(v, max_refs)),
        argv: c.argv.as_deref().map(|a| bounded_list(a).0),
        coverage_limited: c.coverage_limited,
        explanation: c.explanation.as_deref().map(bounded),
    }
}

fn diff_section(d: &Diff, cap: &str, limits: &AnalysisLimits) -> DiffSection {
    let max = limit_usize(limits.max_rendered_findings);
    let max_refs = limit_usize(limits.max_refs_per_finding);
    let all = d
        .added
        .iter()
        .map(|c| (ChangeType::Added, c))
        .chain(d.removed.iter().map(|c| (ChangeType::Removed, c)))
        .chain(d.modified.iter().map(|c| (ChangeType::Modified, c)));
    let changes: Vec<ChangeRow> = all
        .take(max)
        .map(|(t, c)| change_row(t, c, max_refs))
        .collect();
    let changes_total = to_u64(
        d.added
            .len()
            .saturating_add(d.removed.len())
            .saturating_add(d.modified.len()),
    );
    let changed_exits: Vec<&ExitComparison> = d.exits.iter().filter(|e| e.changed).collect();
    let exits: Vec<ExitComparison> = changed_exits
        .iter()
        .take(MAX_LIST_ITEMS)
        .map(|e| ExitComparison {
            role: bounded(&e.role),
            left: bounded_list(&e.left).0,
            right: bounded_list(&e.right).0,
            changed: e.changed,
        })
        .collect();
    DiffSection {
        profile: bounded(&d.profile),
        options: d.options.describe(),
        this_capture: if d.left.capture_id == cap {
            "left"
        } else {
            "right"
        }
        .to_string(),
        left: side_view(&d.left),
        right: side_view(&d.right),
        summary: d.summary.clone(),
        changes_not_shown: changes_total.saturating_sub(to_u64(changes.len())),
        changes,
        changes_total,
        exits_not_shown: to_u64(changed_exits.len().saturating_sub(exits.len())),
        exits,
    }
}

fn baseline_section(b: &BaselineComparison, limits: &AnalysisLimits) -> BaselineSection {
    let max = limit_usize(limits.max_rendered_findings);
    let max_refs = limit_usize(limits.max_refs_per_finding);
    let deviations: Vec<DeviationRow> = b
        .deviations
        .iter()
        .take(max)
        .map(|d| DeviationRow {
            category: d.category,
            kind: d.kind,
            actor: bounded(&d.actor),
            op: d.op,
            target: bounded(&d.target),
            baseline: d.baseline.as_ref().map(|v| {
                v.iter()
                    .take(MAX_LIST_ITEMS)
                    .map(|x| BaselineVariant {
                        errno: x.errno.as_deref().map(bounded),
                        ..x.clone()
                    })
                    .collect()
            }),
            observed: d.observed.as_deref().map(|v| variant_rows(v, max_refs)),
            argv: d.argv.as_deref().map(|a| bounded_list(a).0),
            coverage_limited: d.coverage_limited,
            explanation: d.explanation.as_deref().map(bounded),
        })
        .collect();
    let new_exits: Vec<&ExitDeviation> = b
        .exits
        .iter()
        .filter(|e| !e.new_statuses.is_empty())
        .collect();
    let exits: Vec<ExitDeviation> = new_exits
        .iter()
        .take(MAX_LIST_ITEMS)
        .map(|e| ExitDeviation {
            role: bounded(&e.role),
            baseline: bounded_list(&e.baseline).0,
            observed: bounded_list(&e.observed).0,
            new_statuses: bounded_list(&e.new_statuses).0,
        })
        .collect();
    let total = to_u64(b.deviations.len());
    BaselineSection {
        name: bounded(&b.baseline.name),
        content_sha256: bounded(&b.baseline.content_sha256),
        source_count: b.baseline.source_count,
        baseline_coverage_limited: b.baseline.coverage_limited,
        profile: bounded(&b.profile),
        options: b.options.describe(),
        deviations_total: total,
        coverage_limited: b.summary.coverage_limited,
        by_category: b
            .summary
            .by_category
            .iter()
            .take(MAX_LIST_ITEMS)
            .map(|(k, v)| (bounded(k), *v))
            .collect(),
        deviations_not_shown: total.saturating_sub(to_u64(deviations.len())),
        deviations,
        exits_not_shown: to_u64(new_exits.len().saturating_sub(exits.len())),
        exits,
        trust: TRUST_STATEMENT.to_string(),
    }
}

fn fingerprint_section(f: &Fingerprint) -> FingerprintSection {
    FingerprintSection {
        algorithm: bounded(&f.algorithm),
        profile: bounded(&f.profile),
        options: f.options.describe(),
        fingerprint: bounded(&f.fingerprint),
        behavior_count: f.behavior_count,
        partial: f.partial,
        notes: f.notes.iter().map(|n| bounded(&n.code)).collect(),
    }
}

fn limitation(code: &str, statement: String) -> Limitation {
    Limitation {
        code: code.to_string(),
        statement,
    }
}

fn joined(items: &[String]) -> String {
    let shown: Vec<&str> = items
        .iter()
        .take(MAX_LIST_ITEMS)
        .map(String::as_str)
        .collect();
    let mut s = shown.join(", ");
    if items.len() > shown.len() {
        s.push_str(&format!(
            " and {} more",
            items.len().saturating_sub(shown.len())
        ));
    }
    bounded(&s)
}

fn limitations(r: &Report, doc: &EvidenceDocument) -> Vec<Limitation> {
    let mut out = Vec::new();
    let a = &r.coverage.accounting;
    out.push(limitation(
        "trace_scope",
        "A system call trace records what the kernel interface returned to the traced \
         processes. It does not record intent or causality, so root-cause statements are at \
         most correlated, never verified."
            .to_string(),
    ));
    out.push(limitation(
        "event_order",
        "Source order resolves display ties only; it is not a causal order across tasks."
            .to_string(),
    ));
    out.push(limitation(
        "provenance_not_established",
        format!("Trusted origin or custody of the evidence is not established: {PROVENANCE_NOTE}"),
    ));
    if r.verification.status == VerificationStatus::Unverified {
        out.push(limitation(
            "unverified_evidence",
            "The evidence has no manifest; its integrity was not checked.".to_string(),
        ));
    }
    match r.coverage.capture {
        CaptureCompleteness::Complete => {}
        CaptureCompleteness::Partial => out.push(limitation(
            "capture_partial",
            format!(
                "Capture coverage is partial (reasons: {}). Behavior absent from this capture \
                 may have occurred outside it, and statements about absence are \
                 coverage-limited.",
                if r.coverage.reasons.is_empty() {
                    "none recorded".to_string()
                } else {
                    joined(&r.coverage.reasons)
                }
            ),
        )),
        CaptureCompleteness::Unknown => out.push(limitation(
            "capture_unknown",
            "Capture coverage cannot be judged from the input; statements about absence are \
             coverage-limited."
                .to_string(),
        )),
    }
    if r.coverage.parse == ParseCompleteness::Partial {
        out.push(limitation(
            "parse_partial",
            format!(
                "Parser coverage is partial: {} malformed line(s), {} dropped line(s), {} \
                 partial event(s), {} dropped event(s). Behavior in unparsed input is not \
                 represented.",
                a.lines_malformed, a.lines_dropped, a.events_partial, a.events_dropped
            ),
        ));
    }
    if a.truncated {
        out.push(limitation(
            "input_truncated",
            format!(
                "Processing stopped before the end of the input (stop reason: {}).",
                name(&a.stop_reason)
            ),
        ));
    }
    if !r.coverage.line_identity_holds {
        out.push(limitation(
            "line_accounting_inconsistent",
            "The line accounting identity does not hold for this document.".to_string(),
        ));
    }
    if a.warnings_total > a.warnings_retained {
        out.push(limitation(
            "warnings_not_retained",
            format!(
                "{} parser warning(s) were raised; {} were retained in the evidence.",
                a.warnings_total, a.warnings_retained
            ),
        ));
    }
    let limited: Vec<String> = r
        .findings
        .items
        .iter()
        .filter(|f| f.coverage_limited)
        .map(|f| f.id.clone())
        .collect();
    if !limited.is_empty() {
        out.push(limitation(
            "coverage_limited_findings",
            format!(
                "{} finding(s) are coverage-limited (incomplete evidence weakens them): {}.",
                limited.len(),
                joined(&limited)
            ),
        ));
    }
    if r.coverage.runtime_truncated || !r.coverage.runtime_notes.is_empty() {
        out.push(limitation(
            "runtime_notes",
            format!(
                "Runtime reconstruction {} (notes: {}); some paths, descriptors or roles may \
                 be unknown.",
                if r.coverage.runtime_truncated {
                    "hit an analysis limit"
                } else {
                    "reported irregularities"
                },
                if r.coverage.runtime_notes.is_empty() {
                    "none".to_string()
                } else {
                    joined(&r.coverage.runtime_notes)
                }
            ),
        ));
    }
    let shown = to_u64(r.findings.items.len());
    let render_cut = r
        .findings
        .total
        .saturating_sub(r.findings.suppressed_by_analysis)
        .saturating_sub(shown);
    if render_cut > 0 {
        out.push(limitation(
            "findings_not_shown",
            format!(
                "{render_cut} finding(s) are not shown because of the rendering limit \
                 (max_rendered_findings = {}).",
                r.findings.max_rendered_findings
            ),
        ));
    }
    if r.findings.suppressed_by_analysis > 0 {
        out.push(limitation(
            "findings_suppressed",
            format!(
                "The analysis did not render {} finding(s) (reason: {}).",
                r.findings.suppressed_by_analysis,
                r.findings
                    .suppressed_reason
                    .as_deref()
                    .unwrap_or("not recorded")
            ),
        ));
    }
    let refs_cut: u64 = r
        .findings
        .items
        .iter()
        .map(|f| f.supporting_not_shown)
        .fold(0u64, u64::saturating_add);
    if refs_cut > 0 {
        out.push(limitation(
            "references_not_shown",
            format!(
                "{refs_cut} supporting event reference(s) are not listed because of the \
                 per-finding limit (max_refs_per_finding = {}).",
                r.findings.max_refs_per_finding
            ),
        ));
    }
    if r.findings.items.iter().any(|f| f.truncated) {
        out.push(limitation(
            "text_truncated",
            format!(
                "Some finding text lists or fields were cut to {MAX_LIST_ITEMS} items or {} \
                 characters.",
                MAX_FIELD_CHARS
            ),
        ));
    }
    let red = &doc.capture.redaction;
    out.push(limitation(
        "redaction_pattern_based",
        format!(
            "Redaction ({}) is pattern-based: payloads {}, environment values {}, home \
             directory names {}; {} value(s) were replaced. A secret in an unrecognized \
             position or shape may remain in the evidence and in this report.",
            bounded(&red.profile),
            if red.payloads {
                "replaced by their length"
            } else {
                "kept"
            },
            if red.env_values { "dropped" } else { "kept" },
            if red.home_paths { "replaced" } else { "kept" },
            red.redacted_values
        ),
    ));
    if let Some(g) = &r.graph
        && g.truncated
    {
        out.push(limitation(
            "graph_truncated",
            format!(
                "The graph is truncated (notes: {}).",
                if g.notes.is_empty() {
                    "none".to_string()
                } else {
                    joined(&g.notes)
                }
            ),
        ));
    }
    if let Some(d) = &r.diff
        && (d.left.partial || d.right.partial || d.summary.coverage_limited > 0)
    {
        out.push(limitation(
            "diff_coverage_limited",
            format!(
                "{} diff change(s) are coverage-limited; a partial side cannot show that a \
                 behavior was absent.",
                d.summary.coverage_limited
            ),
        ));
    }
    if let Some(b) = &r.baseline
        && (b.coverage_limited > 0 || b.baseline_coverage_limited)
    {
        out.push(limitation(
            "baseline_coverage_limited",
            format!(
                "{} baseline deviation(s) are coverage-limited{}.",
                b.coverage_limited,
                if b.baseline_coverage_limited {
                    ", and the baseline itself has coverage limitations"
                } else {
                    ""
                }
            ),
        ));
    }
    out
}

fn recommended_checks(r: &Report) -> RecommendedChecks {
    // General checks are always kept; finding-specific next steps fill the remaining room in
    // rank order.
    let mut lead: Vec<&str> = Vec::new();
    if r.verification.status == VerificationStatus::Unverified {
        lead.push(
            "Write the evidence together with its manifest (import or capture it again) and run \
             runfoil verify before relying on these results.",
        );
    }
    let mut tail: Vec<&str> = Vec::new();
    if r.coverage.capture != CaptureCompleteness::Complete {
        tail.push(
            "Capture the full lifetime of the workload (start tracing before launch and let it \
             exit) before drawing conclusions from absent behavior.",
        );
    }
    if r.coverage.parse == ParseCompleteness::Partial {
        tail.push(
            "Review the parser warnings and accounting with runfoil inspect; re-run strace with \
             the documented options (-f -ttt -T -y) if lines were malformed or dropped.",
        );
    }
    if r.findings.total == 0 {
        tail.push(
            "No rule matched. Compare this run with a known-good run (runfoil diff or runfoil \
             baseline compare) to look for changed behavior.",
        );
    }
    if r.baseline.as_ref().is_some_and(|b| b.deviations_total > 0) {
        tail.push(
            "Review each baseline deviation. A deviation is a difference from the chosen \
             baseline, not by itself evidence of a fault or of compromise.",
        );
    }
    tail.push(
        "Confirm each statement against its cited events with runfoil inspect --event <event \
         ID>, which prints the event and its source line and byte span.",
    );
    let budget = MAX_RECOMMENDED_CHECKS.saturating_sub(lead.len().saturating_add(tail.len()));

    let mut seen: BTreeSet<&str> = lead.iter().chain(tail.iter()).copied().collect();
    let mut steps: Vec<String> = Vec::new();
    let mut steps_total: u64 = 0;
    let cap = MAX_RECOMMENDED_CHECKS.saturating_mul(4);
    for f in &r.findings.items {
        for s in &f.next_steps {
            if seen.contains(s.as_str()) {
                continue;
            }
            if seen.len() >= cap {
                // The de-duplication set is bounded; past it, steps are counted, not compared.
                steps_total = steps_total.saturating_add(1);
                continue;
            }
            seen.insert(s.as_str());
            steps_total = steps_total.saturating_add(1);
            if steps.len() < budget {
                steps.push(bounded(s));
            }
        }
    }
    let items: Vec<String> = lead
        .iter()
        .map(|s| (*s).to_string())
        .chain(steps.iter().cloned())
        .chain(tail.iter().map(|s| (*s).to_string()))
        .collect();
    let not_shown = steps_total.saturating_sub(to_u64(steps.len()));
    RecommendedChecks { items, not_shown }
}

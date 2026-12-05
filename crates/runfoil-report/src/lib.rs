//! Runfoil report: presentation of verified evidence and its derived analysis, and the
//! native JSONL export.
//!
//! Every output is built from one validated [`ReportContext`]:
//!
//! * [`render_text`] — readable terminal view. No ANSI colors or other escape sequences;
//!   every untrusted string passes [`runfoil_core::text::sanitize_terminal`].
//! * [`render_markdown`] — investigation report (scope, environment, verification, parser
//!   coverage, processes, ranked findings, alternatives, baseline, limitations, recommended
//!   checks). Untrusted text passes [`runfoil_core::text::escape_markdown`]; it is never
//!   placed inside code fences, code spans or link syntax.
//! * [`render_html`] — optional static HTML: escaped text and attributes
//!   ([`runfoil_core::text::escape_html`]), inline CSS only, no script element, no external
//!   URL or asset, a restrictive Content-Security-Policy; works offline.
//! * [`report_json`] — the same content as machine-readable JSON (`runfoil-report/1`,
//!   schema `schemas/report.v1.schema.json`).
//! * [`export_jsonl`] — native JSONL export (`runfoil-export/1`, schema
//!   `schemas/export.v1.schema.json`): one self-contained JSON object per line, record types
//!   `header`, `process`, `event`, `finding`, `accounting`, `trailer`.
//! * [`inspect()`], [`render_inspect_text`], [`inspect_json`] — the `runfoil inspect` views:
//!   capture summary, accounting and processes, or one event by ID (`--event eN`).
//!
//! # Trust boundary
//!
//! Strings taken from evidence, diagnoses, diffs and baselines (paths, argv, names, finding
//! statements, ...) are untrusted. Renderers escape them at output time; the report model
//! ([`Report`]) keeps them as data. JSON outputs are additionally *hardened*: any control,
//! bidirectional or invisible formatting character that `serde_json` would emit raw inside a
//! string literal is written as a `\uXXXX` escape, so a JSON line is safe to print on a
//! terminal and still decodes to the same value.
//!
//! # Bounds
//!
//! At most [`AnalysisLimits::max_rendered_findings`](runfoil_core::limits::AnalysisLimits)
//! findings and [`max_refs_per_finding`](runfoil_core::limits::AnalysisLimits) evidence
//! references per finding are rendered or exported; the rest is counted and reported as
//! "N more not shown". Process tables, text lists and long strings have fixed bounds
//! ([`MAX_PROCESS_ROWS`], [`MAX_LIST_ITEMS`], [`MAX_FIELD_CHARS`]). Output is deterministic
//! for identical input: no clocks, no hash-map iteration order.
//!
//! Output formats and their stability guarantees are documented in `docs/OUTPUTS.md`.
#![forbid(unsafe_code)]

mod common;
mod context;
mod error;
mod export;
mod home;
mod html;
mod inspect;
mod markdown;
mod model;
mod terminal;
mod util;

pub use context::{EvidenceInput, GraphSummary, ReportContext, ReportInput};
pub use error::ReportError;
pub use export::{ExportCounts, export_jsonl, write_export_jsonl};
pub use html::render_html;
pub use inspect::{
    EventView, INSPECT_FORMAT, INSPECT_FORMAT_VERSION, Inspection, ProcessList, event_view,
    find_event, inspect, inspect_json, render_event_text, render_inspect_text,
};
pub use markdown::render_markdown;
pub use model::{
    BaselineSection, ChangeRow, ChangeType, CoverageSection, DeviationRow, DiffSection,
    Environment, EvidenceRef, FindingSection, FingerprintSection, Limitation, LiveSummary,
    ProcessRow, ProcessSection, RecommendedChecks, Report, ReportFinding, ReportSymptom, Scope,
    SideView, ToolInfo, VariantRow, VerificationSection, build_report, report_json,
};
pub use terminal::render_text;
pub use util::{args_summary, epoch_micros_to_rfc3339};

/// Report format name (`runfoil-report`).
pub const REPORT_FORMAT: &str = "runfoil-report";
/// Report format version.
pub const REPORT_FORMAT_VERSION: u32 = 1;

/// Maximum process rows rendered in report and inspect tables; the rest is counted.
pub const MAX_PROCESS_ROWS: usize = 500;
/// Maximum items kept per text list (assumptions, alternatives, next steps, argv, ...).
pub const MAX_LIST_ITEMS: usize = 64;
/// Maximum characters kept per text field; longer text is cut and ends with `…`.
pub const MAX_FIELD_CHARS: usize = 8192;
/// Maximum verification errors listed in a report; the rest is counted.
pub const MAX_VERIFY_ERRORS_SHOWN: usize = 20;
/// Maximum recommended checks listed; the rest is counted.
pub const MAX_RECOMMENDED_CHECKS: usize = 50;
/// Maximum characters of an event's argument summary.
pub const MAX_ARGS_SUMMARY_CHARS: usize = 2048;
/// Maximum nesting depth rendered in an argument summary (deeper values become `…`).
pub const MAX_ARGS_SUMMARY_DEPTH: usize = 16;

//! `runfoil report`.

use std::path::{Path, PathBuf};

use runfoil_analysis::{diagnose, graph};
use runfoil_compare::{
    Baseline, MAX_BASELINE_BYTES, NormalizationOptions, compare, fingerprint, parse_baseline,
};
use runfoil_core::io::read_bounded;
use runfoil_core::limits::AnalysisLimits;
use runfoil_report::{
    EvidenceInput, GraphSummary, ReportContext, ReportInput, render_html, render_markdown,
    render_text, report_json,
};

use crate::cli::{ReportArgs, ReportFormat};
use crate::error::{CliError, CompareContext, EXIT_OK};
use crate::load::{analyze, input_files};
use crate::output::Destination;

/// Renders the investigation report of verified evidence, optionally with a baseline
/// comparison.
pub fn run(args: &ReportArgs) -> Result<u8, CliError> {
    let a = &args.input;
    let dest = Destination::new(args.out.output.as_deref(), args.out.force);
    let mut inputs = input_files(&a.evidence, a.manifest.as_deref()).to_vec();
    inputs.extend(args.baseline.clone());
    dest.precheck(&inputs.iter().map(PathBuf::as_path).collect::<Vec<_>>())?;
    let baseline = args.baseline.as_deref().map(read_baseline).transpose()?;
    let limits = AnalysisLimits::default();
    let an = analyze(
        &a.evidence,
        a.manifest.as_deref(),
        a.allow_unverified,
        &limits,
    )?;
    let doc = &an.loaded.doc;
    let diagnosis = diagnose(doc, &an.runtime, &limits);
    let g = graph::build(doc, &an.runtime, &limits);
    let comparison = baseline
        .as_ref()
        .map(|b| compare(b, doc, &an.runtime, &b.options, &limits))
        .transpose()
        .map_err(|e| CliError::from_compare(&e, CompareContext::Compare))?;
    let options = baseline
        .as_ref()
        .map(|b| b.options)
        .unwrap_or_else(NormalizationOptions::default);
    let fp = fingerprint(doc, &an.runtime, &options, &limits);
    let mut input = ReportInput::new(
        EvidenceInput::from_loaded(&an.loaded),
        &an.runtime,
        &diagnosis,
    );
    input.graph = Some(GraphSummary::from_graph(&g));
    input.baseline = comparison.as_ref();
    input.fingerprint = Some(&fp);
    input.limits = limits;
    let ctx = ReportContext::new(input).map_err(|e| CliError::from_report(&e))?;
    let text = match args.format {
        ReportFormat::Markdown => render_markdown(&ctx),
        ReportFormat::Text => render_text(&ctx),
        ReportFormat::Html => render_html(&ctx),
        ReportFormat::Json => report_json(&ctx),
    };
    dest.emit(text.as_bytes())?;
    Ok(EXIT_OK)
}

/// Reads and parses a baseline file (at most [`MAX_BASELINE_BYTES`]).
///
/// # Errors
///
/// `unreadable_input`/`too_large` (exit 2) or the baseline's parse error class (exit 3).
pub fn read_baseline(path: &Path) -> Result<Baseline, CliError> {
    let max = u64::try_from(MAX_BASELINE_BYTES).unwrap_or(u64::MAX);
    let bytes = read_bounded(path, max).map_err(|e| CliError::from_read(&e))?;
    parse_baseline(&bytes).map_err(|e| CliError::from_compare(&e, CompareContext::ParseDocument))
}

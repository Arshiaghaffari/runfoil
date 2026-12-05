//! `runfoil baseline create|inspect|compare`.

use std::path::Path;

use runfoil_compare::{
    BaselineInput, MAX_BASELINE_NAME_BYTES, MAX_BASELINE_SOURCES, ManifestStatus,
    compare as compare_with_baseline, create as create_baseline, inspect as inspect_baseline,
    render_comparison_text, render_inspection_text, write_baseline,
};
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::text::sanitize_terminal;
use runfoil_evidence::VerificationStatus;
use runfoil_runtime::reconstruct;

use crate::cli::{BaselineCompareArgs, BaselineCreateArgs, BaselineInspectArgs, TextJson};
use crate::clock;
use crate::commands::MAX_TEXT_ITEMS;
use crate::commands::report::read_baseline;
use crate::error::{CliError, CompareContext, EXIT_DIFFERENCES, EXIT_OK};
use crate::load::{analyze, input_files, load_evidence, unverified_banner};
use crate::output::{
    harden_json_bytes, info, overwrite, precheck_output, show_path, warn, write_stdout,
};

/// Name used when `--name` is absent and the output file stem is not a valid name.
pub const DEFAULT_NAME: &str = "baseline";

/// Creates a baseline from explicitly chosen, verified evidence files.
pub fn create(args: &BaselineCreateArgs) -> Result<u8, CliError> {
    let inputs: Vec<_> = args
        .evidence
        .iter()
        .flat_map(|e| input_files(e, None))
        .collect();
    precheck_output(
        &args.output,
        args.force,
        &inputs.iter().map(|p| p.as_path()).collect::<Vec<_>>(),
    )?;
    if args.evidence.len() > MAX_BASELINE_SOURCES {
        return Err(CliError::operational(
            "limit_exceeded",
            format!(
                "{} evidence files given; a baseline accepts at most {MAX_BASELINE_SOURCES}",
                args.evidence.len()
            ),
        ));
    }
    let name = args
        .name
        .clone()
        .unwrap_or_else(|| default_name(&args.output));
    let created_at = clock::created_at()?;
    let limits = AnalysisLimits::default();
    let mut loaded = Vec::with_capacity(args.evidence.len());
    for path in &args.evidence {
        // Baselines accept only verified evidence: no --allow-unverified here.
        let l = load_evidence(path, None, false)?;
        let rt = reconstruct(&l.doc, &limits);
        loaded.push((l, rt));
    }
    let inputs: Vec<BaselineInput<'_>> = loaded
        .iter()
        .map(|(l, rt)| BaselineInput {
            doc: &l.doc,
            runtime: rt,
            evidence_sha256: &l.sha256,
            manifest: match l.status {
                VerificationStatus::Verified => ManifestStatus::Verified,
                VerificationStatus::Unverified => ManifestStatus::Unverified,
            },
        })
        .collect();
    let b = create_baseline(
        &inputs,
        &name,
        &args.norm.options(),
        Some(&created_at),
        &limits,
    )
    .map_err(|e| CliError::from_compare(&e, CompareContext::CreateBaseline))?;
    write_baseline(&args.output, &b, overwrite(args.force))
        .map_err(|e| CliError::from_write(&e))?;
    info(&format!(
        "wrote baseline {} ({}): {} sources, {} behavior entries, content sha256 {}",
        show_path(&args.output),
        sanitize_terminal(&b.name),
        b.sources.len(),
        b.behaviors.len(),
        b.content_sha256
    ));
    if !b.coverage_limitations.is_empty() {
        warn(&format!(
            "the baseline has {} coverage limitations (see runfoil baseline inspect)",
            b.coverage_limitations.len()
        ));
    }
    info("a baseline records what its sources showed; review it before relying on it");
    Ok(EXIT_OK)
}

/// The output file stem when it is a valid baseline name, else [`DEFAULT_NAME`].
pub fn default_name(output: &Path) -> String {
    output
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| {
            !s.is_empty() && s.len() <= MAX_BASELINE_NAME_BYTES && sanitize_terminal(s) == *s
        })
        .map(str::to_string)
        .unwrap_or_else(|| DEFAULT_NAME.to_string())
}

/// Checks a baseline's content digest and summarizes it.
pub fn inspect(args: &BaselineInspectArgs) -> Result<u8, CliError> {
    let b = read_baseline(&args.baseline)?;
    let i = inspect_baseline(&b)
        .map_err(|e| CliError::from_compare(&e, CompareContext::ParseDocument))?;
    let bytes = match args.format {
        TextJson::Json => harden_json_bytes(&i.to_json_bytes()),
        TextJson::Text => render_inspection_text(&i, MAX_TEXT_ITEMS).into_bytes(),
    };
    write_stdout(&bytes)?;
    Ok(EXIT_OK)
}

/// Compares verified evidence with a baseline. Exit 1 when deviations are found.
pub fn compare(args: &BaselineCompareArgs) -> Result<u8, CliError> {
    let b = read_baseline(&args.baseline)?;
    let a = &args.input;
    let limits = AnalysisLimits::default();
    let an = analyze(
        &a.evidence,
        a.manifest.as_deref(),
        a.allow_unverified,
        &limits,
    )?;
    let c = compare_with_baseline(&b, &an.loaded.doc, &an.runtime, &b.options, &limits)
        .map_err(|e| CliError::from_compare(&e, CompareContext::Compare))?;
    let bytes = match args.format {
        TextJson::Json => harden_json_bytes(&c.to_json_bytes()),
        TextJson::Text => {
            let mut o = String::new();
            if an.is_unverified() {
                o.push_str(&unverified_banner(&a.evidence));
            }
            o.push_str(&render_comparison_text(&c, MAX_TEXT_ITEMS));
            o.into_bytes()
        }
    };
    write_stdout(&bytes)?;
    Ok(if c.has_deviations() {
        EXIT_DIFFERENCES
    } else {
        EXIT_OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_names() {
        assert_eq!(default_name(Path::new("/x/good-run.json")), "good-run");
        assert_eq!(default_name(Path::new("weird\u{1b}.json")), DEFAULT_NAME);
        let long = format!("{}.json", "a".repeat(MAX_BASELINE_NAME_BYTES + 1));
        assert_eq!(default_name(Path::new(&long)), DEFAULT_NAME);
        let ok = format!("{}.json", "a".repeat(MAX_BASELINE_NAME_BYTES));
        assert_eq!(default_name(Path::new(&ok)).len(), MAX_BASELINE_NAME_BYTES);
    }
}

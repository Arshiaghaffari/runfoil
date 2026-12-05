//! `runfoil export`.

use std::io::{self, BufWriter, Write};

use runfoil_analysis::diagnose;
use runfoil_core::limits::AnalysisLimits;
use runfoil_report::{EvidenceInput, ReportContext, ReportInput, export_jsonl, write_export_jsonl};

use crate::cli::{ExportArgs, ExportFormat};
use crate::error::{CliError, EXIT_OK};
use crate::load::{analyze, input_files};
use crate::output::Destination;

/// Writes the native JSONL export of verified evidence.
pub fn run(args: &ExportArgs) -> Result<u8, CliError> {
    let ExportFormat::Jsonl = args.format;
    let a = &args.input;
    let dest = Destination::new(args.out.output.as_deref(), args.out.force);
    let [evidence, manifest] = input_files(&a.evidence, a.manifest.as_deref());
    dest.precheck(&[&evidence, &manifest])?;
    let limits = AnalysisLimits::default();
    let an = analyze(
        &a.evidence,
        a.manifest.as_deref(),
        a.allow_unverified,
        &limits,
    )?;
    let diagnosis = diagnose(&an.loaded.doc, &an.runtime, &limits);
    let mut input = ReportInput::new(
        EvidenceInput::from_loaded(&an.loaded),
        &an.runtime,
        &diagnosis,
    );
    input.limits = limits;
    let ctx = ReportContext::new(input).map_err(|e| CliError::from_report(&e))?;
    if dest.path.is_some() {
        dest.emit(export_jsonl(&ctx).as_bytes())?;
    } else {
        let stdout = io::stdout();
        let mut w = BufWriter::new(stdout.lock());
        let result = write_export_jsonl(&ctx, &mut w).and_then(|_| w.flush());
        match result {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {}
            Err(e) => {
                return Err(CliError::operational(
                    "stdout_failed",
                    format!("cannot write to standard output: {e}"),
                ));
            }
        }
    }
    Ok(EXIT_OK)
}

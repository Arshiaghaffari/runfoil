//! `runfoil graph`.

use runfoil_analysis::graph;
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::text::sanitize_terminal;

use crate::cli::{GraphArgs, GraphFormat};
use crate::error::{CliError, EXIT_OK};
use crate::load::{analyze, input_files, unverified_statement};
use crate::output::{Destination, json_bytes};

/// Writes the process/resource graph of verified evidence.
pub fn run(args: &GraphArgs) -> Result<u8, CliError> {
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
    let g = graph::build(&an.loaded.doc, &an.runtime, &limits);
    let bytes = match args.format {
        GraphFormat::Json => json_bytes(&g)?,
        GraphFormat::Dot => {
            let mut s = String::new();
            if an.is_unverified() {
                // A DOT line comment; the statement is sanitized, so it has no newline.
                let stmt = sanitize_terminal(&unverified_statement(&a.evidence)).replace('\n', " ");
                s.push_str("// ");
                s.push_str(&stmt);
                s.push('\n');
            }
            s.push_str(&g.to_dot());
            s.into_bytes()
        }
    };
    dest.emit(&bytes)?;
    Ok(EXIT_OK)
}

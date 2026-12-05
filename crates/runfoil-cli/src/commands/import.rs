//! `runfoil import strace`.
//!
//! Messages on standard error name the input by its base name after redaction and terminal
//! sanitizing (the name recorded in `capture.source.name`), never by the full path.

use std::fs::File;
use std::path::Path;

use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{Accounting, EvidenceDocument, SourceKind, StopReason};
use runfoil_core::redact::{RedactionPolicy, Redactor};
use runfoil_core::text::{sanitize_terminal, truncate_bytes};
use runfoil_evidence::{BundleInfo, manifest_path_for, write_bundle};
use runfoil_strace::{ImportOptions, import_reader};

use crate::cli::ImportStraceArgs;
use crate::clock;
use crate::error::{CliError, EXIT_OK};
use crate::output::{info, overwrite, precheck_bundle, show_path, warn, word};

/// Maximum bytes of an input name shown in a message.
const MAX_NAME_BYTES: usize = 255;

/// Imports a strace text file and writes the evidence bundle.
pub fn run(args: &ImportStraceArgs) -> Result<u8, CliError> {
    precheck_bundle(
        &args.output,
        &manifest_path_for(&args.output),
        args.force,
        &[&args.input],
    )?;
    let limits = parse_limits(args);
    let created_at = clock::created_at()?;
    let redaction = RedactionPolicy {
        home_paths: args.redact_home,
        ..RedactionPolicy::default()
    };
    let label = input_label(&args.input, redaction);
    let (file, len) = open_input(&args.input, &label)?;
    let opts = ImportOptions {
        limits,
        redaction,
        source_kind: SourceKind::StraceImport,
        source_name: args
            .input
            .file_name()
            .map(|n| n.to_string_lossy().into_owned()),
        created_at: Some(created_at),
        live: None,
    };
    let doc = import_reader(file, len, &opts)
        .map_err(|e| CliError::operational("unreadable_input", format!("{e} ({label})")))?;
    let bundle = write_bundle(&args.output, &doc, overwrite(args.force))
        .map_err(|e| CliError::from_bundle(&e))?;
    summarize(&doc, &bundle, &label);
    Ok(EXIT_OK)
}

/// Parser limits: defaults overridden by the command-line flags, with the argument bounds
/// (`max_elements`, `max_string_bytes`) at most the format's ceilings
/// ([`runfoil_core::limits::MAX_ARG_ELEMENTS`], [`runfoil_core::limits::MAX_ARG_STRING_BYTES`],
/// which are also the `runfoil_evidence` constants `verify` enforces) through
/// [`ParseLimits::clamped`], exactly as the importer records them.
pub fn parse_limits(args: &ImportStraceArgs) -> ParseLimits {
    let mut limits = ParseLimits::default();
    if let Some(n) = args.max_input_bytes {
        limits.max_input_bytes = n;
    }
    if let Some(n) = args.max_events {
        limits.max_events = n;
    }
    if let Some(n) = args.max_line_bytes {
        limits.max_line_bytes = n;
    }
    if let Some(n) = args.max_evidence_bytes {
        limits.max_evidence_bytes = n;
    }
    limits.clamped()
}

/// How an input file is named in messages: its base name, redacted with `policy` (the same
/// patterns that redact `capture.source.name`), sanitized for the terminal and bounded. A
/// path without a usable base name is shown as `input`.
pub fn input_label(path: &Path, policy: RedactionPolicy) -> String {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty());
    let Some(name) = name else {
        return "input".to_string();
    };
    let redacted = Redactor::new(policy).redact_text(&name).unwrap_or(name);
    truncate_bytes(&sanitize_terminal(&redacted), MAX_NAME_BYTES).to_string()
}

/// Opens the raw input. Directories are refused; regular files report their size, other
/// readable files (pipes, character devices) are read until end of input.
fn open_input(path: &Path, label: &str) -> Result<(File, Option<u64>), CliError> {
    let unreadable = |e: std::io::Error| {
        CliError::operational("unreadable_input", format!("cannot read {label}: {e}"))
    };
    let file = File::open(path).map_err(unreadable)?;
    let meta = file.metadata().map_err(unreadable)?;
    if meta.is_dir() {
        return Err(CliError::operational(
            "unreadable_input",
            format!("{label} is a directory"),
        ));
    }
    let len = meta.is_file().then_some(meta.len());
    Ok((file, len))
}

/// Warning for an import that stopped before the end of its input, naming the limit.
pub fn truncation_warning(a: &Accounting, limits: &ParseLimits) -> Option<String> {
    if !a.truncated {
        return None;
    }
    // `bytes_read` counts the line that reached the limit: it was consumed and hashed, but
    // not stored (EVIDENCE_MODEL.md, Accounting).
    let read = format!("input was read up to byte {}", a.bytes_read);
    let covered = format!(
        "{read} (the line that reached the limit is included in that count but was not stored)"
    );
    Some(match a.stop_reason {
        StopReason::LimitMaxEvidenceBytes => format!(
            "input processing stopped early (limit_max_evidence_bytes): storing more events \
             would have made the evidence larger than its {}-byte budget \
             (--max-evidence-bytes); {covered}, and the analysis commands can still read it",
            limits.max_evidence_bytes
        ),
        StopReason::LimitMaxEvents => format!(
            "input processing stopped early (limit_max_events): the {}-event limit \
             (--max-events) was reached; {covered}",
            limits.max_events
        ),
        StopReason::LimitMaxInputBytes => format!(
            "input processing stopped early (limit_max_input_bytes): the {}-byte input limit \
             was reached; {covered}",
            limits.max_input_bytes
        ),
        other => format!("input processing stopped early ({}); {read}", word(&other)),
    })
}

fn summarize(doc: &EvidenceDocument, bundle: &BundleInfo, label: &str) {
    let a = &doc.accounting;
    let c = &doc.capture.completeness;
    let name = doc.capture.source.name.as_deref().unwrap_or(label);
    info(&format!(
        "imported {}: {} events, {} processes from {} lines ({} bytes read)",
        name,
        a.events_total,
        doc.processes.len(),
        a.input_lines,
        a.bytes_read
    ));
    info(&format!(
        "coverage: capture {}, parse {}{}",
        word(&c.capture),
        word(&c.parse),
        if c.reasons.is_empty() {
            String::new()
        } else {
            format!(" (reasons: {})", c.reasons.join(", "))
        }
    ));
    if let Some(w) = truncation_warning(a, &doc.limits) {
        warn(&w);
    }
    if a.lines_malformed > 0 || a.lines_dropped > 0 {
        warn(&format!(
            "{} malformed and {} dropped lines (see runfoil inspect)",
            a.lines_malformed, a.lines_dropped
        ));
    }
    info(&format!(
        "wrote evidence {} and manifest {} (capture {}, sha256 {})",
        show_path(&bundle.evidence_path),
        show_path(&bundle.manifest_path),
        doc.capture.capture_id,
        bundle.sha256
    ));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_label_is_the_redacted_base_name() {
        let p = Path::new(
            "dir_token=RUNFOIL_DUMMY_SECRET_FIX_1/token=RUNFOIL_DUMMY_SECRET_FIX_2.strace",
        );
        let l = input_label(p, RedactionPolicy::default());
        assert!(!l.contains("RUNFOIL_DUMMY_SECRET_FIX"), "{l}");
        assert!(!l.contains("dir_"), "{l}");
        assert!(l.starts_with("token="), "{l}");
        assert_eq!(
            input_label(Path::new("/x/y/trace.txt"), RedactionPolicy::default()),
            "trace.txt"
        );
        assert_eq!(
            input_label(Path::new("/"), RedactionPolicy::default()),
            "input"
        );
        assert_eq!(
            input_label(Path::new(".."), RedactionPolicy::default()),
            "input"
        );
        let l = input_label(Path::new("a\u{1b}[31mb"), RedactionPolicy::default());
        assert!(!l.contains('\u{1b}'));
        let l = input_label(Path::new(&"é".repeat(400)), RedactionPolicy::default());
        assert!(l.len() <= MAX_NAME_BYTES);
    }

    /// The argument bounds (`max_elements`, `max_string_bytes`) are not command-line
    /// options: `import strace` and `capture` always use the defaults, which are within the
    /// format's hard ceilings, so the CLI cannot request evidence that `verify` rejects. A
    /// future `--max-elements`/`--max-string-bytes` must cap its value parser at
    /// `runfoil_core::limits::MAX_ARG_ELEMENTS`/`MAX_ARG_STRING_BYTES`.
    #[test]
    fn argument_bounds_stay_within_the_format_ceilings() {
        use clap::Parser;
        use runfoil_core::limits::{MAX_ARG_ELEMENTS, MAX_ARG_STRING_BYTES};

        use crate::cli::{Cli, Command, ImportCommand};
        for flag in ["--max-elements", "--max-string-bytes"] {
            let import = ["runfoil", "import", "strace", "i", "-o", "o", flag, "70000"];
            assert!(Cli::try_parse_from(import).is_err(), "{flag}");
            let capture = [
                "runfoil", "capture", "-o", "o", flag, "70000", "--", "/bin/x",
            ];
            assert!(Cli::try_parse_from(capture).is_err(), "{flag}");
        }
        let cli = Cli::try_parse_from([
            "runfoil",
            "import",
            "strace",
            "i",
            "-o",
            "o",
            "--max-input-bytes",
            "68719476736",
            "--max-events",
            "100000000",
            "--max-line-bytes",
            "16777216",
            "--max-evidence-bytes",
            "1072693248",
        ])
        .unwrap();
        let Command::Import(ImportCommand::Strace(args)) = cli.command else {
            panic!("not an import");
        };
        let limits = parse_limits(&args);
        assert!(limits.max_elements <= MAX_ARG_ELEMENTS);
        assert!(limits.max_string_bytes <= MAX_ARG_STRING_BYTES);
        assert_eq!(limits.clamped(), limits);
        // The CLI, the importer and the verifier share one set of ceilings.
        assert_eq!(
            MAX_ARG_ELEMENTS as usize,
            runfoil_evidence::MAX_ARG_ELEMENTS
        );
        assert_eq!(
            MAX_ARG_STRING_BYTES as usize,
            runfoil_evidence::MAX_ARG_STRING_BYTES
        );
    }

    #[test]
    fn truncation_warnings_name_the_limit() {
        let limits = ParseLimits::default();
        let mut a = Accounting::default();
        assert!(truncation_warning(&a, &limits).is_none());
        a.truncated = true;
        a.bytes_read = 4096;
        a.stop_reason = StopReason::LimitMaxEvidenceBytes;
        let w = truncation_warning(&a, &limits).unwrap();
        assert!(w.contains("limit_max_evidence_bytes"), "{w}");
        assert!(w.contains("805306368-byte budget"), "{w}");
        assert!(w.contains("--max-evidence-bytes"), "{w}");
        // The count includes the line that hit the limit, which was not stored: the warning
        // never claims the evidence covers those bytes.
        assert!(
            w.contains(
                "input was read up to byte 4096 (the line that reached the limit is included \
                 in that count but was not stored)"
            ),
            "{w}"
        );
        assert!(!w.contains("covers the first"), "{w}");
        a.stop_reason = StopReason::LimitMaxEvents;
        let w = truncation_warning(&a, &limits).unwrap();
        assert!(w.contains("--max-events"), "{w}");
        assert!(w.contains("was not stored"), "{w}");
        a.stop_reason = StopReason::ReadError;
        let w = truncation_warning(&a, &limits).unwrap();
        assert!(w.contains("read_error"), "{w}");
        assert!(w.ends_with("input was read up to byte 4096"), "{w}");
    }
}

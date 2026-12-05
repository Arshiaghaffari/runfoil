//! `runfoil capture`.
//!
//! Exit codes: 0 when the capture ran to completion, 4 when it was stopped early or the
//! tracer failed (partial evidence is written), 5 when no evidence could be produced
//! (tracer missing or unusable, ptrace denied, launch failed), 2 for operational errors.
//! The traced program's exit status is reported on standard error and recorded in
//! `capture.live.child_exit`; it never becomes Runfoil's exit code.
//!
//! The destination is checked before the tracer starts, also with `--force`: the path must
//! end in a UTF-8 file name, its directory must exist and accept new files, and neither the
//! evidence path nor the manifest path may be a directory. `SIGINT`, `SIGTERM`, `SIGHUP`,
//! `SIGQUIT` and the other signals of [`runfoil_capture::INTERRUPT_SIGNALS`] stop the capture
//! and keep the partial evidence; `SIGTSTP` suspends the capture. A signal that was ignored
//! when Runfoil started stays ignored (see `docs/CAPTURE.md`).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use runfoil_capture::{
    CaptureOptions, CaptureOutcome, ChildExit, ExitKind, InterruptHandler, SuspendHandler,
    capture_with_suspend,
};
use runfoil_core::text::sanitize_terminal;
use runfoil_evidence::{BundleInfo, manifest_path_for, write_bundle};

use crate::cli::CaptureArgs;
use crate::clock;
use crate::commands::import::truncation_warning;
use crate::error::{CliError, EXIT_CAPTURE_PARTIAL, EXIT_OK};
use crate::output::{info, overwrite, precheck_bundle, show_path, stderr_line, warn, word};

/// Runs one live capture and writes its evidence bundle.
pub fn run(args: &CaptureArgs) -> Result<u8, CliError> {
    precheck_bundle(
        &args.output,
        &manifest_path_for(&args.output),
        args.force,
        &[],
    )?;
    let Some((program, rest)) = args.command.split_first() else {
        return Err(CliError::operational(
            "usage",
            "a program to run is required after --",
        ));
    };
    let created_at = clock::created_at()?;
    let mut opts = CaptureOptions::new(program.clone(), rest.iter().cloned());
    opts.strace = args.strace.clone();
    opts.timeout = args.timeout.map(Duration::from_secs);
    if let Some(n) = args.max_trace_bytes {
        opts.max_trace_bytes = n;
    }
    // Import everything the capture keeps: the trace-size limit is the input limit.
    opts.limits.max_input_bytes = opts.max_trace_bytes;
    if let Some(n) = args.max_evidence_bytes {
        opts.limits.max_evidence_bytes = n;
    }
    opts.redaction.home_paths = args.redact_home;
    opts.created_at = Some(created_at);
    opts.forward_stderr = true;

    let interrupt = Arc::new(AtomicBool::new(false));
    // Keep the handler registered until the evidence is committed: a signal only sets the
    // flag and never interrupts a write.
    let _handler = match InterruptHandler::install(&interrupt) {
        Ok(h) => Some(h),
        Err(e) => {
            warn(&format!(
                "cannot register interrupt handling for SIGINT, SIGTERM, SIGHUP, SIGQUIT and \
                 the other terminating signals ({e}); such a signal will end Runfoil without \
                 writing partial evidence"
            ));
            None
        }
    };
    let suspend = Arc::new(AtomicBool::new(false));
    let _suspend_handler = match SuspendHandler::install(&suspend) {
        Ok(h) => Some(h),
        Err(e) => {
            warn(&format!(
                "cannot register SIGTSTP handling ({e}); Ctrl-Z will stop only Runfoil while \
                 the capture keeps running"
            ));
            None
        }
    };
    let outcome = capture_with_suspend(&opts, Arc::clone(&interrupt), Arc::clone(&suspend))
        .map_err(|e| CliError::from_capture(&e))?;
    let bundle = write_bundle(&args.output, &outcome.document, overwrite(args.force))
        .map_err(|e| CliError::from_bundle(&e))?;
    summarize(&outcome, &bundle);
    let code = match outcome.exit_code() {
        0 => EXIT_OK,
        _ => EXIT_CAPTURE_PARTIAL,
    };
    if code != EXIT_OK {
        warn(&format!(
            "capture ended early ({}); partial evidence was written",
            word(&outcome.completion)
        ));
    }
    Ok(code)
}

/// One-line description of the traced program's exit.
pub fn child_exit_text(child: Option<&ChildExit>) -> String {
    match child {
        None => "the trace has no root process".to_string(),
        Some(c) => {
            let at = c
                .event
                .as_deref()
                .map(|e| format!(" (event {})", sanitize_terminal(e)))
                .unwrap_or_default();
            match c.kind {
                ExitKind::Exited => format!(
                    "traced program exited with code {}{at}",
                    c.code
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "?".to_string())
                ),
                ExitKind::Killed => format!(
                    "traced program was killed by {}{at}",
                    sanitize_terminal(c.signal.as_deref().unwrap_or("an unknown signal"))
                ),
                ExitKind::Unknown => {
                    "traced program exit status unknown (no exit record in the trace)".to_string()
                }
            }
        }
    }
}

fn summarize(o: &CaptureOutcome, bundle: &BundleInfo) {
    let doc = &o.document;
    let c = &doc.capture.completeness;
    info(&format!(
        "capture finished: completion {}; {}",
        word(&o.completion),
        child_exit_text(o.child_exit.as_ref())
    ));
    if let Some(w) = truncation_warning(&doc.accounting, &doc.limits) {
        warn(&w);
    }
    info(&format!(
        "wrote evidence {} and manifest {} ({} events, {} processes; capture {}, parse {})",
        show_path(&bundle.evidence_path),
        show_path(&bundle.manifest_path),
        doc.accounting.events_total,
        doc.processes.len(),
        word(&c.capture),
        word(&c.parse)
    ));
    if o.tracer_diagnostics_total > 0 {
        info(&format!(
            "tracer messages: {} ({} kept)",
            o.tracer_diagnostics_total,
            o.tracer_diagnostics.len()
        ));
        for d in &o.tracer_diagnostics {
            stderr_line(&format!("tracer: {d}"));
        }
    }
    for n in &o.notes {
        stderr_line(&format!("note: {n}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_exit_texts() {
        assert!(child_exit_text(None).contains("no root process"));
        let c = ChildExit {
            kind: ExitKind::Exited,
            code: Some(7),
            signal: None,
            event: Some("e4".into()),
        };
        assert_eq!(
            child_exit_text(Some(&c)),
            "traced program exited with code 7 (event e4)"
        );
        let k = ChildExit {
            kind: ExitKind::Killed,
            code: None,
            signal: Some("SIG\u{1b}X".into()),
            event: None,
        };
        assert!(child_exit_text(Some(&k)).contains("SIG\\u{1b}X"));
        let u = ChildExit {
            kind: ExitKind::Unknown,
            code: None,
            signal: None,
            event: None,
        };
        assert!(child_exit_text(Some(&u)).contains("unknown"));
    }
}

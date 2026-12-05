//! `runfoil verify`.

use std::fmt::Write as _;

use runfoil_core::text::sanitize_terminal;
use runfoil_evidence::{DEFAULT_MAX_EVIDENCE_BYTES, VerifyReport, verify_paths};

use crate::cli::{TextJson, VerifyArgs};
use crate::error::{CliError, EXIT_OK, EXIT_OPERATIONAL, error_lines, exit_code_u8};
use crate::output::{harden_json_bytes, info, show_path, stderr_line, word, write_stdout};

/// Verifies evidence against its manifest. Exit 0 on pass, 3 on failure, 2 when an input
/// could not be read, including a manifest path that is not a regular file (then nothing is
/// written to standard output; [`CliError::unreadable_report`]).
pub fn run(args: &VerifyArgs) -> Result<u8, CliError> {
    let report = verify_paths(
        &args.evidence,
        args.manifest.as_deref(),
        DEFAULT_MAX_EVIDENCE_BYTES,
    );
    let code = exit_code_u8(report.exit_code());
    if code == EXIT_OPERATIONAL {
        return Err(CliError::unreadable_report(
            &report,
            &args.evidence,
            args.manifest.as_deref(),
        ));
    }
    let bytes = match args.format {
        TextJson::Json => harden_json_bytes(&report.to_json_bytes()),
        TextJson::Text => render_text(&report).into_bytes(),
    };
    write_stdout(&bytes)?;
    if code == EXIT_OK {
        info(&format!(
            "verification passed: {} (integrity pass, structure pass, completeness {}, \
             provenance not established)",
            show_path(&args.evidence),
            word(&report.completeness.status)
        ));
    } else {
        for line in error_lines(&report, 0)
            .iter()
            .take(crate::error::MAX_DETAIL_LINES)
        {
            stderr_line(line);
        }
        if report.errors.len() > crate::error::MAX_DETAIL_LINES {
            stderr_line(&format!(
                "... {} more errors in the verification report",
                report
                    .errors
                    .len()
                    .saturating_sub(crate::error::MAX_DETAIL_LINES)
            ));
        }
        stderr_line(&format!(
            "verification failed: {}",
            show_path(&args.evidence)
        ));
    }
    Ok(code)
}

fn opt(s: Option<&str>) -> String {
    s.map(sanitize_terminal).unwrap_or_else(|| "-".to_string())
}

fn opt_num(n: Option<u64>) -> String {
    n.map(|v| v.to_string()).unwrap_or_else(|| "-".to_string())
}

/// Human-readable rendering of a `runfoil-verify/1` report. Every untrusted string is
/// sanitized for the terminal.
pub fn render_text(r: &VerifyReport) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "verify       {} ({}/{})",
        word(&r.status).to_uppercase(),
        sanitize_terminal(&r.format),
        r.format_version
    );
    let _ = writeln!(
        o,
        "evidence     {} sha256 {} ({} bytes, format_version {})",
        opt(r.evidence.file.as_deref()),
        opt(r.evidence.sha256.as_deref()),
        opt_num(r.evidence.bytes),
        opt_num(r.evidence.format_version)
    );
    let _ = writeln!(
        o,
        "manifest     {} ({})",
        opt(r.manifest.file.as_deref()),
        if r.manifest.present {
            "present"
        } else {
            "absent"
        }
    );
    let _ = writeln!(o, "capture      {}", opt(r.capture_id.as_deref()));
    let _ = writeln!(
        o,
        "integrity    {} (expected sha256 {}, {} bytes; file name matches {})",
        word(&r.integrity.status),
        opt(r.integrity.expected_sha256.as_deref()),
        opt_num(r.integrity.expected_bytes),
        r.integrity
            .file_name_matches
            .map(|b| if b { "yes" } else { "no" })
            .unwrap_or("-")
    );
    let _ = writeln!(
        o,
        "structure    {} ({} events, {} processes)",
        word(&r.structure.status),
        opt_num(r.structure.events),
        opt_num(r.structure.processes)
    );
    let _ = writeln!(
        o,
        "completeness {} (capture {}, parse {}{})",
        word(&r.completeness.status),
        r.completeness
            .capture
            .as_ref()
            .map(word)
            .unwrap_or_else(|| "-".to_string()),
        r.completeness
            .parse
            .as_ref()
            .map(word)
            .unwrap_or_else(|| "-".to_string()),
        if r.completeness.reasons.is_empty() {
            String::new()
        } else {
            format!(
                "; reasons: {}",
                sanitize_terminal(&r.completeness.reasons.join(", "))
            )
        }
    );
    let _ = writeln!(
        o,
        "provenance   {} ({})",
        word(&r.provenance.status),
        sanitize_terminal(&r.provenance.basis)
    );
    let _ = writeln!(o, "             {}", sanitize_terminal(&r.provenance.note));
    if r.errors_total > 0 {
        let _ = writeln!(o, "errors       {}", r.errors_total);
        for line in error_lines(r, 0) {
            let _ = writeln!(o, "  {}", sanitize_terminal(&line));
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_evidence::verify_bytes;

    #[test]
    fn text_rendering_of_a_failure_lists_classes() {
        let r = verify_bytes(b"{}", "e.json", None, None);
        let t = render_text(&r);
        assert!(t.starts_with("verify       FAIL"));
        assert!(t.contains("error["));
        assert!(!t.contains('\u{1b}'));
    }
}

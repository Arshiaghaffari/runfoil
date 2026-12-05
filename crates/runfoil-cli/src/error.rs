//! Typed CLI errors: a stable snake_case class, a fixed-template message and the process
//! exit code from the contract table (`docs/CLI_REFERENCE.md#exit-codes`).
//!
//! Library errors are mapped here and nowhere else, so every command reports the same class
//! and exit code for the same failure.

use std::fmt;
use std::path::Path;

use runfoil_capture::CaptureError;
use runfoil_compare::CompareError;
use runfoil_core::io::{ReadError, WriteError};
use runfoil_core::text::sanitize_terminal;
use runfoil_evidence::{BundleError, LoadError, VerifyReport, manifest_path_for};
use runfoil_report::ReportError;

/// Success; no differences; verification passed.
pub const EXIT_OK: u8 = 0;
/// Differences or baseline deviations found.
pub const EXIT_DIFFERENCES: u8 = 1;
/// Usage or operational error (bad arguments, unreadable input, refused overwrite).
pub const EXIT_OPERATIONAL: u8 = 2;
/// Verification failed, or analysis refused unverified or invalid evidence.
pub const EXIT_VERIFICATION: u8 = 3;
/// Capture stopped early or the tracer failed; partial evidence written.
pub const EXIT_CAPTURE_PARTIAL: u8 = 4;
/// Tracer unavailable, ptrace denied, or launch failed; no evidence written.
pub const EXIT_TRACER_UNAVAILABLE: u8 = 5;

/// Maximum detail lines attached to one error (the rest is counted).
pub const MAX_DETAIL_LINES: usize = 20;

/// A CLI failure. `message` and `details` are printed after terminal sanitizing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    /// Stable snake_case class, printed as `error[class]`.
    pub class: &'static str,
    /// One-line description.
    pub message: String,
    /// Process exit code.
    pub code: u8,
    /// Additional lines (bounded by [`MAX_DETAIL_LINES`]).
    pub details: Vec<String>,
}

/// Where a compare-crate error arose; decides between "bad request" (exit 2) and "invalid
/// document" (exit 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompareContext {
    /// Reading a persisted baseline or fingerprint document.
    ParseDocument,
    /// Creating a baseline from explicitly chosen evidence.
    CreateBaseline,
    /// Comparing (diff, baseline compare, fingerprint compare).
    Compare,
}

/// Converts a library exit code (an `i32` from the contract table) to a process exit code.
pub fn exit_code_u8(code: i32) -> u8 {
    u8::try_from(code).unwrap_or(EXIT_OPERATIONAL)
}

impl CliError {
    /// New error.
    pub fn new(class: &'static str, code: u8, message: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
            code,
            details: Vec::new(),
        }
    }

    /// Usage or operational error (exit code 2).
    pub fn operational(class: &'static str, message: impl Into<String>) -> Self {
        Self::new(class, EXIT_OPERATIONAL, message)
    }

    /// Verification or invalid-document error (exit code 3).
    pub fn verification(class: &'static str, message: impl Into<String>) -> Self {
        Self::new(class, EXIT_VERIFICATION, message)
    }

    /// Adds detail lines, keeping at most [`MAX_DETAIL_LINES`].
    pub fn with_details<I, S>(mut self, details: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut extra = 0usize;
        for d in details {
            if self.details.len() < MAX_DETAIL_LINES {
                self.details.push(d.into());
            } else {
                extra = extra.saturating_add(1);
            }
        }
        if extra > 0 {
            self.details.push(format!("... {extra} more not shown"));
        }
        self
    }

    /// Error for a file that could not be read.
    pub fn from_read(e: &ReadError) -> Self {
        Self::operational("unreadable_input", e.to_string())
    }

    /// Error for an output that could not be written.
    pub fn from_write(e: &WriteError) -> Self {
        let class = match e {
            WriteError::AlreadyExists(_) => "output_exists",
            WriteError::IsDirectory(_) | WriteError::InvalidPath(_) => "invalid_output",
            WriteError::Io(..) => "write_failed",
        };
        Self::operational(class, e.to_string())
    }

    /// Error for an evidence bundle that could not be written: the bundle error's own class
    /// (`output_exists`, `invalid_output`, `write_failed`, `concurrent_writer`,
    /// `serialize_failed`, `evidence_too_large`) with exit code 2.
    pub fn from_bundle(e: &BundleError) -> Self {
        match e {
            BundleError::Write(w) => Self::from_write(w),
            _ => Self::new(e.class(), exit_code_u8(e.exit_code()), e.to_string()),
        }
    }

    /// Error for a verification that could not be carried out because an input could not be
    /// read ([`VerifyReport::exit_code`] is 2): the evidence cannot be read, or its manifest
    /// exists but cannot be read (it is a FIFO, socket, device or directory, or it cannot be
    /// opened). Class `unreadable_input`, exit code 2, with the first such error's message
    /// and the path of the file it concerns: the manifest (`manifest`, or the default
    /// `<evidence>.manifest.json`) when the manifest could not be read, else the evidence.
    /// `verify` and every command that loads evidence report an unreadable manifest this way.
    pub fn unreadable_report(
        report: &VerifyReport,
        evidence: &Path,
        manifest: Option<&Path>,
    ) -> Self {
        let first = report.errors.iter().find(|e| e.class.is_operational());
        let message = first
            .map(|e| e.message.clone())
            .unwrap_or_else(|| "an input could not be read".to_string());
        let about_manifest = first
            .and_then(|e| e.location.as_deref())
            .is_some_and(|l| l.starts_with("manifest"));
        let path = if about_manifest {
            manifest
                .map(Path::to_path_buf)
                .unwrap_or_else(|| manifest_path_for(evidence))
        } else {
            evidence.to_path_buf()
        };
        Self::operational(
            "unreadable_input",
            format!(
                "{message} ({})",
                sanitize_terminal(&path.display().to_string())
            ),
        )
    }

    /// Error for evidence (at `evidence`, with `manifest` or the default manifest) that
    /// could not be loaded for analysis. Every message names the input, so a command that
    /// reads several (`diff`, `baseline create`) says which one failed.
    ///
    /// * The evidence file cannot be read: `unreadable_input`, exit code 2.
    /// * Its manifest exists but cannot be read (not a regular file, or unreadable):
    ///   `unreadable_input`, exit code 2, as `verify` reports it ([`Self::unreadable_report`]).
    /// * No manifest: `missing_manifest`, exit code 3.
    /// * Verification failed: the first error's class, exit code 3.
    pub fn from_load(e: &LoadError, evidence: &Path, manifest: Option<&Path>) -> Self {
        let shown = sanitize_terminal(&evidence.display().to_string());
        match e {
            LoadError::Read(r) => Self::from_read(r),
            LoadError::Rejected(report) if exit_code_u8(report.exit_code()) == EXIT_OPERATIONAL => {
                Self::unreadable_report(report, evidence, manifest)
            }
            LoadError::MissingManifest(_) => Self::verification(
                "missing_manifest",
                format!(
                    "evidence {shown} has no manifest (not committed); refusing to analyze \
                     unverified evidence unless it is explicitly allowed (pass \
                     --allow-unverified to analyze it anyway; outputs are then labeled \
                     UNVERIFIED)"
                ),
            ),
            LoadError::Rejected(report) => {
                let class = report
                    .errors
                    .first()
                    .map(|err| err.class.as_str())
                    .unwrap_or("verification_failed");
                let first = report
                    .errors
                    .first()
                    .map(|err| format!(": {err}"))
                    .unwrap_or_default();
                Self::verification(
                    class,
                    format!("evidence {shown} failed verification; refusing to analyze it{first}"),
                )
                .with_details(error_lines(report, 1))
            }
        }
    }

    /// Error raised while building a report, an inspection or an export.
    pub fn from_report(e: &ReportError) -> Self {
        let code = exit_code_u8(e.exit_code());
        Self::new(e.class(), code, e.to_string())
    }

    /// Error of the compare crate, mapped by context.
    pub fn from_compare(e: &CompareError, ctx: CompareContext) -> Self {
        let class = e.class();
        let code = match e {
            CompareError::TooLarge { .. } => EXIT_OPERATIONAL,
            CompareError::OptionsMismatch { .. } => EXIT_OPERATIONAL,
            CompareError::UnverifiedInput { .. } | CompareError::InvalidInput { .. } => {
                EXIT_VERIFICATION
            }
            CompareError::NoInputs
            | CompareError::DuplicateSource { .. }
            | CompareError::InvalidName { .. }
            | CompareError::InvalidCreatedAt => EXIT_OPERATIONAL,
            CompareError::LimitExceeded { .. } => match ctx {
                CompareContext::CreateBaseline => EXIT_OPERATIONAL,
                CompareContext::ParseDocument | CompareContext::Compare => EXIT_VERIFICATION,
            },
            CompareError::Malformed { .. }
            | CompareError::UnsupportedFormat { .. }
            | CompareError::UnsupportedVersion { .. }
            | CompareError::UnknownProfile { .. }
            | CompareError::UnknownAlgorithm { .. }
            | CompareError::SchemaViolation { .. }
            | CompareError::ContentMismatch { .. }
            | CompareError::InconsistentContent { .. }
            | CompareError::Incompatible { .. } => EXIT_VERIFICATION,
        };
        let mut message = e.to_string();
        if matches!(e, CompareError::OptionsMismatch { .. }) {
            message.push_str(
                " (pass the same --keep-temp-paths/--count-multiplicity flags as the other input)",
            );
        }
        Self::new(class, code, message)
    }

    /// Error of a live capture that produced no evidence.
    pub fn from_capture(e: &CaptureError) -> Self {
        let code = match e.exit_code() {
            runfoil_capture::EXIT_TRACER_UNAVAILABLE => EXIT_TRACER_UNAVAILABLE,
            _ => EXIT_OPERATIONAL,
        };
        let details = e
            .tracer_diagnostics()
            .iter()
            .map(|d| format!("tracer: {d}"))
            .collect::<Vec<_>>();
        Self::new(e.class(), code, e.to_string()).with_details(details)
    }
}

/// Formats the verification errors of `report` as `error[class]: message (at location)`
/// lines, skipping the first `skip` errors.
pub fn error_lines(report: &VerifyReport, skip: usize) -> Vec<String> {
    let mut lines: Vec<String> = report
        .errors
        .iter()
        .skip(skip)
        .map(|e| {
            let mut s = format!("error[{}]: {}", e.class, e.message);
            if let Some(loc) = &e.location {
                s.push_str(" (at ");
                s.push_str(loc);
                s.push(')');
            }
            s
        })
        .collect();
    let retained = u64::try_from(report.errors.len()).unwrap_or(u64::MAX);
    if report.errors_total > retained {
        lines.push(format!(
            "{} further errors were counted but not retained",
            report.errors_total.saturating_sub(retained)
        ));
    }
    lines
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "error[{}]: {}",
            self.class,
            sanitize_terminal(&self.message)
        )
    }
}

impl std::error::Error for CliError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn display_has_class_and_sanitizes() {
        let e = CliError::operational("output_exists", "x\u{1b}[31my");
        assert_eq!(e.to_string(), "error[output_exists]: x\\u{1b}[31my");
        assert_eq!(e.code, EXIT_OPERATIONAL);
    }

    #[test]
    fn details_are_bounded() {
        let e = CliError::operational("x", "m").with_details((0..50).map(|i| i.to_string()));
        assert_eq!(e.details.len(), MAX_DETAIL_LINES + 1);
        assert_eq!(
            e.details.last().map(String::as_str),
            Some("... 30 more not shown")
        );
        let e = CliError::operational("x", "m")
            .with_details((0..MAX_DETAIL_LINES).map(|i| i.to_string()));
        assert_eq!(e.details.len(), MAX_DETAIL_LINES);
    }

    #[test]
    fn exit_code_conversion() {
        assert_eq!(exit_code_u8(5), 5);
        assert_eq!(exit_code_u8(-1), EXIT_OPERATIONAL);
        assert_eq!(exit_code_u8(300), EXIT_OPERATIONAL);
    }

    #[test]
    fn write_error_classes() {
        let p = PathBuf::from("/x");
        assert_eq!(
            CliError::from_write(&WriteError::AlreadyExists(p.clone())).class,
            "output_exists"
        );
        assert_eq!(
            CliError::from_write(&WriteError::IsDirectory(p.clone())).class,
            "invalid_output"
        );
        assert_eq!(
            CliError::from_write(&WriteError::Io(p, std::io::Error::other("e"))).class,
            "write_failed"
        );
    }

    #[test]
    fn bundle_error_classes() {
        let p = PathBuf::from("/x");
        let cases = [
            (BundleError::AlreadyExists(p.clone()), "output_exists"),
            (BundleError::InvalidPath(p.clone()), "invalid_output"),
            (
                BundleError::Uncommit(p.clone(), std::io::Error::other("e")),
                "write_failed",
            ),
            (
                BundleError::ConcurrentWriter(p.clone()),
                "concurrent_writer",
            ),
            (BundleError::Serialize, "serialize_failed"),
            (
                BundleError::TooLarge {
                    bytes: 2_000_000_000,
                    max: 1 << 30,
                },
                "evidence_too_large",
            ),
            (
                BundleError::Write(WriteError::IsDirectory(p)),
                "invalid_output",
            ),
        ];
        for (e, class) in cases {
            let c = CliError::from_bundle(&e);
            assert_eq!((c.class, c.code), (class, EXIT_OPERATIONAL), "{e}");
        }
    }

    #[test]
    fn compare_error_exit_codes_depend_on_context() {
        let e = CompareError::LimitExceeded { what: "x", max: 1 };
        assert_eq!(
            CliError::from_compare(&e, CompareContext::CreateBaseline).code,
            EXIT_OPERATIONAL
        );
        assert_eq!(
            CliError::from_compare(&e, CompareContext::ParseDocument).code,
            EXIT_VERIFICATION
        );
        let e = CompareError::ContentMismatch {
            recorded: "a".into(),
            computed: "b".into(),
        };
        let c = CliError::from_compare(&e, CompareContext::Compare);
        assert_eq!((c.class, c.code), ("content_mismatch", EXIT_VERIFICATION));
        let e = CompareError::UnverifiedInput { index: 0 };
        assert_eq!(
            CliError::from_compare(&e, CompareContext::CreateBaseline).code,
            EXIT_VERIFICATION
        );
    }

    /// RI-6: an unreadable manifest (here: not a regular file) is an operational error
    /// (exit 2, `unreadable_input`) for every command that loads evidence, as for `verify`;
    /// a manifest that was read but does not match stays a verification failure (exit 3).
    #[test]
    fn unreadable_manifest_is_operational_when_loading() {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("e.json");
        std::fs::write(&ev, b"{}").unwrap();
        let not_a_file = dir.path().join("m");
        std::fs::create_dir(&not_a_file).unwrap();
        let e = runfoil_evidence::load_for_analysis(&ev, Some(&not_a_file), false, 1 << 20)
            .unwrap_err();
        let c = CliError::from_load(&e, &ev, Some(&not_a_file));
        assert_eq!((c.class, c.code), ("unreadable_input", EXIT_OPERATIONAL));
        assert!(
            c.message.contains("manifest path is not a regular file"),
            "{}",
            c.message
        );
        // The message names the manifest, not the evidence.
        assert!(c.message.ends_with("/m)"), "{}", c.message);
        let v = runfoil_evidence::verify_paths(&ev, Some(&not_a_file), 1 << 20);
        assert_eq!(CliError::unreadable_report(&v, &ev, Some(&not_a_file)), c);
        // The default manifest path is named when no --manifest was given.
        std::fs::create_dir(dir.path().join("e.json.manifest.json")).unwrap();
        let v = runfoil_evidence::verify_paths(&ev, None, 1 << 20);
        let c = CliError::unreadable_report(&v, &ev, None);
        assert!(
            c.message.ends_with("e.json.manifest.json)"),
            "{}",
            c.message
        );
        // An unreadable evidence file is named as the evidence.
        let v = runfoil_evidence::verify_paths(&not_a_file, None, 1 << 20);
        let c = CliError::unreadable_report(&v, &not_a_file, None);
        assert!(c.message.ends_with("/m)"), "{}", c.message);
        assert!(c.message.starts_with("evidence"), "{}", c.message);
        // A manifest that is read but malformed is refused evidence (exit 3), named.
        let bad = dir.path().join("bad.json");
        std::fs::write(&bad, b"not json").unwrap();
        let e = runfoil_evidence::load_for_analysis(&ev, Some(&bad), false, 1 << 20).unwrap_err();
        let c = CliError::from_load(&e, &ev, Some(&bad));
        assert_eq!(c.code, EXIT_VERIFICATION);
        assert!(
            c.message
                .starts_with(&format!("evidence {} failed verification", ev.display())),
            "{}",
            c.message
        );
        // No manifest at all is refused evidence too, naming the evidence (this document
        // is not valid either, so it is rejected with the missing manifest as first error).
        let none = dir.path().join("none");
        let e = runfoil_evidence::load_for_analysis(&ev, Some(&none), false, 1 << 20).unwrap_err();
        let c = CliError::from_load(&e, &ev, Some(&none));
        assert_eq!((c.class, c.code), ("missing_manifest", EXIT_VERIFICATION));
        assert!(
            c.message
                .starts_with(&format!("evidence {} ", ev.display())),
            "{}",
            c.message
        );
    }

    #[test]
    fn capture_errors_keep_their_exit_codes() {
        let e = CaptureError::TracerNotFound { requested: None };
        let c = CliError::from_capture(&e);
        assert_eq!(
            (c.class, c.code),
            ("tracer_not_found", EXIT_TRACER_UNAVAILABLE)
        );
        let e = CaptureError::Io(std::io::Error::other("x"));
        assert_eq!(CliError::from_capture(&e).code, EXIT_OPERATIONAL);
    }
}

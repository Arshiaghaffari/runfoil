//! Capture errors with stable classes.
//!
//! An error means *no evidence was produced*. A capture that ran but was stopped early, or
//! whose tracer exited without a usable trace, is not an error: it is a
//! [`crate::CaptureOutcome`] with the corresponding [`runfoil_core::model::CompletionReason`].

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use runfoil_core::text::sanitize_terminal;

use crate::tracer::{DEFAULT_TRACER, YAMA_PTRACE_SCOPE_PATH};

/// Runfoil exit code for "tracer unavailable, ptrace denied, or launch failed; no evidence
/// written".
pub const EXIT_TRACER_UNAVAILABLE: i32 = 5;
/// Runfoil exit code for usage or operational errors.
pub const EXIT_OPERATIONAL: i32 = 2;

/// Why a capture produced no evidence.
#[derive(Debug)]
pub enum CaptureError {
    /// No tracer executable was found (class `tracer_not_found`).
    TracerNotFound {
        /// The requested override, or `None` when `PATH` was searched for `strace`.
        requested: Option<PathBuf>,
    },
    /// A tracer was found but cannot be used (class `tracer_unusable`): not a regular file,
    /// not executable, could not be started, or did not answer the version probe.
    TracerUnusable {
        /// Tracer path.
        path: PathBuf,
        /// Fixed-template reason (no untrusted text).
        reason: String,
    },
    /// The host denied ptrace (class `ptrace_denied`).
    PtraceDenied {
        /// The tracer's own message, redacted, sanitized and bounded.
        tracer_message: String,
        /// Value of `/proc/sys/kernel/yama/ptrace_scope` at the time of the failure, if
        /// readable.
        yama_ptrace_scope: Option<u8>,
        /// Bounded, sanitized tracer diagnostics.
        tracer_diagnostics: Vec<String>,
    },
    /// The tracer could not launch the program (class `launch_failed`).
    LaunchFailed {
        /// Why, from the tracer's message or the trace (redacted, sanitized, bounded).
        reason: String,
        /// Bounded, sanitized tracer diagnostics.
        tracer_diagnostics: Vec<String>,
    },
    /// The private spool directory or file could not be created or read (class
    /// `spool_error`).
    Spool(io::Error),
    /// Any other I/O failure while launching, supervising or reaping the tracer (class
    /// `io_error`).
    Io(io::Error),
}

impl CaptureError {
    /// Stable snake_case error class.
    pub fn class(&self) -> &'static str {
        match self {
            CaptureError::TracerNotFound { .. } => "tracer_not_found",
            CaptureError::TracerUnusable { .. } => "tracer_unusable",
            CaptureError::PtraceDenied { .. } => "ptrace_denied",
            CaptureError::LaunchFailed { .. } => "launch_failed",
            CaptureError::Spool(_) => "spool_error",
            CaptureError::Io(_) => "io_error",
        }
    }

    /// Runfoil exit code for this error: `5` for tracer, ptrace and launch failures, `2` for
    /// operational (spool and I/O) failures.
    pub fn exit_code(&self) -> i32 {
        match self {
            CaptureError::TracerNotFound { .. }
            | CaptureError::TracerUnusable { .. }
            | CaptureError::PtraceDenied { .. }
            | CaptureError::LaunchFailed { .. } => EXIT_TRACER_UNAVAILABLE,
            CaptureError::Spool(_) | CaptureError::Io(_) => EXIT_OPERATIONAL,
        }
    }

    /// Tracer diagnostics attached to the error (empty for errors raised before launch).
    pub fn tracer_diagnostics(&self) -> &[String] {
        match self {
            CaptureError::PtraceDenied {
                tracer_diagnostics, ..
            }
            | CaptureError::LaunchFailed {
                tracer_diagnostics, ..
            } => tracer_diagnostics,
            _ => &[],
        }
    }
}

fn show_path(p: &Path) -> String {
    sanitize_terminal(&p.display().to_string())
}

/// The exact diagnostic printed when the host denies ptrace. It names what to check and
/// states that Runfoil changes none of it.
pub fn ptrace_denied_diagnostic(tracer_message: &str, yama_ptrace_scope: Option<u8>) -> String {
    let scope = match yama_ptrace_scope {
        Some(v) => format!("current value {v}"),
        None => "not readable or not present".to_string(),
    };
    format!(
        "ptrace denied: the tracer was not permitted to trace the program (tracer reported: \
         \"{msg}\"). Runfoil runs as the invoking user and never changes host policy. Check, \
         and change only on a host you administer: (1) {yama} ({scope}): 0 or 1 permit \
         tracing a program the tracer starts itself, 2 requires CAP_SYS_PTRACE, 3 disables \
         ptrace until reboot; (2) container restrictions: a seccomp profile that blocks the \
         ptrace system call, or a missing CAP_SYS_PTRACE capability; (3) SELinux or AppArmor \
         policy that denies ptrace (for example the SELinux deny_ptrace boolean or an \
         AppArmor profile without a ptrace rule). No evidence was produced.",
        msg = sanitize_terminal(tracer_message),
        yama = YAMA_PTRACE_SCOPE_PATH,
    )
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaptureError::TracerNotFound { requested: Some(p) } => write!(
                f,
                "tracer not found: {} does not exist or is not on PATH; install strace or \
                 pass the tracer path explicitly",
                show_path(p)
            ),
            CaptureError::TracerNotFound { requested: None } => write!(
                f,
                "tracer not found: no executable named {DEFAULT_TRACER} in the absolute \
                 entries of PATH; install strace or pass the tracer path explicitly"
            ),
            CaptureError::TracerUnusable { path, reason } => write!(
                f,
                "tracer unusable: {}: {}",
                show_path(path),
                sanitize_terminal(reason)
            ),
            CaptureError::PtraceDenied {
                tracer_message,
                yama_ptrace_scope,
                ..
            } => f.write_str(&ptrace_denied_diagnostic(
                tracer_message,
                *yama_ptrace_scope,
            )),
            CaptureError::LaunchFailed { reason, .. } => write!(
                f,
                "launch failed: the tracer could not start the program ({}). No evidence was \
                 produced.",
                sanitize_terminal(reason)
            ),
            CaptureError::Spool(e) => write!(f, "capture spool error: {e}"),
            CaptureError::Io(e) => write!(f, "capture I/O error: {e}"),
        }
    }
}

impl std::error::Error for CaptureError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CaptureError::Spool(e) | CaptureError::Io(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<CaptureError> {
        vec![
            CaptureError::TracerNotFound { requested: None },
            CaptureError::TracerNotFound {
                requested: Some(PathBuf::from("/nope/strace")),
            },
            CaptureError::TracerUnusable {
                path: PathBuf::from("/x"),
                reason: "not executable".into(),
            },
            CaptureError::PtraceDenied {
                tracer_message: "strace: attach: Operation not permitted".into(),
                yama_ptrace_scope: Some(3),
                tracer_diagnostics: vec!["a".into()],
            },
            CaptureError::LaunchFailed {
                reason: "x".into(),
                tracer_diagnostics: vec![],
            },
            CaptureError::Spool(io::Error::other("s")),
            CaptureError::Io(io::Error::other("i")),
        ]
    }

    #[test]
    fn classes_are_stable_and_unique() {
        let classes: Vec<_> = all().iter().map(CaptureError::class).collect();
        assert_eq!(
            classes,
            [
                "tracer_not_found",
                "tracer_not_found",
                "tracer_unusable",
                "ptrace_denied",
                "launch_failed",
                "spool_error",
                "io_error"
            ]
        );
    }

    #[test]
    fn exit_codes() {
        let codes: Vec<_> = all().iter().map(CaptureError::exit_code).collect();
        assert_eq!(codes, [5, 5, 5, 5, 5, 2, 2]);
    }

    #[test]
    fn ptrace_diagnostic_names_every_policy_and_changes_nothing() {
        let msg = ptrace_denied_diagnostic("strace: PTRACE_TRACEME: Operation not permitted", None);
        for needle in [
            "/proc/sys/kernel/yama/ptrace_scope",
            "seccomp",
            "CAP_SYS_PTRACE",
            "SELinux",
            "AppArmor",
            "never changes host policy",
            "not readable",
        ] {
            assert!(msg.contains(needle), "{needle} missing in {msg}");
        }
        assert!(ptrace_denied_diagnostic("m", Some(2)).contains("current value 2"));
    }

    #[test]
    fn display_sanitizes_untrusted_text() {
        let e = CaptureError::LaunchFailed {
            reason: "bad\x1b[31m\nname".into(),
            tracer_diagnostics: vec![],
        };
        let s = e.to_string();
        assert!(!s.contains('\x1b') && !s.contains('\n'), "{s}");
        let e = CaptureError::PtraceDenied {
            tracer_message: "x\x1by".into(),
            yama_ptrace_scope: None,
            tracer_diagnostics: vec![],
        };
        assert!(!e.to_string().contains('\x1b'));
        assert_eq!(e.tracer_diagnostics().len(), 0);
        for e in all() {
            assert!(!e.to_string().is_empty());
        }
    }
}

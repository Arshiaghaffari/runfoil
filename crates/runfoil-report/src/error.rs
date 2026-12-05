//! Typed report errors.

use std::fmt;

use runfoil_core::text::{sanitize_terminal, truncate_chars};

/// Maximum characters of untrusted text quoted in an error message.
const MAX_QUOTED_CHARS: usize = 96;

/// Why a report context could not be built or an event could not be looked up.
///
/// Messages are fixed templates; the only untrusted text they quote is a user-supplied
/// event reference, sanitized for terminals and cut to a bounded length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportError {
    /// A component (diagnosis, runtime, graph, diff, baseline comparison, fingerprint,
    /// verification report) describes a different capture than the evidence document.
    CaptureMismatch {
        /// Which component disagrees.
        component: &'static str,
    },
    /// The verification report does not describe the supplied evidence bytes, or does not
    /// support the claimed verification status.
    VerificationMismatch {
        /// Fixed description of the disagreement.
        detail: &'static str,
    },
    /// The evidence failed integrity or structural verification; results derived from it
    /// are never presented.
    VerificationFailed,
    /// An event reference is not `e<N>` or `<capture_id>:e<N>`.
    InvalidEventReference {
        /// The reference as supplied (sanitized, bounded).
        reference: String,
    },
    /// A qualified event reference names another capture.
    ForeignEventReference {
        /// The reference as supplied (sanitized, bounded).
        reference: String,
    },
    /// No event with that ID exists in the document.
    EventNotFound {
        /// The event ID that was looked up.
        event: String,
    },
}

impl ReportError {
    /// Stable snake_case class for machine-readable error output.
    pub fn class(&self) -> &'static str {
        match self {
            ReportError::CaptureMismatch { .. } => "capture_mismatch",
            ReportError::VerificationMismatch { .. } => "verification_mismatch",
            ReportError::VerificationFailed => "verification_failed",
            ReportError::InvalidEventReference { .. } => "invalid_event_reference",
            ReportError::ForeignEventReference { .. } => "foreign_event_reference",
            ReportError::EventNotFound { .. } => "event_not_found",
        }
    }

    /// Recommended process exit code: 3 when evidence verification does not support
    /// presenting results, 2 for every other (usage or input) error.
    pub fn exit_code(&self) -> i32 {
        match self {
            ReportError::VerificationFailed | ReportError::VerificationMismatch { .. } => 3,
            _ => 2,
        }
    }

    pub(crate) fn quoted(s: &str) -> String {
        sanitize_terminal(&truncate_chars(s, MAX_QUOTED_CHARS).0)
    }
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReportError::CaptureMismatch { component } => write!(
                f,
                "the {component} was derived from a different capture than the evidence document"
            ),
            ReportError::VerificationMismatch { detail } => {
                write!(
                    f,
                    "verification report does not match the evidence: {detail}"
                )
            }
            ReportError::VerificationFailed => f.write_str(
                "evidence failed verification; refusing to present results derived from it",
            ),
            ReportError::InvalidEventReference { reference } => write!(
                f,
                "invalid event reference '{reference}' (expected e<N> or <capture_id>:e<N>)"
            ),
            ReportError::ForeignEventReference { reference } => {
                write!(f, "event reference '{reference}' names a different capture")
            }
            ReportError::EventNotFound { event } => {
                write!(f, "no event {event} in this capture")
            }
        }
    }
}

impl std::error::Error for ReportError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoted_is_sanitized_and_bounded() {
        let q = ReportError::quoted(&format!("\u{1b}[2J{}", "x".repeat(500)));
        assert!(!q.contains('\u{1b}'));
        assert!(q.chars().count() <= MAX_QUOTED_CHARS + 8);
    }

    #[test]
    fn classes_and_exit_codes() {
        assert_eq!(ReportError::VerificationFailed.exit_code(), 3);
        assert_eq!(
            ReportError::EventNotFound { event: "e9".into() }.exit_code(),
            2
        );
        assert_eq!(
            ReportError::CaptureMismatch {
                component: "diagnosis"
            }
            .class(),
            "capture_mismatch"
        );
        let msg = ReportError::InvalidEventReference {
            reference: ReportError::quoted("\u{1b}x"),
        }
        .to_string();
        assert!(!msg.contains('\u{1b}'));
    }
}

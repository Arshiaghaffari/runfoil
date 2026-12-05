//! Verification error classes and the bounded error collector.

use std::fmt;

use runfoil_core::text;
use serde::{Deserialize, Serialize};

/// Maximum number of errors retained in a [`crate::VerifyReport`] (and returned by
/// [`crate::validate_structure`]). Every error is still counted in
/// [`crate::VerifyReport::errors_total`].
pub const MAX_REPORTED_ERRORS: usize = 1000;

/// Stable, machine-readable verification error class (serialized in snake_case).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorClass {
    /// An input file could not be opened or read (missing, permission denied, not a regular
    /// file, or larger than the permitted maximum).
    UnreadableInput,
    /// No manifest exists for the evidence file: the bundle is not committed.
    MissingManifest,
    /// The manifest is not valid JSON or does not match the `runfoil-manifest/1` structure.
    MalformedManifest,
    /// The manifest declares a format or format version this build does not support.
    UnsupportedManifestVersion,
    /// The evidence file is not valid JSON, or its format/version fields are malformed.
    MalformedEvidence,
    /// The evidence declares a format or format version this build does not support.
    UnsupportedEvidenceVersion,
    /// The SHA-256 digest of the evidence bytes differs from the manifest.
    HashMismatch,
    /// The byte length of the evidence differs from the manifest.
    LengthMismatch,
    /// The evidence does not match the `runfoil-evidence/1` schema.
    SchemaViolation,
    /// Two events share an ID.
    DuplicateEventId,
    /// Two process records share an ID.
    DuplicateProcessId,
    /// A reference names an event or process that does not exist in the document.
    DanglingReference,
    /// A qualified reference names a different capture.
    ForeignReference,
    /// Declared metadata (accounting, counts, completeness, names, relationships) disagrees
    /// with the content it describes.
    InconsistentMetadata,
}

impl ErrorClass {
    /// Every class, in declaration order.
    pub const ALL: [ErrorClass; 14] = [
        ErrorClass::UnreadableInput,
        ErrorClass::MissingManifest,
        ErrorClass::MalformedManifest,
        ErrorClass::UnsupportedManifestVersion,
        ErrorClass::MalformedEvidence,
        ErrorClass::UnsupportedEvidenceVersion,
        ErrorClass::HashMismatch,
        ErrorClass::LengthMismatch,
        ErrorClass::SchemaViolation,
        ErrorClass::DuplicateEventId,
        ErrorClass::DuplicateProcessId,
        ErrorClass::DanglingReference,
        ErrorClass::ForeignReference,
        ErrorClass::InconsistentMetadata,
    ];

    /// The serialized snake_case name.
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorClass::UnreadableInput => "unreadable_input",
            ErrorClass::MissingManifest => "missing_manifest",
            ErrorClass::MalformedManifest => "malformed_manifest",
            ErrorClass::UnsupportedManifestVersion => "unsupported_manifest_version",
            ErrorClass::MalformedEvidence => "malformed_evidence",
            ErrorClass::UnsupportedEvidenceVersion => "unsupported_evidence_version",
            ErrorClass::HashMismatch => "hash_mismatch",
            ErrorClass::LengthMismatch => "length_mismatch",
            ErrorClass::SchemaViolation => "schema_violation",
            ErrorClass::DuplicateEventId => "duplicate_event_id",
            ErrorClass::DuplicateProcessId => "duplicate_process_id",
            ErrorClass::DanglingReference => "dangling_reference",
            ErrorClass::ForeignReference => "foreign_reference",
            ErrorClass::InconsistentMetadata => "inconsistent_metadata",
        }
    }

    /// True for classes that describe an operational problem (an input could not be read)
    /// rather than a property of the bundle. The CLI maps these to exit code 2; every other
    /// verification failure maps to exit code 3.
    pub fn is_operational(self) -> bool {
        matches!(self, ErrorClass::UnreadableInput)
    }
}

impl fmt::Display for ErrorClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One verification error.
///
/// `message` is a fixed template filled only with numbers, field names defined by the format,
/// and identifiers that passed strict ID syntax checks; it never contains other text taken
/// from the evidence or manifest. `location` is one of: a JSON pointer into the evidence
/// document (`/events/3/process`), a JSON pointer into the manifest prefixed with `manifest:`
/// (`manifest:/evidence/sha256`), or absent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyError {
    /// Error class.
    pub class: ErrorClass,
    /// Human-readable description (fixed template, no raw untrusted text).
    pub message: String,
    /// Where the problem was found, when it has a location.
    pub location: Option<String>,
}

impl VerifyError {
    /// Error without a location.
    pub fn new(class: ErrorClass, message: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
            location: None,
        }
    }

    /// Error with a location.
    pub fn at(class: ErrorClass, message: impl Into<String>, location: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
            location: Some(location.into()),
        }
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Messages never carry raw untrusted text, but sanitize anyway (defense in depth).
        write!(
            f,
            "{}: {}",
            self.class,
            text::sanitize_terminal(&self.message)
        )?;
        if let Some(loc) = &self.location {
            write!(f, " (at {})", text::sanitize_terminal(loc))?;
        }
        Ok(())
    }
}

impl std::error::Error for VerifyError {}

/// Bounded error collector: keeps at most [`MAX_REPORTED_ERRORS`] errors and counts all.
#[derive(Debug, Default)]
pub(crate) struct ErrorSink {
    list: Vec<VerifyError>,
    total: u64,
}

impl ErrorSink {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn push(&mut self, e: VerifyError) {
        self.total = self.total.saturating_add(1);
        if self.list.len() < MAX_REPORTED_ERRORS {
            self.list.push(e);
        }
    }

    /// Number of errors pushed so far (including those not retained).
    pub(crate) fn total(&self) -> u64 {
        self.total
    }

    pub(crate) fn into_parts(self) -> (Vec<VerifyError>, u64) {
        (self.list, self.total)
    }
}

/// Returns `id` if it is a syntactically valid local or qualified event/process reference
/// (so it is safe to echo), else a fixed placeholder.
pub(crate) fn safe_id(id: &str) -> String {
    let local_ok = |l: &str| {
        runfoil_core::ids::parse_event_id(l).is_some()
            || runfoil_core::ids::parse_process_id(l).is_some()
    };
    let ok = id.len() <= 64
        && match id.split_once(':') {
            Some((cap, local)) => runfoil_core::ids::is_capture_id(cap) && local_ok(local),
            None => local_ok(id),
        };
    if ok {
        text::sanitize_terminal(id)
    } else {
        "(invalid identifier)".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_names_match_serde() {
        for c in ErrorClass::ALL {
            let v = serde_json::to_value(c).unwrap();
            assert_eq!(v, serde_json::Value::String(c.as_str().to_string()));
        }
    }

    #[test]
    fn sink_caps_but_counts() {
        let mut s = ErrorSink::new();
        for _ in 0..MAX_REPORTED_ERRORS + 5 {
            s.push(VerifyError::new(ErrorClass::SchemaViolation, "x"));
        }
        let (list, total) = s.into_parts();
        assert_eq!(list.len(), MAX_REPORTED_ERRORS);
        assert_eq!(total, (MAX_REPORTED_ERRORS + 5) as u64);
    }

    #[test]
    fn safe_id_only_echoes_valid_syntax() {
        assert_eq!(safe_id("e12"), "e12");
        assert_eq!(safe_id("p3"), "p3");
        assert_eq!(
            safe_id("cap-0123456789abcdef:e1"),
            "cap-0123456789abcdef:e1"
        );
        assert_eq!(safe_id("e1\u{1b}[31m"), "(invalid identifier)");
        assert_eq!(safe_id("cap-XYZ:e1"), "(invalid identifier)");
        assert_eq!(safe_id("e01"), "(invalid identifier)");
        assert_eq!(safe_id(""), "(invalid identifier)");
    }

    #[test]
    fn display_is_sanitized() {
        let e = VerifyError::at(ErrorClass::HashMismatch, "a\u{1b}b", "/x\n");
        let s = e.to_string();
        assert!(!s.contains('\u{1b}'));
        assert!(!s.contains('\n'));
        assert!(s.starts_with("hash_mismatch: "));
    }
}

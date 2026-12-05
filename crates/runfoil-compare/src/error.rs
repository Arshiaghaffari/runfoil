//! Typed errors of the compare crate.

use std::fmt;

use runfoil_core::text::{sanitize_terminal, truncate_chars};

use crate::options::NormalizationOptions;

/// Maximum characters of untrusted text (a found format name, profile, parser message)
/// kept in an error.
const MAX_ERROR_TEXT_CHARS: usize = 120;

/// Which persisted document an error concerns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocumentKind {
    /// A `runfoil-baseline/1` document.
    Baseline,
    /// A `runfoil-fingerprint/1` document.
    Fingerprint,
}

impl DocumentKind {
    /// Lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            DocumentKind::Baseline => "baseline",
            DocumentKind::Fingerprint => "fingerprint",
        }
    }
}

/// Error of a compare, fingerprint or baseline operation.
///
/// Every error has a stable [`CompareError::class`]. Text that came from an input (format,
/// profile and algorithm names, capture IDs) is sanitized for terminals and bounded when the
/// error is constructed, so `Display` output is always safe to print. Parser messages are
/// never kept: a schema violation describes the error kind and its line and column only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareError {
    /// The input exceeds a size limit.
    TooLarge {
        /// Document kind.
        what: DocumentKind,
        /// Input size in bytes.
        bytes: usize,
        /// Permitted maximum in bytes.
        max: usize,
    },
    /// Not valid JSON, not an object, or `format`/`format_version` missing or of the wrong
    /// type.
    Malformed {
        /// Document kind.
        what: DocumentKind,
        /// Sanitized, bounded detail.
        detail: String,
    },
    /// The document declares a different format name.
    UnsupportedFormat {
        /// Document kind expected.
        what: DocumentKind,
        /// Sanitized, bounded format name found.
        found: String,
    },
    /// The document declares a format version this build does not support.
    UnsupportedVersion {
        /// Document kind.
        what: DocumentKind,
        /// Version found.
        found: u64,
    },
    /// The document names a normalization profile this build does not implement.
    UnknownProfile {
        /// Sanitized, bounded profile name found.
        found: String,
    },
    /// The fingerprint names an algorithm this build does not implement.
    UnknownAlgorithm {
        /// Sanitized, bounded algorithm name found.
        found: String,
    },
    /// The document does not match its schema (unknown or missing fields, wrong types,
    /// invalid values).
    SchemaViolation {
        /// Document kind.
        what: DocumentKind,
        /// Sanitized, bounded detail.
        detail: String,
    },
    /// A collection exceeds its limit.
    LimitExceeded {
        /// What exceeded the limit.
        what: &'static str,
        /// The limit.
        max: usize,
    },
    /// The recorded `content_sha256` does not match the recomputed digest (the behavior list
    /// was modified or corrupted).
    ContentMismatch {
        /// Digest recorded in the document (sanitized, bounded).
        recorded: String,
        /// Digest recomputed from the content.
        computed: String,
    },
    /// The content is internally inconsistent (unsorted or duplicate entries, a derived
    /// section that differs from the behaviors, impossible counts).
    InconsistentContent {
        /// Fixed description.
        detail: &'static str,
    },
    /// Two normalized inputs (or a baseline and a request) use different options.
    OptionsMismatch {
        /// Options of the reference (left side, baseline, first fingerprint).
        expected: NormalizationOptions,
        /// Options of the other input.
        found: NormalizationOptions,
    },
    /// Two inputs are not comparable.
    ///
    /// With `capture_id: None` (class `incompatible`): two fingerprints use a different
    /// algorithm or profile. With `capture_id: Some(_)` (class `capture_id_collision`): two
    /// inputs carry the same capture ID but are not the same evidence (different events, or
    /// a different events digest, input digest, input size or event count than a baseline
    /// recorded for that capture), so capture-qualified event references `<capture_id>:e<N>`
    /// would name different events; the comparison is refused instead of emitting them.
    Incompatible {
        /// Fixed description.
        detail: &'static str,
        /// The capture ID both inputs carry (sanitized, bounded), for a capture ID collision.
        capture_id: Option<String>,
    },
    /// `baseline create` was called without inputs.
    NoInputs,
    /// A baseline input was not verified against its manifest.
    UnverifiedInput {
        /// Zero-based input index.
        index: usize,
    },
    /// A baseline input carries invalid metadata.
    InvalidInput {
        /// Zero-based input index.
        index: usize,
        /// Fixed description.
        detail: &'static str,
    },
    /// The same evidence (capture ID or evidence digest) was supplied twice.
    DuplicateSource {
        /// Zero-based index of the repeated input.
        index: usize,
    },
    /// The baseline name is empty, too long or contains control characters.
    InvalidName {
        /// Fixed description.
        detail: &'static str,
    },
    /// The creation time is not a plausible RFC 3339 timestamp.
    InvalidCreatedAt,
}

/// Sanitizes and bounds untrusted text for inclusion in an error.
pub(crate) fn clean(s: &str) -> String {
    truncate_chars(&sanitize_terminal(s), MAX_ERROR_TEXT_CHARS).0
}

impl CompareError {
    /// A capture ID collision (class `capture_id_collision`): two inputs carry `capture_id`
    /// but are not the same evidence.
    pub(crate) fn capture_id_collision(capture_id: &str, detail: &'static str) -> Self {
        CompareError::Incompatible {
            detail,
            capture_id: Some(clean(capture_id)),
        }
    }

    /// True for a capture ID collision (class `capture_id_collision`).
    pub fn is_capture_id_collision(&self) -> bool {
        matches!(
            self,
            CompareError::Incompatible {
                capture_id: Some(_),
                ..
            }
        )
    }

    /// Stable snake_case class.
    pub fn class(&self) -> &'static str {
        match self {
            CompareError::TooLarge { .. } => "too_large",
            CompareError::Malformed { .. } => "malformed",
            CompareError::UnsupportedFormat { .. } => "unsupported_format",
            CompareError::UnsupportedVersion { .. } => "unsupported_version",
            CompareError::UnknownProfile { .. } => "unknown_profile",
            CompareError::UnknownAlgorithm { .. } => "unknown_algorithm",
            CompareError::SchemaViolation { .. } => "schema_violation",
            CompareError::LimitExceeded { .. } => "limit_exceeded",
            CompareError::ContentMismatch { .. } => "content_mismatch",
            CompareError::InconsistentContent { .. } => "inconsistent_content",
            CompareError::OptionsMismatch { .. } => "options_mismatch",
            CompareError::Incompatible {
                capture_id: Some(_),
                ..
            } => "capture_id_collision",
            CompareError::Incompatible {
                capture_id: None, ..
            } => "incompatible",
            CompareError::NoInputs => "no_inputs",
            CompareError::UnverifiedInput { .. } => "unverified_input",
            CompareError::InvalidInput { .. } => "invalid_input",
            CompareError::DuplicateSource { .. } => "duplicate_source",
            CompareError::InvalidName { .. } => "invalid_name",
            CompareError::InvalidCreatedAt => "invalid_created_at",
        }
    }
}

impl fmt::Display for CompareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompareError::TooLarge { what, bytes, max } => write!(
                f,
                "{} input of {bytes} bytes exceeds the {max}-byte limit",
                what.as_str()
            ),
            CompareError::Malformed { what, detail } => {
                write!(f, "malformed {}: {detail}", what.as_str())
            }
            CompareError::UnsupportedFormat { what, found } => {
                write!(f, "not a {} document (format \"{found}\")", what.as_str())
            }
            CompareError::UnsupportedVersion { what, found } => write!(
                f,
                "unsupported {} format version {found} (this build reads version 1)",
                what.as_str()
            ),
            CompareError::UnknownProfile { found } => write!(
                f,
                "unknown normalization profile \"{found}\" (this build implements {})",
                runfoil_core::version::NORMALIZATION_PROFILE
            ),
            CompareError::UnknownAlgorithm { found } => write!(
                f,
                "unknown fingerprint algorithm \"{found}\" (this build implements {})",
                runfoil_core::version::FINGERPRINT_ALGORITHM
            ),
            CompareError::SchemaViolation { what, detail } => {
                write!(f, "{} schema violation: {detail}", what.as_str())
            }
            CompareError::LimitExceeded { what, max } => {
                write!(f, "{what} exceeds the limit of {max}")
            }
            CompareError::ContentMismatch { recorded, computed } => write!(
                f,
                "baseline content digest mismatch: recorded {recorded}, computed {computed}; \
                 the behavior list was modified or corrupted"
            ),
            CompareError::InconsistentContent { detail } => {
                write!(f, "inconsistent baseline content: {detail}")
            }
            CompareError::OptionsMismatch { expected, found } => write!(
                f,
                "normalization options differ: expected {}, found {}",
                expected.describe(),
                found.describe()
            ),
            CompareError::Incompatible {
                detail,
                capture_id: None,
            } => write!(f, "not comparable: {detail}"),
            CompareError::Incompatible {
                detail,
                capture_id: Some(id),
            } => write!(
                f,
                "capture ID collision on {id}: {detail}; capture-qualified event references \
                 would be ambiguous, so the inputs are refused"
            ),
            CompareError::NoInputs => f.write_str("a baseline needs at least one input"),
            CompareError::UnverifiedInput { index } => write!(
                f,
                "input {index} is not verified against its manifest; baselines accept only \
                 verified evidence"
            ),
            CompareError::InvalidInput { index, detail } => {
                write!(f, "input {index}: {detail}")
            }
            CompareError::DuplicateSource { index } => write!(
                f,
                "input {index} repeats evidence that was already supplied"
            ),
            CompareError::InvalidName { detail } => write!(f, "invalid baseline name: {detail}"),
            CompareError::InvalidCreatedAt => {
                f.write_str("invalid creation time (expected an RFC 3339 timestamp)")
            }
        }
    }
}

impl std::error::Error for CompareError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_sanitizes_and_bounds() {
        assert_eq!(clean("a\x1b[31m"), "a\\u{1b}[31m");
        let long = "x".repeat(500);
        assert!(clean(&long).chars().count() <= MAX_ERROR_TEXT_CHARS + 1);
    }

    #[test]
    fn classes_are_snake_case() {
        let errors = [
            CompareError::NoInputs,
            CompareError::InvalidCreatedAt,
            CompareError::UnknownProfile { found: "x".into() },
            CompareError::Incompatible {
                detail: "x",
                capture_id: None,
            },
            CompareError::capture_id_collision("cap-0123456789abcdef", "x"),
            CompareError::OptionsMismatch {
                expected: NormalizationOptions::default(),
                found: NormalizationOptions {
                    keep_temp_paths: true,
                    count_multiplicity: false,
                },
            },
        ];
        for e in errors {
            assert!(
                e.class()
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b == b'_')
            );
            assert!(!e.to_string().is_empty());
        }
    }

    #[test]
    fn capture_id_collision_has_its_own_class_and_sanitized_id() {
        let e = CompareError::capture_id_collision("cap-0123456789abcdef\u{1b}[2J", "why");
        assert_eq!(e.class(), "capture_id_collision");
        assert!(e.is_capture_id_collision());
        let text = e.to_string();
        assert!(text.contains("cap-0123456789abcdef"));
        assert!(!text.contains('\u{1b}'));
        let other = CompareError::Incompatible {
            detail: "why",
            capture_id: None,
        };
        assert_eq!(other.class(), "incompatible");
        assert!(!other.is_capture_id_collision());
    }
}

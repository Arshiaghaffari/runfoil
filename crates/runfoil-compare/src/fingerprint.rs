//! Behavioral fingerprint (`runfoil-fingerprint/1`, algorithm `runfoil-fp/1`).

use runfoil_core::Completeness;
use runfoil_core::EvidenceDocument;
use runfoil_core::digest::is_sha256_hex;
use runfoil_core::ids::is_capture_id;
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::version::{
    FINGERPRINT_ALGORITHM, FINGERPRINT_FORMAT, FINGERPRINT_FORMAT_VERSION, NORMALIZATION_PROFILE,
};
use runfoil_runtime::Runtime;
use serde::{Deserialize, Serialize};

use crate::behavior::{CoverageNote, Normalized};
use crate::canonical::canonical_digest;
use crate::codec::{Header, NameCheck, gate, to_json_bytes, typed};
use crate::error::{CompareError, DocumentKind};
use crate::normalize::normalize;
use crate::options::NormalizationOptions;

/// Maximum size of a fingerprint document accepted by [`parse_fingerprint`].
pub const MAX_FINGERPRINT_BYTES: usize = 1024 * 1024;

/// A `runfoil-fingerprint/1` document.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    /// Always `runfoil-fingerprint`.
    pub format: String,
    /// Always 1.
    pub format_version: u32,
    /// Always `runfoil-fp/1`.
    pub algorithm: String,
    /// Normalization profile.
    pub profile: String,
    /// Normalization options (they change the preimage: see `count_multiplicity`).
    pub options: NormalizationOptions,
    /// Capture the fingerprint was computed from (metadata only; not hashed).
    pub capture_id: String,
    /// Lowercase hex SHA-256 of the canonical bytes.
    pub fingerprint: String,
    /// Number of canonical lines hashed.
    pub behavior_count: u64,
    /// True when the input was partial, truncated or empty: an equal fingerprint then only
    /// means equal *observed* behavior.
    pub partial: bool,
    /// Completeness of the source document.
    pub completeness: Completeness,
    /// Coverage notes explaining `partial`.
    pub notes: Vec<CoverageNote>,
}

impl Fingerprint {
    /// Hardened pretty JSON (terminal-dangerous characters as `\u` escapes) plus a trailing
    /// newline.
    pub fn to_json_bytes(&self) -> Vec<u8> {
        to_json_bytes(self)
    }
}

/// Result of comparing two fingerprints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FingerprintComparison {
    /// True when the digests are equal.
    pub equal: bool,
    /// Left digest.
    pub left: String,
    /// Right digest.
    pub right: String,
    /// True when either side is partial: equality then covers observed behavior only, and
    /// a difference may come from missing coverage.
    pub coverage_limited: bool,
}

/// Normalizes `doc` and computes its fingerprint.
pub fn fingerprint(
    doc: &EvidenceDocument,
    rt: &Runtime,
    opts: &NormalizationOptions,
    limits: &AnalysisLimits,
) -> Fingerprint {
    fingerprint_normalized(&normalize(doc, rt, opts, limits))
}

/// Fingerprint of an already normalized capture. Empty or partial input still produces a
/// fingerprint (`partial = true`, with notes).
pub fn fingerprint_normalized(n: &Normalized) -> Fingerprint {
    let (digest, lines) = canonical_digest(n);
    Fingerprint {
        format: FINGERPRINT_FORMAT.to_string(),
        format_version: FINGERPRINT_FORMAT_VERSION,
        algorithm: FINGERPRINT_ALGORITHM.to_string(),
        profile: n.profile.clone(),
        options: n.options,
        capture_id: n.capture_id.clone(),
        fingerprint: digest,
        behavior_count: u64::try_from(lines).unwrap_or(u64::MAX),
        partial: n.partial,
        completeness: n.completeness.clone(),
        notes: n.notes.clone(),
    }
}

/// Parses a fingerprint document.
///
/// Checks, in order: size ([`MAX_FINGERPRINT_BYTES`]); then, in one streaming pass that
/// builds nothing but a few header values, JSON syntax, the format/version gate and the
/// algorithm and profile names; then typed deserialization (unknown fields rejected; the
/// error detail names the error kind and position, never input text) and value checks.
///
/// # Errors
///
/// `TooLarge`, `Malformed`, `UnsupportedFormat`, `UnsupportedVersion`,
/// `UnknownAlgorithm`, `UnknownProfile` or `SchemaViolation`.
pub fn parse_fingerprint(bytes: &[u8]) -> Result<Fingerprint, CompareError> {
    let what = DocumentKind::Fingerprint;
    let header = gate(
        bytes,
        what,
        FINGERPRINT_FORMAT,
        FINGERPRINT_FORMAT_VERSION,
        MAX_FINGERPRINT_BYTES,
    )?;
    match Header::check_name(header.algorithm.as_ref(), FINGERPRINT_ALGORITHM) {
        NameCheck::Supported => {}
        NameCheck::Unsupported(found) => return Err(CompareError::UnknownAlgorithm { found }),
        NameCheck::Missing => {
            return Err(CompareError::SchemaViolation {
                what,
                detail: "missing or non-string \"algorithm\"".into(),
            });
        }
    }
    match Header::check_name(header.profile.as_ref(), NORMALIZATION_PROFILE) {
        NameCheck::Supported => {}
        NameCheck::Unsupported(found) => return Err(CompareError::UnknownProfile { found }),
        NameCheck::Missing => {
            return Err(CompareError::SchemaViolation {
                what,
                detail: "missing or non-string \"profile\"".into(),
            });
        }
    }
    let fp: Fingerprint = typed(bytes, what)?;
    if !is_sha256_hex(&fp.fingerprint) {
        return Err(CompareError::SchemaViolation {
            what,
            detail: "\"fingerprint\" is not a lowercase hex SHA-256 digest".into(),
        });
    }
    if !is_capture_id(&fp.capture_id) {
        return Err(CompareError::SchemaViolation {
            what,
            detail: "\"capture_id\" is not a capture ID (cap- and 16 lowercase hex digits)".into(),
        });
    }
    Ok(fp)
}

/// Compares two fingerprints.
///
/// # Errors
///
/// [`CompareError::Incompatible`] when the algorithms or profiles differ and
/// [`CompareError::OptionsMismatch`] when the normalization options differ: such digests
/// are not comparable.
pub fn compare_fingerprints(
    left: &Fingerprint,
    right: &Fingerprint,
) -> Result<FingerprintComparison, CompareError> {
    if left.algorithm != right.algorithm {
        return Err(CompareError::Incompatible {
            detail: "the fingerprints use different algorithms",
            capture_id: None,
        });
    }
    if left.profile != right.profile {
        return Err(CompareError::Incompatible {
            detail: "the fingerprints use different normalization profiles",
            capture_id: None,
        });
    }
    if left.options != right.options {
        return Err(CompareError::OptionsMismatch {
            expected: left.options,
            found: right.options,
        });
    }
    Ok(FingerprintComparison {
        equal: left.fingerprint == right.fingerprint,
        left: left.fingerprint.clone(),
        right: right.fingerprint.clone(),
        coverage_limited: left.partial || right.partial,
    })
}

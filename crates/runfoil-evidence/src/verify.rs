//! Verification (`runfoil-verify/1`).

use std::borrow::Cow;
use std::io;
use std::path::Path;

use runfoil_core::digest;
use runfoil_core::ids;
use runfoil_core::io::{ReadError, read_bounded};
use runfoil_core::model::{CaptureCompleteness, EvidenceDocument, ParseCompleteness};
use runfoil_core::text;
use runfoil_core::version::{VERIFY_FORMAT, VERIFY_FORMAT_VERSION};
use serde::{Deserialize, Serialize};

use crate::codec::{parse_evidence_observed, to_persisted_json};
use crate::error::{ErrorClass, ErrorSink, VerifyError};
use crate::manifest::{
    MAX_MANIFEST_BYTES, Manifest, len_u64, manifest_path_for, oversized_manifest,
    parse_manifest_observed,
};
use crate::structure::{check_manifest_consistency, is_code, validate_into};

/// Default maximum evidence size accepted by callers that have no better bound (1 GiB).
pub const DEFAULT_MAX_EVIDENCE_BYTES: u64 = 1 << 30;

/// [`ProvenanceResult::basis`] for v1 manifests.
pub const PROVENANCE_BASIS: &str = "unkeyed_sha256_manifest";

/// [`ProvenanceResult::note`]: what a matching digest does and does not establish.
pub const PROVENANCE_NOTE: &str = "A matching unkeyed SHA-256 digest only shows that the \
evidence bytes are consistent with the supplied manifest. Anyone able to replace both files \
can produce another consistent pair; trusted origin or custody requires independent evidence.";

const MAX_DISPLAY_NAME_CHARS: usize = 255;

/// Overall verification status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    /// Integrity and structure both passed.
    Pass,
    /// At least one of integrity and structure did not pass.
    Fail,
}

/// Result of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// The check ran and passed.
    Pass,
    /// The check ran and failed, or its input was present but unusable.
    Fail,
    /// The check could not run (e.g. integrity without a manifest, structure without
    /// readable evidence).
    NotChecked,
}

/// Summary of the document's own completeness statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompletenessStatus {
    /// Capture and parse are both complete.
    Complete,
    /// Capture or parse is partial.
    Partial,
    /// Capture coverage is unknown and parse is complete.
    Unknown,
    /// No parseable document; completeness cannot be reported.
    NotChecked,
}

/// Provenance status. v1 manifests use an unkeyed digest, so origin is never established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvenanceStatus {
    /// Trusted origin or custody is not established by this verification.
    NotEstablished,
}

/// Facts about the evidence bytes that were verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceSubject {
    /// Base name of the evidence file (terminal-sanitized), when known.
    pub file: Option<String>,
    /// SHA-256 of the bytes verified, when they could be read.
    pub sha256: Option<String>,
    /// Length of the bytes verified, when they could be read.
    pub bytes: Option<u64>,
    /// Declared `format_version`, when it is a non-negative integer (shown even when
    /// unsupported).
    pub format_version: Option<u64>,
}

/// Facts about the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestSubject {
    /// Base name of the manifest file (terminal-sanitized), when known.
    pub file: Option<String>,
    /// Whether a manifest was found.
    pub present: bool,
    /// Declared `format_version`, when it is a non-negative integer.
    pub format_version: Option<u64>,
}

/// Byte integrity: the evidence bytes against the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegrityResult {
    /// `pass` only when the digest, the length and the recorded file name all match.
    pub status: CheckStatus,
    /// Digest recorded in the manifest.
    pub expected_sha256: Option<String>,
    /// Length recorded in the manifest.
    pub expected_bytes: Option<u64>,
    /// Whether the manifest's recorded file name equals the evidence file's base name.
    pub file_name_matches: Option<bool>,
}

/// Structural validity: schema, identifiers, relationships, accounting, manifest/document
/// consistency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StructureResult {
    /// Check status.
    pub status: CheckStatus,
    /// Events in the parsed document.
    pub events: Option<u64>,
    /// Process records in the parsed document.
    pub processes: Option<u64>,
}

/// Completeness copied from the document (never inferred by verification).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompletenessResult {
    /// Summary.
    pub status: CompletenessStatus,
    /// Capture coverage.
    pub capture: Option<CaptureCompleteness>,
    /// Parser coverage.
    pub parse: Option<ParseCompleteness>,
    /// Reason codes (only well-formed snake_case codes are copied).
    pub reasons: Vec<String>,
}

/// Provenance: always `not_established` for v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvenanceResult {
    /// Always `not_established`.
    pub status: ProvenanceStatus,
    /// Always [`PROVENANCE_BASIS`].
    pub basis: String,
    /// Always [`PROVENANCE_NOTE`].
    pub note: String,
}

/// Verification report, `runfoil-verify/1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyReport {
    /// Always `runfoil-verify`.
    pub format: String,
    /// Always 1.
    pub format_version: u32,
    /// `pass` only if integrity and structure both pass.
    pub status: VerifyStatus,
    /// The evidence that was verified.
    pub evidence: EvidenceSubject,
    /// The manifest used.
    pub manifest: ManifestSubject,
    /// Capture ID (from the document, else from the manifest), when syntactically valid.
    pub capture_id: Option<String>,
    /// Byte integrity.
    pub integrity: IntegrityResult,
    /// Structural validity.
    pub structure: StructureResult,
    /// Capture/parse completeness as declared by the document.
    pub completeness: CompletenessResult,
    /// Provenance (never established by an unkeyed digest).
    pub provenance: ProvenanceResult,
    /// Number of errors found, including errors beyond the retained list.
    pub errors_total: u64,
    /// Errors (at most [`crate::MAX_REPORTED_ERRORS`]), in check order.
    pub errors: Vec<VerifyError>,
}

impl VerifyReport {
    /// True when `status` is `pass`.
    pub fn is_pass(&self) -> bool {
        self.status == VerifyStatus::Pass
    }

    /// True when any retained error has `class`.
    pub fn has_class(&self, class: ErrorClass) -> bool {
        self.errors.iter().any(|e| e.class == class)
    }

    /// Recommended process exit code: 0 on pass; 2 when an input could not be read
    /// (operational error); 3 for every other verification failure.
    pub fn exit_code(&self) -> i32 {
        if self.is_pass() {
            0
        } else if self.errors.iter().any(|e| e.class.is_operational()) {
            2
        } else {
            3
        }
    }

    /// Pretty JSON plus a trailing newline (deterministic).
    pub fn to_json_bytes(&self) -> Vec<u8> {
        to_persisted_json(self).unwrap_or_default()
    }
}

/// Evidence input to the verifier.
pub(crate) enum EvidenceInput<'a> {
    Bytes(&'a [u8]),
    Unreadable(String),
}

/// Manifest input to the verifier.
pub(crate) enum ManifestInput<'a> {
    Absent,
    Unreadable(String),
    Oversized,
    Bytes(Cow<'a, [u8]>),
}

impl ManifestInput<'_> {
    pub(crate) fn is_absent(&self) -> bool {
        matches!(self, ManifestInput::Absent)
    }
}

/// Verifies evidence bytes against optional manifest bytes. Pure: opens no files.
///
/// `evidence_name` is the actual base name of the evidence file (a path is reduced to its
/// last `/`-separated component); it is compared with the name recorded in the manifest.
/// `manifest_name` is used only for display. `manifest_bytes = None` means no manifest
/// exists (`missing_manifest`).
pub fn verify_bytes(
    evidence_bytes: &[u8],
    evidence_name: &str,
    manifest_bytes: Option<&[u8]>,
    manifest_name: Option<&str>,
) -> VerifyReport {
    let manifest = match manifest_bytes {
        Some(b) => ManifestInput::Bytes(Cow::Borrowed(b)),
        None => ManifestInput::Absent,
    };
    verify_core(
        EvidenceInput::Bytes(evidence_bytes),
        Some(evidence_name),
        &manifest,
        manifest_name,
    )
    .0
}

/// Verifies an evidence file. Opens exactly two paths: `evidence` (at most `max_bytes`
/// bytes) and `manifest`, or [`manifest_path_for`]`(evidence)` when `manifest` is `None` (at
/// most [`MAX_MANIFEST_BYTES`]). No path recorded inside the manifest is ever opened.
pub fn verify_paths(evidence: &Path, manifest: Option<&Path>, max_bytes: u64) -> VerifyReport {
    let manifest_path = manifest
        .map(Path::to_path_buf)
        .unwrap_or_else(|| manifest_path_for(evidence));
    let manifest_input = read_manifest(&manifest_path);
    let name = file_name_of(evidence);
    let mname = file_name_of(&manifest_path);
    match read_bounded(evidence, max_bytes) {
        Ok(bytes) => {
            verify_core(
                EvidenceInput::Bytes(&bytes),
                name.as_deref(),
                &manifest_input,
                mname.as_deref(),
            )
            .0
        }
        Err(e) => {
            verify_core(
                EvidenceInput::Unreadable(evidence_read_message(&e)),
                name.as_deref(),
                &manifest_input,
                mname.as_deref(),
            )
            .0
        }
    }
}

pub(crate) fn file_name_of(p: &Path) -> Option<String> {
    p.file_name().map(|n| n.to_string_lossy().into_owned())
}

fn io_kind(e: &io::Error) -> String {
    e.kind().to_string()
}

/// Fixed-template message for an evidence read failure (no path text).
pub(crate) fn evidence_read_message(e: &ReadError) -> String {
    match e {
        ReadError::Unreadable(_, err) if err.kind() == io::ErrorKind::NotFound => {
            "evidence file does not exist".to_string()
        }
        ReadError::Unreadable(_, err) => {
            format!("evidence file cannot be read ({})", io_kind(err))
        }
        ReadError::TooLarge { max, .. } => {
            format!("evidence file exceeds the {max}-byte input limit")
        }
        ReadError::NotAFile(_) => "evidence path is not a regular file".to_string(),
    }
}

/// Reads a manifest path, classifying absence separately from read failures.
pub(crate) fn read_manifest(path: &Path) -> ManifestInput<'static> {
    match read_bounded(path, MAX_MANIFEST_BYTES) {
        Ok(b) => ManifestInput::Bytes(Cow::Owned(b)),
        Err(ReadError::Unreadable(_, e)) if e.kind() == io::ErrorKind::NotFound => {
            ManifestInput::Absent
        }
        Err(ReadError::Unreadable(_, e)) => {
            ManifestInput::Unreadable(format!("manifest cannot be read ({})", io_kind(&e)))
        }
        Err(ReadError::TooLarge { .. }) => ManifestInput::Oversized,
        Err(ReadError::NotAFile(_)) => {
            ManifestInput::Unreadable("manifest path is not a regular file".to_string())
        }
    }
}

fn display_name(name: &str) -> String {
    text::sanitize_terminal(&text::truncate_chars(name, MAX_DISPLAY_NAME_CHARS).0)
}

fn base_name(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

/// The verifier. Returns the report and, when the evidence parsed, the document parsed from
/// exactly the bytes that were hashed.
pub(crate) fn verify_core(
    evidence: EvidenceInput<'_>,
    evidence_name: Option<&str>,
    manifest: &ManifestInput<'_>,
    manifest_name: Option<&str>,
) -> (VerifyReport, Option<EvidenceDocument>) {
    let mut sink = ErrorSink::new();

    // Evidence readability.
    let bytes = match evidence {
        EvidenceInput::Bytes(b) => Some(b),
        EvidenceInput::Unreadable(msg) => {
            sink.push(VerifyError::new(ErrorClass::UnreadableInput, msg));
            None
        }
    };

    // Manifest.
    let mut integrity_status = CheckStatus::NotChecked;
    let mut manifest_version = None;
    let parsed_manifest: Option<Manifest> = match manifest {
        ManifestInput::Absent => {
            sink.push(VerifyError::new(
                ErrorClass::MissingManifest,
                "no manifest exists for this evidence file; the bundle is not committed",
            ));
            None
        }
        ManifestInput::Unreadable(msg) => {
            sink.push(VerifyError::at(
                ErrorClass::UnreadableInput,
                msg.clone(),
                "manifest:",
            ));
            integrity_status = CheckStatus::Fail;
            None
        }
        ManifestInput::Oversized => {
            sink.push(oversized_manifest());
            integrity_status = CheckStatus::Fail;
            None
        }
        ManifestInput::Bytes(b) => {
            let (observed, parsed) = parse_manifest_observed(b);
            manifest_version = observed;
            match parsed {
                Ok(m) => Some(m),
                Err(e) => {
                    sink.push(e);
                    integrity_status = CheckStatus::Fail;
                    None
                }
            }
        }
    };

    // Integrity.
    let actual_sha = bytes.map(digest::sha256_hex);
    let actual_len = bytes.map(|b| len_u64(b.len()));
    let mut file_name_matches = None;
    if let Some(m) = &parsed_manifest
        && let (Some(sha), Some(len)) = (&actual_sha, actual_len)
    {
        let before = sink.total();
        if m.evidence.bytes != len {
            sink.push(VerifyError::at(
                ErrorClass::LengthMismatch,
                format!(
                    "evidence is {len} bytes but the manifest records {} bytes",
                    m.evidence.bytes
                ),
                "manifest:/evidence/bytes",
            ));
        }
        if &m.evidence.sha256 != sha {
            sink.push(VerifyError::at(
                ErrorClass::HashMismatch,
                "SHA-256 of the evidence bytes differs from the manifest digest",
                "manifest:/evidence/sha256",
            ));
        }
        let matches = evidence_name.is_some_and(|n| base_name(n) == m.evidence.file);
        file_name_matches = Some(matches);
        if !matches {
            sink.push(VerifyError::at(
                ErrorClass::InconsistentMetadata,
                "the manifest records a different evidence file name than the file being verified",
                "manifest:/evidence/file",
            ));
        }
        integrity_status = if sink.total() == before {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        };
    }

    // Structure.
    let mut evidence_version = None;
    let mut structure_status = CheckStatus::NotChecked;
    let mut doc = None;
    if let Some(b) = bytes {
        let before = sink.total();
        let (observed, parsed) = parse_evidence_observed(b);
        evidence_version = observed;
        match parsed {
            Ok(d) => {
                validate_into(&d, &mut sink);
                if let Some(m) = &parsed_manifest {
                    check_manifest_consistency(m, &d, &mut sink);
                }
                doc = Some(d);
            }
            Err(e) => sink.push(e),
        }
        structure_status = if sink.total() == before {
            CheckStatus::Pass
        } else {
            CheckStatus::Fail
        };
    }

    let completeness = match &doc {
        Some(d) => {
            let c = &d.capture.completeness;
            let status = match (c.capture, c.parse) {
                (CaptureCompleteness::Complete, ParseCompleteness::Complete) => {
                    CompletenessStatus::Complete
                }
                (CaptureCompleteness::Partial, _) | (_, ParseCompleteness::Partial) => {
                    CompletenessStatus::Partial
                }
                (CaptureCompleteness::Unknown, ParseCompleteness::Complete) => {
                    CompletenessStatus::Unknown
                }
            };
            CompletenessResult {
                status,
                capture: Some(c.capture),
                parse: Some(c.parse),
                reasons: c.reasons.iter().filter(|r| is_code(r)).cloned().collect(),
            }
        }
        None => CompletenessResult {
            status: CompletenessStatus::NotChecked,
            capture: None,
            parse: None,
            reasons: Vec::new(),
        },
    };

    let capture_id = doc
        .as_ref()
        .map(|d| d.capture.capture_id.as_str())
        .filter(|c| ids::is_capture_id(c))
        .or_else(|| parsed_manifest.as_ref().map(|m| m.capture_id.as_str()))
        .filter(|c| ids::is_capture_id(c))
        .map(str::to_string);

    let status = if integrity_status == CheckStatus::Pass && structure_status == CheckStatus::Pass {
        VerifyStatus::Pass
    } else {
        VerifyStatus::Fail
    };
    let (errors, errors_total) = sink.into_parts();
    let report = VerifyReport {
        format: VERIFY_FORMAT.to_string(),
        format_version: VERIFY_FORMAT_VERSION,
        status,
        evidence: EvidenceSubject {
            file: evidence_name.map(|n| display_name(base_name(n))),
            sha256: actual_sha,
            bytes: actual_len,
            format_version: evidence_version,
        },
        manifest: ManifestSubject {
            file: manifest_name.map(|n| display_name(base_name(n))),
            present: !manifest.is_absent(),
            format_version: manifest_version,
        },
        capture_id,
        integrity: IntegrityResult {
            status: integrity_status,
            expected_sha256: parsed_manifest.as_ref().map(|m| m.evidence.sha256.clone()),
            expected_bytes: parsed_manifest.as_ref().map(|m| m.evidence.bytes),
            file_name_matches,
        },
        structure: StructureResult {
            status: structure_status,
            events: doc.as_ref().map(|d| len_u64(d.events.len())),
            processes: doc.as_ref().map(|d| len_u64(d.processes.len())),
        },
        completeness,
        provenance: ProvenanceResult {
            status: ProvenanceStatus::NotEstablished,
            basis: PROVENANCE_BASIS.to_string(),
            note: PROVENANCE_NOTE.to_string(),
        },
        errors_total,
        errors,
    };
    (report, doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_name_reduces_paths() {
        assert_eq!(base_name("a/b/c.json"), "c.json");
        assert_eq!(base_name("c.json"), "c.json");
        assert_eq!(base_name(""), "");
    }

    #[test]
    fn display_name_is_sanitized_and_bounded() {
        let n = display_name("ev\u{1b}[2J.json");
        assert!(!n.contains('\u{1b}'));
        let long = "x".repeat(1000);
        assert!(display_name(&long).chars().count() <= MAX_DISPLAY_NAME_CHARS + 1);
    }

    #[test]
    fn garbage_without_manifest() {
        let r = verify_bytes(b"not json", "e.json", None, None);
        assert_eq!(r.status, VerifyStatus::Fail);
        assert!(r.has_class(ErrorClass::MissingManifest));
        assert!(r.has_class(ErrorClass::MalformedEvidence));
        assert_eq!(r.integrity.status, CheckStatus::NotChecked);
        assert_eq!(r.structure.status, CheckStatus::Fail);
        assert_eq!(r.completeness.status, CompletenessStatus::NotChecked);
        assert_eq!(r.exit_code(), 3);
        assert!(!r.manifest.present);
    }
}

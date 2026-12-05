//! Detached manifest (`runfoil-manifest/1`).

use std::path::{Path, PathBuf};

use runfoil_core::digest;
use runfoil_core::ids;
use runfoil_core::model::{Completeness, EvidenceDocument, Producer};
use runfoil_core::version::{
    EVIDENCE_FORMAT, MANIFEST_FORMAT, MANIFEST_FORMAT_VERSION, MANIFEST_SUFFIX, TOOL_NAME,
    TOOL_VERSION,
};
use serde::{Deserialize, Serialize};

use crate::codec::{GateSpec, describe_serde_error, gate, to_persisted_json};
use crate::error::{ErrorClass, VerifyError};
use crate::structure::is_code;

/// Value of [`Manifest::digest_preimage`] for v1: the digest covers the exact bytes of the
/// evidence file as persisted, with no canonicalization.
pub const DIGEST_PREIMAGE: &str = "exact-file-bytes";

/// Largest manifest accepted, in bytes. A v1 manifest is well under 4 KiB; anything larger
/// is rejected as malformed before it is parsed.
pub const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

const MANIFEST_GATE: GateSpec = GateSpec {
    what: "manifest",
    format: MANIFEST_FORMAT,
    version: MANIFEST_FORMAT_VERSION as u64,
    malformed: ErrorClass::MalformedManifest,
    unsupported: ErrorClass::UnsupportedManifestVersion,
    location_prefix: "manifest:",
    scan_args: false,
};

/// Detached manifest, `runfoil-manifest/1`. Written next to the evidence file as
/// `<evidence file name>.manifest.json` (see [`manifest_path_for`]).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Always `runfoil-manifest`.
    pub format: String,
    /// Always 1 for manifests written by this build.
    pub format_version: u32,
    /// The evidence file this manifest commits.
    pub evidence: ManifestEvidence,
    /// Capture ID of the evidence document.
    pub capture_id: String,
    /// Number of events in the evidence document.
    pub event_count: u64,
    /// Number of process records in the evidence document.
    pub process_count: u64,
    /// Completeness copied from the evidence document.
    pub completeness: Completeness,
    /// Tool that wrote the manifest.
    pub producer: Producer,
    /// What the digest covers; always [`DIGEST_PREIMAGE`] in v1.
    pub digest_preimage: String,
}

/// Evidence file description inside a [`Manifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestEvidence {
    /// Base name of the evidence file when the bundle was written. This is data: verification
    /// compares it with the actual base name and never opens a path taken from it.
    pub file: String,
    /// SHA-256 (lowercase hex) of the exact evidence file bytes.
    pub sha256: String,
    /// Length of the evidence file in bytes.
    pub bytes: u64,
    /// Evidence format name (`runfoil-evidence`).
    pub format: String,
    /// Evidence format version.
    pub format_version: u32,
}

/// Default manifest path for an evidence path: the same directory, file name
/// `<evidence file name>.manifest.json`.
pub fn manifest_path_for(evidence: &Path) -> PathBuf {
    match evidence.file_name() {
        Some(name) => {
            let mut n = name.to_os_string();
            n.push(MANIFEST_SUFFIX);
            evidence.with_file_name(n)
        }
        None => {
            let mut s = evidence.as_os_str().to_os_string();
            s.push(MANIFEST_SUFFIX);
            PathBuf::from(s)
        }
    }
}

/// Builds the manifest for `evidence_bytes` (the exact bytes that are or will be persisted)
/// of `doc`, recording `evidence_file_name` (a base name) as data.
///
/// The manifest copies the document's capture ID, completeness and format fields as they
/// are. For a document whose copied fields are invalid (for example a capture ID without
/// capture-ID syntax, or unsorted completeness reasons), or for an invalid file name, the
/// result is a manifest that [`parse_manifest`] rejects. Use [`try_build_manifest`] to be
/// told instead.
pub fn build_manifest(
    evidence_bytes: &[u8],
    doc: &EvidenceDocument,
    evidence_file_name: &str,
) -> Manifest {
    manifest_for_digest(
        digest::sha256_hex(evidence_bytes),
        len_u64(evidence_bytes.len()),
        doc,
        evidence_file_name,
    )
}

/// [`build_manifest`] from the SHA-256 (lowercase hex) and length of the evidence bytes,
/// for a writer that computed them while streaming the bytes to disk.
pub(crate) fn manifest_for_digest(
    sha256: String,
    bytes: u64,
    doc: &EvidenceDocument,
    evidence_file_name: &str,
) -> Manifest {
    Manifest {
        format: MANIFEST_FORMAT.to_string(),
        format_version: MANIFEST_FORMAT_VERSION,
        evidence: ManifestEvidence {
            file: evidence_file_name.to_string(),
            sha256,
            bytes,
            format: doc.format.clone(),
            format_version: doc.format_version,
        },
        capture_id: doc.capture.capture_id.clone(),
        event_count: len_u64(doc.events.len()),
        process_count: len_u64(doc.processes.len()),
        completeness: doc.capture.completeness.clone(),
        producer: Producer {
            name: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
        },
        digest_preimage: DIGEST_PREIMAGE.to_string(),
    }
}

/// [`build_manifest`] that refuses to produce a manifest [`parse_manifest`] would reject:
/// the manifest is checked with exactly the rules `parse_manifest` applies, in the same
/// order: the size of its serialized form ([`serialize_manifest`]) against
/// [`MAX_MANIFEST_BYTES`] (a document with very many or very long completeness reason
/// codes can pass it), then the field rules (file base name, digest syntax, evidence format
/// name and version, capture-ID syntax, digest preimage, producer, completeness reason
/// codes sorted and unique). The first violation is returned as a
/// [`ErrorClass::MalformedManifest`] error, the same error `parse_manifest` gives for the
/// unchecked manifest.
pub fn try_build_manifest(
    evidence_bytes: &[u8],
    doc: &EvidenceDocument,
    evidence_file_name: &str,
) -> Result<Manifest, VerifyError> {
    let m = build_manifest(evidence_bytes, doc, evidence_file_name);
    check_built(&m, &serialize_manifest(&m))?;
    Ok(m)
}

/// The rules [`parse_manifest`] applies that a manifest built by this crate can break, in
/// `parse_manifest`'s order: the size of its serialized form `serialized` against
/// [`MAX_MANIFEST_BYTES`], then the field rules.
fn check_built(m: &Manifest, serialized: &[u8]) -> Result<(), VerifyError> {
    if len_u64(serialized.len()) > MAX_MANIFEST_BYTES {
        return Err(oversized_manifest());
    }
    check_fields(m)
}

pub(crate) fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Serializes a manifest: pretty JSON, LF newlines, one trailing `\n` (same conventions as
/// the evidence file). Returns an empty vector only if serialization fails, which cannot
/// happen for this type.
pub fn serialize_manifest(manifest: &Manifest) -> Vec<u8> {
    to_persisted_json(manifest).unwrap_or_default()
}

/// Parses and validates a manifest.
///
/// * larger than [`MAX_MANIFEST_BYTES`], not JSON, or `format`/`format_version` missing or
///   of the wrong JSON type → [`ErrorClass::MalformedManifest`];
/// * another format name or version → [`ErrorClass::UnsupportedManifestVersion`];
/// * typed structure (unknown fields, missing fields, wrong types) or field syntax
///   (digest, capture ID, file base name, preimage, reason codes) →
///   [`ErrorClass::MalformedManifest`].
pub fn parse_manifest(bytes: &[u8]) -> Result<Manifest, VerifyError> {
    parse_manifest_observed(bytes).1
}

/// The error for a manifest larger than [`MAX_MANIFEST_BYTES`].
pub(crate) fn oversized_manifest() -> VerifyError {
    VerifyError::at(
        ErrorClass::MalformedManifest,
        format!("manifest exceeds the {MAX_MANIFEST_BYTES}-byte limit"),
        "manifest:",
    )
}

/// [`parse_manifest`] that also returns the observed `format_version`.
pub(crate) fn parse_manifest_observed(
    bytes: &[u8],
) -> (Option<u64>, Result<Manifest, VerifyError>) {
    if len_u64(bytes.len()) > MAX_MANIFEST_BYTES {
        return (None, Err(oversized_manifest()));
    }
    let g = gate(bytes, &MANIFEST_GATE);
    if let Err(e) = g.result {
        return (g.observed_version, Err(e));
    }
    let parsed = serde_json::from_slice::<Manifest>(bytes)
        .map_err(|e| {
            VerifyError::at(
                ErrorClass::MalformedManifest,
                describe_serde_error(&e, "manifest"),
                "manifest:",
            )
        })
        .and_then(|m| check_fields(&m).map(|()| m));
    (g.observed_version, parsed)
}

fn malformed(msg: &str, pointer: &str) -> VerifyError {
    VerifyError::at(
        ErrorClass::MalformedManifest,
        msg.to_string(),
        format!("manifest:{pointer}"),
    )
}

/// True when `name` is a single path component usable as a file name.
pub(crate) fn is_base_name(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

/// The field rules of [`parse_manifest`] (everything it checks after the size limit and
/// the typed parse).
fn check_fields(m: &Manifest) -> Result<(), VerifyError> {
    if !is_base_name(&m.evidence.file) {
        return Err(malformed(
            "manifest evidence.file is not a plain file name",
            "/evidence/file",
        ));
    }
    if !digest::is_sha256_hex(&m.evidence.sha256) {
        return Err(malformed(
            "manifest evidence.sha256 is not 64 lowercase hex digits",
            "/evidence/sha256",
        ));
    }
    if m.evidence.format != EVIDENCE_FORMAT {
        return Err(malformed(
            "manifest evidence.format is not runfoil-evidence",
            "/evidence/format",
        ));
    }
    if m.evidence.format_version == 0 {
        return Err(malformed(
            "manifest evidence.format_version must be at least 1",
            "/evidence/format_version",
        ));
    }
    if !ids::is_capture_id(&m.capture_id) {
        return Err(malformed(
            "manifest capture_id does not have capture ID syntax",
            "/capture_id",
        ));
    }
    if m.digest_preimage != DIGEST_PREIMAGE {
        return Err(malformed(
            "manifest digest_preimage is not exact-file-bytes",
            "/digest_preimage",
        ));
    }
    if m.producer.name.is_empty() || m.producer.version.is_empty() {
        return Err(malformed(
            "manifest producer name and version must be non-empty",
            "/producer",
        ));
    }
    let reasons = &m.completeness.reasons;
    if !reasons.iter().all(|r| is_code(r)) {
        return Err(malformed(
            "manifest completeness reasons must be snake_case codes",
            "/completeness/reasons",
        ));
    }
    if !reasons.windows(2).all(|w| matches!(w, [a, b] if a < b)) {
        return Err(malformed(
            "manifest completeness reasons must be sorted and unique",
            "/completeness/reasons",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_path_is_suffixed_sibling() {
        assert_eq!(
            manifest_path_for(Path::new("/a/b/ev.json")),
            PathBuf::from("/a/b/ev.json.manifest.json")
        );
        assert_eq!(
            manifest_path_for(Path::new("ev.json")),
            PathBuf::from("ev.json.manifest.json")
        );
        assert_eq!(
            manifest_path_for(Path::new("dir/x")),
            PathBuf::from("dir/x.manifest.json")
        );
    }

    #[test]
    fn base_names() {
        assert!(is_base_name("evidence.json"));
        assert!(!is_base_name(""));
        assert!(!is_base_name("."));
        assert!(!is_base_name(".."));
        assert!(!is_base_name("../x"));
        assert!(!is_base_name("a\0b"));
    }

    #[test]
    fn size_limit_checked_before_parsing() {
        let big = vec![b' '; usize::try_from(MAX_MANIFEST_BYTES).unwrap() + 1];
        let e = parse_manifest(&big).unwrap_err();
        assert_eq!(e.class, ErrorClass::MalformedManifest);
        assert!(e.message.contains("limit"));
    }

    #[test]
    fn gate_classes() {
        assert_eq!(
            parse_manifest(b"{nope").unwrap_err().class,
            ErrorClass::MalformedManifest
        );
        assert_eq!(
            parse_manifest(br#"{"format":"runfoil-manifest","format_version":99}"#)
                .unwrap_err()
                .class,
            ErrorClass::UnsupportedManifestVersion
        );
        assert_eq!(
            parse_manifest(br#"{"format":"runfoil-manifest","format_version":1}"#)
                .unwrap_err()
                .class,
            ErrorClass::MalformedManifest
        );
        assert_eq!(
            parse_manifest(br#"{"format":"runfoil-manifest"}"#)
                .unwrap_err()
                .class,
            ErrorClass::MalformedManifest
        );
    }
}

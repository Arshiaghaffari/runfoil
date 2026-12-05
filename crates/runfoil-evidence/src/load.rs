//! Verified loading for analysis.

use std::fmt;
use std::path::Path;

use runfoil_core::io::{ReadError, read_bounded};
use runfoil_core::model::EvidenceDocument;
use serde::{Deserialize, Serialize};

use crate::manifest::manifest_path_for;
use crate::verify::{
    CheckStatus, EvidenceInput, VerifyReport, file_name_of, read_manifest, verify_core,
};

/// Verification status of evidence handed to analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationStatus {
    /// Integrity and structure passed for exactly the bytes that were parsed.
    Verified,
    /// No manifest exists and the caller explicitly allowed unverified evidence; structure
    /// passed, integrity was not checked. Must be shown as UNVERIFIED wherever results are
    /// presented.
    Unverified,
}

/// Evidence loaded for analysis.
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedEvidence {
    /// The document parsed from the verified bytes.
    pub doc: EvidenceDocument,
    /// SHA-256 of the bytes that were verified and parsed.
    pub sha256: String,
    /// Length of those bytes.
    pub bytes: u64,
    /// Full verification report for those bytes.
    pub report: VerifyReport,
    /// Verified, or explicitly allowed unverified.
    pub status: VerificationStatus,
}

/// Why evidence was not loaded.
#[derive(Debug)]
pub enum LoadError {
    /// The evidence file could not be read (missing, unreadable, not a regular file, or
    /// larger than `max_bytes`). Operational error.
    Read(ReadError),
    /// No manifest exists and unverified evidence was not allowed.
    MissingManifest(Box<VerifyReport>),
    /// Integrity or structure failed (always refused, even with `allow_unverified`).
    Rejected(Box<VerifyReport>),
}

impl LoadError {
    /// The verification report, when verification ran.
    pub fn report(&self) -> Option<&VerifyReport> {
        match self {
            LoadError::Read(_) => None,
            LoadError::MissingManifest(r) | LoadError::Rejected(r) => Some(r),
        }
    }

    /// Recommended process exit code: 2 for a read failure, 3 when analysis refused
    /// unverified or invalid evidence.
    pub fn exit_code(&self) -> i32 {
        match self {
            LoadError::Read(_) => 2,
            LoadError::MissingManifest(_) | LoadError::Rejected(_) => 3,
        }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoadError::Read(e) => write!(f, "{e}"),
            LoadError::MissingManifest(_) => f.write_str(
                "evidence has no manifest (not committed); refusing to analyze unverified \
                 evidence unless it is explicitly allowed",
            ),
            LoadError::Rejected(r) => {
                write!(f, "evidence failed verification; refusing to analyze it")?;
                if let Some(first) = r.errors.first() {
                    write!(f, ": {first}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for LoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LoadError::Read(e) => Some(e),
            _ => None,
        }
    }
}

/// Loads evidence for analysis.
///
/// Reads the evidence file **once** (refusing files larger than `max_bytes` before
/// allocating), verifies exactly those bytes against the manifest (`manifest`, or
/// [`manifest_path_for`]`(evidence)`), and returns the document parsed from those same
/// bytes. Failed integrity or structure is always refused. A missing manifest is refused
/// unless `allow_unverified`, in which case the document is returned with
/// [`VerificationStatus::Unverified`] provided its structure is valid.
pub fn load_for_analysis(
    evidence: &Path,
    manifest: Option<&Path>,
    allow_unverified: bool,
    max_bytes: u64,
) -> Result<LoadedEvidence, LoadError> {
    let bytes = read_bounded(evidence, max_bytes).map_err(LoadError::Read)?;
    let manifest_path = manifest
        .map(Path::to_path_buf)
        .unwrap_or_else(|| manifest_path_for(evidence));
    let manifest_input = read_manifest(&manifest_path);
    let name = file_name_of(evidence);
    let mname = file_name_of(&manifest_path);
    let (report, doc) = verify_core(
        EvidenceInput::Bytes(&bytes),
        name.as_deref(),
        &manifest_input,
        mname.as_deref(),
    );
    let sha256 = report.evidence.sha256.clone().unwrap_or_default();
    let len = report.evidence.bytes.unwrap_or_default();
    let doc = match doc {
        Some(d) if report.structure.status == CheckStatus::Pass => d,
        _ => return Err(LoadError::Rejected(Box::new(report))),
    };
    let status = if report.is_pass() {
        VerificationStatus::Verified
    } else if manifest_input.is_absent() {
        if !allow_unverified {
            return Err(LoadError::MissingManifest(Box::new(report)));
        }
        VerificationStatus::Unverified
    } else {
        return Err(LoadError::Rejected(Box::new(report)));
    };
    Ok(LoadedEvidence {
        doc,
        sha256,
        bytes: len,
        report,
        status,
    })
}

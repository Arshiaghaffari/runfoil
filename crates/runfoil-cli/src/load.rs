//! Verified evidence loading shared by every analysis command.
//!
//! Every command that consumes evidence goes through [`load_evidence`], which calls
//! [`runfoil_evidence::load_for_analysis`]: the evidence bytes are read once, verified
//! against the detached manifest, and parsed from those same bytes. Without a manifest the
//! command is refused (exit code 3) unless `--allow-unverified` was given; results are then
//! labeled UNVERIFIED on standard error and in every human-readable output.

use std::path::{Path, PathBuf};

use runfoil_core::limits::AnalysisLimits;
use runfoil_evidence::{
    DEFAULT_MAX_EVIDENCE_BYTES, LoadedEvidence, VerificationStatus, load_for_analysis,
    manifest_path_for,
};
use runfoil_runtime::{Runtime, reconstruct};

use crate::error::CliError;
use crate::output::{show_path, warn};

/// Evidence loaded for analysis plus its reconstructed runtime state.
#[derive(Debug, Clone)]
pub struct Analyzed {
    /// The verified (or explicitly unverified) evidence.
    pub loaded: LoadedEvidence,
    /// `runfoil_runtime::reconstruct` of the document.
    pub runtime: Runtime,
}

impl Analyzed {
    /// True when the evidence was loaded without a manifest (`--allow-unverified`).
    pub fn is_unverified(&self) -> bool {
        self.loaded.status == VerificationStatus::Unverified
    }
}

/// Loads `evidence` (with `manifest`, or the default `<evidence>.manifest.json`).
///
/// # Errors
///
/// `unreadable_input` (exit 2) when the evidence file, or a manifest that exists, cannot be
/// read (for example a FIFO, socket, device or directory: not a regular file), exactly as
/// `runfoil verify` reports it; `missing_manifest` (exit 3) without a manifest unless
/// `allow_unverified`; the first verification error class (exit 3) when integrity or
/// structure fails.
pub fn load_evidence(
    evidence: &Path,
    manifest: Option<&Path>,
    allow_unverified: bool,
) -> Result<LoadedEvidence, CliError> {
    let loaded = load_for_analysis(
        evidence,
        manifest,
        allow_unverified,
        DEFAULT_MAX_EVIDENCE_BYTES,
    )
    .map_err(|e| CliError::from_load(&e, evidence, manifest))?;
    if loaded.status == VerificationStatus::Unverified {
        warn(&unverified_statement(evidence));
    }
    Ok(loaded)
}

/// The files a command reads for one evidence input: the evidence and its manifest
/// (`manifest`, or the default `<evidence>.manifest.json`). An `-o` output may not replace
/// either of them ([`crate::output::ensure_not_an_input`]).
pub fn input_files(evidence: &Path, manifest: Option<&Path>) -> [PathBuf; 2] {
    let manifest = manifest
        .map(Path::to_path_buf)
        .unwrap_or_else(|| manifest_path_for(evidence));
    [evidence.to_path_buf(), manifest]
}

/// Loads evidence and reconstructs its runtime state with `limits`.
///
/// # Errors
///
/// As [`load_evidence`].
pub fn analyze(
    evidence: &Path,
    manifest: Option<&Path>,
    allow_unverified: bool,
    limits: &AnalysisLimits,
) -> Result<Analyzed, CliError> {
    let loaded = load_evidence(evidence, manifest, allow_unverified)?;
    let runtime = reconstruct(&loaded.doc, limits);
    Ok(Analyzed { loaded, runtime })
}

/// Fixed statement for evidence analyzed without a manifest.
pub fn unverified_statement(evidence: &Path) -> String {
    format!(
        "UNVERIFIED evidence {}: no manifest exists, so its integrity was not checked \
         (analyzed only because --allow-unverified was given)",
        show_path(evidence)
    )
}

/// Banner line placed at the top of human-readable output derived from unverified
/// evidence.
pub fn unverified_banner(evidence: &Path) -> String {
    format!("{}\n", unverified_statement(evidence))
}

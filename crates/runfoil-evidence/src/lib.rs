//! Runfoil evidence bundles: serialization, the detached SHA-256 manifest, the bundle commit
//! protocol, verification, and verified loading for analysis.
//!
//! An evidence *bundle* is two files in one directory:
//!
//! * `<name>` — the evidence document (`runfoil-evidence/1`), pretty-printed, hardened UTF-8
//!   JSON with LF newlines and exactly one trailing LF ([`serialize_evidence`]);
//! * `<name>.manifest.json` — the detached manifest (`runfoil-manifest/1`) recording the
//!   SHA-256 digest and byte length of the exact evidence file bytes, plus the capture ID,
//!   counts and completeness ([`Manifest`], [`manifest_path_for`]).
//!
//! The manifest is the commit point ([`write_bundle`]). [`verify_paths`] and
//! [`verify_bytes`] produce a [`VerifyReport`] (`runfoil-verify/1`) that keeps byte
//! integrity, structural validity, completeness and provenance separate.
//! [`load_for_analysis`] reads the evidence bytes once, verifies those bytes and parses those
//! same bytes, so a "verified" status always describes what analysis consumes.
//!
//! The exact preimage, file-name selection and what verification does and does not prove are
//! documented in `docs/INTEGRITY.md`.
#![forbid(unsafe_code)]

mod bundle;
mod codec;
mod error;
mod gate;
mod load;
mod manifest;
mod structure;
mod verify;

pub use bundle::{BundleError, BundleInfo, write_bundle};
pub use codec::{parse_evidence, serialize_evidence, try_serialize_evidence};
pub use error::{ErrorClass, MAX_REPORTED_ERRORS, VerifyError};
pub use gate::{
    MAX_ARG_ELEMENTS, MAX_ARG_NESTING, MAX_ARG_STRING_BYTES, MAX_COMPLETENESS_REASONS,
    MAX_EVENT_NOTES, MAX_LIVE_ARGV_ELEMENTS, MAX_LIVE_TRACER_OPTIONS,
};
pub use load::{LoadError, LoadedEvidence, VerificationStatus, load_for_analysis};
pub use manifest::{
    DIGEST_PREIMAGE, MAX_MANIFEST_BYTES, Manifest, ManifestEvidence, build_manifest,
    manifest_path_for, parse_manifest, serialize_manifest, try_build_manifest,
};
pub use runfoil_core::io::Overwrite;
pub use structure::{EVENT_NOTE_CODES, stop_reason_code, validate_structure};
pub use verify::{
    CheckStatus, CompletenessResult, CompletenessStatus, DEFAULT_MAX_EVIDENCE_BYTES,
    EvidenceSubject, IntegrityResult, ManifestSubject, PROVENANCE_BASIS, PROVENANCE_NOTE,
    ProvenanceResult, ProvenanceStatus, StructureResult, VerifyReport, VerifyStatus, verify_bytes,
    verify_paths,
};

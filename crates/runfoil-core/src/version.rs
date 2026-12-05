//! Format names and versions of every persisted or machine-readable contract.
//!
//! Each contract is versioned independently. A reader accepts exactly the versions listed
//! here and reports any other version as unsupported (never as a schema violation).

/// Tool name.
pub const TOOL_NAME: &str = "runfoil";
/// Tool version.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Evidence document format name.
pub const EVIDENCE_FORMAT: &str = "runfoil-evidence";
/// Evidence document format version.
pub const EVIDENCE_FORMAT_VERSION: u32 = 1;

/// Detached manifest format name.
pub const MANIFEST_FORMAT: &str = "runfoil-manifest";
/// Detached manifest format version.
pub const MANIFEST_FORMAT_VERSION: u32 = 1;
/// Suffix appended to the evidence file name to obtain the default manifest file name.
pub const MANIFEST_SUFFIX: &str = ".manifest.json";

/// Baseline format name.
pub const BASELINE_FORMAT: &str = "runfoil-baseline";
/// Baseline format version.
pub const BASELINE_FORMAT_VERSION: u32 = 1;

/// Fingerprint document format name.
pub const FINGERPRINT_FORMAT: &str = "runfoil-fingerprint";
/// Fingerprint document format version.
pub const FINGERPRINT_FORMAT_VERSION: u32 = 1;
/// Fingerprint algorithm identifier (see `docs/BASELINES.md`).
pub const FINGERPRINT_ALGORITHM: &str = "runfoil-fp/1";

/// Normalization profile identifier shared by diff, baseline and fingerprint.
pub const NORMALIZATION_PROFILE: &str = "runfoil-norm/1";

/// Redaction profile identifier.
pub const REDACTION_PROFILE: &str = "runfoil-redact/1";

/// Diff document format name.
pub const DIFF_FORMAT: &str = "runfoil-diff";
/// Diff document format version.
pub const DIFF_FORMAT_VERSION: u32 = 1;

/// Diagnosis document format name.
pub const DIAGNOSIS_FORMAT: &str = "runfoil-diagnosis";
/// Diagnosis document format version.
pub const DIAGNOSIS_FORMAT_VERSION: u32 = 1;

/// Rule catalog format name.
pub const RULES_FORMAT: &str = "runfoil-rules";
/// Rule catalog format version.
pub const RULES_FORMAT_VERSION: u32 = 1;

/// Graph document format name.
pub const GRAPH_FORMAT: &str = "runfoil-graph";
/// Graph document format version.
pub const GRAPH_FORMAT_VERSION: u32 = 1;

/// Verification result format name.
pub const VERIFY_FORMAT: &str = "runfoil-verify";
/// Verification result format version.
pub const VERIFY_FORMAT_VERSION: u32 = 1;

/// Native JSONL export schema identifier carried in every record.
pub const EXPORT_SCHEMA: &str = "runfoil-export/1";

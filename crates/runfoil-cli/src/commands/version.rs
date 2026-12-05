//! `runfoil version`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use runfoil_core::version as v;
use serde::Serialize;

use crate::cli::{TextJson, VersionArgs};
use crate::commands::{doctor, fingerprint};
use crate::error::{CliError, EXIT_OK};
use crate::output::{json_bytes, write_stdout};

/// Format name of `runfoil version --format json`.
pub const VERSION_FORMAT: &str = "runfoil-version";
/// Format version of `runfoil version --format json`.
pub const VERSION_FORMAT_VERSION: u32 = 1;

/// `runfoil-version/1`.
#[derive(Debug, Serialize)]
pub struct VersionDocument {
    /// Always [`VERSION_FORMAT`].
    pub format: &'static str,
    /// Always [`VERSION_FORMAT_VERSION`].
    pub format_version: u32,
    /// Tool name and version.
    pub tool: Tool,
    /// Every machine-readable or persisted format this build reads or writes, by name.
    pub formats: BTreeMap<&'static str, u32>,
    /// Native JSONL export schema identifier.
    pub export_schema: &'static str,
    /// Normalization profile shared by diff, fingerprint and baseline.
    pub normalization_profile: &'static str,
    /// Redaction profile applied before persistence.
    pub redaction_profile: &'static str,
    /// Capture-ID derivation profile (`capture.capture_id` is derived per this profile).
    pub capture_id_profile: &'static str,
    /// Fingerprint algorithm.
    pub fingerprint_algorithm: &'static str,
    /// Manifest digest algorithm.
    pub manifest_digest_algorithm: &'static str,
    /// Manifest digest preimage.
    pub manifest_digest_preimage: &'static str,
    /// Rule set version.
    pub ruleset_version: &'static str,
}

/// Tool identity.
#[derive(Debug, Serialize)]
pub struct Tool {
    /// `runfoil`.
    pub name: &'static str,
    /// Crate version.
    pub version: &'static str,
}

/// The version document of this build.
pub fn document() -> VersionDocument {
    let formats: BTreeMap<&'static str, u32> = [
        (v::EVIDENCE_FORMAT, v::EVIDENCE_FORMAT_VERSION),
        (v::MANIFEST_FORMAT, v::MANIFEST_FORMAT_VERSION),
        (v::VERIFY_FORMAT, v::VERIFY_FORMAT_VERSION),
        (v::DIAGNOSIS_FORMAT, v::DIAGNOSIS_FORMAT_VERSION),
        (v::RULES_FORMAT, v::RULES_FORMAT_VERSION),
        (v::GRAPH_FORMAT, v::GRAPH_FORMAT_VERSION),
        (v::DIFF_FORMAT, v::DIFF_FORMAT_VERSION),
        (v::FINGERPRINT_FORMAT, v::FINGERPRINT_FORMAT_VERSION),
        (v::BASELINE_FORMAT, v::BASELINE_FORMAT_VERSION),
        (
            runfoil_compare::BASELINE_INSPECTION_FORMAT,
            runfoil_compare::BASELINE_INSPECTION_FORMAT_VERSION,
        ),
        (
            runfoil_compare::BASELINE_COMPARISON_FORMAT,
            runfoil_compare::BASELINE_COMPARISON_FORMAT_VERSION,
        ),
        (
            runfoil_report::REPORT_FORMAT,
            runfoil_report::REPORT_FORMAT_VERSION,
        ),
        (
            runfoil_report::INSPECT_FORMAT,
            runfoil_report::INSPECT_FORMAT_VERSION,
        ),
        (
            fingerprint::COMPARISON_FORMAT,
            fingerprint::COMPARISON_FORMAT_VERSION,
        ),
        (doctor::DOCTOR_FORMAT, doctor::DOCTOR_FORMAT_VERSION),
        (VERSION_FORMAT, VERSION_FORMAT_VERSION),
    ]
    .into_iter()
    .collect();
    VersionDocument {
        format: VERSION_FORMAT,
        format_version: VERSION_FORMAT_VERSION,
        tool: Tool {
            name: v::TOOL_NAME,
            version: v::TOOL_VERSION,
        },
        formats,
        export_schema: v::EXPORT_SCHEMA,
        normalization_profile: v::NORMALIZATION_PROFILE,
        redaction_profile: v::REDACTION_PROFILE,
        capture_id_profile: runfoil_core::ids::CAPTURE_ID_PROFILE,
        fingerprint_algorithm: v::FINGERPRINT_ALGORITHM,
        manifest_digest_algorithm: "sha256",
        manifest_digest_preimage: runfoil_evidence::DIGEST_PREIMAGE,
        ruleset_version: runfoil_analysis::rules::RULESET_VERSION,
    }
}

/// Prints the version document.
pub fn run(args: &VersionArgs) -> Result<u8, CliError> {
    let d = document();
    let bytes = match args.format {
        TextJson::Json => json_bytes(&d)?,
        TextJson::Text => render_text(&d).into_bytes(),
    };
    write_stdout(&bytes)?;
    Ok(EXIT_OK)
}

/// Text rendering.
pub fn render_text(d: &VersionDocument) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{} {}", d.tool.name, d.tool.version);
    let _ = writeln!(o, "formats:");
    for (name, version) in &d.formats {
        let _ = writeln!(o, "  {name}/{version}");
    }
    let _ = writeln!(o, "export schema:          {}", d.export_schema);
    let _ = writeln!(o, "normalization profile:  {}", d.normalization_profile);
    let _ = writeln!(o, "redaction profile:      {}", d.redaction_profile);
    let _ = writeln!(o, "capture ID profile:     {}", d.capture_id_profile);
    let _ = writeln!(o, "fingerprint algorithm:  {}", d.fingerprint_algorithm);
    let _ = writeln!(
        o,
        "manifest digest:        {} over {}",
        d.manifest_digest_algorithm, d.manifest_digest_preimage
    );
    let _ = writeln!(o, "ruleset version:        {}", d.ruleset_version);
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_core_formats() {
        let d = document();
        assert_eq!(d.formats.get(v::EVIDENCE_FORMAT), Some(&1));
        assert_eq!(d.formats.get(v::MANIFEST_FORMAT), Some(&1));
        assert!(render_text(&d).contains("runfoil-evidence/1"));
        assert_eq!(d.capture_id_profile, "runfoil-capture-id/1");
        assert!(
            render_text(&d).contains("capture ID profile:     runfoil-capture-id/1\n"),
            "{}",
            render_text(&d)
        );
    }
}

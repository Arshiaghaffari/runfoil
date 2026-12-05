//! Evidence serialization and the version-gated parser.

use runfoil_core::model::EvidenceDocument;
use runfoil_core::version::{EVIDENCE_FORMAT, EVIDENCE_FORMAT_VERSION};
use serde_json::error::Category;

use crate::error::{ErrorClass, VerifyError};
pub(crate) use crate::gate::{GateSpec, gate};

/// Serializes `doc` to its persisted form: pretty-printed, hardened UTF-8 JSON (two-space
/// indent, LF newlines) followed by exactly one `\n`
/// ([`runfoil_core::json::to_pretty_bytes`]). Hardening writes every DEL, C1 control and
/// Unicode format character (bidi overrides, zero-width and tag characters, ...) inside a
/// string as a `\uXXXX` escape, so the file never contains them raw; parsing yields the
/// same values. Field order is fixed by the model and every collection is a `Vec` in
/// document order, so the output is deterministic.
///
/// Serialization of the evidence model cannot fail (no maps, no floats, no custom
/// serializers). Should it ever fail, an empty vector is returned; an empty file never
/// parses or verifies. Use [`try_serialize_evidence`] to observe the error instead.
pub fn serialize_evidence(doc: &EvidenceDocument) -> Vec<u8> {
    try_serialize_evidence(doc).unwrap_or_default()
}

/// Like [`serialize_evidence`] but returns the serializer error instead of an empty vector.
pub fn try_serialize_evidence(doc: &EvidenceDocument) -> Result<Vec<u8>, serde_json::Error> {
    to_persisted_json(doc)
}

/// Pretty, hardened JSON plus a single trailing LF: the encoding of every file this crate
/// writes (evidence, manifest, verification report).
pub(crate) fn to_persisted_json<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, serde_json::Error> {
    runfoil_core::json::to_pretty_bytes(v)
}

/// Parses persisted evidence bytes.
///
/// Order of checks (each failure stops parsing):
///
/// 1. JSON syntax (including UTF-8 validity, trailing garbage and nesting depth) and a
///    top-level object → [`ErrorClass::MalformedEvidence`]. Duplicate top-level `format` or
///    `format_version` keys are also malformed.
/// 2. Version gate, before any typed deserialization: `format` must be a string and
///    `format_version` an integer, else [`ErrorClass::MalformedEvidence`]; a different format
///    name or version → [`ErrorClass::UnsupportedEvidenceVersion`] (never a schema
///    violation). The gate never builds the two fields' values when they are arrays,
///    objects or long strings, so their size costs no memory.
/// 3. Ceilings, checked in the same streaming pass without building anything: a JSON array
///    inside an event's `args` with more than [`crate::MAX_ARG_ELEMENTS`] elements, or a
///    string there longer than [`crate::MAX_ARG_STRING_BYTES`] bytes →
///    [`ErrorClass::SchemaViolation`] (location `/events/<i>/args`); then an event with more
///    than [`crate::MAX_EVENT_NOTES`] notes or a note longer than 64 bytes
///    (`/events/<i>/notes`), more than [`crate::MAX_COMPLETENESS_REASONS`] completeness
///    reasons or a reason longer than 64 bytes, more than [`crate::MAX_LIVE_ARGV_ELEMENTS`]
///    live `argv` entries or [`crate::MAX_LIVE_TRACER_OPTIONS`] live `tracer_options` →
///    [`ErrorClass::SchemaViolation`]. All before typed deserialization allocates anything
///    for them.
/// 4. Persisted limits, checked after the same pass: more events, processes or warnings
///    than the document's `limits.max_events`, `max_processes` or `max_warnings`, an
///    argument array wider than its `limits.max_elements`, or more `exec_events` entries
///    (over all processes) than events → [`ErrorClass::InconsistentMetadata`], the finding
///    [`crate::validate_structure`] would report, without building the document.
/// 5. Typed deserialization with `deny_unknown_fields` (duplicate keys are rejected) →
///    [`ErrorClass::SchemaViolation`].
///
/// Relationship checks are separate: see [`crate::validate_structure`].
pub fn parse_evidence(bytes: &[u8]) -> Result<EvidenceDocument, VerifyError> {
    parse_evidence_observed(bytes).1
}

/// [`parse_evidence`] that also returns the observed `format_version` (when it is a
/// non-negative integer), so a report can show which version was rejected.
pub(crate) fn parse_evidence_observed(
    bytes: &[u8],
) -> (Option<u64>, Result<EvidenceDocument, VerifyError>) {
    let gate = gate(bytes, &EVIDENCE_GATE);
    if let Err(e) = gate.result {
        return (gate.observed_version, Err(e));
    }
    if let Some(e) = gate.arg_violation {
        return (gate.observed_version, Err(e));
    }
    let parsed = serde_json::from_slice::<EvidenceDocument>(bytes).map_err(|e| {
        let class = match e.classify() {
            Category::Syntax | Category::Eof | Category::Io => ErrorClass::MalformedEvidence,
            Category::Data => ErrorClass::SchemaViolation,
        };
        VerifyError::new(class, describe_serde_error(&e, "evidence"))
    });
    (gate.observed_version, parsed)
}

pub(crate) const EVIDENCE_GATE: GateSpec = GateSpec {
    what: "evidence",
    format: EVIDENCE_FORMAT,
    version: EVIDENCE_FORMAT_VERSION as u64,
    malformed: ErrorClass::MalformedEvidence,
    unsupported: ErrorClass::UnsupportedEvidenceVersion,
    location_prefix: "",
    scan_args: true,
};

/// Describes a serde_json error without echoing input text. serde_json messages may quote
/// input values or unknown keys, so only the error *kind* is kept (plus a field name from
/// the format itself for missing/duplicate fields) and the line/column position.
pub(crate) fn describe_serde_error(e: &serde_json::Error, what: &str) -> String {
    let msg = e.to_string();
    let schema_field = || -> Option<&str> {
        let start = msg.find('`')?;
        let rest = msg.get(start + 1..)?;
        let end = rest.find('`')?;
        let name = rest.get(..end)?;
        let ok = !name.is_empty()
            && name.len() <= 40
            && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        ok.then_some(name)
    };
    let kind = match e.classify() {
        Category::Syntax | Category::Io => "is not valid JSON".to_string(),
        Category::Eof => "ends unexpectedly".to_string(),
        Category::Data => {
            if msg.starts_with("missing field") {
                match schema_field() {
                    Some(f) => format!("is missing required field `{f}`"),
                    None => "is missing a required field".to_string(),
                }
            } else if msg.starts_with("duplicate field") {
                match schema_field() {
                    Some(f) => format!("has duplicate field `{f}`"),
                    None => "has a duplicate field".to_string(),
                }
            } else if msg.starts_with("unknown field") {
                "has a field that is not part of the format".to_string()
            } else if msg.starts_with("unknown variant") {
                "has an unrecognized enumeration value".to_string()
            } else if msg.starts_with("invalid type") {
                "has a value of the wrong JSON type".to_string()
            } else if msg.starts_with("invalid value") {
                "has an out-of-range or invalid value".to_string()
            } else if msg.starts_with("invalid length") {
                "has an array of the wrong length".to_string()
            } else {
                "does not match the expected structure".to_string()
            }
        }
    };
    format!("{what} {kind} (line {}, column {})", e.line(), e.column())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class_of(bytes: &[u8]) -> ErrorClass {
        parse_evidence(bytes).unwrap_err().class
    }

    #[test]
    fn syntax_errors_are_malformed() {
        assert_eq!(class_of(b""), ErrorClass::MalformedEvidence);
        assert_eq!(class_of(b"{"), ErrorClass::MalformedEvidence);
        assert_eq!(class_of(b"[1,2]"), ErrorClass::MalformedEvidence);
        assert_eq!(class_of(b"\"x\""), ErrorClass::MalformedEvidence);
        assert_eq!(
            class_of(br#"{"format":"runfoil-evidence","format_version":1} trailing"#),
            ErrorClass::MalformedEvidence
        );
        assert_eq!(class_of(b"\xff\xfe"), ErrorClass::MalformedEvidence);
    }

    #[test]
    fn gate_missing_or_non_integer_version_is_malformed() {
        assert_eq!(class_of(b"{}"), ErrorClass::MalformedEvidence);
        assert_eq!(
            class_of(br#"{"format":"runfoil-evidence"}"#),
            ErrorClass::MalformedEvidence
        );
        assert_eq!(
            class_of(br#"{"format":"runfoil-evidence","format_version":"1"}"#),
            ErrorClass::MalformedEvidence
        );
        assert_eq!(
            class_of(br#"{"format":"runfoil-evidence","format_version":1.5}"#),
            ErrorClass::MalformedEvidence
        );
        assert_eq!(
            class_of(br#"{"format":7,"format_version":1}"#),
            ErrorClass::MalformedEvidence
        );
        // Duplicate gate keys are ambiguous.
        assert_eq!(
            class_of(br#"{"format":"runfoil-evidence","format":"x","format_version":1}"#),
            ErrorClass::MalformedEvidence
        );
    }

    #[test]
    fn gate_unknown_versions_are_unsupported_not_schema() {
        for v in ["0", "2", "99", "-1", "18446744073709551615"] {
            let doc = format!(r#"{{"format":"runfoil-evidence","format_version":{v},"x":1}}"#);
            assert_eq!(
                class_of(doc.as_bytes()),
                ErrorClass::UnsupportedEvidenceVersion,
                "{v}"
            );
        }
        assert_eq!(
            class_of(br#"{"format":"runfoil-manifest","format_version":1}"#),
            ErrorClass::UnsupportedEvidenceVersion
        );
    }

    #[test]
    fn gate_passes_then_schema_violation() {
        let e = parse_evidence(br#"{"format":"runfoil-evidence","format_version":1}"#).unwrap_err();
        assert_eq!(e.class, ErrorClass::SchemaViolation);
        assert!(
            e.message.contains("missing required field `capture`"),
            "{}",
            e.message
        );
    }

    #[test]
    fn observed_version_reported() {
        let g = gate(
            br#"{"format":"runfoil-evidence","format_version":2}"#,
            &EVIDENCE_GATE,
        );
        assert_eq!(g.observed_version, Some(2));
        assert!(g.result.is_err());
    }

    #[test]
    fn serde_descriptions_do_not_echo_input() {
        let bad =
            br#"{"format":"runfoil-evidence","format_version":1,"SECRET_KEY_x":"SECRET_VALUE"}"#;
        let e = parse_evidence(bad).unwrap_err();
        assert!(!e.message.contains("SECRET"), "{}", e.message);
    }
}

//! Validation of every JSON output that has a schema in `--schemas DIR`.

use crate::harness::{CheckResult, Doc};
use crate::util::sanitize;
use serde_json::Value;
use std::path::Path;

/// Schema kinds, the mission item whose outputs they cover, and a short description.
pub const KINDS: [(&str, u8, &str); 11] = [
    ("evidence", 1, "evidence documents"),
    ("manifest", 1, "manifests"),
    ("verify", 2, "verify reports (passing and failing)"),
    ("diff", 3, "diff documents"),
    ("baseline", 3, "baseline documents"),
    ("diagnosis", 4, "diagnosis documents"),
    ("report", 4, "report JSON documents"),
    ("rules", 4, "rule catalogs"),
    ("graph", 5, "graph JSON documents"),
    (
        "fingerprint",
        5,
        "fingerprint documents (standalone and both sides of comparisons)",
    ),
    ("export", 5, "export records (each JSONL line)"),
];

/// Validate the collected documents against `<dir>/<kind>.v1.schema.json`, one check per
/// kind. A missing schema file, an invalid schema or a kind without documents fails.
pub fn validate(dir: &Path, docs: &[Doc], replacements: &[(String, &str)]) -> Vec<CheckResult> {
    let mut out = Vec::new();
    for (kind, item, what) in KINDS {
        let file = format!("{kind}.v1.schema.json");
        let id = format!("S-{}", kind.to_uppercase());
        let description = format!("every one of the {what} produced validates against {file}");
        let result = validate_kind(&dir.join(&file), kind, docs);
        let (passed, evidence, reason) = match result {
            Ok(ev) => (true, ev, None),
            Err(r) => (false, String::new(), Some(sanitize(&r, replacements, 600))),
        };
        out.push(CheckResult {
            id,
            item,
            passed,
            description,
            evidence,
            reason,
        });
    }
    out
}

fn validate_kind(path: &Path, kind: &str, docs: &[Doc]) -> Result<String, String> {
    let text = crate::util::read_regular(path, crate::util::INPUT_LIMIT)
        .map_err(|e| format!("cannot read schema: {}", crate::util::read_error(&e)))?;
    let schema: Value =
        serde_json::from_slice(&text).map_err(|e| format!("schema is not JSON: {e}"))?;
    if !jsonschema::draft202012::meta::is_valid(&schema) {
        return Err("schema is not a valid draft 2020-12 schema".into());
    }
    let validator = jsonschema::draft202012::new(&schema)
        .map_err(|e| format!("cannot build a validator: {}", e.masked()))?;
    let mine: Vec<&Doc> = docs.iter().filter(|d| d.kind == kind).collect();
    if mine.is_empty() {
        return Err("no documents of this kind were produced (see the failed checks above)".into());
    }
    let mut failures = Vec::new();
    for d in &mine {
        if let Some(e) = validator.iter_errors(&d.value).next() {
            failures.push(format!(
                "{} at {}: {}",
                d.label,
                e.instance_path(),
                e.masked()
            ));
        }
    }
    if failures.is_empty() {
        Ok(format!("{} documents valid", mine.len()))
    } else {
        Err(format!(
            "{} of {} documents invalid: {}",
            failures.len(),
            mine.len(),
            failures.into_iter().take(3).collect::<Vec<_>>().join("; ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_and_reports_per_kind() {
        let dir = tempfile::tempdir().unwrap();
        let schema = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["format"],
            "properties": {"format": {"const": "runfoil-rules"}}
        });
        std::fs::write(dir.path().join("rules.v1.schema.json"), schema.to_string()).unwrap();
        let docs = vec![
            Doc {
                kind: "rules",
                label: "ok".into(),
                value: json!({"format": "runfoil-rules"}),
            },
            Doc {
                kind: "rules",
                label: "bad".into(),
                value: json!({"format": "secret-value-not-echoed"}),
            },
        ];
        let results = validate(dir.path(), &docs, &[]);
        assert_eq!(results.len(), KINDS.len());
        let rules = results.iter().find(|r| r.id == "S-RULES").unwrap();
        assert!(!rules.passed);
        let reason = rules.reason.as_deref().unwrap();
        assert!(reason.contains("1 of 2 documents invalid"), "{reason}");
        assert!(reason.contains("bad at /format"), "{reason}");
        assert!(!reason.contains("secret-value-not-echoed"), "{reason}");
        // Kinds without a schema file fail rather than pass silently.
        let evidence = results.iter().find(|r| r.id == "S-EVIDENCE").unwrap();
        assert!(!evidence.passed);
        let only_ok = validate(dir.path(), &docs[..1], &[]);
        assert!(only_ok.iter().find(|r| r.id == "S-RULES").unwrap().passed);
    }
}

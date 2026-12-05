//! `runfoil diagnose`.

use std::fmt::Write as _;

use runfoil_analysis::diagnose;
use runfoil_analysis::diagnosis::{Diagnosis, Finding, FindingKind};
use runfoil_core::ids::qualify;
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::model::Confidence;
use runfoil_core::text::{sanitize_terminal, truncate_chars};

use crate::cli::{DiagnoseArgs, TextJson};
use crate::error::{CliError, EXIT_OK};
use crate::load::{analyze, unverified_banner};
use crate::output::{json_bytes, word, write_stdout};

/// Maximum characters of one text field in the text rendering.
const MAX_FIELD_CHARS: usize = 2048;
/// Maximum items per list in the text rendering.
const MAX_LIST_ITEMS: usize = 64;

/// Diagnoses verified evidence.
pub fn run(args: &DiagnoseArgs) -> Result<u8, CliError> {
    let a = &args.input;
    let limits = AnalysisLimits::default();
    let an = analyze(
        &a.evidence,
        a.manifest.as_deref(),
        a.allow_unverified,
        &limits,
    )?;
    let d = diagnose(&an.loaded.doc, &an.runtime, &limits);
    let bytes = match args.format {
        TextJson::Json => json_bytes(&d)?,
        TextJson::Text => {
            let mut o = String::new();
            if an.is_unverified() {
                o.push_str(&unverified_banner(&a.evidence));
            }
            o.push_str(&render_text(&d));
            o.into_bytes()
        }
    };
    write_stdout(&bytes)?;
    Ok(EXIT_OK)
}

fn t(s: &str) -> String {
    sanitize_terminal(&truncate_chars(s, MAX_FIELD_CHARS).0)
}

fn list(o: &mut String, label: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(o, "    {label}:");
    for item in items.iter().take(MAX_LIST_ITEMS) {
        let _ = writeln!(o, "      - {}", t(item));
    }
    if items.len() > MAX_LIST_ITEMS {
        let _ = writeln!(
            o,
            "      ... {} more not shown",
            items.len().saturating_sub(MAX_LIST_ITEMS)
        );
    }
}

fn refs(capture_id: &str, events: &[String]) -> String {
    events
        .iter()
        .take(MAX_LIST_ITEMS)
        .map(|e| {
            if e.contains(':') {
                t(e)
            } else {
                t(&qualify(capture_id, e))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// Terminal rendering of a `runfoil-diagnosis/1` document. No colors; every untrusted
/// string is sanitized and bounded.
pub fn render_text(d: &Diagnosis) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "Runfoil diagnosis ({}/{}) capture {}",
        t(&d.format),
        d.format_version,
        t(&d.capture_id)
    );
    let _ = writeln!(
        o,
        "coverage   capture {}, parse {}{}",
        word(&d.coverage.capture),
        word(&d.coverage.parse),
        if d.coverage.reasons.is_empty() {
            String::new()
        } else {
            format!(" (reasons: {})", t(&d.coverage.reasons.join(", ")))
        }
    );
    let _ = writeln!(
        o,
        "ruleset    {}; {} findings{}",
        t(&d.ruleset_version),
        d.findings.len(),
        if d.suppressed.count > 0 {
            format!(
                ", {} not shown ({})",
                d.suppressed.count,
                t(d.suppressed.reason.as_deref().unwrap_or("-"))
            )
        } else {
            String::new()
        }
    );
    if d.findings.is_empty() {
        let _ = writeln!(o, "\nNo findings.");
    }
    for f in &d.findings {
        finding(&mut o, &d.capture_id, f);
    }
    o
}

/// The classification part of a finding's header line.
///
/// A finding of kind `diagnosis` states its observation and its root cause with separate
/// confidence classes, `severity <s>, observation <c>, root cause <r>` (for example
/// `severity high, observation verified, root cause correlated`), so the observation's
/// `verified` is never read as a verified root cause. Other findings keep
/// `severity <s>, confidence <c>`. A diagnosis without a root-cause statement (not produced
/// by the rule engine) shows the root cause as `unknown`.
pub fn classification(f: &Finding) -> String {
    match f.kind {
        FindingKind::Diagnosis => format!(
            "severity {}, observation {}, root cause {}",
            word(&f.severity),
            word(&f.confidence),
            f.root_cause
                .as_ref()
                .map(|rc| word(&rc.confidence))
                .unwrap_or_else(|| word(&Confidence::Unknown))
        ),
        FindingKind::Observation => format!(
            "severity {}, confidence {}",
            word(&f.severity),
            word(&f.confidence)
        ),
    }
}

fn finding(o: &mut String, capture_id: &str, f: &Finding) {
    let _ = writeln!(
        o,
        "\n#{} {} [{}] {}{}",
        f.rank,
        t(&f.id),
        word(&f.kind),
        classification(f),
        if f.coverage_limited {
            ", coverage-limited"
        } else {
            ""
        }
    );
    let _ = writeln!(o, "    {}", t(&f.title));
    let _ = writeln!(o, "    observation: {}", t(&f.statement));
    let _ = writeln!(o, "    target: {}", t(&f.target));
    let _ = writeln!(
        o,
        "    outcome: {}{}",
        f.outcome.as_ref().map(word).unwrap_or_else(|| "-".into()),
        f.errno
            .as_deref()
            .map(|e| format!(" ({})", t(e)))
            .unwrap_or_default()
    );
    if let Some(rc) = &f.root_cause {
        let _ = writeln!(
            o,
            "    root cause ({}): {}",
            word(&rc.confidence),
            t(&rc.statement)
        );
    }
    let _ = writeln!(o, "    why it matters: {}", t(&f.why_it_matters));
    let _ = writeln!(
        o,
        "    evidence ({} cited): {}",
        f.supporting_events_total,
        refs(capture_id, &f.supporting_events)
    );
    for s in f.symptoms.iter().take(MAX_LIST_ITEMS) {
        let _ = writeln!(
            o,
            "    symptom: {} [{}]",
            t(&s.statement),
            refs(capture_id, &s.events)
        );
    }
    list(o, "assumptions", &f.assumptions);
    list(o, "alternatives", &f.alternatives);
    list(o, "missing context", &f.missing_context);
    list(o, "next steps", &f.next_steps);
}

#[cfg(test)]
mod tests {
    use super::*;
    use runfoil_analysis::diagnosis::{Coverage, RootCause, Suppressed};
    use runfoil_core::{CaptureCompleteness, ParseCompleteness};

    fn sample_finding(kind: FindingKind, root_cause: Option<Confidence>) -> Finding {
        Finding {
            id: "RF-D002@e11".into(),
            rule_id: "RF-D002".into(),
            rule_version: 1,
            kind,
            title: "Missing configuration file: /etc/app/app.conf".into(),
            statement: "open of /etc/app/app.conf failed with ENOENT".into(),
            target: "/etc/app/app.conf".into(),
            outcome: None,
            errno: Some("ENOENT".into()),
            why_it_matters: "The program cannot read its configuration.".into(),
            severity: runfoil_core::model::Severity::High,
            confidence: Confidence::Verified,
            root_cause: root_cause.map(|confidence| RootCause {
                statement: "The missing file is the likely cause.".into(),
                confidence,
            }),
            supporting_events: vec!["e11".into()],
            supporting_events_total: 1,
            assumptions: Vec::new(),
            alternatives: Vec::new(),
            missing_context: Vec::new(),
            next_steps: Vec::new(),
            symptoms: Vec::new(),
            coverage_limited: false,
            rank: 1,
        }
    }

    /// RC-9: a diagnosis header states the observation confidence and the root-cause
    /// confidence separately, so `verified` cannot be read as a verified root cause.
    #[test]
    fn diagnosis_header_separates_observation_and_root_cause_confidence() {
        let mut o = String::new();
        let f = sample_finding(FindingKind::Diagnosis, Some(Confidence::Correlated));
        finding(&mut o, "cap-0123456789abcdef", &f);
        let header = o.lines().nth(1).unwrap();
        assert_eq!(
            header,
            "#1 RF-D002@e11 [diagnosis] severity high, observation verified, root cause correlated"
        );
        assert!(!header.contains("confidence verified"), "{header}");
        assert!(o.contains("    root cause (correlated): The missing file"));

        let mut f = sample_finding(FindingKind::Diagnosis, Some(Confidence::Hypothesis));
        f.coverage_limited = true;
        assert_eq!(
            classification(&f),
            "severity high, observation verified, root cause hypothesis"
        );
        let mut o = String::new();
        finding(&mut o, "cap-0123456789abcdef", &f);
        assert!(o.contains(
            "[diagnosis] severity high, observation verified, root cause hypothesis, \
             coverage-limited"
        ));
        let f = sample_finding(FindingKind::Diagnosis, None);
        assert_eq!(
            classification(&f),
            "severity high, observation verified, root cause unknown"
        );
    }

    /// Findings of other kinds keep `severity <s>, confidence <c>`.
    #[test]
    fn observation_header_keeps_a_single_confidence() {
        let mut f = sample_finding(FindingKind::Observation, None);
        f.severity = runfoil_core::model::Severity::Info;
        let mut o = String::new();
        finding(&mut o, "cap-0123456789abcdef", &f);
        assert_eq!(
            o.lines().nth(1).unwrap(),
            "#1 RF-D002@e11 [observation] severity info, confidence verified"
        );
    }

    #[test]
    fn empty_diagnosis_renders() {
        let d = Diagnosis {
            format: "runfoil-diagnosis".into(),
            format_version: 1,
            capture_id: "cap-0123456789abcdef".into(),
            ruleset_version: "1".into(),
            ranking_policy: String::new(),
            coverage: Coverage {
                capture: CaptureCompleteness::Complete,
                parse: ParseCompleteness::Complete,
                reasons: vec!["x\u{1b}[2J".into()],
            },
            findings: Vec::new(),
            suppressed: Suppressed {
                count: 0,
                reason: None,
            },
        };
        let s = render_text(&d);
        assert!(s.contains("No findings."));
        assert!(!s.contains('\u{1b}'));
    }
}

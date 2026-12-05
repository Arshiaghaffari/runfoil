//! Format-independent text pieces shared by the renderers. Every function that embeds
//! untrusted text takes the renderer's escape function.

use runfoil_analysis::diagnosis::FindingKind;
use runfoil_compare::{BaselineVariant, LAUNCHER_LABEL};
use runfoil_core::{ExitKind, ProcessExit, SourceSpan};
use runfoil_evidence::{CheckStatus, VerificationStatus};

use crate::model::{EvidenceRef, ProcessRow, ReportFinding, VariantRow};
use crate::util::name;

/// Executable label of a process whose last successful exec ran an image that is not known
/// (the label the process graph uses for it).
pub(crate) const UNKNOWN_IMAGE: &str = "? (image unknown)";

/// Escape function of one output format.
pub(crate) type Esc = fn(&str) -> String;

/// `line 11`, `lines 14, 21`, or `no source line` (numbers only: safe in every format).
pub(crate) fn lines_text(spans: &[SourceSpan]) -> String {
    match spans {
        [] => "no source line".to_string(),
        [one] => format!("line {}", one.line),
        many => format!(
            "lines {}",
            many.iter()
                .map(|s| s.line.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// `line:byte_start-byte_end` spans joined with `, ` (numbers only).
pub(crate) fn spans_text(spans: &[SourceSpan]) -> String {
    if spans.is_empty() {
        return "none".to_string();
    }
    spans
        .iter()
        .map(|s| format!("{}:{}-{}", s.line, s.byte_start, s.byte_end))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `cap-…:e11 (line 11)`, or `… (not found in this evidence)`.
pub(crate) fn ref_text(r: &EvidenceRef, id: Esc) -> String {
    if r.resolved {
        format!("{} ({})", id(&r.reference), lines_text(&r.source))
    } else {
        format!("{} (not found in this evidence)", id(&r.reference))
    }
}

/// Process termination.
pub(crate) fn exit_text(x: Option<&ProcessExit>, esc: Esc) -> String {
    match x {
        None => "no exit record".to_string(),
        Some(x) => {
            let core = if x.core_dumped { " (core dumped)" } else { "" };
            match x.kind {
                ExitKind::Exited => match x.code {
                    Some(c) => format!("exited {c}{core}"),
                    None => format!("exited{core}"),
                },
                ExitKind::Killed => format!(
                    "killed by {}{core}",
                    x.signal.as_deref().map_or_else(|| "?".to_string(), esc)
                ),
                ExitKind::Unknown => format!("unknown termination{core}"),
            }
        }
    }
}

/// `failed ENOENT`, `completed`, `-`.
pub(crate) fn outcome_text(
    outcome: Option<runfoil_core::Outcome>,
    errno: Option<&str>,
    esc: Esc,
) -> String {
    match (outcome, errno) {
        (Some(o), Some(e)) => format!("{} {}", name(&o), esc(e)),
        (Some(o), None) => name(&o),
        (None, Some(e)) => esc(e),
        (None, None) => "-".to_string(),
    }
}

/// Actor role, with the launcher label for the empty role.
pub(crate) fn actor_text(a: &str, esc: Esc) -> String {
    if a.is_empty() {
        LAUNCHER_LABEL.to_string()
    } else {
        esc(a)
    }
}

/// Compared outcomes with their first references.
pub(crate) fn variants_text(v: &[VariantRow], esc: Esc, id: Esc) -> String {
    if v.is_empty() {
        return "none".to_string();
    }
    v.iter()
        .map(|r| {
            let mut s = format!(
                "{} x{}",
                outcome_text(Some(r.outcome), r.errno.as_deref(), esc),
                r.count
            );
            if !r.refs.is_empty() {
                s.push_str(" (");
                s.push_str(&r.refs.iter().map(|x| id(x)).collect::<Vec<_>>().join(", "));
                if r.refs_not_shown > 0 {
                    s.push_str(&format!(", {} more not shown", r.refs_not_shown));
                }
                s.push(')');
            } else if r.refs_not_shown > 0 {
                s.push_str(&format!(" ({} references not shown)", r.refs_not_shown));
            }
            s
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Baseline outcomes.
pub(crate) fn baseline_variants_text(v: &[BaselineVariant], esc: Esc) -> String {
    if v.is_empty() {
        return "none".to_string();
    }
    v.iter()
        .map(|b| {
            format!(
                "{} (seen in {})",
                outcome_text(Some(b.outcome), b.errno.as_deref(), esc),
                b.seen_in
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Exit statuses joined with `, `, or `none`.
pub(crate) fn statuses_text(v: &[String], esc: Esc) -> String {
    if v.is_empty() {
        "none".to_string()
    } else {
        esc(&v.join(", "))
    }
}

/// `VERIFIED` / `UNVERIFIED`.
pub(crate) fn status_word(s: VerificationStatus) -> &'static str {
    match s {
        VerificationStatus::Verified => "VERIFIED",
        VerificationStatus::Unverified => "UNVERIFIED",
    }
}

/// `pass`, `fail`, `not checked`.
pub(crate) fn check_text(s: CheckStatus) -> &'static str {
    match s {
        CheckStatus::Pass => "pass",
        CheckStatus::Fail => "fail",
        CheckStatus::NotChecked => "not checked",
    }
}

/// `yes` / `no`.
pub(crate) fn yes_no(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// `value` or `-`.
pub(crate) fn opt_text(v: Option<&str>, esc: Esc) -> String {
    v.map_or_else(|| "-".to_string(), esc)
}

/// Executable cell of a process row: the image, [`UNKNOWN_IMAGE`] when the process ran a
/// successful exec whose image is not known ([`ProcessRow::image_unknown`]), or `-` when no
/// successful exec of its own was observed. Never empty.
pub(crate) fn executable_text(row: &ProcessRow, esc: Esc) -> String {
    match row.executable.as_deref() {
        Some(x) => esc(x),
        None if row.image_unknown => esc(UNKNOWN_IMAGE),
        None => "-".to_string(),
    }
}

/// Sentence that follows "Severity and confidence are independent." in the Markdown and HTML
/// findings introductions.
pub(crate) const DIAGNOSIS_CLASSES_NOTE: &str = "A diagnosis states the confidence of its \
     observation and the confidence of its root cause separately.";

/// `Diagnosis` / `Observation`.
pub(crate) fn kind_title(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::Diagnosis => "Diagnosis",
        FindingKind::Observation => "Observation",
    }
}

/// Label of a finding's own `confidence` in the Markdown and HTML field lists: `Observation
/// confidence` for a diagnosis, whose root cause carries its own confidence, else
/// `Confidence`.
pub(crate) fn confidence_label(kind: FindingKind) -> &'static str {
    match kind {
        FindingKind::Diagnosis => "Observation confidence",
        FindingKind::Observation => "Confidence",
    }
}

/// The severity and confidence classes of a finding, as every renderer's one-line finding
/// header states them. A `diagnosis` names the confidence of its observation (the finding's
/// own `confidence`) and of its root cause separately, so that a verified observation is not
/// read as a verified cause: `severity high, observation verified, root cause correlated`.
/// Any other finding: `severity info, confidence verified`. Only fixed enum words; safe in
/// every output format.
pub(crate) fn classes_text(f: &ReportFinding) -> String {
    match f.kind {
        FindingKind::Diagnosis => format!(
            "severity {}, observation {}, root cause {}",
            name(&f.severity),
            name(&f.confidence),
            f.root_cause
                .as_ref()
                .map_or_else(|| "not stated".to_string(), |rc| name(&rc.confidence))
        ),
        FindingKind::Observation => format!(
            "severity {}, confidence {}",
            name(&f.severity),
            name(&f.confidence)
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(line: u64) -> SourceSpan {
        SourceSpan {
            line,
            byte_start: line * 10,
            byte_end: line * 10 + 5,
        }
    }

    #[test]
    fn lines_and_spans() {
        assert_eq!(lines_text(&[]), "no source line");
        assert_eq!(lines_text(&[span(3)]), "line 3");
        assert_eq!(lines_text(&[span(3), span(9)]), "lines 3, 9");
        assert_eq!(spans_text(&[span(3), span(9)]), "3:30-35, 9:90-95");
        assert_eq!(spans_text(&[]), "none");
    }

    #[test]
    fn exits() {
        let esc: Esc = |s| format!("<{s}>");
        assert_eq!(exit_text(None, esc), "no exit record");
        let mut x = ProcessExit {
            kind: ExitKind::Killed,
            code: None,
            signal: Some("SIGSEGV".into()),
            core_dumped: true,
            event: "e9".into(),
        };
        assert_eq!(
            exit_text(Some(&x), esc),
            "killed by <SIGSEGV> (core dumped)"
        );
        x.kind = ExitKind::Exited;
        x.code = Some(3);
        x.core_dumped = false;
        assert_eq!(exit_text(Some(&x), esc), "exited 3");
    }
}

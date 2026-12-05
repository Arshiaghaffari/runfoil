//! Plain-text renderings for terminals. Every string that came from evidence or from a
//! baseline file goes through [`runfoil_core::text::sanitize_terminal`].

use std::fmt::Write as _;

use runfoil_core::text::sanitize_terminal;

use crate::baseline::{BaselineComparison, BaselineInspection, BaselineVariant, Deviation};
use crate::behavior::outcome_str;
use crate::diff::{Change, Diff, DiffSide, VariantRef};
use crate::fingerprint::Fingerprint;

/// Label printed for the empty actor (the traced root's launcher).
pub const LAUNCHER_LABEL: &str = "(launcher)";

fn actor(a: &str) -> String {
    if a.is_empty() {
        LAUNCHER_LABEL.to_string()
    } else {
        sanitize_terminal(a)
    }
}

fn list_text(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".to_string()
    } else {
        sanitize_terminal(&items.join(", "))
    }
}

fn outcome_text(outcome: runfoil_core::Outcome, errno: Option<&str>) -> String {
    match errno {
        Some(e) => format!("{} {}", outcome_str(outcome), sanitize_terminal(e)),
        None => outcome_str(outcome).to_string(),
    }
}

fn refs_text(v: &[VariantRef], counting: bool) -> String {
    v.iter()
        .map(|r| {
            let mut s = outcome_text(r.outcome, r.errno.as_deref());
            if counting {
                let _ = write!(s, " x{}", r.count);
            }
            if let Some(first) = r.events.first() {
                let _ = write!(s, " [{}]", sanitize_terminal(first));
            }
            s
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn baseline_text(v: &[BaselineVariant]) -> String {
    v.iter()
        .map(|b| {
            let mut s = outcome_text(b.outcome, b.errno.as_deref());
            if let (Some(min), Some(max)) = (b.count_min, b.count_max) {
                let _ = write!(s, " x{min}..{max}");
            }
            s
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn side_text(label: &str, s: &DiffSide) -> String {
    let coverage = if s.partial {
        let codes: Vec<&str> = s.notes.iter().map(|n| n.code.as_str()).collect();
        format!("partial: {}", sanitize_terminal(&codes.join(", ")))
    } else {
        "complete".to_string()
    };
    format!(
        "{label}: {} ({} events, {} behaviors, {coverage})\n",
        sanitize_terminal(&s.capture_id),
        s.event_count,
        s.behavior_count
    )
}

fn change_line(out: &mut String, sign: char, c: &Change, counting: bool) {
    let _ = write!(
        out,
        "{sign} {} {} {} by {}",
        c.kind,
        c.op,
        sanitize_terminal(&c.target),
        actor(&c.actor)
    );
    match (&c.left, &c.right) {
        (Some(l), Some(r)) => {
            let _ = write!(
                out,
                ": {} -> {}",
                refs_text(l, counting),
                refs_text(r, counting)
            );
        }
        (Some(v), None) | (None, Some(v)) => {
            let _ = write!(out, ": {}", refs_text(v, counting));
        }
        (None, None) => {}
    }
    if c.coverage_limited {
        out.push_str(" (coverage-limited)");
    }
    out.push('\n');
}

fn section<T>(
    out: &mut String,
    items: &[T],
    max_items: usize,
    mut each: impl FnMut(&mut String, &T),
) {
    for item in items.iter().take(max_items) {
        each(out, item);
    }
    if items.len() > max_items {
        let _ = writeln!(out, "  ... {} more", items.len().saturating_sub(max_items));
    }
}

/// Renders a diff; at most `max_items` lines per section.
pub fn render_diff_text(d: &Diff, max_items: usize) -> String {
    let counting = d.options.count_multiplicity;
    let mut out = String::new();
    let _ = writeln!(out, "diff {} ({})", d.profile, d.options.describe());
    out.push_str(&side_text("left ", &d.left));
    out.push_str(&side_text("right", &d.right));
    let s = &d.summary;
    let _ = writeln!(
        out,
        "added {}, removed {}, modified {}, unchanged {}, coverage-limited {}",
        s.added, s.removed, s.modified, s.unchanged, s.coverage_limited
    );
    section(&mut out, &d.added, max_items, |o, c| {
        change_line(o, '+', c, counting)
    });
    section(&mut out, &d.removed, max_items, |o, c| {
        change_line(o, '-', c, counting)
    });
    section(&mut out, &d.modified, max_items, |o, c| {
        change_line(o, '~', c, counting)
    });
    let changed: Vec<_> = d.exits.iter().filter(|e| e.changed).collect();
    section(&mut out, &changed, max_items, |o, e| {
        let _ = writeln!(
            o,
            "exit {}: {} -> {}",
            actor(&e.role),
            list_text(&e.left),
            list_text(&e.right)
        );
    });
    out
}

fn deviation_line(out: &mut String, d: &Deviation, counting: bool) {
    let _ = write!(
        out,
        "{} {} {} {} by {}",
        d.category.as_str(),
        d.kind,
        d.op,
        sanitize_terminal(&d.target),
        actor(&d.actor)
    );
    match (&d.baseline, &d.observed) {
        (Some(b), Some(o)) => {
            let _ = write!(
                out,
                ": baseline {} -> observed {}",
                baseline_text(b),
                refs_text(o, counting)
            );
        }
        (None, Some(o)) => {
            let _ = write!(out, ": observed {}", refs_text(o, counting));
        }
        (Some(b), None) => {
            let _ = write!(out, ": baseline {}", baseline_text(b));
        }
        (None, None) => {}
    }
    if d.coverage_limited {
        out.push_str(" (coverage-limited)");
    }
    out.push('\n');
}

/// Renders a baseline comparison; at most `max_items` deviation lines.
pub fn render_comparison_text(c: &BaselineComparison, max_items: usize) -> String {
    let counting = c.options.count_multiplicity;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "baseline {} (content {}, {} sources{})",
        sanitize_terminal(&c.baseline.name),
        sanitize_terminal(&c.baseline.content_sha256),
        c.baseline.source_count,
        if c.baseline.coverage_limited {
            ", coverage-limited"
        } else {
            ""
        }
    );
    out.push_str(&side_text("observed", &c.observed));
    let _ = writeln!(
        out,
        "deviations {} (coverage-limited {})",
        c.summary.deviations, c.summary.coverage_limited
    );
    section(&mut out, &c.deviations, max_items, |o, d| {
        deviation_line(o, d, counting);
    });
    section(&mut out, &c.exits, max_items, |o, e| {
        let _ = writeln!(
            o,
            "exit {}: baseline {} / observed {}",
            actor(&e.role),
            list_text(&e.baseline),
            list_text(&e.observed)
        );
    });
    out
}

/// Renders a baseline inspection; at most `max_items` lines per section.
pub fn render_inspection_text(i: &BaselineInspection, max_items: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "baseline {}", sanitize_terminal(&i.name));
    let _ = writeln!(
        out,
        "created {}",
        i.created_at
            .as_deref()
            .map_or_else(|| "(not recorded)".to_string(), sanitize_terminal)
    );
    let _ = writeln!(out, "profile {} ({})", i.profile, i.options.describe());
    let _ = writeln!(
        out,
        "content {} (verified)",
        sanitize_terminal(&i.content_sha256)
    );
    let _ = writeln!(out, "behaviors {}", i.behavior_count);
    // The content digest covers the behavior list only: the source records (and the capture
    // ID collision check that relies on them) are not protected by it.
    let _ = writeln!(
        out,
        "sources {} (not covered by the content digest)",
        i.sources.len()
    );
    section(&mut out, &i.sources, max_items, |o, s| {
        let _ = writeln!(
            o,
            "  {} evidence {} input {} ({} events{})",
            sanitize_terminal(&s.capture_id),
            sanitize_terminal(&s.evidence_sha256),
            sanitize_terminal(&s.input_sha256),
            s.event_count,
            if s.partial { ", partial" } else { "" }
        );
    });
    let _ = writeln!(out, "executions {}", i.executions.len());
    section(&mut out, &i.executions, max_items, |o, e| {
        let _ = writeln!(
            o,
            "  {} by {}",
            sanitize_terminal(&e.program),
            actor(&e.actor)
        );
    });
    for (label, list) in [
        ("dependencies", &i.dependencies),
        ("destinations", &i.destinations),
    ] {
        let _ = writeln!(out, "{label} {}", list.len());
        section(&mut out, list, max_items, |o, t| {
            let _ = writeln!(o, "  {}", sanitize_terminal(t));
        });
    }
    let _ = writeln!(out, "coverage limitations {}", i.coverage_limitations.len());
    let _ = writeln!(out, "operator trust: {}", i.trust.operator_trust);
    let _ = writeln!(out, "{}", i.trust.statement);
    out
}

/// Renders a fingerprint as one line plus coverage notes.
pub fn render_fingerprint_text(f: &Fingerprint) -> String {
    let mut out = format!(
        "{} {} ({} behaviors, {}, {})\n",
        f.algorithm,
        sanitize_terminal(&f.fingerprint),
        f.behavior_count,
        f.options.describe(),
        if f.partial { "partial" } else { "complete" }
    );
    for n in &f.notes {
        let _ = writeln!(out, "note: {}", sanitize_terminal(&n.message));
    }
    out
}

//! Terminal text view. No ANSI colors or other escape sequences are ever written; every
//! string from the report model passes [`sanitize_terminal`].

use std::fmt::Write as _;

use runfoil_core::text::sanitize_terminal;

use crate::common::{
    actor_text, baseline_variants_text, check_text, classes_text, executable_text, exit_text,
    opt_text, outcome_text, ref_text, status_word, statuses_text, variants_text, yes_no,
};
use crate::context::ReportContext;
use crate::model::{Report, ReportFinding};
use crate::util::name;

fn t(s: &str) -> String {
    sanitize_terminal(s)
}

/// Renders the readable terminal view of a report.
pub fn render_text(ctx: &ReportContext<'_>) -> String {
    let r = ctx.report();
    let mut o = String::new();
    header(&mut o, r);
    coverage(&mut o, r);
    processes(&mut o, r);
    findings(&mut o, r);
    if let Some(g) = &r.graph {
        let _ = writeln!(o, "\nGraph");
        let _ = writeln!(
            o,
            "  {} nodes, {} edges{}",
            g.nodes,
            g.edges,
            if g.truncated { " (truncated)" } else { "" }
        );
        for (k, v) in &g.edges_by_kind {
            let _ = writeln!(o, "  {:<24} {v}", t(k));
        }
    }
    baseline(&mut o, r);
    diff(&mut o, r);
    if let Some(f) = &r.fingerprint {
        let _ = writeln!(o, "\nFingerprint");
        let _ = writeln!(
            o,
            "  {} {} ({} behaviors{})",
            t(&f.algorithm),
            t(&f.fingerprint),
            f.behavior_count,
            if f.partial { ", coverage-limited" } else { "" }
        );
    }
    let _ = writeln!(o, "\nLimitations");
    for l in &r.limitations {
        let _ = writeln!(o, "  - [{}] {}", t(&l.code), t(&l.statement));
    }
    let _ = writeln!(o, "\nRecommended checks");
    for c in &r.recommended_checks.items {
        let _ = writeln!(o, "  - {}", t(c));
    }
    if r.recommended_checks.not_shown > 0 {
        let _ = writeln!(o, "  ... {} more not shown", r.recommended_checks.not_shown);
    }
    o
}

fn header(o: &mut String, r: &Report) {
    let v = &r.verification;
    let _ = writeln!(
        o,
        "Runfoil report ({}/{}) - {} {}",
        crate::REPORT_FORMAT,
        crate::REPORT_FORMAT_VERSION,
        t(&r.tool.name),
        t(&r.tool.version)
    );
    let _ = writeln!(o, "Capture        {}", t(&r.scope.capture_id));
    let _ = writeln!(
        o,
        "Verification   {}: integrity {}, structure {}, completeness {}, provenance {}",
        status_word(v.status),
        check_text(v.integrity.status),
        check_text(v.structure.status),
        name(&v.completeness.status),
        name(&v.provenance.status).replace('_', " ")
    );
    let _ = writeln!(o, "               {}", t(&v.statement));
    for e in &v.errors {
        let _ = writeln!(
            o,
            "               error {}: {}{}",
            name(&e.class),
            t(&e.message),
            e.location
                .as_deref()
                .map(|l| format!(" at {}", t(l)))
                .unwrap_or_default()
        );
    }
    if v.errors_not_shown > 0 {
        let _ = writeln!(
            o,
            "               ... {} more errors not shown",
            v.errors_not_shown
        );
    }
    let _ = writeln!(
        o,
        "Evidence       sha256 {} ({} bytes)",
        t(&r.scope.evidence_sha256),
        r.scope.evidence_bytes
    );
    let e = &r.environment;
    let _ = writeln!(
        o,
        "Source         {} {} (input sha256 {}, {} bytes)",
        name(&e.source_kind),
        opt_text(e.source_name.as_deref(), t),
        t(&r.scope.input_sha256),
        r.scope.input_bytes
    );
    let _ = writeln!(
        o,
        "Producer       {} {}{}",
        t(&e.producer.name),
        t(&e.producer.version),
        e.created_at
            .as_deref()
            .map(|c| format!(", created {}", t(c)))
            .unwrap_or_default()
    );
    if let Some(l) = &e.live {
        let _ = writeln!(
            o,
            "Live capture   {}/{} completion {}, wall time {} ms, child {}",
            t(&l.platform.os),
            t(&l.platform.arch),
            name(&l.completion),
            l.wall_time_ms,
            l.child_exit
                .as_ref()
                .map(|c| match (c.code, &c.signal) {
                    (Some(code), _) => format!("{} {code}", name(&c.kind)),
                    (None, Some(s)) => format!("{} {}", name(&c.kind), t(s)),
                    (None, None) => name(&c.kind),
                })
                .unwrap_or_else(|| "not observed".to_string())
        );
        let _ = writeln!(o, "Command        {}", t(&l.argv.join(" ")));
    }
    let _ = writeln!(
        o,
        "Timestamps     {}{}",
        name(&e.timestamp_format),
        match (&r.scope.first_timestamp, &r.scope.last_timestamp) {
            (Some(a), Some(b)) => format!(" (first {}, last {})", t(a), t(b)),
            _ => String::new(),
        }
    );
    let red = &e.redaction;
    let _ = writeln!(
        o,
        "Redaction      {} (payloads {}, env values {}, home paths {}; {} values replaced)",
        t(&red.profile),
        yes_no(red.payloads),
        yes_no(red.env_values),
        yes_no(red.home_paths),
        red.redacted_values
    );
    let _ = writeln!(o, "Scope          {}", t(&r.scope.statement));
}

fn coverage(o: &mut String, r: &Report) {
    let c = &r.coverage;
    let a = &c.accounting;
    let _ = writeln!(o, "\nParser coverage");
    let _ = writeln!(
        o,
        "  capture {}, parse {}{}",
        name(&c.capture),
        name(&c.parse),
        if c.reasons.is_empty() {
            String::new()
        } else {
            format!(" (reasons: {})", t(&c.reasons.join(", ")))
        }
    );
    let _ = writeln!(
        o,
        "  lines      {} input = {} blank + {} parsed + {} tracer message + {} malformed + {} dropped ({})",
        a.input_lines,
        a.blank_lines,
        a.lines_parsed,
        a.tracer_message_lines,
        a.lines_malformed,
        a.lines_dropped,
        if c.line_identity_holds {
            "identity holds"
        } else {
            "IDENTITY DOES NOT HOLD"
        }
    );
    let _ = writeln!(
        o,
        "  events     {} stored = {} complete + {} partial + {} unknown syscall; {} dropped; {} resumed pairs",
        a.events_total,
        a.events_complete,
        a.events_partial,
        a.events_unknown_syscall,
        a.events_dropped,
        a.resumed_pairs
    );
    let _ = writeln!(
        o,
        "  bytes      {} read of {}",
        a.bytes_read,
        a.input_bytes
            .map(|b| format!("{b} bytes"))
            .unwrap_or_else(|| "unknown size".to_string())
    );
    let _ = writeln!(
        o,
        "  warnings   {} total, {} retained{}",
        a.warnings_total,
        a.warnings_retained,
        if c.warning_codes.is_empty() {
            String::new()
        } else {
            format!(
                " ({})",
                c.warning_codes
                    .iter()
                    .map(|(k, v)| format!("{} x{v}", t(k)))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    );
    let _ = writeln!(
        o,
        "  stopped    {}{}",
        name(&a.stop_reason),
        if a.truncated {
            " (input truncated)"
        } else {
            ""
        }
    );
}

fn processes(o: &mut String, r: &Report) {
    let p = &r.processes;
    let _ = writeln!(o, "\nProcesses ({})", p.total);
    for row in &p.rows {
        let parent = match &row.parent {
            Some(pp) => format!(
                "parent {} ({}{})",
                t(pp),
                name(&row.parent_relation),
                row.parent_event
                    .as_deref()
                    .map(|e| format!(", {}", t(e)))
                    .unwrap_or_default()
            ),
            None => format!("parent unknown ({})", name(&row.parent_relation)),
        };
        let _ = writeln!(
            o,
            "  {:<6} pid {} gen {}  {}  {}  {}  events {}..{}{}",
            t(&row.id),
            row.pid,
            row.generation,
            parent,
            exit_text(row.exit.as_ref(), t),
            executable_text(row, t),
            t(&row.first_event),
            t(&row.last_event),
            row.role
                .as_deref()
                .map(|x| format!("  role {}", t(x)))
                .unwrap_or_default()
        );
    }
    if p.not_shown > 0 {
        let _ = writeln!(o, "  ... {} more not shown", p.not_shown);
    }
}

fn finding(o: &mut String, f: &ReportFinding) {
    let _ = writeln!(
        o,
        "  {}. [{}] {} {}: {}",
        f.rank,
        classes_text(f),
        t(&f.rule_id),
        name(&f.kind),
        t(&f.title)
    );
    let _ = writeln!(o, "     id          {}", t(&f.id));
    let _ = writeln!(o, "     statement   {}", t(&f.statement));
    let _ = writeln!(
        o,
        "     outcome     {}",
        outcome_text(f.outcome, f.errno.as_deref(), t)
    );
    if let Some(rc) = &f.root_cause {
        let _ = writeln!(
            o,
            "     root cause  ({}) {}",
            name(&rc.confidence),
            t(&rc.statement)
        );
    }
    let _ = writeln!(o, "     why         {}", t(&f.why_it_matters));
    let mut ev: Vec<String> = f.supporting.iter().map(|r| ref_text(r, t)).collect();
    if f.supporting_not_shown > 0 {
        ev.push(format!("{} more not shown", f.supporting_not_shown));
    }
    let _ = writeln!(o, "     evidence    {}", ev.join(", "));
    for s in &f.symptoms {
        let mut refs: Vec<String> = s.refs.iter().map(|r| ref_text(r, t)).collect();
        if s.refs_not_shown > 0 {
            refs.push(format!("{} more not shown", s.refs_not_shown));
        }
        let _ = writeln!(
            o,
            "     symptom     {} [{}]",
            t(&s.statement),
            refs.join(", ")
        );
    }
    for (label, list) in [
        ("assumption ", &f.assumptions),
        ("alternative", &f.alternatives),
        ("missing    ", &f.missing_context),
        ("next step  ", &f.next_steps),
    ] {
        for item in list {
            let _ = writeln!(o, "     {label} {}", t(item));
        }
    }
    if f.coverage_limited {
        let _ = writeln!(
            o,
            "     coverage    limited: incomplete evidence weakens this finding"
        );
    }
}

fn findings(o: &mut String, r: &Report) {
    let fs = &r.findings;
    let _ = writeln!(
        o,
        "\nFindings ({} shown of {}; ruleset {})",
        fs.items.len(),
        fs.total,
        t(&fs.ruleset_version)
    );
    if fs.items.is_empty() && fs.total == 0 {
        let _ = writeln!(o, "  No rule matched this capture.");
    }
    for f in &fs.items {
        finding(o, f);
    }
    if fs.not_shown > 0 {
        let _ = writeln!(o, "  ... {} more not shown", fs.not_shown);
    }
}

fn baseline(o: &mut String, r: &Report) {
    let Some(b) = &r.baseline else { return };
    let _ = writeln!(
        o,
        "\nBaseline comparison: {} (content sha256 {}, {} sources)",
        t(&b.name),
        t(&b.content_sha256),
        b.source_count
    );
    let _ = writeln!(
        o,
        "  {} deviations ({} coverage-limited)",
        b.deviations_total, b.coverage_limited
    );
    for d in &b.deviations {
        let _ = writeln!(
            o,
            "  - {} {} {} {} by {}: baseline {}; observed {}{}",
            name(&d.category),
            name(&d.kind),
            name(&d.op),
            t(&d.target),
            actor_text(&d.actor, t),
            d.baseline
                .as_deref()
                .map(|v| baseline_variants_text(v, t))
                .unwrap_or_else(|| "absent".to_string()),
            d.observed
                .as_deref()
                .map(|v| variants_text(v, t, t))
                .unwrap_or_else(|| "absent".to_string()),
            if d.coverage_limited {
                " (coverage-limited)"
            } else {
                ""
            }
        );
    }
    if b.deviations_not_shown > 0 {
        let _ = writeln!(o, "  ... {} more not shown", b.deviations_not_shown);
    }
    for e in &b.exits {
        let _ = writeln!(
            o,
            "  - exit status of {}: new {}",
            actor_text(&e.role, t),
            statuses_text(&e.new_statuses, t)
        );
    }
    let _ = writeln!(o, "  {}", t(&b.trust));
}

fn diff(o: &mut String, r: &Report) {
    let Some(d) = &r.diff else { return };
    let _ = writeln!(
        o,
        "\nSemantic diff ({}; this capture is the {} side)",
        t(&d.profile),
        t(&d.this_capture)
    );
    let _ = writeln!(
        o,
        "  left {} / right {}: {} added, {} removed, {} modified, {} unchanged",
        t(&d.left.capture_id),
        t(&d.right.capture_id),
        d.summary.added,
        d.summary.removed,
        d.summary.modified,
        d.summary.unchanged
    );
    for c in &d.changes {
        let _ = writeln!(
            o,
            "  - {} {} {} {} by {}: left {}; right {}{}",
            name(&c.change),
            name(&c.kind),
            name(&c.op),
            t(&c.target),
            actor_text(&c.actor, t),
            c.left
                .as_deref()
                .map(|v| variants_text(v, t, t))
                .unwrap_or_else(|| "absent".to_string()),
            c.right
                .as_deref()
                .map(|v| variants_text(v, t, t))
                .unwrap_or_else(|| "absent".to_string()),
            if c.coverage_limited {
                " (coverage-limited)"
            } else {
                ""
            }
        );
    }
    if d.changes_not_shown > 0 {
        let _ = writeln!(o, "  ... {} more not shown", d.changes_not_shown);
    }
    for e in &d.exits {
        let _ = writeln!(
            o,
            "  - exit statuses of {}: left {}; right {}",
            actor_text(&e.role, t),
            statuses_text(&e.left, t),
            statuses_text(&e.right, t)
        );
    }
    if d.exits_not_shown > 0 {
        let _ = writeln!(o, "  ... {} more exit rows not shown", d.exits_not_shown);
    }
}

//! Static HTML report: one self-contained document with inline CSS, no script element, no
//! external URL or asset, and a Content-Security-Policy that forbids scripts, remote loads,
//! forms and base-URL changes. Every string from the report model passes [`escape_html`],
//! including attribute values, which are always double-quoted.

use std::fmt::Write as _;

use runfoil_core::text::escape_html;

use crate::common::{
    DIAGNOSIS_CLASSES_NOTE, actor_text, baseline_variants_text, check_text, classes_text,
    confidence_label, executable_text, exit_text, kind_title, opt_text, outcome_text, ref_text,
    status_word, variants_text, yes_no,
};
use crate::context::ReportContext;
use crate::model::{Report, ReportFinding};
use crate::util::name;

fn h(s: &str) -> String {
    escape_html(s)
}

fn word<T: serde::Serialize>(v: &T) -> String {
    h(&name(v))
}

const STYLE: &str = "
:root{--bg:#fbfbf8;--fg:#1d1f21;--muted:#5c6166;--line:#d9d9d2;--card:#ffffff;--warn:#8a4b00;--ok:#1f6f3d;--bad:#a12a2a}
@media (prefers-color-scheme: dark){:root{--bg:#16181a;--fg:#e6e6e1;--muted:#a3a8ad;--line:#33373b;--card:#1d2023;--warn:#e0a35c;--ok:#6fc28d;--bad:#ef7d7d}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 48px}
h1{font-size:1.6rem;margin:0 0 4px}
h2{font-size:1.2rem;margin:32px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
h3{font-size:1.05rem;margin:20px 0 6px}
p.meta{color:var(--muted);margin:0 0 16px}
.id,code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:.9em;overflow-wrap:anywhere}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-weight:600;font-size:.85em;border:1px solid currentColor}
.verified{color:var(--ok)}.unverified{color:var(--bad)}
table{border-collapse:collapse;width:100%;margin:8px 0 12px;display:block;overflow-x:auto}
th,td{text-align:left;vertical-align:top;padding:4px 8px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
th{color:var(--muted);font-weight:600}
article.finding{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 16px;margin:12px 0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 16px;margin:8px 0}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.limited{color:var(--warn)}
footer{margin-top:40px;color:var(--muted);font-size:.85em}
";

fn row(o: &mut String, cells: &[&str]) {
    o.push_str("<tr>");
    for c in cells {
        let _ = write!(o, "<td>{c}</td>");
    }
    o.push_str("</tr>\n");
}

fn head(o: &mut String, cells: &[&str]) {
    o.push_str("<table>\n<thead><tr>");
    for c in cells {
        let _ = write!(o, "<th>{c}</th>");
    }
    o.push_str("</tr></thead>\n<tbody>\n");
}

fn end_table(o: &mut String) {
    o.push_str("</tbody>\n</table>\n");
}

fn list(o: &mut String, items: &[String]) {
    if items.is_empty() {
        o.push_str("<p>None recorded.</p>\n");
        return;
    }
    o.push_str("<ul>\n");
    for i in items {
        let _ = writeln!(o, "<li>{}</li>", h(i));
    }
    o.push_str("</ul>\n");
}

/// Renders the static HTML report.
pub fn render_html(ctx: &ReportContext<'_>) -> String {
    let r = ctx.report();
    let mut o = String::new();
    o.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    o.push_str(
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         style-src 'unsafe-inline'; img-src 'none'; form-action 'none'; base-uri 'none'\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n",
    );
    let _ = writeln!(
        o,
        "<title>Runfoil report {}</title>\n<style>{STYLE}</style>\n</head>\n<body>\n<main>",
        h(&r.scope.capture_id)
    );
    o.push_str("<h1>Runfoil investigation report</h1>\n");
    let (cls, word_) = match r.verification.status {
        runfoil_evidence::VerificationStatus::Verified => {
            ("verified", status_word(r.verification.status))
        }
        runfoil_evidence::VerificationStatus::Unverified => {
            ("unverified", status_word(r.verification.status))
        }
    };
    let _ = writeln!(
        o,
        "<p class=\"meta\">Capture <span class=\"id\">{}</span> · <span class=\"badge {cls}\">{word_}</span> · {}/{} · {} {}</p>",
        h(&r.scope.capture_id),
        crate::REPORT_FORMAT,
        crate::REPORT_FORMAT_VERSION,
        h(&r.tool.name),
        h(&r.tool.version)
    );
    scope(&mut o, r);
    verification(&mut o, r);
    coverage(&mut o, r);
    processes(&mut o, r);
    findings(&mut o, r);
    alternatives(&mut o, r);
    comparisons(&mut o, r);
    o.push_str("<section id=\"limitations\">\n<h2>Limitations</h2>\n<ul>\n");
    for l in &r.limitations {
        let _ = writeln!(
            o,
            "<li><span class=\"mono\">{}</span>: {}</li>",
            h(&l.code),
            h(&l.statement)
        );
    }
    o.push_str("</ul>\n</section>\n");
    o.push_str("<section id=\"checks\">\n<h2>Recommended checks</h2>\n<ol>\n");
    for c in &r.recommended_checks.items {
        let _ = writeln!(o, "<li>{}</li>", h(c));
    }
    o.push_str("</ol>\n");
    if r.recommended_checks.not_shown > 0 {
        let _ = writeln!(
            o,
            "<p>{} more checks not shown.</p>",
            r.recommended_checks.not_shown
        );
    }
    o.push_str("</section>\n");
    let _ = writeln!(
        o,
        "<footer>Generated by {} {} from evidence <span class=\"id\">{}</span>. Static page: no \
         scripts, no remote resources.</footer>\n</main>\n</body>\n</html>",
        h(&r.tool.name),
        h(&r.tool.version),
        h(&r.scope.capture_id)
    );
    o
}

fn scope(o: &mut String, r: &Report) {
    let s = &r.scope;
    let e = &r.environment;
    let _ = writeln!(
        o,
        "<section id=\"scope\">\n<h2>Scope</h2>\n<p>{}</p>",
        h(&s.statement)
    );
    head(o, &["Item", "Value"]);
    row(
        o,
        &[
            "Capture ID",
            &format!("<span class=\"id\">{}</span>", h(&s.capture_id)),
        ],
    );
    row(
        o,
        &[
            "Evidence SHA-256",
            &format!(
                "<span class=\"id\">{}</span> ({} bytes)",
                h(&s.evidence_sha256),
                s.evidence_bytes
            ),
        ],
    );
    row(
        o,
        &[
            "Raw input SHA-256",
            &format!(
                "<span class=\"id\">{}</span> ({} bytes)",
                h(&s.input_sha256),
                s.input_bytes
            ),
        ],
    );
    row(
        o,
        &[
            "Events / processes",
            &format!("{} / {}", s.events, s.processes),
        ],
    );
    row(
        o,
        &[
            "Timestamps",
            &format!(
                "{} (first {}, last {})",
                word(&e.timestamp_format),
                opt_text(s.first_timestamp.as_deref(), h),
                opt_text(s.last_timestamp.as_deref(), h)
            ),
        ],
    );
    row(
        o,
        &[
            "Source",
            &format!(
                "{} {}",
                word(&e.source_kind),
                opt_text(e.source_name.as_deref(), h)
            ),
        ],
    );
    row(
        o,
        &[
            "Producer",
            &format!(
                "{} {}{}",
                h(&e.producer.name),
                h(&e.producer.version),
                e.created_at
                    .as_deref()
                    .map(|c| format!(", created {}", h(c)))
                    .unwrap_or_default()
            ),
        ],
    );
    match &e.live {
        Some(l) => {
            row(
                o,
                &[
                    "Platform",
                    &format!("{} / {}", h(&l.platform.os), h(&l.platform.arch)),
                ],
            );
            row(
                o,
                &[
                    "Capture completion",
                    &format!("{} after {} ms", word(&l.completion), l.wall_time_ms),
                ],
            );
            row(o, &["Traced command", &h(&l.argv.join(" "))]);
        }
        None => row(
            o,
            &["Platform", "not recorded (imported trace; host unknown)"],
        ),
    }
    let red = &e.redaction;
    row(
        o,
        &[
            "Redaction",
            &format!(
                "{}: payloads {}, environment values {}, home directory names {}; {} values replaced",
                h(&red.profile),
                if red.payloads {
                    "replaced by their length"
                } else {
                    "kept"
                },
                if red.env_values { "dropped" } else { "kept" },
                if red.home_paths { "replaced" } else { "kept" },
                red.redacted_values
            ),
        ],
    );
    end_table(o);
    o.push_str("</section>\n");
}

fn verification(o: &mut String, r: &Report) {
    let v = &r.verification;
    let _ = writeln!(
        o,
        "<section id=\"verification\">\n<h2>Verification status</h2>\n<p><strong>{}</strong> — {}</p>",
        status_word(v.status),
        h(&v.statement)
    );
    head(o, &["Check", "Result", "Detail"]);
    row(
        o,
        &[
            "Integrity",
            check_text(v.integrity.status),
            &format!(
                "evidence sha256 {}; manifest {}",
                opt_text(v.evidence.sha256.as_deref(), h),
                if v.manifest.present {
                    "present"
                } else {
                    "absent"
                }
            ),
        ],
    );
    row(
        o,
        &[
            "Structure",
            check_text(v.structure.status),
            &format!(
                "{} events, {} process records",
                v.structure
                    .events
                    .map_or_else(|| "?".to_string(), |n| n.to_string()),
                v.structure
                    .processes
                    .map_or_else(|| "?".to_string(), |n| n.to_string())
            ),
        ],
    );
    row(
        o,
        &[
            "Completeness",
            &word(&v.completeness.status),
            &h(&v.completeness.reasons.join(", ")),
        ],
    );
    row(
        o,
        &[
            "Provenance",
            &word(&v.provenance.status),
            &h(&v.provenance.basis),
        ],
    );
    end_table(o);
    let _ = writeln!(
        o,
        "<p>An unkeyed digest proves consistency only: {}</p>",
        h(&v.provenance.note)
    );
    if !v.errors.is_empty() {
        o.push_str("<ul>\n");
        for e in &v.errors {
            let _ = writeln!(
                o,
                "<li>{}: {}{}</li>",
                word(&e.class),
                h(&e.message),
                e.location
                    .as_deref()
                    .map(|l| format!(" (at {})", h(l)))
                    .unwrap_or_default()
            );
        }
        if v.errors_not_shown > 0 {
            let _ = writeln!(o, "<li>{} more errors not shown</li>", v.errors_not_shown);
        }
        o.push_str("</ul>\n");
    }
    o.push_str("</section>\n");
}

fn coverage(o: &mut String, r: &Report) {
    let c = &r.coverage;
    let a = &c.accounting;
    let _ = writeln!(
        o,
        "<section id=\"coverage\">\n<h2>Parser coverage</h2>\n<p>Capture coverage <strong>{}</strong>, parser coverage <strong>{}</strong>{}.</p>",
        word(&c.capture),
        word(&c.parse),
        if c.reasons.is_empty() {
            String::new()
        } else {
            format!(" (reasons: {})", h(&c.reasons.join(", ")))
        }
    );
    head(o, &["Measure", "Value", "Unit"]);
    row(
        o,
        &[
            "Input size",
            &a.input_bytes
                .map_or_else(|| "unknown".to_string(), |b| b.to_string()),
            "bytes",
        ],
    );
    let rows: [(&str, u64, &str); 15] = [
        ("Bytes read", a.bytes_read, "bytes"),
        ("Input lines", a.input_lines, "lines"),
        ("Blank lines", a.blank_lines, "lines"),
        ("Lines parsed", a.lines_parsed, "lines"),
        ("Tracer message lines", a.tracer_message_lines, "lines"),
        ("Malformed lines", a.lines_malformed, "lines"),
        ("Dropped lines", a.lines_dropped, "lines"),
        ("Events stored", a.events_total, "events"),
        ("Complete events", a.events_complete, "events"),
        ("Partial events", a.events_partial, "events"),
        ("Unknown-syscall events", a.events_unknown_syscall, "events"),
        ("Dropped events", a.events_dropped, "events"),
        ("Resumed pairs", a.resumed_pairs, "line pairs"),
        ("Warnings raised", a.warnings_total, "warnings"),
        ("Warnings retained", a.warnings_retained, "warnings"),
    ];
    for (label, value, unit) in rows {
        row(o, &[label, &value.to_string(), unit]);
    }
    row(o, &["Input truncated", yes_no(a.truncated), "-"]);
    row(o, &["Stop reason", &word(&a.stop_reason), "-"]);
    end_table(o);
    let _ = writeln!(
        o,
        "<p>Line accounting identity: <strong>{}</strong>.</p>",
        if c.line_identity_holds {
            "holds"
        } else {
            "does not hold"
        }
    );
    o.push_str("</section>\n");
}

fn processes(o: &mut String, r: &Report) {
    let p = &r.processes;
    let _ = writeln!(
        o,
        "<section id=\"processes\">\n<h2>Process summary</h2>\n<p>{} process instance(s).</p>",
        p.total
    );
    if !p.rows.is_empty() {
        head(
            o,
            &[
                "Process",
                "PID",
                "Gen",
                "Parent",
                "Executable",
                "Role",
                "Tasks",
                "Exit",
                "Events",
            ],
        );
        for x in &p.rows {
            let parent = match &x.parent {
                Some(pp) => format!(
                    "{} ({}{})",
                    h(pp),
                    word(&x.parent_relation),
                    x.parent_event
                        .as_deref()
                        .map(|e| format!(", {}", h(e)))
                        .unwrap_or_default()
                ),
                None => format!("unknown ({})", word(&x.parent_relation)),
            };
            row(
                o,
                &[
                    &h(&x.id),
                    &x.pid.to_string(),
                    &x.generation.to_string(),
                    &parent,
                    &executable_text(x, h),
                    &opt_text(x.role.as_deref(), h),
                    &x.tasks.to_string(),
                    &exit_text(x.exit.as_ref(), h),
                    &format!("{} – {}", h(&x.first_event), h(&x.last_event)),
                ],
            );
        }
        end_table(o);
    }
    if p.not_shown > 0 {
        let _ = writeln!(o, "<p>{} more processes not shown.</p>", p.not_shown);
    }
    o.push_str("</section>\n");
}

fn finding(o: &mut String, f: &ReportFinding) {
    let _ = writeln!(
        o,
        "<article class=\"finding\" id=\"finding-{}\" title=\"{}\">\n<h3>{}. {}</h3>\n<p class=\"meta\">{}: {}</p>\n<dl>",
        f.rank,
        h(&f.target),
        f.rank,
        h(&f.title),
        kind_title(f.kind),
        h(&classes_text(f))
    );
    let mut dd = |k: &str, v: String| {
        let _ = writeln!(o, "<dt>{k}</dt><dd>{v}</dd>");
    };
    dd(
        "Finding",
        format!(
            "<span class=\"id\">{}</span> (rule {} version {}, {})",
            h(&f.id),
            h(&f.rule_id),
            f.rule_version,
            word(&f.kind)
        ),
    );
    dd("Statement", h(&f.statement));
    dd("Target", h(&f.target));
    dd("Outcome", outcome_text(f.outcome, f.errno.as_deref(), h));
    dd(
        "Errno",
        f.errno.as_deref().map_or_else(|| "none".to_string(), h),
    );
    dd("Severity", word(&f.severity));
    dd(confidence_label(f.kind), word(&f.confidence));
    if let Some(rc) = &f.root_cause {
        dd(
            &format!("Root cause ({})", word(&rc.confidence)),
            h(&rc.statement),
        );
    }
    dd("Why it matters", h(&f.why_it_matters));
    let mut ev: Vec<String> = f.supporting.iter().map(|x| ref_text(x, h)).collect();
    if f.supporting_not_shown > 0 {
        ev.push(format!("{} more not shown", f.supporting_not_shown));
    }
    dd(
        "Supporting evidence",
        format!("<span class=\"mono\">{}</span>", ev.join(", ")),
    );
    for s in &f.symptoms {
        let mut refs: Vec<String> = s.refs.iter().map(|x| ref_text(x, h)).collect();
        if s.refs_not_shown > 0 {
            refs.push(format!("{} more not shown", s.refs_not_shown));
        }
        dd(
            "Symptom",
            format!(
                "{} <span class=\"mono\">[{}]</span>",
                h(&s.statement),
                refs.join(", ")
            ),
        );
    }
    if f.coverage_limited {
        dd(
            "Coverage",
            "<span class=\"limited\">limited: incomplete evidence weakens this finding</span>"
                .to_string(),
        );
    }
    o.push_str("</dl>\n");
    if !f.next_steps.is_empty() {
        o.push_str("<p>Next steps:</p>\n");
        list(o, &f.next_steps);
    }
    o.push_str("</article>\n");
}

fn findings(o: &mut String, r: &Report) {
    let fs = &r.findings;
    let _ = writeln!(
        o,
        "<section id=\"findings\">\n<h2>Ranked diagnoses and observations</h2>\n<p>{} finding(s); {} shown. Ruleset version {}. Severity and confidence are independent. {}</p>\n<p>Ranking policy: {}</p>",
        fs.total,
        fs.items.len(),
        h(&fs.ruleset_version),
        h(DIAGNOSIS_CLASSES_NOTE),
        h(&fs.ranking_policy)
    );
    if fs.total == 0 {
        o.push_str("<p>No rule matched this capture.</p>\n");
    }
    for f in &fs.items {
        finding(o, f);
    }
    if fs.not_shown > 0 {
        let _ = writeln!(
            o,
            "<p>{} more findings not shown (max_rendered_findings = {}).</p>",
            fs.not_shown, fs.max_rendered_findings
        );
    }
    o.push_str("</section>\n");
}

fn alternatives(o: &mut String, r: &Report) {
    o.push_str("<section id=\"alternatives\">\n<h2>Alternatives and missing context</h2>\n");
    if r.findings.items.is_empty() {
        o.push_str("<p>No findings are shown.</p>\n");
    }
    for f in &r.findings.items {
        let _ = writeln!(
            o,
            "<h3>Finding {} (<span class=\"id\">{}</span>)</h3>",
            f.rank,
            h(&f.id)
        );
        o.push_str("<p>Assumptions:</p>\n");
        list(o, &f.assumptions);
        o.push_str("<p>Alternative explanations:</p>\n");
        list(o, &f.alternatives);
        o.push_str("<p>Missing context:</p>\n");
        list(o, &f.missing_context);
    }
    o.push_str("</section>\n");
}

fn comparisons(o: &mut String, r: &Report) {
    o.push_str("<section id=\"baseline\">\n<h2>Baseline comparison</h2>\n");
    match &r.baseline {
        None => o.push_str("<p>No baseline comparison was supplied.</p>\n"),
        Some(b) => {
            let _ = writeln!(
                o,
                "<p>Baseline <strong>{}</strong> (content SHA-256 <span class=\"id\">{}</span>, {} source(s)): {} deviation(s), {} coverage-limited.</p>",
                h(&b.name),
                h(&b.content_sha256),
                b.source_count,
                b.deviations_total,
                b.coverage_limited
            );
            if !b.deviations.is_empty() {
                head(
                    o,
                    &[
                        "Category",
                        "Kind",
                        "Operation",
                        "Target",
                        "Actor",
                        "Baseline",
                        "Observed",
                        "Coverage-limited",
                    ],
                );
                for d in &b.deviations {
                    row(
                        o,
                        &[
                            &word(&d.category),
                            &word(&d.kind),
                            &word(&d.op),
                            &h(&d.target),
                            &actor_text(&d.actor, h),
                            &d.baseline.as_deref().map_or_else(
                                || "absent".to_string(),
                                |v| baseline_variants_text(v, h),
                            ),
                            &d.observed
                                .as_deref()
                                .map_or_else(|| "absent".to_string(), |v| variants_text(v, h, h)),
                            yes_no(d.coverage_limited),
                        ],
                    );
                }
                end_table(o);
            }
            if b.deviations_not_shown > 0 {
                let _ = writeln!(
                    o,
                    "<p>{} more deviations not shown.</p>",
                    b.deviations_not_shown
                );
            }
            let _ = writeln!(o, "<p>{}</p>", h(&b.trust));
        }
    }
    o.push_str("</section>\n");
    if let Some(d) = &r.diff {
        let _ = writeln!(
            o,
            "<section id=\"diff\">\n<h2>Semantic diff</h2>\n<p>This capture is the {} side. Left <span class=\"id\">{}</span>, right <span class=\"id\">{}</span>: {} added, {} removed, {} modified, {} unchanged.</p>",
            h(&d.this_capture),
            h(&d.left.capture_id),
            h(&d.right.capture_id),
            d.summary.added,
            d.summary.removed,
            d.summary.modified,
            d.summary.unchanged
        );
        if !d.changes.is_empty() {
            head(
                o,
                &[
                    "Change",
                    "Kind",
                    "Operation",
                    "Target",
                    "Actor",
                    "Left",
                    "Right",
                    "Coverage-limited",
                ],
            );
            for c in &d.changes {
                row(
                    o,
                    &[
                        &word(&c.change),
                        &word(&c.kind),
                        &word(&c.op),
                        &h(&c.target),
                        &actor_text(&c.actor, h),
                        &c.left
                            .as_deref()
                            .map_or_else(|| "absent".to_string(), |v| variants_text(v, h, h)),
                        &c.right
                            .as_deref()
                            .map_or_else(|| "absent".to_string(), |v| variants_text(v, h, h)),
                        yes_no(c.coverage_limited),
                    ],
                );
            }
            end_table(o);
        }
        if d.changes_not_shown > 0 {
            let _ = writeln!(o, "<p>{} more changes not shown.</p>", d.changes_not_shown);
        }
        o.push_str("</section>\n");
    }
    if let Some(g) = &r.graph {
        let _ = writeln!(
            o,
            "<section id=\"graph\">\n<h2>Graph summary</h2>\n<p>{} node(s), {} edge(s){}.</p>",
            g.nodes,
            g.edges,
            if g.truncated { " (truncated)" } else { "" }
        );
        head(o, &["Edge kind", "Edges"]);
        for (k, v) in &g.edges_by_kind {
            row(o, &[&h(k), &v.to_string()]);
        }
        end_table(o);
        o.push_str("</section>\n");
    }
    if let Some(f) = &r.fingerprint {
        let _ = writeln!(
            o,
            "<section id=\"fingerprint\">\n<h2>Fingerprint</h2>\n<p>{} <span class=\"id\">{}</span> over {} behavior(s){}.</p>\n</section>",
            h(&f.algorithm),
            h(&f.fingerprint),
            f.behavior_count,
            if f.partial { ", coverage-limited" } else { "" }
        );
    }
}

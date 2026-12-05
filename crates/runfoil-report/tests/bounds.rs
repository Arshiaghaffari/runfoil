//! Rendering bounds: findings, references per finding, process rows, recommended checks and
//! text fields, each just below, at and just above its limit.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_core::limits::AnalysisLimits;
use runfoil_report::{
    MAX_FIELD_CHARS, MAX_PROCESS_ROWS, MAX_RECOMMENDED_CHECKS, ReportContext, export_jsonl,
    render_html, render_markdown, render_text, report_json,
};
use serde_json::Value;

/// One process that fails to open `n` distinct files, then exits 0.
fn many_failures(n: usize) -> String {
    let mut s = String::from(
        "500  1700000000.000001 execve(\"/opt/sample/bin/sampled\", [\"sampled\"], 0x1 /* 1 vars */) = 0 <0.000010>\n",
    );
    for i in 0..n {
        s.push_str(&format!(
            "500  1700000000.{:06} openat(AT_FDCWD, \"/etc/sample/conf.d/part{i:03}.conf\", O_RDONLY|O_CLOEXEC) = -1 ENOENT (No such file or directory) <0.000005>\n",
            i + 2
        ));
    }
    s.push_str(
        "500  1700000000.999998 exit_group(0) = ?\n500  1700000000.999999 +++ exited with 0 +++\n",
    );
    s
}

/// A root process that forks `n - 1` children, each of which exits.
fn many_processes(n: u32) -> String {
    let mut s = String::from(
        "1000  1700000000.000001 execve(\"/opt/sample/bin/spawner\", [\"spawner\"], 0x1 /* 1 vars */) = 0 <0.000010>\n",
    );
    for i in 1..n {
        let pid = 1000 + i;
        s.push_str(&format!(
            "1000  1700000001.{i:06} clone(child_stack=NULL, flags=SIGCHLD) = {pid} <0.000010>\n\
             {pid}  1700000002.{i:06} exit_group(0) = ?\n\
             {pid}  1700000002.{i:06} +++ exited with 0 +++\n"
        ));
    }
    s.push_str("1000  1700000003.000000 exit_group(0) = ?\n1000  1700000003.000001 +++ exited with 0 +++\n");
    s
}

fn ctx_with<'a>(b: &'a Bundle, f: impl FnOnce(&mut AnalysisLimits)) -> ReportContext<'a> {
    let mut i = b.input();
    f(&mut i.limits);
    ReportContext::new(i).unwrap()
}

fn report(ctx: &ReportContext<'_>) -> Value {
    serde_json::from_str(&report_json(ctx)).unwrap()
}

fn limitation_codes(r: &Value) -> Vec<String> {
    r["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["code"].as_str().unwrap().to_string())
        .collect()
}

fn findings_section_text(text: &str) -> &str {
    let start = text
        .find("\nFINDINGS")
        .or_else(|| text.find("\nFindings"))
        .unwrap();
    &text[start..]
}

#[test]
fn findings_limit_boundaries() {
    let b = Bundle::from_text(&many_failures(6));
    let k = b.diagnosis.findings.len();
    assert!(k >= 4, "{k} findings");
    assert_eq!(b.diagnosis.suppressed.count, 0);
    for limit in [0, 1, k - 1, k, k + 1] {
        let ctx = ctx_with(&b, |l| {
            l.max_rendered_findings = u32::try_from(limit).unwrap()
        });
        let shown = limit.min(k);
        let hidden = k - shown;
        let r = report(&ctx);
        let fs = &r["findings"];
        assert_eq!(
            fs["items"].as_array().unwrap().len(),
            shown,
            "limit {limit}"
        );
        assert_eq!(fs["total"].as_u64().unwrap(), k as u64);
        assert_eq!(fs["not_shown"].as_u64().unwrap(), hidden as u64);
        assert_eq!(
            limitation_codes(&r).contains(&"findings_not_shown".to_string()),
            hidden > 0
        );

        let text = render_text(&ctx);
        let md = render_markdown(&ctx);
        let html = render_html(&ctx);
        let note = format!("... {hidden} more not shown");
        assert_eq!(text.contains(&note), hidden > 0, "limit {limit}:\n{text}");
        let note = format!("{hidden} more findings not shown");
        assert_eq!(md.contains(&note), hidden > 0, "limit {limit}");
        assert_eq!(html.contains(&note), hidden > 0, "limit {limit}");
        let finding_headings = md
            .lines()
            .filter(|l| {
                l.strip_prefix("### ")
                    .is_some_and(|h| h.starts_with(|c: char| c.is_ascii_digit()))
            })
            .count();
        assert_eq!(finding_headings, shown, "limit {limit}");

        let recs = jsonl(&export_jsonl(&ctx));
        let exported = recs.iter().filter(|r| r["record"] == "finding").count();
        assert_eq!(exported, shown, "limit {limit}");
        let t = recs.last().unwrap();
        assert_eq!(t["findings_total"].as_u64().unwrap(), k as u64);
        assert_eq!(t["findings_not_exported"].as_u64().unwrap(), hidden as u64);
        assert_eq!(
            recs[0]["limits"]["max_rendered_findings"].as_u64().unwrap(),
            limit as u64
        );
        // Exported ranks are the top ones, in order.
        let ranks: Vec<u64> = recs
            .iter()
            .filter(|r| r["record"] == "finding")
            .map(|r| r["rank"].as_u64().unwrap())
            .collect();
        assert_eq!(ranks, (1..=shown as u64).collect::<Vec<_>>());
    }
}

#[test]
fn analysis_suppression_is_counted() {
    let doc = import(&many_failures(6));
    let all = Bundle::verified(doc.clone()).diagnosis.findings.len();
    let limits = AnalysisLimits {
        max_rendered_findings: 2,
        ..AnalysisLimits::default()
    };
    let b = Bundle::verified_with(doc, limits);
    assert_eq!(b.diagnosis.findings.len(), 2);
    let suppressed = usize::try_from(b.diagnosis.suppressed.count).unwrap();
    assert_eq!(suppressed, all - 2);
    let ctx = b.ctx();
    let r = report(&ctx);
    assert_eq!(r["findings"]["total"].as_u64().unwrap(), all as u64);
    assert_eq!(
        r["findings"]["not_shown"].as_u64().unwrap(),
        suppressed as u64
    );
    assert_eq!(
        r["findings"]["suppressed_by_analysis"].as_u64().unwrap(),
        suppressed as u64
    );
    let codes = limitation_codes(&r);
    assert!(
        codes.contains(&"findings_suppressed".to_string()),
        "{codes:?}"
    );
    let md = render_markdown(&ctx);
    assert!(md.contains(&format!("{suppressed} more findings not shown")));
    assert!(md.contains(&format!("; {suppressed} suppressed by the analysis")));
    let t = jsonl(&export_jsonl(&ctx)).pop().unwrap();
    assert_eq!(t["findings_total"].as_u64().unwrap(), all as u64);
    assert_eq!(
        t["findings_not_exported"].as_u64().unwrap(),
        suppressed as u64
    );
}

#[test]
fn references_per_finding_boundaries() {
    let b = Bundle::from_text(&fixture("notewell-changed.strace"));
    let first = &b.diagnosis.findings[0];
    let total = first.supporting_events.len();
    assert_eq!(total, 3, "the anchor finding cites three events");
    for limit in [0usize, 1, total - 1, total, total + 1] {
        let ctx = ctx_with(&b, |l| {
            l.max_refs_per_finding = u32::try_from(limit).unwrap()
        });
        let shown = limit.min(total);
        let hidden = total - shown;
        let r = report(&ctx);
        let f = &r["findings"]["items"][0];
        assert_eq!(
            f["supporting"].as_array().unwrap().len(),
            shown,
            "limit {limit}"
        );
        assert_eq!(f["supporting_total"].as_u64().unwrap(), total as u64);
        assert_eq!(f["supporting_not_shown"].as_u64().unwrap(), hidden as u64);
        assert_eq!(
            limitation_codes(&r).contains(&"references_not_shown".to_string()),
            limit < total,
            "limit {limit}"
        );

        let md = render_markdown(&ctx);
        let line = md
            .lines()
            .find(|l| l.starts_with("- **Supporting evidence:** "))
            .unwrap();
        assert_eq!(
            line.matches(&b.doc.capture.capture_id).count(),
            shown,
            "{line}"
        );
        assert_eq!(
            line.contains(&format!("{hidden} more not shown")),
            hidden > 0,
            "{line}"
        );
        let text = render_text(&ctx);
        assert_eq!(
            findings_section_text(&text).contains(&format!("{hidden} more not shown")),
            hidden > 0,
            "limit {limit}"
        );
        assert_eq!(
            render_html(&ctx).contains(&format!("{hidden} more not shown")),
            hidden > 0
        );

        let recs = jsonl(&export_jsonl(&ctx));
        let fr = recs.iter().find(|r| r["record"] == "finding").unwrap();
        assert_eq!(fr["supporting_events"].as_array().unwrap().len(), shown);
        assert_eq!(
            fr["supporting_events_total"].as_u64().unwrap(),
            total as u64
        );
    }
}

#[test]
fn process_rows_boundary() {
    let max = u32::try_from(MAX_PROCESS_ROWS).unwrap();
    for n in [max - 1, max, max + 1] {
        let b = Bundle::from_text(&many_processes(n));
        assert_eq!(b.doc.processes.len(), n as usize);
        let ctx = b.ctx();
        let r = report(&ctx);
        let shown = (n as usize).min(MAX_PROCESS_ROWS);
        let hidden = n as usize - shown;
        assert_eq!(r["processes"]["total"].as_u64().unwrap(), u64::from(n));
        assert_eq!(r["processes"]["rows"].as_array().unwrap().len(), shown);
        assert_eq!(r["processes"]["not_shown"].as_u64().unwrap(), hidden as u64);
        let md = render_markdown(&ctx);
        let html = render_html(&ctx);
        let text = render_text(&ctx);
        assert_eq!(
            md.contains(&format!("{hidden} more processes not shown.")),
            hidden > 0
        );
        assert_eq!(
            html.contains(&format!("{hidden} more processes not shown.")),
            hidden > 0
        );
        assert_eq!(
            text.contains(&format!("... {hidden} more not shown")),
            hidden > 0
        );
        // The export is not a rendering: it carries every process.
        let recs = jsonl(&export_jsonl(&ctx));
        assert_eq!(
            recs.iter().filter(|r| r["record"] == "process").count(),
            n as usize
        );
    }
}

#[test]
fn recommended_checks_are_bounded() {
    // Find the smallest trace whose distinct checks exceed the bound, then compare it with
    // the one just below.
    let mut below = None;
    let mut above = None;
    for n in 30..=(MAX_RECOMMENDED_CHECKS + 10) {
        let b = Bundle::from_text(&many_failures(n));
        let r = report(&b.ctx());
        let items = r["recommended_checks"]["items"].as_array().unwrap().len();
        let not_shown = r["recommended_checks"]["not_shown"].as_u64().unwrap();
        assert!(items <= MAX_RECOMMENDED_CHECKS);
        if not_shown == 0 {
            below = Some((n, items));
        } else {
            above = Some((n, items, not_shown));
            break;
        }
    }
    let (nb, items_below) = below.unwrap();
    let (na, items_above, not_shown) = above.unwrap();
    assert_eq!(na, nb + 1);
    assert_eq!(items_above, MAX_RECOMMENDED_CHECKS);
    assert!(items_below <= MAX_RECOMMENDED_CHECKS);
    assert!(not_shown >= 1);
    let b = Bundle::from_text(&many_failures(na));
    let ctx = b.ctx();
    assert!(render_markdown(&ctx).contains(&format!("{not_shown} more checks not shown.")));
    assert!(render_html(&ctx).contains(&format!("{not_shown} more checks not shown.")));
    // The closing check is never the one dropped.
    let r = report(&ctx);
    let last = r["recommended_checks"]["items"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    assert!(last.contains("runfoil inspect --event"), "{last}");
}

#[test]
fn text_field_boundary() {
    let b = Bundle::from_text(&fixture("notewell-changed.strace"));
    for extra in [0usize, 1] {
        let mut diagnosis = b.diagnosis.clone();
        let len = MAX_FIELD_CHARS - 1 + extra;
        // Multi-byte characters: the bound counts characters, not bytes.
        diagnosis.findings[0].statement = "é".repeat(len) + "z";
        let mut i = b.input();
        i.diagnosis = &diagnosis;
        let ctx = ReportContext::new(i).unwrap();
        let r = report(&ctx);
        let f = &r["findings"]["items"][0];
        let st = f["statement"].as_str().unwrap();
        let cut = len + 1 > MAX_FIELD_CHARS;
        assert_eq!(f["truncated"], cut, "len {}", len + 1);
        if cut {
            assert_eq!(st.chars().count(), MAX_FIELD_CHARS + 1);
            assert!(st.ends_with('…'));
            assert!(limitation_codes(&r).contains(&"text_truncated".to_string()));
        } else {
            assert_eq!(st.chars().count(), MAX_FIELD_CHARS);
            assert!(st.ends_with('z'));
            assert!(!limitation_codes(&r).contains(&"text_truncated".to_string()));
        }
        let recs = jsonl(&export_jsonl(&ctx));
        let fr = recs.iter().find(|r| r["record"] == "finding").unwrap();
        assert!(fr["statement"].as_str().unwrap().chars().count() <= MAX_FIELD_CHARS + 1);
    }
}

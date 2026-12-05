//! Acceptance fixtures: diagnosis rendering, negative control, privacy, renamed variant,
//! determinism, export identifiers and verification status, event lookup.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_core::ids::parse_reference;
use runfoil_report::{
    ReportContext, ReportError, export_jsonl, find_event, inspect, inspect_json, render_html,
    render_inspect_text, render_markdown, render_text, report_json,
};
use serde_json::Value;

const GOOD: &str = "notewell-good.strace";
const RENUMBERED: &str = "notewell-good-renumbered.strace";
const CHANGED: &str = "notewell-changed.strace";

fn labels() -> Value {
    serde_json::from_str(&fixture("labels.json")).unwrap()
}

fn report_value(ctx: &ReportContext<'_>) -> Value {
    serde_json::from_str(&report_json(ctx)).unwrap()
}

/// Line `n` (1-based) of `text`, without its newline.
fn raw_line(text: &str, n: u64) -> &str {
    text.split('\n')
        .nth(usize::try_from(n - 1).unwrap())
        .unwrap()
}

/// Parses `cap-…:eN (line L)` / `(lines L1, L2)` items of a markdown evidence list.
fn parse_refs(list: &str) -> Vec<(String, Vec<u64>)> {
    let mut out = Vec::new();
    for item in list.split("), ") {
        let item = item.trim_end_matches(')');
        let (reference, lines) = item.split_once(" (").unwrap();
        let lines = lines
            .trim_start_matches("lines ")
            .trim_start_matches("line ")
            .split(", ")
            .map(|l| l.parse::<u64>().unwrap())
            .collect();
        out.push((reference.to_string(), lines));
    }
    out
}

#[test]
fn changed_markdown_states_the_diagnosis_with_resolvable_evidence() {
    let text = fixture(CHANGED);
    let b = Bundle::from_text(&text);
    let ctx = b.ctx();
    let md = render_markdown(&ctx);
    let expected = &labels()["fixtures"][CHANGED]["expected_diagnosis"];

    assert!(md.contains("ENOENT"));
    let section = md
        .split("\n### 1. ")
        .nth(1)
        .unwrap()
        .split("\n### ")
        .next()
        .unwrap();
    let target = expected["target"].as_str().unwrap();
    assert!(md_unescape(section).contains(target), "{section}");
    assert!(section.contains(&format!(
        "- **Outcome:** {}",
        expected["outcome"].as_str().unwrap()
    )));
    assert!(section.contains(&format!(
        "- **Errno:** {}",
        expected["errno"].as_str().unwrap()
    )));
    // A diagnosis names its observation's confidence apart from its root cause's.
    assert!(section.contains(&format!(
        "- **Observation confidence:** {}",
        expected["observation_confidence"].as_str().unwrap()
    )));
    assert!(section.contains("- **Severity:** high"));
    let allowed: Vec<&str> = expected["root_cause_confidence_one_of"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        allowed
            .iter()
            .any(|c| section.contains(&format!("- **Root cause ({c} confidence):**"))),
        "{section}"
    );
    assert!(!section.contains("(verified confidence)"));

    // Every supporting reference resolves in this evidence, with its source line.
    let list = section
        .lines()
        .find_map(|l| l.strip_prefix("- **Supporting evidence:** "))
        .unwrap();
    let refs = parse_refs(list);
    assert!(!refs.is_empty());
    let capture = &b.doc.capture.capture_id;
    for (reference, lines) in &refs {
        let parsed = parse_reference(reference);
        assert_eq!(parsed.capture, Some(capture.as_str()), "{reference}");
        let ev = find_event(&b.doc, reference).unwrap();
        let ev_lines: Vec<u64> = ev.source.iter().map(|s| s.line).collect();
        assert_eq!(&ev_lines, lines, "{reference}");
        for s in &ev.source {
            let start = usize::try_from(s.byte_start).unwrap();
            let end = usize::try_from(s.byte_end).unwrap();
            assert_eq!(&text[start..end], raw_line(&text, s.line), "{reference}");
        }
    }
    // The anchor is the labeled failed configuration open.
    let anchor = labels()["fixtures"][CHANGED]["observations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["label"] == "failed configuration open")
        .unwrap()["line"]
        .as_u64()
        .unwrap();
    assert_eq!(refs[0].1, vec![anchor]);
    // The other references are the labelled stderr write and root exit.
    let labelled = |label: &str| {
        labels()["fixtures"][CHANGED]["observations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["label"] == label)
            .unwrap()["line"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(
        refs[1].1,
        vec![labelled("error message to stderr (payload redacted)")]
    );
    assert_eq!(refs[2].1, vec![labelled("root exit, non-zero")]);
    assert!(raw_line(&text, refs[1].1[0]).contains("write(2"));
    assert!(raw_line(&text, refs[2].1[0]).contains("+++ exited with 78 +++"));

    // The same finding in the other formats.
    let txt = render_text(&ctx);
    assert!(txt.contains("failed ENOENT") || txt.contains("ENOENT"));
    let r = report_value(&ctx);
    let f = &r["findings"]["items"][0];
    assert_eq!(f["target"], target);
    assert_eq!(f["errno"], "ENOENT");
    assert_eq!(f["outcome"], "failed");
    assert_eq!(f["confidence"], "verified");
    assert!(allowed.contains(&f["root_cause"]["confidence"].as_str().unwrap()));
    for s in f["supporting"].as_array().unwrap() {
        assert_eq!(s["resolved"], true);
    }
}

/// Every line of `text` that holds `needle`.
fn lines_with<'t>(text: &'t str, needle: &str) -> Vec<&'t str> {
    text.lines().filter(|l| l.contains(needle)).collect()
}

#[test]
fn diagnosis_headers_separate_observation_and_root_cause_confidence() {
    // RC-9: `[diagnosis] ... confidence verified` read like a verified root cause. Every
    // renderer's one-line finding header states, for a diagnosis, the observation's
    // confidence and the root cause's confidence separately; other findings keep
    // `severity <s>, confidence <c>`.
    let b = Bundle::from_text(&fixture(CHANGED));
    let ctx = b.ctx();
    let text = render_text(&ctx);
    let md = render_markdown(&ctx);
    let html = render_html(&ctx);
    let fs = &b.diagnosis.findings;
    assert!(fs.iter().any(|f| f.root_cause.is_some()));
    assert!(fs.iter().any(|f| f.root_cause.is_none()));
    for f in fs {
        let sev = runfoil_report_name(&f.severity);
        let conf = runfoil_report_name(&f.confidence);
        let header = match &f.root_cause {
            Some(rc) => format!(
                "severity {sev}, observation {conf}, root cause {}",
                runfoil_report_name(&rc.confidence)
            ),
            None => format!("severity {sev}, confidence {conf}"),
        };
        let (kind, kind_title) = if f.root_cause.is_some() {
            ("diagnosis", "Diagnosis")
        } else {
            ("observation", "Observation")
        };
        assert!(
            text.lines().any(|l| l.starts_with(&format!(
                "  {}. [{header}] {} {kind}: ",
                f.rank, f.rule_id
            ))),
            "{header}\n{text}"
        );
        let md_section = md
            .split(&format!("\n### {}. ", f.rank))
            .nth(1)
            .unwrap()
            .split("\n### ")
            .next()
            .unwrap();
        assert_eq!(
            md_section.lines().nth(2),
            Some(format!("{kind_title}: {header}").as_str()),
            "{md_section}"
        );
        let html_article = html
            .split(&format!(
                "<article class=\"finding\" id=\"finding-{}\"",
                f.rank
            ))
            .nth(1)
            .unwrap();
        assert_eq!(
            html_article.lines().nth(2),
            Some(format!("<p class=\"meta\">{kind_title}: {header}</p>").as_str()),
            "{html_article}"
        );
    }
    // No diagnosis header shows a bare `confidence` class.
    for line in lines_with(&text, " diagnosis: ") {
        assert!(!line.contains(", confidence "), "{line}");
    }
    for out in [&md, &html] {
        for line in lines_with(out, "Diagnosis: severity ") {
            assert!(!line.contains(", confidence "), "{line}");
        }
    }
}

#[test]
fn independence_sentence_appears_once_per_report() {
    // RC-9: the findings introduction and the ranking policy both ended with this sentence,
    // so the Markdown and HTML reports stated it twice.
    const SENTENCE: &str = "Severity and confidence are independent";
    let b = Bundle::from_text(&fixture(CHANGED));
    let ctx = b.ctx();
    for (name, out) in [
        ("markdown", render_markdown(&ctx)),
        ("html", render_html(&ctx)),
    ] {
        assert_eq!(out.matches(SENTENCE).count(), 1, "{name}");
    }
}

/// The serialized (snake_case) name of an enum value.
fn runfoil_report_name<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn good_run_is_a_negative_control() {
    for name in [GOOD, RENUMBERED] {
        let b = Bundle::from_text(&fixture(name));
        let ctx = b.ctx();
        let r = report_value(&ctx);
        for f in r["findings"]["items"].as_array().unwrap() {
            assert_ne!(f["kind"], "diagnosis", "{name}: {f}");
            assert!(f["root_cause"].is_null(), "{name}: {f}");
            assert_ne!(f["severity"], "high", "{name}: {f}");
        }
        let md = render_markdown(&ctx);
        assert!(!md.contains("**Root cause"), "{name}");
        // The optional probe is at most an observation.
        assert!(!md.contains("diagnosis)"), "{name}");
    }
}

#[test]
fn no_output_contains_the_dummy_secret() {
    let mut scanned = 0usize;
    for name in [GOOD, RENUMBERED, CHANGED] {
        let text = fixture(name);
        assert!(
            text.contains(SECRET),
            "{name} must carry the marker for this test to mean anything"
        );
        for b in [Bundle::from_text(&text), Bundle::unverified(import(&text))] {
            assert!(!String::from_utf8_lossy(&b.bytes).contains(SECRET));
            scan(&b.ctx(), name, &mut scanned);
        }
    }
    for observed in [RENUMBERED, CHANGED] {
        let full = Full::new(&fixture(GOOD), &fixture(observed));
        scan(&full.ctx(), observed, &mut scanned);
    }
    assert!(scanned > 100, "{scanned}");
}

fn scan(ctx: &ReportContext<'_>, name: &str, scanned: &mut usize) {
    // The marker has no HTML-special or dangerous character, so its HTML- and JSON-escaped
    // forms equal the plain one; the Markdown form is seen through `md_unescape`, and the
    // form a non-UTF-8 string would take is lowercase hex.
    let secret_hex: String = SECRET.bytes().map(|b| format!("{b:02x}")).collect();
    for (kind, out) in all_outputs(ctx) {
        *scanned += 1;
        for hay in [out.clone(), md_unescape(&out)] {
            assert!(!hay.contains(SECRET), "{name} {kind}");
            assert!(!hay.contains("DUMMY_SECRET"), "{name} {kind}");
        }
        assert!(!out.contains(&secret_hex), "{name} {kind} (hex)");
    }
}

/// Replaces digests and capture identifiers by placeholders.
fn normalize(s: &str, ctx: &ReportContext<'_>) -> String {
    let doc = ctx.doc();
    s.replace(&doc.capture.source.sha256, "INPUT_SHA")
        .replace(ctx.input().evidence.evidence_sha256, "EVIDENCE_SHA")
        .replace(&doc.capture.capture_id, "CAPTURE")
}

#[test]
fn renamed_variant_renders_identically() {
    for name in [GOOD, CHANGED] {
        let text = fixture(name);
        let renamed_text = text.replace("notewell", RENAMED);
        assert_eq!(text.len(), renamed_text.len());
        let a = Bundle::from_text(&text);
        let b = Bundle::from_text(&renamed_text);
        let (ca, cb) = (a.ctx(), b.ctx());
        let outs_a = all_outputs(&ca);
        let outs_b = all_outputs(&cb);
        assert_eq!(outs_a.len(), outs_b.len());
        for ((ka, oa), (kb, ob)) in outs_a.iter().zip(&outs_b) {
            assert_eq!(ka, kb);
            assert!(!ob.contains("notewell"), "{name} {kb}");
            assert!(!md_unescape(ob).contains("notewell"), "{name} {kb}");
            assert_eq!(
                normalize(&oa.replace("notewell", RENAMED), &ca),
                normalize(ob, &cb),
                "{name} {kb}"
            );
        }
        assert!(render_markdown(&cb).contains(RENAMED));
    }
}

#[test]
fn outputs_are_deterministic() {
    let full_a = Full::new(&fixture(GOOD), &fixture(CHANGED));
    let full_b = Full::new(&fixture(GOOD), &fixture(CHANGED));
    let (ca, cb) = (full_a.ctx(), full_b.ctx());
    let first = all_outputs(&ca);
    assert_eq!(first, all_outputs(&ca), "rendering twice differs");
    assert_eq!(first, all_outputs(&cb), "independent runs differ");
}

const RECORD_ORDER: [&str; 6] = [
    "header",
    "process",
    "event",
    "finding",
    "accounting",
    "trailer",
];

#[test]
fn export_lines_parse_with_stable_identifiers() {
    let full = Full::new(&fixture(GOOD), &fixture(CHANGED));
    let ctx = full.ctx();
    let export = export_jsonl(&ctx);
    let doc = ctx.doc();
    let cap = doc.capture.capture_id.as_str();
    for line in export.lines() {
        assert!(
            line.starts_with("{\"schema\":\"runfoil-export/1\",\"record\":\""),
            "{line}"
        );
        assert!(!line.contains('\r'));
    }
    let recs = jsonl(&export);
    assert_eq!(recs[0]["record"], "header");
    assert_eq!(recs.last().unwrap()["record"], "trailer");
    let mut last_rank = 0;
    for r in &recs {
        assert_eq!(r["capture_id"], cap);
        let rank = RECORD_ORDER.iter().position(|k| r["record"] == *k).unwrap();
        assert!(rank >= last_rank, "record order");
        last_rank = rank;
    }
    let events: Vec<&Value> = recs.iter().filter(|r| r["record"] == "event").collect();
    assert_eq!(events.len(), doc.events.len());
    let mut last_seq = 0;
    for (r, e) in events.iter().zip(&doc.events) {
        assert_eq!(r["event_id"], e.id.as_str());
        assert_eq!(r["ref"], format!("{cap}:{}", e.id));
        assert_eq!(r["process_id"], e.process.as_str());
        let seq = r["seq"].as_u64().unwrap();
        assert!(seq > last_seq);
        last_seq = seq;
        let spans: Vec<u64> = r["source"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["line"].as_u64().unwrap())
            .collect();
        assert_eq!(spans, e.source.iter().map(|s| s.line).collect::<Vec<_>>());
    }
    let processes: Vec<&Value> = recs.iter().filter(|r| r["record"] == "process").collect();
    assert_eq!(processes.len(), doc.processes.len());
    for (r, p) in processes.iter().zip(&doc.processes) {
        assert_eq!(r["process_id"], p.id.as_str());
        assert_eq!(r["ref"], format!("{cap}:{}", p.id));
    }
    let exported_refs: Vec<&str> = events.iter().map(|r| r["ref"].as_str().unwrap()).collect();
    let findings: Vec<&Value> = recs.iter().filter(|r| r["record"] == "finding").collect();
    assert_eq!(findings.len(), ctx.input().diagnosis.findings.len());
    for f in &findings {
        for s in f["supporting_events"].as_array().unwrap() {
            assert!(exported_refs.contains(&s.as_str().unwrap()), "{s}");
        }
    }
    let t = recs.last().unwrap();
    for k in ["header", "process", "event", "finding", "accounting"] {
        let n = recs.iter().filter(|r| r["record"] == k).count();
        assert_eq!(
            t["counts"][k].as_u64().unwrap(),
            u64::try_from(n).unwrap(),
            "{k}"
        );
    }
    assert_eq!(
        t["records_total"].as_u64().unwrap(),
        u64::try_from(recs.len()).unwrap()
    );

    // Identifiers are stable across equivalent runs (different PIDs, timestamps, fds).
    let good = Bundle::from_text(&fixture(GOOD));
    let renumbered = Bundle::from_text(&fixture(RENUMBERED));
    let ids = |b: &Bundle| -> Vec<String> {
        jsonl(&export_jsonl(&b.ctx()))
            .iter()
            .filter_map(|r| {
                r["event_id"]
                    .as_str()
                    .or_else(|| {
                        r["process_id"]
                            .as_str()
                            .filter(|_| r["record"] == "process")
                    })
                    .map(str::to_string)
            })
            .collect()
    };
    assert_eq!(ids(&good), ids(&renumbered));
}

#[test]
fn export_header_reports_the_input_verification_status() {
    let text = fixture(CHANGED);
    let verified = Bundle::from_text(&text);
    let unverified = Bundle::unverified(import(&text));
    for (b, status, overall, integrity) in [
        (&verified, "verified", "pass", "pass"),
        (&unverified, "unverified", "fail", "not_checked"),
    ] {
        let ctx = b.ctx();
        let h = &jsonl(&export_jsonl(&ctx))[0];
        let v = &h["verification"];
        assert_eq!(v["status"], status);
        assert_eq!(v["overall"], overall);
        assert_eq!(v["integrity"], integrity);
        assert_eq!(v["structure"], "pass");
        assert_eq!(v["provenance"], "not_established");
        assert_eq!(h["evidence_sha256"], b.sha.as_str());
        assert_eq!(
            h["evidence_bytes"].as_u64().unwrap(),
            u64::try_from(b.bytes.len()).unwrap()
        );
        assert_eq!(v["overall"], serde_json::to_value(b.verify.status).unwrap());
        let r = report_value(&ctx);
        assert_eq!(r["verification"]["status"], status);
        assert_eq!(r["verification"]["overall"], overall);
        assert_eq!(r["verification"]["integrity"]["status"], integrity);
    }
}

#[test]
fn unverified_evidence_is_labeled_everywhere() {
    let b = Bundle::unverified(import(&fixture(CHANGED)));
    let ctx = b.ctx();
    assert!(render_text(&ctx).contains("UNVERIFIED"));
    assert!(render_markdown(&ctx).contains("**UNVERIFIED**"));
    assert!(render_html(&ctx).contains("UNVERIFIED"));
    let r = report_value(&ctx);
    let codes: Vec<&str> = r["limitations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| l["code"].as_str().unwrap())
        .collect();
    assert!(codes.contains(&"unverified_evidence"), "{codes:?}");
    assert_eq!(r["verification"]["manifest"]["present"], false);
    let summary = inspect(&ctx.input().evidence, None).unwrap();
    assert!(render_inspect_text(&summary).contains("UNVERIFIED"));
    let j: Value = serde_json::from_str(&inspect_json(&summary)).unwrap();
    assert_eq!(j["verification"], "unverified");

    let v = Bundle::from_text(&fixture(CHANGED));
    let vctx = v.ctx();
    assert!(!render_text(&vctx).contains("UNVERIFIED"));
    assert!(!render_markdown(&vctx).contains("UNVERIFIED"));
}

/// Finds the event whose source lines are exactly `lines`.
fn event_at<'d>(doc: &'d runfoil_core::EvidenceDocument, lines: &[u64]) -> &'d runfoil_core::Event {
    doc.events
        .iter()
        .find(|e| e.source.iter().map(|s| s.line).collect::<Vec<_>>() == lines)
        .unwrap_or_else(|| panic!("no event at lines {lines:?}"))
}

#[test]
fn inspect_event_matches_the_good_labels() {
    let text = fixture(GOOD);
    let b = Bundle::from_text(&text);
    let ev = b.evidence();
    let obs = labels()["fixtures"][GOOD]["observations"].clone();
    let obs = obs.as_array().unwrap();
    assert!(obs.len() >= 10);
    for o in obs {
        let lines: Vec<u64> = match o.get("lines") {
            Some(ls) => ls
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l.as_u64().unwrap())
                .collect(),
            None => vec![o["line"].as_u64().unwrap()],
        };
        let e = event_at(&b.doc, &lines);
        let one = inspect(&ev, Some(&e.id)).unwrap();
        let view = one.event.as_ref().unwrap();
        let j: Value = serde_json::from_str(&inspect_json(&one)).unwrap();
        assert_eq!(j["view"], "event");
        if o["kind"] == "exit" {
            assert_eq!(j["event"]["kind"], "exit", "{o}");
        } else {
            assert_eq!(view.name, o["syscall"].as_str().unwrap(), "{o}");
            assert_eq!(j["event"]["outcome"], o["outcome"], "{o}");
            assert_eq!(
                j["event"]["errno"],
                o.get("errno").cloned().unwrap_or(Value::Null),
                "{o}"
            );
        }
        let spans: Vec<u64> = view.source.iter().map(|s| s.line).collect();
        assert_eq!(spans, lines, "{o}");
        let txt = render_inspect_text(&one);
        let expected_spans = view
            .source
            .iter()
            .map(|s| format!("{}:{}-{}", s.line, s.byte_start, s.byte_end))
            .collect::<Vec<_>>()
            .join(", ");
        assert!(
            txt.contains(&format!("source     {expected_spans}")),
            "{txt}"
        );
        for s in &view.source {
            let (a, z) = (
                usize::try_from(s.byte_start).unwrap(),
                usize::try_from(s.byte_end).unwrap(),
            );
            assert_eq!(&text[a..z], raw_line(&text, s.line));
        }
        assert!(!txt.contains(SECRET));
    }
}

#[test]
fn inspect_event_lookup_in_the_changed_run() {
    let b = Bundle::from_text(&fixture(CHANGED));
    let ev = b.evidence();
    let cap = b.doc.capture.capture_id.clone();

    // Unfinished/resumed pair: one event, two spans.
    let wait = event_at(&b.doc, &[14, 21]);
    let one = inspect(&ev, Some(&wait.id)).unwrap();
    let view = one.event.unwrap();
    assert_eq!(view.name, "wait4");
    assert_eq!(view.source.len(), 2);

    // Qualified and unqualified references find the same event.
    let open = event_at(&b.doc, &[11]);
    let q = inspect(&ev, Some(&format!("{cap}:{}", open.id))).unwrap();
    let u = inspect(&ev, Some(&open.id)).unwrap();
    assert_eq!(inspect_json(&q), inspect_json(&u));
    let view = q.event.unwrap();
    assert_eq!(view.errno.as_deref(), Some("ENOENT"));
    assert_eq!(view.reference, format!("{cap}:{}", open.id));
    assert!(render_inspect_text(&u).contains("errno ENOENT"));

    for (reference, class) in [
        ("x11", "invalid_event_reference"),
        ("", "invalid_event_reference"),
        ("e0", "invalid_event_reference"),
        ("cap-0000000000000000:e1", "foreign_event_reference"),
        ("e999999", "event_not_found"),
    ] {
        let err: ReportError = inspect(&ev, Some(reference)).unwrap_err();
        assert_eq!(err.class(), class, "{reference:?}");
        assert_eq!(err.exit_code(), 2);
    }
    // Boundary: the last event exists, the one after it does not.
    let n = b.doc.events.len();
    assert!(inspect(&ev, Some(&format!("e{n}"))).is_ok());
    assert_eq!(
        inspect(&ev, Some(&format!("e{}", n + 1)))
            .unwrap_err()
            .class(),
        "event_not_found"
    );
}

/// The Splunk recipe in docs/INTEGRATIONS.md takes the event time from the first
/// `"time":"` in a line. That must be the event's own `time` field, even when untrusted
/// strings contain the same characters.
#[test]
fn export_time_prefix_is_unambiguous() {
    let planted = "4100  1700000000.100000 execve(\"/opt/sample/bin/sampled\", [\"sampled\", \"\\\"time\\\":\\\"1999-01-01T00:00:00.000000Z\"], 0x1 /* 1 vars */) = 0 <0.000010>\n\
                   4100  1700000000.100100 openat(AT_FDCWD, \"/tmp/\\\"time\\\":\\\"1999-01-01T00:00:00.000000Z\", O_RDONLY) = -1 ENOENT (No such file or directory) <0.000005>\n\
                   4100  1700000000.100200 exit_group(1) = ?\n\
                   4100  1700000000.100300 +++ exited with 1 +++\n";
    let relative = "4100  0.000000 execve(\"/opt/sample/bin/sampled\", [\"sampled\"], 0x1 /* 1 vars */) = 0\n\
                    4100  0.000100 exit_group(0) = ?\n\
                    4100  0.000100 +++ exited with 0 +++\n";
    let planted_bundle = Bundle::from_text(planted);
    assert!(
        planted_bundle
            .doc
            .events
            .iter()
            .any(|e| serde_json::to_string(&e.args)
                .unwrap()
                .contains("\\\"time\\\":\\\"1999")),
        "the planted string must reach the evidence for this test to mean anything"
    );
    let full = Full::new(&fixture(GOOD), &fixture(CHANGED));
    let others = [planted_bundle, Bundle::from_text(relative)];
    let mut exports = vec![export_jsonl(&full.ctx())];
    exports.extend(others.iter().map(|b| export_jsonl(&b.ctx())));
    let mut timed = 0;
    for export in &exports {
        for (line, rec) in export.lines().zip(jsonl(export)) {
            let found = line.find("\"time\":\"").map(|i| &line[i + 8..i + 8 + 27]);
            match rec["time"].as_str() {
                Some(t) => {
                    assert_eq!(rec["record"], "event");
                    assert_eq!(found, Some(t), "{line}");
                    timed += 1;
                }
                None => assert_eq!(found, None, "{line}"),
            }
        }
    }
    // Every event of the two epoch-timestamped traces, none of the relative one.
    assert_eq!(
        timed,
        full.observed.doc.events.len() + others[0].doc.events.len()
    );
}

//! Acceptance: the synthetic fixtures imported through the real parser, checked against the
//! hand-written labels, plus a renamed variant (no product-specific names in product code).
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::collections::BTreeSet;

use common::*;
use runfoil_analysis::diagnosis::{Diagnosis, FindingKind};
use runfoil_core::{Confidence, EventKind, EvidenceDocument, Outcome, Severity};
use serde_json::Value;

const CHANGED: &str = "notewell-changed.strace";
const GOOD: &str = "notewell-good.strace";
const GOOD_RENUMBERED: &str = "notewell-good-renumbered.strace";

fn labels() -> Value {
    serde_json::from_slice(&fixture_bytes("labels.json")).unwrap()
}

fn line_count(bytes: &[u8]) -> u64 {
    bytes
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .count() as u64
}

/// A labelled observation resolved to an event.
#[derive(Debug)]
struct Resolved {
    id: String,
    line: u64,
    labelled_line: u64,
}

impl Resolved {
    fn exact(&self) -> bool {
        self.line == self.labelled_line
    }
}

/// Resolves a label observation through the events' source spans. A syscall label matches an
/// event of that syscall; an exit label matches a process exit record with that code. When no
/// event at the labelled line matches, the nearest matching event within one line is returned
/// and marked inexact, so a test can report the mismatch instead of panicking here.
fn resolve(doc: &EvidenceDocument, obs: &Value) -> Resolved {
    let labelled_line = obs["line"]
        .as_u64()
        .or_else(|| obs["lines"][0].as_u64())
        .expect("label line");
    let matches = |e: &runfoil_core::Event| -> bool {
        if let Some(sc) = obs["syscall"].as_str() {
            return e.kind == EventKind::Syscall && e.name == sc;
        }
        if obs["kind"] == "exit" {
            let code = obs["exit_code"].as_i64().unwrap() as i32;
            return doc.processes.iter().any(|p| {
                p.exit
                    .as_ref()
                    .is_some_and(|x| x.event == e.id && x.code == Some(code))
            });
        }
        false
    };
    let mut best: Option<(u64, &runfoil_core::Event, u64)> = None;
    for e in &doc.events {
        if !matches(e) {
            continue;
        }
        for span in &e.source {
            let dist = span.line.abs_diff(labelled_line);
            if dist <= 1 && best.is_none_or(|(d, _, _)| dist < d) {
                best = Some((dist, e, span.line));
            }
        }
    }
    let (_, e, line) = best.unwrap_or_else(|| panic!("label {obs} matches no event"));
    Resolved {
        id: e.id.clone(),
        line,
        labelled_line,
    }
}

fn observations(fixture: &str) -> Vec<Value> {
    labels()["fixtures"][fixture]["observations"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn find_obs(fixture: &str, pred: impl Fn(&Value) -> bool) -> Value {
    observations(fixture)
        .into_iter()
        .find(|o| pred(o))
        .expect("observation")
}

#[test]
fn labels_resolve_exactly_to_events() {
    for fixture in [CHANGED, GOOD] {
        let bytes = fixture_bytes(fixture);
        let doc = import(&bytes);
        let lines = line_count(&bytes);
        let mut inexact = BTreeSet::new();
        for obs in observations(fixture) {
            let r = resolve(&doc, &obs);
            assert!(r.line <= lines);
            if !r.exact() {
                inexact.insert(r.labelled_line);
            }
        }
        assert!(inexact.is_empty(), "{fixture}: {inexact:?}");
    }
}

fn check_changed(doc: &EvidenceDocument, diag: &Diagnosis, name: &str) {
    let expected = &labels()["fixtures"][CHANGED]["expected_diagnosis"];
    let target = expected["target"]
        .as_str()
        .unwrap()
        .replace("notewell", name);
    let f = &diag.findings[0];
    assert_eq!(f.rule_id, "RF-D002", "{:#?}", diag.findings);
    assert_eq!(f.kind, FindingKind::Diagnosis);
    assert_eq!(f.target, target);
    assert_eq!(f.errno.as_deref(), expected["errno"].as_str());
    assert_eq!(f.outcome, Some(Outcome::Failed));
    assert_eq!(f.confidence, Confidence::Verified, "observation confidence");
    let rc = f.root_cause.as_ref().expect("root cause");
    assert!(matches!(
        rc.confidence,
        Confidence::Correlated | Confidence::Hypothesis
    ));
    assert_eq!(
        rc.confidence,
        Confidence::Correlated,
        "stderr write + exit 78 after the failure"
    );
    assert_eq!(f.severity, Severity::High);

    let open = resolve(doc, &find_obs(CHANGED, |o| o["line"] == 11));
    let exit = resolve(doc, &find_obs(CHANGED, |o| o["kind"] == "exit"));
    let write = resolve(doc, &find_obs(CHANGED, |o| o["syscall"] == "write"));
    assert_eq!(open.labelled_line, 11);
    assert!(open.exact());
    assert_eq!(
        f.supporting_events[0], open.id,
        "anchored at the failed open"
    );
    assert!(
        f.supporting_events.contains(&exit.id),
        "{:?} lacks exit {}",
        f.supporting_events,
        exit.id
    );
    assert!(f.supporting_events.contains(&write.id));
    assert!(
        f.symptoms
            .iter()
            .any(|s| s.events == vec![write.id.clone()] && s.statement.contains("standard error"))
    );
    assert!(
        f.symptoms
            .iter()
            .any(|s| s.events == vec![exit.id.clone()] && s.statement.contains("78"))
    );
    assert!(f.statement.contains(&target));
    assert!(rc.statement.contains("78"));

    // The optional home-directory probe is never the root cause.
    for g in diag
        .findings
        .iter()
        .filter(|g| g.target.contains(&format!(".{name}.local.conf")))
    {
        assert!(g.root_cause.is_none(), "{g:#?}");
    }
    // The benign logger child is not flagged, and the root's termination is grouped.
    assert!(diag.findings.iter().all(|g| !g.target.contains("logger")));
    assert!(!diag.findings.iter().any(|g| g.rule_id == "RF-D006"));
    assert!(
        !diag.findings.iter().any(|g| g.rule_id == "RF-D009"),
        "the capture is complete"
    );
}

#[test]
fn changed_fixture_diagnoses_the_missing_configuration() {
    let doc = import(&fixture_bytes(CHANGED));
    let (_, diag, graph) = analyze(&doc);
    check_changed(&doc, &diag, "notewell");
    assert_eq!(
        diag.coverage.capture,
        runfoil_core::CaptureCompleteness::Complete
    );
    assert!(
        graph
            .nodes
            .iter()
            .any(|n| n.id == "file:/etc/notewell/notewell.conf")
    );
    assert!(graph.nodes.iter().any(|n| n.id == "ep:unix:/dev/log"));
}

fn check_good(diag: &Diagnosis, name: &str) {
    assert!(
        diag.findings.iter().all(|f| f.severity != Severity::High),
        "{:#?}",
        diag.findings
    );
    assert!(
        diag.findings
            .iter()
            .all(|f| f.root_cause.is_none() && f.kind == FindingKind::Observation)
    );
    let probe = one(diag, "RF-D002");
    assert_eq!(probe.target, format!("/home/alice/.{name}.local.conf"));
    assert_eq!(probe.severity, Severity::Info);
    assert!(
        probe
            .missing_context
            .iter()
            .any(|m| m.contains("not treated as a root cause"))
    );
    assert!(
        !diag
            .findings
            .iter()
            .any(|f| f.rule_id == "RF-D006" || f.rule_id == "RF-D009")
    );
}

#[test]
fn good_fixture_is_a_negative_control() {
    let doc = import(&fixture_bytes(GOOD));
    let (_, diag, _) = analyze(&doc);
    check_good(&diag, "notewell");
    let probe = one(&diag, "RF-D002");
    let obs = resolve(&doc, &find_obs(GOOD, |o| o["line"] == 14));
    assert_eq!(probe.supporting_events, vec![obs.id]);
    // The exclusive create by the child is an established new file (line 25).
    let created = resolve(&doc, &find_obs(GOOD, |o| o["line"] == 25));
    let b4: Vec<_> = of(&diag, "RF-B004");
    let gz = b4
        .iter()
        .find(|f| f.target.ends_with("daily.db.gz"))
        .unwrap();
    assert_eq!(gz.supporting_events, vec![created.id]);
    assert_eq!(gz.confidence, Confidence::Verified);
}

type Summary = Vec<(String, String, Severity, Confidence, Option<String>)>;

fn summary(d: &Diagnosis) -> Summary {
    d.findings
        .iter()
        .map(|f| {
            (
                f.rule_id.clone(),
                f.target.clone(),
                f.severity,
                f.confidence,
                f.errno.clone(),
            )
        })
        .collect()
}

#[test]
fn renumbered_good_fixture_gives_the_same_findings() {
    let (_, a, ga) = analyze(&import(&fixture_bytes(GOOD)));
    let (_, b, gb) = analyze(&import(&fixture_bytes(GOOD_RENUMBERED)));
    assert_eq!(summary(&a), summary(&b));
    let kinds = |g: &runfoil_analysis::Graph| {
        let mut v: Vec<(String, String)> = g
            .edges
            .iter()
            .filter(|e| !e.to.starts_with("proc:") && !e.from.starts_with("proc:unknown"))
            .map(|e| (e.kind.as_str().to_string(), e.to.clone()))
            .collect();
        v.sort();
        v
    };
    let ka = kinds(&ga);
    let kb: Vec<(String, String)> = kinds(&gb)
        .into_iter()
        .filter(|(_, to)| !to.starts_with("ep:inet:127.0.0.1:") || to.ends_with(":7070"))
        .collect();
    let ka: Vec<(String, String)> = ka
        .into_iter()
        .filter(|(_, to)| !to.starts_with("ep:inet:127.0.0.1:") || to.ends_with(":7070"))
        .collect();
    assert_eq!(ka, kb);
}

fn renamed(fixture: &str, name: &str) -> EvidenceDocument {
    let text = String::from_utf8(fixture_bytes(fixture)).unwrap();
    assert!(text.contains("notewell"));
    let variant = text.replace("notewell", name);
    assert!(!variant.contains("notewell"));
    import(variant.as_bytes())
}

#[test]
fn renamed_variant_gives_the_same_findings_with_renamed_targets() {
    for name in ["quillpad", "zz-tool"] {
        let doc = renamed(CHANGED, name);
        let (_, diag, graph) = analyze(&doc);
        check_changed(&doc, &diag, name);
        let (_, orig, orig_graph) = analyze(&import(&fixture_bytes(CHANGED)));
        let back = |s: &str| s.replace(name, "notewell");
        assert_eq!(diag.findings.len(), orig.findings.len());
        for (a, b) in diag.findings.iter().zip(&orig.findings) {
            assert_eq!(a.id, b.id);
            assert_eq!(back(&a.target), b.target);
            assert_eq!(back(&a.statement), b.statement);
            assert_eq!(a.supporting_events, b.supporting_events);
            assert_eq!(
                (a.severity, a.confidence, a.rank),
                (b.severity, b.confidence, b.rank)
            );
        }
        let ids = |g: &runfoil_analysis::Graph| {
            g.nodes.iter().map(|n| back(&n.id)).collect::<BTreeSet<_>>()
        };
        assert_eq!(ids(&graph), ids(&orig_graph));
        assert_eq!(graph.edges.len(), orig_graph.edges.len());

        let good = renamed(GOOD, name);
        let (_, gdiag, _) = analyze(&good);
        check_good(&gdiag, name);
    }
}

#[test]
fn fixture_analysis_is_deterministic() {
    for fixture in [CHANGED, GOOD, GOOD_RENUMBERED] {
        let doc = import(&fixture_bytes(fixture));
        let (_, d1, g1) = analyze(&doc);
        let (_, d2, g2) = analyze(&doc);
        assert_eq!(
            serde_json::to_string(&d1.to_json()).unwrap(),
            serde_json::to_string(&d2.to_json()).unwrap()
        );
        assert_eq!(g1.to_dot(), g2.to_dot());
    }
}

#[test]
fn directory_named_after_the_config_stem_is_not_a_fallback() {
    let text = String::from_utf8(fixture_bytes(CHANGED)).unwrap();
    let mut lines: Vec<&str> = text.lines().collect();
    assert!(lines[10].contains("\"/etc/notewell/notewell.conf\""));
    // The program then stats and opens the directory named after the file's stem.
    let extra = [
        "4310  1733390000.202050 newfstatat(AT_FDCWD, \"/etc/notewell\", {st_mode=S_IFDIR|0755, st_size=4096, ...}, 0) = 0 <0.000007>",
        "4310  1733390000.202060 openat(AT_FDCWD, \"/etc/notewell\", O_RDONLY|O_NONBLOCK|O_CLOEXEC|O_DIRECTORY) = 3</etc/notewell> <0.000010>",
        "4310  1733390000.202070 close(3</etc/notewell>) = 0 <0.000004>",
    ];
    for (n, l) in extra.iter().enumerate() {
        lines.insert(11 + n, l);
    }
    let variant = format!("{}\n", lines.join("\n"));
    let doc = import(variant.as_bytes());
    let (_, diag, _) = analyze(&doc);
    let f = &diag.findings[0];
    assert_eq!(f.id, "RF-D002@e11", "{:#?}", diag.findings);
    assert_eq!(f.target, "/etc/notewell/notewell.conf");
    assert_eq!(
        f.root_cause.as_ref().map(|r| r.confidence),
        Some(Confidence::Correlated)
    );
    assert!(
        f.statement.contains("No later successful"),
        "{}",
        f.statement
    );
}

#[test]
fn fixture_findings_have_no_repeated_next_steps() {
    for fixture in [CHANGED, GOOD] {
        let (_, diag, _) = analyze(&import(&fixture_bytes(fixture)));
        for f in &diag.findings {
            let shared = f
                .next_steps
                .iter()
                .filter(|s| s.contains("should exist on this host"))
                .count();
            assert!(shared <= 1, "{fixture} {}: {:#?}", f.id, f.next_steps);
        }
    }
}

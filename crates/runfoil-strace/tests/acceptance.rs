//! Acceptance fixtures: the hand-written labels in `fixtures/acceptance/labels.json`.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{SECRET, check_invariants, event_at_line, fixture, fixture_path};
use runfoil_core::model::{
    Arg, CaptureCompleteness, EventKind, EvidenceDocument, Outcome, ParseCompleteness, Relation,
};
use runfoil_strace::{ImportOptions, import_bytes, import_reader};
use serde_json::Value;

fn labels() -> Value {
    serde_json::from_slice(&fixture("labels.json")).unwrap()
}

fn import_text(text: &str) -> EvidenceDocument {
    let doc = import_bytes(text.as_bytes(), &ImportOptions::default());
    check_invariants(&doc);
    doc
}

fn outcome_name(o: Outcome) -> String {
    serde_json::to_value(o)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

/// True when the event's arguments or return annotation mention `target`.
fn mentions_target(ev: &runfoil_core::model::Event, target: &str) -> bool {
    let json = serde_json::to_string(&ev.args).unwrap();
    if let Some(rest) = target.strip_prefix("fd ") {
        // "fd 2 (/dev/pts/0)"
        let (fd, path) = rest.split_once(" (").unwrap();
        let path = path.trim_end_matches(')');
        return ev
            .args
            .iter()
            .any(|a| matches!(a, Arg::Fd { v, path: p } if v.to_string() == fd && p == path));
    }
    if let Some((ip, port)) = target.rsplit_once(':')
        && port.bytes().all(|b| b.is_ascii_digit())
        && ip.contains('.')
    {
        return json.contains(&format!("\"{ip}\"")) && json.contains(&format!("\"v\":{port}"));
    }
    json.contains(&format!("\"{target}\""))
        || ev.ret.as_ref().and_then(|r| r.fd_path.as_deref()) == Some(target)
}

fn event_on(doc: &EvidenceDocument, line: u64) -> Option<&runfoil_core::model::Event> {
    doc.events
        .iter()
        .find(|e| e.source.iter().any(|s| s.line == line))
}

fn observation_matches(ev: &runfoil_core::model::Event, o: &Value, target: Option<&str>) -> bool {
    if o["kind"].as_str() == Some("exit") {
        let code = o["exit_code"].as_i64().unwrap();
        return ev.kind == EventKind::Exit && ev.args == vec![Arg::Int { v: code }];
    }
    ev.kind == EventKind::Syscall
        && ev.name == o["syscall"].as_str().unwrap()
        && outcome_name(ev.outcome) == o["outcome"].as_str().unwrap()
        && o["errno"].as_str().is_none_or(|e| ev.errno() == Some(e))
        && target.is_none_or(|t| mentions_target(ev, t))
}

fn check_fixture(name: &str, text: &str, fx: &Value, rename: Option<(&str, &str)>) {
    let doc = import_text(text);
    assert_eq!(
        doc.capture.completeness.capture,
        CaptureCompleteness::Complete,
        "{name}"
    );
    assert_eq!(
        doc.capture.completeness.parse,
        ParseCompleteness::Complete,
        "{name}"
    );
    assert!(doc.warnings.is_empty(), "{name}: {:?}", doc.warnings);
    let fix = |s: &str| match rename {
        Some((from, to)) => s.replace(from, to),
        None => s.to_string(),
    };
    let root_exit = fx["root_exit_code"].as_i64().unwrap();
    let root = &doc.processes[0];
    assert_eq!(
        i64::from(root.exit.as_ref().unwrap().code.unwrap()),
        root_exit,
        "{name}"
    );
    let Some(obs) = fx["observations"].as_array() else {
        return;
    };
    for o in obs {
        if let Some(lines) = o["lines"].as_array() {
            let lines: Vec<u64> = lines.iter().map(|l| l.as_u64().unwrap()).collect();
            let ev = event_at_line(&doc, lines[0]);
            let got: Vec<u64> = ev.source.iter().map(|s| s.line).collect();
            assert_eq!(got, lines, "{name}: split call is one event with two spans");
            assert!(std::ptr::eq(ev, event_at_line(&doc, lines[1])));
            assert_eq!(ev.name, o["syscall"].as_str().unwrap());
            assert_eq!(outcome_name(ev.outcome), o["outcome"].as_str().unwrap());
            continue;
        }
        let line = o["line"].as_u64().unwrap();
        let target = o["target"].as_str().map(fix);
        let ev = event_on(&doc, line).unwrap_or_else(|| panic!("{name}: no event on line {line}"));
        assert!(
            observation_matches(ev, o, target.as_deref()),
            "{name} line {line}"
        );
        assert_eq!(ev.source.len(), 1);
        if o["kind"].as_str() == Some("exit") {
            let code = o["exit_code"].as_i64().unwrap();
            let p = doc.process(&ev.process).unwrap();
            assert_eq!(p.exit.as_ref().unwrap().event, ev.id);
            assert_eq!(i64::from(p.exit.as_ref().unwrap().code.unwrap()), code);
        }
    }
}

#[test]
fn labelled_observations_resolve_to_events() {
    let l = labels();
    for name in ["notewell-good.strace", "notewell-changed.strace"] {
        let text = String::from_utf8(fixture(name)).unwrap();
        check_fixture(name, &text, &l["fixtures"][name], None);
    }
}

#[test]
fn renamed_variant_produces_the_same_structure() {
    let l = labels();
    for name in ["notewell-good.strace", "notewell-changed.strace"] {
        let text = String::from_utf8(fixture(name)).unwrap();
        let renamed = text.replace("notewell", "quillbox");
        assert_ne!(text, renamed);
        check_fixture(
            name,
            &renamed,
            &l["fixtures"][name],
            Some(("notewell", "quillbox")),
        );
        let a = import_text(&text);
        let b = import_text(&renamed);
        assert_eq!(a.events.len(), b.events.len());
        assert_ne!(a.capture.capture_id, b.capture.capture_id);
        for (x, y) in a.events.iter().zip(&b.events) {
            assert_eq!(
                (x.kind, &x.name, x.outcome, x.parse),
                (y.kind, &y.name, y.outcome, y.parse)
            );
            // "quillbox" and "notewell" have the same length, so spans are identical.
            assert_eq!(x.source, y.source);
        }
    }
}

#[test]
fn child_process_links_to_the_clone_event() {
    let doc = import_text(&String::from_utf8(fixture("notewell-good.strace")).unwrap());
    assert_eq!(doc.processes.len(), 2);
    let clone = event_at_line(&doc, 22);
    assert_eq!(clone.name, "clone");
    let p1 = &doc.processes[0];
    let p2 = &doc.processes[1];
    assert_eq!(p1.id, "p1");
    assert_eq!(p1.parent.relation, Relation::Unknown);
    assert_eq!(p2.id, "p2");
    assert_eq!(p2.parent.process.as_deref(), Some("p1"));
    assert_eq!(p2.parent.relation, Relation::Direct);
    assert_eq!(p2.parent.event.as_deref(), Some(clone.id.as_str()));
    assert_eq!(clone.process, "p1");
    assert_eq!(p2.executable.as_deref(), Some("/usr/bin/gzip"));
    assert_eq!(event_at_line(&doc, 24).process, "p2");
    assert_eq!(doc.accounting.resumed_pairs, 1);
    assert_eq!(doc.accounting.input_lines, 33);
    assert_eq!(doc.events.len(), 32);
}

#[test]
fn renumbered_fixture_has_the_same_events() {
    let a = import_text(&String::from_utf8(fixture("notewell-good.strace")).unwrap());
    let b = import_text(&String::from_utf8(fixture("notewell-good-renumbered.strace")).unwrap());
    assert_eq!(a.events.len(), b.events.len());
    assert_eq!(a.processes.len(), b.processes.len());
    for (x, y) in a.events.iter().zip(&b.events) {
        assert_eq!(
            (x.kind, &x.name, x.outcome, &x.process),
            (y.kind, &y.name, y.outcome, &y.process)
        );
    }
    assert_ne!(a.capture.capture_id, b.capture.capture_id);
    assert_eq!(b.processes[0].pid, 7001);
    assert_eq!(b.processes[1].parent.process.as_deref(), Some("p1"));
}

#[test]
fn dummy_secret_never_reaches_the_document() {
    let l = labels();
    for name in [
        "notewell-good.strace",
        "notewell-changed.strace",
        "notewell-good-renumbered.strace",
    ] {
        let raw = fixture(name);
        assert!(
            String::from_utf8_lossy(&raw).contains(SECRET),
            "fixture carries the marker"
        );
        let doc = import_bytes(&raw, &ImportOptions::default());
        let json = serde_json::to_string(&doc).unwrap();
        assert!(!json.contains(SECRET), "{name}");
        assert!(!json.contains("7f3a9c"), "{name}");
        assert!(doc.capture.redaction.redacted_values > 0);
        if let Some(lines) = l["fixtures"][name]["secret_lines"].as_array() {
            for line in lines {
                let ev = event_at_line(&doc, line.as_u64().unwrap());
                assert!(ev.redacted, "{name} line {line}");
            }
        }
    }
}

#[test]
fn reader_and_bytes_imports_agree_on_fixtures() {
    for name in ["notewell-good.strace", "notewell-changed.strace"] {
        let file = std::fs::File::open(fixture_path(name)).unwrap();
        let len = file.metadata().unwrap().len();
        let from_reader = import_reader(file, Some(len), &ImportOptions::default()).unwrap();
        let from_bytes = import_bytes(&fixture(name), &ImportOptions::default());
        assert_eq!(from_reader, from_bytes);
    }
}

#[test]
fn source_name_is_base_name_redacted_and_sanitized() {
    let opts = ImportOptions {
        source_name: Some(format!(
            "/very/private/dir/trace-password={SECRET}\u{1b}[31m.strace"
        )),
        created_at: Some("2026-12-04T00:00:00Z".into()),
        ..ImportOptions::default()
    };
    let doc = import_bytes(&fixture("notewell-good.strace"), &opts);
    check_invariants(&doc);
    let name = doc.capture.source.name.clone().unwrap();
    assert!(!name.contains("private"));
    assert!(!name.contains(SECRET));
    assert!(!name.contains('\u{1b}'));
    assert!(name.starts_with("trace-password=[REDACTED]"));
    assert_eq!(
        doc.capture.created_at.as_deref(),
        Some("2026-12-04T00:00:00Z")
    );
    let none = import_bytes(
        b"",
        &ImportOptions {
            source_name: Some("dir/".into()),
            ..Default::default()
        },
    );
    assert_eq!(none.capture.source.name, None);
}

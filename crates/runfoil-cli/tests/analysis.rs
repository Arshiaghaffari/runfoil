//! Analysis commands through the compiled binary: diagnose, report, export, graph, rules
//! and inspect, on verified and explicitly unverified evidence, with privacy checks.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::fs;

use common::*;
use serde_json::Value;

const CONF: &str = "/etc/notewell/notewell.conf";

fn ids(doc: &Value) -> Vec<String> {
    doc["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap().to_string())
        .collect()
}

/// Asserts the expected root-cause diagnosis of the changed run (`app` is the demo name).
fn assert_changed_diagnosis(d: &Value, evidence: &Value, app: &str) {
    assert_schema("diagnosis.v1.schema.json", d);
    let conf = CONF.replace(APP, app);
    let first = &d["findings"][0];
    assert_eq!(first["rule_id"], "RF-D002");
    assert_eq!(first["kind"], "diagnosis");
    assert_eq!(first["target"], conf.as_str());
    assert_eq!(first["errno"], "ENOENT");
    assert_eq!(first["outcome"], "failed");
    assert_eq!(first["confidence"], "verified");
    assert_eq!(first["rank"], 1);
    let rc = first["root_cause"]["confidence"].as_str().unwrap();
    assert!(["correlated", "hypothesis"].contains(&rc), "{rc}");
    // Every cited event exists, and the anchor is the hand-labelled line 11.
    let known = ids(evidence);
    for e in first["supporting_events"].as_array().unwrap() {
        assert!(known.contains(&e.as_str().unwrap().to_string()), "{e}");
    }
    let anchor = event(evidence, first["supporting_events"][0].as_str().unwrap());
    assert_eq!(anchor["source"][0]["line"], 11);
    assert_eq!(anchor["name"], "openat");
    // The exit-78 termination is cited as a symptom.
    let symptoms = first["symptoms"].to_string();
    assert!(symptoms.contains("78"), "{symptoms}");
    // The optional probe of the same run is not promoted to a root cause.
    for f in d["findings"].as_array().unwrap().iter().skip(1) {
        assert!(f["root_cause"].is_null(), "{f}");
    }
}

#[test]
fn diagnose_changed_run_names_the_missing_configuration() {
    let w = Work::new();
    let ev = w.import_fixture(CHANGED, "changed.json");
    let evidence = w.read_json("changed.json");
    let o = w.run(&["diagnose", ev.to_str().unwrap(), "--format", "json"]);
    o.expect(0);
    let d = o.json();
    assert_changed_diagnosis(&d, &evidence, APP);
    assert!(o.stderr.is_empty(), "{}", o.stderr);
    let rc = d["findings"][0]["root_cause"]["confidence"]
        .as_str()
        .unwrap()
        .to_string();

    let o = w.run(&["diagnose", "changed.json"]);
    o.expect(0);
    assert_no_ansi(&o.stdout);
    let text = o.text();
    assert!(text.starts_with("Runfoil diagnosis"), "{text}");
    // RC-9: the observation confidence and the root-cause confidence are stated separately.
    assert!(
        text.contains(&format!(
            "#1 RF-D002@e11 [diagnosis] severity high, observation verified, root cause {rc}"
        )),
        "{text}"
    );
    assert!(!text.contains("[diagnosis] severity high, confidence verified"));
    assert!(text.contains("#2 RF-D002@e12 [observation] severity info, confidence verified"));
    assert!(text.contains(CONF));
    assert!(text.contains(&format!("root cause ({rc})")));
    assert!(!text.contains("UNVERIFIED"));
}

#[test]
fn diagnose_renamed_variant_is_not_tied_to_the_demo_name() {
    let w = Work::new();
    w.import_text(&renamed_text(CHANGED), "renamed.json");
    let evidence = w.read_json("renamed.json");
    let o = w.run(&["diagnose", "renamed.json", "--format", "json"]);
    o.expect(0);
    let d = o.json();
    assert_changed_diagnosis(&d, &evidence, RENAMED_APP);
    assert!(!o.text().contains(APP));
}

#[test]
fn good_run_probe_is_a_negative_control() {
    for (text, app) in [(fixture_text(GOOD), APP), (renamed_text(GOOD), RENAMED_APP)] {
        let w = Work::new();
        w.import_text(&text, "good.json");
        let o = w.run(&["diagnose", "good.json", "--format", "json"]);
        o.expect(0);
        let d = o.json();
        assert_schema("diagnosis.v1.schema.json", &d);
        let findings = d["findings"].as_array().unwrap();
        for f in findings {
            assert_ne!(f["kind"], "diagnosis", "{f}");
            assert!(f["root_cause"].is_null(), "{f}");
        }
        let probe = format!("/home/alice/.{app}.local.conf");
        let p = findings
            .iter()
            .find(|f| f["target"] == probe.as_str())
            .unwrap_or_else(|| panic!("no finding for {probe}"));
        assert_eq!(p["kind"], "observation");
        assert_eq!(p["severity"], "info");
    }
}

#[test]
fn report_in_every_format() {
    let w = Work::new();
    w.import_fixture(CHANGED, "e.json");
    let o = w.run(&["report", "e.json"]);
    o.expect(0);
    let md = o.text();
    assert!(md.starts_with("# Runfoil investigation report"));
    assert!(md.contains("VERIFIED"));
    assert!(md.contains("RF-D002"));
    assert_no_ansi(&o.stdout);

    let o = w.run(&["report", "e.json", "--format", "text"]);
    o.expect(0);
    assert!(o.text().starts_with("Runfoil report (runfoil-report/1)"));
    assert!(o.text().contains("RF-D002"));
    assert_no_ansi(&o.stdout);

    let o = w.run(&["report", "e.json", "--format", "html"]);
    o.expect(0);
    let html = o.text();
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.trim_end().ends_with("</html>"));
    assert!(!html.to_ascii_lowercase().contains("<script"));
    assert_no_ansi(&o.stdout);

    let o = w.run(&["report", "e.json", "--format", "json"]);
    o.expect(0);
    let r = o.json();
    assert_schema("report.v1.schema.json", &r);
    assert_eq!(r["format"], "runfoil-report");
    assert_eq!(r["verification"]["status"], "verified");
    assert_eq!(r["findings"]["items"][0]["rule_id"], "RF-D002");
    assert_eq!(r["findings"]["items"][0]["target"], CONF);
    assert!(r["baseline"].is_null());
    assert_eq!(r["fingerprint"]["fingerprint"].as_str().unwrap().len(), 64);
    assert_eq!(r["environment"]["created_at"], "2024-12-04T08:13:20Z");
}

#[test]
fn report_output_file_overwrite_contract() {
    let w = Work::new();
    w.import_fixture(CHANGED, "e.json");
    for (fmt, file) in [
        ("markdown", "r.md"),
        ("text", "r.txt"),
        ("html", "r.html"),
        ("json", "r.json"),
    ] {
        let o = w.run(&["report", "e.json", "--format", fmt, "-o", file]);
        o.expect(0);
        assert!(o.stdout.is_empty());
        assert!(o.stderr.contains("wrote"), "{}", o.stderr);
        assert_stderr_prefixed(&o.stderr);
        let first = w.read(file);
        assert!(!first.is_empty());
        let stdout = w.run(&["report", "e.json", "--format", fmt]);
        assert_eq!(stdout.stdout, first, "{fmt}: file and stdout differ");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(w.path(file)).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{fmt}");
        }
        // Refused without --force; the file is untouched.
        fs::write(w.path(file), b"keep").unwrap();
        let o = w.run(&["report", "e.json", "--format", fmt, "-o", file]);
        o.expect_operational().expect_class("output_exists");
        assert_eq!(w.read(file), b"keep");
        // Replaced with --force.
        let o = w.run(&["report", "e.json", "--format", fmt, "-o", file, "--force"]);
        o.expect(0);
        assert_eq!(w.read(file), first);
    }
    // An existing output is refused before any analysis, even for bad evidence.
    let o = w.run(&["report", "missing.json", "-o", "r.md"]);
    o.expect_operational().expect_class("output_exists");
    // A directory is not a valid output.
    fs::create_dir(w.path("dir")).unwrap();
    let o = w.run(&["report", "e.json", "-o", "dir", "--force"]);
    o.expect_operational();
}

#[test]
fn report_with_baseline_includes_the_comparison() {
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    w.import_fixture(RENUMBERED, "renum.json");
    w.import_fixture(CHANGED, "changed.json");
    w.run(&[
        "baseline",
        "create",
        "-o",
        "b.json",
        "good.json",
        "renum.json",
    ])
    .expect(0);
    let o = w.run(&[
        "report",
        "changed.json",
        "--baseline",
        "b.json",
        "--format",
        "json",
    ]);
    o.expect(0);
    let r = o.json();
    assert_schema("report.v1.schema.json", &r);
    assert!(!r["baseline"].is_null());
    let text = r["baseline"].to_string();
    assert!(text.contains("/usr/bin/logger"), "{text}");
    let o = w.run(&["report", "changed.json", "--baseline", "b.json"]);
    o.expect(0);
    // Markdown escapes punctuation in untrusted text.
    assert!(o.text().contains("## Baseline comparison"));
    assert!(o.text().contains("new\\_execution"));
    assert!(o.text().contains("\\/usr\\/bin\\/logger"));
    let o = w.run(&[
        "report",
        "changed.json",
        "--baseline",
        "b.json",
        "--format",
        "text",
    ]);
    o.expect(0);
    assert!(o.text().contains("/usr/bin/logger"));
    // A baseline that cannot be read is an operational error.
    let o = w.run(&["report", "changed.json", "--baseline", "none.json"]);
    o.expect_operational().expect_class("unreadable_input");
    // A malformed baseline is an invalid document.
    w.write("bad.json", b"{\"format\":\"runfoil-baseline\"}");
    let o = w.run(&["report", "changed.json", "--baseline", "bad.json"]);
    o.expect(3);
    assert!(o.stdout.is_empty());
}

fn parse_jsonl(bytes: &[u8]) -> Vec<Value> {
    assert_no_ansi(bytes);
    let text = std::str::from_utf8(bytes).unwrap();
    assert!(text.ends_with('\n'));
    text.lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
        .collect()
}

#[test]
fn export_jsonl_records_validate_and_are_counted() {
    let w = Work::new();
    w.import_fixture(CHANGED, "e.json");
    let o = w.run(&["export", "e.json"]);
    o.expect(0);
    let records = parse_jsonl(&o.stdout);
    let validator = schema("export.v1.schema.json");
    for r in &records {
        let errors: Vec<String> = validator.iter_errors(r).map(|e| e.to_string()).collect();
        assert!(errors.is_empty(), "{errors:?}: {r}");
        assert_eq!(r["schema"], "runfoil-export/1");
    }
    assert_eq!(records.first().unwrap()["record"], "header");
    let trailer = records.last().unwrap();
    assert_eq!(trailer["record"], "trailer");
    assert_eq!(trailer["records_total"], records.len() as u64);
    let count = |kind: &str| records.iter().filter(|r| r["record"] == kind).count() as u64;
    for kind in ["header", "process", "event", "finding", "accounting"] {
        assert_eq!(trailer["counts"][kind], count(kind), "{kind}");
    }
    assert_eq!(count("event"), 24);
    assert_eq!(count("process"), 2);
    assert_eq!(records[0]["verification"]["status"], "verified");

    // To a file, with the overwrite contract.
    let o = w.run(&["export", "e.json", "--format", "jsonl", "-o", "x.jsonl"]);
    o.expect(0);
    assert!(o.stdout.is_empty());
    let first = w.read("x.jsonl");
    assert_eq!(parse_jsonl(&first).len(), records.len());
    w.run(&["export", "e.json", "-o", "x.jsonl"])
        .expect_operational()
        .expect_class("output_exists");
    w.run(&["export", "e.json", "-o", "x.jsonl", "--force"])
        .expect(0);
    assert_eq!(w.read("x.jsonl"), first);
}

#[test]
fn graph_json_and_dot() {
    let w = Work::new();
    w.import_fixture(CHANGED, "e.json");
    let o = w.run(&["graph", "e.json"]);
    o.expect(0);
    let g = o.json();
    assert_schema("graph.v1.schema.json", &g);
    let nodes = g["nodes"].as_array().unwrap();
    let edges = g["edges"].as_array().unwrap();
    assert!(nodes.iter().any(|n| n["id"] == "proc:p1"));
    assert!(nodes.iter().any(|n| n["id"] == "proc:p2"));
    let node_ids: Vec<&str> = nodes.iter().map(|n| n["id"].as_str().unwrap()).collect();
    for e in edges {
        assert!(node_ids.contains(&e["from"].as_str().unwrap()), "{e}");
        assert!(node_ids.contains(&e["to"].as_str().unwrap()), "{e}");
    }
    let o = w.run(&["graph", "e.json", "--format", "dot"]);
    o.expect(0);
    assert_no_ansi(&o.stdout);
    let dot = o.text();
    assert!(dot.starts_with("digraph runfoil {"), "{dot}");
    assert!(dot.trim_end().ends_with('}'));
    assert!(dot.contains("\"proc:p1\""));
    // To a file.
    w.run(&["graph", "e.json", "--format", "dot", "-o", "g.dot"])
        .expect(0);
    assert_eq!(w.read("g.dot"), o.stdout);
    w.run(&["graph", "e.json", "-o", "g.dot"])
        .expect_operational()
        .expect_class("output_exists");
    w.run(&["graph", "e.json", "-o", "g.dot", "--force"])
        .expect(0);
    assert_eq!(w.read_json("g.dot"), g);
}

#[test]
fn rules_catalog() {
    let w = Work::new();
    let o = w.run(&["rules", "--format", "json"]);
    o.expect(0);
    let r = o.json();
    assert_schema("rules.v1.schema.json", &r);
    let ids: Vec<&str> = r["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"RF-D002"));
    let mut sorted = ids.clone();
    sorted.sort_unstable();
    assert_eq!(ids, sorted, "rules are listed in a deterministic order");
    let o = w.run(&["rules"]);
    o.expect(0);
    assert_no_ansi(&o.stdout);
    for id in ids {
        assert!(o.text().contains(id), "{id}");
    }
}

#[test]
fn inspect_summary_and_event_views() {
    let w = Work::new();
    w.import_fixture(CHANGED, "e.json");
    let o = w.run(&["inspect", "e.json", "--format", "json"]);
    o.expect(0);
    let s = o.json();
    assert_eq!(s["format"], "runfoil-inspect");
    assert_eq!(s["view"], "summary");
    assert_eq!(s["verify_status"], "pass");
    let o = w.run(&["inspect", "e.json"]);
    o.expect(0);
    assert!(o.text().contains("processes (2)"));
    assert!(o.text().contains("VERIFIED"));

    let o = w.run(&["inspect", "e.json", "--event", "e11", "--format", "json"]);
    o.expect(0);
    let v = o.json();
    assert_eq!(v["view"], "event");
    assert_eq!(v["event"]["id"], "e11");
    assert_eq!(v["event"]["name"], "openat");
    let o = w.run(&["inspect", "e.json", "--event", "e11"]);
    o.expect(0);
    assert!(o.text().contains("name       openat"));

    w.run(&["inspect", "e.json", "--event", "e999"])
        .expect_operational()
        .expect_class("event_not_found");
}

#[test]
fn inspect_event_resolves_to_the_exact_fixture_line() {
    let w = Work::new();
    w.import_fixture(CHANGED, "changed.json");
    w.import_fixture(GOOD, "good.json");
    let changed = fixture(CHANGED);
    let good = fixture(GOOD);

    let o = w.run(&[
        "inspect",
        "changed.json",
        "--event",
        "e11",
        "--source",
        changed.to_str().unwrap(),
        "--format",
        "json",
    ]);
    o.expect(0);
    assert!(o.stderr.contains("not redacted"));
    let v = o.json();
    let lines = v["source_lines"].as_array().unwrap();
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["line"], 11);
    assert_eq!(lines[0]["text"], fixture_line(CHANGED, 11).as_str());
    assert_eq!(lines[0]["truncated"], false);
    // Byte offsets address the same line in the raw file.
    let raw = fs::read(&changed).unwrap();
    let start = lines[0]["byte_start"].as_u64().unwrap() as usize;
    let end = lines[0]["byte_end"].as_u64().unwrap() as usize;
    assert_eq!(
        std::str::from_utf8(raw.get(start..end).unwrap()).unwrap(),
        fixture_line(CHANGED, 11)
    );

    // The unfinished/resumed wait4 pair resolves to both lines, in text form.
    let doc = w.read_json("good.json");
    let wait = doc["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "wait4")
        .unwrap();
    let id = wait["id"].as_str().unwrap();
    let o = w.run(&[
        "inspect",
        "good.json",
        "--event",
        id,
        "--source",
        good.to_str().unwrap(),
    ]);
    o.expect(0);
    let text = o.text();
    assert!(
        text.contains(&format!("  line 23: {}", fixture_line(GOOD, 23))),
        "{text}"
    );
    assert!(
        text.contains(&format!("  line 29: {}", fixture_line(GOOD, 29))),
        "{text}"
    );

    // The wrong raw file is detected by its digest.
    let o = w.run(&[
        "inspect",
        "changed.json",
        "--event",
        "e11",
        "--source",
        good.to_str().unwrap(),
    ]);
    o.expect(3).expect_class("source_mismatch");
    assert!(o.stdout.is_empty());
    // A raw file that cannot be read.
    let o = w.run(&[
        "inspect",
        "changed.json",
        "--event",
        "e11",
        "--source",
        "nope.strace",
    ]);
    o.expect_operational().expect_class("unreadable_input");
}

#[test]
fn unverified_evidence_requires_opt_in_and_is_labelled() {
    let w = Work::new();
    w.import_fixture(CHANGED, "e.json");
    fs::remove_file(w.path("e.json.manifest.json")).unwrap();
    for cmd in [
        "inspect",
        "diagnose",
        "report",
        "export",
        "graph",
        "fingerprint",
    ] {
        let o = w.run(&[cmd, "e.json"]);
        o.expect(3).expect_class("missing_manifest");
        assert!(o.stdout.is_empty(), "{cmd}");
        assert!(o.stderr.contains("--allow-unverified"), "{cmd}");
    }
    let unverified = |args: &[&str]| {
        let mut a = args.to_vec();
        a.push("--allow-unverified");
        let o = w.run(&a);
        o.expect(0);
        assert!(o.stderr.contains("UNVERIFIED"), "{args:?}: {}", o.stderr);
        assert_stderr_prefixed(&o.stderr);
        o
    };
    let o = unverified(&["diagnose", "e.json"]);
    assert!(o.text().starts_with("UNVERIFIED"), "{}", o.text());
    let o = unverified(&["diagnose", "e.json", "--format", "json"]);
    assert_schema("diagnosis.v1.schema.json", &o.json());
    let o = unverified(&["report", "e.json"]);
    assert!(o.text().contains("**Verification:** UNVERIFIED"));
    let o = unverified(&["report", "e.json", "--format", "text"]);
    assert!(o.text().contains("UNVERIFIED"));
    let o = unverified(&["report", "e.json", "--format", "html"]);
    assert!(o.text().contains("UNVERIFIED"));
    let o = unverified(&["report", "e.json", "--format", "json"]);
    let r = o.json();
    assert_schema("report.v1.schema.json", &r);
    assert_eq!(r["verification"]["status"], "unverified");
    let o = unverified(&["export", "e.json"]);
    let records = parse_jsonl(&o.stdout);
    assert_eq!(records[0]["verification"]["status"], "unverified");
    let o = unverified(&["graph", "e.json", "--format", "dot"]);
    assert!(o.text().starts_with("// UNVERIFIED"));
    let o = unverified(&["graph", "e.json"]);
    assert_schema("graph.v1.schema.json", &o.json());
    let o = unverified(&["inspect", "e.json"]);
    assert!(o.text().starts_with("UNVERIFIED"));
    let o = unverified(&["inspect", "e.json", "--format", "json"]);
    assert_eq!(o.json()["verification"], "unverified");
    unverified(&["fingerprint", "e.json"]);
}

#[test]
fn analysis_outputs_are_reproducible() {
    let a = Work::new();
    let b = Work::new();
    for w in [&a, &b] {
        w.import_fixture(CHANGED, "e.json");
    }
    let cases: &[&[&str]] = &[
        &["diagnose", "e.json", "--format", "json"],
        &["diagnose", "e.json"],
        &["report", "e.json"],
        &["report", "e.json", "--format", "json"],
        &["report", "e.json", "--format", "html"],
        &["report", "e.json", "--format", "text"],
        &["export", "e.json"],
        &["graph", "e.json"],
        &["graph", "e.json", "--format", "dot"],
        &["inspect", "e.json", "--format", "json"],
        &["fingerprint", "e.json", "--format", "json"],
    ];
    for args in cases {
        let x = a.run(args);
        let y = b.run(args);
        x.expect(0);
        assert_eq!(x.stdout, y.stdout, "{args:?}");
    }
}

#[test]
fn dummy_secret_never_reaches_any_output() {
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    w.import_fixture(RENUMBERED, "renum.json");
    w.import_fixture(CHANGED, "changed.json");
    w.run(&[
        "baseline",
        "create",
        "-o",
        "b.json",
        "good.json",
        "renum.json",
    ])
    .expect(0);
    w.run(&["fingerprint", "good.json", "--format", "json"]);
    let mut outputs: Vec<(String, Out)> = Vec::new();
    let cases: Vec<Vec<&str>> = vec![
        vec!["inspect", "good.json"],
        vec!["inspect", "good.json", "--format", "json"],
        vec!["inspect", "good.json", "--event", "e1", "--format", "json"],
        vec!["inspect", "good.json", "--event", "e12"],
        vec!["inspect", "good.json", "--event", "e20"],
        vec!["verify", "good.json", "--format", "json"],
        vec!["diagnose", "good.json", "--format", "json"],
        vec!["diagnose", "changed.json"],
        vec!["report", "good.json"],
        vec!["report", "good.json", "--format", "json"],
        vec!["report", "good.json", "--format", "html"],
        vec!["report", "good.json", "--format", "text"],
        vec![
            "report",
            "changed.json",
            "--baseline",
            "b.json",
            "--format",
            "json",
        ],
        vec!["export", "good.json"],
        vec!["export", "changed.json"],
        vec!["graph", "good.json"],
        vec!["graph", "good.json", "--format", "dot"],
        vec!["diff", "good.json", "changed.json", "--format", "json"],
        vec!["diff", "good.json", "changed.json"],
        vec!["fingerprint", "good.json", "--format", "json"],
        vec!["baseline", "inspect", "b.json", "--format", "json"],
        vec!["baseline", "inspect", "b.json"],
        vec![
            "baseline",
            "compare",
            "b.json",
            "changed.json",
            "--format",
            "json",
        ],
        vec!["baseline", "compare", "b.json", "changed.json"],
    ];
    for args in &cases {
        outputs.push((format!("{args:?}"), w.run(args)));
    }
    for (name, o) in &outputs {
        assert!(o.code == 0 || o.code == 1, "{name}: {}", o.stderr);
        assert!(!o.text().contains(SECRET), "{name} stdout leaks the secret");
        assert!(!o.stderr.contains(SECRET), "{name} stderr leaks the secret");
    }
    for file in w.entries() {
        if file.ends_with(".strace") {
            continue;
        }
        let bytes = w.read(&file);
        assert!(
            !String::from_utf8_lossy(&bytes).contains(SECRET),
            "{file} leaks the secret"
        );
    }
    // The secret was really in the input lines whose events were inspected.
    assert!(fixture_line(GOOD, 1).contains(SECRET));
    assert!(fixture_line(GOOD, 12).contains(SECRET));
    assert!(fixture_line(GOOD, 20).contains(SECRET));
}

/// RP-7: a raw file with bytes appended after what the import read is not the raw input
/// the evidence was imported from, unless the evidence records that the import stopped
/// early; then only the recorded prefix is checked, and the output says so.
#[test]
fn inspect_source_refuses_appended_bytes_unless_the_import_was_truncated() {
    let w = Work::new();
    let raw = fixture(CHANGED);
    w.import_path(&raw, "full.json");
    let mut longer = fs::read(&raw).unwrap();
    longer.extend_from_slice(b"x\n");
    let appended = w.write("appended.strace", &longer);
    for format in ["text", "json"] {
        let o = w.run(&[
            "inspect",
            "full.json",
            "--event",
            "e1",
            "--source",
            appended.to_str().unwrap(),
            "--format",
            format,
        ]);
        o.expect(3).expect_class("source_mismatch");
        assert!(o.stdout.is_empty(), "{format}");
        assert!(o.stderr.contains("read its whole input"), "{}", o.stderr);
    }
    // The exact raw input still matches as a whole file.
    let o = w.run(&[
        "inspect",
        "full.json",
        "--event",
        "e1",
        "--source",
        raw.to_str().unwrap(),
    ]);
    o.expect(0);
    assert!(o.text().contains("(sha256 matches capture.source.sha256)"));
    assert!(!o.stderr.contains("longer than"), "{}", o.stderr);

    // An import truncated by --max-input-bytes covers only a prefix of the raw file.
    let o = w.run(&[
        "import",
        "strace",
        raw.to_str().unwrap(),
        "-o",
        "cut.json",
        "--max-input-bytes",
        "600",
    ]);
    o.expect(0);
    let o = w.run(&[
        "inspect",
        "cut.json",
        "--event",
        "e1",
        "--source",
        raw.to_str().unwrap(),
    ]);
    o.expect(0);
    let text = o.text();
    assert!(
        text.contains(
            "(its first 600 bytes match capture.source.sha256; the import read only 600 bytes)"
        ),
        "{text}"
    );
    assert!(
        text.contains(&format!("  line 1: {}", fixture_line(CHANGED, 1))),
        "{text}"
    );
    assert!(o.stderr.contains("limit_max_input_bytes"), "{}", o.stderr);
    assert!(
        o.stderr.contains("only its first 600 bytes were checked"),
        "{}",
        o.stderr
    );

    // JSON output names the covered scope and length too.
    let json_source = |evidence: &str| {
        let o = w.run(&[
            "inspect",
            evidence,
            "--event",
            "e1",
            "--source",
            raw.to_str().unwrap(),
            "--format",
            "json",
        ]);
        o.expect(0);
        o.json()["source_match"].clone()
    };
    assert_eq!(
        json_source("cut.json"),
        serde_json::json!({"scope": "prefix", "bytes": 600})
    );
    let whole = fs::metadata(&raw).unwrap().len();
    assert_eq!(
        json_source("full.json"),
        serde_json::json!({"scope": "whole_file", "bytes": whole})
    );
}

/// fs-M3: a FIFO (or any other non-regular file) given to --source is refused at once
/// instead of blocking on an open or read that never completes.
#[test]
fn inspect_source_refuses_a_fifo_without_blocking() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let w = Work::new();
    w.import_fixture(CHANGED, "e.json");
    let fifo = w.path("raw.fifo");
    let status = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(status.success());
    let mut child = Command::new(bin())
        .args(["inspect", "e.json", "--event", "e1", "--source", "raw.fifo"])
        .current_dir(w.dir.path())
        .env("SOURCE_DATE_EPOCH", EPOCH)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("inspect --source blocked on a FIFO");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("error[unreadable_input]"), "{stderr}");
    assert!(stderr.contains("not a regular file"), "{stderr}");
    assert!(out.stdout.is_empty());
    // A directory is refused the same way.
    let o = w.run(&["inspect", "e.json", "--event", "e1", "--source", "."]);
    o.expect_operational().expect_class("unreadable_input");
}

/// claims-M6: `inspect` prints the process table built by runfoil-report. A process whose
/// image was set by `execveat(fd, "", ..., AT_EMPTY_PATH)` records an empty executable
/// argument; the table shows the image the runtime resolved through the descriptor (or an
/// unknown-image label), never an empty column.
#[test]
fn inspect_names_the_image_of_an_empty_path_exec() {
    let w = Work::new();
    w.import_text(
        "800 execve(\"/usr/bin/loader\", [\"loader\"], 0x7ffd /* 1 vars */) = 0\n\
         800 openat(AT_FDCWD, \"/tmp/.x/payload\", O_RDONLY|O_CLOEXEC) = 3\n\
         800 execveat(3, \"\", [\"payload\"], 0x7ffd /* 1 vars */, AT_EMPTY_PATH) = 0\n\
         800 openat(AT_FDCWD, \"/etc/hostname\", O_RDONLY) = 4\n\
         800 exit_group(0) = ?\n\
         800 +++ exited with 0 +++\n",
        "x1.json",
    );
    let evidence = w.read_json("x1.json");
    assert_eq!(evidence["processes"][0]["executable"], "");
    let o = w.run(&["inspect", "x1.json"]);
    o.expect(0);
    let text = o.text();
    let row = text
        .lines()
        .find(|l| l.trim_start().starts_with("p1 "))
        .unwrap_or_else(|| panic!("no process row: {text}"));
    assert!(row.contains("/tmp/.x/payload"), "{row}");
    assert!(!row.contains("  -  "), "{row}");
    let o = w.run(&["inspect", "x1.json", "--format", "json"]);
    o.expect(0);
    assert_eq!(
        o.json()["processes"]["rows"][0]["executable"],
        "/tmp/.x/payload"
    );
}

//! JSON Schemas (draft 2020-12) for graph, diagnosis and rule catalog, and their examples.
//!
//! The examples in `schemas/examples/` are generated from a neutral synthetic trace by
//! running this test with `RUNFOIL_BLESS_EXAMPLES=1`; without it they are only checked.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::fs;
use std::path::PathBuf;

use common::*;
use runfoil_analysis::diagnosis::Diagnosis;
use runfoil_analysis::graph::Graph;
use runfoil_analysis::rules::{RuleCatalog, catalog_document};
use runfoil_core::limits::AnalysisLimits;
use runfoil_core::{CaptureCompleteness, Completeness, ParseCompleteness};
use serde_json::Value;

const GRAPH_SCHEMA: &str = "graph.v1.schema.json";
const DIAGNOSIS_SCHEMA: &str = "diagnosis.v1.schema.json";
const RULES_SCHEMA: &str = "rules.v1.schema.json";
const GRAPH_EXAMPLE: &str = "graph.v1.example.json";
const DIAGNOSIS_EXAMPLE: &str = "diagnosis.v1.example.json";
const RULES_EXAMPLE: &str = "rules.v1.example.json";

fn schema_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas")
        .join(rel)
}

fn load(rel: &str) -> Value {
    let p = schema_path(rel);
    serde_json::from_slice(&fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
        .unwrap()
}

fn validator(rel: &str) -> jsonschema::Validator {
    let schema = load(rel);
    assert!(
        jsonschema::draft202012::meta::is_valid(&schema),
        "{rel} is not a valid draft 2020-12 schema"
    );
    jsonschema::draft202012::new(&schema).unwrap()
}

fn errors(v: &jsonschema::Validator, instance: &Value) -> Vec<String> {
    v.iter_errors(instance)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect()
}

fn assert_valid(v: &jsonschema::Validator, instance: &Value, what: &str) {
    let errs = errors(v, instance);
    assert!(errs.is_empty(), "{what}: {errs:#?}");
}

fn assert_invalid(v: &jsonschema::Validator, instance: &Value, what: &str) {
    assert!(!errors(v, instance).is_empty(), "{what} must be rejected");
}

fn pretty(v: &Value) -> Vec<u8> {
    let mut s = serde_json::to_string_pretty(v).unwrap();
    s.push('\n');
    s.into_bytes()
}

/// A neutral synthetic service: a missing configuration file followed by an error message
/// and exit status 78, a helper child, a refused connection and a new state file.
fn sample() -> Doc {
    let mut d = Doc::new();
    let p = start(&mut d, 4100, "/opt/sample/bin/sampled");
    d.call(
        &p,
        "openat",
        openat_args("/etc/ld.so.cache", &["O_RDONLY", "O_CLOEXEC"]),
        R::OkFd(3, "/etc/ld.so.cache"),
    );
    d.call(&p, "close", vec![fdp(3, "/etc/ld.so.cache")], R::Ok(0));
    d.call(
        &p,
        "openat",
        openat_args("/var/lib/sample/state.db", &["O_RDWR", "O_CREAT", "O_EXCL"]),
        R::OkFd(3, "/var/lib/sample/state.db"),
    );
    d.call(
        &p,
        "write",
        vec![fdp(3, "/var/lib/sample/state.db"), payload(16), i(16)],
        R::Ok(16),
    );
    d.call(
        &p,
        "close",
        vec![fdp(3, "/var/lib/sample/state.db")],
        R::Ok(0),
    );
    d.call(
        &p,
        "socket",
        vec![
            sym("AF_INET"),
            fl(&["SOCK_STREAM", "SOCK_CLOEXEC"]),
            sym("IPPROTO_TCP"),
        ],
        R::Ok(4),
    );
    d.call(
        &p,
        "connect",
        vec![i(4), sin("127.0.0.1", 6379), i(16)],
        R::Err("ECONNREFUSED"),
    );
    let clone = d.call(
        &p,
        "clone",
        clone_args(&["CLONE_CHILD_CLEARTID", "CLONE_CHILD_SETTID", "SIGCHLD"]),
        R::Ok(4101),
    );
    let c = d.child(4101, &p, &clone);
    d.call(
        &c,
        "execve",
        execve_args("/usr/bin/sample-helper", &["sample-helper"]),
        R::Ok(0),
    );
    d.exit(&c, 0);
    d.call(
        &p,
        "openat",
        openat_args("/etc/sample/sampled.conf", &["O_RDONLY", "O_CLOEXEC"]),
        R::Err("ENOENT"),
    );
    d.call(
        &p,
        "write",
        vec![fdp(2, "/dev/pts/0"), payload(64), i(64)],
        R::Ok(64),
    );
    d.call(&p, "exit_group", vec![i(78)], R::Attempted);
    d.exit(&p, 78);
    d
}

fn example_outputs() -> (Graph, Diagnosis, RuleCatalog) {
    let (_, diag) = sample().diagnose();
    let (_, graph) = sample().graph();
    (graph, diag, catalog_document())
}

static BLESS: std::sync::Once = std::sync::Once::new();

/// Regenerates the examples once per test process when requested; every test that reads an
/// example calls this first, so tests running in parallel never see a half-written file.
fn bless_if_requested() {
    BLESS.call_once(|| {
        if std::env::var_os("RUNFOIL_BLESS_EXAMPLES").is_none() {
            return;
        }
        let (g, d, r) = example_outputs();
        let dir = schema_path("examples");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(GRAPH_EXAMPLE), pretty(&g.to_json())).unwrap();
        fs::write(dir.join(DIAGNOSIS_EXAMPLE), pretty(&d.to_json())).unwrap();
        fs::write(dir.join(RULES_EXAMPLE), pretty(&r.to_json())).unwrap();
    });
}

fn example(name: &str) -> Vec<u8> {
    let p = schema_path("examples").join(name);
    fs::read(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn schemas_are_valid_draft_2020_12() {
    for s in [GRAPH_SCHEMA, DIAGNOSIS_SCHEMA, RULES_SCHEMA] {
        let schema = load(s);
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(
            schema["$id"],
            format!("https://runfoil.invalid/schemas/{s}")
        );
        validator(s);
    }
}

#[test]
fn examples_validate_and_agree_with_the_library() {
    bless_if_requested();
    let (g, d, r) = example_outputs();
    for (name, schema, fresh) in [
        (GRAPH_EXAMPLE, GRAPH_SCHEMA, g.to_json()),
        (DIAGNOSIS_EXAMPLE, DIAGNOSIS_SCHEMA, d.to_json()),
        (RULES_EXAMPLE, RULES_SCHEMA, r.to_json()),
    ] {
        let bytes = example(name);
        let v: Value = serde_json::from_slice(&bytes).unwrap();
        assert_valid(&validator(schema), &v, name);
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            String::from_utf8(pretty(&fresh)).unwrap(),
            "{name} is stale; regenerate with RUNFOIL_BLESS_EXAMPLES=1"
        );
    }
    // The examples parse back into the typed documents.
    let gd: Graph = serde_json::from_slice(&example(GRAPH_EXAMPLE)).unwrap();
    assert_eq!(gd, g);
    let dd: Diagnosis = serde_json::from_slice(&example(DIAGNOSIS_EXAMPLE)).unwrap();
    assert_eq!(dd, d);
    let rd: RuleCatalog = serde_json::from_slice(&example(RULES_EXAMPLE)).unwrap();
    assert_eq!(rd, r);
    // The diagnosis example shows a root cause and several rule kinds.
    assert_eq!(d.findings[0].rule_id, "RF-D002");
    assert!(d.findings[0].root_cause.is_some());
    assert!(d.findings.iter().any(|f| f.rule_id == "RF-D005"));
    assert!(d.findings.iter().any(|f| f.rule_id.starts_with("RF-B")));
}

#[test]
fn examples_carry_no_fixture_specific_names() {
    bless_if_requested();
    for name in [GRAPH_EXAMPLE, DIAGNOSIS_EXAMPLE, RULES_EXAMPLE] {
        let text = String::from_utf8(example(name)).unwrap();
        assert!(!text.to_lowercase().contains("notewell"), "{name}");
        assert!(!text.contains("RUNFOIL_DUMMY_SECRET"), "{name}");
    }
}

#[test]
fn fresh_outputs_validate() {
    let gv = validator(GRAPH_SCHEMA);
    let dv = validator(DIAGNOSIS_SCHEMA);
    for f in [
        "notewell-changed.strace",
        "notewell-good.strace",
        "notewell-good-renumbered.strace",
    ] {
        let doc = import(&fixture_bytes(f));
        let (_, d, g) = analyze(&doc);
        assert_valid(&gv, &g.to_json(), f);
        assert_valid(&dv, &d.to_json(), f);
    }
    // Truncated graph, capped references, suppressed findings, capture-level finding.
    let limits = AnalysisLimits {
        max_graph_nodes: 3,
        max_rendered_findings: 2,
        max_refs_per_finding: 1,
        ..AnalysisLimits::default()
    };
    let (_, g) = sample().graph_with(&limits);
    assert!(g.truncated);
    assert_valid(&gv, &g.to_json(), "truncated graph");
    let (_, d) = sample().diagnose_with(&limits);
    assert!(d.suppressed.count > 0);
    assert_valid(&dv, &d.to_json(), "capped diagnosis");
    let mut empty = Doc::new();
    empty.completeness = Some(Completeness {
        capture: CaptureCompleteness::Unknown,
        parse: ParseCompleteness::Complete,
        reasons: vec!["no_events".into()],
    });
    let (_, d) = empty.diagnose();
    assert_eq!(d.findings[0].id, "RF-D009@capture");
    assert_valid(&dv, &d.to_json(), "capture-level finding");
    let (_, g) = empty.graph();
    assert_valid(&gv, &g.to_json(), "empty graph");
}

fn x_rule_id(r: &RuleCatalog, i: usize) -> &str {
    &r.rules[i].id
}

#[test]
fn schemas_reject_contract_violations() {
    let (g, d, r) = example_outputs();
    let dv = validator(DIAGNOSIS_SCHEMA);
    let gv = validator(GRAPH_SCHEMA);
    let rv = validator(RULES_SCHEMA);

    let mut x = d.to_json();
    x["findings"][0]["root_cause"]["confidence"] = "verified".into();
    assert_invalid(&dv, &x, "verified root cause");
    let mut x = d.to_json();
    x["findings"][0]["kind"] = "observation".into();
    assert_invalid(&dv, &x, "observation with a root cause");
    let mut x = d.to_json();
    x["findings"][0]["errno"] = Value::Null;
    assert_invalid(&dv, &x, "failed finding without errno");
    let mut x = d.to_json();
    x["suppressed"]["count"] = 3.into();
    assert_invalid(&dv, &x, "suppressed count without reason");
    let mut x = d.to_json();
    x["findings"][0]["severity"] = "critical".into();
    assert_invalid(&dv, &x, "unknown severity");
    let mut x = d.to_json();
    x["findings"][0]["extra"] = 1.into();
    assert_invalid(&dv, &x, "unknown field");

    let mut x = g.to_json();
    x["edges"][0]["events"] = Value::Array(vec![]);
    x["edges"][0]["event_count"] = 0.into();
    assert_invalid(&gv, &x, "unanchored edge");
    let mut x = g.to_json();
    x["nodes"][0]["kind"] = "file".into();
    assert_invalid(&gv, &x, "process ID with file kind");

    assert_eq!(x_rule_id(&r, 0), "RF-B001", "sorted by ID");
    let mut x = r.to_json();
    x["rules"][0]["kind"] = "diagnostic".into();
    assert_invalid(&rv, &x, "behavioral ID with diagnostic kind");
    let last = r.rules.len() - 1;
    assert!(x_rule_id(&r, last).starts_with("RF-D"));
    let mut x = r.to_json();
    x["rules"][last]["kind"] = "behavioral".into();
    assert_invalid(&rv, &x, "diagnostic ID with behavioral kind");
    let mut x = r.to_json();
    x["rules"][0]["attack"] = "T1059".into();
    assert_invalid(&rv, &x, "ATT&CK mapping");
}

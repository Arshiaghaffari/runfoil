//! JSON Schemas (draft 2020-12) for diff, fingerprint and baseline, and their examples.
//!
//! The examples in `schemas/examples/` are generated from neutral synthetic traces by
//! running this test with `RUNFOIL_BLESS_EXAMPLES=1`; without it they are only checked.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use common::*;
use runfoil_compare::*;
use serde_json::{Value, json};

const DIFF_SCHEMA: &str = "diff.v1.schema.json";
const FINGERPRINT_SCHEMA: &str = "fingerprint.v1.schema.json";
const BASELINE_SCHEMA: &str = "baseline.v1.schema.json";
const DIFF_EXAMPLE: &str = "diff.v1.example.json";
const FINGERPRINT_EXAMPLE: &str = "fingerprint.v1.example.json";
const BASELINE_EXAMPLE: &str = "baseline.v1.example.json";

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

fn assert_valid(v: &jsonschema::Validator, instance: &Value, what: &str) {
    let errors: Vec<String> = v
        .iter_errors(instance)
        .map(|e| format!("{} at {}", e, e.instance_path()))
        .collect();
    assert!(errors.is_empty(), "{what}: {errors:#?}");
}

/// Neutral synthetic inputs for the examples (no fixture names).
fn example_outputs() -> (Diff, Fingerprint, Baseline) {
    let left = Synth::default().load();
    let right = Synth {
        config_ok: false,
        exit_code: 78,
        children: 0,
        ..Synth::default()
    }
    .load();
    let d = diff(left.side(), right.side(), &default_opts(), &limits());
    let f = left.fp(&default_opts());
    let b = create(
        &[left.input()],
        "sample service, known good",
        &default_opts(),
        Some("2026-12-04T00:00:00Z"),
        &limits(),
    )
    .unwrap();
    (d, f, b)
}

static BLESS: std::sync::Once = std::sync::Once::new();

/// Regenerates the examples once per test process when requested; every test that reads an
/// example calls this first, so tests running in parallel never see a half-written file.
fn bless_if_requested() {
    BLESS.call_once(bless);
}

fn bless() {
    if std::env::var_os("RUNFOIL_BLESS_EXAMPLES").is_none() {
        return;
    }
    let (d, f, b) = example_outputs();
    let dir = schema_path("examples");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(DIFF_EXAMPLE), d.to_json_bytes()).unwrap();
    fs::write(dir.join(FINGERPRINT_EXAMPLE), f.to_json_bytes()).unwrap();
    fs::write(dir.join(BASELINE_EXAMPLE), b.to_json_bytes()).unwrap();
}

fn example(name: &str) -> Vec<u8> {
    fs::read(schema_path("examples").join(name)).unwrap()
}

#[test]
fn schemas_are_valid_draft_2020_12() {
    for s in [DIFF_SCHEMA, FINGERPRINT_SCHEMA, BASELINE_SCHEMA] {
        let schema = load(s);
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        validator(s);
    }
}

#[test]
fn examples_validate_and_agree_with_the_library() {
    bless_if_requested();
    let (d, f, mut b) = example_outputs();

    let diff_bytes = example(DIFF_EXAMPLE);
    let diff_val: Value = serde_json::from_slice(&diff_bytes).unwrap();
    assert_valid(&validator(DIFF_SCHEMA), &diff_val, "diff example");
    assert_eq!(diff_bytes, d.to_json_bytes());
    assert!(d.has_differences());
    assert_eq!(d.summary.modified, 1);

    let fp_bytes = example(FINGERPRINT_EXAMPLE);
    let fp_val: Value = serde_json::from_slice(&fp_bytes).unwrap();
    assert_valid(
        &validator(FINGERPRINT_SCHEMA),
        &fp_val,
        "fingerprint example",
    );
    assert_eq!(parse_fingerprint(&fp_bytes).unwrap(), f);
    assert_eq!(fp_bytes, f.to_json_bytes());

    let b_bytes = example(BASELINE_EXAMPLE);
    let b_val: Value = serde_json::from_slice(&b_bytes).unwrap();
    assert_valid(&validator(BASELINE_SCHEMA), &b_val, "baseline example");
    let parsed = parse_baseline(&b_bytes).unwrap();
    assert!(inspect(&parsed).is_ok());
    // The producer version is that of the writing build; compare the rest.
    b.producer = parsed.producer.clone();
    assert_eq!(parsed, b);
}

#[test]
fn fresh_outputs_validate() {
    let good = load_fixture(GOOD);
    let changed = load_fixture(CHANGED);
    let partial = load_text(
        &fixture_text(GOOD)
            .lines()
            .take(12)
            .map(|l| format!("{l}\n"))
            .collect::<String>(),
    );
    let empty = load_text("");
    let dv = validator(DIFF_SCHEMA);
    let fv = validator(FINGERPRINT_SCHEMA);
    let bv = validator(BASELINE_SCHEMA);
    for o in [opts(false, false), opts(true, true)] {
        for (l, r) in [(&good, &changed), (&changed, &partial), (&empty, &good)] {
            let d = diff(l.side(), r.side(), &o, &limits());
            assert_valid(&dv, &serde_json::to_value(&d).unwrap(), "diff");
        }
        for x in [&good, &changed, &partial, &empty] {
            assert_valid(&fv, &serde_json::to_value(x.fp(&o)).unwrap(), "fingerprint");
        }
        let b = create(
            &[good.input(), partial.input(), changed.input()],
            "mixed",
            &o,
            None,
            &limits(),
        )
        .unwrap();
        assert!(!b.coverage_limitations.is_empty());
        assert_valid(&bv, &serde_json::to_value(&b).unwrap(), "baseline");
    }
}

fn mutated(base: &Value, f: impl Fn(&mut Value)) -> Value {
    let mut v = base.clone();
    f(&mut v);
    v
}

#[test]
fn schema_rejects_invalid_variants() {
    bless_if_requested();
    let diff_base: Value = serde_json::from_slice(&example(DIFF_EXAMPLE)).unwrap();
    let dv = validator(DIFF_SCHEMA);
    assert!(dv.is_valid(&diff_base));
    for bad in [
        mutated(&diff_base, |d| d["format_version"] = json!(2)),
        mutated(&diff_base, |d| d["extra"] = json!(1)),
        mutated(&diff_base, |d| d["matching_key"] = json!(["kind", "pid"])),
        mutated(&diff_base, |d| d["modified"][0]["op"] = json!("teleport")),
        mutated(&diff_base, |d| {
            d["modified"][0]["left"][0]["events"] = json!(["e1"]);
        }),
    ] {
        assert!(!dv.is_valid(&bad), "{bad}");
    }

    let fp_base: Value = serde_json::from_slice(&example(FINGERPRINT_EXAMPLE)).unwrap();
    let fv = validator(FINGERPRINT_SCHEMA);
    for bad in [
        mutated(&fp_base, |d| d["algorithm"] = json!("runfoil-fp/2")),
        mutated(&fp_base, |d| d["fingerprint"] = json!("abc")),
        mutated(&fp_base, |d| {
            d.as_object_mut().unwrap().remove("partial");
        }),
    ] {
        assert!(!fv.is_valid(&bad), "{bad}");
    }

    let b_base: Value = serde_json::from_slice(&example(BASELINE_EXAMPLE)).unwrap();
    let bv = validator(BASELINE_SCHEMA);
    for bad in [
        mutated(&b_base, |d| d["profile"] = json!("runfoil-norm/2")),
        mutated(&b_base, |d| {
            d["trust"]["operator_trust"] = json!("established")
        }),
        mutated(&b_base, |d| {
            d["sources"][0]["manifest"] = json!("unverified")
        }),
        mutated(&b_base, |d| d["sources"] = json!([])),
        mutated(&b_base, |d| d["behaviors"][0]["seen_in"] = json!(0)),
        mutated(&b_base, |d| d["content_sha256"] = json!("00")),
        mutated(&b_base, |d| {
            d["sources"][0]["events_sha256"] = json!("F".repeat(64))
        }),
    ] {
        assert!(!bv.is_valid(&bad), "{bad}");
    }
    // The per-source events digest is optional (baselines written before it omit it).
    let legacy = mutated(&b_base, |d| {
        d["sources"][0]
            .as_object_mut()
            .unwrap()
            .remove("events_sha256");
    });
    assert!(bv.is_valid(&legacy));
}

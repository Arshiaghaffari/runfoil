//! JSON Schemas (draft 2020-12) and their examples.
//!
//! The examples in `schemas/examples/` are generated from the test builder by running this
//! test with `RUNFOIL_BLESS_EXAMPLES=1`; without it they are only checked.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use common::*;
use runfoil_evidence::*;
use serde_json::{Value, json};

const EVIDENCE_EXAMPLE: &str = "evidence.v1.example.json";
const MANIFEST_EXAMPLE: &str = "manifest.v1.example.json";
const VERIFY_EXAMPLE: &str = "verify.v1.example.json";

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

fn bless_if_requested() {
    if std::env::var_os("RUNFOIL_BLESS_EXAMPLES").is_none() {
        return;
    }
    let doc = build(&Spec {
        created_at: Some("2026-12-04T00:00:00Z".into()),
        ..Spec::default()
    });
    let ev = serialize_evidence(&doc);
    let m = serialize_manifest(&build_manifest(&ev, &doc, EVIDENCE_EXAMPLE));
    let r = verify_bytes(&ev, EVIDENCE_EXAMPLE, Some(&m), Some(MANIFEST_EXAMPLE)).to_json_bytes();
    let dir = schema_path("examples");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(EVIDENCE_EXAMPLE), ev).unwrap();
    fs::write(dir.join(MANIFEST_EXAMPLE), m).unwrap();
    fs::write(dir.join(VERIFY_EXAMPLE), r).unwrap();
}

fn example_bytes(name: &str) -> Vec<u8> {
    fs::read(schema_path("examples").join(name)).unwrap()
}

#[test]
fn schemas_are_valid_draft_2020_12() {
    for s in [
        "evidence.v1.schema.json",
        "manifest.v1.schema.json",
        "verify.v1.schema.json",
    ] {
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
    let ev_bytes = example_bytes(EVIDENCE_EXAMPLE);
    let m_bytes = example_bytes(MANIFEST_EXAMPLE);
    let r_bytes = example_bytes(VERIFY_EXAMPLE);

    // Evidence example: schema-valid, parses, structurally valid, canonical bytes.
    let ev_val: Value = serde_json::from_slice(&ev_bytes).unwrap();
    assert_valid(
        &validator("evidence.v1.schema.json"),
        &ev_val,
        "evidence example",
    );
    let doc = parse_evidence(&ev_bytes).unwrap();
    assert_eq!(validate_structure(&doc), vec![]);
    assert_eq!(serialize_evidence(&doc), ev_bytes);
    assert!(doc.events.iter().any(|e| e.errno().is_some()));
    assert_eq!(doc.processes.len(), 2);

    // Manifest example: schema-valid and matches the evidence example's digest and length.
    let m_val: Value = serde_json::from_slice(&m_bytes).unwrap();
    assert_valid(
        &validator("manifest.v1.schema.json"),
        &m_val,
        "manifest example",
    );
    let m = parse_manifest(&m_bytes).unwrap();
    assert_eq!(
        m.evidence.sha256,
        runfoil_core::digest::sha256_hex(&ev_bytes)
    );
    assert_eq!(m.evidence.bytes, ev_bytes.len() as u64);
    assert_eq!(m.evidence.file, EVIDENCE_EXAMPLE);
    assert_eq!(
        m,
        build_manifest(&ev_bytes, &doc, EVIDENCE_EXAMPLE).with_producer_of(&m)
    );

    // Verify example: schema-valid and identical to what the library reports now.
    let report = verify_bytes(
        &ev_bytes,
        EVIDENCE_EXAMPLE,
        Some(&m_bytes),
        Some(MANIFEST_EXAMPLE),
    );
    assert!(report.is_pass(), "{:#?}", report.errors);
    let r_val: Value = serde_json::from_slice(&r_bytes).unwrap();
    assert_valid(
        &validator("verify.v1.schema.json"),
        &r_val,
        "verify example",
    );
    assert_eq!(r_val, serde_json::to_value(&report).unwrap());
    assert_eq!(r_bytes, report.to_json_bytes());
}

/// The manifest producer is the writing tool; compare the rest of the manifest.
trait WithProducer {
    fn with_producer_of(self, other: &Manifest) -> Manifest;
}

impl WithProducer for Manifest {
    fn with_producer_of(mut self, other: &Manifest) -> Manifest {
        self.producer = other.producer.clone();
        self
    }
}

fn mutated(base: &Value, f: impl Fn(&mut Value)) -> Value {
    let mut v = base.clone();
    f(&mut v);
    v
}

#[test]
fn schema_invalid_evidence_variants_fail() {
    let v = validator("evidence.v1.schema.json");
    let base: Value = serde_json::from_slice(&example_bytes(EVIDENCE_EXAMPLE)).unwrap();
    assert!(v.is_valid(&base));
    let variants: Vec<(&str, Value)> = vec![
        (
            "missing capture",
            mutated(&base, |d| {
                d.as_object_mut().unwrap().remove("capture");
            }),
        ),
        (
            "unknown top-level field",
            mutated(&base, |d| d["extra"] = json!(1)),
        ),
        (
            "format_version 2",
            mutated(&base, |d| d["format_version"] = json!(2)),
        ),
        (
            "bad capture id",
            mutated(&base, |d| d["capture"]["capture_id"] = json!("cap-XYZ")),
        ),
        (
            "bad digest",
            mutated(&base, |d| d["capture"]["source"]["sha256"] = json!("abc")),
        ),
        (
            "event id",
            mutated(&base, |d| d["events"][0]["id"] = json!("x1")),
        ),
        (
            "seq zero",
            mutated(&base, |d| d["events"][0]["seq"] = json!(0)),
        ),
        (
            "no spans",
            mutated(&base, |d| d["events"][0]["source"] = json!([])),
        ),
        (
            "failed without ret",
            mutated(&base, |d| d["events"][1]["ret"] = Value::Null),
        ),
        (
            "failed without errno",
            mutated(&base, |d| d["events"][1]["ret"]["errno"] = Value::Null),
        ),
        (
            "unknown arg tag",
            mutated(&base, |d| d["events"][0]["args"][0]["t"] = json!("blob")),
        ),
        (
            "extra arg field",
            mutated(&base, |d| d["events"][0]["args"][0]["x"] = json!(1)),
        ),
        (
            "unknown outcome",
            mutated(&base, |d| d["events"][0]["outcome"] = json!("succeeded")),
        ),
        (
            "negative pid",
            mutated(&base, |d| d["processes"][0]["pid"] = json!(-1)),
        ),
        (
            "pid over u32",
            mutated(&base, |d| d["processes"][0]["pid"] = json!(4294967296u64)),
        ),
        (
            "bad process ref",
            mutated(&base, |d| d["events"][0]["process"] = json!("P1")),
        ),
        (
            "bad event ref",
            mutated(&base, |d| d["processes"][0]["first_event"] = json!("e01")),
        ),
        (
            "exit kind unknown",
            mutated(&base, |d| {
                d["processes"][0]["exit"]["kind"] = json!("unknown")
            }),
        ),
        (
            "parent event without parent",
            mutated(&base, |d| {
                d["processes"][1]["parent"]["process"] = Value::Null
            }),
        ),
        (
            "live_capture without live",
            mutated(&base, |d| {
                d["capture"]["source"]["kind"] = json!("live_capture")
            }),
        ),
        (
            "source name with directory",
            mutated(&base, |d| {
                d["capture"]["source"]["name"] = json!("/x/y.strace")
            }),
        ),
        (
            "created_at",
            mutated(&base, |d| d["capture"]["created_at"] = json!("today")),
        ),
        (
            "duplicate reasons",
            mutated(&base, |d| {
                d["capture"]["completeness"]["reasons"] = json!(["a", "a"])
            }),
        ),
        (
            "note not a code",
            mutated(&base, |d| d["events"][0]["notes"] = json!(["Not A Code"])),
        ),
        (
            "note not defined by the format",
            mutated(&base, |d| {
                d["events"][0]["notes"] = json!(["zz_not_a_code"])
            }),
        ),
        (
            "duplicate notes",
            mutated(&base, |d| {
                d["events"][0]["notes"] = json!(["args_truncated", "args_truncated"])
            }),
        ),
        (
            "more notes than defined codes",
            mutated(&base, |d| {
                d["events"][0]["notes"] = json!(vec!["args_truncated"; MAX_EVENT_NOTES + 1])
            }),
        ),
        (
            "three source spans",
            mutated(&base, |d| {
                let span = d["events"][0]["source"][0].clone();
                d["events"][0]["source"] = json!([span.clone(), span.clone(), span]);
            }),
        ),
        (
            "duplicate tasks",
            mutated(&base, |d| {
                let t = d["processes"][0]["tasks"][0].clone();
                d["processes"][0]["tasks"] = json!([t.clone(), t]);
            }),
        ),
        (
            "duplicate exec_events",
            mutated(&base, |d| {
                let e = d["processes"][0]["exec_events"][0].clone();
                d["processes"][0]["exec_events"] = json!([e.clone(), e]);
            }),
        ),
        (
            "truncated with stop_reason eof",
            mutated(&base, |d| d["accounting"]["truncated"] = json!(true)),
        ),
        (
            "stopped early but not truncated",
            mutated(&base, |d| {
                d["accounting"]["stop_reason"] = json!("limit_max_events");
                d["capture"]["completeness"]["capture"] = json!("partial");
                d["capture"]["completeness"]["reasons"] = json!(["limit_max_events"]);
            }),
        ),
        (
            "truncated but capture complete",
            mutated(&base, |d| {
                d["accounting"]["truncated"] = json!(true);
                d["accounting"]["stop_reason"] = json!("read_error");
                d["capture"]["completeness"]["reasons"] = json!(["read_error"]);
            }),
        ),
        (
            "too many completeness reasons",
            mutated(&base, |d| {
                let reasons: Vec<String> = (0..=MAX_COMPLETENESS_REASONS)
                    .map(|i| format!("r{i:03}"))
                    .collect();
                d["capture"]["completeness"]["reasons"] = json!(reasons);
            }),
        ),
        (
            "bytes arg not hex",
            mutated(&base, |d| {
                d["events"][0]["args"][0] = json!({"t": "bytes", "hex": "zz", "truncated": false})
            }),
        ),
        (
            "argument list past the element cap",
            mutated(&base, |d| {
                d["events"][0]["args"] =
                    json!(vec![json!({"t": "int", "v": 0}); MAX_ARG_ELEMENTS + 1])
            }),
        ),
        (
            "flag set past the element cap",
            mutated(&base, |d| {
                d["events"][0]["args"][0] =
                    json!({"t": "flags", "v": vec!["A"; MAX_ARG_ELEMENTS + 1]})
            }),
        ),
        (
            "argument string past the byte cap",
            mutated(
                &base,
                |d| d["events"][0]["args"][0] = json!({"t": "str", "v": "s".repeat(MAX_ARG_STRING_BYTES + 1), "truncated": false}),
            ),
        ),
        (
            "struct field name past the byte cap",
            mutated(&base, |d| {
                d["events"][0]["args"][0] = json!({"t": "struct", "truncated": false, "v": [
                    {"k": "k".repeat(MAX_ARG_STRING_BYTES + 1), "v": {"t": "int", "v": 1}}
                ]})
            }),
        ),
    ];
    for (what, instance) in variants {
        assert!(!v.is_valid(&instance), "{what} should be schema-invalid");
        // The library rejects the same documents (parse or structure).
        let bytes = serde_json::to_vec(&instance).unwrap();
        let rejected = match parse_evidence(&bytes) {
            Err(_) => true,
            Ok(doc) => !validate_structure(&doc).is_empty(),
        };
        assert!(rejected, "{what} should be rejected by the library");
    }
}

#[test]
fn schema_invalid_manifest_variants_fail() {
    let v = validator("manifest.v1.schema.json");
    let base: Value = serde_json::from_slice(&example_bytes(MANIFEST_EXAMPLE)).unwrap();
    assert!(v.is_valid(&base));
    let variants: Vec<(&str, Value)> = vec![
        ("extra", mutated(&base, |m| m["extra"] = json!(true))),
        (
            "missing digest",
            mutated(&base, |m| {
                m["evidence"].as_object_mut().unwrap().remove("sha256");
            }),
        ),
        (
            "uppercase digest",
            mutated(&base, |m| {
                let s = m["evidence"]["sha256"].as_str().unwrap().to_uppercase();
                m["evidence"]["sha256"] = json!(s);
            }),
        ),
        (
            "path file",
            mutated(&base, |m| m["evidence"]["file"] = json!("../evidence.json")),
        ),
        (
            "dot file",
            mutated(&base, |m| m["evidence"]["file"] = json!("..")),
        ),
        (
            "empty file",
            mutated(&base, |m| m["evidence"]["file"] = json!("")),
        ),
        (
            "preimage",
            mutated(&base, |m| m["digest_preimage"] = json!("canonical")),
        ),
        (
            "version",
            mutated(&base, |m| m["format_version"] = json!(99)),
        ),
        (
            "capture",
            mutated(&base, |m| m["capture_id"] = json!("cap-1")),
        ),
        (
            "negative count",
            mutated(&base, |m| m["event_count"] = json!(-1)),
        ),
        (
            "evidence format",
            mutated(&base, |m| m["evidence"]["format"] = json!("other")),
        ),
    ];
    for (what, instance) in variants {
        assert!(!v.is_valid(&instance), "{what} should be schema-invalid");
        let bytes = serde_json::to_vec(&instance).unwrap();
        assert!(parse_manifest(&bytes).is_err(), "{what} should be rejected");
    }
}

#[test]
fn schema_invalid_verify_variants_fail() {
    let v = validator("verify.v1.schema.json");
    let base: Value = serde_json::from_slice(&example_bytes(VERIFY_EXAMPLE)).unwrap();
    assert!(v.is_valid(&base));
    let error =
        json!({"class": "hash_mismatch", "message": "m", "location": "manifest:/evidence/sha256"});
    let variants: Vec<(&str, Value)> = vec![
        ("status", mutated(&base, |r| r["status"] = json!("maybe"))),
        (
            "pass with errors",
            mutated(&base, |r| {
                r["errors"] = json!([error.clone()]);
                r["errors_total"] = json!(1);
            }),
        ),
        (
            "pass with failed integrity",
            mutated(&base, |r| r["integrity"]["status"] = json!("fail")),
        ),
        (
            "unknown class",
            mutated(&base, |r| {
                r["status"] = json!("fail");
                r["errors"] = json!([{"class": "bad_vibes", "message": "m", "location": null}]);
            }),
        ),
        (
            "provenance",
            mutated(&base, |r| r["provenance"]["status"] = json!("established")),
        ),
        ("extra", mutated(&base, |r| r["extra"] = json!(0))),
        (
            "location",
            mutated(&base, |r| {
                r["status"] = json!("fail");
                r["errors"] =
                    json!([{"class": "hash_mismatch", "message": "m", "location": "e1 at line 3"}]);
            }),
        ),
    ];
    for (what, instance) in variants {
        assert!(!v.is_valid(&instance), "{what} should be schema-invalid");
    }
}

#[test]
fn generated_documents_and_manifests_validate() {
    let ev_schema = validator("evidence.v1.schema.json");
    let m_schema = validator("manifest.v1.schema.json");
    let specs = [
        Spec::default(),
        Spec {
            complete: false,
            ..Spec::default()
        },
        Spec {
            live: true,
            ..Spec::default()
        },
        Spec {
            live: true,
            complete: false,
            created_at: Some("2026-01-02T03:04:05.678+01:00".into()),
            ..Spec::default()
        },
        Spec {
            app: "/opt/zz-other/bin/zz-tool".into(),
            parent_pid: 7001,
            child_pid: 7002,
            ..Spec::default()
        },
    ];
    for spec in specs {
        let doc = build(&spec);
        assert_eq!(validate_structure(&doc), vec![], "{spec:?}");
        let bytes = serialize_evidence(&doc);
        assert_valid(
            &ev_schema,
            &serde_json::from_slice(&bytes).unwrap(),
            &format!("{spec:?}"),
        );
        let m = serialize_manifest(&build_manifest(&bytes, &doc, "e.json"));
        assert_valid(&m_schema, &serde_json::from_slice(&m).unwrap(), "manifest");
    }
}

#[test]
fn failure_reports_validate() {
    let schema = validator("verify.v1.schema.json");
    let doc = two_process_doc();
    let ev = serialize_evidence(&doc);
    let m = serialize_manifest(&build_manifest(&ev, &doc, "e.json"));
    let mut flipped = ev.clone();
    let mid = flipped.len() / 2;
    flipped[mid] ^= 0x01;
    let mut dangling = doc.clone();
    dangling.processes[1].parent.event = Some("e99".into());
    let dangling_bytes = serialize_evidence(&dangling);
    let dm = serialize_manifest(&build_manifest(&dangling_bytes, &dangling, "e.json"));
    let reports = vec![
        verify_bytes(&ev, "e.json", None, None),
        verify_bytes(&ev, "e.json", Some(b"{"), Some("m.json")),
        verify_bytes(
            &ev,
            "e.json",
            Some(br#"{"format":"runfoil-manifest","format_version":99}"#),
            None,
        ),
        verify_bytes(&flipped, "e.json", Some(&m), None),
        verify_bytes(&ev[..10], "e.json", Some(&m), None),
        verify_bytes(&ev, "other.json", Some(&m), None),
        verify_bytes(&dangling_bytes, "e.json", Some(&dm), None),
        verify_bytes(b"", "", None, None),
        verify_paths(&schema_path("does-not-exist.json"), None, 1024),
    ];
    for r in reports {
        assert!(!r.is_pass());
        let v = serde_json::to_value(&r).unwrap();
        assert_valid(&schema, &v, &format!("{:?}", r.errors));
    }
}

#[test]
fn evidence_schema_bounds_match_the_library() {
    let schema = load("evidence.v1.schema.json");
    let defs = &schema["$defs"];
    let notes = &defs["event"]["properties"]["notes"];
    let codes: Vec<&str> = notes["items"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    assert_eq!(codes, EVENT_NOTE_CODES);
    assert_eq!(notes["maxItems"], json!(MAX_EVENT_NOTES));
    assert_eq!(
        defs["completeness"]["properties"]["reasons"]["maxItems"],
        json!(MAX_COMPLETENESS_REASONS)
    );
    let live = &defs["live"]["properties"];
    assert_eq!(live["argv"]["maxItems"], json!(MAX_LIVE_ARGV_ELEMENTS));
    assert_eq!(
        live["tracer_options"]["maxItems"],
        json!(MAX_LIVE_TRACER_OPTIONS)
    );
    assert_eq!(
        defs["event"]["properties"]["args"]["maxItems"],
        json!(MAX_ARG_ELEMENTS)
    );
}

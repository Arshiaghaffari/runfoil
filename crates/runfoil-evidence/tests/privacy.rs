//! Verification output never echoes untrusted text from the evidence or the manifest.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use common::*;
use runfoil_evidence::*;
use serde_json::json;

const MAX: u64 = DEFAULT_MAX_EVIDENCE_BYTES;

fn assert_clean(r: &VerifyReport, what: &str) {
    let json = String::from_utf8(r.to_json_bytes()).unwrap();
    assert!(
        !json.contains(DUMMY_SECRET),
        "{what}: report echoes the marker"
    );
    assert!(!json.contains('\u{1b}'), "{what}: raw escape in report");
    for e in &r.errors {
        let shown = e.to_string();
        assert!(!shown.contains(DUMMY_SECRET), "{what}: {shown}");
        assert!(!shown.contains('\u{1b}'), "{what}: {shown}");
    }
}

#[test]
fn hostile_evidence_values_are_not_echoed() {
    let doc = two_process_doc();
    let good: serde_json::Value = serde_json::from_slice(&serialize_evidence(&doc)).unwrap();
    let marker = format!("{DUMMY_SECRET}\u{1b}[2J");
    let cases: Vec<(&str, serde_json::Value)> = vec![
        ("unknown field name", {
            let mut v = good.clone();
            v[marker.as_str()] = json!(1);
            v
        }),
        ("wrong-typed value", {
            let mut v = good.clone();
            v["events"][0]["seq"] = json!(marker);
            v
        }),
        ("unknown enum value", {
            let mut v = good.clone();
            v["events"][0]["outcome"] = json!(marker);
            v
        }),
        ("unknown format name", {
            let mut v = good.clone();
            v["format"] = json!(marker);
            v
        }),
        ("invalid event id", {
            let mut v = good.clone();
            v["events"][0]["id"] = json!(format!("e1{marker}"));
            v
        }),
        ("dangling reference with marker", {
            let mut v = good.clone();
            v["processes"][1]["parent"]["event"] = json!(format!("e3{marker}"));
            v
        }),
        ("foreign capture with marker", {
            let mut v = good.clone();
            v["processes"][1]["parent"]["event"] = json!(format!("cap-{marker}:e3"));
            v
        }),
        ("capture id", {
            let mut v = good.clone();
            v["capture"]["capture_id"] = json!(marker);
            v
        }),
        ("reason code", {
            let mut v = good.clone();
            v["capture"]["completeness"]["reasons"] = json!([marker]);
            v
        }),
    ];
    for (what, v) in cases {
        let bytes = serde_json::to_vec(&v).unwrap();
        // Through a manifest computed over the hostile bytes, and without one.
        let m = json!({
            "format": "runfoil-manifest", "format_version": 1,
            "evidence": {"file": "e.json", "sha256": runfoil_core::digest::sha256_hex(&bytes),
                         "bytes": bytes.len(), "format": "runfoil-evidence", "format_version": 1},
            "capture_id": doc.capture.capture_id, "event_count": 9, "process_count": 2,
            "completeness": {"capture": "complete", "parse": "complete", "reasons": []},
            "producer": {"name": "runfoil", "version": "0.1.0"},
            "digest_preimage": "exact-file-bytes"
        });
        let mb = serde_json::to_vec(&m).unwrap();
        let r = verify_bytes(&bytes, "e.json", Some(&mb), None);
        assert!(!r.is_pass(), "{what}");
        assert_clean(&r, what);
        assert_clean(&verify_bytes(&bytes, "e.json", None, None), what);
        if let Err(e) = parse_evidence(&bytes) {
            assert!(!e.message.contains(DUMMY_SECRET), "{what}: {}", e.message);
        }
    }
}

#[test]
fn hostile_manifest_values_are_not_echoed() {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &two_process_doc());
    let good = manifest_json(&ev);
    let marker = format!("{DUMMY_SECRET}\u{1b}]0;title\u{7}");
    let edits: Vec<(&str, JsonEdit)> = vec![
        (
            "file name",
            Box::new(|m| m["evidence"]["file"] = json!(format!("{marker}.json"))),
        ),
        (
            "path traversal",
            Box::new(|m| m["evidence"]["file"] = json!(format!("../../{marker}"))),
        ),
        ("unknown field", Box::new(|m| m[marker.as_str()] = json!(1))),
        ("format", Box::new(|m| m["format"] = json!(marker))),
        (
            "digest",
            Box::new(|m| m["evidence"]["sha256"] = json!(marker)),
        ),
        (
            "producer",
            Box::new(|m| m["producer"]["name"] = json!(marker)),
        ),
        (
            "reasons",
            Box::new(|m| m["completeness"]["reasons"] = json!([marker])),
        ),
    ];
    for (what, f) in edits {
        let mut m = good.clone();
        f(&mut m);
        put_manifest_json(&ev, &m);
        let r = verify_paths(&ev, None, MAX);
        assert_clean(&r, what);
    }
}

#[test]
fn hostile_file_names_are_sanitized_in_reports() {
    let dir = tempfile::tempdir().unwrap();
    let name = "ev\u{1b}[31m\u{202e}.json";
    let ev = bundle(dir.path(), name, &two_process_doc());
    let r = verify_paths(&ev, None, MAX);
    assert!(r.is_pass());
    let file = r.evidence.file.clone().unwrap();
    assert!(!file.contains('\u{1b}'));
    assert!(!file.contains('\u{202e}'));
    assert!(file.contains("\\u{1b}"));
    assert_clean(&r, "file name");
}

#[test]
fn evidence_bytes_with_marker_in_values_verify_without_leaking_into_messages() {
    // A redaction miss in the evidence is not the verifier's business to print: errors refer
    // to locations, not values.
    let mut doc = two_process_doc();
    doc.events[1].args[1] = runfoil_core::model::Arg::Str {
        v: format!("/etc/{DUMMY_SECRET}"),
        truncated: false,
    };
    doc.processes[1].parent.event = Some("e99".into());
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &doc);
    let r = verify_paths(&ev, None, MAX);
    assert!(r.has_class(ErrorClass::DanglingReference));
    assert_clean(&r, "value marker");
    // The marker is in the evidence file itself (sanity check of the setup).
    assert!(
        String::from_utf8(fs::read(&ev).unwrap())
            .unwrap()
            .contains(DUMMY_SECRET)
    );
}

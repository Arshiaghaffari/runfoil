//! Serialization round trip and determinism.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use runfoil_evidence::*;

#[test]
fn round_trip_is_identity() {
    for doc in [
        two_process_doc(),
        partial_doc(),
        build(&Spec {
            live: true,
            created_at: Some("2026-12-04T10:00:00Z".into()),
            ..Spec::default()
        }),
    ] {
        let bytes = serialize_evidence(&doc);
        let back = parse_evidence(&bytes).unwrap();
        assert_eq!(back, doc);
        assert_eq!(serialize_evidence(&back), bytes);
        assert_eq!(try_serialize_evidence(&doc).unwrap(), bytes);
    }
}

#[test]
fn serialization_is_deterministic_utf8_lf_with_one_trailing_newline() {
    let doc = two_process_doc();
    let a = serialize_evidence(&doc);
    let b = serialize_evidence(&doc.clone());
    assert_eq!(a, b);
    assert!(std::str::from_utf8(&a).is_ok());
    assert_eq!(a.last(), Some(&b'\n'));
    assert_ne!(a.get(a.len() - 2), Some(&b'\n'));
    assert!(!a.contains(&b'\r'));
    assert!(a.starts_with(b"{\n  \"format\": \"runfoil-evidence\",\n  \"format_version\": 1,"));
}

#[test]
fn non_ascii_and_control_text_round_trips() {
    let mut doc = two_process_doc();
    doc.events[0].args.push(runfoil_core::model::Arg::Str {
        v: "caf\u{e9} \u{1b}[31m tab\t nul\u{0} \u{202e}".into(),
        truncated: true,
    });
    let bytes = serialize_evidence(&doc);
    // Control characters are JSON-escaped, never written raw.
    assert!(!bytes.contains(&0x1b));
    assert!(!bytes.contains(&0x00));
    assert!(!bytes.contains(&b'\t'));
    assert_eq!(parse_evidence(&bytes).unwrap(), doc);
}

#[test]
fn evidence_and_manifest_bytes_are_hardened() {
    // DEL, C1 controls, bidi overrides, zero-width, BOM, soft hyphen, line/paragraph
    // separators and tag characters are written as \uXXXX escapes, never raw.
    let hostile =
        "/bin/\u{202e}gpj.exe \u{9b}31m \u{200b}\u{feff}\u{ad}\u{7f}\u{2028}\u{180e}\u{e0041}";
    let mut doc = two_process_doc();
    doc.events[0].args.push(runfoil_core::model::Arg::Str {
        v: hostile.into(),
        truncated: false,
    });
    doc.events[0].notes.clear();
    let bytes = serialize_evidence(&doc);
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(
        text.chars()
            .all(|c| c == '\n' || !runfoil_core::text::is_dangerous(c)),
        "raw dangerous character in evidence"
    );
    assert!(text.contains("\\u202e") && text.contains("\\udb40\\udc41"));
    // The hardened bytes parse back to the original value, verify, and are what the
    // manifest digest covers.
    let back = parse_evidence(&bytes).unwrap();
    assert_eq!(back, doc);
    let m = build_manifest(&bytes, &doc, "e.json");
    assert_eq!(m.evidence.sha256, runfoil_core::digest::sha256_hex(&bytes));
    let mb = serialize_manifest(&m);
    let r = verify_bytes(&bytes, "e.json", Some(&mb), None);
    assert!(r.is_pass(), "{:?}", r.errors);
    for out in [mb, r.to_json_bytes()] {
        let t = std::str::from_utf8(&out).unwrap();
        assert!(
            t.chars()
                .all(|c| c == '\n' || !runfoil_core::text::is_dangerous(c))
        );
        assert!(t.ends_with("}\n") && !t.ends_with("\n\n"));
    }
    // Hardening is the only difference from plain serde_json pretty output.
    let plain = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    assert_ne!(plain.as_bytes(), &bytes[..]);
    assert_eq!(runfoil_core::json::harden(&plain).as_bytes(), &bytes[..]);
}

#[test]
fn manifest_round_trip() {
    let doc = two_process_doc();
    let bytes = serialize_evidence(&doc);
    let m = build_manifest(&bytes, &doc, "x.json");
    let mb = serialize_manifest(&m);
    assert_eq!(mb.last(), Some(&b'\n'));
    assert_eq!(parse_manifest(&mb).unwrap(), m);
    assert_eq!(serialize_manifest(&parse_manifest(&mb).unwrap()), mb);
    assert_eq!(m.evidence.bytes, bytes.len() as u64);
    assert_eq!(m.capture_id, doc.capture.capture_id);
    assert_eq!(m.completeness, doc.capture.completeness);
}

#[test]
fn absent_optional_fields_read_as_null() {
    // Writers always emit optional fields; readers accept them absent (documented).
    let doc = two_process_doc();
    let mut v: serde_json::Value = serde_json::from_slice(&serialize_evidence(&doc)).unwrap();
    v["capture"].as_object_mut().unwrap().remove("created_at");
    let back = parse_evidence(&serde_json::to_vec(&v).unwrap()).unwrap();
    assert_eq!(back, doc);
}

#[test]
fn deep_nesting_is_rejected_without_crashing() {
    // Far deeper than any document the parser writes; serde_json's depth limit applies.
    let doc = two_process_doc();
    let bytes = serialize_evidence(&doc);
    let text = String::from_utf8(bytes).unwrap();
    let deep = format!(
        "{}{{\"t\":\"int\",\"v\":1}}{}",
        "{\"t\":\"array\",\"truncated\":false,\"v\":[".repeat(5000),
        "]}".repeat(5000)
    );
    let needle = "\"args\": [";
    let pos = text.find(needle).unwrap() + needle.len();
    let mutated = format!("{}{deep},{}", &text[..pos], &text[pos..]);
    let e = std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(move || parse_evidence(mutated.as_bytes()).unwrap_err())
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(e.class, ErrorClass::MalformedEvidence);
    // Nesting within serde_json's limit parses on a small stack. Up to the document's
    // max_nesting (16) it validates; 40 levels parse but exceed the persisted limit.
    let nested = |levels: usize| {
        let inner = format!(
            "{}{{\"t\":\"int\",\"v\":1}}{}",
            "{\"t\":\"array\",\"truncated\":false,\"v\":[".repeat(levels),
            "]}".repeat(levels)
        );
        format!("{}{inner},{}", &text[..pos], &text[pos..])
    };
    for (levels, expected) in [(16, vec![]), (40, vec![ErrorClass::InconsistentMetadata])] {
        let doc_text = nested(levels);
        let res = std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                let d = parse_evidence(doc_text.as_bytes()).unwrap();
                validate_structure(&d)
            })
            .unwrap()
            .join()
            .unwrap();
        let classes: Vec<_> = res.iter().map(|e| e.class).collect();
        assert_eq!(classes, expected, "{levels} levels: {res:#?}");
        if levels == 40 {
            assert_eq!(res[0].location.as_deref(), Some("/events/0/args/0"));
            assert!(
                res[0].message.contains("nested deeper"),
                "{}",
                res[0].message
            );
        }
    }
}

//! Fingerprint algorithm `runfoil-fp/1`: exact preimage, equivalence, sensitivity, empty and
//! partial input, parsing and compatibility checks.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use runfoil_compare::*;
use runfoil_core::digest::sha256_hex;
use serde_json::{Value, json};

const TINY: &str = "\
100  1.000001 execve(\"/usr/bin/t\", [\"t\"], 0x1 /* 1 var */) = 0
100  1.000002 openat(AT_FDCWD, \"/etc/t.conf\", O_RDONLY) = -1 ENOENT (No such file or directory)
100  1.000003 exit_group(1) = ?
100  1.000004 +++ exited with 1 +++
";

#[test]
fn exact_preimage_is_documented_bytes() {
    let l = load_text(TINY);
    let n = l.norm(&default_opts());
    let expected = "\
exec\t\texec\t/usr/bin/t\tcompleted\t\n\
file\t/usr/bin/t\topen_read\t/etc/t.conf\tfailed\tENOENT\n\
process\t/usr/bin/t\texit\t1\tcompleted\t\n";
    assert_eq!(String::from_utf8(canonical_bytes(&n)).unwrap(), expected);
    let fp = fingerprint_normalized(&n);
    assert_eq!(fp.fingerprint, sha256_hex(expected.as_bytes()));
    assert_eq!(fp.behavior_count, 3);
    assert_eq!(fp.algorithm, "runfoil-fp/1");
    assert_eq!(fp.profile, "runfoil-norm/1");
    assert_eq!(fp.capture_id, l.doc.capture.capture_id);
    assert!(!fp.partial);

    // With count_multiplicity a seventh field (the count) precedes the newline.
    let counted = l.norm(&opts(false, true));
    let expected_counted = "\
exec\t\texec\t/usr/bin/t\tcompleted\t\t1\n\
file\t/usr/bin/t\topen_read\t/etc/t.conf\tfailed\tENOENT\t1\n\
process\t/usr/bin/t\texit\t1\tcompleted\t\t1\n";
    assert_eq!(
        String::from_utf8(canonical_bytes(&counted)).unwrap(),
        expected_counted
    );
    assert_eq!(
        canonical_lines(&counted).concat().as_bytes(),
        canonical_bytes(&counted).as_slice()
    );
}

#[test]
fn different_outcome_gives_different_fingerprint() {
    let ok = Synth::default().load();
    let failed = Synth {
        config_ok: false,
        ..Synth::default()
    }
    .load();
    for o in [opts(false, false), opts(false, true)] {
        let a = ok.fp(&o);
        let b = failed.fp(&o);
        assert_ne!(a.fingerprint, b.fingerprint);
        let c = compare_fingerprints(&a, &b).unwrap();
        assert!(!c.equal);
        assert!(!c.coverage_limited);
    }
    let exit = Synth {
        exit_code: 2,
        ..Synth::default()
    }
    .load();
    assert_ne!(
        ok.fp(&default_opts()).fingerprint,
        exit.fp(&default_opts()).fingerprint
    );
}

#[test]
fn repeated_execution_counts_only_when_requested() {
    let once = Synth::default().load();
    let twice = Synth {
        children: 2,
        ..Synth::default()
    }
    .load();
    let off = default_opts();
    assert_eq!(once.fp(&off).fingerprint, twice.fp(&off).fingerprint);
    assert!(!diff(once.side(), twice.side(), &off, &limits()).has_differences());

    let on = opts(false, true);
    assert_ne!(once.fp(&on).fingerprint, twice.fp(&on).fingerprint);
    let d = diff(once.side(), twice.side(), &on, &limits());
    assert!(d.has_differences());
    assert_eq!(d.summary.added + d.summary.removed, 0);
    let gzip = d
        .modified
        .iter()
        .find(|c| c.kind == BehaviorKind::Exec && c.target == "/usr/bin/gzip")
        .unwrap();
    assert_eq!(gzip.left.as_ref().unwrap()[0].count, 1);
    assert_eq!(gzip.right.as_ref().unwrap()[0].count, 2);
    assert_eq!(gzip.right.as_ref().unwrap()[0].events.len(), 2);
}

#[test]
fn empty_input_still_has_a_partial_fingerprint() {
    let empty = load_text("");
    let fp = empty.fp(&default_opts());
    assert!(fp.partial);
    assert_eq!(fp.behavior_count, 0);
    assert_eq!(fp.fingerprint, sha256_hex(b""));
    assert!(
        fp.notes
            .iter()
            .any(|n| n.code == "no_behaviors" && !n.message.is_empty())
    );
    let back = parse_fingerprint(&fp.to_json_bytes()).unwrap();
    assert_eq!(back, fp);
}

#[test]
fn partial_input_has_a_fingerprint_with_notes() {
    let full = Synth::default().load();
    let partial = Synth {
        finish: false,
        ..Synth::default()
    }
    .load();
    let fp = partial.fp(&default_opts());
    assert!(fp.partial);
    assert!(fp.notes.iter().any(|n| n.code == "capture_partial"));
    assert_eq!(fp.fingerprint.len(), 64);
    let c = compare_fingerprints(&full.fp(&default_opts()), &fp).unwrap();
    assert!(!c.equal);
    assert!(c.coverage_limited);
    let render = render_fingerprint_text(&fp);
    assert!(render.contains("partial"));
    assert!(render.contains("note: "));
}

#[test]
fn fingerprint_comparison_requires_compatible_parameters() {
    // A capture without temporary paths hashes the same with either temp option, but the
    // options still make the fingerprints incomparable.
    let l = load_text(TINY);
    let a = l.fp(&default_opts());
    let b = l.fp(&opts(true, false));
    assert_eq!(a.fingerprint, b.fingerprint);
    let e = compare_fingerprints(&a, &b).unwrap_err();
    assert_eq!(e.class(), "options_mismatch");
    let mut c = a.clone();
    c.algorithm = "runfoil-fp/2".into();
    assert_eq!(
        compare_fingerprints(&a, &c).unwrap_err().class(),
        "incompatible"
    );
    let mut p = a.clone();
    p.profile = "runfoil-norm/2".into();
    assert_eq!(
        compare_fingerprints(&a, &p).unwrap_err().class(),
        "incompatible"
    );
    assert!(compare_fingerprints(&a, &a).unwrap().equal);
}

fn mutated(base: &Value, f: impl Fn(&mut Value)) -> Vec<u8> {
    let mut v = base.clone();
    f(&mut v);
    serde_json::to_vec(&v).unwrap()
}

#[test]
fn parse_gate_and_typed_errors() {
    let fp = Synth::default().load().fp(&default_opts());
    let bytes = fp.to_json_bytes();
    assert_eq!(parse_fingerprint(&bytes).unwrap(), fp);
    let base: Value = serde_json::from_slice(&bytes).unwrap();
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("malformed", b"{not json".to_vec()),
        ("malformed", b"[1,2]".to_vec()),
        (
            "malformed",
            mutated(&base, |v| v["format_version"] = json!("1")),
        ),
        (
            "malformed",
            mutated(&base, |v| {
                v.as_object_mut().unwrap().remove("format_version");
            }),
        ),
        (
            "unsupported_format",
            mutated(&base, |v| v["format"] = json!("runfoil-baseline")),
        ),
        (
            "unsupported_version",
            mutated(&base, |v| v["format_version"] = json!(2)),
        ),
        (
            "unsupported_version",
            mutated(&base, |v| v["format_version"] = json!(0)),
        ),
        (
            "unknown_algorithm",
            mutated(&base, |v| v["algorithm"] = json!("runfoil-fp/9")),
        ),
        (
            "unknown_profile",
            mutated(&base, |v| v["profile"] = json!("runfoil-norm/9")),
        ),
        (
            "schema_violation",
            mutated(&base, |v| {
                v.as_object_mut().unwrap().remove("profile");
            }),
        ),
        (
            "schema_violation",
            mutated(&base, |v| v["extra"] = json!(true)),
        ),
        (
            "schema_violation",
            mutated(&base, |v| v["fingerprint"] = json!("ABC")),
        ),
        (
            "schema_violation",
            mutated(&base, |v| v["behavior_count"] = json!(-1)),
        ),
        // fingerprint.v1.schema.json: capture_id is `cap-` and 16 lowercase hex digits.
        (
            "schema_violation",
            mutated(&base, |v| {
                v["capture_id"] = json!("RUNFOIL_DUMMY_SECRET_F3_1");
            }),
        ),
        (
            "schema_violation",
            mutated(&base, |v| v["capture_id"] = json!("cap-0123456789ABCDEF")),
        ),
        (
            "schema_violation",
            mutated(&base, |v| v["capture_id"] = json!("cap-0123456789abcde")),
        ),
    ];
    for (class, input) in cases {
        let e = parse_fingerprint(&input).unwrap_err();
        assert_eq!(e.class(), class, "{e}");
        let shown = e.to_string();
        assert!(!shown.contains('\u{1b}'));
        assert!(!shown.contains("RUNFOIL_DUMMY_SECRET"), "{shown}");
    }
    // Control characters in a reported name are made visible.
    let evil = mutated(&base, |v| v["algorithm"] = json!("x\u{1b}[2J"));
    let e = parse_fingerprint(&evil).unwrap_err();
    assert!(!e.to_string().contains('\u{1b}'));
}

#[test]
fn size_limit_boundary() {
    let fp = Synth::default().load().fp(&default_opts());
    let mut bytes = fp.to_json_bytes();
    // JSON allows trailing whitespace: pad to exactly the limit.
    bytes.resize(MAX_FINGERPRINT_BYTES, b' ');
    assert!(parse_fingerprint(&bytes).is_ok());
    bytes.push(b' ');
    assert_eq!(parse_fingerprint(&bytes).unwrap_err().class(), "too_large");
}

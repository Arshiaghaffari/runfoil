//! Baselines: explicit creation, version/profile gate, tamper detection, comparison rules,
//! coverage limitations, limits and safe writing.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use runfoil_compare::*;
use runfoil_core::Outcome;
use runfoil_core::io::Overwrite;
use serde_json::{Value, json};

fn good_baseline() -> (Loaded, Baseline) {
    let good = load_fixture(GOOD);
    let b = create(
        &[good.input()],
        "known good",
        &default_opts(),
        None,
        &limits(),
    )
    .unwrap();
    (good, b)
}

/// A baseline of a run that maps two shared libraries, so `dependencies` has two entries.
fn two_library_baseline() -> Baseline {
    let run = load_text(
        "320  1.000001 execve(\"/usr/bin/l\", [\"l\"], 0x1 /* 1 var */) = 0\n\
         320  1.000002 openat(AT_FDCWD, \"/usr/lib/liba.so.1\", O_RDONLY|O_CLOEXEC) = 3</usr/lib/liba.so.1>\n\
         320  1.000003 mmap(NULL, 8192, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_DENYWRITE, 3</usr/lib/liba.so.1>, 0) = 0x7f0000000000\n\
         320  1.000004 close(3</usr/lib/liba.so.1>) = 0\n\
         320  1.000005 openat(AT_FDCWD, \"/usr/lib/libb.so.1\", O_RDONLY|O_CLOEXEC) = 3</usr/lib/libb.so.1>\n\
         320  1.000006 mmap(NULL, 8192, PROT_READ|PROT_EXEC, MAP_PRIVATE|MAP_DENYWRITE, 3</usr/lib/libb.so.1>, 0) = 0x7f0000100000\n\
         320  1.000007 close(3</usr/lib/libb.so.1>) = 0\n\
         320  1.000008 exit_group(0) = ?\n320  1.000009 +++ exited with 0 +++\n",
    );
    let b = create(&[run.input()], "two libs", &default_opts(), None, &limits()).unwrap();
    assert_eq!(
        b.dependencies,
        vec![
            "/usr/lib/liba.so.1".to_string(),
            "/usr/lib/libb.so.1".to_string()
        ]
    );
    b
}

/// The first `n` lines of a fixture: a capture whose processes have no exit records.
fn truncated_fixture(name: &str, n: usize) -> Loaded {
    let text: String = fixture_text(name)
        .lines()
        .take(n)
        .map(|l| format!("{l}\n"))
        .collect();
    load_text(&text)
}

#[test]
fn creation_requires_explicit_verified_distinct_inputs() {
    let good = load_fixture(GOOD);
    let o = default_opts();
    let l = limits();
    assert_eq!(
        create(&[], "x", &o, None, &l).unwrap_err(),
        CompareError::NoInputs
    );

    let mut unverified = good.input();
    unverified.manifest = ManifestStatus::Unverified;
    assert_eq!(
        create(&[unverified], "x", &o, None, &l).unwrap_err(),
        CompareError::UnverifiedInput { index: 0 }
    );

    let mut bad = good.input();
    bad.evidence_sha256 = "not-a-digest";
    assert_eq!(
        create(&[bad], "x", &o, None, &l).unwrap_err().class(),
        "invalid_input"
    );

    assert_eq!(
        create(&[good.input(), good.input()], "x", &o, None, &l).unwrap_err(),
        CompareError::DuplicateSource { index: 1 }
    );

    for name in ["", "a\u{1b}b", "line\nbreak"] {
        assert_eq!(
            create(&[good.input()], name, &o, None, &l)
                .unwrap_err()
                .class(),
            "invalid_name"
        );
    }
    let long = "n".repeat(MAX_BASELINE_NAME_BYTES + 1);
    assert_eq!(
        create(&[good.input()], &long, &o, None, &l)
            .unwrap_err()
            .class(),
        "invalid_name"
    );
    assert!(create(&[good.input()], &long[1..], &o, None, &l).is_ok());

    assert_eq!(
        create(&[good.input()], "x", &o, Some("last tuesday"), &l).unwrap_err(),
        CompareError::InvalidCreatedAt
    );
    let b = create(&[good.input()], "x", &o, Some("2026-12-04T10:00:00Z"), &l).unwrap();
    assert_eq!(b.created_at.as_deref(), Some("2026-12-04T10:00:00Z"));
    assert_eq!(b.producer.name, "runfoil");
}

#[test]
fn source_count_limit_boundary() {
    let docs: Vec<Loaded> = (0..MAX_BASELINE_SOURCES as u32)
        .map(|i| {
            Synth {
                pid: 1000 + i * 3,
                children: 0,
                ..Synth::default()
            }
            .load()
        })
        .collect();
    let inputs: Vec<BaselineInput<'_>> = docs.iter().map(Loaded::input).collect();
    let b = create(&inputs, "many", &default_opts(), None, &limits()).unwrap();
    assert_eq!(b.sources.len(), MAX_BASELINE_SOURCES);
    assert!(
        b.behaviors
            .iter()
            .all(|e| e.seen_in == MAX_BASELINE_SOURCES as u64)
    );
    assert!(inspect(&b).is_ok());

    let mut over = inputs.clone();
    over.push(docs[0].input());
    assert_eq!(
        create(&over, "many", &default_opts(), None, &limits()).unwrap_err(),
        CompareError::LimitExceeded {
            what: "baseline inputs",
            max: MAX_BASELINE_SOURCES
        }
    );
}

#[test]
fn creation_is_deterministic_and_order_independent() {
    let good = load_fixture(GOOD);
    let changed = load_fixture(CHANGED);
    let ab = create(
        &[good.input(), changed.input()],
        "pair",
        &default_opts(),
        None,
        &limits(),
    )
    .unwrap();
    let ba = create(
        &[changed.input(), good.input()],
        "pair",
        &default_opts(),
        None,
        &limits(),
    )
    .unwrap();
    assert_eq!(ab.to_json_bytes(), ba.to_json_bytes());
    assert_eq!(
        ab.to_json_bytes(),
        create(
            &[good.input(), changed.input()],
            "pair",
            &default_opts(),
            None,
            &limits()
        )
        .unwrap()
        .to_json_bytes()
    );
    assert!(
        ab.sources
            .windows(2)
            .all(|w| w[0].capture_id < w[1].capture_id)
    );

    // Both outcomes of the configuration open are recorded, each seen in one source.
    let conf: Vec<&BaselineBehavior> = ab
        .behaviors
        .iter()
        .filter(|e| e.target == "/etc/notewell/notewell.conf")
        .collect();
    assert_eq!(conf.len(), 2);
    assert!(conf.iter().all(|e| e.seen_in == 1));
    assert!(conf.iter().any(|e| e.outcome == Outcome::Completed));
    assert!(conf.iter().any(|e| e.outcome == Outcome::Failed));
    // Shared behaviors are seen in both.
    assert!(
        ab.behaviors
            .iter()
            .any(|e| e.seen_in == 2 && e.kind == BehaviorKind::Library)
    );

    // A run matching either source shows no outcome change for the configuration.
    let renumbered = load_fixture(RENUMBERED);
    let c = compare(
        &ab,
        &renumbered.doc,
        &renumbered.rt,
        &default_opts(),
        &limits(),
    )
    .unwrap();
    assert!(
        !c.deviations
            .iter()
            .any(|d| d.category == DeviationCategory::OutcomeChanged)
    );
    let missing: Vec<&Deviation> = c
        .deviations
        .iter()
        .filter(|d| d.category == DeviationCategory::MissingBehavior)
        .collect();
    assert!(missing.iter().any(|d| d.target == "/usr/bin/logger"));
    assert!(
        missing
            .iter()
            .all(|d| d.baseline.as_ref().unwrap()[0].seen_in == 1)
    );
}

#[test]
fn baseline_round_trips_and_validates_against_inspection() {
    let (good, b) = good_baseline();
    let bytes = b.to_json_bytes();
    assert!(bytes.ends_with(b"}\n"));
    let parsed = parse_baseline(&bytes).unwrap();
    assert_eq!(parsed, b);
    assert_eq!(parsed.content_sha256, content_sha256(&parsed.behaviors));
    assert_eq!(
        parsed.content_sha256,
        runfoil_core::digest::sha256_hex(&content_bytes(&parsed.behaviors))
    );
    let ins = inspect(&parsed).unwrap();
    assert_eq!(ins.format, BASELINE_INSPECTION_FORMAT);
    assert_eq!(ins.behavior_count, b.behaviors.len() as u64);
    assert_eq!(
        ins.behaviors_by_kind.values().sum::<u64>(),
        ins.behavior_count
    );
    assert_eq!(ins.sources[0].event_count, good.doc.events.len() as u64);
    assert_eq!(ins.sources[0].manifest, ManifestStatus::Verified);
    assert!(ins.coverage_limitations.is_empty());
    assert_eq!(ins.trust, TrustStatement::fixed());
    let text = render_inspection_text(&ins, 50);
    assert!(text.contains("not_established"));
    assert!(text.contains("(verified)"));
    // The sources are not covered by the verified digest, and the text says so.
    assert!(
        text.lines()
            .any(|l| l == "sources 1 (not covered by the content digest)"),
        "{text}"
    );
}

fn json_of(b: &Baseline) -> Value {
    serde_json::from_slice(&b.to_json_bytes()).unwrap()
}

fn bytes_of(v: &Value) -> Vec<u8> {
    serde_json::to_vec(v).unwrap()
}

#[test]
fn parse_gate_rejects_incompatible_documents() {
    let (_, b) = good_baseline();
    let base = json_of(&b);
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut v = base.clone();
        f(&mut v);
        bytes_of(&v)
    };
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("malformed", b"".to_vec()),
        ("malformed", b"{\"format\":".to_vec()),
        ("malformed", b"\"text\"".to_vec()),
        ("malformed", edit(&|v| v["format"] = json!(1))),
        ("malformed", edit(&|v| v["format_version"] = json!(1.5))),
        (
            "unsupported_format",
            edit(&|v| v["format"] = json!("runfoil-fingerprint")),
        ),
        (
            "unsupported_version",
            edit(&|v| v["format_version"] = json!(2)),
        ),
        (
            "unsupported_version",
            edit(&|v| v["format_version"] = json!(99)),
        ),
        (
            "unknown_profile",
            edit(&|v| v["profile"] = json!("runfoil-norm/2")),
        ),
        (
            "schema_violation",
            edit(&|v| {
                v.as_object_mut().unwrap().remove("profile");
            }),
        ),
        ("schema_violation", edit(&|v| v["unexpected"] = json!(1))),
        (
            "schema_violation",
            edit(&|v| v["behaviors"][0]["kind"] = json!("telepathy")),
        ),
        (
            "schema_violation",
            edit(&|v| v["options"]["extra"] = json!(false)),
        ),
        (
            "schema_violation",
            edit(&|v| v["trust"]["operator_trust"] = json!("established")),
        ),
        (
            "schema_violation",
            edit(&|v| v["trust"]["statement"] = json!("all good")),
        ),
        (
            "schema_violation",
            edit(&|v| v["sources"][0]["manifest"] = json!("unverified")),
        ),
        ("schema_violation", edit(&|v| v["sources"] = json!([]))),
        (
            "schema_violation",
            edit(&|v| v["content_sha256"] = json!("xyz")),
        ),
        (
            "schema_violation",
            edit(&|v| v["content_preimage"] = json!("other/1")),
        ),
        (
            "schema_violation",
            edit(&|v| v["name"] = json!("bad\u{7}name")),
        ),
        (
            "schema_violation",
            edit(&|v| v["created_at"] = json!("soon")),
        ),
    ];
    for (class, input) in cases {
        let e = parse_baseline(&input).unwrap_err();
        assert_eq!(e.class(), class, "{e}");
    }
    // Duplicate keys are rejected by typed deserialization.
    let text = String::from_utf8(b.to_json_bytes()).unwrap();
    let dup = text.replacen(
        "\"name\": \"known good\",",
        "\"name\": \"known good\", \"name\": \"x\",",
        1,
    );
    assert_ne!(dup, text);
    assert_eq!(
        parse_baseline(dup.as_bytes()).unwrap_err().class(),
        "schema_violation"
    );
}

#[test]
fn parse_limits_boundaries() {
    let (_, b) = good_baseline();
    let bytes = b.to_json_bytes();
    let exact = BaselineLimits {
        max_bytes: bytes.len(),
        max_sources: 1,
        max_behaviors: b.behaviors.len(),
    };
    assert!(parse_baseline_with(&bytes, &exact).is_ok());
    let e = parse_baseline_with(
        &bytes,
        &BaselineLimits {
            max_bytes: bytes.len() - 1,
            ..exact
        },
    )
    .unwrap_err();
    assert_eq!(e.class(), "too_large");
    let e = parse_baseline_with(
        &bytes,
        &BaselineLimits {
            max_sources: 0,
            ..exact
        },
    )
    .unwrap_err();
    assert_eq!(e.class(), "limit_exceeded");
    let e = parse_baseline_with(
        &bytes,
        &BaselineLimits {
            max_behaviors: b.behaviors.len() - 1,
            ..exact
        },
    )
    .unwrap_err();
    assert_eq!(e.class(), "limit_exceeded");
}

#[test]
fn tampering_is_detected_by_inspect_and_compare() {
    let (good, b) = good_baseline();

    // A changed behavior without recomputing the digest.
    let mut t = b.clone();
    t.behaviors[0].target.push_str("-evil");
    let e = inspect(&t).unwrap_err();
    assert_eq!(e.class(), "content_mismatch");
    assert!(e.to_string().contains(&b.content_sha256));
    assert_eq!(
        compare(&t, &good.doc, &good.rt, &default_opts(), &limits())
            .unwrap_err()
            .class(),
        "content_mismatch"
    );
    // Through the file format as well.
    let reparsed = parse_baseline(&t.to_json_bytes()).unwrap();
    assert_eq!(inspect(&reparsed).unwrap_err().class(), "content_mismatch");

    // A removed behavior.
    let mut r = b.clone();
    r.behaviors.pop();
    assert_eq!(inspect(&r).unwrap_err().class(), "content_mismatch");

    // Derived sections must match the behaviors.
    let mut d = b.clone();
    d.destinations.push("inet:203.0.113.9:443".into());
    assert_eq!(inspect(&d).unwrap_err().class(), "inconsistent_content");
    let mut x = b.clone();
    x.executions.clear();
    assert_eq!(inspect(&x).unwrap_err().class(), "inconsistent_content");
    let mut y = b.clone();
    y.exits.clear();
    assert_eq!(inspect(&y).unwrap_err().class(), "inconsistent_content");
    let mut z = b.clone();
    let first = z.dependencies[0].clone();
    z.dependencies.push(first);
    assert_eq!(inspect(&z).unwrap_err().class(), "inconsistent_content");
    // Reordered dependencies (the fixture loads one library, so use a run that loads two).
    let two = two_library_baseline();
    assert!(inspect(&two).is_ok());
    let mut z = two.clone();
    z.dependencies.reverse();
    assert_ne!(z.dependencies, two.dependencies);
    assert_eq!(inspect(&z).unwrap_err().class(), "inconsistent_content");

    // Reordered entries keep the digest (lines are sorted) but are inconsistent.
    let mut o = b.clone();
    o.behaviors.swap(0, 1);
    assert_eq!(content_sha256(&o.behaviors), b.content_sha256);
    assert_eq!(inspect(&o).unwrap_err().class(), "inconsistent_content");

    // Impossible values with a recomputed digest are still rejected.
    let mut s = b.clone();
    s.behaviors[0].seen_in = 2;
    s.content_sha256 = content_sha256(&s.behaviors);
    assert_eq!(inspect(&s).unwrap_err().class(), "inconsistent_content");
    let mut k = b.clone();
    k.behaviors[0].count_min = Some(1);
    k.behaviors[0].count_max = Some(1);
    k.content_sha256 = content_sha256(&k.behaviors);
    assert_eq!(inspect(&k).unwrap_err().class(), "inconsistent_content");
    let mut m = b.clone();
    m.behaviors[0].op = OpClass::Connect;
    m.behaviors.sort_by(|a, c| {
        (a.kind, &a.actor, a.op, &a.target).cmp(&(c.kind, &c.actor, c.op, &c.target))
    });
    m.content_sha256 = content_sha256(&m.behaviors);
    assert_eq!(inspect(&m).unwrap_err().class(), "inconsistent_content");
}

#[test]
fn comparison_requires_matching_profile_and_options() {
    let (good, b) = good_baseline();
    let e = compare(&b, &good.doc, &good.rt, &opts(true, false), &limits()).unwrap_err();
    assert_eq!(
        e,
        CompareError::OptionsMismatch {
            expected: default_opts(),
            found: opts(true, false)
        }
    );
    let mut p = b.clone();
    p.profile = "runfoil-norm/0".into();
    assert_eq!(
        compare(&p, &good.doc, &good.rt, &default_opts(), &limits())
            .unwrap_err()
            .class(),
        "unknown_profile"
    );
    let n = good.norm(&opts(false, true));
    assert_eq!(
        compare_normalized(&b, &n).unwrap_err().class(),
        "options_mismatch"
    );
    let ok = compare_normalized(&b, &good.norm(&default_opts())).unwrap();
    assert!(!ok.has_deviations());
}

#[test]
fn missing_behaviors_in_a_partial_run_are_coverage_limited() {
    let (_, b) = good_baseline();
    let partial = truncated_fixture(GOOD, 20);
    let c = compare(&b, &partial.doc, &partial.rt, &default_opts(), &limits()).unwrap();
    assert!(c.observed.partial);
    let missing: Vec<&Deviation> = c
        .deviations
        .iter()
        .filter(|d| d.category == DeviationCategory::MissingBehavior)
        .collect();
    assert!(!missing.is_empty());
    for d in &missing {
        assert!(d.coverage_limited);
        assert!(d.explanation.as_deref().unwrap().contains("partial"));
        assert!(d.observed.is_none());
    }
    assert!(missing.iter().any(|d| d.target == "/usr/bin/gzip"));
    assert_eq!(c.summary.coverage_limited, missing.len() as u64);
    // Processes without exit record are listed, not invented.
    assert!(
        c.exits
            .iter()
            .any(|e| e.observed.contains(&"not_observed".to_string()) && e.new_statuses.is_empty())
    );
}

#[test]
fn new_behaviors_against_a_partial_baseline_are_coverage_limited() {
    let partial = truncated_fixture(GOOD, 20);
    let b = create(
        &[partial.input()],
        "partial",
        &default_opts(),
        None,
        &limits(),
    )
    .unwrap();
    assert_eq!(b.coverage_limitations.len(), 1);
    assert!(
        b.coverage_limitations[0]
            .codes
            .contains(&"capture_partial".to_string())
    );
    assert!(b.sources[0].partial);
    let good = load_fixture(GOOD);
    let c = compare(&b, &good.doc, &good.rt, &default_opts(), &limits()).unwrap();
    assert!(c.baseline.coverage_limited);
    let gzip = c
        .deviations
        .iter()
        .find(|d| d.category == DeviationCategory::NewExecution)
        .unwrap();
    assert_eq!(gzip.target, "/usr/bin/gzip");
    assert!(gzip.coverage_limited);
    assert!(gzip.explanation.is_some());
}

#[test]
fn counts_matter_only_with_count_multiplicity() {
    let once = Synth::default().load();
    let twice = Synth {
        children: 2,
        pid: 600,
        ..Synth::default()
    }
    .load();
    let off = create(&[once.input()], "once", &default_opts(), None, &limits()).unwrap();
    assert!(
        off.behaviors
            .iter()
            .all(|e| e.count_min.is_none() && e.count_max.is_none())
    );
    let c = compare(&off, &twice.doc, &twice.rt, &default_opts(), &limits()).unwrap();
    assert!(!c.has_deviations(), "{:#?}", c.deviations);

    let on = opts(false, true);
    let counted = create(&[once.input()], "once", &on, None, &limits()).unwrap();
    assert!(inspect(&counted).is_ok());
    let c = compare(&counted, &twice.doc, &twice.rt, &on, &limits()).unwrap();
    let gzip = c
        .deviations
        .iter()
        .find(|d| d.category == DeviationCategory::CountChanged && d.target == "/usr/bin/gzip")
        .unwrap();
    assert_eq!(gzip.baseline.as_ref().unwrap()[0].count_max, Some(1));
    assert_eq!(gzip.observed.as_ref().unwrap()[0].count, 2);
    let same = compare(&counted, &once.doc, &once.rt, &on, &limits()).unwrap();
    assert!(!same.has_deviations());

    // A range from two sources accepts any count inside it.
    let range = create(
        &[once.input(), twice.input()],
        "range",
        &on,
        None,
        &limits(),
    )
    .unwrap();
    let e = range
        .behaviors
        .iter()
        .find(|e| e.kind == BehaviorKind::Exec && e.target == "/usr/bin/gzip")
        .unwrap();
    assert_eq!((e.count_min, e.count_max), (Some(1), Some(2)));
    let three = Synth {
        children: 3,
        pid: 700,
        ..Synth::default()
    }
    .load();
    assert!(
        !compare(&range, &twice.doc, &twice.rt, &on, &limits())
            .unwrap()
            .has_deviations()
    );
    assert!(
        compare(&range, &three.doc, &three.rt, &on, &limits())
            .unwrap()
            .has_deviations()
    );
}

#[test]
fn renamed_variant_builds_an_equivalent_baseline() {
    let good = load_renamed(GOOD);
    let changed = load_renamed(CHANGED);
    let b = create(&[good.input()], "renamed", &default_opts(), None, &limits()).unwrap();
    let c = compare(&b, &changed.doc, &changed.rt, &default_opts(), &limits()).unwrap();
    assert!(c.deviations.iter().any(|d| {
        d.category == DeviationCategory::OutcomeChanged && d.target == "/etc/jotpad/jotpad.conf"
    }));
    let (_, orig) = good_baseline();
    assert_eq!(orig.behaviors.len(), b.behaviors.len());
    assert_ne!(orig.content_sha256, b.content_sha256);
}

#[test]
fn write_baseline_follows_the_output_contract() {
    let (_, b) = good_baseline();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("good.baseline.json");
    write_baseline(&path, &b, Overwrite::Refuse).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b.to_json_bytes());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(write_baseline(&path, &b, Overwrite::Refuse).is_err());
    let other = create(
        &[load_fixture(CHANGED).input()],
        "replacement",
        &default_opts(),
        None,
        &limits(),
    )
    .unwrap();
    write_baseline(&path, &other, Overwrite::Replace).unwrap();
    assert_eq!(
        parse_baseline(&std::fs::read(&path).unwrap()).unwrap(),
        other
    );
}

#[test]
fn comparison_text_is_sanitized() {
    let (good, mut b) = good_baseline();
    b.name = "name\u{202e}".into();
    let c = compare(&b, &good.doc, &good.rt, &default_opts(), &limits()).unwrap();
    let t = render_comparison_text(&c, 10);
    assert!(!t.contains('\u{202e}'));
    assert!(t.contains("\\u{202e}"));
}

// ----- coverage of known-key deviations ----------------------------------------------------

/// A run that writes an index file. With `cut`, the input ends in the middle of the write
/// (`<unfinished ...>` at end of input), so the write never completes and the run is partial.
fn index_writer(pid: u32, cut: bool, writes: u32) -> Loaded {
    let mut text = format!(
        "{pid}  1.000001 execve(\"/usr/bin/w\", [\"w\"], 0x1 /* 1 var */) = 0\n\
         {pid}  1.000002 openat(AT_FDCWD, \"/var/lib/w/index.new\", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</var/lib/w/index.new>\n"
    );
    for i in 0..writes {
        text.push_str(&format!(
            "{pid}  1.1{i:05} write(3</var/lib/w/index.new>, \"abc\", 3) = 3\n"
        ));
    }
    if cut {
        text.push_str(&format!(
            "{pid}  1.200000 write(3</var/lib/w/index.new>, \"abc\", 3 <unfinished ...>\n"
        ));
    } else {
        text.push_str(&format!(
            "{pid}  1.200000 write(3</var/lib/w/index.new>, \"abc\", 3) = 3\n\
             {pid}  1.300000 exit_group(0) = ?\n{pid}  1.300001 +++ exited with 0 +++\n"
        ));
    }
    load_text(&text)
}

fn deviation(c: &BaselineComparison, category: DeviationCategory, op: OpClass) -> &Deviation {
    c.deviations
        .iter()
        .find(|d| d.category == category && d.op == op && d.target == "/var/lib/w/index.new")
        .unwrap_or_else(|| panic!("no {category:?} {op}: {:#?}", c.deviations))
}

#[test]
fn outcome_change_in_a_partial_run_is_coverage_limited() {
    let complete = index_writer(310, false, 0);
    let b = create(&[complete.input()], "w", &default_opts(), None, &limits()).unwrap();
    assert!(b.coverage_limitations.is_empty());
    // The observed run is cut off at end of input in the middle of the write: the completed
    // write the baseline recorded is missing and an unfinished attempt is observed instead.
    let cut = index_writer(311, true, 0);
    let c = compare(&b, &cut.doc, &cut.rt, &default_opts(), &limits()).unwrap();
    assert!(c.observed.partial);
    let d = deviation(&c, DeviationCategory::OutcomeChanged, OpClass::Write);
    assert_eq!(d.baseline.as_ref().unwrap()[0].outcome, Outcome::Completed);
    assert_eq!(d.observed.as_ref().unwrap()[0].outcome, Outcome::Attempted);
    assert!(d.coverage_limited, "{d:#?}");
    let why = d.explanation.as_deref().unwrap();
    assert!(why.contains("observed run is partial"), "{why}");
    // The same outcome change between two complete runs is not coverage-limited.
    let failing = load_text(
        "312  1.000001 execve(\"/usr/bin/w\", [\"w\"], 0x1 /* 1 var */) = 0\n\
         312  1.000002 openat(AT_FDCWD, \"/var/lib/w/index.new\", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</var/lib/w/index.new>\n\
         312  1.200000 write(3</var/lib/w/index.new>, \"abc\", 3) = -1 ENOSPC (No space left on device)\n\
         312  1.300000 exit_group(0) = ?\n312  1.300001 +++ exited with 0 +++\n",
    );
    let c = compare(&b, &failing.doc, &failing.rt, &default_opts(), &limits()).unwrap();
    assert!(!c.observed.partial);
    let d = deviation(&c, DeviationCategory::OutcomeChanged, OpClass::Write);
    assert!(!d.coverage_limited);
    assert!(d.explanation.is_none());
    assert_eq!(
        c.summary.coverage_limited,
        c.deviations.iter().filter(|d| d.coverage_limited).count() as u64
    );
}

#[test]
fn outcome_change_against_a_partial_baseline_is_coverage_limited() {
    // The baseline's only source was cut off mid-write; a later complete run shows the
    // completed write, which the baseline never recorded.
    let cut = index_writer(320, true, 0);
    let b = create(&[cut.input()], "cut", &default_opts(), None, &limits()).unwrap();
    assert!(!b.coverage_limitations.is_empty());
    let complete = index_writer(321, false, 0);
    let c = compare(&b, &complete.doc, &complete.rt, &default_opts(), &limits()).unwrap();
    assert!(!c.observed.partial);
    let d = deviation(&c, DeviationCategory::OutcomeChanged, OpClass::Write);
    assert!(d.coverage_limited);
    assert!(
        d.explanation
            .as_deref()
            .unwrap()
            .contains("baseline's sources are partial")
    );
    // Both sides partial, and each side lacks the other's outcome: the observed run fails
    // the write and then stops without an exit record.
    let both = load_text(
        "322  1.000001 execve(\"/usr/bin/w\", [\"w\"], 0x1 /* 1 var */) = 0\n\
         322  1.000002 openat(AT_FDCWD, \"/var/lib/w/index.new\", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</var/lib/w/index.new>\n\
         322  1.200000 write(3</var/lib/w/index.new>, \"abc\", 3) = -1 ENOSPC (No space left on device)\n",
    );
    let c = compare(&b, &both.doc, &both.rt, &default_opts(), &limits()).unwrap();
    assert!(c.observed.partial);
    let d = deviation(&c, DeviationCategory::OutcomeChanged, OpClass::Write);
    assert!(d.coverage_limited);
    assert!(
        d.explanation
            .as_deref()
            .unwrap()
            .contains("observed run and the baseline's sources are partial"),
        "{d:#?}"
    );
}

#[test]
fn count_changes_follow_the_same_coverage_rule() {
    let on = opts(false, true);
    // Baseline: three completed writes.
    let three = index_writer(330, false, 2);
    let b = create(&[three.input()], "three", &on, None, &limits()).unwrap();
    // A complete run with one write: a lower count, not coverage-limited.
    let one = index_writer(331, false, 0);
    let c = compare(&b, &one.doc, &one.rt, &on, &limits()).unwrap();
    let d = deviation(&c, DeviationCategory::CountChanged, OpClass::Write);
    assert!(!d.coverage_limited);
    // A partial run with one completed write before the cut: the lower count may come from
    // the missing coverage. (The unfinished write is a new variant, so the key is an
    // outcome change whose recorded variant is under-counted.)
    let cut = index_writer(332, true, 1);
    let c = compare(&b, &cut.doc, &cut.rt, &on, &limits()).unwrap();
    let d = deviation(&c, DeviationCategory::OutcomeChanged, OpClass::Write);
    assert!(d.coverage_limited);
    // Count changed only: a partial observed run with fewer completed writes and no new
    // variant (the cut happens after the last write, at the exit).
    let short = load_text(
        "333  1.000001 execve(\"/usr/bin/w\", [\"w\"], 0x1 /* 1 var */) = 0\n\
         333  1.000002 openat(AT_FDCWD, \"/var/lib/w/index.new\", O_WRONLY|O_CREAT|O_TRUNC, 0644) = 3</var/lib/w/index.new>\n\
         333  1.100000 write(3</var/lib/w/index.new>, \"abc\", 3) = 3\n",
    );
    let c = compare(&b, &short.doc, &short.rt, &on, &limits()).unwrap();
    assert!(c.observed.partial);
    let d = deviation(&c, DeviationCategory::CountChanged, OpClass::Write);
    assert!(d.coverage_limited);
    assert!(
        d.explanation
            .as_deref()
            .unwrap()
            .contains("observed run is partial")
    );
    // A higher count against a partial baseline is coverage-limited as well.
    let cut_base = create(
        &[index_writer(334, true, 0).input()],
        "c",
        &on,
        None,
        &limits(),
    )
    .unwrap();
    let many = index_writer(335, true, 3);
    let c = compare(&cut_base, &many.doc, &many.rt, &on, &limits()).unwrap();
    let d = c
        .deviations
        .iter()
        .find(|d| d.op == OpClass::Write && d.target == "/var/lib/w/index.new")
        .unwrap();
    assert!(d.coverage_limited, "{d:#?}");
}

// ----- capture ID collisions ---------------------------------------------------------------

/// `changed` relabelled with the capture ID of `good`: different events under one ID.
fn same_capture_id_as(good: &Loaded, other: &str) -> Loaded {
    let mut l = load_fixture(other);
    l.doc.capture.capture_id = good.doc.capture.capture_id.clone();
    l
}

#[test]
fn diff_refuses_two_inputs_with_one_capture_id_and_different_events() {
    let good = load_fixture(GOOD);
    let samecap = same_capture_id_as(&good, CHANGED);
    let o = default_opts();
    let e = diff_checked(good.side(), samecap.side(), &o, &limits()).unwrap_err();
    assert_eq!(e.class(), "capture_id_collision");
    assert!(e.is_capture_id_collision());
    assert!(e.to_string().contains(&good.doc.capture.capture_id));
    let e = diff_checked(samecap.side(), good.side(), &o, &limits()).unwrap_err();
    assert_eq!(e.class(), "capture_id_collision");
    // The same capture on both sides (identical events) and distinct captures are fine.
    let same = diff_checked(good.side(), good.side(), &o, &limits()).unwrap();
    assert!(!same.has_differences());
    let mut copy = load_fixture(GOOD);
    copy.doc.capture.created_at = Some("2026-12-04T00:00:00Z".into());
    assert!(diff_checked(good.side(), copy.side(), &o, &limits()).is_ok());
    let changed = load_fixture(CHANGED);
    assert_eq!(
        diff_checked(good.side(), changed.side(), &o, &limits()).unwrap(),
        diff(good.side(), changed.side(), &o, &limits())
    );
    // Normalized inputs that share a capture ID must be identical.
    let e = diff_normalized(&good.norm(&o), &samecap.norm(&o)).unwrap_err();
    assert_eq!(e.class(), "capture_id_collision");
    assert!(diff_normalized(&good.norm(&o), &good.norm(&o)).is_ok());
}

#[test]
fn baseline_create_separates_duplicates_from_collisions() {
    let good = load_fixture(GOOD);
    let o = default_opts();
    // Different events under one capture ID: a collision (refused evidence).
    let samecap = same_capture_id_as(&good, CHANGED);
    let e = create(&[good.input(), samecap.input()], "x", &o, None, &limits()).unwrap_err();
    assert_eq!(e.class(), "capture_id_collision");
    // The same capture twice (identical events, other bytes): a duplicate.
    let mut copy = load_fixture(GOOD);
    copy.doc.capture.created_at = Some("2026-12-04T00:00:00Z".into());
    copy.sha = runfoil_core::digest::sha256_hex(b"other evidence bytes");
    assert_eq!(
        create(&[good.input(), copy.input()], "x", &o, None, &limits()).unwrap_err(),
        CompareError::DuplicateSource { index: 1 }
    );
    // The same evidence digest under different capture IDs: a duplicate as well.
    let changed = load_fixture(CHANGED);
    let mut same_digest = changed.input();
    same_digest.evidence_sha256 = &good.sha;
    assert_eq!(
        create(&[good.input(), same_digest], "x", &o, None, &limits()).unwrap_err(),
        CompareError::DuplicateSource { index: 1 }
    );
    // A malformed capture ID is invalid input.
    let mut bad = load_fixture(GOOD);
    bad.doc.capture.capture_id = "cap-XYZ".into();
    let e = create(&[bad.input()], "x", &o, None, &limits()).unwrap_err();
    assert_eq!(
        e,
        CompareError::InvalidInput {
            index: 0,
            detail: "the evidence has a malformed capture ID"
        }
    );
}

#[test]
fn baseline_compare_refuses_a_run_posing_as_one_of_its_sources() {
    let (good, b) = good_baseline();
    let o = default_opts();
    // The source itself compares cleanly.
    assert!(
        !compare(&b, &good.doc, &good.rt, &o, &limits())
            .unwrap()
            .has_deviations()
    );
    // Another run under the source's capture ID: its input digest differs from the record.
    let samecap = same_capture_id_as(&good, CHANGED);
    let e = compare(&b, &samecap.doc, &samecap.rt, &o, &limits()).unwrap_err();
    assert_eq!(e.class(), "capture_id_collision");
    // Even with the source's input identity copied, the event count gives it away.
    let mut posing = same_capture_id_as(&good, CHANGED);
    posing.doc.capture.source = good.doc.capture.source.clone();
    assert_ne!(posing.doc.events.len(), good.doc.events.len());
    let e = compare(&b, &posing.doc, &posing.rt, &o, &limits()).unwrap_err();
    assert_eq!(e.class(), "capture_id_collision");
    let e = compare_normalized(&b, &posing.norm(&o)).unwrap_err();
    assert_eq!(e.class(), "capture_id_collision");
    // A run with its own capture ID is compared as usual.
    let changed = load_fixture(CHANGED);
    assert!(
        compare(&b, &changed.doc, &changed.rt, &o, &limits())
            .unwrap()
            .has_deviations()
    );
    // A tampered baseline is still reported first.
    let mut t = b.clone();
    t.behaviors[0].target.push_str("-x");
    assert_eq!(
        compare(&t, &samecap.doc, &samecap.rt, &o, &limits())
            .unwrap_err()
            .class(),
        "content_mismatch"
    );
}

#[test]
fn baseline_compare_refuses_edited_events_under_a_consistent_source_identity() {
    let (good, b) = good_baseline();
    let o = default_opts();
    // Every source records the digest of its event sequence.
    let recorded = b.sources[0].events_sha256.clone().unwrap();
    assert_eq!(events_sha256(&good.doc), Some(recorded.clone()));
    assert_eq!(
        events_sha256(&load_fixture(GOOD).doc),
        Some(recorded.clone())
    );
    assert_ne!(events_sha256(&load_fixture(RENUMBERED).doc), Some(recorded));
    // Same capture ID, input digest, input size and event count; one event says otherwise.
    let mut edited = load_fixture(GOOD);
    let conf = "/etc/notewell/notewell.conf";
    let event = edited
        .doc
        .events
        .iter_mut()
        .find(|e| e.ret.as_ref().and_then(|r| r.fd_path.as_deref()) == Some(conf))
        .expect("configuration open");
    event.ret.as_mut().unwrap().fd_path = Some("/etc/notewell/other.conf".into());
    assert_eq!(edited.doc.capture, good.doc.capture);
    assert_eq!(edited.doc.events.len(), good.doc.events.len());
    assert_ne!(edited.doc.events, good.doc.events);
    let e = compare(&b, &edited.doc, &edited.rt, &o, &limits()).unwrap_err();
    assert_eq!(e.class(), "capture_id_collision");
    assert!(e.to_string().contains("its events"), "{e}");
    // The source itself still compares cleanly, also after a round trip through the file.
    let parsed = parse_baseline(&b.to_json_bytes()).unwrap();
    assert_eq!(parsed, b);
    assert!(
        !compare(&parsed, &good.doc, &good.rt, &o, &limits())
            .unwrap()
            .has_deviations()
    );
    // A baseline written before sources recorded the digest still parses and is checked by
    // input identity and event count only: the edited run is then not detected.
    let mut legacy = json_of(&b);
    legacy["sources"][0]
        .as_object_mut()
        .unwrap()
        .remove("events_sha256");
    let legacy = parse_baseline(&bytes_of(&legacy)).unwrap();
    assert_eq!(legacy.sources[0].events_sha256, None);
    assert_eq!(legacy.content_sha256, b.content_sha256);
    assert!(compare(&legacy, &edited.doc, &edited.rt, &o, &limits()).is_ok());
}

// ----- parsing: sources, limits, error text -------------------------------------------------

#[test]
fn verify_content_names_each_inconsistency() {
    let (_, b) = good_baseline();
    assert_eq!(verify_content(&b), Ok(()));
    let two = two_library_baseline();
    assert_eq!(verify_content(&two), Ok(()));
    // The digest is checked first, and the recorded digest is sanitized in the error.
    let mut t = b.clone();
    t.content_sha256 = "\u{1b}[2J".into();
    let e = verify_content(&t).unwrap_err();
    assert_eq!(
        e,
        CompareError::ContentMismatch {
            recorded: "\\u{1b}[2J".into(),
            computed: b.content_sha256.clone()
        }
    );
    // Each other inconsistency, with the digest recomputed so that it is reached.
    let resealed = |f: &dyn Fn(&mut Baseline)| {
        let mut x = b.clone();
        f(&mut x);
        x.content_sha256 = content_sha256(&x.behaviors);
        verify_content(&x)
    };
    let detail = |r: Result<(), CompareError>| match r {
        Err(CompareError::InconsistentContent { detail }) => detail,
        other => panic!("expected inconsistent_content, got {other:?}"),
    };
    assert_eq!(
        detail(resealed(&|x| x.behaviors.swap(0, 1))),
        "behaviors are not sorted and unique"
    );
    assert_eq!(
        detail(resealed(&|x| {
            let first = x.behaviors[0].clone();
            x.behaviors.insert(0, first);
        })),
        "behaviors are not sorted and unique"
    );
    let library = b
        .behaviors
        .iter()
        .position(|e| e.op == OpClass::Load)
        .expect("a library load");
    assert_eq!(
        detail(resealed(&|x| x.behaviors[library].op = OpClass::Connect)),
        "an operation class does not belong to its behavior kind"
    );
    assert_eq!(
        detail(resealed(&|x| x.behaviors[0].seen_in = 0)),
        "seen_in is outside 1..=number of sources"
    );
    assert_eq!(
        detail(resealed(&|x| x.behaviors[0].seen_in = 2)),
        "seen_in is outside 1..=number of sources"
    );
    assert_eq!(
        detail(resealed(&|x| x.behaviors[0].count_min = Some(1))),
        "count ranges do not match count_multiplicity"
    );
    let reversed = {
        let mut x = two.clone();
        x.dependencies.reverse();
        verify_content(&x)
    };
    assert_eq!(detail(reversed), "dependencies do not match the behaviors");
    assert_eq!(
        detail(resealed(&|x| x
            .destinations
            .push("inet:203.0.113.9:443".into()))),
        "destinations do not match the behaviors"
    );
    assert_eq!(
        detail(resealed(&|x| x.executions.clear())),
        "executions do not match the behaviors"
    );
    assert_eq!(
        detail(resealed(&|x| x.exits.clear())),
        "exits do not match the behaviors"
    );
    // With counting, a valid range passes and an inverted one does not.
    let good = load_fixture(GOOD);
    let counted = create(&[good.input()], "c", &opts(false, true), None, &limits()).unwrap();
    assert_eq!(verify_content(&counted), Ok(()));
    let mut inverted = counted.clone();
    inverted.behaviors[0].count_min = Some(5);
    inverted.behaviors[0].count_max = Some(4);
    inverted.content_sha256 = content_sha256(&inverted.behaviors);
    assert_eq!(
        detail(verify_content(&inverted)),
        "count ranges do not match count_multiplicity"
    );
}

#[test]
fn source_checks_reject_inconsistent_sources() {
    let good = load_fixture(GOOD);
    let changed = load_fixture(CHANGED);
    let b = create(
        &[good.input(), changed.input()],
        "pair",
        &default_opts(),
        None,
        &limits(),
    )
    .unwrap();
    let base = json_of(&b);
    let edit = |f: &dyn Fn(&mut Value)| {
        let mut v = base.clone();
        f(&mut v);
        bytes_of(&v)
    };
    for (expected, input) in [
        (
            "a source has a malformed capture_id",
            edit(&|v| v["sources"][0]["capture_id"] = json!("cap-0")),
        ),
        (
            "a source digest is not a lowercase hex SHA-256 digest",
            edit(&|v| v["sources"][1]["evidence_sha256"] = json!("ABC")),
        ),
        (
            "a source digest is not a lowercase hex SHA-256 digest",
            edit(&|v| v["sources"][0]["input_sha256"] = json!("0".repeat(63))),
        ),
        (
            "a source digest is not a lowercase hex SHA-256 digest",
            edit(&|v| v["sources"][1]["events_sha256"] = json!("F".repeat(64))),
        ),
        (
            "a source is not verified",
            edit(&|v| v["sources"][1]["manifest"] = json!("unverified")),
        ),
        (
            "sources are not sorted by capture ID or repeat a capture ID",
            edit(&|v| {
                let first = v["sources"][0].clone();
                v["sources"][1]["capture_id"] = first["capture_id"].clone();
            }),
        ),
        (
            "sources are not sorted by capture ID or repeat a capture ID",
            edit(&|v| {
                let s = v["sources"].as_array_mut().unwrap();
                s.reverse();
            }),
        ),
    ] {
        let e = parse_baseline(&input).unwrap_err();
        assert_eq!(
            e,
            CompareError::SchemaViolation {
                what: DocumentKind::Baseline,
                detail: expected.to_string()
            }
        );
    }
    assert!(parse_baseline(&b.to_json_bytes()).is_ok());
}

#[test]
fn padded_and_oversized_baselines_are_refused_before_typed_parsing() {
    let head = r#"{"format":"runfoil-baseline","format_version":1,"profile":"runfoil-norm/1""#;
    // Padding under an unknown key, over the element budget: refused by the counting pass.
    let n = BaselineLimits::default().max_elements() + 1;
    let padded = format!("{head},\"pad\":[{}0]}}", "0,".repeat(n - 1));
    assert!(padded.len() < MAX_BASELINE_BYTES);
    let e = parse_baseline(padded.as_bytes()).unwrap_err();
    assert_eq!(
        e,
        CompareError::LimitExceeded {
            what: "baseline array elements",
            max: BaselineLimits::default().max_elements()
        }
    );
    // Within the budget, the unknown key is a schema violation.
    let small = format!("{head},\"pad\":[0,0,0]}}");
    assert_eq!(
        parse_baseline(small.as_bytes()).unwrap_err().class(),
        "schema_violation"
    );
    // Empty strings in a derived list are the cheapest elements to write and the most
    // expensive to build; they count against the same budget.
    let deps = format!("{head},\"dependencies\":[{}\"\"]}}", "\"\",".repeat(n - 1));
    assert_eq!(
        parse_baseline(deps.as_bytes()).unwrap_err().class(),
        "limit_exceeded"
    );
    // A huge unsupported profile name is refused by the same pass.
    let profile = format!(
        r#"{{"format":"runfoil-baseline","format_version":1,"profile":"{}"}}"#,
        "p".repeat(1 << 20)
    );
    let e = parse_baseline(profile.as_bytes()).unwrap_err();
    assert_eq!(e.class(), "unknown_profile");
    assert!(e.to_string().len() < 400);
    // Source and behavior counts are checked before anything is built.
    let (_, b) = good_baseline();
    let v = json_of(&b);
    let mut many = v.clone();
    let entry = many["behaviors"][0].clone();
    many["behaviors"] = json!(vec![entry; 3]);
    let tight = BaselineLimits {
        max_behaviors: 2,
        ..BaselineLimits::default()
    };
    assert_eq!(
        parse_baseline_with(&bytes_of(&many), &tight).unwrap_err(),
        CompareError::LimitExceeded {
            what: "baseline behaviors",
            max: 2
        }
    );
    // The budget accommodates every baseline this build writes.
    let budget = BaselineLimits {
        max_sources: 1,
        max_behaviors: b.behaviors.len(),
        max_bytes: MAX_BASELINE_BYTES,
    };
    assert!(parse_baseline_with(&b.to_json_bytes(), &budget).is_ok());
}

#[test]
fn schema_violations_do_not_echo_input_values() {
    let doc = format!(
        "{{\"format\":\"runfoil-baseline\",\"format_version\":1,\"profile\":\"runfoil-norm/1\",\
         \"options\":{{\"keep_temp_paths\":\"{DUMMY_SECRET}\\u001b[2J\"}}}}"
    );
    let e = parse_baseline(doc.as_bytes()).unwrap_err();
    assert_eq!(e.class(), "schema_violation");
    let text = e.to_string();
    assert!(!text.contains(DUMMY_SECRET), "{text}");
    assert!(!text.contains("2J"), "{text}");
    assert!(text.contains("wrong JSON type"), "{text}");
    assert!(text.contains("line 1, column"), "{text}");
    // Unknown keys and enumeration values are not echoed either.
    let (_, b) = good_baseline();
    let mut v = json_of(&b);
    v[DUMMY_SECRET] = json!(1);
    let text = parse_baseline(&bytes_of(&v)).unwrap_err().to_string();
    assert!(!text.contains(DUMMY_SECRET), "{text}");
    let mut v = json_of(&b);
    v["behaviors"][0]["op"] = json!(DUMMY_SECRET);
    let text = parse_baseline(&bytes_of(&v)).unwrap_err().to_string();
    assert!(!text.contains(DUMMY_SECRET), "{text}");
}

// ----- written files ------------------------------------------------------------------------

#[test]
fn written_baselines_are_hardened_and_keep_their_digest() {
    let text = "\
340  1.000001 execve(\"/usr/bin/h\", [\"h\"], 0x1 /* 1 var */) = 0
340  1.000002 openat(AT_FDCWD, \"/srv/\\342\\200\\256gpj.exe\\302\\233\\342\\200\\213\\357\\273\\277\\363\\240\\200\\201\", O_RDONLY) = -1 ENOENT (No such file or directory)
340  1.000003 exit_group(0) = ?
340  1.000004 +++ exited with 0 +++
";
    let l = load_text(text);
    let b = create(&[l.input()], "hostile", &default_opts(), None, &limits()).unwrap();
    let raw = "/srv/\u{202e}gpj.exe\u{9b}\u{200b}\u{feff}\u{E0001}";
    assert!(
        b.behaviors.iter().any(|e| e.target == raw),
        "{:#?}",
        b.behaviors
    );
    let digest = content_sha256(&b.behaviors);
    assert_eq!(b.content_sha256, digest);
    let bytes = b.to_json_bytes();
    let json = String::from_utf8(bytes.clone()).unwrap();
    assert!(
        json.chars()
            .all(|c| c == '\n' || !runfoil_core::text::is_dangerous(c)),
        "{json}"
    );
    assert!(json.contains("\\u202e") && json.contains("\\udb40\\udc01"));
    assert!(json.ends_with("}\n") && !json.ends_with("\n\n"));
    // Parsing decodes to the original values, and the content digest (over canonical
    // lines of those values, not over the JSON bytes) is unchanged and verifies.
    let parsed = parse_baseline(&bytes).unwrap();
    assert_eq!(parsed, b);
    assert_eq!(content_sha256(&parsed.behaviors), digest);
    assert!(inspect(&parsed).is_ok());
    // The written file is exactly these bytes.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("hostile.baseline.json");
    write_baseline(&path, &b, Overwrite::Refuse).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    // Inspection and comparison outputs are hardened the same way.
    let ins = String::from_utf8(inspect(&parsed).unwrap().to_json_bytes()).unwrap();
    assert!(
        ins.chars()
            .all(|c| c == '\n' || !runfoil_core::text::is_dangerous(c))
    );
    let c = compare(&b, &l.doc, &l.rt, &default_opts(), &limits()).unwrap();
    let cj = String::from_utf8(c.to_json_bytes()).unwrap();
    assert!(
        cj.chars()
            .all(|c| c == '\n' || !runfoil_core::text::is_dangerous(c))
    );
}

#[test]
fn killed_roles_are_derived_into_exits() {
    let text = "\
350  1.000001 execve(\"/usr/bin/k\", [\"k\"], 0x1 /* 1 var */) = 0
350  1.000002 exit_group(0) = ?
350  1.000003 +++ killed by SIGSEGV (core dumped) +++
";
    let l = load_text(text);
    let b = create(&[l.input()], "killed", &default_opts(), None, &limits()).unwrap();
    let exits = &b.exits;
    assert_eq!(exits.len(), 1);
    assert_eq!(exits[0].role, "/usr/bin/k");
    assert_eq!(exits[0].statuses, vec!["killed SIGSEGV core_dumped"]);
    assert!(inspect(&b).is_ok());
    let mut t = b.clone();
    t.exits[0].statuses = vec!["killed SIGKILL".into()];
    assert_eq!(inspect(&t).unwrap_err().class(), "inconsistent_content");
}

#[test]
fn normalized_comparison_checks_the_profile() {
    let (good, b) = good_baseline();
    let mut n = good.norm(&default_opts());
    n.profile = "runfoil-norm/9".into();
    let e = compare_normalized(&b, &n).unwrap_err();
    assert_eq!(
        e,
        CompareError::UnknownProfile {
            found: "runfoil-norm/9".into()
        }
    );
}

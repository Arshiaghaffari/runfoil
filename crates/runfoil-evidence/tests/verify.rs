//! Verification of fresh bundles and of tampered copies (mission section 3 item 6).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use common::*;
use runfoil_core::model::*;
use runfoil_evidence::*;

const MAX: u64 = DEFAULT_MAX_EVIDENCE_BYTES;

fn fresh(doc: &EvidenceDocument) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "evidence.json", doc);
    (dir, ev)
}

fn verify(ev: &Path) -> VerifyReport {
    verify_paths(ev, None, MAX)
}

#[test]
fn fresh_bundle_passes_with_separate_results() {
    let doc = two_process_doc();
    let (_d, ev) = fresh(&doc);
    let r = verify(&ev);
    assert!(r.is_pass(), "{:#?}", r.errors);
    assert_eq!(r.exit_code(), 0);
    assert_eq!(r.format, "runfoil-verify");
    assert_eq!(r.format_version, 1);
    assert_eq!(r.integrity.status, CheckStatus::Pass);
    assert_eq!(r.structure.status, CheckStatus::Pass);
    assert_eq!(r.completeness.status, CompletenessStatus::Complete);
    assert_eq!(r.provenance.status, ProvenanceStatus::NotEstablished);
    assert_eq!(r.provenance.basis, PROVENANCE_BASIS);
    assert_eq!(r.errors_total, 0);
    assert!(r.errors.is_empty());
    assert_eq!(
        r.capture_id.as_deref(),
        Some(doc.capture.capture_id.as_str())
    );
    assert_eq!(r.evidence.file.as_deref(), Some("evidence.json"));
    assert_eq!(
        r.manifest.file.as_deref(),
        Some("evidence.json.manifest.json")
    );
    assert!(r.manifest.present);
    assert_eq!(r.integrity.file_name_matches, Some(true));
    assert_eq!(r.structure.events, Some(9));
    assert_eq!(r.structure.processes, Some(2));
    let bytes = fs::read(&ev).unwrap();
    assert_eq!(
        r.evidence.sha256.as_deref(),
        Some(runfoil_core::digest::sha256_hex(&bytes).as_str())
    );
    assert_eq!(r.evidence.bytes, Some(bytes.len() as u64));
    assert_eq!(r.integrity.expected_sha256, r.evidence.sha256);
}

#[test]
fn partial_bundle_passes_integrity_and_reports_partial_coverage() {
    let doc = partial_doc();
    let (_d, ev) = fresh(&doc);
    let r = verify(&ev);
    assert!(r.is_pass(), "{:#?}", r.errors);
    assert_eq!(r.integrity.status, CheckStatus::Pass);
    assert_eq!(r.structure.status, CheckStatus::Pass);
    assert_eq!(r.completeness.status, CompletenessStatus::Partial);
    assert_eq!(r.completeness.capture, Some(CaptureCompleteness::Partial));
    assert_eq!(r.completeness.parse, Some(ParseCompleteness::Partial));
    assert_eq!(
        r.completeness.reasons,
        vec![
            "partial_events",
            "process_without_exit",
            "unfinished_at_eof"
        ]
    );
}

#[test]
fn unknown_capture_coverage_is_reported_as_unknown() {
    let mut doc = two_process_doc();
    doc.capture.completeness.capture = CaptureCompleteness::Unknown;
    let (_d, ev) = fresh(&doc);
    let r = verify(&ev);
    assert!(r.is_pass());
    assert_eq!(r.completeness.status, CompletenessStatus::Unknown);
}

#[test]
fn live_bundle_passes() {
    for complete in [true, false] {
        let doc = build(&Spec {
            live: true,
            complete,
            created_at: Some("2026-12-04T10:00:00.123Z".into()),
            ..Spec::default()
        });
        let (_d, ev) = fresh(&doc);
        let r = verify(&ev);
        assert!(r.is_pass(), "{:#?}", r.errors);
    }
}

#[test]
fn renamed_variant_behaves_identically() {
    // Different program names and PIDs: nothing in the verifier depends on them.
    let a = two_process_doc();
    let b = build(&Spec {
        app: "/opt/zz-other/bin/zz-tool".into(),
        child_exe: "/usr/bin/xz".into(),
        parent_pid: 7001,
        child_pid: 7002,
        ..Spec::default()
    });
    assert_ne!(a.capture.capture_id, b.capture.capture_id);
    for doc in [a, b] {
        let (_d, ev) = fresh(&doc);
        assert!(verify(&ev).is_pass());
        let mut bytes = fs::read(&ev).unwrap();
        let pos = find(&bytes, b"\"duration_us\": 200").unwrap() + 15;
        bytes[pos] = b'3';
        fs::write(&ev, &bytes).unwrap();
        assert_eq!(classes(&verify(&ev)), vec![ErrorClass::HashMismatch]);
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[test]
fn one_byte_change_in_a_number_is_hash_mismatch() {
    let (_d, ev) = fresh(&two_process_doc());
    let mut bytes = fs::read(&ev).unwrap();
    let pos = find(&bytes, b"\"duration_us\": 200").unwrap() + "\"duration_us\": ".len();
    assert_eq!(bytes[pos], b'2');
    bytes[pos] = b'9';
    // Still valid JSON and still schema-valid.
    assert!(parse_evidence(&bytes).is_ok());
    fs::write(&ev, &bytes).unwrap();
    let r = verify(&ev);
    assert_eq!(r.status, VerifyStatus::Fail);
    assert_eq!(r.exit_code(), 3);
    assert_eq!(r.integrity.status, CheckStatus::Fail);
    assert_eq!(r.structure.status, CheckStatus::Pass);
    assert_eq!(classes(&r), vec![ErrorClass::HashMismatch]);
    assert_eq!(
        r.errors[0].location.as_deref(),
        Some("manifest:/evidence/sha256")
    );
}

#[test]
fn one_byte_change_in_a_string_is_hash_mismatch() {
    let (_d, ev) = fresh(&two_process_doc());
    let mut bytes = fs::read(&ev).unwrap();
    // A syscall name no relationship depends on (an exec record's name is checked against
    // exec_events, so renaming one is also a structural finding).
    let pos = find(&bytes, b"\"name\": \"openat\"").unwrap() + "\"name\": \"o".len();
    assert_eq!(bytes[pos], b'p');
    bytes[pos] = b'q';
    assert!(parse_evidence(&bytes).is_ok());
    fs::write(&ev, &bytes).unwrap();
    let r = verify(&ev);
    assert!(!r.is_pass());
    assert_eq!(classes(&r), vec![ErrorClass::HashMismatch]);
}

#[test]
fn removed_referenced_event_is_a_dangling_reference() {
    // Remove the clone event (referenced only by the child's parent.event), then recompute
    // the digest, length and counts so integrity passes.
    let mut doc = two_process_doc();
    let clone_id = doc.processes[1].parent.event.clone().unwrap();
    remove_event(&mut doc, &clone_id);
    let (_d, ev) = fresh(&two_process_doc());
    recommit(&ev, &doc);
    let r = verify(&ev);
    assert_eq!(r.integrity.status, CheckStatus::Pass, "{:#?}", r.errors);
    assert_eq!(r.structure.status, CheckStatus::Fail);
    assert_eq!(r.status, VerifyStatus::Fail);
    assert_eq!(r.exit_code(), 3);
    assert_eq!(classes(&r), vec![ErrorClass::DanglingReference]);
    assert_eq!(r.errors.len(), 1);
    assert_eq!(
        r.errors[0].location.as_deref(),
        Some("/processes/1/parent/event")
    );
    assert!(r.errors[0].message.contains(&clone_id));
    // The validator alone rejects the same reference.
    let errs = validate_structure(&doc);
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].class, ErrorClass::DanglingReference);
}

#[test]
fn removed_exit_event_dangles_from_every_referrer() {
    let mut doc = two_process_doc();
    let exit_id = doc.processes[1].exit.clone().unwrap().event;
    remove_event(&mut doc, &exit_id);
    let (_d, ev) = fresh(&two_process_doc());
    recommit(&ev, &doc);
    let r = verify(&ev);
    assert_eq!(r.integrity.status, CheckStatus::Pass);
    assert_eq!(classes(&r), vec![ErrorClass::DanglingReference]);
    let locs: Vec<_> = r.errors.iter().filter_map(|e| e.location.clone()).collect();
    assert_eq!(
        locs,
        vec!["/processes/1/last_event", "/processes/1/exit/event"]
    );
}

#[test]
fn malformed_manifest() {
    let (_d, ev) = fresh(&two_process_doc());
    put_manifest(&ev, b"{\"format\": \"runfoil-manifest\", ");
    let r = verify(&ev);
    assert!(!r.is_pass());
    assert_eq!(r.integrity.status, CheckStatus::Fail);
    assert_eq!(r.structure.status, CheckStatus::Pass);
    assert_eq!(classes(&r), vec![ErrorClass::MalformedManifest]);
    assert_eq!(r.exit_code(), 3);
}

#[test]
fn schema_invalid_manifests_are_malformed() {
    let (_d, ev) = fresh(&two_process_doc());
    let good = manifest_json(&ev);
    let mutations: Vec<(&str, JsonEdit)> = vec![
        ("unknown field", Box::new(|m| m["extra"] = 1.into())),
        (
            "missing field",
            Box::new(|m| {
                m.as_object_mut().unwrap().remove("event_count");
            }),
        ),
        (
            "bad digest",
            Box::new(|m| m["evidence"]["sha256"] = "ABC".into()),
        ),
        (
            "bad capture",
            Box::new(|m| m["capture_id"] = "cap-1".into()),
        ),
        (
            "path name",
            Box::new(|m| m["evidence"]["file"] = "../evidence.json".into()),
        ),
        (
            "preimage",
            Box::new(|m| m["digest_preimage"] = "canonical-json".into()),
        ),
        ("wrong type", Box::new(|m| m["event_count"] = "9".into())),
        ("negative", Box::new(|m| m["event_count"] = (-1).into())),
    ];
    for (what, f) in mutations {
        let mut m = good.clone();
        f(&mut m);
        put_manifest_json(&ev, &m);
        let r = verify(&ev);
        assert_eq!(
            classes(&r),
            vec![ErrorClass::MalformedManifest],
            "{what}: {:#?}",
            r.errors
        );
    }
}

#[test]
fn unsupported_manifest_version() {
    let (_d, ev) = fresh(&two_process_doc());
    let mut m = manifest_json(&ev);
    m["format_version"] = 99.into();
    put_manifest_json(&ev, &m);
    let r = verify(&ev);
    assert!(!r.is_pass());
    assert_eq!(classes(&r), vec![ErrorClass::UnsupportedManifestVersion]);
    assert_eq!(r.manifest.format_version, Some(99));
    assert_eq!(r.integrity.status, CheckStatus::Fail);
    // Unknown manifest format name is also unsupported, not malformed.
    m["format"] = "runfoil-manifest-next".into();
    m["format_version"] = 1.into();
    put_manifest_json(&ev, &m);
    assert_eq!(
        classes(&verify(&ev)),
        vec![ErrorClass::UnsupportedManifestVersion]
    );
}

#[test]
fn unsupported_evidence_version_is_not_a_schema_violation() {
    let mut doc = two_process_doc();
    doc.format_version = 2;
    let (_d, ev) = fresh(&two_process_doc());
    recommit(&ev, &doc);
    let r = verify(&ev);
    assert_eq!(r.integrity.status, CheckStatus::Pass, "{:#?}", r.errors);
    assert_eq!(r.structure.status, CheckStatus::Fail);
    assert_eq!(classes(&r), vec![ErrorClass::UnsupportedEvidenceVersion]);
    assert_eq!(r.evidence.format_version, Some(2));
    assert_eq!(r.completeness.status, CompletenessStatus::NotChecked);
    // Same answer with an extra field that the v1 schema would reject: the gate runs first.
    let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&ev).unwrap()).unwrap();
    v["future_field"] = serde_json::json!({"x": 1});
    let bytes = serde_json::to_vec(&v).unwrap();
    assert_eq!(
        parse_evidence(&bytes).unwrap_err().class,
        ErrorClass::UnsupportedEvidenceVersion
    );
    // Legacy version 0 is equally unsupported.
    v["format_version"] = 0.into();
    assert_eq!(
        parse_evidence(&serde_json::to_vec(&v).unwrap())
            .unwrap_err()
            .class,
        ErrorClass::UnsupportedEvidenceVersion
    );
}

#[test]
fn missing_manifest() {
    let (_d, ev) = fresh(&two_process_doc());
    fs::remove_file(manifest_path_for(&ev)).unwrap();
    let r = verify(&ev);
    assert!(!r.is_pass());
    assert_eq!(classes(&r), vec![ErrorClass::MissingManifest]);
    assert_eq!(r.integrity.status, CheckStatus::NotChecked);
    assert_eq!(r.structure.status, CheckStatus::Pass);
    assert!(!r.manifest.present);
    assert_eq!(r.exit_code(), 3);
}

#[cfg(unix)]
#[test]
fn dangling_manifest_symlink_is_missing_manifest() {
    let (d, ev) = fresh(&two_process_doc());
    let m = manifest_path_for(&ev);
    fs::remove_file(&m).unwrap();
    std::os::unix::fs::symlink(d.path().join("nowhere"), &m).unwrap();
    assert_eq!(classes(&verify(&ev)), vec![ErrorClass::MissingManifest]);
}

#[test]
fn missing_and_unreadable_evidence() {
    let (d, ev) = fresh(&two_process_doc());
    // Missing evidence.
    let r = verify_paths(
        &d.path().join("absent.json"),
        Some(&manifest_path_for(&ev)),
        MAX,
    );
    assert!(r.has_class(ErrorClass::UnreadableInput));
    assert_eq!(r.integrity.status, CheckStatus::NotChecked);
    assert_eq!(r.structure.status, CheckStatus::NotChecked);
    assert_eq!(r.exit_code(), 2);
    assert!(r.evidence.sha256.is_none());
    // A directory is not a regular file.
    let sub = d.path().join("dir.json");
    fs::create_dir(&sub).unwrap();
    let r = verify_paths(&sub, Some(&manifest_path_for(&ev)), MAX);
    assert!(r.has_class(ErrorClass::UnreadableInput));
    // Larger than the caller's limit (boundary: exactly the size passes, one byte less fails).
    let len = fs::metadata(&ev).unwrap().len();
    assert!(verify_paths(&ev, None, len).is_pass());
    let r = verify_paths(&ev, None, len - 1);
    assert_eq!(classes(&r), vec![ErrorClass::UnreadableInput]);
    assert!(r.errors[0].message.contains("limit"));
}

#[cfg(unix)]
#[test]
fn permission_denied_evidence() {
    use std::os::unix::fs::PermissionsExt;
    let (_d, ev) = fresh(&two_process_doc());
    fs::set_permissions(&ev, fs::Permissions::from_mode(0o000)).unwrap();
    let r = verify(&ev);
    if fs::read(&ev).is_err() {
        assert_eq!(classes(&r), vec![ErrorClass::UnreadableInput]);
        assert_eq!(r.exit_code(), 2);
    } else {
        // Privileged user: permissions do not stop reads, and the file is verified normally.
        assert!(r.is_pass());
    }
    fs::set_permissions(&ev, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn unreadable_manifest_is_reported_and_never_treated_as_absent() {
    let (d, ev) = fresh(&two_process_doc());
    let mdir = d.path().join("m.json");
    fs::create_dir(&mdir).unwrap();
    let r = verify_paths(&ev, Some(&mdir), MAX);
    assert!(r.has_class(ErrorClass::UnreadableInput));
    assert!(r.manifest.present);
    assert_eq!(r.integrity.status, CheckStatus::Fail);
}

#[test]
fn manifest_size_limit_boundary() {
    let (_d, ev) = fresh(&two_process_doc());
    let mut m = fs::read(manifest_path_for(&ev)).unwrap();
    let limit = MAX_MANIFEST_BYTES as usize;
    // Pad with trailing whitespace (still valid JSON) to exactly the limit.
    m.resize(limit, b' ');
    put_manifest(&ev, &m);
    assert!(verify(&ev).is_pass());
    m.push(b' ');
    put_manifest(&ev, &m);
    let r = verify(&ev);
    assert_eq!(classes(&r), vec![ErrorClass::MalformedManifest]);
    assert!(r.errors[0].message.contains("limit"));
}

#[test]
fn truncated_evidence_is_length_and_hash_mismatch() {
    let (_d, ev) = fresh(&two_process_doc());
    let bytes = fs::read(&ev).unwrap();
    fs::write(&ev, &bytes[..bytes.len() / 2]).unwrap();
    let r = verify(&ev);
    let c = classes(&r);
    assert!(c.contains(&ErrorClass::LengthMismatch), "{c:?}");
    assert!(c.contains(&ErrorClass::HashMismatch), "{c:?}");
    assert!(c.contains(&ErrorClass::MalformedEvidence), "{c:?}");
    assert_eq!(r.integrity.status, CheckStatus::Fail);
    assert_eq!(r.structure.status, CheckStatus::Fail);
    // Dropping only the trailing newline keeps the JSON valid but breaks integrity.
    fs::write(&ev, &bytes[..bytes.len() - 1]).unwrap();
    let r = verify(&ev);
    assert_eq!(
        classes(&r),
        vec![ErrorClass::HashMismatch, ErrorClass::LengthMismatch]
    );
    assert_eq!(r.structure.status, CheckStatus::Pass);
}

#[test]
fn duplicate_event_ids() {
    let mut doc = two_process_doc();
    // Make e3 a second e2 (same ID and seq).
    doc.events[2].id = doc.events[1].id.clone();
    doc.events[2].seq = doc.events[1].seq;
    let (_d, ev) = fresh(&two_process_doc());
    recommit(&ev, &doc);
    let r = verify(&ev);
    assert_eq!(r.integrity.status, CheckStatus::Pass);
    assert!(r.has_class(ErrorClass::DuplicateEventId), "{:#?}", r.errors);
    assert_eq!(
        r.errors
            .iter()
            .find(|e| e.class == ErrorClass::DuplicateEventId)
            .unwrap()
            .location
            .as_deref(),
        Some("/events/2/id")
    );
    assert!(!r.is_pass());
}

#[test]
fn duplicate_process_ids() {
    let mut doc = two_process_doc();
    doc.processes[1].id = "p1".into();
    let (_d, ev) = fresh(&two_process_doc());
    recommit(&ev, &doc);
    let r = verify(&ev);
    assert!(
        r.has_class(ErrorClass::DuplicateProcessId),
        "{:#?}",
        r.errors
    );
    assert_eq!(r.structure.status, CheckStatus::Fail);
}

/// RI-3: process records are numbered p1, p2, ... in document order (`processes[i].id` is
/// `p{i+1}`), as the importer writes them; lookups by ID rely on it. Any other order, or a
/// gap in the numbering, is a schema violation even when every reference still resolves.
#[test]
fn process_records_must_be_numbered_in_document_order() {
    let ok = two_process_doc();
    assert!(validate_structure(&ok).is_empty());
    for (i, p) in ok.processes.iter().enumerate() {
        assert_eq!(p.id, format!("p{}", i + 1));
        assert_eq!(ok.process(&p.id), Some(p));
    }

    // Reversed order: every reference still resolves, but both records are misplaced.
    let mut reversed = ok.clone();
    reversed.processes.reverse();
    let errs = validate_structure(&reversed);
    let found: Vec<_> = errs
        .iter()
        .map(|e| (e.class, e.location.as_deref().unwrap_or("")))
        .collect();
    assert_eq!(
        found,
        vec![
            (ErrorClass::SchemaViolation, "/processes/0/id"),
            (ErrorClass::SchemaViolation, "/processes/1/id"),
        ],
        "{errs:#?}"
    );
    assert!(
        errs[0].message.contains("must be p1"),
        "{}",
        errs[0].message
    );
    // The document-level lookup still finds records out of order (fallback scan).
    assert_eq!(reversed.process("p1"), ok.process("p1"));

    // A gap: p1, p3 (all references renamed consistently).
    let mut gap = ok.clone();
    gap.processes[1].id = "p3".into();
    for ev in &mut gap.events {
        if ev.process == "p2" {
            ev.process = "p3".into();
        }
    }
    let errs = validate_structure(&gap);
    assert_eq!(errs.len(), 1, "{errs:#?}");
    assert_eq!(errs[0].class, ErrorClass::SchemaViolation);
    assert_eq!(errs[0].location.as_deref(), Some("/processes/1/id"));
    assert!(
        errs[0].message.contains("must be p2"),
        "{}",
        errs[0].message
    );

    // Through the verifier with a consistent manifest: integrity passes, structure fails.
    for (what, doc) in [("reversed", &reversed), ("gap", &gap)] {
        let (_d, ev) = fresh(&ok);
        recommit(&ev, doc);
        let r = verify(&ev);
        assert_eq!(r.integrity.status, CheckStatus::Pass, "{what}");
        assert_eq!(r.structure.status, CheckStatus::Fail, "{what}");
        assert!(!r.is_pass(), "{what}");
        assert!(
            r.errors
                .iter()
                .all(|e| e.class == ErrorClass::SchemaViolation),
            "{what}: {:#?}",
            r.errors
        );
        assert_eq!(r.exit_code(), 3, "{what}");
    }
}

#[test]
fn foreign_and_same_capture_qualified_references() {
    let base = two_process_doc();
    let own = base.capture.capture_id.clone();
    let clone_id = base.processes[1].parent.event.clone().unwrap();

    // Same capture, qualified: resolves like a local reference.
    let mut doc = base.clone();
    doc.processes[1].parent.event = Some(format!("{own}:{clone_id}"));
    doc.events[4].process = format!("{own}:p2");
    assert!(validate_structure(&doc).is_empty());
    let (_d, ev) = fresh(&doc);
    assert!(verify(&ev).is_pass());

    // Another capture: foreign.
    let mut doc = base.clone();
    doc.processes[1].parent.event = Some(format!("cap-00000000000000ff:{clone_id}"));
    let (_d, ev) = fresh(&doc);
    let r = verify(&ev);
    assert_eq!(r.integrity.status, CheckStatus::Pass);
    assert_eq!(classes(&r), vec![ErrorClass::ForeignReference]);
    assert_eq!(
        r.errors[0].location.as_deref(),
        Some("/processes/1/parent/event")
    );

    // Foreign process reference on an event.
    let mut doc = base;
    doc.events[0].process = "cap-00000000000000ff:p1".into();
    let errs = validate_structure(&doc);
    assert!(errs.iter().all(|e| e.class == ErrorClass::ForeignReference));
    assert_eq!(errs.len(), 1);
}

#[test]
fn accounting_inconsistency() {
    let cases: Vec<(&str, DocEdit)> = vec![
        ("events_total", Box::new(|d| d.accounting.events_total += 1)),
        (
            "quality sum",
            Box::new(|d| d.accounting.events_partial += 1),
        ),
        ("line identity", Box::new(|d| d.accounting.input_lines += 1)),
        (
            "warnings retained",
            Box::new(|d| d.accounting.warnings_retained += 1),
        ),
        (
            "warnings total",
            Box::new(|d| {
                d.warnings.push(Warning {
                    code: "malformed_line".into(),
                    line: Some(1),
                    message: "fixed".into(),
                });
                d.accounting.warnings_retained = 1;
                d.accounting.warnings_total = 0;
            }),
        ),
        (
            "live without live_capture",
            Box::new(|d| {
                let live = build(&Spec {
                    live: true,
                    ..Spec::default()
                });
                d.capture.live = live.capture.live;
            }),
        ),
        (
            "live_capture without live",
            Box::new(|d| d.capture.source.kind = SourceKind::LiveCapture),
        ),
        (
            "span outside input",
            Box::new(|d| d.events[0].source[0].byte_end = d.accounting.bytes_read + 1),
        ),
        (
            "events above limit",
            Box::new(|d| {
                d.limits.max_events = 8;
                rederive_capture_id(d);
            }),
        ),
    ];
    for (what, f) in cases {
        let mut doc = two_process_doc();
        f(&mut doc);
        let (_d, ev) = fresh(&two_process_doc());
        recommit(&ev, &doc);
        let r = verify(&ev);
        assert_eq!(r.integrity.status, CheckStatus::Pass, "{what}");
        assert_eq!(
            classes(&r),
            vec![ErrorClass::InconsistentMetadata],
            "{what}: {:#?}",
            r.errors
        );
    }
}

#[test]
fn limit_boundaries_in_document() {
    // Exactly at the persisted limits is valid; one below is not.
    let mut doc = two_process_doc();
    doc.limits.max_events = doc.events.len() as u64;
    doc.limits.max_processes = doc.processes.len() as u64;
    doc.limits.max_warnings = 0;
    // The limits are part of the capture identity (runfoil-capture-id/1).
    rederive_capture_id(&mut doc);
    assert!(validate_structure(&doc).is_empty());
    doc.limits.max_processes -= 1;
    rederive_capture_id(&mut doc);
    let errs = validate_structure(&doc);
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].location.as_deref(), Some("/limits/max_processes"));
}

#[test]
fn manifest_count_and_completeness_mismatch() {
    let (_d, ev) = fresh(&two_process_doc());
    let good = manifest_json(&ev);
    for field in ["event_count", "process_count"] {
        let mut m = good.clone();
        m[field] = (m[field].as_u64().unwrap() + 1).into();
        put_manifest_json(&ev, &m);
        let r = verify(&ev);
        assert_eq!(r.integrity.status, CheckStatus::Pass, "{field}");
        assert_eq!(r.structure.status, CheckStatus::Fail, "{field}");
        assert_eq!(
            classes(&r),
            vec![ErrorClass::InconsistentMetadata],
            "{field}"
        );
        assert_eq!(
            r.errors[0].location.as_deref(),
            Some(format!("manifest:/{field}").as_str())
        );
    }
    let mut m = good.clone();
    m["completeness"]["capture"] = "partial".into();
    put_manifest_json(&ev, &m);
    assert_eq!(
        classes(&verify(&ev)),
        vec![ErrorClass::InconsistentMetadata]
    );
    let mut m = good.clone();
    m["capture_id"] = "cap-00000000000000ff".into();
    put_manifest_json(&ev, &m);
    assert_eq!(
        classes(&verify(&ev)),
        vec![ErrorClass::InconsistentMetadata]
    );
    // A manifest that describes another evidence format version (one it may legitimately
    // name) does not describe this document.
    let mut m = good;
    m["evidence"]["format_version"] = 2.into();
    put_manifest_json(&ev, &m);
    let r = verify(&ev);
    assert_eq!(r.integrity.status, CheckStatus::Pass);
    assert_eq!(classes(&r), vec![ErrorClass::InconsistentMetadata]);
    assert_eq!(
        r.errors[0].location.as_deref(),
        Some("manifest:/evidence/format_version")
    );
}

#[cfg(unix)]
#[test]
fn manifest_naming_another_file_is_inconsistent_and_never_opened() {
    let (d, ev) = fresh(&two_process_doc());
    // The manifest-named path is a FIFO: opening it for reading would block forever.
    let decoy = d.path().join("other-evidence.json");
    let status = std::process::Command::new("mkfifo")
        .arg(&decoy)
        .status()
        .expect("mkfifo must be available to run this test");
    assert!(status.success());
    let mut m = manifest_json(&ev);
    m["evidence"]["file"] = "other-evidence.json".into();
    put_manifest_json(&ev, &m);

    let (tx, rx) = mpsc::channel();
    let ev2 = ev.clone();
    std::thread::spawn(move || {
        let _ = tx.send(verify_paths(&ev2, None, MAX));
    });
    let r = rx
        .recv_timeout(Duration::from_secs(20))
        .expect("verify blocked: it opened the manifest-named path");
    assert!(!r.is_pass());
    assert_eq!(r.exit_code(), 3);
    assert_eq!(r.integrity.status, CheckStatus::Fail);
    assert_eq!(r.integrity.file_name_matches, Some(false));
    assert_eq!(classes(&r), vec![ErrorClass::InconsistentMetadata]);
    assert_eq!(
        r.errors[0].location.as_deref(),
        Some("manifest:/evidence/file")
    );
    // The recorded name is data and is not echoed.
    let json = String::from_utf8(r.to_json_bytes()).unwrap();
    assert!(!json.contains("other-evidence"));
}

#[test]
fn renamed_bundle_fails_name_check_but_verify_bytes_can_be_told_the_original_name() {
    let (d, ev) = fresh(&two_process_doc());
    let moved = d.path().join("renamed.json");
    fs::rename(&ev, &moved).unwrap();
    // Default manifest lookup follows the actual name, so the old manifest is not found.
    assert_eq!(
        classes(&verify_paths(&moved, None, MAX)),
        vec![ErrorClass::MissingManifest]
    );
    // With the manifest named explicitly, the name mismatch is reported.
    let r = verify_paths(&moved, Some(&manifest_path_for(&ev)), MAX);
    assert_eq!(classes(&r), vec![ErrorClass::InconsistentMetadata]);
    // verify_bytes compares against the name it is given (reduced to its base name).
    let bytes = fs::read(&moved).unwrap();
    let mbytes = fs::read(manifest_path_for(&ev)).unwrap();
    assert!(verify_bytes(&bytes, "some/dir/evidence.json", Some(&mbytes), None).is_pass());
    assert!(!verify_bytes(&bytes, "renamed.json", Some(&mbytes), None).is_pass());
}

#[test]
fn structural_rules_each_fail_specifically() {
    type Case = (&'static str, ErrorClass, Box<dyn Fn(&mut EvidenceDocument)>);
    let cases: Vec<Case> = vec![
        (
            "id not e<seq>",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.events[3].id = "e40".into()),
        ),
        (
            "seq decreasing",
            ErrorClass::SchemaViolation,
            Box::new(|d| {
                d.events.swap(1, 2);
            }),
        ),
        (
            "no spans",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.events[1].source.clear()),
        ),
        (
            "span lines not increasing",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.events[3].source.reverse()),
        ),
        (
            "line zero",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.events[0].source[0].line = 0),
        ),
        (
            "byte range reversed",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.events[0].source[0].byte_start = d.events[0].source[0].byte_end + 1),
        ),
        (
            "event process dangling",
            ErrorClass::DanglingReference,
            Box::new(|d| d.events[0].process = "p9".into()),
        ),
        (
            "failed without errno",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.events[1].ret.as_mut().unwrap().errno = None),
        ),
        (
            "bad process id",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.processes[0].id = "proc1".into()),
        ),
        (
            "processes out of order",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.processes.swap(0, 1)),
        ),
        (
            "exec event of another process",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| {
                let other = d.processes[1].exec_events[0].clone();
                d.processes[0].exec_events.push(other);
            }),
        ),
        (
            "exit event of another process",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| {
                let x = d.processes[1].exit.clone().unwrap();
                d.processes[0].exit.as_mut().unwrap().event = x.event;
            }),
        ),
        (
            "exit event not an exit record",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| {
                let id = d.processes[0].first_event.clone();
                d.processes[0].exit.as_mut().unwrap().event = id;
            }),
        ),
        (
            "parent is self",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| {
                d.processes[1].parent.process = Some("p2".into());
                d.processes[1].parent.event = None;
            }),
        ),
        (
            "parent dangling",
            ErrorClass::DanglingReference,
            Box::new(|d| d.processes[1].parent.process = Some("p7".into())),
        ),
        (
            "parent event not in parent",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| {
                let id = d.processes[1].first_event.clone();
                d.processes[1].parent.event = Some(id);
            }),
        ),
        (
            "parent event without parent",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| d.processes[1].parent.process = None),
        ),
        (
            "parent cycle",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| d.processes[0].parent.process = Some("p2".into())),
        ),
        (
            "pid reuse without new generation",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| d.processes[1].pid = d.processes[0].pid),
        ),
        (
            "first after last",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| {
                let p = &mut d.processes[0];
                std::mem::swap(&mut p.first_event, &mut p.last_event);
            }),
        ),
        (
            "first event of another process",
            ErrorClass::InconsistentMetadata,
            Box::new(|d| d.processes[1].first_event = "e3".into()),
        ),
        (
            "invalid reference syntax",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.processes[0].last_event = "last".into()),
        ),
        (
            "capture id syntax",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.capture.capture_id = "cap-XYZ".into()),
        ),
        (
            "source digest syntax",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.capture.source.sha256 = "00".into()),
        ),
        (
            "source name with directory",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.capture.source.name = Some("/home/x/run.strace".into())),
        ),
        (
            "created_at syntax",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.capture.created_at = Some("yesterday".into())),
        ),
        (
            "reasons unsorted",
            ErrorClass::SchemaViolation,
            Box::new(|d| {
                d.capture.completeness.reasons = vec!["b_reason".into(), "a_reason".into()]
            }),
        ),
        (
            "reason not a code",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.capture.completeness.reasons = vec!["Not A Code".into()]),
        ),
        (
            "note not a code",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.events[0].notes = vec!["x y".into()]),
        ),
        (
            "unknown exit kind",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.processes[0].exit.as_mut().unwrap().kind = ExitKind::Unknown),
        ),
        (
            "live child exit dangling",
            ErrorClass::DanglingReference,
            Box::new(|d| {
                let live = build(&Spec {
                    live: true,
                    ..Spec::default()
                });
                d.capture.source = live.capture.source.clone();
                d.capture.live = live.capture.live;
                d.capture
                    .live
                    .as_mut()
                    .unwrap()
                    .child_exit
                    .as_mut()
                    .unwrap()
                    .event = Some("e99".into());
            }),
        ),
        (
            "wrong format name",
            ErrorClass::UnsupportedEvidenceVersion,
            Box::new(|d| d.format = "other".into()),
        ),
        (
            "warning code not a code",
            ErrorClass::SchemaViolation,
            Box::new(|d| {
                d.warnings.push(Warning {
                    code: "Not A Code".into(),
                    line: Some(1),
                    message: "fixed".into(),
                });
                d.accounting.warnings_total += 1;
                d.accounting.warnings_retained += 1;
            }),
        ),
        (
            "warning line zero",
            ErrorClass::SchemaViolation,
            Box::new(|d| {
                d.warnings.push(Warning {
                    code: "malformed_line".into(),
                    line: Some(0),
                    message: "fixed".into(),
                });
                d.accounting.warnings_total += 1;
                d.accounting.warnings_retained += 1;
            }),
        ),
        (
            "producer name empty",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.capture.producer.name.clear()),
        ),
        (
            "producer version empty",
            ErrorClass::SchemaViolation,
            Box::new(|d| d.capture.producer.version.clear()),
        ),
        (
            "redaction profile empty",
            ErrorClass::SchemaViolation,
            Box::new(|d| {
                d.capture.redaction.profile.clear();
                rederive_capture_id(d);
            }),
        ),
    ];
    for (what, class, f) in cases {
        let mut doc = two_process_doc();
        f(&mut doc);
        let errs = validate_structure(&doc);
        assert!(!errs.is_empty(), "{what}: expected an error");
        assert!(
            errs.iter().any(|e| e.class == class),
            "{what}: expected {class}, got {errs:#?}"
        );
        // And through the full verifier with a recomputed manifest.
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("e.json");
        write_bundle(&ev, &doc, Overwrite::Refuse).unwrap();
        let r = verify(&ev);
        assert_eq!(r.structure.status, CheckStatus::Fail, "{what}");
        assert!(r.has_class(class), "{what}");
        if matches!(
            what,
            "capture id syntax" | "wrong format name" | "reasons unsorted" | "reason not a code"
        ) {
            // The manifest copies the invalid capture ID / format name / reasons, so it is
            // itself malformed and integrity cannot pass either.
            assert!(r.has_class(ErrorClass::MalformedManifest), "{what}");
            assert_eq!(r.integrity.status, CheckStatus::Fail, "{what}");
        } else {
            assert_eq!(r.integrity.status, CheckStatus::Pass, "{what}");
        }
    }
}

#[test]
fn error_list_is_capped_but_counted() {
    // Exactly MAX_REPORTED_ERRORS dangling event.process references, then one more.
    for extra in [0usize, 1] {
        let mut doc = two_process_doc();
        let n = MAX_REPORTED_ERRORS + extra;
        let template = doc.events[1].clone();
        let mut seq = doc.events.last().unwrap().seq;
        let line = doc.events.last().unwrap().source[0].line;
        for _ in 0..n {
            seq += 1;
            let mut e = template.clone();
            e.id = format!("e{seq}");
            e.seq = seq;
            e.process = "p99".into();
            e.source = vec![SourceSpan {
                line,
                byte_start: 0,
                byte_end: 1,
            }];
            doc.events.push(e);
        }
        doc.accounting.events_total += n as u64;
        doc.accounting.events_complete += n as u64;
        assert_eq!(validate_structure(&doc).len(), MAX_REPORTED_ERRORS);
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("e.json");
        write_bundle(&ev, &doc, Overwrite::Refuse).unwrap();
        let r = verify(&ev);
        assert_eq!(r.errors.len(), MAX_REPORTED_ERRORS);
        assert_eq!(r.errors_total, n as u64);
        assert_eq!(classes(&r), vec![ErrorClass::DanglingReference]);
    }
}

#[test]
fn report_is_deterministic_and_round_trips() {
    let (_d, ev) = fresh(&two_process_doc());
    let a = verify(&ev).to_json_bytes();
    let b = verify(&ev).to_json_bytes();
    assert_eq!(a, b);
    assert_eq!(a.last(), Some(&b'\n'));
    let back: VerifyReport = serde_json::from_slice(&a).unwrap();
    assert_eq!(back, verify(&ev));
}

#[test]
fn capture_id_is_bound_to_the_input_digest_limits_and_redaction_policy() {
    // RI-7: a document whose capture ID is not the runfoil-capture-id/1 derivation of its
    // own source digest, limits and redaction policy fails structure, even with a manifest
    // recomputed over it; an honest re-derivation passes again.
    type Case = (&'static str, DocEdit<'static>);
    let cases: Vec<Case> = vec![
        (
            "another valid capture ID",
            Box::new(|d| d.capture.capture_id = "cap-00000000000000ff".into()),
        ),
        ("max_events changed", Box::new(|d| d.limits.max_events += 1)),
        (
            "max_string_bytes changed",
            Box::new(|d| d.limits.max_string_bytes -= 1),
        ),
        (
            "max_evidence_bytes changed",
            Box::new(|d| d.limits.max_evidence_bytes -= 1),
        ),
        (
            "home_paths policy changed",
            Box::new(|d| d.capture.redaction.home_paths = !d.capture.redaction.home_paths),
        ),
        (
            "redaction profile changed",
            Box::new(|d| d.capture.redaction.profile = "runfoil-redact/9".into()),
        ),
        (
            "source digest changed",
            Box::new(|d| d.capture.source.sha256 = "ab".repeat(32)),
        ),
    ];
    for (what, f) in cases {
        let mut doc = two_process_doc();
        f(&mut doc);
        let errs = validate_structure(&doc);
        assert_eq!(errs.len(), 1, "{what}: {errs:#?}");
        assert_eq!(errs[0].class, ErrorClass::InconsistentMetadata, "{what}");
        assert_eq!(
            errs[0].location.as_deref(),
            Some("/capture/capture_id"),
            "{what}"
        );
        assert!(errs[0].message.contains("runfoil-capture-id/1"), "{what}");
        let (_d, ev) = fresh(&doc);
        let r = verify(&ev);
        assert_eq!(r.integrity.status, CheckStatus::Pass, "{what}");
        assert_eq!(r.structure.status, CheckStatus::Fail, "{what}");
        assert_eq!(
            classes(&r),
            vec![ErrorClass::InconsistentMetadata],
            "{what}"
        );
        assert_eq!(r.exit_code(), 3, "{what}");

        rederive_capture_id(&mut doc);
        assert!(validate_structure(&doc).is_empty(), "{what}");
        let (_d, ev) = fresh(&doc);
        assert!(verify(&ev).is_pass(), "{what}");
    }
    // The redaction count is not part of the identity.
    let mut doc = two_process_doc();
    doc.capture.redaction.redacted_values += 1;
    assert!(validate_structure(&doc).is_empty());
}

fn flags(n: usize) -> Arg {
    Arg::Flags {
        v: (0..n).map(|i| format!("F{i}")).collect(),
    }
}

fn str_arg(n: usize) -> Arg {
    Arg::Str {
        v: "s".repeat(n),
        truncated: false,
    }
}

fn nested_arrays(levels: usize) -> Arg {
    let mut a = Arg::Int { v: 1 };
    for _ in 0..levels {
        a = Arg::Array {
            v: vec![a],
            truncated: false,
        };
    }
    a
}

#[test]
fn argument_values_must_respect_the_persisted_limits() {
    // RI-5: a parser bounds every argument by the limits it records, so a document whose
    // arguments exceed its own limits.max_elements, max_string_bytes or
    // min(max_nesting, 30) does not describe a run of those limits.
    let base = {
        let mut d = two_process_doc();
        d.limits.max_elements = 64;
        d.limits.max_string_bytes = 4096;
        d.limits.max_nesting = 16;
        rederive_capture_id(&mut d);
        d
    };
    type Case = (&'static str, Vec<Arg>, Vec<Arg>, &'static str, &'static str);
    let cases: Vec<Case> = vec![
        (
            "flag set",
            vec![flags(64)],
            vec![flags(65)],
            "/events/0/args/0",
            "more elements than limits.max_elements",
        ),
        (
            "argument list",
            vec![Arg::Int { v: 0 }; 64],
            vec![Arg::Int { v: 0 }; 65],
            "/events/0/args",
            "more elements than limits.max_elements",
        ),
        (
            "array",
            vec![Arg::Array {
                v: vec![Arg::Int { v: 0 }; 64],
                truncated: false,
            }],
            vec![
                Arg::Int { v: 0 },
                Arg::Array {
                    v: vec![Arg::Int { v: 0 }; 65],
                    truncated: false,
                },
            ],
            "/events/0/args/1",
            "more elements than limits.max_elements",
        ),
        (
            "string",
            vec![str_arg(4096)],
            vec![str_arg(4097)],
            "/events/0/args/0",
            "longer than limits.max_string_bytes",
        ),
        (
            "multi-byte string",
            vec![Arg::Str {
                v: "\u{e9}".repeat(2048),
                truncated: true,
            }],
            vec![Arg::Str {
                v: format!("{}s", "\u{e9}".repeat(2048)),
                truncated: true,
            }],
            "/events/0/args/0",
            "longer than limits.max_string_bytes",
        ),
        (
            "bytes",
            vec![Arg::Bytes {
                hex: "ab".repeat(4096),
                truncated: false,
            }],
            vec![Arg::Bytes {
                hex: "ab".repeat(4097),
                truncated: false,
            }],
            "/events/0/args/0",
            "longer than limits.max_string_bytes",
        ),
        (
            "descriptor path",
            vec![Arg::Fd {
                v: 3,
                path: "p".repeat(4096),
            }],
            vec![Arg::Fd {
                v: 3,
                path: "p".repeat(4097),
            }],
            "/events/0/args/0",
            "longer than limits.max_string_bytes",
        ),
        (
            "nesting",
            vec![nested_arrays(16)],
            vec![nested_arrays(17)],
            "/events/0/args/0",
            "nested deeper",
        ),
    ];
    for (what, ok, bad, location, message) in cases {
        let mut doc = base.clone();
        doc.events[0].args = ok;
        assert!(validate_structure(&doc).is_empty(), "{what}: at the limit");
        let (_d, ev) = fresh(&doc);
        assert!(verify(&ev).is_pass(), "{what}: at the limit");

        doc.events[0].args = bad;
        let errs = validate_structure(&doc);
        assert_eq!(errs.len(), 1, "{what}: {errs:#?}");
        assert_eq!(errs[0].class, ErrorClass::InconsistentMetadata, "{what}");
        assert_eq!(errs[0].location.as_deref(), Some(location), "{what}");
        assert!(
            errs[0].message.contains(message),
            "{what}: {}",
            errs[0].message
        );
        let (_d, ev) = fresh(&doc);
        let r = verify(&ev);
        assert_eq!(r.integrity.status, CheckStatus::Pass, "{what}");
        assert_eq!(r.structure.status, CheckStatus::Fail, "{what}");
        assert_eq!(
            classes(&r),
            vec![ErrorClass::InconsistentMetadata],
            "{what}"
        );
    }
}

#[test]
fn argument_hard_caps_are_schema_violations_whatever_the_limits_say() {
    // RI-5: past the hard caps the typed parse is never attempted, even when the persisted
    // limits claim to allow more.
    let mut base = two_process_doc();
    base.limits.max_elements = u32::MAX;
    base.limits.max_string_bytes = u32::MAX;
    base.limits.max_nesting = u32::MAX;
    rederive_capture_id(&mut base);
    let cases: Vec<(&str, Arg, Arg, &str)> = vec![
        (
            "elements",
            Arg::Flags {
                v: vec!["A".into(); MAX_ARG_ELEMENTS],
            },
            Arg::Flags {
                v: vec!["A".into(); MAX_ARG_ELEMENTS + 1],
            },
            "elements",
        ),
        (
            "string",
            str_arg(MAX_ARG_STRING_BYTES),
            str_arg(MAX_ARG_STRING_BYTES + 1),
            "bytes",
        ),
    ];
    for (what, ok, bad, message) in cases {
        let mut doc = base.clone();
        doc.events[0].args = vec![ok];
        let (_d, ev) = fresh(&doc);
        assert!(verify(&ev).is_pass(), "{what}: at the cap");

        doc.events[0].args = vec![Arg::Int { v: 0 }, bad];
        let bytes = serialize_evidence(&doc);
        let e = parse_evidence(&bytes).unwrap_err();
        assert_eq!(e.class, ErrorClass::SchemaViolation, "{what}");
        assert_eq!(e.location.as_deref(), Some("/events/0/args"), "{what}");
        assert!(e.message.contains(message), "{what}: {}", e.message);
        let (_d, ev) = fresh(&doc);
        let r = verify(&ev);
        assert_eq!(r.integrity.status, CheckStatus::Pass, "{what}");
        assert_eq!(r.structure.status, CheckStatus::Fail, "{what}");
        assert_eq!(r.errors, vec![e], "{what}");
    }
    // Nesting has no separate cap: serde_json's recursion limit (128) rejects deeper JSON as
    // malformed, and up to it the persisted-limit check caps nesting at MAX_ARG_NESTING.
    let mut doc = base;
    doc.events[0].args = vec![nested_arrays(MAX_ARG_NESTING as usize)];
    assert!(validate_structure(&doc).is_empty());
    doc.events[0].args = vec![nested_arrays(MAX_ARG_NESTING as usize + 1)];
    let errs = validate_structure(&doc);
    assert_eq!(errs.len(), 1, "{errs:#?}");
    assert_eq!(errs[0].class, ErrorClass::InconsistentMetadata);
}

#[test]
fn try_build_manifest_refuses_what_parse_manifest_rejects() {
    let doc = two_process_doc();
    let bytes = serialize_evidence(&doc);
    let m = try_build_manifest(&bytes, &doc, "e.json").unwrap();
    assert_eq!(m, build_manifest(&bytes, &doc, "e.json"));
    assert_eq!(parse_manifest(&serialize_manifest(&m)).unwrap(), m);

    type Case = (&'static str, &'static str, DocEdit<'static>);
    let cases: Vec<Case> = vec![
        (
            "e.json",
            "manifest:/capture_id",
            Box::new(|d| d.capture.capture_id = "cap-XYZ".into()),
        ),
        (
            "e.json",
            "manifest:/completeness/reasons",
            Box::new(|d| {
                d.capture.completeness.reasons = vec!["b_reason".into(), "a_reason".into()]
            }),
        ),
        (
            "e.json",
            "manifest:/evidence/format",
            Box::new(|d| d.format = "other".into()),
        ),
        (
            "e.json",
            "manifest:/evidence/format_version",
            Box::new(|d| d.format_version = 0),
        ),
        ("dir/e.json", "manifest:/evidence/file", Box::new(|_| {})),
        ("..", "manifest:/evidence/file", Box::new(|_| {})),
        // Valid, sorted, unique codes, but so many that the manifest exceeds
        // MAX_MANIFEST_BYTES (the fuzz regression oversized-manifest-reasons.json).
        (
            "e.json",
            "manifest:",
            Box::new(|d| d.capture.completeness.reasons = long_reasons(879)),
        ),
    ];
    for (name, location, f) in cases {
        let mut doc = two_process_doc();
        f(&mut doc);
        let e = try_build_manifest(&bytes, &doc, name).unwrap_err();
        assert_eq!(e.class, ErrorClass::MalformedManifest, "{location}");
        assert_eq!(e.location.as_deref(), Some(location));
        // Exactly the error parse_manifest gives for the unchecked manifest.
        let unchecked = serialize_manifest(&build_manifest(&bytes, &doc, name));
        assert_eq!(parse_manifest(&unchecked).unwrap_err(), e, "{location}");
    }
    // One reason code fewer fits the limit, and the manifest is returned and parses.
    let mut doc = two_process_doc();
    doc.capture.completeness.reasons = long_reasons(878);
    let m = try_build_manifest(&bytes, &doc, "e.json").unwrap();
    let serialized = serialize_manifest(&m);
    assert!(serialized.len() as u64 <= MAX_MANIFEST_BYTES);
    assert!(serialized.len() as u64 > MAX_MANIFEST_BYTES - 200);
    assert_eq!(parse_manifest(&serialized).unwrap(), m);
}

/// `n` sorted, unique, 64-byte snake_case reason codes.
fn long_reasons(n: usize) -> Vec<String> {
    (0..n)
        .map(|i| format!("r{i:05}_{}", "x".repeat(57)))
        .collect()
}

/// An error class and location.
type Located = (ErrorClass, String);

/// The structural errors of `doc` as `(class, location)` pairs, in check order.
fn located(doc: &EvidenceDocument) -> Vec<Located> {
    validate_structure(doc)
        .into_iter()
        .map(|e| (e.class, e.location.unwrap_or_default()))
        .collect()
}

/// A valid document whose import stopped early at `stop`, with the limits and accounting
/// the importer writes for that stop (`docs/EVIDENCE_MODEL.md`, Limits).
fn stopped_doc(stop: StopReason) -> EvidenceDocument {
    let mut d = two_process_doc();
    d.accounting.truncated = true;
    d.accounting.stop_reason = stop;
    d.capture.completeness.capture = CaptureCompleteness::Partial;
    let mut reasons = vec![stop_reason_code(stop).unwrap().to_string()];
    match stop {
        StopReason::LimitMaxEvents => d.limits.max_events = d.accounting.events_total,
        StopReason::LimitMaxInputBytes => {
            d.limits.max_input_bytes = d.accounting.bytes_read;
            d.accounting.input_bytes = Some(d.accounting.bytes_read + 100);
        }
        StopReason::LimitMaxEvidenceBytes | StopReason::Eof | StopReason::ReadError => {}
    }
    if matches!(
        stop,
        StopReason::LimitMaxEvents | StopReason::LimitMaxEvidenceBytes
    ) {
        // The line that reached the limit was consumed and dropped with its event.
        let a = &mut d.accounting;
        a.input_lines += 1;
        a.lines_dropped += 1;
        a.events_dropped += 1;
        reasons.extend(["dropped_events".to_string(), "dropped_lines".to_string()]);
        d.capture.completeness.parse = ParseCompleteness::Partial;
    }
    reasons.sort();
    d.capture.completeness.reasons = reasons;
    rederive_capture_id(&mut d);
    d
}

#[test]
fn truncation_stop_reason_and_completeness_must_agree() {
    // Every early stop the importer can record, written consistently, is valid.
    for stop in [
        StopReason::LimitMaxInputBytes,
        StopReason::LimitMaxEvents,
        StopReason::LimitMaxEvidenceBytes,
        StopReason::ReadError,
    ] {
        let d = stopped_doc(stop);
        assert!(located(&d).is_empty(), "{stop:?}: {:#?}", located(&d));
        let (_dir, ev) = fresh(&d);
        assert!(verify(&ev).is_pass(), "{stop:?}");
    }
    let inconsistent = |loc: &str| (ErrorClass::InconsistentMetadata, loc.to_string());
    type Case = (&'static str, DocEdit<'static>, Vec<Located>);
    let cases: Vec<Case> = vec![
        (
            // The re-verification finding: only `truncated` flipped in a complete import.
            "truncated with stop_reason eof",
            Box::new(|d| d.accounting.truncated = true),
            vec![
                inconsistent("/accounting/truncated"),
                inconsistent("/capture/completeness/capture"),
            ],
        ),
        (
            "truncated with eof in an otherwise partial document",
            Box::new(|d| {
                *d = stopped_doc(StopReason::LimitMaxEvents);
                d.accounting.stop_reason = StopReason::Eof;
            }),
            vec![
                inconsistent("/accounting/truncated"),
                inconsistent("/capture/completeness/reasons"),
            ],
        ),
        (
            "not truncated with a limit stop reason",
            Box::new(|d| {
                *d = stopped_doc(StopReason::LimitMaxInputBytes);
                d.accounting.truncated = false;
            }),
            vec![inconsistent("/accounting/truncated")],
        ),
        (
            "truncated but capture complete",
            Box::new(|d| {
                *d = stopped_doc(StopReason::ReadError);
                d.capture.completeness.capture = CaptureCompleteness::Complete;
            }),
            vec![inconsistent("/capture/completeness/capture")],
        ),
        (
            "stop code missing from the reasons",
            Box::new(|d| {
                *d = stopped_doc(StopReason::LimitMaxEvidenceBytes);
                d.capture.completeness.reasons.clear();
            }),
            vec![inconsistent("/capture/completeness/reasons")],
        ),
        (
            "stop code without a stop",
            Box::new(|d| d.capture.completeness.reasons = vec!["limit_max_events".into()]),
            vec![inconsistent("/capture/completeness/reasons")],
        ),
        (
            "another stop's code",
            Box::new(|d| {
                *d = stopped_doc(StopReason::LimitMaxEvents);
                d.capture.completeness.reasons =
                    vec!["limit_max_events".into(), "read_error".into()];
            }),
            vec![inconsistent("/capture/completeness/reasons")],
        ),
        // Robustness finding: a limit stop that the document's own limits and accounting
        // contradict (forged4 and forged6: a complete import relabelled as stopped by a
        // limit far above what it consumed).
        (
            "limit_max_events below the event limit",
            Box::new(|d| {
                *d = stopped_doc(StopReason::LimitMaxEvents);
                d.limits.max_events = 2_000_000;
                rederive_capture_id(d);
            }),
            vec![inconsistent("/accounting/events_total")],
        ),
        (
            "limit_max_events without a dropped line and event",
            Box::new(|d| {
                *d = stopped_doc(StopReason::LimitMaxEvents);
                d.accounting.events_dropped = 0;
            }),
            vec![inconsistent("/accounting/events_dropped")],
        ),
        (
            "limit_max_events relabelling a complete import",
            Box::new(|d| {
                d.accounting.truncated = true;
                d.accounting.stop_reason = StopReason::LimitMaxEvents;
                d.capture.completeness.capture = CaptureCompleteness::Partial;
                d.capture.completeness.reasons = vec!["limit_max_events".into()];
            }),
            vec![
                inconsistent("/accounting/events_total"),
                inconsistent("/accounting/events_dropped"),
            ],
        ),
        (
            "limit_max_input_bytes relabelling a complete import",
            Box::new(|d| {
                d.accounting.truncated = true;
                d.accounting.stop_reason = StopReason::LimitMaxInputBytes;
                d.capture.completeness.capture = CaptureCompleteness::Partial;
                d.capture.completeness.reasons = vec!["limit_max_input_bytes".into()];
            }),
            vec![inconsistent("/accounting/bytes_read")],
        ),
        (
            "limit_max_input_bytes short of the byte limit",
            Box::new(|d| {
                *d = stopped_doc(StopReason::LimitMaxInputBytes);
                d.limits.max_input_bytes += 1;
                rederive_capture_id(d);
            }),
            vec![inconsistent("/accounting/bytes_read")],
        ),
        (
            "limit_max_evidence_bytes without a dropped line",
            Box::new(|d| {
                *d = stopped_doc(StopReason::LimitMaxEvidenceBytes);
                d.accounting.input_lines -= 1;
                d.accounting.lines_dropped = 0;
            }),
            vec![inconsistent("/accounting/lines_dropped")],
        ),
    ];
    for (what, edit, expected) in cases {
        let mut d = two_process_doc();
        edit(&mut d);
        assert_eq!(located(&d), expected, "{what}");
        // Through the verifier, with an honest manifest for the edited bytes.
        let (_dir, ev) = fresh(&d);
        let r = verify(&ev);
        assert_eq!(r.integrity.status, CheckStatus::Pass, "{what}");
        assert_eq!(r.structure.status, CheckStatus::Fail, "{what}");
        assert_eq!(
            classes(&r),
            vec![ErrorClass::InconsistentMetadata],
            "{what}"
        );
    }
}

#[test]
fn event_notes_are_known_codes_sorted_and_unique() {
    let mut d = two_process_doc();
    d.events[0].notes = vec!["args_truncated".into(), "unfinished_at_eof".into()];
    assert!(located(&d).is_empty());
    let mut all = two_process_doc();
    all.events[0].notes = EVENT_NOTE_CODES.iter().map(|n| n.to_string()).collect();
    assert!(located(&all).is_empty(), "every defined note, once each");
    let mut sorted = EVENT_NOTE_CODES.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(
        sorted, EVENT_NOTE_CODES,
        "EVENT_NOTE_CODES is sorted and unique"
    );
    assert_eq!(MAX_EVENT_NOTES, EVENT_NOTE_CODES.len());

    let schema = |loc: &str| (ErrorClass::SchemaViolation, loc.to_string());
    let cases: Vec<(&str, Vec<&str>, Vec<Located>)> = vec![
        (
            // The re-verification finding's small case.
            "unknown and duplicated",
            vec!["zz_not_a_code", "aa", "aa"],
            vec![schema("/events/0/notes/0"), schema("/events/0/notes")],
        ),
        (
            "unknown code",
            vec!["zz_not_a_code"],
            vec![schema("/events/0/notes/0")],
        ),
        (
            "unsorted",
            vec!["unfinished_at_eof", "args_truncated"],
            vec![schema("/events/0/notes")],
        ),
        (
            "duplicated",
            vec!["args_truncated", "args_truncated"],
            vec![schema("/events/0/notes")],
        ),
    ];
    for (what, notes, expected) in cases {
        let mut d = two_process_doc();
        d.events[0].notes = notes.iter().map(|n| n.to_string()).collect();
        assert_eq!(located(&d), expected, "{what}");
        let (_dir, ev) = fresh(&d);
        let r = verify(&ev);
        assert_eq!(r.integrity.status, CheckStatus::Pass, "{what}");
        assert_eq!(classes(&r), vec![ErrorClass::SchemaViolation], "{what}");
    }
}

#[test]
fn exec_events_list_every_exec_record_once_in_order() {
    let d = two_process_doc();
    let exec1 = d.processes[0].exec_events[0].clone();
    let open = d.events[1].id.clone();
    assert_eq!(d.events[1].name, "openat");

    // The re-verification finding's small case: the list repeated three times.
    let mut dup = d.clone();
    dup.processes[0].exec_events = vec![exec1.clone(); 3];
    assert_eq!(
        located(&dup),
        vec![(
            ErrorClass::SchemaViolation,
            "/processes/0/exec_events/1".to_string()
        )]
    );
    let (_dir, ev) = fresh(&dup);
    let r = verify(&ev);
    assert_eq!(r.integrity.status, CheckStatus::Pass);
    assert_eq!(classes(&r), vec![ErrorClass::SchemaViolation]);

    // A record that is not an exec.
    let mut not_exec = d.clone();
    not_exec.processes[0].exec_events = vec![exec1.clone(), open];
    assert_eq!(
        located(&not_exec),
        vec![(
            ErrorClass::InconsistentMetadata,
            "/processes/0/exec_events/1".to_string()
        )]
    );

    // An exec record its process does not list.
    let mut unlisted = d.clone();
    unlisted.processes[0].exec_events.clear();
    assert_eq!(
        located(&unlisted),
        vec![(
            ErrorClass::InconsistentMetadata,
            "/processes/0/exec_events".to_string()
        )]
    );
    let (_dir, ev) = fresh(&unlisted);
    assert_eq!(
        classes(&verify(&ev)),
        vec![ErrorClass::InconsistentMetadata]
    );

    // Out of order: a second exec of p1 listed before the first.
    let mut two = d.clone();
    let mut second = two.events[0].clone();
    let n = two.events.len() as u64;
    second.id = format!("e{}", n + 1);
    second.seq = n + 1;
    second.source = vec![SourceSpan {
        line: two.accounting.input_lines,
        byte_start: two.accounting.bytes_read,
        byte_end: two.accounting.bytes_read,
    }];
    two.events.push(second);
    two.accounting.events_total += 1;
    two.accounting.events_complete += 1;
    two.processes[0].last_event = format!("e{}", n + 1);
    two.processes[0].exec_events = vec![exec1.clone(), format!("e{}", n + 1)];
    assert!(located(&two).is_empty(), "{:#?}", located(&two));
    two.processes[0].exec_events.reverse();
    assert_eq!(
        located(&two),
        vec![(
            ErrorClass::SchemaViolation,
            "/processes/0/exec_events/1".to_string()
        )]
    );
}

#[test]
fn tasks_are_unique_and_events_have_at_most_two_spans() {
    let mut d = two_process_doc();
    let t = d.processes[0].tasks[0];
    d.processes[0].tasks = vec![t, t + 50, t];
    assert_eq!(
        located(&d),
        vec![(
            ErrorClass::SchemaViolation,
            "/processes/0/tasks/2".to_string()
        )]
    );

    let mut d = two_process_doc();
    let pair = d
        .events
        .iter()
        .position(|e| e.source.len() == 2)
        .expect("the test document has an unfinished/resumed pair");
    let last = *d.events[pair].source.last().unwrap();
    d.events[pair].source.push(SourceSpan {
        line: d.accounting.input_lines,
        byte_start: last.byte_end + 1,
        byte_end: d.accounting.bytes_read,
    });
    assert!(d.events[pair].source[2].line > last.line);
    assert_eq!(
        located(&d),
        vec![(
            ErrorClass::SchemaViolation,
            format!("/events/{pair}/source")
        )]
    );
}

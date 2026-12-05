//! Verified loading for analysis.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;

use common::*;
use runfoil_evidence::*;

const MAX: u64 = DEFAULT_MAX_EVIDENCE_BYTES;

#[test]
fn verified_load_describes_exactly_the_parsed_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let doc = two_process_doc();
    let ev = bundle(dir.path(), "e.json", &doc);
    let loaded = load_for_analysis(&ev, None, false, MAX).unwrap();
    let bytes = fs::read(&ev).unwrap();
    assert_eq!(loaded.status, VerificationStatus::Verified);
    assert_eq!(loaded.doc, doc);
    assert_eq!(loaded.doc, parse_evidence(&bytes).unwrap());
    assert_eq!(loaded.sha256, runfoil_core::digest::sha256_hex(&bytes));
    assert_eq!(loaded.bytes, bytes.len() as u64);
    assert!(loaded.report.is_pass());
    assert_eq!(
        loaded.report.evidence.sha256.as_deref(),
        Some(loaded.sha256.as_str())
    );
    assert_eq!(
        loaded.report.integrity.expected_sha256.as_deref(),
        Some(loaded.sha256.as_str())
    );
}

#[test]
fn explicit_manifest_path() {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &two_process_doc());
    let elsewhere = dir.path().join("elsewhere.json");
    fs::rename(manifest_path_for(&ev), &elsewhere).unwrap();
    assert!(matches!(
        load_for_analysis(&ev, None, false, MAX),
        Err(LoadError::MissingManifest(_))
    ));
    let loaded = load_for_analysis(&ev, Some(&elsewhere), false, MAX).unwrap();
    assert_eq!(loaded.status, VerificationStatus::Verified);
}

#[test]
fn missing_manifest_refused_unless_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let doc = partial_doc();
    let ev = bundle(dir.path(), "e.json", &doc);
    fs::remove_file(manifest_path_for(&ev)).unwrap();

    let err = load_for_analysis(&ev, None, false, MAX).unwrap_err();
    assert!(matches!(err, LoadError::MissingManifest(_)), "{err}");
    assert_eq!(err.exit_code(), 3);
    assert!(err.report().unwrap().has_class(ErrorClass::MissingManifest));

    let loaded = load_for_analysis(&ev, None, true, MAX).unwrap();
    assert_eq!(loaded.status, VerificationStatus::Unverified);
    assert_eq!(loaded.doc, doc);
    assert!(!loaded.report.is_pass());
    assert_eq!(loaded.report.integrity.status, CheckStatus::NotChecked);
    assert_eq!(loaded.report.structure.status, CheckStatus::Pass);
    assert_eq!(
        loaded.report.completeness.status,
        CompletenessStatus::Partial
    );
}

#[test]
fn failed_integrity_is_always_refused() {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &two_process_doc());
    let mut bytes = fs::read(&ev).unwrap();
    let pos = bytes.windows(4).position(|w| w == b"1001").unwrap();
    bytes[pos + 3] = b'2';
    fs::write(&ev, &bytes).unwrap();
    for allow in [false, true] {
        let err = load_for_analysis(&ev, None, allow, MAX).unwrap_err();
        assert!(matches!(err, LoadError::Rejected(_)), "{err}");
        assert!(err.report().unwrap().has_class(ErrorClass::HashMismatch));
        assert_eq!(err.exit_code(), 3);
    }
}

#[test]
fn failed_structure_is_always_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut doc = two_process_doc();
    doc.processes[1].parent.event = Some("e77".into());
    let ev = bundle(dir.path(), "e.json", &doc);
    for allow in [false, true] {
        let err = load_for_analysis(&ev, None, allow, MAX).unwrap_err();
        assert!(matches!(err, LoadError::Rejected(_)));
        assert!(
            err.report()
                .unwrap()
                .has_class(ErrorClass::DanglingReference)
        );
    }
    // Also without a manifest, even when unverified evidence is allowed.
    fs::remove_file(manifest_path_for(&ev)).unwrap();
    for allow in [false, true] {
        assert!(matches!(
            load_for_analysis(&ev, None, allow, MAX),
            Err(LoadError::Rejected(_))
        ));
    }
}

#[test]
fn malformed_or_unsupported_manifest_is_never_unverified() {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &two_process_doc());
    for bad in [
        &b"{"[..],
        br#"{"format":"runfoil-manifest","format_version":2}"#,
    ] {
        put_manifest(&ev, bad);
        let err = load_for_analysis(&ev, None, true, MAX).unwrap_err();
        assert!(matches!(err, LoadError::Rejected(_)), "{err}");
    }
}

#[test]
fn unsupported_evidence_version_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut doc = two_process_doc();
    doc.format_version = 2;
    let ev = bundle(dir.path(), "e.json", &doc);
    let err = load_for_analysis(&ev, None, true, MAX).unwrap_err();
    assert!(
        err.report()
            .unwrap()
            .has_class(ErrorClass::UnsupportedEvidenceVersion)
    );
}

#[test]
fn max_bytes_boundary() {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &two_process_doc());
    let len = fs::metadata(&ev).unwrap().len();
    assert!(load_for_analysis(&ev, None, false, len).is_ok());
    let err = load_for_analysis(&ev, None, false, len - 1).unwrap_err();
    assert!(
        matches!(
            err,
            LoadError::Read(runfoil_core::io::ReadError::TooLarge { .. })
        ),
        "{err}"
    );
    assert_eq!(err.exit_code(), 2);
    assert!(err.report().is_none());
}

#[test]
fn max_bytes_enforced_before_allocation() {
    // A sparse 4 GiB file is rejected from its metadata; reading or allocating it would be
    // slow or fail.
    let dir = tempfile::tempdir().unwrap();
    let ev = dir.path().join("huge.json");
    let f = fs::File::create(&ev).unwrap();
    f.set_len(4 << 30).unwrap();
    drop(f);
    let start = std::time::Instant::now();
    let err = load_for_analysis(&ev, None, false, 1 << 20).unwrap_err();
    assert!(matches!(
        err,
        LoadError::Read(runfoil_core::io::ReadError::TooLarge { .. })
    ));
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    let r = verify_paths(&ev, None, 1 << 20);
    assert!(r.has_class(ErrorClass::UnreadableInput));
}

#[test]
fn missing_evidence_is_a_read_error() {
    let dir = tempfile::tempdir().unwrap();
    let err = load_for_analysis(&dir.path().join("nope.json"), None, true, MAX).unwrap_err();
    assert!(matches!(err, LoadError::Read(_)));
    assert_eq!(err.exit_code(), 2);
    assert!(!err.to_string().contains('\u{1b}'));
}

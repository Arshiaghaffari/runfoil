//! Bundle writer: commit protocol, overwrite policy, symlinks, permissions, concurrency.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};

use common::*;
use runfoil_core::model::EvidenceDocument;
use runfoil_evidence::*;

const MAX: u64 = DEFAULT_MAX_EVIDENCE_BYTES;

fn entries(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn named(app: &str) -> EvidenceDocument {
    build(&Spec {
        app: format!("/usr/local/bin/{app}"),
        ..Spec::default()
    })
}

#[test]
fn fresh_bundle_layout_and_info() {
    let dir = tempfile::tempdir().unwrap();
    let ev = dir.path().join("run.json");
    let doc = two_process_doc();
    let info = write_bundle(&ev, &doc, Overwrite::Refuse).unwrap();
    assert_eq!(info.evidence_path, ev);
    assert_eq!(
        info.manifest_path,
        dir.path().join("run.json.manifest.json")
    );
    let bytes = fs::read(&ev).unwrap();
    assert_eq!(bytes, serialize_evidence(&doc));
    assert_eq!(info.sha256, runfoil_core::digest::sha256_hex(&bytes));
    assert_eq!(info.bytes, bytes.len() as u64);
    assert_eq!(info.manifest, build_manifest(&bytes, &doc, "run.json"));
    let mbytes = fs::read(&info.manifest_path).unwrap();
    assert_eq!(mbytes, serialize_manifest(&info.manifest));
    assert_eq!(parse_manifest(&mbytes).unwrap(), info.manifest);
    assert_eq!(info.manifest.evidence.file, "run.json");
    assert_eq!(info.manifest.event_count, 9);
    assert_eq!(info.manifest.process_count, 2);
    assert_eq!(info.manifest.digest_preimage, DIGEST_PREIMAGE);
    assert_eq!(
        entries(dir.path()),
        vec!["run.json", "run.json.manifest.json"]
    );
    assert!(verify_paths(&ev, None, MAX).is_pass());
}

#[cfg(unix)]
#[test]
fn files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &two_process_doc());
    for p in [ev.clone(), manifest_path_for(&ev)] {
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Replace keeps the mode.
    recommit(&ev, &partial_doc());
    for p in [ev.clone(), manifest_path_for(&ev)] {
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn refuse_with_existing_evidence_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let ev = dir.path().join("e.json");
    fs::write(&ev, b"previous").unwrap();
    let err = write_bundle(&ev, &two_process_doc(), Overwrite::Refuse).unwrap_err();
    assert!(
        matches!(err, BundleError::AlreadyExists(ref p) if p == &ev),
        "{err}"
    );
    assert_eq!(err.exit_code(), 2);
    assert_eq!(fs::read(&ev).unwrap(), b"previous");
    assert_eq!(entries(dir.path()), vec!["e.json"]);
}

#[test]
fn refuse_with_existing_manifest_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let ev = dir.path().join("e.json");
    let m = manifest_path_for(&ev);
    fs::write(&m, b"previous").unwrap();
    let err = write_bundle(&ev, &two_process_doc(), Overwrite::Refuse).unwrap_err();
    assert!(
        matches!(err, BundleError::AlreadyExists(ref p) if p == &m),
        "{err}"
    );
    assert!(!ev.exists());
    assert_eq!(fs::read(&m).unwrap(), b"previous");
    assert_eq!(entries(dir.path()), vec!["e.json.manifest.json"]);
}

#[test]
fn refuse_over_committed_bundle_keeps_it_intact() {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &named("first"));
    let before = (
        fs::read(&ev).unwrap(),
        fs::read(manifest_path_for(&ev)).unwrap(),
    );
    assert!(write_bundle(&ev, &named("second"), Overwrite::Refuse).is_err());
    let after = (
        fs::read(&ev).unwrap(),
        fs::read(manifest_path_for(&ev)).unwrap(),
    );
    assert_eq!(before, after);
    assert!(verify_paths(&ev, None, MAX).is_pass());
}

#[test]
fn replace_over_committed_bundle() {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &named("first"));
    let second = named("second");
    write_bundle(&ev, &second, Overwrite::Replace).unwrap();
    let loaded = load_for_analysis(&ev, None, false, MAX).unwrap();
    assert_eq!(loaded.doc, second);
    assert_eq!(entries(dir.path()), vec!["e.json", "e.json.manifest.json"]);
}

#[test]
fn replace_over_uncommitted_evidence() {
    let dir = tempfile::tempdir().unwrap();
    let ev = dir.path().join("e.json");
    fs::write(&ev, b"orphan without manifest").unwrap();
    write_bundle(&ev, &two_process_doc(), Overwrite::Replace).unwrap();
    assert!(verify_paths(&ev, None, MAX).is_pass());
}

#[cfg(unix)]
#[test]
fn symlinks_are_never_followed() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target.txt");
    fs::write(&target, b"keep").unwrap();

    // Refuse: symlink (live or dangling) at either destination aborts.
    let ev = dir.path().join("a.json");
    symlink(&target, &ev).unwrap();
    assert!(matches!(
        write_bundle(&ev, &two_process_doc(), Overwrite::Refuse),
        Err(BundleError::AlreadyExists(_))
    ));
    let ev2 = dir.path().join("b.json");
    symlink(dir.path().join("nowhere"), manifest_path_for(&ev2)).unwrap();
    assert!(matches!(
        write_bundle(&ev2, &two_process_doc(), Overwrite::Refuse),
        Err(BundleError::AlreadyExists(_))
    ));
    assert!(!dir.path().join("nowhere").exists());
    assert!(!ev2.exists());

    // Replace: the links themselves are replaced/removed; targets are untouched.
    let m = manifest_path_for(&ev);
    symlink(&target, &m).unwrap();
    write_bundle(&ev, &two_process_doc(), Overwrite::Replace).unwrap();
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert!(!fs::symlink_metadata(&ev).unwrap().file_type().is_symlink());
    assert!(!fs::symlink_metadata(&m).unwrap().file_type().is_symlink());
    assert!(verify_paths(&ev, None, MAX).is_pass());

    write_bundle(&ev2, &two_process_doc(), Overwrite::Replace).unwrap();
    assert!(!dir.path().join("nowhere").exists());
    assert!(verify_paths(&ev2, None, MAX).is_pass());
}

#[test]
fn replace_refuses_to_remove_a_directory_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let ev = bundle(dir.path(), "e.json", &named("first"));
    let m = manifest_path_for(&ev);
    fs::remove_file(&m).unwrap();
    fs::create_dir(&m).unwrap();
    let err = write_bundle(&ev, &named("second"), Overwrite::Replace).unwrap_err();
    assert!(matches!(err, BundleError::Uncommit(..)), "{err}");
    // Nothing was written: the old evidence is unchanged.
    assert_eq!(fs::read(&ev).unwrap(), serialize_evidence(&named("first")));
}

#[test]
fn non_utf8_or_empty_names_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    assert!(matches!(
        write_bundle(
            &dir.path().join(".."),
            &two_process_doc(),
            Overwrite::Refuse
        ),
        Err(BundleError::InvalidPath(_))
    ));
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let bad = dir
            .path()
            .join(std::ffi::OsStr::from_bytes(b"ev-\xff.json"));
        assert!(matches!(
            write_bundle(&bad, &two_process_doc(), Overwrite::Refuse),
            Err(BundleError::InvalidPath(_))
        ));
    }
}

#[test]
fn concurrent_refuse_writers_cannot_both_commit() {
    for _round in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("race.json");
        let n = 8;
        let barrier = Arc::new(Barrier::new(n));
        let handles: Vec<_> = (0..n)
            .map(|i| {
                let ev = ev.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let doc = named(&format!("writer{i}"));
                    barrier.wait();
                    (write_bundle(&ev, &doc, Overwrite::Refuse).is_ok(), doc)
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter(|(ok, _)| *ok).collect();
        assert_eq!(winners.len(), 1);
        let loaded = load_for_analysis(&ev, None, false, MAX).unwrap();
        assert_eq!(loaded.doc, winners[0].1);
        assert_eq!(
            entries(dir.path()),
            vec!["race.json", "race.json.manifest.json"]
        );
    }
}

#[test]
fn concurrent_replace_writers_never_yield_a_mixed_passing_bundle() {
    for _round in 0..5 {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("race.json");
        let n = 6;
        let docs: Vec<_> = (0..n).map(|i| named(&format!("writer{i}"))).collect();
        let barrier = Arc::new(Barrier::new(n));
        let handles: Vec<_> = docs
            .iter()
            .cloned()
            .map(|doc| {
                let ev = ev.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    write_bundle(&ev, &doc, Overwrite::Replace).is_ok()
                })
            })
            .collect();
        // Every writer may fail (each one that finds the evidence replaced under its
        // manifest withdraws it and reports concurrent_writer); that is never a false pass.
        let oks: Vec<bool> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let r = verify_paths(&ev, None, MAX);
        if r.is_pass() {
            // A passing bundle is exactly one writer's document, and that writer reported
            // its commit.
            let loaded = load_for_analysis(&ev, None, false, MAX).unwrap();
            let i = docs.iter().position(|d| *d == loaded.doc).unwrap();
            assert!(oks[i], "writer {i} committed but reported a failure");
        } else {
            // Any mix is detected, never presented as committed.
            assert!(
                r.has_class(ErrorClass::HashMismatch) || r.has_class(ErrorClass::MissingManifest),
                "{:#?}",
                r.errors
            );
        }
        // No temporary files are left behind.
        assert!(
            entries(dir.path())
                .iter()
                .all(|e| e == "race.json" || e == "race.json.manifest.json")
        );
    }
}

/// Device and inode of the file at `path` (unit elsewhere).
fn file_id(path: &Path) -> (u64, u64) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(path).unwrap();
        (m.dev(), m.ino())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        (0, 0)
    }
}

/// fs-M2: on a file system without hard links (exFAT, FAT, some network shares) a bundle
/// still commits through the public API, for a fresh write and for a replacement, and
/// verifies. `simulate_no_hard_links` makes every exclusive publication on this thread take
/// the `O_CREAT | O_EXCL` copy fallback; the first block shows that it does.
#[test]
fn bundles_commit_and_verify_without_hard_links() {
    let dir = tempfile::tempdir().unwrap();
    let _no_hard_links = runfoil_core::io::simulate_no_hard_links();

    // The seam is in effect: an exclusive publication is a copy, not the staged file.
    let probe = dir.path().join("probe");
    let (staged, ()) = runfoil_core::io::stage_file(&probe, Overwrite::Refuse, |f| {
        std::io::Write::write_all(f, b"probe")
    })
    .unwrap();
    let staged_names = entries(dir.path());
    assert_eq!(staged_names.len(), 1);
    let temp_id = file_id(&dir.path().join(&staged_names[0]));
    staged.publish().unwrap();
    #[cfg(unix)]
    assert_ne!(file_id(&probe), temp_id);
    #[cfg(not(unix))]
    let _ = temp_id;
    fs::remove_file(&probe).unwrap();

    // A fresh bundle commits, verifies and loads.
    let ev = dir.path().join("ev.json");
    let doc = two_process_doc();
    let info = write_bundle(&ev, &doc, Overwrite::Refuse).unwrap();
    assert_eq!(fs::read(&ev).unwrap(), serialize_evidence(&doc));
    assert_eq!(
        fs::read(&info.manifest_path).unwrap(),
        serialize_manifest(&info.manifest)
    );
    let r = verify_paths(&ev, None, MAX);
    assert!(r.is_pass(), "{:#?}", r.errors);
    assert_eq!(load_for_analysis(&ev, None, false, MAX).unwrap().doc, doc);
    assert_eq!(
        entries(dir.path()),
        vec!["ev.json", "ev.json.manifest.json"]
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&ev, &info.manifest_path] {
            assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    // Refuse over the committed bundle changes nothing.
    let before = (
        fs::read(&ev).unwrap(),
        fs::read(&info.manifest_path).unwrap(),
    );
    assert!(matches!(
        write_bundle(&ev, &named("other"), Overwrite::Refuse),
        Err(BundleError::AlreadyExists(_))
    ));
    assert_eq!(
        (
            fs::read(&ev).unwrap(),
            fs::read(&info.manifest_path).unwrap()
        ),
        before
    );

    // Replace: the evidence is renamed into place and the manifest is again created
    // through the fallback.
    let second = partial_doc();
    write_bundle(&ev, &second, Overwrite::Replace).unwrap();
    assert!(verify_paths(&ev, None, MAX).is_pass());
    assert_eq!(
        load_for_analysis(&ev, None, false, MAX).unwrap().doc,
        second
    );
    assert_eq!(
        entries(dir.path()),
        vec!["ev.json", "ev.json.manifest.json"]
    );
}

/// fs-M2: without hard links, concurrent `Refuse` writers still cannot both commit, and the
/// winner's bundle verifies.
#[test]
fn concurrent_refuse_writers_without_hard_links_cannot_both_commit() {
    for _round in 0..3 {
        let dir = tempfile::tempdir().unwrap();
        let ev = dir.path().join("race.json");
        let n = 6;
        let barrier = Arc::new(Barrier::new(n));
        let handles: Vec<_> = (0..n)
            .map(|i| {
                let ev = ev.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    let _no_hard_links = runfoil_core::io::simulate_no_hard_links();
                    let doc = named(&format!("writer{i}"));
                    barrier.wait();
                    (write_bundle(&ev, &doc, Overwrite::Refuse).is_ok(), doc)
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let winners: Vec<_> = results.iter().filter(|(ok, _)| *ok).collect();
        assert_eq!(winners.len(), 1);
        assert!(verify_paths(&ev, None, MAX).is_pass());
        let loaded = load_for_analysis(&ev, None, false, MAX).unwrap();
        assert_eq!(loaded.doc, winners[0].1);
        assert_eq!(
            entries(dir.path()),
            vec!["race.json", "race.json.manifest.json"]
        );
    }
}

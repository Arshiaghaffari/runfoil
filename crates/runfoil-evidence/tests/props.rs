//! Property tests: parsers and the verifier never panic, and tampering is always detected.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use proptest::prelude::*;
use runfoil_evidence::*;

fn bundle_bytes() -> (Vec<u8>, Vec<u8>) {
    let doc = two_process_doc();
    let ev = serialize_evidence(&doc);
    let m = serialize_manifest(&build_manifest(&ev, &doc, "e.json"));
    (ev, m)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parse_evidence_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = parse_evidence(&bytes);
    }

    #[test]
    fn parse_evidence_never_panics_on_json_like_text(s in "[\\[\\]{}\":,0-9a-z_ \\n-]{0,512}") {
        let _ = parse_evidence(s.as_bytes());
        let _ = parse_manifest(s.as_bytes());
    }

    #[test]
    fn parse_manifest_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let _ = parse_manifest(&bytes);
    }

    #[test]
    fn verify_bytes_never_panics(
        ev in proptest::collection::vec(any::<u8>(), 0..1024),
        m in proptest::option::of(proptest::collection::vec(any::<u8>(), 0..1024)),
        name in ".{0,40}",
    ) {
        let r = verify_bytes(&ev, &name, m.as_deref(), Some(&name));
        prop_assert!(!r.is_pass());
        prop_assert!(r.errors.len() <= MAX_REPORTED_ERRORS);
    }

    #[test]
    fn any_single_byte_change_fails_verification(pos in any::<prop::sample::Index>(), delta in 1u8..=255) {
        let (ev, m) = bundle_bytes();
        let mut bad = ev.clone();
        let i = pos.index(bad.len());
        bad[i] = bad[i].wrapping_add(delta);
        let r = verify_bytes(&bad, "e.json", Some(&m), None);
        prop_assert!(!r.is_pass());
        prop_assert!(r.has_class(ErrorClass::HashMismatch));
        prop_assert_eq!(r.integrity.status, CheckStatus::Fail);
    }

    #[test]
    fn mutated_documents_never_panic(
        edits in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0u8..3), 1..8)
    ) {
        let (ev, m) = bundle_bytes();
        let mut bad = ev.clone();
        for (pos, byte, op) in edits {
            if bad.is_empty() { break; }
            let i = pos.index(bad.len());
            match op {
                0 => bad[i] = byte,
                1 => { bad.remove(i); }
                _ => bad.insert(i, byte),
            }
        }
        let r = verify_bytes(&bad, "e.json", Some(&m), None);
        if bad != ev {
            prop_assert!(!r.is_pass());
        }
        if let Ok(doc) = parse_evidence(&bad) {
            let _ = validate_structure(&doc);
        }
    }

    #[test]
    fn round_trip_and_verify_for_any_names_and_pids(
        app in "/[a-zA-Z0-9 ._\u{e9}\u{4e2d}-]{1,24}",
        child in "/[a-z0-9/._-]{1,24}",
        ppid in 1u32..u32::MAX,
        complete in any::<bool>(),
        live in any::<bool>(),
    ) {
        let cpid = ppid + 1;
        let doc = build(&Spec {
            app,
            child_exe: child,
            parent_pid: ppid,
            child_pid: cpid,
            complete,
            live,
            created_at: None,
        });
        let bytes = serialize_evidence(&doc);
        prop_assert_eq!(&parse_evidence(&bytes).unwrap(), &doc);
        prop_assert!(validate_structure(&doc).is_empty());
        let m = serialize_manifest(&build_manifest(&bytes, &doc, "e.json"));
        let r = verify_bytes(&bytes, "e.json", Some(&m), None);
        prop_assert!(r.is_pass(), "{:?}", r.errors);
    }
}

//! Report input validation: mismatched captures, verification reports that describe other
//! bytes or do not support the claimed status, and failed verification.
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::*;
use runfoil_core::digest::sha256_hex;
use runfoil_evidence::{
    LoadedEvidence, VerificationStatus, build_manifest, serialize_manifest, verify_bytes,
};
use runfoil_report::{EvidenceInput, GraphSummary, ReportContext, ReportError, inspect};

fn changed() -> Bundle {
    Bundle::from_text(&fixture("notewell-changed.strace"))
}

fn good() -> Bundle {
    Bundle::from_text(&fixture("notewell-good.strace"))
}

fn err(r: Result<ReportContext<'_>, ReportError>) -> ReportError {
    match r {
        Ok(_) => panic!("input must be rejected"),
        Err(e) => e,
    }
}

fn assert_capture_mismatch(e: &ReportError, component: &str) {
    assert!(
        matches!(e, ReportError::CaptureMismatch { component: c } if *c == component),
        "{e:?}"
    );
    assert_eq!(e.class(), "capture_mismatch");
    assert_eq!(e.exit_code(), 2);
    assert!(e.to_string().contains(component));
}

#[test]
fn derived_inputs_must_come_from_the_same_capture() {
    let a = changed();
    let b = good();

    let mut i = a.input();
    i.diagnosis = &b.diagnosis;
    assert_capture_mismatch(&err(ReportContext::new(i)), "diagnosis");

    let mut i = a.input();
    i.runtime = &b.runtime;
    assert_capture_mismatch(&err(ReportContext::new(i)), "runtime state");

    let mut i = a.input();
    i.graph = Some(GraphSummary::from_graph(&b.graph));
    assert_capture_mismatch(&err(ReportContext::new(i)), "graph");

    // A diff between two other captures.
    let renumbered = Bundle::from_text(&fixture("notewell-good-renumbered.strace"));
    let other_diff = diff(&b, &renumbered);
    let mut i = a.input();
    i.diff = Some(&other_diff);
    assert_capture_mismatch(&err(ReportContext::new(i)), "diff");
    // This capture on either side is accepted.
    for d in [diff(&b, &a), diff(&a, &b)] {
        let mut i = a.input();
        i.diff = Some(&d);
        assert!(ReportContext::new(i).is_ok());
    }

    let (_, cmp) = baseline_compare(&[&b], &renumbered);
    let mut i = a.input();
    i.baseline = Some(&cmp);
    assert_capture_mismatch(&err(ReportContext::new(i)), "baseline comparison");
    let (_, own) = baseline_compare(&[&b], &a);
    let mut i = a.input();
    i.baseline = Some(&own);
    assert!(ReportContext::new(i).is_ok());

    let fp = b.fingerprint();
    let mut i = a.input();
    i.fingerprint = Some(&fp);
    assert_capture_mismatch(&err(ReportContext::new(i)), "fingerprint");
    let own_fp = a.fingerprint();
    let mut i = a.input();
    i.fingerprint = Some(&own_fp);
    assert!(ReportContext::new(i).is_ok());
}

#[test]
fn runtime_of_a_structurally_identical_capture_is_refused() {
    // The renumbered run has the same processes (count and IDs) and the same number of
    // events as the good run, so only the capture ID tells their runtimes apart.
    let a = good();
    let renumbered = Bundle::from_text(&fixture("notewell-good-renumbered.strace"));
    assert_ne!(a.doc.capture.capture_id, renumbered.doc.capture.capture_id);
    assert_eq!(a.doc.processes.len(), renumbered.doc.processes.len());
    assert_eq!(a.doc.events.len(), renumbered.doc.events.len());
    assert!(
        a.doc
            .processes
            .iter()
            .zip(&renumbered.doc.processes)
            .all(|(x, y)| x.id == y.id)
    );
    assert_eq!(
        renumbered.runtime.capture_id,
        renumbered.doc.capture.capture_id
    );

    let mut i = a.input();
    i.runtime = &renumbered.runtime;
    assert_capture_mismatch(&err(ReportContext::new(i)), "runtime state");

    // This capture's own runtime with only its capture ID changed is refused too.
    let mut relabelled = a.runtime.clone();
    relabelled.capture_id = renumbered.doc.capture.capture_id.clone();
    let mut i = a.input();
    i.runtime = &relabelled;
    assert_capture_mismatch(&err(ReportContext::new(i)), "runtime state");

    // The runtime derived from this capture is accepted.
    assert!(ReportContext::new(a.input()).is_ok());
}

#[test]
fn verification_report_must_describe_these_bytes() {
    let a = changed();
    let b = good();

    // Digest of other bytes.
    let other_sha = sha256_hex(b"other bytes");
    let mut i = a.input();
    i.evidence.evidence_sha256 = &other_sha;
    let e = err(ReportContext::new(i));
    assert!(
        matches!(e, ReportError::VerificationMismatch { .. }),
        "{e:?}"
    );
    assert_eq!(e.class(), "verification_mismatch");
    assert_eq!(e.exit_code(), 3);

    // Length off by one in both directions.
    let len = a.bytes.len() as u64;
    for bytes in [len - 1, len + 1] {
        let mut i = a.input();
        i.evidence.evidence_bytes = bytes;
        let e = err(ReportContext::new(i));
        assert!(
            matches!(e, ReportError::VerificationMismatch { .. }),
            "{e:?}"
        );
    }

    // A verification report of another capture.
    let mut i = a.input();
    i.evidence.verify = &b.verify;
    i.evidence.evidence_sha256 = &b.sha;
    i.evidence.evidence_bytes = b.bytes.len() as u64;
    assert_capture_mismatch(&err(ReportContext::new(i)), "verification report");
}

#[test]
fn claimed_status_must_match_the_verification() {
    let verified = changed();
    let unverified = Bundle::unverified(import(&fixture("notewell-changed.strace")));

    // "Verified" with a report that never checked integrity.
    let mut i = unverified.input();
    i.evidence.status = VerificationStatus::Verified;
    let e = err(ReportContext::new(i));
    assert!(
        matches!(e, ReportError::VerificationMismatch { .. }),
        "{e:?}"
    );

    // "Unverified" although a manifest was checked: never downgrade silently.
    let mut i = verified.input();
    i.evidence.status = VerificationStatus::Unverified;
    let e = err(ReportContext::new(i));
    assert!(
        matches!(e, ReportError::VerificationMismatch { .. }),
        "{e:?}"
    );

    assert!(ReportContext::new(verified.input()).is_ok());
    assert!(ReportContext::new(unverified.input()).is_ok());
}

#[test]
fn failed_verification_is_refused() {
    let a = changed();
    // A manifest for one byte more than the evidence holds.
    let mut longer = a.bytes.clone();
    longer.push(b' ');
    let manifest = serialize_manifest(&build_manifest(&longer, &a.doc, EVIDENCE_NAME));
    let report = verify_bytes(&a.bytes, EVIDENCE_NAME, Some(&manifest), Some("m.json"));
    assert!(!report.is_pass());
    let ev = EvidenceInput {
        doc: &a.doc,
        evidence_sha256: &a.sha,
        evidence_bytes: a.bytes.len() as u64,
        verify: &report,
        status: VerificationStatus::Verified,
    };
    let e = ev.validate().unwrap_err();
    assert!(matches!(e, ReportError::VerificationFailed), "{e:?}");
    assert_eq!(e.class(), "verification_failed");
    assert_eq!(e.exit_code(), 3);
    // The inspector refuses the same input.
    assert_eq!(
        inspect(&ev, None).unwrap_err().class(),
        "verification_failed"
    );
    let mut i = a.input();
    i.evidence = ev;
    assert!(matches!(
        err(ReportContext::new(i)),
        ReportError::VerificationFailed
    ));
}

#[test]
fn loaded_evidence_converts_directly() {
    let a = changed();
    let loaded = LoadedEvidence {
        doc: a.doc.clone(),
        sha256: a.sha.clone(),
        bytes: a.bytes.len() as u64,
        report: a.verify.clone(),
        status: VerificationStatus::Verified,
    };
    let ev = EvidenceInput::from_loaded(&loaded);
    assert!(ev.validate().is_ok());
    assert_eq!(ev.evidence_sha256, a.sha);
    let s = inspect(&ev, None).unwrap();
    assert_eq!(s.capture_id, a.doc.capture.capture_id);
}

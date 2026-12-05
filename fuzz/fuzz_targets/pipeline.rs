//! Fuzzes the whole offline pipeline on arbitrary strace text: import, runtime
//! reconstruction, diagnosis, graph (JSON and DOT), normalization, fingerprint, diff and a
//! single-source baseline.
//!
//! Contracts checked: nothing panics; the imported evidence stays within
//! `max_evidence_bytes`; a fingerprint and a baseline written by this build parse back
//! unchanged; a fresh baseline verifies its own content; a capture diffed with itself has
//! no differences; a baseline compared with its only source has no deviations.
#![no_main]

use libfuzzer_sys::fuzz_target;
use runfoil_analysis::{diagnose, graph};
use runfoil_compare::{
    BaselineInput, ManifestStatus, compare_normalized, create, diff_normalized,
    fingerprint_normalized, normalize, parse_baseline, parse_fingerprint, render_diff_text,
    verify_content,
};
use runfoil_core::digest::sha256_hex;
use runfoil_evidence::serialize_evidence;
use runfoil_fuzz::{ALL_OPTIONS, analysis_limits, import_options, options_index, reference};
use runfoil_runtime::reconstruct;
use runfoil_strace::import_bytes;

fuzz_target!(|data: &[u8]| {
    let doc = import_bytes(data, &import_options());
    let limits = analysis_limits();
    let rt = reconstruct(&doc, &limits);

    let diagnosis = diagnose(&doc, &rt, &limits);
    let _ = diagnosis.to_json();
    let g = graph::build(&doc, &rt, &limits);
    let _ = g.to_json();
    let _ = g.to_dot();

    // One option combination per input, chosen by its length, keeps every input cheap
    // while all four combinations are exercised across the corpus.
    let opts = ALL_OPTIONS[data.len() % ALL_OPTIONS.len()];
    let n = normalize(&doc, &rt, &opts, &limits);

    let fp = fingerprint_normalized(&n);
    match parse_fingerprint(&fp.to_json_bytes()) {
        Ok(back) => assert!(
            back == fp,
            "fingerprint changed in a serialize/parse round trip"
        ),
        Err(e) => panic!("a fingerprint written by this build does not parse: {e:?}"),
    }

    match diff_normalized(&n, &n) {
        Ok(d) => {
            assert!(!d.has_differences(), "a capture differs from itself");
            let _ = render_diff_text(&d, 20);
        }
        Err(e) => panic!("a capture is not comparable with itself: {e:?}"),
    }
    let other = &reference().normalized[options_index(&opts)];
    match diff_normalized(other, &n) {
        Ok(d) => {
            let _ = d.to_json_bytes();
            let _ = render_diff_text(&d, 20);
        }
        Err(e) => panic!("captures normalized with equal options are not comparable: {e:?}"),
    }

    let evidence = serialize_evidence(&doc);
    let len = u64::try_from(evidence.len()).unwrap_or(u64::MAX);
    assert!(
        len <= doc.limits.max_evidence_bytes,
        "evidence of {len} bytes exceeds max_evidence_bytes"
    );
    let sha = sha256_hex(&evidence);
    let input = BaselineInput {
        doc: &doc,
        runtime: &rt,
        evidence_sha256: &sha,
        manifest: ManifestStatus::Verified,
    };
    let b = match create(&[input], "fuzz", &opts, None, &limits) {
        Ok(b) => b,
        Err(e) => panic!("a baseline cannot be created from imported evidence: {e:?}"),
    };
    if let Err(e) = verify_content(&b) {
        panic!("a freshly created baseline does not verify: {e:?}");
    }
    match parse_baseline(&b.to_json_bytes()) {
        Ok(back) => assert!(
            back == b,
            "baseline changed in a serialize/parse round trip"
        ),
        Err(e) => panic!("a baseline written by this build does not parse: {e:?}"),
    }
    match compare_normalized(&b, &n) {
        Ok(c) => assert!(
            !c.has_deviations(),
            "a baseline deviates from its only source: {:?}",
            c.summary
        ),
        Err(e) => panic!("a baseline is not comparable with its source: {e:?}"),
    }
});

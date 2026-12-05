//! Fuzzes manifest parsing and manifest-driven verification of fixed evidence bytes.
//!
//! The input is used as the manifest of the reference evidence file. A manifest that
//! parses must survive a serialize/parse round trip unchanged, and integrity may pass only
//! when the manifest records the reference bytes' exact digest and length.
#![no_main]

use libfuzzer_sys::fuzz_target;
use runfoil_core::digest::sha256_hex;
use runfoil_evidence::{CheckStatus, parse_manifest, serialize_manifest, verify_bytes};
use runfoil_fuzz::{REFERENCE_EVIDENCE, REFERENCE_EVIDENCE_NAME, REFERENCE_MANIFEST_NAME};

fuzz_target!(|data: &[u8]| {
    let report = verify_bytes(
        REFERENCE_EVIDENCE,
        REFERENCE_EVIDENCE_NAME,
        Some(data),
        Some(REFERENCE_MANIFEST_NAME),
    );
    let _ = report.to_json_bytes();

    let parsed = parse_manifest(data);
    if report.integrity.status == CheckStatus::Pass {
        let Ok(m) = &parsed else {
            panic!("integrity passed for a manifest that does not parse");
        };
        assert!(
            m.evidence.sha256 == sha256_hex(REFERENCE_EVIDENCE),
            "digest mismatch passed"
        );
        assert!(
            usize::try_from(m.evidence.bytes).ok() == Some(REFERENCE_EVIDENCE.len()),
            "length mismatch passed"
        );
    }

    let Ok(m) = parsed else {
        return;
    };
    let bytes = serialize_manifest(&m);
    match parse_manifest(&bytes) {
        Ok(back) => assert!(
            back == m,
            "manifest changed in a serialize/parse round trip"
        ),
        Err(e) => panic!("re-serialized manifest does not parse: {e:?}"),
    }
});

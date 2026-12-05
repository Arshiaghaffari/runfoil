//! Fuzzes the strace text importer.
//!
//! Contracts checked (docs/engineering/CONTRACTS.md, "runfoil-strace — import"): malformed
//! input never panics; the in-memory and the chunked reader paths produce the same
//! document; the produced document is structurally valid, its serialization stays within
//! `max_evidence_bytes`, survives a serialize/parse round trip unchanged, gets a manifest
//! from `try_build_manifest` (equal to `build_manifest`'s) and verifies against it.
#![no_main]

use libfuzzer_sys::fuzz_target;
use runfoil_evidence::{
    CheckStatus, build_manifest, parse_evidence, serialize_evidence, serialize_manifest,
    try_build_manifest, validate_structure, verify_bytes,
};
use runfoil_fuzz::{ChunkedReader, import_options};
use runfoil_strace::{import_bytes, import_reader};

fuzz_target!(|data: &[u8]| {
    let opts = import_options();
    let doc = import_bytes(data, &opts);

    let len = u64::try_from(data.len()).unwrap_or(u64::MAX);
    let chunked = import_reader(ChunkedReader::new(data), Some(len), &opts);
    match chunked {
        Ok(d) => assert!(d == doc, "chunked import differs from in-memory import"),
        // ChunkedReader never returns an I/O error, so the import cannot fail.
        Err(e) => panic!("chunked import failed: {e}"),
    }

    let errors = validate_structure(&doc);
    assert!(
        errors.is_empty(),
        "imported evidence is structurally invalid: {errors:?}"
    );

    let bytes = serialize_evidence(&doc);
    assert!(!bytes.is_empty(), "imported evidence did not serialize");
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    assert!(
        len <= opts.limits.max_evidence_bytes,
        "evidence of {len} bytes exceeds max_evidence_bytes"
    );
    match parse_evidence(&bytes) {
        Ok(back) => assert!(
            back == doc,
            "evidence changed in a serialize/parse round trip"
        ),
        Err(e) => panic!("serialized evidence does not parse: {e:?}"),
    }

    let built = match try_build_manifest(&bytes, &doc, "evidence.json") {
        Ok(m) => m,
        Err(e) => panic!("no valid manifest for freshly imported evidence: {e:?}"),
    };
    assert!(
        built == build_manifest(&bytes, &doc, "evidence.json"),
        "try_build_manifest differs from build_manifest"
    );
    let manifest = serialize_manifest(&built);
    let report = verify_bytes(
        &bytes,
        "evidence.json",
        Some(&manifest),
        Some("evidence.json.manifest.json"),
    );
    assert!(
        report.integrity.status == CheckStatus::Pass && report.is_pass(),
        "freshly imported evidence does not verify: {:?}",
        report.errors
    );
});

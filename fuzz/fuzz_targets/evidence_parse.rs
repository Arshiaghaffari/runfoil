//! Fuzzes evidence deserialization, structural validation, manifest construction and byte
//! verification.
//!
//! Every input is verified without a manifest and against the reference manifest. Inputs
//! that parse must respect the argument ceilings (`MAX_ARG_ELEMENTS`,
//! `MAX_ARG_STRING_BYTES`), are validated, verified against a manifest built for their exact
//! bytes, and must survive a serialize/parse round trip unchanged
//! (docs/engineering/CONTRACTS.md, "runfoil-evidence"). The integrity check against the
//! built manifest must pass whenever that manifest is itself valid: a document with a
//! malformed capture ID yields a manifest that `parse_manifest` rightly rejects, so
//! integrity cannot be checked for it. `try_build_manifest` must return exactly the
//! manifest `build_manifest` builds when `parse_manifest` accepts that manifest, and an
//! error otherwise; it is checked with a fixed file name and with the document's own
//! `capture.source.name` as the file name.
#![no_main]

use libfuzzer_sys::fuzz_target;
use runfoil_core::EvidenceDocument;
use runfoil_evidence::{
    CheckStatus, ErrorClass, MAX_ARG_ELEMENTS, MAX_ARG_STRING_BYTES, build_manifest,
    parse_evidence, parse_manifest, serialize_manifest, try_build_manifest, try_serialize_evidence,
    validate_structure, verify_bytes,
};
use runfoil_fuzz::{
    REFERENCE_EVIDENCE, REFERENCE_EVIDENCE_NAME, REFERENCE_MANIFEST, REFERENCE_MANIFEST_NAME,
    arg_extent,
};

const NAME: &str = "evidence.json";
const MANIFEST_NAME: &str = "evidence.json.manifest.json";

/// `try_build_manifest` agrees with `parse_manifest` applied to what `build_manifest` built.
fn check_try_build(data: &[u8], doc: &EvidenceDocument, name: &str) {
    let built = build_manifest(data, doc, name);
    let accepted = parse_manifest(&serialize_manifest(&built)).is_ok();
    match try_build_manifest(data, doc, name) {
        Ok(m) => {
            assert!(
                accepted,
                "try_build_manifest returned a manifest that parse_manifest rejects"
            );
            assert!(m == built, "try_build_manifest differs from build_manifest");
        }
        Err(e) => {
            assert!(
                !accepted,
                "try_build_manifest refused a manifest that parse_manifest accepts: {e:?}"
            );
            assert!(
                e.class == ErrorClass::MalformedManifest,
                "try_build_manifest error class: {e:?}"
            );
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let without = verify_bytes(data, NAME, None, None);
    assert!(
        without.integrity.status != CheckStatus::Pass,
        "integrity passed without a manifest"
    );
    let _ = without.to_json_bytes();

    let against_reference = verify_bytes(
        data,
        REFERENCE_EVIDENCE_NAME,
        Some(REFERENCE_MANIFEST),
        Some(REFERENCE_MANIFEST_NAME),
    );
    if data != REFERENCE_EVIDENCE {
        assert!(
            against_reference.integrity.status != CheckStatus::Pass,
            "integrity passed for bytes other than the manifest's preimage"
        );
    }
    let _ = against_reference.to_json_bytes();

    let Ok(doc) = parse_evidence(data) else {
        return;
    };
    for ev in &doc.events {
        let ext = arg_extent(&ev.args);
        assert!(
            ext.elements <= MAX_ARG_ELEMENTS && ext.string_bytes <= MAX_ARG_STRING_BYTES,
            "parse_evidence accepted an argument past the hard ceilings: {ext:?}"
        );
    }
    let _ = validate_structure(&doc);

    let manifest = serialize_manifest(&build_manifest(data, &doc, NAME));
    let with = verify_bytes(data, NAME, Some(&manifest), Some(MANIFEST_NAME));
    if parse_manifest(&manifest).is_ok() {
        assert!(
            with.integrity.status == CheckStatus::Pass,
            "integrity failed against a valid manifest built for the same bytes: {:?}",
            with.errors
        );
    } else {
        assert!(
            with.integrity.status != CheckStatus::Pass,
            "integrity passed against a malformed manifest"
        );
    }
    let _ = with.to_json_bytes();

    check_try_build(data, &doc, NAME);
    if let Some(name) = &doc.capture.source.name {
        check_try_build(data, &doc, name);
    }

    let bytes = match try_serialize_evidence(&doc) {
        Ok(b) => b,
        Err(e) => panic!("a parsed evidence document does not serialize: {e}"),
    };
    match parse_evidence(&bytes) {
        Ok(back) => assert!(
            back == doc,
            "evidence changed in a serialize/parse round trip"
        ),
        Err(e) => panic!("re-serialized evidence does not parse: {e:?}"),
    }
});

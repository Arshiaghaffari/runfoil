//! Fuzzes fingerprint document parsing and comparison.
//!
//! A fingerprint that parses must be comparable with itself and equal to itself, must
//! survive a serialize/parse round trip unchanged, and is compared with the reference
//! capture's fingerprint for the same options.
#![no_main]

use libfuzzer_sys::fuzz_target;
use runfoil_compare::{
    MAX_FINGERPRINT_BYTES, compare_fingerprints, parse_fingerprint, render_fingerprint_text,
};
use runfoil_fuzz::{options_index, reference};

fuzz_target!(|data: &[u8]| {
    let Ok(fp) = parse_fingerprint(data) else {
        return;
    };
    let _ = render_fingerprint_text(&fp);
    match compare_fingerprints(&fp, &fp) {
        Ok(c) => assert!(c.equal, "a fingerprint differs from itself"),
        Err(e) => panic!("a fingerprint is not comparable with itself: {e:?}"),
    }

    let bytes = fp.to_json_bytes();
    if bytes.len() <= MAX_FINGERPRINT_BYTES {
        match parse_fingerprint(&bytes) {
            Ok(back) => assert!(
                back == fp,
                "fingerprint changed in a serialize/parse round trip"
            ),
            Err(e) => panic!("re-serialized fingerprint does not parse: {e:?}"),
        }
    }

    let reference_fp = &reference().fingerprints[options_index(&fp.options)];
    if let Ok(c) = compare_fingerprints(&fp, reference_fp) {
        assert!(c.equal == (fp.fingerprint == reference_fp.fingerprint));
    }
});

//! Fuzzes baseline parsing, content verification, inspection and comparison.
//!
//! A baseline that parses is content-checked and inspected (both must agree), must survive
//! a serialize/parse round trip unchanged, and is compared with the reference capture
//! normalized with the baseline's own options. A comparison may succeed only for a
//! baseline whose content verifies (a tampered baseline is never used).
#![no_main]

use libfuzzer_sys::fuzz_target;
use runfoil_compare::{
    MAX_BASELINE_BYTES, compare_normalized, inspect, parse_baseline, render_comparison_text,
    render_inspection_text, verify_content,
};
use runfoil_fuzz::{options_index, reference};

fuzz_target!(|data: &[u8]| {
    let Ok(b) = parse_baseline(data) else {
        return;
    };
    let content = verify_content(&b);
    let inspection = inspect(&b);
    assert!(
        content.is_ok() == inspection.is_ok(),
        "verify_content and inspect disagree"
    );
    if let Ok(i) = &inspection {
        let _ = i.to_json_bytes();
        let _ = render_inspection_text(i, 20);
    }

    let bytes = b.to_json_bytes();
    if bytes.len() <= MAX_BASELINE_BYTES {
        match parse_baseline(&bytes) {
            Ok(back) => assert!(
                back == b,
                "baseline changed in a serialize/parse round trip"
            ),
            Err(e) => panic!("re-serialized baseline does not parse: {e:?}"),
        }
    }

    let observed = &reference().normalized[options_index(&b.options)];
    if let Ok(c) = compare_normalized(&b, observed) {
        assert!(
            content.is_ok(),
            "a baseline whose content does not verify was compared"
        );
        let _ = c.to_json_bytes();
        let _ = render_comparison_text(&c, 20);
    }
});

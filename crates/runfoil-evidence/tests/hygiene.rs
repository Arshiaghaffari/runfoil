//! Product code must not depend on demonstration names, fixtures or test markers.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;

#[test]
fn product_code_has_no_demo_or_fixture_names() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden = [
        "notewell",
        "RUNFOIL_DUMMY_SECRET",
        "fixtures/",
        "labels.json",
        "acceptance",
    ];
    let mut checked = 0;
    for entry in fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        let text = fs::read_to_string(&path).unwrap();
        for f in forbidden {
            assert!(
                !text.to_lowercase().contains(&f.to_lowercase()),
                "{} mentions {f}",
                path.display()
            );
        }
        checked += 1;
    }
    assert!(
        checked >= 8,
        "expected the crate's source files, found {checked}"
    );
}

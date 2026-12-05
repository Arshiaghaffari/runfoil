//! Product code must not know about fixtures, the demo application, the dummy secret or
//! scenario IDs; results must come from the general algorithm.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};

/// Forbidden substrings (compared case-insensitively). Assembled at run time so this file
/// does not itself contain them as literals that a broader scan could trip on.
fn forbidden() -> Vec<String> {
    vec![
        ["note", "well"].concat(),
        ["RUNFOIL_DUMMY", "_SECRET"].concat(),
        ["7f3a", "9c"].concat(),
        ["fixtures", "/"].concat(),
        ["labels", ".json"].concat(),
        ["accept", "ance"].concat(),
        ["scen", "ario"].concat(),
    ]
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn product_code_has_no_fixture_knowledge() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rust_files(&src, &mut files);
    files.sort();
    assert!(
        files.len() >= 10,
        "expected the crate sources, found {files:?}"
    );
    let words = forbidden();
    for file in &files {
        let text = fs::read_to_string(file).unwrap().to_lowercase();
        for w in &words {
            assert!(
                !text.contains(&w.to_lowercase()),
                "{} mentions a forbidden term",
                file.display()
            );
        }
    }
    let manifest = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))
        .unwrap()
        .to_lowercase();
    assert!(!manifest.contains(&words[0]));
}

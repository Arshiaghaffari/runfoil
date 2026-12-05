//! `docs/CLI_REFERENCE.md` stays in sync with the binary: every `--help` listing in it is
//! the current output, and the anchors other documents link to exist.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use common::*;

fn reference() -> String {
    std::fs::read_to_string(repo().join("docs/CLI_REFERENCE.md")).unwrap()
}

/// Help text as it appears in the reference: trailing whitespace removed from each line,
/// inside a `text` code block.
fn as_block(help: &str) -> String {
    let lines: Vec<&str> = help.trim_end().lines().map(str::trim_end).collect();
    format!("```text\n{}\n```", lines.join("\n"))
}

#[test]
fn every_help_listing_matches_the_binary() {
    let doc = reference();
    let w = Work::new();
    let paths: &[&[&str]] = &[
        &[],
        &["capture"],
        &["import", "strace"],
        &["inspect"],
        &["verify"],
        &["diagnose"],
        &["report"],
        &["export"],
        &["graph"],
        &["diff"],
        &["fingerprint"],
        &["baseline", "create"],
        &["baseline", "inspect"],
        &["baseline", "compare"],
        &["rules"],
        &["doctor"],
        &["version"],
        &["completions"],
    ];
    for path in paths {
        let mut args = path.to_vec();
        args.push("--help");
        let o = w.run(&args);
        o.expect(0);
        let block = as_block(&o.text());
        assert!(
            doc.contains(&block),
            "docs/CLI_REFERENCE.md is out of date for `runfoil {}`; expected:\n{block}",
            path.join(" ")
        );
    }
}

#[test]
fn linked_anchors_and_contracts_are_documented() {
    let doc = reference();
    for heading in [
        "### capture\n",
        "### Exit codes\n",
        "### Output files\n",
        "### SOURCE_DATE_EPOCH\n",
        "### Standard streams\n",
        "### Distinguishing outcomes\n",
        "### completions\n",
    ] {
        assert!(doc.contains(heading), "missing heading {heading:?}");
    }
    for row in [
        "| 0 | Success; no differences; verification passed |",
        "| 1 | Differences or baseline deviations found",
        "| 2 | Usage or operational error",
        "| 3 | Verification failed",
        "| 4 | Capture stopped early",
        "| 5 | Tracer unavailable, ptrace denied, or launch failed; no evidence written |",
    ] {
        assert!(doc.contains(row), "missing exit-code row {row:?}");
    }
    for needle in [
        "0600",
        "--force",
        "runfoil: ",
        "SOURCE_DATE_EPOCH",
        "capture.live.child_exit",
    ] {
        assert!(doc.contains(needle), "{needle}");
    }
    // The documentation never uses the demo application's name.
    assert!(!doc.contains(APP));
    assert!(!doc.contains(SECRET));
}

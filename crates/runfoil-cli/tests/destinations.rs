//! Output destination checks shared by every command that writes a file, and the input
//! names in load errors, through the compiled binary.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;

use common::*;

/// hunt-fs F1, retest:fs N0, hunt-cli F0: `import strace` refuses a destination the writer
/// would only reject after the work (a trailing `/`, `/.`, or a non-UTF-8 name) before the
/// input is read, also with `--force`, and never deletes a sibling `<x>.manifest.json`.
#[test]
fn import_refuses_paths_that_do_not_end_in_a_file_name() {
    let w = Work::new();
    w.write("x.manifest.json", b"keep");
    let good = fixture(GOOD);
    let good = good.to_str().unwrap();
    for out in ["newdir/", "x/", "x/.", "ev.json/.", "sub/new/"] {
        for force in [false, true] {
            let mut args = vec!["import", "strace", good, "-o", out];
            if force {
                args.push("--force");
            }
            let o = w.run(&args);
            o.expect(2).expect_class("invalid_output");
            assert!(
                o.stderr.contains("does not end in a file name"),
                "{out}: {}",
                o.stderr
            );
        }
    }
    assert_eq!(w.read("x.manifest.json"), b"keep");
    let o = w.run(&[
        OsStr::new("import"),
        OsStr::new("strace"),
        OsStr::new(good),
        OsStr::new("-o"),
        OsStr::from_bytes(b"ev\xff.json"),
    ]);
    o.expect(2).expect_class("invalid_output");
    assert!(o.stderr.contains("not valid UTF-8"), "{}", o.stderr);
    let mut entries = w.entries();
    entries.sort();
    assert_eq!(entries, ["x.manifest.json"]);
}

/// hunt-cli F2: `report`, `export`, `graph` and `baseline create` check the directory of
/// `-o` before any work, as `import strace` does (`invalid_output`, not a `write_failed`
/// after the analysis).
#[test]
fn every_output_checks_its_directory_before_the_work() {
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    for args in [
        vec!["report", "good.json", "-o", "nodir/r.md"],
        vec!["graph", "good.json", "-o", "nodir/g.json", "--force"],
        vec!["export", "good.json", "-o", "nodir/x.jsonl"],
        vec!["baseline", "create", "-o", "nodir/b.json", "good.json"],
        vec!["report", "good.json", "-o", "rdir/"],
    ] {
        let o = w.run(&args);
        o.expect(2).expect_class("invalid_output");
        assert!(o.stdout.is_empty());
        assert!(
            o.stderr.contains("does not exist") || o.stderr.contains("does not end in a file"),
            "{args:?}: {}",
            o.stderr
        );
    }
    fs::create_dir(w.path("adir")).unwrap();
    let o = w.run(&["report", "good.json", "-o", "adir", "--force"]);
    o.expect(2).expect_class("invalid_output");
    assert!(o.stderr.contains("is a directory"), "{}", o.stderr);
}

/// hunt-fs F3: `--force` never lets an output replace the evidence, the manifest, a
/// baseline or a trace that the same command reads; the bundle still verifies.
#[test]
fn force_never_replaces_an_input() {
    let w = Work::new();
    w.import_fixture(GOOD, "ok.json");
    w.import_fixture(CHANGED, "other.json");
    let o = w.run(&["baseline", "create", "-o", "b.json", "other.json"]);
    o.expect(0);
    for args in [
        vec!["report", "ok.json", "-o", "ok.json", "--force"],
        vec![
            "report",
            "ok.json",
            "--format",
            "html",
            "-o",
            "./ok.json",
            "--force",
        ],
        vec![
            "export",
            "ok.json",
            "-o",
            "ok.json.manifest.json",
            "--force",
        ],
        vec!["graph", "ok.json", "-o", "ok.json", "--force"],
        vec![
            "report",
            "ok.json",
            "--baseline",
            "b.json",
            "-o",
            "b.json",
            "--force",
        ],
        vec!["baseline", "create", "-o", "ok.json", "--force", "ok.json"],
        vec![
            "baseline",
            "create",
            "-o",
            "other.json.manifest.json",
            "--force",
            "ok.json",
            "other.json",
        ],
    ] {
        let o = w.run(&args);
        o.expect(2).expect_class("invalid_output");
        assert!(o.stderr.contains("is the input"), "{args:?}: {}", o.stderr);
        assert!(o.stdout.is_empty());
    }
    w.run(&["verify", "ok.json"]).expect(0);
    w.run(&["verify", "other.json"]).expect(0);
    w.run(&["baseline", "inspect", "b.json"]).expect(0);
    // The raw input of an import, too.
    let raw = w.write("in.strace", fixture_text(GOOD));
    let o = w.run(&[
        "import",
        "strace",
        raw.to_str().unwrap(),
        "-o",
        "in.strace",
        "--force",
    ]);
    o.expect(2).expect_class("invalid_output");
    assert_eq!(w.read("in.strace"), fixture_text(GOOD).as_bytes());
    // A different file is still replaced with --force.
    w.write("r.md", b"old");
    w.run(&["report", "ok.json", "-o", "r.md", "--force"])
        .expect(0);
    assert_ne!(w.read("r.md"), b"old");
}

/// hunt-cli F11: a refused input is named, so a command that reads several says which one
/// failed; an unreadable manifest is named by its own path.
#[test]
fn load_errors_name_the_failing_input_and_manifest() {
    let w = Work::new();
    w.import_fixture(GOOD, "good.json");
    w.import_fixture(CHANGED, "changed.json");
    let mut bytes = w.read("changed.json");
    bytes.push(b'\n');
    fs::write(w.path("changed.json"), bytes).unwrap();
    let o = w.run(&[
        "baseline",
        "create",
        "-o",
        "tb.json",
        "good.json",
        "changed.json",
    ]);
    o.expect(3).expect_class("length_mismatch");
    assert!(
        o.stderr
            .contains("evidence changed.json failed verification"),
        "{}",
        o.stderr
    );
    let o = w.run(&["diff", "good.json", "changed.json"]);
    o.expect(3);
    assert!(
        o.stderr.contains("evidence changed.json failed"),
        "{}",
        o.stderr
    );
    // No manifest.
    fs::remove_file(w.path("changed.json.manifest.json")).unwrap();
    let o = w.run(&["diff", "good.json", "changed.json"]);
    o.expect(3).expect_class("missing_manifest");
    assert!(
        o.stderr.contains("evidence changed.json has no manifest"),
        "{}",
        o.stderr
    );
    // A manifest that is a directory is named, not the evidence.
    fs::create_dir(w.path("changed.json.manifest.json")).unwrap();
    for args in [
        vec!["verify", "changed.json"],
        vec!["report", "changed.json"],
    ] {
        let o = w.run(&args);
        o.expect(2).expect_class("unreadable_input");
        assert!(
            o.stderr.contains("(changed.json.manifest.json)"),
            "{args:?}: {}",
            o.stderr
        );
    }
    fs::create_dir(w.path("m.d")).unwrap();
    let o = w.run(&["verify", "good.json", "--manifest", "m.d"]);
    o.expect(2).expect_class("unreadable_input");
    assert!(o.stderr.contains("(m.d)"), "{}", o.stderr);
}

/// hunt-cli F7: `SOURCE_DATE_EPOCH` with leading zeros is accepted by value.
#[test]
fn source_date_epoch_accepts_leading_zeros() {
    let w = Work::new();
    let good = fixture(GOOD);
    let o = w.run_env(
        &["import", "strace", good.to_str().unwrap(), "-o", "lz.json"],
        &[("SOURCE_DATE_EPOCH", Some("0001733300000"))],
    );
    o.expect(0);
    assert_eq!(
        w.read_json("lz.json")["capture"]["created_at"],
        "2024-12-04T08:13:20Z"
    );
}

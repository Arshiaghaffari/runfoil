//! doctor, version, completions and rules through the compiled binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use common::*;

#[test]
fn doctor_always_exits_0_and_reports_readiness() {
    let w = Work::new();
    let o = w.run(&["doctor", "--format", "json"]);
    o.expect(0);
    let d = o.json();
    assert_eq!(d["format"], "runfoil-doctor");
    assert_eq!(d["format_version"], 1);
    assert_eq!(d["offline_analysis_supported"], true);
    assert_eq!(d["host_settings_changed"], false);
    let status = d["capture"]["status"].as_str().unwrap();
    assert!(
        ["ready", "degraded", "unavailable"].contains(&status),
        "{status}"
    );
    if status != "ready" {
        assert!(!d["capture"]["reasons"].as_array().unwrap().is_empty());
    }
    assert!(d["probe"]["os"].is_string());

    let o = w.run(&["doctor"]);
    o.expect(0);
    assert_no_ansi(&o.stdout);
    assert!(o.text().contains("live capture"));
    assert!(o.text().contains("host settings     not changed"));

    // A tracer that does not exist is reported, not an error.
    let o = w.run(&["doctor", "--strace", "/nonexistent", "--format", "json"]);
    o.expect(0);
    let d = o.json();
    assert_eq!(d["capture"]["status"], "unavailable");
    assert_eq!(d["probe"]["usable"], false);
    let o = w.run(&["doctor", "--strace", "/nonexistent"]);
    o.expect(0);
    assert!(o.text().contains("UNAVAILABLE"));
    assert!(w.entries().is_empty());
}

#[cfg(unix)]
#[test]
fn doctor_with_a_fake_tracer() {
    use std::os::unix::fs::PermissionsExt;
    let w = Work::new();
    let p = w.write(
        "fake-strace",
        "#!/bin/sh\necho 'strace -- version 6.8 (fake)'\nexit 0\n",
    );
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    // Retry while a concurrent fork briefly holds the fresh file open for writing.
    let mut o = w.run(&[
        "doctor",
        "--strace",
        p.to_str().unwrap(),
        "--format",
        "json",
    ]);
    for _ in 0..50 {
        if o.json()["probe"]["version"].is_string() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        o = w.run(&[
            "doctor",
            "--strace",
            p.to_str().unwrap(),
            "--format",
            "json",
        ]);
    }
    o.expect(0);
    let d = o.json();
    assert!(d["probe"]["version"].as_str().unwrap().contains("6.8"));
    assert_eq!(d["probe"]["path"], p.to_str().unwrap());
    if !cfg!(target_os = "linux") {
        assert_eq!(d["capture"]["status"], "unavailable");
    }
}

#[test]
fn version_command_lists_formats() {
    let w = Work::new();
    let o = w.run(&["version", "--format", "json"]);
    o.expect(0);
    let v = o.json();
    assert_eq!(v["format"], "runfoil-version");
    assert_eq!(v["tool"]["name"], "runfoil");
    assert_eq!(v["tool"]["version"], runfoil_core::version::TOOL_VERSION);
    for (name, version) in [
        ("runfoil-evidence", 1),
        ("runfoil-manifest", 1),
        ("runfoil-verify", 1),
        ("runfoil-diagnosis", 1),
        ("runfoil-report", 1),
        ("runfoil-diff", 1),
        ("runfoil-graph", 1),
        ("runfoil-fingerprint", 1),
        ("runfoil-baseline", 1),
        ("runfoil-rules", 1),
    ] {
        assert_eq!(v["formats"][name], version, "{name}");
    }
    assert_eq!(v["export_schema"], "runfoil-export/1");
    assert_eq!(v["manifest_digest_algorithm"], "sha256");
    assert_eq!(v["capture_id_profile"], "runfoil-capture-id/1");
    let o = w.run(&["version"]);
    o.expect(0);
    assert!(
        o.text()
            .contains("capture ID profile:     runfoil-capture-id/1\n")
    );
    assert!(o.text().starts_with(&format!(
        "runfoil {}\n",
        runfoil_core::version::TOOL_VERSION
    )));
    assert!(o.text().contains("runfoil-evidence/1"));
}

#[test]
fn completions_for_every_shell() {
    let w = Work::new();
    for (shell, marker) in [
        ("bash", "_runfoil()"),
        ("zsh", "#compdef runfoil"),
        ("fish", "complete -c runfoil"),
    ] {
        let o = w.run(&["completions", shell]);
        o.expect(0);
        assert!(o.stderr.is_empty(), "{shell}: {}", o.stderr);
        assert_no_ansi(&o.stdout);
        let text = o.text();
        assert!(text.contains(marker), "{shell}");
        for cmd in ["capture", "verify", "baseline", "completions"] {
            assert!(text.contains(cmd), "{shell} lacks {cmd}");
        }
        // Deterministic.
        assert_eq!(w.run(&["completions", shell]).stdout, o.stdout);
    }
}

#[test]
fn rules_text_lists_every_rule() {
    let w = Work::new();
    let json = w.run(&["rules", "--format", "json"]).json();
    let o = w.run(&["rules"]);
    o.expect(0);
    assert_no_ansi(&o.stdout);
    let text = o.text();
    for r in json["rules"].as_array().unwrap() {
        assert!(text.contains(r["id"].as_str().unwrap()));
    }
}

#[test]
fn closed_stdout_is_not_an_error() {
    use std::process::{Command, Stdio};
    let w = Work::new();
    w.import_fixture(GOOD, "e.json");
    for args in [&["export", "e.json"][..], &["report", "e.json"], &["rules"]] {
        let mut child = Command::new(bin())
            .args(args)
            .current_dir(w.dir.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        drop(child.stdout.take());
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0), "{args:?}");
    }
}

/// FS-5: a lookup error other than "not found" on an output path is reported before any
/// work is done, instead of being taken for "absent".
#[test]
fn output_lookup_errors_are_reported_early() {
    let w = Work::new();
    w.import_fixture(GOOD, "e.json");
    w.write("plain", b"x");
    let o = w.run(&["report", "e.json", "-o", "plain/r.md"]);
    o.expect_operational().expect_class("invalid_output");
    // The destination checks name the cause: the directory of the path is a file.
    assert!(
        o.stderr.contains("its directory plain is not a directory"),
        "{}",
        o.stderr
    );
    let long = "a".repeat(300);
    let o = w.run(&["report", "e.json", "-o", &long]);
    o.expect_operational().expect_class("invalid_output");
}

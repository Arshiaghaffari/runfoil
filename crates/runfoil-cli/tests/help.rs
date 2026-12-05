//! Help, usage errors and missing inputs for every command, through the compiled binary.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, missing_docs)]

mod common;

use common::*;

/// (command path, words its --help must mention).
const HELP: &[(&[&str], &[&str])] = &[
    (
        &["capture"],
        &[
            "--output",
            "-o",
            "--timeout",
            "--max-trace-bytes",
            "--strace",
            "--force",
            "--redact-home",
            "PROGRAM",
        ],
    ),
    (&["import"], &["strace"]),
    (
        &["import", "strace"],
        &[
            "INPUT",
            "--output",
            "--force",
            "--redact-home",
            "--max-input-bytes",
            "--max-events",
            "--max-line-bytes",
        ],
    ),
    (
        &["inspect"],
        &[
            "EVIDENCE",
            "--format",
            "--event",
            "--source",
            "--manifest",
            "--allow-unverified",
        ],
    ),
    (&["verify"], &["EVIDENCE", "--manifest", "--format"]),
    (
        &["diagnose"],
        &["EVIDENCE", "--format", "--manifest", "--allow-unverified"],
    ),
    (
        &["report"],
        &[
            "EVIDENCE",
            "--format",
            "markdown",
            "html",
            "--baseline",
            "--output",
            "--force",
            "--manifest",
            "--allow-unverified",
        ],
    ),
    (
        &["export"],
        &[
            "EVIDENCE",
            "--format",
            "jsonl",
            "--output",
            "--force",
            "--manifest",
            "--allow-unverified",
        ],
    ),
    (
        &["graph"],
        &[
            "EVIDENCE",
            "--format",
            "dot",
            "--output",
            "--force",
            "--manifest",
            "--allow-unverified",
        ],
    ),
    (
        &["diff"],
        &[
            "LEFT",
            "RIGHT",
            "--format",
            "--keep-temp-paths",
            "--count-multiplicity",
            "--left-manifest",
            "--right-manifest",
            "--allow-unverified",
        ],
    ),
    (
        &["fingerprint"],
        &[
            "EVIDENCE",
            "--compare",
            "--compare-manifest",
            "--format",
            "--keep-temp-paths",
            "--count-multiplicity",
            "--manifest",
            "--allow-unverified",
        ],
    ),
    (&["baseline"], &["create", "inspect", "compare"]),
    (
        &["baseline", "create"],
        &[
            "--output",
            "EVIDENCE",
            "--name",
            "--force",
            "--keep-temp-paths",
            "--count-multiplicity",
        ],
    ),
    (&["baseline", "inspect"], &["BASELINE", "--format"]),
    (
        &["baseline", "compare"],
        &[
            "BASELINE",
            "EVIDENCE",
            "--format",
            "--manifest",
            "--allow-unverified",
        ],
    ),
    (&["rules"], &["--format"]),
    (&["doctor"], &["--format", "--strace"]),
    (&["version"], &["--format"]),
    (&["completions"], &["bash", "zsh", "fish"]),
];

#[test]
fn every_command_has_help_that_mentions_its_options() {
    let w = Work::new();
    for (path, words) in HELP {
        let mut args: Vec<&str> = path.to_vec();
        args.push("--help");
        let o = w.run(&args);
        o.expect(0);
        assert!(o.stderr.is_empty(), "{path:?}: {}", o.stderr);
        assert_no_ansi(&o.stdout);
        let text = o.text();
        assert!(text.contains("Usage: runfoil"), "{path:?}: {text}");
        for word in *words {
            assert!(text.contains(word), "{path:?} help lacks {word}:\n{text}");
        }
    }
}

#[test]
fn top_level_help_lists_every_command_and_exit_codes() {
    let w = Work::new();
    let o = w.run(&["--help"]);
    o.expect(0);
    let text = o.text();
    for cmd in [
        "capture",
        "import",
        "inspect",
        "verify",
        "diagnose",
        "report",
        "export",
        "graph",
        "diff",
        "fingerprint",
        "baseline",
        "rules",
        "doctor",
        "version",
        "completions",
    ] {
        assert!(text.contains(cmd), "{cmd}");
    }
    assert!(text.contains("Exit codes:"));
    assert!(text.contains("5  tracer unavailable"));
    let o = w.run(&["help", "verify"]);
    o.expect(0);
    assert!(o.text().contains("--manifest"));
}

#[test]
fn version_flag() {
    let w = Work::new();
    let o = w.run(&["--version"]);
    o.expect(0);
    assert_eq!(
        o.text().trim(),
        format!("runfoil {}", runfoil_core::version::TOOL_VERSION)
    );
}

#[test]
fn usage_errors_exit_2_with_prefixed_stderr_and_empty_stdout() {
    let w = Work::new();
    let cases: &[&[&str]] = &[
        &[],
        &["no-such-command"],
        &["verify"],
        &["verify", "a", "b"],
        &["import"],
        &["import", "strace"],
        &["import", "strace", "in.strace"],
        &["capture", "-o", "e.json"],
        &["capture", "-o", "e.json", "/bin/true"],
        &[
            "capture",
            "-o",
            "e.json",
            "--timeout",
            "0",
            "--",
            "/bin/true",
        ],
        &["inspect", "e.json", "--source", "raw"],
        &["inspect", "e.json", "--format", "yaml"],
        &["report", "e.json", "--format", "pdf"],
        &["report", "e.json", "--force"],
        &["export", "e.json", "--format", "csv"],
        &["graph", "e.json", "--format", "svg"],
        &["diff", "a.json"],
        &["fingerprint", "e.json", "--compare-manifest", "m"],
        &["baseline"],
        &["baseline", "create", "-o", "b.json"],
        &["baseline", "compare", "b.json"],
        &["rules", "--format", "yaml"],
        &["doctor", "--format", "xml"],
        &["version", "--format", "yaml"],
        &["completions"],
        &["completions", "powershell"],
    ];
    for args in cases {
        let o = w.run(args);
        o.expect_operational();
        o.expect_class("usage");
        assert_stderr_prefixed(&o.stderr);
    }
    // Nothing was created by any failed invocation.
    assert!(w.entries().is_empty(), "{:?}", w.entries());
}

#[test]
fn missing_inputs_exit_2_with_message_and_empty_stdout() {
    let w = Work::new();
    let cases: &[&[&str]] = &[
        &["import", "strace", "missing.strace", "-o", "e.json"],
        &["inspect", "missing.json"],
        &["inspect", "missing.json", "--format", "json"],
        &["verify", "missing.json"],
        &["verify", "missing.json", "--format", "json"],
        &["diagnose", "missing.json"],
        &["diagnose", "missing.json", "--format", "json"],
        &["report", "missing.json"],
        &["report", "missing.json", "--format", "json"],
        &["export", "missing.json"],
        &["graph", "missing.json"],
        &["graph", "missing.json", "--format", "dot"],
        &["diff", "missing-a.json", "missing-b.json"],
        &["fingerprint", "missing.json"],
        &["baseline", "create", "-o", "b.json", "missing.json"],
        &["baseline", "inspect", "missing.json"],
        &["baseline", "compare", "missing-b.json", "missing.json"],
    ];
    for args in cases {
        let o = w.run(args);
        o.expect_operational();
        o.expect_class("unreadable_input");
        assert_stderr_prefixed(&o.stderr);
    }
    assert!(w.entries().is_empty(), "{:?}", w.entries());
}

#[test]
fn directories_are_not_inputs() {
    let w = Work::new();
    std::fs::create_dir(w.path("d")).unwrap();
    for args in [
        vec!["import", "strace", "d", "-o", "e.json"],
        vec!["verify", "d"],
        vec!["diagnose", "d"],
        vec!["baseline", "inspect", "d"],
    ] {
        w.run(&args)
            .expect_operational()
            .expect_class("unreadable_input");
    }
}

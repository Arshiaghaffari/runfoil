//! Privacy: secrets in the program's argument vector, in the trace and in tracer messages
//! never reach the evidence, the diagnostics or error messages.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{FakeSpec, SECRET, trace_exit};
use runfoil_capture::{CaptureError, MAX_ARGV_ELEMENT_BYTES, MAX_ARGV_ELEMENTS};

fn trace_with_secret_argv() -> String {
    format!(
        "500  1733300000.000001 execve(\"/usr/bin/prog\", [\"prog\", \"--password\", \"{SECRET}\", \"--token={SECRET}\"], 0x7ffd0000 /* 3 vars */) = 0 <0.000100>\n\
         500  1733300000.000100 write(1</dev/pts/0>, \"token={SECRET}\\n\", 34) = 34 <0.000010>\n\
         500  1733300000.000200 exit_group(0) = ?\n\
         500  1733300000.000300 +++ exited with 0 +++\n"
    )
}

#[test]
fn argv_and_trace_secrets_are_redacted() {
    let token_arg = format!("--token={SECRET}");
    let url_arg = format!("https://user:{SECRET}@example.invalid/x");
    let fake = FakeSpec::canned(trace_with_secret_argv(), 0).build();
    let opts = fake.options(
        "prog",
        &["--password", SECRET, &token_arg, &url_arg, "café", "plain"],
    );
    let out = fake.run(&opts).unwrap();
    let bytes = runfoil_evidence::serialize_evidence(&out.document);
    let text = String::from_utf8(bytes).unwrap();
    assert!(!text.contains(SECRET), "secret persisted");
    let live = out.document.capture.live.as_ref().unwrap();
    assert_eq!(live.argv[0], "prog");
    assert_eq!(live.argv[1], "--password");
    assert_eq!(live.argv[2], "[REDACTED]");
    assert!(!live.argv[3].contains(SECRET));
    assert!(!live.argv[4].contains(SECRET));
    assert_eq!(live.argv[5], "café");
    assert_eq!(live.argv[6], "plain");
    assert!(out.document.capture.redaction.redacted_values >= 3);
    // The tracer saw the real arguments: redaction applies to what Runfoil records only.
    assert!(fake.received_argv().iter().any(|a| a == SECRET));
}

#[test]
fn non_ascii_secret_argv_does_not_panic_and_is_redacted() {
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let pw = format!("--password=ü{SECRET}");
    let out = fake.run(&fake.options("prögram", &[&pw, "ß"])).unwrap();
    let text = String::from_utf8(runfoil_evidence::serialize_evidence(&out.document)).unwrap();
    assert!(!text.contains(SECRET));
    let live = out.document.capture.live.as_ref().unwrap();
    assert_eq!(live.argv[0], "prögram");
    assert_eq!(live.argv[2], "ß");
}

#[test]
fn tracer_messages_are_redacted_in_diagnostics_and_errors() {
    let mut spec = FakeSpec::canned(trace_exit(0), 0);
    spec.body = format!("echo 'strace: config password={SECRET}' >&2\n{}", spec.body);
    let fake = spec.build();
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert_eq!(out.tracer_diagnostics.len(), 1);
    assert!(!out.tracer_diagnostics[0].contains(SECRET));

    // A launch failure whose tracer message quotes a secret-bearing program name.
    let fake = FakeSpec {
        body: "echo \"strace: Can't stat '$1': No such file or directory\" >&2\nexit 1".into(),
        ..FakeSpec::default()
    }
    .build();
    let prog = format!("/opt/x?token={SECRET}");
    let e = fake.run(&fake.options(&prog, &[])).unwrap_err();
    assert!(matches!(e, CaptureError::LaunchFailed { .. }));
    assert!(!e.to_string().contains(SECRET), "{e}");
    assert!(!e.tracer_diagnostics().iter().any(|l| l.contains(SECRET)));
}

#[test]
fn oversized_argument_vectors_are_bounded() {
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let many: Vec<String> = (0..MAX_ARGV_ELEMENTS + 10)
        .map(|i| format!("a{i}"))
        .collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let out = fake.run(&fake.options("prog", &refs)).unwrap();
    let argv = &out.document.capture.live.as_ref().unwrap().argv;
    assert_eq!(argv.len(), MAX_ARGV_ELEMENTS + 1);
    assert_eq!(
        argv.last().unwrap(),
        "[runfoil: 11 more arguments not recorded]"
    );
    // The program still received every argument.
    assert_eq!(fake.received_argv().len(), 10 + MAX_ARGV_ELEMENTS + 11);
}

/// Core CR2 (RP-9 for live capture): an argument longer than the per-element bound is cut
/// by Runfoil before redaction. The cut removes the `@` that ends a URL's user-info and the
/// tail of a token, so only the tail rules for cut text can find these secrets; the
/// capture marks cut elements so the importer applies them.
#[test]
fn secrets_in_arguments_cut_at_the_element_bound_are_redacted() {
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let pad = "x".repeat(MAX_ARGV_ELEMENT_BYTES);
    // The password runs past the bound, so the kept text has no `@`.
    let url = format!("https://alice:{SECRET}{pad}@example.invalid/repo.git");
    // A GitHub-style token whose tail is cut: too short for the full token shape.
    let token = format!(
        "{} ghp_{SECRET}{pad}",
        "y".repeat(MAX_ARGV_ELEMENT_BYTES - 21)
    );
    let out = fake
        .run(&fake.options("git", &["clone", &url, &token, "short"]))
        .unwrap();
    let text = String::from_utf8(runfoil_evidence::serialize_evidence(&out.document)).unwrap();
    // The cut keeps only a prefix of the marker; no part of it may remain.
    assert!(
        !text.contains(&SECRET[..12]),
        "secret persisted from a cut argument"
    );
    let live = out.document.capture.live.as_ref().unwrap();
    assert_eq!(live.argv[0], "git");
    assert_eq!(live.argv[1], "clone");
    assert_eq!(live.argv[2], "https://alice:[REDACTED]");
    assert!(live.argv[3].starts_with("yyyy"), "{}", &live.argv[3][..8]);
    assert!(live.argv[3].ends_with("[REDACTED]"));
    assert!(live.argv[3].len() <= MAX_ARGV_ELEMENT_BYTES);
    assert_eq!(live.argv[4], "short");
    // An element that fits is not treated as cut: the same text, whole, is kept.
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let out = fake
        .run(&fake.options("prog", &["https://alice:visible"]))
        .unwrap();
    let live = out.document.capture.live.as_ref().unwrap();
    assert_eq!(live.argv[1], "https://alice:visible");
}

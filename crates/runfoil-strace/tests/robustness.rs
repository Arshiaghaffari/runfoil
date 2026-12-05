//! Robustness: malformed and binary input, CRLF, empty input, non-ASCII text, reader
//! failures, large inputs and property tests.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::io::{self, Read};
use std::time::{Duration, Instant};

use common::{SECRET, check_invariants, import, import_with};
use proptest::prelude::*;
use runfoil_core::digest::sha256_hex;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{
    Arg, CaptureCompleteness, Outcome, ParseCompleteness, ParseQuality, StopReason,
};
use runfoil_strace::{ImportError, ImportOptions, import_bytes, import_reader};

#[test]
fn empty_input() {
    let doc = import("");
    assert_eq!(doc.accounting.input_lines, 0);
    assert_eq!(doc.accounting.bytes_read, 0);
    assert_eq!(doc.capture.source.sha256, sha256_hex(b""));
    assert_eq!(
        doc.capture.completeness.capture,
        CaptureCompleteness::Unknown
    );
    assert_eq!(doc.capture.completeness.parse, ParseCompleteness::Complete);
    assert_eq!(
        doc.capture.completeness.reasons,
        vec!["no_events".to_string()]
    );
    assert!(!doc.accounting.truncated);
}

#[test]
fn blank_lines_and_final_line_without_newline() {
    let doc = import("\n  \n\t\ngetpid() = 1");
    assert_eq!(doc.accounting.input_lines, 4);
    assert_eq!(doc.accounting.blank_lines, 3);
    assert_eq!(doc.events.len(), 1);
    assert_eq!(doc.events[0].source[0].line, 4);
}

#[test]
fn crlf_input_parses_like_lf() {
    let lf = "1 getpid() = 1\n1 +++ exited with 0 +++\n";
    let crlf = lf.replace('\n', "\r\n");
    let a = import(lf);
    let b = import(&crlf);
    assert_eq!(a.events.len(), b.events.len());
    for (x, y) in a.events.iter().zip(&b.events) {
        assert_eq!((&x.name, x.outcome, &x.args), (&y.name, y.outcome, &y.args));
    }
    assert_eq!(b.events[1].source[0].byte_start, 16);
    assert_eq!(b.capture.completeness.parse, ParseCompleteness::Complete);
}

#[test]
fn malformed_lines_are_counted_with_fixed_warnings() {
    let marker = SECRET;
    let text = format!(
        "this is not strace {marker}\n<<<>>>\n--- broken\n+++ exited with x +++\n1 getpid() = 1\n"
    );
    let doc = import(&text);
    assert_eq!(doc.accounting.lines_malformed, 4);
    assert_eq!(doc.events.len(), 1);
    assert_eq!(doc.capture.completeness.parse, ParseCompleteness::Partial);
    assert!(
        doc.capture
            .completeness
            .reasons
            .contains(&"malformed_lines".to_string())
    );
    let json = serde_json::to_string(&doc).unwrap();
    assert!(!json.contains(marker), "warnings never carry input text");
    assert!(doc.warnings.iter().all(|w| w.code == "malformed_line"));
    assert_eq!(doc.warnings[0].line, Some(1));
}

#[test]
fn binary_garbage_never_panics() {
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut bytes = Vec::with_capacity(1 << 20);
    for _ in 0..(1 << 20) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.push((state >> 24) as u8);
    }
    let doc = import_bytes(&bytes, &ImportOptions::default());
    check_invariants(&doc);
    assert_eq!(doc.accounting.bytes_read, bytes.len() as u64);
    assert_eq!(doc.capture.source.sha256, sha256_hex(&bytes));
}

#[test]
fn invalid_utf8_inside_and_outside_strings() {
    let mut text = b"1 openat(AT_FDCWD, \"/tmp/\\377\\376x\", O_RDONLY) = -1 ENOENT (No such file or directory)\n".to_vec();
    text.extend_from_slice(b"1 getpid(\xff\xfe) = 1\n1 \xc3\x28 garbage\n");
    let doc = import_with(&text, ParseLimits::default());
    let e = &doc.events[0];
    assert_eq!(
        e.args[1],
        Arg::Bytes {
            hex: "2f746d702ffffe78".into(),
            truncated: false
        }
    );
    assert_eq!(e.outcome, Outcome::Failed);
    assert_eq!(doc.events.len(), 2);
    assert!(matches!(&doc.events[1].args[0], Arg::Expr { .. }));
    assert_eq!(doc.accounting.lines_malformed, 1);
}

#[test]
fn non_ascii_text_is_redacted_without_panicking() {
    // Regression: core's token-shape redaction panics on non-ASCII text; the importer
    // escapes such text around redaction.
    let text = format!(
        concat!(
            "1 openat(AT_FDCWD, \"/home/josé/naïve.txt\", O_RDONLY) = 3</home/josé/naïve.txt>\n",
            "1 write(1, \"héllo wörld\", 13) = 13\n",
            "1 execve(\"/usr/bin/ünï\", [\"ünï\", \"--password\", \"sécret-{secret}\", \"tök=☃\"], [\"HOME=/home/josé\"]) = 0\n",
            "1 connect(3, {{sa_family=AF_UNIX, sun_path=\"/run/ü\\377.sock\"}}, 110) = 0\n",
            "1 frob(\"token=ü{secret}\", \"Authorization: Bearer é{secret}\") = -1 EPERM (Opération non permise)\n",
        ),
        secret = SECRET
    );
    let doc = import(&text);
    let json = serde_json::to_string(&doc).unwrap();
    assert!(!json.contains(SECRET));
    let open = &doc.events[0];
    assert_eq!(
        open.args[1],
        Arg::Str {
            v: "/home/josé/naïve.txt".into(),
            truncated: false
        }
    );
    assert_eq!(
        open.ret.as_ref().unwrap().fd_path.as_deref(),
        Some("/home/josé/naïve.txt")
    );
    let write = &doc.events[1];
    assert_eq!(
        write.args[1],
        Arg::Redacted {
            reason: "payload".into(),
            len: Some("héllo wörld".len() as u64)
        }
    );
    let exec = &doc.events[2];
    match &exec.args[1] {
        Arg::Array { v, .. } => {
            assert_eq!(
                v[0],
                Arg::Str {
                    v: "ünï".into(),
                    truncated: false
                }
            );
            assert_eq!(
                v[2],
                Arg::Str {
                    v: "[REDACTED]".into(),
                    truncated: false
                }
            );
            assert_eq!(
                v[3],
                Arg::Str {
                    v: "tök=☃".into(),
                    truncated: false
                }
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(doc.processes[0].executable.as_deref(), Some("/usr/bin/ünï"));
    match &doc.events[3].args[1] {
        Arg::Struct { v, .. } => assert!(matches!(v[1].v, Arg::Bytes { .. })),
        other => panic!("{other:?}"),
    }
    let frob = &doc.events[4];
    assert!(frob.redacted);
    assert_eq!(
        frob.ret.as_ref().unwrap().errno_text.as_deref(),
        Some("Opération non permise")
    );
}

#[test]
fn warnings_and_metadata_never_contain_input_text() {
    let text =
        format!("1 {SECRET}(\"x\n2 <... {SECRET} resumed>) = 0\n3 read(0,  <unfinished ...>\n");
    let doc = import(&text);
    for w in &doc.warnings {
        assert!(!w.message.contains(SECRET));
        assert!(!w.code.contains(SECRET));
    }
}

struct FailAfter {
    data: Vec<u8>,
    pos: usize,
    fail_at: usize,
    interrupts: u32,
}

impl Read for FailAfter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.interrupts > 0 {
            self.interrupts -= 1;
            return Err(io::Error::new(io::ErrorKind::Interrupted, "again"));
        }
        if self.pos >= self.fail_at {
            return Err(io::Error::other("disk on fire"));
        }
        let end = (self.pos + 7).min(self.fail_at).min(self.data.len());
        let n = (end - self.pos).min(buf.len());
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

#[test]
fn read_error_before_any_input_is_an_error() {
    let r = FailAfter {
        data: b"getpid() = 1\n".to_vec(),
        pos: 0,
        fail_at: 0,
        interrupts: 3,
    };
    let err = import_reader(r, None, &ImportOptions::default()).unwrap_err();
    assert!(matches!(err, ImportError::Read(_)));
    assert!(err.to_string().contains("cannot read strace input"));
}

#[test]
fn read_error_after_input_yields_partial_document() {
    let data = b"1 getpid() = 1\n1 getpid() = 2\n".to_vec();
    let fail_at = 20; // inside the second line
    let r = FailAfter {
        data: data.clone(),
        pos: 0,
        fail_at,
        interrupts: 2,
    };
    let doc = import_reader(r, Some(data.len() as u64), &ImportOptions::default()).unwrap();
    check_invariants(&doc);
    assert_eq!(doc.accounting.stop_reason, StopReason::ReadError);
    assert!(doc.accounting.truncated);
    assert_eq!(doc.accounting.bytes_read, fail_at as u64);
    assert_eq!(doc.capture.source.sha256, sha256_hex(&data[..fail_at]));
    assert_eq!(doc.events.len(), 1);
    assert_eq!(doc.accounting.lines_dropped, 1);
    assert!(
        doc.capture
            .completeness
            .reasons
            .contains(&"read_error".to_string())
    );
    assert_eq!(
        doc.capture.completeness.capture,
        CaptureCompleteness::Partial
    );
}

/// Serves `data`, then answers every further read with the next scripted result (an
/// `Interrupted` error, another error, or end of input), repeating the last one.
struct ThenScript {
    data: Vec<u8>,
    pos: usize,
    script: Vec<io::ErrorKind>,
    probes: usize,
}

impl Read for ThenScript {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.data.len() {
            let n = (self.data.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        let step = self.script.get(self.probes).or(self.script.last()).copied();
        self.probes += 1;
        match step {
            Some(io::ErrorKind::UnexpectedEof) | None => Ok(0),
            Some(kind) => Err(io::Error::new(kind, "scripted")),
        }
    }
}

fn import_exactly_at_limit(
    script: Vec<io::ErrorKind>,
) -> (runfoil_core::model::EvidenceDocument, usize) {
    let data = b"1 getpid() = 1\n".to_vec();
    let opts = ImportOptions {
        limits: ParseLimits {
            max_input_bytes: data.len() as u64,
            ..ParseLimits::default()
        },
        ..ImportOptions::default()
    };
    let mut r = ThenScript {
        data,
        pos: 0,
        script,
        probes: 0,
    };
    // The size is unknown (a pipe), so reaching the limit makes the importer probe for more.
    let doc = import_reader(&mut r, None, &opts).unwrap();
    check_invariants(&doc);
    assert_eq!(doc.events.len(), 1);
    (doc, r.probes)
}

#[test]
fn probe_after_the_input_limit_retries_interrupted_reads() {
    // Interrupted probes are retried; end of input then means nothing was cut off.
    let (doc, probes) = import_exactly_at_limit(vec![
        io::ErrorKind::Interrupted,
        io::ErrorKind::Interrupted,
        io::ErrorKind::UnexpectedEof,
    ]);
    assert_eq!(probes, 3);
    assert_eq!(doc.accounting.stop_reason, StopReason::Eof);
    assert!(!doc.accounting.truncated);
}

#[test]
fn probe_error_after_the_input_limit_reports_truncation() {
    // A failing probe cannot tell whether input remained: truncation is reported.
    let (doc, probes) = import_exactly_at_limit(vec![io::ErrorKind::Other]);
    assert_eq!(probes, 1);
    assert_eq!(doc.accounting.stop_reason, StopReason::LimitMaxInputBytes);
    assert!(doc.accounting.truncated);
    assert_eq!(doc.accounting.lines_dropped, 0);
    // So does a probe that is interrupted on every retry.
    let (doc, probes) = import_exactly_at_limit(vec![io::ErrorKind::Interrupted]);
    assert_eq!(probes, 1024);
    assert_eq!(doc.accounting.stop_reason, StopReason::LimitMaxInputBytes);
}

#[test]
fn known_input_size_over_the_limit_needs_no_probe() {
    let data = b"1 getpid() = 1\n2 getpid() = 2\n".to_vec();
    let opts = ImportOptions {
        limits: ParseLimits {
            max_input_bytes: 15,
            ..ParseLimits::default()
        },
        ..ImportOptions::default()
    };
    let mut r = ThenScript {
        data: data[..15].to_vec(),
        pos: 0,
        script: vec![io::ErrorKind::Other],
        probes: 0,
    };
    let doc = import_reader(&mut r, Some(data.len() as u64), &opts).unwrap();
    check_invariants(&doc);
    assert_eq!(r.probes, 0);
    assert_eq!(doc.accounting.stop_reason, StopReason::LimitMaxInputBytes);
    assert_eq!(doc.accounting.input_bytes, Some(data.len() as u64));
}

#[test]
fn read_error_after_complete_lines_keeps_them_and_drops_nothing() {
    // The error falls exactly on a line boundary: no partial line is dropped.
    let data = b"1 getpid() = 1\n1 getpid() = 2\n".to_vec();
    let r = FailAfter {
        data: data.clone(),
        pos: 0,
        fail_at: 15,
        interrupts: 0,
    };
    let doc = import_reader(r, None, &ImportOptions::default()).unwrap();
    check_invariants(&doc);
    assert_eq!(doc.accounting.stop_reason, StopReason::ReadError);
    assert_eq!(doc.accounting.lines_dropped, 0);
    assert_eq!(doc.accounting.input_lines, 1);
    assert_eq!(doc.events.len(), 1);
    assert!(
        doc.warnings
            .iter()
            .any(|w| w.code == "read_error" && w.line.is_none())
    );
}

struct Trickle<'a>(&'a [u8]);

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match (self.0.split_first(), buf.first_mut()) {
            (Some((b, rest)), Some(slot)) => {
                *slot = *b;
                self.0 = rest;
                Ok(1)
            }
            _ => Ok(0),
        }
    }
}

#[test]
fn byte_at_a_time_reader_matches_bytes_import() {
    let text = "1 wait4(2,  <unfinished ...>\r\n2 +++ exited with 0 +++\n1 <... wait4 resumed>NULL, 0, NULL) = 2\nbad\n";
    let a = import_reader(
        Trickle(text.as_bytes()),
        Some(text.len() as u64),
        &ImportOptions::default(),
    )
    .unwrap();
    let b = import_bytes(text.as_bytes(), &ImportOptions::default());
    assert_eq!(a, b);
}

fn generated(lines: usize) -> String {
    let mut s = String::with_capacity(lines * 90);
    for i in 0..lines {
        let task = 1000 + (i % 7) as u32;
        let ts = format!("{}.{:06}", 1_733_300_000 + i / 1_000_000, i % 1_000_000);
        match i % 5 {
            0 => s.push_str(&format!("{task}  {ts} openat(AT_FDCWD, \"/tmp/f{i}\", O_RDONLY|O_CLOEXEC) = 3</tmp/f{i}> <0.000010>\n")),
            1 => s.push_str(&format!("{task}  {ts} read(3</tmp/f{i}>, \"data\\n\", 4096) = 5 <0.000004>\n")),
            2 => s.push_str(&format!("{task}  {ts} close(3</tmp/f{i}>) = 0 <0.000002>\n")),
            3 => s.push_str(&format!("{task}  {ts} newfstatat(AT_FDCWD, \"/nope{i}\", 0x7ffd, 0) = -1 ENOENT (No such file or directory) <0.000003>\n")),
            _ => s.push_str(&format!("{task}  {ts} futex(0x7f, FUTEX_WAKE_PRIVATE, 1) = 0 <0.000001>\n")),
        }
    }
    s
}

#[test]
fn large_generated_input_completes_quickly() {
    let text = generated(200_000);
    let start = Instant::now();
    let doc = import_bytes(text.as_bytes(), &ImportOptions::default());
    let elapsed = start.elapsed();
    assert_eq!(doc.events.len(), 200_000);
    assert_eq!(doc.accounting.lines_parsed, 200_000);
    assert_eq!(doc.processes.len(), 7);
    assert_eq!(doc.accounting.events_complete, 200_000);
    // Generous bound so unoptimized test builds on slow machines still pass.
    assert!(elapsed < Duration::from_secs(60), "took {elapsed:?}");
    assert_eq!(doc.events[199_999].seq, 200_000);
    assert_eq!(
        doc.events
            .iter()
            .filter(|e| e.outcome == Outcome::Failed)
            .count(),
        40_000
    );
}

#[test]
fn deterministic_output() {
    let text = generated(500);
    let a = serde_json::to_vec(&import_bytes(text.as_bytes(), &ImportOptions::default())).unwrap();
    let b = serde_json::to_vec(&import_bytes(text.as_bytes(), &ImportOptions::default())).unwrap();
    assert_eq!(a, b);
}

/// Fragments that combine into strace-like lines (and near misses).
fn fragment() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("1 ".to_string()),
        Just("[pid 2] ".to_string()),
        Just("10:00:00.5 ".to_string()),
        Just("1733300000.1 ".to_string()),
        Just("read(".to_string()),
        Just("clone(flags=CLONE_THREAD".to_string()),
        Just("<... read resumed>".to_string()),
        Just(" <unfinished ...>".to_string()),
        Just(") = ".to_string()),
        Just("-1 ENOENT (x)".to_string()),
        Just("? ERESTARTSYS (y)".to_string()),
        Just("3</a>".to_string()),
        Just("\"\\x41\\377\"...".to_string()),
        Just("[1, {a=b}]".to_string()),
        Just("htons(1)".to_string()),
        Just(" => ".to_string()),
        Just("/* 1 var */".to_string()),
        Just(", ".to_string()),
        Just("--- SIGCHLD {} ---".to_string()),
        Just("+++ exited with 0 +++".to_string()),
        Just("+++ killed by SIGKILL (core dumped) +++".to_string()),
        Just("strace: x".to_string()),
        Just(" <0.1>".to_string()),
        Just("\n".to_string()),
        Just("\r\n".to_string()),
        "[ -~]{0,8}",
        any::<char>().prop_map(String::from),
    ]
}

fn small_limits() -> impl Strategy<Value = ParseLimits> {
    (
        1u64..200,
        0u64..40,
        0u64..6,
        0u64..6,
        0u32..5,
        0u32..6,
        0u32..16,
        0u32..5,
        1u64..400,
    )
        .prop_map(
            |(line, events, pending, procs, nesting, elements, strings, warnings, input)| {
                ParseLimits {
                    max_input_bytes: input,
                    max_line_bytes: line,
                    max_events: events,
                    max_pending_calls: pending,
                    max_processes: procs,
                    max_nesting: nesting,
                    max_elements: elements,
                    max_string_bytes: strings,
                    max_warnings: warnings,
                    ..ParseLimits::default()
                }
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
        let doc = import_bytes(&bytes, &ImportOptions::default());
        check_invariants(&doc);
        prop_assert_eq!(doc.accounting.bytes_read, bytes.len() as u64);
    }

    #[test]
    fn strace_like_text_never_panics(parts in proptest::collection::vec(fragment(), 0..60)) {
        let text: String = parts.concat();
        let doc = import_bytes(text.as_bytes(), &ImportOptions::default());
        check_invariants(&doc);
        let sum = doc.accounting.events_complete + doc.accounting.events_partial + doc.accounting.events_unknown_syscall;
        prop_assert_eq!(sum, doc.events.len() as u64);
        for e in &doc.events {
            if e.parse == ParseQuality::Partial {
                prop_assert!(!e.notes.is_empty());
            }
        }
    }

    #[test]
    fn tiny_limits_keep_invariants(parts in proptest::collection::vec(fragment(), 0..60), limits in small_limits()) {
        let text: String = parts.concat();
        let opts = ImportOptions { limits: limits.clone(), ..ImportOptions::default() };
        let doc = import_bytes(text.as_bytes(), &opts);
        check_invariants(&doc);
        prop_assert!(doc.accounting.bytes_read <= limits.max_input_bytes);
        prop_assert!(doc.processes.len() as u64 <= limits.max_processes);
        let from_reader = import_reader(text.as_bytes(), Some(text.len() as u64), &opts).unwrap();
        prop_assert_eq!(from_reader, doc);
    }
}

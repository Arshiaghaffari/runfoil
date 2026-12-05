//! Limit enforcement just below, at and above every parse limit.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{check_invariants, import_with};
use proptest::prelude::*;
use runfoil_core::digest::sha256_hex;
use runfoil_core::limits::ParseLimits;
use runfoil_core::model::{
    Arg, CaptureCompleteness, EvidenceDocument, Outcome, ParseCompleteness, StopReason,
};
use runfoil_strace::{ImportOptions, import_bytes, import_reader};

fn limits() -> ParseLimits {
    ParseLimits::default()
}

fn has_reason(doc: &runfoil_core::model::EvidenceDocument, r: &str) -> bool {
    doc.capture.completeness.reasons.iter().any(|x| x == r)
}

/// `write(1, "xxx…", n) = n` padded so the line is exactly `len` bytes.
fn line_of_len(len: usize) -> String {
    let base = "getpid() = 1 ";
    let mut s = base.to_string();
    // pad with an annotation-free comment-like tail inside the args is not allowed, so pad
    // the return annotation instead: "(…)" is kept as annotation text.
    let pad = len - s.len() - 2;
    s.push('(');
    s.push_str(&"a".repeat(pad));
    s.push(')');
    assert_eq!(s.len(), len);
    s
}

#[test]
fn max_line_bytes_boundary() {
    let max = 100usize;
    let l = ParseLimits {
        max_line_bytes: max as u64,
        ..limits()
    };
    let at = format!("{}\n", line_of_len(max));
    let doc = import_with(at.as_bytes(), l.clone());
    assert_eq!(doc.events.len(), 1);
    assert_eq!(doc.accounting.lines_dropped, 0);
    // CRLF terminator does not count toward the line length.
    let crlf = format!("{}\r\n", line_of_len(max));
    let doc = import_with(crlf.as_bytes(), l.clone());
    assert_eq!(doc.events.len(), 1);
    assert_eq!(doc.events[0].source[0].byte_end, max as u64);
    let over = format!("{}\ngetpid() = 2\n", line_of_len(max + 1));
    let doc = import_with(over.as_bytes(), l);
    assert_eq!(doc.events.len(), 1);
    assert_eq!(doc.events[0].source[0].line, 2);
    assert_eq!(doc.accounting.lines_dropped, 1);
    assert_eq!(doc.accounting.input_lines, 2);
    assert_eq!(doc.accounting.bytes_read, over.len() as u64);
    assert_eq!(doc.capture.source.sha256, sha256_hex(over.as_bytes()));
    assert!(
        doc.warnings
            .iter()
            .any(|w| w.code == "line_too_long" && w.line == Some(1))
    );
    assert!(has_reason(&doc, "limit_max_line_bytes"));
    assert_eq!(doc.capture.completeness.parse, ParseCompleteness::Partial);
}

#[test]
fn huge_line_is_not_buffered_and_is_hashed() {
    let mut input = Vec::new();
    input.extend_from_slice(b"getpid() = 1\n");
    input.extend(std::iter::repeat_n(b'x', 20 * 1024 * 1024));
    input.extend_from_slice(b"\ngetpid() = 2\n");
    let doc = import_with(&input, limits());
    assert_eq!(doc.events.len(), 2);
    assert_eq!(doc.accounting.lines_dropped, 1);
    assert_eq!(doc.accounting.bytes_read, input.len() as u64);
    assert_eq!(doc.capture.source.sha256, sha256_hex(&input));
    assert_eq!(doc.events[1].source[0].line, 3);
}

#[test]
fn max_input_bytes_boundary() {
    let text = "getpid() = 1\ngetpid() = 2\n";
    let n = text.len() as u64;
    let at = import_with(
        text.as_bytes(),
        ParseLimits {
            max_input_bytes: n,
            ..limits()
        },
    );
    assert!(!at.accounting.truncated);
    assert_eq!(at.accounting.stop_reason, StopReason::Eof);
    assert_eq!(at.events.len(), 2);

    let below = import_with(
        text.as_bytes(),
        ParseLimits {
            max_input_bytes: n - 1,
            ..limits()
        },
    );
    assert!(below.accounting.truncated);
    assert_eq!(below.accounting.stop_reason, StopReason::LimitMaxInputBytes);
    assert_eq!(below.accounting.bytes_read, n - 1);
    assert_eq!(below.accounting.input_bytes, Some(n));
    assert_eq!(
        below.capture.source.sha256,
        sha256_hex(&text.as_bytes()[..text.len() - 1])
    );
    // The second line lost only its newline: it is complete text but cut by the limit,
    // so it is dropped as incomplete.
    assert_eq!(below.events.len(), 1);
    assert_eq!(below.accounting.lines_dropped, 1);
    assert!(below.warnings.iter().any(|w| w.code == "incomplete_line"));
    assert_eq!(
        below.capture.completeness.capture,
        CaptureCompleteness::Partial
    );
    assert!(has_reason(&below, "limit_max_input_bytes"));

    // Limit exactly at a line boundary: no incomplete line.
    let first = "getpid() = 1\n".len() as u64;
    let doc = import_with(
        text.as_bytes(),
        ParseLimits {
            max_input_bytes: first,
            ..limits()
        },
    );
    assert_eq!(doc.events.len(), 1);
    assert_eq!(doc.accounting.lines_dropped, 0);
    assert!(doc.accounting.truncated);

    let zero = import_with(
        text.as_bytes(),
        ParseLimits {
            max_input_bytes: 0,
            ..limits()
        },
    );
    assert!(zero.events.is_empty());
    assert!(zero.accounting.truncated);
    assert_eq!(zero.accounting.bytes_read, 0);
}

#[test]
fn max_input_bytes_with_reader() {
    let text = "getpid() = 1\ngetpid() = 2\n";
    let n = text.len() as u64;
    let opts = |m| ImportOptions {
        limits: ParseLimits {
            max_input_bytes: m,
            ..limits()
        },
        ..Default::default()
    };
    let at = import_reader(text.as_bytes(), None, &opts(n)).unwrap();
    check_invariants(&at);
    assert!(!at.accounting.truncated);
    assert_eq!(at.accounting.input_bytes, None);
    let below = import_reader(text.as_bytes(), None, &opts(n - 1)).unwrap();
    check_invariants(&below);
    assert!(below.accounting.truncated);
    assert_eq!(below.accounting.stop_reason, StopReason::LimitMaxInputBytes);
    assert_eq!(
        below,
        import_bytes(text.as_bytes(), &ImportOptions { ..opts(n - 1) }).clone_with_input(None)
    );
}

trait CloneWithInput {
    fn clone_with_input(self, v: Option<u64>) -> Self;
}

impl CloneWithInput for runfoil_core::model::EvidenceDocument {
    fn clone_with_input(mut self, v: Option<u64>) -> Self {
        self.accounting.input_bytes = v;
        self
    }
}

#[test]
fn max_events_boundary() {
    let text = "getpid() = 1\ngetpid() = 2\ngetpid() = 3\n\nstrace: done\n";
    let at = import_with(
        text.as_bytes(),
        ParseLimits {
            max_events: 3,
            ..limits()
        },
    );
    assert_eq!(at.events.len(), 3);
    assert!(!at.accounting.truncated);
    assert_eq!(at.accounting.events_dropped, 0);

    let below = import_with(
        text.as_bytes(),
        ParseLimits {
            max_events: 2,
            ..limits()
        },
    );
    assert_eq!(below.events.len(), 2);
    assert!(below.accounting.truncated);
    assert_eq!(below.accounting.stop_reason, StopReason::LimitMaxEvents);
    assert_eq!(below.accounting.events_dropped, 1);
    assert_eq!(below.accounting.lines_dropped, 1);
    assert_eq!(below.accounting.input_lines, 3);
    let consumed = "getpid() = 1\ngetpid() = 2\ngetpid() = 3\n".len() as u64;
    assert_eq!(below.accounting.bytes_read, consumed);
    assert_eq!(
        below.capture.source.sha256,
        sha256_hex(&text.as_bytes()[..consumed as usize])
    );
    assert_eq!(
        below.capture.completeness.capture,
        CaptureCompleteness::Partial
    );
    assert!(has_reason(&below, "limit_max_events"));
    assert!(has_reason(&below, "dropped_events"));

    let zero = import_with(
        text.as_bytes(),
        ParseLimits {
            max_events: 0,
            ..limits()
        },
    );
    assert!(zero.events.is_empty());
    assert_eq!(zero.accounting.events_dropped, 1);
}

#[test]
fn max_events_finalizes_open_calls() {
    let text = "1 read(0,  <unfinished ...>\n2 getpid() = 2\n1 <... read resumed>\"x\", 1) = 1\n";
    let doc = import_with(
        text.as_bytes(),
        ParseLimits {
            max_events: 1,
            ..limits()
        },
    );
    assert_eq!(doc.events.len(), 1);
    assert!(
        doc.events[0]
            .notes
            .contains(&"unfinished_at_eof".to_string())
    );
    assert!(doc.accounting.truncated);
}

#[test]
fn max_pending_calls_boundary() {
    let text = "1 read(0,  <unfinished ...>\n2 read(0,  <unfinished ...>\n1 <... read resumed>\"a\", 1) = 1\n2 <... read resumed>\"b\", 1) = 1\n";
    let at = import_with(
        text.as_bytes(),
        ParseLimits {
            max_pending_calls: 2,
            ..limits()
        },
    );
    assert_eq!(at.events.len(), 2);
    assert_eq!(at.accounting.resumed_pairs, 2);
    assert_eq!(at.accounting.events_partial, 0);

    let below = import_with(
        text.as_bytes(),
        ParseLimits {
            max_pending_calls: 1,
            ..limits()
        },
    );
    assert_eq!(below.events.len(), 3);
    let oldest = &below.events[0];
    assert_eq!(oldest.outcome, Outcome::Attempted);
    assert!(oldest.notes.contains(&"pending_limit".to_string()));
    assert!(below.events[2].notes.contains(&"orphan_resume".to_string()));
    assert_eq!(below.accounting.resumed_pairs, 1);
    assert!(has_reason(&below, "limit_max_pending_calls"));

    let zero = import_with(
        text.as_bytes(),
        ParseLimits {
            max_pending_calls: 0,
            ..limits()
        },
    );
    assert_eq!(zero.accounting.resumed_pairs, 0);
    assert_eq!(zero.events.len(), 4);
}

#[test]
fn max_processes_boundary() {
    let text = "1 getpid() = 1\n2 getpid() = 2\n1 getpid() = 1\n";
    let at = import_with(
        text.as_bytes(),
        ParseLimits {
            max_processes: 2,
            ..limits()
        },
    );
    assert_eq!(at.processes.len(), 2);
    assert_eq!(at.events.len(), 3);
    let below = import_with(
        text.as_bytes(),
        ParseLimits {
            max_processes: 1,
            ..limits()
        },
    );
    assert_eq!(below.processes.len(), 1);
    assert_eq!(below.events.len(), 2);
    assert_eq!(below.accounting.events_dropped, 1);
    assert_eq!(below.accounting.lines_dropped, 1);
    assert!(!below.accounting.truncated);
    assert!(has_reason(&below, "limit_max_processes"));
    assert!(below.warnings.iter().any(|w| w.code == "process_limit"));
}

fn nested(depth: usize) -> String {
    format!("f({}1{}) = 0\n", "[".repeat(depth), "]".repeat(depth))
}

#[test]
fn max_nesting_boundary() {
    let l = ParseLimits {
        max_nesting: 3,
        ..limits()
    };
    let at = import_with(nested(3).as_bytes(), l.clone());
    assert!(at.events[0].notes.is_empty());
    let over = import_with(nested(4).as_bytes(), l);
    assert!(over.events[0].notes.contains(&"args_truncated".to_string()));
    let mut a = &over.events[0].args[0];
    for _ in 0..3 {
        a = match a {
            Arg::Array { v, .. } => &v[0],
            other => panic!("{other:?}"),
        };
    }
    assert_eq!(
        a,
        &Arg::Omitted {
            note: Some("nesting_limit".into())
        }
    );
    // Configured nesting above the hard cap is still stack-safe.
    let deep = format!("f({}) = 0\n", "[".repeat(50_000));
    let doc = import_with(
        deep.as_bytes(),
        ParseLimits {
            max_nesting: u32::MAX,
            ..limits()
        },
    );
    assert_eq!(doc.events.len(), 1);
    assert_eq!(runfoil_strace::HARD_MAX_NESTING, 30);
}

#[test]
fn worst_case_nesting_at_hard_cap_round_trips_through_json() {
    // Struct + in/out per level is the deepest JSON shape the parser can produce.
    let levels = runfoil_strace::HARD_MAX_NESTING as usize + 5;
    let mut s = String::from("1");
    for _ in 0..levels {
        s = format!("{{k=[0] => {s}}}");
    }
    let text = format!("f({s}) = 0\n");
    // check_invariants deserializes the serialized document with serde_json defaults.
    let doc = import_with(
        text.as_bytes(),
        ParseLimits {
            max_nesting: u32::MAX,
            ..limits()
        },
    );
    assert_eq!(doc.events.len(), 1);
    let json = serde_json::to_vec(&doc).unwrap();
    let _: serde_json::Value = serde_json::from_slice(&json).unwrap();
}

#[test]
fn max_elements_boundary() {
    let l = ParseLimits {
        max_elements: 3,
        ..limits()
    };
    let at = import_with(
        b"f(1, 2, 3, [1, 2, 3]) = 0\n",
        ParseLimits {
            max_elements: 4,
            ..limits()
        },
    );
    assert!(at.events[0].notes.is_empty());
    let args = import_with(b"f(1, 2, 3, 4) = 0\n", l.clone());
    assert_eq!(args.events[0].args.len(), 3);
    assert!(args.events[0].notes.contains(&"args_truncated".to_string()));
    let arr = import_with(b"f([1, 2, 3, 4]) = 0\n", l.clone());
    assert_eq!(
        arr.events[0].args[0],
        Arg::Array {
            v: vec![Arg::Int { v: 1 }, Arg::Int { v: 2 }, Arg::Int { v: 3 }],
            truncated: true
        }
    );
    let ok = import_with(b"f([1, 2, 3]) = 0\n", l.clone());
    assert!(matches!(
        &ok.events[0].args[0],
        Arg::Array {
            truncated: false,
            ..
        }
    ));
    // Resumed arguments count toward the same limit.
    let split = import_with(
        b"1 f(1, 2,  <unfinished ...>\n1 <... f resumed>3, 4) = 0\n",
        l,
    );
    assert_eq!(split.events[0].args.len(), 3);
    assert!(
        split.events[0]
            .notes
            .contains(&"args_truncated".to_string())
    );
}

#[test]
fn max_string_bytes_boundary() {
    let l = ParseLimits {
        max_string_bytes: 4,
        ..limits()
    };
    let at = import_with(b"f(\"abcd\") = 0\n", l.clone());
    assert_eq!(
        at.events[0].args[0],
        Arg::Str {
            v: "abcd".into(),
            truncated: false
        }
    );
    assert!(at.events[0].notes.is_empty());
    let over = import_with(b"f(\"abcde\") = 0\n", l.clone());
    assert_eq!(
        over.events[0].args[0],
        Arg::Str {
            v: "abcd".into(),
            truncated: true
        }
    );
    assert!(
        over.events[0]
            .notes
            .contains(&"string_truncated".to_string())
    );
    assert!(over.warnings.iter().any(|w| w.code == "string_truncated"));
    // A cut inside a multi-byte character keeps valid UTF-8.
    let utf = import_with("f(\"abcé\") = 0\n".as_bytes(), l.clone());
    assert_eq!(
        utf.events[0].args[0],
        Arg::Str {
            v: "abc".into(),
            truncated: true
        }
    );
    // Escapes count decoded bytes.
    let esc = import_with(b"f(\"\\x41\\x42\\x43\\x44\") = 0\n", l.clone());
    assert_eq!(
        esc.events[0].args[0],
        Arg::Str {
            v: "ABCD".into(),
            truncated: false
        }
    );
    // Long unmodeled expressions are omitted rather than cut.
    let expr = import_with(b"f(1*2*3) = 0\n", l);
    assert_eq!(
        expr.events[0].args[0],
        Arg::Omitted {
            note: Some("expr_too_long".into())
        }
    );
}

#[test]
fn max_warnings_boundary() {
    let text = "junk\n".repeat(3);
    let at = import_with(
        text.as_bytes(),
        ParseLimits {
            max_warnings: 3,
            ..limits()
        },
    );
    assert_eq!(at.accounting.warnings_total, 3);
    assert_eq!(at.warnings.len(), 3);
    let below = import_with(
        text.as_bytes(),
        ParseLimits {
            max_warnings: 2,
            ..limits()
        },
    );
    assert_eq!(below.accounting.warnings_total, 3);
    assert_eq!(below.accounting.warnings_retained, 2);
    assert_eq!(below.warnings[1].line, Some(2));
    let zero = import_with(
        text.as_bytes(),
        ParseLimits {
            max_warnings: 0,
            ..limits()
        },
    );
    assert!(zero.warnings.is_empty());
    assert_eq!(zero.accounting.warnings_total, 3);
}

#[test]
fn limits_are_persisted() {
    let l = ParseLimits {
        max_events: 7,
        max_warnings: 9,
        ..limits()
    };
    let doc = import_with(b"", l.clone());
    assert_eq!(doc.limits, l);
}

/// Size of the persisted evidence file.
fn evidence_len(doc: &EvidenceDocument) -> u64 {
    runfoil_core::json::to_pretty_bytes(doc).unwrap().len() as u64
}

/// The document without the fields that differ only because the limits differ.
fn without_limits(doc: &EvidenceDocument) -> EvidenceDocument {
    let mut d = doc.clone();
    d.limits = ParseLimits::default();
    d.capture.capture_id = String::new();
    d
}

/// A varied trace: an open call that never resumes, processes, threads, paired calls,
/// signals, unknown syscalls, non-ASCII and hardened text, and exits.
fn budget_trace() -> String {
    let mut s = String::from("2 wait4(-1,  <unfinished ...>\n");
    s.push_str("1 execve(\"/bin/sh\", [\"sh\", \"-c\", \"x\"], 0x1 /* 1 var */) = 0\n");
    s.push_str("1 frobnicate(\"q\") = 0\n");
    for i in 0..60u32 {
        let child = 100 + i;
        s.push_str(&format!(
            "1 clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f) = {child}\n"
        ));
        s.push_str(&format!(
            "{child} openat(AT_FDCWD, \"/tmp/d\u{fc}r/{i}\u{202e}txt\", O_RDONLY) = 3</tmp/d\u{fc}r/{i}>\n"
        ));
        s.push_str(&format!("{child} read(3,  <unfinished ...>\n"));
        s.push_str(&format!(
            "1 access(\"/opt/{}\", F_OK) = -1 ENOENT (No such file or directory)\n",
            "y".repeat(i as usize)
        ));
        s.push_str(&format!("{child} <... read resumed>\"abc\", 64) = 3\n"));
        s.push_str(&format!("{child} +++ exited with 0 +++\n"));
        s.push_str(&format!(
            "1 --- SIGCHLD {{si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid={child}}} ---\n"
        ));
    }
    s.push_str("1 exit_group(0) = ?\n1 +++ exited with 0 +++\n");
    s
}

fn budget_limits(max_evidence_bytes: u64) -> ParseLimits {
    ParseLimits {
        max_warnings: 8,
        max_evidence_bytes,
        ..limits()
    }
}

#[test]
fn max_evidence_bytes_stops_before_the_evidence_exceeds_it() {
    let text = budget_trace();
    let full = import_with(text.as_bytes(), budget_limits(limits().max_evidence_bytes));
    assert_eq!(full.accounting.stop_reason, StopReason::Eof);
    let full_len = evidence_len(&full);
    for budget in [full_len - 1, full_len * 3 / 4, full_len / 2, full_len / 5] {
        let doc = import_with(text.as_bytes(), budget_limits(budget));
        let len = evidence_len(&doc);
        assert!(len <= budget, "{len} > {budget}");
        assert!(!doc.events.is_empty() && doc.events.len() < full.events.len());
        let a = &doc.accounting;
        assert!(a.truncated);
        assert_eq!(a.stop_reason, StopReason::LimitMaxEvidenceBytes);
        assert_eq!(a.events_dropped, 1);
        assert_eq!(a.lines_dropped, 1);
        assert!(has_reason(&doc, "limit_max_evidence_bytes"));
        assert!(has_reason(&doc, "dropped_events"));
        assert!(has_reason(&doc, "unfinished_at_eof"));
        assert_eq!(
            doc.capture.completeness.capture,
            CaptureCompleteness::Partial
        );
        // The refused line is the last one consumed.
        let w = doc
            .warnings
            .iter()
            .find(|w| w.code == "limit_max_evidence_bytes")
            .expect("limit warning");
        assert_eq!(w.line, Some(a.input_lines));
        let consumed = text
            .split_inclusive('\n')
            .take(a.input_lines as usize)
            .map(str::len)
            .sum::<usize>();
        assert_eq!(a.bytes_read, consumed as u64);
        assert_eq!(
            doc.capture.source.sha256,
            sha256_hex(&text.as_bytes()[..consumed])
        );
        // The open call is finalized as for max_events; stored events match the full import.
        assert!(
            doc.events[0]
                .notes
                .contains(&"unfinished_at_eof".to_string())
        );
        for (e, f) in doc.events.iter().zip(&full.events).skip(1) {
            if e.notes.iter().any(|n| n == "unfinished_at_eof") {
                assert_eq!(e.name, f.name);
                continue;
            }
            assert_eq!(e, f);
        }
    }
}

#[test]
fn max_evidence_bytes_below_the_fixed_part_stores_nothing() {
    let text = "1 getpid() = 1\n2 getpid() = 2\n";
    for budget in [0, 1, 512] {
        let doc = import_with(text.as_bytes(), budget_limits(budget));
        assert!(doc.events.is_empty());
        assert!(doc.processes.is_empty());
        assert_eq!(
            doc.accounting.stop_reason,
            StopReason::LimitMaxEvidenceBytes
        );
        assert_eq!(doc.accounting.events_dropped, 1);
        assert_eq!(doc.accounting.input_lines, 1);
        assert!(has_reason(&doc, "limit_max_evidence_bytes"));
    }
    // Input without records needs no event, so the budget is never consulted.
    let doc = import_with(b"\nstrace: Process 1 attached\n", budget_limits(0));
    assert_eq!(doc.accounting.stop_reason, StopReason::Eof);
}

#[test]
fn max_evidence_bytes_refuses_a_resume_that_does_not_fit() {
    // The resumed half is large; the call stays open and is finalized within its
    // reservation when processing stops.
    let big = "z".repeat(3000);
    let open = "1 openat(AT_FDCWD,  <unfinished ...>\n";
    let text = format!("{open}1 <... openat resumed>\"/tmp/{big}\", O_RDONLY) = 3\n");
    let full = import_with(text.as_bytes(), budget_limits(limits().max_evidence_bytes));
    // The smallest budget that admits the open call (admission is monotonic in the budget).
    let (mut lo, mut hi) = (0u64, 4 * evidence_len(&full));
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if import_with(open.as_bytes(), budget_limits(mid))
            .events
            .is_empty()
        {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let budget = lo + 100;
    let doc = import_with(text.as_bytes(), budget_limits(budget));
    assert!(evidence_len(&doc) <= budget);
    assert_eq!(doc.events.len(), 1);
    assert!(
        doc.events[0]
            .notes
            .contains(&"unfinished_at_eof".to_string())
    );
    assert_eq!(
        doc.accounting.stop_reason,
        StopReason::LimitMaxEvidenceBytes
    );
    assert_eq!(doc.accounting.events_dropped, 0);
    assert_eq!(doc.accounting.lines_dropped, 1);
    assert_eq!(doc.accounting.resumed_pairs, 0);
}

#[test]
fn default_max_evidence_bytes_changes_nothing_when_not_reached() {
    let text = budget_trace();
    let default = import_with(text.as_bytes(), limits());
    let unlimited = import_with(
        text.as_bytes(),
        ParseLimits {
            max_evidence_bytes: u64::MAX,
            ..limits()
        },
    );
    assert_eq!(without_limits(&default), without_limits(&unlimited));
    assert!(!default.accounting.truncated);
}

fn budget_line() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "1 getpid() = 1",
        "2 openat(AT_FDCWD, \"/tmp/\u{fc}\u{202e}x\", O_RDONLY) = 3</tmp/\u{fc}x>",
        "1 clone(child_stack=NULL, flags=CLONE_VM|CLONE_THREAD) = 2",
        "1 clone(child_stack=NULL, flags=SIGCHLD) = 3",
        "1 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>",
        "1 <... clone resumed>) = 3",
        "3 read(0,  <unfinished ...>",
        "3 <... read resumed>\"abcdef\", 6) = 6",
        "3 <... write resumed>\"abcdef\", 6) = 6",
        "2 execve(\"/bin/x\", [\"x\"], 0x1 /* 1 var */ <unfinished ...>",
        "1 +++ superseded by execve in pid 2 +++",
        "1 <... execve resumed>) = 0",
        "3 +++ exited with 0 +++",
        "2 +++ killed by SIGKILL (core dumped) +++",
        "1 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=3} ---",
        "4 frobnicate(\"yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy\") = 0",
        "1 write(1, \"password=hunter2\\n\", 17) = 17",
        "junk line",
        "",
    ])
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// Whatever the budget, stored evidence never exceeds it, and a budget that is not
    /// reached changes nothing.
    #[test]
    fn evidence_never_exceeds_max_evidence_bytes(
        lines in proptest::collection::vec(budget_line(), 1..40),
        frac in 0u64..=1100,
    ) {
        let mut text = lines.join("\n");
        text.push('\n');
        let full = import_with(text.as_bytes(), budget_limits(limits().max_evidence_bytes));
        let budget = evidence_len(&full) * frac / 1000;
        let doc = import_with(text.as_bytes(), budget_limits(budget));
        let len = evidence_len(&doc);
        prop_assert!(doc.events.is_empty() || len <= budget, "{} > {}", len, budget);
        if doc.accounting.stop_reason == StopReason::LimitMaxEvidenceBytes {
            prop_assert!(has_reason(&doc, "limit_max_evidence_bytes"));
            prop_assert!(doc.accounting.truncated);
            prop_assert!(doc.events.len() <= full.events.len());
        } else {
            prop_assert_eq!(without_limits(&doc), without_limits(&full));
        }
    }
}

/// Instances folded into another by `superseded by execve` lines are not process records:
/// they do not count toward `max_processes`.
#[test]
fn folded_instances_do_not_count_toward_max_processes() {
    let mut text = String::from("1001 getpid() = 1001\n");
    for i in 0..20 {
        let t = 2000 + i;
        text.push_str(&format!(
            "{t} getpid() = {t}\n1001 +++ superseded by execve in pid {t} +++\n"
        ));
    }
    let doc = import_with(
        text.as_bytes(),
        ParseLimits {
            max_processes: 3,
            ..limits()
        },
    );
    assert_eq!(doc.events.len(), 21);
    assert_eq!(doc.accounting.events_dropped, 0);
    assert!(!has_reason(&doc, "limit_max_processes"));
    assert_eq!(doc.processes.len(), 1);
    assert_eq!(doc.processes[0].tasks.len(), 21);
    // Live instances still count: a fourth unrelated task is refused.
    let doc = import_with(
        b"1 getpid() = 1\n2 getpid() = 2\n3 getpid() = 3\n4 getpid() = 4\n",
        ParseLimits {
            max_processes: 3,
            ..limits()
        },
    );
    assert_eq!(doc.processes.len(), 3);
    assert!(has_reason(&doc, "limit_max_processes"));
}

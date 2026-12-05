//! Grammar coverage: prefixes, timestamps, record kinds, return values and arguments.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{event_at_line, import, only_event};
use runfoil_core::model::{
    Arg, Confidence, EventKind, Family, Outcome, ParseQuality, TimestampFormat, TimestampKind,
};

#[test]
fn task_prefixes() {
    let doc = import(
        "1234  close(3) = 0\n[pid 1235] close(4) = 0\n[pid  77] close(5) = 0\nclose(6) = 0\n",
    );
    let tasks: Vec<u32> = doc.events.iter().map(|e| e.task).collect();
    assert_eq!(tasks, vec![1234, 1235, 77, 0]);
    assert_eq!(doc.processes.len(), 4);
    assert_eq!(doc.processes[3].pid, 0);
}

#[test]
fn interleaved_tasks_attribute_to_their_processes() {
    let doc = import(
        "10 read(0, \"a\", 1) = 1\n20 read(0, \"b\", 1) = 1\n10 close(0) = 0\n20 close(0) = 0\n",
    );
    assert_eq!(doc.processes.len(), 2);
    assert_eq!(doc.events[0].process, "p1");
    assert_eq!(doc.events[1].process, "p2");
    assert_eq!(doc.events[2].process, "p1");
    assert_eq!(doc.events[3].process, "p2");
    assert_eq!(doc.processes[0].last_event, "e3");
}

#[test]
fn timestamps_per_line_and_document() {
    let cases = [
        ("close(3) = 0\n", None, TimestampFormat::None),
        (
            "10:20:30 close(3) = 0\n",
            Some((TimestampKind::TimeOfDay, 37_230_000_000)),
            TimestampFormat::TimeOfDay,
        ),
        (
            "10:20:30.000250 close(3) = 0\n",
            Some((TimestampKind::TimeOfDayFraction, 37_230_000_250)),
            TimestampFormat::TimeOfDayFraction,
        ),
        (
            "1733300000.000001 close(3) = 0\n",
            Some((TimestampKind::Epoch, 1_733_300_000_000_001)),
            TimestampFormat::Epoch,
        ),
        (
            "     0.000123 close(3) = 0\n",
            Some((TimestampKind::Relative, 123)),
            TimestampFormat::Relative,
        ),
        (
            "5     1.5 close(3) = 0\n",
            Some((TimestampKind::Relative, 1_500_000)),
            TimestampFormat::Relative,
        ),
    ];
    for (text, expect, fmt) in cases {
        let doc = import(text);
        assert_eq!(doc.capture.timestamp_format, fmt, "{text}");
        let ts = doc.events[0].timestamp.clone();
        match expect {
            None => assert!(ts.is_none()),
            Some((kind, micros)) => {
                let ts = ts.unwrap();
                assert_eq!(ts.kind, kind);
                assert_eq!(ts.micros, Some(micros));
                assert!(
                    ts.raw
                        .bytes()
                        .all(|b| b.is_ascii_digit() || b == b':' || b == b'.')
                );
            }
        }
    }
    let mixed = import("10:00:00 close(3) = 0\n1733300000.5 close(4) = 0\n");
    assert_eq!(mixed.capture.timestamp_format, TimestampFormat::Mixed);
    let partial = import("10:00:00 close(3) = 0\nclose(4) = 0\n");
    assert_eq!(partial.capture.timestamp_format, TimestampFormat::Mixed);
}

#[test]
fn durations() {
    assert_eq!(
        only_event("close(3) = 0 <0.000123>\n").duration_us,
        Some(123)
    );
    assert_eq!(
        only_event("close(3) = 0 <2.5>\n").duration_us,
        Some(2_500_000)
    );
    assert_eq!(only_event("close(3) = 0\n").duration_us, None);
}

#[test]
fn return_values() {
    let e =
        only_event("openat(AT_FDCWD, \"/x\", O_RDONLY) = -1 ENOENT (No such file or directory)\n");
    assert_eq!(e.outcome, Outcome::Failed);
    let r = e.ret.unwrap();
    assert_eq!((r.raw.as_str(), r.value), ("-1", Some(-1)));
    assert_eq!(r.errno.as_deref(), Some("ENOENT"));
    assert_eq!(r.errno_text.as_deref(), Some("No such file or directory"));

    let e = only_event("brk(NULL) = 0x55d0c2a3e000\n");
    assert_eq!(e.outcome, Outcome::Completed);
    assert_eq!(e.ret.unwrap().value, Some(0x55d0_c2a3_e000));

    let e = only_event("openat(AT_FDCWD, \"/etc/hosts\", O_RDONLY) = 3</etc/hosts>\n");
    let r = e.ret.unwrap();
    assert_eq!(r.raw, "3");
    assert_eq!(r.fd_path.as_deref(), Some("/etc/hosts"));

    let e = only_event("fcntl(3, F_GETFL) = 0x8002 (flags O_RDWR|O_LARGEFILE)\n");
    assert_eq!(
        e.ret.unwrap().annotation.as_deref(),
        Some("(flags O_RDWR|O_LARGEFILE)")
    );

    let e = only_event("poll([{fd=3, events=POLLIN}], 1, 0) = 0 (Timeout)\n");
    assert_eq!(e.outcome, Outcome::Completed);
    assert_eq!(e.ret.unwrap().annotation.as_deref(), Some("(Timeout)"));

    let e = only_event("getpid() = 4242\n");
    assert_eq!(e.ret.unwrap().value, Some(4242));
    assert!(e.args.is_empty());

    let e = only_event("read(3, 0x1, 1) = -1 EINTR (Interrupted system call)\n");
    assert_eq!(e.outcome, Outcome::Failed);

    let e = only_event("weird_ret_ok(1) = -5\n");
    assert_eq!(e.outcome, Outcome::Unknown);
}

#[test]
fn connect_in_progress_is_pending() {
    for errno in ["EINPROGRESS", "EALREADY", "EAGAIN"] {
        let e = only_event(&format!(
            "connect(3, {{sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr(\"127.0.0.1\")}}, 16) = -1 {errno} (x)\n"
        ));
        assert_eq!(e.outcome, Outcome::Pending, "{errno}");
        assert_eq!(e.errno(), Some(errno));
    }
    let e = only_event(
        "connect(3, {sa_family=AF_UNIX, sun_path=\"/x\"}, 110) = -1 ECONNREFUSED (Connection refused)\n",
    );
    assert_eq!(e.outcome, Outcome::Failed);
    // Same errno on another syscall is an ordinary failure.
    let e = only_event("read(3, 0x1, 1) = -1 EAGAIN (Resource temporarily unavailable)\n");
    assert_eq!(e.outcome, Outcome::Failed);
}

#[test]
fn exit_group_does_not_return() {
    let e = only_event("exit_group(0) = ?\n");
    assert_eq!(e.outcome, Outcome::Attempted);
    assert_eq!(e.parse, ParseQuality::Complete);
    assert_eq!(e.ret.as_ref().unwrap().raw, "?");
    assert!(e.notes.contains(&"no_return".to_string()));
    let e = only_event("execve(\"/x\", [\"x\"], 0x1 /* 0 vars */) = ?\n");
    assert_eq!(e.outcome, Outcome::Unknown);
}

#[test]
fn interruption_and_restart() {
    let doc = import(concat!(
        "7 read(0, 0x1, 10) = ? ERESTARTSYS (To be restarted if SA_RESTART is set)\n",
        "7 --- SIGALRM {si_signo=SIGALRM, si_code=SI_KERNEL} ---\n",
        "7 read(0, \"x\", 10) = 1\n",
        "7 nanosleep({tv_sec=1, tv_nsec=0}, 0x1) = ? ERESTART_RESTARTBLOCK (Interrupted by signal)\n",
        "7 restart_syscall(<... resuming interrupted nanosleep ...>) = 0\n",
    ));
    let e = &doc.events[0];
    assert_eq!(e.outcome, Outcome::Attempted);
    assert_eq!(e.errno(), Some("ERESTARTSYS"));
    assert!(e.notes.contains(&"interrupted".to_string()));
    assert_eq!(doc.events[1].kind, EventKind::Signal);
    assert_eq!(doc.events[2].outcome, Outcome::Completed);
    assert!(doc.events[2].notes.contains(&"restarted".to_string()));
    assert!(doc.events[3].notes.contains(&"interrupted".to_string()));
    assert!(doc.events[4].notes.contains(&"restarted".to_string()));
    assert_eq!(doc.events[4].outcome, Outcome::Completed);
}

#[test]
fn unfinished_resumed_pair_is_one_event_with_two_spans() {
    let text = "1 wait4(2,  <unfinished ...>\n2 close(3) = 0\n1 <... wait4 resumed>[{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = 2 <0.001>\n";
    let doc = import(text);
    assert_eq!(doc.events.len(), 2);
    let w = &doc.events[0];
    assert_eq!(w.name, "wait4");
    assert_eq!(w.source.len(), 2);
    assert_eq!((w.source[0].line, w.source[1].line), (1, 3));
    assert_eq!(w.args.len(), 4);
    assert_eq!(w.outcome, Outcome::Completed);
    assert_eq!(w.duration_us, Some(1000));
    assert_eq!(w.parse, ParseQuality::Complete);
    assert_eq!(doc.accounting.resumed_pairs, 1);
    assert_eq!(doc.accounting.lines_parsed, 3);
    // byte spans exclude the newline
    assert_eq!(w.source[0].byte_start, 0);
    assert_eq!(w.source[0].byte_end, 28);
    assert_eq!(&text[0..28], "1 wait4(2,  <unfinished ...>");
    assert_eq!(w.source[1].byte_start, text.find("1 <...").unwrap() as u64);
    assert_eq!(w.source[1].byte_end, text.len() as u64 - 1);
}

#[test]
fn detached_marker_is_an_unfinished_call() {
    let doc = import("1 read(0,  <detached ...>\n");
    assert_eq!(doc.events[0].outcome, Outcome::Attempted);
    assert!(
        doc.events[0]
            .notes
            .contains(&"unfinished_at_eof".to_string())
    );
}

#[test]
fn mismatched_and_orphan_resumes() {
    let doc = import(
        "1 read(0,  <unfinished ...>\n1 <... write resumed>) = 1\n2 <... close resumed>) = 0\n",
    );
    assert_eq!(doc.events.len(), 3);
    let r = &doc.events[0];
    assert_eq!(
        (r.name.as_str(), r.outcome, r.parse),
        ("read", Outcome::Attempted, ParseQuality::Partial)
    );
    assert!(r.notes.contains(&"mismatched_resume".to_string()));
    let w = &doc.events[1];
    assert_eq!(w.name, "write");
    assert_eq!(w.parse, ParseQuality::Partial);
    assert_eq!(w.outcome, Outcome::Completed);
    assert_eq!(w.confidence, Confidence::Unknown);
    assert!(w.notes.contains(&"orphan_resume".to_string()));
    assert!(doc.events[2].notes.contains(&"orphan_resume".to_string()));
    let reasons = &doc.capture.completeness.reasons;
    for r in ["mismatched_resume", "orphan_resume", "partial_events"] {
        assert!(reasons.contains(&r.to_string()), "{r}");
    }
    // orphan resume without a parseable return
    let doc = import("1 <... read resumed>\"abc\"\n");
    assert_eq!(doc.events[0].outcome, Outcome::Unknown);
    assert_eq!(doc.events[0].parse, ParseQuality::Partial);
}

#[test]
fn unfinished_at_eof_is_partial_attempted() {
    let doc = import(
        "1 read(0,  <unfinished ...>\n1 +++ exited with 0 +++\n2 accept(3,  <unfinished ...>\n",
    );
    let r = &doc.events[0];
    assert_eq!(r.outcome, Outcome::Attempted);
    assert!(r.notes.contains(&"unfinished_at_exit".to_string()));
    let a = &doc.events[2];
    assert_eq!(a.outcome, Outcome::Attempted);
    assert_eq!(a.parse, ParseQuality::Partial);
    assert!(a.notes.contains(&"unfinished_at_eof".to_string()));
    assert_eq!(
        doc.capture.completeness.capture,
        runfoil_core::model::CaptureCompleteness::Partial
    );
    assert!(
        doc.capture
            .completeness
            .reasons
            .contains(&"unfinished_at_eof".to_string())
    );
}

#[test]
fn new_record_supersedes_open_unfinished_call() {
    let doc = import("1 read(0,  <unfinished ...>\n1 close(3) = 0\n");
    assert!(
        doc.events[0]
            .notes
            .contains(&"unfinished_superseded".to_string())
    );
    assert_eq!(doc.events[1].outcome, Outcome::Completed);
}

#[test]
fn signals_exits_and_kills() {
    let doc = import(concat!(
        "5 --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=6, si_uid=1000, si_status=0} ---\n",
        "5 --- stopped by SIGSTOP ---\n",
        "5 +++ killed by SIGSEGV (core dumped) +++\n",
        "6 +++ killed by SIGKILL +++\n",
        "7 +++ exited with 3 +++\n",
    ));
    let s = &doc.events[0];
    assert_eq!(
        (s.kind, s.family, s.name.as_str()),
        (EventKind::Signal, Family::Signal, "SIGCHLD")
    );
    assert!(matches!(&s.args[0], Arg::Struct { v, .. } if v.len() == 5));
    assert!(doc.events[1].notes.contains(&"stopped".to_string()));
    let k = &doc.events[2];
    assert_eq!((k.kind, k.name.as_str()), (EventKind::Killed, "killed"));
    assert_eq!(
        k.args,
        vec![Arg::Sym {
            v: "SIGSEGV".into()
        }]
    );
    assert!(k.notes.contains(&"core_dumped".to_string()));
    let p5 = &doc.processes[0];
    let exit = p5.exit.as_ref().unwrap();
    assert_eq!(exit.signal.as_deref(), Some("SIGSEGV"));
    assert!(exit.core_dumped);
    assert!(!doc.processes[1].exit.as_ref().unwrap().core_dumped);
    let x = &doc.events[4];
    assert_eq!(
        (x.kind, x.args.clone()),
        (EventKind::Exit, vec![Arg::Int { v: 3 }])
    );
    assert_eq!(doc.processes[2].exit.as_ref().unwrap().code, Some(3));
}

#[test]
fn tracer_messages_produce_no_events() {
    let doc = import(concat!(
        "strace: Process 12 attached\n",
        "Process 13 detached\n",
        "strace: something else entirely\n",
        "[ Process PID=12 runs in 32 bit mode. ]\n",
        "12 +++ superseded by execve in pid 14 +++\n",
        "[pid 12] strace: Process 15 attached\n",
    ));
    assert!(doc.events.is_empty());
    assert_eq!(doc.accounting.tracer_message_lines, 6);
    assert_eq!(
        doc.capture.completeness.capture,
        runfoil_core::model::CaptureCompleteness::Unknown
    );
    assert_eq!(
        doc.capture.completeness.parse,
        runfoil_core::model::ParseCompleteness::Complete
    );
}

#[test]
fn unknown_syscalls_are_kept_in_bounded_form() {
    let doc = import(
        "1 syscall_0x1c3(0x1, 0x2) = 0\n1 frobnicate(\"a\", [1, 2]) = -1 ENOSYS (Function not implemented)\n",
    );
    for e in &doc.events {
        assert_eq!(e.parse, ParseQuality::UnknownSyscall);
        assert_eq!(e.family, Family::Other);
        assert_eq!(e.confidence, Confidence::Verified);
    }
    assert_eq!(doc.events[0].args.len(), 2);
    assert_eq!(doc.events[1].outcome, Outcome::Failed);
    assert_eq!(doc.accounting.events_unknown_syscall, 2);
    assert_eq!(
        doc.capture.completeness.parse,
        runfoil_core::model::ParseCompleteness::Complete
    );
    assert!(doc.warnings.iter().any(|w| w.code == "unknown_syscall"));
}

#[test]
fn truncated_and_returnless_records_are_partial() {
    let doc = import("openat(AT_FDCWD, \"/etc/x\", O_RD\nclose(3)\nclose(3) = \nclose(3) = zz\n");
    assert_eq!(doc.events.len(), 4);
    let notes: Vec<&str> = doc.events.iter().map(|e| e.notes[0].as_str()).collect();
    assert_eq!(
        notes,
        vec![
            "truncated_record",
            "missing_return",
            "missing_return",
            "malformed_return"
        ]
    );
    for e in &doc.events {
        assert_eq!(e.parse, ParseQuality::Partial);
        assert_eq!(e.outcome, Outcome::Unknown);
    }
    assert_eq!(doc.events[0].args.len(), 3);
    assert_eq!(
        doc.capture.completeness.parse,
        runfoil_core::model::ParseCompleteness::Partial
    );
}

#[test]
fn argument_kinds() {
    let e = only_event(concat!(
        "frob(3, -7, 0x1f, 0644, 99999999999999999999, NULL, \"a\\n\\t\\r\\v\\f\\\\\\\"\\x41\\101\", ",
        "\"abc\"..., \"\\377\\376\", O_RDONLY|O_CLOEXEC|0x10, 3</etc/hosts>, ",
        "5<TCP:[1.2.3.4:5->6.7.8.9:10]>, [1, [2, [3]]], {a=1, b={c=\"d\"}, ...}, ",
        "htons(80), inet_addr(\"127.0.0.1\"), makedev(0x1, 0x3), [1] => [2], ..., ",
        "0x7ffc /* 12 vars */, /* 3 entries */, 8192*1024, ~[RTMIN RT_1]) = 0\n"
    ));
    let a = &e.args;
    assert_eq!(a[0], Arg::Int { v: 3 });
    assert_eq!(a[1], Arg::Int { v: -7 });
    assert_eq!(a[2], Arg::Hex { v: "0x1f".into() });
    assert_eq!(a[3], Arg::Num { v: "0644".into() });
    assert_eq!(
        a[4],
        Arg::Num {
            v: "99999999999999999999".into()
        }
    );
    assert_eq!(a[5], Arg::Sym { v: "NULL".into() });
    assert_eq!(
        a[6],
        Arg::Str {
            v: "a\n\t\r\u{b}\u{c}\\\"AA".into(),
            truncated: false
        }
    );
    assert_eq!(
        a[7],
        Arg::Str {
            v: "abc".into(),
            truncated: true
        }
    );
    assert_eq!(
        a[8],
        Arg::Bytes {
            hex: "fffe".into(),
            truncated: false
        }
    );
    assert_eq!(
        a[9],
        Arg::Flags {
            v: vec!["O_RDONLY".into(), "O_CLOEXEC".into(), "0x10".into()]
        }
    );
    assert_eq!(
        a[10],
        Arg::Fd {
            v: 3,
            path: "/etc/hosts".into()
        }
    );
    assert_eq!(
        a[11],
        Arg::Fd {
            v: 5,
            path: "TCP:[1.2.3.4:5->6.7.8.9:10]".into()
        }
    );
    assert!(matches!(&a[12], Arg::Array { v, truncated: false } if v.len() == 2));
    match &a[13] {
        Arg::Struct { v, truncated } => {
            assert!(truncated);
            assert_eq!(v[0].k.as_deref(), Some("a"));
            assert!(
                matches!(&v[1].v, Arg::Struct { v, .. } if v[0].v == Arg::Str { v: "d".into(), truncated: false })
            );
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        a[14],
        Arg::Call {
            name: "htons".into(),
            args: vec![Arg::Int { v: 80 }]
        }
    );
    assert_eq!(
        a[15],
        Arg::Call {
            name: "inet_addr".into(),
            args: vec![Arg::Str {
                v: "127.0.0.1".into(),
                truncated: false
            }]
        }
    );
    assert!(matches!(&a[16], Arg::Call { name, args } if name == "makedev" && args.len() == 2));
    assert_eq!(
        a[17],
        Arg::InOut {
            before: Box::new(Arg::Array {
                v: vec![Arg::Int { v: 1 }],
                truncated: false
            }),
            after: Box::new(Arg::Array {
                v: vec![Arg::Int { v: 2 }],
                truncated: false
            }),
        }
    );
    assert_eq!(a[18], Arg::Omitted { note: None });
    assert_eq!(
        a[19],
        Arg::Omitted {
            note: Some("12 vars".into())
        }
    );
    assert_eq!(
        a[20],
        Arg::Omitted {
            note: Some("3 entries".into())
        }
    );
    assert_eq!(
        a[21],
        Arg::Expr {
            v: "8192*1024".into()
        }
    );
    assert_eq!(
        a[22],
        Arg::Expr {
            v: "~[RTMIN RT_1]".into()
        }
    );
    assert_eq!(a.len(), 23);
}

#[test]
fn clone_named_arguments_keep_values_and_flags() {
    let doc = import(
        "1 clone(child_stack=NULL, flags=CLONE_VM|CLONE_FS|SIGCHLD, child_tidptr=0x7f) = 2\n",
    );
    let e = &doc.events[0];
    assert_eq!(e.args.len(), 3);
    assert!(e.args[1].has_flag("CLONE_VM"));
}

#[test]
fn byte_offsets_and_lines() {
    let text = "close(1) = 0\n\nclose(2) = 0\r\nclose(3) = 0";
    let doc = import(text);
    let spans: Vec<(u64, u64, u64)> = doc
        .events
        .iter()
        .map(|e| {
            (
                e.source[0].line,
                e.source[0].byte_start,
                e.source[0].byte_end,
            )
        })
        .collect();
    assert_eq!(spans, vec![(1, 0, 12), (3, 14, 26), (4, 28, 40)]);
    for (l, s, e) in spans {
        let slice = &text[s as usize..e as usize];
        assert!(
            slice.starts_with("close(") && slice.ends_with("= 0"),
            "line {l}: {slice:?}"
        );
    }
    assert_eq!(doc.accounting.input_lines, 4);
    assert_eq!(doc.accounting.blank_lines, 1);
    assert_eq!(event_at_line(&doc, 4).name, "close");
}

/// strace's output when a non-leader thread calls `execve`: the leader's pending call is cut
/// short, a `superseded by execve` line names the thread, and the exec's resume is printed on
/// the leader's ID (the thread group keeps the leader's PID).
const THREAD_EXEC: &str = concat!(
    "300 execve(\"/usr/bin/mt\", [\"mt\"], 0x7ffd /* 1 vars */) = 0\n",
    "300 clone(child_stack=0x7f00, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tid=[301], tls=0x7f, child_tidptr=0x7f) = 301\n",
    "300 futex(0x7f10, FUTEX_WAIT_BITSET_PRIVATE, 0, NULL, FUTEX_BITSET_MATCH_ANY <unfinished ...>\n",
    "301 execve(\"/tmp/.x/payload\", [\"payload\"], 0x7ffd /* 1 vars */ <unfinished ...>\n",
    "300 +++ superseded by execve in pid 301 +++\n",
    "300 <... execve resumed>) = 0\n",
    "300 openat(AT_FDCWD, \"/etc/hostname\", O_RDONLY) = 3\n",
    "300 read(3, \"box\\n\", 4096) = 4\n",
    "300 exit_group(0) = ?\n",
    "300 +++ exited with 0 +++\n",
);

#[test]
fn thread_exec_superseded_pairs_with_leader_resume() {
    let doc = import(THREAD_EXEC);
    let execs: Vec<_> = doc.events.iter().filter(|e| e.name == "execve").collect();
    assert_eq!(execs.len(), 2);
    let exec = execs[1];
    assert_eq!(exec.task, 301, "the thread issued the call");
    assert_eq!(exec.outcome, Outcome::Completed);
    assert_eq!(exec.parse, ParseQuality::Complete);
    assert_eq!(
        exec.source.iter().map(|s| s.line).collect::<Vec<_>>(),
        vec![4, 6]
    );
    assert_eq!(
        exec.args[0],
        Arg::Str {
            v: "/tmp/.x/payload".into(),
            truncated: false
        }
    );
    let futex = event_at_line(&doc, 3);
    assert_eq!(futex.outcome, Outcome::Attempted);
    assert_eq!(futex.notes, vec!["unfinished_superseded".to_string()]);
    for e in &doc.events {
        for n in ["orphan_resume", "mismatched_resume", "unfinished_at_eof"] {
            assert!(!e.notes.iter().any(|x| x == n), "{} has {n}", e.id);
        }
    }
    let codes: Vec<&str> = doc.warnings.iter().map(|w| w.code.as_str()).collect();
    assert_eq!(codes, vec!["unfinished_superseded"]);
    assert_eq!(doc.accounting.tracer_message_lines, 1);
    assert_eq!(doc.accounting.resumed_pairs, 1);
    assert_eq!(doc.processes.len(), 1);
    let p = &doc.processes[0];
    assert_eq!((p.pid, p.generation), (300, 0));
    assert_eq!(p.tasks, vec![300, 301]);
    assert_eq!(p.executable.as_deref(), Some("/tmp/.x/payload"));
    assert_eq!(p.exec_events.len(), 2);
    assert!(p.exit.is_some());
    assert_eq!(
        doc.capture.completeness.capture,
        runfoil_core::model::CaptureCompleteness::Complete
    );
    // Later records on the leader's ID stay in the same instance.
    assert!(doc.events.iter().all(|e| e.process == "p1"));
}

#[test]
fn thread_exec_when_the_leader_was_never_seen() {
    // Attached after the leader's last record: only the thread is known when it execs.
    let doc = import(concat!(
        "301 execve(\"/bin/next\", [\"next\"], 0x1 /* 1 var */ <unfinished ...>\n",
        "300 +++ superseded by execve in pid 301 +++\n",
        "300 <... execve resumed>) = 0\n",
        "300 exit_group(0) = ?\n",
        "300 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 1);
    let p = &doc.processes[0];
    assert_eq!((p.pid, p.generation), (300, 0));
    assert_eq!(p.tasks, vec![300, 301]);
    assert_eq!(p.executable.as_deref(), Some("/bin/next"));
    assert!(p.exit.is_some());
    assert_eq!(doc.events[0].task, 301);
    assert_eq!(doc.events[0].outcome, Outcome::Completed);
    assert!(doc.warnings.iter().all(|w| w.code != "pid_reuse"));
    // The thread's ID is free again: a later task with that ID is a new process.
    let doc = import(concat!(
        "301 execve(\"/bin/next\", [\"next\"], 0x1 /* 1 var */ <unfinished ...>\n",
        "300 +++ superseded by execve in pid 301 +++\n",
        "300 <... execve resumed>) = 0\n",
        "301 getpid() = 301\n",
    ));
    assert_eq!(doc.processes.len(), 2);
    assert_eq!(
        (doc.processes[1].pid, doc.processes[1].generation),
        (301, 0)
    );
}

#[test]
fn thread_exec_folds_a_thread_seen_before_its_clone_returned() {
    // The thread's records arrive before the leader's clone returns, so the thread first
    // gets an instance of its own; the superseded line proves it belongs to the leader.
    let doc = import(concat!(
        "300 clone(child_stack=0x7f00, flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND <unfinished ...>\n",
        "301 execve(\"/bin/next\", [\"next\"], 0x1 /* 1 var */ <unfinished ...>\n",
        "300 +++ superseded by execve in pid 301 +++\n",
        "300 <... execve resumed>) = 0\n",
        "300 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.processes.len(), 1);
    let p = &doc.processes[0];
    assert_eq!(p.pid, 300);
    assert_eq!(p.tasks, vec![300, 301]);
    assert_eq!(p.executable.as_deref(), Some("/bin/next"));
    let clone = &doc.events[0];
    assert_eq!(clone.notes, vec!["unfinished_superseded".to_string()]);
}

#[test]
fn superseded_line_edge_cases() {
    // A superseded line naming the leader itself, or tasks never seen, is only a tracer line.
    let doc = import(concat!(
        "300 getpid() = 300\n",
        "300 +++ superseded by execve in pid 300 +++\n",
        "400 +++ superseded by execve in pid 401 +++\n",
        "300 +++ exited with 0 +++\n",
    ));
    assert_eq!(doc.accounting.tracer_message_lines, 2);
    assert_eq!(doc.processes.len(), 1);
    assert_eq!(doc.processes[0].tasks, vec![300]);
    // A thread whose open call is not an exec: that call ends with the thread's ID.
    let doc = import(concat!(
        "300 clone(child_stack=0x7f00, flags=CLONE_VM|CLONE_THREAD|CLONE_SIGHAND) = 301\n",
        "301 nanosleep({tv_sec=1, tv_nsec=0},  <unfinished ...>\n",
        "300 +++ superseded by execve in pid 301 +++\n",
        "300 +++ exited with 0 +++\n",
    ));
    let sleep = event_at_line(&doc, 2);
    assert_eq!(sleep.notes, vec!["unfinished_superseded".to_string()]);
    assert_eq!(doc.processes[0].tasks, vec![300, 301]);
    assert!(
        !doc.capture
            .completeness
            .reasons
            .contains(&"unfinished_at_eof".to_string())
    );
}

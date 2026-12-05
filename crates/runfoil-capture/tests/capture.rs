//! End-to-end capture tests with fake tracers: completion reasons, child exit semantics,
//! error classification, cleanup of the capture group and the spool.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{FakeSpec, fixture, read_pid, trace_exit, trace_running, wait_gone};
use runfoil_capture::{
    CaptureError, CaptureOptions, ChildExit, CompletionReason, ExitKind, SPOOL_DIR_PREFIX, capture,
    tracer_options,
};
use runfoil_core::model::SourceKind;

fn assert_valid(doc: &runfoil_core::model::EvidenceDocument) {
    let errors = runfoil_evidence::validate_structure(doc);
    assert!(errors.is_empty(), "{errors:?}");
    let bytes = runfoil_evidence::serialize_evidence(doc);
    runfoil_evidence::parse_evidence(&bytes).unwrap();
}

#[test]
fn child_nonzero_exit_is_recorded_and_capture_succeeds() {
    let fake = FakeSpec::canned(trace_exit(7), 7).build();
    let mut opts = fake.options("prog", &["a"]);
    opts.timeout = Some(Duration::from_secs(30));
    opts.created_at = Some("2026-12-04T00:00:00Z".to_string());
    let out = fake.run(&opts).unwrap();
    assert_eq!(out.completion, CompletionReason::ChildExited);
    assert_eq!(out.exit_code(), 0);
    let ce = out.child_exit.clone().unwrap();
    assert_eq!(
        (ce.kind, ce.code, ce.signal.as_deref()),
        (ExitKind::Exited, Some(7), None)
    );
    assert_eq!(out.tracer_exit_code, Some(7));
    let doc = &out.document;
    assert_eq!(doc.capture.source.kind, SourceKind::LiveCapture);
    assert_eq!(
        doc.capture.created_at.as_deref(),
        Some("2026-12-04T00:00:00Z")
    );
    let live = doc.capture.live.as_ref().unwrap();
    assert_eq!(live.completion, CompletionReason::ChildExited);
    assert_eq!(live.child_exit.as_ref(), Some(&ce));
    assert_eq!(live.argv, ["prog", "a"]);
    assert_eq!(live.timeout_ms, Some(30_000));
    assert_eq!(live.max_trace_bytes, opts.max_trace_bytes);
    assert_eq!(
        live.tracer_version.as_deref(),
        Some("strace -- version 6.8 (fake)")
    );
    assert_eq!(live.tracer_options, tracer_options(true));
    assert_eq!(live.platform.os, std::env::consts::OS);
    assert_eq!(live.platform.arch, std::env::consts::ARCH);
    assert_eq!(
        ce.event.as_deref(),
        Some(doc.processes[0].exit.as_ref().unwrap().event.as_str())
    );
    assert!(!doc.accounting.truncated);
    assert_valid(doc);
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn killed_root_and_unknown_exit() {
    let killed = "500  1733300000.000001 execve(\"/usr/bin/prog\", [\"prog\"], 0x1 /* 3 vars */) = 0 <0.000100>\n\
                  500  1733300000.000200 --- SIGSEGV {si_signo=SIGSEGV, si_code=SEGV_MAPERR, si_addr=NULL} ---\n\
                  500  1733300000.000300 +++ killed by SIGSEGV (core dumped) +++\n";
    let fake = FakeSpec::canned(killed, 139).build();
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert_eq!(out.completion, CompletionReason::ChildExited);
    let ce = out.child_exit.unwrap();
    assert_eq!(
        (ce.kind, ce.signal.as_deref()),
        (ExitKind::Killed, Some("SIGSEGV"))
    );
    assert!(fake.spool_parent_is_empty());

    // Tracer exited on its own, root executed but has no exit record: tracer_failed.
    let fake = FakeSpec::canned(trace_running(), 0).build();
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert_eq!(out.completion, CompletionReason::TracerFailed);
    assert_eq!(out.exit_code(), 4);
    assert_eq!(
        out.child_exit,
        Some(ChildExit {
            kind: ExitKind::Unknown,
            code: None,
            signal: None,
            event: None
        })
    );
    assert_valid(&out.document);
}

#[test]
fn empty_trace_is_tracer_failed() {
    let fake = FakeSpec::canned("", 0).build();
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert_eq!(out.completion, CompletionReason::TracerFailed);
    assert_eq!(out.child_exit, None);
    assert_eq!(out.document.events.len(), 0);
    assert_eq!(
        out.document.capture.live.as_ref().unwrap().completion,
        CompletionReason::TracerFailed
    );
    assert_valid(&out.document);
    // Garbage instead of a trace is also tracer_failed, never a crash.
    let fake = FakeSpec::canned(b"\xff\xfe not a trace\n\0\0\n".to_vec(), 0).build();
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert_eq!(out.completion, CompletionReason::TracerFailed);
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn missing_tracer() {
    let dir = tempfile::tempdir().unwrap();
    let mut opts = CaptureOptions::new("/bin/true", Vec::<String>::new());
    opts.strace = Some(dir.path().join("no-such-strace"));
    opts.spool_parent = Some(dir.path().to_path_buf());
    let e = capture(&opts, Arc::new(AtomicBool::new(false))).unwrap_err();
    assert!(
        matches!(e, CaptureError::TracerNotFound { requested: Some(_) }),
        "{e:?}"
    );
    assert_eq!((e.class(), e.exit_code()), ("tracer_not_found", 5));
    assert!(e.to_string().contains("tracer not found"));
    // Nothing was created.
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[test]
fn unusable_tracers() {
    // Not executable.
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("strace");
    std::fs::write(&p, "#!/bin/sh\n").unwrap();
    let mut opts = CaptureOptions::new("/bin/true", Vec::<String>::new());
    opts.strace = Some(p);
    let e = capture(&opts, Arc::new(AtomicBool::new(false))).unwrap_err();
    assert_eq!(e.class(), "tracer_unusable");
    // A directory.
    opts.strace = Some(dir.path().to_path_buf());
    let e = capture(&opts, Arc::new(AtomicBool::new(false))).unwrap_err();
    assert_eq!(e.class(), "tracer_unusable");
    // Fails the version probe.
    let fake = FakeSpec {
        version_status: 1,
        ..FakeSpec::default()
    }
    .build();
    let e = fake.run(&fake.options("prog", &[])).unwrap_err();
    assert_eq!(e.class(), "tracer_unusable");
    assert_eq!(e.exit_code(), 5);
    assert!(fake.spool_parent_is_empty());
}

fn ptrace_fake(message: &str) -> common::Fake {
    FakeSpec {
        body: format!("echo 'strace: Process 1 attached' >&2\necho '{message}' >&2\nexit 1"),
        ..FakeSpec::default()
    }
    .build()
}

#[test]
fn ptrace_denied_is_classified_with_exact_diagnostic() {
    for message in [
        "strace: test_ptrace_get_syscall_info: PTRACE_TRACEME: Operation not permitted",
        "strace: attach: ptrace(PTRACE_SEIZE, 4242): Operation not permitted",
        "strace: ptrace(PTRACE_TRACEME, ...): Operation not permitted",
    ] {
        let fake = ptrace_fake(message);
        let e = fake.run(&fake.options("prog", &[])).unwrap_err();
        match &e {
            CaptureError::PtraceDenied {
                tracer_message,
                tracer_diagnostics,
                ..
            } => {
                assert_eq!(tracer_message, message);
                assert_eq!(tracer_diagnostics.as_slice(), [message.to_string()]);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!((e.class(), e.exit_code()), ("ptrace_denied", 5));
        let text = e.to_string();
        for needle in [
            "/proc/sys/kernel/yama/ptrace_scope",
            "seccomp",
            "CAP_SYS_PTRACE",
            "SELinux",
            "AppArmor",
            "never changes host policy",
        ] {
            assert!(text.contains(needle), "{needle}: {text}");
        }
        assert!(fake.spool_parent_is_empty(), "spool left behind");
    }
}

#[test]
fn launch_failures_are_classified() {
    // Program not found by the tracer.
    let fake = FakeSpec {
        body: "echo \"strace: Can't stat '$1': No such file or directory\" >&2\nexit 1".into(),
        ..FakeSpec::default()
    }
    .build();
    let e = fake.run(&fake.options("no-such-program", &[])).unwrap_err();
    match &e {
        CaptureError::LaunchFailed { reason, .. } => {
            assert!(reason.contains("Can't stat 'no-such-program'"), "{reason}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!((e.class(), e.exit_code()), ("launch_failed", 5));
    assert!(fake.spool_parent_is_empty());

    // Exec failure reported by the tracer, with the failed execve in the trace.
    let failed_exec = "500  1733300000.000001 execve(\"/tmp/x\", [\"/tmp/x\"], 0x1 /* 3 vars */) = -1 EACCES (Permission denied) <0.000100>\n\
                       500  1733300000.000300 +++ exited with 1 +++\n";
    let mut spec = FakeSpec::canned(failed_exec, 1);
    spec.body = format!("echo 'strace: exec: Permission denied' >&2\n{}", spec.body);
    let fake = spec.build();
    let e = fake.run(&fake.options("/tmp/x", &[])).unwrap_err();
    assert_eq!(e.class(), "launch_failed");
    assert!(e.to_string().contains("exec: Permission denied"));

    // Only the trace shows the failed exec (no tracer message).
    let fake = FakeSpec::canned(failed_exec, 1).build();
    let e = fake.run(&fake.options("/tmp/x", &[])).unwrap_err();
    match e {
        CaptureError::LaunchFailed { reason, .. } => assert!(reason.contains("EACCES")),
        other => panic!("{other:?}"),
    }
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn empty_program_and_nul_argument_fail_to_launch() {
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let e = fake.run(&fake.options("", &[])).unwrap_err();
    assert_eq!(e.class(), "launch_failed");
    let e = fake.run(&fake.options("prog", &["a\0b"])).unwrap_err();
    assert_eq!(e.class(), "launch_failed");
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn launched_program_printing_tracer_lookalikes_is_not_misclassified() {
    let mut spec = FakeSpec::canned(trace_exit(0), 0);
    spec.body = format!(
        "echo 'strace: ptrace(PTRACE_TRACEME): Operation not permitted' >&2\n\
         echo \"strace: Can't stat 'x': No such file\" >&2\n{}",
        spec.body
    );
    let fake = spec.build();
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert_eq!(out.completion, CompletionReason::ChildExited);
    assert_eq!(out.tracer_diagnostics.len(), 2);
}

#[test]
fn timeout_stops_group_and_descendant() {
    let fake = FakeSpec {
        canned: Some(trace_running().into_bytes()),
        body: "cat \"$SIDE/canned.strace\" > \"$out\"\n\
               sleep 30 &\n\
               echo $! > \"$SIDE/descendant\"\n\
               sleep 30\n"
            .into(),
        ..FakeSpec::default()
    }
    .build();
    let mut opts = fake.options("prog", &[]);
    opts.timeout = Some(Duration::from_millis(400));
    let start = Instant::now();
    let out = fake.run(&opts).unwrap();
    let elapsed = start.elapsed();
    assert_eq!(out.completion, CompletionReason::Timeout);
    assert_eq!(out.exit_code(), 4);
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
    let live = out.document.capture.live.as_ref().unwrap();
    assert!(live.wall_time_ms >= 400, "{}", live.wall_time_ms);
    assert_eq!(live.completion, CompletionReason::Timeout);
    assert_eq!(out.child_exit.as_ref().unwrap().kind, ExitKind::Unknown);
    let pid = read_pid(&fake, "descendant");
    assert!(
        wait_gone(pid, Duration::from_secs(3)),
        "descendant {pid} survived"
    );
    assert!(fake.spool_parent_is_empty());
    assert_valid(&out.document);
}

#[test]
fn group_ignoring_sigterm_is_killed_after_grace() {
    let fake = FakeSpec {
        body: "trap '' TERM\n\
               sleep 30 &\n\
               echo $! > \"$SIDE/descendant\"\n\
               sleep 30\n"
            .into(),
        ..FakeSpec::default()
    }
    .build();
    let mut opts = fake.options("prog", &[]);
    opts.timeout = Some(Duration::from_millis(200));
    opts.kill_grace = Duration::from_millis(200);
    let start = Instant::now();
    let out = fake.run(&opts).unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(out.completion, CompletionReason::Timeout);
    assert_eq!(
        out.tracer_exit_code, None,
        "tracer should have been killed by SIGKILL"
    );
    let pid = read_pid(&fake, "descendant");
    assert!(
        wait_gone(pid, Duration::from_secs(3)),
        "descendant {pid} survived"
    );
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn output_limit_stops_capture_and_truncates_import() {
    let fake = FakeSpec {
        canned: Some(trace_running().into_bytes()),
        body: "cat \"$SIDE/canned.strace\" > \"$out\"\n\
               yes '500  1733300000.000400 getpid() = 500 <0.000001>' | head -n 60000 >> \"$out\"\n\
               sleep 30\n"
            .into(),
        ..FakeSpec::default()
    }
    .build();
    let mut opts = fake.options("prog", &[]);
    opts.max_trace_bytes = 64 * 1024;
    let start = Instant::now();
    let out = fake.run(&opts).unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(out.completion, CompletionReason::OutputLimit);
    assert_eq!(out.exit_code(), 4);
    let doc = &out.document;
    assert!(doc.accounting.truncated);
    assert!(doc.accounting.bytes_read <= 64 * 1024);
    assert_eq!(doc.limits.max_input_bytes, 64 * 1024);
    assert_eq!(
        doc.capture.live.as_ref().unwrap().max_trace_bytes,
        64 * 1024
    );
    assert!(doc.events.len() > 100);
    assert_valid(doc);
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn output_limit_boundary() {
    let trace = trace_exit(0);
    let len = trace.len() as u64;
    // Exactly at the limit: complete.
    let fake = FakeSpec::canned(trace.clone(), 0).build();
    let mut opts = fake.options("prog", &[]);
    opts.max_trace_bytes = len;
    let out = fake.run(&opts).unwrap();
    assert_eq!(out.completion, CompletionReason::ChildExited);
    assert!(!out.document.accounting.truncated);
    assert_eq!(out.document.accounting.bytes_read, len);
    // One byte above the limit: output_limit and truncated import.
    opts.max_trace_bytes = len - 1;
    let out = fake.run(&opts).unwrap();
    assert_eq!(out.completion, CompletionReason::OutputLimit);
    assert!(out.document.accounting.truncated);
    assert_eq!(out.document.accounting.bytes_read, len - 1);
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn interrupt_flag_from_another_thread() {
    let fake = FakeSpec {
        canned: Some(trace_running().into_bytes()),
        body: "cat \"$SIDE/canned.strace\" > \"$out\"\nsleep 30\n".into(),
        ..FakeSpec::default()
    }
    .build();
    let opts = fake.options("prog", &[]);
    let flag = Arc::new(AtomicBool::new(false));
    let setter = {
        let flag = Arc::clone(&flag);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            flag.store(true, Ordering::SeqCst);
        })
    };
    let start = Instant::now();
    let out = capture(&opts, Arc::clone(&flag)).unwrap();
    setter.join().unwrap();
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(out.completion, CompletionReason::Interrupted);
    assert_eq!(out.exit_code(), 4);
    assert_eq!(
        out.document.capture.live.as_ref().unwrap().completion,
        CompletionReason::Interrupted
    );
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn preset_interrupt_stops_immediately() {
    let fake = FakeSpec {
        body: "sleep 30\n".into(),
        ..FakeSpec::default()
    }
    .build();
    let mut opts = fake.options("prog", &[]);
    // An absurd grace period must neither overflow nor delay a tracer that obeys SIGTERM.
    opts.kill_grace = Duration::MAX;
    let start = Instant::now();
    let out = capture(&opts, Arc::new(AtomicBool::new(true))).unwrap();
    assert!(start.elapsed() < Duration::from_secs(3));
    assert_eq!(out.completion, CompletionReason::Interrupted);
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn spool_is_private_and_removed() {
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    fake.run(&fake.options("prog", &[])).unwrap();
    let dir_mode = fake.side("spool-dir-mode");
    let file_mode = fake.side("spool-file-mode");
    assert!(dir_mode.starts_with("drwx------"), "{dir_mode}");
    assert!(file_mode.starts_with("-rw-------"), "{file_mode}");
    let argv = fake.received_argv();
    let o = argv.iter().position(|a| a == "-o").unwrap();
    let spool = &argv[o + 1];
    let parent = std::fs::canonicalize(&fake.spool_parent).unwrap();
    assert!(spool.starts_with(parent.to_str().unwrap()), "{spool}");
    assert!(spool.contains(SPOOL_DIR_PREFIX));
    assert!(!std::path::Path::new(spool).exists());
    assert!(fake.spool_parent_is_empty());
}

#[test]
fn missing_spool_parent_is_spool_error() {
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let mut opts = fake.options("prog", &[]);
    opts.spool_parent = Some(fake.dir.path().join("does-not-exist"));
    let e = fake.run(&opts).unwrap_err();
    assert_eq!((e.class(), e.exit_code()), ("spool_error", 2));
}

#[test]
fn dash_dash_boundary_and_dash_program() {
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let opts = fake.options("-weird-prog", &["-V", "--", "-o", "x y", "--kill-on-exit"]);
    let out = fake.run(&opts).unwrap();
    let argv = fake.received_argv();
    let dd = argv.iter().position(|a| a == "--").unwrap();
    let mut expected: Vec<String> = tracer_options(true);
    let o = expected.iter().position(|a| a == "-o").unwrap();
    expected[o + 1] = argv[o + 1].clone();
    assert_eq!(&argv[..dd], expected.as_slice());
    assert_eq!(
        &argv[dd + 1..],
        ["-weird-prog", "-V", "--", "-o", "x y", "--kill-on-exit"]
    );
    assert_eq!(
        out.document.capture.live.as_ref().unwrap().argv,
        ["-weird-prog", "-V", "--", "-o", "x y", "--kill-on-exit"]
    );
}

#[test]
fn tracer_without_kill_on_exit() {
    let mut spec = FakeSpec::canned(trace_exit(0), 0);
    spec.kill_on_exit = false;
    let fake = spec.build();
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert!(!fake.received_argv().iter().any(|a| a == "--kill-on-exit"));
    let live = out.document.capture.live.as_ref().unwrap();
    assert_eq!(live.tracer_options, tracer_options(false));
}

#[test]
fn tracer_diagnostics_are_bounded_and_program_stderr_is_separate() {
    let mut spec = FakeSpec::canned(trace_exit(0), 0);
    spec.body = format!(
        "i=0\nwhile [ $i -lt 500 ]; do echo \"strace: noise $i\" >&2; i=$((i+1)); done\n\
         echo 'program says hello' >&2\n\
         {{ printf 'strace: '; head -c 100000 /dev/zero | tr '\\0' x; echo; }} >&2\n{}",
        spec.body
    );
    let fake = spec.build();
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert_eq!(out.tracer_diagnostics_total, 501);
    assert_eq!(
        out.tracer_diagnostics.len(),
        runfoil_capture::MAX_DIAGNOSTIC_LINES
    );
    for l in &out.tracer_diagnostics {
        assert!(l.len() <= runfoil_capture::MAX_DIAGNOSTIC_LINE_BYTES);
        assert!(l.starts_with("strace: "), "{l}");
        assert!(!l.chars().any(char::is_control));
    }
    assert!(
        !out.tracer_diagnostics
            .iter()
            .any(|l| l.contains("program says"))
    );
}

#[test]
fn acceptance_fixture_replay_and_renamed_variant() {
    let original = fixture("notewell-changed.strace");
    let renamed = String::from_utf8(original.clone())
        .unwrap()
        .replace("notewell", "quillpad");
    let mut results = Vec::new();
    for trace in [original, renamed.into_bytes()] {
        let fake = FakeSpec::canned(trace, 78).build();
        let out = fake.run(&fake.options("/usr/local/bin/app", &[])).unwrap();
        assert_eq!(out.completion, CompletionReason::ChildExited);
        let ce = out.child_exit.clone().unwrap();
        assert_eq!((ce.kind, ce.code), (ExitKind::Exited, Some(78)));
        let bytes = runfoil_evidence::serialize_evidence(&out.document);
        assert!(!String::from_utf8_lossy(&bytes).contains(common::SECRET));
        assert_valid(&out.document);
        assert!(fake.spool_parent_is_empty());
        results.push((out.document.processes.len(), out.document.events.len()));
    }
    assert_eq!(results[0], results[1]);
}

/// FS-6: the same `SIGTERM` reaches Runfoil (the flag) and the tracer. Whichever the
/// supervisor notices first, the completion is `interrupted`, never `tracer_failed`.
#[test]
fn interrupt_together_with_tracer_termination_is_interrupted() {
    for _ in 0..3 {
        let fake = FakeSpec {
            canned: Some(trace_running().into_bytes()),
            body: "cat \"$SIDE/canned.strace\" > \"$out\"\necho $$ > \"$SIDE/tracer.pid\"\n\
                   sleep 30\n"
                .into(),
            ..FakeSpec::default()
        }
        .build();
        let opts = fake.options("prog", &[]);
        let flag = Arc::new(AtomicBool::new(false));
        let worker = {
            let flag = Arc::clone(&flag);
            std::thread::spawn(move || capture(&opts, flag))
        };
        let pid = read_pid(&fake, "tracer.pid");
        // Set the flag (as Runfoil's own SIGTERM handler would), then terminate the tracer.
        // The supervisor polls every 50 ms and the kill takes a few milliseconds, so it
        // usually sees the tracer's exit before it looks at the flag: the path FS-6 is
        // about. Setting the flag first keeps the outcome deterministic: if the supervisor
        // happens to look at the flag first, it stops the capture as interrupted as well.
        flag.store(true, Ordering::SeqCst);
        let status = std::process::Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        let out = worker.join().unwrap().unwrap();
        assert_eq!(out.completion, CompletionReason::Interrupted);
        assert_eq!(out.exit_code(), 4);
        assert_eq!(
            out.document.capture.live.as_ref().unwrap().completion,
            CompletionReason::Interrupted
        );
        assert!(fake.spool_parent_is_empty());
    }
}

/// RC-3 (capture part): the program executed from a non-leader thread, so the root's
/// successful exec has no path in the evidence. The capture still completed.
#[test]
fn thread_exec_trace_is_a_completed_capture() {
    let trace = "300  1733300000.000001 execve(\"/usr/bin/mt\", [\"mt\"], 0x7ffd /* 1 vars */) = 0 <0.000100>\n\
        300  1733300000.000002 clone(child_stack=0x7f00, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tid=[301], tls=0x7f, child_tidptr=0x7f) = 301 <0.000010>\n\
        300  1733300000.000003 futex(0x7f10, FUTEX_WAIT_BITSET_PRIVATE, 0, NULL, FUTEX_BITSET_MATCH_ANY <unfinished ...>\n\
        301  1733300000.000004 execve(\"/usr/bin/payload\", [\"payload\"], 0x7ffd /* 1 vars */ <unfinished ...>\n\
        300  1733300000.000005 +++ superseded by execve in pid 301 +++\n\
        300  1733300000.000006 <... execve resumed>) = 0 <0.000100>\n\
        300  1733300000.000007 exit_group(0) = ?\n\
        300  1733300000.000008 +++ exited with 0 +++\n";
    let fake = FakeSpec::canned(trace, 0).build();
    let out = fake.run(&fake.options("mt", &[])).unwrap();
    assert_eq!(out.completion, CompletionReason::ChildExited);
    assert_eq!(out.exit_code(), 0);
    let ce = out.child_exit.unwrap();
    assert_eq!((ce.kind, ce.code), (ExitKind::Exited, Some(0)));
    assert_valid(&out.document);
}

/// Runtime CR (capture part): the root's only successful exec is an orphan resume (its
/// entry line is missing, as when a thread's exec is printed without strace's `superseded
/// by execve` line), so the evidence has a completed `execve` event without a path and the
/// root has no `executable`. The program was launched: the capture is `child_exited`, not
/// `tracer_failed` or a launch failure, even after earlier failed exec attempts.
#[test]
fn orphan_resumed_exec_counts_as_launched() {
    let trace = "300  1733300000.000001 execve(\"/usr/local/bin/mt\", [\"mt\"], 0x7ffd /* 1 vars */) = -1 ENOENT (No such file or directory) <0.000010>\n\
        300  1733300000.000002 <... execve resumed>) = 0 <0.000100>\n\
        300  1733300000.000003 openat(AT_FDCWD, \"/etc/hostname\", O_RDONLY) = 3 <0.000010>\n\
        300  1733300000.000004 exit_group(0) = ?\n\
        300  1733300000.000005 +++ exited with 0 +++\n";
    let fake = FakeSpec::canned(trace, 0).build();
    let out = fake.run(&fake.options("mt", &[])).unwrap();
    let doc = &out.document;
    let root = &doc.processes[0];
    assert!(root.executable.is_none(), "{:?}", root.executable);
    assert_eq!(root.exec_events.len(), 2);
    let orphan = doc.event(&root.exec_events[1]).unwrap();
    assert!(orphan.notes.iter().any(|n| n == "orphan_resume"));
    assert_eq!(out.completion, CompletionReason::ChildExited);
    assert_eq!(out.exit_code(), 0);
    let ce = out.child_exit.unwrap();
    assert_eq!((ce.kind, ce.code), (ExitKind::Exited, Some(0)));
    assert_valid(doc);
    assert!(fake.spool_parent_is_empty());
}

/// An import stopped by a parser limit is `output_limit`, not `tracer_failed`, even though
/// the tracer exited by itself after a complete run.
#[test]
fn parser_limit_truncation_is_output_limit() {
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let mut opts = fake.options("prog", &[]);
    opts.limits.max_events = 1;
    let out = fake.run(&opts).unwrap();
    assert_eq!(out.completion, CompletionReason::OutputLimit);
    assert_eq!(out.exit_code(), 4);
    assert!(out.document.accounting.truncated);
    assert_valid(&out.document);
    assert!(fake.spool_parent_is_empty());
}

/// FS-2: a spool directory left by a Runfoil process that no longer exists (same user,
/// exact name form, nothing but a spool file inside) is removed when the next capture
/// starts; anything else in the spool parent is kept.
#[test]
fn stale_spools_of_dead_runfoil_processes_are_removed() {
    use std::os::unix::fs::PermissionsExt;
    let fake = FakeSpec::canned(trace_exit(0), 0).build();
    let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
    let dead = child.id();
    child.wait().unwrap();
    let make = |name: &str, files: &[&str]| {
        let d = fake.spool_parent.join(name);
        std::fs::create_dir(&d).unwrap();
        for f in files {
            std::fs::write(d.join(f), "RUNFOIL_DUMMY_SECRET_FIX_1\n").unwrap();
        }
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        d
    };
    let stale = make(
        &format!("{SPOOL_DIR_PREFIX}{dead}-0-1a2b"),
        &["trace.strace"],
    );
    let legacy = make(
        &format!("{SPOOL_DIR_PREFIX}tmp-{dead}-1-ff"),
        &["trace.strace"],
    );
    let live = make(
        &format!("{SPOOL_DIR_PREFIX}{}-0-1a2b", std::process::id()),
        &["trace.strace"],
    );
    let busy = make(
        &format!("{SPOOL_DIR_PREFIX}{dead}-2-ff"),
        &["trace.strace", "x"],
    );
    let other = make("unrelated-dir", &["trace.strace"]);
    let out = fake.run(&fake.options("prog", &[])).unwrap();
    assert_eq!(out.completion, CompletionReason::ChildExited);
    assert!(!stale.exists() && !legacy.exists());
    assert!(live.exists() && busy.exists() && other.exists());
    assert!(
        out.notes
            .iter()
            .any(|n| n.contains("removed 2 stale spool directories")),
        "{:?}",
        out.notes
    );
    for d in [live, busy, other] {
        std::fs::remove_dir_all(d).unwrap();
    }
    assert!(fake.spool_parent_is_empty());
}

/// hunt-fs F0: a traced program that replaces the spool path with a FIFO (here the fake
/// tracer does it after writing through the descriptor it kept, as strace keeps its `-o`
/// descriptor) cannot make the import block, and the evidence holds what the tracer wrote.
#[test]
fn spool_replaced_by_a_fifo_is_not_followed() {
    let fake = FakeSpec {
        canned: Some(trace_exit(0).into_bytes()),
        body:
            "exec 3>\"$out\"\ncat \"$SIDE/canned.strace\" >&3\nrm -f \"$out\" && mkfifo \"$out\"\n\
               echo swapped > \"$SIDE/swapped\"\nexit 0"
                .to_string(),
        ..FakeSpec::default()
    }
    .build();
    let mut opts = fake.options("prog", &[]);
    opts.timeout = Some(Duration::from_secs(5));
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let r = fake.run(&opts);
        let _ = tx.send(());
        (fake, r)
    });
    if rx.recv_timeout(Duration::from_secs(20)).is_err() {
        panic!("the capture blocked on a FIFO at the spool path");
    }
    let (fake, out) = handle.join().unwrap();
    assert_eq!(fake.side("swapped").trim(), "swapped");
    let out = out.unwrap();
    assert_eq!(out.completion, CompletionReason::ChildExited);
    assert_eq!(out.child_exit.unwrap().code, Some(0));
    assert_eq!(
        out.document.capture.source.sha256,
        runfoil_core::digest::sha256_hex(trace_exit(0).as_bytes())
    );
    // The spool directory, FIFO included, is removed.
    assert!(fake.spool_parent_is_empty());
}

/// The trace-size limit is measured on the spool the tracer writes, so removing the spool
/// path does not switch the limit off.
#[test]
fn output_limit_holds_when_the_spool_path_is_removed() {
    let fake = FakeSpec {
        body: "exec 3>\"$out\"\nrm -f \"$out\"\nwhile :; do echo '500  1733300000.000001 brk(NULL) = 0x1 <0.000008>' >&3; done"
            .to_string(),
        ..FakeSpec::default()
    }
    .build();
    let mut opts = fake.options("prog", &[]);
    opts.max_trace_bytes = 64 * 1024;
    opts.timeout = Some(Duration::from_secs(20));
    let start = Instant::now();
    let out = fake.run(&opts).unwrap();
    assert_eq!(out.completion, CompletionReason::OutputLimit);
    assert!(
        start.elapsed() < Duration::from_secs(15),
        "{:?}",
        start.elapsed()
    );
    assert!(out.document.accounting.truncated);
    assert!(fake.spool_parent_is_empty());
}

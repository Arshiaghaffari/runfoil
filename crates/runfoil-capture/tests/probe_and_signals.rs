//! Doctor probe and interrupt-signal registration.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::FakeSpec;
use runfoil_capture::{
    INTERRUPT_SIGNALS, InterruptHandler, SUSPEND_SIGNAL, SuspendHandler, probe_tracer,
};

#[test]
fn probe_reports_a_usable_fake_tracer() {
    let fake = FakeSpec::default().build();
    let p = probe_tracer(Some(&fake.tracer));
    assert!(p.usable);
    assert_eq!(p.path.as_deref(), fake.tracer.to_str());
    assert_eq!(p.version.as_deref(), Some("strace -- version 6.8 (fake)"));
    assert!(p.supports_kill_on_exit);
    assert_eq!(p.os, std::env::consts::OS);
    assert_eq!(p.arch, std::env::consts::ARCH);
    assert!(p.notes.iter().any(|n| n.contains("never changes")));
    let json = serde_json::to_value(&p).unwrap();
    for key in [
        "path",
        "version",
        "supports_kill_on_exit",
        "usable",
        "yama_ptrace_scope",
        "seccomp_mode",
        "os",
        "arch",
        "notes",
    ] {
        assert!(json.get(key).is_some(), "{key}");
    }

    let fake = FakeSpec {
        kill_on_exit: false,
        ..FakeSpec::default()
    }
    .build();
    let p = probe_tracer(Some(&fake.tracer));
    assert!(p.usable && !p.supports_kill_on_exit);
    assert!(p.notes.iter().any(|n| n.contains("--kill-on-exit")));
}

#[test]
fn probe_reports_missing_and_unusable_tracers() {
    let dir = tempfile::tempdir().unwrap();
    let p = probe_tracer(Some(&dir.path().join("absent")));
    assert!(!p.usable);
    assert_eq!(p.path, None);
    assert!(p.notes.iter().any(|n| n.contains("not found")));

    let fake = FakeSpec {
        version_status: 3,
        ..FakeSpec::default()
    }
    .build();
    let p = probe_tracer(Some(&fake.tracer));
    assert!(!p.usable);
    assert!(p.path.is_some());
    assert!(p.notes.iter().any(|n| n.contains("unusable")));
}

#[test]
fn interrupt_signals_set_the_flag() {
    let flag = Arc::new(AtomicBool::new(false));
    let handler = InterruptHandler::install(&flag).unwrap();
    // Signals ignored by whoever started the tests stay ignored and are not registered.
    assert!(
        handler
            .registered()
            .iter()
            .all(|s| INTERRUPT_SIGNALS.contains(s))
    );
    for &sig in handler.registered() {
        flag.store(false, Ordering::SeqCst);
        signal_hook::low_level::raise(sig).unwrap();
        // raise() delivers synchronously to the calling thread before returning.
        assert!(
            flag.load(Ordering::SeqCst),
            "signal {sig} did not set the flag"
        );
    }
    drop(handler);
}

#[test]
fn quit_is_an_interrupt_signal() {
    assert!(INTERRUPT_SIGNALS.contains(&libc::SIGQUIT));
    assert!(INTERRUPT_SIGNALS.contains(&libc::SIGINT));
    assert!(!INTERRUPT_SIGNALS.contains(&SUSPEND_SIGNAL));
}

/// retest:fs F2: every catchable signal whose default action would end Runfoil without
/// cleanup, and that is not a fault of Runfoil itself, stops the capture gracefully.
#[test]
fn terminating_signals_are_interrupt_signals() {
    for sig in [
        libc::SIGINT,
        libc::SIGTERM,
        libc::SIGHUP,
        libc::SIGQUIT,
        libc::SIGUSR1,
        libc::SIGUSR2,
        libc::SIGALRM,
        libc::SIGVTALRM,
        libc::SIGPROF,
        libc::SIGXCPU,
        libc::SIGXFSZ,
    ] {
        assert!(INTERRUPT_SIGNALS.contains(&sig), "{sig}");
    }
    #[cfg(target_os = "linux")]
    for sig in [libc::SIGIO, libc::SIGPWR] {
        assert!(INTERRUPT_SIGNALS.contains(&sig), "{sig}");
    }
    // Never: uncatchable, job control, fault signals, or SIGPIPE (ignored by the runtime).
    for sig in [
        libc::SIGKILL,
        libc::SIGSTOP,
        libc::SIGTSTP,
        libc::SIGCONT,
        libc::SIGCHLD,
        libc::SIGSEGV,
        libc::SIGBUS,
        libc::SIGILL,
        libc::SIGFPE,
        libc::SIGABRT,
        libc::SIGPIPE,
    ] {
        assert!(!INTERRUPT_SIGNALS.contains(&sig), "{sig}");
    }
}

#[test]
fn suspend_signal_sets_its_flag() {
    let flag = Arc::new(AtomicBool::new(false));
    let handler = SuspendHandler::install(&flag).unwrap();
    if !handler.is_registered() {
        // SIGTSTP was ignored by whoever started the tests: it stays ignored.
        return;
    }
    signal_hook::low_level::raise(SUSPEND_SIGNAL).unwrap();
    assert!(flag.load(Ordering::SeqCst), "SIGTSTP did not set the flag");
    drop(handler);
}
